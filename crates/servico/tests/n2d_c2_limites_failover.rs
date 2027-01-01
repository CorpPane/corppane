//! Suíte de integração da Fatia N2d C2 (cotas por `(provedor, conta_id, grupo_cota)`,
//! restrições individuais por modelo `agentes_modelos_restricoes`, reconciliação estritamente
//! por janela `EP12-05`, failover por fila de contingência e lista de reserva, esperas duráveis
//! `agenda_esperas_limite`, `GET /api/v1/agentes/limites`, `GET/DELETE /api/v1/agenda/esperas/limite*`,
//! recusa de rotinas `rotinas_suportadas = false` e regressões M1/M2/B1 da revisão `2208`).
//!
//! Cobertura explícita: `TC6-10, 12, 25, 26`, `TC12-17, 18, 20` (lado servidor) e follow-ups `2208`.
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
use servico::agentes_contas::{processar_eventos_lote_no, sanitizar_evento_antes_de_gravar};
use servico::agentes_limites::{
    criar_espera_limite, processar_esperas_limite_vencidas, recuperar_esperas_limite_na_partida,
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
use z14_comum::{abrir_dominio, emitir_desafio_em};

/// Hash de 64 hex para as colunas `desafio_*_hash` semeadas à mão (Z14: `hash_acao_canonica` saiu
/// com o `consumir_desafio`; o valor só precisa ter o formato).
fn hash_fixture(acao: &str, resumo: &Value) -> String {
    util::sha256_hex(format!("{acao}\0{resumo}").as_bytes())
}

const ORIGEM_OK: &str = "https://tela.exemplo";
const ORIGEM_RUIM: &str = "https://malicioso.invalid";
const TOK_ADM: &str = "tok-c2-adm-0123456789abcdef";
const TOK_ANA: &str = "tok-c2-ana-0123456789abcdef";
const TOK_BIA: &str = "tok-c2-bia-0123456789abcdef";
const TOK_SOAPPS: &str = "tok-c2-soapps-0123456789abcdef";
const TOK_SVC: &str = "tok-c2-svc-0123456789abcdef";
const TOK_SVC_LIM: &str = "tok-c2-svclim-0123456789abcdef";
const TOK_SVC_ANA: &str = "tok-c2-svcana-0123456789abcdef";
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
    extra_hdrs: &[(&str, &str)],
    corpo: Option<&Value>,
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
    Resp {
        status,
        cabeca,
        corpo,
    }
}

async fn req(porta: u16, metodo: &str, caminho: &str, tok: &str, corpo: Option<&Value>) -> Resp {
    let idem = util::novo_id("idk").unwrap();
    let hdrs: Vec<(&str, &str)> = if metodo != "GET" {
        vec![("Idempotency-Key", idem.as_str())]
    } else {
        Vec::new()
    };
    req_raw(
        porta,
        metodo,
        caminho,
        Some(tok),
        Some(ORIGEM_OK),
        &hdrs,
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
    pasta_trabalho: String,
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
                mk_token(
                    TOK_SVC_ANA,
                    "ana@exemplo.com",
                    Papel::Usuario,
                    TipoAtor::Servico,
                    &["agentes:limites:ler"],
                ),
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

        // Z14: domínio real sobre os mesmos bancos: as rotas de agente conferem a prova no C3 dele.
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
            pasta_trabalho,
            _dir: dir,
        }
    }

    async fn registrar_no(
        &self,
        no_id: &str,
        dono: &str,
        autorizados: &[&str],
        handler: impl Fn(&str, &Value) -> Value + Send + Sync + 'static,
    ) -> Arc<Mutex<Vec<Value>>> {
        let reg = json!({
            "no": no_id,
            "chave_publica": "kpub-teste-c2",
            "impressao_digital": util::sha256_hex(no_id.as_bytes()),
            "dono": dono,
            "autorizados": autorizados,
            "estado": "ativo",
            "maquina": format!("maq-{no_id}"),
            "usuario": "leo",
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
        escopo: &str,
        dono: Option<&str>,
        provedor: &str,
        apelido: &str,
        quem_usa: &str,
        no_id: &str,
        perfil_nome: &str,
    ) {
        let pool = self.srv.banco.pool_nucleo();
        let agora = util::agora_unix();
        let desafio_tipo = if escopo == "time" {
            "admin_nivel3"
        } else {
            "titular_reauth"
        };
        let hash = hash_fixture("teste.conta", &json!({"conta_id": conta_id}));
        let risco_por = if escopo == "time" {
            Some("adm@exemplo.com")
        } else {
            None
        };
        let risco_em = if escopo == "time" { Some(agora) } else { None };
        let risco_ver = if escopo == "time" { "risco-1" } else { "" };

        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
              risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
              identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
              criada_em, conectada_em, atualizada_em) \
             VALUES (?1, ?2, ?3, ?4, 'login_assinatura', ?5, ?6, 'ativa', 0, 'ativa', '', 'vigente', \
                     ?7, ?8, ?9, 'a•••@exemplo.com', ?10, ?11, ?12, 'etag-12345678', ?13, ?13, ?13)",
        )
        .bind(conta_id)
        .bind(escopo)
        .bind(dono)
        .bind(provedor)
        .bind(apelido)
        .bind(quem_usa)
        .bind(risco_por)
        .bind(risco_em)
        .bind(risco_ver)
        .bind(dono.unwrap_or("adm@exemplo.com"))
        .bind(desafio_tipo)
        .bind(&hash)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO agentes_contas_perfis \
             (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, 'importado_pasta', 'pronto', ?4, ?5, ?5)",
        )
        .bind(conta_id)
        .bind(no_id)
        .bind(perfil_nome)
        .bind(dono.unwrap_or("adm@exemplo.com"))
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

    async fn emitir_token_aparelho(&self, pessoa: &str, escopo: &str) -> String {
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
}

// =========================================================================
// TC6-10: GET /api/v1/agentes/limites — autorização, isolamento e zero segredos
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc6_10_agentes_limites_autorizacao_e_zero_segredos() {
    let amb = Ambiente::novo().await;
    let _log = amb
        .registrar_no("no-ana", "ana@exemplo.com", &["adm@exemplo.com"], |_, _| {
            json!({})
        })
        .await;
    let _log_b = amb
        .registrar_no("no-bia", "bia@exemplo.com", &[], |_, _| json!({}))
        .await;
    let _log_adm = amb
        .registrar_no("no-adm", "adm@exemplo.com", &["ana@exemplo.com"], |_, _| {
            json!({})
        })
        .await;

    // 1. Sem credencial + Origin hostil -> 401 antes de 403 (`C10-04.1` / `TC6-13`).
    let r_401 = req_raw(
        amb.porta,
        "GET",
        "/api/v1/agentes/limites",
        None,
        Some(ORIGEM_RUIM),
        &[],
        None,
    )
    .await;
    assert_eq!(
        r_401.status,
        401,
        "401 deve preceder 403: {}",
        r_401.texto()
    );

    // 2. `so_apps` -> 403 `acesso.somente_apps`.
    let r_so = req(
        amb.porta,
        "GET",
        "/api/v1/agentes/limites",
        TOK_SOAPPS,
        None,
    )
    .await;
    assert_eq!(r_so.status, 403, "{}", r_so.texto());
    assert_eq!(r_so.codigo(), "acesso.somente_apps");

    // 3. `tipo_ator == "servico"` SEM escopo `agentes:limites:ler` -> 403.
    let r_svc_sem = req(amb.porta, "GET", "/api/v1/agentes/limites", TOK_SVC, None).await;
    assert_eq!(r_svc_sem.status, 403, "{}", r_svc_sem.texto());
    assert_eq!(r_svc_sem.codigo(), "acesso.escopo_insuficiente");

    // 4. Registra contas pessoais de Ana e Bia + conta do time com regra `propria_senao_time` para Ana.
    amb.inserir_conta_pronta(
        "ct_ana_agy_01",
        "pessoal",
        Some("ana@exemplo.com"),
        "antigravity",
        "Ana AGY 1",
        "dono",
        "no-ana",
        "p-ana-1",
    )
    .await;
    amb.inserir_conta_pronta(
        "ct_bia_agy_01",
        "pessoal",
        Some("bia@exemplo.com"),
        "antigravity",
        "Bia AGY Privada",
        "dono",
        "no-bia",
        "p-bia-1",
    )
    .await;
    amb.inserir_conta_pronta(
        "ct_time_agy_01",
        "time",
        None,
        "antigravity",
        "Time AGY Compart",
        "todos",
        "no-adm",
        "p-time-1",
    )
    .await;

    // Libera uso de conta do time para Ana (`propria_senao_time`).
    let pool = amb.srv.banco.pool_nucleo();
    let h_regra = hash_fixture("teste.regra", &json!({"p": "ana"}));
    sqlx::query(
        "INSERT INTO agentes_contas_regras (pessoa, provedor, regra, definida_por, desafio_n3_hash, atualizado_em) \
         VALUES ('ana@exemplo.com', 'antigravity', 'propria_senao_time', 'adm@exemplo.com', ?1, ?2)",
    )
    .bind(&h_regra)
    .bind(util::agora_unix())
    .execute(pool)
    .await
    .unwrap();

    // Injeta restrição de modelo `credito_aparte` e limite em `gemini` na conta da Ana.
    let volta_futura = util::agora_unix() + 1800;
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-ana-1",
                "tipo": "limitado_5h",
                "grupo_cota": "gemini",
                "uso_pct": 100.0,
                "volta_em": volta_futura,
                "fonte": "erro_turno"
            }
        }),
    )
    .await;
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-ana-1",
                "tipo": "credito_aparte",
                "grupo_cota": "claude_gpt",
                "modelo": "claude-opus-4",
                "fonte": "erro_turno"
            }
        }),
    )
    .await;

    // 5. `membro` Ana vê apenas sua conta + conta do time (NÃO vê conta privada da Bia).
    let r_ana = req(
        amb.porta,
        "GET",
        "/api/v1/agentes/limites?provedor=antigravity",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_ana.status, 200, "{}", r_ana.texto());
    assert!(
        r_ana.cabeca.contains("cache-control: no-store"),
        "falta no-store: {}",
        r_ana.cabeca
    );
    let j_ana = r_ana.json();
    assert_eq!(j_ana["ok"], true);
    let ids_ana: Vec<&str> = j_ana["contas"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["conta_id"].as_str())
        .collect();
    assert!(ids_ana.contains(&"ct_ana_agy_01"), "{j_ana}");
    assert!(ids_ana.contains(&"ct_time_agy_01"), "{j_ana}");
    assert!(
        !ids_ana.contains(&"ct_bia_agy_01"),
        "membro Ana jamais pode ver conta privada da Bia: {j_ana}"
    );

    // Confere `modelos_restritos[]` em `ct_ana_agy_01` e `claude_gpt` ainda `livre`.
    let c_ana = j_ana["contas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["conta_id"] == "ct_ana_agy_01")
        .unwrap();
    let grupos = c_ana["grupos"].as_array().unwrap();
    let g_gem = grupos.iter().find(|g| g["grupo_cota"] == "gemini").unwrap();
    let g_cl = grupos
        .iter()
        .find(|g| g["grupo_cota"] == "claude_gpt")
        .unwrap();
    assert_eq!(g_gem["estado_grupo"], "limitado_5h");
    assert_eq!(g_gem["livre"], false);
    assert_eq!(g_cl["estado_grupo"], "livre");
    assert_eq!(g_cl["livre"], true);
    let restr = c_ana["modelos_restritos"].as_array().unwrap();
    assert_eq!(restr.len(), 1);
    assert_eq!(restr[0]["modelo"], "claude-opus-4");
    assert_eq!(restr[0]["motivo"], "credito_aparte");

    // 6. `membro` pedindo `?escopo=instalacao` -> 403; `admin` -> 200 vendo todas (inclusive Bia).
    let r_ana_inst = req(
        amb.porta,
        "GET",
        "/api/v1/agentes/limites?escopo=instalacao",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_ana_inst.status, 403, "{}", r_ana_inst.texto());

    let r_adm_inst = req(
        amb.porta,
        "GET",
        "/api/v1/agentes/limites?provedor=antigravity&escopo=instalacao&incluir_esperas=1",
        TOK_ADM,
        None,
    )
    .await;
    assert_eq!(r_adm_inst.status, 200, "{}", r_adm_inst.texto());
    let j_inst = r_adm_inst.json();
    let ids_inst: Vec<&str> = j_inst["contas"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["conta_id"].as_str())
        .collect();
    assert!(ids_inst.contains(&"ct_ana_agy_01"));
    assert!(ids_inst.contains(&"ct_bia_agy_01"));
    assert!(ids_inst.contains(&"ct_time_agy_01"));
    assert!(j_inst["esperas"].is_array());
    assert!(j_inst["resumo_por_grupo"].is_array());

    // 7. `tipo_ator == "servico"` COM escopo `agentes:limites:ler` -> 200.
    let r_svc_ok = req(
        amb.porta,
        "GET",
        "/api/v1/agentes/limites?provedor=antigravity",
        TOK_SVC_ANA,
        None,
    )
    .await;
    assert_eq!(r_svc_ok.status, 200, "{}", r_svc_ok.texto());

    // 8. Varredura exaustiva de ZERO segredos, e-mails ou caminhos na resposta consolidada (`TC6-10`).
    let corpo_inst = r_adm_inst.texto();
    for isca in [
        "@exemplo.com",
        "sk-",
        "Bearer",
        "token",
        "cookie",
        "p-ana-1",
        "p-bia-1",
        "p-time-1",
        "chave_cofre",
        "identificacao_mascarada",
        "impressao",
    ] {
        assert!(
            !corpo_inst.contains(isca),
            "vazamento proibido `{isca}` em /api/v1/agentes/limites: {corpo_inst}"
        );
    }
}

// =========================================================================
// TC6-25 + TC12-17 + TC12-18: independência por grupo, restrições de modelo,
// reconciliação estritamente por janela, failover e linha única `time`
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc6_25_e_tc12_17_18_grupos_restricoes_reconciliacao_e_failover() {
    let amb = Ambiente::novo().await;
    let comandos_no = amb
        .registrar_no(
            "no-ana",
            "ana@exemplo.com",
            &["adm@exemplo.com"],
            |nome, dados| match nome {
                "sessao.abrir" => json!({"sessao": "s-c2-failover"}),
                "sessao.trocar_perfil" => json!({"ok": true, "perfil": dados["perfil"]}),
                "sessao.definir" => json!({"ok": true, "modelo": dados["modelo"]}),
                _ => json!({}),
            },
        )
        .await;

    amb.inserir_conta_pronta(
        "ct_ana_c2_a",
        "pessoal",
        Some("ana@exemplo.com"),
        "antigravity",
        "AGY A",
        "dono",
        "no-ana",
        "p-c2-a",
    )
    .await;
    amb.inserir_conta_pronta(
        "ct_ana_c2_b",
        "pessoal",
        Some("ana@exemplo.com"),
        "antigravity",
        "AGY B",
        "dono",
        "no-ana",
        "p-c2-b",
    )
    .await;
    amb.inserir_conta_pronta(
        "ct_ana_c2_c",
        "pessoal",
        Some("ana@exemplo.com"),
        "antigravity",
        "AGY C",
        "dono",
        "no-ana",
        "p-c2-c",
    )
    .await;
    let _log_adm = amb
        .registrar_no("no-adm", "adm@exemplo.com", &[], |_, _| json!({}))
        .await;
    amb.inserir_conta_pronta(
        "ct_time_c2",
        "time",
        None,
        "antigravity",
        "AGY Time",
        "todos",
        "no-adm",
        "p-c2-time",
    )
    .await;

    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();

    // Configura uso inicial: B tem 65% em `gemini`, C tem 10% em `gemini` (C tem maior folga!).
    sqlx::query(
        "UPDATE agentes_cotas_estado SET uso_5h_pct = 65.0 WHERE conta_id = 'ct_ana_c2_b' AND grupo_cota = 'gemini'",
    )
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE agentes_cotas_estado SET uso_5h_pct = 10.0 WHERE conta_id = 'ct_ana_c2_c' AND grupo_cota = 'gemini'",
    )
    .execute(pool)
    .await
    .unwrap();

    // Ativa fila automática da Ana com estratégia explícita `menor_uso` (testa seleção por maior folga entre B=65% e C=10%).
    sqlx::query(
        "INSERT INTO agentes_fila_config \
         (pessoa, troca_automatica, retornar_a_primaria, esperar_no_limite, estrategia, aviso_troca_versao, aviso_troca_aceito_em, etag, atualizado_em) \
         VALUES ('ana@exemplo.com', 1, 0, 1, 'menor_uso', 'troca-1', ?1, 'etag-fila-c2', ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_fila_itens (pessoa, conta_id, posicao, entra) VALUES \
         ('ana@exemplo.com', 'ct_ana_c2_a', 1, 0), \
         ('ana@exemplo.com', 'ct_ana_c2_b', 2, 1), \
         ('ana@exemplo.com', 'ct_ana_c2_c', 3, 1)",
    )
    .execute(pool)
    .await
    .unwrap();

    // Abre sessão na conta A com lista de reserva de modelos (para testar TC12-18 + C6-20.3(2)).
    let r_ab = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&json!({
            "no": "no-ana",
            "agente": "antigravity",
            "conta_id": "ct_ana_c2_a",
            "pasta": amb.pasta_trabalho,
            "modo": { "classe": "automatico" },
            "modelo": "gemini-2.5-pro",
            "reserva": [
                { "agente": "antigravity", "modelo": "claude-sonnet-4", "esforco": "medio" }
            ]
        })),
    )
    .await;
    assert_eq!(r_ab.status, 200, "abrir sessão: {}", r_ab.texto());

    // 1. Conta A atinge `limitado_semanal` em `gemini` ->
    //    (a) `claude_gpt` na conta A permanece `livre`;
    //    (b) failover escolhe conta C (10% < 65% de B, maior folga!) via `sessao.trocar_perfil`;
    //    (c) `agentes_contas_conversas` atualiza para `ct_ana_c2_c` com `escolha = 'contingencia'`.
    let volta_sem = agora + 7200;
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "sessao": "s-c2-failover",
            "dados": {
                "perfil": "p-c2-a",
                "tipo": "limitado_semanal",
                "grupo_cota": "gemini",
                "uso_pct": 100.0,
                "volta_em": volta_sem,
                "fonte": "erro_turno"
            }
        }),
    )
    .await;

    // Aguarda a tarefa assíncrona de failover disparar `sessao.trocar_perfil` e concluir o commit
    // da nova conta em `agentes_contas_conversas`.
    let mut cid_conv: Option<String> = None;
    let mut esc_conv = String::new();
    for _ in 0..100 {
        let row: (Option<String>, String) = sqlx::query_as(
            "SELECT conta_id, escolha FROM agentes_contas_conversas WHERE sessao_id = 's-c2-failover'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        cid_conv = row.0;
        esc_conv = row.1;
        if cid_conv.as_deref() == Some("ct_ana_c2_c") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let trocou = comandos_no
        .lock()
        .unwrap()
        .iter()
        .any(|c| c["nome"] == "sessao.trocar_perfil" && c["dados"]["perfil"] == "p-c2-c");
    assert!(
        trocou,
        "failover deveria trocar para C (maior folga 10% vs 65%): {:?}",
        *comandos_no.lock().unwrap()
    );
    assert_eq!(cid_conv.as_deref(), Some("ct_ana_c2_c"));
    assert_eq!(esc_conv, "contingencia");

    // Confere independência de grupos na conta A: `gemini` = limitado_semanal, `claude_gpt` = livre.
    let est_gem_a: String = sqlx::query_scalar(
        "SELECT estado_grupo FROM agentes_cotas_estado WHERE conta_id = 'ct_ana_c2_a' AND grupo_cota = 'gemini'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let est_cl_a: String = sqlx::query_scalar(
        "SELECT estado_grupo FROM agentes_cotas_estado WHERE conta_id = 'ct_ana_c2_a' AND grupo_cota = 'claude_gpt'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(est_gem_a, "limitado_semanal");
    assert_eq!(est_cl_a, "livre");

    // 2. TC12-17: reconciliação estritamente por janela (`fonte = "leitura_uso"`).
    //    `5h = 15%` NÃO PODE limpar `limitado_semanal` em `ct_ana_c2_a / gemini`!
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-c2-a",
                "tipo": "uso",
                "grupo_cota": "gemini",
                "janela": "5h",
                "uso_pct": 15.0,
                "fonte": "leitura_uso"
            }
        }),
    )
    .await;
    let est_apos_5h: String = sqlx::query_scalar(
        "SELECT estado_grupo FROM agentes_cotas_estado WHERE conta_id = 'ct_ana_c2_a' AND grupo_cota = 'gemini'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        est_apos_5h, "limitado_semanal",
        "leitura 5h < 100% NUNCA pode limpar limitado_semanal (TC12-17)"
    );

    //    Agora `semanal = 45%` (medição posterior a `marca_erro_em`) libera o grupo para `livre`!
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-c2-a",
                "tipo": "uso",
                "grupo_cota": "gemini",
                "janela": "semanal",
                "uso_pct": 45.0,
                "medido_em": agora + 5,
                "fonte": "leitura_uso"
            }
        }),
    )
    .await;
    let est_apos_sem: String = sqlx::query_scalar(
        "SELECT estado_grupo FROM agentes_cotas_estado WHERE conta_id = 'ct_ana_c2_a' AND grupo_cota = 'gemini'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(est_apos_sem, "livre");

    // 3. TC12-17: `tipo = "limitado"` (janela desconhecida) -> `limitado_5h` + `limitado_janela_desconhecida`;
    //    exige AMBAS as janelas `< 100%` após `marca_erro_em` para liberar.
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-c2-b",
                "tipo": "limitado",
                "grupo_cota": "gemini",
                "volta_em": agora + 1200,
                "fonte": "erro_turno"
            }
        }),
    )
    .await;
    let (eg_desc, cod_desc): (String, String) = sqlx::query_as(
        "SELECT estado_grupo, ultimo_erro_codigo FROM agentes_cotas_estado WHERE conta_id = 'ct_ana_c2_b' AND grupo_cota = 'gemini'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(eg_desc, "limitado_5h");
    assert_eq!(cod_desc, "limitado_janela_desconhecida");

    // Só `5h = 20%` não limpa!
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-c2-b",
                "tipo": "uso",
                "grupo_cota": "gemini",
                "janela": "5h",
                "uso_pct": 20.0,
                "medido_em": agora + 5,
                "fonte": "leitura_uso"
            }
        }),
    )
    .await;
    let eg_desc_meio: String = sqlx::query_scalar(
        "SELECT estado_grupo FROM agentes_cotas_estado WHERE conta_id = 'ct_ana_c2_b' AND grupo_cota = 'gemini'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        eg_desc_meio, "limitado_5h",
        "limitado_janela_desconhecida não pode limpar só com leitura 5h"
    );

    // Com `semanal = 30%` também confirmada após `marca_erro_em`, limpa para `livre`!
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-c2-b",
                "tipo": "uso",
                "grupo_cota": "gemini",
                "janela": "semanal",
                "uso_pct": 30.0,
                "medido_em": agora + 5,
                "fonte": "leitura_uso"
            }
        }),
    )
    .await;
    let eg_desc_fim: String = sqlx::query_scalar(
        "SELECT estado_grupo FROM agentes_cotas_estado WHERE conta_id = 'ct_ana_c2_b' AND grupo_cota = 'gemini'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(eg_desc_fim, "livre");

    // 4. TC12-18 + C6-20.3(2): `credito_aparte` grava só em `agentes_modelos_restricoes`,
    //    mantém `claude_gpt` `livre` e aciona reserva para outro modelo na MESMA conta A
    //    (mesmo com A fora da fila `entra = 0`!).
    sqlx::query(
        "UPDATE agentes_fila_config SET troca_automatica = 0 WHERE pessoa = 'ana@exemplo.com'",
    )
    .execute(pool)
    .await
    .unwrap();
    let s_res = json!({
        "sessao": "s-c2-reserva-mesma",
        "no": "no-ana",
        "dono_sessao": "ana@exemplo.com",
        "estado": "parada_no_limite",
        "agente": "antigravity",
        "perfil": "p-c2-a",
        "modelo": "claude-opus-4",
        "reserva": [{ "agente": "antigravity", "modelo": "claude-sonnet-4", "esforco": "alto" }]
    });
    amb.srv
        .banco
        .gravar(SESSOES, "s-c2-reserva-mesma", &s_res)
        .unwrap();
    servico::agentes_contas::registrar_conta_da_conversa(
        &amb.srv,
        "s-c2-reserva-mesma",
        "ana@exemplo.com",
        "no-ana",
        "antigravity",
        "ct_ana_c2_a",
        "explicita",
    )
    .await
    .unwrap();

    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "sessao": "s-c2-reserva-mesma",
            "dados": {
                "perfil": "p-c2-a",
                "tipo": "credito_aparte",
                "grupo_cota": "claude_gpt",
                "modelo": "claude-opus-4",
                "fonte": "erro_turno"
            }
        }),
    )
    .await;

    let mut definiu_sonnet = false;
    for _ in 0..100 {
        if comandos_no.lock().unwrap().iter().any(|c| {
            c["nome"] == "sessao.definir"
                && c["dados"]["sessao"] == "s-c2-reserva-mesma"
                && c["dados"]["modelo"] == "claude-sonnet-4"
        }) {
            definiu_sonnet = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        definiu_sonnet,
        "reserva deveria trocar para claude-sonnet-4 na mesma conta A (mesmo entra=0): {:?}",
        *comandos_no.lock().unwrap()
    );

    // `agentes_cotas_estado.estado_grupo` de `claude_gpt` segue `livre`, enquanto `credito_aparte` está em `agentes_modelos_restricoes`.
    let est_cl_pos: String = sqlx::query_scalar(
        "SELECT estado_grupo FROM agentes_cotas_estado WHERE conta_id = 'ct_ana_c2_a' AND grupo_cota = 'claude_gpt'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(est_cl_pos, "livre");
    let qtd_rest_opus: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_modelos_restricoes WHERE conta_id = 'ct_ana_c2_a' AND modelo = 'claude-opus-4' AND motivo = 'credito_aparte'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(qtd_rest_opus, 1);

    // `turno.fim { motivo: "fim", modelo: "claude-opus-4" }` expira a restrição.
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "turno.fim",
            "sessao": "s-c2-reserva-mesma",
            "dados": { "motivo": "fim", "modelo": "claude-opus-4", "uso": { "modelo": "claude-opus-4" } }
        }),
    )
    .await;
    let qtd_rest_apos: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_modelos_restricoes WHERE conta_id = 'ct_ana_c2_a' AND modelo = 'claude-opus-4'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(qtd_rest_apos, 0);

    // 5. Conta `time` mantém linha única (`dono_pessoa IS NULL`) preservada ao apagar membro `bia@exemplo.com` (`A7`).
    let qtd_time_antes: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_cotas_estado WHERE conta_id = 'ct_time_c2' AND escopo_conta = 'time' AND dono_pessoa IS NULL",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(qtd_time_antes >= 1);
    sqlx::query("DELETE FROM auth_contas WHERE pessoa = 'bia@exemplo.com'")
        .execute(pool)
        .await
        .unwrap();
    let qtd_time_depois: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_cotas_estado WHERE conta_id = 'ct_time_c2' AND escopo_conta = 'time' AND dono_pessoa IS NULL",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(qtd_time_antes, qtd_time_depois);

    // 6. Evento `limite` de perfil não registrado não cria linha órfã e grava auditoria `perfil_desconhecido`.
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "perfil-intruso",
                "conta_id": "ct_forjada",
                "tipo": "limitado_5h",
                "grupo_cota": "gemini",
                "volta_em": agora + 900
            }
        }),
    )
    .await;
    let qtd_forj: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_cotas_estado WHERE conta_id = 'ct_forjada'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(qtd_forj, 0);
}

// =========================================================================
// TC6-12 + TC6-26 + TC12-20: esperas duráveis (`agenda_esperas_limite`),
// reinício (`retomando`), antecipação coerente, teto 5, cancelamento manual e rotinas
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc6_12_e_26_esperas_limite_reinicio_antecipacao_cancelamento_e_rotinas() {
    let amb = Ambiente::novo().await;
    let falhar_envio = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let falhar_c = falhar_envio.clone();
    let comandos_no = amb
        .registrar_no(
            "no-ana",
            "ana@exemplo.com",
            &["adm@exemplo.com"],
            move |nome, dados| match nome {
                "sessao.abrir" => {
                    if dados["agente"] == "codex" {
                        json!({"sessao": "s-c2-codex"})
                    } else {
                        json!({"sessao": "s-c2-esp"})
                    }
                }
                "fila.soltar" => json!({"ok": true}),
                "sessao.enviar" => {
                    if falhar_c.load(std::sync::atomic::Ordering::SeqCst) {
                        json!({"ok": false, "erro": {"codigo": "sessao.limite", "mensagem": "ainda limitado", "pode_repetir": true}})
                    } else {
                        json!({"ok": true, "situacao": "enviado"})
                    }
                }
                _ => json!({}),
            },
        )
        .await;

    amb.inserir_conta_pronta(
        "ct_ana_esp_1",
        "pessoal",
        Some("ana@exemplo.com"),
        "antigravity",
        "AGY Espera",
        "dono",
        "no-ana",
        "p-esp-1",
    )
    .await;
    amb.inserir_conta_pronta(
        "ct_ana_codex_rot",
        "pessoal",
        Some("ana@exemplo.com"),
        "codex",
        "Codex Rotina Recusada",
        "dono",
        "no-ana",
        "p-codex-rot",
    )
    .await;

    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();

    // Liga `esperar_no_limite = 1` (sem troca automática).
    sqlx::query(
        "INSERT INTO agentes_fila_config \
         (pessoa, troca_automatica, retornar_a_primaria, esperar_no_limite, etag, atualizado_em) \
         VALUES ('ana@exemplo.com', 0, 0, 1, 'etag-esp-1', ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    // 1. TC12-20: provedor com `rotinas_suportadas = false` (`codex`) ->
    //    (a) `sessao.abrir` com `primeiro_pedido.origem = "rotina"` -> 422 `agente.recurso_nao_suportado` (`detalhes.recurso = "rotinas"`).
    let r_rot1 = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        TOK_SVC_ANA,
        Some(&json!({
            "no": "no-ana",
            "agente": "codex",
            "pasta": amb.pasta_trabalho,
            "modo": { "classe": "automatico" },
            "primeiro_pedido": { "texto": "rodar rotina", "origem": "rotina" }
        })),
    )
    .await;
    assert_eq!(r_rot1.status, 422, "{}", r_rot1.texto());
    assert_eq!(r_rot1.codigo(), "agente.recurso_nao_suportado");
    assert_eq!(r_rot1.json()["erro"]["detalhes"]["recurso"], "rotinas");

    //    (b) `sessao.abrir` sem `primeiro_pedido` no `codex` passa e depois `sessao.enviar { origem: "rotina" }` -> 422 `agente.recurso_nao_suportado`.
    let r_ab_cx = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&json!({
            "no": "no-ana",
            "agente": "codex",
            "conta_id": "ct_ana_codex_rot",
            "pasta": amb.pasta_trabalho,
            "modo": { "classe": "automatico" }
        })),
    )
    .await;
    assert_eq!(r_ab_cx.status, 200, "{}", r_ab_cx.texto());

    let r_rot2 = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-c2-codex/mensagens",
        TOK_SVC_ANA,
        Some(&json!({ "texto": "rotina tardia", "origem": "rotina" })),
    )
    .await;
    assert_eq!(r_rot2.status, 422, "{}", r_rot2.texto());
    assert_eq!(r_rot2.codigo(), "agente.recurso_nao_suportado");
    assert_eq!(r_rot2.json()["erro"]["detalhes"]["recurso"], "rotinas");

    //    (c) `antigravity` agora tem `rotinas_suportadas = true` (liberado 28/12/2026) -> aceita rotina.
    let r_ab = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&json!({
            "no": "no-ana",
            "agente": "antigravity",
            "conta_id": "ct_ana_esp_1",
            "pasta": amb.pasta_trabalho,
            "modo": { "classe": "automatico" },
            "modelo": "gemini-2.5-pro"
        })),
    )
    .await;
    assert_eq!(r_ab.status, 200, "{}", r_ab.texto());

    let r_rot_agy = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-c2-esp/mensagens",
        TOK_SVC_ANA,
        Some(&json!({ "texto": "rotina no antigravity", "origem": "rotina" })),
    )
    .await;
    assert_eq!(r_rot_agy.status, 200, "{}", r_rot_agy.texto());

    // 2. TC6-12 + TC6-26: evento `limitado_modelo` cria espera com `motivo_limite = 'limitado_modelo'`,
    //    `modelo = 'gemini-2.5-pro'` e `retomar_em = volta_em + 120`.
    let volta_m = agora + 900;
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "sessao": "s-c2-esp",
            "dados": {
                "perfil": "p-esp-1",
                "tipo": "limitado_modelo",
                "grupo_cota": "gemini",
                "modelo": "gemini-2.5-pro",
                "volta_em": volta_m,
                "fonte": "erro_turno"
            }
        }),
    )
    .await;

    let mut esp_opt: Option<(String, String, Option<String>, i64, i64, String)> = None;
    for _ in 0..100 {
        esp_opt = sqlx::query_as(
            "SELECT id, motivo_limite, modelo, volta_em, retomar_em, estado \
               FROM agenda_esperas_limite WHERE sessao_id = 's-c2-esp' AND estado = 'aguardando'",
        )
        .fetch_optional(pool)
        .await
        .unwrap();
        if esp_opt.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let (esp_id, mot, mod_db, ve_db, ret_db, est_db) =
        esp_opt.expect("espera deveria ter sido criada");
    assert_eq!(mot, "limitado_modelo");
    assert_eq!(mod_db.as_deref(), Some("gemini-2.5-pro"));
    assert_eq!(ve_db, volta_m);
    assert_eq!(ret_db, volta_m + 120);
    assert_eq!(est_db, "aguardando");

    // Tentativa de inserir 2ª espera ativa na mesma `sessao_id` ou `limitado_modelo` sem `modelo` -> recusadas pelo SQLite.
    let err_dup = sqlx::query(
        "INSERT INTO agenda_esperas_limite \
         (id, pessoa, sessao_id, provedor, conta_id, grupo_cota, motivo_limite, modelo, volta_em, retomar_em, criado_em, atualizado_em) \
         VALUES ('esp_dup_0001', 'ana@exemplo.com', 's-c2-esp', 'antigravity', 'ct_ana_esp_1', 'gemini', 'limitado_5h', NULL, ?1, ?2, ?1, ?1)",
    )
    .bind(agora)
    .bind(agora + 120)
    .execute(pool)
    .await;
    assert!(
        err_dup.is_err(),
        "unicidade de espera ativa por sessão deve bloquear duplicata"
    );

    let err_mod_null = sqlx::query(
        "INSERT INTO agenda_esperas_limite \
         (id, pessoa, sessao_id, provedor, conta_id, grupo_cota, motivo_limite, modelo, volta_em, retomar_em, criado_em, atualizado_em) \
         VALUES ('esp_mod_null_1', 'ana@exemplo.com', 's-outra', 'antigravity', 'ct_ana_esp_1', 'gemini', 'limitado_modelo', NULL, ?1, ?2, ?1, ?1)",
    )
    .bind(agora)
    .bind(agora + 120)
    .execute(pool)
    .await;
    assert!(
        err_mod_null.is_err(),
        "limitado_modelo exige modelo NOT NULL"
    );

    // 3. Mensagem manual da pessoa cancela atomicamente a espera (`cancelada_manual`, `C6-21.4` / `TC6-26`).
    let r_msg = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-c2-esp/mensagens",
        TOK_ANA,
        Some(&json!({ "texto": "retomei manualmente" })),
    )
    .await;
    assert_eq!(r_msg.status, 200, "{}", r_msg.texto());
    let (est_canc, canc_em): (String, Option<i64>) =
        sqlx::query_as("SELECT estado, cancelado_em FROM agenda_esperas_limite WHERE id = ?1")
            .bind(&esp_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(est_canc, "cancelada_manual");
    assert!(canc_em.is_some());

    // 4. TC6-26: antecipação coerente por `leitura_uso` + recuperação após reinício (`retomando`).
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "sessao": "s-c2-esp",
            "dados": {
                "perfil": "p-esp-1",
                "tipo": "limitado_5h",
                "grupo_cota": "gemini",
                "uso_pct": 100.0,
                "volta_em": agora + 3600,
                "fonte": "erro_turno"
            }
        }),
    )
    .await;
    let mut esp2_id = None;
    for _ in 0..100 {
        esp2_id = sqlx::query_scalar::<_, String>(
            "SELECT id FROM agenda_esperas_limite WHERE sessao_id = 's-c2-esp' AND estado = 'aguardando'",
        )
        .fetch_optional(pool)
        .await
        .unwrap();
        if esp2_id.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let esp2_id = esp2_id.expect("2a espera deveria ter sido criada");

    // `leitura_uso` posterior a `marca_erro_em` devolve `5h = 10%` -> antecipa `volta_em` e `retomar_em`.
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-esp-1",
                "tipo": "uso",
                "grupo_cota": "gemini",
                "janela": "5h",
                "uso_pct": 10.0,
                "medido_em": agora + 5,
                "fonte": "leitura_uso"
            }
        }),
    )
    .await;
    let (v_ant, r_ant): (i64, i64) =
        sqlx::query_as("SELECT volta_em, retomar_em FROM agenda_esperas_limite WHERE id = ?1")
            .bind(&esp2_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert!(
        r_ant >= v_ant + 120,
        "CHECK preservado: v={v_ant}, r={r_ant}"
    );
    assert!(
        r_ant <= util::agora_unix() + 2,
        "deveria ter antecipado para agora: r={r_ant}"
    );

    // Simula queda com espera presa em `retomando` (`fencing_token = 1, tentativas = 1`) ->
    // `recuperar_esperas_limite_na_partida` devolve para `aguardando` preservando `tentativas` e `fencing_token`,
    // e `processar_esperas_limite_vencidas` retoma 1× e marca `concluida`!
    sqlx::query(
        "UPDATE agenda_esperas_limite \
            SET estado = 'retomando', fencing_token = 1, tentativas = 1, ultimo_disparo_em = ?1 \
          WHERE id = ?2",
    )
    .bind(agora - 200)
    .bind(&esp2_id)
    .execute(pool)
    .await
    .unwrap();

    let rec = recuperar_esperas_limite_na_partida(&amb.srv).await;
    assert_eq!(rec, 1);
    let (est_pos_rec, tent_rec, fenc_rec): (String, i64, i64) = sqlx::query_as(
        "SELECT estado, tentativas, fencing_token FROM agenda_esperas_limite WHERE id = ?1",
    )
    .bind(&esp2_id)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        (est_pos_rec.as_str(), tent_rec, fenc_rec),
        ("aguardando", 1, 1)
    );

    let proc_n = processar_esperas_limite_vencidas(&amb.srv).await;
    assert_eq!(proc_n, 1);
    let (est_conc, tent_conc, fenc_conc): (String, i64, i64) = sqlx::query_as(
        "SELECT estado, tentativas, fencing_token FROM agenda_esperas_limite WHERE id = ?1",
    )
    .bind(&esp2_id)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        (est_conc.as_str(), tent_conc, fenc_conc),
        ("concluida", 2, 2)
    );
    assert!(
        comandos_no.lock().unwrap().iter().any(|c| {
            c["nome"] == "sessao.enviar"
                && c["dados"]["sessao"] == "s-c2-esp"
                && c["dados"]["origem"] == "aplicativo"
        }),
        "retomada automática nunca usa origem='pessoa': {:?}",
        *comandos_no.lock().unwrap()
    );

    // 5. TC6-12: teto rígido de 5 tentativas com backoff crescente -> `esgotada` + aviso + bloqueio a 6ª tentativa/DELETE.
    falhar_envio.store(true, std::sync::atomic::Ordering::SeqCst);
    let esp3_id = criar_espera_limite(
        &amb.srv,
        "ana@exemplo.com",
        Some("s-c2-esp"),
        None,
        "antigravity",
        "ct_ana_esp_1",
        "gemini",
        "limitado_5h",
        None,
        agora - 200,
        agora - 200,
    )
    .await
    .unwrap()
    .expect("esp3");

    let backoffs_esperados = [120i64, 300, 900, 1800];
    for i in 1..=5usize {
        if i > 1 {
            // Avança relógio simulando vencimento + piso >= 120 s desde ultimo_disparo_em.
            sqlx::query(
                "UPDATE agenda_esperas_limite \
                    SET volta_em = ?1, retomar_em = ?2, ultimo_disparo_em = ?1 \
                  WHERE id = ?3",
            )
            .bind(util::agora_unix() - 300)
            .bind(util::agora_unix() - 10)
            .bind(&esp3_id)
            .execute(pool)
            .await
            .unwrap();
        }
        let n = processar_esperas_limite_vencidas(&amb.srv).await;
        assert_eq!(n, 1, "tentativa {i} deveria ter rodado");
        let (est_i, tent_i, v_i, r_i): (String, i64, i64, i64) = sqlx::query_as(
            "SELECT estado, tentativas, volta_em, retomar_em FROM agenda_esperas_limite WHERE id = ?1",
        )
        .bind(&esp3_id)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(tent_i, i as i64);
        if i < 5 {
            assert_eq!(est_i, "aguardando");
            assert_eq!(
                r_i - v_i,
                backoffs_esperados[i - 1],
                "backoff da tentativa {i}"
            );
        } else {
            assert_eq!(est_i, "esgotada");
        }
    }

    // Aviso emitido ao dono em `avisos_central`.
    let avisos_esp: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM avisos_central WHERE destinatario = 'ana@exemplo.com' AND origem_id = ?1",
    )
    .bind(&esp3_id)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(avisos_esp, 1);

    // DELETE físico em espera esgotada bloqueado por trigger `trg_esperas_limite_bloqueia_del`.
    let del_fis = sqlx::query("DELETE FROM agenda_esperas_limite WHERE id = ?1")
        .bind(&esp3_id)
        .execute(pool)
        .await;
    assert!(
        del_fis.is_err(),
        "DELETE físico em espera terminal deve ser bloqueado"
    );

    // 6. Rotas HTTP `GET /api/v1/agenda/esperas/limite` e `DELETE /api/v1/agenda/esperas/limite/{id}` (`C6-24`).
    let r_list = req(
        amb.porta,
        "GET",
        "/api/v1/agenda/esperas/limite",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_list.status, 200, "{}", r_list.texto());
    assert!(r_list.json()["esperas"].as_array().unwrap().len() >= 3);

    // Cancelar espera já `esgotada` -> 409 `espera.ja_encerrada`.
    let r_del_esg = req(
        amb.porta,
        "DELETE",
        &format!("/api/v1/agenda/esperas/limite/{esp3_id}"),
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_del_esg.status, 409, "{}", r_del_esg.texto());
    assert_eq!(r_del_esg.codigo(), "espera.ja_encerrada");

    // Cria 4ª espera ativa e testa: (a) aparelho `leitura` -> 403; (b) Bia -> 404; (c) Ana -> 200 `cancelada_manual`.
    let esp4_id = criar_espera_limite(
        &amb.srv,
        "ana@exemplo.com",
        Some("s-c2-esp"),
        None,
        "antigravity",
        "ct_ana_esp_1",
        "gemini",
        "limitado_5h",
        None,
        agora + 600,
        agora,
    )
    .await
    .unwrap()
    .expect("esp4");

    let tok_leitura = amb
        .emitir_token_aparelho("ana@exemplo.com", "leitura")
        .await;
    let r_del_leit = req(
        amb.porta,
        "DELETE",
        &format!("/api/v1/agenda/esperas/limite/{esp4_id}"),
        &tok_leitura,
        None,
    )
    .await;
    assert_eq!(
        r_del_leit.status,
        403,
        "aparelho leitura não cancela: {}",
        r_del_leit.texto()
    );

    let r_del_bia = req(
        amb.porta,
        "DELETE",
        &format!("/api/v1/agenda/esperas/limite/{esp4_id}"),
        TOK_BIA,
        None,
    )
    .await;
    assert_eq!(
        r_del_bia.status,
        404,
        "sem oráculo para outro usuário: {}",
        r_del_bia.texto()
    );

    let r_del_ok = req(
        amb.porta,
        "DELETE",
        &format!("/api/v1/agenda/esperas/limite/{esp4_id}"),
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_del_ok.status, 200, "{}", r_del_ok.texto());
    assert_eq!(r_del_ok.json()["estado"], "cancelada_manual");
}

// =========================================================================
// Follow-ups cirúrgicos da revisão 2208 (`N2c-0`): M1, M2 e B1
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn followups_2208_m1_m2_b1() {
    // --- M1: `importar-redb` conclui renames `.guardar-7d` mesmo quando `servico_migracao_redb` já existe ---
    {
        let dir = tempfile::tempdir().unwrap();
        let dados = dir.path().join("srv");
        let bancos_dir = dados.join("bancos");
        let n2_bancos = dados.join("nucleo-n2").join("bancos");
        let raiz_areas = dir.path().join("areas");
        std::fs::create_dir_all(&bancos_dir).unwrap();
        std::fs::create_dir_all(&n2_bancos).unwrap();
        std::fs::create_dir_all(raiz_areas.join("trabalho")).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dados, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::set_permissions(&bancos_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let raiz_areas = std::fs::canonicalize(&raiz_areas).unwrap();

        // Cria bancos SQLite unificados já com a marca `servico_migracao_redb` (simulando crash antes do passo 4).
        let conj = nucleo_fundacao::esquema::abrir_conjunto_bancos_com_raiz(
            &bancos_dir,
            Some(&raiz_areas),
        )
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO servico_migracao_redb \
             (id, origem_dir, concluida_em, detalhe_json) VALUES (1, ?1, 1700000000, '{}')",
        )
        .bind(bancos_dir.display().to_string())
        .execute(&conj.nucleo.pool)
        .await
        .unwrap();
        conj.fechar().await;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bancos_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        // Deixa arquivos legados remanescentes como se o processo tivesse caído entre o passo 3 e o passo 4.
        std::fs::write(bancos_dir.join("estado.redb"), b"legado-estado").unwrap();
        std::fs::write(bancos_dir.join("eventos.redb"), b"legado-eventos").unwrap();
        std::fs::write(n2_bancos.join("nucleo.db"), b"legado-n2").unwrap();

        let cfg = Config {
            pasta_dados: dados.clone(),
            endereco_nos: "127.0.0.1:0".parse().unwrap(),
            nome_publico: "localhost".to_owned(),
            endereco_publico: None,
            certificado: dados.join("c.crt"),
            chave_tls: dados.join("c.key"),
            endereco_api: "127.0.0.1:0".parse().unwrap(),
            validade_conexao_s: 600,
            validade_codigo_s: 600,
            prazo_comando_s: 15,
            prazo_abrir_s: 30,
            token: Vec::new(),
            origens_permitidas: Vec::new(),
            limites: Limites::default(),
            proxy_confiavel: None,
            tls_consumo: None,
            servidor_ferramentas: Vec::new(),
            introspeccao_resumo: None,
            validade_credencial_s: 600,
            retencao: Retencao::default(),
            pasta_ativos: None,
            raiz_areas: Some(raiz_areas.clone()),
            raizes_proibidas_extras: Vec::new(),
            area_padrao: Some("trabalho".to_owned()),
            area: Vec::new(),
            navegador: Default::default(),
            terminal: Default::default(),
            apps: Default::default(),
            origens_apps_permitidas: Vec::new(),
            instalacao: Default::default(),
            gasto: Default::default(),
            distribuicao: Default::default(),
            permitir_token_pessoa_teste: false,
            cadernos: Default::default(),
        };

        let rel = servico::importar_redb::executar_importar_redb(&cfg)
            .await
            .expect("retry pós-crash deve concluir renames .guardar-7d");
        assert_eq!(rel["ok"], true, "{rel}");
        assert_eq!(rel["ja_migrado"], true, "{rel}");
        assert_eq!(
            rel["arquivos_guardados_7d"].as_array().unwrap().len(),
            3,
            "os 3 legados deveriam ter sido renomeados: {rel}"
        );
        assert!(!bancos_dir.join("estado.redb").exists());
        assert!(!bancos_dir.join("eventos.redb").exists());
        assert!(!n2_bancos.exists());

        // Agora o serviço sobe limpo pela guarda de boot (`Banco::abrir_com_raiz`)!
        let _banco = servico::banco::Banco::abrir_com_raiz(&bancos_dir, Some(&raiz_areas))
            .expect("boot pós-recovery M1 deve passar");
    }

    // --- M2: `Last-Event-ID` numérico legado devolve `retry: 10000` + `tentar_em_ms: 10000` ---
    let amb = Ambiente::novo().await;
    {
        let r_sse = req_raw(
            amb.porta,
            "GET",
            "/api/v1/fluxo",
            Some(TOK_ANA),
            Some(ORIGEM_OK),
            &[("Last-Event-ID", "42")],
            None,
        )
        .await;
        assert_eq!(r_sse.status, 200, "{}", r_sse.texto());
        let corpo_sse = r_sse.texto();
        assert!(
            corpo_sse.contains("retry: 10000"),
            "M2: SSE legado deve trazer backoff explícito retry: 10000: {corpo_sse}"
        );
        assert!(corpo_sse.contains("event: reconectar"), "{corpo_sse}");
        assert!(corpo_sse.contains("\"tentar_em_ms\":10000"), "{corpo_sse}");
    }

    // --- B1: conversa recém-aberta vazia captura `seq_atual` no mesmo snapshot WAL e entrega evento imediato ---
    {
        let _log = amb
            .registrar_no("no-b1", "ana@exemplo.com", &[], |nome, _| match nome {
                "sessao.abrir" => json!({"sessao": "s-b1-vazia"}),
                _ => json!({}),
            })
            .await;

        let r_ab = req(
            amb.porta,
            "POST",
            "/api/v1/sessoes",
            TOK_ANA,
            Some(&json!({
                "no": "no-b1",
                "agente": "falso",
                "pasta": amb.pasta_trabalho,
                "modo": { "classe": "pergunta_sempre" }
            })),
        )
        .await;
        assert_eq!(r_ab.status, 200, "{}", r_ab.texto());

        // Consulta `/eventos` enquanto a conversa está vazia: obtém `seq_atual` do snapshot atômico.
        let r_evs = req(
            amb.porta,
            "GET",
            "/api/v1/sessoes/s-b1-vazia/eventos",
            TOK_ANA,
            None,
        )
        .await;
        assert_eq!(r_evs.status, 200, "{}", r_evs.texto());
        let j_evs = r_evs.json();
        assert_eq!(j_evs["eventos"].as_array().unwrap().len(), 0);
        let seq_inicial = j_evs["seq_atual"].as_str().unwrap().to_owned();
        assert!(seq_inicial.starts_with("g1:"));

        // Evento `sessao.aberta` chega logo após o snapshot da conversa vazia.
        let ev_aberta = json!({
            "no": "no-b1",
            "epoca": "ep-b1",
            "seq": 1,
            "nome": "sessao.aberta",
            "sessao": "s-b1-vazia",
            "hora": util::agora(),
            "dados": { "agente": "falso", "pasta": amb.pasta_trabalho }
        });
        let grav = amb
            .srv
            .banco
            .gravar_lote_e_estado("no-b1", &[ev_aberta], |_tx, _g| Ok(()))
            .unwrap();
        assert_eq!(grav.len(), 1);

        // Cliente abre SSE a partir de `seq_inicial` e recebe `sessao.aberta` imediatamente!
        let mut c = TcpStream::connect(("127.0.0.1", amb.porta)).await.unwrap();
        let req_sse = format!(
            "GET /api/v1/sessoes/s-b1-vazia/fluxo?desde_seq={seq_inicial} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {TOK_ANA}\r\nOrigin: {ORIGEM_OK}\r\n\r\n",
            amb.porta
        );
        c.write_all(req_sse.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let mut acumulado = String::new();
        let fim = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < fim {
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(500), c.read(&mut buf)).await
            {
                if n == 0 {
                    break;
                }
                acumulado.push_str(&String::from_utf8_lossy(&buf[..n]));
                if acumulado.contains("event: sessao.aberta") {
                    break;
                }
            }
        }
        assert!(
            acumulado.contains("event: sessao.aberta"),
            "B1: evento inicial em conversa vazia deveria sair de imediato no SSE: {acumulado}"
        );
    }
}

// =========================================================================
// R2 — C1 + A10(3): teste E2E REAL atravessando `laco()` via WebSocket TLS 1.3
// (evento `limite` -> `confirmacao` + `sessao.trocar_perfil` na mesma conexão,
// zero deadlock + abertura tardia `202` persistindo `agentes_contas_conversas`)
// =========================================================================

fn gerar_tls_teste(
    dir: &std::path::Path,
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let rodar = |args: &[&str]| {
        let out = std::process::Command::new("openssl")
            .args(args)
            .current_dir(dir)
            .output()
            .expect("openssl disponível");
        assert!(
            out.status.success(),
            "openssl {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    rodar(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
        "-days",
        "2",
        "-subj",
        "/CN=n2dc-r2-ca",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]);
    std::fs::write(
        dir.join("localhost.ext"),
        "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n",
    )
    .unwrap();
    rodar(&[
        "req",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        "localhost.key",
        "-out",
        "localhost.csr",
        "-subj",
        "/CN=localhost",
    ]);
    rodar(&[
        "x509",
        "-req",
        "-in",
        "localhost.csr",
        "-CA",
        "ca.pem",
        "-CAkey",
        "ca.key",
        "-CAcreateserial",
        "-out",
        "localhost.pem",
        "-days",
        "2",
        "-extfile",
        "localhost.ext",
    ]);
    (
        dir.join("ca.pem"),
        dir.join("localhost.pem"),
        dir.join("localhost.key"),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_c1_e2e_websocket_laco_evento_limite_failover_e_abertura_tardia_202() {
    use futures_util::SinkExt;
    use motor_contrato::identidade::{self, Papel as PapelNo, ParDoNo, Transcricao};
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, ServerName};
    use tokio_tungstenite::tungstenite::Message;

    let dir = tempfile::tempdir().unwrap();
    let pasta_srv = dir.path().join("srv");
    let pasta_tls = dir.path().join("tls");
    let raiz = dir.path().join("areas");
    std::fs::create_dir_all(&pasta_srv).unwrap();
    std::fs::create_dir_all(&pasta_tls).unwrap();
    std::fs::create_dir_all(raiz.join("trabalho")).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let raiz = std::fs::canonicalize(&raiz).unwrap();
    let pasta_trabalho = raiz.join("trabalho").to_string_lossy().into_owned();
    let (ca_pem, srv_pem, srv_key) = gerar_tls_teste(&pasta_tls);

    let cfg = Config {
        pasta_dados: pasta_srv.clone(),
        endereco_nos: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        nome_publico: "localhost".to_owned(),
        endereco_publico: None,
        certificado: srv_pem,
        chave_tls: srv_key,
        endereco_api: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        validade_conexao_s: 600,
        validade_codigo_s: 600,
        prazo_comando_s: 15,
        prazo_abrir_s: 1,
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
            membros: vec!["adm@exemplo.com".to_owned(), "ana@exemplo.com".to_owned()],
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

    let tls_acc = servico::canal::acceptor(&cfg).expect("acceptor TLS real");
    let srv = Srv::novo(cfg).unwrap();
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    for (p, nome, papel) in [
        ("adm@exemplo.com", "Admin", "administrador"),
        ("ana@exemplo.com", "Ana", "usuario"),
    ] {
        sqlx::query(
            "INSERT INTO auth_contas \
             (pessoa, email, nome, papel, escopo_acesso, origem_auth, estado, senha_hash, criado_em, atualizado_em) \
             VALUES (?1, ?1, ?2, ?3, 'completo', 'local', 'ativa', ?4, ?5, ?5) ON CONFLICT DO NOTHING",
        )
        .bind(p)
        .bind(nome)
        .bind(papel)
        .bind(HASH_SENHA_DEMO)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();
    }

    // Sobe ouvinte HTTP real + ouvinte WebSocket TLS real (`servico::canal::atender` -> `laco()`).
    let app = montar_app(srv.clone(), None);
    let l_http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta_http = l_http.local_addr().unwrap().port();
    let ouv_http = servico::ouvinte::Ouvinte::claro(l_http).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ouv_http, app.into_make_service_with_connect_info::<Par>()).await;
    });

    let l_ws = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta_ws = l_ws.local_addr().unwrap().port();
    let srv_ws = srv.clone();
    tokio::spawn(async move {
        while let Ok((tcp, par)) = l_ws.accept().await {
            tokio::spawn(servico::canal::atender(
                srv_ws.clone(),
                tls_acc.clone(),
                tcp,
                par,
            ));
        }
    });

    // Registra nó com par Ed25519 real no banco de estado e em `nos_usuarios_so`.
    let par_no = ParDoNo::gerar().unwrap();
    let pub_b64 = util::b64(&par_no.publica());
    let imp_no = util::sha256_hex(&par_no.publica());
    srv.banco
        .gravar(
            NOS,
            "no-ws-e2e",
            &json!({
                "no": "no-ws-e2e",
                "chave_publica": pub_b64,
                "impressao_digital": imp_no,
                "dono": "ana@exemplo.com",
                "autorizados": ["adm@exemplo.com"],
                "estado": "ativo",
                "maquina": "maq-ws-e2e",
                "usuario": "ana",
                "criado_em": util::agora(),
            }),
        )
        .unwrap();
    sqlx::query(
        "INSERT INTO nos_usuarios_so \
         (no_id, dono_pessoa, usuario_so_fixado, sistema_op, impressao_chave_no, pareado_em) \
         VALUES ('no-ws-e2e', 'ana@exemplo.com', 'ana', 'linux', ?1, ?2)",
    )
    .bind(&imp_no)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    // Conecta cliente TLS 1.3 WebSocket real em `/contrato` e completa handshake Ed25519.
    let mut raizes = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(&ca_pem).unwrap() {
        raizes.add(c.unwrap()).unwrap();
    }
    let tls_cli_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(raizes)
    .with_no_client_auth();
    let tcp = TcpStream::connect(("127.0.0.1", porta_ws)).await.unwrap();
    let tls_stream = tokio_rustls::TlsConnector::from(Arc::new(tls_cli_cfg))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let mut exportado = [0u8; 32];
    tls_stream
        .get_ref()
        .1
        .export_keying_material(&mut exportado, identidade::ROTULO_EXPORTADOR_TLS, None)
        .unwrap();
    let (mut ws, _) =
        tokio_tungstenite::client_async(format!("wss://localhost:{porta_ws}/contrato"), tls_stream)
            .await
            .unwrap();

    let nonce: [u8; 32] = identidade::aleatorio().unwrap();
    ws.send(Message::text(
        json!({
            "v": 0,
            "tipo": "ola_no",
            "versoes": [1],
            "no": "no-ws-e2e",
            "motor": "teste-r2",
            "nonce": util::b64(&nonce)
        })
        .to_string(),
    ))
    .await
    .unwrap();

    async fn ler_ws<S>(ws: &mut S) -> Value
    where
        S: futures_util::Stream<
                Item = Result<
                    tokio_tungstenite::tungstenite::Message,
                    tokio_tungstenite::tungstenite::Error,
                >,
            > + Unpin,
    {
        use futures_util::StreamExt as _;
        use tokio_tungstenite::tungstenite::Message;
        let m = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("timeout ws")
            .expect("stream ws aberta")
            .expect("frame ws ok");
        match m {
            Message::Text(t) => serde_json::from_str::<Value>(t.as_str()).unwrap(),
            outro => panic!("esperava texto no WS, veio {outro:?}"),
        }
    }
    let ola_srv = ler_ws(&mut ws).await;
    assert_eq!(ola_srv["tipo"], "ola_servidor", "{ola_srv}");
    let desafio: [u8; 32] = util::de_b64_fixo::<32>(ola_srv["desafio"].as_str().unwrap()).unwrap();
    let versao = ola_srv["versao"].as_u64().unwrap() as u16;
    let servidor_id = ola_srv["servidor"].as_str().unwrap().to_owned();
    let tr = Transcricao {
        exportado_tls: &exportado,
        nonce_no: &nonce,
        desafio: &desafio,
        no: "no-ws-e2e",
        servidor: &servidor_id,
        versao,
        codigo: "",
    };
    let prova = par_no.assinar(PapelNo::No, &tr);
    ws.send(Message::text(
        json!({ "v": 0, "tipo": "prova", "assinatura": util::b64(&prova) }).to_string(),
    ))
    .await
    .unwrap();
    let aceito = ler_ws(&mut ws).await;
    assert_eq!(aceito["tipo"], "aceito", "{aceito}");

    // Cria 2 contas Antigravity prontas em `no-ws-e2e`, liga failover e abre sessão `s-ws-c1` na conta A.
    for (cid, ap, perf) in [
        ("ct_ws_e2e_a", "WS A", "p-ws-a"),
        ("ct_ws_e2e_b", "WS B", "p-ws-b"),
    ] {
        let dh = hash_fixture("teste.ws", &json!({ "cid": cid }));
        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, ciclo, criada_por, desafio_tipo, \
              desafio_hash, etag, criada_em, conectada_em, atualizada_em) \
             VALUES (?1, 'pessoal', 'ana@exemplo.com', 'antigravity', 'login_assinatura', ?2, 'dono', \
                     'ativa', 0, 'ativa', 'vigente', 'ana@exemplo.com', 'titular_reauth', \
                     ?3, ?4, ?5, ?5, ?5)",
        )
        .bind(cid)
        .bind(ap)
        .bind(&dh)
        .bind(format!("et_{}", &dh[..12]))
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO agentes_contas_perfis \
             (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, conferido_em, criado_em, atualizado_em) \
             VALUES (?1, 'no-ws-e2e', ?2, 'login_conduzido', 'pronto', 'ana@exemplo.com', ?3, ?3, ?3)",
        )
        .bind(cid)
        .bind(perf)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();
        servico::agentes_contas::garantir_linhas_cota_da_conta(pool, cid)
            .await
            .unwrap();
    }
    sqlx::query(
        "INSERT INTO agentes_fila_config \
         (pessoa, troca_automatica, retornar_a_primaria, esperar_no_limite, aviso_troca_versao, aviso_troca_aceito_em, etag, atualizado_em) \
         VALUES ('ana@exemplo.com', 1, 0, 1, 'troca-1', ?1, 'et-ws-fila', ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_fila_itens (pessoa, conta_id, posicao, entra) VALUES \
         ('ana@exemplo.com', 'ct_ws_e2e_b', 1, 1)",
    )
    .execute(pool)
    .await
    .unwrap();
    srv.banco
        .gravar(
            SESSOES,
            "s-ws-c1",
            &json!({
                "sessao": "s-ws-c1",
                "no": "no-ws-e2e",
                "dono_sessao": "ana@exemplo.com",
                "pasta": pasta_trabalho,
                "estado": "parada_no_limite",
                "agente": "antigravity",
                "perfil": "p-ws-a",
                "modelo": "gemini-2.5-pro",
            }),
        )
        .unwrap();
    servico::agentes_contas::registrar_conta_da_conversa(
        &srv,
        "s-ws-c1",
        "ana@exemplo.com",
        "no-ws-e2e",
        "antigravity",
        "ct_ws_e2e_a",
        "padrao",
    )
    .await
    .unwrap();

    // 1. C1 E2E: nó envia evento `limite` pelo WebSocket real -> recebe `confirmacao` E `sessao.trocar_perfil`
    //    na MESMA conexão (prova real de ausência de auto-deadlock em `laco()`!).
    ws.send(Message::text(
        json!({
            "v": 1,
            "tipo": "evento",
            "seq": 1,
            "epoca": "ep-ws-c1",
            "nome": "limite",
            "sessao": "s-ws-c1",
            "hora": util::agora(),
            "dados": {
                "perfil": "p-ws-a",
                "tipo": "limitado_5h",
                "grupo_cota": "gemini",
                "uso_pct": 100.0,
                "volta_em": agora + 1800,
                "fonte": "erro_turno"
            }
        })
        .to_string(),
    ))
    .await
    .unwrap();

    let mut viu_confirmacao = false;
    let mut viu_trocar = false;
    let prazo = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < prazo && !(viu_confirmacao && viu_trocar) {
        let msg = ler_ws(&mut ws).await;
        match msg["tipo"].as_str() {
            Some("confirmacao") if msg["ate_seq"] == 1 => {
                viu_confirmacao = true;
            }
            Some("comando") if msg["nome"] == "sessao.trocar_perfil" => {
                assert_eq!(msg["dados"]["sessao"], "s-ws-c1");
                assert_eq!(msg["dados"]["perfil"], "p-ws-b");
                let cid_cmd = msg["id"].as_str().unwrap().to_owned();
                ws.send(Message::text(
                    json!({
                        "v": 1,
                        "tipo": "resposta",
                        "id": cid_cmd,
                        "ok": true,
                        "resultado": { "perfil": "p-ws-b" }
                    })
                    .to_string(),
                ))
                .await
                .unwrap();
                viu_trocar = true;
            }
            _ => {}
        }
    }
    assert!(
        viu_confirmacao,
        "C1 E2E: faltou confirmacao do evento limite"
    );
    assert!(
        viu_trocar,
        "C1 E2E: failover deveria ter enviado sessao.trocar_perfil sem travar laco()"
    );

    // Confere commit de `agentes_contas_conversas` para `ct_ws_e2e_b`.
    let mut cid_final = None;
    for _ in 0..80 {
        cid_final = sqlx::query_scalar::<_, Option<String>>(
            "SELECT conta_id FROM agentes_contas_conversas WHERE sessao_id = 's-ws-c1'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if cid_final.as_deref() == Some("ct_ws_e2e_b") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        cid_final.as_deref(),
        Some("ct_ws_e2e_b"),
        "C1 E2E: conversa deveria estar em ct_ws_e2e_b após failover via WS real"
    );

    // 2. A10(3) E2E: abertura tardia `202` via WebSocket real persiste `agentes_contas_conversas`!
    let pasta_t = pasta_trabalho.clone();
    let fut_http = tokio::spawn(async move {
        req(
            porta_http,
            "POST",
            "/api/v1/sessoes",
            TOK_ANA,
            Some(&json!({
                "no": "no-ws-e2e",
                "agente": "antigravity",
                "conta_id": "ct_ws_e2e_b",
                "pasta": pasta_t,
                "modo": { "classe": "automatico" }
            })),
        )
        .await
    });

    // Recebe `sessao.abrir` no WS real, acusa `recebido` e segura até o HTTP expirar em `202` (`prazo_abrir_s = 1`).
    let cmd_abrir = loop {
        let msg = ler_ws(&mut ws).await;
        if msg["tipo"] == "comando" && msg["nome"] == "sessao.abrir" {
            break msg;
        }
    };
    let abrir_id = cmd_abrir["id"].as_str().unwrap().to_owned();
    ws.send(Message::text(
        json!({ "v": 1, "tipo": "recebido", "id": abrir_id }).to_string(),
    ))
    .await
    .unwrap();
    let resp_http = fut_http.await.unwrap();
    assert_eq!(
        resp_http.status,
        202,
        "A10(3): abertura lenta deveria devolver 202 em_andamento: {}",
        resp_http.texto()
    );

    // Agora o nó responde tardiamente `sessao.abrir` sobre o MESMO WebSocket -> `reconciliar_abertura_tardia`!
    ws.send(Message::text(
        json!({
            "v": 1,
            "tipo": "resposta",
            "id": abrir_id,
            "ok": true,
            "resultado": { "sessao": "s-ws-tardia-202" }
        })
        .to_string(),
    ))
    .await
    .unwrap();

    let mut conv_tardia: Option<(Option<String>, String)> = None;
    for _ in 0..80 {
        conv_tardia = sqlx::query_as(
            "SELECT conta_id, escolha FROM agentes_contas_conversas WHERE sessao_id = 's-ws-tardia-202'",
        )
        .fetch_optional(pool)
        .await
        .unwrap();
        if conv_tardia.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        conv_tardia,
        Some((Some("ct_ws_e2e_b".to_owned()), "explicita".to_owned())),
        "A10(3): reconciliar_abertura_tardia deve gravar agentes_contas_conversas!"
    );

    // 3. R5 (ALTO `projecao.rs:198`): abertura tardia `202` -> perfil sai de `pronto` ->
    //    `sessao.aberta` + evento seguinte chegam no MESMO lote do nó -> lote commita sem erro,
    //    sessão e evento seguinte são gravados, auditoria registra recusa e WS permanece viva.
    let pasta_t3 = pasta_trabalho.clone();
    let fut_r5_alto = tokio::spawn(async move {
        req(
            porta_http,
            "POST",
            "/api/v1/sessoes",
            TOK_ANA,
            Some(&json!({
                "no": "no-ws-e2e",
                "agente": "antigravity",
                "conta_id": "ct_ws_e2e_b",
                "pasta": pasta_t3,
                "modo": { "classe": "automatico" }
            })),
        )
        .await
    });
    let cmd_r5_alto = loop {
        let msg = ler_ws(&mut ws).await;
        if msg["tipo"] == "comando" && msg["nome"] == "sessao.abrir" {
            break msg;
        }
    };
    let abrir_id_alto = cmd_r5_alto["id"].as_str().unwrap().to_owned();
    ws.send(Message::text(
        json!({ "v": 1, "tipo": "recebido", "id": abrir_id_alto }).to_string(),
    ))
    .await
    .unwrap();
    let resp_r5_alto = fut_r5_alto.await.unwrap();
    assert_eq!(
        resp_r5_alto.status,
        202,
        "R5 ALTO: abertura lenta deveria devolver 202: {}",
        resp_r5_alto.texto()
    );
    // Perfil sai de `pronto` antes de `sessao.aberta` chegar -> gatilho `trg_ag_conversas_valida_ins` recusa!
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'erro', motivo_local = 'r5_alto' \
          WHERE conta_id = 'ct_ws_e2e_b' AND no_id = 'no-ws-e2e'",
    )
    .execute(pool)
    .await
    .unwrap();
    // Envia `sessao.aberta` (seq=2) e evento seguinte `aviso` (seq=3) juntos no mesmo lote do WS!
    ws.feed(Message::text(
        json!({
            "v": 1,
            "tipo": "evento",
            "epoca": "ep-ws-c1",
            "seq": 2,
            "hora": util::agora(),
            "sessao": "s-ws-r5-alto",
            "nome": "sessao.aberta",
            "dados": {
                "agente": "antigravity",
                "pasta": pasta_trabalho,
                "perfil": "p-ws-b"
            }
        })
        .to_string(),
    ))
    .await
    .unwrap();
    ws.feed(Message::text(
        json!({
            "v": 1,
            "tipo": "evento",
            "epoca": "ep-ws-c1",
            "seq": 3,
            "hora": util::agora(),
            "sessao": "s-ws-r5-alto",
            "nome": "aviso",
            "dados": {
                "mensagem": "evento-seguinte-r5-alto"
            }
        })
        .to_string(),
    ))
    .await
    .unwrap();
    ws.flush().await.unwrap();
    let conf_alto = loop {
        let msg = ler_ws(&mut ws).await;
        if msg["tipo"] == "confirmacao" && msg["ate_seq"].as_u64().unwrap_or(0) >= 3 {
            break msg;
        }
    };
    assert_eq!(
        conf_alto["ate_seq"], 3,
        "R5 ALTO: lote inteiro (sessao.aberta + aviso seguinte) deve commitar: {conf_alto}"
    );
    // Prova que o WS segue vivo após o lote com conta inelegível (envia seq=4 e recebe confirmacao).
    ws.send(Message::text(
        json!({
            "v": 1,
            "tipo": "evento",
            "epoca": "ep-ws-c1",
            "seq": 4,
            "hora": util::agora(),
            "sessao": "s-ws-r5-alto",
            "nome": "aviso",
            "dados": { "mensagem": "ws-ainda-viva-r5" }
        })
        .to_string(),
    ))
    .await
    .unwrap();
    let conf_vivo = loop {
        let msg = ler_ws(&mut ws).await;
        if msg["tipo"] == "confirmacao" && msg["ate_seq"].as_u64().unwrap_or(0) >= 4 {
            break msg;
        }
    };
    assert_eq!(
        conf_vivo["ate_seq"], 4,
        "R5 ALTO: WS deve continuar viva para lotes subsequentes: {conf_vivo}"
    );
    let sess_alto: Value = srv
        .banco
        .ler(SESSOES, "s-ws-r5-alto")
        .unwrap()
        .expect("R5 ALTO: servico_sessoes deve estar gravada");
    assert_eq!(sess_alto["dono_sessao"], "ana@exemplo.com");
    assert_eq!(sess_alto["ultimo_aviso"]["mensagem"], "ws-ainda-viva-r5");
    let vinc_alto: Option<Option<String>> = sqlx::query_scalar(
        "SELECT conta_id FROM agentes_contas_conversas WHERE sessao_id = 's-ws-r5-alto'",
    )
    .fetch_optional(pool)
    .await
    .unwrap();
    assert!(
        vinc_alto.is_none(),
        "R5 ALTO: conta inelegível não pode ser gravada em agentes_contas_conversas"
    );
    let aud_r5 = srv.banco.auditoria().unwrap();
    assert!(
        aud_r5.iter().any(|r| {
            r["tipo"] == "agente_conta.vinculo_ignorado"
                && r["origem"] == "sessao.aberta"
                && r["sessao"] == "s-ws-r5-alto"
        }),
        "R5 ALTO: auditoria deve registrar agente_conta.vinculo_ignorado em sessao.aberta"
    );

    // 4. R5 (MÉDIO `canal.rs:910`): abertura tardia `202` -> perfil sai de `pronto` ->
    //    `resposta` chega antes de `sessao.aberta` -> sessão é persistida com `dono_sessao`
    //    e `reserva` sem rollback!
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'pronto', motivo_local = '' \
          WHERE conta_id = 'ct_ws_e2e_b' AND no_id = 'no-ws-e2e'",
    )
    .execute(pool)
    .await
    .unwrap();
    let pasta_t4 = pasta_trabalho.clone();
    let fut_r5_medio = tokio::spawn(async move {
        req(
            porta_http,
            "POST",
            "/api/v1/sessoes",
            TOK_ANA,
            Some(&json!({
                "no": "no-ws-e2e",
                "agente": "antigravity",
                "conta_id": "ct_ws_e2e_b",
                "pasta": pasta_t4,
                "modo": { "classe": "automatico" },
                "reserva": ["gemini-2.5-pro"]
            })),
        )
        .await
    });
    let cmd_r5_medio = loop {
        let msg = ler_ws(&mut ws).await;
        if msg["tipo"] == "comando" && msg["nome"] == "sessao.abrir" {
            break msg;
        }
    };
    let abrir_id_medio = cmd_r5_medio["id"].as_str().unwrap().to_owned();
    ws.send(Message::text(
        json!({ "v": 1, "tipo": "recebido", "id": abrir_id_medio }).to_string(),
    ))
    .await
    .unwrap();
    let resp_r5_medio = fut_r5_medio.await.unwrap();
    assert_eq!(
        resp_r5_medio.status,
        202,
        "R5 MÉDIO: abertura lenta deveria devolver 202: {}",
        resp_r5_medio.texto()
    );
    // Perfil sai de `pronto` ANTES da `resposta` tardia chegar (e sem `sessao.aberta` prévia).
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'erro', motivo_local = 'r5_medio' \
          WHERE conta_id = 'ct_ws_e2e_b' AND no_id = 'no-ws-e2e'",
    )
    .execute(pool)
    .await
    .unwrap();
    ws.send(Message::text(
        json!({
            "v": 1,
            "tipo": "resposta",
            "id": abrir_id_medio,
            "ok": true,
            "resultado": { "sessao": "s-ws-r5-medio" }
        })
        .to_string(),
    ))
    .await
    .unwrap();

    let mut sess_medio: Option<Value> = None;
    for _ in 0..80 {
        sess_medio = srv.banco.ler(SESSOES, "s-ws-r5-medio").unwrap();
        if sess_medio.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let sess_medio =
        sess_medio.expect("R5 MÉDIO: servico_sessoes deve persistir mesmo com conta inelegível");
    assert_eq!(sess_medio["dono_sessao"], "ana@exemplo.com");
    assert_eq!(sess_medio["reserva"], json!(["gemini-2.5-pro"]));
    let vinc_medio: Option<Option<String>> = sqlx::query_scalar(
        "SELECT conta_id FROM agentes_contas_conversas WHERE sessao_id = 's-ws-r5-medio'",
    )
    .fetch_optional(pool)
    .await
    .unwrap();
    assert!(
        vinc_medio.is_none(),
        "R5 MÉDIO: conta inelegível não pode ser gravada em agentes_contas_conversas"
    );
    let aud_r5_m = srv.banco.auditoria().unwrap();
    assert!(
        aud_r5_m.iter().any(|r| {
            r["tipo"] == "agente_conta.vinculo_ignorado"
                && r["origem"] == "resposta_tardia"
                && r["sessao"] == "s-ws-r5-medio"
        }),
        "R5 MÉDIO: auditoria deve registrar agente_conta.vinculo_ignorado em resposta_tardia"
    );
}

// =========================================================================
// R2 — A5, A8, A10, A11, M10, M11, M12, B4: regressão completa em C2
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_a5_a8_a10_a11_m10_m11_m12_b4_regressao_c2() {
    let amb = Ambiente::novo().await;
    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();

    let soltar_drena = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sd_c = soltar_drena.clone();
    let cred_ok_na_retomada = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ck_c = cred_ok_na_retomada.clone();
    let perfil_api_alvo = Arc::new(Mutex::new(String::new()));
    let paa_c = perfil_api_alvo.clone();
    let srv_cb = amb.srv.clone();
    let cmds = amb
        .registrar_no(
            "no-ana",
            "ana@exemplo.com",
            &["adm@exemplo.com"],
            move |nome, dados| match nome {
                "sessao.abrir" => json!({ "sessao": "s-r2-c2" }),
                "perfil.criar" => json!({ "ok": true }),
                "perfil.conferir" => json!({ "autenticado": true, "isolamento": "ok" }),
                "sessao.trocar_perfil" => {
                    // Simula o nó pedindo `credencial_agente.obter { finalidade: "sessao" }` para `chave_api`!
                    let alvo = paa_c.lock().unwrap().clone();
                    if !alvo.is_empty() && dados["perfil"].as_str() == Some(alvo.as_str()) {
                        let r_cred = servico::agentes_contas::pedido_credencial_agente(
                            &srv_cb,
                            "no-ana",
                            &json!({ "id": "rc1", "dados": { "perfil": alvo, "finalidade": "sessao" } }),
                        );
                        if r_cred["ok"] == true {
                            ck_c.store(true, std::sync::atomic::Ordering::SeqCst);
                        }
                    }
                    json!({ "ok": true, "perfil": dados["perfil"] })
                }
                "sessao.definir" => json!({ "ok": true, "modelo": dados["modelo"] }),
                "fila.soltar" => {
                    if sd_c.load(std::sync::atomic::Ordering::SeqCst) {
                        json!({ "ok": true, "resultado": { "liberados": 1 } })
                    } else {
                        json!({ "ok": true, "resultado": { "liberados": 0 } })
                    }
                }
                "sessao.enviar" => json!({ "ok": true, "situacao": "enviado" }),
                _ => json!({ "ok": true }),
            },
        )
        .await;

    amb.inserir_conta_pronta(
        "ct_r2_prim",
        "pessoal",
        Some("ana@exemplo.com"),
        "antigravity",
        "AGY Primaria",
        "dono",
        "no-ana",
        "p-r2-prim",
    )
    .await;
    amb.inserir_conta_pronta(
        "ct_r2_sec",
        "pessoal",
        Some("ana@exemplo.com"),
        "antigravity",
        "AGY Secundaria",
        "dono",
        "no-ana",
        "p-r2-sec",
    )
    .await;
    // Define `ct_r2_prim` como padrão.
    sqlx::query(
        "INSERT INTO agentes_contas_padrao (pessoa, provedor, conta_id, definida_em) \
         VALUES ('ana@exemplo.com', 'antigravity', 'ct_r2_prim', ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    // --- A11: `reconciliar_leitura_uso` NÃO fabrica `marca_erro_em + 1`! ---
    // Marca `ct_r2_prim / gemini` como `limitado_5h` em `marca_erro_em = agora`.
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-r2-prim",
                "tipo": "limitado_5h",
                "grupo_cota": "gemini",
                "uso_pct": 100.0,
                "volta_em": agora + 1800,
                "medido_em": agora,
                "fonte": "erro_turno"
            }
        }),
    )
    .await;
    // Leitura de uso com `medido_em <= marca_erro_em` (mesmo segundo ou atrasada) NUNCA limpa `limitado_5h`!
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-r2-prim",
                "tipo": "uso",
                "grupo_cota": "gemini",
                "janela": "5h",
                "uso_pct": 10.0,
                "medido_em": agora,
                "fonte": "leitura_uso"
            }
        }),
    )
    .await;
    let est_a11: String = sqlx::query_scalar(
        "SELECT estado_grupo FROM agentes_cotas_estado WHERE conta_id = 'ct_r2_prim' AND grupo_cota = 'gemini'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        est_a11, "limitado_5h",
        "A11: leitura_uso com medido_em <= marca_erro_em jamais pode limpar erro_turno!"
    );

    // Só limpa com `medido_em > marca_erro_em` (`agora + 10`).
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-r2-prim",
                "tipo": "uso",
                "grupo_cota": "gemini",
                "janela": "5h",
                "uso_pct": 85.0,
                "medido_em": agora + 10,
                "fonte": "leitura_uso"
            }
        }),
    )
    .await;
    let est_a11_pos: String = sqlx::query_scalar(
        "SELECT estado_grupo FROM agentes_cotas_estado WHERE conta_id = 'ct_r2_prim' AND grupo_cota = 'gemini'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(est_a11_pos, "aviso_80");

    // Caso real Antigravity (agy-8c26, 31/12/2026): `erro_turno` semanal vigente NÃO pode ser
    // derrubado por `leitura_uso` posterior que reporta 99.1% na mesma janela ainda bloqueada.
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-r2-prim",
                "tipo": "limitado_semanal",
                "grupo_cota": "gemini",
                "uso_pct": 100.0,
                "volta_em": agora + 135 * 3600,
                "medido_em": agora + 20,
                "fonte": "erro_turno"
            }
        }),
    )
    .await;
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-r2-prim",
                "tipo": "uso",
                "grupo_cota": "gemini",
                "janela": "semanal",
                "uso_pct": 99.1,
                "volta_em": agora + 135 * 3600,
                "medido_em": agora + 30,
                "fonte": "leitura_uso"
            }
        }),
    )
    .await;
    let (est_99, fonte_99): (String, String) = sqlx::query_as(
        "SELECT estado_grupo, fonte_ultima_marca FROM agentes_cotas_estado WHERE conta_id = 'ct_r2_prim' AND grupo_cota = 'gemini'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(est_99, "limitado_semanal", "99.1% não comprova reset de erro_turno semanal");
    assert_eq!(fonte_99, "erro_turno", "fonte_ultima_marca permanece erro_turno");

    // Folga real (< 95%) após `marca_erro_em` volta a limpar `limitado_semanal`
    // (como `5h` já estava em 85%, o estado resultante é `aviso_80`, não mais limitado).
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-r2-prim",
                "tipo": "uso",
                "grupo_cota": "gemini",
                "janela": "semanal",
                "uso_pct": 12.0,
                "medido_em": agora + 40,
                "fonte": "leitura_uso"
            }
        }),
    )
    .await;
    let est_12: String = sqlx::query_scalar(
        "SELECT estado_grupo FROM agentes_cotas_estado WHERE conta_id = 'ct_r2_prim' AND grupo_cota = 'gemini'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(est_12, "aviso_80");

    // --- M10(1): `credito_aparte` em modelo com grupo em `aviso_80` emite `estado_grupo = "aviso_80"` (não `"livre"`) ---
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-r2-prim",
                "tipo": "credito_aparte",
                "grupo_cota": "gemini",
                "modelo": "gemini-2.5-ultra",
                "fonte": "erro_turno"
            }
        }),
    )
    .await;
    let evs_p = amb
        .srv
        .banco
        .eventos_consumo_pessoa_desde("ana@exemplo.com", 0, 200)
        .unwrap();
    let ult_lim = evs_p
        .iter()
        .rev()
        .find(|(_, n, d)| n == "limite.atualizado" && d["modelo"] == "gemini-2.5-ultra")
        .expect("deveria ter emitido limite.atualizado para credito_aparte");
    assert_eq!(
        ult_lim.2["estado_grupo"], "aviso_80",
        "M10: estado_grupo no SSE deve refletir o estado real do grupo, não hardcoded livre"
    );

    // --- B4: `executar_troca_modelo_mesma_conta` atualiza `SESSOES[sessao]["modelo"]` imediatamente ---
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-r2-b4",
            &json!({
                "sessao": "s-r2-b4",
                "no": "no-ana",
                "dono_sessao": "ana@exemplo.com",
                "pasta": amb.pasta_trabalho,
                "estado": "parada_no_limite",
                "agente": "antigravity",
                "perfil": "p-r2-sec",
                "modelo": "claude-opus-4",
                "reserva": [{ "agente": "antigravity", "modelo": "claude-sonnet-4", "esforco": "alto" }]
            }),
        )
        .unwrap();
    servico::agentes_contas::registrar_conta_da_conversa(
        &amb.srv,
        "s-r2-b4",
        "ana@exemplo.com",
        "no-ana",
        "antigravity",
        "ct_r2_sec",
        "padrao",
    )
    .await
    .unwrap();
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "sessao": "s-r2-b4",
            "dados": {
                "perfil": "p-r2-sec",
                "tipo": "credito_aparte",
                "grupo_cota": "claude_gpt",
                "modelo": "claude-opus-4",
                "fonte": "erro_turno"
            }
        }),
    )
    .await;
    let mut mod_proj = String::new();
    for _ in 0..80 {
        if let Ok(Some(s)) = amb.srv.banco.ler::<Value>(SESSOES, "s-r2-b4") {
            mod_proj = s["modelo"].as_str().unwrap_or_default().to_owned();
            if mod_proj == "claude-sonnet-4" {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        mod_proj, "claude-sonnet-4",
        "B4: SESSOES[sessao]['modelo'] deve atualizar imediatamente após sessao.definir"
    );

    // --- M11(1): `retornar_a_primaria = 1` devolve conversa em `contingencia` para `ct_r2_prim` no próximo envio ---
    // Libera `ct_r2_prim / gemini` para `livre` (20%).
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-r2-prim",
                "tipo": "uso",
                "grupo_cota": "gemini",
                "janela": "5h",
                "uso_pct": 20.0,
                "medido_em": agora + 20,
                "fonte": "leitura_uso"
            }
        }),
    )
    .await;
    sqlx::query(
        "INSERT INTO agentes_fila_config \
         (pessoa, troca_automatica, retornar_a_primaria, esperar_no_limite, aviso_troca_versao, aviso_troca_aceito_em, etag, atualizado_em) \
         VALUES ('ana@exemplo.com', 1, 1, 1, 'troca-1', ?1, 'et-r2-ret', ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-r2-ret",
            &json!({
                "sessao": "s-r2-ret",
                "no": "no-ana",
                "dono_sessao": "ana@exemplo.com",
                "pasta": amb.pasta_trabalho,
                "estado": "livre",
                "agente": "antigravity",
                "perfil": "p-r2-sec",
                "modelo": "gemini-2.5-pro",
            }),
        )
        .unwrap();
    servico::agentes_contas::registrar_conta_da_conversa(
        &amb.srv,
        "s-r2-ret",
        "ana@exemplo.com",
        "no-ana",
        "antigravity",
        "ct_r2_sec",
        "contingencia",
    )
    .await
    .unwrap();
    cmds.lock().unwrap().clear();
    let r_ret = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-r2-ret/mensagens",
        TOK_ANA,
        Some(&json!({ "texto": "proximo turno" })),
    )
    .await;
    assert_eq!(r_ret.status, 200, "M11 retorno primaria: {}", r_ret.texto());
    let (cid_ret, esc_ret): (Option<String>, String) = sqlx::query_as(
        "SELECT conta_id, escolha FROM agentes_contas_conversas WHERE sessao_id = 's-r2-ret'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        cid_ret.as_deref(),
        Some("ct_r2_prim"),
        "M11: deveria ter voltado à primária"
    );
    assert_eq!(esc_ret, "padrao");

    // --- M11(2): cache de 60 s em `GET /api/v1/config/agentes/consumo` + invalidação em `turno.fim` ---
    let r_c1 = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/consumo?agrupar=modelo",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_c1.status, 200);
    assert_eq!(r_c1.json()["total"]["turnos"], 0);
    // Insere direto no SQLite (sem `turno.fim`) -> resposta cacheada ainda retorna 0 turnos!
    sqlx::query(
        "INSERT INTO agentes_consumo_diario \
         (dia, pessoa, provedor, conta_id, modelo, funcionario, moeda, turnos, sessoes, \
          tokens_entrada, tokens_saida, tokens_cache_lida, tokens_cache_gravada, custo_micros, atualizado_em) \
         VALUES (?1, 'ana@exemplo.com', 'antigravity', 'ct_r2_prim', 'gemini-2.5-pro', '', '', 7, 1, 100, 50, 0, 0, 0, ?2)",
    )
    .bind(servico::agentes_contas::dia_utc_de_unix(agora))
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    let r_c_hit = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/consumo?agrupar=modelo",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(
        r_c_hit.json()["total"]["turnos"],
        0,
        "M11: leitura dentro de 60 s deve acertar o cache"
    );
    // `turno.fim` invalida o cache imediatamente!
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "turno.fim",
            "sessao": "s-r2-ret",
            "dados": { "motivo": "fim", "uso": { "entrada": 10, "saida": 5, "modelo": "gemini-2.5-pro" } }
        }),
    )
    .await;
    let r_c_miss = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/consumo?agrupar=modelo",
        TOK_ANA,
        None,
    )
    .await;
    assert!(
        r_c_miss.json()["total"]["turnos"].as_i64().unwrap() >= 8,
        "M11: turno.fim deve invalidar o cache de /consumo: {}",
        r_c_miss.texto()
    );

    // --- M12(1): espera de rotina (`item_id`, `sessao_id = NULL`) NÃO queima tentativas ---
    sqlx::query(
        "INSERT INTO agenda_itens \
         (id, tipo, pessoa, slug, nome, cron_expr, fuso, criado_em, atualizado_em) \
         VALUES ('it_r2_rotina_1', 'rotina_agente', 'ana@exemplo.com', 'rot-r2', 'Rotina R2', '0 * * * *', 'UTC', ?1, ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    let esp_it = criar_espera_limite(
        &amb.srv,
        "ana@exemplo.com",
        None,
        Some("it_r2_rotina_1"),
        "antigravity",
        "ct_r2_prim",
        "gemini",
        "limitado_5h",
        None,
        agora - 300,
        agora - 300,
    )
    .await
    .unwrap()
    .expect("esp_it");
    let _ = processar_esperas_limite_vencidas(&amb.srv).await;
    let (est_it, tent_it): (String, i64) =
        sqlx::query_as("SELECT estado, tentativas FROM agenda_esperas_limite WHERE id = ?1")
            .bind(&esp_it)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        (est_it.as_str(), tent_it),
        ("aguardando", 0),
        "M12: espera de item_id não pode queimar tentativas antes da N4b"
    );

    // --- M12(2): quando `fila.soltar` drena itens (`liberados: 1`), NÃO manda `sessao.enviar` extra ---
    soltar_drena.store(true, std::sync::atomic::Ordering::SeqCst);
    cmds.lock().unwrap().clear();
    let esp_soltar = criar_espera_limite(
        &amb.srv,
        "ana@exemplo.com",
        Some("s-r2-ret"),
        None,
        "antigravity",
        "ct_r2_prim",
        "gemini",
        "limitado_5h",
        None,
        agora - 300,
        agora - 300,
    )
    .await
    .unwrap()
    .expect("esp_soltar");
    let n_sol = processar_esperas_limite_vencidas(&amb.srv).await;
    assert_eq!(n_sol, 1);
    let est_sol: String =
        sqlx::query_scalar("SELECT estado FROM agenda_esperas_limite WHERE id = ?1")
            .bind(&esp_soltar)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(est_sol, "concluida");
    assert!(
        !cmds
            .lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "sessao.enviar"),
        "M12: quando fila.soltar drena fila, não deve enviar prompt fixo redundante"
    );
    soltar_drena.store(false, std::sync::atomic::Ordering::SeqCst);

    // --- A10(2): `despachar_retomada_sessao` trocando para `chave_api` sem perfil prévio materializa sob
    //     demanda e segura guarda RAII; se conta alvo `login_assinatura` não tem perfil, aborta SEM `sessao.enviar` ---
    amb.inserir_conta_pronta(
        "ct_r2_cl_ant",
        "pessoal",
        Some("ana@exemplo.com"),
        "claude",
        "Claude Antigo",
        "dono",
        "no-ana",
        "p-cl-ant",
    )
    .await;
    // Z14: desafio pelo caminho real do C3 (antes: linha crua em `auth_desafios`).
    let d_cria_api = emitir_desafio_em(
        &amb.nucleo,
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
    let r_api_c = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "claude",
            "tipo": "chave_api",
            "escopo_conta": "pessoal",
            "apelido": "API Retomada",
            "no_id": "no-ana",
            "chave": { "valor": "sk-ant-api03-RETOMADA_CHAVE_A10_7777" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" },
            "desafio_id": d_cria_api
        })),
    )
    .await;
    assert_eq!(r_api_c.status, 201, "{}", r_api_c.texto());
    let cid_r2_api = r_api_c.json()["conta"]["conta_id"]
        .as_str()
        .unwrap()
        .to_owned();
    *perfil_api_alvo.lock().unwrap() = servico::agentes_contas::nome_perfil_para_conta(&cid_r2_api);
    // Remove o perfil prévio para provar materialização sob demanda + guarda RAII na retomada!
    sqlx::query("DELETE FROM agentes_contas_perfis WHERE conta_id = ?1")
        .bind(&cid_r2_api)
        .execute(pool)
        .await
        .unwrap();
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-r2-api-ret",
            &json!({
                "sessao": "s-r2-api-ret",
                "no": "no-ana",
                "dono_sessao": "ana@exemplo.com",
                "pasta": amb.pasta_trabalho,
                "estado": "parada_no_limite",
                "agente": "claude",
                "perfil": "p-cl-ant",
            }),
        )
        .unwrap();
    servico::agentes_contas::registrar_conta_da_conversa(
        &amb.srv,
        "s-r2-api-ret",
        "ana@exemplo.com",
        "no-ana",
        "claude",
        "ct_r2_cl_ant",
        "padrao",
    )
    .await
    .unwrap();
    let esp_api = criar_espera_limite(
        &amb.srv,
        "ana@exemplo.com",
        Some("s-r2-api-ret"),
        None,
        "claude",
        &cid_r2_api,
        "padrao",
        "limitado_5h",
        None,
        agora - 300,
        agora - 300,
    )
    .await
    .unwrap()
    .expect("esp_api");
    let n_api = processar_esperas_limite_vencidas(&amb.srv).await;
    assert_eq!(n_api, 1);
    assert!(
        cred_ok_na_retomada.load(std::sync::atomic::Ordering::SeqCst),
        "A10: retomada em chave_api deve segurar GuardaAberturaChaveEmVoo para credencial_agente.obter"
    );
    let est_api: String =
        sqlx::query_scalar("SELECT estado FROM agenda_esperas_limite WHERE id = ?1")
            .bind(&esp_api)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(est_api, "concluida");

    // E quando a conta alvo (`login_assinatura`) perdeu o perfil no nó, a retomada ABORTA sem `sessao.enviar`!
    sqlx::query("DELETE FROM agentes_contas_perfis WHERE conta_id = 'ct_r2_sec'")
        .execute(pool)
        .await
        .unwrap();
    cmds.lock().unwrap().clear();
    let esp_sem_perf = criar_espera_limite(
        &amb.srv,
        "ana@exemplo.com",
        Some("s-r2-ret"),
        None,
        "antigravity",
        "ct_r2_sec",
        "gemini",
        "limitado_5h",
        None,
        agora - 300,
        agora - 300,
    )
    .await
    .unwrap()
    .expect("esp_sem_perf");
    let _ = processar_esperas_limite_vencidas(&amb.srv).await;
    assert!(
        !cmds
            .lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "sessao.enviar"),
        "A10: retomada jamais pode enviar comando na conta antiga se o perfil alvo estiver ausente!"
    );
    sqlx::query("UPDATE agenda_esperas_limite SET estado = 'cancelada_manual', cancelado_em = ?1 WHERE id = ?2")
        .bind(agora)
        .bind(&esp_sem_perf)
        .execute(pool)
        .await
        .unwrap();

    // --- A8: provedor desligado no nó impede retomada ---
    sqlx::query(
        "INSERT INTO agentes_provedores_nos (no_id, provedor, estado, motivo, desligado_em, atualizado_em) \
         VALUES ('no-ana', 'antigravity', 'desligado', 'isolamento_reprovado', ?1, ?1) \
         ON CONFLICT(no_id, provedor) DO UPDATE SET estado = 'desligado', desligado_em = excluded.desligado_em",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    cmds.lock().unwrap().clear();
    let esp_a8 = criar_espera_limite(
        &amb.srv,
        "ana@exemplo.com",
        Some("s-r2-ret"),
        None,
        "antigravity",
        "ct_r2_prim",
        "gemini",
        "limitado_5h",
        None,
        agora - 300,
        agora - 300,
    )
    .await
    .unwrap()
    .expect("esp_a8");
    let _ = processar_esperas_limite_vencidas(&amb.srv).await;
    assert!(
        !cmds
            .lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "sessao.enviar"),
        "A8: retomada jamais pode enviar comando com provedor desligado no nó"
    );
    // Reativa `antigravity` (respeitando `trg_ag_provedores_religar`) e cancela `esp_a8`.
    let h_rel = hash_fixture("teste.religar", &json!({ "no": "no-ana" }));
    sqlx::query(
        "UPDATE agentes_provedores_nos \
            SET estado = 'ligado', motivo = '', prova_ok_em = ?1, \
                liberado_por = 'adm@exemplo.com', liberado_em = ?1, \
                desafio_n3_hash = ?2, atualizado_em = ?1 \
          WHERE no_id = 'no-ana' AND provedor = 'antigravity'",
    )
    .bind(agora + 1)
    .bind(&h_rel)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("UPDATE agenda_esperas_limite SET estado = 'cancelada_manual', cancelado_em = ?1 WHERE id = ?2")
        .bind(agora)
        .bind(&esp_a8)
        .execute(pool)
        .await
        .unwrap();

    // --- M12(3): mensagem humana quando o nó está desconectado NÃO cancela a espera ativa! ---
    let esp_m12 = criar_espera_limite(
        &amb.srv,
        "ana@exemplo.com",
        Some("s-r2-ret"),
        None,
        "antigravity",
        "ct_r2_prim",
        "gemini",
        "limitado_5h",
        None,
        agora + 900,
        agora,
    )
    .await
    .unwrap()
    .expect("esp_m12");
    travar(&amb.srv.conexoes).remove("no-ana");
    let r_desc = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-r2-ret/mensagens",
        TOK_ANA,
        Some(&json!({ "texto": "envio com no fora" })),
    )
    .await;
    assert_eq!(
        r_desc.status,
        503,
        "nó desconectado deve dar 503: {}",
        r_desc.texto()
    );
    let est_m12: String =
        sqlx::query_scalar("SELECT estado FROM agenda_esperas_limite WHERE id = ?1")
            .bind(&esp_m12)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        est_m12, "aguardando",
        "M12: falha no envio humano (nó desconectado) NÃO pode cancelar a espera ativa!"
    );

    // --- M10(2): SSE global `/api/v1/fluxo` intercala eventos de sessão e pessoa em `id: g1:<seq>` monotônico ---
    amb.srv.avisar_persistido(
        "agente_conta.fila",
        json!({ "p": 1 }),
        "ana@exemplo.com",
        "",
    );
    let ev_sess = json!({
        "no": "no-ana",
        "epoca": "ep-m10",
        "seq": 1,
        "nome": "sessao.estado",
        "sessao": "s-r2-ret",
        "hora": util::agora(),
        "dados": { "estado": "livre" }
    });
    amb.srv
        .banco
        .gravar_lote_e_estado("no-ana", &[ev_sess], |_tx, _g| Ok(()))
        .unwrap();
    amb.srv.avisar_persistido(
        "agente_conta.fila",
        json!({ "p": 2 }),
        "ana@exemplo.com",
        "",
    );

    let mut c_sse = TcpStream::connect(("127.0.0.1", amb.porta)).await.unwrap();
    let req_sse = format!(
        "GET /api/v1/fluxo?desde_seq=g1:0 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {TOK_ANA}\r\nOrigin: {ORIGEM_OK}\r\n\r\n",
        amb.porta
    );
    c_sse.write_all(req_sse.as_bytes()).await.unwrap();
    let mut buf = vec![0u8; 8192];
    let mut sse_txt = String::new();
    let fim_sse = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < fim_sse {
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(300), c_sse.read(&mut buf)).await
        {
            if n == 0 {
                break;
            }
            sse_txt.push_str(&String::from_utf8_lossy(&buf[..n]));
            if sse_txt.contains("\"p\":2") {
                break;
            }
        }
    }
    let ids_g1: Vec<u64> = sse_txt
        .lines()
        .filter_map(|l| l.strip_prefix("id: g1:")?.trim().parse::<u64>().ok())
        .collect();
    assert!(
        ids_g1.len() >= 3,
        "M10: esperava >= 3 eventos intercalados no SSE global: {sse_txt}"
    );
    for par in ids_g1.windows(2) {
        assert!(
            par[0] < par[1],
            "M10: cursores g1:<seq> no SSE global devem ser estritamente monotônicos: {ids_g1:?}"
        );
    }

    // --- A5: rebaixamento de admin em `auth_contas` revoga `?escopo=instalacao` em `/limites` e `/esperas/limite`
    //     e impede cancelar espera alheia ---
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
    let r_a5_lim = req(
        amb.porta,
        "GET",
        "/api/v1/agentes/limites?escopo=instalacao",
        TOK_ADM,
        None,
    )
    .await;
    assert_eq!(r_a5_lim.status, 403, "A5 /limites: {}", r_a5_lim.texto());
    let r_a5_esp = req(
        amb.porta,
        "GET",
        "/api/v1/agenda/esperas/limite?escopo=instalacao",
        TOK_ADM,
        None,
    )
    .await;
    assert_eq!(
        r_a5_esp.status,
        403,
        "A5 /esperas/limite: {}",
        r_a5_esp.texto()
    );
    let r_a5_del = req(
        amb.porta,
        "DELETE",
        &format!("/api/v1/agenda/esperas/limite/{esp_m12}"),
        TOK_ADM,
        None,
    )
    .await;
    assert_eq!(
        r_a5_del.status,
        404,
        "A5: admin rebaixado não cancela espera alheia: {}",
        r_a5_del.texto()
    );
}

// =========================================================================
// R3 — C2-R2, A3-R2, M1-R2, M2-R2: regressão em limites, failover e esperas
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_c2_a3_m1_m2_regressao_c2() {
    let amb = Ambiente::novo().await;
    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();

    let log_no = amb
        .registrar_no("no-r3-c2", "ana@exemplo.com", &[], |nome, _| match nome {
            "sessao.abrir" => json!({ "sessao": "s_r3_op" }),
            "sessao.trocar_perfil" => json!({ "ok": true }),
            "fila.soltar" => json!({ "enviados": 0 }),
            _ => json!({ "ok": true }),
        })
        .await;

    // --- A3-R2: `tipo = "limitado"` (janela desconhecida) NÃO rebaixa `limitado_semanal` nem encurta `volta_efetiva_em` ---
    let ct_a3 = "ct_a3_r3_agy".to_owned();
    amb.inserir_conta_pronta(
        &ct_a3,
        "pessoal",
        Some("ana@exemplo.com"),
        "antigravity",
        "AGY A3",
        "dono",
        "no-r3-c2",
        "p-a3-agy",
    )
    .await;
    let volta_sem = agora + 5 * 86_400;
    processar_eventos_lote_no(
        &amb.srv,
        "no-r3-c2",
        &[json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-a3-agy",
                "tipo": "limitado_semanal",
                "grupo_cota": "gemini",
                "uso_pct": 100.0,
                "volta_em": volta_sem,
                "fonte": "erro_turno"
            }
        })],
    )
    .await;
    // Agora chega evento genérico `tipo = "limitado"` com volta mais curta (+1h).
    processar_eventos_lote_no(
        &amb.srv,
        "no-r3-c2",
        &[json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-a3-agy",
                "tipo": "limitado",
                "grupo_cota": "gemini",
                "uso_pct": 100.0,
                "volta_em": agora + 3600,
                "fonte": "erro_turno"
            }
        })],
    )
    .await;
    let (est_a3, vef_a3, cod_a3): (String, Option<i64>, String) = sqlx::query_as(
        "SELECT estado_grupo, volta_efetiva_em, ultimo_erro_codigo \
           FROM agentes_cotas_estado \
          WHERE conta_id = ?1 AND provedor = 'antigravity' AND grupo_cota = 'gemini'",
    )
    .bind(&ct_a3)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        est_a3, "limitado_semanal",
        "A3-R2: tipo='limitado' não pode rebaixar limitado_semanal"
    );
    assert!(
        vef_a3.unwrap_or(0) >= volta_sem,
        "A3-R2: volta_efetiva_em não pode ser encurtada ({vef_a3:?} < {volta_sem})"
    );
    assert_eq!(cod_a3, "limitado_semanal");

    // --- C2-R2: failover para `sem_conta` (`opencode`) materializa `perfil.criar { tipo: "sem_credencial" }`
    //     e envia `sessao.trocar_perfil { perfil: "sem-conta" }` ---
    let ct_op_1 = "ct_op_r3_prim".to_owned();
    amb.inserir_conta_pronta(
        &ct_op_1,
        "pessoal",
        Some("ana@exemplo.com"),
        "opencode",
        "OpenCode Prim",
        "dono",
        "no-r3-c2",
        "p-op-prim",
    )
    .await;
    let ct_op_sc: String = sqlx::query_scalar(
        "SELECT conta_id FROM agentes_contas WHERE escopo_conta = 'time' AND provedor = 'opencode' AND tipo = 'sem_conta'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_fila_config \
         (pessoa, troca_automatica, retornar_a_primaria, esperar_no_limite, aviso_troca_versao, aviso_troca_aceito_em, etag, atualizado_em) \
         VALUES ('ana@exemplo.com', 1, 0, 1, 'troca-1', ?1, 'et-r3-op', ?1) \
         ON CONFLICT(pessoa) DO UPDATE SET troca_automatica = 1, aviso_troca_versao = 'troca-1', aviso_troca_aceito_em = ?1",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_fila_itens (pessoa, conta_id, posicao, entra) VALUES ('ana@exemplo.com', ?1, 1, 1)",
    )
    .bind(&ct_op_sc)
    .execute(pool)
    .await
    .unwrap();
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s_r3_op",
            &json!({
                "sessao": "s_r3_op",
                "no": "no-r3-c2",
                "dono_sessao": "ana@exemplo.com",
                "pasta": amb.pasta_trabalho,
                "estado": "parada_no_limite",
                "agente": "opencode",
                "perfil": "p-op-prim",
            }),
        )
        .unwrap();
    servico::agentes_contas::registrar_conta_da_conversa(
        &amb.srv,
        "s_r3_op",
        "ana@exemplo.com",
        "no-r3-c2",
        "opencode",
        &ct_op_1,
        "padrao",
    )
    .await
    .unwrap();
    log_no.lock().unwrap().clear();
    processar_eventos_lote_no(
        &amb.srv,
        "no-r3-c2",
        &[json!({
            "nome": "limite",
            "sessao": "s_r3_op",
            "dados": {
                "perfil": "p-op-prim",
                "tipo": "limitado_5h",
                "grupo_cota": "padrao",
                "uso_pct": 100.0,
                "volta_em": agora + 1800,
                "fonte": "erro_turno"
            }
        })],
    )
    .await;
    // `aplicar_failover_ou_espera` roda via `tokio::spawn` (C1): aguarda conclusão do failover.
    let mut cid_op_pos: Option<String> = None;
    for _ in 0..80 {
        cid_op_pos = sqlx::query_scalar(
            "SELECT conta_id FROM agentes_contas_conversas WHERE sessao_id = 's_r3_op'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if cid_op_pos.as_deref() == Some(ct_op_sc.as_str()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(cid_op_pos.as_deref(), Some(ct_op_sc.as_str()));
    {
        let cmds = log_no.lock().unwrap();
        assert!(
            cmds.iter().any(|c| c["nome"] == "perfil.criar"
                && c["dados"]["perfil"] == "sem-conta"
                && c["dados"]["agente"] == "opencode"
                && c["dados"]["tipo"] == "sem_credencial"),
            "C2-R2: failover para sem_conta deve criar perfil sem_credencial no nó: {cmds:?}"
        );
        assert!(
            cmds.iter().any(|c| c["nome"] == "sessao.trocar_perfil"
                && c["dados"]["perfil"] == "sem-conta"),
            "C2-R2: failover deve enviar sessao.trocar_perfil com perfil=sem-conta: {cmds:?}"
        );
    }

    // --- M2-R2: 35 esperas vencidas de rotina (`sessao_id IS NULL`) NÃO causam inanição
    //     (`LIMIT 32`) em espera de sessão vencida nem saturam `MIN(retomar_em)` ---
    for i in 0..35 {
        let esp_rot = format!("esp_rot_m2_{i:02}");
        let item_rot = format!("item_rot_m2_{i:02}");
        let slug_rot = format!("rot-m2-{i:02}");
        let nome_rot = format!("Rotina M2 {i:02}");
        sqlx::query(
            "INSERT INTO agenda_itens \
             (id, tipo, pessoa, slug, nome, cron_expr, fuso, criado_em, atualizado_em) \
             VALUES (?1, 'rotina_agente', 'ana@exemplo.com', ?2, ?3, '0 * * * *', 'UTC', ?4, ?4)",
        )
        .bind(&item_rot)
        .bind(&slug_rot)
        .bind(&nome_rot)
        .bind(agora - 1200)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO agenda_esperas_limite \
             (id, pessoa, sessao_id, item_id, provedor, conta_id, grupo_cota, motivo_limite, \
              volta_em, retomar_em, tentativas, max_tentativas, fencing_token, estado, criado_em, atualizado_em) \
             VALUES (?1, 'ana@exemplo.com', NULL, ?2, 'antigravity', ?3, 'gemini', 'limitado_5h', \
                     ?4, ?5, 0, 5, 0, 'aguardando', ?6, ?6)",
        )
        .bind(&esp_rot)
        .bind(&item_rot)
        .bind(&ct_a3)
        .bind(agora - 900)
        .bind(agora - 600 + i)
        .bind(agora - 1200)
        .execute(pool)
        .await
        .unwrap();
    }
    // Libera cota do `ct_a3` para a espera da sessão conseguir retomar.
    sqlx::query(
        "UPDATE agentes_cotas_estado SET estado_grupo = 'livre', volta_5h_em = NULL, volta_semanal_em = NULL, volta_efetiva_em = NULL \
          WHERE conta_id = ?1",
    )
    .bind(&ct_a3)
    .execute(pool)
    .await
    .unwrap();
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s_m2_sessao",
            &json!({
                "sessao": "s_m2_sessao",
                "no": "no-r3-c2",
                "dono_sessao": "ana@exemplo.com",
                "pasta": amb.pasta_trabalho,
                "estado": "parada_no_limite",
                "agente": "antigravity",
                "perfil": "p-a3-agy",
            }),
        )
        .unwrap();
    servico::agentes_contas::registrar_conta_da_conversa(
        &amb.srv,
        "s_m2_sessao",
        "ana@exemplo.com",
        "no-r3-c2",
        "antigravity",
        &ct_a3,
        "padrao",
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agenda_esperas_limite \
         (id, pessoa, sessao_id, item_id, provedor, conta_id, grupo_cota, motivo_limite, \
          volta_em, retomar_em, tentativas, max_tentativas, fencing_token, estado, criado_em, atualizado_em) \
         VALUES ('esp_sess_m2', 'ana@exemplo.com', 's_m2_sessao', NULL, 'antigravity', ?1, 'gemini', 'limitado_5h', \
                 ?2, ?3, 0, 5, 0, 'aguardando', ?4, ?4)",
    )
    .bind(&ct_a3)
    .bind(agora - 180)
    .bind(agora - 10)
    .bind(agora - 240)
    .execute(pool)
    .await
    .unwrap();

    let proc_m2 = processar_esperas_limite_vencidas(&amb.srv).await;
    assert_eq!(
        proc_m2, 1,
        "M2-R2: espera de sessão deve ser processada mesmo atrás de 35 esperas de rotina vencidas"
    );
    let est_sess_m2: String =
        sqlx::query_scalar("SELECT estado FROM agenda_esperas_limite WHERE id = 'esp_sess_m2'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(est_sess_m2, "concluida");
    let rots_intactas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agenda_esperas_limite WHERE item_id IS NOT NULL AND estado = 'aguardando' AND tentativas = 0",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        rots_intactas, 35,
        "M2-R2: esperas de rotina devem permanecer aguardando intactas"
    );

    // --- M1-R2: fila FIFO serializada por `no_id` via `enfileirar_eventos_no` processa lotes em ordem estrita ---
    amb.srv.agentes.enfileirar_eventos_no(
        &amb.srv,
        "no-r3-c2",
        vec![json!({
            "nome": "conta.estado",
            "dados": { "perfil": "p-a3-agy", "autenticado": false, "falta_login": true }
        })],
    );
    amb.srv.agentes.enfileirar_eventos_no(
        &amb.srv,
        "no-r3-c2",
        vec![json!({
            "nome": "conta.estado",
            "dados": { "perfil": "p-a3-agy", "autenticado": true }
        })],
    );
    let mut est_fifo = String::new();
    for _ in 0..80 {
        est_fifo = sqlx::query_scalar(
            "SELECT estado_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-r3-c2'",
        )
        .bind(&ct_a3)
        .fetch_one(pool)
        .await
        .unwrap();
        if est_fifo == "pronto" {
            // Dá um breve tick e garante que a ordem 1->2 não inverteu para `sem_login`.
            tokio::time::sleep(Duration::from_millis(50)).await;
            est_fifo = sqlx::query_scalar(
                "SELECT estado_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-r3-c2'",
            )
            .bind(&ct_a3)
            .fetch_one(pool)
            .await
            .unwrap();
            if est_fifo == "pronto" {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        est_fifo, "pronto",
        "M1-R2: enfileirar_eventos_no deve processar lotes do mesmo nó em ordem estrita FIFO"
    );
}

// =========================================================================
// Regressão Rodada R4 (R1/2 -> R2/2): S4, H5, H6, H7, H8, H13(2), X6
// =========================================================================

#[tokio::test]
async fn r4_s4_h5_h6_h7_h8_h13_x6_regressao_c2() {
    let amb = Ambiente::novo().await;
    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();

    let soltar_falha = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let soltar_falha_c = soltar_falha.clone();
    let recusar_perfil = Arc::new(Mutex::new(Option::<String>::None));
    let recusar_perfil_c = recusar_perfil.clone();

    let log_no = amb
        .registrar_no("no-r4-c2", "ana@exemplo.com", &[], move |nome, dados| {
            if nome == "fila.soltar" && soltar_falha_c.load(std::sync::atomic::Ordering::SeqCst) {
                return json!({ "ok": false, "erro": { "codigo": "no.interno", "mensagem": "falha simulada" } });
            }
            if nome == "sessao.trocar_perfil"
                && let Some(ref alvo_rec) = *recusar_perfil_c.lock().unwrap()
                && dados["perfil"].as_str() == Some(alvo_rec.as_str())
            {
                return json!({ "ok": false, "erro": { "codigo": "perfil.invalido", "mensagem": "perfil quebrado" } });
            }
            json!({ "ok": true, "resultado": { "ok": true } })
        })
        .await;

    let ct_a = "ct_r4_c2_a".to_owned();
    let ct_b = "ct_r4_c2_b".to_owned();
    let ct_c = "ct_r4_c2_c".to_owned();
    amb.inserir_conta_pronta(
        &ct_a,
        "pessoal",
        Some("ana@exemplo.com"),
        "antigravity",
        "AGY R4 A",
        "dono",
        "no-r4-c2",
        "p-r4-a",
    )
    .await;
    amb.inserir_conta_pronta(
        &ct_b,
        "pessoal",
        Some("ana@exemplo.com"),
        "antigravity",
        "AGY R4 B",
        "dono",
        "no-r4-c2",
        "p-r4-b",
    )
    .await;
    amb.inserir_conta_pronta(
        &ct_c,
        "pessoal",
        Some("ana@exemplo.com"),
        "antigravity",
        "AGY R4 C",
        "dono",
        "no-r4-c2",
        "p-r4-c",
    )
    .await;

    // Configura fila `[A, B, C]` com troca automática e espera no limite.
    let r_fila = req(
        amb.porta,
        "PUT",
        "/api/v1/config/agentes/fila",
        TOK_ANA,
        Some(&json!({
            "troca_automatica": true,
            "retornar_a_primaria": false,
            "esperar_no_limite": true,
            "aviso_troca_versao": "troca-1",
            "itens": [
                { "conta_id": ct_a, "posicao": 1, "entra": true },
                { "conta_id": ct_b, "posicao": 2, "entra": true },
                { "conta_id": ct_c, "posicao": 3, "entra": true }
            ]
        })),
    )
    .await;
    assert_eq!(r_fila.status, 200, "fila R4: {}", r_fila.texto());

    // --- H6(1): `uso_pct = 100%` sem `volta_em` com `volta_5h_em` expirado NÃO deixa conta livre ---
    amb.emitir_evento(
        "no-r4-c2",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-r4-a",
                "tipo": "uso",
                "grupo_cota": "gemini",
                "janela": "5h",
                "uso_pct": 10.0,
                "medido_em": agora - 4000
            }
        }),
    )
    .await;
    sqlx::query(
        "UPDATE agentes_cotas_estado SET volta_5h_em = ?1, volta_efetiva_em = ?1 \
          WHERE conta_id = ?2 AND grupo_cota = 'gemini'",
    )
    .bind(agora - 2000)
    .bind(&ct_a)
    .execute(pool)
    .await
    .unwrap();
    amb.emitir_evento(
        "no-r4-c2",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-r4-a",
                "tipo": "uso",
                "grupo_cota": "gemini",
                "janela": "5h",
                "uso_pct": 100.0
            }
        }),
    )
    .await;
    let (est_h6_1, vef_h6_1): (String, Option<i64>) = sqlx::query_as(
        "SELECT estado_grupo, volta_efetiva_em FROM agentes_cotas_estado \
          WHERE conta_id = ?1 AND grupo_cota = 'gemini'",
    )
    .bind(&ct_a)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(est_h6_1, "limitado_5h");
    assert!(
        vef_h6_1.is_some_and(|v| v > agora),
        "H6(1): 100% sem volta_em jamais pode reaproveitar volta_5h_em expirado: {vef_h6_1:?}"
    );

    // --- H6(2): evento `limitado_5h` com `volta_em <= agora` aplica fallback futuro ---
    amb.emitir_evento(
        "no-r4-c2",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-r4-a",
                "tipo": "limitado_5h",
                "grupo_cota": "claude_gpt",
                "volta_em": agora - 5,
                "medido_em": agora
            }
        }),
    )
    .await;
    let (est_h6_2, vef_h6_2): (String, Option<i64>) = sqlx::query_as(
        "SELECT estado_grupo, volta_efetiva_em FROM agentes_cotas_estado \
          WHERE conta_id = ?1 AND grupo_cota = 'claude_gpt'",
    )
    .bind(&ct_a)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(est_h6_2, "limitado_5h");
    assert!(
        vef_h6_2.is_some_and(|v| v > agora),
        "H6(2): limitado_5h com volta_em <= agora deve aplicar fallback futuro: {vef_h6_2:?}"
    );

    // --- H6(3): `/usage` sem `medido_em` após `erro_turno` vigente NÃO derruba `limitado_5h` ---
    amb.emitir_evento(
        "no-r4-c2",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-r4-a",
                "tipo": "uso",
                "grupo_cota": "claude_gpt",
                "janela": "5h",
                "uso_pct": 15.0,
                "fonte": "leitura_uso"
            }
        }),
    )
    .await;
    let est_h6_3: String = sqlx::query_scalar(
        "SELECT estado_grupo FROM agentes_cotas_estado WHERE conta_id = ?1 AND grupo_cota = 'claude_gpt'",
    )
    .bind(&ct_a)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        est_h6_3, "limitado_5h",
        "H6(3): /usage sem medido_em não pode derrubar erro_turno vigente"
    );

    // --- H7(3): failover itera por `[B_quebrada, C_saudavel]` quando 1ª candidata falha no nó ---
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-r4-h7",
            &json!({
                "sessao": "s-r4-h7",
                "no": "no-r4-c2",
                "dono_sessao": "ana@exemplo.com",
                "pasta": amb.pasta_trabalho,
                "estado": "rodando",
                "agente": "antigravity",
                "perfil": "p-r4-a",
                "modelo": "gemini-2.5-pro",
            }),
        )
        .unwrap();
    servico::agentes_contas::registrar_conta_da_conversa(
        &amb.srv,
        "s-r4-h7",
        "ana@exemplo.com",
        "no-r4-c2",
        "antigravity",
        &ct_a,
        "padrao",
    )
    .await
    .unwrap();
    *recusar_perfil.lock().unwrap() = Some("p-r4-b".to_owned());
    log_no.lock().unwrap().clear();
    amb.emitir_evento(
        "no-r4-c2",
        json!({
            "nome": "limite",
            "sessao": "s-r4-h7",
            "dados": {
                "perfil": "p-r4-a",
                "tipo": "limitado_5h",
                "grupo_cota": "gemini",
                "volta_em": agora + 1800
            }
        }),
    )
    .await;
    let mut cid_h7 = String::new();
    for _ in 0..80 {
        cid_h7 = sqlx::query_scalar(
            "SELECT conta_id FROM agentes_contas_conversas WHERE sessao_id = 's-r4-h7'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if cid_h7 == ct_c {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        cid_h7, ct_c,
        "H7(3): failover deve pular candidata B que falhou no nó e eleger C saudável"
    );
    *recusar_perfil.lock().unwrap() = None;

    // --- H7(1): evento `limite` atrasado da conta antiga A após sessão já estar em C não sobrescreve nem cria espera ---
    amb.emitir_evento(
        "no-r4-c2",
        json!({
            "nome": "limite",
            "sessao": "s-r4-h7",
            "dados": {
                "perfil": "p-r4-a",
                "tipo": "limitado_5h",
                "grupo_cota": "gemini",
                "volta_em": agora + 1900
            }
        }),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let cid_h7_pos: String = sqlx::query_scalar(
        "SELECT conta_id FROM agentes_contas_conversas WHERE sessao_id = 's-r4-h7'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        cid_h7_pos, ct_c,
        "H7(1): evento atrasado de A não pode sobrescrever conta C"
    );
    let esp_h7: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agenda_esperas_limite WHERE sessao_id = 's-r4-h7' AND estado = 'aguardando'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        esp_h7, 0,
        "H7(1): evento atrasado de A não pode criar espera órfã"
    );

    // --- H8(1): PUT /api/v1/sessoes/{s}/conta cancela espera ativa e limpa tentativas da parada ---
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-r4-h8",
            &json!({
                "sessao": "s-r4-h8",
                "no": "no-r4-c2",
                "dono_sessao": "ana@exemplo.com",
                "pasta": amb.pasta_trabalho,
                "estado": "livre",
                "agente": "antigravity",
                "perfil": "p-r4-b",
            }),
        )
        .unwrap();
    servico::agentes_contas::registrar_conta_da_conversa(
        &amb.srv,
        "s-r4-h8",
        "ana@exemplo.com",
        "no-r4-c2",
        "antigravity",
        &ct_b,
        "padrao",
    )
    .await
    .unwrap();
    let esp_h8 = criar_espera_limite(
        &amb.srv,
        "ana@exemplo.com",
        Some("s-r4-h8"),
        None,
        "antigravity",
        &ct_b,
        "gemini",
        "limitado_5h",
        None,
        agora + 600,
        agora,
    )
    .await
    .unwrap()
    .unwrap();
    let et_h8: String =
        sqlx::query_scalar("SELECT etag FROM agentes_contas_conversas WHERE sessao_id = 's-r4-h8'")
            .fetch_one(pool)
            .await
            .unwrap();
    let r_h8 = req(
        amb.porta,
        "PUT",
        "/api/v1/sessoes/s-r4-h8/conta",
        TOK_ANA,
        Some(&json!({ "conta_id": ct_c, "etag_base": et_h8 })),
    )
    .await;
    assert_eq!(r_h8.status, 200, "H8 troca manual: {}", r_h8.texto());
    let est_esp_h8: String =
        sqlx::query_scalar("SELECT estado FROM agenda_esperas_limite WHERE id = ?1")
            .bind(&esp_h8)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        est_esp_h8, "cancelada_manual",
        "H8(1): troca manual de conta deve cancelar espera por limite ativa da sessão"
    );

    // --- H5: em `parada_no_limite`, se `fila.soltar` falhar, NÃO chama `sessao.enviar` e NÃO marca `concluida` ---
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-r4-h5",
            &json!({
                "sessao": "s-r4-h5",
                "no": "no-r4-c2",
                "dono_sessao": "ana@exemplo.com",
                "pasta": amb.pasta_trabalho,
                "estado": "parada_no_limite",
                "agente": "antigravity",
                "perfil": "p-r4-c",
            }),
        )
        .unwrap();
    servico::agentes_contas::registrar_conta_da_conversa(
        &amb.srv,
        "s-r4-h5",
        "ana@exemplo.com",
        "no-r4-c2",
        "antigravity",
        &ct_c,
        "padrao",
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agenda_esperas_limite \
         (id, pessoa, sessao_id, item_id, provedor, conta_id, grupo_cota, motivo_limite, \
          volta_em, retomar_em, tentativas, max_tentativas, fencing_token, estado, criado_em, atualizado_em) \
         VALUES ('esp_r4_h5', 'ana@exemplo.com', 's-r4-h5', NULL, 'antigravity', ?1, 'gemini', 'limitado_5h', \
                 ?2, ?3, 0, 5, 0, 'aguardando', ?4, ?4)",
    )
    .bind(&ct_c)
    .bind(agora - 180)
    .bind(agora - 10)
    .bind(agora - 240)
    .execute(pool)
    .await
    .unwrap();
    soltar_falha.store(true, std::sync::atomic::Ordering::SeqCst);
    log_no.lock().unwrap().clear();
    let _ = processar_esperas_limite_vencidas(&amb.srv).await;
    let est_h5: String =
        sqlx::query_scalar("SELECT estado FROM agenda_esperas_limite WHERE id = 'esp_r4_h5'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        est_h5, "aguardando",
        "H5: quando fila.soltar falha, espera deve continuar aguardando com backoff (nunca concluida)"
    );
    assert!(
        !log_no
            .lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "sessao.enviar"),
        "H5: quando fila.soltar falha em parada_no_limite, não pode disparar sessao.enviar com origem=aplicativo"
    );
    soltar_falha.store(false, std::sync::atomic::Ordering::SeqCst);

    // --- S4: espera na MESMA conta `ct_c` pausada antes de `retomar_em` NÃO retoma ---
    sqlx::query(
        "UPDATE agentes_contas SET pausada = 1, estado_conta = 'pausada' WHERE conta_id = ?1",
    )
    .bind(&ct_c)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE agenda_esperas_limite SET volta_em = ?1 - 200, retomar_em = ?1, ultimo_disparo_em = ?2 WHERE id = 'esp_r4_h5'",
    )
    .bind(agora - 5)
    .bind(agora - 300)
    .execute(pool)
    .await
    .unwrap();
    log_no.lock().unwrap().clear();
    let _ = processar_esperas_limite_vencidas(&amb.srv).await;
    assert!(
        !log_no
            .lock()
            .unwrap()
            .iter()
            .any(|c| matches!(c["nome"].as_str(), Some("fila.soltar" | "sessao.enviar"))),
        "S4: espera na mesma conta pausada jamais pode disparar fila.soltar/sessao.enviar"
    );

    // --- X6: DELETE /agenda/esperas/limite/{id} por terceiro retorna 404 antes de idempotência ---
    let r_x6_esp = req(
        amb.porta,
        "DELETE",
        "/api/v1/agenda/esperas/limite/esp_r4_h5",
        TOK_BIA,
        None,
    )
    .await;
    assert_eq!(
        r_x6_esp.status,
        404,
        "X6 espera de terceiro: {}",
        r_x6_esp.texto()
    );

    // --- H13(2): token de serviço com `agentes:limites:ler` bloqueado se pessoa suspensa ou `so_apps` ---
    let r_svc_ok = req(
        amb.porta,
        "GET",
        "/api/v1/agentes/limites?incluir_esperas=1",
        TOK_SVC_ANA,
        None,
    )
    .await;
    assert_eq!(r_svc_ok.status, 200, "H13(2) ativa: {}", r_svc_ok.texto());

    sqlx::query(
        "UPDATE auth_contas SET estado = 'suspensa', desativado_em = ?1 WHERE pessoa = 'ana@exemplo.com'",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    let r_svc_susp = req(
        amb.porta,
        "GET",
        "/api/v1/agentes/limites?incluir_esperas=1",
        TOK_SVC_ANA,
        None,
    )
    .await;
    assert_eq!(
        r_svc_susp.status,
        403,
        "H13(2): token de serviço de conta suspensa não pode ler /agentes/limites: {}",
        r_svc_susp.texto()
    );

    // Testa também token de serviço de conta `so_apps` (`TOK_SVC_LIM` -> `adm@exemplo.com`, sem contas pessoais).
    // Promove `bia@exemplo.com` antes para não disparar o gatilho `conta.ultimo_administrador`.
    sqlx::query("UPDATE auth_contas SET papel = 'administrador' WHERE pessoa = 'bia@exemplo.com'")
        .execute(pool)
        .await
        .unwrap();
    // Desde a 049, `trg_auth_contas_rebaixamento_so_apps` recusa `so_apps` em quem ainda tem
    // vínculo (membro de área, autorizado ou dono de usuário do SO em nó): solta os vínculos do
    // `adm` antes, como o fluxo de rebaixamento faz.
    for sql in [
        "DELETE FROM areas_membros WHERE pessoa = 'adm@exemplo.com'",
        "DELETE FROM nos_autorizados_so WHERE pessoa = 'adm@exemplo.com'",
        "UPDATE nos_usuarios_so SET revogado_em = ?1 WHERE dono_pessoa = 'adm@exemplo.com' AND revogado_em IS NULL",
    ] {
        sqlx::query(sql).bind(agora).execute(pool).await.unwrap();
    }
    sqlx::query(
        "UPDATE auth_contas SET papel = 'usuario', escopo_acesso = 'so_apps' WHERE pessoa = 'adm@exemplo.com'",
    )
    .execute(pool)
    .await
    .unwrap();
    let r_svc_soapps = req(
        amb.porta,
        "GET",
        "/api/v1/agentes/limites?incluir_esperas=1",
        TOK_SVC_LIM,
        None,
    )
    .await;
    assert_eq!(
        r_svc_soapps.status,
        403,
        "H13(2): token de serviço de conta so_apps não pode ler /agentes/limites: {}",
        r_svc_soapps.texto()
    );
    // O 403 é o do `so_apps` (e não de outra recusa, como a falta de área).
    assert!(
        r_svc_soapps.texto().contains("acesso.so_apps"),
        "{}",
        r_svc_soapps.texto()
    );
}

#[tokio::test]
async fn sem_cota_total_dispara_aviso_critico_no_sino_e_sinaliza_em_limites() {
    let amb = Ambiente::novo().await;
    let _log = amb
        .registrar_no("no-ana", "ana@exemplo.com", &[], |_, _| json!({}))
        .await;
    let pool = amb.srv.banco.pool_nucleo();
    let agora = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    amb.inserir_conta_pronta(
        "ct_ana_claude",
        "pessoal",
        Some("ana@exemplo.com"),
        "claude",
        "Ana Claude",
        "dono",
        "no-ana",
        "p-claude",
    )
    .await;
    amb.inserir_conta_pronta(
        "ct_ana_grok",
        "pessoal",
        Some("ana@exemplo.com"),
        "grok",
        "Ana Grok",
        "dono",
        "no-ana",
        "p-grok",
    )
    .await;

    // Com contas livres, sem_cota_total = false e nenhum aviso no sino.
    let r0 = req(amb.porta, "GET", "/api/v1/agentes/limites", TOK_ANA, None).await;
    assert_eq!(r0.status, 200);
    assert_eq!(r0.json()["sem_cota_total"], Value::Bool(false));

    // Esgota só a primeira conta -> ainda tem Grok livre -> sem aviso crítico.
    servico::agentes_limites::processar_evento_limite(
        &amb.srv,
        "no-ana",
        &json!({
            "dados": {
                "perfil": "p-claude",
                "tipo": "limitado_5h",
                "uso_pct": 100.0,
                "volta_em": agora + 1200,
            }
        }),
    )
    .await;
    let r1 = req(amb.porta, "GET", "/api/v1/agentes/limites", TOK_ANA, None).await;
    assert_eq!(r1.json()["sem_cota_total"], Value::Bool(false));
    let qtd_antes: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM avisos_central WHERE destinatario = 'ana@exemplo.com' AND chave_dedupe = 'sem_cota_total:ana@exemplo.com'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(qtd_antes, 0);

    // Esgota a segunda (última) conta -> sem_cota_total = true e grava aviso crítico no sino!
    servico::agentes_limites::processar_evento_limite(
        &amb.srv,
        "no-ana",
        &json!({
            "dados": {
                "perfil": "p-grok",
                "tipo": "credito_aparte",
            }
        }),
    )
    .await;
    let r2 = req(amb.porta, "GET", "/api/v1/agentes/limites", TOK_ANA, None).await;
    assert_eq!(r2.json()["sem_cota_total"], Value::Bool(true));
    assert_eq!(r2.json()["proxima_volta_em"], json!(agora + 1200));

    let aviso: Option<(String, String, String)> = sqlx::query_as(
        "SELECT gravidade, titulo, rota_destino FROM avisos_central \
          WHERE destinatario = 'ana@exemplo.com' AND chave_dedupe = 'sem_cota_total:ana@exemplo.com'",
    )
    .fetch_optional(pool)
    .await
    .unwrap();
    let (gravidade, titulo, rota) = aviso.expect("aviso crítico deve ter sido gravado no sino");
    assert_eq!(gravidade, "critico");
    assert_eq!(titulo, "Sem cota de IA disponível em nenhuma conta");
    assert_eq!(rota, "/config/agentes");

    // Reconciliação de uso liberando a conta Claude -> sem_cota_total volta a false.
    servico::agentes_limites::processar_evento_limite(
        &amb.srv,
        "no-ana",
        &json!({
            "dados": {
                "perfil": "p-claude",
                "tipo": "uso",
                "janela": "5h",
                "uso_pct": 12.0,
                "medido_em": agora + 10,
            }
        }),
    )
    .await;
    let r3 = req(amb.porta, "GET", "/api/v1/agentes/limites", TOK_ANA, None).await;
    assert_eq!(r3.json()["sem_cota_total"], Value::Bool(false));
}

// =========================================================================
// : Estratégia de fila `renova_primeiro` (e demais opções):
// API GET/PUT, abertura automática e failover no limite
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn estrategia_fila_renova_primeiro_abertura_failover_e_api() {
    let amb = Ambiente::novo().await;
    let seq_sessao = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let seq_cl = seq_sessao.clone();
    let comandos_no = amb
        .registrar_no(
            "no-ana",
            "ana@exemplo.com",
            &["adm@exemplo.com"],
            move |nome, dados| match nome {
                "sessao.abrir" => {
                    let n = seq_cl.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                    json!({ "sessao": format!("s-rp-{n}") })
                }
                "perfil.criar" => json!({ "ok": true }),
                "perfil.conferir" => json!({ "autenticado": true, "isolamento": "ok" }),
                "sessao.trocar_perfil" => json!({ "ok": true, "perfil": dados["perfil"] }),
                _ => json!({}),
            },
        )
        .await;

    for (cid, apelido, perfil) in [
        ("ct_rp_longe", "AGY Longe", "p-rp-longe"),
        ("ct_rp_perto_sem5h", "AGY Perto Sem 5h", "p-rp-p-sem5h"),
        ("ct_rp_perto_com5h", "AGY Perto Com 5h", "p-rp-p-com5h"),
        ("ct_rp_expirada", "AGY Expirada", "p-rp-exp"),
    ] {
        amb.inserir_conta_pronta(
            cid,
            "pessoal",
            Some("ana@exemplo.com"),
            "antigravity",
            apelido,
            "dono",
            "no-ana",
            perfil,
        )
        .await;
    }

    let pool = amb.srv.banco.pool_nucleo();
    let agora = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    // Define `ct_rp_longe` como padrão para provar que `renova_primeiro` vence o padrão na abertura.
    sqlx::query(
        "INSERT INTO agentes_contas_padrao (pessoa, provedor, conta_id, definida_em) \
         VALUES ('ana@exemplo.com', 'antigravity', 'ct_rp_longe', ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    // Popula cotas do grupo `gemini`:
    // - `ct_rp_longe`: 5% semanal, renova em 150 h (posição 1 — seria a escolhida em `menor_uso` e `ordem_fila`)
    // - `ct_rp_perto_sem5h`: 53% semanal, renova em 137 h, sem janela 5 h ativa (posição 2)
    // - `ct_rp_perto_com5h`: 65% semanal, renova em 137 h, 5 h renova em 4 h (posição 3 — DEVE vencer!)
    // - `ct_rp_expirada`: `volta_semanal_em` no passado (`agora - 3600`) → já virou, sem relógio ativo (posição 4)
    for (cid, u5, v5, us, vs) in [
        (
            "ct_rp_longe",
            0.0_f64,
            None,
            5.0_f64,
            Some(agora + 150 * 3600),
        ),
        (
            "ct_rp_perto_sem5h",
            0.0,
            None,
            53.0,
            Some(agora + 137 * 3600),
        ),
        (
            "ct_rp_perto_com5h",
            1.0,
            Some(agora + 4 * 3600),
            65.0,
            Some(agora + 137 * 3600),
        ),
        ("ct_rp_expirada", 0.0, None, 100.0, Some(agora - 3600)),
    ] {
        sqlx::query(
            "UPDATE agentes_cotas_estado \
                SET uso_5h_pct = ?1, volta_5h_em = ?2, uso_semanal_pct = ?3, volta_semanal_em = ?4, \
                    estado_grupo = 'livre' \
              WHERE conta_id = ?5 AND grupo_cota = 'gemini'",
        )
        .bind(u5)
        .bind(v5)
        .bind(us)
        .bind(vs)
        .bind(cid)
        .execute(pool)
        .await
        .unwrap();
    }

    // 1. Padrão inicial em GET /api/v1/config/agentes/contas é `renova_primeiro`.
    let r_get0 = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_get0.status, 200, "get inicial: {}", r_get0.texto());
    assert_eq!(r_get0.json()["fila"]["estrategia"], "renova_primeiro");

    // 2. PUT rejeita estratégia desconhecida com 400.
    let r_inv = req(
        amb.porta,
        "PUT",
        "/api/v1/config/agentes/fila",
        TOK_ANA,
        Some(&json!({
            "troca_automatica": true,
            "aviso_troca_versao": "troca-1",
            "estrategia": "qualquer_coisa",
            "itens": [{ "conta_id": "ct_rp_longe", "posicao": 1, "entra": true }]
        })),
    )
    .await;
    assert_eq!(r_inv.status, 400, "estrategia invalida: {}", r_inv.texto());

    // 3. PUT grava `estrategia: "renova_primeiro"` e devolve no corpo.
    let r_put1 = req(
        amb.porta,
        "PUT",
        "/api/v1/config/agentes/fila",
        TOK_ANA,
        Some(&json!({
            "troca_automatica": true,
            "retornar_a_primaria": false,
            "esperar_no_limite": true,
            "aviso_troca_versao": "troca-1",
            "estrategia": "renova_primeiro",
            "itens": [
                { "conta_id": "ct_rp_longe", "posicao": 1, "entra": true },
                { "conta_id": "ct_rp_perto_sem5h", "posicao": 2, "entra": true },
                { "conta_id": "ct_rp_perto_com5h", "posicao": 3, "entra": true },
                { "conta_id": "ct_rp_expirada", "posicao": 4, "entra": true }
            ]
        })),
    )
    .await;
    assert_eq!(
        r_put1.status,
        200,
        "put renova_primeiro: {}",
        r_put1.texto()
    );
    assert_eq!(r_put1.json()["fila"]["estrategia"], "renova_primeiro");
    let etag1 = r_put1.json()["fila"]["etag"].as_str().unwrap().to_owned();

    // Omitir `estrategia` no PUT seguinte preserva `renova_primeiro`.
    let r_put2 = req(
        amb.porta,
        "PUT",
        "/api/v1/config/agentes/fila",
        TOK_ANA,
        Some(&json!({
            "troca_automatica": true,
            "retornar_a_primaria": false,
            "esperar_no_limite": true,
            "etag_base": etag1,
            "itens": [
                { "conta_id": "ct_rp_longe", "posicao": 1, "entra": true },
                { "conta_id": "ct_rp_perto_sem5h", "posicao": 2, "entra": true },
                { "conta_id": "ct_rp_perto_com5h", "posicao": 3, "entra": true },
                { "conta_id": "ct_rp_expirada", "posicao": 4, "entra": true }
            ]
        })),
    )
    .await;
    assert_eq!(r_put2.status, 200, "put sem estrategia: {}", r_put2.texto());
    assert_eq!(r_put2.json()["fila"]["estrategia"], "renova_primeiro");
    let etag2 = r_put2.json()["fila"]["etag"].as_str().unwrap().to_owned();

    // 4. Abertura automática (sem `conta_id`) com `renova_primeiro` escolhe `ct_rp_perto_com5h`!
    let r_ab1 = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&json!({
            "no": "no-ana",
            "agente": "antigravity",
            "pasta": amb.pasta_trabalho,
            "modo": { "classe": "automatico" },
            "modelo": "gemini-2.5-pro"
        })),
    )
    .await;
    assert_eq!(
        r_ab1.status,
        200,
        "abrir renova_primeiro: {}",
        r_ab1.texto()
    );
    let conta_ab1: String = sqlx::query_scalar(
        "SELECT conta_id FROM agentes_contas_conversas WHERE sessao_id = 's-rp-1'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        conta_ab1, "ct_rp_perto_com5h",
        "abertura com renova_primeiro deve escolher a que renova semanal antes e tem 5h ativa"
    );

    // 5. Failover em `ct_rp_perto_com5h` (`limitado_5h`) escolhe `ct_rp_perto_sem5h` (137h < 150h de `ct_rp_longe`, mesmo 53% > 5%!).
    comandos_no.lock().unwrap().clear();
    amb.emitir_evento(
        "no-ana",
        json!({
            "nome": "limite",
            "sessao": "s-rp-1",
            "dados": {
                "perfil": "p-rp-p-com5h",
                "tipo": "limitado_5h",
                "grupo_cota": "gemini",
                "uso_pct": 100.0,
                "volta_em": agora + 3600,
                "fonte": "erro_turno"
            }
        }),
    )
    .await;
    let mut conta_pos_failover = String::new();
    let mut escolha_pos = String::new();
    for _ in 0..80 {
        let row: (String, String) = sqlx::query_as(
            "SELECT conta_id, escolha FROM agentes_contas_conversas WHERE sessao_id = 's-rp-1'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        conta_pos_failover = row.0;
        escolha_pos = row.1;
        if conta_pos_failover == "ct_rp_perto_sem5h" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        conta_pos_failover, "ct_rp_perto_sem5h",
        "failover com renova_primeiro deve escolher a próxima que renova antes (137h), não menor uso (5%)"
    );
    assert_eq!(escolha_pos, "contingencia");
    let trocas: Vec<String> = comandos_no
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c["nome"] == "sessao.trocar_perfil")
        .filter_map(|c| c["dados"]["perfil"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(trocas, ["p-rp-p-sem5h"]);

    // 6. Troca para `ordem_fila`: nova abertura escolhe posição 1 (`ct_rp_longe`).
    let r_put3 = req(
        amb.porta,
        "PUT",
        "/api/v1/config/agentes/fila",
        TOK_ANA,
        Some(&json!({
            "troca_automatica": true,
            "retornar_a_primaria": false,
            "esperar_no_limite": true,
            "estrategia": "ordem_fila",
            "etag_base": etag2,
            "itens": [
                { "conta_id": "ct_rp_longe", "posicao": 1, "entra": true },
                { "conta_id": "ct_rp_perto_sem5h", "posicao": 2, "entra": true },
                { "conta_id": "ct_rp_perto_com5h", "posicao": 3, "entra": true },
                { "conta_id": "ct_rp_expirada", "posicao": 4, "entra": true }
            ]
        })),
    )
    .await;
    assert_eq!(r_put3.status, 200, "put ordem_fila: {}", r_put3.texto());
    let r_ab2 = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&json!({
            "no": "no-ana",
            "agente": "antigravity",
            "pasta": amb.pasta_trabalho,
            "modo": { "classe": "automatico" },
            "modelo": "gemini-2.5-pro"
        })),
    )
    .await;
    assert_eq!(r_ab2.status, 200, "abrir ordem_fila: {}", r_ab2.texto());
    let conta_ab2: String = sqlx::query_scalar(
        "SELECT conta_id FROM agentes_contas_conversas WHERE sessao_id = 's-rp-2'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        conta_ab2, "ct_rp_longe",
        "abertura com ordem_fila deve respeitar a posição 1 da fila"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failover_fable_limitado_modelo_sem_reserva_troca_e_retoma() {
    let amb = Ambiente::novo().await;
    let comandos_no = amb
        .registrar_no(
            "no-fable",
            "ana@exemplo.com",
            &["adm@exemplo.com"],
            |nome, dados| match nome {
                "sessao.abrir" => json!({ "sessao": "s-fable-1" }),
                "sessao.definir" => json!({ "ok": true, "modelo": dados["modelo"] }),
                "fila.soltar" => json!({ "ok": true, "resultado": { "liberados": 0 } }),
                "sessao.enviar" => json!({ "ok": true, "situacao": "enviado" }),
                _ => json!({ "ok": true }),
            },
        )
        .await;

    amb.inserir_conta_pronta(
        "ct_claude_fable",
        "pessoal",
        Some("ana@exemplo.com"),
        "claude",
        "Claude 1",
        "dono",
        "no-fable",
        "p-claude-1",
    )
    .await;

    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    sqlx::query(
        "INSERT INTO agentes_fila_config \
         (pessoa, troca_automatica, retornar_a_primaria, esperar_no_limite, aviso_troca_versao, aviso_troca_aceito_em, etag, atualizado_em) \
         VALUES ('ana@exemplo.com', 1, 0, 1, 'troca-1', ?1, 'etag-fable-1', ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    let r_ab = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&json!({
            "no": "no-fable",
            "agente": "claude",
            "conta_id": "ct_claude_fable",
            "pasta": amb.pasta_trabalho,
            "modo": { "classe": "automatico" },
            "modelo": "claude-fable"
        })),
    )
    .await;
    assert_eq!(r_ab.status, 200, "{}", r_ab.texto());

    amb.emitir_evento(
        "no-fable",
        json!({
            "nome": "limite",
            "sessao": "s-fable-1",
            "dados": {
                "perfil": "p-claude-1",
                "tipo": "limitado_modelo",
                "grupo_cota": "padrao",
                "modelo": "claude-fable",
                "volta_em": agora + 3600,
                "fonte": "erro_turno"
            }
        }),
    )
    .await;

    let mut achou_retomada = false;
    for _ in 0..100 {
        let pronto = {
            let log = comandos_no.lock().unwrap();
            let definiu = log.iter().any(|c| {
                c["nome"] == "sessao.definir"
                    && c["dados"]["sessao"] == "s-fable-1"
                    && c["dados"]["modelo"] == "sonnet"
            });
            let soltou = log
                .iter()
                .any(|c| c["nome"] == "fila.soltar" && c["dados"]["sessao"] == "s-fable-1");
            let enviou = log.iter().any(|c| {
                c["nome"] == "sessao.enviar"
                    && c["dados"]["sessao"] == "s-fable-1"
                    && c["dados"]["origem"] == "aplicativo"
            });
            definiu && soltou && enviou
        };
        if pronto {
            achou_retomada = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        achou_retomada,
        "failover Fable sem reserva deve trocar para modelo fallback e retomar o turno: {:?}",
        *comandos_no.lock().unwrap()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failover_fable_limitado_modelo_troca_segunda_assinatura_fora_de_fila_itens_e_bloqueia_entra0_e_chave_api()
 {
    let amb = Ambiente::novo().await;
    let seq = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let seq_c = seq.clone();
    let comandos_no = amb
        .registrar_no(
            "no-fable-2",
            "ana@exemplo.com",
            &["adm@exemplo.com"],
            move |nome, dados| match nome {
                "sessao.abrir" => {
                    let n = seq_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                    json!({ "sessao": format!("s-fable2-{n}") })
                }
                "perfil.criar" => json!({ "ok": true }),
                "perfil.conferir" => json!({ "autenticado": true, "isolamento": "ok" }),
                "sessao.trocar_perfil" => json!({ "ok": true, "perfil": dados["perfil"] }),
                "sessao.definir" => json!({ "ok": true, "modelo": dados["modelo"] }),
                "fila.soltar" => json!({ "ok": true, "resultado": { "liberados": 0 } }),
                "sessao.enviar" => json!({ "ok": true, "situacao": "enviado" }),
                _ => json!({ "ok": true }),
            },
        )
        .await;

    amb.inserir_conta_pronta(
        "ct_fable_1",
        "pessoal",
        Some("ana@exemplo.com"),
        "claude",
        "Claude 1",
        "dono",
        "no-fable-2",
        "p-cl-1",
    )
    .await;
    amb.inserir_conta_pronta(
        "ct_fable_entra0",
        "pessoal",
        Some("ana@exemplo.com"),
        "claude",
        "Claude OptOut",
        "dono",
        "no-fable-2",
        "p-cl-0",
    )
    .await;
    amb.inserir_conta_pronta(
        "ct_fable_2",
        "pessoal",
        Some("ana@exemplo.com"),
        "claude",
        "Claude 2",
        "dono",
        "no-fable-2",
        "p-cl-2",
    )
    .await;

    // Cria também uma conta `chave_api` sem linha em `agentes_fila_itens`: jamais pode entrar automaticamente!
    let d_api = emitir_desafio_em(
        &amb.nucleo,
        "ana@exemplo.com",
        "titular_reauth",
        "agente_conta.criar",
        &json!({
            "provedor": "claude",
            "tipo": "chave_api",
            "escopo_conta": "pessoal",
            "no_id": "no-fable-2",
            "cobranca_aviso_versao": "cob-1"
        }),
    )
    .await;
    let r_api = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "claude",
            "tipo": "chave_api",
            "escopo_conta": "pessoal",
            "apelido": "Claude API Paga",
            "no_id": "no-fable-2",
            "chave": { "valor": "sk-ant-teste-bloqueio-chave-api-0000" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" },
            "desafio_id": d_api
        })),
    )
    .await;
    assert_eq!(r_api.status, 201, "{}", r_api.texto());
    let cid_api = r_api.json()["conta"]["conta_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let perfil_api = servico::agentes_contas::nome_perfil_para_conta(&cid_api);

    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();

    // `ct_fable_entra0` tem opt-out explícito `entra = 0`; `ct_fable_2` NÃO tem linha em `agentes_fila_itens`.
    sqlx::query(
        "INSERT INTO agentes_fila_itens (pessoa, conta_id, posicao, entra) \
         VALUES ('ana@exemplo.com', 'ct_fable_entra0', 1, 0)",
    )
    .execute(pool)
    .await
    .unwrap();

    // Sem linha em `agentes_fila_config` para Ana, mas com `empresa_config.troca_no_limite = '1'` ativo.
    sqlx::query(
        "INSERT INTO empresa_config (chave, valor, atualizado_em) \
         VALUES ('troca_no_limite', '1', ?1) \
         ON CONFLICT(chave) DO UPDATE SET valor = '1', atualizado_em = ?1",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    let r_ab = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&json!({
            "no": "no-fable-2",
            "agente": "claude",
            "conta_id": "ct_fable_1",
            "pasta": amb.pasta_trabalho,
            "modo": { "classe": "automatico" },
            "modelo": "claude-fable"
        })),
    )
    .await;
    assert_eq!(r_ab.status, 200, "{}", r_ab.texto());

    amb.emitir_evento(
        "no-fable-2",
        json!({
            "nome": "limite",
            "sessao": "s-fable2-1",
            "dados": {
                "perfil": "p-cl-1",
                "tipo": "limitado_modelo",
                "grupo_cota": "padrao",
                "modelo": "claude-fable",
                "volta_em": agora + 3600,
                "fonte": "erro_turno"
            }
        }),
    )
    .await;

    let mut trocou_para_2 = false;
    for _ in 0..100 {
        let cid_atual: Option<String> = sqlx::query_scalar(
            "SELECT conta_id FROM agentes_contas_conversas WHERE sessao_id = 's-fable2-1'",
        )
        .fetch_optional(pool)
        .await
        .unwrap();
        let pronto = {
            let log = comandos_no.lock().unwrap();
            let trocou = log.iter().any(|c| {
                c["nome"] == "sessao.trocar_perfil"
                    && c["dados"]["sessao"] == "s-fable2-1"
                    && c["dados"]["perfil"] == "p-cl-2"
            });
            let soltou = log
                .iter()
                .any(|c| c["nome"] == "fila.soltar" && c["dados"]["sessao"] == "s-fable2-1");
            let enviou = log.iter().any(|c| {
                c["nome"] == "sessao.enviar"
                    && c["dados"]["sessao"] == "s-fable2-1"
                    && c["dados"]["origem"] == "aplicativo"
            });
            trocou && soltou && enviou && cid_atual.as_deref() == Some("ct_fable_2")
        };
        if pronto {
            trocou_para_2 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        trocou_para_2,
        "deve trocar automaticamente para 2a assinatura elegível mesmo fora de agentes_fila_itens: {:?}",
        *comandos_no.lock().unwrap()
    );
    let log = comandos_no.lock().unwrap().clone();
    assert!(
        !log.iter().any(|c| {
            c["nome"] == "sessao.trocar_perfil"
                && (c["dados"]["perfil"] == "p-cl-0" || c["dados"]["perfil"] == perfil_api)
        }),
        "conta com entra=0 e conta chave_api sem entra=1 jamais podem entrar no failover: {log:?}"
    );

    // Quando existe linha explícita em `agentes_fila_config` com `troca_automatica = 0`, ela prevalece sobre `empresa_config`.
    sqlx::query(
        "INSERT INTO agentes_fila_config \
         (pessoa, troca_automatica, retornar_a_primaria, esperar_no_limite, aviso_troca_versao, aviso_troca_aceito_em, etag, atualizado_em) \
         VALUES ('ana@exemplo.com', 0, 0, 0, 'troca-1', ?1, 'etag-fable-off', ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    let r_ab2 = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&json!({
            "no": "no-fable-2",
            "agente": "claude",
            "conta_id": "ct_fable_1",
            "pasta": amb.pasta_trabalho,
            "modo": { "classe": "automatico" },
            "modelo": "claude-opus-4-6"
        })),
    )
    .await;
    assert_eq!(r_ab2.status, 200, "{}", r_ab2.texto());
    comandos_no.lock().unwrap().clear();
    amb.emitir_evento(
        "no-fable-2",
        json!({
            "nome": "limite",
            "sessao": "s-fable2-2",
            "dados": {
                "perfil": "p-cl-1",
                "tipo": "limitado_modelo",
                "grupo_cota": "padrao",
                "modelo": "claude-opus-4-6",
                "volta_em": agora + 3600,
                "fonte": "erro_turno"
            }
        }),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        comandos_no
            .lock()
            .unwrap()
            .iter()
            .all(|c| c["nome"] != "sessao.trocar_perfil" && c["nome"] != "sessao.definir"),
        "troca_automatica = 0 explícito em agentes_fila_config deve bloquear troca mesmo com empresa_config.troca_no_limite = 1"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failover_fable_limitado_modelo_sem_conta_livre_no_modelo_faz_fallback_passo_2c_e_retoma() {
    let amb = Ambiente::novo().await;
    let comandos_no = amb
        .registrar_no(
            "no-fable-p2c",
            "ana@exemplo.com",
            &["adm@exemplo.com"],
            |nome, dados| match nome {
                "sessao.abrir" => json!({ "sessao": "s-fable-p2c" }),
                "perfil.criar" => json!({ "ok": true }),
                "perfil.conferir" => json!({ "autenticado": true, "isolamento": "ok" }),
                "sessao.trocar_perfil" => json!({ "ok": true, "perfil": dados["perfil"] }),
                "sessao.definir" => json!({ "ok": true, "modelo": dados["modelo"] }),
                "fila.soltar" => json!({ "ok": true, "resultado": { "liberados": 0 } }),
                "sessao.enviar" => json!({ "ok": true, "situacao": "enviado" }),
                _ => json!({ "ok": true }),
            },
        )
        .await;

    amb.inserir_conta_pronta(
        "ct_p2c_1",
        "pessoal",
        Some("ana@exemplo.com"),
        "claude",
        "Claude P2C 1",
        "dono",
        "no-fable-p2c",
        "p-p2c-1",
    )
    .await;
    amb.inserir_conta_pronta(
        "ct_p2c_2",
        "pessoal",
        Some("ana@exemplo.com"),
        "claude",
        "Claude P2C 2",
        "dono",
        "no-fable-p2c",
        "p-p2c-2",
    )
    .await;

    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    sqlx::query(
        "INSERT INTO agentes_fila_config \
         (pessoa, troca_automatica, retornar_a_primaria, esperar_no_limite, aviso_troca_versao, aviso_troca_aceito_em, etag, atualizado_em) \
         VALUES ('ana@exemplo.com', 1, 0, 1, 'troca-1', ?1, 'etag-fable-p2c', ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    // Abre sessão em `ct_p2c_1` usando `claude-fable`.
    let r_ab = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&json!({
            "no": "no-fable-p2c",
            "agente": "claude",
            "conta_id": "ct_p2c_1",
            "pasta": amb.pasta_trabalho,
            "modo": { "classe": "automatico" },
            "modelo": "claude-fable"
        })),
    )
    .await;
    assert_eq!(r_ab.status, 200, "{}", r_ab.texto());

    // Marca `ct_p2c_2` também limitada em `claude-fable` (Passo 1 não tem nenhuma conta livre em Fable),
    // e limita o grupo `padrao` de `ct_p2c_1` em `limitado_5h` (para que Passo 2c não consiga usar `ct_p2c_1`
    // nem mesmo em `claude-sonnet-4-6`, tendo que usar `ct_p2c_2` com `claude-sonnet-4-6`).
    amb.emitir_evento(
        "no-fable-p2c",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-p2c-2",
                "tipo": "limitado_modelo",
                "grupo_cota": "padrao",
                "modelo": "claude-fable",
                "volta_em": agora + 3600,
                "fonte": "erro_turno"
            }
        }),
    )
    .await;
    amb.emitir_evento(
        "no-fable-p2c",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-p2c-1",
                "tipo": "limitado_5h",
                "grupo_cota": "padrao",
                "uso_pct": 100.0,
                "volta_em": agora + 3600,
                "fonte": "erro_turno"
            }
        }),
    )
    .await;

    // Agora a sessão em `ct_p2c_1` bate `limitado_modelo` em `claude-fable`.
    comandos_no.lock().unwrap().clear();
    amb.emitir_evento(
        "no-fable-p2c",
        json!({
            "nome": "limite",
            "sessao": "s-fable-p2c",
            "dados": {
                "perfil": "p-p2c-1",
                "tipo": "limitado_modelo",
                "grupo_cota": "padrao",
                "modelo": "claude-fable",
                "volta_em": agora + 3600,
                "fonte": "erro_turno"
            }
        }),
    )
    .await;

    let mut achou_p2c = false;
    for _ in 0..100 {
        let cid_atual: Option<String> = sqlx::query_scalar(
            "SELECT conta_id FROM agentes_contas_conversas WHERE sessao_id = 's-fable-p2c'",
        )
        .fetch_optional(pool)
        .await
        .unwrap();
        let pronto = {
            let log = comandos_no.lock().unwrap();
            let trocou = log.iter().any(|c| {
                c["nome"] == "sessao.trocar_perfil"
                    && c["dados"]["sessao"] == "s-fable-p2c"
                    && c["dados"]["perfil"] == "p-p2c-2"
            });
            let definiu = log.iter().any(|c| {
                c["nome"] == "sessao.definir"
                    && c["dados"]["sessao"] == "s-fable-p2c"
                    && c["dados"]["modelo"] == "sonnet"
            });
            let soltou = log
                .iter()
                .any(|c| c["nome"] == "fila.soltar" && c["dados"]["sessao"] == "s-fable-p2c");
            let enviou = log.iter().any(|c| {
                c["nome"] == "sessao.enviar"
                    && c["dados"]["sessao"] == "s-fable-p2c"
                    && c["dados"]["origem"] == "aplicativo"
            });
            trocou && definiu && soltou && enviou && cid_atual.as_deref() == Some("ct_p2c_2")
        };
        if pronto {
            achou_p2c = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        achou_p2c,
        "Passo 2c deve trocar para conta livre com modelo fallback sonnet e retomar turno: {:?}",
        *comandos_no.lock().unwrap()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failover_segue_ranking_exato_trocando_para_outro_motor_no_limite() {
    let amb = Ambiente::novo().await;
    let seq_ag = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seq_ag_c = Arc::clone(&seq_ag);
    let seq_cl = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seq_cl_c = Arc::clone(&seq_cl);
    let comandos_no = amb
        .registrar_no(
            "no-cross",
            "ana@exemplo.com",
            &["adm@exemplo.com"],
            move |nome, dados| match nome {
                "sessao.abrir" => {
                    if dados["agente"] == "antigravity" {
                        let n = seq_ag_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                        json!({ "sessao": format!("s-cross-ag-{n}"), "agente": "antigravity" })
                    } else {
                        let n = seq_cl_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                        json!({ "sessao": format!("s-cross-cl-{n}"), "agente": "claude" })
                    }
                }
                "sessao.definir" => json!({ "ok": true, "modelo": dados["modelo"] }),
                "sessao.fechar" => json!({ "ok": true }),
                "fila.soltar" => json!({ "ok": true, "resultado": { "liberados": 0 } }),
                "sessao.enviar" => json!({ "ok": true, "situacao": "enviado" }),
                _ => json!({ "ok": true }),
            },
        )
        .await;

    amb.inserir_conta_pronta(
        "ct_cross_cl",
        "pessoal",
        Some("ana@exemplo.com"),
        "claude",
        "Claude Cross",
        "dono",
        "no-cross",
        "p-cross-cl",
    )
    .await;
    amb.inserir_conta_pronta(
        "ct_cross_agy",
        "pessoal",
        Some("ana@exemplo.com"),
        "antigravity",
        "AGY Cross",
        "dono",
        "no-cross",
        "p-cross-agy",
    )
    .await;

    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    sqlx::query(
        "INSERT INTO agentes_fila_config \
         (pessoa, troca_automatica, retornar_a_primaria, esperar_no_limite, aviso_troca_versao, aviso_troca_aceito_em, etag, atualizado_em) \
         VALUES ('ana@exemplo.com', 1, 0, 1, 'troca-1', ?1, 'etag-cross', ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    // Mesmo com ct_cross_agy marcada `entra = 0` na fila, o fallback cross-motor deve encontrá-la ativa e livre.
    sqlx::query(
        "INSERT INTO agentes_fila_itens (pessoa, conta_id, posicao, entra) VALUES \
         ('ana@exemplo.com', 'ct_cross_cl', 1, 0), \
         ('ana@exemplo.com', 'ct_cross_agy', 2, 0)",
    )
    .execute(pool)
    .await
    .unwrap();

    let reserva_json = json!([
        { "agente": "antigravity", "modelo": "gemini-4-neon", "esforco": "high" },
        { "agente": "claude", "modelo": "sonnet", "esforco": "high" }
    ]);

    // 1) Sessão 1 abre em `claude` (`fable`, `sem_permissao`) com linha correspondente em `conversas`.
    let r_ab1 = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&json!({
            "no": "no-cross",
            "agente": "claude",
            "conta_id": "ct_cross_cl",
            "pasta": amb.pasta_trabalho,
            "modo": { "classe": "sem_permissao" },
            "modelo": "fable",
            "reserva": reserva_json
        })),
    )
    .await;
    assert_eq!(r_ab1.status, 200, "{}", r_ab1.texto());

    let agora_ms = agora.saturating_mul(1000);
    let conv_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, situacao_em, situacao_de, modelo_atual, ultima_atividade, \
         criado_em, atualizado_em) \
         VALUES ('ana@exemplo.com', 'claude', 's-cross-cl-1', 'Harness DeepSeek no corppane', \
         'so-infra/dev-infra', 'trabalho', 'ativa', 1, ?1, 'trabalhando', ?2, 'app', 'fable', ?2, ?2, ?2) RETURNING id",
    )
    .bind(&amb.pasta_trabalho)
    .bind(agora_ms)
    .fetch_one(pool)
    .await
    .unwrap();

    comandos_no.lock().unwrap().clear();
    amb.emitir_evento(
        "no-cross",
        json!({
            "nome": "limite",
            "sessao": "s-cross-cl-1",
            "dados": {
                "perfil": "p-cross-cl",
                "tipo": "limitado_modelo",
                "grupo_cota": "padrao",
                "modelo": "fable",
                "volta_em": agora + 7200,
                "fonte": "erro_turno"
            }
        }),
    )
    .await;

    let mut migrou = false;
    for _ in 0..120 {
        let row: (String, Option<String>, String, String) = sqlx::query_as(
            "SELECT agente, sessao, modelo_atual, sessoes_antes FROM conversas WHERE id = ?1",
        )
        .bind(conv_id)
        .fetch_one(pool)
        .await
        .unwrap();
        let (abriu_ag, fechou_cl) = {
            let log = comandos_no.lock().unwrap();
            let ab = log.iter().any(|c| {
                c["nome"] == "sessao.abrir"
                    && c["dados"]["agente"] == "antigravity"
                    && c["dados"]["modelo"] == "gemini-4-neon"
            });
            let fe = log
                .iter()
                .any(|c| c["nome"] == "sessao.fechar" && c["dados"]["sessao"] == "s-cross-cl-1");
            (ab, fe)
        };
        let avisou = amb
            .srv
            .banco
            .eventos_consumo_pessoa_desde("ana@exemplo.com", 0, 300)
            .unwrap()
            .iter()
            .any(|(_, nome, d)| {
                nome == "limite.troca_aplicada" && d["sessao_id"] == "s-cross-ag-1"
            });
        if row.0 == "antigravity"
            && row.1.as_deref() == Some("s-cross-ag-1")
            && row.2 == "gemini-4-neon"
            && row.3.contains("s-cross-cl-1")
            && abriu_ag
            && fechou_cl
            && avisou
        {
            migrou = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        migrou,
        "failover deveria abrir sessão no 1º item da reserva (antigravity/gemini-4-neon) e migrar conversa: {:?}",
        *comandos_no.lock().unwrap()
    );

    {
        let log = comandos_no.lock().unwrap();
        assert!(
            !log.iter().any(|c| c["nome"] == "sessao.definir"),
            "não deveria cair em claude/sonnet enquanto antigravity/gemini-4-neon está livre: {log:?}"
        );
        let ag_abrir = log
            .iter()
            .find(|c| c["nome"] == "sessao.abrir" && c["dados"]["agente"] == "antigravity")
            .unwrap();
        assert_eq!(ag_abrir["dados"]["esforco"], "high");
        assert_eq!(ag_abrir["dados"]["modo"]["classe"], "sem_permissao");
        assert_eq!(ag_abrir["dados"]["primeiro_pedido"]["origem"], "colega");
        assert!(
            log.iter()
                .any(|c| c["nome"] == "sessao.fechar" && c["dados"]["sessao"] == "s-cross-cl-1")
        );
    }

    let evs_p = amb
        .srv
        .banco
        .eventos_consumo_pessoa_desde("ana@exemplo.com", 0, 300)
        .unwrap();
    assert!(
        evs_p.iter().any(|(_, nome, d)| {
            nome == "limite.troca_aplicada"
                && d["sessao_id"] == "s-cross-ag-1"
                && d["sessao_anterior"] == "s-cross-cl-1"
                && d["provedor"] == "antigravity"
                && d["modelo"] == "gemini-4-neon"
                && d["motivo"] == "reserva_outro_agente"
        }),
        "esperado evento limite.troca_aplicada com motivo reserva_outro_agente: {evs_p:?}"
    );

    // 2) Com `ct_cross_agy` limitada em `gemini`, uma nova sessão em `claude/fable` pula
    // `antigravity/gemini-4-neon` e segue para o 2º item da reserva (`claude/sonnet`).
    amb.emitir_evento(
        "no-cross",
        json!({
            "nome": "limite",
            "dados": {
                "perfil": "p-cross-agy",
                "tipo": "limitado_semanal",
                "grupo_cota": "gemini",
                "uso_pct": 100.0,
                "volta_em": agora + 7200,
                "fonte": "erro_turno"
            }
        }),
    )
    .await;

    let r_ab2 = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&json!({
            "no": "no-cross",
            "agente": "claude",
            "conta_id": "ct_cross_cl",
            "pasta": amb.pasta_trabalho,
            "modo": { "classe": "sem_permissao" },
            "modelo": "fable",
            "reserva": reserva_json
        })),
    )
    .await;
    assert_eq!(r_ab2.status, 200, "{}", r_ab2.texto());

    comandos_no.lock().unwrap().clear();
    amb.emitir_evento(
        "no-cross",
        json!({
            "nome": "limite",
            "sessao": "s-cross-cl-2",
            "dados": {
                "perfil": "p-cross-cl",
                "tipo": "limitado_modelo",
                "grupo_cota": "padrao",
                "modelo": "fable",
                "volta_em": agora + 7200,
                "fonte": "erro_turno"
            }
        }),
    )
    .await;

    let mut definiu_sonnet = false;
    for _ in 0..100 {
        if comandos_no.lock().unwrap().iter().any(|c| {
            c["nome"] == "sessao.definir"
                && c["dados"]["sessao"] == "s-cross-cl-2"
                && c["dados"]["modelo"] == "sonnet"
        }) {
            definiu_sonnet = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        definiu_sonnet,
        "com antigravity limitada, deve cair para o próximo da reserva (claude/sonnet): {:?}",
        *comandos_no.lock().unwrap()
    );
}

#[tokio::test]
async fn cotas_ativas_preenche_medido_em_e_libera_limitado_janela_desconhecida() {
    let amb = Ambiente::novo().await;
    amb.registrar_no(
        "no-awjj",
        "ana@exemplo.com",
        &["adm@exemplo.com"],
        |nome, _dados| match nome {
            "perfil.conferir" => json!({
                "leituras": [
                    { "grupo_cota": "padrao", "janela": "5h", "uso_pct": 0.0 },
                    { "grupo_cota": "padrao", "janela": "semanal", "uso_pct": 4.0 }
                ],
                "versao": "1.0.0"
            }),
            _ => json!({ "ok": true }),
        },
    )
    .await;
    amb.inserir_conta_pronta(
        "ct_awjj_0123",
        "pessoal",
        Some("ana@exemplo.com"),
        "claude",
        "awjj",
        "dono",
        "no-awjj",
        "p-awjj",
    )
    .await;

    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    let t_err = agora - 3600 * 34;

    sqlx::query(
        "UPDATE agentes_cotas_estado \
            SET estado_grupo = 'limitado_5h', uso_5h_pct = 0.0, volta_5h_em = NULL, \
                uso_semanal_pct = 4.0, volta_semanal_em = ?1, volta_efetiva_em = ?2, \
                ultimo_erro_codigo = 'limitado_janela_desconhecida', \
                fonte_ultima_marca = 'erro_turno', marca_erro_em = ?3, \
                medido_5h_em = NULL, medido_semanal_em = ?4, medido_em = ?3, atualizado_em = ?3 \
          WHERE conta_id = 'ct_awjj_0123' AND grupo_cota = 'padrao'",
    )
    .bind(agora + 3600 * 24)
    .bind(agora - 10)
    .bind(t_err)
    .bind(t_err - 3600)
    .execute(pool)
    .await
    .unwrap();

    let alvo = servico::agentes_cotas_ativas::AlvoMedicao {
        conta_id: "ct_awjj_0123".to_owned(),
        no_id: "no-awjj".to_owned(),
        perfil: "p-awjj".to_owned(),
        provedor: "claude".to_owned(),
    };
    let desfecho = servico::agentes_cotas_ativas::medir_perfil(&amb.srv, &alvo, 10).await;
    assert_eq!(desfecho, servico::agentes_cotas_ativas::DesfechoMedicao::Ok);

    let (estado, cod, fonte, m5, ms): (String, String, String, Option<i64>, Option<i64>) =
        sqlx::query_as(
            "SELECT estado_grupo, ultimo_erro_codigo, fonte_ultima_marca, medido_5h_em, medido_semanal_em \
               FROM agentes_cotas_estado WHERE conta_id = 'ct_awjj_0123' AND grupo_cota = 'padrao'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(estado, "livre", "conta deveria sair de limitado_5h");
    assert_eq!(cod, "");
    assert_eq!(fonte, "leitura_uso");
    assert!(m5.is_some_and(|t| t > t_err), "medido_5h_em={m5:?} <= {t_err}");
    assert!(ms.is_some_and(|t| t > t_err), "medido_semanal_em={ms:?} <= {t_err}");
}

/// Rotina no limite do Claude não troca para agente com `rotinas_suportadas = false` (ex.: `codex`):
/// a troca pula o agente sem rotina, grava a espera mesmo com `esperar_no_limite = 0` e avisa no sino.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotina_no_limite_do_claude_espera_e_nao_troca_para_agente_sem_rotina() {
    let amb = Ambiente::novo().await;
    let comandos_no = amb
        .registrar_no(
            "no-rot",
            "ana@exemplo.com",
            &["adm@exemplo.com"],
            move |nome, dados| match nome {
                "sessao.abrir" => {
                    if dados["agente"] == "codex" {
                        json!({ "sessao": "s-rot-cx-1", "agente": "codex" })
                    } else {
                        json!({ "sessao": "s-rot-cl-1", "agente": "claude" })
                    }
                }
                "sessao.definir" => json!({ "ok": true, "modelo": dados["modelo"] }),
                "sessao.fechar" => json!({ "ok": true }),
                "fila.soltar" => json!({ "ok": true, "resultado": { "liberados": 0 } }),
                "sessao.enviar" => json!({ "ok": true, "situacao": "enviado" }),
                _ => json!({ "ok": true }),
            },
        )
        .await;

    amb.inserir_conta_pronta(
        "ct_rot_cl",
        "pessoal",
        Some("ana@exemplo.com"),
        "claude",
        "Claude Rotina",
        "dono",
        "no-rot",
        "p-rot-cl",
    )
    .await;
    amb.inserir_conta_pronta(
        "ct_rot_cx",
        "pessoal",
        Some("ana@exemplo.com"),
        "codex",
        "Codex Rotina",
        "dono",
        "no-rot",
        "p-rot-cx",
    )
    .await;

    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    // `esperar_no_limite = 0`: a conversa de rotina espera mesmo assim.
    sqlx::query(
        "INSERT INTO agentes_fila_config \
         (pessoa, troca_automatica, retornar_a_primaria, esperar_no_limite, aviso_troca_versao, aviso_troca_aceito_em, etag, atualizado_em) \
         VALUES ('ana@exemplo.com', 1, 0, 0, 'troca-1', ?1, 'etag-rot', ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_fila_itens (pessoa, conta_id, posicao, entra) VALUES \
         ('ana@exemplo.com', 'ct_rot_cl', 1, 0), \
         ('ana@exemplo.com', 'ct_rot_cx', 2, 0)",
    )
    .execute(pool)
    .await
    .unwrap();

    // Só o codex (`rotinas_suportadas = false`) livre na reserva.
    let reserva_json = json!([
        { "agente": "codex", "modelo": "gpt-6.3-astra", "esforco": "high" }
    ]);
    let r_ab = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&json!({
            "no": "no-rot",
            "agente": "claude",
            "conta_id": "ct_rot_cl",
            "pasta": amb.pasta_trabalho,
            "modo": { "classe": "sem_permissao" },
            "modelo": "fable",
            "reserva": reserva_json
        })),
    )
    .await;
    assert_eq!(r_ab.status, 200, "{}", r_ab.texto());

    // A conversa da sessão recebeu um item de rotina (como a Caixa entrega a da agenda).
    let agora_ms = agora.saturating_mul(1000);
    let conv_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, situacao_em, situacao_de, modelo_atual, ultima_atividade, \
         criado_em, atualizado_em) \
         VALUES ('ana@exemplo.com', 'claude', 's-rot-cl-1', 'Ronda de segurança', \
         'so-infra/dev-infra', 'trabalho', 'ativa', 1, ?1, 'trabalhando', ?2, 'app', 'fable', ?2, ?2, ?2) RETURNING id",
    )
    .bind(&amb.pasta_trabalho)
    .bind(agora_ms)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO itens (email, texto, area_trabalho, estado, conversa_id, origem, autoridade, \
         criado_em, decidido_em, entregue_em) \
         VALUES ('ana@exemplo.com', 'Rodar a ronda', 'trabalho', 'entregue', ?1, 'rotina', 'app', ?2, ?2, ?2)",
    )
    .bind(conv_id)
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();

    comandos_no.lock().unwrap().clear();
    amb.emitir_evento(
        "no-rot",
        json!({
            "nome": "limite",
            "sessao": "s-rot-cl-1",
            "dados": {
                "perfil": "p-rot-cl",
                "tipo": "limitado_5h",
                "grupo_cota": "padrao",
                "volta_em": agora + 7200,
                "fonte": "erro_turno"
            }
        }),
    )
    .await;

    let mut esperou = false;
    for _ in 0..120 {
        let espera: Option<String> = sqlx::query_scalar(
            "SELECT id FROM agenda_esperas_limite \
              WHERE sessao_id = 's-rot-cl-1' AND estado = 'aguardando'",
        )
        .fetch_optional(pool)
        .await
        .unwrap();
        let avisou: Option<String> = sqlx::query_scalar(
            "SELECT detalhe FROM avisos_central \
              WHERE destinatario = 'ana@exemplo.com' AND chave_dedupe = 'rotina_espera_cota:s-rot-cl-1'",
        )
        .fetch_optional(pool)
        .await
        .unwrap();
        if espera.is_some() && avisou.is_some() {
            let detalhe = avisou.unwrap_or_default();
            assert!(
                detalhe.contains("codex") && detalhe.contains("não roda rotina"),
                "aviso sem a causa: {detalhe}"
            );
            esperou = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        esperou,
        "rotina no limite devia esperar a cota e avisar: {:?}",
        *comandos_no.lock().unwrap()
    );

    let log = comandos_no.lock().unwrap().clone();
    assert!(
        !log.iter()
            .any(|c| c["nome"] == "sessao.abrir" && c["dados"]["agente"] == "codex"),
        "rotina não pode abrir sessão no codex: {log:?}"
    );
    assert!(
        !log.iter()
            .any(|c| c["nome"] == "sessao.fechar" && c["dados"]["sessao"] == "s-rot-cl-1"),
        "a sessão da rotina fica parada esperando, não fecha: {log:?}"
    );
    let (agente, sessao): (String, Option<String>) =
        sqlx::query_as("SELECT agente, sessao FROM conversas WHERE id = ?1")
            .bind(conv_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(agente, "claude");
    assert_eq!(sessao.as_deref(), Some("s-rot-cl-1"));
}

/// Com `antigravity` habilitado para rotinas (`rotinas_suportadas = true`, 28/12/2026),
/// rotina no limite do Claude migra automaticamente para o Antigravity preservando `origem = "rotina"`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotina_no_limite_do_claude_troca_para_antigravity() {
    let amb = Ambiente::novo().await;
    let comandos_no = amb
        .registrar_no(
            "no-rot-agy",
            "ana@exemplo.com",
            &["adm@exemplo.com"],
            move |nome, dados| match nome {
                "sessao.abrir" => {
                    if dados["agente"] == "antigravity" {
                        json!({ "sessao": "s-rot-ag-ok", "agente": "antigravity" })
                    } else {
                        json!({ "sessao": "s-rot-cl-ok", "agente": "claude" })
                    }
                }
                "sessao.definir" => json!({ "ok": true, "modelo": dados["modelo"] }),
                "sessao.fechar" => json!({ "ok": true }),
                "fila.soltar" => json!({ "ok": true, "resultado": { "liberados": 0 } }),
                "sessao.enviar" => json!({ "ok": true, "situacao": "enviado" }),
                _ => json!({ "ok": true }),
            },
        )
        .await;

    amb.inserir_conta_pronta(
        "ct_rot_cl_ok",
        "pessoal",
        Some("ana@exemplo.com"),
        "claude",
        "Claude Rotina OK",
        "dono",
        "no-rot-agy",
        "p-rot-cl-ok",
    )
    .await;
    amb.inserir_conta_pronta(
        "ct_rot_agy_ok",
        "pessoal",
        Some("ana@exemplo.com"),
        "antigravity",
        "AGY Rotina OK",
        "dono",
        "no-rot-agy",
        "p-rot-agy-ok",
    )
    .await;

    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    sqlx::query(
        "INSERT INTO agentes_fila_config \
         (pessoa, troca_automatica, retornar_a_primaria, esperar_no_limite, aviso_troca_versao, aviso_troca_aceito_em, etag, atualizado_em) \
         VALUES ('ana@exemplo.com', 1, 0, 0, 'troca-1', ?1, 'etag-rot-ok', ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_fila_itens (pessoa, conta_id, posicao, entra) VALUES \
         ('ana@exemplo.com', 'ct_rot_cl_ok', 1, 0), \
         ('ana@exemplo.com', 'ct_rot_agy_ok', 2, 0)",
    )
    .execute(pool)
    .await
    .unwrap();

    let reserva_json = json!([
        { "agente": "antigravity", "modelo": "gemini-4-neon", "esforco": "high" }
    ]);
    let r_ab = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&json!({
            "no": "no-rot-agy",
            "agente": "claude",
            "conta_id": "ct_rot_cl_ok",
            "pasta": amb.pasta_trabalho,
            "modo": { "classe": "sem_permissao" },
            "modelo": "opus",
            "reserva": reserva_json
        })),
    )
    .await;
    assert_eq!(r_ab.status, 200, "{}", r_ab.texto());

    let agora_ms = agora.saturating_mul(1000);
    let conv_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, situacao_em, situacao_de, modelo_atual, ultima_atividade, \
         criado_em, atualizado_em) \
         VALUES ('ana@exemplo.com', 'claude', 's-rot-cl-ok', 'Ronda de segurança AGY', \
         'so-infra/dev-infra', 'trabalho', 'ativa', 1, ?1, 'trabalhando', ?2, 'app', 'opus', ?2, ?2, ?2) RETURNING id",
    )
    .bind(&amb.pasta_trabalho)
    .bind(agora_ms)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO itens (email, texto, area_trabalho, estado, conversa_id, origem, autoridade, \
         criado_em, decidido_em, entregue_em) \
         VALUES ('ana@exemplo.com', 'Rodar a ronda', 'trabalho', 'entregue', ?1, 'rotina', 'app', ?2, ?2, ?2)",
    )
    .bind(conv_id)
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();

    comandos_no.lock().unwrap().clear();
    amb.emitir_evento(
        "no-rot-agy",
        json!({
            "nome": "limite",
            "sessao": "s-rot-cl-ok",
            "dados": {
                "perfil": "p-rot-cl-ok",
                "tipo": "limitado_semanal",
                "grupo_cota": "padrao",
                "volta_em": agora + 86_400,
                "fonte": "erro_turno"
            }
        }),
    )
    .await;

    let mut migrou = false;
    for _ in 0..120 {
        let (ag, sess): (String, Option<String>) =
            sqlx::query_as("SELECT agente, sessao FROM conversas WHERE id = ?1")
                .bind(conv_id)
                .fetch_one(pool)
                .await
                .unwrap();
        if ag == "antigravity" && sess.as_deref() == Some("s-rot-ag-ok") {
            migrou = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        migrou,
        "rotina no limite do Claude devia migrar pro Antigravity: {:?}",
        *comandos_no.lock().unwrap()
    );

    let log = comandos_no.lock().unwrap().clone();
    let ab_agy = log
        .iter()
        .find(|c| c["nome"] == "sessao.abrir" && c["dados"]["agente"] == "antigravity")
        .expect("deve abrir continuação no antigravity");
    assert_eq!(ab_agy["dados"]["primeiro_pedido"]["origem"], "rotina");
}

// =========================================================================
// Trava de cota vencida não se rearma por leitura abaixo de 100%
// (20/12/2026: as duas contas Claude presas desde a véspera, uma com 2% de uso)
// =========================================================================

/// Lê `(estado_grupo, ultimo_erro_codigo, volta_efetiva_em)` do grupo `padrao` de uma conta.
async fn ler_trava_padrao(
    pool: &sqlx::SqlitePool,
    conta_id: &str,
) -> (String, String, Option<i64>) {
    sqlx::query_as(
        "SELECT estado_grupo, ultimo_erro_codigo, volta_efetiva_em FROM agentes_cotas_estado \
          WHERE conta_id = ?1 AND grupo_cota = 'padrao'",
    )
    .bind(conta_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Faz o tempo passar para uma linha de cota: a marca do limite fica no passado e a trava vence
/// junto com as viradas das janelas.
async fn vencer_trava_padrao(
    pool: &sqlx::SqlitePool,
    conta_id: &str,
    marca_em: i64,
    vencida_em: i64,
    fonte: &str,
) {
    sqlx::query(
        "UPDATE agentes_cotas_estado \
            SET marca_erro_em = ?1, volta_efetiva_em = ?2, volta_5h_em = ?2, \
                volta_semanal_em = ?2, fonte_ultima_marca = ?3 \
          WHERE conta_id = ?4 AND grupo_cota = 'padrao'",
    )
    .bind(marca_em)
    .bind(vencida_em)
    .bind(fonte)
    .bind(conta_id)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn trava_vencida_nao_rearma_por_leitura_abaixo_de_100() {
    let amb = Ambiente::novo().await;
    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    let no = "no-trava";
    let _log_no = amb
        .registrar_no(
            no,
            "ana@exemplo.com",
            &[],
            |_nome, _dados| json!({ "ok": true, "resultado": { "ok": true } }),
        )
        .await;
    for (conta, apelido, perfil) in [
        ("ct_trava_a", "Claude Trava A", "p-trava-a"),
        ("ct_trava_b", "Claude Trava B", "p-trava-b"),
        ("ct_trava_c", "Claude Trava C", "p-trava-c"),
        ("ct_trava_d", "Claude Trava D", "p-trava-d"),
    ] {
        amb.inserir_conta_pronta(
            conta,
            "pessoal",
            Some("ana@exemplo.com"),
            "claude",
            apelido,
            "dono",
            no,
            perfil,
        )
        .await;
    }
    // Evento `limite` do nó, como o motor manda (leituras de `/usage` chegam sem `medido_em`).
    let limite = |perfil: &str, tipo: &str, mut extra: Value| {
        extra["perfil"] = json!(perfil);
        extra["tipo"] = json!(tipo);
        extra["grupo_cota"] = json!("padrao");
        json!({ "nome": "limite", "dados": extra })
    };
    let marca = agora - 4_000;
    let vencida = agora - 60;

    // --- A. Janela desconhecida por erro de turno; leituras na ordem do `/usage` do Claude
    //        (`5h`, depois `semanal`). Antes: a de `5h` rearmava a trava até a virada da janela,
    //        a `semanal` deixava de valer (`H6(3)`) e a conta nunca mais saía do limite. ---
    amb.emitir_evento(
        no,
        limite(
            "p-trava-a",
            "limitado",
            json!({ "volta_em": agora + 1_200, "fonte": "erro_turno" }),
        ),
    )
    .await;
    let (eg_a0, cod_a0, vef_a0) = ler_trava_padrao(pool, "ct_trava_a").await;
    assert_eq!(eg_a0, "limitado_5h");
    assert_eq!(cod_a0, "limitado_janela_desconhecida");
    assert_eq!(vef_a0, Some(agora + 1_200));

    // Trava em vigor: leitura abaixo de 100% sem `medido_em` não mexe nela.
    amb.emitir_evento(
        no,
        limite(
            "p-trava-a",
            "uso",
            json!({ "janela": "5h", "uso_pct": 2.0, "volta_em": agora + 10_000 }),
        ),
    )
    .await;
    let (eg_a1, _, vef_a1) = ler_trava_padrao(pool, "ct_trava_a").await;
    assert_eq!(eg_a1, "limitado_5h");
    assert_eq!(
        vef_a1,
        Some(agora + 1_200),
        "trava em vigor fica como está diante de leitura abaixo de 100%"
    );

    vencer_trava_padrao(pool, "ct_trava_a", marca, vencida, "erro_turno").await;
    amb.emitir_evento(
        no,
        limite(
            "p-trava-a",
            "uso",
            json!({ "janela": "5h", "uso_pct": 2.0, "volta_em": agora + 10_000 }),
        ),
    )
    .await;
    let (eg_a2, cod_a2, vef_a2) = ler_trava_padrao(pool, "ct_trava_a").await;
    assert_eq!(
        eg_a2, "limitado_5h",
        "uma janela só não libera a janela desconhecida (EP12-05)"
    );
    assert_eq!(cod_a2, "limitado_janela_desconhecida");
    assert_eq!(
        vef_a2,
        Some(vencida),
        "leitura de 5h abaixo de 100% não pode rearmar a trava que já venceu"
    );
    amb.emitir_evento(
        no,
        limite(
            "p-trava-a",
            "uso",
            json!({ "janela": "semanal", "uso_pct": 4.0, "volta_em": agora + 500_000 }),
        ),
    )
    .await;
    let (eg_a3, cod_a3, vef_a3) = ler_trava_padrao(pool, "ct_trava_a").await;
    assert_eq!(
        eg_a3, "livre",
        "com as duas janelas lidas depois da marca e abaixo de 100%, a conta sai do limite"
    );
    assert_eq!(cod_a3, "");
    assert_eq!(vef_a3, None);

    // --- A'. Mesma marca, leituras na ordem inversa (`semanal`, depois `5h`), como nos provedores
    //         que mandam a semanal primeiro. ---
    amb.emitir_evento(
        no,
        limite(
            "p-trava-c",
            "limitado",
            json!({ "volta_em": agora + 1_200, "fonte": "erro_turno" }),
        ),
    )
    .await;
    vencer_trava_padrao(pool, "ct_trava_c", marca, vencida, "erro_turno").await;
    amb.emitir_evento(
        no,
        limite(
            "p-trava-c",
            "uso",
            json!({ "janela": "semanal", "uso_pct": 4.0, "volta_em": agora + 500_000 }),
        ),
    )
    .await;
    let (eg_c1, _, vef_c1) = ler_trava_padrao(pool, "ct_trava_c").await;
    assert_eq!(eg_c1, "limitado_5h");
    assert_eq!(
        vef_c1,
        Some(vencida),
        "leitura semanal abaixo de 100% não pode rearmar a trava que já venceu"
    );
    amb.emitir_evento(
        no,
        limite(
            "p-trava-c",
            "uso",
            json!({ "janela": "5h", "uso_pct": 2.0, "volta_em": agora + 10_000 }),
        ),
    )
    .await;
    let (eg_c2, _, vef_c2) = ler_trava_padrao(pool, "ct_trava_c").await;
    assert_eq!(eg_c2, "livre");
    assert_eq!(vef_c2, None);

    // --- B. `limitado_5h` em conta sem sessão de 5 h ativa: só a leitura semanal chega. Antes:
    //        cada leitura depois do vencimento rearmava a trava por `VOLTA_PADRAO_S`, sem fim. ---
    amb.emitir_evento(
        no,
        limite(
            "p-trava-b",
            "limitado_5h",
            json!({ "volta_em": agora + 1_200, "fonte": "erro_turno" }),
        ),
    )
    .await;
    vencer_trava_padrao(pool, "ct_trava_b", marca, vencida, "leitura_uso").await;
    for _ in 0..2 {
        amb.emitir_evento(
            no,
            limite(
                "p-trava-b",
                "uso",
                json!({ "janela": "semanal", "uso_pct": 7.0, "volta_em": agora + 500_000 }),
            ),
        )
        .await;
        let (eg_b1, cod_b1, vef_b1) = ler_trava_padrao(pool, "ct_trava_b").await;
        assert_eq!(
            eg_b1, "limitado_5h",
            "leitura semanal abaixo de 100% segue sem limpar limitado_5h (EP12-05)"
        );
        assert_eq!(cod_b1, "limitado_5h");
        assert_eq!(
            vef_b1,
            Some(vencida),
            "leitura semanal abaixo de 100% não pode rearmar a trava de 5h que já venceu"
        );
    }
    amb.emitir_evento(
        no,
        limite(
            "p-trava-b",
            "uso",
            json!({ "janela": "5h", "uso_pct": 3.0, "volta_em": agora + 9_000 }),
        ),
    )
    .await;
    let (eg_b2, _, vef_b2) = ler_trava_padrao(pool, "ct_trava_b").await;
    assert_eq!(
        eg_b2, "livre",
        "a 1ª leitura de 5h abaixo de 100% depois da marca limpa limitado_5h"
    );
    assert_eq!(vef_b2, None);

    // --- C. Leitura em 100% continua provando limite e armando a trava, mesmo com ela vencida. ---
    amb.emitir_evento(
        no,
        limite(
            "p-trava-d",
            "limitado",
            json!({ "volta_em": agora + 1_200, "fonte": "erro_turno" }),
        ),
    )
    .await;
    vencer_trava_padrao(pool, "ct_trava_d", marca, vencida, "erro_turno").await;
    amb.emitir_evento(
        no,
        limite(
            "p-trava-d",
            "uso",
            json!({ "janela": "5h", "uso_pct": 100.0, "volta_em": agora + 7_200 }),
        ),
    )
    .await;
    let (eg_d1, cod_d1, vef_d1) = ler_trava_padrao(pool, "ct_trava_d").await;
    assert_eq!(eg_d1, "limitado_5h");
    assert_eq!(cod_d1, "limitado_janela_desconhecida");
    assert_eq!(
        vef_d1,
        Some(agora + 7_200),
        "5h em 100% arma a trava até a virada da janela lida"
    );

    // --- D. `limitado_semanal` com a trava vencida: `5h` em 100% trava, `5h` abaixo de 100% não
    //        rearma nem limpa, e a semanal abaixo de 100% libera. ---
    amb.emitir_evento(
        no,
        limite(
            "p-trava-d",
            "uso",
            json!({ "janela": "semanal", "uso_pct": 100.0, "volta_em": agora + 300_000 }),
        ),
    )
    .await;
    let (eg_d2, _, vef_d2) = ler_trava_padrao(pool, "ct_trava_d").await;
    assert_eq!(eg_d2, "limitado_semanal");
    assert_eq!(vef_d2, Some(agora + 300_000));

    vencer_trava_padrao(pool, "ct_trava_d", marca, vencida, "leitura_uso").await;
    amb.emitir_evento(
        no,
        limite(
            "p-trava-d",
            "uso",
            json!({ "janela": "5h", "uso_pct": 100.0, "volta_em": agora + 6_000 }),
        ),
    )
    .await;
    let (eg_d3, _, vef_d3) = ler_trava_padrao(pool, "ct_trava_d").await;
    assert_eq!(eg_d3, "limitado_semanal");
    assert!(
        vef_d3.is_some_and(|v| v > agora),
        "5h em 100% segue travando a conta em limitado_semanal: {vef_d3:?}"
    );

    vencer_trava_padrao(pool, "ct_trava_d", marca, vencida, "leitura_uso").await;
    amb.emitir_evento(
        no,
        limite(
            "p-trava-d",
            "uso",
            json!({ "janela": "5h", "uso_pct": 10.0, "volta_em": agora + 6_000 }),
        ),
    )
    .await;
    let (eg_d4, _, vef_d4) = ler_trava_padrao(pool, "ct_trava_d").await;
    assert_eq!(
        eg_d4, "limitado_semanal",
        "leitura de 5h abaixo de 100% segue sem limpar limitado_semanal (EP12-05)"
    );
    assert_eq!(
        vef_d4,
        Some(vencida),
        "leitura de 5h abaixo de 100% não pode rearmar a trava semanal que já venceu"
    );
    amb.emitir_evento(
        no,
        limite(
            "p-trava-d",
            "uso",
            json!({ "janela": "semanal", "uso_pct": 20.0, "volta_em": agora + 500_000 }),
        ),
    )
    .await;
    let (eg_d5, _, vef_d5) = ler_trava_padrao(pool, "ct_trava_d").await;
    assert_eq!(eg_d5, "livre");
    assert_eq!(vef_d5, None);
}

// =========================================================================
// Failover em `falta_login` / `verificacao_pendente`, troca preventiva antes
// de enviar / Retentar (`fila.soltar`), varredura de `parada_no_limite` e
// fallback cross-provedor sem lista `reserva` (incidente 27/12/2026).
// =========================================================================

#[tokio::test]
async fn falta_login_pre_envio_retentar_recuperacao_paradas_e_cross_sem_reserva() {
    let amb = Ambiente::novo().await;
    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    let no = "no-fl-2712";

    let log_no = amb
        .registrar_no(no, "ana@exemplo.com", &[], move |nome, dados| match nome {
            "sessao.abrir" => json!({
                "ok": true,
                "resultado": {
                    "sessao": "s-fl-cross-nova",
                    "estado": "livre",
                    "agente": dados["agente"],
                    "perfil": dados["perfil"]
                }
            }),
            "sessao.trocar_perfil" => json!({
                "ok": true,
                "resultado": {
                    "perfil_novo": dados["perfil"],
                    "reiniciou_processo": false,
                    "sessao_acp_renovada": true
                }
            }),
            _ => json!({ "ok": true, "resultado": { "ok": true } }),
        })
        .await;

    // 2 contas Claude: A na fila explícita (`wahyahw`), B automática (`awjj`, fora de agentes_fila_itens).
    amb.inserir_conta_pronta(
        "ct_fl_cl_a",
        "pessoal",
        Some("ana@exemplo.com"),
        "claude",
        "wahyahw",
        "dono",
        no,
        "p-fl-cl-a",
    )
    .await;
    amb.inserir_conta_pronta(
        "ct_fl_cl_b",
        "pessoal",
        Some("ana@exemplo.com"),
        "claude",
        "awjj",
        "dono",
        no,
        "p-fl-cl-b",
    )
    .await;
    sqlx::query(
        "INSERT INTO agentes_fila_config \
         (pessoa, troca_automatica, retornar_a_primaria, esperar_no_limite, estrategia, \
          aviso_troca_versao, aviso_troca_aceito_em, etag, atualizado_em) \
         VALUES ('ana@exemplo.com', 1, 0, 0, 'renova_primeiro', 'v1', ?1, 'etag-fl-1234', ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_fila_itens (pessoa, conta_id, posicao, entra) \
         VALUES ('ana@exemplo.com', 'ct_fl_cl_a', 1, 1)",
    )
    .execute(pool)
    .await
    .unwrap();

    // --- 1. Lote real do motor (`conta.estado falta_login` sem `sessao` + `sessao.estado parada_no_limite`)
    //        deve migrar a sessão imediatamente de `ct_fl_cl_a` -> `ct_fl_cl_b` e retomar com contexto. ---
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-fl-1",
            &json!({
                "sessao": "s-fl-1",
                "no": no,
                "dono_sessao": "ana@exemplo.com",
                "pasta": amb.pasta_trabalho,
                "estado": "parada_no_limite",
                "motivo": "falta_login",
                "agente": "claude",
                "modelo": "opus",
                "perfil": "p-fl-cl-a",
            }),
        )
        .unwrap();
    servico::agentes_contas::registrar_conta_da_conversa(
        &amb.srv,
        "s-fl-1",
        "ana@exemplo.com",
        no,
        "claude",
        "ct_fl_cl_a",
        "padrao",
    )
    .await
    .unwrap();

    log_no.lock().unwrap().clear();
    processar_eventos_lote_no(
        &amb.srv,
        no,
        &[
            json!({
                "nome": "conta.estado",
                "dados": { "perfil": "p-fl-cl-a", "autenticado": false, "falta_login": true }
            }),
            json!({
                "nome": "sessao.estado",
                "sessao": "s-fl-1",
                "dados": { "estado": "parada_no_limite", "motivo": "falta_login" }
            }),
        ],
    )
    .await;

    let mut cid_1 = String::new();
    for _ in 0..100 {
        cid_1 = sqlx::query_scalar(
            "SELECT conta_id FROM agentes_contas_conversas WHERE sessao_id = 's-fl-1'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if cid_1 == "ct_fl_cl_b" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        cid_1, "ct_fl_cl_b",
        "falta_login deve migrar imediatamente para a conta livre da fila automática"
    );
    let est_a: String =
        sqlx::query_scalar("SELECT estado_conta FROM agentes_contas WHERE conta_id = 'ct_fl_cl_a'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(est_a, "login_vencido");
    let cmds_1 = log_no.lock().unwrap().clone();
    assert!(
        cmds_1.iter().any(|c| c["nome"] == "sessao.trocar_perfil"
            && c["dados"]["sessao"] == "s-fl-1"
            && c["dados"]["perfil"] == "p-fl-cl-b"),
        "esperava sessao.trocar_perfil para p-fl-cl-b: {cmds_1:?}"
    );
    assert!(
        cmds_1
            .iter()
            .any(|c| c["nome"] == "fila.soltar" && c["dados"]["sessao"] == "s-fl-1"),
        "esperava fila.soltar apos failover por falta_login: {cmds_1:?}"
    );

    // --- 2. Troca preventiva antes de `sessao.enviar` em sessão `dormindo` presa na conta com `login_vencido`. ---
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-fl-dormindo",
            &json!({
                "sessao": "s-fl-dormindo",
                "no": no,
                "dono_sessao": "ana@exemplo.com",
                "pasta": amb.pasta_trabalho,
                "estado": "dormindo",
                "agente": "claude",
                "modelo": "opus",
                "perfil": "p-fl-cl-a",
            }),
        )
        .unwrap();
    servico::agentes_contas::registrar_conta_da_conversa(
        &amb.srv,
        "s-fl-dormindo",
        "ana@exemplo.com",
        no,
        "claude",
        "ct_fl_cl_a",
        "padrao",
    )
    .await
    .unwrap();

    log_no.lock().unwrap().clear();
    let r_env = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-fl-dormindo/mensagens",
        TOK_ANA,
        Some(&json!({ "texto": "acorda na conta boa" })),
    )
    .await;
    assert_eq!(r_env.status, 200, "{}", r_env.texto());
    let cid_dorm: String = sqlx::query_scalar(
        "SELECT conta_id FROM agentes_contas_conversas WHERE sessao_id = 's-fl-dormindo'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(cid_dorm, "ct_fl_cl_b");
    let cmds_2 = log_no.lock().unwrap().clone();
    let idx_troca = cmds_2
        .iter()
        .position(|c| c["nome"] == "sessao.trocar_perfil" && c["dados"]["perfil"] == "p-fl-cl-b")
        .expect("deve trocar perfil antes de enviar");
    let idx_env = cmds_2
        .iter()
        .position(|c| c["nome"] == "sessao.enviar" && c["dados"]["sessao"] == "s-fl-dormindo")
        .expect("deve enviar a mensagem");
    assert!(
        idx_troca < idx_env,
        "sessao.trocar_perfil deve ocorrer ANTES de sessao.enviar: {cmds_2:?}"
    );

    // --- 3. Botão Retentar (`POST /api/v1/sessoes/{s}/fila/soltar`) em sessão `parada_no_limite`
    //        na conta `login_vencido` faz failover e retoma automaticamente. ---
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-fl-retentar",
            &json!({
                "sessao": "s-fl-retentar",
                "no": no,
                "dono_sessao": "ana@exemplo.com",
                "pasta": amb.pasta_trabalho,
                "estado": "parada_no_limite",
                "motivo": "falta_login",
                "agente": "claude",
                "modelo": "opus",
                "perfil": "p-fl-cl-a",
            }),
        )
        .unwrap();
    servico::agentes_contas::registrar_conta_da_conversa(
        &amb.srv,
        "s-fl-retentar",
        "ana@exemplo.com",
        no,
        "claude",
        "ct_fl_cl_a",
        "padrao",
    )
    .await
    .unwrap();

    log_no.lock().unwrap().clear();
    let r_solt = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-fl-retentar/fila/soltar",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_solt.status, 200, "{}", r_solt.texto());
    assert_eq!(r_solt.json()["resultado"]["failover"], true);
    let cid_ret: String = sqlx::query_scalar(
        "SELECT conta_id FROM agentes_contas_conversas WHERE sessao_id = 's-fl-retentar'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(cid_ret, "ct_fl_cl_b");

    // --- 4. Varredura `recuperar_sessoes_paradas_no_limite` destrava sessões já presas em `parada_no_limite`
    //        sem nenhuma linha em `agenda_esperas_limite`. ---
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-fl-presa",
            &json!({
                "sessao": "s-fl-presa",
                "no": no,
                "dono_sessao": "ana@exemplo.com",
                "pasta": amb.pasta_trabalho,
                "estado": "parada_no_limite",
                "motivo": "falta_login",
                "agente": "claude",
                "modelo": "opus",
                "perfil": "p-fl-cl-a",
            }),
        )
        .unwrap();
    servico::agentes_contas::registrar_conta_da_conversa(
        &amb.srv,
        "s-fl-presa",
        "ana@exemplo.com",
        no,
        "claude",
        "ct_fl_cl_a",
        "padrao",
    )
    .await
    .unwrap();
    let (rec_qtd, _, _) =
        servico::agentes_limites::recuperar_sessoes_paradas_no_limite(&amb.srv).await;
    assert!(
        rec_qtd >= 1,
        "varredura deve recuperar sessão presa em parada_no_limite"
    );
    let cid_presa: String = sqlx::query_scalar(
        "SELECT conta_id FROM agentes_contas_conversas WHERE sessao_id = 's-fl-presa'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(cid_presa, "ct_fl_cl_b");

    // --- 5. Sem conta livre no provedor atual e sem lista `reserva` (chat manual não-rotina),
    //        faz fallback cross-provedor automático para outro provedor saudável (`antigravity`). ---
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'sem_login', motivo_local = 'sem_login' \
          WHERE conta_id = 'ct_fl_cl_b' AND no_id = ?1",
    )
    .bind(no)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE agentes_contas SET estado_tecnico = 'login_vencido', estado_conta = 'login_vencido' \
          WHERE conta_id = 'ct_fl_cl_b'",
    )
    .execute(pool)
    .await
    .unwrap();
    amb.inserir_conta_pronta(
        "ct_fl_agy_1",
        "pessoal",
        Some("ana@exemplo.com"),
        "antigravity",
        "agy-livre",
        "dono",
        no,
        "p-fl-agy-1",
    )
    .await;

    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-fl-cross",
            &json!({
                "sessao": "s-fl-cross",
                "no": no,
                "dono_sessao": "ana@exemplo.com",
                "pasta": amb.pasta_trabalho,
                "estado": "parada_no_limite",
                "motivo": "falta_login",
                "agente": "claude",
                "modelo": "opus",
                "perfil": "p-fl-cl-a",
            }),
        )
        .unwrap();
    servico::agentes_contas::registrar_conta_da_conversa(
        &amb.srv,
        "s-fl-cross",
        "ana@exemplo.com",
        no,
        "claude",
        "ct_fl_cl_a",
        "padrao",
    )
    .await
    .unwrap();

    log_no.lock().unwrap().clear();
    processar_eventos_lote_no(
        &amb.srv,
        no,
        &[json!({
            "nome": "sessao.estado",
            "sessao": "s-fl-cross",
            "dados": { "estado": "parada_no_limite", "motivo": "falta_login" }
        })],
    )
    .await;

    let mut sub_cross = None;
    for _ in 0..100 {
        if let Ok(Some(s)) = amb.srv.banco.ler::<Value>(SESSOES, "s-fl-cross")
            && let Some(nova) = s["substituida_por"].as_str()
        {
            sub_cross = Some(nova.to_owned());
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        sub_cross.as_deref(),
        Some("s-fl-cross-nova"),
        "sem conta Claude livre e sem reserva, deve migrar cross-provedor para antigravity"
    );
    let cmds_cross = log_no.lock().unwrap().clone();
    assert!(
        cmds_cross.iter().any(|c| c["nome"] == "sessao.abrir"
            && c["dados"]["agente"] == "antigravity"
            && c["dados"]["perfil"] == "p-fl-agy-1"),
        "esperava sessao.abrir no antigravity: {cmds_cross:?}"
    );
}

// =========================================================================
// P-2 com o failover de 27/12/2026: o `fila.soltar` que o serviço manda por conta própria vai
// marcado (`automatico`); a fila que o motor manteve parada de propósito não recebe
// "continue"; e o Soltar que alguém pede, depois da troca de conta, chega ao nó como o
// comando de sempre e fecha as dúvidas guardadas.
// =========================================================================

#[tokio::test]
async fn p2_soltura_automatica_respeita_parada_de_proposito_e_soltar_pedido_segue() {
    let amb = Ambiente::novo().await;
    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    let no = "no-p2-fo";

    // O nó responde como o motor: a soltura automática encontra a fila parada pela pessoa e a
    // mantém; a que alguém pediu solta.
    let log_no = amb
        .registrar_no(no, "ana@exemplo.com", &[], move |nome, dados| match nome {
            "sessao.trocar_perfil" => json!({
                "ok": true,
                "resultado": {
                    "perfil_novo": dados["perfil"],
                    "reiniciou_processo": false,
                    "sessao_acp_renovada": true
                }
            }),
            "fila.soltar" if dados["automatico"] == true => json!({
                "ok": true,
                "resultado": { "situacao": "parada", "parada_por": "pessoa", "itens": 0 }
            }),
            "fila.soltar" => json!({
                "ok": true,
                "resultado": { "situacao": "andando", "itens": 0 }
            }),
            _ => json!({ "ok": true, "resultado": { "ok": true } }),
        })
        .await;

    // Duas contas Claude: A na fila explícita e sem login, B livre.
    amb.inserir_conta_pronta(
        "ct_p2_cl_a",
        "pessoal",
        Some("ana@exemplo.com"),
        "claude",
        "p2contaa",
        "dono",
        no,
        "p-p2-cl-a",
    )
    .await;
    amb.inserir_conta_pronta(
        "ct_p2_cl_b",
        "pessoal",
        Some("ana@exemplo.com"),
        "claude",
        "p2contab",
        "dono",
        no,
        "p-p2-cl-b",
    )
    .await;
    sqlx::query(
        "INSERT INTO agentes_fila_config \
         (pessoa, troca_automatica, retornar_a_primaria, esperar_no_limite, estrategia, \
          aviso_troca_versao, aviso_troca_aceito_em, etag, atualizado_em) \
         VALUES ('ana@exemplo.com', 1, 0, 0, 'renova_primeiro', 'v1', ?1, 'etag-p2-1234', ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_fila_itens (pessoa, conta_id, posicao, entra) \
         VALUES ('ana@exemplo.com', 'ct_p2_cl_a', 1, 1)",
    )
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'sem_login', motivo_local = 'sem_login' \
          WHERE conta_id = 'ct_p2_cl_a' AND no_id = ?1",
    )
    .bind(no)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE agentes_contas \
            SET estado_tecnico = 'login_vencido', estado_conta = 'login_vencido' \
          WHERE conta_id = 'ct_p2_cl_a'",
    )
    .execute(pool)
    .await
    .unwrap();

    // --- 1. Varredura numa sessão no limite que a pessoa parou: a conta troca, a soltura vai
    //        marcada como automática e, com a fila mantida parada, ninguém manda "continue". ---
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-p2-presa",
            &json!({
                "sessao": "s-p2-presa",
                "no": no,
                "dono_sessao": "ana@exemplo.com",
                "pasta": amb.pasta_trabalho,
                "estado": "parada_no_limite",
                "motivo": "falta_login",
                "agente": "claude",
                "modelo": "opus",
                "perfil": "p-p2-cl-a",
                "fila": { "parada": true, "parada_por": "pessoa", "itens": [] },
            }),
        )
        .unwrap();
    servico::agentes_contas::registrar_conta_da_conversa(
        &amb.srv,
        "s-p2-presa",
        "ana@exemplo.com",
        no,
        "claude",
        "ct_p2_cl_a",
        "padrao",
    )
    .await
    .unwrap();

    log_no.lock().unwrap().clear();
    let (rec_qtd, _, _) =
        servico::agentes_limites::recuperar_sessoes_paradas_no_limite(&amb.srv).await;
    assert!(
        rec_qtd >= 1,
        "a varredura deve trocar a conta da sessão presa"
    );
    let cid_presa: String = sqlx::query_scalar(
        "SELECT conta_id FROM agentes_contas_conversas WHERE sessao_id = 's-p2-presa'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(cid_presa, "ct_p2_cl_b", "a troca de conta pode acontecer");
    // Dá tempo ao que o serviço mandaria depois da soltura.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let cmds_1 = log_no.lock().unwrap().clone();
    let soltar_1: Vec<&Value> = cmds_1
        .iter()
        .filter(|c| c["nome"] == "fila.soltar" && c["dados"]["sessao"] == "s-p2-presa")
        .collect();
    assert!(
        !soltar_1.is_empty(),
        "esperava fila.soltar depois da troca de conta: {cmds_1:?}"
    );
    assert!(
        soltar_1.iter().all(|c| c["dados"]["automatico"] == true),
        "a soltura que o serviço manda sozinho vai marcada como automática: {cmds_1:?}"
    );
    assert!(
        !cmds_1
            .iter()
            .any(|c| c["nome"] == "sessao.enviar" && c["dados"]["sessao"] == "s-p2-presa"),
        "fila mantida parada pela pessoa não recebe mensagem de continuar: {cmds_1:?}"
    );

    // --- 2. Soltar pedido por alguém numa sessão no limite, com a conta sem login e uma
    //        resposta de dúvida guardada: depois da troca de conta, o `fila.soltar` de sempre
    //        chega ao nó e a dúvida passa a entregue. ---
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-p2-clique",
            &json!({
                "sessao": "s-p2-clique",
                "no": no,
                "dono_sessao": "ana@exemplo.com",
                "pasta": amb.pasta_trabalho,
                "estado": "parada_no_limite",
                "motivo": "falta_login",
                "agente": "claude",
                "modelo": "opus",
                "perfil": "p-p2-cl-a",
                "fila": { "parada": true, "parada_por": "pessoa", "itens": [] },
            }),
        )
        .unwrap();
    servico::agentes_contas::registrar_conta_da_conversa(
        &amb.srv,
        "s-p2-clique",
        "ana@exemplo.com",
        no,
        "claude",
        "ct_p2_cl_a",
        "padrao",
    )
    .await
    .unwrap();
    let agora_ms = agora * 1000;
    let conv: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, agente, sessao, cwd, \
         orquestrada, situacao, espera, criado_em, atualizado_em) \
         VALUES ('ana@exemplo.com', 'Conversa P-2', 'trabalho', 'ativa', 'claude', \
         's-p2-clique', '/tmp', 1, 'esperando', 'dúvida', ?1, ?1) RETURNING id",
    )
    .bind(agora_ms)
    .fetch_one(pool)
    .await
    .unwrap();
    let duv: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, estado, resposta, resposta_via, \
         respondida_em, criado_em, mandando_em, resultado) \
         VALUES ('ana@exemplo.com', ?1, 'Pode seguir?', 'guardada', 'Sim', 'tela', ?2, ?2, ?2, \
         'guardada: fila parada · sessão s-p2-clique') RETURNING id",
    )
    .bind(conv)
    .bind(agora_ms)
    .fetch_one(pool)
    .await
    .unwrap();

    log_no.lock().unwrap().clear();
    let r_solt = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-p2-clique/fila/soltar",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_solt.status, 200, "{}", r_solt.texto());
    assert_eq!(r_solt.json()["resultado"]["failover"], true);
    let cid_clique: String = sqlx::query_scalar(
        "SELECT conta_id FROM agentes_contas_conversas WHERE sessao_id = 's-p2-clique'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(cid_clique, "ct_p2_cl_b");
    let cmds_2 = log_no.lock().unwrap().clone();
    let soltar_2: Vec<&Value> = cmds_2
        .iter()
        .filter(|c| c["nome"] == "fila.soltar" && c["dados"]["sessao"] == "s-p2-clique")
        .collect();
    assert!(
        soltar_2
            .first()
            .is_some_and(|c| c["dados"]["automatico"] == true),
        "a primeira soltura é a da troca de conta, automática: {cmds_2:?}"
    );
    assert_eq!(
        soltar_2
            .iter()
            .filter(|c| c["dados"].get("automatico").is_none())
            .count(),
        1,
        "o Soltar que alguém pediu chega ao nó uma vez, como o comando de sempre: {cmds_2:?}"
    );
    let estado_duv: String = sqlx::query_scalar("SELECT estado FROM duvidas WHERE id = ?1")
        .bind(duv)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(
        estado_duv, "entregue",
        "a resposta guardada na fila segue quando a fila é solta"
    );
}

// A troca para outro agente fecha a sessão e abre outra já com pedido: não passa pelo
// `fila.soltar`. Sozinho (varredura, evento do nó, fim de espera), o failover só toma esse
// caminho quando a fila não está parada de propósito; o Soltar que alguém pede toma.
#[tokio::test]
async fn p2_soltura_automatica_nao_troca_de_agente_com_fila_parada_de_proposito() {
    let amb = Ambiente::novo().await;
    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    let no = "no-p2-cross";

    let seq = std::sync::atomic::AtomicU64::new(0);
    let log_no = amb
        .registrar_no(no, "ana@exemplo.com", &[], move |nome, dados| match nome {
            "sessao.abrir" => {
                let n = seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                json!({
                    "ok": true,
                    "resultado": {
                        "sessao": format!("s-p2x-nova-{n}"),
                        "estado": "livre",
                        "agente": dados["agente"],
                        "perfil": dados["perfil"]
                    }
                })
            }
            _ => json!({ "ok": true, "resultado": { "ok": true } }),
        })
        .await;

    // A única conta Claude está sem login; a saída que resta é a conta do Antigravity.
    amb.inserir_conta_pronta(
        "ct_p2x_cl_a",
        "pessoal",
        Some("ana@exemplo.com"),
        "claude",
        "p2xclaude",
        "dono",
        no,
        "p-p2x-cl-a",
    )
    .await;
    amb.inserir_conta_pronta(
        "ct_p2x_agy_1",
        "pessoal",
        Some("ana@exemplo.com"),
        "antigravity",
        "p2xagy",
        "dono",
        no,
        "p-p2x-agy-1",
    )
    .await;
    sqlx::query(
        "INSERT INTO agentes_fila_config \
         (pessoa, troca_automatica, retornar_a_primaria, esperar_no_limite, estrategia, \
          aviso_troca_versao, aviso_troca_aceito_em, etag, atualizado_em) \
         VALUES ('ana@exemplo.com', 1, 0, 0, 'renova_primeiro', 'v1', ?1, 'etag-p2x-1234', ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_fila_itens (pessoa, conta_id, posicao, entra) \
         VALUES ('ana@exemplo.com', 'ct_p2x_cl_a', 1, 1)",
    )
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'sem_login', motivo_local = 'sem_login' \
          WHERE conta_id = 'ct_p2x_cl_a' AND no_id = ?1",
    )
    .bind(no)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE agentes_contas \
            SET estado_tecnico = 'login_vencido', estado_conta = 'login_vencido' \
          WHERE conta_id = 'ct_p2x_cl_a'",
    )
    .execute(pool)
    .await
    .unwrap();

    // Seis sessões no limite, iguais em tudo menos no motivo da fila parada e na lista de
    // reserva. A de sessão gravada antes do motivo existir (sem `parada_por`) vale como parada
    // de propósito. Sem lista de reserva, a troca para outro agente sai pelo passo 2d do
    // failover; com outro agente na lista, sai pelo passo 2. A guarda tem de valer nos dois.
    let de_proposito = [
        "s-p2x-pessoa",
        "s-p2x-laco",
        "s-p2x-antiga",
        "s-p2x-reserva-pessoa",
    ];
    let por_queda = ["s-p2x-queda", "s-p2x-reserva-queda"];
    for (sessao, parada_por, com_reserva) in [
        ("s-p2x-pessoa", Some("pessoa"), false),
        ("s-p2x-laco", Some("laco"), false),
        ("s-p2x-antiga", None, false),
        ("s-p2x-queda", Some("queda"), false),
        ("s-p2x-reserva-pessoa", Some("pessoa"), true),
        ("s-p2x-reserva-queda", Some("queda"), true),
    ] {
        let mut fila = json!({ "parada": true, "itens": [] });
        if let Some(motivo) = parada_por {
            fila["parada_por"] = json!(motivo);
        }
        let mut dados = json!({
            "sessao": sessao,
            "no": no,
            "dono_sessao": "ana@exemplo.com",
            "pasta": amb.pasta_trabalho,
            "estado": "parada_no_limite",
            "motivo": "falta_login",
            "agente": "claude",
            "modelo": "opus",
            "perfil": "p-p2x-cl-a",
            "fila": fila,
        });
        if com_reserva {
            dados["reserva"] = json!([{ "agente": "antigravity" }]);
        }
        amb.srv.banco.gravar(SESSOES, sessao, &dados).unwrap();
        servico::agentes_contas::registrar_conta_da_conversa(
            &amb.srv,
            sessao,
            "ana@exemplo.com",
            no,
            "claude",
            "ct_p2x_cl_a",
            "padrao",
        )
        .await
        .unwrap();
    }
    let copia = |sessao: &str| -> Value {
        amb.srv
            .banco
            .ler::<Value>(SESSOES, sessao)
            .unwrap()
            .expect("a sessão foi gravada acima")
    };
    let substituta = |sessao: &str| -> Option<String> {
        amb.srv
            .banco
            .ler::<Value>(SESSOES, sessao)
            .unwrap()
            .and_then(|v| v["substituida_por"].as_str().map(str::to_owned))
    };

    // --- 1. A varredura passa pelas seis. As paradas por queda trocam de agente (prova de que
    //        a saída existia, com e sem lista de reserva); as paradas de propósito ficam como
    //        estavam. ---
    log_no.lock().unwrap().clear();
    let _ = servico::agentes_limites::recuperar_sessoes_paradas_no_limite(&amb.srv).await;
    for sessao in por_queda {
        assert!(
            substituta(sessao).is_some(),
            "a parada por queda não segura a troca para outro agente ({sessao})"
        );
    }
    let cmds_1 = log_no.lock().unwrap().clone();
    for sessao in de_proposito {
        assert_eq!(
            substituta(sessao),
            None,
            "fila parada de propósito não troca de agente sozinha ({sessao}): {cmds_1:?}"
        );
        assert_eq!(
            copia(sessao)["estado"],
            "parada_no_limite",
            "{sessao} segue esperando quem solte"
        );
        assert!(
            !cmds_1.iter().any(|c| c["dados"]["sessao"] == sessao),
            "nenhum comando vai ao nó por {sessao}: {cmds_1:?}"
        );
    }
    let abertas = cmds_1
        .iter()
        .filter(|c| c["nome"] == "sessao.abrir")
        .collect::<Vec<_>>();
    assert_eq!(
        abertas.len(),
        2,
        "só as duas sessões paradas por queda abrem outra no outro agente: {cmds_1:?}"
    );

    // --- 2. O Soltar que alguém pede na fila que a pessoa parou segue podendo trocar de
    //        agente: é pedido, não é o serviço agindo sozinho. ---
    log_no.lock().unwrap().clear();
    let r_solt = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-p2x-pessoa/fila/soltar",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_solt.status, 200, "{}", r_solt.texto());
    assert_eq!(r_solt.json()["resultado"]["failover"], true);
    let cmds_2 = log_no.lock().unwrap().clone();
    assert!(
        substituta("s-p2x-pessoa").is_some(),
        "o Soltar pedido por alguém troca de agente: {cmds_2:?}"
    );
    assert!(
        cmds_2.iter().any(|c| c["nome"] == "sessao.abrir"
            && c["dados"]["agente"] == "antigravity"
            && c["dados"]["perfil"] == "p-p2x-agy-1"),
        "esperava sessao.abrir no antigravity: {cmds_2:?}"
    );
}
