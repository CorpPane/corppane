//! O MCP `orq_*` chega à sessão do agente (F2 do cofre e modo código).
//!
//! - Com `orquestrador` na lista branca `servidor_ferramentas` (C2), a abertura de sessão
//!   leva o servidor `orquestrador` em
//!   `servidores_ferramentas`, com as ferramentas que o MCP do núcleo anuncia; sem ele, nada muda.
//! - `/api/orq/mcp` aceita a credencial de sessão `mcf_…` (a que o motor recebe por
//!   `credencial.emitir`): acha a conversa pela sessão e pela dona; revogada, vencida, de outro
//!   servidor de ferramentas ou de outro endereço dá `401`. (A lista da credencial é o catálogo inteiro
//!   e as ferramentas diretas `c_*` são da conversa: o servidor não barra por nome; vale o domínio.)
//!
//! A credencial é gravada direto na tabela, como o `emitir` grava (só o resumo SHA-256 é chave);
//! o valor é aleatório do teste, nunca um segredo real.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nucleo_equipe::trocas::{DespachanteConversas, PedidoAbrirConversa};
use serde_json::{Value, json};
use servico::banco::{CREDENCIAIS, NOS, SESSOES};
use servico::config::{AreaConfig, Config, Limites, Papel, ServidorFerramentas, TipoAtor, Token};
use servico::ferramentas::Credencial;
use servico::nucleo::despachante::DespachanteEquipeSrv;
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, sha256_hex};
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Conexao, Saida, Srv, montar_app, travar, util};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

const ANA: &str = "ana@exemplo.com";
const BIA: &str = "bia@exemplo.com";
const URL_ORQ: &str = "https://orq.exemplo/api/orq/mcp";

struct Amb {
    srv: Arc<Srv>,
    nucleo: Arc<NucleoDominio>,
    desp: Arc<DespachanteEquipeSrv>,
    pasta: String,
    porta: u16,
    _dir: tempfile::TempDir,
}

fn token(t: &str, pessoa: &str) -> Token {
    Token {
        resumo: format!("sha256:{}", sha256_hex(t)),
        pessoa: pessoa.to_owned(),
        nome: pessoa.to_owned(),
        papel: Papel::Usuario,
        tipo_ator: TipoAtor::Pessoa,
        escopos: Vec::new(),
    }
}

async fn subir(com_orq: bool) -> Amb {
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
    let pasta = raiz.join("trabalho").to_string_lossy().into_owned();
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
            token("tok-rwire-ana-0123456789abcdef", ANA),
            token("tok-rwire-bia-0123456789abcdef", BIA),
        ],
        origens_permitidas: vec!["https://tela.exemplo".to_owned()],
        limites: Limites {
            escritas_por_minuto: 500,
            aberturas_por_minuto: 200,
            ..Limites::default()
        },
        proxy_confiavel: None,
        tls_consumo: None,
        servidor_ferramentas: if com_orq {
            vec![ServidorFerramentas {
                nome: "orquestrador".to_owned(),
                url: URL_ORQ.to_owned(),
            }]
        } else {
            Vec::new()
        },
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
            membros: vec![ANA.to_owned(), BIA.to_owned()],
        }],
        navegador: Default::default(),
        terminal: Default::default(),
        apps: Default::default(),
        origens_apps_permitidas: Vec::new(),
        permitir_token_pessoa_teste: true,
        cadernos: Default::default(),
        instalacao: Default::default(),
        gasto: Default::default(),
        distribuicao: Default::default(),
    };
    let srv = Srv::novo(cfg).unwrap();
    let desp = Arc::new(DespachanteEquipeSrv::novo(&srv));
    let mut cfg_n2 = ConfigNucleoDominio::da_config(&srv.cfg);
    cfg_n2.despachante_equipe = Some(desp.clone());
    cfg_n2.motor_subchat = Some(desp.clone());
    cfg_n2.motor_retomada = Some(desp.clone());
    let seeds = srv.cfg.area.clone();
    let nucleo = NucleoDominio::abrir_com_bancos(
        cfg_n2,
        srv.banco.conjunto().clone(),
        &seeds,
        &[ANA.to_owned(), BIA.to_owned()],
    )
    .await
    .unwrap();
    let app = montar_app(srv.clone(), Some(Arc::clone(&nucleo)));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(l).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>()).await;
    });
    Amb {
        srv,
        nucleo,
        desp,
        pasta,
        porta,
        _dir: dir,
    }
}

type Log = Arc<Mutex<Vec<Value>>>;

/// Nó falso conectado: grava cada comando e responde `sessao.abrir` com uma sessão nova
/// (`<prefixo>-<n>`) e `sessao.enviar` com ok.
async fn ligar_no(amb: &Amb, no_id: &str, dono: &str, prefixo: &str) -> Log {
    let reg = json!({
        "no": no_id,
        "chave_publica": "kpub-teste-rwire",
        "impressao_digital": util::sha256_hex(no_id.as_bytes()),
        "dono": dono,
        "autorizados": [],
        "estado": "ativo",
        "maquina": format!("maq-{no_id}"),
        "usuario": "leo",
        "criado_em": util::agora(),
    });
    amb.srv.banco.gravar(NOS, no_id, &reg).unwrap();
    servico::agentes_contas::garantir_no_em_nos_usuarios_so(&amb.srv, no_id)
        .await
        .unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (ftx, frx) = watch::channel(false);
    let con = Arc::new(Conexao {
        no: no_id.to_owned(),
        geracao: 1,
        saida: tx,
        pendentes: Default::default(),
        fechada: frx,
        compativel: true,
    });
    travar(&amb.srv.conexoes).insert(no_id.to_owned(), con.clone());
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let log_c = log.clone();
    let seq = AtomicUsize::new(0);
    let prefixo = prefixo.to_owned();
    tokio::spawn(async move {
        let _manter = ftx;
        while let Some(msg) = rx.recv().await {
            let Saida::Texto(txt) = msg else { continue };
            let Ok(v) = serde_json::from_str::<Value>(&txt) else {
                continue;
            };
            log_c.lock().unwrap().push(v.clone());
            let id = v["id"].as_str().unwrap_or_default().to_owned();
            let resultado = match v["nome"].as_str().unwrap_or_default() {
                "sessao.abrir" => {
                    let n = seq.fetch_add(1, Ordering::SeqCst) + 1;
                    json!({"sessao": format!("{prefixo}-{n}")})
                }
                "sessao.enviar" => json!({"situacao": "enviado"}),
                "sessao.parar" => json!({"situacao": "parado"}),
                _ => json!({}),
            };
            let env =
                json!({"v": 1, "tipo": "resposta", "id": id, "ok": true, "resultado": resultado});
            if let Some(p) = travar(&con.pendentes).remove(&id) {
                let _ = p.resposta.send(env);
            }
        }
    });
    log
}

fn comandos(log: &Log, nome: &str) -> Vec<Value> {
    log.lock()
        .unwrap()
        .iter()
        .filter(|v| v["nome"] == nome)
        .cloned()
        .collect()
}

fn pedido_abrir(amb: &Amb) -> PedidoAbrirConversa {
    PedidoAbrirConversa {
        email: ANA.to_owned(),
        pedido: "PEDIDO-ORQ".to_owned(),
        agente: "claude".to_owned(),
        modelo: String::new(),
        esforco: String::new(),
        cwd: amb.pasta.clone(),
        titulo: "Conversa".to_owned(),
        funcionario_id: None,
        startup_id: None,
        mae_id: None,
        area: "trabalho".to_owned(),
        area_trabalho: "trabalho".to_owned(),
        no_de: None,
        de: None,
    }
}

async fn conversa_da_sessao(amb: &Amb, sessao: &str) -> i64 {
    let t = servico::nucleo::agora_ms();
    sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, criado_em, atualizado_em) \
         VALUES (?, 'claude', ?, 'Conv', 'trabalho', 'trabalho', 'ativa', 1, ?, 'trabalhando', ?, ?) \
         RETURNING id",
    )
    .bind(ANA)
    .bind(sessao)
    .bind(&amb.pasta)
    .bind(t)
    .bind(t)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
}

/// Grava uma credencial como o `emitir` grava e devolve o valor (aleatório do teste).
fn credencial(amb: &Amb, sessao: &str, ajustar: impl FnOnce(&mut Credencial)) -> String {
    let valor = format!("mcf_teste_{}", util::novo_id("c").unwrap());
    let mut c = Credencial {
        id: util::novo_id("cred").unwrap(),
        no: "no-ana".to_owned(),
        sessao: sessao.to_owned(),
        pessoa: ANA.to_owned(),
        servidor_ferramentas: "orquestrador".to_owned(),
        url: URL_ORQ.to_owned(),
        ferramentas: vec!["orq_conversas".to_owned()],
        expira_unix: util::agora_unix() + 600,
        expira_em: String::new(),
        provisoria: false,
        revogada_unix: None,
        agente: String::new(),
    };
    ajustar(&mut c);
    //  C2: a credencial só vale com a sessão gravada no mesmo nó, da mesma dona, aberta.
    if amb
        .srv
        .banco
        .ler::<Value>(SESSOES, sessao)
        .unwrap()
        .is_none()
    {
        amb.srv
            .banco
            .gravar(
                SESSOES,
                sessao,
                &json!({"no": "no-ana", "dono_sessao": ANA, "estado": "aberta"}),
            )
            .unwrap();
    }
    amb.srv
        .banco
        .gravar(CREDENCIAIS, &util::sha256_hex(valor.as_bytes()), &c)
        .unwrap();
    valor
}

/// `(status, corpo)` de um POST HTTP só com o Bearer.
async fn post_http(amb: &Amb, caminho: &str, bearer: &str, corpo: &Value) -> (u16, Value) {
    let dados = corpo.to_string();
    let cab = format!(
        "POST {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nAuthorization: Bearer {bearer}\r\n\r\n",
        amb.porta,
        dados.len()
    );
    let mut s = TcpStream::connect(("127.0.0.1", amb.porta)).await.unwrap();
    s.write_all(cab.as_bytes()).await.unwrap();
    s.write_all(dados.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), s.read_to_end(&mut buf))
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
    let resto = buf.get(i + 4..).unwrap_or_default().to_vec();
    let resto = if cabeca.contains("transfer-encoding: chunked") {
        desfazer_chunked(&resto)
    } else {
        resto
    };
    (
        status,
        serde_json::from_slice(&resto).unwrap_or(Value::Null),
    )
}

/// `(status, corpo)` de um POST ao `/api/orq/mcp` só com o Bearer (como o motor manda).
async fn mcp(amb: &Amb, bearer: &str, corpo: &Value) -> (u16, Value) {
    post_http(amb, "/api/orq/mcp", bearer, corpo).await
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

fn chamada(nome: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": nome, "arguments": {}}})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abertura_leva_o_orq_quando_configurado() {
    let amb = subir(true).await;
    let log = ligar_no(&amb, "no-ana", ANA, "s-ana").await;
    amb.desp
        .abrir_conversa(pedido_abrir(&amb))
        .await
        .expect("abre a conversa");
    let abrir = comandos(&log, "sessao.abrir");
    assert_eq!(abrir.len(), 1);
    let lista = abrir[0]["dados"]["servidores_ferramentas"]
        .as_array()
        .expect("servidores_ferramentas na abertura")
        .clone();
    let orq = lista
        .iter()
        .find(|s| s["nome"] == "orquestrador")
        .expect("orq na abertura");
    assert_eq!(orq["url"], URL_ORQ);
    let ferramentas: Vec<&str> = orq["ferramentas"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let anunciadas = amb.nucleo.mcp.ferramentas();
    assert_eq!(ferramentas.len(), anunciadas.len());
    for f in ["orq_codigo", "orq_conectores", "orq_usar"] {
        assert!(
            ferramentas.contains(&f),
            "{f} fora da abertura: {ferramentas:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sem_orq_configurado_a_abertura_nao_muda() {
    let amb = subir(false).await;
    let log = ligar_no(&amb, "no-ana", ANA, "s-ana").await;
    amb.desp
        .abrir_conversa(pedido_abrir(&amb))
        .await
        .expect("abre a conversa");
    let abrir = comandos(&log, "sessao.abrir");
    assert_eq!(abrir.len(), 1);
    assert!(
        abrir[0]["dados"].get("servidores_ferramentas").is_none(),
        "{}",
        abrir[0]["dados"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credencial_de_sessao_abre_o_mcp_e_recusa_a_invalida() {
    let amb = subir(true).await;
    let conversa = conversa_da_sessao(&amb, "sess-orq-1").await;
    let boa = credencial(&amb, "sess-orq-1", |_| {});

    let (st, v) = mcp(
        &amb,
        &boa,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    assert!(
        v["result"]["tools"]
            .as_array()
            .is_some_and(|t| !t.is_empty())
    );

    let (st, v) = mcp(&amb, &boa, &chamada("orq_conversas")).await;
    assert_eq!(st, 200, "{v}");
    assert_ne!(v["result"]["isError"], json!(true), "{v}");
    let _ = conversa;

    // Revogada, vencida, de outro servidor de ferramentas, de outro endereço: o mesmo 401.
    let revogada = credencial(&amb, "sess-orq-1", |c| c.revogada_unix = Some(1));
    let vencida = credencial(&amb, "sess-orq-1", |c| {
        c.expira_unix = util::agora_unix() - 1
    });
    let outra = credencial(&amb, "sess-orq-1", |c| {
        c.servidor_ferramentas = "outro".to_owned()
    });
    let longe = credencial(&amb, "sess-orq-1", |c| {
        c.url = "https://longe.exemplo/mcp".to_owned()
    });
    for (nome, cred) in [
        ("revogada", revogada),
        ("vencida", vencida),
        ("outro servidor", outra),
        ("outro endereço", longe),
        ("inexistente", "mcf_nao_existe_0123456789".to_owned()),
    ] {
        let (st, v) = mcp(&amb, &cred, &chamada("orq_conversas")).await;
        assert_eq!(st, 401, "{nome}: {v}");
    }

    // Sessão sem conversa no núcleo ainda (R1 A3): nenhuma ferramenta executa.
    let sem_conversa = credencial(&amb, "sess-sem-conversa", |_| {});
    let (st, v) = mcp(&amb, &sem_conversa, &chamada("orq_conversas")).await;
    assert!(
        st != 200 || v["result"]["isError"] == json!(true) || v.get("error").is_some(),
        "{v}"
    );
}

async fn configurar_retomada_erro() -> (
    Amb,
    Arc<Mutex<Option<Value>>>,
    Arc<std::sync::atomic::AtomicBool>,
) {
    use std::sync::atomic::AtomicBool;

    let amb = subir(true).await;
    let _ = conversa_da_sessao(&amb, "s-ana-1").await;
    let reg = json!({
        "no": "no-ana",
        "chave_publica": "kpub-teste-rwire",
        "impressao_digital": util::sha256_hex(b"no-ana"),
        "dono": ANA,
        "autorizados": [],
        "estado": "ativo",
        "maquina": "maq-no-ana",
        "usuario": "leo",
        "criado_em": util::agora(),
    });
    amb.srv.banco.gravar(NOS, "no-ana", &reg).unwrap();
    servico::agentes_contas::garantir_no_em_nos_usuarios_so(&amb.srv, "no-ana")
        .await
        .unwrap();

    let (tx, mut rx) = mpsc::unbounded_channel();
    let (ftx, frx) = watch::channel(false);
    let con = Arc::new(Conexao {
        no: "no-ana".to_owned(),
        geracao: 1,
        saida: tx,
        pendentes: Default::default(),
        fechada: frx,
        compativel: true,
    });
    travar(&amb.srv.conexoes).insert("no-ana".to_owned(), con.clone());

    let ultima_emissao: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let recusar_envio = Arc::new(AtomicBool::new(false));
    let srv_no = amb.srv.clone();
    let emissao_no = ultima_emissao.clone();
    let recusar_no = recusar_envio.clone();
    let seq = AtomicUsize::new(0);
    tokio::spawn(async move {
        let _manter = ftx;
        while let Some(msg) = rx.recv().await {
            let Saida::Texto(txt) = msg else { continue };
            let Ok(v) = serde_json::from_str::<Value>(&txt) else {
                continue;
            };
            let id = v["id"].as_str().unwrap_or_default().to_owned();
            let env = match v["nome"].as_str().unwrap_or_default() {
                "sessao.abrir" => {
                    let n = seq.fetch_add(1, Ordering::SeqCst) + 1;
                    json!({"v": 1, "tipo": "resposta", "id": id, "ok": true, "resultado": {"sessao": format!("s-ana-{n}")}})
                }
                "sessao.enviar" | "fila.soltar" => {
                    if recusar_no.load(Ordering::SeqCst) {
                        json!({"v": 1, "tipo": "resposta", "id": id, "ok": false, "erro": {"codigo": "no.falha", "mensagem": "falha simulada", "pode_repetir": false}})
                    } else {
                        let sess = v["dados"]["sessao"].as_str().unwrap_or_default();
                        let r_cred = servico::ferramentas::emitir(
                            &srv_no,
                            "no-ana",
                            &json!({
                                "v": 1,
                                "tipo": "pedido",
                                "id": "p-cred-retomar",
                                "nome": "credencial.emitir",
                                "dados": {
                                    "sessao": sess,
                                    "servidor_ferramentas": "orquestrador",
                                    "url": URL_ORQ,
                                    "ferramentas": ["orq_conversas", "orq_mandar"]
                                }
                            }),
                        );
                        *emissao_no.lock().unwrap() = Some(r_cred);
                        json!({"v": 1, "tipo": "resposta", "id": id, "ok": true, "resultado": {"situacao": "andando"}})
                    }
                }
                _ => json!({"v": 1, "tipo": "resposta", "id": id, "ok": true, "resultado": {}}),
            };
            if let Some(p) = travar(&con.pendentes).remove(&id) {
                let _ = p.resposta.send(env);
            }
        }
    });

    amb.desp
        .abrir_conversa(pedido_abrir(&amb))
        .await
        .expect("abre a conversa");
    (amb, ultima_emissao, recusar_envio)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retomar_sessao_em_erro_emite_credencial_sem_abrir_brecha_para_fechada_ou_outro_no() {
    use std::sync::atomic::Ordering;

    let (amb, ultima_emissao, recusar_envio) = configurar_retomada_erro().await;

    // Simula a sessão caindo em `estado = "erro"`.
    let mut s_val: Value = amb.srv.banco.ler(SESSOES, "s-ana-1").unwrap().unwrap();
    s_val["estado"] = json!("erro");
    amb.srv.banco.gravar(SESSOES, "s-ana-1", &s_val).unwrap();

    let emitir_antes = servico::ferramentas::emitir(
        &amb.srv,
        "no-ana",
        &json!({
            "v": 1, "tipo": "pedido", "id": "p-antes", "nome": "credencial.emitir",
            "dados": {
                "sessao": "s-ana-1",
                "servidor_ferramentas": "orquestrador",
                "url": URL_ORQ,
                "ferramentas": ["orq_conversas"]
            }
        }),
    );
    assert_eq!(
        emitir_antes["ok"], false,
        "em erro antes do envio: {emitir_antes}"
    );

    // Reenvia mensagem para retomar a sessão em `erro`.
    let (st, resp) = post_http(
        &amb,
        "/v1/sessoes/s-ana-1/enviar",
        "tok-rwire-ana-0123456789abcdef",
        &json!({"texto": "retomar", "origem": "pessoa"}),
    )
    .await;
    assert_eq!(st, 200, "enviar_na_sessao em erro: {resp}");

    let r_cred = ultima_emissao
        .lock()
        .unwrap()
        .take()
        .expect("nó pediu credencial");
    assert_eq!(
        r_cred["ok"], true,
        "credencial emitida na retomada: {r_cred}"
    );
    let cred_nova = r_cred["resultado"]["credencial"]
        .as_str()
        .unwrap()
        .to_owned();

    // A nova credencial autentica no `/api/orq/mcp`.
    let (st, v) = mcp(&amb, &cred_nova, &chamada("orq_conversas")).await;
    assert_eq!(st, 200, "{v}");
    assert_ne!(v["result"]["isError"], json!(true), "{v}");

    // Não abre brecha para outro nó.
    let outro_no = servico::ferramentas::emitir(
        &amb.srv,
        "no-outro",
        &json!({
            "v": 1, "tipo": "pedido", "id": "p-outro", "nome": "credencial.emitir",
            "dados": {
                "sessao": "s-ana-1",
                "servidor_ferramentas": "orquestrador",
                "url": URL_ORQ,
                "ferramentas": ["orq_conversas"]
            }
        }),
    );
    assert_eq!(
        outro_no["ok"], false,
        "outro nó não pode emitir: {outro_no}"
    );

    // Não abre brecha para sessão `fechada`.
    let mut s_val: Value = amb.srv.banco.ler(SESSOES, "s-ana-1").unwrap().unwrap();
    s_val["estado"] = json!("fechada");
    amb.srv.banco.gravar(SESSOES, "s-ana-1", &s_val).unwrap();
    *ultima_emissao.lock().unwrap() = None;
    let _ = post_http(
        &amb,
        "/v1/sessoes/s-ana-1/enviar",
        "tok-rwire-ana-0123456789abcdef",
        &json!({"texto": "tentar fechada", "origem": "pessoa"}),
    )
    .await;
    let s_apos: Value = amb.srv.banco.ler(SESSOES, "s-ana-1").unwrap().unwrap();
    assert_eq!(s_apos["estado"], "fechada", "fechada não pode virar livre");
    let r_fechada = ultima_emissao
        .lock()
        .unwrap()
        .take()
        .expect("nó tentou emitir");
    assert_eq!(
        r_fechada["ok"], false,
        "sessão fechada não emite: {r_fechada}"
    );

    // Se o envio ao nó falhar, `estado = "erro"` é restaurado.
    let mut s_val: Value = amb.srv.banco.ler(SESSOES, "s-ana-1").unwrap().unwrap();
    s_val["estado"] = json!("erro");
    amb.srv.banco.gravar(SESSOES, "s-ana-1", &s_val).unwrap();
    recusar_envio.store(true, Ordering::SeqCst);
    let (st, resp) = post_http(
        &amb,
        "/v1/sessoes/s-ana-1/enviar",
        "tok-rwire-ana-0123456789abcdef",
        &json!({"texto": "falha no", "origem": "pessoa"}),
    )
    .await;
    assert_ne!(st, 200, "falha simulada no nó: {resp}");
    let s_falha: Value = amb.srv.banco.ler(SESSOES, "s-ana-1").unwrap().unwrap();
    assert_eq!(s_falha["estado"], "erro", "falha no envio restaura erro");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retomar_sessao_em_erro_por_fila_soltar_emite_credencial_e_reverte_se_falhar() {
    use std::sync::atomic::Ordering;

    let (amb, ultima_emissao, recusar_envio) = configurar_retomada_erro().await;

    let mut s_val: Value = amb.srv.banco.ler(SESSOES, "s-ana-1").unwrap().unwrap();
    s_val["estado"] = json!("erro");
    amb.srv.banco.gravar(SESSOES, "s-ana-1", &s_val).unwrap();

    let (st, resp) = post_http(
        &amb,
        "/v1/sessoes/s-ana-1/fila/soltar",
        "tok-rwire-ana-0123456789abcdef",
        &json!({}),
    )
    .await;
    assert_eq!(st, 200, "fila/soltar em erro: {resp}");

    let r_cred = ultima_emissao
        .lock()
        .unwrap()
        .take()
        .expect("nó pediu credencial ao soltar fila");
    assert_eq!(
        r_cred["ok"], true,
        "credencial emitida ao soltar fila de sessão em erro: {r_cred}"
    );
    let cred_nova = r_cred["resultado"]["credencial"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st_mcp, v_mcp) = mcp(&amb, &cred_nova, &chamada("orq_conversas")).await;
    assert_eq!(st_mcp, 200, "{v_mcp}");
    assert_ne!(v_mcp["result"]["isError"], json!(true), "{v_mcp}");

    // Sessão fechada continua bloqueada.
    let mut s_val: Value = amb.srv.banco.ler(SESSOES, "s-ana-1").unwrap().unwrap();
    s_val["estado"] = json!("fechada");
    amb.srv.banco.gravar(SESSOES, "s-ana-1", &s_val).unwrap();
    *ultima_emissao.lock().unwrap() = None;
    let _ = post_http(
        &amb,
        "/v1/sessoes/s-ana-1/fila/soltar",
        "tok-rwire-ana-0123456789abcdef",
        &json!({}),
    )
    .await;
    let s_apos: Value = amb.srv.banco.ler(SESSOES, "s-ana-1").unwrap().unwrap();
    assert_eq!(s_apos["estado"], "fechada", "fechada não pode virar livre");
    let r_fechada = ultima_emissao
        .lock()
        .unwrap()
        .take()
        .expect("nó tentou emitir");
    assert_eq!(r_fechada["ok"], false, "fechada não emite: {r_fechada}");

    // Falha não-202 no nó restaura `estado = "erro"`.
    let mut s_val: Value = amb.srv.banco.ler(SESSOES, "s-ana-1").unwrap().unwrap();
    s_val["estado"] = json!("erro");
    amb.srv.banco.gravar(SESSOES, "s-ana-1", &s_val).unwrap();
    recusar_envio.store(true, Ordering::SeqCst);
    let (st_f, resp_f) = post_http(
        &amb,
        "/v1/sessoes/s-ana-1/fila/soltar",
        "tok-rwire-ana-0123456789abcdef",
        &json!({}),
    )
    .await;
    assert_ne!(st_f, 200, "falha simulada no nó em fila/soltar: {resp_f}");
    let s_falha: Value = amb.srv.banco.ler(SESSOES, "s-ana-1").unwrap().unwrap();
    assert_eq!(
        s_falha["estado"], "erro",
        "falha no fila/soltar restaura erro"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credencial_provisoria_em_voo_autoriza_initialize_e_tools_list_antes_de_sessao_aberta() {
    use servico::ferramentas::{EmVoo, Pedido, emitir, fim_da_abertura};

    let amb = subir(true).await;
    travar(&amb.srv.ferramentas_em_voo).insert(
        "no-ana".to_owned(),
        EmVoo {
            pessoa: ANA.to_owned(),
            servidores: vec![Pedido {
                nome: "orquestrador".to_owned(),
                url: URL_ORQ.to_owned(),
                ferramentas: vec!["orq_conversas".to_owned(), "orq_regras".to_owned()],
            }],
            sessao: None,
            agente: "claude".to_owned(),
        },
    );

    assert!(
        amb.srv
            .banco
            .ler::<Value>(SESSOES, "s-em-voo-1")
            .unwrap()
            .is_none(),
        "sessão ainda não pode existir em SESSOES durante abertura em voo"
    );

    let r_cred = emitir(
        &amb.srv,
        "no-ana",
        &json!({
            "v": 1,
            "tipo": "pedido",
            "id": "p-cred-voo",
            "nome": "credencial.emitir",
            "dados": {
                "sessao": "s-em-voo-1",
                "servidor_ferramentas": "orquestrador",
                "url": URL_ORQ,
                "ferramentas": ["orq_conversas", "orq_regras"]
            }
        }),
    );
    assert_eq!(r_cred["ok"], true, "emite credencial provisória: {r_cred}");
    let cred_voo = r_cred["resultado"]["credencial"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st_init, v_init) = mcp(
        &amb,
        &cred_voo,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-03-26"}
        }),
    )
    .await;
    assert_eq!(
        st_init, 200,
        "initialize em voo deve responder 200: {v_init}"
    );

    let (st_list, v_list) = mcp(
        &amb,
        &cred_voo,
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
    )
    .await;
    assert_eq!(
        st_list, 200,
        "tools/list em voo deve responder 200: {v_list}"
    );
    let tools = v_list["result"]["tools"]
        .as_array()
        .expect("result.tools array");
    assert_eq!(
        tools.len(),
        2,
        "tools/list com credencial limitada deve expor apenas a allowlist: {v_list}"
    );
    assert!(
        tools.iter().any(|t| t["name"] == "orq_conversas"),
        "tools/list deve incluir orq_conversas: {v_list}"
    );
    assert!(
        tools.iter().any(|t| t["name"] == "orq_regras"),
        "tools/list deve incluir orq_regras: {v_list}"
    );
    assert!(
        !tools.iter().any(|t| t["name"] == "orq_mandar"),
        "tools/list não pode expor ferramenta fora da credencial: {v_list}"
    );

    // Sem conversa_id (> 0) ainda recusa tools/call.
    let (st_call, v_call) = mcp(&amb, &cred_voo, &chamada("orq_conversas")).await;
    assert!(
        st_call != 200
            || v_call["result"]["isError"] == json!(true)
            || v_call.get("error").is_some(),
        "tools/call em voo sem conversa_id deve ser recusado: st={st_call} {v_call}"
    );

    // Quando a abertura em voo falha/é encerrada sem gravar sessão, a credencial é revogada (401).
    fim_da_abertura(&amb.srv, "no-ana", None);
    let (st_apos, v_apos) = mcp(
        &amb,
        &cred_voo,
        &json!({"jsonrpc": "2.0", "id": 3, "method": "initialize", "params": {}}),
    )
    .await;
    assert_eq!(
        st_apos, 401,
        "credencial provisória após fim_da_abertura(None) deve dar 401: {v_apos}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m08_credencial_limitada_filtra_tools_list_e_recusa_fora_da_lista() {
    let amb = subir(true).await;
    let _conv = conversa_da_sessao(&amb, "sess-m08-1").await;
    let cred = credencial(&amb, "sess-m08-1", |c| {
        c.ferramentas = vec!["orq_conversas".to_owned(), "orq_codigo".to_owned()];
    });

    let (st_list, v_list) = mcp(
        &amb,
        &cred,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
    )
    .await;
    assert_eq!(st_list, 200, "{v_list}");
    let nomes: Vec<&str> = v_list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(nomes.len(), 2, "allowlist M08: {nomes:?}");
    assert!(nomes.contains(&"orq_conversas"));
    assert!(nomes.contains(&"orq_codigo"));

    // Ferramenta permitida funciona.
    let (st_ok, v_ok) = mcp(&amb, &cred, &chamada("orq_conversas")).await;
    assert_eq!(st_ok, 200, "{v_ok}");
    assert_ne!(v_ok["result"]["isError"], json!(true), "{v_ok}");

    // Ferramenta fora da lista é recusada antes de despachar.
    let (st_neg, v_neg) = mcp(&amb, &cred, &chamada("orq_equipe")).await;
    assert_eq!(st_neg, 200, "{v_neg}");
    assert_eq!(v_neg["result"]["isError"], json!(true), "{v_neg}");

    // Dentro de `orq_codigo`, chamada permitida passa e chamada fora da allowlist é barrada.
    let (st_cod_ok, v_cod_ok) = mcp(
        &amb,
        &cred,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "orq_codigo",
                "arguments": { "codigo": "return await orq.conversas();" }
            }
        }),
    )
    .await;
    assert_eq!(st_cod_ok, 200, "{v_cod_ok}");
    assert_ne!(v_cod_ok["result"]["isError"], json!(true), "{v_cod_ok}");

    let (st_cod_neg, v_cod_neg) = mcp(
        &amb,
        &cred,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "orq_codigo",
                "arguments": { "codigo": "return await orq.equipe();" }
            }
        }),
    )
    .await;
    assert_eq!(st_cod_neg, 200, "{v_cod_neg}");
    assert_eq!(v_cod_neg["result"]["isError"], json!(true), "{v_cod_neg}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reemissao_orquestrador_em_sessao_ativa_com_catalogo_atualizado() {
    let amb = subir(true).await;
    let _conv = conversa_da_sessao(&amb, "sess-orq-cat-1").await;
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "sess-orq-cat-1",
            &json!({
                "sessao": "sess-orq-cat-1",
                "no": "no-ana",
                "dono_sessao": ANA,
                "estado": "dormindo",
                "ferramentas_autorizadas": [{
                    "nome": "orquestrador",
                    "url": URL_ORQ,
                    "ferramentas": ["orq_conversas"]
                }]
            }),
        )
        .unwrap();

    // Ferramenta nova do catálogo vivo (`orq_proxies` / `orq_conectores`) passa mesmo sem constar no campo antigo da sessão.
    let ok = servico::ferramentas::emitir(
        &amb.srv,
        "no-ana",
        &json!({
            "v": 1,
            "tipo": "pedido",
            "id": "p-cat-1",
            "nome": "credencial.emitir",
            "dados": {
                "sessao": "sess-orq-cat-1",
                "servidor_ferramentas": "orquestrador",
                "url": URL_ORQ,
                "ferramentas": ["orq_conversas", "orq_conectores", "orq_proxies"]
            }
        }),
    );
    assert_eq!(ok["ok"], json!(true), "reemissão orquestrador: {ok}");
    assert!(
        ok["resultado"]["credencial"]
            .as_str()
            .is_some_and(|s| s.starts_with("mcf_")),
        "{ok}"
    );

    // Ferramenta inventada fora do catálogo oficial segue recusada (403 / ok=false).
    let neg_ferr = servico::ferramentas::emitir(
        &amb.srv,
        "no-ana",
        &json!({
            "v": 1,
            "tipo": "pedido",
            "id": "p-cat-2",
            "nome": "credencial.emitir",
            "dados": {
                "sessao": "sess-orq-cat-1",
                "servidor_ferramentas": "orquestrador",
                "url": URL_ORQ,
                "ferramentas": ["orq_inexistente_999"]
            }
        }),
    );
    assert_eq!(neg_ferr["ok"], json!(false), "{neg_ferr}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sessao_antigravity_recebe_catalogo_compacto_em_voo_e_claude_recebe_completo() {
    use servico::ferramentas::{EmVoo, Pedido, emitir, fim_da_abertura};

    let amb = subir(true).await;
    let todas_ferramentas: Vec<String> = amb
        .nucleo
        .mcp
        .ferramentas()
        .into_iter()
        .map(|f| f.name)
        .collect();

    // 1) Abertura em voo de uma sessão Antigravity (antes de `sessao.aberta`).
    travar(&amb.srv.ferramentas_em_voo).insert(
        "no-ana".to_owned(),
        EmVoo {
            pessoa: ANA.to_owned(),
            servidores: vec![Pedido {
                nome: "orquestrador".to_owned(),
                url: URL_ORQ.to_owned(),
                ferramentas: todas_ferramentas.clone(),
            }],
            sessao: None,
            agente: "antigravity".to_owned(),
        },
    );

    let r_cred_ag = emitir(
        &amb.srv,
        "no-ana",
        &json!({
            "v": 1,
            "tipo": "pedido",
            "id": "p-ag-voo",
            "nome": "credencial.emitir",
            "dados": {
                "sessao": "s-ag-voo-1",
                "servidor_ferramentas": "orquestrador",
                "url": URL_ORQ,
                "ferramentas": todas_ferramentas
            }
        }),
    );
    assert_eq!(r_cred_ag["ok"], json!(true), "{r_cred_ag}");
    let cred_ag = r_cred_ag["resultado"]["credencial"].as_str().unwrap();

    let (st_ag, v_ag) = mcp(
        &amb,
        cred_ag,
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(st_ag, 200, "{v_ag}");
    let tools_ag = v_ag["result"]["tools"].as_array().unwrap();
    let nomes_ag: Vec<&str> = tools_ag.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(nomes_ag.contains(&"orq_chrome"), "{nomes_ag:?}");
    assert!(nomes_ag.contains(&"orq_desktop"), "{nomes_ag:?}");
    assert!(nomes_ag.contains(&"orq_muse"), "{nomes_ag:?}");
    assert!(
        !nomes_ag.contains(&"orq_computador"),
        "catálogo compacto deve omitir orq_computador: {nomes_ag:?}"
    );
    let bytes_ag: usize = tools_ag
        .iter()
        .map(|t| {
            let s = serde_json::to_string(&json!({
                "name": t["name"],
                "description": t["description"],
                "parameters": t["inputSchema"],
            }))
            .unwrap();
            assert!(
                s.len() <= 800,
                "{} excedeu 800 B ({} B)",
                t["name"],
                s.len()
            );
            s.len()
        })
        .sum();
    assert!(
        bytes_ag <= 13_000,
        "soma do catálogo Antigravity ({bytes_ag} B) excedeu 13000 B"
    );
    fim_da_abertura(&amb.srv, "no-ana", Some("s-ag-voo-1"));

    // 2) Sessão Claude gravada continua recebendo o catálogo Completo.
    let _conv = conversa_da_sessao(&amb, "s-claude-completo-1").await;
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-claude-completo-1",
            &json!({
                "no": "no-ana",
                "dono_sessao": ANA,
                "estado": "aberta",
                "agente": "claude"
            }),
        )
        .unwrap();
    let cred_cl = credencial(&amb, "s-claude-completo-1", |c| {
        c.ferramentas = todas_ferramentas.clone();
        c.agente = "claude".to_owned();
    });
    let (st_cl, v_cl) = mcp(
        &amb,
        &cred_cl,
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(st_cl, 200, "{v_cl}");
    let nomes_cl: Vec<&str> = v_cl["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(nomes_cl.contains(&"orq_chrome"), "{nomes_cl:?}");
    assert!(nomes_cl.contains(&"orq_computador"), "{nomes_cl:?}");
    assert!(
        nomes_cl.len() > nomes_ag.len(),
        "claude deve manter catálogo completo maior que compacto"
    );
}
