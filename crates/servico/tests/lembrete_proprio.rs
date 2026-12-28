//! Lembrete que a própria conversa deixou (dúvida #102989), visto pelo serviço.
//!
//! O agente de uma conversa do Antigravity deixava um lembrete para ela mesma (`orq_agendar`) e
//! a entrega era recusada: saía como `rotina`, e o Antigravity não roda rotina (C12-04.3). O
//! lembrete era cancelado e a conversa ficava esperando para sempre. Agora o lembrete de uma
//! ocorrência só (avulso ou evento único) que o agente deixou segue ao nó com a origem
//! `rotina` e o campo `lembrete_proprio: true`, e só para agente com
//! `lembrete_proprio_suportado` na tabela.
//!
//! Aqui o nó é falso e aceita o que chega (o motor de verdade, que confere o campo contra a
//! tabela dele, está em `tests/lembrete_proprio.rs`). O que se prova é o que o serviço manda e
//! o que ele recusa sozinho:
//!
//! 1. no Antigravity, o avulso e o evento único do agente chegam ao nó com o campo e fecham
//!    `mandado`; a série e a rotina por evento contínua seguem recusadas, como antes; o que a
//!    pessoa agendou vai como `pessoa`, sem campo;
//! 2. agente sem a marca (codex, gemini, grok, deepseek, ou fora da tabela): recusado, nada
//!    chega ao nó e o agendado é cancelado;
//! 3. no Claude e no OpenCode o envio é o de antes, byte a byte: `rotina`, sem campo;
//! 4. pela rota HTTP ninguém veste rotina de lembrete: o campo do pedido não é copiado, e a
//!    credencial de serviço segue recusada (`422`) no Antigravity;
//! 5. com a sessão `dormindo` ou em `erro`, que é como ela costuma estar na hora, o lembrete
//!    passa e chega ao nó;
//! 6. nó que não conhece o campo recusa como antes, e o lembrete é cancelado como antes.
//!
//! Os testes rodam no runtime de vários fios, como o serviço no ar (ver `p2_fila_parada.rs`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use servico::api::EnviadorAgendadoSrv;
use servico::banco::{NOS, SESSOES};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::despachante::DespachanteEquipeSrv;
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, sha256_hex};
use servico::nucleo::passo::{
    EnviadorConversa, FutEntrega, PedidoEntregaConversa, RelatorioPasso, executar_passo_com_entrega,
};
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Conexao, Saida, Srv, montar_app, travar, util};
use sqlx::SqlitePool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

const ORIGEM_OK: &str = "https://tela.exemplo";
const ANA: &str = "ana@exemplo.com";
const TOK_ANA: &str = "tok-lemb-ana-0123456789abcdef";
/// Credencial de serviço da mesma Ana: fala como `aplicativo`, `colega` ou `rotina` (S-8).
const TOK_ROBO: &str = "tok-lemb-robo-0123456789abcdef";
const NO_ANA: &str = "no-lemb-ana";

const MIN: i64 = 60_000;
const CAMPO: &str = "lembrete_proprio";

// ── Cliente HTTP e servidor (o arnês de `p2_fila_parada.rs`) ────────────────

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

async fn pedir(porta: u16, metodo: &str, caminho: &str, tok: &str, corpo: Option<&str>) -> Resp {
    let dados = corpo.unwrap_or("").as_bytes();
    let mut s = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\nContent-Length: {}\r\nAuthorization: Bearer {tok}\r\nOrigin: {ORIGEM_OK}\r\n",
        dados.len()
    );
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
    let cabeca_str = String::from_utf8_lossy(&buf[..i]);
    let mut linhas = cabeca_str.lines();
    let status = linhas
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let mut cabecalhos = HashMap::new();
    for l in linhas {
        if let Some((k, v)) = l.split_once(':') {
            cabecalhos.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let resto = buf.get(i + 4..).unwrap_or_default();
    let corpo = if cabecalhos
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        desfazer_chunked(resto)
    } else {
        resto.to_vec()
    };
    Resp { status, corpo }
}

fn token(t: &str, pessoa: &str, papel: Papel, tipo_ator: TipoAtor) -> Token {
    Token {
        resumo: format!("sha256:{}", sha256_hex(t)),
        pessoa: pessoa.to_owned(),
        nome: pessoa.to_owned(),
        papel,
        tipo_ator,
        escopos: Vec::new(),
    }
}

fn area_cfg(id: &str, caminho: &Path, membros: &[&str]) -> AreaConfig {
    AreaConfig {
        id: id.to_owned(),
        nome: id.to_owned(),
        descricao: String::new(),
        caminho: caminho.to_path_buf(),
        cor: "azul".to_owned(),
        arquivada: false,
        membros: membros.iter().map(|s| (*s).to_owned()).collect(),
    }
}

struct Pilha {
    porta: u16,
    srv: Arc<Srv>,
    nucleo: Arc<NucleoDominio>,
    _dir: tempfile::TempDir,
}

impl Pilha {
    fn pool(&self) -> &SqlitePool {
        self.nucleo.pool_nucleo()
    }
}

/// O servidor de `p2_fila_parada.rs` (rotas HTTP de pé, a Ana com token e nó, o despachante
/// real da equipe), mais uma credencial de serviço da mesma Ana para a rota de mensagens.
async fn subir() -> Pilha {
    let dir = tempfile::tempdir().unwrap();
    let pasta_srv = dir.path().join("srv");
    std::fs::create_dir_all(&pasta_srv).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let raiz = dir.path().join("areas");
    std::fs::create_dir_all(raiz.join("trabalho/subpasta")).unwrap();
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
            token(TOK_ANA, ANA, Papel::Usuario, TipoAtor::Pessoa),
            token(TOK_ROBO, ANA, Papel::Usuario, TipoAtor::Servico),
        ],
        origens_permitidas: vec![ORIGEM_OK.to_owned()],
        limites: Limites::default(),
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
        area: vec![area_cfg("trabalho", &raiz.join("trabalho"), &[ANA])],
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
        &[ANA.to_owned()],
    )
    .await
    .unwrap();

    // `auth_contas`, `pessoas.usuario` e `nos_usuarios_so`, como no mapeamento real do servidor.
    let agora_s = util::agora_unix();
    let agora_ms = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO auth_contas \
         (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, criado_em, atualizado_em) \
         VALUES (?1, ?1, ?1, 'usuario', 'completo', 'ativa', 'oidc', ?2, ?2) \
         ON CONFLICT(pessoa) DO UPDATE SET papel = excluded.papel, escopo_acesso = 'completo', estado = 'ativa', origem_auth = 'oidc'",
    )
    .bind(ANA)
    .bind(agora_s)
    .execute(nucleo.pool_nucleo())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO pessoas (email, nome, usuario, criado_em, visto_em) \
         VALUES (?1, ?1, 'ana', ?2, ?2) \
         ON CONFLICT(email) DO UPDATE SET usuario = excluded.usuario",
    )
    .bind(ANA)
    .bind(agora_ms)
    .execute(nucleo.pool_nucleo())
    .await
    .unwrap();
    sqlx::query(
        "INSERT OR IGNORE INTO nos_usuarios_so \
         (no_id, dono_pessoa, usuario_so_fixado, sistema_op, impressao_chave_no, pareado_em) \
         VALUES (?1, ?2, 'ana', 'linux', 'fp-teste', ?3)",
    )
    .bind(NO_ANA)
    .bind(ANA)
    .bind(agora_s)
    .execute(nucleo.pool_nucleo())
    .await
    .unwrap();

    let app = montar_app(srv.clone(), Some(nucleo.clone()));
    let l = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let porta = l.local_addr().unwrap().port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(l).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>()).await;
    });

    Pilha {
        porta,
        srv,
        nucleo,
        _dir: dir,
    }
}

// ── Nó falso ────────────────────────────────────────────────────────────────

/// O que o nó faz com um `sessao.enviar`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fila {
    /// Agente de pé e fila andando: o envio começa o turno.
    Anda,
    /// A fila tinha parado porque o agente caiu: o envio a solta e o pedido espera a vez
    /// dele (`na_fila`, sem `motivo_espera`).
    Reabre,
    /// Motor que não conhece o campo `lembrete_proprio`, com um agente que não roda rotina:
    /// recusa todo pedido de origem `rotina`, como antes desta mudança.
    RecusaRotina,
}

struct No {
    fila: Arc<Mutex<Fila>>,
    pedidos: Arc<Mutex<Vec<Value>>>,
}

impl No {
    fn fila(&self, f: Fila) {
        *self.fila.lock().unwrap() = f;
    }

    /// Os `dados` dos `sessao.enviar` que chegaram ao nó, na ordem.
    fn enviados(&self) -> Vec<Value> {
        self.pedidos
            .lock()
            .unwrap()
            .iter()
            .filter(|v| v["nome"] == "sessao.enviar")
            .map(|v| v["dados"].clone())
            .collect()
    }

    fn aberturas(&self) -> usize {
        self.pedidos
            .lock()
            .unwrap()
            .iter()
            .filter(|v| v["nome"] == "sessao.abrir")
            .count()
    }
}

/// Liga o nó da Ana. `sessao.abrir` devolve `s-lemb-<n>`; `sessao.enviar` segue a [`Fila`] do
/// momento e devolve o item `i-<n>`.
async fn ligar_no(p: &Pilha) -> No {
    let reg = json!({
        "no": NO_ANA,
        "chave_publica": "kpub-lemb-teste",
        "impressao_digital": util::sha256_hex(NO_ANA.as_bytes()),
        "dono": ANA,
        "autorizados": [],
        "estado": "ativo",
        "maquina": format!("maq-{NO_ANA}"),
        "usuario": "ana",
        "criado_em": util::agora(),
    });
    p.srv.banco.gravar(NOS, NO_ANA, &reg).unwrap();
    servico::agentes_contas::garantir_no_em_nos_usuarios_so(&p.srv, NO_ANA)
        .await
        .unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (ftx, frx) = watch::channel(false);
    let con = Arc::new(Conexao {
        no: NO_ANA.to_owned(),
        geracao: 1,
        saida: tx,
        pendentes: Default::default(),
        fechada: frx,
        compativel: true,
    });
    travar(&p.srv.conexoes).insert(NO_ANA.to_owned(), con.clone());
    let no = No {
        fila: Arc::new(Mutex::new(Fila::Anda)),
        pedidos: Arc::new(Mutex::new(Vec::new())),
    };
    let (fila, pedidos) = (no.fila.clone(), no.pedidos.clone());
    let sessoes = AtomicUsize::new(0);
    let itens = AtomicUsize::new(0);
    tokio::spawn(async move {
        let _manter = ftx;
        while let Some(msg) = rx.recv().await {
            let Saida::Texto(txt) = msg else { continue };
            let Ok(v) = serde_json::from_str::<Value>(&txt) else {
                continue;
            };
            pedidos.lock().unwrap().push(v.clone());
            let id = v["id"].as_str().unwrap_or_default().to_owned();
            let resposta: Result<Value, Value> = match v["nome"].as_str().unwrap_or_default() {
                "sessao.abrir" => {
                    let n = sessoes.fetch_add(1, Ordering::SeqCst) + 1;
                    Ok(json!({
                        "sessao": format!("s-lemb-{n}"),
                        "agente": "claude",
                        "primeiro_pedido": {"situacao": "entregue_agora", "item": format!("i-abre-{n}")}
                    }))
                }
                "sessao.enviar" => {
                    let n = itens.fetch_add(1, Ordering::SeqCst) + 1;
                    let item = format!("i-{n}");
                    let fila_agora = *fila.lock().unwrap();
                    match fila_agora {
                        Fila::Anda => Ok(
                            json!({"situacao": "entregue_agora", "item": item, "turno": format!("t-{n}")}),
                        ),
                        Fila::Reabre => {
                            Ok(json!({"situacao": "na_fila", "item": item, "posicao": 1}))
                        }
                        Fila::RecusaRotina if v["dados"]["origem"] == "rotina" => Err(json!({
                            "codigo": "agente.recurso_nao_suportado",
                            "mensagem": "Este agente não aceita pedidos de rotina.",
                            "pode_repetir": false,
                            "detalhes": {"recurso": "rotinas", "agente": "antigravity"}
                        })),
                        Fila::RecusaRotina => Ok(
                            json!({"situacao": "entregue_agora", "item": item, "turno": format!("t-{n}")}),
                        ),
                    }
                }
                "fila.soltar" => {
                    *fila.lock().unwrap() = Fila::Anda;
                    Ok(json!({"situacao": "andando", "itens": 1}))
                }
                _ => Ok(json!({})),
            };
            let env = match resposta {
                Ok(resultado) => {
                    json!({"v": 1, "tipo": "resposta", "id": id, "ok": true, "resultado": resultado})
                }
                Err(erro) => {
                    json!({"v": 1, "tipo": "resposta", "id": id, "ok": false, "erro": erro})
                }
            };
            if let Some(pend) = travar(&con.pendentes).remove(&id) {
                let _ = pend.resposta.send(env);
            }
        }
    });
    no
}

// ── Arranjo ─────────────────────────────────────────────────────────────────

/// Conversa aberta pela Caixa, com sessão de verdade neste servidor: `(conversa, sessão)`.
async fn conversa_pela_caixa(p: &Pilha, texto: &str, agora: i64) -> (i64, String) {
    let _ = pedir(
        p.porta,
        "POST",
        "/api/orq/configurar",
        TOK_ANA,
        Some(r#"{"entrega_servidor":true}"#),
    )
    .await;
    let r = pedir(
        p.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(&json!({"texto": texto}).to_string()),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.json());
    let item = r.json()["id"].as_i64().unwrap();
    let rel = executar_passo_com_entrega(&p.nucleo, agora, None).await;
    assert_eq!(rel.caixa_entregues, 1, "erros={:?}", rel.erros);
    sqlx::query_as(
        "SELECT c.id, c.sessao FROM itens i JOIN conversas c ON c.id = i.conversa_id \
         WHERE i.id = ?1",
    )
    .bind(item)
    .fetch_one(p.pool())
    .await
    .unwrap()
}

/// A cópia da sessão neste servidor.
fn copia(p: &Pilha, sessao: &str) -> Value {
    p.srv
        .banco
        .ler::<Value>(SESSOES, sessao)
        .unwrap()
        .expect("a sessão existe no servidor")
}

/// Põe a sessão (a cópia e a conversa) no agente e no estado do caso, sem turno aberto.
/// `parada_por` é o motivo da fila parada, como o `fila.mudou` do nó o deixaria.
async fn por_sessao(
    p: &Pilha,
    conv: i64,
    sessao: &str,
    agente: &str,
    estado: &str,
    parada_por: Option<&str>,
) {
    let mut s = copia(p, sessao);
    assert!(
        s["agente"].is_string(),
        "a cópia da sessão guarda o agente em `agente`: {s}"
    );
    s["agente"] = json!(agente);
    s["estado"] = json!(estado);
    s["turno"] = Value::Null;
    let mut fila = json!({"parada": parada_por.is_some(), "itens": []});
    if let Some(m) = parada_por {
        fila["parada_por"] = json!(m);
    }
    s["fila"] = fila;
    p.srv.banco.gravar(SESSOES, sessao, &s).unwrap();
    sqlx::query("UPDATE conversas SET agente = ?1 WHERE id = ?2")
        .bind(agente)
        .bind(conv)
        .execute(p.pool())
        .await
        .unwrap();
}

/// De quem é o agendado e como ele repete.
#[derive(Clone, Copy, Debug)]
enum Tipo {
    /// Uma vez, na hora marcada. No banco fica com `evento_sempre = 1`, o padrão da coluna.
    Avulso,
    /// De hora em hora (`repetir = 60`).
    Serie,
    /// Por evento, uma vez só (`evento_sempre = 0`).
    EventoUnico,
    /// Por evento, toda vez que ele acontecer (`evento_sempre = 1`).
    EventoContinuo,
}

/// Agendado de conversa já vencido e pronto para o passo, como o `orq_agendar` (`origem`
/// `agente`) ou a tela (`pessoa`) o deixam. O de evento já recebeu o evento dele.
async fn agendar(p: &Pilha, conv: i64, origem: &str, tipo: Tipo, texto: &str, quando: i64) -> i64 {
    let evento =
        json!({"nome": "entrega.no_ar", "em": quando, "dados": {"entrega": 7}}).to_string();
    let (repetir, nome_evento, sempre, dados): (i64, &str, i64, &str) = match tipo {
        Tipo::Avulso => (0, "", 1, ""),
        Tipo::Serie => (60, "", 1, ""),
        Tipo::EventoUnico => (0, "entrega.no_ar", 0, evento.as_str()),
        Tipo::EventoContinuo => (0, "entrega.no_ar", 1, evento.as_str()),
    };
    sqlx::query_scalar(
        "INSERT INTO agendados (email, conversa_id, texto, quando, repetir, estado, origem, \
         area_trabalho, evento, evento_dados, evento_sempre, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, 'agendado', ?6, 'trabalho', ?7, ?8, ?9, ?10, ?10) RETURNING id",
    )
    .bind(ANA)
    .bind(conv)
    .bind(texto)
    .bind(quando)
    .bind(repetir)
    .bind(origem)
    .bind(nome_evento)
    .bind(dados)
    .bind(sempre)
    .bind(quando - 1_000)
    .fetch_one(p.pool())
    .await
    .unwrap()
}

/// `(estado, vezes, cancelado_por, quando, evento_dados)` do agendado.
async fn agendado(p: &Pilha, id: i64) -> (String, i64, String, i64, String) {
    sqlx::query_as(
        "SELECT estado, vezes, cancelado_por, quando, evento_dados FROM agendados WHERE id = ?1",
    )
    .bind(id)
    .fetch_one(p.pool())
    .await
    .unwrap()
}

/// O enviador de verdade (`EnviadorAgendadoSrv`, o do `lib.rs`), guardando cada pedido que o
/// passo lhe entrega.
struct Espia {
    real: EnviadorAgendadoSrv,
    vistos: Mutex<Vec<PedidoEntregaConversa>>,
}

impl Espia {
    fn novo(p: &Pilha) -> Self {
        Self {
            real: EnviadorAgendadoSrv::novo(p.srv.clone()),
            vistos: Mutex::new(Vec::new()),
        }
    }

    /// O pedido que o passo montou para o agendado.
    fn pedido(&self, id: i64) -> PedidoEntregaConversa {
        let vistos = self.vistos.lock().unwrap();
        let achados: Vec<&PedidoEntregaConversa> =
            vistos.iter().filter(|x| x.agendado_id == id).collect();
        assert_eq!(
            achados.len(),
            1,
            "um pedido para o agendado {id}: {vistos:?}"
        );
        achados[0].clone()
    }
}

impl EnviadorConversa for Espia {
    fn entregar<'a>(&'a self, pedido: &'a PedidoEntregaConversa) -> FutEntrega<'a> {
        self.vistos.lock().unwrap().push(pedido.clone());
        self.real.entregar(pedido)
    }
}

async fn passo(p: &Pilha, env: &Espia, agora: i64) -> RelatorioPasso {
    executar_passo_com_entrega(&p.nucleo, agora, Some(env)).await
}

/// As chaves do `sessao.enviar` que chegou ao nó.
fn chaves(dados: &Value) -> BTreeSet<String> {
    dados
        .as_object()
        .expect("dados do comando")
        .keys()
        .cloned()
        .collect()
}

fn conjunto(chaves: &[&str]) -> BTreeSet<String> {
    chaves.iter().map(|s| (*s).to_owned()).collect()
}

/// O envio entregue: o passo conta um entregue e o agendado fecha (`mandado`, ou o próximo
/// `quando` na série). Devolve os `dados` do único `sessao.enviar` novo que chegou ao nó.
#[track_caller]
fn um_envio_novo(no: &No, antes: usize, rel: &RelatorioPasso, caso: &str) -> Value {
    assert_eq!(
        rel.agendados_conversa_entregues, 1,
        "{caso}: erros={:?}",
        rel.erros
    );
    assert_eq!(
        rel.agendados_conversa_encerrados, 0,
        "{caso}: {:?}",
        rel.erros
    );
    assert_eq!(rel.agendados_conversa_guardados, 0, "{caso}");
    let enviados = no.enviados();
    assert_eq!(enviados.len(), antes + 1, "{caso}: {enviados:?}");
    enviados[antes].clone()
}

/// A recusa permanente de sempre: o passo conta um encerrado, a linha do relatório diz o que
/// foi feito com o `422`, e nada novo chegou ao nó.
#[track_caller]
fn recusado_sem_chegar_ao_no(
    no: &No,
    antes: usize,
    rel: &RelatorioPasso,
    id: i64,
    oque: &str,
    caso: &str,
) {
    assert_eq!(
        rel.agendados_conversa_encerrados, 1,
        "{caso}: erros={:?}",
        rel.erros
    );
    assert_eq!(
        rel.agendados_conversa_entregues, 0,
        "{caso}: {:?}",
        rel.erros
    );
    assert_eq!(rel.agendados_conversa_guardados, 0, "{caso}");
    let linha = format!("agendado {id} {oque}: a conversa recusou a entrega: o envio voltou 422");
    assert!(
        rel.erros.iter().any(|e| e == &linha),
        "{caso}: falta a linha \"{linha}\": {:?}",
        rel.erros
    );
    assert_eq!(
        no.enviados().len(),
        antes,
        "{caso}: o que foi recusado chegou ao nó: {:?}",
        no.enviados()
    );
}

const TEXTO: &str = "Olhar se a release terminou e avisar a dona";

// ── 1. Antigravity ──────────────────────────────────────────────────────────

/// No Antigravity, o lembrete de uma ocorrência só que o agente deixou (avulso ou evento
/// único) chega ao nó com `origem: rotina` e `lembrete_proprio: true`, e fecha `mandado`. A
/// série e a rotina por evento contínua seguem recusadas como antes, sem chegar ao nó. O que
/// a pessoa agendou vai como `pessoa`, sem campo, repita ou não.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_antigravity_o_lembrete_do_agente_chega_e_a_rotina_segue_recusada() {
    let p = subir().await;
    let no = ligar_no(&p).await;
    let t0 = servico::nucleo::agora_ms();
    let (conv, sessao) = conversa_pela_caixa(&p, "Conversa no Antigravity", t0).await;
    por_sessao(&p, conv, &sessao, "antigravity", "livre", None).await;
    let env = Espia::novo(&p);
    let aberturas = no.aberturas();
    let mut agora = t0 + MIN;

    // Avulso do agente: é o caso da tarefa (63 dos 65 cancelados no banco de produção).
    let antes = no.enviados().len();
    let id = agendar(&p, conv, "agente", Tipo::Avulso, TEXTO, agora - 10_000).await;
    let rel = passo(&p, &env, agora).await;
    let d = um_envio_novo(&no, antes, &rel, "avulso do agente");
    let ped = env.pedido(id);
    assert!(ped.de_agente && !ped.como_pessoa, "{ped:?}");
    assert!(ped.ocorrencia_unica, "o avulso é ocorrência única: {ped:?}");
    assert_eq!(d["origem"], "rotina", "{d}");
    assert_eq!(d[CAMPO], true, "o lembrete do agente leva o campo: {d}");
    assert_eq!(d["sessao"], sessao.as_str(), "{d}");
    assert_eq!(chaves(&d), conjunto(&["sessao", "texto", "origem", CAMPO]));
    let texto = d["texto"].as_str().unwrap();
    assert!(texto.contains(&format!("«{TEXTO}»")), "{texto}");
    assert!(
        texto.contains("que o agente desta conversa deixou pra ela mesma"),
        "{texto}"
    );
    assert!(
        texto.contains("Não autoriza nada além do que eu já tinha autorizado"),
        "{texto}"
    );
    let (estado, vezes, cancelado_por, ..) = agendado(&p, id).await;
    assert_eq!(
        (estado.as_str(), vezes, cancelado_por.as_str()),
        ("mandado", 1, "")
    );
    // Uma vez só: o passo seguinte não manda de novo.
    let rel = passo(&p, &env, agora + 15_000).await;
    assert_eq!(rel.agendados_conversa_entregues, 0, "{:?}", rel.erros);
    assert_eq!(
        no.enviados().len(),
        antes + 1,
        "o lembrete foi mandado de novo"
    );

    // Evento único do agente (o lembrete por evento da #2395): mesma entrega.
    agora += MIN;
    por_sessao(&p, conv, &sessao, "antigravity", "livre", None).await;
    let antes = no.enviados().len();
    let id = agendar(&p, conv, "agente", Tipo::EventoUnico, TEXTO, agora - 10_000).await;
    let rel = passo(&p, &env, agora).await;
    let d = um_envio_novo(&no, antes, &rel, "evento único do agente");
    let ped = env.pedido(id);
    assert!(ped.de_agente && ped.ocorrencia_unica, "{ped:?}");
    assert_eq!(d["origem"], "rotina", "{d}");
    assert_eq!(d[CAMPO], true, "o evento único do agente leva o campo: {d}");
    assert!(
        d["texto"]
            .as_str()
            .unwrap()
            .contains("Disparou a rotina por evento"),
        "{d}"
    );
    let (estado, vezes, ..) = agendado(&p, id).await;
    assert_eq!((estado.as_str(), vezes), ("mandado", 1));

    // Série do agente no Antigravity (liberado para rotinas em 28/12/2026): entra como rotina,
    // sem o campo `lembrete_proprio`. Já em provedor sem `rotinas_suportadas` (`codex`), segue
    // recusada e só esta ocorrência é pulada.
    agora += MIN;
    por_sessao(&p, conv, &sessao, "antigravity", "livre", None).await;
    let antes = no.enviados().len();
    let quando = agora - 10_000;
    let id = agendar(&p, conv, "agente", Tipo::Serie, TEXTO, quando).await;
    let rel = passo(&p, &env, agora).await;
    let d = um_envio_novo(&no, antes, &rel, "série do agente no antigravity");
    assert_eq!(d["origem"], "rotina", "{d}");
    assert_eq!(chaves(&d), conjunto(&["sessao", "texto", "origem"]), "{d}");
    let ped = env.pedido(id);
    assert!(ped.de_agente && !ped.ocorrencia_unica, "{ped:?}");
    sqlx::query("UPDATE agendados SET estado = 'cancelado', cancelado_por = 'teste' WHERE id = ?1")
        .bind(id)
        .execute(p.pool())
        .await
        .unwrap();

    agora += MIN;
    por_sessao(&p, conv, &sessao, "codex", "livre", None).await;
    let antes = no.enviados().len();
    let quando = agora - 10_000;
    let id = agendar(&p, conv, "agente", Tipo::Serie, TEXTO, quando).await;
    let rel = passo(&p, &env, agora).await;
    recusado_sem_chegar_ao_no(&no, antes, &rel, id, "pulado", "série do agente no codex");
    let ped = env.pedido(id);
    assert!(ped.de_agente && !ped.ocorrencia_unica, "{ped:?}");
    let (estado, vezes, cancelado_por, q, _) = agendado(&p, id).await;
    assert_eq!(
        (estado.as_str(), vezes, cancelado_por.as_str()),
        ("agendado", 0, "")
    );
    assert_eq!(q, quando + 60 * MIN, "a série segue na próxima hora");
    sqlx::query("UPDATE agendados SET estado = 'cancelado', cancelado_por = 'teste' WHERE id = ?1")
        .bind(id)
        .execute(p.pool())
        .await
        .unwrap();

    // Rotina por evento contínua do agente: em `codex` (sem `rotinas_suportadas`) segue recusada
    // e volta a esperar.
    agora += MIN;
    por_sessao(&p, conv, &sessao, "codex", "livre", None).await;
    let antes = no.enviados().len();
    let id = agendar(
        &p,
        conv,
        "agente",
        Tipo::EventoContinuo,
        TEXTO,
        agora - 10_000,
    )
    .await;
    let rel = passo(&p, &env, agora).await;
    recusado_sem_chegar_ao_no(
        &no,
        antes,
        &rel,
        id,
        "pulado",
        "evento contínuo do agente no codex",
    );
    let ped = env.pedido(id);
    assert!(ped.de_agente && !ped.ocorrencia_unica, "{ped:?}");
    let (estado, vezes, cancelado_por, _, evento_dados) = agendado(&p, id).await;
    assert_eq!(
        (
            estado.as_str(),
            vezes,
            cancelado_por.as_str(),
            evento_dados.as_str()
        ),
        ("armado", 0, "", "")
    );
    sqlx::query("UPDATE agendados SET estado = 'cancelado', cancelado_por = 'teste' WHERE id = ?1")
        .bind(id)
        .execute(p.pool())
        .await
        .unwrap();

    // O que a pessoa agendou não muda: vai como pessoa, sem campo, repita ou não.
    for tipo in [Tipo::Avulso, Tipo::Serie] {
        agora += MIN;
        por_sessao(&p, conv, &sessao, "antigravity", "livre", None).await;
        let antes = no.enviados().len();
        let id = agendar(&p, conv, "pessoa", tipo, TEXTO, agora - 10_000).await;
        let rel = passo(&p, &env, agora).await;
        let d = um_envio_novo(&no, antes, &rel, &format!("{tipo:?} da pessoa"));
        let ped = env.pedido(id);
        assert!(ped.como_pessoa && !ped.de_agente, "{tipo:?}: {ped:?}");
        assert_eq!(d["origem"], "pessoa", "{tipo:?}: {d}");
        assert_eq!(
            chaves(&d),
            conjunto(&["sessao", "texto", "origem"]),
            "{tipo:?}"
        );
        sqlx::query(
            "UPDATE agendados SET estado = 'cancelado', cancelado_por = 'teste' \
             WHERE id = ?1 AND estado != 'mandado'",
        )
        .bind(id)
        .execute(p.pool())
        .await
        .unwrap();
    }
    assert_eq!(no.aberturas(), aberturas, "lembrete não abre sessão");

    // Depois do intervalo de nova tentativa, nada do que fechou ou foi recusado sai de novo.
    let antes = no.enviados().len();
    let rel = passo(&p, &env, agora + 11 * MIN).await;
    assert_eq!(rel.agendados_conversa_entregues, 0, "{:?}", rel.erros);
    assert_eq!(no.enviados().len(), antes, "algo foi mandado de novo");
}

// ── 2. Agente sem a marca ───────────────────────────────────────────────────

/// Agente que não roda rotina e não tem a marca (codex, gemini, grok, deepseek), e agente
/// fora da tabela: o lembrete do agente segue recusado pelo serviço. Nada chega ao nó e o
/// agendado é cancelado, como antes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sem_a_marca_o_lembrete_do_agente_segue_recusado() {
    let p = subir().await;
    let no = ligar_no(&p).await;
    let t0 = servico::nucleo::agora_ms();
    let (conv, sessao) = conversa_pela_caixa(&p, "Conversa sem a marca", t0).await;
    let env = Espia::novo(&p);
    let mut agora = t0 + MIN;
    for agente in ["codex", "gemini", "grok", "deepseek", "nao-existe"] {
        for tipo in [Tipo::Avulso, Tipo::EventoUnico] {
            agora += MIN;
            por_sessao(&p, conv, &sessao, agente, "livre", None).await;
            let antes = no.enviados().len();
            let id = agendar(&p, conv, "agente", tipo, TEXTO, agora - 10_000).await;
            let rel = passo(&p, &env, agora).await;
            let caso = format!("{agente}, {tipo:?}");
            recusado_sem_chegar_ao_no(&no, antes, &rel, id, "cancelado", &caso);
            let ped = env.pedido(id);
            assert!(ped.de_agente && ped.ocorrencia_unica, "{caso}: {ped:?}");
            let (estado, vezes, cancelado_por, ..) = agendado(&p, id).await;
            assert_eq!(
                (estado.as_str(), vezes, cancelado_por.as_str()),
                ("cancelado", 0, "sistema"),
                "{caso}"
            );
        }
    }
}

// ── 3. Agente que roda rotina ───────────────────────────────────────────────

/// No Claude e no OpenCode nada muda: o que o agente deixou sai como `rotina`, sem o campo,
/// repita ou não. O comando que chega ao nó tem as mesmas três chaves de antes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_claude_o_lembrete_sai_como_rotina_sem_o_campo() {
    let p = subir().await;
    let no = ligar_no(&p).await;
    let t0 = servico::nucleo::agora_ms();
    let (conv, sessao) = conversa_pela_caixa(&p, "Conversa no Claude", t0).await;
    assert_eq!(copia(&p, &sessao)["agente"], "claude");
    let env = Espia::novo(&p);
    let mut agora = t0 + MIN;
    for agente in ["claude", "opencode"] {
        for tipo in [
            Tipo::Avulso,
            Tipo::EventoUnico,
            Tipo::Serie,
            Tipo::EventoContinuo,
        ] {
            agora += MIN;
            por_sessao(&p, conv, &sessao, agente, "livre", None).await;
            let antes = no.enviados().len();
            let id = agendar(&p, conv, "agente", tipo, TEXTO, agora - 10_000).await;
            let rel = passo(&p, &env, agora).await;
            let caso = format!("{agente}, {tipo:?}");
            let d = um_envio_novo(&no, antes, &rel, &caso);
            assert_eq!(d["origem"], "rotina", "{caso}: {d}");
            assert_eq!(
                chaves(&d),
                conjunto(&["sessao", "texto", "origem"]),
                "{caso}: o envio é o de antes, sem campo novo: {d}"
            );
            let ped = env.pedido(id);
            assert_eq!(
                ped.ocorrencia_unica,
                matches!(tipo, Tipo::Avulso | Tipo::EventoUnico),
                "{caso}: {ped:?}"
            );
            // O que repete sairia de novo nos passos seguintes: encerra para o próximo caso.
            sqlx::query(
                "UPDATE agendados SET estado = 'cancelado', cancelado_por = 'teste' \
                 WHERE id = ?1 AND estado != 'mandado'",
            )
            .bind(id)
            .execute(p.pool())
            .await
            .unwrap();
        }
    }
}

// ── 4. Rota HTTP ────────────────────────────────────────────────────────────

async fn enviar_http(p: &Pilha, rota: &str, tok: &str, sessao: &str, corpo: Value) -> Resp {
    let caminho = match rota {
        "v1" => format!("/v1/sessoes/{sessao}/enviar"),
        _ => format!("/api/v1/sessoes/{sessao}/mensagens"),
    };
    pedir(p.porta, "POST", &caminho, tok, Some(&corpo.to_string())).await
}

/// Pela rota de mensagens ninguém veste rotina de lembrete. O campo `lembrete_proprio` do
/// pedido não é copiado para o comando, de credencial nenhuma; em agente sem `rotinas_suportadas`
/// (`codex`), a credencial de serviço que manda `origem: rotina` leva `422`, com o campo ou sem
/// ele; no Antigravity (que suporta rotinas), o campo do pedido também não é copiado; e não
/// existe origem `lembrete`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pela_rota_http_o_campo_nao_vale_e_a_rotina_segue_recusada() {
    let p = subir().await;
    let no = ligar_no(&p).await;
    let t0 = servico::nucleo::agora_ms();
    let (conv, sessao) = conversa_pela_caixa(&p, "Conversa da rota", t0).await;
    por_sessao(&p, conv, &sessao, "codex", "livre", None).await;

    // Serviço, rotina, provedor sem `rotinas_suportadas` (`codex`): 422, com o campo ou sem ele.
    for rota in ["v1", "api"] {
        for campo in [None, Some(json!(true)), Some(json!("true")), Some(json!(1))] {
            let antes = no.enviados().len();
            let mut corpo = json!({"texto": "rotina pela rota", "origem": "rotina"});
            if let Some(v) = &campo {
                corpo[CAMPO] = v.clone();
            }
            let r = enviar_http(&p, rota, TOK_ROBO, &sessao, corpo).await;
            let caso = format!("{rota}, campo {campo:?}");
            assert_eq!(r.status, 422, "{caso}: {}", r.json());
            assert_eq!(
                r.json()["erro"]["codigo"],
                "agente.recurso_nao_suportado",
                "{caso}: {}",
                r.json()
            );
            assert_eq!(
                r.json()["erro"]["detalhes"]["recurso"],
                "rotinas",
                "{caso}: {}",
                r.json()
            );
            assert_eq!(no.enviados().len(), antes, "{caso}: chegou ao nó");
        }
    }

    // No Antigravity (com `rotinas_suportadas = true`), rotina entra e o campo `lembrete_proprio`
    // do pedido HTTP nunca é copiado para o nó.
    por_sessao(&p, conv, &sessao, "antigravity", "livre", None).await;
    for rota in ["v1", "api"] {
        let antes = no.enviados().len();
        let r = enviar_http(
            &p,
            rota,
            TOK_ROBO,
            &sessao,
            json!({"texto": "rotina no Antigravity", "origem": "rotina", CAMPO: true}),
        )
        .await;
        assert_eq!(r.status, 200, "{rota}: {}", r.json());
        let enviados = no.enviados();
        assert_eq!(enviados.len(), antes + 1, "{rota}");
        assert_eq!(enviados[antes]["origem"], "rotina", "{rota}");
        assert_eq!(
            chaves(&enviados[antes]),
            conjunto(&["sessao", "texto", "origem"]),
            "{rota}: o campo do pedido HTTP não é copiado para o comando: {}",
            enviados[antes]
        );
    }

    // Não existe origem `lembrete`: a lista de origens é a de antes.
    let antes = no.enviados().len();
    let r = enviar_http(
        &p,
        "v1",
        TOK_ROBO,
        &sessao,
        json!({"texto": "origem inventada", "origem": "lembrete", CAMPO: true}),
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.json());
    assert_eq!(no.enviados().len(), antes);

    // Serviço com outra origem: entra como sempre, e o campo do pedido fica para trás.
    for rota in ["v1", "api"] {
        let antes = no.enviados().len();
        let r = enviar_http(
            &p,
            rota,
            TOK_ROBO,
            &sessao,
            json!({"texto": "recado de colega", "origem": "colega", CAMPO: true}),
        )
        .await;
        assert_eq!(r.status, 200, "{rota}: {}", r.json());
        let enviados = no.enviados();
        assert_eq!(enviados.len(), antes + 1, "{rota}");
        let d = &enviados[antes];
        assert_eq!(d["origem"], "colega", "{rota}: {d}");
        assert_eq!(
            chaves(d),
            conjunto(&["sessao", "texto", "origem"]),
            "{rota}: o campo do pedido não é copiado para o comando: {d}"
        );
    }

    // Pessoa: a origem é sempre `pessoa`, diga o pedido o que disser, e o campo não passa.
    por_sessao(&p, conv, &sessao, "antigravity", "livre", None).await;
    let antes = no.enviados().len();
    let r = enviar_http(
        &p,
        "v1",
        TOK_ANA,
        &sessao,
        json!({"texto": "pedido da Ana", "origem": "rotina", CAMPO: true}),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.json());
    let enviados = no.enviados();
    assert_eq!(enviados.len(), antes + 1);
    assert_eq!(enviados[antes]["origem"], "pessoa", "{}", enviados[antes]);
    assert_eq!(
        chaves(&enviados[antes]),
        conjunto(&["sessao", "texto", "origem"]),
        "{}",
        enviados[antes]
    );

    // No Claude a rotina de serviço entra como antes, e o campo do pedido não vai junto.
    por_sessao(&p, conv, &sessao, "claude", "livre", None).await;
    let antes = no.enviados().len();
    let r = enviar_http(
        &p,
        "v1",
        TOK_ROBO,
        &sessao,
        json!({"texto": "rotina no Claude", "origem": "rotina", CAMPO: true}),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.json());
    let enviados = no.enviados();
    assert_eq!(enviados.len(), antes + 1);
    assert_eq!(enviados[antes]["origem"], "rotina", "{}", enviados[antes]);
    assert_eq!(
        chaves(&enviados[antes]),
        conjunto(&["sessao", "texto", "origem"]),
        "o campo do pedido não é copiado para o comando: {}",
        enviados[antes]
    );
}

// ── 5. Sessão dormindo e em erro ────────────────────────────────────────────

/// Na hora do lembrete a conversa costuma estar parada: `dormindo`, ou em `erro` porque o
/// agente caiu. Nos dois casos o lembrete do agente passa pelo serviço e chega ao nó com o
/// campo; quem acorda a sessão é o nó (o motor de verdade está em `tests/lembrete_proprio.rs`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_antigravity_o_lembrete_chega_a_sessao_dormindo_e_em_erro() {
    let p = subir().await;
    let no = ligar_no(&p).await;
    let t0 = servico::nucleo::agora_ms();
    let (conv, sessao) = conversa_pela_caixa(&p, "Conversa parada", t0).await;
    let env = Espia::novo(&p);
    let mut agora = t0 + MIN;

    por_sessao(&p, conv, &sessao, "antigravity", "dormindo", None).await;
    let antes = no.enviados().len();
    let id = agendar(&p, conv, "agente", Tipo::Avulso, TEXTO, agora - 10_000).await;
    let rel = passo(&p, &env, agora).await;
    let d = um_envio_novo(&no, antes, &rel, "sessão dormindo");
    assert_eq!(
        (&d["origem"], &d[CAMPO]),
        (&json!("rotina"), &json!(true)),
        "{d}"
    );
    assert_eq!(agendado(&p, id).await.0, "mandado");

    // Em `erro` com a fila parada pela queda: o envio é a mensagem que reabre o agente (P-2).
    agora += MIN;
    por_sessao(&p, conv, &sessao, "antigravity", "erro", Some("queda")).await;
    no.fila(Fila::Reabre);
    let antes = no.enviados().len();
    let id = agendar(&p, conv, "agente", Tipo::Avulso, TEXTO, agora - 10_000).await;
    let rel = passo(&p, &env, agora).await;
    let d = um_envio_novo(&no, antes, &rel, "sessão em erro");
    assert_eq!(
        (&d["origem"], &d[CAMPO]),
        (&json!("rotina"), &json!(true)),
        "{d}"
    );
    assert_eq!(agendado(&p, id).await.0, "mandado");
    assert_eq!(copia(&p, &sessao)["estado"], "livre");

    // E a série do agente em provedor sem `rotinas_suportadas` (`codex`) segue recusada
    // com a sessão dormindo.
    agora += MIN;
    no.fila(Fila::Anda);
    por_sessao(&p, conv, &sessao, "codex", "dormindo", None).await;
    let antes = no.enviados().len();
    let id = agendar(&p, conv, "agente", Tipo::Serie, TEXTO, agora - 10_000).await;
    let rel = passo(&p, &env, agora).await;
    recusado_sem_chegar_ao_no(&no, antes, &rel, id, "pulado", "série, sessão dormindo");
}

// ── 6. Nó que não conhece o campo ───────────────────────────────────────────

/// Nó com motor anterior a esta mudança: ignora o campo e recusa o pedido como rotina. O
/// serviço trata a recusa como sempre tratou: o lembrete é cancelado uma vez e não volta.
/// Não piora o que já acontecia.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_que_nao_conhece_o_campo_recusa_e_o_lembrete_e_cancelado_como_antes() {
    let p = subir().await;
    let no = ligar_no(&p).await;
    let t0 = servico::nucleo::agora_ms();
    let (conv, sessao) = conversa_pela_caixa(&p, "Conversa em nó antigo", t0).await;
    por_sessao(&p, conv, &sessao, "antigravity", "livre", None).await;
    no.fila(Fila::RecusaRotina);
    let env = Espia::novo(&p);
    let agora = t0 + MIN;
    let antes = no.enviados().len();
    let id = agendar(&p, conv, "agente", Tipo::Avulso, TEXTO, agora - 10_000).await;

    let rel = passo(&p, &env, agora).await;
    assert_eq!(rel.agendados_conversa_encerrados, 1, "{:?}", rel.erros);
    assert_eq!(rel.agendados_conversa_entregues, 0, "{:?}", rel.erros);
    let enviados = no.enviados();
    assert_eq!(enviados.len(), antes + 1, "o serviço mandou, o nó recusou");
    assert_eq!(enviados[antes][CAMPO], true, "{}", enviados[antes]);
    let (estado, vezes, cancelado_por, ..) = agendado(&p, id).await;
    assert_eq!(
        (estado.as_str(), vezes, cancelado_por.as_str()),
        ("cancelado", 0, "sistema")
    );
    for dt in [15_000, 11 * MIN] {
        let _ = passo(&p, &env, agora + dt).await;
    }
    assert_eq!(
        no.enviados().len(),
        antes + 1,
        "o recusado não é mandado de novo"
    );
}
