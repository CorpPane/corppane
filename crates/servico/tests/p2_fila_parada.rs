//! P-2 do motor visto pelo serviço: a fila que parou de propósito (a pessoa parou, freio contra
//! laço, sessão anterior ao motivo da parada) guarda o que chega; a que parou porque o agente
//! caiu se desfaz com a mensagem seguinte. Aqui o nó é falso e responde como o motor responde
//! em cada caso (o motor de verdade está em `tests/aceite.rs`, `tp2_*`, e em
//! `p2_fila_parada_e2e.rs`); o que se prova é o que o serviço faz com a resposta:
//!
//! 1. resposta de dúvida a fila parada fica `guardada` uma vez, não marca `rodando`, não é
//!    reenviada, e passa a `entregue` quando a fila é solta; se a fila for solta por um
//!    caminho que não avisa (a volta do limite), o passo fecha a dúvida, e só a dúvida, quando
//!    a cópia da sessão que guarda a resposta diz que a fila anda e a dúvida já está guardada
//!    há 2 min;
//! 2. resposta que reabre a conversa marca `rodando` na hora, e a retomada automática não
//!    manda de novo o pedido original no mesmo passo;
//! 3. queda, retomada, nova queda: a retomada para na segunda;
//! 4. lembrete a sessão antiga em `erro` fica guardado uma vez e nada abre;
//! 5. pedido da Caixa: sessão em `erro` só recebe se a fila parou pela queda; o que fica
//!    guardado não põe a conversa em `trabalhando`;
//! 6. quem manda de outra conversa lê "guardada: fila parada", não "entregue";
//! 7. resposta de dúvida em sessão em `erro` nunca é descartada (queda reabre o agente; parada de
//!    propósito guarda); com a sessão `fechada`, resposta humana de conversa ativa é reencaminhada
//!    para um pedido novo, e só vira `descartada` (`sessao_encerrada`) quando não há como reencaminhar.
//!
//! Os testes rodam no runtime de vários fios, como o serviço no ar. `Banco::gravar` é síncrono:
//! num runtime de fio único ele segura o fio do teste enquanto espera a trava de escrita, a
//! tarefa do servidor que está no meio de uma transação não termina, e a gravação do auxiliar
//! estoura o prazo com `database is locked`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nucleo_equipe::empresa::ENTREGUE_FILA_PARADA;
use nucleo_equipe::trocas::{DespachanteConversas, PedidoAbrirConversa, PedidoEnviarConversa};
use nucleo_regras::regras::{AVISO_FILA_PARADA, IDADE_MINIMA_GUARDADA_MS};
use serde_json::{Value, json};
use servico::api::EnviadorAgendadoSrv;
use servico::banco::{NOS, SESSOES};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::despachante::DespachanteEquipeSrv;
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, RegistroTokenMcp, sha256_hex};
use servico::nucleo::passo::{EnviadorConversa, RelatorioPasso, executar_passo_com_entrega};
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Conexao, Saida, Srv, montar_app, travar, util};
use sqlx::SqlitePool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

const ORIGEM_OK: &str = "https://tela.exemplo";
const ANA: &str = "ana@exemplo.com";
const TOK_ANA: &str = "tok-p2-ana-0123456789abcdef";
const NO_ANA: &str = "no-p2-ana";

const MIN: i64 = 60_000;

// ── Cliente HTTP e servidor (o arnês de `caixa_paridade.rs`) ────────────────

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
    desp: Arc<DespachanteEquipeSrv>,
    /// A pasta da área `trabalho`: o `cwd` das conversas do teste.
    pasta: String,
    _dir: tempfile::TempDir,
}

impl Pilha {
    fn pool(&self) -> &SqlitePool {
        self.nucleo.pool_nucleo()
    }
}

/// O servidor de `caixa_paridade.rs` (rotas HTTP de pé, a Ana com token e nó), com o despachante
/// real da equipe ligado como no `lib.rs`: o envio a conversa, o sub chat e a retomada
/// automática saem pela mesma `enviar_na_sessao` da rota.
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
        token: vec![token(TOK_ANA, ANA, Papel::Usuario, TipoAtor::Pessoa)],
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
        desp,
        pasta,
        _dir: dir,
    }
}

// ── Nó falso que responde como o motor ──────────────────────────────────────

/// O que o nó faz com um `sessao.enviar`, como o motor depois do P-2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fila {
    /// Agente de pé e fila andando: o envio começa o turno.
    Anda,
    /// A fila tinha parado porque o agente caiu: o envio a solta, o agente reabre e o pedido
    /// espera a vez dele (`na_fila`, sem `motivo_espera`).
    Reabre,
    /// Fila parada de propósito (a pessoa parou, freio contra laço, sessão anterior ao motivo
    /// da parada): o envio fica guardado (`na_fila` com `motivo_espera: parada`).
    Parada,
}

/// Como o `fila.promover` do nó responde.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Promover {
    /// Roda o item e destrava o resto da fila.
    Solta,
    /// Injeta o item no turno em curso; a fila não se solta.
    Injeta,
    /// Só leva o item à frente de uma fila que segue parada.
    SegueParada,
}

struct No {
    fila: Arc<Mutex<Fila>>,
    promover: Arc<Mutex<Promover>>,
    pedidos: Arc<Mutex<Vec<Value>>>,
}

impl No {
    fn fila(&self, f: Fila) {
        *self.fila.lock().unwrap() = f;
    }

    fn promover(&self, p: Promover) {
        *self.promover.lock().unwrap() = p;
    }

    fn comandos(&self, nome: &str) -> Vec<Value> {
        self.pedidos
            .lock()
            .unwrap()
            .iter()
            .filter(|v| v["nome"] == nome)
            .cloned()
            .collect()
    }

    /// Os textos dos `sessao.enviar` que chegaram ao nó, na ordem.
    fn enviados(&self) -> Vec<String> {
        self.comandos("sessao.enviar")
            .iter()
            .map(|v| v["dados"]["texto"].as_str().unwrap_or_default().to_owned())
            .collect()
    }
}

/// Liga o nó da Ana. `sessao.abrir` devolve `s-p2-<n>`; `sessao.enviar` segue a [`Fila`] do
/// momento e devolve o item `i-<n>`; `fila.soltar` põe a fila para andar.
async fn ligar_no(p: &Pilha) -> No {
    let reg = json!({
        "no": NO_ANA,
        "chave_publica": "kpub-p2-teste",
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
        promover: Arc::new(Mutex::new(Promover::Solta)),
        pedidos: Arc::new(Mutex::new(Vec::new())),
    };
    let (fila, promover, pedidos) = (no.fila.clone(), no.promover.clone(), no.pedidos.clone());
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
            let resultado = match v["nome"].as_str().unwrap_or_default() {
                "sessao.abrir" => {
                    let n = sessoes.fetch_add(1, Ordering::SeqCst) + 1;
                    json!({
                        "sessao": format!("s-p2-{n}"),
                        "agente": "claude",
                        "primeiro_pedido": {"situacao": "entregue_agora", "item": format!("i-abre-{n}")}
                    })
                }
                "sessao.enviar" => {
                    let n = itens.fetch_add(1, Ordering::SeqCst) + 1;
                    let item = format!("i-{n}");
                    let fila_agora = *fila.lock().unwrap();
                    match fila_agora {
                        Fila::Anda => {
                            json!({"situacao": "entregue_agora", "item": item, "turno": format!("t-{n}")})
                        }
                        Fila::Reabre => json!({"situacao": "na_fila", "item": item, "posicao": 1}),
                        Fila::Parada => json!({
                            "situacao": "na_fila", "item": item, "posicao": 1,
                            "motivo_espera": "parada"
                        }),
                    }
                }
                "fila.soltar" => {
                    *fila.lock().unwrap() = Fila::Anda;
                    json!({"situacao": "andando", "itens": 1})
                }
                "fila.promover" => {
                    let item = v["dados"]["item"].clone();
                    let como = *promover.lock().unwrap();
                    match como {
                        Promover::Solta => {
                            *fila.lock().unwrap() = Fila::Anda;
                            json!({
                                "situacao": "entregue_agora", "item": item, "turno": "t-promovido",
                                "prioridade": "entrar_ja"
                            })
                        }
                        Promover::Injeta => json!({
                            "situacao": "entregue_agora", "item": item, "turno": "t-em-curso",
                            "prioridade": "entrar_ja", "injetado": true
                        }),
                        Promover::SegueParada => json!({
                            "situacao": "na_fila", "item": item, "posicao": 1,
                            "prioridade": "furar_fila", "fallback_de": "entrar_ja",
                            "motivo_espera": "parada"
                        }),
                    }
                }
                _ => json!({}),
            };
            let env =
                json!({"v": 1, "tipo": "resposta", "id": id, "ok": true, "resultado": resultado});
            if let Some(pend) = travar(&con.pendentes).remove(&id) {
                let _ = pend.resposta.send(env);
            }
        }
    });
    no
}

// ── Arranjo das conversas ───────────────────────────────────────────────────

/// Um passo inteiro do domínio (dreno da Caixa, entrega das respostas de dúvida, retomada),
/// sem lembrete de conversa.
async fn passo(p: &Pilha, agora: i64) -> RelatorioPasso {
    executar_passo_com_entrega(&p.nucleo, agora, None).await
}

/// Conversa aberta pela Caixa, com sessão de verdade neste servidor: `(conversa, sessão, item)`.
async fn conversa_pela_caixa(p: &Pilha, texto: &str, agora: i64) -> (i64, String, i64) {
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
    let rel = passo(p, agora).await;
    assert_eq!(rel.caixa_entregues, 1, "erros={:?}", rel.erros);
    let (conv, sessao): (i64, String) = sqlx::query_as(
        "SELECT c.id, c.sessao FROM itens i JOIN conversas c ON c.id = i.conversa_id \
         WHERE i.id = ?1",
    )
    .bind(item)
    .fetch_one(p.pool())
    .await
    .unwrap();
    (conv, sessao, item)
}

/// A cópia da sessão neste servidor.
fn copia(p: &Pilha, sessao: &str) -> Value {
    p.srv
        .banco
        .ler::<Value>(SESSOES, sessao)
        .unwrap()
        .expect("a sessão existe no servidor")
}

/// Põe a cópia da sessão como os eventos do nó a deixariam: `estado` e o estado da fila
/// (`fila.mudou`). `parada_por: None` é a sessão gravada antes de existir o motivo.
fn por_copia(p: &Pilha, sessao: &str, estado: &str, parada: bool, parada_por: Option<&str>) {
    let mut s = copia(p, sessao);
    s["estado"] = json!(estado);
    let mut fila = json!({"parada": parada, "itens": []});
    if let Some(m) = parada_por {
        fila["parada_por"] = json!(m);
    }
    s["fila"] = fila;
    p.srv.banco.gravar(SESSOES, sessao, &s).unwrap();
}

/// O agente pergunta e espera: dúvida `aberta`, conversa `esperando`, e o turno dele fechou
/// (o nó de mentira não manda `turno.fim`, então a marca `rodando` sai aqui).
async fn perguntar(p: &Pilha, conv: i64, pergunta: &str, agora: i64) -> i64 {
    let duv: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, criado_em) \
         VALUES (?1, ?2, ?3, '[\"Sim\",\"Não\"]', ?4) RETURNING id",
    )
    .bind(ANA)
    .bind(conv)
    .bind(pergunta)
    .bind(agora)
    .fetch_one(p.pool())
    .await
    .unwrap();
    sqlx::query(
        "UPDATE conversas SET situacao = 'esperando', espera = 'dúvida', rodando = 0, \
         rodando_desde = NULL WHERE id = ?1",
    )
    .bind(conv)
    .execute(p.pool())
    .await
    .unwrap();
    duv
}

/// A pessoa responde na tela.
async fn responder(p: &Pilha, duv: i64, resposta: &str) {
    let r = pedir(
        p.porta,
        "POST",
        &format!("/api/orq/duvidas/{duv}/responder"),
        TOK_ANA,
        Some(&json!({"resposta": resposta}).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.json());
}

/// `(estado, entregue_em, resultado)` da dúvida.
async fn duvida(p: &Pilha, id: i64) -> (String, Option<i64>, String) {
    sqlx::query_as("SELECT estado, entregue_em, resultado FROM duvidas WHERE id = ?1")
        .bind(id)
        .fetch_one(p.pool())
        .await
        .unwrap()
}

/// `(situacao, rodando)` da conversa.
async fn conversa(p: &Pilha, id: i64) -> (String, i64) {
    sqlx::query_as("SELECT situacao, rodando FROM conversas WHERE id = ?1")
        .bind(id)
        .fetch_one(p.pool())
        .await
        .unwrap()
}

/// A conversa como fica depois que o agente cai sem fechar o turno: nada rodando, `parou_em`
/// marcado e nenhuma resposta do agente. É o que a retomada automática chama de `caiu`.
async fn conversa_caiu(p: &Pilha, conv: i64, parou_em: i64) {
    sqlx::query(
        "UPDATE conversas SET rodando = 0, parou_em = ?1, ultima_resposta = '', limite = '' \
         WHERE id = ?2",
    )
    .bind(parou_em)
    .bind(conv)
    .execute(p.pool())
    .await
    .unwrap();
}

/// A conversa como fica quando o turno acaba sem concluir (a pessoa parou, o agente caiu):
/// `parou`, e nada rodando (o `turno.fim` que soltaria a marca não vem do nó de mentira).
async fn conversa_parou(p: &Pilha, conv: i64, espera: &str) {
    sqlx::query(
        "UPDATE conversas SET situacao = 'parou', espera = ?1, rodando = 0, \
         rodando_desde = NULL WHERE id = ?2",
    )
    .bind(espera)
    .bind(conv)
    .execute(p.pool())
    .await
    .unwrap();
}

/// A conversa passa a outra sessão (a troca no limite): a fila da antiga fica para trás.
async fn trocar_de_sessao(p: &Pilha, conv: i64, para: &str) {
    sqlx::query("UPDATE conversas SET sessao = ?1 WHERE id = ?2")
        .bind(para)
        .bind(conv)
        .execute(p.pool())
        .await
        .unwrap();
}

/// As retomadas automáticas gravadas para o item: `(estado, tentativas)`.
async fn retomada_do_item(p: &Pilha, item: i64) -> Option<(String, i64)> {
    sqlx::query_as("SELECT estado, tentativas FROM retomadas WHERE item_id = ?1")
        .bind(item)
        .fetch_optional(p.pool())
        .await
        .unwrap()
}

async fn fila_da_sessao(p: &Pilha, sessao: &str, acao: &str, corpo: Value) -> Resp {
    pedir(
        p.porta,
        "POST",
        &format!("/v1/sessoes/{sessao}/fila/{acao}"),
        TOK_ANA,
        Some(&corpo.to_string()),
    )
    .await
}

/// As linhas da trilha (`eventos.db::registro`) com essa ação e esse alvo.
async fn trilha(p: &Pilha, acao: &str, alvo: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT detalhe FROM registro WHERE email = ?1 AND acao = ?2 AND alvo = ?3 ORDER BY id",
    )
    .bind(ANA)
    .bind(acao)
    .bind(alvo)
    .fetch_all(p.nucleo.pool_eventos())
    .await
    .unwrap()
}

/// Pedido da Caixa direto a uma conversa que já existe (nasce `decidido`).
async fn pedido_na_conversa(p: &Pilha, conv: i64, texto: &str) -> i64 {
    let r = pedir(
        p.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(&json!({"texto": texto, "conversa": conv}).to_string()),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.json());
    r.json()["id"].as_i64().unwrap()
}

/// `(estado, erro)` do item da Caixa; no item entregue, `erro` leva o aviso da entrega.
async fn item_da_caixa(p: &Pilha, id: i64) -> (String, String) {
    sqlx::query_as("SELECT estado, erro FROM itens WHERE id = ?1")
        .bind(id)
        .fetch_one(p.pool())
        .await
        .unwrap()
}

/// Conversa com sessão aberta pelo despachante da equipe (a mesma abertura da rota), como as
/// conversas entre agentes: `(conversa, sessão)`.
async fn conversa_pelo_despachante(p: &Pilha, titulo: &str) -> (i64, String) {
    let sessao = p
        .desp
        .abrir_conversa(PedidoAbrirConversa {
            email: ANA.to_owned(),
            pedido: format!("Pedido de {titulo}"),
            agente: "claude".to_owned(),
            modelo: String::new(),
            esforco: String::new(),
            cwd: p.pasta.clone(),
            titulo: titulo.to_owned(),
            funcionario_id: None,
            startup_id: None,
            mae_id: None,
            area: "trabalho".to_owned(),
            area_trabalho: "trabalho".to_owned(),
            no_de: None,
            de: None,
        })
        .await
        .expect("abertura pelo despachante")
        .sessao;
    let t = servico::nucleo::agora_ms();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, situacao_em, situacao_de, ultima_atividade, criado_em, \
         atualizado_em) \
         VALUES (?1, 'claude', ?2, ?3, 'trabalho', 'trabalho', 'ativa', 1, ?4, 'trabalhando', ?5, \
         'app', ?5, ?5, ?5) RETURNING id",
    )
    .bind(ANA)
    .bind(&sessao)
    .bind(titulo)
    .bind(&p.pasta)
    .bind(t)
    .fetch_one(p.pool())
    .await
    .unwrap();
    (id, sessao)
}

/// Uma ferramenta `orq_*` chamada pela conversa do token: o texto que o agente lê e se veio
/// como erro.
async fn chamar_orq(p: &Pilha, tok: &str, ferramenta: &str, argumentos: Value) -> (String, bool) {
    let corpo = json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
        "params": {"name": ferramenta, "arguments": argumentos}});
    let r = pedir(
        p.porta,
        "POST",
        "/api/orq/mcp",
        tok,
        Some(&corpo.to_string()),
    )
    .await;
    let v = r.json();
    (
        v["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        v["result"]["isError"] == json!(true),
    )
}

// ── 1. Resposta de dúvida a fila parada ─────────────────────────────────────

/// Resposta de dúvida que o nó só guardou numa fila parada de propósito: a dúvida fica
/// `guardada` uma vez, com o item da fila que a guarda; a conversa não vira `trabalhando` nem
/// `rodando`; a cópia da sessão não fica `livre` à toa; nada é reenviado nos passos seguintes
/// e a retomada automática não dispara. Solta a fila, a dúvida passa a `entregue`, com
/// `entregue_em`, e a conversa a `trabalhando` e `rodando`. Vale para a fila que a pessoa parou
/// e para a sessão em `erro` gravada antes de existir o motivo da parada.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2_resposta_a_fila_parada_fica_guardada_uma_vez_e_segue_ao_soltar() {
    for (estado_copia, parada_por) in [("livre", Some("pessoa")), ("erro", None)] {
        let caso = format!("cópia em {estado_copia}, parada_por {parada_por:?}");
        let p = subir().await;
        let no = ligar_no(&p).await;
        let t0 = servico::nucleo::agora_ms();
        let (conv, sessao, _) = conversa_pela_caixa(&p, "Conversa que vai perguntar", t0).await;
        let duv = perguntar(&p, conv, "Pode publicar?", t0 + 1_000).await;
        por_copia(&p, &sessao, estado_copia, true, parada_por);
        no.fila(Fila::Parada);
        let antes = no.enviados().len();
        responder(&p, duv, "Sim, pode publicar").await;
        let t1 = servico::nucleo::agora_ms();

        let rel = passo(&p, t1 + 1_000).await;
        assert_eq!(
            rel.caixa_duvidas_guardadas, 1,
            "{caso}: erros={:?}",
            rel.erros
        );
        assert_eq!(rel.caixa_duvidas_entregues, 0, "{caso}");
        assert_eq!(rel.retomada_disparadas, 0, "{caso}");
        let enviados = no.enviados();
        assert_eq!(enviados.len(), antes + 1, "{caso}: {enviados:?}");
        assert!(
            enviados[antes].contains("Sim, pode publicar"),
            "{caso}: {enviados:?}"
        );
        let (estado, entregue_em, resultado) = duvida(&p, duv).await;
        assert_eq!(estado, "guardada", "{caso}");
        assert_eq!(entregue_em, None, "{caso}: guardada não é entregue");
        assert_eq!(
            resultado,
            format!(
                "{AVISO_FILA_PARADA} · item i-{} · sessão {sessao}",
                antes + 1
            ),
            "{caso}"
        );
        assert_eq!(
            conversa(&p, conv).await,
            ("esperando".to_owned(), 0),
            "{caso}"
        );
        assert_eq!(copia(&p, &sessao)["estado"], estado_copia, "{caso}");

        // Guardada entra uma vez só: os passos seguintes não mandam a resposta de novo, e a
        // retomada automática não manda o pedido original por cima.
        for dt in [3 * MIN, 5 * MIN, 9 * MIN] {
            let rel = passo(&p, t1 + dt).await;
            assert_eq!(rel.caixa_duvidas_guardadas, 0, "{caso} +{dt}");
            assert_eq!(rel.caixa_duvidas_entregues, 0, "{caso} +{dt}");
            assert_eq!(rel.retomada_disparadas, 0, "{caso} +{dt}");
            assert!(
                !rel.erros.iter().any(|e| e.contains("dúvida")),
                "{caso} +{dt}: {:?}",
                rel.erros
            );
        }
        assert_eq!(
            no.enviados().len(),
            antes + 1,
            "{caso}: a resposta guardada foi reenviada"
        );
        assert_eq!(duvida(&p, duv).await.0, "guardada", "{caso}");

        // A pessoa solta a fila: a resposta segue para o agente e a dúvida passa a `entregue`.
        let r = fila_da_sessao(&p, &sessao, "soltar", json!({})).await;
        assert_eq!(r.status, 200, "{caso}: {}", r.json());
        let (estado, entregue_em, resultado) = duvida(&p, duv).await;
        assert_eq!(estado, "entregue", "{caso}");
        assert!(entregue_em.is_some(), "{caso}");
        assert_eq!(resultado, "", "{caso}");
        assert_eq!(
            conversa(&p, conv).await,
            ("trabalhando".to_owned(), 1),
            "{caso}"
        );
        // Soltar de novo não muda nada, e a retomada não manda o pedido original por cima.
        let r = fila_da_sessao(&p, &sessao, "soltar", json!({})).await;
        assert_eq!(r.status, 200, "{caso}: {}", r.json());
        let rel = passo(&p, t1 + 9 * MIN + 30_000).await;
        assert_eq!(rel.retomada_disparadas, 0, "{caso}");
        assert_eq!(no.enviados().len(), antes + 1, "{caso}");
        assert_eq!(duvida(&p, duv).await.0, "entregue", "{caso}");
    }
}

/// A volta da dúvida guardada no `fila.promover`: o que só leva o item à frente de uma fila
/// que segue parada não muda nenhuma; o que injeta o item no turno em curso vale só para a
/// dúvida daquele item; o que roda o item e destrava o resto vale para todas.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2_promover_so_passa_a_entregue_a_duvida_que_seguiu() {
    let p = subir().await;
    let no = ligar_no(&p).await;
    let t0 = servico::nucleo::agora_ms();
    let (conv, sessao, _) = conversa_pela_caixa(&p, "Conversa com três perguntas", t0).await;
    let d1 = perguntar(&p, conv, "Primeira?", t0 + 1_000).await;
    let d2 = perguntar(&p, conv, "Segunda?", t0 + 2_000).await;
    let d3 = perguntar(&p, conv, "Terceira?", t0 + 3_000).await;
    por_copia(&p, &sessao, "livre", true, Some("pessoa"));
    no.fila(Fila::Parada);
    for (d, r) in [
        (d1, "Resposta um"),
        (d2, "Resposta dois"),
        (d3, "Resposta três"),
    ] {
        responder(&p, d, r).await;
    }
    let t1 = servico::nucleo::agora_ms();
    let rel = passo(&p, t1 + 1_000).await;
    assert_eq!(rel.caixa_duvidas_guardadas, 3, "erros={:?}", rel.erros);
    // O item da fila que guarda cada resposta fica no `resultado` da dúvida, antes da sessão.
    let item_de = |resultado: String| {
        resultado
            .split(" · ")
            .find_map(|parte| parte.strip_prefix("item "))
            .unwrap_or_default()
            .to_owned()
    };
    let i2 = item_de(duvida(&p, d2).await.2);
    let i3 = item_de(duvida(&p, d3).await.2);
    assert!(
        i2.starts_with("i-") && i3.starts_with("i-") && i2 != i3,
        "{i2} {i3}"
    );

    // Só levou o item à frente: a fila segue parada e nenhuma dúvida muda.
    no.promover(Promover::SegueParada);
    let r = fila_da_sessao(&p, &sessao, "promover", json!({"item": i2})).await;
    assert_eq!(r.status, 200, "{}", r.json());
    for d in [d1, d2, d3] {
        assert_eq!(duvida(&p, d).await.0, "guardada", "dúvida {d}");
    }

    // Injetou o item no turno em curso: só a dúvida dele seguiu.
    no.promover(Promover::Injeta);
    let r = fila_da_sessao(&p, &sessao, "promover", json!({"item": i2})).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(duvida(&p, d1).await.0, "guardada");
    let (estado, entregue_em, _) = duvida(&p, d2).await;
    assert_eq!(estado, "entregue");
    assert!(entregue_em.is_some());
    assert_eq!(duvida(&p, d3).await.0, "guardada");

    // Rodou o item e destravou o resto: as outras duas seguem também.
    no.promover(Promover::Solta);
    let r = fila_da_sessao(&p, &sessao, "promover", json!({"item": i3})).await;
    assert_eq!(r.status, 200, "{}", r.json());
    for d in [d1, d3] {
        let (estado, entregue_em, _) = duvida(&p, d).await;
        assert_eq!(estado, "entregue", "dúvida {d}");
        assert!(entregue_em.is_some(), "dúvida {d}");
    }
    assert_eq!(conversa(&p, conv).await, ("trabalhando".to_owned(), 1));
}

/// Uma conversa com a resposta de uma dúvida guardada na fila parada do nó:
/// `(conversa, sessão, dúvida, hora do passo que a guardou)`. `copia_parada` diz o que a cópia
/// da sessão neste servidor mostra nessa hora (`false` é a cópia atrasada: a pessoa acabou de
/// parar e o `fila.mudou` ainda não chegou).
async fn conversa_com_guardada(p: &Pilha, no: &No, copia_parada: bool) -> (i64, String, i64, i64) {
    let t0 = servico::nucleo::agora_ms();
    let (conv, sessao, _) = conversa_pela_caixa(p, "Conversa que vai perguntar", t0).await;
    let duv = perguntar(p, conv, "Pode publicar?", t0 + 1_000).await;
    por_copia(
        p,
        &sessao,
        "livre",
        copia_parada,
        copia_parada.then_some("pessoa"),
    );
    no.fila(Fila::Parada);
    responder(p, duv, "Sim, pode publicar").await;
    let t_guardada = servico::nucleo::agora_ms() + 1_000;
    let rel = passo(p, t_guardada).await;
    assert_eq!(rel.caixa_duvidas_guardadas, 1, "erros={:?}", rel.erros);
    assert_eq!(
        rel.caixa_duvidas_reconciliadas, 0,
        "o passo que guarda a resposta não a dá por entregue"
    );
    assert_eq!(duvida(p, duv).await.0, "guardada");
    (conv, sessao, duv, t_guardada)
}

/// A fila que guardava a resposta foi solta por um caminho que não passa pelo `fila.soltar` da
/// API (a volta do limite manda o comando direto ao nó): o serviço só fica sabendo pelo
/// `fila.mudou`, na cópia da sessão. O passo fecha cada dúvida em `entregue` quando ela já está
/// `guardada` há `IDADE_MINIMA_GUARDADA_MS`: a mais nova, ainda sem a idade, não segura a mais
/// antiga da mesma fila. Só a dúvida muda: a conversa não vira `trabalhando` nem `rodando` (o
/// turno dessa resposta pode já ter acabado), nada é mandado de novo ao nó e a retomada
/// automática não dispara.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2_guardada_com_a_fila_solta_por_outro_caminho_fecha_so_a_duvida() {
    let p = subir().await;
    let no = ligar_no(&p).await;
    let (conv, sessao, duv, t_guardada) = conversa_com_guardada(&p, &no, true).await;
    // Outra resposta guardada na mesma fila, meio minuto depois.
    let duv2 = perguntar(&p, conv, "E avisar o time?", t_guardada + 20_000).await;
    responder(&p, duv2, "Sim, avisa o time").await;
    let t_guardada2 = t_guardada + 30_000;
    let rel = passo(&p, t_guardada2).await;
    assert_eq!(rel.caixa_duvidas_guardadas, 1, "erros={:?}", rel.erros);
    assert_eq!(rel.caixa_duvidas_reconciliadas, 0);
    let enviados = no.enviados().len();

    // A volta do limite solta a fila no nó, e o `fila.mudou` chega à cópia.
    no.fila(Fila::Anda);
    por_copia(&p, &sessao, "livre", false, None);

    // Antes da idade mínima, nada muda.
    let rel = passo(&p, t_guardada + IDADE_MINIMA_GUARDADA_MS - 1).await;
    assert_eq!(rel.caixa_duvidas_reconciliadas, 0, "erros={:?}", rel.erros);
    assert_eq!(duvida(&p, duv).await.0, "guardada");
    let conversa_antes = conversa(&p, conv).await;
    assert_eq!(conversa_antes, ("esperando".to_owned(), 0));

    // Na idade mínima, a dúvida fecha. A outra, guardada depois, ainda não.
    let na_hora = t_guardada + IDADE_MINIMA_GUARDADA_MS;
    let rel = passo(&p, na_hora).await;
    assert_eq!(rel.caixa_duvidas_reconciliadas, 1, "erros={:?}", rel.erros);
    assert_eq!(rel.caixa_duvidas_entregues, 0);
    assert_eq!(rel.caixa_duvidas_guardadas, 0);
    assert_eq!(rel.retomada_disparadas, 0);
    assert_eq!(
        duvida(&p, duv).await,
        ("entregue".to_owned(), Some(na_hora), String::new())
    );
    assert_eq!(duvida(&p, duv2).await.0, "guardada");
    let anotado = trilha(&p, "duvida-entregue", &duv.to_string()).await;
    assert_eq!(anotado.len(), 1, "{anotado:?}");
    assert!(anotado[0].contains("outro caminho"), "{anotado:?}");

    // Só a dúvida muda: a conversa fica como estava, e nada foi mandado ao nó.
    assert_eq!(
        conversa(&p, conv).await,
        conversa_antes,
        "a reconciliação mexeu na conversa"
    );
    assert_eq!(
        no.enviados().len(),
        enviados,
        "a resposta foi mandada de novo"
    );
    assert!(
        no.comandos("fila.soltar").is_empty(),
        "o passo não solta fila"
    );

    // A segunda fecha quando chega à idade dela.
    let na_hora2 = t_guardada2 + IDADE_MINIMA_GUARDADA_MS;
    let rel = passo(&p, na_hora2).await;
    assert_eq!(rel.caixa_duvidas_reconciliadas, 1, "erros={:?}", rel.erros);
    assert_eq!(
        duvida(&p, duv2).await,
        ("entregue".to_owned(), Some(na_hora2), String::new())
    );

    // Os passos seguintes não fecham de novo nem acordam a conversa.
    let rel = passo(&p, na_hora2 + MIN).await;
    assert_eq!(rel.caixa_duvidas_reconciliadas, 0, "erros={:?}", rel.erros);
    assert_eq!(rel.retomada_disparadas, 0);
    assert_eq!(duvida(&p, duv).await.1, Some(na_hora));
    assert_eq!(conversa(&p, conv).await, conversa_antes);
    assert_eq!(no.enviados().len(), enviados);
    assert_eq!(
        trilha(&p, "duvida-entregue", &duv.to_string()).await.len(),
        1
    );
}

/// O passo não fechou a dúvida: nada reconciliado, nenhum aviso sobre dúvida, e ela segue
/// `guardada`, sem `entregue_em`.
async fn segue_guardada(p: &Pilha, duv: i64, rel: &RelatorioPasso, caso: &str) {
    assert_eq!(
        rel.caixa_duvidas_reconciliadas, 0,
        "{caso}: erros={:?}",
        rel.erros
    );
    assert!(
        !rel.erros.iter().any(|e| e.contains("dúvida")),
        "{caso}: {:?}",
        rel.erros
    );
    let (estado, entregue_em, _) = duvida(p, duv).await;
    assert_eq!(estado, "guardada", "{caso}");
    assert_eq!(entregue_em, None, "{caso}");
}

/// Só a fila solta prova a entrega. O item ter saído de uma fila que segue parada não prova
/// nada, por mais tempo que passe: o `fila.tirar` também tira, e a dúvida diria `entregue` de
/// uma resposta que a pessoa removeu. Quando a fila é solta, a dúvida fecha.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2_guardada_nao_fecha_com_o_item_fora_de_uma_fila_que_segue_parada() {
    let p = subir().await;
    let no = ligar_no(&p).await;
    let (_, sessao, duv, t_guardada) = conversa_com_guardada(&p, &no, true).await;

    // A cópia não lista o item, e a fila segue parada.
    assert_eq!(
        copia(&p, &sessao)["fila"],
        json!({"parada": true, "itens": [], "parada_por": "pessoa"})
    );
    for dt in [3 * MIN, 10 * MIN] {
        let rel = passo(&p, t_guardada + dt).await;
        segue_guardada(&p, duv, &rel, "item fora da fila parada").await;
    }

    // A fila é solta por fora: agora fecha.
    por_copia(&p, &sessao, "livre", false, None);
    let rel = passo(&p, t_guardada + 11 * MIN).await;
    assert_eq!(rel.caixa_duvidas_reconciliadas, 1, "erros={:?}", rel.erros);
    assert_eq!(
        duvida(&p, duv).await,
        (
            "entregue".to_owned(),
            Some(t_guardada + 11 * MIN),
            String::new()
        )
    );
}

/// Fila de sessão fechada não anda, e cópia sem o estado da fila não diz se ela anda: nenhuma
/// das duas prova que a resposta guardada seguiu.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2_guardada_nao_fecha_com_sessao_fechada_nem_sem_o_estado_da_fila() {
    let p = subir().await;
    let no = ligar_no(&p).await;
    let (_, sessao, duv, t_guardada) = conversa_com_guardada(&p, &no, true).await;

    // Sessão fechada, com a fila sem a marca de parada.
    for estado in ["fechada", "encerrada"] {
        por_copia(&p, &sessao, estado, false, None);
        let rel = passo(&p, t_guardada + 3 * MIN).await;
        segue_guardada(&p, duv, &rel, estado).await;
    }

    // Cópia sem o estado da fila, como nasce (o `fila.mudou` nunca chegou).
    let mut sem_fila = copia(&p, &sessao);
    sem_fila["estado"] = json!("livre");
    sem_fila["fila"] = Value::Null;
    p.srv.banco.gravar(SESSOES, &sessao, &sem_fila).unwrap();
    let rel = passo(&p, t_guardada + 4 * MIN).await;
    segue_guardada(&p, duv, &rel, "cópia sem a fila").await;
}

/// Só a fila da sessão que guarda a resposta prova a entrega. A conversa passou a outra sessão
/// (a troca no limite) e a resposta ficou na fila da antiga: a fila andando na sessão nova não
/// fecha a dúvida. De volta à sessão que guarda a resposta, com a fila dela solta, fecha.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2_guardada_nao_fecha_com_a_fila_solta_de_outra_sessao() {
    let p = subir().await;
    let no = ligar_no(&p).await;
    let (conv, sessao, duv, t_guardada) = conversa_com_guardada(&p, &no, true).await;

    let mut nova = copia(&p, &sessao);
    nova["sessao"] = json!("s-p2-nova");
    nova["fila"] = json!({"parada": false, "itens": []});
    p.srv.banco.gravar(SESSOES, "s-p2-nova", &nova).unwrap();
    trocar_de_sessao(&p, conv, "s-p2-nova").await;
    for dt in [3 * MIN, 10 * MIN] {
        let rel = passo(&p, t_guardada + dt).await;
        segue_guardada(&p, duv, &rel, "fila solta de outra sessão").await;
    }

    trocar_de_sessao(&p, conv, &sessao).await;
    por_copia(&p, &sessao, "livre", false, None);
    let rel = passo(&p, t_guardada + 11 * MIN).await;
    assert_eq!(rel.caixa_duvidas_reconciliadas, 1, "erros={:?}", rel.erros);
    assert_eq!(
        duvida(&p, duv).await,
        (
            "entregue".to_owned(),
            Some(t_guardada + 11 * MIN),
            String::new()
        )
    );
}

/// Cópia atrasada não engana. A pessoa acabou de parar a conversa: o nó já guarda o que chega
/// e a cópia da sessão neste servidor ainda diz que a fila anda. A resposta que acabou de
/// ficar presa não sai como entregue, nem no passo que a guarda nem antes da idade mínima; e
/// quando a cópia alcança o nó, a dúvida segue `guardada` até alguém soltar a fila.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2_copia_atrasada_nao_da_por_entregue_a_resposta_que_acabou_de_ficar_presa() {
    let p = subir().await;
    let no = ligar_no(&p).await;
    // `conversa_com_guardada` já confere o passo que guarda: nada reconciliado nele.
    let (conv, sessao, duv, t_guardada) = conversa_com_guardada(&p, &no, false).await;
    let enviados = no.enviados().len();
    assert_eq!(copia(&p, &sessao)["fila"]["parada"], false);

    for dt in [15_000, MIN, IDADE_MINIMA_GUARDADA_MS - 1] {
        let rel = passo(&p, t_guardada + dt).await;
        assert_eq!(
            rel.caixa_duvidas_reconciliadas, 0,
            "+{dt}: erros={:?}",
            rel.erros
        );
        assert_eq!(duvida(&p, duv).await.0, "guardada", "+{dt}");
    }

    // O `fila.mudou` do Parar chega: a cópia passa a dizer o que o nó já dizia.
    por_copia(&p, &sessao, "livre", true, Some("pessoa"));
    for dt in [3 * MIN, 10 * MIN] {
        let rel = passo(&p, t_guardada + dt).await;
        assert_eq!(
            rel.caixa_duvidas_reconciliadas, 0,
            "+{dt}: erros={:?}",
            rel.erros
        );
        assert_eq!(rel.retomada_disparadas, 0, "+{dt}");
    }
    let (estado, entregue_em, resultado) = duvida(&p, duv).await;
    assert_eq!(estado, "guardada");
    assert_eq!(entregue_em, None);
    assert!(resultado.starts_with(AVISO_FILA_PARADA), "{resultado}");
    assert_eq!(conversa(&p, conv).await, ("esperando".to_owned(), 0));
    assert_eq!(no.enviados().len(), enviados);
}

// ── 2 e 3. Resposta, retomada e nova queda ──────────────────────────────────

/// Resposta e retomada não saem juntas. A conversa caiu esperando a resposta, e a fila parou
/// pela queda. A resposta reabre o agente: a conversa fica `rodando` desde a entrega, e a
/// retomada automática, que roda no mesmo passo e a veria "trabalhando e parada há mais de
/// 2 min", não manda de novo o pedido original.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2_resposta_que_reabre_nao_sai_com_retomada_do_mesmo_item() {
    let p = subir().await;
    let no = ligar_no(&p).await;
    let t0 = servico::nucleo::agora_ms();
    let (conv, sessao, item) = conversa_pela_caixa(&p, "Pedido que vai cair", t0).await;
    let duv = perguntar(&p, conv, "Sigo pelo caminho A?", t0 + 1_000).await;
    // O agente caiu: sessão em `erro`, fila parada pela queda, nada rodando há mais de 2 min.
    por_copia(&p, &sessao, "erro", true, Some("queda"));
    conversa_caiu(&p, conv, t0 - 5 * MIN).await;
    no.fila(Fila::Reabre);
    let antes = no.enviados().len();
    responder(&p, duv, "Sim, pelo caminho A").await;
    let t1 = servico::nucleo::agora_ms();

    let rel = passo(&p, t1 + 1_000).await;
    assert_eq!(rel.caixa_duvidas_entregues, 1, "erros={:?}", rel.erros);
    assert_eq!(rel.caixa_duvidas_guardadas, 0);
    assert_eq!(
        rel.retomada_disparadas, 0,
        "a retomada saiu junto com a resposta"
    );
    let enviados = no.enviados();
    assert_eq!(enviados.len(), antes + 1, "{enviados:?}");
    assert!(
        enviados[antes].contains("Sim, pelo caminho A"),
        "{enviados:?}"
    );
    assert_eq!(retomada_do_item(&p, item).await, None);
    let (estado, entregue_em, _) = duvida(&p, duv).await;
    assert_eq!(estado, "entregue");
    assert!(entregue_em.is_some());
    assert_eq!(conversa(&p, conv).await, ("trabalhando".to_owned(), 1));
    // A sessão saiu de `erro`: é a resposta que reabre o agente.
    assert_eq!(copia(&p, &sessao)["estado"], "livre");

    // Enquanto o turno não fecha, os passos seguintes também não retomam.
    let rel = passo(&p, t1 + 3 * MIN).await;
    assert_eq!(rel.retomada_disparadas, 0);
    assert_eq!(no.enviados().len(), antes + 1);
}

/// `(estado, motivo, resultado, item_id)` da dúvida.
async fn duvida_com_motivo(p: &Pilha, id: i64) -> (String, String, String, Option<i64>) {
    sqlx::query_as("SELECT estado, motivo, resultado, item_id FROM duvidas WHERE id = ?1")
        .bind(id)
        .fetch_one(p.pool())
        .await
        .unwrap()
}

/// Com a junção do reencaminhamento de sessão fechada, a resposta de dúvida em sessão em `erro`
/// continua nunca sendo descartada (queda reabre o agente e vai a `entregue`; fila parada de
/// propósito fica `guardada`). Quando a sessão está `fechada`: se a conversa segue ativa e a
/// resposta veio pela tela, um novo pedido de continuação é aberto e a dúvida vai a `entregue`
/// apontando para ele; se a conversa já estava `concluida`, cai no descarte (`sessao_encerrada`),
/// nada chega ao nó e nenhum passo tenta de novo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2_resposta_so_e_descartada_com_a_sessao_fechada_nunca_com_a_que_caiu() {
    // (estado_copia, parada, parada_por, conversa_concluida, fila_no, fim_esperado)
    let casos = [
        ("erro", true, Some("queda"), false, Fila::Reabre, "entregue"),
        ("erro", true, None, false, Fila::Parada, "guardada"),
        ("fechada", false, None, false, Fila::Anda, "reencaminhada"),
        ("fechada", false, None, true, Fila::Anda, "descartada"),
    ];
    for (estado_copia, parada, parada_por, concluida, fila_no, fim) in casos {
        let caso =
            format!("cópia em {estado_copia}, parada_por {parada_por:?}, concluida={concluida}");
        let p = subir().await;
        let no = ligar_no(&p).await;
        let t0 = servico::nucleo::agora_ms();
        let (conv, sessao, _) = conversa_pela_caixa(&p, "Conversa que vai perguntar", t0).await;
        let duv = perguntar(&p, conv, "Pode seguir?", t0 + 1_000).await;
        por_copia(&p, &sessao, estado_copia, parada, parada_por);
        if parada_por == Some("queda") {
            conversa_caiu(&p, conv, t0 - 5 * MIN).await;
        }
        no.fila(fila_no);
        let antes = no.enviados().len();
        responder(&p, duv, "Sim, pode seguir").await;
        if concluida {
            sqlx::query("UPDATE conversas SET situacao = 'concluida' WHERE id = ?1")
                .bind(conv)
                .execute(p.pool())
                .await
                .unwrap();
        }
        let t1 = servico::nucleo::agora_ms();

        let rel = passo(&p, t1 + 1_000).await;
        let (estado, motivo, resultado, item_id) = duvida_com_motivo(&p, duv).await;
        let estado_esperado = if fim == "reencaminhada" {
            "entregue"
        } else {
            fim
        };
        assert_eq!(estado, estado_esperado, "{caso}: erros={:?}", rel.erros);
        let recusas = trilha(&p, "duvida-nao-entregue", &duv.to_string()).await;
        let reenc = trilha(&p, "duvida-reencaminhada", &duv.to_string()).await;
        let enviados = no.enviados();
        if fim == "descartada" {
            assert_eq!(motivo, "sessao_encerrada", "{caso}");
            assert_eq!(
                resultado, "A sessão da conversa está fechada ou em erro.",
                "{caso}"
            );
            assert_eq!(enviados.len(), antes, "{caso}: {enviados:?}");
            assert_eq!(recusas.len(), 1, "{caso}: {recusas:?}");
            assert!(reenc.is_empty(), "{caso}: {reenc:?}");
            assert!(
                recusas[0].starts_with(&format!("conversa {conv}: ")),
                "{caso}: {recusas:?}"
            );
            assert_eq!(
                (rel.caixa_duvidas_entregues, rel.caixa_duvidas_guardadas),
                (0, 0),
                "{caso}"
            );
            assert!(
                rel.erros
                    .iter()
                    .any(|e| e.contains("encerrada sem entrega")),
                "{caso}: {:?}",
                rel.erros
            );
        } else if fim == "reencaminhada" {
            assert_eq!(motivo, "", "{caso}: a resposta foi descartada");
            assert!(recusas.is_empty(), "{caso}: {recusas:?}");
            assert_eq!(reenc.len(), 1, "{caso}: {reenc:?}");
            assert_eq!(
                enviados.len(),
                antes,
                "{caso}: nada devia ir à sessão fechada"
            );
            let novo_item = item_id.expect("reencaminhada deve apontar para o novo pedido");
            assert!(
                resultado.contains(&format!("#{novo_item}")),
                "{caso}: {resultado}"
            );
            let texto_item: String = sqlx::query_scalar("SELECT texto FROM itens WHERE id = ?1")
                .bind(novo_item)
                .fetch_one(p.pool())
                .await
                .unwrap();
            assert!(
                texto_item.contains("fechou antes de receber"),
                "{caso}: {texto_item}"
            );
            assert!(
                texto_item.contains("Sim, pode seguir"),
                "{caso}: {texto_item}"
            );
            assert_eq!(
                (rel.caixa_duvidas_entregues, rel.caixa_duvidas_guardadas),
                (1, 0),
                "{caso}"
            );
        } else {
            assert_eq!(motivo, "", "{caso}: a resposta foi descartada");
            assert_eq!(recusas, Vec::<String>::new(), "{caso}");
            assert!(reenc.is_empty(), "{caso}: {reenc:?}");
            assert_eq!(enviados.len(), antes + 1, "{caso}: {enviados:?}");
            assert!(
                enviados[antes].contains("Sim, pode seguir"),
                "{caso}: {enviados:?}"
            );
            if fim == "entregue" {
                assert_eq!(
                    rel.caixa_duvidas_entregues, 1,
                    "{caso}: erros={:?}",
                    rel.erros
                );
                assert_eq!(
                    conversa(&p, conv).await,
                    ("trabalhando".to_owned(), 1),
                    "{caso}"
                );
                assert_eq!(copia(&p, &sessao)["estado"], "livre", "{caso}");
            } else {
                assert_eq!(
                    rel.caixa_duvidas_guardadas, 1,
                    "{caso}: erros={:?}",
                    rel.erros
                );
                assert!(
                    resultado.starts_with(AVISO_FILA_PARADA),
                    "{caso}: {resultado}"
                );
                assert_eq!(
                    conversa(&p, conv).await,
                    ("esperando".to_owned(), 0),
                    "{caso}"
                );
                assert_eq!(copia(&p, &sessao)["estado"], "erro", "{caso}");
            }
        }

        // Nenhum dos fins se repete: passada a reserva de 2 min, os passos seguintes não
        // mandam nada à sessão antiga, não mudam a dúvida e não anotam outra recusa.
        let depois = if estado_esperado == "entregue" {
            vec![3 * MIN]
        } else {
            vec![3 * MIN, 6 * MIN]
        };
        for dt in depois {
            let rel = passo(&p, t1 + dt).await;
            assert!(
                !rel.erros.iter().any(|e| e.contains("dúvida")),
                "{caso} +{dt}: {:?}",
                rel.erros
            );
            if fim != "descartada" && fim != "reencaminhada" {
                assert_eq!(rel.retomada_disparadas, 0, "{caso} +{dt}");
            }
        }
        assert_eq!(
            no.enviados().len(),
            enviados.len(),
            "{caso}: algo foi mandado de novo"
        );
        assert_eq!(
            duvida_com_motivo(&p, duv).await.0,
            estado_esperado,
            "{caso}"
        );
        assert_eq!(
            trilha(&p, "duvida-nao-entregue", &duv.to_string())
                .await
                .len(),
            recusas.len(),
            "{caso}"
        );
        assert_eq!(
            trilha(&p, "duvida-reencaminhada", &duv.to_string())
                .await
                .len(),
            reenc.len(),
            "{caso}"
        );
    }
}

/// Queda, retomada, nova queda: a retomada automática reabre a conversa que caiu (a fila parada
/// pela queda se desfaz com a mensagem dela) e para na segunda tentativa. A regra é a da
/// retomada, que não mudou; o que mudou é que a mensagem dela agora reabre o agente.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2_queda_retomada_nova_queda_para_na_segunda() {
    let p = subir().await;
    let no = ligar_no(&p).await;
    let t0 = servico::nucleo::agora_ms();
    let (conv, sessao, item) = conversa_pela_caixa(&p, "Pedido que cai duas vezes", t0).await;
    let antes = no.enviados().len();
    no.fila(Fila::Reabre);

    let mut t = t0;
    for tentativa in 1..=2_i64 {
        // Caiu: sessão em `erro`, fila parada pela queda, nada rodando.
        por_copia(&p, &sessao, "erro", true, Some("queda"));
        conversa_caiu(&p, conv, t).await;
        // Passados os 2 min da queda e os 20 min entre tentativas.
        t += 21 * MIN;
        let rel = passo(&p, t).await;
        assert_eq!(
            rel.retomada_disparadas, 1,
            "tentativa {tentativa}: erros={:?}",
            rel.erros
        );
        assert_eq!(
            no.enviados().len(),
            antes + usize::try_from(tentativa).unwrap(),
            "tentativa {tentativa}"
        );
        assert_eq!(
            retomada_do_item(&p, item).await,
            Some(("retomada".to_owned(), tentativa)),
            "tentativa {tentativa}"
        );
        assert_eq!(
            conversa(&p, conv).await,
            ("trabalhando".to_owned(), 1),
            "tentativa {tentativa}"
        );
        assert_eq!(
            copia(&p, &sessao)["estado"],
            "livre",
            "tentativa {tentativa}: a retomada reabre a sessão"
        );
    }

    // Terceira queda: esgotou. Nada mais é mandado, nem nos passos seguintes.
    por_copia(&p, &sessao, "erro", true, Some("queda"));
    conversa_caiu(&p, conv, t).await;
    for _ in 0..2 {
        t += 21 * MIN;
        let rel = passo(&p, t).await;
        assert_eq!(rel.retomada_disparadas, 0, "erros={:?}", rel.erros);
        assert_eq!(no.enviados().len(), antes + 2, "a retomada passou do teto");
        assert_eq!(
            retomada_do_item(&p, item).await,
            Some(("esgotada".to_owned(), 2))
        );
    }
    assert_eq!(copia(&p, &sessao)["estado"], "erro");
}

// ── 4. Lembrete ─────────────────────────────────────────────────────────────

async fn lembrete(p: &Pilha, conv: i64, texto: &str, quando: i64) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO agendados (email, conversa_id, texto, quando, repetir, estado, origem, \
         area_trabalho, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, 0, 'agendado', 'pessoa', 'trabalho', ?5, ?5) RETURNING id",
    )
    .bind(ANA)
    .bind(conv)
    .bind(texto)
    .bind(quando)
    .bind(quando - 1_000)
    .fetch_one(p.pool())
    .await
    .unwrap()
}

/// `(estado, vezes)` do agendado.
async fn agendado(p: &Pilha, id: i64) -> (String, i64) {
    sqlx::query_as("SELECT estado, vezes FROM agendados WHERE id = ?1")
        .bind(id)
        .fetch_one(p.pool())
        .await
        .unwrap()
}

/// A conta da Ana ativa, como a de uma pessoa logada: o sino só é gravado para conta ativa.
async fn conta_ativa(p: &Pilha) {
    let pessoa = p
        .nucleo
        .areas_srv
        .resolver_identidade_sync(ANA)
        .unwrap()
        .pessoa_casca;
    sqlx::query(
        "INSERT OR IGNORE INTO auth_contas \
         (pessoa, email, nome, papel, origem_auth, criado_em, atualizado_em) \
         VALUES (?1, ?2, 'Ana', 'usuario', 'oidc', 0, 0)",
    )
    .bind(&pessoa)
    .bind(ANA)
    .execute(p.pool())
    .await
    .unwrap();
    sqlx::query(
        "UPDATE auth_contas SET estado = 'ativa', origem_auth = 'oidc', desativado_em = NULL \
         WHERE pessoa = ?1",
    )
    .bind(&pessoa)
    .execute(p.pool())
    .await
    .unwrap();
}

/// Os sinos que a agenda gravou para o agendado, como `(chave, título)`. O aviso é gravado em
/// tarefa própria: espera até o primeiro aparecer.
async fn sinos_do_agendado(p: &Pilha, id: i64) -> Vec<(String, String)> {
    for _ in 0..80 {
        let achados: Vec<(String, String)> = sqlx::query_as(
            "SELECT chave_dedupe, titulo FROM avisos_central \
             WHERE chave_dedupe IN (?1, ?2) ORDER BY chave_dedupe",
        )
        .bind(format!("agendado-guardado-{id}"))
        .bind(format!("agendado-entregue-{id}"))
        .fetch_all(p.pool())
        .await
        .unwrap();
        if !achados.is_empty() {
            return achados;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Vec::new()
}

/// As filas paradas de hoje continuam paradas também para lembrete. A sessão antiga em `erro`,
/// sem o motivo da parada, recebe o lembrete pelo enviador de verdade: o nó guarda, a
/// ocorrência fecha uma vez e não é mandada de novo, nada abre, a conversa não vira
/// `trabalhando`, a cópia da sessão continua em `erro` e o sino diz "guardado", não "entregue".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2_lembrete_a_sessao_antiga_em_erro_fica_guardado_e_nada_abre() {
    let p = subir().await;
    let no = ligar_no(&p).await;
    let t0 = servico::nucleo::agora_ms();
    let (conv, sessao, _) = conversa_pela_caixa(&p, "Conversa com lembrete", t0).await;
    conta_ativa(&p).await;
    // A parada de antes da subida: `erro`, fila parada, sem `parada_por`.
    por_copia(&p, &sessao, "erro", true, None);
    conversa_parou(&p, conv, "O agente caiu.").await;
    no.fila(Fila::Parada);
    let antes = no.enviados().len();
    let abertas = no.comandos("sessao.abrir").len();
    let agora = t0 + MIN;
    let id = lembrete(&p, conv, "Mandar as duas DMs aos parceiros", agora - 10_000).await;
    let enviador = EnviadorAgendadoSrv::novo(p.srv.clone());
    let env: Option<&dyn EnviadorConversa> = Some(&enviador);

    let rel = executar_passo_com_entrega(&p.nucleo, agora, env).await;
    assert_eq!(rel.agendados_conversa_guardados, 1, "erros={:?}", rel.erros);
    assert_eq!(rel.agendados_conversa_entregues, 0);
    assert_eq!(rel.agendados_conversa_encerrados, 0);
    assert_eq!(rel.agendados_conversa_retidos, 0);
    let enviados = no.enviados();
    assert_eq!(enviados.len(), antes + 1, "{enviados:?}");
    assert!(
        enviados[antes].contains("Mandar as duas DMs aos parceiros"),
        "{enviados:?}"
    );
    assert_eq!(
        no.comandos("sessao.abrir").len(),
        abertas,
        "o lembrete abriu sessão"
    );
    assert_eq!(agendado(&p, id).await, ("mandado".to_owned(), 1));
    assert_eq!(conversa(&p, conv).await, ("parou".to_owned(), 0));
    assert_eq!(copia(&p, &sessao)["estado"], "erro");
    let anotado = trilha(&p, "agendado-guardado", &id.to_string()).await;
    assert_eq!(anotado.len(), 1, "{anotado:?}");
    assert!(anotado[0].contains(AVISO_FILA_PARADA), "{anotado:?}");
    assert!(
        trilha(&p, "agendado-mandado", &id.to_string())
            .await
            .is_empty(),
        "guardado não é mandado"
    );
    let sino = vec![(
        format!("agendado-guardado-{id}"),
        "Lembrete guardado: Mandar as duas DMs aos parceiros".to_owned(),
    )];
    assert_eq!(sinos_do_agendado(&p, id).await, sino);

    // A mesma ocorrência não é mandada de novo.
    for dt in [15_000, 11 * MIN] {
        let rel = executar_passo_com_entrega(&p.nucleo, agora + dt, env).await;
        assert_eq!(rel.agendados_conversa_guardados, 0, "+{dt}");
        assert_eq!(rel.agendados_conversa_entregues, 0, "+{dt}");
    }
    assert_eq!(
        no.enviados().len(),
        antes + 1,
        "o lembrete foi mandado de novo"
    );
    assert_eq!(agendado(&p, id).await, ("mandado".to_owned(), 1));
    assert_eq!(conversa(&p, conv).await, ("parou".to_owned(), 0));
    assert_eq!(sinos_do_agendado(&p, id).await, sino);
}

/// O outro lado: a sessão em `erro` cuja fila parou pela queda recebe o lembrete, que antes era
/// recusado, e é ele que reabre o agente.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2_lembrete_a_sessao_que_caiu_entra_e_reabre() {
    let p = subir().await;
    let no = ligar_no(&p).await;
    let t0 = servico::nucleo::agora_ms();
    let (conv, sessao, _) = conversa_pela_caixa(&p, "Conversa que caiu", t0).await;
    conta_ativa(&p).await;
    por_copia(&p, &sessao, "erro", true, Some("queda"));
    no.fila(Fila::Reabre);
    let antes = no.enviados().len();
    let agora = t0 + MIN;
    let id = lembrete(&p, conv, "Conferir o resultado", agora - 10_000).await;
    let enviador = EnviadorAgendadoSrv::novo(p.srv.clone());
    let env: Option<&dyn EnviadorConversa> = Some(&enviador);

    let rel = executar_passo_com_entrega(&p.nucleo, agora, env).await;
    assert_eq!(rel.agendados_conversa_entregues, 1, "erros={:?}", rel.erros);
    assert_eq!(rel.agendados_conversa_guardados, 0);
    assert_eq!(no.enviados().len(), antes + 1);
    assert_eq!(agendado(&p, id).await, ("mandado".to_owned(), 1));
    assert_eq!(conversa(&p, conv).await.0, "trabalhando");
    assert_eq!(copia(&p, &sessao)["estado"], "livre");
    assert_eq!(
        sinos_do_agendado(&p, id).await,
        vec![(
            format!("agendado-entregue-{id}"),
            "Lembrete: Conferir o resultado".to_owned()
        )]
    );
}

// ── 5. Pedido da Caixa ──────────────────────────────────────────────────────

/// Pedido da Caixa a uma conversa que já existe. Sessão em `erro` só recebe quando a fila parou
/// pela queda, e aí é o pedido que reabre o agente; nas outras a recusa é a de sempre e nada
/// chega ao nó. O pedido que o nó só guardou (sessão `livre` com a fila parada pelo botão
/// Parar) leva o aviso e não põe a conversa em `trabalhando`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2_pedido_da_caixa_so_entra_em_erro_se_a_fila_parou_pela_queda() {
    let p = subir().await;
    let no = ligar_no(&p).await;
    let t0 = servico::nucleo::agora_ms();
    let (conv, sessao, _) = conversa_pela_caixa(&p, "Conversa que recebe pedidos", t0).await;

    // 1. `erro` sem o motivo (a parada de antes da subida): recusado, nada chega ao nó.
    por_copia(&p, &sessao, "erro", true, None);
    conversa_parou(&p, conv, "O agente caiu.").await;
    no.fila(Fila::Parada);
    let antes = no.enviados().len();
    let item1 = pedido_na_conversa(&p, conv, "Pedido à sessão em erro").await;
    let rel = passo(&p, t0 + 10_000).await;
    assert_eq!(rel.caixa_entregues, 0, "erros={:?}", rel.erros);
    assert_eq!(
        item_da_caixa(&p, item1).await,
        (
            "erro".to_owned(),
            "A sessão da conversa está fechada ou em erro.".to_owned()
        )
    );
    assert_eq!(no.enviados().len(), antes, "o pedido recusado chegou ao nó");
    assert_eq!(conversa(&p, conv).await.0, "parou");
    assert_eq!(copia(&p, &sessao)["estado"], "erro");

    // 2. `erro` com a fila parada pela queda: entra, e é ele que reabre o agente.
    por_copia(&p, &sessao, "erro", true, Some("queda"));
    no.fila(Fila::Reabre);
    let item2 = pedido_na_conversa(&p, conv, "Pedido que reabre").await;
    let rel = passo(&p, t0 + 20_000).await;
    assert_eq!(rel.caixa_entregues, 1, "erros={:?}", rel.erros);
    assert_eq!(
        item_da_caixa(&p, item2).await,
        ("entregue".to_owned(), String::new())
    );
    let enviados = no.enviados();
    assert_eq!(enviados.len(), antes + 1, "{enviados:?}");
    assert!(
        enviados[antes].contains("Pedido que reabre"),
        "{enviados:?}"
    );
    assert_eq!(conversa(&p, conv).await.0, "trabalhando");
    assert_eq!(copia(&p, &sessao)["estado"], "livre");

    // 3. `livre` com a fila parada pelo botão Parar: o nó guarda, o pedido leva o aviso e a
    //    conversa não vira `trabalhando`.
    por_copia(&p, &sessao, "livre", true, Some("pessoa"));
    conversa_parou(&p, conv, "Turno cancelado.").await;
    no.fila(Fila::Parada);
    let item3 = pedido_na_conversa(&p, conv, "Pedido à fila parada").await;
    let rel = passo(&p, t0 + 30_000).await;
    assert_eq!(rel.caixa_entregues, 1, "erros={:?}", rel.erros);
    assert_eq!(
        item_da_caixa(&p, item3).await,
        (
            "entregue".to_owned(),
            format!("{AVISO_FILA_PARADA} · item i-{}", antes + 2)
        )
    );
    assert_eq!(no.enviados().len(), antes + 2);
    assert_eq!(
        conversa(&p, conv).await.0,
        "parou",
        "o pedido guardado pôs a conversa em trabalhando"
    );
}

// ── 6. Quem manda de outra conversa ─────────────────────────────────────────

/// O token MCP de uma conversa da Ana, como o servidor o registra ao abrir a sessão.
fn token_da_conversa(p: &Pilha, tok: &str, conversa_id: i64) {
    p.nucleo
        .registrar_token_mcp(
            tok,
            RegistroTokenMcp {
                email: ANA.to_owned(),
                nome: "Ana".to_owned(),
                usuario: "ana".to_owned(),
                conversa_id,
                funcionario_id: 0,
                expira_em: None,
            },
        )
        .unwrap();
}

/// Quem manda de outra conversa lê "guardada: fila parada", não "entregue". O despachante
/// devolve `parada` (é o que `orq_mandar`, `orq_falar` e `orq_abrir` leem) e o texto do
/// `orq_mandar` diz guardada. Com a fila andando, tudo como antes. (No `orq_mandar` quem põe a
/// conversa de destino em `trabalhando` é o `turno.inicio` do motor, que o nó de mentira não
/// manda: a situação da conversa é conferida no teste do `orq_falar`, logo abaixo.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2_quem_manda_a_fila_parada_le_guardada() {
    const TOK_MCP: &str = "mcp-p2-ana-0123456789abcdef";
    let p = subir().await;
    let no = ligar_no(&p).await;
    let (origem, _) = conversa_pelo_despachante(&p, "Quem manda").await;
    let (destino, s_destino) = conversa_pelo_despachante(&p, "Quem recebe").await;
    token_da_conversa(&p, TOK_MCP, origem);
    let direto = |texto: &str| PedidoEnviarConversa {
        email: ANA.to_owned(),
        conversa_id: destino,
        agente: "claude".to_owned(),
        sessao: s_destino.clone(),
        texto: texto.to_owned(),
        cwd: p.pasta.clone(),
        de: None,
    };
    let mandar = |mensagem: &'static str| {
        chamar_orq(
            &p,
            TOK_MCP,
            "orq_mandar",
            json!({"conversa": destino, "mensagem": mensagem}),
        )
    };

    // A pessoa parou a conversa de destino.
    por_copia(&p, &s_destino, "livre", true, Some("pessoa"));
    conversa_parou(&p, destino, "Turno cancelado.").await;
    no.fila(Fila::Parada);
    let volta = p
        .desp
        .enviar_conversa(direto("DIRETO-PARADA"))
        .await
        .expect("o nó aceitou e guardou");
    assert_eq!(volta, ENTREGUE_FILA_PARADA);
    let (saida, erro) = mandar("OI-COM-A-FILA-PARADA").await;
    assert!(!erro, "{saida}");
    assert!(saida.contains(AVISO_FILA_PARADA), "{saida}");
    assert!(
        !saida.contains("entregue pra conversa"),
        "disse entregue: {saida}"
    );
    assert!(
        no.enviados()
            .iter()
            .any(|t| t.contains("OI-COM-A-FILA-PARADA")),
        "a mensagem tinha de chegar ao nó, que a guarda"
    );

    // Com a fila andando, como antes.
    por_copia(&p, &s_destino, "livre", false, None);
    no.fila(Fila::Anda);
    let volta = p
        .desp
        .enviar_conversa(direto("DIRETO-ANDA"))
        .await
        .expect("envio aceito");
    assert_eq!(volta, "agora");
    let (saida, erro) = mandar("OI-COM-A-FILA-ANDANDO").await;
    assert!(!erro, "{saida}");
    assert!(
        saida.contains(&format!("entregue pra conversa {destino}")),
        "{saida}"
    );
    assert!(!saida.contains(AVISO_FILA_PARADA), "{saida}");
}

/// `orq_falar` e `orq_abrir` a um funcionário que já tem conversa no fio: a troca sai para a
/// conversa que existia, e é a equipe que a põe em `trabalhando`. Com a fila dela parada de
/// propósito, quem falou lê "guardada: fila parada", nenhuma conversa nova abre e a conversa do
/// funcionário continua `parou`. Com a fila andando, tudo como antes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2_quem_fala_ao_funcionario_de_fila_parada_le_guardada() {
    const TOK_MCP: &str = "mcp-p2-fio-0123456789abcdef";
    let p = subir().await;
    let no = ligar_no(&p).await;
    let (origem, _) = conversa_pelo_despachante(&p, "Quem fala").await;
    let (destino, s_destino) = conversa_pelo_despachante(&p, "Conversa do funcionário").await;
    token_da_conversa(&p, TOK_MCP, origem);
    // O funcionário e o fio: uma troca anterior desta conversa com ele, que foi parar na
    // conversa dele. É por ela que o `orq_falar` reaproveita a conversa em vez de abrir outra.
    let t = servico::nucleo::agora_ms();
    let dev: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios (slug, nome, startup_id, criado_em, atualizado_em) \
         VALUES ('dev-p2', 'Dev P2', NULL, ?1, ?1) RETURNING id",
    )
    .bind(t)
    .fetch_one(p.pool())
    .await
    .unwrap();
    sqlx::query("UPDATE conversas SET funcionario_id = ?1 WHERE id = ?2")
        .bind(dev)
        .bind(destino)
        .execute(p.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO trocas (email, tipo, origem_conversa_id, destino_funcionario_id, \
         destino_conversa_id, assunto, mensagem, estado, criado_em, atualizado_em) \
         VALUES (?1, 'aviso', ?2, ?3, ?4, '', 'x', 'devolvida', ?5, ?5)",
    )
    .bind(ANA)
    .bind(origem)
    .bind(dev)
    .bind(destino)
    .bind(t)
    .execute(p.pool())
    .await
    .unwrap();
    let abertas = no.comandos("sessao.abrir").len();
    let falar = |mensagem: &'static str| {
        chamar_orq(
            &p,
            TOK_MCP,
            "orq_falar",
            json!({"para": "@dev-p2", "tipo": "aviso", "mensagem": mensagem}),
        )
    };

    // A pessoa parou a conversa do funcionário.
    por_copia(&p, &s_destino, "livre", true, Some("pessoa"));
    conversa_parou(&p, destino, "Turno cancelado.").await;
    no.fila(Fila::Parada);
    let (saida, erro) = falar("FALA-COM-A-FILA-PARADA").await;
    assert!(!erro, "{saida}");
    assert!(saida.contains(AVISO_FILA_PARADA), "{saida}");
    assert!(
        saida.contains(&format!("conversa #{destino}")),
        "não foi para a conversa do fio: {saida}"
    );
    assert!(!saida.contains("enviada pra"), "disse enviada: {saida}");
    assert!(
        no.enviados()
            .iter()
            .any(|t| t.contains("FALA-COM-A-FILA-PARADA")),
        "a fala tinha de chegar ao nó, que a guarda"
    );
    assert_eq!(
        no.comandos("sessao.abrir").len(),
        abertas,
        "a fala abriu conversa nova"
    );
    assert_eq!(
        conversa(&p, destino).await.0,
        "parou",
        "a fala guardada pôs a conversa em trabalhando"
    );

    // O sub chat pedido a ele reaproveita a mesma conversa e também só fica guardado.
    let (saida, erro) = chamar_orq(
        &p,
        TOK_MCP,
        "orq_abrir",
        json!({"para": "@dev-p2", "pedido": "SUBCHAT-COM-A-FILA-PARADA: fazer a parte de lá"}),
    )
    .await;
    assert!(!erro, "{saida}");
    assert!(saida.contains(AVISO_FILA_PARADA), "{saida}");
    assert!(
        !saida.contains("já está trabalhando"),
        "disse que está trabalhando: {saida}"
    );
    assert!(
        no.enviados()
            .iter()
            .any(|t| t.contains("SUBCHAT-COM-A-FILA-PARADA")),
        "o pedido tinha de chegar ao nó, que o guarda"
    );
    assert_eq!(
        no.comandos("sessao.abrir").len(),
        abertas,
        "o sub chat abriu conversa nova"
    );
    assert_eq!(
        conversa(&p, destino).await.0,
        "parou",
        "o sub chat guardado pôs a conversa em trabalhando"
    );

    // Com a fila andando, como antes: a troca é enviada e a conversa passa a `trabalhando`.
    por_copia(&p, &s_destino, "livre", false, None);
    no.fila(Fila::Anda);
    let (saida, erro) = falar("FALA-COM-A-FILA-ANDANDO").await;
    assert!(!erro, "{saida}");
    assert!(saida.contains("enviada pra @dev-p2"), "{saida}");
    assert!(!saida.contains(AVISO_FILA_PARADA), "{saida}");
    assert_eq!(
        no.comandos("sessao.abrir").len(),
        abertas,
        "a fala abriu conversa nova"
    );
    assert_eq!(conversa(&p, destino).await.0, "trabalhando");
}
