//! Paridade completa da Caixa do Orquestrador no CorpPane:
//! 1. `GET /api/orq/estado` enriquecido com `fuso` (empresa_config / padrão) e bloco `roteador`
//!    (`ligado`, `motivo`, `opcoes`), mais liberação de `agente/modelo` em `POST /api/orq/configurar`.
//! 2. `POST /api/orq/itens` estendido retrocompatível (`anexos_ids`, `no_id`, `pasta`, `conta_id`,
//!    `modo`, `origem_entrada`, `auxiliado_por_ditado`, `contexto_tela`), `roteador_vivo` real,
//!    persistência em `itens_opcoes` (v95) e validações de segurança (anti-IDOR, sem oráculo de conta,
//!    restrição humano vs serviço, `pc:<id>` sem anexos).
//! 3. Roteamento automático (`drenar_caixa_pendentes`): JEV (existente vs especialista novo vs `@slug`
//!    fixo), respeito a `eu.considerar_abertas`, respeito a `eu.modelo`/`eu.esforco` com fallback
//!    para `PortaRoteadorLlm` (`prompt.rs`), erro definitivo + SSE `item.erro` + reenvio via
//!    `POST /api/orq/itens/{id}/destinar` (`{ rotear: true }`).
//! 4. Entrega automática (`drenar_caixa_decididos`): respeito a `eu.entrega_servidor`, repasse de
//!    todas as opções (`no_id`, `pasta`, `conta_id`, `modo`, `anexos_ids`, `modelo`, `esforco`),
//!    vínculo `conversas.sessao`, SSE `orq.atualizado` isolado por pessoa/área, entrega para
//!    `pc:<id>` em `desktop_tarefas` via `EntregadorCaixaSrv`, backoff em erro passageiro, erro
//!    permanente e recuperação de `entregando` órfão (>5 min).
//! 5. Integração com agendados da Caixa (`ResultadoDisparoAgendado::Caixa`): disparo no `passo()`,
//!    SSE `item.criado`, roteamento e entrega automáticos na mesma rodada e fixação de
//!    `agendados.conversa_id`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_fundacao::Recusa;
use nucleo_mcp::jev_orq::{ClienteJev, FutJev};
use serde_json::{Value, json};
use servico::banco::{NOS, SESSOES};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, sha256_hex};
use servico::nucleo::passo::{
    ClasseErroRoteador, EntregadorItemCaixa, ErroRoteadorLlm, FutEntregaCaixa, FutRoteadorLlm,
    PedidoEntregaItemCaixa, PedidoRoteadorLlm, PortaRoteadorLlm, ResultadoDespachoCaixa,
    RoteadorLlmCli, classificar_erro_roteador, executar_passo_com_entrega,
    iniciar_loop_com_entrega, linha_de_comando_claude, linha_de_comando_codex,
    variavel_da_sessao_de_agente,
};
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Conexao, Saida, Srv, montar_app, travar, util};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

const ORIGEM_OK: &str = "https://tela.exemplo";
const ANA: &str = "ana@exemplo.com";
const BIA: &str = "bia@exemplo.com";
const ADM: &str = "adm@exemplo.com";
const SVC_BOT: &str = "bot@exemplo.com";

const TOK_ANA: &str = "tok-caixa-ana-0123456789abcdef";
const TOK_BIA: &str = "tok-caixa-bia-0123456789abcdef";
const TOK_ADM: &str = "tok-caixa-adm-0123456789abcdef";
const TOK_SVC: &str = "tok-caixa-svc-0123456789abcdef";

const NO_ANA: &str = "no-caixa-ana";
const NO_BIA: &str = "no-caixa-bia";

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

async fn abrir_fluxo(porta: u16, tok: &str, area: &str) -> (TcpStream, String) {
    let mut c = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    let pedido = format!(
        "GET /api/v1/fluxo?area={area} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nAuthorization: Bearer {tok}\r\nOrigin: {ORIGEM_OK}\r\n\r\n"
    );
    c.write_all(pedido.as_bytes()).await.unwrap();
    let mut lido = Vec::new();
    let mut tmp = [0u8; 2048];
    tokio::time::timeout(Duration::from_secs(5), async {
        while !lido.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = c.read(&mut tmp).await.unwrap_or(0);
            assert!(n > 0, "fluxo fechou antes do cabeçalho");
            lido.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .expect("cabeçalho do fluxo");
    let txt = String::from_utf8_lossy(&lido).into_owned();
    assert!(txt.starts_with("HTTP/1.1 200"), "fluxo {area}: {txt}");
    (c, txt)
}

async fn ler_fluxo(c: &mut TcpStream, ja: &mut String, alvo: &str, prazo: Duration) -> bool {
    let mut tmp = [0u8; 4096];
    tokio::time::timeout(prazo, async {
        loop {
            if ja.contains(alvo) {
                return true;
            }
            let n = c.read(&mut tmp).await.unwrap_or(0);
            if n == 0 {
                return false;
            }
            ja.push_str(&String::from_utf8_lossy(&tmp[..n]));
        }
    })
    .await
    .unwrap_or(false)
}

fn eventos_sse(txt: &str, nome_evento: &str) -> Vec<Value> {
    let esperado = format!("event: {nome_evento}");
    let mut out = Vec::new();
    let mut no_evento = false;
    for l in txt.lines() {
        let l = l.trim_end_matches('\r');
        if l == esperado {
            no_evento = true;
        } else if let Some(d) = l.strip_prefix("data: ")
            && no_evento
        {
            if let Ok(v) = serde_json::from_str::<Value>(d) {
                out.push(v);
            }
            no_evento = false;
        } else if l.is_empty() {
            no_evento = false;
        }
    }
    out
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

// ── Mocks de JEV, LLM e Entregador ──────────────────────────────────────────

type FnJev = Box<dyn Fn(Value, Value) -> Result<Value, Recusa> + Send + Sync>;

struct ClienteJevMock {
    chamadas: Mutex<Vec<(Value, Value)>>,
    handler: Mutex<FnJev>,
}

impl ClienteJevMock {
    fn com(f: impl Fn(Value, Value) -> Result<Value, Recusa> + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            chamadas: Mutex::new(Vec::new()),
            handler: Mutex::new(Box::new(f)),
        })
    }

    fn definir(&self, f: impl Fn(Value, Value) -> Result<Value, Recusa> + Send + Sync + 'static) {
        *self.handler.lock().unwrap() = Box::new(f);
    }

    fn total_chamadas(&self) -> usize {
        self.chamadas.lock().unwrap().len()
    }

    fn ultima_chamada(&self) -> Option<(Value, Value)> {
        self.chamadas.lock().unwrap().last().cloned()
    }
}

impl ClienteJev for ClienteJevMock {
    fn chamar<'a>(
        &'a self,
        state: Value,
        questions: Value,
        _rotina: &'a str,
    ) -> FutJev<'a, Result<Value, Recusa>> {
        self.chamadas
            .lock()
            .unwrap()
            .push((state.clone(), questions.clone()));
        let res = (self.handler.lock().unwrap())(state, questions);
        Box::pin(async move { res })
    }
}

type FnLlm = Box<dyn Fn(&PedidoRoteadorLlm) -> Result<String, ErroRoteadorLlm> + Send + Sync>;

struct RoteadorLlmMock {
    pedidos: Mutex<Vec<PedidoRoteadorLlm>>,
    handler: Mutex<FnLlm>,
}

impl RoteadorLlmMock {
    fn com(
        f: impl Fn(&PedidoRoteadorLlm) -> Result<String, ErroRoteadorLlm> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            pedidos: Mutex::new(Vec::new()),
            handler: Mutex::new(Box::new(f)),
        })
    }

    fn definir(
        &self,
        f: impl Fn(&PedidoRoteadorLlm) -> Result<String, ErroRoteadorLlm> + Send + Sync + 'static,
    ) {
        *self.handler.lock().unwrap() = Box::new(f);
    }

    fn ultimo_pedido(&self) -> Option<PedidoRoteadorLlm> {
        self.pedidos.lock().unwrap().last().cloned()
    }

    fn total(&self) -> usize {
        self.pedidos.lock().unwrap().len()
    }
}

impl PortaRoteadorLlm for RoteadorLlmMock {
    fn decidir<'a>(&'a self, pedido: &'a PedidoRoteadorLlm) -> FutRoteadorLlm<'a> {
        self.pedidos.lock().unwrap().push(pedido.clone());
        let res = (self.handler.lock().unwrap())(pedido);
        Box::pin(async move { res })
    }
}

type FnEntrega = Box<dyn Fn(&PedidoEntregaItemCaixa, i64) -> ResultadoDespachoCaixa + Send + Sync>;

struct EntregadorCaixaMock {
    pedidos: Mutex<Vec<PedidoEntregaItemCaixa>>,
    seq: AtomicUsize,
    handler: Mutex<Option<FnEntrega>>,
}

impl EntregadorCaixaMock {
    fn padrao() -> Arc<Self> {
        Arc::new(Self {
            pedidos: Mutex::new(Vec::new()),
            seq: AtomicUsize::new(1),
            handler: Mutex::new(None),
        })
    }

    fn definir(
        &self,
        f: impl Fn(&PedidoEntregaItemCaixa, i64) -> ResultadoDespachoCaixa + Send + Sync + 'static,
    ) {
        *self.handler.lock().unwrap() = Some(Box::new(f));
    }

    fn pedidos(&self) -> Vec<PedidoEntregaItemCaixa> {
        self.pedidos.lock().unwrap().clone()
    }
}

impl EntregadorItemCaixa for EntregadorCaixaMock {
    fn entregar<'a>(
        &'a self,
        pedido: &'a PedidoEntregaItemCaixa,
        agora: i64,
    ) -> FutEntregaCaixa<'a> {
        self.pedidos.lock().unwrap().push(pedido.clone());
        let res = if let Some(ref f) = *self.handler.lock().unwrap() {
            f(pedido, agora)
        } else {
            let n = self.seq.fetch_add(1, Ordering::SeqCst);
            match pedido {
                PedidoEntregaItemCaixa::Abrir {
                    sessao,
                    agente,
                    cwd,
                    ..
                } => ResultadoDespachoCaixa::Entregue {
                    sessao: sessao.clone(),
                    agente: Some(agente.clone()),
                    cwd: Some(cwd.clone()),
                    aviso: None,
                },
                PedidoEntregaItemCaixa::Nova { agente, cwd, .. } => {
                    ResultadoDespachoCaixa::Entregue {
                        sessao: format!("sess-caixa-{n}"),
                        agente: Some(agente.clone()),
                        cwd: Some(cwd.clone()),
                        aviso: None,
                    }
                }
            }
        };
        Box::pin(async move { res })
    }
}

// ── Harness de servidor ─────────────────────────────────────────────────────

struct Pilha {
    porta: u16,
    srv: Arc<Srv>,
    nucleo: Arc<NucleoDominio>,
    _dir: tempfile::TempDir,
}

async fn subir_com(
    jev: Option<Arc<dyn ClienteJev>>,
    llm: Option<Arc<dyn PortaRoteadorLlm>>,
    entregador: Option<Arc<dyn EntregadorItemCaixa>>,
) -> Pilha {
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
            token(TOK_BIA, BIA, Papel::Usuario, TipoAtor::Pessoa),
            token(TOK_ADM, ADM, Papel::Administrador, TipoAtor::Pessoa),
            token(TOK_SVC, SVC_BOT, Papel::Administrador, TipoAtor::Servico),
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
        area: vec![area_cfg(
            "trabalho",
            &raiz.join("trabalho"),
            &[ANA, BIA, ADM, SVC_BOT],
        )],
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
    let mut cfg_n2 = ConfigNucleoDominio::da_config(&srv.cfg);
    cfg_n2.cliente_jev = jev;
    cfg_n2.roteador_llm = llm;
    cfg_n2.entregador_caixa = entregador;
    let seeds = srv.cfg.area.clone();
    let nucleo = NucleoDominio::abrir_com_bancos(
        cfg_n2,
        srv.banco.conjunto().clone(),
        &seeds,
        &[
            ANA.to_owned(),
            BIA.to_owned(),
            ADM.to_owned(),
            SVC_BOT.to_owned(),
        ],
    )
    .await
    .unwrap();

    // Semeia `auth_contas`, `pessoas.usuario` e `nos_usuarios_so` (como no mapeamento real do servidor).
    let agora_s = util::agora_unix();
    let agora_ms = servico::nucleo::agora_ms();
    for (pessoa, papel, usuario) in [
        (ADM, "administrador", "adm"),
        (ANA, "usuario", "ana"),
        (BIA, "usuario", "bia"),
        (SVC_BOT, "administrador", "bot"),
    ] {
        sqlx::query(
            "INSERT INTO auth_contas \
             (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, criado_em, atualizado_em) \
             VALUES (?1, ?1, ?1, ?2, 'completo', 'ativa', 'oidc', ?3, ?3) \
             ON CONFLICT(pessoa) DO UPDATE SET papel = excluded.papel, escopo_acesso = 'completo', estado = 'ativa', origem_auth = 'oidc'",
        )
        .bind(pessoa)
        .bind(papel)
        .bind(agora_s)
        .execute(nucleo.pool_nucleo())
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO pessoas (email, nome, usuario, criado_em, visto_em) \
             VALUES (?1, ?1, ?2, ?3, ?3) \
             ON CONFLICT(email) DO UPDATE SET usuario = excluded.usuario",
        )
        .bind(pessoa)
        .bind(usuario)
        .bind(agora_ms)
        .execute(nucleo.pool_nucleo())
        .await
        .unwrap();
    }

    for (no_id, dono, usuario_so) in [(NO_ANA, ANA, "ana"), (NO_BIA, BIA, "bia")] {
        sqlx::query(
            "INSERT OR IGNORE INTO nos_usuarios_so \
             (no_id, dono_pessoa, usuario_so_fixado, sistema_op, impressao_chave_no, pareado_em) \
             VALUES (?1, ?2, ?3, 'linux', 'fp-teste', ?4)",
        )
        .bind(no_id)
        .bind(dono)
        .bind(usuario_so)
        .bind(agora_s)
        .execute(nucleo.pool_nucleo())
        .await
        .unwrap();
    }

    // Nós ativos da casca: um de Ana e um de Bia (para testes de autorização S-22).
    srv.banco
        .gravar(
            NOS,
            NO_ANA,
            &json!({
                "no": NO_ANA, "chave_publica": "x", "impressao_digital": "x",
                "dono": ANA, "autorizados": [], "estado": "ativo",
                "maquina": "vps-ana", "usuario": "ana", "criado_em": util::agora()
            }),
        )
        .unwrap();
    srv.banco
        .gravar(
            NOS,
            NO_BIA,
            &json!({
                "no": NO_BIA, "chave_publica": "x", "impressao_digital": "x",
                "dono": BIA, "autorizados": [], "estado": "ativo",
                "maquina": "vps-bia", "usuario": "bia", "criado_em": util::agora()
            }),
        )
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

async fn semear_conta_agente(
    pool: &sqlx::SqlitePool,
    conta_id: &str,
    escopo: &str,
    dono: Option<&str>,
    provedor: &str,
    pausada: bool,
    no_id: &str,
) {
    let agora = util::agora_unix();
    let quem_usa = if escopo == "time" { "todos" } else { "dono" };
    let estado_conta = if pausada { "pausada" } else { "ativa" };
    let criador = dono.unwrap_or(ADM);
    let desafio_tipo = if escopo == "time" {
        "admin_nivel3"
    } else {
        "titular_reauth"
    };
    let dhash = util::sha256_hex(conta_id.as_bytes());
    sqlx::query(
        "INSERT INTO agentes_contas \
         (conta_id, escopo_conta, dono_pessoa, provedor, tipo, variante, apelido, quem_usa, \
          estado_tecnico, pausada, estado_conta, ciclo, \
          risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
          criada_por, desafio_tipo, desafio_hash, etag, criada_em, conectada_em, atualizada_em) \
         VALUES (?1, ?2, ?3, ?4, 'login_assinatura', '', ?5, ?6, \
                 'ativa', ?7, ?8, 'vigente', \
                 ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?16, ?16)",
    )
    .bind(conta_id)
    .bind(escopo)
    .bind(dono)
    .bind(provedor)
    .bind(format!("Conta {conta_id}"))
    .bind(quem_usa)
    .bind(i64::from(pausada))
    .bind(estado_conta)
    .bind(if escopo == "time" { Some(ADM) } else { None })
    .bind(if escopo == "time" { Some(agora) } else { None })
    .bind(if escopo == "time" { "risco-1" } else { "" })
    .bind(criador)
    .bind(desafio_tipo)
    .bind(&dhash)
    .bind(format!("et_{}", &dhash[..12]))
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO agentes_contas_perfis \
         (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, conferido_em, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, 'login_conduzido', 'pronto', ?4, ?5, ?5, ?5)",
    )
    .bind(conta_id)
    .bind(no_id)
    .bind(format!("perf-{conta_id}"))
    .bind(criador)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    servico::agentes_contas::garantir_linhas_cota_da_conta(pool, conta_id)
        .await
        .unwrap();
}

async fn semear_upload_concluido(
    pool: &sqlx::SqlitePool,
    upload_id: &str,
    pessoa: &str,
    nome: &str,
    tamanho: i64,
) {
    let agora = util::agora_unix();
    sqlx::query(
        "INSERT INTO uploads_sessoes \
         (upload_id, pessoa, destino, nome, mime, tamanho_bytes, offset_bytes, estado, criado_em, expira_em) \
         VALUES (?1, ?2, 'anexo', ?3, 'image/png', ?4, ?4, 'concluida', ?5, ?6)",
    )
    .bind(upload_id)
    .bind(pessoa)
    .bind(nome)
    .bind(tamanho)
    .bind(agora)
    .bind(agora + 3_600)
    .execute(pool)
    .await
    .unwrap();
}

async fn semear_funcionario(
    pool: &sqlx::SqlitePool,
    startup_slug: &str,
    slug: &str,
    nome: &str,
    cargo: &str,
    especialidade: &str,
) -> i64 {
    let agora = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT OR IGNORE INTO startups (slug, nome, descricao, area_trabalho, cwd_padrao, criado_em, atualizado_em) \
         VALUES (?1, ?2, 'Startup de teste', 'trabalho', '', ?3, ?3)",
    )
    .bind(startup_slug)
    .bind(startup_slug)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    let st_id: i64 = sqlx::query_scalar("SELECT id FROM startups WHERE slug = ?1")
        .bind(startup_slug)
        .fetch_one(pool)
        .await
        .unwrap();
    sqlx::query_scalar(
        "INSERT INTO funcionarios \
         (startup_id, slug, nome, cargo, harness, modelo, esforco, especialidade, papel, ativo, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, 'claude', 'claude-sonnet-4-6', 'medium', ?5, 'executor', 1, ?6, ?6) \
         RETURNING id",
    )
    .bind(st_id)
    .bind(slug)
    .bind(nome)
    .bind(cargo)
    .bind(especialidade)
    .bind(agora)
    .fetch_one(pool)
    .await
    .unwrap()
}

// ── Testes ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn t01_estado_enriquecido_fuso_roteador_e_modelo_com_barra() {
    let pilha = subir_com(None, None, None).await;

    // 1. Antes do loop: `fuso` padrão, `roteador.ligado == false`, catálogo completo de opções.
    let r1 = pedir(
        pilha.porta,
        "GET",
        "/api/orq/estado?area=trabalho",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r1.status, 200);
    let est1 = r1.json();
    assert_eq!(est1["fuso"], "America/Sao_Paulo");
    assert_eq!(est1["roteador"]["ligado"], false);
    assert!(!est1["roteador"]["motivo"].as_str().unwrap_or("").is_empty());
    let mods_rot = est1["roteador"]["opcoes"]["modelos_roteador"]
        .as_array()
        .expect("modelos_roteador array");
    assert_eq!(mods_rot[0]["valor"], "jev");
    assert!(
        mods_rot
            .iter()
            .any(|m| m["valor"].as_str().is_some_and(|v| v.starts_with("codex/"))),
        "modelos_roteador deve incluir codex/*: {mods_rot:?}"
    );
    assert!(
        est1["roteador"]["opcoes"]["modelos_tarefa"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    );
    assert!(
        est1["roteador"]["opcoes"]["esforcos"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    );
    assert!(
        est1["roteador"]["opcoes"]["esforcos_por_agente"]
            .as_object()
            .is_some_and(|m| m.contains_key("claude") && m.contains_key("codex"))
    );
    assert!(
        est1["roteador"]["opcoes"]["permissoes"]
            .as_array()
            .is_some_and(|a| a.iter().any(|p| p["valor"] == "manual")
                && a.iter().any(|p| p["valor"] == "bypass"))
    );

    // 2. Alterar `empresa_config` -> `GET /api/orq/estado` devolve o fuso da empresa.
    sqlx::query(
        "INSERT INTO empresa_config (chave, valor, atualizado_em) VALUES ('fuso', 'America/Fortaleza', ?1) \
         ON CONFLICT(chave) DO UPDATE SET valor = excluded.valor, atualizado_em = excluded.atualizado_em",
    )
    .bind(servico::nucleo::agora_ms())
    .execute(pilha.nucleo.pool_nucleo())
    .await
    .unwrap();
    let r2 = pedir(
        pilha.porta,
        "GET",
        "/api/orq/estado?area=trabalho",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r2.status, 200);
    assert_eq!(r2.json()["fuso"], "America/Fortaleza");

    // 3. `POST /api/orq/configurar` aceita `codex/...` no modelo do roteador (nota R1-A3) e recusa inválido.
    let r_cfg_ok = pedir(
        pilha.porta,
        "POST",
        "/api/orq/configurar",
        TOK_ANA,
        Some(r#"{"modelo":"codex/gpt-5.4","esforco":"high","considerar_abertas":true}"#),
    )
    .await;
    assert_eq!(r_cfg_ok.status, 200, "resp: {:?}", r_cfg_ok.json());

    let r_cfg_bad = pedir(
        pilha.porta,
        "POST",
        "/api/orq/configurar",
        TOK_ANA,
        Some(r#"{"modelo":"desconhecido/foo"}"#),
    )
    .await;
    assert_eq!(r_cfg_bad.status, 400);

    // 4. Loop ativo -> `roteador.ligado == true` e `POST /api/orq/itens` devolve `roteador_vivo: true`.
    let (tx, rx) = watch::channel(false);
    let handle = iniciar_loop_com_entrega(pilha.nucleo.clone(), Duration::from_secs(60), rx, None);
    tokio::time::sleep(Duration::from_millis(60)).await;

    let r_ativo = pedir(
        pilha.porta,
        "GET",
        "/api/orq/estado?area=trabalho",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_ativo.status, 200);
    assert_eq!(r_ativo.json()["roteador"]["ligado"], true);
    assert_eq!(r_ativo.json()["eu"]["modelo"], "codex/gpt-5.4");
    assert_eq!(r_ativo.json()["eu"]["esforco"], "high");

    let r_item = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"Checar status do roteador vivo"}"#),
    )
    .await;
    assert_eq!(r_item.status, 201, "resp: {:?}", r_item.json());
    assert_eq!(r_item.json()["roteador_vivo"], true);

    // 5. Desliga loop -> `GuardLoopRoteador` volta `roteador.ligado` para `false`.
    let _ = tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("loop encerrou no prazo")
        .expect("join ok");

    let r_off = pedir(
        pilha.porta,
        "GET",
        "/api/orq/estado?area=trabalho",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_off.json()["roteador"]["ligado"], false);
}

#[tokio::test]
async fn t02_post_itens_estendido_validacoes_seguranca_e_persistencia() {
    let pilha = subir_com(None, None, None).await;
    let pool = pilha.nucleo.pool_nucleo();
    let agora = servico::nucleo::agora_ms();

    // Semeia upload concluído de Ana, conta ativa de Ana, conta pessoal de Bia e conta pausada de Ana.
    semear_upload_concluido(pool, "upl_ana_1", ANA, "print-erro.png", 4096).await;
    semear_conta_agente(
        pool,
        "cnt_ana_ok",
        "pessoal",
        Some(ANA),
        "claude",
        false,
        NO_ANA,
    )
    .await;
    semear_conta_agente(
        pool,
        "cnt_bia_priv",
        "pessoal",
        Some(BIA),
        "claude",
        false,
        NO_BIA,
    )
    .await;
    semear_conta_agente(
        pool,
        "cnt_ana_paus",
        "pessoal",
        Some(ANA),
        "claude",
        true,
        NO_ANA,
    )
    .await;

    // Semeia PC desktop de Ana e de Bia.
    sqlx::query(
        "INSERT INTO desktop_nos (email, slug, nome, token_hash, estado, criado_em, atualizado_em, ultimo_visto_em) \
         VALUES (?1, 'pc-ana', 'PC Ana', ?2, 'ativo', ?3, ?3, ?3)",
    )
    .bind(ANA)
    .bind(sha256_hex("tok-pc-ana"))
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO desktop_nos (email, slug, nome, token_hash, estado, criado_em, atualizado_em, ultimo_visto_em) \
         VALUES (?1, 'pc-bia', 'PC Bia', ?2, 'ativo', ?3, ?3, ?3)",
    )
    .bind(BIA)
    .bind(sha256_hex("tok-pc-bia"))
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    // 1. Caminho feliz com todos os 8 campos estendidos.
    let corpo_full = json!({
        "texto": "Investigar erro na tela de checkout com anexo",
        "area": "trabalho",
        "anexos_ids": ["upl_ana_1"],
        "no_id": NO_ANA,
        "pasta": "subpasta",
        "conta_id": "cnt_ana_ok",
        "modo": "automatico",
        "origem_entrada": "ditado",
        "auxiliado_por_ditado": true,
        "contexto_tela": { "rota": "/caixa", "largura": 390 }
    })
    .to_string();
    let r_ok = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(&corpo_full),
    )
    .await;
    assert_eq!(r_ok.status, 201, "resp: {:?}", r_ok.json());
    let resp_ok = r_ok.json();
    let item_id = resp_ok["id"].as_i64().expect("item id");
    assert_eq!(resp_ok["area"], "trabalho");
    assert_eq!(resp_ok["estado"], "pendente");
    assert_eq!(resp_ok["roteador_vivo"], false);

    // Confere persistência em `itens_opcoes` e `itens.anexos`.
    let regras = pilha.nucleo.regras_vivas().await.unwrap();
    let ops = regras.opcoes_item(item_id).await.unwrap();
    assert_eq!(ops.anexos_ids, vec!["upl_ana_1"]);
    assert_eq!(ops.no_id.as_deref(), Some(NO_ANA));
    assert_eq!(ops.pasta.as_deref(), Some("subpasta"));
    assert_eq!(ops.conta_id.as_deref(), Some("cnt_ana_ok"));
    assert_eq!(ops.modo, Some(json!({"classe": "automatico"})));
    assert_eq!(ops.origem_entrada.as_deref(), Some("ditado"));
    assert!(ops.auxiliado_por_ditado);
    assert_eq!(ops.contexto_tela.as_ref().unwrap()["rota"], "/caixa");

    let anexos_txt: String = sqlx::query_scalar("SELECT anexos FROM itens WHERE id = ?1")
        .bind(item_id)
        .fetch_one(pool)
        .await
        .unwrap();
    let anexos_v: Value = serde_json::from_str(&anexos_txt).unwrap();
    assert_eq!(anexos_v[0]["id"], "upl_ana_1");
    assert_eq!(anexos_v[0]["nome"], "print-erro.png");
    assert_eq!(anexos_v[0]["tamanho"], 4096);

    // 2. Retrocompatível: apenas `texto`.
    let r_min = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"Pedido simples retrocompativel"}"#),
    )
    .await;
    assert_eq!(r_min.status, 201);

    // 3. Recusas de validação e segurança:
    // modo inválido -> 400
    let r_modo = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"x","modo":"super_invalido"}"#),
    )
    .await;
    assert_eq!(r_modo.status, 400);

    // origem_entrada inválida -> 400
    let r_orig = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"x","origem_entrada":"telepatia"}"#),
    )
    .await;
    assert_eq!(r_orig.status, 400);

    // pasta com traversal `..` -> 400
    let r_pasta = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"x","pasta":"../etc"}"#),
    )
    .await;
    assert_eq!(r_pasta.status, 400);

    // no_id de outra pessoa (S-22) -> 403/404
    let r_no_alheio = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(&json!({"texto": "x", "no_id": NO_BIA}).to_string()),
    )
    .await;
    assert!(
        r_no_alheio.status == 403 || r_no_alheio.status == 404,
        "status esperado 403/404, veio {}",
        r_no_alheio.status
    );

    // pc:<id> de outra pessoa -> 404
    let r_pc_alheio = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"x","no_id":"pc:pc-bia"}"#),
    )
    .await;
    assert_eq!(r_pc_alheio.status, 404);

    // pc:<id> com anexos_ids -> 400
    let r_pc_anexo = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"x","no_id":"pc:pc-ana","anexos_ids":["upl_ana_1"]}"#),
    )
    .await;
    assert_eq!(r_pc_anexo.status, 400);

    // conta_id pessoal de Bia (sem oráculo) -> 404
    let r_cnt_alheia = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"x","conta_id":"cnt_bia_priv"}"#),
    )
    .await;
    assert_eq!(r_cnt_alheia.status, 404);

    // conta_id pausada -> 422 (`conta.pausada`)
    let r_cnt_paus = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"x","conta_id":"cnt_ana_paus"}"#),
    )
    .await;
    assert_eq!(r_cnt_paus.status, 422);

    // TipoAtor::Servico não pode mandar anexos_ids nem conta_id -> 403
    let r_svc_anexo = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_SVC,
        Some(r#"{"texto":"x","anexos_ids":["upl_ana_1"]}"#),
    )
    .await;
    assert_eq!(r_svc_anexo.status, 403);

    let r_svc_conta = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_SVC,
        Some(r#"{"texto":"x","conta_id":"cnt_ana_ok"}"#),
    )
    .await;
    assert_eq!(r_svc_conta.status, 403);
}

#[tokio::test]
async fn t03_roteador_jev_llm_fallback_considerar_abertas_e_slug_fixo() {
    let jev = ClienteJevMock::com(|_state, _q| {
        Ok(json!({
            "destino": { "probabilities": { "f_dev-infra": 0.91, "nova_geral": 0.09 } },
            "especialidade": { "probabilities": { "arquitetura": 0.88, "geral": 0.12 } }
        }))
    });
    let llm = RoteadorLlmMock::com(|_p| {
        Ok(json!({
            "structured_output": {
                "destino": "nova",
                "area": "so-infra/dev-infra",
                "titulo": "Decisão via LLM reserva",
                "motivo": "Modelo LLM escolheu especialista",
                "funcionarioSlug": "dev-infra",
                "especialidade": "backend_sql"
            }
        })
        .to_string())
    });
    let pilha = subir_com(Some(jev.clone()), Some(llm.clone()), None).await;
    let pool = pilha.nucleo.pool_nucleo();
    let agora = servico::nucleo::agora_ms();

    // Mantém `entrega_servidor = false` para inspecionar o estado `decidido` puro antes da entrega.
    let r_cfg = pedir(
        pilha.porta,
        "POST",
        "/api/orq/configurar",
        TOK_ANA,
        Some(r#"{"modelo":"jev","entrega_servidor":false,"considerar_abertas":false}"#),
    )
    .await;
    assert_eq!(r_cfg.status, 200);

    let fid_infra = semear_funcionario(
        pool,
        "so-infra",
        "dev-infra",
        "Engenheiro Infra",
        "Infra e latência",
        "arquitetura",
    )
    .await;
    let fid_front = semear_funcionario(
        pool,
        "so-infra",
        "front-ui",
        "Frontend UI",
        "UI e CSS",
        "frontend_ui",
    )
    .await;

    // Cria duas conversas abertas de Ana: uma orquestrada e outra NÃO orquestrada (`orquestrada = 0`).
    let conv_orq: i64 = sqlx::query_scalar(
        "INSERT INTO conversas \
         (email, titulo, area, area_trabalho, estado, situacao, orquestrada, aberta, funcionario_id, resumo, criado_em, atualizado_em) \
         VALUES (?1, 'Latência D1', 'so-infra/dev-infra', 'trabalho', 'ativa', 'esperando', 1, 1, ?2, 'Latência alta', ?3, ?3) \
         RETURNING id",
    )
    .bind(ANA)
    .bind(fid_infra)
    .bind(agora)
    .fetch_one(pool)
    .await
    .unwrap();
    let conv_aberta_nao_orq: i64 = sqlx::query_scalar(
        "INSERT INTO conversas \
         (email, titulo, area, area_trabalho, estado, situacao, orquestrada, aberta, resumo, criado_em, atualizado_em) \
         VALUES (?1, 'Chat solto fora do orq', 'geral', 'trabalho', 'ativa', 'esperando', 0, 1, 'Bate-papo avulso', ?2, ?2) \
         RETURNING id",
    )
    .bind(ANA)
    .bind(agora)
    .fetch_one(pool)
    .await
    .unwrap();

    // 1. Com `considerar_abertas = false`, a conversa não orquestrada NÃO aparece em `conversas_quentes` do JEV.
    let r1 = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"Otimizar consulta lenta do banco"}"#),
    )
    .await;
    assert_eq!(r1.status, 201);
    let item1 = r1.json()["id"].as_i64().unwrap();

    let rel1 = executar_passo_com_entrega(&pilha.nucleo, agora + 1_000, None).await;
    assert_eq!(rel1.caixa_roteados, 1, "erros={:?}", rel1.erros);
    let (st1, _) = jev.ultima_chamada().expect("jev chamado");
    let chaves1: Vec<String> = st1["conversas_quentes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["chave"].as_str().map(str::to_owned))
        .collect();
    assert!(
        chaves1.contains(&format!("c{conv_orq}")),
        "conv_orq ausente: {chaves1:?}"
    );
    assert!(
        !chaves1.contains(&format!("c{conv_aberta_nao_orq}")),
        "conversa não orquestrada vazou com considerar_abertas=false: {chaves1:?}"
    );
    let est_item1: (String, Option<i64>) =
        sqlx::query_as("SELECT estado, funcionario_id FROM itens WHERE id = ?1")
            .bind(item1)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(est_item1.0, "decidido");
    assert_eq!(est_item1.1, Some(fid_infra));

    // 2. Com `considerar_abertas = true`, a conversa não orquestrada passa a entrar e JEV pode escolher `existente`.
    let r_cfg2 = pedir(
        pilha.porta,
        "POST",
        "/api/orq/configurar",
        TOK_ANA,
        Some(r#"{"considerar_abertas":true}"#),
    )
    .await;
    assert_eq!(r_cfg2.status, 200);
    let chave_conv_orq = format!("c{conv_orq}");
    jev.definir(move |_st, _q| {
        Ok(json!({
            "destino": { "probabilities": { &chave_conv_orq: 0.95, "nova_geral": 0.05 } },
            "especialidade": { "probabilities": { "arquitetura": 0.9, "geral": 0.1 } }
        }))
    });
    let r2 = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"Continuação da latência D1"}"#),
    )
    .await;
    let item2 = r2.json()["id"].as_i64().unwrap();
    let rel2 = executar_passo_com_entrega(&pilha.nucleo, agora + 2_000, None).await;
    assert_eq!(rel2.caixa_roteados, 1);
    let (st2, _) = jev.ultima_chamada().unwrap();
    let chaves2: Vec<String> = st2["conversas_quentes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["chave"].as_str().map(str::to_owned))
        .collect();
    assert!(
        chaves2.contains(&format!("c{conv_aberta_nao_orq}")),
        "conversa aberta ausente com considerar_abertas=true: {chaves2:?}"
    );
    let dec2: (String, Option<i64>) =
        sqlx::query_as("SELECT estado, conversa_id FROM itens WHERE id = ?1")
            .bind(item2)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(dec2.0, "decidido");
    assert_eq!(dec2.1, Some(conv_orq));

    // 3. Item com `@front-ui` fixo (roteador vivo): mesmo com JEV apontando outro destino, aplica `@front-ui`.
    pilha.nucleo.marcar_loop_roteador(true);
    let r3 = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"@front-ui Ajustar botão no mobile"}"#),
    )
    .await;
    let item3 = r3.json()["id"].as_i64().unwrap();
    let rel3 = executar_passo_com_entrega(&pilha.nucleo, agora + 3_000, None).await;
    assert_eq!(rel3.caixa_roteados, 1);
    let dec3: (String, Option<i64>) =
        sqlx::query_as("SELECT estado, funcionario_id FROM itens WHERE id = ?1")
            .bind(item3)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(dec3.0, "decidido");
    assert_eq!(dec3.1, Some(fid_front));

    // 4. JEV é sempre a 1ª camada (M9); quando JEV fica indeciso/teto/erro, cai na escada
    //    `PortaRoteadorLlm` começando pelo modelo configurado (`codex/gpt-5.4` + `high`), e se
    //    este responder `Adiado`, segue para a reserva (`antigravity/gemini-helium-low`, depois `opus`).
    let chamadas_jev_antes = jev.total_chamadas();
    jev.definir(|_st, _q| Err(Recusa::nova(502, "JEV temporariamente fora do ar")));
    llm.definir(|ped| {
        if ped.modelo == "codex/gpt-5.4" {
            Err(ErroRoteadorLlm::Adiado("rate limit codex".to_owned()))
        } else {
            Ok(json!({
                "structured_output": {
                    "destino": "nova",
                    "area": "so-infra/dev-infra",
                    "titulo": "Decidido pela escada reserva",
                    "motivo": "Codex adiado, helium assumiu",
                    "funcionarioSlug": "dev-infra",
                    "especialidade": "arquitetura"
                }
            })
            .to_string())
        }
    });
    let r_cfg_llm = pedir(
        pilha.porta,
        "POST",
        "/api/orq/configurar",
        TOK_ANA,
        Some(r#"{"modelo":"codex/gpt-5.4","esforco":"high"}"#),
    )
    .await;
    assert_eq!(r_cfg_llm.status, 200);
    let r4 = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"Migrar webhook para fila assíncrona"}"#),
    )
    .await;
    let item4 = r4.json()["id"].as_i64().unwrap();
    let rel4 = executar_passo_com_entrega(&pilha.nucleo, agora + 4_000, None).await;
    assert_eq!(rel4.caixa_roteados, 1);
    assert_eq!(
        jev.total_chamadas(),
        chamadas_jev_antes + 1,
        "JEV deve continuar sendo consultado como 1ª camada (M9)"
    );
    assert_eq!(
        llm.total(),
        2,
        "esperava 2 degraus da escada (codex -> antigravity/gemini-helium-low)"
    );
    let ped_llm = llm.ultimo_pedido().unwrap();
    assert_eq!(ped_llm.modelo, "antigravity/gemini-helium-low");
    assert_eq!(ped_llm.esforco, "high");
    let (dec4, conv4_opt, motivo4): (String, Option<i64>, String) =
        sqlx::query_as("SELECT estado, conversa_id, motivo FROM itens WHERE id = ?1")
            .bind(item4)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(dec4, "decidido");
    // Sem envelope com `quem` (o falso responde como a CLI), o motivo leva o modelo do degrau.
    assert_eq!(motivo4, "gemini-helium-low: Codex adiado, helium assumiu");
    let conv4 = conv4_opt.expect("conversa criada para item4");

    // B12 (achado 12 da R1): "Rotear de novo" só vale para item sem destino (`erro` ou
    // `pendente`), como no oráculo (`lib/regras.ts`, `rotearDeNovo`). Em `decidido` a guarda
    // responde 409 e não toca na conversa que nasceu para o item.
    let r4_decidido = pedir(
        pilha.porta,
        "POST",
        &format!("/api/orq/itens/{item4}/destinar"),
        TOK_ANA,
        Some(r#"{"rotear":true}"#),
    )
    .await;
    assert_eq!(
        r4_decidido.status, 409,
        "rotear de novo em item `decidido` deve ser recusado"
    );
    let est_conv4_antes: String = sqlx::query_scalar("SELECT estado FROM conversas WHERE id = ?1")
        .bind(conv4)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(est_conv4_antes, "nascendo");

    // A entrega desiste (mesma chamada do laço na 4ª falha ou no erro permanente): o item vai a
    // `erro` e segue apontando para a conversa que nasceu para ele, ainda sem sessão.
    let regras = pilha.nucleo.regras_vivas().await.unwrap();
    let ana_servidor = PessoaAgenda {
        email: ANA.to_owned(),
        nome: String::new(),
        via: "servidor".to_owned(),
        usuario: "ana".to_owned(),
        eh_ponte: false,
    };
    regras
        .falhar_entrega(&ana_servidor, item4, "Máquina fora do ar.", agora + 4_100)
        .await
        .unwrap();
    let (st4_erro, cid4_erro): (String, Option<i64>) =
        sqlx::query_as("SELECT estado, conversa_id FROM itens WHERE id = ?1")
            .bind(item4)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(st4_erro, "erro");
    assert_eq!(cid4_erro, Some(conv4));

    // Agora sim: `rotear: true` arquiva a conversa sem sessão que o item originou e limpa
    // destino/conversa_id, para ela não voltar ao roteador como candidata.
    let r4_rotear = pedir(
        pilha.porta,
        "POST",
        &format!("/api/orq/itens/{item4}/destinar"),
        TOK_ANA,
        Some(r#"{"rotear":true}"#),
    )
    .await;
    assert_eq!(r4_rotear.status, 200);
    let est_conv4: String = sqlx::query_scalar("SELECT estado FROM conversas WHERE id = ?1")
        .bind(conv4)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(est_conv4, "arquivada");
    let (st4_pos, dest4_pos, cid4_pos): (String, Option<String>, Option<i64>) =
        sqlx::query_as("SELECT estado, destino, conversa_id FROM itens WHERE id = ?1")
            .bind(item4)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(st4_pos, "pendente");
    assert!(dest4_pos.is_none());
    assert!(cid4_pos.is_none());

    // O passo seguinte roteia o item de novo (escada reserva) em outra conversa; a antiga segue
    // arquivada. Sem isto o item 4 voltaria a contar no passo do erro definitivo, abaixo.
    let rel4b = executar_passo_com_entrega(&pilha.nucleo, agora + 4_500, None).await;
    assert_eq!(rel4b.caixa_roteados, 1, "erros={:?}", rel4b.erros);
    let (st4b, conv4b_opt): (String, Option<i64>) =
        sqlx::query_as("SELECT estado, conversa_id FROM itens WHERE id = ?1")
            .bind(item4)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(st4b, "decidido");
    let conv4b = conv4b_opt.expect("conversa nova para o item4 roteado de novo");
    assert_ne!(
        conv4b, conv4,
        "rotear de novo não pode reaproveitar a arquivada"
    );
    let est_conv4_final: String = sqlx::query_scalar("SELECT estado FROM conversas WHERE id = ?1")
        .bind(conv4)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(est_conv4_final, "arquivada");

    // 5. Nenhum degrau serve (erro definitivo em todos) e o JEV está fora, sem palpite: o item
    //    não fica em `erro` nem pendente; vira conversa nova direta com o motivo "sem modelo"
    //    (: nunca continuar conversa existente sem certeza).
    llm.definir(|_| {
        Err(ErroRoteadorLlm::Permanente(
            "chave do modelo revogada".to_owned(),
        ))
    });
    let total_antes5 = llm.total();
    let r5 = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"Item que nenhum modelo roteia"}"#),
    )
    .await;
    let item5 = r5.json()["id"].as_i64().unwrap();
    let rel5 = executar_passo_com_entrega(&pilha.nucleo, agora + 5_000, None).await;
    assert_eq!(rel5.caixa_erros, 0, "erros={:?}", rel5.erros);
    assert_eq!(rel5.caixa_roteados, 1, "erros={:?}", rel5.erros);
    assert_eq!(
        llm.total(),
        total_antes5 + 3,
        "os três degraus (codex, antigravity/gemini-helium-low, opus) são tentados antes de desistir"
    );
    let (st5, cid5, motivo5, area5): (String, Option<i64>, String, String) =
        sqlx::query_as("SELECT estado, conversa_id, motivo, area FROM itens WHERE id = ?1")
            .bind(item5)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(st5, "decidido");
    assert_eq!(
        motivo5,
        "sem modelo: conversa nova direta (nenhum modelo da escada serviu)."
    );
    assert_eq!(area5, "geral/manual");
    let cid5 = cid5.expect("conversa nova para o item sem modelo");
    let cids_antigas = [conv4, conv4b];
    assert!(
        !cids_antigas.contains(&cid5),
        "sem modelo nunca reaproveita conversa existente"
    );
}

#[tokio::test]
async fn t04_entregador_automatico_opcoes_sse_desktop_e_backoff() {
    let entregador = EntregadorCaixaMock::padrao();
    let pilha = subir_com(None, None, Some(entregador.clone())).await;
    let pool = pilha.nucleo.pool_nucleo();
    let agora = servico::nucleo::agora_ms();

    semear_upload_concluido(pool, "upl_ent_1", ANA, "log.txt", 512).await;
    semear_conta_agente(
        pool,
        "cnt_ent_1",
        "pessoal",
        Some(ANA),
        "claude",
        false,
        NO_ANA,
    )
    .await;

    // 1. Com `entrega_servidor = false`, roteia mas NÃO entrega.
    let r_cfg_off = pedir(
        pilha.porta,
        "POST",
        "/api/orq/configurar",
        TOK_ANA,
        Some(r#"{"entrega_servidor":false,"modelo_tarefa":"claude-sonnet-4-6","esforco_tarefa":"high"}"#),
    )
    .await;
    assert_eq!(r_cfg_off.status, 200);

    let corpo = json!({
        "texto": "Corrigir bug de cache no worker",
        "area": "trabalho",
        "anexos_ids": ["upl_ent_1"],
        "no_id": NO_ANA,
        "pasta": "subpasta",
        "conta_id": "cnt_ent_1",
        "modo": "automatico"
    })
    .to_string();
    let r_it = pedir(pilha.porta, "POST", "/api/orq/itens", TOK_ANA, Some(&corpo)).await;
    assert_eq!(r_it.status, 201);
    let item1 = r_it.json()["id"].as_i64().unwrap();

    let rel_hold = executar_passo_com_entrega(&pilha.nucleo, agora + 1_000, None).await;
    assert_eq!(rel_hold.caixa_roteados, 1);
    assert_eq!(rel_hold.caixa_entregues, 0);
    assert!(entregador.pedidos().is_empty());

    // 2. Liga `entrega_servidor = true`, abre fluxos SSE de Ana e Bia e roda o passo -> entrega + SSE isolado.
    let r_cfg_on = pedir(
        pilha.porta,
        "POST",
        "/api/orq/configurar",
        TOK_ANA,
        Some(r#"{"entrega_servidor":true}"#),
    )
    .await;
    assert_eq!(r_cfg_on.status, 200);

    let (mut sse_ana, mut buf_ana) = abrir_fluxo(pilha.porta, TOK_ANA, "trabalho").await;
    let (mut sse_bia, mut buf_bia) = abrir_fluxo(pilha.porta, TOK_BIA, "trabalho").await;

    let rel_ok = executar_passo_com_entrega(&pilha.nucleo, agora + 2_000, None).await;
    assert_eq!(rel_ok.caixa_entregues, 1, "erros={:?}", rel_ok.erros);
    let pedidos = entregador.pedidos();
    assert_eq!(pedidos.len(), 1);
    match &pedidos[0] {
        PedidoEntregaItemCaixa::Nova {
            item_id,
            cwd,
            modelo,
            esforco,
            como_pessoa,
            opcoes,
            ..
        } => {
            assert_eq!(*item_id, item1);
            assert_eq!(cwd, "subpasta");
            assert_eq!(modelo, "claude-sonnet-4-6");
            assert_eq!(esforco, "high");
            assert!(*como_pessoa);
            assert_eq!(opcoes.no_id.as_deref(), Some(NO_ANA));
            assert_eq!(opcoes.conta_id.as_deref(), Some("cnt_ent_1"));
            assert_eq!(opcoes.anexos_ids, vec!["upl_ent_1"]);
            assert_eq!(opcoes.modo, Some(json!({"classe": "automatico"})));
        }
        outro => panic!("esperava PedidoEntregaItemCaixa::Nova, veio {outro:?}"),
    }

    // Confirma vínculo de `conversas.sessao` e `itens.estado = 'entregue'`.
    let (st_it1, conv_it1): (String, Option<i64>) =
        sqlx::query_as("SELECT estado, conversa_id FROM itens WHERE id = ?1")
            .bind(item1)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(st_it1, "entregue");
    let cid1 = conv_it1.expect("conversa_id");
    let sessao_conv: String = sqlx::query_scalar("SELECT sessao FROM conversas WHERE id = ?1")
        .bind(cid1)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(sessao_conv, "sess-caixa-1");

    // SSE: Ana recebe `orq.atualizado` com `item.entregue`; Bia não recebe.
    assert!(
        ler_fluxo(
            &mut sse_ana,
            &mut buf_ana,
            "item.entregue",
            Duration::from_secs(3)
        )
        .await,
        "Ana não recebeu item.entregue: {buf_ana}"
    );
    let evs_ana = eventos_sse(&buf_ana, "orq.atualizado");
    assert!(
        evs_ana.iter().any(|e| {
            e["dados"]["tipo"] == "item.entregue" && e["dados"]["detalhe"]["item_id"] == item1
        }),
        "evs_ana={evs_ana:?}"
    );
    assert!(
        !ler_fluxo(
            &mut sse_bia,
            &mut buf_bia,
            "orq.atualizado",
            Duration::from_millis(250)
        )
        .await,
        "Bia não deveria receber orq.atualizado de Ana: {buf_bia}"
    );

    // 3. Backoff progressivo em erro passageiro ([20s, 60s, 300s]), desistência na 4ª falha (A2)
    //    e deduplicação de `falha-entrega` em `registro` (B11).
    entregador.definir(|_, _| ResultadoDespachoCaixa::Passageiro("nó reconectando".to_owned()));
    let r_it2 = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"Item com falha passageira"}"#),
    )
    .await;
    let item2 = r_it2.json()["id"].as_i64().unwrap();
    let rel_p1 = executar_passo_com_entrega(&pilha.nucleo, agora + 10_000, None).await;
    assert_eq!(rel_p1.caixa_roteados, 1);
    assert_eq!(rel_p1.caixa_entregues, 0);
    let st_p1: String = sqlx::query_scalar("SELECT estado FROM itens WHERE id = ?1")
        .bind(item2)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(st_p1, "decidido");
    let total_antes_backoff = entregador.pedidos().len();

    // Dentro de 10s (1º backoff é 20s): NÃO chama o entregador de novo.
    let _ = executar_passo_com_entrega(&pilha.nucleo, agora + 20_000, None).await;
    assert_eq!(entregador.pedidos().len(), total_antes_backoff);

    // 2ª falha em +35s (25s depois da 1ª -> entra em 60s) e deduplicação de `falha-entrega` (B11):
    let _ = executar_passo_com_entrega(&pilha.nucleo, agora + 35_000, None).await;
    assert_eq!(entregador.pedidos().len(), total_antes_backoff + 1);
    let regs_falha: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM registro WHERE email = ?1 AND acao = 'falha-entrega' AND detalhe = 'nó reconectando'",
    )
    .bind(ANA)
    .fetch_one(pilha.nucleo.pool_eventos())
    .await
    .unwrap();
    assert_eq!(
        regs_falha, 1,
        "falha-entrega igual dentro de 5 min deve deduplicar em eventos.db"
    );

    // 3ª falha em +100s (65s depois da 2ª -> entra em 300s):
    let _ = executar_passo_com_entrega(&pilha.nucleo, agora + 100_000, None).await;
    assert_eq!(entregador.pedidos().len(), total_antes_backoff + 2);
    let st_p3: String = sqlx::query_scalar("SELECT estado FROM itens WHERE id = ?1")
        .bind(item2)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(st_p3, "decidido");

    // 4ª falha em +410s (310s depois da 3ª): desiste e vai para `erro` definitivo!
    let rel_p4 = executar_passo_com_entrega(&pilha.nucleo, agora + 410_000, None).await;
    assert_eq!(rel_p4.caixa_erros, 1);
    let st_p4: String = sqlx::query_scalar("SELECT estado FROM itens WHERE id = ?1")
        .bind(item2)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(st_p4, "erro");

    // 4. Erro permanente -> `estado = 'erro'` + SSE `item.erro`.
    entregador.definir(|_, _| ResultadoDespachoCaixa::Permanente("conta sem permissão".to_owned()));
    let r_it3 = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"Item com erro permanente"}"#),
    )
    .await;
    let item3 = r_it3.json()["id"].as_i64().unwrap();
    let rel_perm = executar_passo_com_entrega(&pilha.nucleo, agora + 415_000, None).await;
    assert_eq!(rel_perm.caixa_erros, 1);
    let st_perm: String = sqlx::query_scalar("SELECT estado FROM itens WHERE id = ?1")
        .bind(item3)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(st_perm, "erro");

    // 5. Recuperação de `entregando` órfão (A2 + M7):
    //    - item entre 5 e 15 min com `entrega_servidor = 1` é recuperado e entregue;
    //    - item antigo (>15 min, ex. 1h legado) NÃO é reentregue: vai para `erro`, que devolve o
    //      "Rotear de novo" (R2,; antes ficava mudo em `entregando`);
    //    - item de pessoa com `entrega_servidor = 0` NÃO tem `entregando` tomado.
    let agora_orf = agora + 500_000;
    entregador.definir(|_, _| ResultadoDespachoCaixa::Entregue {
        sessao: "sess-orfao-ok".to_owned(),
        agente: Some("claude".to_owned()),
        cwd: None,
        aviso: None,
    });
    let r_it4 = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"Item preso em entregando recente"}"#),
    )
    .await;
    let item4 = r_it4.json()["id"].as_i64().unwrap();
    let r_it_legado = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"Item legado preso ha 1 hora"}"#),
    )
    .await;
    let item_legado = r_it_legado.json()["id"].as_i64().unwrap();
    // Bia com entrega_servidor = 0:
    let _ = pedir(
        pilha.porta,
        "POST",
        "/api/orq/configurar",
        TOK_BIA,
        Some(r#"{"entrega_servidor":false}"#),
    )
    .await;
    let r_it_bia = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_BIA,
        Some(r#"{"texto":"Item da Bia com cliente externo"}"#),
    )
    .await;
    let item_bia = r_it_bia.json()["id"].as_i64().unwrap();

    // Roteia e força os estados `entregando` no SQLite. "Sem sessão" é `NULL`: `conversas` tem
    // índice único em (`email`, `sessao`), então duas conversas da mesma pessoa não cabem com `''`.
    let _ = executar_passo_com_entrega(&pilha.nucleo, agora_orf - 5_000, None).await;
    for iid in [item4, item_legado, item_bia] {
        sqlx::query(
            "UPDATE conversas SET sessao = NULL WHERE id = (SELECT conversa_id FROM itens WHERE id = ?1)",
        )
        .bind(iid)
        .execute(pool)
        .await
        .unwrap();
    }
    sqlx::query("UPDATE itens SET estado = 'entregando', decidido_em = ?1 WHERE id = ?2")
        .bind(agora_orf - 600_000) // 10 min atrás (dentro de 5..15 min)
        .bind(item4)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("UPDATE itens SET estado = 'entregando', decidido_em = ?1 WHERE id = ?2")
        .bind(agora_orf - 3_600_000) // 60 min atrás (fora da janela de 15 min)
        .bind(item_legado)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("UPDATE itens SET estado = 'entregando', decidido_em = ?1 WHERE id = ?2")
        .bind(agora_orf - 600_000) // 10 min atrás, mas entrega_servidor = 0
        .bind(item_bia)
        .execute(pool)
        .await
        .unwrap();

    let rel_orf = executar_passo_com_entrega(&pilha.nucleo, agora_orf, None).await;
    assert_eq!(rel_orf.caixa_entregando_recuperados, 1);
    assert_eq!(rel_orf.caixa_entregues, 1);
    let st_legado: String = sqlx::query_scalar("SELECT estado FROM itens WHERE id = ?1")
        .bind(item_legado)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(st_legado, "erro");
    assert_eq!(rel_orf.caixa_expirados, 1, "erros={:?}", rel_orf.erros);
    let regs_exp: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM registro WHERE email = ?1 AND acao = 'falha-entrega' AND alvo = ?2",
    )
    .bind(ANA)
    .bind(format!("item {item_legado}"))
    .fetch_one(pilha.nucleo.pool_eventos())
    .await
    .unwrap();
    assert_eq!(regs_exp, 1);
    let st_bia: String = sqlx::query_scalar("SELECT estado FROM itens WHERE id = ?1")
        .bind(item_bia)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(st_bia, "entregando");

    // `decidido` parado há mais de 15 min também vai para `erro`; quem tem `entrega_servidor = 0`
    // (cliente externo entrega) não é tocado nem depois de 1 h; e o "Rotear de novo" aceita.
    let item_velho = criar_item(pilha.porta, TOK_ANA, "Decidido que o servidor não entregou").await;
    entregador.definir(|_, _| ResultadoDespachoCaixa::Passageiro("nó fora".to_owned()));
    let _ = executar_passo_com_entrega(&pilha.nucleo, agora_orf + 1_000, None).await;
    assert_eq!(estado_do_item(pool, item_velho).await, "decidido");
    sqlx::query("UPDATE itens SET decidido_em = ?1 WHERE id IN (?2, ?3)")
        .bind(agora_orf - 3_600_000)
        .bind(item_bia)
        .bind(item_velho)
        .execute(pool)
        .await
        .unwrap();
    let rel_velho = executar_passo_com_entrega(&pilha.nucleo, agora_orf + 2_000, None).await;
    assert_eq!(rel_velho.caixa_expirados, 1, "erros={:?}", rel_velho.erros);
    assert_eq!(estado_do_item(pool, item_velho).await, "erro");
    assert_eq!(estado_do_item(pool, item_bia).await, "entregando");
    let r_de_novo = pedir(
        pilha.porta,
        "POST",
        &format!("/api/orq/itens/{item_velho}/destinar"),
        TOK_ANA,
        Some(r#"{"rotear":true}"#),
    )
    .await;
    assert_eq!(r_de_novo.status, 200, "resp: {:?}", r_de_novo.json());
    assert_eq!(estado_do_item(pool, item_velho).await, "pendente");

    // 6. Entrega real para `no_id = "pc:<id>"` usando `EntregadorCaixaSrv` (sem mock!):
    //    M6: NÃO grava pseudo-sessão em `conversas.sessao` nem trava `rodando = 1`;
    //    B14: `tarefa_so_id = "caixa:<item_id>"` e segunda chamada é idempotente.
    let pilha_srv = subir_com(None, None, None).await;
    let pool_srv = pilha_srv.nucleo.pool_nucleo();
    let agora_srv = servico::nucleo::agora_ms();
    let _ = pedir(
        pilha_srv.porta,
        "POST",
        "/api/orq/configurar",
        TOK_ANA,
        Some(r#"{"entrega_servidor":true}"#),
    )
    .await;
    sqlx::query(
        "INSERT INTO desktop_nos (email, slug, nome, token_hash, estado, criado_em, atualizado_em, ultimo_visto_em) \
         VALUES (?1, 'pc-ana-real', 'PC Real Ana', ?2, 'ativo', ?3, ?3, ?3)",
    )
    .bind(ANA)
    .bind(sha256_hex("tok-pc-ana-real"))
    .bind(agora_srv)
    .execute(pool_srv)
    .await
    .unwrap();

    let r_pc = pedir(
        pilha_srv.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"Rodar benchmark local no PC","no_id":"pc:pc-ana-real","pasta":"subpasta"}"#),
    )
    .await;
    assert_eq!(r_pc.status, 201, "resp: {:?}", r_pc.json());
    let item_pc = r_pc.json()["id"].as_i64().unwrap();

    let rel_pc = executar_passo_com_entrega(&pilha_srv.nucleo, agora_srv + 1_000, None).await;
    assert_eq!(rel_pc.caixa_roteados, 1, "erros={:?}", rel_pc.erros);
    assert_eq!(rel_pc.caixa_entregues, 1, "erros={:?}", rel_pc.erros);

    let (st_pc, conv_pc): (String, Option<i64>) =
        sqlx::query_as("SELECT estado, conversa_id FROM itens WHERE id = ?1")
            .bind(item_pc)
            .fetch_one(pool_srv)
            .await
            .unwrap();
    assert_eq!(st_pc, "entregue");
    let conv_pc_id = conv_pc.unwrap();
    let (sess_pc, rodando_pc): (Option<String>, i64) =
        sqlx::query_as("SELECT sessao, rodando FROM conversas WHERE id = ?1")
            .bind(conv_pc_id)
            .fetch_one(pool_srv)
            .await
            .unwrap();
    assert!(
        sess_pc.as_deref().unwrap_or("").is_empty(),
        "conversa de PC não deve gravar pseudo-sessão (M6): {sess_pc:?}"
    );
    assert_eq!(
        rodando_pc, 0,
        "conversa de PC não deve travar rodando=1 (M6)"
    );
    let (tid1, tarefa_so_id): (i64, String) = sqlx::query_as(
        "SELECT id, COALESCE(tarefa_so_id, '') FROM desktop_tarefas WHERE conversa_id = ?1 AND estado = 'pendente'",
    )
    .bind(conv_pc_id)
    .fetch_one(pool_srv)
    .await
    .unwrap();
    assert_eq!(tarefa_so_id, format!("caixa:{item_pc}"));

    // B14: chamar `enfileirar_tarefa_caixa` de novo para o mesmo `item_pc` é idempotente.
    let (_, tid2) = pilha_srv
        .nucleo
        .desktop
        .enfileirar_tarefa_caixa(
            ANA,
            "pc:pc-ana-real",
            item_pc,
            conv_pc_id,
            None,
            "",
            "Repetição",
            "Rodar benchmark local no PC",
            "claude-sonnet-4-6",
            "medium",
            "subpasta",
            agora_srv + 2_000,
        )
        .await
        .unwrap();
    assert_eq!(
        tid1, tid2,
        "enfileirar_tarefa_caixa deve ser idempotente por caixa:<item_id>"
    );
    let qtd_tarefas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM desktop_tarefas WHERE conversa_id = ?1 AND estado = 'pendente'",
    )
    .bind(conv_pc_id)
    .fetch_one(pool_srv)
    .await
    .unwrap();
    assert_eq!(qtd_tarefas, 1);
}

#[tokio::test]
async fn t05_agendado_caixa_dispara_roteia_entrega_e_fixa_conversa() {
    let entregador = EntregadorCaixaMock::padrao();
    let pilha = subir_com(None, None, Some(entregador.clone())).await;
    let pool = pilha.nucleo.pool_nucleo();
    let agora = servico::nucleo::agora_ms();

    let r_cfg = pedir(
        pilha.porta,
        "POST",
        "/api/orq/configurar",
        TOK_ANA,
        Some(r#"{"entrega_servidor":true}"#),
    )
    .await;
    assert_eq!(r_cfg.status, 200);

    // Semeia um agendado da Caixa já vencido (`conversa_id IS NULL`).
    let ag_id: i64 = sqlx::query_scalar(
        "INSERT INTO agendados \
         (email, area_trabalho, texto, quando, estado, criado_em, atualizado_em) \
         VALUES (?1, 'trabalho', 'Revisar métricas matinais da fila', ?2, 'agendado', ?3, ?3) \
         RETURNING id",
    )
    .bind(ANA)
    .bind(agora - 5_000)
    .bind(agora - 60_000)
    .fetch_one(pool)
    .await
    .unwrap();

    let (mut sse_ana, mut buf_ana) = abrir_fluxo(pilha.porta, TOK_ANA, "trabalho").await;

    let rel = executar_passo_com_entrega(&pilha.nucleo, agora, None).await;
    assert_eq!(rel.agendados_disparados, 1, "erros={:?}", rel.erros);
    assert_eq!(rel.caixa_roteados, 1, "erros={:?}", rel.erros);
    assert_eq!(rel.caixa_entregues, 1, "erros={:?}", rel.erros);

    // Confere que o agendado disparou e ganhou `conversa_id` fixado pelo `aplicar_decisao`.
    let conv_ag: Option<i64> =
        sqlx::query_scalar("SELECT conversa_id FROM agendados WHERE id = ?1")
            .bind(ag_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert!(
        conv_ag.is_some(),
        "agendado da Caixa deveria ter conversa_id fixado após roteamento"
    );

    // Confere SSE `orq.atualizado` com `item.criado`, `item.decidido` e `item.entregue`.
    assert!(
        ler_fluxo(
            &mut sse_ana,
            &mut buf_ana,
            "item.entregue",
            Duration::from_secs(3)
        )
        .await,
        "SSE não trouxe item.entregue do agendado: {buf_ana}"
    );
    let evs = eventos_sse(&buf_ana, "orq.atualizado");
    let tipos: Vec<&str> = evs
        .iter()
        .filter_map(|e| e["dados"]["tipo"].as_str())
        .collect();
    assert!(tipos.contains(&"item.criado"), "tipos: {tipos:?}");
    assert!(tipos.contains(&"item.decidido"), "tipos: {tipos:?}");
    assert!(tipos.contains(&"item.entregue"), "tipos: {tipos:?}");
}

type FnNo = Box<dyn Fn(&str, &Value) -> Value + Send + Sync>;

struct NoFalsoHandle {
    handler: Arc<Mutex<FnNo>>,
    pedidos: Arc<Mutex<Vec<Value>>>,
}

impl NoFalsoHandle {
    fn definir(&self, f: impl Fn(&str, &Value) -> Value + Send + Sync + 'static) {
        *self.handler.lock().unwrap() = Box::new(f);
    }

    fn pedidos(&self) -> Vec<Value> {
        self.pedidos.lock().unwrap().clone()
    }
}

async fn ligar_no_falso(
    srv: &Arc<Srv>,
    no_id: &str,
    dono: &str,
    autorizados: &[&str],
    handler: impl Fn(&str, &Value) -> Value + Send + Sync + 'static,
) -> NoFalsoHandle {
    let reg = json!({
        "no": no_id,
        "chave_publica": "kpub-caixa-teste",
        "impressao_digital": util::sha256_hex(no_id.as_bytes()),
        "dono": dono,
        "autorizados": autorizados,
        "estado": "ativo",
        "maquina": format!("maq-{no_id}"),
        "usuario": "ana",
        "criado_em": util::agora(),
    });
    srv.banco.gravar(NOS, no_id, &reg).unwrap();
    servico::agentes_contas::garantir_no_em_nos_usuarios_so(srv, no_id)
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
    travar(&srv.conexoes).insert(no_id.to_owned(), con.clone());
    let pedidos: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let handler_arc: Arc<Mutex<FnNo>> = Arc::new(Mutex::new(Box::new(handler)));
    let ped_c = pedidos.clone();
    let h_c = handler_arc.clone();
    tokio::spawn(async move {
        let _manter = ftx;
        while let Some(msg) = rx.recv().await {
            let Saida::Texto(txt) = msg else { continue };
            let Ok(v) = serde_json::from_str::<Value>(&txt) else {
                continue;
            };
            ped_c.lock().unwrap().push(v.clone());
            let id = v["id"].as_str().unwrap_or_default().to_owned();
            let nome = v["nome"].as_str().unwrap_or_default();
            let mut env = (h_c.lock().unwrap())(nome, &v);
            env["id"] = json!(id);
            if let Some(p) = travar(&con.pendentes).remove(&id) {
                let _ = p.resposta.send(env);
            }
        }
    });
    NoFalsoHandle {
        handler: handler_arc,
        pedidos,
    }
}

#[tokio::test]
async fn t06_fila_por_pessoa_e_entregador_srv_real() {
    // 1. Fila justa por pessoa (A2): 6 itens da Ana com falha/backoff não podem travar o item da Bia.
    let entregador = EntregadorCaixaMock::padrao();
    entregador.definir(|ped, _| {
        let email = match ped {
            PedidoEntregaItemCaixa::Abrir { email, .. }
            | PedidoEntregaItemCaixa::Nova { email, .. } => email.as_str(),
        };
        if email == ANA {
            ResultadoDespachoCaixa::Passageiro("nó da Ana fora".to_owned())
        } else {
            ResultadoDespachoCaixa::Entregue {
                sessao: "sess-bia-justa".to_owned(),
                agente: Some("claude".to_owned()),
                cwd: None,
                aviso: None,
            }
        }
    });
    let pilha_justa = subir_com(None, None, Some(entregador.clone())).await;
    let pool_justa = pilha_justa.nucleo.pool_nucleo();
    let agora_j = servico::nucleo::agora_ms();
    for tok in [TOK_ANA, TOK_BIA] {
        let _ = pedir(
            pilha_justa.porta,
            "POST",
            "/api/orq/configurar",
            tok,
            Some(r#"{"entrega_servidor":true}"#),
        )
        .await;
    }
    for i in 0..6 {
        let r = pedir(
            pilha_justa.porta,
            "POST",
            "/api/orq/itens",
            TOK_ANA,
            Some(&format!(r#"{{"texto":"Item travado Ana {i}"}}"#)),
        )
        .await;
        assert_eq!(r.status, 201);
    }
    let r_bia = pedir(
        pilha_justa.porta,
        "POST",
        "/api/orq/itens",
        TOK_BIA,
        Some(r#"{"texto":"Item urgente da Bia"}"#),
    )
    .await;
    assert_eq!(r_bia.status, 201);
    let item_bia = r_bia.json()["id"].as_i64().unwrap();

    // Passo 1 roteia até 4 da Ana + 1 da Bia e entrega o da Bia imediatamente.
    let rel_j = executar_passo_com_entrega(&pilha_justa.nucleo, agora_j + 1_000, None).await;
    assert_eq!(rel_j.caixa_entregues, 1, "erros={:?}", rel_j.erros);
    let st_bia: String = sqlx::query_scalar("SELECT estado FROM itens WHERE id = ?1")
        .bind(item_bia)
        .fetch_one(pool_justa)
        .await
        .unwrap();
    assert_eq!(st_bia, "entregue");

    // 2. `EntregadorCaixaSrv` REAL (sem mock de entregador!) com nós falsos conectados em `srv.conexoes`.
    let pilha = subir_com(None, None, None).await;
    let pool = pilha.nucleo.pool_nucleo();
    let agora = servico::nucleo::agora_ms();
    let _ = pedir(
        pilha.porta,
        "POST",
        "/api/orq/configurar",
        TOK_ANA,
        Some(r#"{"entrega_servidor":true}"#),
    )
    .await;

    // 2a. M8: `NO_BIA` conectado com `autorizados: [ANA]`, mas Ana não tem nó próprio conectado ->
    //     NÃO pode cair no nó de Bia; falha sem despachar para `NO_BIA`.
    let h_bia = ligar_no_falso(&pilha.srv, NO_BIA, BIA, &[ANA], |_, _| {
        json!({
            "v": 1, "tipo": "resposta", "ok": true,
            "resultado": {"sessao": "s-nao-devia-abrir", "primeiro_pedido": {"situacao": "entregue_agora", "item": "p0"}}
        })
    })
    .await;
    let r_m8a = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"Não pode ir pro nó de Bia"}"#),
    )
    .await;
    let item_m8a = r_m8a.json()["id"].as_i64().unwrap();
    let _ = executar_passo_com_entrega(&pilha.nucleo, agora + 1_000, None).await;
    assert!(
        h_bia.pedidos().is_empty(),
        "Ana sem no_id explícito não pode cair em nó de outro dono (M8)"
    );
    let st_m8a: String = sqlx::query_scalar("SELECT estado FROM itens WHERE id = ?1")
        .bind(item_m8a)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(
        st_m8a, "decidido",
        "sem nó conectado próprio deve ser passageiro até conectar"
    );
    // Limpa item_m8a para isolar os próximos subcasos da fila da Ana.
    sqlx::query("UPDATE itens SET estado = 'cancelado' WHERE id = ?1")
        .bind(item_m8a)
        .execute(pool)
        .await
        .unwrap();

    // 2b. M8: dois nós próprios da Ana conectados sem D5 -> `409 no.ambiguo` (permanente, nunca alfabético).
    let seq_ana = Arc::new(AtomicUsize::new(0));
    let seq_c = seq_ana.clone();
    let h_ana1 = ligar_no_falso(&pilha.srv, NO_ANA, ANA, &[], move |nome, _| match nome {
        "sessao.abrir" => {
            let n = seq_c.fetch_add(1, Ordering::SeqCst) + 1;
            json!({
                "v": 1, "tipo": "resposta", "ok": true,
                "resultado": {
                    "sessao": format!("s-ana-real-{n}"),
                    "agente": "claude",
                    "primeiro_pedido": {"situacao": "entregue_agora", "item": format!("p-{n}")}
                }
            })
        }
        "sessao.enviar" => json!({
            "v": 1, "tipo": "resposta", "ok": true,
            "resultado": {"situacao": "entregue_agora", "item": "p-env"}
        }),
        _ => json!({"v": 1, "tipo": "resposta", "ok": true, "resultado": {}}),
    })
    .await;
    let _h_ana2 = ligar_no_falso(&pilha.srv, "no-caixa-ana-2", ANA, &[], |_, _| {
        json!({
            "v": 1, "tipo": "resposta", "ok": true,
            "resultado": {"sessao": "s-ana-2", "primeiro_pedido": {"situacao": "entregue_agora", "item": "p2"}}
        })
    })
    .await;
    let r_m8b = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"Dois nós próprios sem escolha"}"#),
    )
    .await;
    let item_m8b = r_m8b.json()["id"].as_i64().unwrap();
    let rel_m8b = executar_passo_com_entrega(&pilha.nucleo, agora + 2_000, None).await;
    assert_eq!(rel_m8b.caixa_erros, 1, "erros={:?}", rel_m8b.erros);
    let (st_m8b, err_m8b): (String, Option<String>) =
        sqlx::query_as("SELECT estado, erro FROM itens WHERE id = ?1")
            .bind(item_m8b)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(st_m8b, "erro");
    assert!(
        err_m8b
            .unwrap_or_default()
            .to_ascii_lowercase()
            .contains("máquina"),
        "esperava erro orientando escolher a máquina"
    );

    // Desconecta o segundo nó e `NO_BIA` -> fica apenas `NO_ANA` (nó próprio único da Ana).
    travar(&pilha.srv.conexoes).remove("no-caixa-ana-2");
    travar(&pilha.srv.conexoes).remove(NO_BIA);

    // 2c. Caminho feliz `EntregadorCaixaSrv::Nova` com `NO_ANA`.
    let r_ok = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"Abrir sessão real pela Caixa"}"#),
    )
    .await;
    let item_ok = r_ok.json()["id"].as_i64().unwrap();
    let rel_ok = executar_passo_com_entrega(&pilha.nucleo, agora + 3_000, None).await;
    assert_eq!(rel_ok.caixa_entregues, 1, "erros={:?}", rel_ok.erros);
    let (st_ok, conv_ok): (String, Option<i64>) =
        sqlx::query_as("SELECT estado, conversa_id FROM itens WHERE id = ?1")
            .bind(item_ok)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(st_ok, "entregue");
    let sess_ok: String = sqlx::query_scalar("SELECT sessao FROM conversas WHERE id = ?1")
        .bind(conv_ok.unwrap())
        .fetch_one(pool)
        .await
        .unwrap();
    assert!(sess_ok.starts_with("s-ana-real-"), "sess_ok={sess_ok}");

    // 2d. B13 (`SessaoAbertaSemPedido`): nó devolve 200 com `sessao` mas SEM `primeiro_pedido` ->
    //     vincula a sessão imediatamente sem marcar `entregue`; após 20s, `Abrir` (`sessao.enviar`) conclui!
    h_ana1.definir(|nome, _| match nome {
        "sessao.abrir" => json!({
            "v": 1, "tipo": "resposta", "ok": true,
            "resultado": {"sessao": "s-ana-sem-pp", "agente": "claude"}
        }),
        "sessao.enviar" => json!({
            "v": 1, "tipo": "resposta", "ok": true,
            "resultado": {"situacao": "entregue_agora", "item": "p-reenvio"}
        }),
        _ => json!({"v": 1, "tipo": "resposta", "ok": true, "resultado": {}}),
    });
    let r_pp = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"Sessão abre mas primeiro pedido falha"}"#),
    )
    .await;
    let item_pp = r_pp.json()["id"].as_i64().unwrap();
    let rel_pp1 = executar_passo_com_entrega(&pilha.nucleo, agora + 4_000, None).await;
    assert_eq!(rel_pp1.caixa_entregues, 0);
    let (st_pp1, conv_pp1): (String, Option<i64>) =
        sqlx::query_as("SELECT estado, conversa_id FROM itens WHERE id = ?1")
            .bind(item_pp)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        st_pp1, "decidido",
        "não pode marcar entregue sem primeiro_pedido (B13)"
    );
    let sess_pp1: String = sqlx::query_scalar("SELECT sessao FROM conversas WHERE id = ?1")
        .bind(conv_pp1.unwrap())
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(
        sess_pp1, "s-ana-sem-pp",
        "sessão deve ficar vinculada para não ficar órfã (B13)"
    );
    // Garante que a projeção `SESSOES` existe e após 25s o passo reenvia via `Abrir` (`sessao.enviar`).
    assert!(
        pilha
            .srv
            .banco
            .ler::<Value>(SESSOES, "s-ana-sem-pp")
            .unwrap()
            .is_some()
    );
    let rel_pp2 = executar_passo_com_entrega(&pilha.nucleo, agora + 30_000, None).await;
    assert_eq!(rel_pp2.caixa_entregues, 1, "erros={:?}", rel_pp2.erros);
    let st_pp2: String = sqlx::query_scalar("SELECT estado FROM itens WHERE id = ?1")
        .bind(item_pp)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(st_pp2, "entregue");

    // 2e. M4 (`409 sessao.abertura_em_andamento` com `pode_repetir: true`): passageiro, não definitivo.
    h_ana1.definir(|nome, _| match nome {
        "sessao.abrir" => json!({
            "v": 1, "tipo": "resposta", "ok": false,
            "erro": {
                "codigo": "sessao.abertura_em_andamento",
                "mensagem": "abertura em curso no nó",
                "pode_repetir": true
            }
        }),
        _ => json!({"v": 1, "tipo": "resposta", "ok": true, "resultado": {}}),
    });
    let r_409 = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"Item durante 409 repetível"}"#),
    )
    .await;
    let item_409 = r_409.json()["id"].as_i64().unwrap();
    let rel_409 = executar_passo_com_entrega(&pilha.nucleo, agora + 35_000, None).await;
    assert_eq!(rel_409.caixa_erros, 0);
    let st_409: String = sqlx::query_scalar("SELECT estado FROM itens WHERE id = ?1")
        .bind(item_409)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(
        st_409, "decidido",
        "409 repetível não pode virar erro definitivo (M4)"
    );
    // Restaura nó e avança 25s: item_409 entrega na repetição.
    h_ana1.definir(|nome, _| match nome {
        "sessao.abrir" => json!({
            "v": 1, "tipo": "resposta", "ok": true,
            "resultado": {
                "sessao": "s-ana-pos-409",
                "agente": "claude",
                "primeiro_pedido": {"situacao": "entregue_agora", "item": "p-409"}
            }
        }),
        _ => json!({"v": 1, "tipo": "resposta", "ok": true, "resultado": {}}),
    });
    let rel_409_ok = executar_passo_com_entrega(&pilha.nucleo, agora + 60_000, None).await;
    assert_eq!(
        rel_409_ok.caixa_entregues, 1,
        "erros={:?}",
        rel_409_ok.erros
    );
    let st_409_ok: String = sqlx::query_scalar("SELECT estado FROM itens WHERE id = ?1")
        .bind(item_409)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(st_409_ok, "entregue");

    // 2f. M6 (`Abrir` com sessão sumida em `SESSOES`): dispara `destino_sumiu` e reabre em `NO_ANA`.
    h_ana1.definir(|nome, _| match nome {
        "sessao.abrir" => json!({
            "v": 1, "tipo": "resposta", "ok": true,
            "resultado": {
                "sessao": "s-ana-reaberta",
                "agente": "claude",
                "primeiro_pedido": {"situacao": "entregue_agora", "item": "p-reab"}
            }
        }),
        _ => json!({"v": 1, "tipo": "resposta", "ok": true, "resultado": {}}),
    });
    let conv_sumida: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area, area_trabalho, estado, agente, sessao, cwd, orquestrada, criado_em, atualizado_em) \
         VALUES (?1, 'Conversa cuja sessão sumiu', 'geral/manual', 'trabalho', 'ativa', 'claude', 's-inexistente-999', '', 1, ?2, ?2) RETURNING id",
    )
    .bind(ANA)
    .bind(agora + 61_000)
    .fetch_one(pool)
    .await
    .unwrap();
    let item_sum: i64 = sqlx::query_scalar(
        "INSERT INTO itens (email, area_trabalho, texto, estado, destino, conversa_id, origem, autoridade, criado_em, decidido_em) \
         VALUES (?1, 'trabalho', 'Reenviar em conversa sumida', 'decidido', 'existente', ?2, 'manual', 'pessoa', ?3, ?3) RETURNING id",
    )
    .bind(ANA)
    .bind(conv_sumida)
    .bind(agora + 61_000)
    .fetch_one(pool)
    .await
    .unwrap();
    // 1º passo detecta `SessaoSumida` e chama `destino_sumiu` (vira destino='nova' numa nova conversa).
    let _ = executar_passo_com_entrega(&pilha.nucleo, agora + 62_000, None).await;
    let (dest_pos_sum, conv_pos_sum): (Option<String>, Option<i64>) =
        sqlx::query_as("SELECT destino, conversa_id FROM itens WHERE id = ?1")
            .bind(item_sum)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        dest_pos_sum.as_deref(),
        Some("nova"),
        "destino_sumiu deve virar nova (M6)"
    );
    assert_ne!(conv_pos_sum, Some(conv_sumida));
    // 2º passo entrega na nova conversa abrindo `s-ana-reaberta` no `NO_ANA`!
    let rel_reab = executar_passo_com_entrega(&pilha.nucleo, agora + 63_000, None).await;
    assert_eq!(rel_reab.caixa_entregues, 1, "erros={:?}", rel_reab.erros);
    let st_sum: String = sqlx::query_scalar("SELECT estado FROM itens WHERE id = ?1")
        .bind(item_sum)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(st_sum, "entregue");
}

#[tokio::test]
async fn t07_roteador_llm_cli_producao() {
    // A1: testa a implementação real `RoteadorLlmCli` com um script executável local no lugar
    //     do `claude` quando o JEV retorna 502. O script grava argumentos, pasta e ambiente, e
    //     imita o CLI real em erro (R2): para o modelo da pessoa sai com código 1 e o
    //     envelope `is_error` na saída padrão; a escada tem que descer para a reserva.
    //     A prova contra o `claude` de verdade é o `t12` (ignorado por padrão: gasta cota).
    let dir_bin = tempfile::tempdir().unwrap();
    let script = dir_bin.path().join("claude-fake.sh");
    let registro_cli = dir_bin.path().join("chamadas.log");
    let corpo_sh = format!(
        r#"#!/bin/sh
cat >/dev/null
{{
  echo "PASTA=$(pwd)"
  echo "ARQUIVOS=$(ls -A | wc -l)"
  echo "CLAUDECODE=${{CLAUDECODE:-ausente}}"
  for a in "$@"; do echo "ARG=$a"; done
  echo "FIM"
}} >> '{}'
case "$*" in
  *claude-opus-9-9*)
    printf '%s\n' '{{"type":"result","subtype":"success","is_error":true,"result":"Invalid model selection: claude-opus-9-9","session_id":"a429b"}}'
    exit 1 ;;
esac
printf '%s\n' '{{"structured_output":{{"destino":"nova","area":"so-infra/dev-infra","titulo":"Roteado pelo CLI real","motivo":"Fallback de produção","funcionarioSlug":"dev-infra","especialidade":"arquitetura"}}}}'
"#,
        registro_cli.display()
    );
    std::fs::write(&script, corpo_sh).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let pasta_cli = dir_bin.path().join("roteador");

    let jev = ClienteJevMock::com(|_, _| Err(Recusa::nova(502, "JEV indisponível")));
    let cli_real: Arc<dyn PortaRoteadorLlm> =
        Arc::new(RoteadorLlmCli::novo(Some(script), None).com_pasta(pasta_cli.clone()));
    let pilha = subir_com(Some(jev), Some(cli_real), None).await;
    let pool = pilha.nucleo.pool_nucleo();
    let agora = servico::nucleo::agora_ms();

    let fid_infra = semear_funcionario(
        pool,
        "so-infra",
        "dev-infra",
        "Dev Infra",
        "Infra",
        "arquitetura",
    )
    .await;

    let r = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"Investigar alerta de latência na VPS"}"#),
    )
    .await;
    assert_eq!(r.status, 201);
    let item_id = r.json()["id"].as_i64().unwrap();
    let r_cfg = pedir(
        pilha.porta,
        "POST",
        "/api/orq/configurar",
        TOK_ANA,
        Some(r#"{"modelo":"claude-opus-9-9","esforco":"high"}"#),
    )
    .await;
    assert_eq!(r_cfg.status, 200, "resp: {:?}", r_cfg.json());

    let rel = executar_passo_com_entrega(&pilha.nucleo, agora + 1_000, None).await;
    assert_eq!(rel.caixa_roteados, 1, "erros={:?}", rel.erros);

    // Duas chamadas: o modelo da pessoa (erro) e a reserva; nas duas, a linha do oráculo, numa
    // pasta vazia que não é a do serviço e sem as variáveis da sessão de um agente.
    let log = std::fs::read_to_string(&registro_cli).unwrap();
    let chamadas: Vec<&str> = log
        .split("FIM\n")
        .filter(|c| !c.trim().is_empty())
        .collect();
    assert_eq!(chamadas.len(), 2, "{log}");
    assert!(chamadas[0].contains("ARG=claude-opus-9-9\n"), "{log}");
    assert!(chamadas[1].contains("ARG=opus\n"), "{log}");
    let pasta_vazia = std::fs::canonicalize(pasta_cli.join("vazia")).unwrap();
    for c in &chamadas {
        assert!(
            c.contains(&format!("PASTA={}\n", pasta_vazia.display())),
            "{log}"
        );
        assert!(c.contains("ARQUIVOS=0\n"), "{log}");
        assert!(c.contains("CLAUDECODE=ausente\n"), "{log}");
        for flag in [
            "--safe-mode",
            "--strict-mcp-config",
            "--no-session-persistence",
        ] {
            assert!(c.contains(&format!("ARG={flag}\n")), "falta {flag}: {log}");
        }
        assert!(!c.contains("ARG=--max-turns"), "{log}");
    }
    let (estado, fid, titulo): (String, Option<i64>, Option<String>) = sqlx::query_as(
        "SELECT i.estado, i.funcionario_id, c.titulo FROM itens i LEFT JOIN conversas c ON c.id = i.conversa_id WHERE i.id = ?1",
    )
    .bind(item_id)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(estado, "decidido");
    assert_eq!(fid, Some(fid_infra));
    assert_eq!(titulo.as_deref(), Some("Roteado pelo CLI real"));
}

const DECISAO_RESERVA: &str = r#"{"structured_output":{"destino":"nova","area":"so-infra/dev-infra","titulo":"Decidido pela reserva","motivo":"O primeiro degrau falhou","funcionarioSlug":"dev-infra","especialidade":"arquitetura"}}"#;

async fn estado_do_item(pool: &sqlx::SqlitePool, id: i64) -> String {
    sqlx::query_scalar("SELECT estado FROM itens WHERE id = ?1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn criar_item(porta: u16, tok: &str, texto: &str) -> i64 {
    let r = pedir(
        porta,
        "POST",
        "/api/orq/itens",
        tok,
        Some(&json!({ "texto": texto }).to_string()),
    )
    .await;
    assert_eq!(r.status, 201, "resp: {:?}", r.json());
    r.json()["id"].as_i64().unwrap()
}

/// Resposta de um degrau no falso do roteador (casos da t08).
type FnDegrau = fn(&PedidoRoteadorLlm) -> Result<String, ErroRoteadorLlm>;

#[tokio::test]
async fn t08_escada_desce_e_sem_modelo_vira_conversa_nova() {
    // R2, médio 5: erro de vez no 1º degrau (modelo sem acesso, saída fora do formato)
    // desce para a reserva em vez de mandar o pedido para `erro`.
    let llm = RoteadorLlmMock::com(|ped| {
        if ped.modelo == "codex/gpt-5.4" {
            Err(ErroRoteadorLlm::Permanente(
                "invalid model selection".to_owned(),
            ))
        } else {
            Ok(DECISAO_RESERVA.to_owned())
        }
    });
    let llm_dyn: Arc<dyn PortaRoteadorLlm> = llm.clone();
    let pilha = subir_com(None, Some(llm_dyn), None).await;
    let pool = pilha.nucleo.pool_nucleo();
    let agora = servico::nucleo::agora_ms();
    semear_funcionario(
        pool,
        "so-infra",
        "dev-infra",
        "Dev Infra",
        "Infra",
        "arquitetura",
    )
    .await;
    let r_cfg = pedir(
        pilha.porta,
        "POST",
        "/api/orq/configurar",
        TOK_ANA,
        Some(r#"{"modelo":"codex/gpt-5.4","esforco":"high"}"#),
    )
    .await;
    assert_eq!(r_cfg.status, 200);

    let item1 = criar_item(pilha.porta, TOK_ANA, "Pedido com modelo sem acesso").await;
    let rel1 = executar_passo_com_entrega(&pilha.nucleo, agora + 1_000, None).await;
    assert_eq!(rel1.caixa_roteados, 1, "erros={:?}", rel1.erros);
    assert_eq!(rel1.caixa_erros, 0);
    assert_eq!(
        llm.total(),
        2,
        "erro de vez no 1º degrau desce para a reserva"
    );
    assert_eq!(
        llm.ultimo_pedido().unwrap().modelo,
        "antigravity/gemini-helium-low"
    );
    assert_eq!(estado_do_item(pool, item1).await, "decidido");

    llm.definir(|ped| {
        if ped.modelo == "codex/gpt-5.4" {
            Ok("texto solto, sem JSON".to_owned())
        } else {
            Ok(DECISAO_RESERVA.to_owned())
        }
    });
    let item2 = criar_item(pilha.porta, TOK_ANA, "Pedido com saída fora do formato").await;
    let rel2 = executar_passo_com_entrega(&pilha.nucleo, agora + 2_000, None).await;
    assert_eq!(rel2.caixa_roteados, 1, "erros={:?}", rel2.erros);
    assert_eq!(llm.total(), 4);
    assert_eq!(estado_do_item(pool, item2).await, "decidido");

    // : nenhum degrau serve (limite, erro de vez ou os dois) e não há JEV nem palpite: o
    // pedido não fica pendente nem vai para `erro`; vira conversa nova direta, "sem modelo".
    let casos: [(&str, FnDegrau); 3] = [
        ("Pedido com a conta no limite", |_| {
            Err(ErroRoteadorLlm::Adiado("usage limit reached".to_owned()))
        }),
        ("Pedido com limite e erro", |ped| {
            if ped.modelo == "codex/gpt-5.4" {
                Err(ErroRoteadorLlm::Adiado("rate limit".to_owned()))
            } else {
                Err(ErroRoteadorLlm::Permanente("erro inesperado".to_owned()))
            }
        }),
        ("Pedido que nenhum modelo decide", |_| {
            Err(ErroRoteadorLlm::Permanente("erro inesperado".to_owned()))
        }),
    ];
    let t1 = agora + 10_000;
    let mut convs: Vec<i64> = Vec::new();
    for (n, (texto, f)) in casos.into_iter().enumerate() {
        llm.definir(f);
        let total_antes = llm.total();
        let item = criar_item(pilha.porta, TOK_ANA, texto).await;
        let t = t1 + i64::try_from(n).unwrap() * 1_000;
        let rel = executar_passo_com_entrega(&pilha.nucleo, t, None).await;
        assert_eq!(rel.caixa_erros, 0, "{texto}: erros={:?}", rel.erros);
        assert_eq!(rel.caixa_roteados, 1, "{texto}: erros={:?}", rel.erros);
        assert_eq!(
            llm.total(),
            total_antes + 3,
            "{texto}: os três degraus (codex, helium, opus)"
        );
        let (estado, motivo, cid): (String, String, Option<i64>) =
            sqlx::query_as("SELECT estado, motivo, conversa_id FROM itens WHERE id = ?1")
                .bind(item)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(estado, "decidido", "{texto}");
        assert_eq!(
            motivo, "sem modelo: conversa nova direta (nenhum modelo da escada serviu).",
            "{texto}"
        );
        let cid = cid.expect("conversa nova");
        assert!(
            !convs.contains(&cid),
            "{texto}: conversa nova a cada pedido"
        );
        convs.push(cid);
        // Não volta para a fila: o passo seguinte não chama a escada de novo.
        let _ = executar_passo_com_entrega(&pilha.nucleo, t + 61_000, None).await;
        assert_eq!(llm.total(), total_antes + 3, "{texto}: não tenta de novo");
    }

    // Baixo 8: pendente de e-mail sem linha em `pessoas` vai para `erro` com registro.
    let orfao: i64 = sqlx::query_scalar(
        "INSERT INTO itens (email, area_trabalho, texto, estado, origem, autoridade, criado_em) \
         VALUES ('sem-cadastro@exemplo.com', 'trabalho', 'Pedido sem cadastro', 'pendente', 'manual', 'pessoa', ?1) RETURNING id",
    )
    .bind(t1 + 100_000)
    .fetch_one(pool)
    .await
    .unwrap();
    let rel6 = executar_passo_com_entrega(&pilha.nucleo, t1 + 101_000, None).await;
    assert_eq!(rel6.caixa_erros, 1, "erros={:?}", rel6.erros);
    assert_eq!(estado_do_item(pool, orfao).await, "erro");
    let regs: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM registro WHERE email = 'sem-cadastro@exemplo.com' AND acao = 'falha-entrega' AND alvo = ?1",
    )
    .bind(format!("item {orfao}"))
    .fetch_one(pilha.nucleo.pool_eventos())
    .await
    .unwrap();
    assert_eq!(regs, 1);
}

/// Roteador que demora: mede o orçamento de tempo do roteamento.
struct RoteadorLlmLento {
    espera: Duration,
    chamadas: AtomicUsize,
}

impl PortaRoteadorLlm for RoteadorLlmLento {
    fn decidir<'a>(&'a self, _pedido: &'a PedidoRoteadorLlm) -> FutRoteadorLlm<'a> {
        self.chamadas.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            tokio::time::sleep(self.espera).await;
            Ok(DECISAO_RESERVA.to_owned())
        })
    }
}

#[tokio::test]
async fn t09_orcamento_do_roteamento_corta_o_passo_e_faz_rodizio() {
    // R2, médio 3: roteador lento não segura a entrega de decididos nem o resto do
    // passo; o que faltou fica para o passo seguinte, que começa por quem ficou de fora.
    let lento = Arc::new(RoteadorLlmLento {
        espera: Duration::from_millis(300),
        chamadas: AtomicUsize::new(0),
    });
    let llm_dyn: Arc<dyn PortaRoteadorLlm> = lento.clone();
    let entregador = EntregadorCaixaMock::padrao();
    let pilha = subir_com(None, Some(llm_dyn), Some(entregador.clone())).await;
    let pool = pilha.nucleo.pool_nucleo();
    let agora = servico::nucleo::agora_ms();
    semear_funcionario(
        pool,
        "so-infra",
        "dev-infra",
        "Dev Infra",
        "Infra",
        "arquitetura",
    )
    .await;
    pilha
        .nucleo
        .definir_orcamento_roteamento_caixa(Duration::from_millis(100));
    pilha.nucleo.definir_max_paralelo_roteamento_caixa(1);

    let ana1 = criar_item(pilha.porta, TOK_ANA, "Primeiro pedido da Ana").await;
    let ana2 = criar_item(pilha.porta, TOK_ANA, "Segundo pedido da Ana").await;
    let bia1 = criar_item(pilha.porta, TOK_BIA, "Pedido da Bia").await;

    let rel1 = executar_passo_com_entrega(&pilha.nucleo, agora + 1_000, None).await;
    assert!(rel1.caixa_roteamento_cortado, "erros={:?}", rel1.erros);
    assert_eq!(rel1.caixa_roteados, 1, "erros={:?}", rel1.erros);
    assert_eq!(lento.chamadas.load(Ordering::SeqCst), 1);
    assert_eq!(
        rel1.caixa_entregues, 1,
        "o decidido deste passo é entregue mesmo com o roteamento cortado: {:?}",
        rel1.erros
    );
    assert_eq!(estado_do_item(pool, ana1).await, "entregue");
    assert_eq!(estado_do_item(pool, ana2).await, "pendente");
    assert_eq!(estado_do_item(pool, bia1).await, "pendente");
    let (ligado, motivo) = pilha.nucleo.estado_roteador_info(agora + 1_000);
    assert!(!motivo.contains("sem pulso"), "{ligado} {motivo}");

    // Passo seguinte: a Ana já foi atendida, então começa pela Bia.
    let rel2 = executar_passo_com_entrega(&pilha.nucleo, agora + 2_000, None).await;
    assert!(rel2.caixa_roteamento_cortado);
    assert_eq!(rel2.caixa_roteados, 1, "erros={:?}", rel2.erros);
    assert_ne!(estado_do_item(pool, bia1).await, "pendente");
    assert_eq!(estado_do_item(pool, ana2).await, "pendente");

    let rel3 = executar_passo_com_entrega(&pilha.nucleo, agora + 3_000, None).await;
    assert_eq!(rel3.caixa_roteados, 1, "erros={:?}", rel3.erros);
    assert!(!rel3.caixa_roteamento_cortado);
    assert_ne!(estado_do_item(pool, ana2).await, "pendente");
}

#[tokio::test]
async fn t10_motivo_longo_de_falha_nao_repete_no_registro() {
    // R2, baixo 7: a deduplicação compara com o mesmo corte (300) que o registro grava.
    let entregador = EntregadorCaixaMock::padrao();
    let motivo = format!("nó reconectando {}", "x".repeat(400));
    let motivo_mock = motivo.clone();
    entregador.definir(move |_, _| ResultadoDespachoCaixa::Passageiro(motivo_mock.clone()));
    let pilha = subir_com(None, None, Some(entregador.clone())).await;
    let agora = servico::nucleo::agora_ms();
    let _item = criar_item(pilha.porta, TOK_ANA, "Pedido com falha de texto longo").await;
    let _ = executar_passo_com_entrega(&pilha.nucleo, agora + 1_000, None).await;
    let _ = executar_passo_com_entrega(&pilha.nucleo, agora + 26_000, None).await;
    assert_eq!(entregador.pedidos().len(), 2, "duas tentativas de entrega");
    let regs: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM registro WHERE email = ?1 AND acao = 'falha-entrega'",
    )
    .bind(ANA)
    .fetch_one(pilha.nucleo.pool_eventos())
    .await
    .unwrap();
    assert_eq!(regs, 1, "motivo longo igual dentro de 5 min deduplica");
}

#[test]
fn t11_linha_de_comando_e_classificacao_do_roteador_cli() {
    // R2, altos 1 e 2: a linha do `claude` é a do oráculo (`roteador.mjs`, chamarClaude).
    let linha = linha_de_comando_claude("{}", "SISTEMA", "claude-haiku-4-5", Some("low"));
    let esperado = [
        "-p",
        "--model",
        "claude-haiku-4-5",
        "--effort",
        "low",
        "--output-format",
        "json",
        "--json-schema",
        "{}",
        "--no-session-persistence",
        "--safe-mode",
        "--strict-mcp-config",
        "--tools",
        "",
        "--system-prompt",
        "SISTEMA",
    ];
    assert_eq!(linha, esperado);
    assert!(!linha.iter().any(|a| a == "--max-turns"));
    let sem_esforco = linha_de_comando_claude("{}", "S", "", None);
    assert!(
        !sem_esforco
            .iter()
            .any(|a| a == "--effort" || a == "--model")
    );

    let codex = linha_de_comando_codex(
        Path::new("/a/esq.json"),
        Path::new("/a/out.json"),
        "gpt-5.4",
    );
    for flag in [
        "--ephemeral",
        "--ignore-user-config",
        "--ignore-rules",
        "--output-schema",
        "read-only",
    ] {
        assert!(codex.iter().any(|a| a == flag), "falta {flag}: {codex:?}");
    }
    assert_eq!(codex.last().map(String::as_str), Some("-"));

    for nome in [
        "CLAUDECODE",
        "CLAUDE_CODE_SESSION_ID",
        "CLAUDE_CODE_ENTRYPOINT",
        "ANTIGRAVITY_TOKEN",
        "GEMINI_CLI_X",
    ] {
        assert!(variavel_da_sessao_de_agente(nome), "{nome}");
    }
    for nome in ["PATH", "HOME", "CLAUDE_CONFIG_DIR", "CLAUDE_CODE_OUTRA"] {
        assert!(!variavel_da_sessao_de_agente(nome), "{nome}");
    }

    use ClasseErroRoteador as C;
    let casos: [(&str, C); 14] = [
        ("Claude AI usage limit reached|1765600000", C::Conta),
        ("You've hit your weekly limit", C::Conta),
        ("API Error: 429 rate_limit_error", C::Conta),
        ("Credit balance is too low", C::Credito),
        (
            "Fable limit reached. Switch to another model",
            C::LimiteModelo,
        ),
        ("error: --effort is not supported by this model", C::Esforco),
        ("Invalid model selection: opus-9", C::ModeloInvalido),
        (
            "The model claude-x is not available on your plan",
            C::ModeloInvalido,
        ),
        ("Not logged in · Please run /login", C::Auth),
        ("OAuth token has expired", C::Auth),
        ("o Claude saiu com código 1: spawn ENOENT", C::Indisponivel),
        ("API Error: 529 Overloaded", C::Sobrecarga),
        // O teto de turnos e números colados não viram limite por acaso (cenário c do alto 1).
        ("error_max_turns", C::Outro),
        ("session 4290 duration_ms 15029 id a429b", C::Outro),
    ];
    for (texto, classe) in casos {
        assert_eq!(classificar_erro_roteador(texto), classe, "{texto}");
    }
    assert!(C::Conta.adiavel() && C::Auth.adiavel() && C::Sobrecarga.adiavel());
    assert!(!C::Outro.adiavel() && !C::ModeloInvalido.adiavel());
}

#[tokio::test]
#[ignore = "chama o claude de verdade e gasta cota: rodar com ORQ_TESTE_CLAUDE_REAL=1 e --ignored"]
async fn t12_roteador_llm_cli_contra_o_claude_real() {
    // R2: prova que não depende de script no lugar do `claude`.
    if std::env::var("ORQ_TESTE_CLAUDE_REAL").ok().as_deref() != Some("1") {
        return;
    }
    let claude = std::env::var("PATH")
        .ok()
        .and_then(|p| {
            std::env::split_paths(&p)
                .map(|d| d.join("claude"))
                .find(|c| c.is_file())
        })
        .expect("claude no PATH");
    let dir = tempfile::tempdir().unwrap();
    let cli = RoteadorLlmCli::novo(Some(claude), None).com_pasta(dir.path().join("roteador"));
    let pedido = PedidoRoteadorLlm {
        sistema: "Você roteia pedidos. Responda só com a decisão no esquema.".to_owned(),
        prompt: "Pedido: investigar alerta de latência na VPS.\nNão há conversas candidatas.\n"
            .to_owned(),
        esquema: json!({
            "type": "object",
            "properties": {
                "destino": { "type": "string", "enum": ["existente", "nova"] },
                "conversa": { "type": ["integer", "null"] },
                "area": { "type": "string" },
                "titulo": { "type": "string" },
                "motivo": { "type": "string" }
            },
            "required": ["destino", "area", "titulo", "motivo"],
            "additionalProperties": false
        }),
        modelo: "claude-haiku-4-5".to_owned(),
        esforco: "low".to_owned(),
        email: ANA.to_owned(),
        area_trabalho: "trabalho".to_owned(),
    };
    let saida = tokio::time::timeout(Duration::from_secs(90), cli.decidir(&pedido))
        .await
        .expect("o claude respondeu no prazo")
        .expect("o claude devolveu decisão");
    let dec = nucleo_mcp::prompt::ler_decisao(&saida).expect("decisão no formato");
    assert!(dec.destino == "nova" || dec.destino == "existente");
    assert!(
        std::fs::read_dir(dir.path().join("roteador/vazia"))
            .unwrap()
            .next()
            .is_none()
    );
}

/// : a resposta que a pessoa dá na tela a uma dúvida de conversa chega à sessão do agente
/// pelo passo do servidor (antes só o motor antigo e o Desktop levavam; no servidor ela ficava
/// `respondida` para sempre). Envio que falha guarda a reserva de 2 min, sem reenviar nem repetir
/// o aviso a cada passo; resposta de horas atrás ainda é entregue (a janela é de um dia).
#[tokio::test]
async fn t13_resposta_de_duvida_chega_a_sessao_pelo_servidor() {
    let pilha = subir_com(None, None, None).await;
    let pool = pilha.nucleo.pool_nucleo();
    let agora = servico::nucleo::agora_ms();
    let _ = pedir(
        pilha.porta,
        "POST",
        "/api/orq/configurar",
        TOK_ANA,
        Some(r#"{"entrega_servidor":true}"#),
    )
    .await;
    let falhar_envio = Arc::new(AtomicBool::new(false));
    let f_c = falhar_envio.clone();
    let h = ligar_no_falso(&pilha.srv, NO_ANA, ANA, &[], move |nome, _| match nome {
        "sessao.abrir" => json!({
            "v": 1, "tipo": "resposta", "ok": true,
            "resultado": {
                "sessao": "s-ana-duvida",
                "agente": "claude",
                "primeiro_pedido": {"situacao": "entregue_agora", "item": "p-abre"}
            }
        }),
        "sessao.enviar" if f_c.load(Ordering::SeqCst) => json!({
            "v": 1, "tipo": "resposta", "ok": false,
            "erro": {"codigo": "sessao.ocupada", "mensagem": "turno em curso", "pode_repetir": true}
        }),
        "sessao.enviar" => json!({
            "v": 1, "tipo": "resposta", "ok": true,
            "resultado": {"situacao": "entregue_agora", "item": "p-duvida"}
        }),
        _ => json!({"v": 1, "tipo": "resposta", "ok": true, "resultado": {}}),
    })
    .await;
    let envios = || {
        h.pedidos()
            .into_iter()
            .filter(|v| v["nome"] == "sessao.enviar")
            .collect::<Vec<_>>()
    };

    // A conversa nasce com sessão real pela Caixa.
    let r_item = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"Conversa que vai perguntar"}"#),
    )
    .await;
    assert_eq!(r_item.status, 201);
    let item = r_item.json()["id"].as_i64().unwrap();
    let rel_abre = executar_passo_com_entrega(&pilha.nucleo, agora + 1_000, None).await;
    assert_eq!(rel_abre.caixa_entregues, 1, "erros={:?}", rel_abre.erros);
    let conv: i64 = sqlx::query_scalar("SELECT conversa_id FROM itens WHERE id = ?1")
        .bind(item)
        .fetch_one(pool)
        .await
        .unwrap();

    // O agente pergunta e espera; a pessoa responde na tela.
    let duv: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, criado_em) \
         VALUES (?1, ?2, 'Cadastro em inglês entra?', '[\"Só português\",\"Inglês pode\"]', ?3) \
         RETURNING id",
    )
    .bind(ANA)
    .bind(conv)
    .bind(agora + 2_000)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query("UPDATE conversas SET situacao = 'esperando', espera = 'dúvida' WHERE id = ?1")
        .bind(conv)
        .execute(pool)
        .await
        .unwrap();
    let r_resp = pedir(
        pilha.porta,
        "POST",
        &format!("/api/orq/duvidas/{duv}/responder"),
        TOK_ANA,
        Some(r#"{"resposta":"Só português, com checagem de idioma"}"#),
    )
    .await;
    assert_eq!(r_resp.status, 200, "{}", r_resp.json());
    let t_resp = servico::nucleo::agora_ms();

    // 1º passo: a sessão recusa (turno em curso). Fica `respondida`, com aviso.
    falhar_envio.store(true, Ordering::SeqCst);
    let rel1 = executar_passo_com_entrega(&pilha.nucleo, t_resp + 1_000, None).await;
    assert_eq!(rel1.caixa_duvidas_entregues, 0, "erros={:?}", rel1.erros);
    assert!(
        rel1.erros
            .iter()
            .any(|e| e.contains(&format!("dúvida {duv}"))),
        "a falha da entrega tem de aparecer no aviso do passo: {:?}",
        rel1.erros
    );
    let envios_1 = envios().len();
    assert!(envios_1 >= 1, "o passo tinha de tentar mandar a resposta");
    let est1: String = sqlx::query_scalar("SELECT estado FROM duvidas WHERE id = ?1")
        .bind(duv)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(est1, "respondida");

    // Dentro dos 2 min da reserva o passo não reenvia nem repete o aviso.
    falhar_envio.store(false, Ordering::SeqCst);
    let rel2 = executar_passo_com_entrega(&pilha.nucleo, t_resp + 60_000, None).await;
    assert_eq!(rel2.caixa_duvidas_entregues, 0);
    assert_eq!(envios().len(), envios_1, "reenviou dentro da reserva");
    assert!(
        !rel2
            .erros
            .iter()
            .any(|e| e.contains(&format!("dúvida {duv}"))),
        "aviso repetido dentro da reserva: {:?}",
        rel2.erros
    );

    // Passada a reserva, a resposta chega à sessão e a conversa volta a trabalhar.
    let rel3 = executar_passo_com_entrega(&pilha.nucleo, t_resp + 180_000, None).await;
    assert_eq!(rel3.caixa_duvidas_entregues, 1, "erros={:?}", rel3.erros);
    let ultimo = envios().last().cloned().unwrap().to_string();
    assert!(
        ultimo.contains("s-ana-duvida"),
        "foi para outra sessão: {ultimo}"
    );
    assert!(
        ultimo.contains("Só português, com checagem de idioma"),
        "a resposta da pessoa não foi no texto: {ultimo}"
    );
    assert!(ultimo.contains(&format!("dúvida #{duv}")), "{ultimo}");
    let (est3, entregue_em): (String, Option<i64>) =
        sqlx::query_as("SELECT estado, entregue_em FROM duvidas WHERE id = ?1")
            .bind(duv)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(est3, "entregue");
    assert!(entregue_em.is_some());
    let sit: String = sqlx::query_scalar("SELECT situacao FROM conversas WHERE id = ?1")
        .bind(conv)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(sit, "trabalhando");

    // Resposta de 2 h atrás (fora dos 15 min dos pedidos) ainda é entregue.
    let antiga: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, estado, resposta, resposta_via, \
                              respondida_em, criado_em) \
         VALUES (?1, ?2, 'Pergunta de antes do reinício', 'respondida', 'Pode seguir', 'tela', ?3, ?3) \
         RETURNING id",
    )
    .bind(ANA)
    .bind(conv)
    .bind(t_resp + 180_000 - 2 * 3_600_000)
    .fetch_one(pool)
    .await
    .unwrap();
    let rel4 = executar_passo_com_entrega(&pilha.nucleo, t_resp + 181_000, None).await;
    assert_eq!(rel4.caixa_duvidas_entregues, 1, "erros={:?}", rel4.erros);
    let est4: String = sqlx::query_scalar("SELECT estado FROM duvidas WHERE id = ?1")
        .bind(antiga)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(est4, "entregue");
    assert!(envios().last().unwrap().to_string().contains("Pode seguir"));
}

#[tokio::test]
async fn t07_descartar_item_erro_caixa_e_trava_somente_leitura() {
    let pilha = subir_com(None, None, None).await;
    let pool = pilha.nucleo.pool_nucleo();
    let agora = servico::nucleo::agora_ms();

    let item_err: i64 = sqlx::query_scalar(
        "INSERT INTO itens (email, texto, area_trabalho, estado, erro, origem, autoridade, criado_em) \
         VALUES (?1, 'Pedido preso com erro', '', 'erro', 'Nó desconectado', 'manual', 'pessoa', ?2) \
         RETURNING id",
    )
    .bind(ANA)
    .bind(agora)
    .fetch_one(pool)
    .await
    .unwrap();

    let item_pend: i64 = sqlx::query_scalar(
        "INSERT INTO itens (email, texto, area_trabalho, estado, origem, autoridade, criado_em) \
         VALUES (?1, 'Pedido pendente', '', 'pendente', 'manual', 'pessoa', ?2) \
         RETURNING id",
    )
    .bind(ANA)
    .bind(agora)
    .fetch_one(pool)
    .await
    .unwrap();

    // Pendente não pode ser descartado (409).
    let r_pend = pedir(
        pilha.porta,
        "POST",
        &format!("/api/orq/itens/{item_pend}/descartar"),
        TOK_ANA,
        Some("{}"),
    )
    .await;
    assert_eq!(r_pend.status, 409, "resp: {:?}", r_pend.json());

    // Outro usuário recebe 404 sem oráculo (anti-IDOR) e token de serviço é bloqueado (403).
    let r_bia = pedir(
        pilha.porta,
        "POST",
        &format!("/api/orq/itens/{item_err}/descartar"),
        TOK_BIA,
        Some("{}"),
    )
    .await;
    assert_eq!(r_bia.status, 404, "resp: {:?}", r_bia.json());

    let r_svc = pedir(
        pilha.porta,
        "POST",
        &format!("/api/orq/itens/{item_err}/descartar"),
        TOK_SVC,
        Some("{}"),
    )
    .await;
    assert_eq!(r_svc.status, 403, "resp: {:?}", r_svc.json());

    // Descartar item em erro retorna 200 e passa estado para cancelado.
    let r_ok = pedir(
        pilha.porta,
        "POST",
        &format!("/api/orq/itens/{item_err}/descartar"),
        TOK_ANA,
        Some("{}"),
    )
    .await;
    assert_eq!(r_ok.status, 200, "resp: {:?}", r_ok.json());
    assert_eq!(r_ok.json()["ok"], true);
    assert_eq!(estado_do_item(pool, item_err).await, "cancelado");
}

#[tokio::test]
async fn t14_prioridade_manual_na_frente_de_rotina_no_roteamento_e_entrega() {
    let lento = Arc::new(RoteadorLlmLento {
        espera: Duration::from_millis(250),
        chamadas: AtomicUsize::new(0),
    });
    let llm_dyn: Arc<dyn PortaRoteadorLlm> = lento.clone();
    let entregador = EntregadorCaixaMock::padrao();
    let pilha = subir_com(None, Some(llm_dyn), Some(entregador.clone())).await;
    let pool = pilha.nucleo.pool_nucleo();
    let agora = servico::nucleo::agora_ms();
    semear_funcionario(
        pool,
        "so-infra",
        "dev-infra",
        "Dev Infra",
        "Infra",
        "arquitetura",
    )
    .await;
    pilha
        .nucleo
        .definir_orcamento_roteamento_caixa(Duration::from_millis(80));
    pilha.nucleo.definir_max_paralelo_roteamento_caixa(1);

    // Semeia 2 itens de rotina MAIS ANTIGOS do que o pedido manual.
    let rot1: i64 = sqlx::query_scalar(
        "INSERT INTO itens (email, texto, area_trabalho, estado, origem, autoridade, criado_em) \
         VALUES (?1, 'Rotina antiga 1', 'trabalho', 'pendente', 'rotina', 'app', ?2) RETURNING id",
    )
    .bind(ANA)
    .bind(agora - 60_000)
    .fetch_one(pool)
    .await
    .unwrap();
    let rot2: i64 = sqlx::query_scalar(
        "INSERT INTO itens (email, texto, area_trabalho, estado, origem, autoridade, criado_em) \
         VALUES (?1, 'Rotina antiga 2', 'trabalho', 'pendente', 'rotina', 'app', ?2) RETURNING id",
    )
    .bind(ANA)
    .bind(agora - 30_000)
    .fetch_one(pool)
    .await
    .unwrap();
    let manual = criar_item(pilha.porta, TOK_ANA, "Pedido manual urgente da Ana").await;

    // Passo 1 (orçamento curto, 1 item): o pedido manual passa na frente das rotinas mais antigas.
    let rel1 = executar_passo_com_entrega(&pilha.nucleo, agora + 1_000, None).await;
    assert!(rel1.caixa_roteamento_cortado, "erros={:?}", rel1.erros);
    assert_eq!(rel1.caixa_roteados, 1, "erros={:?}", rel1.erros);
    assert_eq!(estado_do_item(pool, manual).await, "entregue");
    assert_eq!(estado_do_item(pool, rot1).await, "pendente");
    assert_eq!(estado_do_item(pool, rot2).await, "pendente");

    // Também na `fila_do_servidor` (entrega), manual decidido mais novo sai antes de rotina antiga.
    let conv_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area, area_trabalho, estado, orquestrada, sessao, criado_em, atualizado_em) \
         VALUES (?1, 'Conv prioridade', 'so-infra/dev-infra', 'trabalho', 'ativa', 1, 'sess-prio-1', ?2, ?2) \
         RETURNING id",
    )
    .bind(ANA)
    .bind(agora)
    .fetch_one(pool)
    .await
    .unwrap();
    let dec_rot: i64 = sqlx::query_scalar(
        "INSERT INTO itens (email, texto, area_trabalho, estado, destino, conversa_id, origem, autoridade, criado_em, decidido_em) \
         VALUES (?1, 'Rotina decidida', 'trabalho', 'decidido', 'existente', ?2, 'rotina', 'app', ?3, ?3) RETURNING id",
    )
    .bind(ANA)
    .bind(conv_id)
    .bind(agora + 2_000)
    .fetch_one(pool)
    .await
    .unwrap();
    let dec_man: i64 = sqlx::query_scalar(
        "INSERT INTO itens (email, texto, area_trabalho, estado, destino, conversa_id, origem, autoridade, criado_em, decidido_em) \
         VALUES (?1, 'Manual decidido', 'trabalho', 'decidido', 'existente', ?2, 'manual', 'pessoa', ?3, ?3) RETURNING id",
    )
    .bind(ANA)
    .bind(conv_id)
    .bind(agora + 2_100)
    .fetch_one(pool)
    .await
    .unwrap();

    let regras = pilha.nucleo.regras_vivas().await.unwrap();
    let fila = regras.fila_do_servidor(agora + 2_500).await.unwrap();
    let fila_ana = fila.iter().find(|f| f.email == ANA).expect("fila da Ana");
    assert_eq!(
        fila_ana.itens,
        vec![dec_man, dec_rot],
        "manual decidido deve vir antes de rotina na fila do servidor"
    );
}

struct RoteadorLlmParaleloSpy {
    espera: Duration,
    barreira: Option<Arc<tokio::sync::Barrier>>,
    chamadas: AtomicUsize,
    ativos: AtomicUsize,
    pico: AtomicUsize,
}

impl PortaRoteadorLlm for RoteadorLlmParaleloSpy {
    fn decidir<'a>(&'a self, _pedido: &'a PedidoRoteadorLlm) -> FutRoteadorLlm<'a> {
        let ordem = self.chamadas.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let em_voo = self.ativos.fetch_add(1, Ordering::SeqCst) + 1;
            self.pico.fetch_max(em_voo, Ordering::SeqCst);
            if ordem < 3
                && let Some(ref b) = self.barreira
            {
                let _ = tokio::time::timeout(Duration::from_secs(5), b.wait()).await;
            }
            tokio::time::sleep(self.espera).await;
            self.ativos.fetch_sub(1, Ordering::SeqCst);
            Ok(DECISAO_RESERVA.to_owned())
        })
    }
}

#[tokio::test]
async fn t15_roteamento_paralelo_decide_onda_em_paralelo_e_respeita_orcamento() {
    let spy = Arc::new(RoteadorLlmParaleloSpy {
        espera: Duration::from_millis(150),
        barreira: Some(Arc::new(tokio::sync::Barrier::new(3))),
        chamadas: AtomicUsize::new(0),
        ativos: AtomicUsize::new(0),
        pico: AtomicUsize::new(0),
    });
    let llm_dyn: Arc<dyn PortaRoteadorLlm> = spy.clone();
    let entregador = EntregadorCaixaMock::padrao();
    let pilha = subir_com(None, Some(llm_dyn), Some(entregador.clone())).await;
    let pool = pilha.nucleo.pool_nucleo();
    let agora = servico::nucleo::agora_ms();
    semear_funcionario(
        pool,
        "so-infra",
        "dev-infra",
        "Dev Infra",
        "Infra",
        "arquitetura",
    )
    .await;
    // Paralelismo padrão (3) com orçamento curto: a 1ª onda roteia 3 em paralelo (provado pela
    // barreira de 3 + pico == 3), depois o orçamento corta antes do 4º item.
    pilha
        .nucleo
        .definir_orcamento_roteamento_caixa(Duration::from_millis(80));

    let i1 = criar_item(pilha.porta, TOK_ANA, "Pedido paralelo 1").await;
    let i2 = criar_item(pilha.porta, TOK_ANA, "Pedido paralelo 2").await;
    let i3 = criar_item(pilha.porta, TOK_ANA, "Pedido paralelo 3").await;
    let i4 = criar_item(pilha.porta, TOK_ANA, "Pedido paralelo 4").await;

    let rel1 = executar_passo_com_entrega(&pilha.nucleo, agora + 1_000, None).await;

    assert_eq!(rel1.caixa_roteados, 3, "erros={:?}", rel1.erros);
    assert!(rel1.caixa_roteamento_cortado, "4º item deve cortar o passo");
    assert_eq!(spy.chamadas.load(Ordering::SeqCst), 3);
    assert_eq!(
        spy.pico.load(Ordering::SeqCst),
        3,
        "os 3 itens da 1ª onda devem estar em voo simultaneamente no roteador"
    );
    assert_eq!(estado_do_item(pool, i1).await, "entregue");
    assert_eq!(estado_do_item(pool, i2).await, "entregue");
    assert_eq!(estado_do_item(pool, i3).await, "entregue");
    assert_eq!(estado_do_item(pool, i4).await, "pendente");

    let rel2 = executar_passo_com_entrega(&pilha.nucleo, agora + 2_000, None).await;
    assert_eq!(rel2.caixa_roteados, 1, "erros={:?}", rel2.erros);
    assert!(!rel2.caixa_roteamento_cortado);
    assert_eq!(estado_do_item(pool, i4).await, "entregue");
}

struct EntregadorParaleloSpy {
    espera: Duration,
    ativos_global: AtomicUsize,
    pico_global: AtomicUsize,
    ativos_por_conv: Mutex<HashMap<i64, usize>>,
    pico_por_conv: Mutex<HashMap<i64, usize>>,
}

impl EntregadorParaleloSpy {
    fn novo(espera: Duration) -> Arc<Self> {
        Arc::new(Self {
            espera,
            ativos_global: AtomicUsize::new(0),
            pico_global: AtomicUsize::new(0),
            ativos_por_conv: Mutex::new(HashMap::new()),
            pico_por_conv: Mutex::new(HashMap::new()),
        })
    }
}

impl EntregadorItemCaixa for EntregadorParaleloSpy {
    fn entregar<'a>(
        &'a self,
        pedido: &'a PedidoEntregaItemCaixa,
        _agora: i64,
    ) -> FutEntregaCaixa<'a> {
        let conv = match pedido {
            PedidoEntregaItemCaixa::Abrir { conversa, .. }
            | PedidoEntregaItemCaixa::Nova { conversa, .. } => *conversa,
        };
        let sessao = match pedido {
            PedidoEntregaItemCaixa::Abrir { sessao, .. } => sessao.clone(),
            PedidoEntregaItemCaixa::Nova { item_id, .. } => format!("sess-par-{item_id}"),
        };
        Box::pin(async move {
            let g = self.ativos_global.fetch_add(1, Ordering::SeqCst) + 1;
            self.pico_global.fetch_max(g, Ordering::SeqCst);
            {
                let mut map = self.ativos_por_conv.lock().unwrap();
                let c = map.entry(conv).or_insert(0);
                *c += 1;
                let atual_c = *c;
                let mut pmap = self.pico_por_conv.lock().unwrap();
                let p = pmap.entry(conv).or_insert(0);
                if atual_c > *p {
                    *p = atual_c;
                }
            }
            tokio::time::sleep(self.espera).await;
            {
                let mut map = self.ativos_por_conv.lock().unwrap();
                if let Some(c) = map.get_mut(&conv) {
                    *c = c.saturating_sub(1);
                }
            }
            self.ativos_global.fetch_sub(1, Ordering::SeqCst);
            ResultadoDespachoCaixa::Entregue {
                sessao,
                agente: Some("claude".to_owned()),
                cwd: None,
                aviso: None,
            }
        })
    }
}

#[tokio::test]
async fn t16_entrega_paralela_por_conversa_e_serial_na_mesma_conversa() {
    let spy = EntregadorParaleloSpy::novo(Duration::from_millis(200));
    let ent_dyn: Arc<dyn EntregadorItemCaixa> = spy.clone();
    let pilha = subir_com(None, None, Some(ent_dyn)).await;
    let pool = pilha.nucleo.pool_nucleo();
    let agora = servico::nucleo::agora_ms();

    let c1: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area, area_trabalho, estado, orquestrada, sessao, criado_em, atualizado_em) \
         VALUES (?1, 'Conv 1', 'so-infra/dev-infra', 'trabalho', 'ativa', 1, 'sess-c1', ?2, ?2) RETURNING id",
    )
    .bind(ANA)
    .bind(agora)
    .fetch_one(pool)
    .await
    .unwrap();
    let c2: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area, area_trabalho, estado, orquestrada, sessao, criado_em, atualizado_em) \
         VALUES (?1, 'Conv 2', 'so-infra/dev-infra', 'trabalho', 'ativa', 1, 'sess-c2', ?2, ?2) RETURNING id",
    )
    .bind(ANA)
    .bind(agora)
    .fetch_one(pool)
    .await
    .unwrap();

    for (cid, txt) in [
        (c1, "Msg 1 na c1"),
        (c1, "Msg 2 na c1"),
        (c2, "Msg 1 na c2"),
    ] {
        sqlx::query(
            "INSERT INTO itens (email, texto, area_trabalho, estado, destino, conversa_id, origem, autoridade, criado_em, decidido_em) \
             VALUES (?1, ?2, 'trabalho', 'decidido', 'existente', ?3, 'manual', 'pessoa', ?4, ?4)",
        )
        .bind(ANA)
        .bind(txt)
        .bind(cid)
        .bind(agora + 500)
        .execute(pool)
        .await
        .unwrap();
    }

    let rel = executar_passo_com_entrega(&pilha.nucleo, agora + 1_000, None).await;

    assert_eq!(rel.caixa_entregues, 3, "erros={:?}", rel.erros);
    assert_eq!(
        spy.pico_global.load(Ordering::SeqCst),
        2,
        "c1 e c2 devem entregar em paralelo na 1ª onda"
    );
    let picos = spy.pico_por_conv.lock().unwrap().clone();
    assert_eq!(
        picos.get(&c1).copied(),
        Some(1),
        "dois itens da mesma conversa c1 nunca podem entregar ao mesmo tempo"
    );
    assert_eq!(picos.get(&c2).copied(), Some(1));
}

struct RoteadorLlmBloqueavel {
    entrou: Arc<tokio::sync::Notify>,
    liberar: Arc<tokio::sync::Notify>,
}

impl PortaRoteadorLlm for RoteadorLlmBloqueavel {
    fn decidir<'a>(&'a self, _pedido: &'a PedidoRoteadorLlm) -> FutRoteadorLlm<'a> {
        Box::pin(async move {
            self.entrou.notify_one();
            let _ = tokio::time::timeout(Duration::from_secs(5), self.liberar.notified()).await;
            Ok(DECISAO_RESERVA.to_owned())
        })
    }
}

#[tokio::test]
async fn t17_loops_isolados_entrega_direta_nao_espera_roteador_lento() {
    let entrou = Arc::new(tokio::sync::Notify::new());
    let liberar = Arc::new(tokio::sync::Notify::new());
    let llm_dyn: Arc<dyn PortaRoteadorLlm> = Arc::new(RoteadorLlmBloqueavel {
        entrou: Arc::clone(&entrou),
        liberar: Arc::clone(&liberar),
    });
    let entregador = EntregadorCaixaMock::padrao();
    let pilha = subir_com(None, Some(llm_dyn), Some(entregador.clone())).await;
    let pool = pilha.nucleo.pool_nucleo();
    let agora = servico::nucleo::agora_ms();
    semear_funcionario(
        pool,
        "so-infra",
        "dev-infra",
        "Dev Infra",
        "Infra",
        "arquitetura",
    )
    .await;

    let conv_direta: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area, area_trabalho, estado, orquestrada, sessao, criado_em, atualizado_em) \
         VALUES (?1, 'Conv direta', 'so-infra/dev-infra', 'trabalho', 'ativa', 1, 'sess-direta-t17', ?2, ?2) RETURNING id",
    )
    .bind(ANA)
    .bind(agora)
    .fetch_one(pool)
    .await
    .unwrap();

    // Inicia os 3 loops isolados com intervalo periódico longo (60 s): tudo anda por cutucão.
    let (tx, rx) = watch::channel(false);
    let handle = iniciar_loop_com_entrega(pilha.nucleo.clone(), Duration::from_secs(60), rx, None);

    // 1. Dispara um item que fica bloqueado no roteador até `liberar` ser sinalizado.
    let item_lento = criar_item(pilha.porta, TOK_ANA, "Pedido bloqueado no roteador").await;
    tokio::time::timeout(Duration::from_secs(3), entrou.notified())
        .await
        .expect("roteador deveria iniciar o item lento");

    // 2. Enquanto o roteador segue travado, envia pedido direto (já nasce `decidido`).
    let r_dir = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(
            &json!({
                "texto": "Pedido direto na conversa aberta",
                "conversa": conv_direta,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r_dir.status, 201, "resp: {:?}", r_dir.json());
    let item_direto = r_dir.json()["id"].as_i64().unwrap();

    // O entregador dedicado entrega o item direto mesmo com o roteador ainda bloqueado.
    let mut entregue_direto = false;
    for _ in 0..250 {
        if estado_do_item(pool, item_direto).await == "entregue" {
            entregue_direto = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        entregue_direto,
        "item direto deve entregar mesmo com o roteador bloqueado (estado={})",
        estado_do_item(pool, item_direto).await
    );
    assert_eq!(
        estado_do_item(pool, item_lento).await,
        "pendente",
        "o item lento ainda segue bloqueado no roteador enquanto o direto já entregou"
    );

    // 3. Solta o roteador: o item lento decide e acorda o entregador dedicado na hora.
    liberar.notify_one();
    let mut entregue_lento = false;
    for _ in 0..150 {
        if estado_do_item(pool, item_lento).await == "entregue" {
            entregue_lento = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        entregue_lento,
        "item lento deveria ter sido roteado e entregue após liberação (estado={})",
        estado_do_item(pool, item_lento).await
    );

    let _ = tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("loops encerraram no prazo")
        .expect("join ok");
}

#[tokio::test]
async fn t18_roteador_padrao_helium_migracao_unica_e_fallback_opus() {
    let modelos_tentados: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let reg = Arc::clone(&modelos_tentados);
    let llm = RoteadorLlmMock::com(move |ped| {
        reg.lock().unwrap().push(ped.modelo.clone());
        if ped.modelo == "antigravity/gemini-helium-low" {
            Ok(json!({
                "structured_output": {
                    "destino": "nova",
                    "area": "so-infra/dev-infra",
                    "titulo": "Roteado pelo Helium padrão",
                    "motivo": "Helium respondeu",
                    "funcionarioSlug": "dev-infra",
                    "especialidade": "arquitetura"
                }
            })
            .to_string())
        } else {
            Ok(DECISAO_RESERVA.to_owned())
        }
    });
    let llm_dyn: Arc<dyn PortaRoteadorLlm> = llm.clone();
    let pilha = subir_com(None, Some(llm_dyn), None).await;
    let pool = pilha.nucleo.pool_nucleo();
    let agora = servico::nucleo::agora_ms();
    semear_funcionario(
        pool,
        "so-infra",
        "dev-infra",
        "Dev Infra",
        "Infra",
        "arquitetura",
    )
    .await;

    // 1. Pessoa nova criada pelo fluxo real (`tocar_pessoa`, sem `/api/orq/configurar`) nasce
    //    com `antigravity/gemini-helium-low` como padrão (remove a linha semeada crua do helper).
    sqlx::query("DELETE FROM pessoas WHERE email = ?1")
        .bind(ANA)
        .execute(pool)
        .await
        .unwrap();
    let regras = pilha.nucleo.regras_vivas().await.unwrap();
    let pes_ana = regras
        .tocar_pessoa(
            &PessoaAgenda {
                email: ANA.to_owned(),
                nome: "Ana".to_owned(),
                via: "tela".to_owned(),
                usuario: "ana".to_owned(),
                eh_ponte: false,
            },
            agora,
        )
        .await
        .expect("tocar_pessoa ana");
    assert_eq!(pes_ana.modelo, "antigravity/gemini-helium-low");
    let item1 = criar_item(pilha.porta, TOK_ANA, "Pedido com roteador padrão").await;
    let rel1 = executar_passo_com_entrega(&pilha.nucleo, agora + 1_000, None).await;
    assert_eq!(rel1.caixa_roteados, 1, "erros={:?}", rel1.erros);
    assert_eq!(
        modelos_tentados.lock().unwrap().as_slice(),
        &["antigravity/gemini-helium-low"]
    );
    let (est1, mot1): (String, String) =
        sqlx::query_as("SELECT estado, motivo FROM itens WHERE id = ?1")
            .bind(item1)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(est1, "decidido");
    assert!(mot1.starts_with("gemini-helium-low:"), "{mot1}");

    // 2. Se Helium falhar, a escada cai pro fallback `opus`.
    modelos_tentados.lock().unwrap().clear();
    let reg2 = Arc::clone(&modelos_tentados);
    llm.definir(move |ped| {
        reg2.lock().unwrap().push(ped.modelo.clone());
        if ped.modelo == "antigravity/gemini-helium-low" {
            Err(ErroRoteadorLlm::Adiado("antigravity sem cota".to_owned()))
        } else {
            Ok(DECISAO_RESERVA.to_owned())
        }
    });
    let item2 = criar_item(pilha.porta, TOK_ANA, "Pedido com fallback para opus").await;
    let rel2 = executar_passo_com_entrega(&pilha.nucleo, agora + 2_000, None).await;
    assert_eq!(rel2.caixa_roteados, 1, "erros={:?}", rel2.erros);
    assert_eq!(
        modelos_tentados.lock().unwrap().as_slice(),
        &["antigravity/gemini-helium-low", "opus"]
    );
    assert_eq!(estado_do_item(pool, item2).await, "decidido");

    // 3. Migração única de boot: converte legado `opus` -> `antigravity/gemini-helium-low`,
    //    preserva `jev`/`haiku`, e depois da sentinela respeita escolha manual futura de `opus`.
    sqlx::query("DELETE FROM empresa_config WHERE chave = 'migracao_roteador_helium_v1'")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO pessoas (email, nome, modelo, criado_em, visto_em) VALUES \
         ('legado@exemplo.com', 'Legado', 'opus', ?1, ?1), \
         ('jev@exemplo.com', 'Jev', 'jev', ?1, ?1), \
         ('haiku@exemplo.com', 'Haiku', 'haiku', ?1, ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    let migrados = servico::nucleo::estado::garantir_migracao_roteador_helium(pool, agora)
        .await
        .expect("migracao roteador helium ok");
    assert!(migrados >= 1, "esperava migrar ao menos o legado");
    let m_legado: String =
        sqlx::query_scalar("SELECT modelo FROM pessoas WHERE email = 'legado@exemplo.com'")
            .fetch_one(pool)
            .await
            .unwrap();
    let m_jev: String =
        sqlx::query_scalar("SELECT modelo FROM pessoas WHERE email = 'jev@exemplo.com'")
            .fetch_one(pool)
            .await
            .unwrap();
    let m_haiku: String =
        sqlx::query_scalar("SELECT modelo FROM pessoas WHERE email = 'haiku@exemplo.com'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(m_legado, "antigravity/gemini-helium-low");
    assert_eq!(m_jev, "jev");
    assert_eq!(m_haiku, "haiku");

    // Se a pessoa escolher `opus` depois da migração, novo boot não sobrescreve.
    sqlx::query("UPDATE pessoas SET modelo = 'opus' WHERE email = 'legado@exemplo.com'")
        .execute(pool)
        .await
        .unwrap();
    let de_novo = servico::nucleo::estado::garantir_migracao_roteador_helium(pool, agora + 1)
        .await
        .expect("idempotente");
    assert_eq!(de_novo, 0);
    let m_legado_apos: String =
        sqlx::query_scalar("SELECT modelo FROM pessoas WHERE email = 'legado@exemplo.com'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(m_legado_apos, "opus");
}

#[tokio::test]
async fn t19_auto_erro_modulo_lazy_desatualizado_recusado() {
    let pilha = subir_com(None, None, None).await;
    let pool = pilha.nucleo.pool_nucleo();

    // 1) Pedido automático exatamente como no #105077, citando hash de ativos antigo.
    let corpo_antigo = json!({
        "texto": "[Auto-correção CorpPane] Erro detectado automaticamente na interface.\n\
Área: trabalho · Página: /config/agentes · Origem: js\n\
Mensagem: Failed to fetch dynamically imported module: https://corppane.nerdofertas.com/ativos/89017a2e3d8a3a11/js/lazy/conexoes.js\n\
Stack:\n\
TypeError: Failed to fetch dynamically imported module: https://corppane.nerdofertas.com/ativos/89017a2e3d8a3a11/js/lazy/conexoes.js\n\
Investigue a causa raiz, corrija com testes e prepare a entrega para revisão.",
        "area": "trabalho"
    })
    .to_string();
    let r_antigo = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(&corpo_antigo),
    )
    .await;
    assert_eq!(
        r_antigo.status,
        409,
        "esperava 409: {}",
        String::from_utf8_lossy(&r_antigo.corpo)
    );
    assert_eq!(
        r_antigo.json()["erro"]["codigo"].as_str(),
        Some("auto_erro.cliente_desatualizado")
    );

    // 2) Pedido automático de falha de import dinâmico sem URL (Safari) -> 422 auto_erro.nao_acionavel.
    let corpo_safari = json!({
        "texto": "[Auto-correção CorpPane] Erro detectado automaticamente na interface.\n\
    Área: trabalho · Página: /config/agentes · Origem: js\n\
    Mensagem: Importing a module script failed.\n\
    Investigue a causa raiz, corrija com testes e prepare a entrega para revisão.",
        "area": "trabalho"
    })
    .to_string();
    let r_safari = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(&corpo_safari),
    )
    .await;
    assert_eq!(
        r_safari.status,
        422,
        "esperava 422: {}",
        String::from_utf8_lossy(&r_safari.corpo)
    );
    assert_eq!(
        r_safari.json()["erro"]["codigo"].as_str(),
        Some("auto_erro.nao_acionavel")
    );

    let total_itens_antes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM itens")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(
        total_itens_antes, 0,
        "pedidos recusados não devem criar itens"
    );

    // 3) Pedido manual de humano citando o mesmo URL antigo continua passando (201).
    let corpo_humano = json!({
        "texto": "Investigar por que /ativos/89017a2e3d8a3a11/js/lazy/conexoes.js retornou 404",
        "area": "trabalho"
    })
    .to_string();
    let r_humano = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(&corpo_humano),
    )
    .await;
    assert_eq!(
        r_humano.status,
        201,
        "pedido humano deve passar: {}",
        String::from_utf8_lossy(&r_humano.corpo)
    );
}

#[tokio::test]
async fn estado_orq_suporta_etag_304_e_gzip() {
    use std::io::Read as _;
    let pilha = subir_com(None, None, None).await;
    let porta = pilha.porta;
    let req_raw = move |extras: String| async move {
        let s = format!(
            "GET /api/orq/estado?area=trabalho HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\nAuthorization: Bearer {TOK_ANA}\r\nOrigin: {ORIGEM_OK}\r\n{extras}\r\n"
        );
        let mut c = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
        c.write_all(s.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(15), c.read_to_end(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let i = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap_or(buf.len());
        let head = String::from_utf8_lossy(&buf[..i]).into_owned();
        let mut linhas = head.lines();
        let status: u16 = linhas
            .next()
            .and_then(|l| l.split(' ').nth(1))
            .and_then(|x| x.parse().ok())
            .unwrap_or(0);
        let mut hdrs = HashMap::new();
        for l in linhas {
            if let Some((k, v)) = l.split_once(':') {
                hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let body = if hdrs
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            desfazer_chunked(&buf[i + 4..])
        } else {
            buf[i + 4..].to_vec()
        };
        (status, hdrs, body)
    };

    // 1) Sem Accept-Encoding: retorna 200 JSON com ETag e Vary: Accept-Encoding.
    let (st1, h1, b1) = req_raw(String::new()).await;
    assert_eq!(st1, 200);
    let etag = h1.get("etag").cloned().expect("etag presente");
    assert!(etag.starts_with("W/\""), "etag inesperado: {etag}");
    assert_eq!(h1.get("vary").map(String::as_str), Some("Accept-Encoding"));
    assert!(h1.get("content-encoding").is_none());
    let j1: Value = serde_json::from_slice(&b1).unwrap();
    assert_eq!(j1["area"], "trabalho");

    // 2) Com If-None-Match igual: retorna 304 Not Modified sem corpo.
    let (st2, h2, b2) = req_raw(format!("If-None-Match: {etag}\r\n")).await;
    assert_eq!(st2, 304);
    assert!(b2.is_empty(), "304 não deve trazer corpo");
    assert_eq!(h2.get("etag").map(String::as_str), Some(etag.as_str()));

    // 3) Com Accept-Encoding: gzip (quando payload >= 1024 bytes): retorna gzip decodificável
    // com mesmo ETag e conteúdo semanticamente idêntico ao JSON sem compressão, e menor em bytes.
    let (st3, h3, b3) = req_raw("Accept-Encoding: gzip, deflate\r\n".to_owned()).await;
    assert_eq!(st3, 200);
    assert_eq!(h3.get("etag").map(String::as_str), Some(etag.as_str()));
    if b1.len() >= 1024 {
        assert_eq!(h3.get("content-encoding").map(String::as_str), Some("gzip"));
        assert!(b3.len() < b1.len(), "gzip deve ser menor que o JSON cru");
        let mut dec = flate2::read::GzDecoder::new(b3.as_slice());
        let mut raw = Vec::new();
        dec.read_to_end(&mut raw).unwrap();
        let mut j3: Value = serde_json::from_slice(&raw).unwrap();
        let mut j1_sem_agora = j1.clone();
        if let Some(o) = j1_sem_agora.as_object_mut() {
            o.remove("agora");
            if let Some(eu) = o.get_mut("eu").and_then(Value::as_object_mut) {
                eu.remove("criado_em");
                eu.remove("visto_em");
            }
        }
        if let Some(o) = j3.as_object_mut() {
            o.remove("agora");
            if let Some(eu) = o.get_mut("eu").and_then(Value::as_object_mut) {
                eu.remove("criado_em");
                eu.remove("visto_em");
            }
        }
        assert_eq!(j3, j1_sem_agora);
    }
}

#[tokio::test]
async fn t20_sessao_nao_encontrada_no_reabre_conversa_sem_desistir() {
    // Regressão #107042: quando a projeção `SESSOES` ainda tem a sessão no servidor, mas o motor
    // do nó conectado já não a possui e responde `404 sessao.nao_encontrada` a `sessao.enviar`,
    // `mandar_na_sessao_existente` deve devolver `SessaoSumida` (disparando `destino_sumiu` e
    // reabrindo a conversa sucessora) em vez de cair em retry passageiro até desistir.
    let pilha = subir_com(None, None, None).await;
    let pool = pilha.nucleo.pool_nucleo();
    let agora = servico::nucleo::agora_ms();
    let _ = pedir(
        pilha.porta,
        "POST",
        "/api/orq/configurar",
        TOK_ANA,
        Some(r#"{"entrega_servidor":true}"#),
    )
    .await;

    let h_ana = ligar_no_falso(&pilha.srv, NO_ANA, ANA, &[], |nome, _| match nome {
        "sessao.abrir" => json!({
            "v": 1, "tipo": "resposta", "ok": true,
            "resultado": {
                "sessao": "s-ana-antiga-no",
                "agente": "claude",
                "primeiro_pedido": {"situacao": "entregue_agora", "item": "p-antiga"}
            }
        }),
        _ => json!({"v": 1, "tipo": "resposta", "ok": true, "resultado": {}}),
    })
    .await;

    // 1) Abre conversa real e grava a projeção `SESSOES["s-ana-antiga-no"]` no servidor.
    let r_ini = pedir(
        pilha.porta,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"Abrir conversa inicial da Ana"}"#),
    )
    .await;
    assert_eq!(r_ini.status, 201);
    let item_ini = r_ini.json()["id"].as_i64().unwrap();
    let rel_ini = executar_passo_com_entrega(&pilha.nucleo, agora + 1_000, None).await;
    assert_eq!(rel_ini.caixa_entregues, 1, "erros={:?}", rel_ini.erros);
    let conv_antiga: i64 = sqlx::query_scalar("SELECT conversa_id FROM itens WHERE id = ?1")
        .bind(item_ini)
        .fetch_one(pool)
        .await
        .unwrap();
    assert!(
        pilha
            .srv
            .banco
            .ler::<Value>(SESSOES, "s-ana-antiga-no")
            .unwrap()
            .is_some(),
        "SESSOES deve manter a cópia obsoleta da sessão no servidor"
    );

    // 2) Nó conectado passa a responder `sessao.nao_encontrada` (HTTP 404) ao `sessao.enviar`
    //    para a sessão antiga, e aceita abrir a sucessora `s-ana-reaberta-no`.
    h_ana.definir(|nome, v| match nome {
        "sessao.enviar" if v["dados"]["sessao"] == "s-ana-antiga-no" => json!({
            "v": 1, "tipo": "resposta", "ok": false,
            "erro": {
                "codigo": "sessao.nao_encontrada",
                "mensagem": "Sessão não encontrada.",
                "pode_repetir": false
            }
        }),
        "sessao.abrir" => json!({
            "v": 1, "tipo": "resposta", "ok": true,
            "resultado": {
                "sessao": "s-ana-reaberta-no",
                "agente": "claude",
                "primeiro_pedido": {"situacao": "entregue_agora", "item": "p-reab-no"}
            }
        }),
        _ => json!({"v": 1, "tipo": "resposta", "ok": true, "resultado": {}}),
    });

    let item_rotina: i64 = sqlx::query_scalar(
        "INSERT INTO itens (email, area_trabalho, texto, estado, destino, conversa_id, origem, autoridade, criado_em, decidido_em) \
         VALUES (?1, 'trabalho', 'Disparo de rotina na conversa com sessão apagada no nó', 'decidido', 'existente', ?2, 'rotina', 'pessoa', ?3, ?3) RETURNING id",
    )
    .bind(ANA)
    .bind(conv_antiga)
    .bind(agora + 2_000)
    .fetch_one(pool)
    .await
    .unwrap();

    // Passo 1: detecta `SessaoSumida` pelo 404 `sessao.nao_encontrada` do nó, arquiva a conversa
    // antiga e migra o item para `destino = 'nova'` numa conversa sucessora.
    let _ = executar_passo_com_entrega(&pilha.nucleo, agora + 3_000, None).await;
    let (estado_pos, dest_pos, conv_sucessora, erro_pos): (
        String,
        Option<String>,
        Option<i64>,
        String,
    ) = sqlx::query_as(
        "SELECT estado, destino, conversa_id, erro FROM itens WHERE id = ?1",
    )
    .bind(item_rotina)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(estado_pos, "decidido", "item não pode ficar em erro: {erro_pos}");
    assert_eq!(
        dest_pos.as_deref(),
        Some("nova"),
        "404 sessao.nao_encontrada do nó deve disparar destino_sumiu e virar destino='nova'"
    );
    let conv_sucessora = conv_sucessora.expect("deve criar conversa sucessora");
    assert_ne!(conv_sucessora, conv_antiga);

    let (estado_antiga, resumo_sucessora): (String, String) = (
        sqlx::query_scalar("SELECT estado FROM conversas WHERE id = ?1")
            .bind(conv_antiga)
            .fetch_one(pool)
            .await
            .unwrap(),
        sqlx::query_scalar("SELECT resumo FROM conversas WHERE id = ?1")
            .bind(conv_sucessora)
            .fetch_one(pool)
            .await
            .unwrap(),
    );
    assert_eq!(estado_antiga, "arquivada");
    assert!(
        resumo_sucessora.contains("não existe mais no agente"),
        "sucessora deve carregar o contexto da conversa anterior: {resumo_sucessora}"
    );

    // Passo 2: entrega o item abrindo a nova sessão `s-ana-reaberta-no`.
    let rel_reab = executar_passo_com_entrega(&pilha.nucleo, agora + 4_000, None).await;
    assert_eq!(rel_reab.caixa_entregues, 1, "erros={:?}", rel_reab.erros);
    let estado_final: String = sqlx::query_scalar("SELECT estado FROM itens WHERE id = ?1")
        .bind(item_rotina)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(estado_final, "entregue");
    let sessao_sucessora: String = sqlx::query_scalar("SELECT sessao FROM conversas WHERE id = ?1")
        .bind(conv_sucessora)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(sessao_sucessora, "s-ana-reaberta-no");

    // 3) Controle negativo: um 404 que NÃO é de sessão sumida (ex.: `midia.nao_encontrada`)
    //    continua sendo tratado como passageiro sem arquivar nem reabrir a conversa.
    h_ana.definir(|nome, v| match nome {
        "sessao.enviar" if v["dados"]["sessao"] == "s-ana-reaberta-no" => json!({
            "v": 1, "tipo": "resposta", "ok": false,
            "erro": {
                "codigo": "midia.nao_encontrada",
                "mensagem": "Mídia não encontrada.",
                "pode_repetir": false
            }
        }),
        _ => json!({"v": 1, "tipo": "resposta", "ok": true, "resultado": {}}),
    });
    let item_outro_404: i64 = sqlx::query_scalar(
        "INSERT INTO itens (email, area_trabalho, texto, estado, destino, conversa_id, origem, autoridade, criado_em, decidido_em) \
         VALUES (?1, 'trabalho', 'Item com 404 de mídia', 'decidido', 'existente', ?2, 'manual', 'pessoa', ?3, ?3) RETURNING id",
    )
    .bind(ANA)
    .bind(conv_sucessora)
    .bind(agora + 5_000)
    .fetch_one(pool)
    .await
    .unwrap();
    let _ = executar_passo_com_entrega(&pilha.nucleo, agora + 6_000, None).await;
    let (dest_m, conv_m): (Option<String>, Option<i64>) =
        sqlx::query_as("SELECT destino, conversa_id FROM itens WHERE id = ?1")
            .bind(item_outro_404)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        dest_m.as_deref(),
        Some("existente"),
        "404 de outro recurso não pode acionar destino_sumiu"
    );
    assert_eq!(conv_m, Some(conv_sucessora));
    let estado_suc: String = sqlx::query_scalar("SELECT estado FROM conversas WHERE id = ?1")
        .bind(conv_sucessora)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(estado_suc, "ativa");
}
