//! : a situação da conversa do Orquestrador chega à tela da sessão.
//!
//! - `orq_atualizar` com `concluida` → `GET /api/v1/sessoes` e `GET /api/v1/sessoes/{id}` trazem
//!   `orq.situacao = "concluida"` (sessão sem conversa: `orq = null`), e o `/api/v1/fluxo` da
//!   área do dono recebe `sessao.situacao` com a situação final gravada;
//! - outro dono na mesma área e o mesmo dono no fluxo de outra área não recebem;
//! - mudança de `situacao` fora do `atualizar` (aqui um UPDATE direto, como o da retomada) sai
//!   pela varredura do passo, uma vez só.
//!
//! Escrito sem rodar (fatia sem `cargo`): o arranjo copia `a3b_isolamento_areas.rs` (servidor de
//! pé, MCP por token de conversa) e `fatia_r_despachante.rs` (nó e sessão gravados no banco).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use servico::banco::{NOS, SESSOES};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, RegistroTokenMcp, sha256_hex};
use servico::nucleo::passo::executar_passo_unico;
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Srv, montar_app, util};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ORIGEM_OK: &str = "https://tela.exemplo";
const ANA: &str = "ana@exemplo.com";
const BIA: &str = "bia@exemplo.com";
/// `ana`: membro de `trabalho` e `fin`.
const TOK_ANA: &str = "tok-sit-ana-0123456789abcdef";
/// `bia`: membro só de `trabalho` (outro dono, mesma área).
const TOK_BIA: &str = "tok-sit-bia-0123456789abcdef";
/// Administrador (salva a ficha do funcionário), membro de `trabalho`.
const TOK_ADM: &str = "tok-sit-adm-0123456789abcdef";
const ADM: &str = "adm@exemplo.com";
const TOK_MCP: &str = "mcp-sit-ana-0123456789abcdef";
const S_ANA: &str = "s-sit-ana-1";
const S_SEM_CONVERSA: &str = "s-sit-ana-2";

struct Resp {
    status: u16,
    corpo: Vec<u8>,
}
impl Resp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.corpo).unwrap_or(Value::Null)
    }
    fn texto(&self) -> String {
        String::from_utf8_lossy(&self.corpo).into_owned()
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

async fn req(porta: u16, metodo: &str, caminho: &str, tok: &str, corpo: Option<&str>) -> Resp {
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

/// Abre o `/api/v1/fluxo` da área e espera o cabeçalho `200` (a assinatura dos avisos é feita
/// na hora do pedido, antes da resposta).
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

/// Lê o fluxo (acumulando em `ja`) até achar `alvo` ou passar o `prazo`; diz se achou.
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

/// Os `data:` dos eventos `sessao.situacao` lidos (o corpo pode vir em pedaços `chunked`).
fn eventos_situacao(txt: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut no_evento = false;
    for l in txt.lines() {
        let l = l.trim_end_matches('\r');
        if l == "event: sessao.situacao" {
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

fn token(t: &str, pessoa: &str) -> Token {
    token_com(t, pessoa, Papel::Usuario)
}

fn token_com(t: &str, pessoa: &str, papel: Papel) -> Token {
    Token {
        resumo: format!("sha256:{}", sha256_hex(t)),
        pessoa: pessoa.to_owned(),
        nome: pessoa.to_owned(),
        papel,
        tipo_ator: TipoAtor::Pessoa,
        escopos: Vec::new(),
    }
}

fn area(id: &str, caminho: &Path, membros: &[&str]) -> AreaConfig {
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
    conversa: i64,
    _dir: tempfile::TempDir,
}

/// Servidor de pé com `trabalho` (ana, bia) e `fin` (ana); nó de `ana` e duas sessões dela em
/// `trabalho`, uma ligada a uma conversa do Orquestrador (com token MCP) e outra sem conversa.
async fn subir() -> Pilha {
    let dir = tempfile::tempdir().unwrap();
    let pasta_srv = dir.path().join("srv");
    std::fs::create_dir_all(&pasta_srv).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let raiz = dir.path().join("areas");
    for a in ["trabalho", "fin"] {
        std::fs::create_dir_all(raiz.join(a)).unwrap();
    }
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
            token(TOK_ANA, ANA),
            token(TOK_BIA, BIA),
            token_com(TOK_ADM, ADM, Papel::Administrador),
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
        area: vec![
            area("trabalho", &raiz.join("trabalho"), &[ANA, BIA, ADM]),
            area("fin", &raiz.join("fin"), &[ANA]),
        ],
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
    let cfg_n2 = ConfigNucleoDominio::da_config(&srv.cfg);
    let seeds = srv.cfg.area.clone();
    let nucleo = NucleoDominio::abrir_com_bancos(
        cfg_n2,
        srv.banco.conjunto().clone(),
        &seeds,
        &[ANA.to_owned(), BIA.to_owned(), ADM.to_owned()],
    )
    .await
    .unwrap();

    srv.banco
        .gravar(
            NOS,
            "no-sit-ana",
            &json!({
                "no": "no-sit-ana", "chave_publica": "x", "impressao_digital": "x",
                "dono": ANA, "autorizados": [], "estado": "ativo",
                "maquina": "m", "usuario": "u", "criado_em": util::agora()
            }),
        )
        .unwrap();
    for sid in [S_ANA, S_SEM_CONVERSA] {
        srv.banco
            .gravar(
                SESSOES,
                sid,
                &json!({
                    "sessao": sid, "no": "no-sit-ana", "dono_sessao": ANA, "area": "trabalho",
                    "pasta": pasta, "agente": "claude", "perfil": "padrao", "estado": "ativa",
                    "criada_em": util::agora(), "ultima_atividade": util::agora()
                }),
            )
            .unwrap();
    }

    let t = servico::nucleo::agora_ms();
    let conversa: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, situacao_em, situacao_de, ultima_atividade, criado_em, \
         atualizado_em) \
         VALUES (?, 'claude', ?, 'Conversa #3606', 'trabalho', 'trabalho', 'ativa', 1, ?, \
         'trabalhando', ?, 'app', ?, ?, ?) RETURNING id",
    )
    .bind(ANA)
    .bind(S_ANA)
    .bind(&pasta)
    .bind(t)
    .bind(t)
    .bind(t)
    .bind(t)
    .fetch_one(nucleo.pool_nucleo())
    .await
    .unwrap();
    nucleo
        .registrar_token_mcp(
            TOK_MCP,
            RegistroTokenMcp {
                email: ANA.to_owned(),
                nome: ANA.to_owned(),
                usuario: ANA.to_owned(),
                conversa_id: conversa,
                funcionario_id: 1,
                expira_em: None,
            },
        )
        .unwrap();

    let app = montar_app(srv.clone(), Some(nucleo.clone()));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(l).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>()).await;
    });
    Pilha {
        porta,
        srv,
        nucleo,
        conversa,
        _dir: dir,
    }
}

async fn chamar_mcp(p: u16, ferramenta: &str, args: Value) -> Resp {
    let corpo = json!({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": { "name": ferramenta, "arguments": args }
    })
    .to_string();
    req(p, "POST", "/api/orq/mcp", TOK_MCP, Some(&corpo)).await
}

fn item<'a>(lista: &'a Value, sid: &str) -> &'a Value {
    lista["sessoes"]
        .as_array()
        .and_then(|l| l.iter().find(|s| s["sessao"] == sid))
        .unwrap_or_else(|| panic!("sessão {sid} na lista: {lista}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn atualizar_concluida_chega_no_get_e_no_fluxo_so_de_quem_ve_a_sessao() {
    let pilha = subir().await;
    let p = pilha.porta;

    // Antes: `orq` com a situação gravada; sessão sem conversa: `null`.
    let r = req(p, "GET", "/api/v1/sessoes?area=trabalho", TOK_ANA, None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let v = r.json();
    assert_eq!(item(&v, S_ANA)["orq"]["situacao"], "trabalhando", "{v}");
    assert!(item(&v, S_SEM_CONVERSA)["orq"].is_null(), "{v}");

    let (mut f_ana, mut txt_ana) = abrir_fluxo(p, TOK_ANA, "trabalho").await;
    let (mut f_bia, mut txt_bia) = abrir_fluxo(p, TOK_BIA, "trabalho").await;
    let (mut f_fin, mut txt_fin) = abrir_fluxo(p, TOK_ANA, "fin").await;

    let resumo = "Terminei a revisão do contrato e deixei as notas na pasta.";
    let r = chamar_mcp(
        p,
        "orq_atualizar",
        json!({ "resumo": resumo, "situacao": "concluida" }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert!(
        r.json()["result"]["isError"] != json!(true),
        "{}",
        r.texto()
    );

    // A situação final gravada (sem pendência de aprovação aqui: segue `concluida`).
    let gravada: String = sqlx::query_scalar("SELECT situacao FROM conversas WHERE id = ?")
        .bind(pilha.conversa)
        .fetch_one(pilha.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(gravada, "concluida");

    // Fluxo do dono, na área da sessão: recebe, com o payload combinado.
    assert!(
        ler_fluxo(
            &mut f_ana,
            &mut txt_ana,
            "event: sessao.situacao",
            Duration::from_secs(5)
        )
        .await,
        "ana/trabalho não recebeu: {txt_ana}"
    );
    // O `data:` pode vir no pedaço seguinte.
    let _ = ler_fluxo(
        &mut f_ana,
        &mut txt_ana,
        "\"conversa_id\"",
        Duration::from_secs(2),
    )
    .await;
    let evs = eventos_situacao(&txt_ana);
    let d = &evs.first().unwrap_or_else(|| panic!("{txt_ana}"))["dados"];
    assert_eq!(d["sessao"], S_ANA);
    assert_eq!(d["conversa_id"], pilha.conversa);
    assert_eq!(d["situacao"], "concluida");
    assert_eq!(d["resumo"], resumo);
    assert_eq!(d["espera"], "");
    assert!(d["situacao_em"].as_i64().is_some(), "{d}");

    // Outro dono na mesma área e o mesmo dono no fluxo de outra área: nada.
    let _ = ler_fluxo(
        &mut f_bia,
        &mut txt_bia,
        "event: sessao.situacao",
        Duration::from_millis(1500),
    )
    .await;
    let _ = ler_fluxo(
        &mut f_fin,
        &mut txt_fin,
        "event: sessao.situacao",
        Duration::from_millis(500),
    )
    .await;
    assert!(
        !txt_bia.contains("sessao.situacao"),
        "bia recebeu: {txt_bia}"
    );
    assert!(
        !txt_fin.contains("sessao.situacao"),
        "fluxo de fin recebeu: {txt_fin}"
    );

    // GET da lista e do detalhe: `orq` com a situação nova.
    let r = req(p, "GET", "/api/v1/sessoes?area=trabalho", TOK_ANA, None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let v = r.json();
    let orq = &item(&v, S_ANA)["orq"];
    assert_eq!(orq["situacao"], "concluida", "{v}");
    assert_eq!(orq["resumo"], resumo);
    assert_eq!(orq["espera"], "");
    assert_eq!(orq["situacao_de"], "agente");
    assert_eq!(orq["situacao_em"], d["situacao_em"]);
    assert!(item(&v, S_SEM_CONVERSA)["orq"].is_null(), "{v}");

    let r = req(p, "GET", &format!("/api/v1/sessoes/{S_ANA}"), TOK_ANA, None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(
        r.json()["sessao"]["orq"]["situacao"],
        "concluida",
        "{}",
        r.texto()
    );
    let r = req(
        p,
        "GET",
        &format!("/api/v1/sessoes/{S_SEM_CONVERSA}"),
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert!(r.json()["sessao"]["orq"].is_null(), "{}", r.texto());

    // Outro dono não vê a sessão (nem o `orq` dela) na lista.
    let r = req(p, "GET", "/api/v1/sessoes?area=trabalho", TOK_BIA, None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert!(!r.texto().contains(S_ANA), "{}", r.texto());
}

/// Mudança de `situacao` fora do `atualizar` (UPDATE direto, como o da retomada ou do bastão):
/// sai pela varredura do passo, uma vez só; o passo seguinte não repete.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn varredura_do_passo_emite_mudanca_fora_do_atualizar_uma_vez() {
    let pilha = subir().await;
    let p = pilha.porta;
    // A primeira varredura absorve a linha recém-semeada (`trabalhando`).
    let _ = executar_passo_unico(&pilha.nucleo, servico::nucleo::agora_ms()).await;

    let (mut f_ana, mut txt_ana) = abrir_fluxo(p, TOK_ANA, "trabalho").await;
    let (mut f_bia, mut txt_bia) = abrir_fluxo(p, TOK_BIA, "trabalho").await;

    let t = servico::nucleo::agora_ms();
    sqlx::query(
        "UPDATE conversas SET situacao = 'esperando', situacao_em = ?, situacao_de = 'app', \
         espera = 'Aprovar a subida', atualizado_em = ? WHERE id = ?",
    )
    .bind(t)
    .bind(t)
    .bind(pilha.conversa)
    .execute(pilha.nucleo.pool_nucleo())
    .await
    .unwrap();

    let rel = executar_passo_unico(&pilha.nucleo, t + 1).await;
    assert_eq!(rel.situacoes_emitidas, 1, "{:?}", rel.erros);
    assert!(
        ler_fluxo(
            &mut f_ana,
            &mut txt_ana,
            "\"conversa_id\"",
            Duration::from_secs(5)
        )
        .await,
        "ana não recebeu: {txt_ana}"
    );
    let evs = eventos_situacao(&txt_ana);
    assert_eq!(evs.len(), 1, "{txt_ana}");
    let d = &evs[0]["dados"];
    assert_eq!(d["situacao"], "esperando");
    assert_eq!(d["espera"], "Aprovar a subida");
    assert_eq!(d["situacao_em"], t);

    let rel = executar_passo_unico(&pilha.nucleo, t + 2).await;
    assert_eq!(rel.situacoes_emitidas, 0, "o passo seguinte não repete");

    let _ = ler_fluxo(
        &mut f_bia,
        &mut txt_bia,
        "event: sessao.situacao",
        Duration::from_millis(1000),
    )
    .await;
    assert!(
        !txt_bia.contains("sessao.situacao"),
        "bia recebeu: {txt_bia}"
    );
}

/// O objeto com `slug` igual em qualquer ponto do JSON (a forma do estado da Equipe não importa
/// aqui, só o funcionário salvo).
fn achar_por_slug<'a>(v: &'a Value, slug: &str) -> Option<&'a Value> {
    match v {
        Value::Object(o) => {
            if o.get("slug").and_then(Value::as_str) == Some(slug) && o.contains_key("aparencia") {
                return Some(v);
            }
            o.values().find_map(|x| achar_por_slug(x, slug))
        }
        Value::Array(l) => l.iter().find_map(|x| achar_por_slug(x, slug)),
        _ => None,
    }
}

/// : a ficha salva com a aparência nova volta no GET; valor fora da lista ou do formato é
/// `400` e não grava; a sessão do funcionário traz `funcionario` (com `aparencia`) na lista e no
/// detalhe; outro dono não vê; salvar a ficha avisa as telas (`orq.atualizado`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aparencia_do_funcionario_valida_e_chega_na_sessao() {
    let pilha = subir().await;
    let p = pilha.porta;
    let slug = "revisora-3610";
    let (mut f_ana, mut txt_ana) = abrir_fluxo(p, TOK_ANA, "trabalho").await;

    let aparencia = json!({
        "cor": "azul", "funcao": "revisao", "semente": 42, "corpo": "alto",
        "detalhe": "oculos-redondo", "marca": "estrela", "chapeu": "bone"
    });
    let r = req(
        p,
        "POST",
        "/api/orq/equipe/funcionarios",
        TOK_ADM,
        Some(
            &json!({ "slug": slug, "nome": "Revisora", "cargo": "Revisão", "aparencia": aparencia })
                .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.texto());
    let func = r.json();
    let fid = func["id"].as_i64().unwrap_or_else(|| panic!("{func}"));
    assert_eq!(func["aparencia"], aparencia, "{func}");

    // As telas são avisadas.
    assert!(
        ler_fluxo(
            &mut f_ana,
            &mut txt_ana,
            "funcionario.salvo",
            Duration::from_secs(5)
        )
        .await,
        "sem orq.atualizado da ficha: {txt_ana}"
    );

    // GET da Equipe devolve os campos novos.
    let r = req(p, "GET", "/api/orq/equipe?sem_memorias=1", TOK_ADM, None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let v = r.json();
    let achado = achar_por_slug(&v, slug).unwrap_or_else(|| panic!("{v}"));
    assert_eq!(achado["aparencia"], aparencia);

    // Inválidos: 400 e nada gravado.
    for ruim in [
        json!({ "chapeu": "Boné!" }),
        json!({ "funcao": "" }),
        json!({ "marca": "x".repeat(25) }),
        json!({ "semente": -1 }),
        json!({ "semente": "42" }),
    ] {
        let r = req(
            p,
            "POST",
            "/api/orq/equipe/funcionarios",
            TOK_ADM,
            Some(&json!({ "id": fid, "aparencia": ruim }).to_string()),
        )
        .await;
        assert_eq!(r.status, 400, "{ruim}: {}", r.texto());
    }
    let r = req(p, "GET", "/api/orq/equipe?sem_memorias=1", TOK_ADM, None).await;
    let v = r.json();
    assert_eq!(
        achar_por_slug(&v, slug).unwrap_or_else(|| panic!("{v}"))["aparencia"],
        aparencia,
        "a recusa não gravou nada"
    );

    // Dado antigo (só cor/olhos/acessório) segue lendo, com os campos novos ausentes.
    sqlx::query("UPDATE funcionarios SET aparencia = ? WHERE id = ?")
        .bind(r#"{"cor":"verde","olhos":"sono","acessorio":"cachecol"}"#)
        .bind(fid)
        .execute(pilha.nucleo.pool_nucleo())
        .await
        .unwrap();
    let r = req(p, "GET", "/api/orq/equipe?sem_memorias=1", TOK_ADM, None).await;
    let v = r.json();
    assert_eq!(
        achar_por_slug(&v, slug).unwrap_or_else(|| panic!("{v}"))["aparencia"],
        json!({"cor": "verde", "olhos": "sono", "acessorio": "cachecol"})
    );
    // Volta a aparência nova para o resto do teste (: a fusão mantém o que não vem no
    // corpo, então `olhos` e `acessorio` antigos saem com `null` explícito).
    let mut volta = aparencia.clone();
    volta["olhos"] = Value::Null;
    volta["acessorio"] = Value::Null;
    let r = req(
        p,
        "POST",
        "/api/orq/equipe/funcionarios",
        TOK_ADM,
        Some(&json!({ "id": fid, "aparencia": volta }).to_string()),
    )
    .await;
    assert!(r.status == 200 || r.status == 201, "{}", r.texto());

    // A conversa da sessão de `ana` passa a ser desse funcionário.
    sqlx::query("UPDATE conversas SET funcionario_id = ? WHERE id = ?")
        .bind(fid)
        .bind(pilha.conversa)
        .execute(pilha.nucleo.pool_nucleo())
        .await
        .unwrap();

    let r = req(p, "GET", "/api/v1/sessoes?area=trabalho", TOK_ANA, None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let v = r.json();
    let f = &item(&v, S_ANA)["funcionario"];
    assert_eq!(f["slug"], slug, "{v}");
    assert_eq!(f["nome"], "Revisora", "{v}");
    assert_eq!(f["cargo"], "Revisão");
    assert!(
        f["papel"].is_string() && f["especialidade"].is_string(),
        "{f}"
    );
    assert_eq!(f["aparencia"], aparencia);
    assert!(item(&v, S_SEM_CONVERSA)["funcionario"].is_null(), "{v}");
    // O `orq` segue vindo da mesma consulta.
    assert_eq!(item(&v, S_ANA)["orq"]["situacao"], "trabalhando", "{v}");

    let r = req(p, "GET", &format!("/api/v1/sessoes/{S_ANA}"), TOK_ANA, None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(
        r.json()["sessao"]["funcionario"]["nome"],
        "Revisora",
        "{}",
        r.texto()
    );
    assert_eq!(
        r.json()["sessao"]["funcionario"]["aparencia"]["funcao"],
        "revisao",
        "{}",
        r.texto()
    );

    // Outro dono: nem a sessão nem o funcionário dela.
    let r = req(p, "GET", "/api/v1/sessoes?area=trabalho", TOK_BIA, None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert!(
        !r.texto().contains(S_ANA) && !r.texto().contains(slug),
        "{}",
        r.texto()
    );
    let r = req(p, "GET", &format!("/api/v1/sessoes/{S_ANA}"), TOK_BIA, None).await;
    assert!(
        r.status == 403 || r.status == 404,
        "bia leu a sessão de ana: {} {}",
        r.status,
        r.texto()
    );
}

// ------------------------------------------------------------ fim de turno

const TEXTO_FINAL: &str =
    "Pronto: revisei o contrato inteiro e deixei as notas na pasta do cliente.";

/// O pedido veio da pessoa (item manual da Caixa, entregue à conversa) e o agente falou no fim
/// do turno: o portão de conclusão do legado.
async fn pedido_da_pessoa_e_resposta(pilha: &Pilha) {
    let t = servico::nucleo::agora_ms() - 10_000;
    sqlx::query(
        "INSERT INTO itens (email, texto, criado_em, estado, conversa_id, origem, autoridade, \
         entregue_em) VALUES (?, 'Revisar o contrato', ?, 'entregue', ?, 'manual', 'pessoa', ?)",
    )
    .bind(ANA)
    .bind(t)
    .bind(pilha.conversa)
    .bind(t)
    .execute(pilha.nucleo.pool_nucleo())
    .await
    .unwrap();
    resposta_do_agente(pilha, TEXTO_FINAL, 910_001).await;
}

/// A última fala do agente na sessão (o texto final do turno).
async fn resposta_do_agente(pilha: &Pilha, texto: &str, evento_id: i64) {
    let env = json!({"nome": "mensagem.pedaco", "no": "no-sit-ana", "sessao": S_ANA,
        "dados": {"de": "agente", "texto": texto, "mensagem": format!("m-{evento_id}")}});
    sqlx::query(
        "INSERT INTO eventos_consumo (evento_id, sessao_id, no_id, nome, envelope_json, criado_em) \
         VALUES (?, ?, 'no-sit-ana', 'mensagem.pedaco', ?, 0)",
    )
    .bind(evento_id)
    .bind(S_ANA)
    .bind(env.to_string())
    .execute(pilha.srv.banco.pool_eventos())
    .await
    .unwrap();
}

/// O `turno.fim` do nó, pelo mesmo despacho que o canal usa depois de gravar o lote.
async fn turno_fim(pilha: &Pilha, sessao: &str, motivo: &str) {
    let ev = json!({"nome": "turno.fim", "no": "no-sit-ana", "sessao": sessao,
        "dados": {"turno": "t-3606", "motivo": motivo}});
    servico::agentes_contas::processar_eventos_lote_no(&pilha.srv, "no-sit-ana", &[ev]).await;
}

async fn situacao(pilha: &Pilha) -> (String, Option<i64>) {
    sqlx::query_as("SELECT situacao, situacao_em FROM conversas WHERE id = ?")
        .bind(pilha.conversa)
        .fetch_one(pilha.nucleo.pool_nucleo())
        .await
        .unwrap()
}

/// Turno termina bem, sem pendência: `concluida` na conversa e no `orq`, `sessao.situacao` na
/// hora (sem passo); `turno.fim` repetido não muda nada nem emite de novo; sessão sem conversa
/// não faz nada.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fim_de_turno_sem_pendencia_conclui_e_emite_uma_vez() {
    let pilha = subir().await;
    let p = pilha.porta;
    pedido_da_pessoa_e_resposta(&pilha).await;
    let (mut f_ana, mut txt_ana) = abrir_fluxo(p, TOK_ANA, "trabalho").await;

    turno_fim(&pilha, S_ANA, "fim").await;
    let (sit, em) = situacao(&pilha).await;
    assert_eq!(sit, "concluida");
    assert!(
        ler_fluxo(
            &mut f_ana,
            &mut txt_ana,
            "\"concluida\"",
            Duration::from_secs(5)
        )
        .await,
        "sem sessao.situacao: {txt_ana}"
    );

    let r = req(p, "GET", "/api/v1/sessoes?area=trabalho", TOK_ANA, None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let v = r.json();
    assert_eq!(item(&v, S_ANA)["orq"]["situacao"], "concluida", "{v}");
    assert_eq!(item(&v, S_ANA)["orq"]["situacao_de"], "app", "{v}");

    // Repetido: nada muda, nenhum evento a mais.
    turno_fim(&pilha, S_ANA, "fim").await;
    assert_eq!(situacao(&pilha).await, ("concluida".to_owned(), em));
    let _ = ler_fluxo(
        &mut f_ana,
        &mut txt_ana,
        "nunca-aparece",
        Duration::from_millis(1500),
    )
    .await;
    let evs = eventos_situacao(&txt_ana);
    assert_eq!(evs.len(), 1, "{txt_ana}");
    assert_eq!(evs[0]["dados"]["situacao"], "concluida");
    assert_eq!(evs[0]["dados"]["conversa_id"], pilha.conversa);

    // Sessão sem conversa: nada (e não derruba nada).
    turno_fim(&pilha, S_SEM_CONVERSA, "fim").await;
    assert_eq!(situacao(&pilha).await, ("concluida".to_owned(), em));
}

/// Dúvida aberta (como o `orq_perguntar` deixa: dúvida `aberta` e conversa `esperando` pelo
/// agente): o fim do turno não conclui, segue `esperando`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fim_de_turno_com_duvida_aberta_segue_esperando() {
    let pilha = subir().await;
    pedido_da_pessoa_e_resposta(&pilha).await;
    let t = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO duvidas (email, conversa_id, pergunta, estado, criado_em) \
         VALUES (?, ?, 'Subo a versão A ou a B?', 'aberta', ?)",
    )
    .bind(ANA)
    .bind(pilha.conversa)
    .bind(t)
    .execute(pilha.nucleo.pool_nucleo())
    .await
    .unwrap();
    sqlx::query(
        "UPDATE conversas SET situacao = 'esperando', situacao_em = ?, situacao_de = 'agente' \
         WHERE id = ?",
    )
    .bind(t)
    .bind(pilha.conversa)
    .execute(pilha.nucleo.pool_nucleo())
    .await
    .unwrap();

    turno_fim(&pilha, S_ANA, "fim").await;
    assert_eq!(situacao(&pilha).await, ("esperando".to_owned(), Some(t)));
}

/// Delegado ainda ativo (sub chat que esta conversa abriu, entregue e sem volta): não conclui.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fim_de_turno_com_delegado_ativo_nao_conclui() {
    let pilha = subir().await;
    pedido_da_pessoa_e_resposta(&pilha).await;
    let t = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO trocas (email, tipo, origem_conversa_id, destino_funcionario_id, assunto, \
         mensagem, estado, criado_em, atualizado_em) \
         VALUES (?, 'subchat', ?, 0, 'Parte', 'Fazer a parte', 'entregue', ?, ?)",
    )
    .bind(ANA)
    .bind(pilha.conversa)
    .bind(t)
    .bind(t)
    .execute(pilha.nucleo.pool_nucleo())
    .await
    .unwrap();
    let antes = situacao(&pilha).await;

    turno_fim(&pilha, S_ANA, "fim").await;
    assert_eq!(situacao(&pilha).await, antes);
    assert_eq!(antes.0, "trabalhando");
}

/// O `turno.inicio` do nó, pelo mesmo despacho.
async fn turno_inicio(pilha: &Pilha, sessao: &str, origem: &str) {
    let ev = json!({"nome": "turno.inicio", "no": "no-sit-ana", "sessao": sessao,
        "dados": {"turno": "t-4299", "origem": origem, "pedido": "texto"}});
    servico::agentes_contas::processar_eventos_lote_no(&pilha.srv, "no-sit-ana", &[ev]).await;
}

async fn coluna_i64(pilha: &Pilha, coluna: &str) -> Option<i64> {
    sqlx::query_scalar(&format!("SELECT {coluna} FROM conversas WHERE id = ?"))
        .bind(pilha.conversa)
        .fetch_one(pilha.nucleo.pool_nucleo())
        .await
        .unwrap()
}

async fn coluna_txt(pilha: &Pilha, coluna: &str) -> String {
    sqlx::query_scalar(&format!("SELECT {coluna} FROM conversas WHERE id = ?"))
        .bind(pilha.conversa)
        .fetch_one(pilha.nucleo.pool_nucleo())
        .await
        .unwrap()
}

async fn avisos_de_conclusao(pilha: &Pilha) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM registro WHERE acao = 'aviso-concluida' AND alvo = ?")
        .bind(pilha.conversa.to_string())
        .fetch_one(pilha.srv.banco.pool_eventos())
        .await
        .unwrap()
}

///  (a): a pessoa digita direto na sessão (sem item da Caixa). O fim do turno marca
/// `concluida` pelo mesmo portão, sem sino; mensagem nova numa conversa `concluida` volta a
/// `trabalhando` no `turno.inicio`, com evento; `turno.inicio` repetido não emite de novo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pedido_digitado_na_sessao_conclui_sem_sino_e_reabre_no_inicio() {
    let pilha = subir().await;
    let p = pilha.porta;
    let (mut f_ana, mut txt_ana) = abrir_fluxo(p, TOK_ANA, "trabalho").await;

    turno_inicio(&pilha, S_ANA, "pessoa").await;
    assert_eq!(coluna_i64(&pilha, "rodando").await, Some(1));
    assert!(coluna_i64(&pilha, "pessoa_em").await.is_some());
    resposta_do_agente(&pilha, TEXTO_FINAL, 920_001).await;
    turno_fim(&pilha, S_ANA, "fim").await;

    assert_eq!(situacao(&pilha).await.0, "concluida");
    assert_eq!(coluna_txt(&pilha, "situacao_de").await, "app");
    assert_eq!(coluna_i64(&pilha, "rodando").await, Some(0));
    assert_eq!(
        avisos_de_conclusao(&pilha).await,
        0,
        "digitar direto não toca sino"
    );
    assert!(
        ler_fluxo(
            &mut f_ana,
            &mut txt_ana,
            "\"concluida\"",
            Duration::from_secs(5)
        )
        .await,
        "{txt_ana}"
    );

    // Mensagem nova da pessoa: volta a `trabalhando` na hora.
    tokio::time::sleep(Duration::from_millis(5)).await;
    turno_inicio(&pilha, S_ANA, "pessoa").await;
    assert_eq!(situacao(&pilha).await.0, "trabalhando");
    assert!(
        ler_fluxo(
            &mut f_ana,
            &mut txt_ana,
            "\"trabalhando\"",
            Duration::from_secs(5)
        )
        .await,
        "{txt_ana}"
    );
    turno_inicio(&pilha, S_ANA, "pessoa").await;
    let _ = ler_fluxo(
        &mut f_ana,
        &mut txt_ana,
        "nunca",
        Duration::from_millis(1000),
    )
    .await;
    let sits: Vec<String> = eventos_situacao(&txt_ana)
        .iter()
        .map(|e| e["dados"]["situacao"].as_str().unwrap_or("").to_owned())
        .collect();
    assert_eq!(sits, ["concluida", "trabalhando"], "{txt_ana}");
}

/// Turno de colega (não da pessoa) numa conversa sem item da Caixa: o fim não conclui.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turno_de_colega_sem_pedido_da_pessoa_nao_conclui() {
    let pilha = subir().await;
    turno_inicio(&pilha, S_ANA, "colega").await;
    resposta_do_agente(&pilha, TEXTO_FINAL, 920_101).await;
    turno_fim(&pilha, S_ANA, "fim").await;
    assert_eq!(situacao(&pilha).await.0, "trabalhando");
    assert_eq!(coluna_i64(&pilha, "rodando").await, Some(0));
}

/// `esperando` com dúvida aberta: o `turno.inicio` não tira de `esperando`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inicio_de_turno_nao_tira_esperando_com_duvida_aberta() {
    let pilha = subir().await;
    let t = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO duvidas (email, conversa_id, pergunta, estado, criado_em) \
         VALUES (?, ?, 'Subo a versão A ou a B?', 'aberta', ?)",
    )
    .bind(ANA)
    .bind(pilha.conversa)
    .bind(t)
    .execute(pilha.nucleo.pool_nucleo())
    .await
    .unwrap();
    sqlx::query("UPDATE conversas SET situacao = 'esperando', situacao_de = 'agente' WHERE id = ?")
        .bind(pilha.conversa)
        .execute(pilha.nucleo.pool_nucleo())
        .await
        .unwrap();
    turno_inicio(&pilha, S_ANA, "pessoa").await;
    assert_eq!(situacao(&pilha).await.0, "esperando");
    assert_eq!(coluna_i64(&pilha, "rodando").await, Some(1));
}

/// Fim de turno cujo texto pede aprovação (texto que o domínio reconhece): `esperando`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fim_de_turno_que_pede_aprovacao_fica_esperando() {
    let pilha = subir().await;
    pedido_da_pessoa_e_resposta(&pilha).await;
    resposta_do_agente(
        &pilha,
        "Nada foi agendado nem publicado ainda. Aguardo seu ok.",
        910_002,
    )
    .await;
    turno_fim(&pilha, S_ANA, "fim").await;
    assert_eq!(situacao(&pilha).await.0, "esperando");
    assert_eq!(coluna_txt(&pilha, "situacao_de").await, "app");
    assert!(!coluna_txt(&pilha, "espera").await.is_empty());
}

/// Cancelamento: `rodando` zera, `parou` sem `limite` de erro, evento sai, e a Fatia R não
/// trata a conversa como mãe caída (sem bastão). Repetido: nada a mais.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelamento_para_sem_erro_e_sem_bastao() {
    use nucleo_equipe::bastao::{ler_vida, motivo_inviavel};
    let pilha = subir().await;
    let p = pilha.porta;
    pedido_da_pessoa_e_resposta(&pilha).await;
    let (mut f_ana, mut txt_ana) = abrir_fluxo(p, TOK_ANA, "trabalho").await;
    turno_inicio(&pilha, S_ANA, "pessoa").await;
    assert_eq!(coluna_i64(&pilha, "rodando").await, Some(1));

    turno_fim(&pilha, S_ANA, "cancelado").await;
    assert_eq!(situacao(&pilha).await.0, "parou");
    assert_eq!(coluna_i64(&pilha, "rodando").await, Some(0));
    assert_eq!(coluna_txt(&pilha, "limite").await, "");
    let vida = ler_vida(pilha.nucleo.pool_nucleo(), ANA, pilha.conversa)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(motivo_inviavel(&vida), None, "cancelamento não é mãe caída");
    assert!(
        ler_fluxo(
            &mut f_ana,
            &mut txt_ana,
            "\"parou\"",
            Duration::from_secs(5)
        )
        .await,
        "{txt_ana}"
    );
    let em = situacao(&pilha).await.1;
    turno_fim(&pilha, S_ANA, "cancelado").await;
    assert_eq!(situacao(&pilha).await, ("parou".to_owned(), em));

    // A retomada não acorda sozinha a conversa que a pessoa parou.
    let rel = executar_passo_unico(&pilha.nucleo, servico::nucleo::agora_ms() + 3_600_000).await;
    assert_eq!(rel.retomada_disparadas, 0, "{:?}", rel.erros);
    let retomadas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM retomadas WHERE conversa_id = ? AND estado <> 'resolvida'",
    )
    .bind(pilha.conversa)
    .fetch_one(pilha.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(
        retomadas, 0,
        "nenhuma retomada aberta para a conversa parada"
    );
}

/// Recusa: `parou` com motivo legível, sem erro nem bastão.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recusa_para_com_motivo_legivel() {
    use nucleo_equipe::bastao::{ler_vida, motivo_inviavel};
    let pilha = subir().await;
    pedido_da_pessoa_e_resposta(&pilha).await;
    turno_inicio(&pilha, S_ANA, "pessoa").await;
    turno_fim(&pilha, S_ANA, "recusa").await;
    assert_eq!(situacao(&pilha).await.0, "parou");
    assert!(coluna_txt(&pilha, "espera").await.contains("recusou"));
    assert_eq!(coluna_txt(&pilha, "limite").await, "");
    assert_eq!(coluna_i64(&pilha, "rodando").await, Some(0));
    let vida = ler_vida(pilha.nucleo.pool_nucleo(), ANA, pilha.conversa)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(motivo_inviavel(&vida), None);
}

/// Limite de tokens/passos: `rodando` zera, `limite` (erro passageiro, não definitivo: a
/// retomada pode retomar, sem bastão) e situação `limite` com evento.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limite_de_tokens_ou_passos_vai_pelo_caminho_de_limite() {
    use nucleo_equipe::bastao::{ler_vida, limite_eh_definitivo, motivo_inviavel};
    for motivo in ["limite_de_tokens", "limite_de_passos"] {
        let pilha = subir().await;
        let p = pilha.porta;
        pedido_da_pessoa_e_resposta(&pilha).await;
        let (mut f_ana, mut txt_ana) = abrir_fluxo(p, TOK_ANA, "trabalho").await;
        turno_inicio(&pilha, S_ANA, "pessoa").await;
        turno_fim(&pilha, S_ANA, motivo).await;
        assert_eq!(situacao(&pilha).await.0, "limite", "{motivo}");
        assert_eq!(coluna_i64(&pilha, "rodando").await, Some(0));
        let lim = coluna_txt(&pilha, "limite").await;
        assert!(!lim.is_empty(), "{motivo}");
        let vida = ler_vida(pilha.nucleo.pool_nucleo(), ANA, pilha.conversa)
            .await
            .unwrap()
            .unwrap();
        assert!(
            !limite_eh_definitivo(&lim, vida.parou_em, vida.pessoa_em),
            "{lim}"
        );
        assert_eq!(motivo_inviavel(&vida), None, "{lim}");
        assert!(
            ler_fluxo(
                &mut f_ana,
                &mut txt_ana,
                "\"limite\"",
                Duration::from_secs(5)
            )
            .await,
            "{motivo}: {txt_ana}"
        );
    }
}

/// `rodando` preso (turno sem `turno.fim`, de antes deste processo): o primeiro passo solta,
/// pelo estado da sessão (sem turno aberto); com turno aberto na sessão, fica.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passo_solta_rodando_preso_pelo_estado_da_sessao() {
    let pilha = subir().await;
    let antigo = servico::nucleo::agora_ms() - 60_000;
    let preso = |desde: i64| {
        sqlx::query(
            "UPDATE conversas SET rodando = 1, rodando_desde = ?, situacao = 'trabalhando' \
             WHERE id = ?",
        )
        .bind(desde)
        .bind(pilha.conversa)
        .execute(pilha.nucleo.pool_nucleo())
    };

    // Sessão com turno aberto: não solta.
    let mut sess: Value = pilha.srv.banco.ler(SESSOES, S_ANA).unwrap().unwrap();
    sess["turno"] = json!("t-vivo");
    pilha.srv.banco.gravar(SESSOES, S_ANA, &sess).unwrap();
    preso(antigo).await.unwrap();
    let rel = executar_passo_unico(&pilha.nucleo, servico::nucleo::agora_ms()).await;
    assert_eq!(rel.rodando_soltos, 0);
    assert_eq!(coluna_i64(&pilha, "rodando").await, Some(1));

    // Sem turno aberto na sessão: solta e a conversa fica `parou`.
    sess["turno"] = Value::Null;
    pilha.srv.banco.gravar(SESSOES, S_ANA, &sess).unwrap();
    let rel = executar_passo_unico(&pilha.nucleo, servico::nucleo::agora_ms()).await;
    assert_eq!(rel.rodando_soltos, 1, "{:?}", rel.erros);
    assert_eq!(coluna_i64(&pilha, "rodando").await, Some(0));
    assert_eq!(situacao(&pilha).await.0, "parou");

    // Marca deste processo, recente: fica (pode ser o CAS da retomada antes do envio).
    preso(servico::nucleo::agora_ms() + 1_000).await.unwrap();
    let rel = executar_passo_unico(&pilha.nucleo, servico::nucleo::agora_ms()).await;
    assert_eq!(rel.rodando_soltos, 0);
    assert_eq!(coluna_i64(&pilha, "rodando").await, Some(1));
}

// ------------------------------------------------------------ revisão cross-model

///  (1): o nó A manda `turno.fim`/`turno.inicio` de uma sessão do nó B: nada muda
/// (situação, `rodando`, `pessoa_em`, sino), nenhum `sessao.situacao` sai, e o lote audita.
/// O mesmo `turno.fim` pelo nó dono segue concluindo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turno_de_sessao_de_outro_no_e_ignorado_e_auditado() {
    let pilha = subir().await;
    let p = pilha.porta;
    const OUTRO: &str = "no-sit-outro";
    pilha
        .srv
        .banco
        .gravar(
            NOS,
            OUTRO,
            &json!({
                "no": OUTRO, "chave_publica": "y", "impressao_digital": "y",
                "dono": ANA, "autorizados": [], "estado": "ativo",
                "maquina": "m2", "usuario": "u", "criado_em": util::agora()
            }),
        )
        .unwrap();
    pedido_da_pessoa_e_resposta(&pilha).await;
    turno_inicio(&pilha, S_ANA, "pessoa").await;
    let antes = (
        situacao(&pilha).await,
        coluna_i64(&pilha, "rodando").await,
        coluna_i64(&pilha, "pessoa_em").await,
    );
    assert_eq!(antes.1, Some(1));
    let (mut f_ana, mut txt_ana) = abrir_fluxo(p, TOK_ANA, "trabalho").await;

    let alheios = [
        json!({"nome": "turno.fim", "no": OUTRO, "sessao": S_ANA,
            "dados": {"turno": "t-4312", "motivo": "fim"}}),
        json!({"nome": "turno.fim", "no": OUTRO, "sessao": S_ANA,
            "dados": {"turno": "t-4312", "motivo": "cancelado"}}),
        json!({"nome": "turno.inicio", "no": OUTRO, "sessao": S_ANA,
            "dados": {"turno": "t-4312", "origem": "pessoa", "pedido": "texto"}}),
    ];
    for ev in &alheios {
        servico::agentes_contas::processar_eventos_lote_no(
            &pilha.srv,
            OUTRO,
            std::slice::from_ref(ev),
        )
        .await;
    }
    let depois = (
        situacao(&pilha).await,
        coluna_i64(&pilha, "rodando").await,
        coluna_i64(&pilha, "pessoa_em").await,
    );
    assert_eq!(depois, antes, "evento de outro nó não pode ter efeito");
    assert_eq!(avisos_de_conclusao(&pilha).await, 0);
    let _ = ler_fluxo(
        &mut f_ana,
        &mut txt_ana,
        "nunca-aparece",
        Duration::from_millis(1500),
    )
    .await;
    assert!(eventos_situacao(&txt_ana).is_empty(), "{txt_ana}");
    let auditados = pilha
        .srv
        .banco
        .auditoria()
        .unwrap()
        .into_iter()
        .filter(|r| {
            r["tipo"] == "no.turno_de_sessao_alheia"
                && r["no"] == OUTRO
                && r["sessao"] == S_ANA
                && r["dono_no"] == "no-sit-ana"
        })
        .count();
    assert_eq!(auditados, alheios.len());

    // Controle: pelo nó dono, o mesmo fim conclui.
    turno_fim(&pilha, S_ANA, "fim").await;
    assert_eq!(situacao(&pilha).await.0, "concluida");
}

///  (2): `turno.fim` (`fim`) chegando com a conversa ainda em `parou` é atrasado ou fora
/// de ordem: não conclui, não toca o sino e não emite, nem com pedido da Caixa (portão do
/// sino) nem digitado na sessão (portão do estado). Turno novo (`turno.inicio`) volta a
/// `trabalhando` e aí o fim conclui.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fim_de_turno_atrasado_com_conversa_parou_nao_conclui() {
    let pilha = subir().await;
    let p = pilha.porta;
    pedido_da_pessoa_e_resposta(&pilha).await;
    turno_inicio(&pilha, S_ANA, "pessoa").await;
    turno_fim(&pilha, S_ANA, "cancelado").await;
    let parou = situacao(&pilha).await;
    assert_eq!(parou.0, "parou");
    let (mut f_ana, mut txt_ana) = abrir_fluxo(p, TOK_ANA, "trabalho").await;

    turno_fim(&pilha, S_ANA, "fim").await;
    assert_eq!(situacao(&pilha).await, parou);
    assert_eq!(coluna_txt(&pilha, "situacao_de").await, "app");
    assert_eq!(avisos_de_conclusao(&pilha).await, 0, "sem sino");
    let _ = ler_fluxo(
        &mut f_ana,
        &mut txt_ana,
        "nunca-aparece",
        Duration::from_millis(1500),
    )
    .await;
    assert!(eventos_situacao(&txt_ana).is_empty(), "{txt_ana}");

    turno_inicio(&pilha, S_ANA, "pessoa").await;
    assert_eq!(situacao(&pilha).await.0, "trabalhando");
    turno_fim(&pilha, S_ANA, "fim").await;
    assert_eq!(situacao(&pilha).await.0, "concluida");
}

///  (3): salvar a ficha funde a aparência campo a campo. Cliente que não conhece os
/// campos novos (manda só `cor`/`olhos`/`acessorio`) não os apaga; ficha sem `aparencia`
/// mantém tudo; `null` explícito limpa só aquele campo; inválido segue `400` sem gravar.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aparencia_funde_campo_a_campo_e_null_limpa() {
    let pilha = subir().await;
    let p = pilha.porta;
    let salvar = |corpo: Value| async move {
        let r = req(
            p,
            "POST",
            "/api/orq/equipe/funcionarios",
            TOK_ADM,
            Some(&corpo.to_string()),
        )
        .await;
        assert!(r.status == 200 || r.status == 201, "{corpo}: {}", r.texto());
        r.json()
    };
    let completa = json!({
        "cor": "azul", "olhos": "redondo", "acessorio": "oculos", "funcao": "revisao",
        "semente": 7, "corpo": "alto", "detalhe": "oculos-redondo", "marca": "estrela",
        "chapeu": "bone"
    });
    let f = salvar(
        json!({ "slug": "fusao-4312", "nome": "Fusão", "cargo": "Revisão",
        "aparencia": completa }),
    )
    .await;
    let fid = f["id"].as_i64().unwrap_or_else(|| panic!("{f}"));
    assert_eq!(f["aparencia"], completa);

    // Cliente antigo: só os três campos de antes.
    let f = salvar(json!({ "id": fid,
        "aparencia": {"cor": "verde", "olhos": "sono", "acessorio": "cachecol"} }))
    .await;
    let mut esperada = completa.clone();
    esperada["cor"] = json!("verde");
    esperada["olhos"] = json!("sono");
    esperada["acessorio"] = json!("cachecol");
    assert_eq!(f["aparencia"], esperada, "os campos novos ficam");

    // Sem `aparencia` no corpo: nada muda nela.
    let f = salvar(json!({ "id": fid, "nome": "Fusão 2" })).await;
    assert_eq!(f["aparencia"], esperada);

    // `null` explícito limpa só o campo.
    let f = salvar(json!({ "id": fid, "aparencia": {"chapeu": null, "semente": null} })).await;
    let ob = esperada.as_object_mut().unwrap();
    ob.remove("chapeu");
    ob.remove("semente");
    assert_eq!(f["aparencia"], esperada);

    // Inválido: 400 e a gravada fica.
    let r = req(
        p,
        "POST",
        "/api/orq/equipe/funcionarios",
        TOK_ADM,
        Some(&json!({ "id": fid, "aparencia": {"marca": "Estrela!"} }).to_string()),
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.texto());
    let r = req(p, "GET", "/api/orq/equipe?sem_memorias=1", TOK_ADM, None).await;
    let v = r.json();
    assert_eq!(
        achar_por_slug(&v, "fusao-4312").unwrap_or_else(|| panic!("{v}"))["aparencia"],
        esperada
    );
}

/// Regressão:
/// 1) Conversa legada em `situacao='esperando'` citando subida cuja entrega já está `no_ar`
///    após `situacao_em` retorna `orq.esperando_ok = false` e `orq.situacao = "concluida"`.
/// 2) `turno.inicio` com dúvida já `respondida` ou entrega já `subindo` NÃO trava a conversa em
///    `esperando` — atualiza para `trabalhando` e limpa `espera`.
/// 3) `ao_pessoa_enviar_na_sessao` atualiza `esperando -> trabalhando` na hora e emite
///    `sessao.situacao` (`esperando_ok: false`), preservando `esperando` se houver dúvida `aberta`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn entrega_no_ar_e_envio_humano_atualizam_esperando_ok_na_hora() {
    let pilha = subir().await;
    let p = pilha.porta;
    let pool = pilha.nucleo.pool_nucleo();
    let t0 = servico::nucleo::agora_ms();

    // 1) Entrega já `no_ar` depois de `situacao_em`: projeção no GET /api/v1/sessoes limpa esperando_ok.
    sqlx::query(
        "UPDATE conversas SET situacao = 'esperando', situacao_em = ?1, situacao_de = 'agente', \
         espera = 'Aprovação/subida da entrega #991 na aba Subir', atualizado_em = ?1 WHERE id = ?2",
    )
    .bind(t0 - 60_000)
    .bind(pilha.conversa)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, muda, estado, \
         criado_em, atualizado_em, fim_em) \
         VALUES (?1, ?2, 'nota-do-afiliado', 'CssEoCAO/nota-do-afiliado', 'fix/seo', \
         'abcdef1234567890abcdef1234567890abcdef12', 'SEO', 'no_ar', ?3, ?4, ?4)",
    )
    .bind(ANA)
    .bind(pilha.conversa)
    .bind(t0 - 70_000)
    .bind(t0 - 10_000)
    .execute(pool)
    .await
    .unwrap();

    let r = req(p, "GET", "/api/v1/sessoes?area=trabalho", TOK_ANA, None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let v = r.json();
    let orq = &item(&v, S_ANA)["orq"];
    assert_eq!(orq["esperando_ok"], false, "{orq}");
    assert_eq!(orq["situacao"], "concluida", "{orq}");
    assert_eq!(orq["espera"], "", "{orq}");

    // 2) Dúvida já `respondida` + entrega já `subindo`: `turno.inicio` da pessoa tira de `esperando`.
    sqlx::query(
        "INSERT INTO duvidas (email, conversa_id, pergunta, estado, criado_em) \
         VALUES (?1, ?2, 'Pode seguir?', 'respondida', ?3)",
    )
    .bind(ANA)
    .bind(pilha.conversa)
    .bind(t0 - 5_000)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, muda, estado, \
         criado_em, atualizado_em) \
         VALUES (?1, ?2, 'nota-do-afiliado', 'CssEoCAO/nota-do-afiliado', 'fix/seo-2', \
         '1234567890abcdef1234567890abcdef12345678', 'SEO 2', 'subindo', ?3, ?3)",
    )
    .bind(ANA)
    .bind(pilha.conversa)
    .bind(t0 - 4_000)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE conversas SET situacao = 'esperando', situacao_em = ?1, situacao_de = 'agente', \
         espera = 'Subida via @release', pede_subir = '{\"texto\":\"subir\"}', atualizado_em = ?1 \
         WHERE id = ?2",
    )
    .bind(t0 - 3_000)
    .bind(pilha.conversa)
    .execute(pool)
    .await
    .unwrap();

    turno_inicio(&pilha, S_ANA, "pessoa").await;
    assert_eq!(situacao(&pilha).await.0, "trabalhando");
    assert_eq!(coluna_txt(&pilha, "espera").await, "");
    assert_eq!(coluna_txt(&pilha, "pede_subir").await, "");

    // 3) Envio humano direto (`ao_pessoa_enviar_na_sessao`) atualiza na hora e emite `sessao.situacao`.
    let (mut f_ana, mut txt_ana) = abrir_fluxo(p, TOK_ANA, "trabalho").await;
    sqlx::query("DELETE FROM entregas WHERE conversa_id = ?1")
        .bind(pilha.conversa)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE conversas SET situacao = 'esperando', situacao_em = ?1, situacao_de = 'agente', \
         espera = 'Aguardando teu ok para subir', pede_subir = '{\"texto\":\"subir\"}', \
         atualizado_em = ?1 WHERE id = ?2",
    )
    .bind(t0)
    .bind(pilha.conversa)
    .execute(pool)
    .await
    .unwrap();

    servico::nucleo::situacao::ao_pessoa_enviar_na_sessao(&pilha.srv, ANA, S_ANA).await;
    assert_eq!(situacao(&pilha).await.0, "trabalhando");
    assert_eq!(coluna_txt(&pilha, "espera").await, "");
    assert_eq!(coluna_txt(&pilha, "pede_subir").await, "");
    assert!(
        ler_fluxo(
            &mut f_ana,
            &mut txt_ana,
            "\"esperando_ok\":false",
            Duration::from_secs(5),
        )
        .await,
        "ana não recebeu sessao.situacao com esperando_ok=false: {txt_ana}"
    );
}
