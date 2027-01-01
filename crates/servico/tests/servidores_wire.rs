//! CADERNO-13 · S2-WIRE: fiação dos Servidores SSH no serviço (`C13-16`, `C13-18`, `C13-19`,
//! `C13-32`), sem servidor SSH de verdade.
//!
//! - migrações `055`/`008` idênticas às constantes do domínio (`nucleo-servidores`);
//! - as 27 rotas no contrato (`api_v1::ROTAS`) e no esquema (`docs/api-v1.schema.json`);
//! - catálogo MCP das 6 ferramentas igual ao da fachada de agentes;
//! - TC13-09 (parte HTTP sem SSH): `servico` → `403`, `usuario` em rota admin → `403`, id
//!   alheio/inexistente → `404`, cadastro sem Nível 3 → `403`, sem `X-Nucleo-Acao` → `403`;
//! - S-24: pedido `sp24_*` desconhecido → `404`, credencial de serviço → `403`, opção inválida
//!   → `400`; pedido que não é `sp24_*` segue para o fluxo de permissões de antes;
//! - TC13-22 (forma): `GET /servidores/painel` devolve `{ capacidades, nos, servidores_ssh, totais }`.
//!
//! Os TC13 que dependem de SSH real (12, 17, 21, 23, 24 com sessão aberta) ficam na bateria de
//! integração do fim do núcleo; o N1 (root + 2º UID) está marcado `#[ignore]`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use nucleo_regras::regras::AreaDefinicao;
use serde_json::{Value, json};
use servico::config::{Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, sha256_hex};
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Srv, montar_app};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const ORIGEM_OK: &str = "https://tela.exemplo";
const TOKEN_ANA: &str = "tok-humano-ana-servidores-0123456789";
const TOKEN_BOB: &str = "tok-humano-bob-servidores-0123456789";
const TOKEN_SVC: &str = "tok-servico-bot-servidores-012345678";

// ------------------------------------------------------------ puros

fn sem_comentarios(sql: &str) -> Vec<&str> {
    sql.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("--"))
        .collect()
}

#[test]
fn migracoes_055_e_008_iguais_as_constantes_do_dominio() {
    use nucleo_servidores::dominio::migracoes_sql::{
        SQL_MIGRACAO_008, SQL_MIGRACAO_055, SQL_MIGRACAO_120,
    };
    let oficial_055 =
        include_str!("../../fundacao/migracoes/nucleo/055-servidores-remotos-ssh.sql");
    let oficial_008 =
        include_str!("../../fundacao/migracoes/eventos/008-servidores-remotos-telemetria.sql");
    let oficial_120 =
        include_str!("../../fundacao/migracoes/nucleo/120-servidores-cf-access-token.sql");
    assert_eq!(
        sem_comentarios(oficial_055),
        sem_comentarios(SQL_MIGRACAO_055),
        "055 diverge da constante do domínio"
    );
    assert_eq!(
        sem_comentarios(oficial_008),
        sem_comentarios(SQL_MIGRACAO_008),
        "008 diverge da constante do domínio"
    );
    assert_eq!(
        sem_comentarios(oficial_120),
        sem_comentarios(SQL_MIGRACAO_120),
        "120 diverge da constante do domínio"
    );
}

#[test]
fn rotas_de_servidores_no_contrato_e_no_esquema() {
    use servico::servidores_rotas::ROTAS_SERVIDORES;
    assert_eq!(ROTAS_SERVIDORES.len(), 28, "C13-32 lista 28 rotas");
    for r in ROTAS_SERVIDORES {
        assert!(
            servico::api_v1::ROTAS.contains(r),
            "{r:?} fora de api_v1::ROTAS"
        );
    }
    let t = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/api-v1.schema.json"),
    )
    .unwrap();
    let esquema: Value = serde_json::from_str(&t).unwrap();
    for (metodo, caminho) in ROTAS_SERVIDORES {
        let op = &esquema["paths"][*caminho][metodo.to_ascii_lowercase()];
        assert!(op.is_object(), "{metodo} {caminho} fora do esquema");
        assert!(
            op["responses"].is_object(),
            "{metodo} {caminho} sem responses"
        );
    }
    // Sem duplicata entre as rotas novas e as de antes.
    let mut vistos = std::collections::HashSet::new();
    for r in servico::api_v1::ROTAS {
        assert!(vistos.insert(*r), "rota duplicada {r:?}");
    }
}

#[test]
fn catalogo_mcp_de_servidores_bate_com_a_fachada_de_agentes() {
    assert_eq!(
        nucleo_mcp::mcp::FERRAMENTAS_SERVIDORES,
        servico::servidores_rotas::FERRAMENTAS_AGENTE
    );
    let nomes: Vec<String> = nucleo_mcp::mcp::catalogo_ferramentas_servidores("orq_")
        .into_iter()
        .map(|f| f.name)
        .collect();
    let esperados: Vec<String> = servico::servidores_rotas::FERRAMENTAS_AGENTE
        .iter()
        .map(|n| format!("orq_{n}"))
        .collect();
    assert_eq!(nomes, esperados);
}

#[test]
fn pedido_s24_reconhecido_so_pelo_prefixo() {
    use servico::servidores_rotas::eh_pedido_s24;
    assert!(eh_pedido_s24("sp24_0123456789abcdef01234567"));
    assert!(!eh_pedido_s24("p-x"));
    assert!(!eh_pedido_s24("SP24_abc"));
    assert!(!eh_pedido_s24("perm_sp24_abc"));
}

// ------------------------------------------------------------ HTTP cru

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

async fn req(porta: u16, metodo: &str, caminho: &str, cab: &[(&str, &str)], corpo: &str) -> Resp {
    let mut txt = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\nContent-Length: {}\r\n",
        corpo.len()
    );
    if !corpo.is_empty() {
        txt.push_str("Content-Type: application/json\r\n");
    }
    for (k, v) in cab {
        txt.push_str(&format!("{k}: {v}\r\n"));
    }
    txt.push_str("\r\n");
    txt.push_str(corpo);
    let mut s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    s.write_all(txt.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(30), s.read_to_end(&mut buf))
        .await
        .expect("resposta em 30 s")
        .unwrap();
    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let cabeca = String::from_utf8_lossy(&buf[..i]).into_owned();
    let resto = buf.get(i + 4..).unwrap_or_default();
    let mut linhas = cabeca.lines();
    let status = linhas
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let mut cabs: HashMap<String, String> = HashMap::new();
    for l in linhas {
        if let Some((k, v)) = l.split_once(':') {
            cabs.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let corpo = if cabs.get("transfer-encoding").map(String::as_str) == Some("chunked") {
        desfazer_chunked(resto)
    } else {
        resto.to_vec()
    };
    Resp { status, corpo }
}

struct Ambiente {
    _dir: tempfile::TempDir,
    srv: Arc<Srv>,
    porta: u16,
    parar: watch::Sender<bool>,
}

impl Drop for Ambiente {
    fn drop(&mut self) {
        let _ = self.parar.send(true);
    }
}

fn token(resumo_de: &str, pessoa: &str, papel: Papel, tipo: TipoAtor) -> Token {
    Token {
        resumo: format!("sha256:{}", sha256_hex(resumo_de)),
        pessoa: pessoa.to_owned(),
        nome: pessoa.to_owned(),
        papel,
        tipo_ator: tipo,
        escopos: Vec::new(),
    }
}

async fn subir() -> Ambiente {
    let dir = tempfile::tempdir().expect("tempdir");
    let pasta_srv = dir.path().join("srv");
    let pasta_n2 = dir.path().join("n2");
    std::fs::create_dir_all(&pasta_srv).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::create_dir_all(pasta_n2.join("areas").join("trabalho")).unwrap();
    let cfg_srv = Config {
        cadernos: Default::default(),
        pasta_dados: pasta_srv.clone(),
        endereco_nos: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        nome_publico: "localhost".to_owned(),
        endereco_publico: None,
        certificado: pasta_srv.join("dummy.crt"),
        chave_tls: pasta_srv.join("dummy.key"),
        endereco_api: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        validade_conexao_s: 600,
        validade_codigo_s: 600,
        prazo_comando_s: 30,
        prazo_abrir_s: 60,
        token: vec![
            token(
                TOKEN_ANA,
                "ana@exemplo.com",
                Papel::Administrador,
                TipoAtor::Pessoa,
            ),
            token(
                TOKEN_BOB,
                "bob@exemplo.com",
                Papel::Usuario,
                TipoAtor::Pessoa,
            ),
            token(
                TOKEN_SVC,
                "ana@exemplo.com",
                Papel::Administrador,
                TipoAtor::Servico,
            ),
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
        raiz_areas: None,
        raizes_proibidas_extras: Vec::new(),
        area_padrao: None,
        area: Vec::new(),
        navegador: Default::default(),
        terminal: Default::default(),
        apps: Default::default(),
        origens_apps_permitidas: Vec::new(),
        instalacao: Default::default(),
        gasto: Default::default(),
        distribuicao: Default::default(),
        permitir_token_pessoa_teste: true,
    };
    let srv = Srv::novo(cfg_srv).expect("criar Srv");
    let mut cfg_n2 = ConfigNucleoDominio::padrao(pasta_n2.clone());
    cfg_n2.areas = vec![AreaDefinicao {
        id: "trabalho".to_owned(),
        nome: "Trabalho".to_owned(),
        caminho: pasta_n2
            .join("areas")
            .join("trabalho")
            .to_string_lossy()
            .into_owned(),
        membros: Vec::new(),
    }];
    let nucleo: Arc<NucleoDominio> =
        NucleoDominio::abrir_com_bancos(cfg_n2, srv.banco.conjunto().clone(), &[], &[])
            .await
            .expect("abrir NucleoDominio");
    let app = montar_app(Arc::clone(&srv), Some(nucleo));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = listener.local_addr().unwrap().port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(listener).expect("ouvinte claro");
    let (parar_tx, mut parar_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>())
            .with_graceful_shutdown(async move {
                let _ = parar_rx.changed().await;
            })
            .await;
    });
    Ambiente {
        _dir: dir,
        srv,
        porta,
        parar: parar_tx,
    }
}

fn bearer(t: &str) -> String {
    format!("Bearer {t}")
}

/// `Idempotency-Key` nova por pedido (obrigatória nas rotas com prova de Nível 3 ou efeito externo).
fn chave_nova() -> String {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    format!(
        "teste-{}",
        N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    )
}

const ID_INEXISTENTE: &str = "srv_0123456789abcdef01234567";

// ------------------------------------------------------------ TC13-09 (HTTP, sem SSH)

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc13_09_matriz_de_papeis_sem_ssh() {
    let amb = subir().await;
    // A prova de Nível 3 da casa confere a conta de administradora ativa no domínio.
    semear_conta_ana(&amb.srv).await;
    let p = amb.porta;
    let ana = bearer(TOKEN_ANA);
    let bob = bearer(TOKEN_BOB);
    let svc = bearer(TOKEN_SVC);
    // Corpo válido para `CorpoCriar` (`deny_unknown_fields`); `producao` exige Nível 3
    // (`C13-24.1`), então só a prova separa o 403 do 2xx.
    let cadastro = json!({
        "slug": "web-1",
        "nome": "Web 1",
        "host": "203.0.113.10",
        "porta": 22,
        "transporte": "direto",
        "usuario_remoto": "deploy",
        "ambiente": "producao",
        "origem_chave": "gerada_cofre",
        "cofre_destino_id": "time"
    })
    .to_string();

    // Leitura: admin e usuário listam (vazio).
    for t in [&ana, &bob] {
        let r = req(p, "GET", "/api/v1/servidores", &[("Authorization", t)], "").await;
        assert_eq!(r.status, 200, "{t}: {:?}", r.json());
    }
    // R1 `A11`: credencial de serviço não lê por HTTP (só pelas ferramentas).
    let r = req(
        p,
        "GET",
        "/api/v1/servidores",
        &[("Authorization", &svc)],
        "",
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "acesso.proibido");

    // Mutação sem X-Nucleo-Acao → 403 (antes de qualquer outra regra).
    let r = req(
        p,
        "POST",
        "/api/v1/servidores",
        &[("Authorization", &ana), ("Origin", ORIGEM_OK)],
        &cadastro,
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "acesso.cabecalho_acao_obrigatorio");

    // Credencial de serviço não opera por HTTP.
    let r = req(
        p,
        "POST",
        "/api/v1/servidores",
        &[
            ("Authorization", &svc),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", chave_nova().as_str()),
        ],
        &cadastro,
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "acesso.proibido");

    // Usuário em rota admin → 403.
    let r = req(
        p,
        "POST",
        "/api/v1/servidores",
        &[
            ("Authorization", &bob),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", chave_nova().as_str()),
        ],
        &cadastro,
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "acesso.proibido");

    // R4: cadastro sem Idempotency-Key → 400 antes da prova.
    let r = req(
        p,
        "POST",
        "/api/v1/servidores",
        &[
            ("Authorization", &ana),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
        ],
        &cadastro,
    )
    .await;
    assert_eq!(r.status, 400, "{:?}", r.json());
    assert_eq!(r.codigo(), "contrato.campo_invalido");

    // Admin sem prova de Nível 3 → 403.
    let r = req(
        p,
        "POST",
        "/api/v1/servidores",
        &[
            ("Authorization", &ana),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", chave_nova().as_str()),
        ],
        &cadastro,
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");

    // Desafio inexistente (e longo o bastante) → 403 do consumo do desafio.
    let mut desafio_falso: Value = serde_json::from_str(&cadastro).unwrap();
    desafio_falso["desafio_nivel3_id"] = json!("dsf_0123456789abcdef0123456789abcdef");
    let r = req(
        p,
        "POST",
        "/api/v1/servidores",
        &[
            ("Authorization", &ana),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", chave_nova().as_str()),
        ],
        &desafio_falso.to_string(),
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "auth.desafio_expirado");

    // Campo desconhecido no cadastro → 400 (o `usuario` antigo não passa calado).
    let mut errado: Value = serde_json::from_str(&cadastro).unwrap();
    errado["usuario"] = json!("deploy");
    let r = req(
        p,
        "POST",
        "/api/v1/servidores",
        &[
            ("Authorization", &ana),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", chave_nova().as_str()),
        ],
        &errado.to_string(),
    )
    .await;
    assert_eq!(r.status, 400, "{:?}", r.json());

    // Nada foi cadastrado.
    let r = req(
        p,
        "GET",
        "/api/v1/servidores",
        &[("Authorization", &ana)],
        "",
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.json()["servidores"].as_array().map(Vec::len),
        Some(0),
        "{:?}",
        r.json()
    );

    // Desafio no corpo e no cabeçalho divergentes → 400.
    let mut com_desafio: Value = serde_json::from_str(&cadastro).unwrap();
    com_desafio["desafio_nivel3_id"] = json!("dsf_a");
    let r = req(
        p,
        "POST",
        "/api/v1/servidores",
        &[
            ("Authorization", &ana),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", chave_nova().as_str()),
            ("X-Nucleo-Desafio-N3", "dsf_b"),
        ],
        &com_desafio.to_string(),
    )
    .await;
    assert_eq!(r.status, 400, "{:?}", r.json());
    assert_eq!(r.codigo(), "servidor.desafio_divergente");

    // Id inexistente (ou alheio) → 404, sem oráculo, para leitura e mutação.
    let detalhe = format!("/api/v1/servidores/{ID_INEXISTENTE}");
    for t in [&ana, &bob] {
        let r = req(p, "GET", &detalhe, &[("Authorization", t)], "").await;
        assert_eq!(r.status, 404, "{:?}", r.json());
    }
    let sondar = format!("/api/v1/servidores/{ID_INEXISTENTE}/sondar");
    let r = req(
        p,
        "POST",
        &sondar,
        &[
            ("Authorization", &bob),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", chave_nova().as_str()),
        ],
        "{}",
    )
    .await;
    assert_eq!(r.status, 404, "{:?}", r.json());

    // DELETE de id inexistente → 404 (o alvo é buscado antes da prova; sem oráculo porque só
    // admin chega aqui e admin vê todos).
    let r = req(
        p,
        "DELETE",
        &detalhe,
        &[
            ("Authorization", &ana),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", chave_nova().as_str()),
        ],
        "",
    )
    .await;
    assert_eq!(r.status, 404, "{:?}", r.json());
    assert_eq!(r.codigo(), "servidor.nao_encontrado");

    // Importar config local sem Nível 3 → 403 (o 501 do modo base vem depois da prova).
    let r = req(
        p,
        "POST",
        "/api/v1/servidores/importar-config-local",
        &[
            ("Authorization", &ana),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", chave_nova().as_str()),
        ],
        "{}",
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
}

// ------------------------------------------------------------ TC13-22 (forma do painel)

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc13_22_painel_tem_a_forma_do_contrato() {
    let amb = subir().await;
    for t in [bearer(TOKEN_ANA), bearer(TOKEN_BOB)] {
        let r = req(
            amb.porta,
            "GET",
            "/api/v1/servidores/painel",
            &[("Authorization", &t)],
            "",
        )
        .await;
        assert_eq!(r.status, 200, "{:?}", r.json());
        let v = r.json();
        for campo in ["capacidades", "nos", "servidores_ssh", "totais"] {
            assert!(!v[campo].is_null(), "painel sem {campo}: {v}");
        }
        assert_eq!(v["servidores_ssh"].as_array().map(Vec::len), Some(0));
    }
}

// ------------------------------------------------------------ S-24 (`C13-27`)

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s24_responder_interceptado_sem_quebrar_o_fluxo_antigo() {
    let amb = subir().await;
    let p = amb.porta;
    let ana = bearer(TOKEN_ANA);
    let pedir = |tok: String, pedido: &'static str, corpo: Value| async move {
        req(
            p,
            "POST",
            &format!("/api/v1/permissoes/{pedido}/responder"),
            &[
                ("Authorization", tok.as_str()),
                ("Origin", ORIGEM_OK),
                ("X-Nucleo-Acao", "1"),
                ("Idempotency-Key", chave_nova().as_str()),
            ],
            &corpo.to_string(),
        )
        .await
    };

    // Pedido sp24 desconhecido → 404 do módulo de servidores.
    let r = pedir(
        ana.clone(),
        "sp24_0123456789abcdef01234567",
        json!({ "opcao": "negar", "resumo": "x" }),
    )
    .await;
    assert_eq!(r.status, 404, "{:?}", r.json());
    assert_eq!(r.codigo(), "permissao.nao_encontrada");

    // Opção inválida → 400.
    let r = pedir(
        ana.clone(),
        "sp24_0123456789abcdef01234567",
        json!({ "opcao": "talvez", "resumo": "x" }),
    )
    .await;
    assert_eq!(r.status, 400, "{:?}", r.json());

    // Credencial de serviço nunca responde S-24 (rotina não se aprova, `C13-31.3`).
    let r = pedir(
        bearer(TOKEN_SVC),
        "sp24_0123456789abcdef01234567",
        json!({ "opcao": "permitir", "resumo": "x", "origem_entrada": "app", "visto_ate_evento_id": "g1:1" }),
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());

    // Pedido que não é sp24 continua no fluxo de permissões de antes (nunca cai no módulo de
    // servidores, que responderia `permissao.nao_encontrada` com `404`).
    let r = pedir(ana, "p-x", json!({ "opcao": "negar" })).await;
    assert_ne!(r.status, 405);
    assert_ne!(r.status, 0);
}

// ------------------------------------------------------------ N1 (`C13-20`, staging do túnel)

/// N1: o soquete entregue ao 2º UID não pode ser trocado por symlink no meio da entrega.
/// Exige root (para `chown` ao uid `65534`) e fica para a bateria de integração.
#[tokio::test]
#[ignore = "exige root e o uid 65534"]
async fn n1_soquete_de_tunel_entregue_ao_segundo_uid_sem_corrida() {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    const UID: u32 = 65534;
    let dir = tempfile::tempdir().unwrap();
    let destino = dir.path().join("orq-tuneis");
    std::fs::create_dir_all(&destino).unwrap();
    std::fs::set_permissions(&destino, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::chown(&destino, Some(UID), Some(UID)).unwrap();
    let fd = nucleo_servidores::tuneis::abrir_diretorio_privado(&destino, UID).unwrap();
    let nome = "tnl_0123456789abcdef01234567.sock";
    let l = nucleo_servidores::tuneis::criar_soquete_entregue(&fd, nome, UID);
    assert!(l.is_ok(), "{:?}", l.err());
    let meta = std::fs::symlink_metadata(destino.join(nome)).unwrap();
    assert!(meta.file_type().is_socket(), "entregue não é soquete");
    assert_eq!(meta.uid(), UID, "soquete não ficou com o 2º UID");
    // Nenhum resto de staging na pasta.
    let restos: Vec<_> = std::fs::read_dir(&destino)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n != nome)
        .collect();
    assert!(restos.is_empty(), "staging sobrou: {restos:?}");
}

// ------------------------------------------------------------ S-24 de ponta a ponta (R1 `A8`)

const RESUMO_64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

async fn semear_conta_ana(srv: &Srv) {
    sqlx::query(
        "INSERT OR IGNORE INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, \
           origem_auth, senha_hash, criado_em, atualizado_em) VALUES \
         ('ana@exemplo.com', 'ana@exemplo.com', 'Ana', 'administrador', 'completo', 'ativa', \
           'local', '$argon2id$v=19$m=65536,t=3,p=1$salt$h1', 1700000000, 1700000000)",
    )
    .execute(srv.banco.pool_nucleo())
    .await
    .unwrap();
}

/// Semeia conta da Ana, chave no Cofre, um servidor `desenvolvimento` ativo e dois pedidos
/// `S-24` da Ana: um pendente e um já vencido. O resumo é o próprio `RESUMO_64` (64 hex, o
/// formato que o CHECK de `055` e o repositório exigem, R1 `A1`).
async fn semear_s24(srv: &Srv) -> (String, String) {
    use nucleo_servidores::dominio::modelo::{
        Ambiente as AmbSrv, CadastroServidorInput, ModoTransporte, NivelAcao, OperacaoS24,
        OrigemChave, VisibilidadePessoas,
    };
    use nucleo_servidores::dominio::repositorio::{NovoPedidoS24Input, RepositorioServidoresSsh};
    let pool = srv.banco.pool_nucleo();
    semear_conta_ana(srv).await;
    sqlx::query(
        "INSERT INTO cofres_externos (id, nome, provedor, escopo, dono_pessoa, prioridade, \
           credencial_enc, estado, cofres_visiveis_json, criado_por, criado_em, atualizado_em, etag) \
         VALUES ('cofre_ssh_t', 'Cofre SSH', 'local_hkdf', 'restrito', NULL, 100, NULL, 'ativo', \
           '[]', 'ana@exemplo.com', 1700000000, 1700000000, 'etag_cofre_t') \
         ON CONFLICT(id) DO NOTHING",
    )
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO chaves_cofre (id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, \
           valor_enc, sufixo_mascarado, servico, finalidade, expira_em, criado_por, criado_em, \
           rotacionado_em, etag) \
         VALUES ('ck_t1', 'chave-web', 'restrito', 'cofre_ssh_t', 'cofre_ssh_t', 'secreto_local', \
           'enc_v1_fixture', '****0001', 'ssh', 'chave_servidor_ssh', NULL, 'ana@exemplo.com', \
           1700000000, 1700000000, 'etag_ck_t1')",
    )
    .execute(pool)
    .await
    .unwrap();
    let repo = RepositorioServidoresSsh::novo(pool.clone(), srv.banco.pool_eventos().clone());
    let pub_teste = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDataForTest000000000000000000";
    let fp = "SHA256:1234567890123456789012345678901234567890123";
    repo.criar_servidor(
        &CadastroServidorInput {
            id: "srv_0123456789abcdef0123456a".to_owned(),
            slug: "web-1".to_owned(),
            nome: "Web 1".to_owned(),
            descricao: String::new(),
            ambiente: AmbSrv::Desenvolvimento,
            transporte: ModoTransporte::Direto,
            host: "93.184.216.34".to_owned(),
            porta: 22,
            usuario_remoto: "deploy".to_owned(),
            usuario_restrito_ro: true,
            bastion_id: None,
            no_ponte_id: None,
            hostname_access: None,
            cf_access_token_cofre_id: None,
            permitir_destino_privado: false,
            permitir_loopback: false,
            origem_chave: OrigemChave::GeradaCofre,
            chave_cofre_id: "ck_t1".to_owned(),
            chave_publica_openssh: pub_teste.to_owned(),
            pasta_padrao: "/srv/app".to_owned(),
            pastas_permitidas: vec!["/srv/app".to_owned()],
            tuneis_destinos_permitidos: Vec::new(),
            tags: Vec::new(),
            visibilidade_pessoas: VisibilidadePessoas::Autorizados,
            intervalo_sonda_s: 0,
            impressao_digital_sha256: None,
            host_key_algoritmo: None,
        },
        "ana@exemplo.com",
        1_700_000_001,
        false,
    )
    .await
    .unwrap();
    repo.confirmar_chave(
        "srv_0123456789abcdef0123456a",
        fp,
        fp,
        "ssh-ed25519",
        pub_teste,
        "ana@exemplo.com",
        false,
        false,
        1_700_000_002,
    )
    .await
    .unwrap();
    let agora = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let pedido = |id: &str| NovoPedidoS24Input {
        pedido_id: id.to_owned(),
        servidor_id: "srv_0123456789abcdef0123456a".to_owned(),
        dono_sessao: "ana@exemplo.com".to_owned(),
        sessao_id: "conversa:7".to_owned(),
        turno_id: String::new(),
        funcionario_id: None,
        rotina_id: String::new(),
        operacao: OperacaoS24::Executar,
        carga_canonica_json: "{\"comando\":\"systemctl restart app\"}".to_owned(),
        conteudo_cru: "systemctl restart app".to_owned(),
        caminhos: Vec::new(),
        conteudo_sha256: String::new(),
        snapshot_local_rel: String::new(),
        tamanho_payload_sftp_bytes: None,
        motivos: vec!["contaminado_a4".to_owned()],
        nivel_acao: NivelAcao::Nivel2,
        contaminado_a4: true,
        resumo_hmac: RESUMO_64.to_owned(),
        sinais_texto_json: "[]".to_owned(),
        mascarado: false,
        ttl_s: 600,
    };
    let pendente = repo
        .criar_pedido_s24(&pedido("sp24_0123456789abcdef0000001"), agora)
        .await
        .unwrap();
    let vencido = repo
        .criar_pedido_s24(&pedido("sp24_0123456789abcdef0000002"), agora - 700)
        .await
        .unwrap();
    (pendente.pedido_id, vencido.pedido_id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s24_ponta_a_ponta_provas_cas_hmac_e_vencido() {
    let amb = subir().await;
    let p = amb.porta;
    let (pendente, vencido) = semear_s24(&amb.srv).await;
    let responder = |pedido: String, corpo: Value| async move {
        req(
            p,
            "POST",
            &format!("/api/v1/permissoes/{pedido}/responder"),
            &[
                ("Authorization", bearer(TOKEN_ANA).as_str()),
                ("Origin", ORIGEM_OK),
                ("X-Nucleo-Acao", "1"),
                ("Idempotency-Key", chave_nova().as_str()),
            ],
            &corpo.to_string(),
        )
        .await
    };

    // Bob não é o dono → 404 sem oráculo.
    let r = req(
        p,
        "POST",
        &format!("/api/v1/permissoes/{pendente}/responder"),
        &[
            ("Authorization", bearer(TOKEN_BOB).as_str()),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", chave_nova().as_str()),
        ],
        &json!({"opcao": "negar", "resumo": RESUMO_64}).to_string(),
    )
    .await;
    assert_eq!(r.status, 404, "{:?}", r.json());

    // Aprovar sem a prova humana (sem `visto_ate`, fora do app, cursor sem versão) → 403.
    for corpo in [
        json!({"opcao": "permitir", "resumo": RESUMO_64, "origem_entrada": "app"}),
        json!({"opcao": "permitir", "resumo": RESUMO_64, "visto_ate_evento_id": "g1:0"}),
        json!({"opcao": "permitir", "resumo": RESUMO_64, "origem_entrada": "app", "visto_ate_evento_id": "42"}),
    ] {
        let r = responder(pendente.clone(), corpo.clone()).await;
        assert_eq!(r.status, 403, "{corpo} → {:?}", r.json());
        assert_eq!(r.codigo(), "permissao.prova_humana_invalida");
    }
    // R1 `A3`: `visto_ate` é conferido pelo valor. Adiante do último evento → 409; anterior ao
    // cartão do pedido (piso desconhecido nesta instância = 1, `g1:0`) → 403.
    let r = responder(
        pendente.clone(),
        json!({"opcao": "permitir", "resumo": RESUMO_64, "origem_entrada": "app", "visto_ate_evento_id": "g1:999999999"}),
    )
    .await;
    assert_eq!(r.status, 409, "{:?}", r.json());
    assert_eq!(r.codigo(), "contrato.cursor_invalido");
    let r = responder(
        pendente.clone(),
        json!({"opcao": "permitir", "resumo": RESUMO_64, "origem_entrada": "app", "visto_ate_evento_id": "g1:0"}),
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "permissao.prova_humana_invalida");

    // HMAC errado → sem efeito, pedido segue pendente.
    let r = responder(
        pendente.clone(),
        json!({"opcao": "negar", "resumo": "f".repeat(64)}),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.json()["situacao"], "sem_efeito");
    assert_eq!(r.json()["motivo"], "resumo_diferente");

    // Resumo certo → negada uma vez; a segunda resposta (negar ou permitir) não tem efeito e
    // não volta a pedir prova (o pedido já foi decidido).
    // R4: a mesma Idempotency-Key repetida devolve a resposta guardada ("negada"), não
    // "ja_respondida"; a mesma chave com outro corpo é 409.
    let k = chave_nova();
    let negar = json!({"opcao": "negar", "resumo": RESUMO_64}).to_string();
    for _ in 0..2 {
        let r = req(
            p,
            "POST",
            &format!("/api/v1/permissoes/{pendente}/responder"),
            &[
                ("Authorization", bearer(TOKEN_ANA).as_str()),
                ("Origin", ORIGEM_OK),
                ("X-Nucleo-Acao", "1"),
                ("Idempotency-Key", k.as_str()),
            ],
            &negar,
        )
        .await;
        assert_eq!(r.status, 200, "{:?}", r.json());
        assert_eq!(r.json()["situacao"], "negada");
    }
    let r = req(
        p,
        "POST",
        &format!("/api/v1/permissoes/{pendente}/responder"),
        &[
            ("Authorization", bearer(TOKEN_ANA).as_str()),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", k.as_str()),
        ],
        &json!({"opcao": "permitir", "resumo": RESUMO_64}).to_string(),
    )
    .await;
    assert_eq!(r.status, 409, "{:?}", r.json());
    // Sem chave → 400.
    let r = req(
        p,
        "POST",
        &format!("/api/v1/permissoes/{pendente}/responder"),
        &[
            ("Authorization", bearer(TOKEN_ANA).as_str()),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
        ],
        &negar,
    )
    .await;
    assert_eq!(r.status, 400, "{:?}", r.json());
    for corpo in [
        json!({"opcao": "negar", "resumo": RESUMO_64}),
        json!({"opcao": "permitir", "resumo": RESUMO_64}),
    ] {
        let r = responder(pendente.clone(), corpo.clone()).await;
        assert_eq!(r.status, 200, "{corpo} → {:?}", r.json());
        assert_eq!(r.json()["situacao"], "sem_efeito");
        assert_eq!(r.json()["motivo"], "ja_respondida");
    }

    // Vencido → sem efeito, mesmo sem prova.
    let r = responder(vencido, json!({"opcao": "permitir", "resumo": RESUMO_64})).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.json()["situacao"], "sem_efeito");
    assert_eq!(r.json()["motivo"], "vencida");

    // A1: o banco aceita só 64 hex no resumo.
    let ruim =
        sqlx::query("UPDATE servidores_ssh_pedidos_s24 SET resumo_hmac = ?1 WHERE pedido_id = ?2")
            .bind(format!("hmac-sha256:{RESUMO_64}"))
            .bind(&pendente)
            .execute(amb.srv.banco.pool_nucleo())
            .await;
    assert!(ruim.is_err(), "resumo de 76 chars passou pelo CHECK");
}

/// Acompanhamento: fechar terminal ou túnel duas vezes, sem `Idempotency-Key`,
/// responde igual e audita só a transição (registro órfão `ativo` → `encerrado`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fechar_repetido_sem_chave_audita_so_a_transicao() {
    let amb = subir().await;
    let p = amb.porta;
    let _ = semear_s24(&amb.srv).await;
    let srv_id = "srv_0123456789abcdef0123456a";
    let agora = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let nucleo = amb.srv.banco.pool_nucleo();
    sqlx::query(
        "INSERT INTO servidores_ssh_terminais (terminal_id, servidor_id, dono_pessoa, cols, rows, \
           estado, criado_em, ultima_atividade_em) \
         VALUES ('trm_orfao0001', ?1, 'ana@exemplo.com', 80, 24, 'ativo', ?2, ?2)",
    )
    .bind(srv_id)
    .bind(agora)
    .execute(nucleo)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO servidores_ssh_tuneis (tunel_id, servidor_id, dono_pessoa, tipo_bind, \
           bind_local, porta_local, host_remoto, porta_remota, estado, ttl_s, criado_em, expira_em) \
         VALUES ('tnl_orfao0001', ?1, 'ana@exemplo.com', 'tcp_loopback', '127.0.0.1', 45001, \
           '127.0.0.1', 5432, 'ativo', 600, ?2, ?2 + 600)",
    )
    .bind(srv_id)
    .bind(agora)
    .execute(nucleo)
    .await
    .unwrap();
    let cab = [
        ("Authorization", bearer(TOKEN_ANA)),
        ("Origin", ORIGEM_OK.to_owned()),
        ("X-Nucleo-Acao", "1".to_owned()),
    ];
    let cab: Vec<(&str, &str)> = cab.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let contar = |op: &'static str| {
        let ev = amb.srv.banco.pool_eventos().clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM servidores_ssh_auditoria WHERE operacao = ?1",
            )
            .bind(op)
            .fetch_one(&ev)
            .await
            .unwrap()
        }
    };
    let rota_t = format!("/api/v1/servidores/{srv_id}/terminais/trm_orfao0001/fechar");
    for _ in 0..2 {
        let r = req(p, "POST", &rota_t, &cab, "{}").await;
        assert_eq!(r.status, 200, "{}", r.codigo());
        assert_eq!(r.json()["encerrado"], true);
    }
    assert_eq!(
        contar("terminal_fechar").await,
        1,
        "repetição auditou de novo"
    );
    let rota_n = format!("/api/v1/servidores/{srv_id}/tuneis/tnl_orfao0001");
    // : a 1ª fecha o órfão (`fechado`), a 2ª encontra a linha já final (`ja_encerrado`).
    for esperado in ["fechado", "ja_encerrado"] {
        let r = req(p, "DELETE", &rota_n, &cab, "").await;
        assert_eq!(r.status, 200, "{}", r.codigo());
        let j = r.json();
        assert_eq!(j["estado"], "encerrado");
        assert_eq!(j["resultado"], esperado);
        assert_eq!(j["encerrado"], true);
    }
    assert_eq!(contar("tunel_fechar").await, 1, "repetição auditou de novo");
    // : a linha leva o resultado real (órfão encerrado pelo repositório = fechado).
    let (res, det): (String, String) = sqlx::query_as(
        "SELECT resultado, detalhe_sanitizado FROM servidores_ssh_auditoria \
          WHERE operacao = 'tunel_fechar'",
    )
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert_eq!((res.as_str(), det.as_str()), ("ok", "fechado"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s24_vinculado_na_duvida_envios_reemissao_e_resposta_automatica() {
    use nucleo_servidores::dominio::modelo::{NivelAcao, OperacaoS24};
    use nucleo_servidores::dominio::repositorio::{NovoPedidoS24Input, RepositorioServidoresSsh};

    let amb = subir().await;
    let p = amb.porta;
    let (pendente, _vencido_padrao) = semear_s24(&amb.srv).await;
    let nucleo = amb.srv.banco.pool_nucleo();
    let agora = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    // Garante 1 evento global para que `g1:1` seja um cursor válido.
    amb.srv
        .avisar_persistido("permissao.pedida", json!({"pedido": &pendente}), "ana@exemplo.com", "");
    amb.srv.registrar_seq_entregue("ana@exemplo.com", 1);

    let ana_email = amb
        .srv
        .nucleo()
        .unwrap()
        .areas_srv
        .resolver_identidade_sync("ana@exemplo.com")
        .unwrap()
        .email;

    // Semeia conversa e pedidos vencidos para testar negação após expirar e reemissão 1×.
    sqlx::query(
        "INSERT INTO conversas (id, email, agente, titulo, estado, sessao, area_trabalho, aberta, criado_em, atualizado_em) \
         VALUES (7701, ?1, 'dev-bot', 'Debug bot-pg-sp', 'ativa', 'ses-7701', 'trabalho', 1, ?2, ?2)",
    )
    .bind(&ana_email)
    .bind(agora * 1000)
    .execute(nucleo)
    .await
    .unwrap();

    // Vincula o pedido pendente semeado à conversa 7701.
    sqlx::query(
        "UPDATE servidores_ssh_pedidos_s24 SET sessao_id = 'conversa:7701' \
          WHERE pedido_id = ?1",
    )
    .bind(&pendente)
    .execute(nucleo)
    .await
    .unwrap();

    // Cria o vencido citável com `tunel_fechar` (executável sem SSH real, `ok=true`) para
    // exercitar o caso legítimo no passo 6; além de vencidos extras para negar e gate N3.
    let repo = RepositorioServidoresSsh::novo(
        nucleo.clone(),
        amb.srv.banco.pool_eventos().clone(),
    );
    let vencido = repo
        .criar_pedido_s24(
            &NovoPedidoS24Input {
                pedido_id: "sp24_0123456789abcdef0000005".to_owned(),
                servidor_id: "srv_0123456789abcdef0123456a".to_owned(),
                dono_sessao: "ana@exemplo.com".to_owned(),
                sessao_id: "conversa:7701".to_owned(),
                turno_id: String::new(),
                funcionario_id: None,
                rotina_id: String::new(),
                operacao: OperacaoS24::TunelFechar,
                carga_canonica_json: "{\"tunel_id\":\"tnl_reem_ok_01\"}".to_owned(),
                conteudo_cru: "tnl_reem_ok_01".to_owned(),
                caminhos: Vec::new(),
                conteudo_sha256: String::new(),
                snapshot_local_rel: String::new(),
                tamanho_payload_sftp_bytes: None,
                motivos: vec!["contaminado_a4".to_owned()],
                nivel_acao: NivelAcao::Nivel2,
                contaminado_a4: true,
                resumo_hmac: RESUMO_64.to_owned(),
                sinais_texto_json: "[]".to_owned(),
                mascarado: false,
                ttl_s: 600,
            },
            agora - 700,
        )
        .await
        .unwrap()
        .pedido_id;
    let vencido_negar = repo
        .criar_pedido_s24(
            &NovoPedidoS24Input {
                pedido_id: "sp24_0123456789abcdef0000003".to_owned(),
                servidor_id: "srv_0123456789abcdef0123456a".to_owned(),
                dono_sessao: "ana@exemplo.com".to_owned(),
                sessao_id: "conversa:7701".to_owned(),
                turno_id: String::new(),
                funcionario_id: None,
                rotina_id: String::new(),
                operacao: OperacaoS24::Executar,
                carga_canonica_json: "{\"comando\":\"echo oi\"}".to_owned(),
                conteudo_cru: "echo oi".to_owned(),
                caminhos: Vec::new(),
                conteudo_sha256: String::new(),
                snapshot_local_rel: String::new(),
                tamanho_payload_sftp_bytes: None,
                motivos: vec!["contaminado_a4".to_owned()],
                nivel_acao: NivelAcao::Nivel2,
                contaminado_a4: true,
                resumo_hmac: RESUMO_64.to_owned(),
                sinais_texto_json: "[]".to_owned(),
                mascarado: false,
                ttl_s: 600,
            },
            agora - 700,
        )
        .await
        .unwrap()
        .pedido_id;

    let vencido_n3 = repo
        .criar_pedido_s24(
            &NovoPedidoS24Input {
                pedido_id: "sp24_0123456789abcdef0000004".to_owned(),
                servidor_id: "srv_0123456789abcdef0123456a".to_owned(),
                dono_sessao: "ana@exemplo.com".to_owned(),
                sessao_id: "conversa:7701".to_owned(),
                turno_id: String::new(),
                funcionario_id: None,
                rotina_id: String::new(),
                operacao: OperacaoS24::Executar,
                carga_canonica_json: "{\"comando\":\"sudo psql\"}".to_owned(),
                conteudo_cru: "sudo psql".to_owned(),
                caminhos: Vec::new(),
                conteudo_sha256: String::new(),
                snapshot_local_rel: String::new(),
                tamanho_payload_sftp_bytes: None,
                motivos: vec!["comando_privilegiado".to_owned()],
                nivel_acao: NivelAcao::Nivel3,
                contaminado_a4: true,
                resumo_hmac: RESUMO_64.to_owned(),
                sinais_texto_json: "[]".to_owned(),
                mascarado: false,
                ttl_s: 600,
            },
            agora - 700,
        )
        .await
        .unwrap()
        .pedido_id;

    // Cria Dúvida citando explicitamente o vencido e o vencido_negar.
    let duv_id: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, titulo, area_trabalho, criado_em) \
         VALUES (?1, 7701, ?2, '[\"Aprovar\"]', 'Aprovar SQL', 'trabalho', ?3) RETURNING id",
    )
    .bind(&ana_email)
    .bind(format!(
        "Aprove {vencido} e pode recusar {vencido_negar} antigo."
    ))
    .bind(agora * 1000)
    .fetch_one(nucleo)
    .await
    .unwrap();

    let auth_ana = bearer(TOKEN_ANA);

    // 1) GET /api/v1/por-ti/duvidas traz permissoes_vinculadas com pendente + vencidos.
    let r_duv = req(
        p,
        "GET",
        "/api/v1/por-ti/duvidas",
        &[("Authorization", auth_ana.as_str()), ("Origin", ORIGEM_OK)],
        "",
    )
    .await;
    assert_eq!(r_duv.status, 200, "{:?}", r_duv.json());
    let duv_item = r_duv.json()["duvidas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == duv_id.to_string())
        .cloned()
        .expect("dúvida deve aparecer");
    let perms = duv_item["permissoes_vinculadas"]
        .as_array()
        .expect("permissoes_vinculadas deve existir");
    let p_pend = perms.iter().find(|x| x["id"] == pendente).expect("pendente vinculado");
    assert_eq!(p_pend["tipo"], "servidor_s24");
    assert_eq!(p_pend["estado"], "pendente");
    assert_eq!(p_pend["pode_aprovar"], true);
    assert_eq!(p_pend["conteudo_cru"], "systemctl restart app");

    let p_venc = perms.iter().find(|x| x["id"] == vencido).expect("vencido citado vinculado");
    assert_eq!(p_venc["estado"], "expirado");
    assert_eq!(p_venc["expirado"], true);
    assert_eq!(p_venc["pode_reexecutar_expirado"], true);
    assert_eq!(p_venc["mencionado_na_duvida"], true);

    // 2) GET /api/v1/por-ti/envios lista o sp24_* pendente (e não os vencidos).
    let r_env = req(
        p,
        "GET",
        "/api/v1/por-ti/envios",
        &[("Authorization", auth_ana.as_str()), ("Origin", ORIGEM_OK)],
        "",
    )
    .await;
    assert_eq!(r_env.status, 200, "{:?}", r_env.json());
    let envios = r_env.json()["envios"].as_array().unwrap().clone();
    let e_s24 = envios.iter().find(|e| e["id"] == pendente).expect("sp24 pendente em envios");
    assert_eq!(e_s24["canal"], "servidor_ssh");
    assert_eq!(e_s24["conteudo_cru"], "systemctl restart app");
    assert!(envios.iter().all(|e| e["id"] != vencido), "vencido não entra em envios pendentes");

    // 3) GET /api/orq/por-ti/resumo conta pedidos_servidor_s24.
    let r_res = req(
        p,
        "GET",
        "/api/orq/por-ti/resumo",
        &[("Authorization", auth_ana.as_str()), ("Origin", ORIGEM_OK)],
        "",
    )
    .await;
    assert_eq!(r_res.status, 200, "{:?}", r_res.json());
    assert_eq!(r_res.json()["pedidos_servidor_s24"], 1);

    let responder_ana = |pedido_id: &str, corpo: Value| {
        let auth = bearer(TOKEN_ANA);
        let rota = format!("/api/v1/permissoes/{pedido_id}/responder");
        async move {
            req(
                p,
                "POST",
                &rota,
                &[
                    ("Authorization", auth.as_str()),
                    ("Origin", ORIGEM_OK),
                    ("X-Nucleo-Acao", "1"),
                    ("Idempotency-Key", chave_nova().as_str()),
                ],
                &corpo.to_string(),
            )
            .await
        }
    };

    // 4) Segurança: reemitir expirado SEM prova humana -> 403; nível 3 SEM desafio -> 403.
    let r_sem_prova = responder_ana(
        &vencido,
        json!({"opcao": "permitir", "resumo": RESUMO_64, "reemitir_se_expirado": true}),
    )
    .await;
    assert_eq!(r_sem_prova.status, 403, "{:?}", r_sem_prova.json());
    assert_eq!(r_sem_prova.codigo(), "permissao.prova_humana_invalida");

    let r_n3 = responder_ana(
        &vencido_n3,
        json!({
            "opcao": "permitir",
            "resumo": RESUMO_64,
            "origem_entrada": "app",
            "visto_ate_evento_id": "g1:1",
            "reemitir_se_expirado": true
        }),
    )
    .await;
    assert_eq!(r_n3.status, 403, "{:?}", r_n3.json());
    assert_eq!(r_n3.codigo(), "auth.nivel3_obrigatorio");

    // 5) Negar expirado marca como negado e bloqueia nova tentativa.
    let r_neg_exp = responder_ana(
        &vencido_negar,
        json!({"opcao": "negar", "resumo": RESUMO_64, "reemitir_se_expirado": true}),
    )
    .await;
    assert_eq!(r_neg_exp.status, 200, "{:?}", r_neg_exp.json());
    assert_eq!(r_neg_exp.json()["situacao"], "negada");

    let r_neg_exp2 = responder_ana(
        &vencido_negar,
        json!({"opcao": "negar", "resumo": RESUMO_64, "reemitir_se_expirado": true}),
    )
    .await;
    assert_eq!(r_neg_exp2.status, 200, "{:?}", r_neg_exp2.json());
    assert_eq!(r_neg_exp2.json()["situacao"], "sem_efeito");
    assert_eq!(r_neg_exp2.json()["motivo"], "ja_respondida");

    // 6) Reautorizar expirado + responder_duvida=true executa 1× e responde a dúvida automaticamente.
    let r_reem = responder_ana(
        &vencido,
        json!({
            "opcao": "permitir",
            "resumo": RESUMO_64,
            "origem_entrada": "app",
            "visto_ate_evento_id": "g1:1",
            "reemitir_se_expirado": true,
            "duvida_id": duv_id,
            "responder_duvida": true,
            "texto_duvida": "Pode seguir com o diagnóstico"
        }),
    )
    .await;
    assert_eq!(r_reem.status, 200, "{:?}", r_reem.json());
    let j = r_reem.json();
    assert_eq!(j["situacao"], "aplicada");
    assert_eq!(j["reemitido"], true);
    let novo_id = j["pedido_executado"].as_str().expect("pedido_executado");
    assert_ne!(novo_id, vencido);
    assert!(novo_id.starts_with("sp24_"));
    assert_eq!(j["duvida_respondida"], true);

    // Confere no banco que a dúvida foi respondida com referência ao pedido + observação da pessoa.
    let (est_duv, resp_duv): (String, String) =
        sqlx::query_as("SELECT estado, COALESCE(resposta, '') FROM duvidas WHERE id = ?1")
            .bind(duv_id)
            .fetch_one(nucleo)
            .await
            .unwrap();
    assert_eq!(est_duv, "respondida");
    assert!(resp_duv.contains(&vencido), "resposta sem pedido original: {resp_duv}");
    assert!(resp_duv.contains(novo_id), "resposta sem pedido executado: {resp_duv}");
    assert!(resp_duv.contains("Pode seguir com o diagnóstico"), "resposta sem obs: {resp_duv}");

    // 7) Segunda tentativa com nova Idempotency-Key no mesmo vencido é sem_efeito (execução 1×).
    let r_reem2 = responder_ana(
        &vencido,
        json!({
            "opcao": "permitir",
            "resumo": RESUMO_64,
            "origem_entrada": "app",
            "visto_ate_evento_id": "g1:1",
            "reemitir_se_expirado": true
        }),
    )
    .await;
    assert_eq!(r_reem2.status, 200, "{:?}", r_reem2.json());
    assert_eq!(r_reem2.json()["situacao"], "sem_efeito");
    assert_eq!(r_reem2.json()["motivo"], "ja_respondida");

    // 8) Auditoria S-24 gravada sem erro de CHECK (`pedido_s24_decidido`).
    let qtd_aud: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM servidores_ssh_auditoria WHERE operacao = 'pedido_s24_decidido'",
    )
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert!(qtd_aud >= 2, "esperava >= 2 linhas em servidores_ssh_auditoria, veio {qtd_aud}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duvida_detecta_acesso_servidor_ssh_e_conector_sem_falsos_positivos() {
    let amb = subir().await;
    let p = amb.porta;
    let _ = semear_s24(&amb.srv).await;
    let nucleo = amb.srv.banco.pool_nucleo();
    let agora = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let ana_email = amb
        .srv
        .nucleo()
        .unwrap()
        .areas_srv
        .resolver_identidade_sync("ana@exemplo.com")
        .unwrap()
        .email;

    // Semeia dois servidores: `kvm4` (producao, sem permissão) e `bot-pg-sp` (já liberado).
    use nucleo_servidores::dominio::modelo::{
        Ambiente as AmbSrv, CadastroServidorInput, ModoTransporte, OrigemChave, VisibilidadePessoas,
    };
    use nucleo_servidores::dominio::repositorio::RepositorioServidoresSsh;
    let repo = RepositorioServidoresSsh::novo(
        nucleo.clone(),
        amb.srv.banco.pool_eventos().clone(),
    );
    let pub_teste = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForUnitTestOnly00000000000000000000 teste@host";
    for (id, slug, nome) in [
        ("srv_kvm400000000000000000001", "kvm4", "KVM4 Coolify"),
        ("srv_botpg0000000000000000002", "bot-pg-sp", "Bot PG SP"),
    ] {
        repo.criar_servidor(
            &CadastroServidorInput {
                id: id.to_owned(),
                slug: slug.to_owned(),
                nome: nome.to_owned(),
                descricao: String::new(),
                ambiente: AmbSrv::Producao,
                transporte: ModoTransporte::Direto,
                host: "93.184.216.34".to_owned(),
                porta: 22,
                usuario_remoto: "deploy".to_owned(),
                usuario_restrito_ro: true,
                bastion_id: None,
                no_ponte_id: None,
                hostname_access: None,
                cf_access_token_cofre_id: None,
                permitir_destino_privado: false,
                permitir_loopback: false,
                origem_chave: OrigemChave::GeradaCofre,
                chave_cofre_id: "ck_t1".to_owned(),
                chave_publica_openssh: pub_teste.to_owned(),
                pasta_padrao: "/srv/app".to_owned(),
                pastas_permitidas: vec!["/srv/app".to_owned()],
                tuneis_destinos_permitidos: Vec::new(),
                tags: Vec::new(),
                visibilidade_pessoas: VisibilidadePessoas::Autorizados,
                intervalo_sonda_s: 0,
                impressao_digital_sha256: None,
                host_key_algoritmo: None,
            },
            "ana@exemplo.com",
            agora,
            false,
        )
        .await
        .unwrap();
    }

    // Semeia funcionários reais: @dev-bot, @suporte-nota, @dev-piloto-pixel, @chefe.
    let mut fids = HashMap::new();
    for (slug, nome) in [
        ("dev-bot", "Dev Bot do Afiliado"),
        ("suporte-nota", "Suporte Nota"),
        ("dev-piloto-pixel", "Dev Piloto Pixel"),
        ("chefe", "Chefe"),
    ] {
        let fid: i64 = sqlx::query_scalar(
            "INSERT INTO funcionarios (slug, nome, ativo, criado_em, atualizado_em) \
             VALUES (?1, ?2, 1, ?3, ?3) RETURNING id",
        )
        .bind(slug)
        .bind(nome)
        .bind(agora * 1000)
        .fetch_one(nucleo)
        .await
        .unwrap();
        fids.insert(slug, fid);
    }

    // @dev-bot já tem operar_com_aprovacao em bot-pg-sp, mas NÃO tem em kvm4.
    sqlx::query(
        "INSERT INTO servidores_ssh_permissoes \
            (servidor_id, funcionario_id, nivel_permissao, pastas_permitidas_json, \
             comandos_negados_extra_json, atualizado_por, atualizado_em) \
         VALUES ('srv_botpg0000000000000000002', ?1, 'operar_com_aprovacao', '[]', '[]', \
                 'ana@exemplo.com', ?2)",
    )
    .bind(fids["dev-bot"])
    .bind(agora)
    .execute(nucleo)
    .await
    .unwrap();

    // Conversas de @dev-bot e @chefe.
    sqlx::query(
        "INSERT INTO conversas (id, email, agente, funcionario_id, titulo, estado, sessao, \
            area_trabalho, aberta, criado_em, atualizado_em) \
         VALUES (8801, ?1, 'dev-bot', ?2, 'Mescla', 'ativa', 'ses-8801', 'trabalho', 1, ?3, ?3), \
                (8802, ?1, 'chefe', ?4, 'Pixel', 'ativa', 'ses-8802', 'trabalho', 1, ?3, ?3)",
    )
    .bind(&ana_email)
    .bind(fids["dev-bot"])
    .bind(agora * 1000)
    .bind(fids["chefe"])
    .execute(nucleo)
    .await
    .unwrap();

    // Dúvida 1 (molde #102631): cita kvm4 + bot-pg-sp + @dev-bot + @suporte-nota + e-mail.
    let d1: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, titulo, area_trabalho, criado_em) \
         VALUES (?1, 8801, ?2, '[\"Já salvei @dev-bot na kvm4\"]', 'Permissão kvm4', 'trabalho', ?3) RETURNING id",
    )
    .bind(&ana_email)
    .bind(
        "Conferi agora (orq.servidor.listar() e servidores_ssh_permissoes) e a permissão da kvm4 \
         ainda não apareceu salva para o @dev-bot — só bot-pg-sp está liberado. \
         Em Funcionários, mude @dev-bot para operar_com_aprovacao e salve. \
         Depois aviso o @suporte-nota sobre romariosousaadm@gmail.com.",
    )
    .bind(agora * 1000)
    .fetch_one(nucleo)
    .await
    .unwrap();

    // Dúvida 2 (molde #102586): @chefe pedindo acesso READ ONLY na kvm4 para @dev-piloto-pixel.
    let d2: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, titulo, area_trabalho, criado_em) \
         VALUES (?1, 8802, ?2, '[\"Liberar\"]', 'Acesso kvm4', 'trabalho', ?3) RETURNING id",
    )
    .bind(&ana_email)
    .bind(
        "A kvm4 ainda não aparece em orq.servidor para o @dev-piloto-pixel. \
         Você pode liberar a kvm4 no Orquestrador para o @dev-piloto-pixel rodar o comando READ ONLY.",
    )
    .bind(agora * 1000)
    .fetch_one(nucleo)
    .await
    .unwrap();

    // Dúvida 3 (sem intenção de permissão): cita kvm4 mas não pede acesso -> zero sugestões.
    let d3: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, titulo, area_trabalho, criado_em) \
         VALUES (?1, 8801, 'O backup da kvm4 terminou hoje cedo. Posso encerrar o chamado?', \
                 '[\"Sim\"]', 'Backup', 'trabalho', ?2) RETURNING id",
    )
    .bind(&ana_email)
    .bind(agora * 1000)
    .fetch_one(nucleo)
    .await
    .unwrap();

    let auth_ana = bearer(TOKEN_ANA);
    let r = req(
        p,
        "GET",
        "/api/v1/por-ti/duvidas",
        &[("Authorization", auth_ana.as_str()), ("Origin", ORIGEM_OK)],
        "",
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let lista = r.json()["duvidas"].as_array().unwrap().clone();

    let j1 = lista.iter().find(|x| x["id"] == d1.to_string()).unwrap();
    let p1 = j1["permissoes_vinculadas"].as_array().expect("d1 deve ter servidor_acesso");
    assert_eq!(p1.len(), 1, "só kvm4 deve aparecer (bot-pg-sp já está liberado): {p1:?}");
    assert_eq!(p1[0]["tipo"], "servidor_acesso");
    assert_eq!(p1[0]["servidor_slug"], "kvm4");
    assert_eq!(p1[0]["funcionario_slug"], "dev-bot");
    assert_eq!(p1[0]["nivel_atual"], "nenhum");
    assert_eq!(p1[0]["nivel_sugerido"], "operar_com_aprovacao");
    assert_eq!(p1[0]["nivel_acao"], 3);
    assert_eq!(p1[0]["pode_aprovar"], true);

    let j2 = lista.iter().find(|x| x["id"] == d2.to_string()).unwrap();
    let p2 = j2["permissoes_vinculadas"].as_array().expect("d2 deve ter servidor_acesso");
    assert_eq!(p2.len(), 1);
    assert_eq!(p2[0]["servidor_slug"], "kvm4");
    assert_eq!(p2[0]["funcionario_slug"], "dev-piloto-pixel");
    assert_eq!(p2[0]["nivel_sugerido"], "somente_leitura");
    assert_eq!(p2[0]["nivel_acao"], 2);

    let j3 = lista.iter().find(|x| x["id"] == d3.to_string()).unwrap();
    assert!(
        j3.get("permissoes_vinculadas").is_none(),
        "dúvida comum sem intenção de permissão não deve sugerir acesso: {j3:?}"
    );

    // Depois de salvar a permissão da kvm4 para @dev-bot, d1 não sugere mais kvm4.
    sqlx::query(
        "INSERT INTO servidores_ssh_permissoes \
            (servidor_id, funcionario_id, nivel_permissao, pastas_permitidas_json, \
             comandos_negados_extra_json, atualizado_por, atualizado_em) \
         VALUES ('srv_kvm400000000000000000001', ?1, 'operar_com_aprovacao', '[]', '[]', \
                 'ana@exemplo.com', ?2)",
    )
    .bind(fids["dev-bot"])
    .bind(agora)
    .execute(nucleo)
    .await
    .unwrap();

    let r_depois = req(
        p,
        "GET",
        "/api/v1/por-ti/duvidas",
        &[("Authorization", auth_ana.as_str()), ("Origin", ORIGEM_OK)],
        "",
    )
    .await;
    let j1_depois = r_depois.json()["duvidas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == d1.to_string())
        .cloned()
        .unwrap();
    assert!(
        j1_depois.get("permissoes_vinculadas").is_none(),
        "após salvar kvm4 para @dev-bot, sugestão deve sumir: {j1_depois:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duvida_nao_sugere_servidor_acesso_para_servidor_livre_salvo_restricao() {
    let amb = subir().await;
    let p = amb.porta;
    let _ = semear_s24(&amb.srv).await;
    let nucleo = amb.srv.banco.pool_nucleo();
    let agora = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let ana_email = amb
        .srv
        .nucleo()
        .unwrap()
        .areas_srv
        .resolver_identidade_sync("ana@exemplo.com")
        .unwrap()
        .email;

    use nucleo_servidores::dominio::modelo::{
        Ambiente as AmbSrv, CadastroServidorInput, ModoTransporte, OrigemChave, VisibilidadePessoas,
    };
    use nucleo_servidores::dominio::repositorio::RepositorioServidoresSsh;
    let repo = RepositorioServidoresSsh::novo(
        nucleo.clone(),
        amb.srv.banco.pool_eventos().clone(),
    );
    let pub_teste = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForUnitTestOnly00000000000000000000 teste@host";
    repo.criar_servidor(
        &CadastroServidorInput {
            id: "srv_livre000000000000000001".to_owned(),
            slug: "gcp-vps-us1-livre".to_owned(),
            nome: "GCP vps-us1 Livre".to_owned(),
            descricao: String::new(),
            ambiente: AmbSrv::Producao,
            transporte: ModoTransporte::Direto,
            host: "93.184.216.34".to_owned(),
            porta: 22,
            usuario_remoto: "deploy".to_owned(),
            usuario_restrito_ro: false,
            bastion_id: None,
            no_ponte_id: None,
            hostname_access: None,
            cf_access_token_cofre_id: None,
            permitir_destino_privado: false,
            permitir_loopback: false,
            origem_chave: OrigemChave::GeradaCofre,
            chave_cofre_id: "ck_t1".to_owned(),
            chave_publica_openssh: pub_teste.to_owned(),
            pasta_padrao: "/srv/app".to_owned(),
            pastas_permitidas: vec!["/srv/app".to_owned()],
            tuneis_destinos_permitidos: Vec::new(),
            tags: vec!["acesso-livre-agentes".to_owned()],
            visibilidade_pessoas: VisibilidadePessoas::SomenteAdmin,
            intervalo_sonda_s: 0,
            impressao_digital_sha256: None,
            host_key_algoritmo: None,
        },
        "ana@exemplo.com",
        agora,
        false,
    )
    .await
    .unwrap();

    let fid: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios (slug, nome, ativo, criado_em, atualizado_em) \
         VALUES ('dev-infra', 'Dev Infra', 1, ?1, ?1) RETURNING id",
    )
    .bind(agora * 1000)
    .fetch_one(nucleo)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO conversas (id, email, agente, funcionario_id, titulo, estado, sessao, \
            area_trabalho, aberta, criado_em, atualizado_em) \
         VALUES (8899, ?1, 'dev-infra', ?2, 'Infra', 'ativa', 'ses-8899', 'trabalho', 1, ?3, ?3)",
    )
    .bind(&ana_email)
    .bind(fid)
    .bind(agora * 1000)
    .execute(nucleo)
    .await
    .unwrap();

    // Dúvida cita o slug do servidor livre + pistas de intenção ("não aparece", "orq.servidor", "liberar"):
    // como o servidor está em modo livre e não há restrição explícita, o Por ti NÃO injeta cartão falso.
    let d_id: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, titulo, area_trabalho, criado_em) \
         VALUES (?1, 8899, ?2, '[\"Sim\"]', 'Duvida livre', 'trabalho', ?3) RETURNING id",
    )
    .bind(&ana_email)
    .bind(
        "O servidor gcp-vps-us1-livre continua liberado, mas hoje não aparece no orq.servidor para @dev-infra.",
    )
    .bind(agora * 1000)
    .fetch_one(nucleo)
    .await
    .unwrap();

    let auth_ana = bearer(TOKEN_ANA);
    let r1 = req(
        p,
        "GET",
        "/api/v1/por-ti/duvidas",
        &[("Authorization", auth_ana.as_str()), ("Origin", ORIGEM_OK)],
        "",
    )
    .await;
    assert_eq!(r1.status, 200, "{:?}", r1.json());
    let j1 = r1.json()["duvidas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == d_id.to_string())
        .cloned()
        .unwrap();
    assert!(
        j1.get("permissoes_vinculadas").is_none(),
        "servidor livre sem restrição não deve gerar cartão falso servidor_acesso: {j1:?}"
    );

    // Se houver restrição explícita (`somente_leitura`) para `@dev-infra`, o cartão volta a aparecer.
    sqlx::query(
        "INSERT INTO servidores_ssh_permissoes \
            (servidor_id, funcionario_id, nivel_permissao, pastas_permitidas_json, \
             comandos_negados_extra_json, atualizado_por, atualizado_em) \
         VALUES ('srv_livre000000000000000001', ?1, 'somente_leitura', '[]', '[]', \
                 'ana@exemplo.com', ?2)",
    )
    .bind(fid)
    .bind(agora)
    .execute(nucleo)
    .await
    .unwrap();

    let r2 = req(
        p,
        "GET",
        "/api/v1/por-ti/duvidas",
        &[("Authorization", auth_ana.as_str()), ("Origin", ORIGEM_OK)],
        "",
    )
    .await;
    assert_eq!(r2.status, 200, "{:?}", r2.json());
    let j2 = r2.json()["duvidas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == d_id.to_string())
        .cloned()
        .unwrap();
    let p2 = j2["permissoes_vinculadas"]
        .as_array()
        .expect("com restrição explícita somente_leitura, sugestão deve aparecer");
    assert_eq!(p2.len(), 1);
    assert_eq!(p2[0]["tipo"], "servidor_acesso");
    assert_eq!(p2[0]["servidor_slug"], "gcp-vps-us1-livre");
    assert_eq!(p2[0]["nivel_atual"], "somente_leitura");
    assert_eq!(p2[0]["nivel_sugerido"], "operar_com_aprovacao");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s24_sem_limite_10min_e_autorizar_responde_duvida_vinculada_automaticamente() {
    use nucleo_servidores::dominio::modelo::{NivelAcao, OperacaoS24};
    use nucleo_servidores::dominio::repositorio::{NovoPedidoS24Input, RepositorioServidoresSsh};

    let amb = subir().await;
    let p = amb.porta;
    let _ = semear_s24(&amb.srv).await;
    let nucleo = amb.srv.banco.pool_nucleo();
    let agora = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let ana_email = amb
        .srv
        .nucleo()
        .unwrap()
        .areas_srv
        .resolver_identidade_sync("ana@exemplo.com")
        .unwrap()
        .email;

    // Semeia as conversas usadas pelas dúvidas do teste.
    for (cid, titulo, ses) in [
        (7719_i64, "Teste S-24 citado", "ses-7719"),
        (7720_i64, "Teste S-24 avulso", "ses-7720"),
    ] {
        sqlx::query(
            "INSERT INTO conversas (id, email, agente, titulo, estado, sessao, area_trabalho, aberta, criado_em, atualizado_em) \
             VALUES (?1, ?2, 'dev-bot', ?3, 'ativa', ?4, 'trabalho', 1, ?5, ?5)",
        )
        .bind(cid)
        .bind(&ana_email)
        .bind(titulo)
        .bind(ses)
        .bind(agora * 1000)
        .execute(nucleo)
        .await
        .unwrap();
    }

    // 1) Migração 119 permite TTL muito além de 600 s (TTL_PEDIDO_S24_S = 10 anos).
    let repo = RepositorioServidoresSsh::novo(
        nucleo.clone(),
        amb.srv.banco.pool_eventos().clone(),
    );
    let criado_ha_3h = agora - 3 * 3_600;
    let sp_citado = repo
        .criar_pedido_s24(
            &NovoPedidoS24Input {
                pedido_id: "sp24_0123456789abcdef0000119".to_owned(),
                servidor_id: "srv_0123456789abcdef0123456a".to_owned(),
                dono_sessao: "ana@exemplo.com".to_owned(),
                sessao_id: "conversa:7719".to_owned(),
                turno_id: String::new(),
                funcionario_id: None,
                rotina_id: String::new(),
                operacao: OperacaoS24::TunelFechar,
                carga_canonica_json: "{\"tunel_id\":\"tnl_sem_limite_01\"}".to_owned(),
                conteudo_cru: "tnl_sem_limite_01".to_owned(),
                caminhos: Vec::new(),
                conteudo_sha256: String::new(),
                snapshot_local_rel: String::new(),
                tamanho_payload_sftp_bytes: None,
                motivos: vec!["contaminado_a4".to_owned()],
                nivel_acao: NivelAcao::Nivel2,
                contaminado_a4: true,
                resumo_hmac: RESUMO_64.to_owned(),
                sinais_texto_json: "[]".to_owned(),
                mascarado: false,
                ttl_s: servico::servidores_rotas::TTL_PEDIDO_S24_S,
            },
            criado_ha_3h,
        )
        .await
        .expect("migração 119 deve aceitar TTL de 10 anos");
    assert!(
        sp_citado.vence_em > agora + 365 * 86_400,
        "pedido criado há 3 h não deve expirar em 10 min"
    );

    let sp_avulso = repo
        .criar_pedido_s24(
            &NovoPedidoS24Input {
                pedido_id: "sp24_0123456789abcdef0000120".to_owned(),
                servidor_id: "srv_0123456789abcdef0123456a".to_owned(),
                dono_sessao: "ana@exemplo.com".to_owned(),
                sessao_id: "conversa:7720".to_owned(),
                turno_id: String::new(),
                funcionario_id: None,
                rotina_id: String::new(),
                operacao: OperacaoS24::TunelFechar,
                carga_canonica_json: "{\"tunel_id\":\"tnl_avulso_01\"}".to_owned(),
                conteudo_cru: "tnl_avulso_01".to_owned(),
                caminhos: Vec::new(),
                conteudo_sha256: String::new(),
                snapshot_local_rel: String::new(),
                tamanho_payload_sftp_bytes: None,
                motivos: vec!["contaminado_a4".to_owned()],
                nivel_acao: NivelAcao::Nivel2,
                contaminado_a4: true,
                resumo_hmac: RESUMO_64.to_owned(),
                sinais_texto_json: "[]".to_owned(),
                mascarado: false,
                ttl_s: servico::servidores_rotas::TTL_PEDIDO_S24_S,
            },
            criado_ha_3h,
        )
        .await
        .unwrap();

    let duv_citada: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, titulo, area_trabalho, criado_em) \
         VALUES (?1, 7719, ?2, '[\"Aprovar\"]', 'Aprovar S-24', 'trabalho', ?3) RETURNING id",
    )
    .bind(&ana_email)
    .bind(format!("Aprove {} para continuar.", sp_citado.pedido_id))
    .bind(agora * 1000)
    .fetch_one(nucleo)
    .await
    .unwrap();

    let duv_nao_relacionada: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, titulo, area_trabalho, criado_em) \
         VALUES (?1, 7720, 'Qual plano escolher?', '[\"Plano A\",\"Plano B\"]', 'Escolha de plano', 'trabalho', ?2) RETURNING id",
    )
    .bind(&ana_email)
    .bind(agora * 1000)
    .fetch_one(nucleo)
    .await
    .unwrap();

    // 2) Aprovar sp_citado SEM passar duvida_id (como em Por ti › Envios / Permissões)
    // responde automaticamente a duv_citada mesmo 3 h após a criação (sem vencer em 10 min).
    amb.srv.avisar_persistido(
        "permissao.pedida",
        json!({"pedido": &sp_citado.pedido_id}),
        "ana@exemplo.com",
        "",
    );
    amb.srv.registrar_seq_entregue("ana@exemplo.com", 1);
    let auth = bearer(TOKEN_ANA);
    let r = req(
        p,
        "POST",
        &format!("/api/v1/permissoes/{}/responder", sp_citado.pedido_id),
        &[
            ("Authorization", auth.as_str()),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", chave_nova().as_str()),
        ],
        &json!({
            "opcao": "permitir",
            "resumo": RESUMO_64,
            "origem_entrada": "app",
            "visto_ate_evento_id": "g1:1"
        })
        .to_string(),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let j = r.json();
    assert_eq!(j["situacao"], "aplicada");
    assert_eq!(j["duvida_respondida"], true);
    assert_eq!(j["duvida_id"], duv_citada);

    let est_citada: String = sqlx::query_scalar("SELECT estado FROM duvidas WHERE id = ?1")
        .bind(duv_citada)
        .fetch_one(nucleo)
        .await
        .unwrap();
    assert_eq!(est_citada, "respondida");

    // 3) Aprovar sp_avulso NÃO fecha a dúvida de múltipla escolha que não cita sp_avulso.
    let r2 = req(
        p,
        "POST",
        &format!("/api/v1/permissoes/{}/responder", sp_avulso.pedido_id),
        &[
            ("Authorization", auth.as_str()),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", chave_nova().as_str()),
        ],
        &json!({
            "opcao": "permitir",
            "resumo": RESUMO_64,
            "origem_entrada": "app",
            "visto_ate_evento_id": "g1:1"
        })
        .to_string(),
    )
    .await;
    assert_eq!(r2.status, 200, "{:?}", r2.json());
    assert_eq!(r2.json()["situacao"], "aplicada");
    assert!(r2.json().get("duvida_respondida").is_none());

    let est_nao_rel: String = sqlx::query_scalar("SELECT estado FROM duvidas WHERE id = ?1")
        .bind(duv_nao_relacionada)
        .fetch_one(nucleo)
        .await
        .unwrap();
    assert_eq!(est_nao_rel, "aberta", "dúvida não relacionada deve continuar aberta");
}

#[tokio::test]
async fn cf_access_service_token_wire_cofre_api_sem_vazamento() {
    use nucleo_equipe::c3::autenticacao_2fa::PedidoConfirmarDesafio;
    use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
    use nucleo_equipe::c3::{
        EscopoAcesso, EstadoConta, PapelContaS4, TipoAtor as TipoAtorC3, TipoDesafioConfirmacao,
    };
    use nucleo_fundacao::cofre::EscopoCofre;

    let amb = subir().await;
    let p = amb.porta;
    let pool = amb.srv.banco.pool_nucleo();
    semear_conta_ana(&amb.srv).await;

    // Semeia cofre local `time` + Service Token válido cifrado (HKDF v2) + segredo inválido (canário).
    sqlx::query(
        "INSERT INTO cofres_externos (id, nome, provedor, escopo, dono_pessoa, prioridade, \
           credencial_enc, estado, cofres_visiveis_json, criado_por, criado_em, atualizado_em, etag) \
         VALUES ('cofre_cf_time', 'Cofre Time', 'local_hkdf', 'time', NULL, 100, NULL, 'ativo', \
           '[]', 'ana@exemplo.com', 1700000000, 1700000000, 'etag_cf_time') \
         ON CONFLICT(id) DO NOTHING",
    )
    .execute(pool)
    .await
    .unwrap();

    let canario_id = "0123456789abcdef0123456789abcdef.access";
    let canario_sec = "segredoCfAccessWireCanario20261223xyz9876543210";
    let tok_json = format!(r#"{{"client_id":"{canario_id}","client_secret":"{canario_sec}"}}"#);
    let ec_time = EscopoCofre::Time("_".to_owned());
    let enc_ok = amb
        .srv
        .agentes
        .cofre
        .cifrar_no_escopo(&ec_time, &tok_json)
        .unwrap();
    let enc_invalido = amb
        .srv
        .agentes
        .cofre
        .cifrar_no_escopo(&ec_time, "texto-quebrado-canarioInvalido99999")
        .unwrap();

    for (id, nome, enc) in [
        ("chv_cf_ok_01", "CF_ACCESS_OK", enc_ok),
        ("chv_cf_inv_01", "CF_ACCESS_INV", enc_invalido),
    ] {
        sqlx::query(
            "INSERT INTO chaves_cofre (id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, \
               valor_enc, sufixo_mascarado, servico, finalidade, expira_em, criado_por, criado_em, \
               rotacionado_em, etag) \
             VALUES (?1, ?2, 'time', '_', 'cofre_cf_time', 'secreto_local', ?3, '…cf', \
               'cloudflare_access', 'servidor_ssh', NULL, 'ana@exemplo.com', 1700000000, 1700000000, ?1)",
        )
        .bind(id)
        .bind(nome)
        .bind(&enc)
        .execute(pool)
        .await
        .unwrap();
    }

    let auth = bearer(TOKEN_ANA);
    let texto = |r: &Resp| String::from_utf8_lossy(&r.corpo).into_owned();
    fn hdr<'a>(auth: &'a str, k: &'a str) -> [(&'static str, &'a str); 4] {
        [
            ("Authorization", auth),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", k),
        ]
    }
    fn hdr_n3<'a>(auth: &'a str, k: &'a str, d: &'a str) -> [(&'static str, &'a str); 5] {
        [
            ("Authorization", auth),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", k),
            ("X-Nucleo-Desafio-N3", d),
        ]
    }
    let n3_ana = |acao_codigo: &'static str, alvo: Value| {
        let srv = Arc::clone(&amb.srv);
        let auth_s = auth.clone();
        async move {
            let rd = req(
                p,
                "POST",
                "/api/v1/auth/nivel3/desafios",
                &[
                    ("Authorization", auth_s.as_str()),
                    ("Origin", ORIGEM_OK),
                    ("X-Nucleo-Acao", "1"),
                ],
                &json!({ "acao_codigo": acao_codigo, "alvo": alvo }).to_string(),
            )
            .await;
            assert_eq!(rd.status, 200, "criar desafio n3: {}", String::from_utf8_lossy(&rd.corpo));
            let did = rd.json()["desafio_id"].as_str().unwrap().to_owned();
            let (acao_bd, resumo): (String, String) = sqlx::query_as(
                "SELECT acao_codigo, resumo_canonico_json FROM auth_desafios WHERE id = ?1",
            )
            .bind(&did)
            .fetch_one(srv.banco.pool_nucleo())
            .await
            .unwrap();
            let conta = EstadoContaAuth {
                pessoa: "ana@exemplo.com".to_owned(),
                tipo_ator: TipoAtorC3::Pessoa,
                papel: PapelContaS4::Administrador,
                escopo_acesso: EscopoAcesso::Completo,
                estado: EstadoConta::Ativa,
                versao_seguranca: 1,
                epoca_seguranca_global: 0,
                epoca_aparelhos: 0,
                totp_ativo: false,
                tem_passkey: true,
            };
            let nucleo = srv.nucleo().expect("nucleo ativo");
            let agora = servico::util::agora_unix();
            let dom = nucleo
                .c3
                .confirmar_e_consumir_desafio_confirmacao(
                    &did,
                    &PedidoConfirmarDesafio {
                        tipo_exigido: TipoDesafioConfirmacao::AdminNivel3,
                        conta: &conta,
                        eh_cookie_web: true,
                        escopo_aparelho: None,
                        acao_codigo_esperado: &acao_bd,
                        resumo_canonico_esperado: &resumo,
                        metodo: MetodoConfirmacao::Passkey { uv: true, up: true },
                        em_primeiro_plano: true,
                        agora_s: agora,
                    },
                )
                .await
                .expect("confirmar desafio n3");
            servico::i2_comum::guardar_confirmacao(nucleo, &dom, agora)
                .expect("guardar confirmacao n3");
            did
        }
    };

    // 0) A1: POST /api/v1/servidores (mesmo desenvolvimento) e testar-chave com cf_access_token_cofre_id
    //    EXIGEM Nível 3 — sem desafio devolvem 403 auth.nivel3_obrigatorio antes de consultar o Cofre.
    let k0a = chave_nova();
    let r0a = req(
        p,
        "POST",
        "/api/v1/servidores",
        &hdr(&auth, &k0a),
        &json!({
            "nome": "Tunnel Sem N3",
            "slug": "tunnel-sem-n3",
            "ambiente": "desenvolvimento",
            "transporte": "cloudflared_access",
            "host": "ssh-atacante.exemplo.com",
            "hostname_access": "ssh-atacante.exemplo.com",
            "cf_access_token_cofre_id": "chv_cf_ok_01",
            "usuario_remoto": "operador",
            "origem_chave": "gerada_cofre",
            "cofre_destino_id": "cofre_cf_time"
        })
        .to_string(),
    )
    .await;
    assert_eq!(r0a.status, 403, "POST com cf_access sem N3: {}", texto(&r0a));
    assert_eq!(r0a.codigo(), "auth.nivel3_obrigatorio");
    assert!(!texto(&r0a).contains(canario_sec));

    for cf_id in ["chv_cf_ok_01", "chv_cf_nao_existe_oraculo"] {
        let k0b = chave_nova();
        let r0b = req(
            p,
            "POST",
            "/api/v1/servidores/testar-chave",
            &hdr(&auth, &k0b),
            &json!({
                "transporte": "cloudflared_access",
                "host": "ssh-atacante.exemplo.com",
                "hostname_access": "ssh-atacante.exemplo.com",
                "cf_access_token_cofre_id": cf_id
            })
            .to_string(),
        )
        .await;
        assert_eq!(
            r0b.status,
            403,
            "testar-chave com cf_access ({cf_id}) sem N3: {}",
            texto(&r0b)
        );
        assert_eq!(r0b.codigo(), "auth.nivel3_obrigatorio");
        assert!(!texto(&r0b).contains(canario_sec));
    }

    // 1) POST /api/v1/servidores com cloudflared_access + Service Token válido + N3 → 201, sem vazar segredo
    let d1 = n3_ana(
        "servidor.cadastrar",
        json!({"alvo": "ssh-privado.exemplo.com", "operacao": "servidor.cadastrar"}),
    )
    .await;
    let k1 = chave_nova();
    let r1 = req(
        p,
        "POST",
        "/api/v1/servidores",
        &hdr_n3(&auth, &k1, &d1),
        &json!({
            "nome": "Tunnel Privado",
            "slug": "tunnel-privado",
            "ambiente": "desenvolvimento",
            "transporte": "cloudflared_access",
            "host": "ssh-privado.exemplo.com",
            "hostname_access": "ssh-privado.exemplo.com",
            "cf_access_token_cofre_id": "chv_cf_ok_01",
            "usuario_remoto": "operador",
            "origem_chave": "gerada_cofre",
            "cofre_destino_id": "cofre_cf_time"
        })
        .to_string(),
    )
    .await;
    assert_eq!(r1.status, 201, "POST com Service Token + N3: {}", texto(&r1));
    let t1 = texto(&r1);
    assert!(!t1.contains(canario_id), "resposta vazou client_id");
    assert!(!t1.contains(canario_sec), "resposta vazou client_secret");
    let j1 = r1.json();
    let srv_id = j1["servidor"]["id"].as_str().unwrap().to_owned();
    let etag1 = j1["servidor"]["etag"].as_str().unwrap().to_owned();
    assert_eq!(
        j1["servidor"]["cf_access_token_cofre_id"].as_str(),
        Some("chv_cf_ok_01")
    );

    // 2) GET /api/v1/servidores/{id} e GET /api/v1/servidores/painel expõem só o ID opaco
    for rota in [
        format!("/api/v1/servidores/{srv_id}"),
        "/api/v1/servidores/painel".to_owned(),
    ] {
        let rg = req(p, "GET", &rota, &[("Authorization", auth.as_str())], "").await;
        let tg = texto(&rg);
        assert_eq!(rg.status, 200, "GET {rota}: {tg}");
        assert!(tg.contains("chv_cf_ok_01"), "GET {rota} sem ID opaco");
        assert!(!tg.contains(canario_id), "GET {rota} vazou client_id");
        assert!(!tg.contains(canario_sec), "GET {rota} vazou client_secret");
    }

    // 3) SQLite nunca armazena client_id ou client_secret em servidores_ssh
    let linha_sql: (Option<String>, String) = sqlx::query_as(
        "SELECT cf_access_token_cofre_id, coalesce(ultimo_erro_sanitizado, '') FROM servidores_ssh WHERE id = ?1",
    )
    .bind(&srv_id)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(linha_sql.0.as_deref(), Some("chv_cf_ok_01"));
    assert!(!linha_sql.1.contains(canario_sec));

    // 4) Retrocompatibilidade: cloudflared_access SEM Service Token em desenvolvimento não exige N3
    let k2 = chave_nova();
    let r2 = req(
        p,
        "POST",
        "/api/v1/servidores",
        &hdr(&auth, &k2),
        &json!({
            "nome": "Tunnel Aberto",
            "slug": "tunnel-aberto",
            "ambiente": "desenvolvimento",
            "transporte": "cloudflared_access",
            "host": "ssh-aberto.exemplo.com",
            "hostname_access": "ssh-aberto.exemplo.com",
            "usuario_remoto": "operador",
            "origem_chave": "gerada_cofre",
            "cofre_destino_id": "cofre_cf_time"
        })
        .to_string(),
    )
    .await;
    assert_eq!(r2.status, 201, "POST sem Service Token: {}", texto(&r2));
    assert!(r2.json()["servidor"]["cf_access_token_cofre_id"].is_null());

    // 5) Transporte `direto` com cf_access_token_cofre_id + N3 → 400 servidor.cf_access_token_so_cloudflared
    let d3 = n3_ana(
        "servidor.cadastrar",
        json!({"alvo": "93.184.216.34", "operacao": "servidor.cadastrar"}),
    )
    .await;
    let k3 = chave_nova();
    let r3 = req(
        p,
        "POST",
        "/api/v1/servidores",
        &hdr_n3(&auth, &k3, &d3),
        &json!({
            "nome": "Direto Invalido",
            "slug": "direto-invalido",
            "ambiente": "desenvolvimento",
            "transporte": "direto",
            "host": "93.184.216.34",
            "cf_access_token_cofre_id": "chv_cf_ok_01",
            "usuario_remoto": "operador",
            "origem_chave": "gerada_cofre",
            "cofre_destino_id": "cofre_cf_time"
        })
        .to_string(),
    )
    .await;
    assert_eq!(r3.status, 400, "POST direto com token + N3: {}", texto(&r3));
    assert_eq!(r3.codigo(), "servidor.cf_access_token_so_cloudflared");

    // 6) Segredo malformado no cofre + N3 → 422 servidor.cf_access_token_invalido sem vazar canário
    let d4 = n3_ana(
        "servidor.cadastrar",
        json!({"alvo": "ssh-ruim.exemplo.com", "operacao": "servidor.cadastrar"}),
    )
    .await;
    let k4 = chave_nova();
    let r4 = req(
        p,
        "POST",
        "/api/v1/servidores",
        &hdr_n3(&auth, &k4, &d4),
        &json!({
            "nome": "Token Ruim",
            "slug": "token-ruim",
            "ambiente": "desenvolvimento",
            "transporte": "cloudflared_access",
            "host": "ssh-ruim.exemplo.com",
            "hostname_access": "ssh-ruim.exemplo.com",
            "cf_access_token_cofre_id": "chv_cf_inv_01",
            "usuario_remoto": "operador",
            "origem_chave": "gerada_cofre",
            "cofre_destino_id": "cofre_cf_time"
        })
        .to_string(),
    )
    .await;
    assert_eq!(r4.status, 422, "POST token invalido + N3: {}", texto(&r4));
    assert_eq!(r4.codigo(), "servidor.cf_access_token_invalido");
    assert!(!texto(&r4).contains("canarioInvalido99999"));

    // 7) PATCH em cf_access_token_cofre_id (null ou id inexistente) exige Nível 3 ANTES de consultar Cofre → 403
    for val in [Value::Null, json!("chv_cf_nao_existe_oraculo")] {
        let k5 = chave_nova();
        let r5 = req(
            p,
            "PATCH",
            &format!("/api/v1/servidores/{srv_id}"),
            &hdr(&auth, &k5),
            &json!({
                "etag": etag1,
                "cf_access_token_cofre_id": val
            })
            .to_string(),
        )
        .await;
        assert_eq!(
            r5.status,
            403,
            "PATCH cf_access_token_cofre_id sem N3: {}",
            texto(&r5)
        );
        assert_eq!(r5.codigo(), "auth.nivel3_obrigatorio");
    }

    // 8) POST /api/v1/servidores/testar-chave + N3 valida transporte e token do cofre sem ecoar canário
    let d6 = n3_ana(
        "servidor.testar_chave",
        json!({"alvo": "93.184.216.34", "operacao": "servidor.testar_chave"}),
    )
    .await;
    let k6 = chave_nova();
    let r6 = req(
        p,
        "POST",
        "/api/v1/servidores/testar-chave",
        &hdr_n3(&auth, &k6, &d6),
        &json!({
            "transporte": "direto",
            "host": "93.184.216.34",
            "cf_access_token_cofre_id": "chv_cf_ok_01"
        })
        .to_string(),
    )
    .await;
    assert_eq!(r6.status, 400, "testar-chave direto + N3: {}", texto(&r6));
    assert_eq!(r6.codigo(), "servidor.cf_access_token_so_cloudflared");

    let d7 = n3_ana(
        "servidor.testar_chave",
        json!({"alvo": "ssh-ruim.exemplo.com", "operacao": "servidor.testar_chave"}),
    )
    .await;
    let k7 = chave_nova();
    let r7 = req(
        p,
        "POST",
        "/api/v1/servidores/testar-chave",
        &hdr_n3(&auth, &k7, &d7),
        &json!({
            "transporte": "cloudflared_access",
            "host": "ssh-ruim.exemplo.com",
            "hostname_access": "ssh-ruim.exemplo.com",
            "cf_access_token_cofre_id": "chv_cf_inv_01"
        })
        .to_string(),
    )
    .await;
    assert_eq!(r7.status, 422, "testar-chave token invalido + N3: {}", texto(&r7));
    assert_eq!(r7.codigo(), "servidor.cf_access_token_invalido");
    assert!(!texto(&r7).contains("canarioInvalido99999"));
}

/// Registra um nó falso conectado ao `Srv` e grava todas as chamadas `sessao.enviar` recebidas,
/// permitindo provar que o relatório S-24 foi entregue à conversa sem se perder.
async fn registrar_no_relato_s24(
    srv: &Arc<Srv>,
    no_id: &str,
    dono: &str,
) -> Arc<std::sync::Mutex<Vec<Value>>> {
    use servico::banco::NOS;
    use servico::{Conexao, Saida, travar, util};

    let reg = json!({
        "no": no_id,
        "chave_publica": "kpub-teste-s24-relato",
        "impressao_digital": util::sha256_hex(no_id.as_bytes()),
        "dono": dono,
        "autorizados": [],
        "estado": "ativo",
        "maquina": format!("maq-{no_id}"),
        "usuario": "ana",
        "criado_em": util::agora(),
    });
    srv.banco.gravar(NOS, no_id, &reg).unwrap();
    servico::agentes_contas::garantir_no_em_nos_usuarios_so(srv, no_id)
        .await
        .unwrap();

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let (_ftx, frx) = watch::channel(false);
    let con = Arc::new(Conexao {
        no: no_id.to_owned(),
        geracao: 1,
        saida: tx,
        pendentes: Default::default(),
        fechada: frx,
        compativel: true,
    });
    travar(&srv.conexoes).insert(no_id.to_owned(), con.clone());

    let log: Arc<std::sync::Mutex<Vec<Value>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log_c = Arc::clone(&log);
    let con_c = Arc::clone(&con);
    tokio::spawn(async move {
        let _keep = _ftx;
        while let Some(msg) = rx.recv().await {
            if let Saida::Texto(txt) = msg
                && let Ok(v) = serde_json::from_str::<Value>(&txt)
            {
                log_c.lock().unwrap().push(v.clone());
                let id = v["id"].as_str().unwrap_or_default().to_owned();
                let envelope = json!({
                    "v": 1,
                    "tipo": "resposta",
                    "id": id,
                    "ok": true,
                    "resultado": { "ok": true, "situacao": "enviado" },
                });
                if let Some(p) = travar(&con_c.pendentes).remove(&id) {
                    let _ = p.resposta.send(envelope);
                }
            }
        }
    });
    log
}

fn registrar_sessao_relato_s24(srv: &Srv, no_id: &str, sessao_id: &str, dono: &str) {
    use servico::banco::SESSOES;
    srv.banco
        .gravar(
            SESSOES,
            sessao_id,
            &json!({
                "sessao": sessao_id,
                "no": no_id,
                "dono_sessao": dono,
                "area": "trabalho",
                "titulo": "Conversa S-24",
                "pasta": "/tmp",
                "agente": "claude",
                "perfil": "padrao",
                "estado": "ativa",
                "criada_em": "2026-12-25T17:00:00Z",
                "ultima_atividade": "2026-12-25T17:10:00Z",
            }),
        )
        .unwrap();
}

/// Regressão de 25/12 (`corppane-s24-fecha-duvida-20261225`, casos `#102913`, `#102917` e `#102952`):
/// 1) Pergunta com 2+ opções que não cita o pedido nunca fecha pelo relatório (nem na aprovação
///    bem-sucedida, nem na falha, nem na negação);
/// 2) Execução que falha (`servidor.tunel_uds_indisponivel`) nunca fecha pergunta nenhuma,
///    nem quando a dúvida cita o pedido ou vem sem `duvida_id`;
/// 3) Em todos esses casos (e em "Só aprovar"), o relatório vai à conversa via `sessao.enviar`
///    e não se perde.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s24_casos_25_12_falha_e_duvida_multipla_nao_fecham_pergunta_e_entregam_na_conversa() {
    use nucleo_servidores::dominio::modelo::{NivelAcao, OperacaoS24};
    use nucleo_servidores::dominio::repositorio::{NovoPedidoS24Input, RepositorioServidoresSsh};

    let amb = subir().await;
    let p = amb.porta;
    let _ = semear_s24(&amb.srv).await;
    let nucleo = amb.srv.banco.pool_nucleo();
    let agora = servico::util::agora_unix();
    let ana_email = amb
        .srv
        .nucleo()
        .unwrap()
        .areas_srv
        .resolver_identidade_sync("ana@exemplo.com")
        .unwrap()
        .email;

    let log_no = registrar_no_relato_s24(&amb.srv, "no-s24-relato", "ana@exemplo.com").await;
    for (cid, ses, titulo) in [
        (104_762_i64, "ses-104762", "Super App Nerd Ofertas"),
        (105_024_i64, "ses-105024", "Conexão OAuth Claude"),
    ] {
        sqlx::query(
            "INSERT INTO conversas (id, email, agente, titulo, estado, sessao, area_trabalho, aberta, criado_em, atualizado_em) \
             VALUES (?1, ?2, 'dev-infra', ?3, 'ativa', ?4, 'trabalho', 1, ?5, ?5)",
        )
        .bind(cid)
        .bind(&ana_email)
        .bind(titulo)
        .bind(ses)
        .bind(agora * 1000)
        .execute(nucleo)
        .await
        .unwrap();
        registrar_sessao_relato_s24(&amb.srv, "no-s24-relato", ses, "ana@exemplo.com");
    }

    amb.srv.avisar_persistido(
        "permissao.pedida",
        json!({"pedido": "sp24_12564a4b1dc4f8f008ed29a2"}),
        "ana@exemplo.com",
        "",
    );
    amb.srv.registrar_seq_entregue("ana@exemplo.com", 1);

    let repo = RepositorioServidoresSsh::novo(
        nucleo.clone(),
        amb.srv.banco.pool_eventos().clone(),
    );
    let criar_pedido = |id: &str, cid: i64, op: OperacaoS24, carga: &str, cru: &str| {
        let repo = &repo;
        let id = id.to_owned();
        let carga = carga.to_owned();
        let cru = cru.to_owned();
        async move {
            repo.criar_pedido_s24(
                &NovoPedidoS24Input {
                    pedido_id: id,
                    servidor_id: "srv_0123456789abcdef0123456a".to_owned(),
                    dono_sessao: "ana@exemplo.com".to_owned(),
                    sessao_id: format!("conversa:{cid}"),
                    turno_id: String::new(),
                    funcionario_id: None,
                    rotina_id: String::new(),
                    operacao: op,
                    carga_canonica_json: carga,
                    conteudo_cru: cru,
                    caminhos: Vec::new(),
                    conteudo_sha256: String::new(),
                    snapshot_local_rel: String::new(),
                    tamanho_payload_sftp_bytes: None,
                    motivos: vec!["contaminado_a4".to_owned()],
                    nivel_acao: NivelAcao::Nivel2,
                    contaminado_a4: true,
                    resumo_hmac: RESUMO_64.to_owned(),
                    sinais_texto_json: "[]".to_owned(),
                    mascarado: false,
                    ttl_s: servico::servidores_rotas::TTL_PEDIDO_S24_S,
                },
                agora,
            )
            .await
            .unwrap()
            .pedido_id
        }
    };

    let responder_ana = |pedido_id: &str, corpo: Value| {
        let auth = bearer(TOKEN_ANA);
        let rota = format!("/api/v1/permissoes/{pedido_id}/responder");
        async move {
            req(
                p,
                "POST",
                &rota,
                &[
                    ("Authorization", auth.as_str()),
                    ("Origin", ORIGEM_OK),
                    ("X-Nucleo-Acao", "1"),
                    ("Idempotency-Key", chave_nova().as_str()),
                ],
                &corpo.to_string(),
            )
            .await
        }
    };

    let envios_para = |sessao: &str, agulha: &str| -> Vec<String> {
        log_no
            .lock()
            .unwrap()
            .iter()
            .filter(|v| {
                v["nome"] == "sessao.enviar"
                    && v["dados"]["sessao"].as_str() == Some(sessao)
                    && v["dados"]["texto"]
                        .as_str()
                        .is_some_and(|t| t.contains(agulha))
            })
            .filter_map(|v| v["dados"]["texto"].as_str().map(ToOwned::to_owned))
            .collect()
    };

    let ler_duvida = |did: i64| async move {
        sqlx::query_as::<_, (String, String)>(
            "SELECT estado, COALESCE(resposta, '') FROM duvidas WHERE id = ?1",
        )
        .bind(did)
        .fetch_one(nucleo)
        .await
        .unwrap()
    };

    // 1) Caso #102913 (Super App): dúvida com 3 opções sem citar o pedido + tunel_abrir falhando
    //    com `servidor.tunel_uds_indisponivel` (sem `uid_so` em auth_contas).
    let sp_102913 = criar_pedido(
        "sp24_12564a4b1dc4f8f008ed29a2",
        104_762,
        OperacaoS24::TunelAbrir,
        "{\"host_remoto\":\"127.0.0.1\",\"porta_remota\":5433,\"ttl_s\":900,\"descricao\":\"pixel\"}",
        "127.0.0.1:5433 ttl=900",
    )
    .await;
    let duv_102913: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, titulo, area_trabalho, criado_em) \
         VALUES (?1, 104762, 'Posso avançar com o Super App (repo, Worker e aba Subir)?', \
                 '[\"Autorizo criar repo + provisionar BFF\",\"Só criar repo primeiro\",\"Pausar Super App\"]', \
                 'Super App', 'trabalho', ?2) RETURNING id",
    )
    .bind(&ana_email)
    .bind(agora * 1000)
    .fetch_one(nucleo)
    .await
    .unwrap();

    let r1 = responder_ana(
        &sp_102913,
        json!({
            "opcao": "permitir",
            "resumo": RESUMO_64,
            "origem_entrada": "app",
            "visto_ate_evento_id": "g1:1",
            "duvida_id": duv_102913,
            "responder_duvida": true
        }),
    )
    .await;
    assert_eq!(r1.status, 200, "{:?}", r1.json());
    let j1 = r1.json();
    assert_eq!(j1["situacao"], "aplicada");
    assert_eq!(j1["resultado"]["ok"], false);
    assert_eq!(j1["resultado"]["codigo"], "servidor.tunel_uds_indisponivel");
    assert_eq!(j1["duvida_respondida"], false);
    assert!(j1.get("duvida_id").is_none());
    assert!(j1["duvida_erro"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(
        ler_duvida(duv_102913).await,
        ("aberta".to_owned(), String::new()),
        "#102913 não pode fechar com falha do túnel"
    );
    let env1 = envios_para("ses-104762", &sp_102913);
    assert_eq!(env1.len(), 1, "relato de falha deve ir à conversa");
    assert!(env1[0].contains("servidor.tunel_uds_indisponivel"));

    // 2) Caso #102917 (OAuth Claude): dúvida com 2 opções sem citar o pedido + tunel_abrir falhando.
    let sp_102917 = criar_pedido(
        "sp24_8c177a6558e5136f3a03e299",
        105_024,
        OperacaoS24::TunelAbrir,
        "{\"host_remoto\":\"127.0.0.1\",\"porta_remota\":5432,\"ttl_s\":180,\"descricao\":\"pg\"}",
        "127.0.0.1:5432 ttl=180",
    )
    .await;
    let duv_102917: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, titulo, area_trabalho, criado_em) \
         VALUES (?1, 105024, 'A conexão OAuth do Claude deve sobreviver ao logout?', \
                 '[\"Manter sessão viva\",\"Deixar offline_access sobreviver\"]', \
                 'OAuth Claude', 'trabalho', ?2) RETURNING id",
    )
    .bind(&ana_email)
    .bind(agora * 1000)
    .fetch_one(nucleo)
    .await
    .unwrap();

    let r2 = responder_ana(
        &sp_102917,
        json!({
            "opcao": "permitir",
            "resumo": RESUMO_64,
            "origem_entrada": "app",
            "visto_ate_evento_id": "g1:1",
            "duvida_id": duv_102917,
            "responder_duvida": true
        }),
    )
    .await;
    assert_eq!(r2.status, 200, "{:?}", r2.json());
    assert_eq!(r2.json()["duvida_respondida"], false);
    assert_eq!(
        ler_duvida(duv_102917).await,
        ("aberta".to_owned(), String::new()),
        "#102917 não pode fechar com falha do túnel"
    );
    assert_eq!(envios_para("ses-105024", &sp_102917).len(), 1);

    // 3) Regra 2 isolada: mesmo quando a dúvida TEM 1 opção e CITA explicitamente o pedido,
    //    execução que falha NUNCA fecha a pergunta (tanto via cartão com duvida_id quanto via Envios sem duvida_id).
    let sp_falha_cartao = criar_pedido(
        "sp24_falhacartao0000000000001",
        105_024,
        OperacaoS24::TunelAbrir,
        "{\"host_remoto\":\"127.0.0.1\",\"porta_remota\":5432,\"ttl_s\":180,\"descricao\":\"pg\"}",
        "127.0.0.1:5432 ttl=180",
    )
    .await;
    let duv_falha_cartao: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, titulo, area_trabalho, criado_em) \
         VALUES (?1, 105024, ?2, '[\"Já aprovei\"]', 'Abrir túnel citado', 'trabalho', ?3) RETURNING id",
    )
    .bind(&ana_email)
    .bind(format!("Aprove {sp_falha_cartao} para abrir o túnel."))
    .bind(agora * 1000)
    .fetch_one(nucleo)
    .await
    .unwrap();
    let r3a = responder_ana(
        &sp_falha_cartao,
        json!({
            "opcao": "permitir",
            "resumo": RESUMO_64,
            "origem_entrada": "app",
            "visto_ate_evento_id": "g1:1",
            "duvida_id": duv_falha_cartao,
            "responder_duvida": true
        }),
    )
    .await;
    assert_eq!(r3a.status, 200, "{:?}", r3a.json());
    assert_eq!(r3a.json()["duvida_respondida"], false);
    assert_eq!(
        ler_duvida(duv_falha_cartao).await,
        ("aberta".to_owned(), String::new()),
        "falha nunca fecha dúvida mesmo quando citada + responder_duvida=true"
    );
    assert_eq!(envios_para("ses-105024", &sp_falha_cartao).len(), 1);

    let sp_falha_envios = criar_pedido(
        "sp24_falhaenvios0000000000002",
        105_024,
        OperacaoS24::TunelAbrir,
        "{\"host_remoto\":\"127.0.0.1\",\"porta_remota\":5432,\"ttl_s\":180,\"descricao\":\"pg\"}",
        "127.0.0.1:5432 ttl=180",
    )
    .await;
    let duv_falha_envios: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, titulo, area_trabalho, criado_em) \
         VALUES (?1, 105024, ?2, '[\"Já aprovei\"]', 'Abrir túnel citado 2', 'trabalho', ?3) RETURNING id",
    )
    .bind(&ana_email)
    .bind(format!("Aprove {sp_falha_envios} em Envios."))
    .bind(agora * 1000)
    .fetch_one(nucleo)
    .await
    .unwrap();
    let r3b = responder_ana(
        &sp_falha_envios,
        json!({
            "opcao": "permitir",
            "resumo": RESUMO_64,
            "origem_entrada": "app",
            "visto_ate_evento_id": "g1:1"
        }),
    )
    .await;
    assert_eq!(r3b.status, 200, "{:?}", r3b.json());
    assert!(r3b.json().get("duvida_respondida").is_none());
    assert_eq!(
        ler_duvida(duv_falha_envios).await,
        ("aberta".to_owned(), String::new()),
        "falha sem duvida_id nunca fecha dúvida citada"
    );
    assert_eq!(envios_para("ses-105024", &sp_falha_envios).len(), 1);

    // 4) Regra 1 isolada (execução BEM-SUCEDIDA e negação): dúvida molde #102952 (3 opções,
    //    cita o pedido ANTIGO sp24_8c177..., mas NÃO cita o pedido novo aprovado).
    let duv_102952: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, titulo, area_trabalho, criado_em) \
         VALUES (?1, 105024, ?2, \
                 '[\"Não: manter sessão viva\",\"Sim (recomendado): valer até desconectar\",\"Sim: quero ver antes\"]', \
                 'Reabertura #102917', 'trabalho', ?3) RETURNING id",
    )
    .bind(&ana_email)
    .bind(format!(
        "Reabertura da #102917 (fechou no pedido antigo {sp_102917}). Posso fazer a conexão valer até desconectar?"
    ))
    .bind(agora * 1000)
    .fetch_one(nucleo)
    .await
    .unwrap();

    // 4a) Aprovar pedido colateral com execução BEM-SUCEDIDA + responder_duvida=true -> NÃO fecha.
    let sp_ok_colat = criar_pedido(
        "sp24_okcolateral0000000000003",
        105_024,
        OperacaoS24::TunelFechar,
        "{\"tunel_id\":\"tnl_colat_ok\"}",
        "tnl_colat_ok",
    )
    .await;
    let r4a = responder_ana(
        &sp_ok_colat,
        json!({
            "opcao": "permitir",
            "resumo": RESUMO_64,
            "origem_entrada": "app",
            "visto_ate_evento_id": "g1:1",
            "duvida_id": duv_102952,
            "responder_duvida": true
        }),
    )
    .await;
    assert_eq!(r4a.status, 200, "{:?}", r4a.json());
    let j4a = r4a.json();
    assert_eq!(j4a["situacao"], "aplicada");
    assert_eq!(j4a["duvida_respondida"], false);
    assert!(j4a.get("duvida_id").is_none());
    assert!(j4a["duvida_erro"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(
        ler_duvida(duv_102952).await,
        ("aberta".to_owned(), String::new()),
        "pergunta de 3 opções que cita só pedido antigo não fecha por pedido colateral bem-sucedido"
    );
    let env4a = envios_para("ses-105024", &sp_ok_colat);
    assert_eq!(env4a.len(), 1, "relato bem-sucedido colateral deve ir à conversa");
    assert!(env4a[0].contains("aprovada e executada na tela"));

    // 4b) Negar pedido colateral com responder_duvida=true na mesma dúvida -> também NÃO fecha.
    let sp_neg_colat = criar_pedido(
        "sp24_negcolateral000000000004",
        105_024,
        OperacaoS24::TunelFechar,
        "{\"tunel_id\":\"tnl_colat_neg\"}",
        "tnl_colat_neg",
    )
    .await;
    let r4b = responder_ana(
        &sp_neg_colat,
        json!({
            "opcao": "negar",
            "resumo": RESUMO_64,
            "duvida_id": duv_102952,
            "responder_duvida": true
        }),
    )
    .await;
    assert_eq!(r4b.status, 200, "{:?}", r4b.json());
    assert_eq!(r4b.json()["situacao"], "negada");
    assert_eq!(r4b.json()["duvida_respondida"], false);
    assert_eq!(
        ler_duvida(duv_102952).await,
        ("aberta".to_owned(), String::new()),
        "negação colateral em dúvida de 3 opções não fecha a pergunta"
    );
    let env4b = envios_para("ses-105024", &sp_neg_colat);
    assert_eq!(env4b.len(), 1);
    assert!(env4b[0].contains("NEGADA"));

    // 4c) "Só aprovar" (duvida_id preenchido, responder_duvida=false): mantém dúvida aberta e
    //     entrega o relato na conversa sem perder.
    let sp_so_aprovar = criar_pedido(
        "sp24_soaprovar000000000000005",
        105_024,
        OperacaoS24::TunelFechar,
        "{\"tunel_id\":\"tnl_so_aprovar\"}",
        "tnl_so_aprovar",
    )
    .await;
    let r4c = responder_ana(
        &sp_so_aprovar,
        json!({
            "opcao": "permitir",
            "resumo": RESUMO_64,
            "origem_entrada": "app",
            "visto_ate_evento_id": "g1:1",
            "duvida_id": duv_102952,
            "responder_duvida": false
        }),
    )
    .await;
    assert_eq!(r4c.status, 200, "{:?}", r4c.json());
    assert!(r4c.json().get("duvida_respondida").is_none());
    assert_eq!(
        ler_duvida(duv_102952).await,
        ("aberta".to_owned(), String::new())
    );
    assert_eq!(
        envios_para("ses-105024", &sp_so_aprovar).len(),
        1,
        "Só aprovar no cartão da dúvida deve entregar o relato na conversa"
    );
}

/// Caso `#102952` (25/12): comando SSH que executou (`ok=true`), mas terminou com `codigo_saida=1`
/// (`sudo: user 'postgres' not found`) ou por sinal NUNCA fecha pergunta nenhuma (nem citada, nem
/// com `responder_duvida=true`); vai apenas para a conversa. Quando termina com `codigo_saida=0`
/// e a pergunta cita o pedido, fecha normalmente.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s24_caso_102952_executar_codigo_saida_nao_zero_nunca_fecha_pergunta() {
    use nucleo_servidores::dominio::modelo::{NivelAcao, OperacaoS24};
    use nucleo_servidores::dominio::repositorio::{NovoPedidoS24Input, RepositorioServidoresSsh};
    use servico::autenticacao::Ator;
    use servico::servidores_rotas::{aplicar_desfecho_s24_para_teste, execucao_s24_bem_sucedida};

    let amb = subir().await;
    let _ = semear_s24(&amb.srv).await;
    let nucleo = amb.srv.banco.pool_nucleo();
    let agora = servico::util::agora_unix();
    let ana_email = amb
        .srv
        .nucleo()
        .unwrap()
        .areas_srv
        .resolver_identidade_sync("ana@exemplo.com")
        .unwrap()
        .email;

    let log_no = registrar_no_relato_s24(&amb.srv, "no-s24-102952", "ana@exemplo.com").await;
    sqlx::query(
        "INSERT INTO conversas (id, email, agente, titulo, estado, sessao, area_trabalho, aberta, criado_em, atualizado_em) \
         VALUES (105024, ?1, 'dev-bot', 'Bot PG SP', 'ativa', 'ses-105024-exec', 'trabalho', 1, ?2, ?2)",
    )
    .bind(&ana_email)
    .bind(agora * 1000)
    .execute(nucleo)
    .await
    .unwrap();
    registrar_sessao_relato_s24(&amb.srv, "no-s24-102952", "ses-105024-exec", "ana@exemplo.com");

    let repo = RepositorioServidoresSsh::novo(
        nucleo.clone(),
        amb.srv.banco.pool_eventos().clone(),
    );
    let pedido_exec = repo
        .criar_pedido_s24(
            &NovoPedidoS24Input {
                pedido_id: "sp24_9de4521d134e416901018715".to_owned(),
                servidor_id: "srv_0123456789abcdef0123456a".to_owned(),
                dono_sessao: "ana@exemplo.com".to_owned(),
                sessao_id: "conversa:105024".to_owned(),
                turno_id: String::new(),
                funcionario_id: None,
                rotina_id: String::new(),
                operacao: OperacaoS24::Executar,
                carga_canonica_json: "{\"comando\":\"sudo -u postgres psql -c 'SELECT 1'\"}".to_owned(),
                conteudo_cru: "sudo -u postgres psql -c 'SELECT 1'".to_owned(),
                caminhos: Vec::new(),
                conteudo_sha256: String::new(),
                snapshot_local_rel: String::new(),
                tamanho_payload_sftp_bytes: None,
                motivos: vec!["comando_privilegiado".to_owned()],
                nivel_acao: NivelAcao::Nivel3,
                contaminado_a4: false,
                resumo_hmac: RESUMO_64.to_owned(),
                sinais_texto_json: "[]".to_owned(),
                mascarado: false,
                ttl_s: servico::servidores_rotas::TTL_PEDIDO_S24_S,
            },
            agora,
        )
        .await
        .unwrap();

    let ator = Ator {
        pessoa: "ana@exemplo.com".to_owned(),
        nome: "Ana".to_owned(),
        papel: Papel::Administrador,
        tipo_ator: TipoAtor::Pessoa,
        escopos: Vec::new(),
    };

    let v_rc1 = json!({
        "ok": true,
        "codigo_saida": 1,
        "sinal": null,
        "duracao_ms": 769,
        "truncado": false,
        "bytes_totais": 32,
        "saida_cercada": "<saida-servidor-remoto servidor=\"bot-pg-sp\" fonte=\"executar.stderr\">\nsudo: user 'postgres' not found\n</saida-servidor-remoto>",
        "sinais_texto": []
    });
    assert!(!execucao_s24_bem_sucedida(OperacaoS24::Executar, true, &v_rc1));

    let duv_102952: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, titulo, area_trabalho, criado_em) \
         VALUES (?1, 105024, 'Posso fazer a conexão valer até desconectar?', \
                 '[\"Não\",\"Sim (recomendado)\",\"Sim, ver antes\"]', \
                 'Reabertura #102917', 'trabalho', ?2) RETURNING id",
    )
    .bind(&ana_email)
    .bind(agora * 1000)
    .fetch_one(nucleo)
    .await
    .unwrap();

    let duv_citada: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, titulo, area_trabalho, criado_em) \
         VALUES (?1, 105024, ?2, '[\"Aprovar comando\",\"Cancelar\"]', \
                 'Rodar diagnóstico SQL', 'trabalho', ?3) RETURNING id",
    )
    .bind(&ana_email)
    .bind(format!(
        "Aprove {} para rodar o diagnóstico SQL no bot-pg-sp.",
        pedido_exec.pedido_id
    ))
    .bind(agora * 1000)
    .fetch_one(nucleo)
    .await
    .unwrap();

    let ler_duvida = |did: i64| async move {
        sqlx::query_as::<_, (String, String)>(
            "SELECT estado, COALESCE(resposta, '') FROM duvidas WHERE id = ?1",
        )
        .bind(did)
        .fetch_one(nucleo)
        .await
        .unwrap()
    };

    // 1) Código de saída 1 no molde #102952 com responder_duvida=true -> não fecha e entrega à conversa.
    let (resp1, did1, err1) = aplicar_desfecho_s24_para_teste(
        &amb.srv,
        &ator,
        &pedido_exec,
        &pedido_exec.pedido_id,
        "bot-pg-sp",
        true,
        true,
        &v_rc1,
        Some(duv_102952),
        true,
        None,
    )
    .await;
    assert_eq!(resp1, Some(false));
    assert_eq!(did1, None);
    assert!(err1.is_some());
    assert_eq!(
        ler_duvida(duv_102952).await,
        ("aberta".to_owned(), String::new())
    );
    {
        let msgs = log_no.lock().unwrap();
        let texto_env = msgs
            .iter()
            .find(|v| v["nome"] == "sessao.enviar" && v["dados"]["sessao"] == "ses-105024-exec")
            .and_then(|v| v["dados"]["texto"].as_str())
            .expect("relato com codigo_saida=1 deve ir para a conversa");
        assert!(texto_env.contains("sp24_9de4521d134e416901018715"));
        assert!(texto_env.contains("código de saída 1"));
        assert!(texto_env.contains("sudo: user 'postgres' not found"));
    }

    // 2) Código de saída 1 em dúvida que CITA o pedido (com duvida_id e sem duvida_id) -> NUNCA fecha.
    let (resp2a, _, _) = aplicar_desfecho_s24_para_teste(
        &amb.srv,
        &ator,
        &pedido_exec,
        &pedido_exec.pedido_id,
        "bot-pg-sp",
        true,
        true,
        &v_rc1,
        Some(duv_citada),
        true,
        None,
    )
    .await;
    assert_eq!(resp2a, Some(false));
    assert_eq!(
        ler_duvida(duv_citada).await,
        ("aberta".to_owned(), String::new())
    );

    let (resp2b, did2b, _) = aplicar_desfecho_s24_para_teste(
        &amb.srv,
        &ator,
        &pedido_exec,
        &pedido_exec.pedido_id,
        "bot-pg-sp",
        true,
        true,
        &v_rc1,
        None,
        false,
        None,
    )
    .await;
    assert_eq!(resp2b, None);
    assert_eq!(did2b, None);
    assert_eq!(
        ler_duvida(duv_citada).await,
        ("aberta".to_owned(), String::new())
    );

    // 3) Comando encerrado por sinal também não fecha a dúvida citada.
    let v_sinal = json!({
        "ok": true,
        "codigo_saida": null,
        "sinal": "KILL",
        "duracao_ms": 150,
        "saida_cercada": ""
    });
    assert!(!execucao_s24_bem_sucedida(OperacaoS24::Executar, true, &v_sinal));
    let (resp3, _, _) = aplicar_desfecho_s24_para_teste(
        &amb.srv,
        &ator,
        &pedido_exec,
        &pedido_exec.pedido_id,
        "bot-pg-sp",
        true,
        true,
        &v_sinal,
        Some(duv_citada),
        true,
        None,
    )
    .await;
    assert_eq!(resp3, Some(false));
    assert_eq!(
        ler_duvida(duv_citada).await,
        ("aberta".to_owned(), String::new())
    );

    // 4) Contraste legítimo: comando com codigo_saida=0 e dúvida que CITA o pedido fecha normalmente.
    let v_rc0 = json!({
        "ok": true,
        "codigo_saida": 0,
        "sinal": null,
        "duracao_ms": 80,
        "saida_cercada": "vivas_total=42"
    });
    assert!(execucao_s24_bem_sucedida(OperacaoS24::Executar, true, &v_rc0));
    let (resp4, did4, err4) = aplicar_desfecho_s24_para_teste(
        &amb.srv,
        &ator,
        &pedido_exec,
        &pedido_exec.pedido_id,
        "bot-pg-sp",
        true,
        true,
        &v_rc0,
        None,
        false,
        None,
    )
    .await;
    assert_eq!(resp4, Some(true));
    assert_eq!(did4, Some(duv_citada));
    assert_eq!(err4, None);
    let (est4, txt4) = ler_duvida(duv_citada).await;
    assert_eq!(est4, "respondida");
    assert!(txt4.contains("vivas_total=42"), "resposta sem saída: {txt4}");
    assert!(txt4.contains("código de saída 0"), "resposta sem rc=0: {txt4}");
    // A dúvida #102952 (não relacionada) continua aberta.
    assert_eq!(
        ler_duvida(duv_102952).await,
        ("aberta".to_owned(), String::new())
    );
}

/// Regressão `corppane-tunel-sem-uid-so-20261225` / `#103381`: em `modo = base`, quando a conta
/// do dono não tem `auth_contas.uid_so`, `servidor_tunel(acao="abrir")` falha na hora com
/// `501 servidor.tunel_uds_indisponivel` orientando `orq_servidor_executar`, sem criar pedido S-24.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s24_tunel_sem_uid_so_falha_antes_de_pedir_aprovacao() {
    use servico::servidores_rotas::{ContextoAgente, chamar_ferramenta};

    let amb = subir().await;
    let _ = semear_s24(&amb.srv).await;
    let pool = amb.srv.banco.pool_nucleo();
    let agora = servico::util::agora_unix();

    // Garante que auth_contas.uid_so de Ana está vazio (estado real de produção em 25–30/12).
    sqlx::query("UPDATE auth_contas SET usuario_so = NULL, uid_so = NULL WHERE lower(pessoa) = 'ana@exemplo.com'")
        .execute(pool)
        .await
        .unwrap();

    // Semeia funcionário + permissão operar_com_aprovacao em web-1 (que normalmente reteria S-24).
    let fid: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios (slug, nome, ativo, criado_em, atualizado_em) \
         VALUES ('dev-bot-tunel', 'Dev Bot', 1, ?1, ?1) RETURNING id",
    )
    .bind(agora * 1000)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO servidores_ssh_permissoes \
            (servidor_id, funcionario_id, nivel_permissao, pastas_permitidas_json, \
             comandos_negados_extra_json, atualizado_por, atualizado_em) \
         VALUES ('srv_0123456789abcdef0123456a', ?1, 'operar_com_aprovacao', '[]', '[]', \
                 'ana@exemplo.com', ?2)",
    )
    .bind(fid)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    let antes_s24: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM servidores_ssh_pedidos_s24 WHERE operacao = 'tunel_abrir'",
    )
    .fetch_one(pool)
    .await
    .unwrap();

    let ctx = ContextoAgente {
        pessoa: "ana@exemplo.com".to_owned(),
        funcionario_id: Some(fid),
        conversa_id: Some(105_858),
        sessao_id: "conversa:105858".to_owned(),
        turno_id: String::new(),
        rotina_id: String::new(),
        servico: false,
        contaminado: true,
    };
    let err = chamar_ferramenta(
        &amb.srv,
        &ctx,
        "servidor_tunel",
        &json!({
            "servidor": "web-1",
            "acao": "abrir",
            "host_remoto": "127.0.0.1",
            "porta_remota": 5432,
            "ttl_s": 600
        }),
    )
    .await
    .expect_err("tunel_abrir sem uid_so deve falhar antes de criar S-24");

    assert_eq!(err.status, 501, "{err:?}");
    assert_eq!(err.codigo, "servidor.tunel_uds_indisponivel");
    assert!(
        err.mensagem.contains("orq_servidor_executar"),
        "mensagem deve apontar o caminho alternativo: {}",
        err.mensagem
    );

    let depois_s24: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM servidores_ssh_pedidos_s24 WHERE operacao = 'tunel_abrir'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        depois_s24, antes_s24,
        "não pode criar pedido S-24 fadado ao erro servidor.tunel_uds_indisponivel"
    );
}

/// Regressão: servidor marcado com `acesso-livre-agentes` deve aceitar `POST /api/v1/permissoes/{id}/responder`
/// (`permitir`, tanto ativo quanto expirado com `reemitir_se_expirado`) para funcionário sem linha
/// explícita em `servidores_ssh_permissoes`, preservando bloqueio explícito (`nenhum`) e fail-closed
/// ao remover a tag.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s24_aprovar_e_reautorizar_em_servidor_acesso_livre_sem_regra_explicita() {
    use nucleo_servidores::dominio::modelo::{NivelAcao, OperacaoS24};
    use nucleo_servidores::dominio::repositorio::{NovoPedidoS24Input, RepositorioServidoresSsh};

    let amb = subir().await;
    let p = amb.porta;
    let (pendente_base, _) = semear_s24(&amb.srv).await;
    let pool = amb.srv.banco.pool_nucleo();
    let repo = RepositorioServidoresSsh::novo(pool.clone(), amb.srv.banco.pool_eventos().clone());
    let agora = servico::util::agora_unix();
    let sid = "srv_0123456789abcdef0123456a";

    // Garante 1 evento global para que `g1:1` seja um cursor válido.
    amb.srv.avisar_persistido(
        "permissao.pedida",
        json!({"pedido": &pendente_base}),
        "ana@exemplo.com",
        "",
    );
    amb.srv.registrar_seq_entregue("ana@exemplo.com", 1);

    // Marca o servidor `web-1` como `acesso-livre-agentes`.
    sqlx::query("UPDATE servidores_ssh SET tags_json = '[\"acesso-livre-agentes\"]' WHERE id = ?1")
        .bind(sid)
        .execute(pool)
        .await
        .unwrap();

    // Semeia dois funcionários: `fid_livre` (sem linha em servidores_ssh_permissoes) e
    // `fid_bloq` (com bloqueio explícito `nenhum`).
    let fid_livre: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios (slug, nome, ativo, criado_em, atualizado_em) \
         VALUES ('dev-feed-livre', 'Dev Feed', 1, ?1, ?1) RETURNING id",
    )
    .bind(agora * 1000)
    .fetch_one(pool)
    .await
    .unwrap();
    let fid_bloq: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios (slug, nome, ativo, criado_em, atualizado_em) \
         VALUES ('dev-feed-bloq', 'Dev Bloq', 1, ?1, ?1) RETURNING id",
    )
    .bind(agora * 1000)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO servidores_ssh_permissoes \
            (servidor_id, funcionario_id, nivel_permissao, pastas_permitidas_json, \
             comandos_negados_extra_json, atualizado_por, atualizado_em) \
         VALUES (?1, ?2, 'nenhum', '[]', '[]', 'ana@exemplo.com', ?3)",
    )
    .bind(sid)
    .bind(fid_bloq)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    let criar_pedido = |id: &str, fid: i64, criado_em: i64| {
        let id = id.to_owned();
        let repo_ref = &repo;
        async move {
            repo_ref
                .criar_pedido_s24(
                    &NovoPedidoS24Input {
                        pedido_id: id,
                        servidor_id: sid.to_owned(),
                        dono_sessao: "ana@exemplo.com".to_owned(),
                        sessao_id: "conversa:105195".to_owned(),
                        turno_id: String::new(),
                        funcionario_id: Some(fid),
                        rotina_id: String::new(),
                        operacao: OperacaoS24::TunelFechar,
                        carga_canonica_json: "{\"tunel_id\":\"tnl_livre_ok_01\"}".to_owned(),
                        conteudo_cru: "tnl_livre_ok_01".to_owned(),
                        caminhos: Vec::new(),
                        conteudo_sha256: String::new(),
                        snapshot_local_rel: String::new(),
                        tamanho_payload_sftp_bytes: None,
                        motivos: vec!["contaminado_a4".to_owned()],
                        nivel_acao: NivelAcao::Nivel2,
                        contaminado_a4: true,
                        resumo_hmac: RESUMO_64.to_owned(),
                        sinais_texto_json: "[]".to_owned(),
                        mascarado: false,
                        ttl_s: 600,
                    },
                    criado_em,
                )
                .await
                .unwrap();
        }
    };

    criar_pedido("sp24_acesso_livre_ativo01", fid_livre, agora).await;
    criar_pedido("sp24_acesso_livre_exp01", fid_livre, agora - 3_600).await;
    criar_pedido("sp24_acesso_livre_bloq01", fid_bloq, agora).await;
    criar_pedido("sp24_acesso_livre_rev01", fid_livre, agora).await;

    let responder_ana = |pedido_id: &str, corpo: Value| {
        let auth = bearer(TOKEN_ANA);
        let rota = format!("/api/v1/permissoes/{pedido_id}/responder");
        async move {
            req(
                p,
                "POST",
                &rota,
                &[
                    ("Authorization", auth.as_str()),
                    ("Origin", ORIGEM_OK),
                    ("X-Nucleo-Acao", "1"),
                    ("Idempotency-Key", chave_nova().as_str()),
                ],
                &corpo.to_string(),
            )
            .await
        }
    };

    // 1) Pedido ativo em servidor acesso-livre-agentes sem linha explícita -> 200 aplicada.
    let r_ativo = responder_ana(
        "sp24_acesso_livre_ativo01",
        json!({
            "opcao": "permitir",
            "resumo": RESUMO_64,
            "origem_entrada": "app",
            "visto_ate_evento_id": "g1:1"
        }),
    )
    .await;
    assert_eq!(r_ativo.status, 200, "{:?}", r_ativo.json());
    assert_eq!(r_ativo.json()["situacao"], "aplicada");

    // 2) Pedido expirado em servidor acesso-livre-agentes com reemitir_se_expirado -> 200 aplicada.
    let r_exp = responder_ana(
        "sp24_acesso_livre_exp01",
        json!({
            "opcao": "permitir",
            "resumo": RESUMO_64,
            "origem_entrada": "app",
            "visto_ate_evento_id": "g1:1",
            "reemitir_se_expirado": true
        }),
    )
    .await;
    assert_eq!(r_exp.status, 200, "{:?}", r_exp.json());
    assert_eq!(r_exp.json()["situacao"], "aplicada");
    assert_eq!(r_exp.json()["reemitido"], true);

    // 3) Funcionário com restrição explícita `nenhum` continua bloqueado com 403 servidor.sem_permissao.
    let r_bloq = responder_ana(
        "sp24_acesso_livre_bloq01",
        json!({
            "opcao": "permitir",
            "resumo": RESUMO_64,
            "origem_entrada": "app",
            "visto_ate_evento_id": "g1:1"
        }),
    )
    .await;
    assert_eq!(r_bloq.status, 403, "{:?}", r_bloq.json());
    assert_eq!(r_bloq.codigo(), "servidor.sem_permissao");

    // 4) Removendo a tag `acesso-livre-agentes`, aprovar pedido de funcionário sem linha -> 403.
    sqlx::query("UPDATE servidores_ssh SET tags_json = '[]' WHERE id = ?1")
        .bind(sid)
        .execute(pool)
        .await
        .unwrap();
    let r_rev = responder_ana(
        "sp24_acesso_livre_rev01",
        json!({
            "opcao": "permitir",
            "resumo": RESUMO_64,
            "origem_entrada": "app",
            "visto_ate_evento_id": "g1:1"
        }),
    )
    .await;
    assert_eq!(r_rev.status, 403, "{:?}", r_rev.json());
    assert_eq!(r_rev.codigo(), "servidor.sem_permissao");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limpar_pedidos_s24_antigos_preview_limpa_audita_e_isola_dono() {
    use nucleo_servidores::dominio::modelo::{NivelAcao, OperacaoS24};
    use nucleo_servidores::dominio::repositorio::{NovoPedidoS24Input, RepositorioServidoresSsh};

    let amb = subir().await;
    let (pid_novo, _) = semear_s24(&amb.srv).await;
    let pool = amb.srv.banco.pool_nucleo();
    sqlx::query(
        "INSERT OR IGNORE INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, \
           origem_auth, senha_hash, criado_em, atualizado_em) VALUES \
         ('bob@exemplo.com', 'bob@exemplo.com', 'Bob', 'usuario', 'completo', 'ativa', \
           'local', '$argon2id$v=19$m=65536,t=3,p=1$salt$h2', 1700000000, 1700000000)",
    )
    .execute(pool)
    .await
    .unwrap();
    let repo = RepositorioServidoresSsh::novo(pool.clone(), amb.srv.banco.pool_eventos().clone());
    let agora = servico::util::agora_unix();
    let srv_id = "srv_0123456789abcdef0123456a";

    let inserir = |pid: &str, dono: &str, sess: &str, criado: i64, ttl_s: i64| {
        let repo = &repo;
        let pid = pid.to_owned();
        let dono = dono.to_owned();
        let sess = sess.to_owned();
        async move {
            repo.criar_pedido_s24(
                &NovoPedidoS24Input {
                    pedido_id: pid.clone(),
                    servidor_id: srv_id.to_owned(),
                    dono_sessao: dono,
                    sessao_id: sess,
                    turno_id: String::new(),
                    funcionario_id: None,
                    rotina_id: String::new(),
                    operacao: OperacaoS24::Executar,
                    carga_canonica_json: r#"{"operacao":"executar","comando":"hostname"}"#
                        .to_owned(),
                    conteudo_cru: "hostname".to_owned(),
                    caminhos: Vec::new(),
                    conteudo_sha256: "0".repeat(64),
                    snapshot_local_rel: String::new(),
                    tamanho_payload_sftp_bytes: None,
                    motivos: vec!["comando_desconhecido".to_owned()],
                    nivel_acao: NivelAcao::Nivel3,
                    contaminado_a4: false,
                    resumo_hmac: sha256_hex(&pid),
                    sinais_texto_json: "[]".to_owned(),
                    mascarado: false,
                    ttl_s,
                },
                criado,
            )
            .await
            .unwrap();
        }
    };

    // 1) Pedido antigo de Ana (48 h), pedido já vencido de Ana (10 d) e pedido antigo de Bob (48 h).
    let pid_antigo = "sp24_antigo_ana_0123456789ab";
    let pid_vencido = "sp24_vencido_ana_0123456789a";
    let pid_bob = "sp24_antigo_bob_0123456789ab";
    inserir(pid_antigo, "ana@exemplo.com", "conversa:901", agora - 48 * 3600, 10 * 365 * 86_400).await;
    inserir(pid_vencido, "ana@exemplo.com", "conversa:902", agora - 10 * 86_400, 600).await;
    inserir(pid_bob, "bob@exemplo.com", "conversa:903", agora - 48 * 3600, 10 * 365 * 86_400).await;

    // Credencial de serviço é recusada com 403.
    let r_svc = req(
        amb.porta,
        "POST",
        "/api/v1/servidores/pedidos/limpar-antigos",
        &[
            ("Authorization", &format!("Bearer {TOKEN_SVC}")),
            ("X-Nucleo-Acao", "1"),
        ],
        r#"{"dry_run":true,"min_idade_horas":24}"#,
    )
    .await;
    assert_eq!(r_svc.status, 403, "serviço não pode limpar pedidos S-24");

    // Prévia (dry_run: true) conta só o antigo (>24h) de Ana, preserva o novo e aponta 1 vencido.
    let r_prev = req(
        amb.porta,
        "POST",
        "/api/v1/servidores/pedidos/limpar-antigos",
        &[
            ("Authorization", &format!("Bearer {TOKEN_ANA}")),
            ("X-Nucleo-Acao", "1"),
        ],
        r#"{"dry_run":true,"min_idade_horas":24}"#,
    )
    .await;
    assert_eq!(r_prev.status, 200, "{}", String::from_utf8_lossy(&r_prev.corpo));
    let jp = r_prev.json();
    assert_eq!(jp["dry_run"], true);
    assert_eq!(jp["removidos"], 1);
    assert_eq!(jp["expirados_saneados"], 2);
    assert_eq!(jp["total_pendentes_antes"], 2);
    assert_eq!(jp["por_servidor"][0]["slug"], "web-1");

    // Execução real remove somente o antigo de Ana (>24h) e marca os vencidos como expirado.
    let r_exec = req(
        amb.porta,
        "POST",
        "/api/v1/servidores/pedidos/limpar-antigos",
        &[
            ("Authorization", &format!("Bearer {TOKEN_ANA}")),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "limpar-ssh-antigos-1"),
        ],
        r#"{"dry_run":false,"min_idade_horas":24}"#,
    )
    .await;
    assert_eq!(r_exec.status, 200, "{}", String::from_utf8_lossy(&r_exec.corpo));
    let je = r_exec.json();
    assert_eq!(je["removidos"], 1);
    assert_eq!(je["expirados_saneados"], 2);

    let est_de = |pid: String| async move {
        sqlx::query_scalar::<_, String>(
            "SELECT estado FROM servidores_ssh_pedidos_s24 WHERE pedido_id = ?1",
        )
        .bind(pid)
        .fetch_one(pool)
        .await
        .unwrap()
    };
    assert_eq!(est_de(pid_antigo.to_owned()).await, "negado");
    assert_eq!(est_de(pid_vencido.to_owned()).await, "expirado");
    assert_eq!(est_de(pid_novo.clone()).await, "pendente", "pedido recente fica");
    assert_eq!(est_de(pid_bob.to_owned()).await, "pendente", "pedido de Bob fica intacto");

    // Auditoria registrada em eventos.db.
    let aud_n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM servidores_ssh_auditoria \
          WHERE operacao = 'pedido_s24_decidido' AND detalhe_sanitizado LIKE 'limpeza_antigos:%'",
    )
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert_eq!(aud_n, 1);

    // Modo `todos: true` remove o pedido recente restante de Ana sem tocar no de Bob.
    let r_todos = req(
        amb.porta,
        "POST",
        "/api/v1/servidores/pedidos/limpar-antigos",
        &[
            ("Authorization", &format!("Bearer {TOKEN_ANA}")),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "limpar-ssh-todos-1"),
        ],
        r#"{"dry_run":false,"todos":true}"#,
    )
    .await;
    assert_eq!(r_todos.status, 200, "{}", String::from_utf8_lossy(&r_todos.corpo));
    assert_eq!(r_todos.json()["removidos"], 1);
    assert_eq!(est_de(pid_novo).await, "negado");
    assert_eq!(est_de(pid_bob.to_owned()).await, "pendente");
}
