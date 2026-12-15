//! Banco de testes comum das fatias da I-2 (PLANO-I2 §3.2, item 11; cópia enxuta de
//! `onda3_integracao.rs`). **Congelado depois da fatia zero:** cada fatia usa com
//! `mod i2_comum;` no próprio `tests/i2_<fatia>.rs` e ajusta a `Config` por [`subir_com`].
//!
//! Sobe `Srv` + `NucleoDominio` (bancos oficiais, nada de DDL embutido) + `montar_app` num
//! ouvinte em claro do laço local, com a área `trabalho` e cinco credenciais:
//! `adm` (administrador), `ana` e `bob` (membros), `soapps` (`escopo_acesso = so_apps`) e
//! `robo` (serviço). O teto de escritas por minuto vem alto, para as varreduras de rotas.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use nucleo_navegadores::nuvem_provedores::{
    ClienteHttpNuvem, ErroProvedor, FutNuvem, RequisicaoHttpNuvem, RespostaHttpNuvem,
};
use serde_json::{Value, json};
use servico::banco::{self, CONTAS};
use servico::config::{
    AppsConfig, AreaConfig, Config, Limites, NavegadorConfig, Papel, TerminalConfig, TipoAtor,
    Token,
};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, sha256_hex};
use servico::ouvinte::Ouvinte;
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Srv, montar_app, sessao_web};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub const ORIGEM_PORTAL: &str = "https://portal.exemplo.invalid";
pub const DOMINIO_APPS: &str = "apps.exemplo-apps.invalid";
pub const TOK_ADM: &str = "tok-i2-adm-0123456789abcdef";
pub const TOK_ANA: &str = "tok-i2-ana-0123456789abcdef";
pub const TOK_BOB: &str = "tok-i2-bob-0123456789abcdef";
pub const TOK_SO_APPS: &str = "tok-i2-soapps-0123456789abcdef";
pub const TOK_SVC: &str = "tok-i2-svc-0123456789abcdef";
pub const SENHA: &str = "cavalo-correto-bateria-i2";

// ------------------------------------------------------------ HTTP

#[derive(Debug)]
pub struct Resp {
    pub status: u16,
    pub cab: HashMap<String, Vec<String>>,
    pub corpo: Vec<u8>,
}

impl Resp {
    pub fn h(&self, k: &str) -> Option<&str> {
        self.cab
            .get(&k.to_ascii_lowercase())
            .and_then(|v| v.first())
            .map(String::as_str)
    }

    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.corpo).unwrap_or(Value::Null)
    }

    /// `erro.codigo` do envelope S-44 (vazio se não houver).
    pub fn codigo(&self) -> String {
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

/// Um pedido HTTP/1.1 com `Connection: close` (lê a resposta inteira, prazo de 20 s).
pub async fn pedir(
    porta: u16,
    metodo: &str,
    caminho: &str,
    cab: &[(&str, String)],
    corpo: Option<&str>,
) -> Resp {
    let s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    pedir_em(s, porta, metodo, caminho, cab, corpo).await
}

/// Como [`pedir`], mas pelo soquete Unix do proxy da borda ([`Ambiente::proxy`]): o único
/// caminho em que o cabeçalho de IP encaminhado vale (o laço nunca é proxy confiável).
pub async fn pedir_proxy(
    a: &Ambiente,
    metodo: &str,
    caminho: &str,
    cab: &[(&str, String)],
    corpo: Option<&str>,
) -> Resp {
    let s = tokio::net::UnixStream::connect(&a.proxy).await.unwrap();
    pedir_em(s, a.porta, metodo, caminho, cab, corpo).await
}

pub async fn pedir_em<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut s: S,
    porta: u16,
    metodo: &str,
    caminho: &str,
    cab: &[(&str, String)],
    corpo: Option<&str>,
) -> Resp {
    let corpo = corpo.unwrap_or_default();
    let mut req =
        format!("{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n");
    if !corpo.is_empty() || matches!(metodo, "POST" | "PUT" | "PATCH") {
        req.push_str(&format!("Content-Length: {}\r\n", corpo.len()));
    }
    if !corpo.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    for (k, v) in cab {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(corpo);

    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), s.read_to_end(&mut buf))
        .await
        .expect("resposta HTTP em 20 s")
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
    let mut cabs: HashMap<String, Vec<String>> = HashMap::new();
    for l in linhas {
        if let Some((k, v)) = l.split_once(':') {
            cabs.entry(k.trim().to_ascii_lowercase())
                .or_default()
                .push(v.trim().to_owned());
        }
    }
    let corpo = if cabs
        .get("transfer-encoding")
        .is_some_and(|v| v.iter().any(|x| x.eq_ignore_ascii_case("chunked")))
    {
        desfazer_chunked(resto)
    } else {
        resto.to_vec()
    };
    Resp {
        status,
        cab: cabs,
        corpo,
    }
}

pub fn bearer(tok: &str) -> (&'static str, String) {
    ("Authorization", format!("Bearer {tok}"))
}

pub fn origem() -> (&'static str, String) {
    ("Origin", ORIGEM_PORTAL.to_owned())
}

pub fn acao() -> (&'static str, String) {
    ("X-Nucleo-Acao", "1".to_owned())
}

/// Troca cada `{marcador}` do caminho por `x1` (as rotas da zero não validam o valor).
pub fn concreto(caminho: &str) -> String {
    let mut out = String::with_capacity(caminho.len());
    let mut dentro = false;
    for ch in caminho.chars() {
        match ch {
            '{' => dentro = true,
            '}' => {
                dentro = false;
                out.push_str("x1");
            }
            _ if dentro => {}
            _ => out.push(ch),
        }
    }
    out
}

// ------------------------------------------------------------ ambiente

pub struct Ambiente {
    pub _tmp: tempfile::TempDir,
    pub porta: u16,
    /// Soquete Unix do proxy da borda (o UID deste processo é o aceito).
    pub proxy: PathBuf,
    pub srv: Arc<Srv>,
    pub nucleo: Arc<NucleoDominio>,
    pub raiz_trabalho: PathBuf,
}

fn token_cfg(tok: &str, pessoa: &str, papel: Papel, tipo_ator: TipoAtor) -> Token {
    Token {
        resumo: format!("sha256:{}", sha256_hex(tok)),
        pessoa: pessoa.to_owned(),
        nome: pessoa.to_owned(),
        papel,
        tipo_ator,
        escopos: Vec::new(),
    }
}

pub async fn subir() -> Ambiente {
    subir_com(|_| {}).await
}

/// Dublê dos provedores de navegador em nuvem: a conferência da chave (`GET /v1/projects` do
/// Browserbase, `GET /api/v2/billing/account` do Browser Use) responde um projeto válido; o resto
/// dá `404`.
struct NuvemFalsa;

impl ClienteHttpNuvem for NuvemFalsa {
    fn enviar<'a>(
        &'a self,
        req: RequisicaoHttpNuvem,
    ) -> FutNuvem<'a, Result<RespostaHttpNuvem, ErroProvedor>> {
        Box::pin(async move {
            let caminho = req.url.split('?').next().unwrap_or_default().to_owned();
            let (status, corpo) = if req.metodo == "GET" && caminho.ends_with("/v1/projects") {
                (200, r#"[{"id":"proj-i2","concurrency":1}]"#)
            } else if req.metodo == "GET" && caminho.ends_with("/api/v2/billing/account") {
                (200, r#"{"balance":1.0,"maxConcurrency":1}"#)
            } else {
                (404, "{}")
            };
            Ok(RespostaHttpNuvem {
                status,
                corpo: corpo.to_owned(),
            })
        })
    }
}

/// Um ambiente abre por vez em cada binário de teste (mesmo arranjo do em
/// `conversa_entre_agentes.rs`): `Srv::novo` e `abrir_com_bancos` migram o conjunto de bancos
/// inteiro e pedem a primeira conexão com o prazo padrão do pool do sqlx (30 s); com dezenas de
/// testes migrando juntos num PC carregado, essa abertura passa do prazo. A trava solta antes de
/// abrir a porta, então os testes em si continuam em paralelo; o prazo de produção fica como está.
static ABRINDO: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();

/// Igual a [`subir`], com um ajuste da `Config` (inclusive `cfg.cadernos.<módulo>`) antes de subir.
pub async fn subir_com(ajuste: impl FnOnce(&mut Config)) -> Ambiente {
    let abrindo = ABRINDO
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let pasta_srv = dir.join("srv");
    std::fs::create_dir_all(&pasta_srv).unwrap();
    std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    let raiz_areas = dir.join("areas");
    std::fs::create_dir_all(raiz_areas.join("trabalho").join("docs")).unwrap();
    std::fs::write(
        raiz_areas.join("trabalho").join("docs/ok.txt"),
        "conteudo-i2",
    )
    .unwrap();
    let raiz_areas = std::fs::canonicalize(&raiz_areas).unwrap();
    let raiz_trabalho = raiz_areas.join("trabalho");

    let mut cfg = Config {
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
            token_cfg(TOK_ADM, "adm", Papel::Administrador, TipoAtor::Pessoa),
            token_cfg(TOK_ANA, "ana", Papel::Usuario, TipoAtor::Pessoa),
            token_cfg(TOK_BOB, "bob", Papel::Usuario, TipoAtor::Pessoa),
            token_cfg(TOK_SO_APPS, "soapps", Papel::Usuario, TipoAtor::Pessoa),
            token_cfg(TOK_SVC, "robo", Papel::Usuario, TipoAtor::Servico),
        ],
        origens_permitidas: vec![ORIGEM_PORTAL.to_owned()],
        limites: Limites {
            escritas_por_minuto: 100_000,
            ..Limites::default()
        },
        proxy_confiavel: None,
        tls_consumo: None,
        servidor_ferramentas: Vec::new(),
        introspeccao_resumo: None,
        validade_credencial_s: 600,
        retencao: Retencao::default(),
        raiz_areas: Some(raiz_areas.clone()),
        raizes_proibidas_extras: Vec::new(),
        area_padrao: Some("trabalho".to_owned()),
        area: vec![AreaConfig {
            id: "trabalho".to_owned(),
            nome: "Trabalho".to_owned(),
            descricao: String::new(),
            caminho: raiz_trabalho.clone(),
            cor: "azul".to_owned(),
            arquivada: false,
            membros: vec!["adm".to_owned(), "ana".to_owned(), "bob".to_owned()],
        }],
        navegador: NavegadorConfig::default(),
        terminal: TerminalConfig::default(),
        apps: AppsConfig {
            habilitado: Some(true),
            dominio_portal: Some("portal.exemplo.invalid".to_owned()),
            dominio_apps: Some(DOMINIO_APPS.to_owned()),
        },
        origens_apps_permitidas: Vec::new(),
        pasta_ativos: None,
        instalacao: Default::default(),
        gasto: Default::default(),
        distribuicao: Default::default(),
        permitir_token_pessoa_teste: true,
        cadernos: Default::default(),
    };
    // Hermético: sem coletor de rede lendo o `/proc` da máquina (os testes que o usam ligam).
    cfg.cadernos.c11_rede.coletor = false;
    ajuste(&mut cfg);

    let srv = Srv::novo(cfg).expect("criar Srv");
    // Hermético: o teto global de uploads (C5-11.4: 10% do livre, 85% de ocupação) é medido
    // contra um volume fixo de 1 TiB com 10% ocupado, não contra o disco real da máquina.
    srv.injetar_volume_uploads_de_teste(1 << 40, (1 << 40) / 10)
        .expect("injetar volume de uploads de teste");

    // Conta web real de Ana (cookie) e contas de `adm`, `bob` e `soapps` em `auth_contas`.
    let hash = sessao_web::derivar(SENHA).expect("derivar senha");
    srv.banco
        .transacao(|tx| {
            banco::gravar(
                tx,
                CONTAS,
                "ana",
                &json!({
                    "pessoa": "ana",
                    "email": "ana@exemplo.invalid",
                    "nome": "Ana",
                    "papel": "usuario",
                    "estado": "ativa",
                    "senha_hash": hash,
                    "versao_seguranca": 1,
                    "atualizada_em": "2026-12-05T00:00:00.000Z"
                }),
            )
        })
        .expect("gravar conta web ana");
    let pool = srv.banco.pool_nucleo();
    let agora = servico::util::agora_unix();
    for (p, email, nome, papel, escopo) in [
        (
            "adm",
            "adm@exemplo.invalid",
            "Adm",
            "administrador",
            "completo",
        ),
        ("bob", "bob@exemplo.invalid", "Bob", "usuario", "completo"),
        (
            "soapps",
            "soapps@exemplo.invalid",
            "SoApps",
            "usuario",
            "so_apps",
        ),
    ] {
        sqlx::query(
            "INSERT OR IGNORE INTO auth_contas \
             (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, 'ativa', 'local', ?6, ?7, ?7)",
        )
        .bind(p)
        .bind(email)
        .bind(nome)
        .bind(papel)
        .bind(escopo)
        .bind(&hash)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();
    }

    let mut cfg_n2 = ConfigNucleoDominio::da_config(&srv.cfg);
    // Hermético: os provedores de navegador em nuvem respondem por um dublê, nada sai para a rede.
    cfg_n2.cliente_http_nuvem = Some(Arc::new(NuvemFalsa));
    let seeds = srv.cfg.area.clone();
    let pessoas: Vec<String> = vec!["adm".into(), "ana".into(), "bob".into()];
    let nucleo =
        NucleoDominio::abrir_com_bancos(cfg_n2, srv.banco.conjunto().clone(), &seeds, &pessoas)
            .await
            .expect("abrir NucleoDominio");
    drop(abrindo);

    let app = montar_app(Arc::clone(&srv), Some(Arc::clone(&nucleo)));
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = tcp.local_addr().unwrap().port();
    // o proxy da borda entra por soquete Unix com `SO_PEERCRED`; o UID aceito é o deste
    // processo (o dono da pasta temporária que ele acabou de criar).
    let proxy = dir.join("proxy.sock");
    let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(dir).unwrap());
    let ouvinte = Ouvinte::claro(tcp)
        .unwrap()
        .com_proxy_uds(servico::ouvinte::soquete_proxy(&proxy).unwrap(), vec![uid]);
    tokio::spawn(async move {
        let svc = app.into_make_service_with_connect_info::<Par>();
        let _ = axum::serve(ouvinte, svc).await;
    });

    Ambiente {
        _tmp: tmp,
        porta,
        proxy,
        srv,
        nucleo,
        raiz_trabalho,
    }
}
