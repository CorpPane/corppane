//! M-5 estrito (cartão `nucleo-m5-pasta-estrita-no-area-20261130`; achado em
//! `AUDITORIA-ONDA1.md`, correção C-B3): com `area`, a `pasta` da sessão fica dentro da raiz
//! da área (comparação por componente, depois de canonicalizar; `..`, barra final, link e
//! caminho inexistente *fail closed*), ou cai na raiz da área quando não vem.
//!
//! Duas camadas:
//! - a regra pura (`api::conferir_pasta_da_area`) sobre pastas de verdade num `tempdir`;
//! - a rota (`POST /api/v1/sessoes`) com o domínio N2 ligado: a recusa é `403` e nada é
//!   criado (o nó nem é procurado: sem nó conectado, quem passa da conferência para em `503`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use servico::api::conferir_pasta_da_area;
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, sha256_hex};
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Srv, montar_app};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ORIGEM_OK: &str = "https://tela.exemplo";
/// `ana`: conta restrita (`usuario`), membro de `trabalho` e de `fin`.
const TOK_ANA: &str = "tok-ana-m5-0123456789abcdef";
/// `so-trab`: conta restrita, só de `trabalho` (o cenário da auditoria).
const TOK_TRAB: &str = "tok-so-trabalho-m5-0123456789abcdef";
/// `adm`: a empresa toda.
const TOK_ADM: &str = "tok-adm-m5-0123456789abcdef";

// ------------------------------------------------------------ regra pura

/// Pasta de áreas de teste: `areas/{trabalho,trabalho2,fin}` e uma pasta `fora` ao lado.
struct Arvore {
    _dir: tempfile::TempDir,
    arvore: PathBuf,
    fora: PathBuf,
    raizes: Vec<(String, PathBuf)>,
}

fn arvore() -> Arvore {
    let dir = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(dir.path()).unwrap();
    let arvore = base.join("areas");
    for a in ["trabalho", "trabalho2", "fin"] {
        std::fs::create_dir_all(arvore.join(a).join("x")).unwrap();
    }
    let fora = base.join("fora");
    std::fs::create_dir_all(&fora).unwrap();
    // `trabalho2` existe na árvore, mas não é área: só um nome parecido.
    let raizes = vec![
        ("fin".to_owned(), arvore.join("fin")),
        ("trabalho".to_owned(), arvore.join("trabalho")),
    ];
    Arvore {
        _dir: dir,
        arvore,
        fora,
        raizes,
    }
}

fn conferir(
    a: &Arvore,
    pasta: Option<&str>,
    empresa_toda: bool,
) -> Result<Option<String>, &'static str> {
    conferir_pasta_da_area(&a.raizes, &a.arvore, "trabalho", pasta, empresa_toda)
}

fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

#[test]
fn pura_pasta_dentro_da_area_passa() {
    let a = arvore();
    let dentro = a.arvore.join("trabalho").join("x");
    for empresa_toda in [false, true] {
        assert_eq!(
            conferir(&a, Some(s(&dentro).as_str()), empresa_toda),
            Ok(None)
        );
        // Barra final e `.` no meio: o mesmo lugar.
        let com_barra = format!("{}/", s(&dentro));
        assert_eq!(
            conferir(&a, Some(com_barra.as_str()), empresa_toda),
            Ok(None)
        );
        let com_ponto = format!("{}/./x", s(&a.arvore.join("trabalho")));
        assert_eq!(
            conferir(&a, Some(com_ponto.as_str()), empresa_toda),
            Ok(None)
        );
        // A própria raiz da área.
        let raiz = s(&a.arvore.join("trabalho"));
        assert_eq!(conferir(&a, Some(raiz.as_str()), empresa_toda), Ok(None));
    }
}

#[test]
fn pura_sem_pasta_usa_a_raiz_da_area() {
    let a = arvore();
    let raiz = s(&a.arvore.join("trabalho"));
    assert_eq!(conferir(&a, None, false), Ok(Some(raiz.clone())));
    assert_eq!(conferir(&a, Some("  "), true), Ok(Some(raiz)));
    // Área sem raiz conhecida: nada a pôr (o nó recusa a falta de `pasta`).
    assert_eq!(
        conferir_pasta_da_area(&a.raizes, &a.arvore, "sem-raiz", None, true),
        Ok(None)
    );
}

#[test]
fn pura_raiz_de_outra_area_recusa_ate_para_admin() {
    let a = arvore();
    for p in [a.arvore.join("fin"), a.arvore.join("fin").join("x")] {
        for empresa_toda in [false, true] {
            assert!(
                conferir(&a, Some(s(&p).as_str()), empresa_toda).is_err(),
                "{p:?} (empresa_toda={empresa_toda})"
            );
        }
    }
}

#[test]
fn pura_ponto_ponto_e_relativa_recusam() {
    let a = arvore();
    let sobe = format!("{}/../fin", s(&a.arvore.join("trabalho")));
    let sobe_e_volta = format!("{}/x/..", s(&a.arvore.join("trabalho")));
    for p in [sobe.as_str(), sobe_e_volta.as_str(), "trabalho/x", "./x"] {
        for empresa_toda in [false, true] {
            assert!(conferir(&a, Some(p), empresa_toda).is_err(), "{p}");
        }
    }
}

#[test]
fn pura_link_para_fora_ou_para_outra_area_recusa() {
    let a = arvore();
    let trab = a.arvore.join("trabalho");
    std::os::unix::fs::symlink(&a.fora, trab.join("link-fora")).unwrap();
    std::os::unix::fs::symlink(a.arvore.join("fin"), trab.join("link-fin")).unwrap();
    for nome in ["link-fora", "link-fin"] {
        let p = trab.join(nome);
        for empresa_toda in [false, true] {
            assert!(
                conferir(&a, Some(s(&p).as_str()), empresa_toda).is_err(),
                "{nome} (empresa_toda={empresa_toda})"
            );
        }
    }
    // Link de fora da árvore que cai dentro da própria área: o real manda, segue.
    let atalho = a.fora.join("atalho-trab");
    std::os::unix::fs::symlink(trab.join("x"), &atalho).unwrap();
    assert_eq!(conferir(&a, Some(s(&atalho).as_str()), false), Ok(None));
    // ...e um que cai em outra área recusa, mesmo vindo de fora da árvore.
    let atalho_fin = a.fora.join("atalho-fin");
    std::os::unix::fs::symlink(a.arvore.join("fin"), &atalho_fin).unwrap();
    assert!(conferir(&a, Some(s(&atalho_fin).as_str()), true).is_err());
}

#[test]
fn pura_prefixo_parecido_nao_e_a_area() {
    let a = arvore();
    let p = a.arvore.join("trabalho2").join("x");
    for empresa_toda in [false, true] {
        assert!(conferir(&a, Some(s(&p).as_str()), empresa_toda).is_err());
    }
}

#[test]
fn pura_inexistente_dentro_da_arvore_recusa() {
    let a = arvore();
    let p = a.arvore.join("trabalho").join("nao-existe");
    for empresa_toda in [false, true] {
        assert!(conferir(&a, Some(s(&p).as_str()), empresa_toda).is_err());
    }
}

#[test]
fn pura_fora_da_arvore_so_para_a_empresa_toda() {
    let a = arvore();
    let p = s(&a.fora);
    assert_eq!(conferir(&a, Some(p.as_str()), true), Ok(None));
    assert!(conferir(&a, Some(p.as_str()), false).is_err());
    // Nó Linux remoto: caminho que não existe aqui, fora da árvore.
    assert_eq!(conferir(&a, Some("/home/alguem/proj"), true), Ok(None));
    assert!(conferir(&a, Some("/home/alguem/proj"), false).is_err());
}

#[test]
fn pura_windows_fica_so_com_o_rotulo() {
    let a = arvore();
    for p in ["C:\\Users\\ana\\proj", "D:/x", "\\\\servidor\\pasta"] {
        assert_eq!(conferir(&a, Some(p), false), Ok(None), "{p}");
    }
}

#[test]
fn pura_area_aninhada_vale_a_raiz_mais_funda() {
    let a = arvore();
    let sub = a.arvore.join("trabalho").join("x");
    let mut raizes = a.raizes.clone();
    raizes.push(("sub".to_owned(), sub.clone()));
    // Dentro de `sub`: é de `sub`, não de `trabalho`.
    assert_eq!(
        conferir_pasta_da_area(&raizes, &a.arvore, "sub", Some(s(&sub).as_str()), false),
        Ok(None)
    );
    assert!(
        conferir_pasta_da_area(&raizes, &a.arvore, "trabalho", Some(s(&sub).as_str()), true)
            .is_err()
    );
}

// ------------------------------------------------------------ rota HTTP

struct Resp {
    status: u16,
    corpo: Vec<u8>,
}
impl Resp {
    fn texto(&self) -> String {
        String::from_utf8_lossy(&self.corpo).into_owned()
    }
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
    Resp {
        status,
        corpo: buf.get(i + 4..).unwrap_or_default().to_vec(),
    }
}

fn token(t: &str, pessoa: &str, papel: Papel) -> Token {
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
    raiz: PathBuf,
    fora: PathBuf,
    _dir: tempfile::TempDir,
}

/// Mesma montagem da `onda1_regressao.rs` (seed igual ao de `executar()`), com um nó
/// `no-x` de que as três contas podem usar (S-22), para a conferência ser o que decide.
async fn subir() -> Pilha {
    let dir = tempfile::tempdir().unwrap();
    let pasta_srv = dir.path().join("srv");
    std::fs::create_dir_all(&pasta_srv).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let raiz = dir.path().join("areas");
    for a in ["trabalho", "trabalho2", "fin"] {
        std::fs::create_dir_all(raiz.join(a).join("x")).unwrap();
    }
    let raiz = std::fs::canonicalize(&raiz).unwrap();
    let fora = std::fs::canonicalize(dir.path()).unwrap().join("fora");
    std::fs::create_dir_all(&fora).unwrap();
    std::os::unix::fs::symlink(&fora, raiz.join("trabalho").join("link-fora")).unwrap();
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
        prazo_comando_s: 30,
        prazo_abrir_s: 60,
        token: vec![
            token(TOK_ANA, "ana", Papel::Usuario),
            token(TOK_TRAB, "so-trab", Papel::Usuario),
            token(TOK_ADM, "adm", Papel::Administrador),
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
            area(
                "trabalho",
                &raiz.join("trabalho"),
                &["ana", "so-trab", "adm"],
            ),
            area("fin", &raiz.join("fin"), &["ana", "adm"]),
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
    srv.banco
        .gravar(
            servico::banco::NOS,
            "no-x",
            &json!({
                "no": "no-x", "chave_publica": "x", "impressao_digital": "x",
                "dono": "ana", "autorizados": ["so-trab", "adm"], "estado": "ativo",
                "maquina": "m", "usuario": "u", "criado_em": "2026-12-05T00:00:00Z"
            }),
        )
        .unwrap();
    let cfg_n2 = ConfigNucleoDominio::da_config(&srv.cfg);
    let seeds = srv.cfg.area.clone();
    let pessoas: Vec<String> = vec!["adm".into(), "ana".into(), "so-trab".into()];
    let nucleo =
        NucleoDominio::abrir_com_bancos(cfg_n2, srv.banco.conjunto().clone(), &seeds, &pessoas)
            .await
            .unwrap();
    let app = montar_app(srv.clone(), Some(nucleo));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(l).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>()).await;
    });
    Pilha {
        porta,
        srv,
        raiz,
        fora,
        _dir: dir,
    }
}

fn corpo(area: Option<&str>, pasta: Option<&str>) -> String {
    let mut d = json!({"no": "no-x", "agente": "falso"});
    if let Some(a) = area {
        d["area"] = json!(a);
    }
    if let Some(p) = pasta {
        d["pasta"] = json!(p);
    }
    d.to_string()
}

fn sessoes_gravadas(srv: &Srv) -> usize {
    srv.banco
        .listar::<Value>(servico::banco::SESSOES)
        .unwrap()
        .len()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rota_recusa_com_403_e_nao_cria_nada() {
    let p = subir().await;
    let trab = p.raiz.join("trabalho");
    let sobe = format!("{}/../fin", trab.to_string_lossy());
    let casos: Vec<(&str, &str, String)> = vec![
        // O cenário da auditoria: só de `trabalho`, pasta na raiz de `fin`.
        (
            "auditoria",
            TOK_TRAB,
            p.raiz.join("fin").to_string_lossy().into_owned(),
        ),
        (
            "outra área (admin)",
            TOK_ADM,
            p.raiz.join("fin").join("x").to_string_lossy().into_owned(),
        ),
        ("..", TOK_ADM, sobe),
        (
            "link pra fora",
            TOK_ADM,
            trab.join("link-fora").to_string_lossy().into_owned(),
        ),
        (
            "prefixo parecido",
            TOK_ADM,
            p.raiz
                .join("trabalho2")
                .join("x")
                .to_string_lossy()
                .into_owned(),
        ),
        (
            "inexistente",
            TOK_ADM,
            trab.join("nao-existe").to_string_lossy().into_owned(),
        ),
        (
            "restrita fora da árvore",
            TOK_TRAB,
            p.fora.to_string_lossy().into_owned(),
        ),
    ];
    for (nome, tok, pasta) in &casos {
        for area in [Some("trabalho"), None] {
            let r = req(
                p.porta,
                "POST",
                "/api/v1/sessoes",
                tok,
                Some(&corpo(area, Some(pasta.as_str()))),
            )
            .await;
            assert_eq!(r.status, 403, "{nome} (area={area:?}): {}", r.texto());
        }
    }
    assert_eq!(sessoes_gravadas(&p.srv), 0, "nada pode ter sido criado");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rota_deixa_passar_o_que_e_da_area() {
    let p = subir().await;
    let dentro = p.raiz.join("trabalho").join("x");
    let com_barra = format!("{}/", dentro.to_string_lossy());
    let fora = p.fora.to_string_lossy().into_owned();
    // Quem passa da conferência para no nó (desconectado neste teste): `503`.
    let casos: Vec<(&str, &str, Option<&str>)> = vec![
        (
            "dentro (restrita)",
            TOK_TRAB,
            Some(dentro.to_str().unwrap()),
        ),
        ("barra final", TOK_ANA, Some(com_barra.as_str())),
        ("sem pasta: raiz da área", TOK_TRAB, None),
        (
            "fora da árvore (empresa toda)",
            TOK_ADM,
            Some(fora.as_str()),
        ),
        ("windows (nó remoto)", TOK_TRAB, Some("C:\\Users\\x\\proj")),
    ];
    for (nome, tok, pasta) in casos {
        let r = req(
            p.porta,
            "POST",
            "/api/v1/sessoes",
            tok,
            Some(&corpo(Some("trabalho"), pasta)),
        )
        .await;
        assert_eq!(r.status, 503, "{nome}: {}", r.texto());
    }
    // `pasta` que não é texto: pedido inválido, antes do nó.
    let r = req(
        p.porta,
        "POST",
        "/api/v1/sessoes",
        TOK_TRAB,
        Some(r#"{"no":"no-x","agente":"falso","area":"trabalho","pasta":42}"#),
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.texto());
    assert_eq!(sessoes_gravadas(&p.srv), 0);
}
