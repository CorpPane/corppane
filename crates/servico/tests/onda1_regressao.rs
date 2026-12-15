//! Regressão da rodada de correções da Onda 1 (C-B1 a C-B11, base `28db596`).
//!
//! As 8 provas da auditoria do `@rev-codigo` (`AUDITORIA-ONDA1-provas.rs`) com a
//! expectativa invertida, mais os casos que as duas auditorias (R e G) pediram:
//! apelido removido, matriz PS-G9 (rebaixar, tirar da área, arquivar), pasta presa à
//! área (M-5), raiz de área (C-B6), CAS da etag (C-B7), upgrade v47 → v48 (C-B11) e
//! consultas sem varredura (C-B9). Tudo em processo: `montar_app` + domínio N2 com o
//! seed igual ao de `executar()`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, sha256_hex};
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Srv, montar_app};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ORIGEM_OK: &str = "https://tela.exemplo";
const TOK_ANA: &str = "tok-ana-0123456789abcdef";
const TOK_FORA: &str = "tok-ana-fora-0123456789abcdef";
const TOK_ADM: &str = "tok-adm-0123456789abcdef";
const TOK_VIS: &str = "tok-visitante-0123456789abcdef";
const TOK_BIA: &str = "tok-bia-0123456789abcdef";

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
    Resp {
        status,
        cabeca,
        corpo,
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
    nucleo: Arc<NucleoDominio>,
    raiz: std::path::PathBuf,
}

async fn subir(dir: &Path) -> Pilha {
    subir_com(dir, |_| {}).await
}

async fn subir_com(dir: &Path, pre: impl FnOnce(&Srv)) -> Pilha {
    let pasta_srv = dir.join("srv");
    std::fs::create_dir_all(&pasta_srv).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let raiz = dir.join("areas");
    std::fs::create_dir_all(raiz.join("trabalho")).unwrap();
    std::fs::create_dir_all(raiz.join("fin")).unwrap();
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
        prazo_comando_s: 30,
        prazo_abrir_s: 60,
        token: vec![
            token(TOK_ANA, "ana", Papel::Usuario),
            token(TOK_FORA, "ana@fora.com", Papel::Usuario),
            token(TOK_ADM, "adm", Papel::Administrador),
            token(TOK_VIS, "visitante", Papel::Usuario),
            token(TOK_BIA, "bia", Papel::Usuario),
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
                &["ana", "ana@fora.com", "adm"],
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
    pre(&srv);
    let cfg_n2 = ConfigNucleoDominio::da_config(&srv.cfg);
    let seeds = srv.cfg.area.clone();
    let pessoas: Vec<String> = vec!["adm".into(), "ana".into(), "ana@fora.com".into()];
    let nucleo =
        NucleoDominio::abrir_com_bancos(cfg_n2, srv.banco.conjunto().clone(), &seeds, &pessoas)
            .await
            .unwrap();
    let app = montar_app(srv, Some(nucleo.clone()));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(l).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>()).await;
    });
    Pilha {
        porta,
        nucleo,
        raiz,
    }
}

fn ids_areas(r: &Resp) -> Vec<String> {
    r.json()["areas"]
        .as_array()
        .map(|l| {
            l.iter()
                .filter_map(|a| a["id"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Nó e sessões falsos gravados no banco da casca antes de montar o app.
fn no_e_sessoes(srv: &Srv, sessoes: &[(&str, Option<&str>, &str)]) {
    use servico::banco::{self, NOS, SESSOES};
    srv.banco
        .transacao(|tx| {
            banco::gravar(
                tx,
                NOS,
                "no-x",
                &json!({
                    "no": "no-x", "chave_publica": "x", "impressao_digital": "x",
                    "dono": "ana", "autorizados": [], "estado": "ativo",
                    "maquina": "m", "usuario": "u", "criado_em": "2026-11-29T00:00:00Z"
                }),
            )?;
            for (sid, area, pasta) in sessoes {
                let mut s = json!({
                    "sessao": sid, "no": "no-x", "dono_sessao": "ana",
                    "pasta": pasta, "agente": "falso", "estado": "ativa"
                });
                if let Some(a) = area {
                    s["area"] = json!(a);
                }
                banco::gravar(tx, SESSOES, sid, &s)?;
            }
            Ok(())
        })
        .unwrap();
}

// ------------------------------------------------------------ C-B1 · identidade

/// R A-1 invertida: uma ação comum de `ana@fora.com` não grava `usuario = ana` e não
/// a põe em `fin`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prova_usuario_deduzido_do_email_vira_membro() {
    let dir = tempfile::tempdir().unwrap();
    let p = subir(dir.path()).await.porta;
    let r = req(
        p,
        "PUT",
        "/api/v1/sessao-web/area-ativa",
        TOK_ANA,
        Some(r#"{"area":"fin"}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let r = req(
        p,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"SEGREDO-DA-AREA-FIN orcamento 2027","area":"fin"}"#),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.texto());

    let r = req(p, "GET", "/api/v1/areas", TOK_FORA, None).await;
    assert_eq!(ids_areas(&r), vec!["trabalho".to_owned()]);
    let r = req(
        p,
        "PUT",
        "/api/v1/sessao-web/area-ativa",
        TOK_FORA,
        Some(r#"{"area":"trabalho"}"#),
    )
    .await;
    assert_eq!(r.status, 200);

    // Depois da ação comum: continua só em `trabalho`.
    let r = req(p, "GET", "/api/v1/areas", TOK_FORA, None).await;
    assert_eq!(ids_areas(&r), vec!["trabalho".to_owned()]);
    let r = req(
        p,
        "PUT",
        "/api/v1/sessao-web/area-ativa",
        TOK_FORA,
        Some(r#"{"area":"fin"}"#),
    )
    .await;
    assert_eq!(r.status, 403);
    let r = req(p, "GET", "/api/orq/estado?area=fin", TOK_FORA, None).await;
    assert_eq!(r.status, 403);
    assert!(!r.texto().contains("SEGREDO-DA-AREA-FIN"));
    let r = req(p, "GET", "/api/orq/estado?area=trabalho", TOK_FORA, None).await;
    assert_eq!(r.status, 200);
    assert!(!r.texto().contains("SEGREDO-DA-AREA-FIN"));
    assert_eq!(r.json()["eu"]["email"], "ana@fora.com");

    // E a verdadeira `ana` continua sendo ela mesma.
    let r = req(p, "GET", "/api/orq/estado?area=fin", TOK_ANA, None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["eu"]["email"], "ana");
}

/// R A-1, direção inversa: `ana@fora.com` agindo primeiro não vira a identidade da `ana`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prova_conta_curta_vira_a_outra_pessoa() {
    let dir = tempfile::tempdir().unwrap();
    let p = subir(dir.path()).await.porta;
    let r = req(
        p,
        "PUT",
        "/api/v1/sessao-web/area-ativa",
        TOK_FORA,
        Some(r#"{"area":"trabalho"}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    let r = req(
        p,
        "POST",
        "/api/orq/itens",
        TOK_FORA,
        Some(r#"{"texto":"SEGREDO-DA-FORA pedido pessoal","area":"trabalho"}"#),
    )
    .await;
    // Conta com `@` e sem `pessoa_identidades` não tem `usuario` no domínio: o item sem
    // conversa é recusado pelo domínio (409), em vez de andar como a `ana`.
    // R2 B-1/B-17: medida exata. Conta com `@` sem `pessoa_identidades` não tem `usuario`.
    assert_eq!(r.status, 409, "{}", r.texto());
    let r = req(p, "GET", "/api/orq/estado?area=trabalho", TOK_ANA, None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["eu"]["email"], "ana");
    assert!(!r.texto().contains("SEGREDO-DA-FORA"));
}

/// C-B1 (G A-03.3): quem sai da área leva junto todos os nomes da mesma pessoa, e a
/// conta e o e-mail da mesma pessoa viram uma linha só em `areas_membros`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apelido_removido_nao_mantem_acesso() {
    let dir = tempfile::tempdir().unwrap();
    let pilha = subir(dir.path()).await;
    let p = pilha.porta;
    pilha
        .nucleo
        .areas_srv
        .registrar_identidade("bia", "bia@empresa.com", Some("beatriz"), 1)
        .await
        .unwrap();
    // E-mail e conta da mesma pessoa: uma linha só, pela conta. O `usuario` fica como veio.
    let r = req(
        p,
        "PATCH",
        "/api/v1/areas/fin",
        TOK_ADM,
        Some(r#"{"membros":["adm","bia@empresa.com","bia","beatriz"]}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let membros: Vec<String> = r.json()["area"]["membros"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["pessoa"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(membros, vec!["adm", "beatriz", "bia"]);
    let r = req(p, "GET", "/api/orq/estado?area=fin", TOK_BIA, None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["eu"]["email"], "bia@empresa.com");

    // Tira `bia` e deixa `beatriz`: o apelido sai junto e o acesso acaba.
    let r = req(
        p,
        "PATCH",
        "/api/v1/areas/fin",
        TOK_ADM,
        Some(r#"{"membros":["adm","beatriz"]}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let membros: Vec<String> = r.json()["area"]["membros"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["pessoa"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(membros, vec!["adm"]);
    let r = req(p, "GET", "/api/orq/estado?area=fin", TOK_BIA, None).await;
    assert_eq!(r.status, 403);
}

/// C-B1: a mesma chave em duas linhas (a conta de uma e o e-mail de outra) recusa; o
/// mesmo e-mail em duas contas não grava (`UNIQUE(email)`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn identidade_ambigua_recusa_e_email_unico() {
    let dir = tempfile::tempdir().unwrap();
    let pilha = subir(dir.path()).await;
    let svc = &pilha.nucleo.areas_srv;
    svc.registrar_identidade("ana", "ana@x.com", None, 1)
        .await
        .unwrap();
    let e = svc
        .registrar_identidade("outra", "ana@x.com", None, 1)
        .await
        .unwrap_err();
    assert_eq!(e.status, 409, "{}", e.mensagem);
    // Ambas as linhas têm e-mails válidos (CHECK C3): a conta `ana@fora.com` tem e-mail próprio,
    // enquanto `bob` recebe o e-mail `ana@fora.com` -> chave ambígua recusa (403).
    svc.registrar_identidade("ana@fora.com", "ana-alias@x.com", None, 1)
        .await
        .unwrap();
    svc.registrar_identidade("bob", "ana@fora.com", None, 1)
        .await
        .unwrap();
    let e = svc.resolver_identidade("ana@fora.com").await.unwrap_err();
    assert_eq!(e.status, 403);
    let r = req(pilha.porta, "GET", "/api/orq/estado", TOK_FORA, None).await;
    assert_eq!(r.status, 403, "{}", r.texto());
    // `usuario` nunca sai da parte do e-mail antes do `@`.
    let id = svc.resolver_identidade("sem-mapa@fora.com").await.unwrap();
    assert_eq!(id.usuario, "");
    assert!(!id.chaves_normalizadas().contains(&"sem-mapa".to_owned()));
}

// ------------------------------------------------------------ C-B2 · revogação

/// R A-2 invertida: rebaixada a `somente_leitura` não muda o agendado; fora da área não
/// apaga.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prova_agendado_por_id_ignora_area() {
    let dir = tempfile::tempdir().unwrap();
    let p = subir(dir.path()).await.porta;
    let agora = servico::nucleo::agora_ms();
    let corpo =
        json!({"texto":"lembrete da area fin","quando": agora + 3_600_000, "area_trabalho":"fin"})
            .to_string();
    let r = req(p, "POST", "/api/orq/agendados", TOK_ANA, Some(&corpo)).await;
    assert_eq!(r.status, 201, "{}", r.texto());
    let id = r.json()["id"].as_i64().unwrap();
    let r = req(
        p,
        "PATCH",
        "/api/v1/areas/fin",
        TOK_ADM,
        Some(r#"{"membros":[{"pessoa":"ana","papel_area":"somente_leitura"},"adm"]}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    let r = req(p, "POST", "/api/orq/agendados", TOK_ANA, Some(&corpo)).await;
    assert_eq!(r.status, 403);
    let mudar = json!({"quando": agora + 7_200_000}).to_string();
    let r = req(
        p,
        "PATCH",
        &format!("/api/orq/agendados/{id}"),
        TOK_ANA,
        Some(&mudar),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    // Leitura continua (somente_leitura vê).
    let r = req(p, "GET", "/api/orq/agendados?area=fin", TOK_ANA, None).await;
    assert_eq!(r.status, 200);
    let r = req(
        p,
        "PATCH",
        "/api/v1/areas/fin",
        TOK_ADM,
        Some(r#"{"membros":["adm"]}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    let r = req(
        p,
        "DELETE",
        &format!("/api/orq/agendados/{id}"),
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    let r = req(p, "GET", "/api/orq/agendados?area=fin", TOK_ANA, None).await;
    assert_eq!(r.status, 403);
}

/// R A-2(b) invertida: fora da área, as rotas de uma sessão da área recusam.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prova_sessao_da_area_depois_de_remover_membro() {
    let dir = tempfile::tempdir().unwrap();
    let p = subir_com(dir.path(), |srv| {
        no_e_sessoes(srv, &[("s-fin", Some("fin"), "/srv/areas/fin")]);
    })
    .await
    .porta;
    let r = req(p, "GET", "/api/v1/sessoes/s-fin/eventos", TOK_ANA, None).await;
    assert_eq!(r.status, 200);
    let r = req(
        p,
        "PATCH",
        "/api/v1/areas/fin",
        TOK_ADM,
        Some(r#"{"membros":["adm"]}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    let r = req(p, "GET", "/api/v1/sessoes?area=fin", TOK_ANA, None).await;
    assert_eq!(r.status, 403);
    let r = req(p, "GET", "/api/v1/sessoes/s-fin/eventos", TOK_ANA, None).await;
    assert_eq!(r.status, 403);
    let r = req(p, "GET", "/api/v1/sessoes/s-fin", TOK_ANA, None).await;
    assert_eq!(r.status, 403);
    assert!(!r.texto().contains("/srv/areas/fin"));
    let r = req(
        p,
        "POST",
        "/api/v1/sessoes/s-fin/mensagens",
        TOK_ANA,
        Some(r#"{"texto":"oi"}"#),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    let r = req(p, "GET", "/api/v1/sessoes/s-fin/fila", TOK_ANA, None).await;
    assert_eq!(r.status, 403);
    let r = req(p, "GET", "/api/v1/permissoes?area=fin", TOK_ANA, None).await;
    assert_eq!(r.status, 403);
    // Sem `?area=`, a sessão de onde ela saiu não aparece.
    let r = req(p, "GET", "/api/v1/sessoes", TOK_ANA, None).await;
    assert_eq!(r.status, 200);
    assert!(!r.texto().contains("s-fin"));
}

/// PS-G9: rebaixar, tirar da área e arquivar, repetindo as rotas da lista.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ps_g9_rebaixar_tirar_arquivar() {
    // (estado, membros de fin, arquivar?, esperado escrita, esperado leitura de sessão)
    let casos: [(&str, &str, bool, u16, u16); 3] = [
        (
            "rebaixada",
            r#"{"membros":[{"pessoa":"ana","papel_area":"somente_leitura"},"adm"]}"#,
            false,
            403,
            200,
        ),
        ("removida", r#"{"membros":["adm"]}"#, false, 403, 403),
        ("arquivada", "", true, 409, 200),
    ];
    for (nome, membros, arquivar, esc, leit) in casos {
        let dir = tempfile::tempdir().unwrap();
        let p = subir_com(dir.path(), |srv| {
            no_e_sessoes(srv, &[("s-fin", Some("fin"), "/srv/areas/fin")]);
        })
        .await
        .porta;
        let agora = servico::nucleo::agora_ms();
        let r = req(
            p,
            "POST",
            "/api/orq/itens",
            TOK_ANA,
            Some(r#"{"texto":"item de fin","area":"fin"}"#),
        )
        .await;
        assert_eq!(r.status, 201, "{nome}: {}", r.texto());
        let item = r.json()["id"].as_i64().unwrap();
        let corpo = json!({"texto":"lembrete","quando": agora + 3_600_000, "area_trabalho":"fin"})
            .to_string();
        let r = req(p, "POST", "/api/orq/agendados", TOK_ANA, Some(&corpo)).await;
        assert_eq!(r.status, 201, "{nome}: {}", r.texto());
        let ag = r.json()["id"].as_i64().unwrap();
        let mudar = json!({"quando": agora + 7_200_000}).to_string();

        let r = if arquivar {
            req(p, "POST", "/api/v1/areas/fin/arquivar", TOK_ADM, Some("{}")).await
        } else {
            req(p, "PATCH", "/api/v1/areas/fin", TOK_ADM, Some(membros)).await
        };
        assert_eq!(r.status, 200, "{nome}: {}", r.texto());

        let escrita = [
            (
                "POST",
                format!("/api/orq/itens/{item}/entregue"),
                Some("{}"),
            ),
            (
                "POST",
                format!("/api/orq/itens/{item}/entregar"),
                Some("{}"),
            ),
            (
                "PATCH",
                format!("/api/orq/agendados/{ag}"),
                Some(mudar.as_str()),
            ),
            (
                "POST",
                format!("/api/orq/agendados/{ag}/cancelar"),
                Some("{}"),
            ),
            ("DELETE", format!("/api/orq/agendados/{ag}"), None),
            (
                "POST",
                "/api/v1/sessoes/s-fin/mensagens".to_owned(),
                Some(r#"{"texto":"oi"}"#),
            ),
            ("POST", "/api/v1/sessoes/s-fin/parar".to_owned(), Some("{}")),
            (
                "POST",
                "/api/v1/sessoes/s-fin/fechar".to_owned(),
                Some("{}"),
            ),
        ];
        for (m, c, b) in &escrita {
            let r = req(p, m, c, TOK_ANA, *b).await;
            assert_eq!(r.status, esc, "{nome}: {m} {c}: {}", r.texto());
        }
        for c in ["/api/v1/sessoes/s-fin", "/api/v1/sessoes/s-fin/eventos"] {
            let r = req(p, "GET", c, TOK_ANA, None).await;
            assert_eq!(r.status, leit, "{nome}: GET {c}: {}", r.texto());
        }
        // A lista sem `?area=` só mostra área que a pessoa vê agora (ativa e membro).
        let r = req(p, "GET", "/api/v1/sessoes", TOK_ANA, None).await;
        assert_eq!(r.status, 200);
        assert_eq!(
            r.texto().contains("s-fin"),
            nome == "rebaixada",
            "{nome}: {}",
            r.texto()
        );
    }
}

// ------------------------------------------------------------ C-B3 · sessão com área

/// R A-4 invertida: sessão sem rótulo aparece na área padrão em vez de sumir.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prova_sessao_sem_rotulo_some_da_lista_da_area() {
    let dir = tempfile::tempdir().unwrap();
    let p = subir_com(dir.path(), |srv| {
        no_e_sessoes(srv, &[("s-livre", None, "/home/ana/projetos/x")]);
    })
    .await
    .porta;
    let conta = |r: &Resp| r.json()["sessoes"].as_array().map_or(0, Vec::len);
    let r1 = req(p, "GET", "/api/v1/sessoes?limite=200", TOK_ANA, None).await;
    let r2 = req(
        p,
        "GET",
        "/api/v1/sessoes?limite=200&area=trabalho",
        TOK_ANA,
        None,
    )
    .await;
    let r3 = req(
        p,
        "GET",
        "/api/v1/sessoes?limite=200&area=fin",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!((r1.status, conta(&r1)), (200, 1));
    assert_eq!((r2.status, conta(&r2)), (200, 1));
    assert_eq!((r3.status, conta(&r3)), (200, 0));
}

/// C-B3 / M-5: sessão nova sempre com área; pasta dentro da raiz de outra área é
/// recusada; pasta do Windows (nó remoto) só ganha o rótulo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m5_pasta_presa_a_area() {
    let dir = tempfile::tempdir().unwrap();
    let pilha = subir_com(dir.path(), |srv| no_e_sessoes(srv, &[])).await;
    let p = pilha.porta;
    let fin = pilha.raiz.join("fin").join("x");
    let trab = pilha.raiz.join("trabalho").join("x");
    // M-5 estrito: dentro da pasta de áreas, a pasta tem que existir (*fail closed*).
    std::fs::create_dir_all(&trab).unwrap();
    let abrir = |area: Option<&str>, pasta: &str| {
        let mut d = json!({"no": "no-x", "agente": "falso", "pasta": pasta});
        if let Some(a) = area {
            d["area"] = json!(a);
        }
        d.to_string()
    };
    // `ana@fora.com` não está em `fin` nem no nó; a `ana` está nos dois.
    let r = req(
        p,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&abrir(Some("trabalho"), fin.to_str().unwrap())),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    // Sem `area`: rotulada pela área ativa (trabalho), e a pasta de fin continua barrada.
    let r = req(
        p,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&abrir(None, fin.to_str().unwrap())),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    // Pasta da própria área passa da conferência e para no nó (desconectado no teste).
    let r = req(
        p,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&abrir(Some("trabalho"), trab.to_str().unwrap())),
    )
    .await;
    assert_eq!(r.status, 503, "{}", r.texto());
    // Na pasta de áreas, mas fora da raiz de qualquer área (pasta solta ao lado): 403.
    let solta = pilha.raiz.join("solta").join("x");
    let r = req(
        p,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&abrir(Some("trabalho"), solta.to_str().unwrap())),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    // Fora da pasta de áreas: a `ana` é conta restrita (`usuario`), e a regra estrita do
    // M-5 recusa (só a conta da empresa toda fica com o rótulo; `tests/m5_pasta_area.rs`).
    let r = req(
        p,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&abrir(Some("trabalho"), "/home/ana/projetos/x")),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    // Nó remoto (Windows): não prende pelo caminho da VPS.
    let r = req(
        p,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&abrir(Some("fin"), "C:\\Users\\ana\\proj")),
    )
    .await;
    assert_eq!(r.status, 503, "{}", r.texto());
    // Área em que não é membro: 403 antes de tudo.
    let r = req(
        p,
        "POST",
        "/api/v1/sessoes",
        TOK_FORA,
        Some(&abrir(Some("fin"), "C:\\x")),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.texto());
}

// ------------------------------------------------------------ C-B4 · fluxo e permissões

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn permissoes_por_area_e_por_ti_so_areas_visiveis() {
    let dir = tempfile::tempdir().unwrap();
    let p = subir(dir.path()).await.porta;
    let r = req(p, "GET", "/api/v1/permissoes?area=fin", TOK_ANA, None).await;
    assert_eq!(r.status, 200);
    let r = req(p, "GET", "/api/v1/permissoes?area=fin", TOK_FORA, None).await;
    assert_eq!(r.status, 403);
    let r = req(p, "GET", "/api/orq/por-ti/resumo", TOK_FORA, None).await;
    assert_eq!(r.status, 200);
    assert!(r.json()["por_area"].get("fin").is_none());
    let r = req(p, "GET", "/api/orq/por-ti/resumo", TOK_VIS, None).await;
    assert_eq!(r.json()["memorias_disputa"], 0);
}

// ------------------------------------------------------------ C-B5 · o que é da empresa

/// R A-3 invertida: conta sem área nenhuma não lê nem grava o global.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prova_conta_sem_area_le_e_grava_o_global() {
    let dir = tempfile::tempdir().unwrap();
    let p = subir(dir.path()).await.porta;
    let r = req(
        p,
        "POST",
        "/api/orq/drive/arquivo",
        TOK_ADM,
        Some(r#"{"caminho":"fin/orcamento-2027.md","conteudo":"SEGREDO-DRIVE-FIN","nota":"v1"}"#),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.texto());
    let r = req(p, "GET", "/api/orq/drive?pasta=fin", TOK_ADM, None).await;
    let id = r.json()["arquivos"]
        .as_array()
        .and_then(|l| l.first())
        .and_then(|a| a["id"].as_i64())
        .unwrap();
    let r = req(
        p,
        "POST",
        "/api/orq/memorias",
        TOK_ADM,
        Some(r#"{"escopo":"global","tipo":"regra","titulo":"Margem fin","conteudo":"SEGREDO-MEMORIA-FIN"}"#),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.texto());
    let r = req(p, "GET", "/api/v1/areas", TOK_VIS, None).await;
    assert_eq!(ids_areas(&r), Vec::<String>::new());
    for c in [
        "/api/orq/drive?pasta=fin".to_owned(),
        format!("/api/orq/drive/arquivo/{id}/conteudo"),
        "/api/orq/memorias?consulta=Margem".to_owned(),
        "/api/orq/wiki/projetos".to_owned(),
        "/api/orq/equipe".to_owned(),
        "/api/orq/conectores".to_owned(),
        "/api/orq/nuvem/chaves".to_owned(),
    ] {
        let r = req(p, "GET", &c, TOK_VIS, None).await;
        assert_eq!(r.status, 403, "GET {c}: {}", r.texto());
        assert!(!r.texto().contains("SEGREDO"));
    }
    let r = req(
        p,
        "POST",
        "/api/orq/memorias",
        TOK_VIS,
        Some(r#"{"escopo":"global","tipo":"regra","titulo":"Regra do visitante","conteudo":"gravada sem area"}"#),
    )
    .await;
    assert_eq!(r.status, 403);
    // Membro lê; e o download leva CORP same-origin (C-B7).
    let r = req(
        p,
        "GET",
        &format!("/api/orq/drive/arquivo/{id}/conteudo"),
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert!(r.texto().contains("SEGREDO-DRIVE-FIN"));
    assert!(
        r.cabeca
            .contains("cross-origin-resource-policy: same-origin"),
        "{}",
        r.cabeca
    );
}

/// C-B5: mutação da empresa só com administrador; startup presa à área.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mutacoes_da_empresa_so_admin() {
    let dir = tempfile::tempdir().unwrap();
    let pilha = subir(dir.path()).await;
    let p = pilha.porta;
    for (m, c, b) in [
        ("POST", "/api/orq/equipe/configurar", r#"{}"#),
        (
            "POST",
            "/api/orq/equipe/startups",
            r#"{"slug":"x","nome":"X"}"#,
        ),
        (
            "POST",
            "/api/orq/equipe/setores",
            r#"{"slug":"x","nome":"X"}"#,
        ),
        ("DELETE", "/api/orq/equipe/funcionarios/1", ""),
        ("PUT", "/api/orq/equipe/benchmarks", r#"{}"#),
        (
            "PUT",
            "/api/orq/conectores/1/permissoes",
            r#"{"funcionario_id":1,"nivel":"livre"}"#,
        ),
        ("DELETE", "/api/orq/conectores/1", ""),
        ("DELETE", "/api/orq/nuvem/chaves/1", ""),
    ] {
        let corpo = (!b.is_empty()).then_some(b);
        let r = req(p, m, c, TOK_ANA, corpo).await;
        assert_eq!(r.status, 403, "{m} {c}: {}", r.texto());
    }
    // Admin: startup em área de que não é membro, ou com pasta fora da raiz, recusa.
    let r = req(
        p,
        "POST",
        "/api/orq/equipe/startups",
        TOK_ADM,
        Some(r#"{"slug":"xy","nome":"X","areaTrabalho":"fin","cwdPadrao":"/"}"#),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    let dentro = pilha.raiz.join("fin").join("proj");
    let corpo =
        json!({"slug":"xy","nome":"X","areaTrabalho":"fin","cwdPadrao": dentro}).to_string();
    let r = req(p, "POST", "/api/orq/equipe/startups", TOK_ADM, Some(&corpo)).await;
    assert_eq!(r.status, 201, "{}", r.texto());
}

// ------------------------------------------------------------ C-B6 · raiz de área

/// R B-1 invertida e os casos da G B-03.
#[test]
fn prova_raiz_proibida_com_ponto_ou_barra_dupla() {
    for c in [
        "/./root/areas",
        "//root/areas",
        "/etc/../root/x",
        "/root/areas",
        "/home/pessoa/.ssh",
        "/home/pessoa/.gnupg/x",
        "/home/pessoa/.aws",
        "/home/pessoa/.kube",
        "/home/pessoa/.docker",
        "/srv/x/.secrets",
        "/srv/x/.git",
        "/srv/x/.env.local",
    ] {
        assert!(
            servico::config::caminho_raiz_proibido(Path::new(c)),
            "{c} devia ser proibido"
        );
    }
    let ok = tempfile::tempdir().unwrap();
    assert!(!servico::config::caminho_raiz_proibido(ok.path()));
    assert!(!servico::config::componente_trancado(".env.example", None));
    assert!(servico::config::componente_trancado(
        "gcloud",
        Some(".config")
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raiz_de_area_sem_trancada_aninhada_nem_link() {
    let dir = tempfile::tempdir().unwrap();
    let pilha = subir(dir.path()).await;
    let p = pilha.porta;
    std::fs::create_dir_all(pilha.raiz.join("trabalho/.secrets")).unwrap();
    std::fs::create_dir_all(pilha.raiz.join("trabalho/sub")).unwrap();
    std::fs::create_dir_all(pilha.raiz.join(".git")).unwrap();
    std::os::unix::fs::symlink(pilha.raiz.join("fin"), pilha.raiz.join("atalho")).unwrap();
    let criar = |id: &str, rel: &str| {
        json!({"id": id, "nome": id, "origem": "pasta_existente", "pasta_relativa": rel})
            .to_string()
    };
    let r = req(
        p,
        "POST",
        "/api/v1/areas",
        TOK_ADM,
        Some(&criar("seg", "trabalho/.secrets")),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    let r = req(
        p,
        "POST",
        "/api/v1/areas",
        TOK_ADM,
        Some(&criar("git", ".git")),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    let r = req(
        p,
        "POST",
        "/api/v1/areas",
        TOK_ADM,
        Some(&criar("sub", "trabalho/sub")),
    )
    .await;
    assert_eq!(r.status, 409, "{}", r.texto());
    let r = req(
        p,
        "POST",
        "/api/v1/areas",
        TOK_ADM,
        Some(&criar("atalho", "atalho")),
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.texto());
    let abs = json!({"id":"abs","nome":"abs","origem":"pasta_existente","caminho": pilha.raiz.join("atalho")}).to_string();
    let r = req(p, "POST", "/api/v1/areas", TOK_ADM, Some(&abs)).await;
    assert_eq!(r.status, 400, "{}", r.texto());
    // Vazia nasce no caminho real e não colide.
    let r = req(
        p,
        "POST",
        "/api/v1/areas",
        TOK_ADM,
        Some(r#"{"id":"nova","nome":"Nova","origem":"vazia"}"#),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.texto());
    assert_eq!(
        r.json()["area"]["caminho"],
        json!(pilha.raiz.join("nova").to_string_lossy())
    );
}

#[test]
fn config_recusa_caminho_repetido_aninhado_e_raiz_inexistente() {
    let dir = tempfile::tempdir().unwrap();
    let raiz = dir.path().join("areas");
    std::fs::create_dir_all(raiz.join("a/b")).unwrap();
    let chave = dir.path().join("x.key");
    std::fs::write(&chave, "x").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&chave, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let base = |areas: &str, raiz_txt: &str| {
        format!(
            "pasta_dados = {:?}\nendereco_nos = \"127.0.0.1:0\"\nendereco_api = \"127.0.0.1:0\"\ncertificado = {:?}\nchave_tls = {:?}\nraiz_areas = {raiz_txt:?}\n{areas}",
            dir.path().join("srv"),
            dir.path().join("x.crt"),
            chave
        )
    };
    let a = |id: &str, c: &Path| {
        format!(
            "[[area]]\nid = \"{id}\"\nnome = \"{id}\"\ncaminho = {:?}\n",
            c
        )
    };
    let validar = |t: &str| -> Result<(), String> {
        let c: Config = toml::from_str(t).map_err(|e| e.to_string())?;
        c.conferir()
    };
    let repetido = base(
        &format!("{}{}", a("x", &raiz.join("a")), a("y", &raiz.join("a/./"))),
        raiz.to_str().unwrap(),
    );
    assert!(validar(&repetido).unwrap_err().contains("mesmo caminho"));
    let aninhado = base(
        &format!("{}{}", a("x", &raiz.join("a")), a("y", &raiz.join("a/b"))),
        raiz.to_str().unwrap(),
    );
    assert!(validar(&aninhado).unwrap_err().contains("dentro da outra"));
    let sem_raiz = base("", raiz.join("nao-existe").to_str().unwrap());
    assert!(validar(&sem_raiz).unwrap_err().contains("não existe"));
}

// ------------------------------------------------------------ C-B7 · CAS

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn patch_area_com_etag_velha_da_409() {
    let dir = tempfile::tempdir().unwrap();
    let p = subir(dir.path()).await.porta;
    let r = req(p, "GET", "/api/v1/areas", TOK_ADM, None).await;
    let etag = r.json()["areas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "fin")
        .unwrap()["etag"]
        .as_str()
        .unwrap()
        .to_owned();
    let corpo = |n: &str| json!({"etag_base": etag, "nome": n}).to_string();
    let r = req(
        p,
        "PATCH",
        "/api/v1/areas/fin",
        TOK_ADM,
        Some(&corpo("Fin 2")),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let r = req(
        p,
        "PATCH",
        "/api/v1/areas/fin",
        TOK_ADM,
        Some(&corpo("Fin 3")),
    )
    .await;
    assert_eq!(r.status, 409, "{}", r.texto());
}

// ------------------------------------------------------------ M-3 · rotas da Agenda

/// R M-3 invertida: as rotas da Agenda existem no `28db596`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prova_rotas_da_agenda_ausentes() {
    let dir = tempfile::tempdir().unwrap();
    let p = subir(dir.path()).await.porta;
    for (m, c, b) in [
        ("GET", "/api/orq/webhooks/fontes", None),
        ("GET", "/api/orq/webhooks/entregas?limite=50", None),
        ("GET", "/api/orq/eventos?limite=50", None),
        ("GET", "/api/orq/eventos/chaves", None),
        ("GET", "/api/orq/gatilhos/regras", None),
        ("POST", "/api/orq/agendados/1/mandar-agora", Some("{}")),
        ("POST", "/api/orq/agendados/1/cancelar", Some("{}")),
        (
            "PATCH",
            "/api/orq/rotinas-so/1",
            Some(r#"{"cron":"0 8 * * *"}"#),
        ),
        ("POST", "/api/orq/rotinas-so/1/rodar", Some("{}")),
        ("POST", "/api/orq/rotinas-so/1/alternar", Some("{}")),
        ("GET", "/api/orq/rotinas-so/1/execucoes?limite=25", None),
        ("GET", "/api/orq/agendados", None),
        ("GET", "/api/orq/rotinas-so", None),
    ] {
        let r = req(p, m, c, TOK_ADM, b).await;
        assert_ne!(r.status, 405, "{m} {c}");
        assert!(
            !r.texto().contains("Rota desconhecida"),
            "{m} {c}: {}",
            r.texto()
        );
    }
}

// ------------------------------------------------------------ C-B8 · migrar-legado

#[test]
fn mapear_pessoa_repetido_e_erro() {
    let args = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let base = ["--origem", "/x.db", "--destino", "/y"];
    let mut a = args(&base);
    a.extend(args(&[
        "--mapear-pessoa",
        "a=x@y.com",
        "--mapear-pessoa",
        "b=X@y.com",
    ]));
    assert!(servico::nucleo_migracao::parsear_args_migrar(&a).is_err());
    let mut a = args(&base);
    a.extend(args(&[
        "--mapear-pessoa",
        "a=x@y.com",
        "--mapear-pessoa",
        "A=z@y.com",
    ]));
    assert!(servico::nucleo_migracao::parsear_args_migrar(&a).is_err());
    let mut a = args(&base);
    a.extend(args(&[
        "--mapear-pessoa",
        "a=x@y.com",
        "--mapear-pessoa",
        "b=z@y.com",
    ]));
    assert!(servico::nucleo_migracao::parsear_args_migrar(&a).is_ok());
}

// ------------------------------------------------------------ C-B9 · consultas

async fn plano(pool: &sqlx::SqlitePool, sql: &str, n_params: usize) -> String {
    let texto = format!("EXPLAIN QUERY PLAN {sql}");
    let mut q = sqlx::query(&texto);
    for _ in 0..n_params {
        q = q.bind("x");
    }
    let rows = q.fetch_all(pool).await.unwrap();
    rows.iter()
        .map(|r| {
            use sqlx::Row;
            r.try_get::<String, _>("detail").unwrap_or_default()
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

/// C-B9 (G M-04): as 5 consultas que varriam a tabela inteira, antes e depois.
#[tokio::test]
async fn c_b9_consultas_sem_varredura() {
    let dir = tempfile::tempdir().unwrap();
    let arq = dir.path().join("nucleo.db");
    let banco = nucleo_fundacao::banco::abrir_banco_com_migracoes(
        arq.to_str().unwrap(),
        1,
        nucleo_fundacao::esquema::MIGRACOES_NUCLEO,
    )
    .await
    .unwrap();
    let pool = &banco.pool;
    let casos: [(&str, &str, &str, usize); 5] = [
        (
            "auth_contas",
            "SELECT pessoa FROM auth_contas WHERE lower(pessoa) = ?1 OR lower(email) = ?1 LIMIT 1",
            // Depois: o pedido lê do cache; a única busca no banco é pelo e-mail único.
            "SELECT pessoa FROM auth_contas WHERE email = ?1",
            1,
        ),
        (
            "pessoas",
            "SELECT area_trabalho FROM pessoas WHERE lower(email) = ?1 LIMIT 1",
            "SELECT area_trabalho FROM pessoas WHERE email = ?1 LIMIT 1",
            1,
        ),
        (
            "duvidas",
            "SELECT area_trabalho, COUNT(*) AS qtd FROM duvidas WHERE lower(email) = ?1 AND estado = 'aberta' GROUP BY area_trabalho",
            "SELECT area_trabalho, COUNT(*) AS qtd FROM duvidas WHERE email = ?1 AND estado = 'aberta' GROUP BY area_trabalho",
            1,
        ),
        (
            "trocas",
            "SELECT id FROM trocas WHERE email = ?1 ORDER BY id DESC LIMIT 50",
            "SELECT id FROM trocas WHERE email = ?1 ORDER BY id DESC LIMIT 50",
            1,
        ),
        (
            "desktop_nos",
            "SELECT id FROM desktop_nos WHERE token_hash = ?1 OR token_anterior_hash = ?1",
            "SELECT id FROM desktop_nos WHERE token_hash = ?1 OR token_anterior_hash = ?1",
            1,
        ),
    ];
    // O "antes" de `trocas` e `desktop_nos` é a mesma consulta sem o índice da 048.
    let sem_indice = |t: &str| match t {
        "trocas" => Some((
            "idx_trocas_email_id",
            "CREATE INDEX idx_trocas_email_id ON trocas(email, id)",
        )),
        "desktop_nos" => Some((
            "idx_desktop_nos_token_anterior",
            "CREATE INDEX idx_desktop_nos_token_anterior ON desktop_nos(token_anterior_hash)",
        )),
        _ => None,
    };
    for (tabela, antes, depois, n) in casos {
        let p_antes = match sem_indice(tabela) {
            Some((idx, criar)) => {
                sqlx::query(&format!("DROP INDEX {idx}"))
                    .execute(pool)
                    .await
                    .unwrap();
                let pl = plano(pool, antes, n).await;
                sqlx::query(criar).execute(pool).await.unwrap();
                pl
            }
            None => plano(pool, antes, n).await,
        };
        assert!(
            p_antes.contains(&format!("SCAN {tabela}")),
            "antes {tabela}: {p_antes}"
        );
        let p_depois = plano(pool, depois, n).await;
        println!("PLANO {tabela}\n  antes:  {p_antes}\n  depois: {p_depois}");
        assert!(
            !p_depois.contains(&format!("SCAN {tabela}")) && !p_depois.contains("TEMP B-TREE"),
            "{tabela}: {p_depois}"
        );
    }
    banco.pool.close().await;
}

// ------------------------------------------------------------ C-B11 · v47 → v48

#[tokio::test]
async fn c_b11_banco_v47_recebe_a_048_e_banco_novo_aplica_as_tres() {
    use nucleo_fundacao::esquema::MIGRACOES_NUCLEO;
    use sqlx::Row;
    let dir = tempfile::tempdir().unwrap();
    // 1) Banco criado na v47 (046 + 047 dos gatilhos), com dado.
    let arq = dir.path().join("v47.db");
    let b47 = nucleo_fundacao::banco::abrir_banco_com_migracoes(
        arq.to_str().unwrap(),
        1,
        &MIGRACOES_NUCLEO[..2],
    )
    .await
    .unwrap();
    let v: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&b47.pool)
        .await
        .unwrap();
    assert_eq!(v, 47);
    sqlx::query(
        "INSERT INTO pessoas (email, nome, criado_em, visto_em) VALUES ('leo@x.com', 'Leo', 1, 1)",
    )
    .execute(&b47.pool)
    .await
    .unwrap();
    let gatilhos_antes: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE name = 'gatilho_regras'")
            .fetch_one(&b47.pool)
            .await
            .unwrap_or(0);
    b47.pool.close().await;
    // 2) Reabre com a lista toda: 048..050 rodam na ordem até a versão corrente do núcleo.
    let b49 = nucleo_fundacao::banco::abrir_banco_com_migracoes(
        arq.to_str().unwrap(),
        1,
        MIGRACOES_NUCLEO,
    )
    .await
    .unwrap();
    let v: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&b49.pool)
        .await
        .unwrap();
    assert_eq!(
        v,
        i64::from(nucleo_fundacao::esquema::VERSAO_ESQUEMA_NUCLEO)
    );
    let nomes: Vec<String> =
        sqlx::query("SELECT name FROM sqlite_master WHERE type IN ('table','index')")
            .fetch_all(&b49.pool)
            .await
            .unwrap()
            .iter()
            .map(|r| r.try_get::<String, _>("name").unwrap())
            .collect();
    for n in [
        "areas",
        "areas_membros",
        "auth_contas",
        "sessoes_web",
        "idempotencia_http",
        "eventos_outbox",
        "idx_duvidas_email_estado_area",
        "idx_trocas_email_id",
        "idx_desktop_nos_token_anterior",
    ] {
        assert!(nomes.iter().any(|x| x == n), "falta {n}");
    }
    assert!(
        !nomes.iter().any(|x| x == "pessoa_identidades"),
        "pessoa_identidades deve ter sido aposentada pela 049"
    );
    let gatilhos_depois: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE name = 'gatilho_regras'")
            .fetch_one(&b49.pool)
            .await
            .unwrap_or(0);
    assert_eq!(gatilhos_antes, gatilhos_depois);
    let leo: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pessoas WHERE email = 'leo@x.com'")
        .fetch_one(&b49.pool)
        .await
        .unwrap();
    assert_eq!(leo, 1);
    // `UNIQUE(email)` vale em `auth_contas` no banco que subiu de versão.
    sqlx::query(
        "INSERT INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, criado_em, atualizado_em) \
         VALUES ('leo', 'leo@x.com', 'Leo', 'usuario', 'completo', 'convite_pendente', 'local', 1, 1)",
    )
    .execute(&b49.pool)
    .await
    .unwrap();
    assert!(
        sqlx::query(
            "INSERT INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, criado_em, atualizado_em) \
             VALUES ('outro', 'leo@x.com', 'Outro', 'usuario', 'completo', 'convite_pendente', 'local', 1, 1)",
        )
        .execute(&b49.pool)
        .await
        .is_err()
    );
    b49.pool.close().await;
    // 3) Banco do zero: 046..050.
    let novo = dir.path().join("novo.db");
    let bn = nucleo_fundacao::banco::abrir_banco_com_migracoes(
        novo.to_str().unwrap(),
        1,
        MIGRACOES_NUCLEO,
    )
    .await
    .unwrap();
    let v: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&bn.pool)
        .await
        .unwrap();
    assert_eq!(
        v,
        i64::from(nucleo_fundacao::esquema::VERSAO_ESQUEMA_NUCLEO)
    );
    let tem: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE name IN ('areas','auth_contas','agendados')",
    )
    .fetch_one(&bn.pool)
    .await
    .unwrap();
    assert_eq!(tem, 3);
    bn.pool.close().await;
}

// ------------------------------------------------------------ R2 (rodada cirúrgica)

const SENHA_ANA: &str = "cavalo-correto-onda1-r2";

/// Pedido com cabeçalhos livres (sem Bearer), para o caminho do cookie.
async fn req_cab(
    porta: u16,
    metodo: &str,
    caminho: &str,
    cabs: &[(&str, &str)],
    corpo: Option<&str>,
) -> Resp {
    let dados = corpo.unwrap_or("").as_bytes();
    let mut s = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\nContent-Length: {}\r\n",
        dados.len()
    );
    for (k, v) in cabs {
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
    // Cabeçalho como veio (o valor do cookie diferencia maiúsculas).
    let cabeca = String::from_utf8_lossy(&buf[..i]).into_owned();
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

async fn semear_conversa(pilha: &Pilha, email: &str, area: &str, titulo: &str) -> i64 {
    let t = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO conversas (email, titulo, estado, criado_em, atualizado_em, area_trabalho) \
         VALUES (?1, ?2, 'ativa', ?3, ?3, ?4)",
    )
    .bind(email)
    .bind(titulo)
    .bind(t)
    .bind(area)
    .execute(pilha.nucleo.pool_nucleo())
    .await
    .unwrap()
    .last_insert_rowid()
}

/// Dúvida de conversa como o domínio grava (`regras.rs:3404`): sem `area_trabalho`.
async fn semear_duvida_de_conversa(pilha: &Pilha, email: &str, conversa: i64) -> i64 {
    let t = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, anexos, criado_em) \
         VALUES (?1, ?2, 'posso seguir?', '[]', '[]', ?3)",
    )
    .bind(email)
    .bind(conversa)
    .bind(t)
    .execute(pilha.nucleo.pool_nucleo())
    .await
    .unwrap()
    .last_insert_rowid()
}

async fn estado_duvida(pilha: &Pilha, id: i64) -> String {
    sqlx::query_scalar::<_, String>("SELECT estado FROM duvidas WHERE id = ?1")
        .bind(id)
        .fetch_one(pilha.nucleo.pool_nucleo())
        .await
        .unwrap_or_default()
}

/// R2 A-1 + M-2 invertidas (`r2_p5`): dúvida de conversa vale pela área da conversa, e as
/// rotas por id do `nucleo_rotas_no.rs` conferem a área.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_p5_duvida_de_conversa_e_rotas_do_no_depois_de_sair_da_area() {
    let dir = tempfile::tempdir().unwrap();
    let pilha = subir(dir.path()).await;
    let p = pilha.porta;
    let r = req(
        p,
        "PUT",
        "/api/v1/sessao-web/area-ativa",
        TOK_ANA,
        Some(r#"{"area":"fin"}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    let conv = semear_conversa(&pilha, "ana", "fin", "CONVERSA-SEGREDO-FIN").await;
    let d_ctrl = semear_duvida_de_conversa(&pilha, "ana", conv).await;
    let d1 = semear_duvida_de_conversa(&pilha, "ana", conv).await;
    let d2 = semear_duvida_de_conversa(&pilha, "ana", conv).await;
    // Contagem do Por ti: a dúvida de conversa conta em `fin`, não na área da casa.
    let r = req(p, "GET", "/api/orq/por-ti/resumo", TOK_ANA, None).await;
    assert_eq!(r.json()["por_area"]["fin"], 3, "{}", r.texto());
    assert!(
        r.json()["por_area"].get("trabalho").is_none(),
        "{}",
        r.texto()
    );
    // Membro: trata a dúvida e lê o contexto.
    let r = req(
        p,
        "POST",
        &format!("/api/orq/duvidas/{d_ctrl}/descartar"),
        TOK_ANA,
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let r = req(
        p,
        "GET",
        &format!("/api/orq/equipe-conversa/{conv}/contexto"),
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    // Tira a `ana` de `fin` (ela segue em `trabalho`, a área da casa).
    let r = req(
        p,
        "PATCH",
        "/api/v1/areas/fin",
        TOK_ADM,
        Some(r#"{"membros":["adm","bia"]}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    for (m, c, b) in [
        (
            "POST",
            format!("/api/orq/duvidas/{d1}/descartar"),
            Some("{}"),
        ),
        (
            "POST",
            format!("/api/orq/duvidas/{d2}/responder"),
            Some(r#"{"resposta":"pode"}"#),
        ),
        ("POST", format!("/api/orq/duvidas/{d1}/reabrir"), Some("{}")),
        (
            "GET",
            format!("/api/orq/equipe-conversa/{conv}/contexto"),
            None,
        ),
        (
            "POST",
            format!("/api/orq/equipe-conversa/{conv}/subchats"),
            Some(r#"{"funcionario_id":1,"mensagem":"oi"}"#),
        ),
        (
            "POST",
            format!("/api/orq/equipe-conversa/subchats/{conv}/mandar"),
            Some(r#"{"no_id":"x","mensagem":"oi"}"#),
        ),
        (
            "GET",
            format!("/api/orq/equipe-conversa/subchats/{conv}/ler"),
            None,
        ),
        (
            "POST",
            format!("/api/orq/equipe-conversa/subchats/{conv}/parar"),
            Some("{}"),
        ),
    ] {
        let r = req(p, m, &c, TOK_ANA, b).await;
        assert_eq!(r.status, 403, "{m} {c}: {}", r.texto());
        assert!(!r.texto().contains("CONVERSA-SEGREDO-FIN"));
    }
    assert_eq!(estado_duvida(&pilha, d1).await, "aberta");
    let r = req(p, "GET", "/api/orq/por-ti/resumo", TOK_ANA, None).await;
    assert!(r.json()["por_area"].get("fin").is_none(), "{}", r.texto());
    // Sentido inverso: `bia`, operadora só de `fin`, trata a dúvida da própria conversa.
    let r = req(
        p,
        "PUT",
        "/api/v1/sessao-web/area-ativa",
        TOK_BIA,
        Some(r#"{"area":"fin"}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let conv_b = semear_conversa(&pilha, "bia", "fin", "conversa da bia").await;
    let d_b = semear_duvida_de_conversa(&pilha, "bia", conv_b).await;
    let r = req(
        p,
        "POST",
        &format!("/api/orq/duvidas/{d_b}/descartar"),
        TOK_BIA,
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
}

/// R2 M-1 invertida (`r2_p6`): `GET /api/orq/estado` sem `?area=` autoriza na casca; fora de
/// todas as áreas, 403, sem o item nem a conversa.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_p6_estado_sem_area_depois_de_sair() {
    let dir = tempfile::tempdir().unwrap();
    let pilha = subir(dir.path()).await;
    let p = pilha.porta;
    let r = req(
        p,
        "PUT",
        "/api/v1/sessao-web/area-ativa",
        TOK_ANA,
        Some(r#"{"area":"trabalho"}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    let r = req(
        p,
        "POST",
        "/api/orq/itens",
        TOK_ANA,
        Some(r#"{"texto":"SEGREDO-ITEM-TRABALHO","area":"trabalho"}"#),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.texto());
    semear_conversa(&pilha, "ana", "trabalho", "CONVERSA-SEGREDO-TRABALHO").await;
    let r = req(p, "GET", "/api/orq/estado", TOK_ANA, None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["area"], "trabalho");
    for a in ["trabalho", "fin"] {
        let r = req(
            p,
            "PATCH",
            &format!("/api/v1/areas/{a}"),
            TOK_ADM,
            Some(r#"{"membros":["adm"]}"#),
        )
        .await;
        assert_eq!(r.status, 200);
    }
    for c in [
        "/api/orq/estado",
        "/api/orq/estado?aba=todas",
        "/api/orq/estado?area=trabalho",
    ] {
        let r = req(p, "GET", c, TOK_ANA, None).await;
        assert_eq!(r.status, 403, "GET {c}: {}", r.texto());
        assert!(!r.texto().contains("SEGREDO"), "{c}");
    }
}

/// R2 M-1, outro sintoma (`r2_p1`): a área que a casca autorizou é a que volta.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_estado_usa_a_area_autorizada_pela_casca() {
    let dir = tempfile::tempdir().unwrap();
    let p = subir(dir.path()).await.porta;
    let r = req(p, "GET", "/api/orq/estado?area=fin", TOK_ANA, None).await;
    assert_eq!(
        (r.status, r.json()["area"].clone()),
        (200, json!("fin")),
        "{}",
        r.texto()
    );
    let r = req(p, "GET", "/api/orq/estado?area=trabalho", TOK_FORA, None).await;
    assert_eq!(
        (r.status, r.json()["area"].clone()),
        (200, json!("trabalho")),
        "{}",
        r.texto()
    );
}

async fn contar_estados(pilha: &Pilha) -> std::collections::BTreeMap<String, i64> {
    use sqlx::Row;
    let rows =
        sqlx::query("SELECT email || ':' || estado AS k, COUNT(*) AS n FROM agendados GROUP BY 1")
            .fetch_all(pilha.nucleo.pool_nucleo())
            .await
            .unwrap();
    rows.iter()
        .map(|r| {
            (
                r.try_get::<String, _>("k").unwrap(),
                r.try_get::<i64, _>("n").unwrap(),
            )
        })
        .collect()
}

/// R2 M-3 invertida (`r2_p2`): agendado recusado termina (`cancelado`, com motivo na
/// trilha) e 50 recusados não seguram a agenda dos outros.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_p2_agendado_recusado_termina_e_nao_trava_a_agenda() {
    use servico::nucleo::passo::executar_passo_unico;
    for modo in ["tirar", "arquivar"] {
        let dir = tempfile::tempdir().unwrap();
        let pilha = subir(dir.path()).await;
        let p = pilha.porta;
        let agora = servico::nucleo::agora_ms();
        for i in 0..50 {
            let c = json!({"texto": format!("lembrete {i}"), "quando": agora + 60_000 + i, "area_trabalho": "fin"}).to_string();
            let r = req(p, "POST", "/api/orq/agendados", TOK_ANA, Some(&c)).await;
            assert_eq!(r.status, 201, "{modo}: {}", r.texto());
        }
        let c = json!({"texto": "do adm", "quando": agora + 90_000, "area_trabalho": "trabalho"})
            .to_string();
        let r = req(p, "POST", "/api/orq/agendados", TOK_ADM, Some(&c)).await;
        assert_eq!(r.status, 201, "{}", r.texto());
        let r = if modo == "tirar" {
            req(
                p,
                "PATCH",
                "/api/v1/areas/fin",
                TOK_ADM,
                Some(r#"{"membros":["adm"]}"#),
            )
            .await
        } else {
            req(p, "POST", "/api/v1/areas/fin/arquivar", TOK_ADM, Some("{}")).await
        };
        assert_eq!(r.status, 200);
        let rel = executar_passo_unico(&pilha.nucleo, agora + 120_000).await;
        assert_eq!(
            rel.erros.len(),
            50,
            "{modo}: as 50 recusas aparecem: {:?}",
            rel.erros.first()
        );
        let rel = executar_passo_unico(&pilha.nucleo, agora + 135_000).await;
        assert_eq!(
            rel.agendados_disparados, 1,
            "{modo}: o do adm sai no passo seguinte"
        );
        assert!(
            rel.erros.is_empty(),
            "{modo}: recusado não volta: {:?}",
            rel.erros
        );
        let est = contar_estados(&pilha).await;
        assert_eq!(est.get("ana:cancelado"), Some(&50), "{modo}: {est:?}");
        assert_eq!(est.get("adm:mandado"), Some(&1), "{modo}: {est:?}");
        let motivo: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM registro WHERE acao = 'agendado-recusado'")
                .fetch_one(pilha.nucleo.pool_eventos())
                .await
                .unwrap();
        assert_eq!(motivo, 50, "{modo}: motivo na trilha");
    }
}

/// R2 G N-01: membro gravado sob o e-mail (antes do mapeamento) e mantido na lista não
/// sai da área ao editar.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn n01_membro_gravado_sob_email_mantido_na_edicao() {
    let dir = tempfile::tempdir().unwrap();
    let pilha = subir(dir.path()).await;
    let p = pilha.porta;
    // Linha antiga pelo e-mail (com stub de conta pendente satisfazendo a FK), mapeamento depois.
    sqlx::query(
        "INSERT OR IGNORE INTO auth_contas \
         (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, criado_em, atualizado_em) \
         VALUES ('bia@empresa.com', 'stub-bia@local.invalid', 'Bia', 'usuario', 'completo', 'convite_pendente', 'local', 1, 1)",
    )
    .execute(pilha.nucleo.pool_nucleo())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_por, adicionado_em) \
         VALUES ('fin', 'bia@empresa.com', 'operador', 'teste', 1)",
    )
    .execute(pilha.nucleo.pool_nucleo())
    .await
    .unwrap();
    pilha
        .nucleo
        .areas_srv
        .registrar_identidade("bia", "bia@empresa.com", None, 1)
        .await
        .unwrap();
    let r = req(p, "GET", "/api/orq/estado?area=fin", TOK_BIA, None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    for lista in [
        r#"["adm","ana","bia@empresa.com"]"#,
        r#"["adm","ana","bia"]"#,
    ] {
        let corpo = format!(r#"{{"membros":{lista}}}"#);
        let r = req(p, "PATCH", "/api/v1/areas/fin", TOK_ADM, Some(&corpo)).await;
        assert_eq!(r.status, 200, "{}", r.texto());
        let membros: Vec<String> = r.json()["area"]["membros"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["pessoa"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(membros, vec!["adm", "ana", "bia"], "{lista}");
        let r = req(p, "GET", "/api/orq/estado?area=fin", TOK_BIA, None).await;
        assert_eq!(r.status, 200, "{lista}: {}", r.texto());
    }
}

fn achar_arquivos(dir: &Path, agulha: &str, out: &mut Vec<std::path::PathBuf>) {
    let Ok(l) = std::fs::read_dir(dir) else {
        return;
    };
    for e in l.flatten() {
        let p = e.path();
        if p.is_dir() {
            achar_arquivos(&p, agulha, out);
        } else if std::fs::read_to_string(&p).is_ok_and(|t| t.contains(agulha)) {
            out.push(p);
        }
    }
}

/// R2 G N-02 / B-4: tarefa de regra `criar_tarefa` nasce na raiz real da área e passa pela
/// conferência do disparo (com a área arquivada, não nasce).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn n02_gatilho_criar_tarefa_na_area_real_e_conferida() {
    let dir = tempfile::tempdir().unwrap();
    let pilha = subir(dir.path()).await;
    let p = pilha.porta;
    let r = req(
        p,
        "PUT",
        "/api/v1/sessao-web/area-ativa",
        TOK_ADM,
        Some(r#"{"area":"trabalho"}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    // A fila de tarefas só aceita área com retrato conhecido (como no `nucleo_integracao`).
    let pasta_tar = dir.path().join("srv/nucleo-n2/tarefas");
    std::fs::create_dir_all(&pasta_tar).unwrap();
    std::fs::write(
        pasta_tar.join("area-trabalho.json"),
        json!({"tipo": "retrato", "em": servico::nucleo::agora_ms(), "area": "trabalho", "tarefas": [], "concluidas": []}).to_string(),
    )
    .unwrap();
    let r = req(
        p,
        "POST",
        "/api/orq/gatilhos/regras",
        TOK_ADM,
        Some(r#"{"nome":"Tarefa no push","gatilho_evento":"externo.github.*","acao_tipo":"criar_tarefa","acao_config":{"titulo":"TAREFA-GATILHO-A {{evento}}","objetivo":"criada pelo evento"}}"#),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.texto());
    let ev = pilha
        .nucleo
        .eventos
        .emitir_externo(
            "adm",
            "github.push",
            &json!({"ref": "main"}),
            servico::nucleo::agora_ms(),
        )
        .await;
    assert!(ev.is_ok(), "{:?}", ev.err().map(|e| e.mensagem));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    // A tela da área (que usa a raiz real) enxerga a tarefa do gatilho.
    let r = req(p, "GET", "/api/orq/tarefas?area=trabalho", TOK_ADM, None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert!(
        r.texto().contains("TAREFA-GATILHO-A"),
        "tarefa do gatilho fora da área real: {}",
        r.texto()
    );
    let mut achados = Vec::new();
    achar_arquivos(dir.path(), "TAREFA-GATILHO-A", &mut achados);
    // Nada na pasta fixa antiga (`<dados>/areas/trabalho`), que não é a raiz desta área.
    assert!(
        achados
            .iter()
            .all(|a| !a.starts_with(dir.path().join("srv/nucleo-n2/areas/trabalho"))),
        "{achados:?}"
    );
    // Com `trabalho` arquivada, a regra não grava mais nada lá.
    let r = req(
        p,
        "POST",
        "/api/v1/areas/trabalho/arquivar",
        TOK_ADM,
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let antes = achados.len();
    let _ = pilha
        .nucleo
        .eventos
        .emitir_externo(
            "adm",
            "github.push",
            &json!({"ref": "dev"}),
            servico::nucleo::agora_ms() + 5_000,
        )
        .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let mut depois = Vec::new();
    achar_arquivos(dir.path(), "TAREFA-GATILHO-A", &mut depois);
    let novos: Vec<_> = depois.iter().filter(|d| !achados.contains(d)).collect();
    assert!(
        novos.is_empty() && depois.len() >= antes,
        "com a área arquivada nasceu tarefa: {novos:?}"
    );
}

/// R2 G N-03: leituras do que é da empresa (gatilhos, eventos, Chrome, fiscal) pedem ao
/// menos uma área ativa.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn n03_leituras_globais_pedem_area() {
    let dir = tempfile::tempdir().unwrap();
    let p = subir(dir.path()).await.porta;
    for c in [
        "/api/orq/webhooks/fontes",
        "/api/orq/webhooks/entregas?limite=10",
        "/api/orq/eventos?limite=10",
        "/api/orq/eventos/chaves",
        "/api/orq/gatilhos/regras",
        "/api/orq/chrome/sessoes",
        "/api/orq/subidas/fiscal",
    ] {
        let r = req(p, "GET", c, TOK_VIS, None).await;
        assert_eq!(r.status, 403, "GET {c}: {}", r.texto());
        let r = req(p, "GET", c, TOK_ADM, None).await;
        assert_ne!(r.status, 403, "admin com área, GET {c}: {}", r.texto());
    }
}

/// C-B7 pelo cookie (R2 B-17): `Sec-Fetch-Site` `same-origin` e `none` leem; `cross-site`,
/// `same-site` e ausente recebem 403.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drive_conteudo_pelo_cookie_confere_fetch_metadata() {
    use servico::banco::{self, CONTAS};
    let dir = tempfile::tempdir().unwrap();
    let hash = servico::sessao_web::derivar(SENHA_ANA).unwrap();
    let pilha = subir_com(dir.path(), |srv| {
        srv.banco
            .transacao(|tx| {
                banco::gravar(
                    tx,
                    CONTAS,
                    "ana",
                    &json!({"pessoa": "ana", "nome": "Ana", "papel": "usuario", "senha_hash": hash,
                        "criada_em": "2026-11-30T00:00:00Z", "atualizada_em": "2026-11-30T00:00:00Z"}),
                )
            })
            .unwrap();
    })
    .await;
    let p = pilha.porta;
    let r = req(
        p,
        "POST",
        "/api/orq/drive/arquivo",
        TOK_ADM,
        Some(r#"{"caminho":"fin/x.md","conteudo":"CONTEUDO-DRIVE","nota":"v1"}"#),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.texto());
    let r = req(p, "GET", "/api/orq/drive?pasta=fin", TOK_ADM, None).await;
    let id = r.json()["arquivos"][0]["id"].as_i64().unwrap();
    let corpo = json!({"pessoa": "ana", "senha": SENHA_ANA}).to_string();
    let r = req_cab(
        p,
        "POST",
        "/api/v1/sessao-web/entrar",
        &[("Origin", ORIGEM_OK)],
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let cookie = r
        .cabeca
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|l| l.split_once(':'))
        .and_then(|(_, v)| v.trim().split(';').next())
        .unwrap()
        .to_owned();
    let caminho = format!("/api/orq/drive/arquivo/{id}/conteudo");
    for (site, esperado) in [
        (Some("same-origin"), 200),
        (Some("none"), 200),
        (Some("cross-site"), 403),
        (Some("same-site"), 403),
        (None, 403),
    ] {
        let mut cabs = vec![("Cookie", cookie.as_str())];
        if let Some(s) = site {
            cabs.push(("Sec-Fetch-Site", s));
        }
        let r = req_cab(p, "GET", &caminho, &cabs, None).await;
        assert_eq!(r.status, esperado, "Sec-Fetch-Site {site:?}: {}", r.texto());
        if esperado == 200 {
            assert!(r.texto().contains("CONTEUDO-DRIVE"));
            assert!(
                r.cabeca
                    .to_ascii_lowercase()
                    .contains("cross-origin-resource-policy: same-origin")
            );
        }
    }
}

/// Gate P10/P14 + PS-A1: raiz proibida a mais pelo `servico.toml` (`raizes_proibidas_extras`)
/// é recusada na config e na conferência das raízes.
#[test]
fn raizes_proibidas_extras_do_servico_toml() {
    let dir = tempfile::tempdir().unwrap();
    let raiz = dir.path().join("areas");
    let proibida = dir.path().join("dados-do-host");
    std::fs::create_dir_all(raiz.join("a")).unwrap();
    std::fs::create_dir_all(proibida.join("dentro")).unwrap();
    assert!(!servico::config::caminho_raiz_proibido(
        &proibida.join("dentro")
    ));
    let chave = dir.path().join("x.key");
    std::fs::write(&chave, "x").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&chave, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let toml_txt = format!(
        "pasta_dados = {:?}\nendereco_nos = \"127.0.0.1:0\"\nendereco_api = \"127.0.0.1:0\"\ncertificado = {:?}\nchave_tls = {:?}\nraizes_proibidas_extras = [{:?}]\n[[area]]\nid = \"x\"\nnome = \"x\"\ncaminho = {:?}\n",
        dir.path().join("srv"),
        dir.path().join("x.crt"),
        chave,
        proibida,
        proibida.join("dentro")
    );
    let c: Config = toml::from_str(&toml_txt).unwrap();
    let e = c.conferir().unwrap_err();
    assert!(e.contains("PS-A1"), "{e}");
    // Depois de conferida, a extra vale para qualquer conferência de raiz do processo.
    assert!(servico::config::caminho_raiz_proibido(
        &proibida.join("dentro")
    ));
    assert!(servico::config::caminho_raiz_proibido(&proibida));
    assert!(!servico::config::caminho_raiz_proibido(&raiz.join("a")));
    // Relativa é recusada.
    let rel = toml_txt.replace(
        &format!("raizes_proibidas_extras = [{proibida:?}]"),
        "raizes_proibidas_extras = [\"rel/x\"]",
    );
    let c: Config = toml::from_str(&rel).unwrap();
    assert!(
        c.conferir()
            .unwrap_err()
            .contains("raizes_proibidas_extras")
    );
}

/// R3-M1: erro passageiro do banco na conferência do disparo (a leitura dos membros da área
/// falha, como num `SQLITE_BUSY`) não cancela o agendado: ele volta para a hora dele e sai
/// no passo seguinte.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_m1_erro_passageiro_do_banco_nao_cancela_o_agendado() {
    use servico::nucleo::passo::executar_passo_unico;
    let dir = tempfile::tempdir().unwrap();
    let pilha = subir(dir.path()).await;
    let p = pilha.porta;
    let agora = servico::nucleo::agora_ms();
    let c =
        json!({"texto": "lembrete passageiro", "quando": agora + 60_000, "area_trabalho": "fin"})
            .to_string();
    let r = req(p, "POST", "/api/orq/agendados", TOK_ANA, Some(&c)).await;
    assert_eq!(r.status, 201, "{}", r.texto());
    let pool = pilha.nucleo.pool_nucleo();
    sqlx::query("ALTER TABLE areas_membros RENAME TO areas_membros_fora")
        .execute(pool)
        .await
        .unwrap();
    let rel = executar_passo_unico(&pilha.nucleo, agora + 120_000).await;
    sqlx::query("ALTER TABLE areas_membros_fora RENAME TO areas_membros")
        .execute(pool)
        .await
        .unwrap();
    let erros_ag: Vec<&String> = rel
        .erros
        .iter()
        .filter(|e| e.starts_with("agendado"))
        .collect();
    assert_eq!(rel.agendados_disparados, 0, "{:?}", rel.erros);
    assert_eq!(erros_ag.len(), 1, "{:?}", rel.erros);
    assert!(!erros_ag[0].contains("cancelado"), "{erros_ag:?}");
    let est = contar_estados(&pilha).await;
    assert_eq!(
        est.get("ana:agendado"),
        Some(&1),
        "volta para a hora: {est:?}"
    );
    let recusas: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM registro WHERE acao = 'agendado-recusado'")
            .fetch_one(pilha.nucleo.pool_eventos())
            .await
            .unwrap();
    assert_eq!(recusas, 0, "erro passageiro não é recusa");
    let rel = executar_passo_unico(&pilha.nucleo, agora + 135_000).await;
    assert_eq!(rel.agendados_disparados, 1, "{:?}", rel.erros);
    let est = contar_estados(&pilha).await;
    assert_eq!(est.get("ana:mandado"), Some(&1), "{est:?}");
}

/// R3-B2: agendado preso a conversa arquivada termina no primeiro passo (cancelado, com
/// motivo), em vez de voltar ao lote a cada 15 s; ainda não é a hora é só corrida.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_b2_agendado_de_conversa_fora_de_alcance_termina() {
    use servico::nucleo::passo::executar_passo_unico;
    let dir = tempfile::tempdir().unwrap();
    let pilha = subir(dir.path()).await;
    let pool = pilha.nucleo.pool_nucleo();
    let agora = servico::nucleo::agora_ms();
    let conv = semear_conversa(&pilha, "ana", "fin", "conversa arquivada").await;
    sqlx::query("UPDATE conversas SET estado = 'arquivada', sessao = 's-b2' WHERE id = ?1")
        .bind(conv)
        .execute(pool)
        .await
        .unwrap();
    for (texto, quando) in [("preso", agora + 60_000), ("depois", agora + 3_600_000)] {
        sqlx::query(
            "INSERT INTO agendados (email, conversa_id, texto, quando, area_trabalho, criado_em, atualizado_em) \
             VALUES ('ana', ?1, ?2, ?3, 'fin', ?4, ?4)",
        )
        .bind(conv)
        .bind(texto)
        .bind(quando)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();
    }
    let rel = executar_passo_unico(&pilha.nucleo, agora + 120_000).await;
    let erros_ag: Vec<&String> = rel
        .erros
        .iter()
        .filter(|e| e.starts_with("agendado"))
        .collect();
    assert_eq!(erros_ag.len(), 1, "{:?}", rel.erros);
    assert!(erros_ag[0].contains("cancelado"), "{erros_ag:?}");
    let rel = executar_passo_unico(&pilha.nucleo, agora + 135_000).await;
    assert!(
        !rel.erros.iter().any(|e| e.starts_with("agendado")),
        "não volta ao lote: {:?}",
        rel.erros
    );
    let est = contar_estados(&pilha).await;
    assert_eq!(est.get("ana:cancelado"), Some(&1), "{est:?}");
    assert_eq!(
        est.get("ana:agendado"),
        Some(&1),
        "o de depois espera: {est:?}"
    );
    let por: String =
        sqlx::query_scalar("SELECT cancelado_por FROM agendados WHERE texto = 'preso'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(por, "sistema");
    let motivo: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM registro WHERE acao = 'agendado-recusado'")
            .fetch_one(pilha.nucleo.pool_eventos())
            .await
            .unwrap();
    assert_eq!(motivo, 1, "motivo na trilha");
}

/// R3-M2: subchat de verdade (`mae_id` preenchido, linha antiga sem `area_trabalho`) vale pela
/// área da conversa mãe, nas 3 rotas `subchats/{id}`, na dúvida e no pedido de conector
/// nascidos nele. `mandar|ler|parar` sem motor ficam em 503 para quem é da área.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_m2_subchat_vale_pela_area_da_conversa_mae() {
    let dir = tempfile::tempdir().unwrap();
    let pilha = subir(dir.path()).await;
    let p = pilha.porta;
    let pool = pilha.nucleo.pool_nucleo();
    let t = servico::nucleo::agora_ms();
    let r = req(
        p,
        "PUT",
        "/api/v1/sessao-web/area-ativa",
        TOK_ANA,
        Some(r#"{"area":"fin"}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    let subchat = |email: &'static str, mae: i64| async move {
        sqlx::query(
            "INSERT INTO conversas (email, titulo, estado, mae_id, sessao, criado_em, atualizado_em) \
             VALUES (?1, 'SUBCHAT-SEGREDO-FIN', 'ativa', ?2, 's-sub', ?3, ?3)",
        )
        .bind(email)
        .bind(mae)
        .bind(t)
        .execute(pool)
        .await
        .unwrap()
        .last_insert_rowid()
    };
    let mae = semear_conversa(&pilha, "ana", "fin", "mãe em fin").await;
    let sub = subchat("ana", mae).await;
    let duv = semear_duvida_de_conversa(&pilha, "ana", sub).await;
    sqlx::query(
        "INSERT INTO conector_chamadas (email, conector_id, funcionario_id, conversa_id, ferramenta, argumentos, leitura, estado, criado_em, atualizado_em) \
         VALUES ('ana', 1, 0, ?1, 'listar', '{}', 0, 'pendente', ?2, ?2)",
    )
    .bind(sub)
    .bind(t)
    .execute(pool)
    .await
    .unwrap();
    let rotas = |id: i64| {
        [
            (
                "POST",
                format!("/api/orq/equipe-conversa/subchats/{id}/mandar"),
                Some(r#"{"no_id":"x","mensagem":"oi"}"#),
            ),
            (
                "GET",
                format!("/api/orq/equipe-conversa/subchats/{id}/ler"),
                None,
            ),
            (
                "POST",
                format!("/api/orq/equipe-conversa/subchats/{id}/parar"),
                Some("{}"),
            ),
        ]
    };
    // Recusa da área (a da autorização por objeto), não a de outra regra depois dela (o
    // `mandar` ainda confere a permissão no nó, S-22/S-23).
    let recusa_de_area = |r: &Resp| r.status == 403 && r.texto().contains("área");
    // Membro de `fin`: passa da área (o motor de subchat está desligado aqui).
    for (m, c, b) in rotas(sub) {
        let r = req(p, m, &c, TOK_ANA, b).await;
        assert!(!recusa_de_area(&r), "{m} {c}: {}", r.texto());
    }
    // Contagens: dúvida e pedido do subchat contam em `fin`, não na área da casa.
    let r = req(p, "GET", "/api/orq/por-ti/resumo", TOK_ANA, None).await;
    assert_eq!(r.json()["por_area"]["fin"], 1, "{}", r.texto());
    assert!(
        r.json()["por_area"].get("trabalho").is_none(),
        "{}",
        r.texto()
    );
    let r = req(p, "GET", "/api/orq/por-ti/resumo?area=fin", TOK_ANA, None).await;
    assert_eq!(r.json()["pedidos_conector"], 1, "{}", r.texto());
    let r = req(
        p,
        "GET",
        "/api/orq/por-ti/resumo?area=trabalho",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r.json()["pedidos_conector"], 0, "{}", r.texto());
    // Tira a `ana` de `fin` (ela segue em `trabalho`, a área da casa).
    let r = req(
        p,
        "PATCH",
        "/api/v1/areas/fin",
        TOK_ADM,
        Some(r#"{"membros":["adm","bia"]}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    for (m, c, b) in rotas(sub) {
        let r = req(p, m, &c, TOK_ANA, b).await;
        assert!(recusa_de_area(&r), "{m} {c}: {} {}", r.status, r.texto());
        assert!(!r.texto().contains("SUBCHAT-SEGREDO-FIN"));
    }
    let r = req(
        p,
        "POST",
        &format!("/api/orq/duvidas/{duv}/descartar"),
        TOK_ANA,
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.texto());
    assert_eq!(estado_duvida(&pilha, duv).await, "aberta");
    // Sentido inverso: `bia`, só de `fin`, alcança o próprio subchat de uma conversa de `fin`.
    let r = req(
        p,
        "PUT",
        "/api/v1/sessao-web/area-ativa",
        TOK_BIA,
        Some(r#"{"area":"fin"}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let mae_b = semear_conversa(&pilha, "bia", "fin", "mãe da bia").await;
    let sub_b = subchat("bia", mae_b).await;
    for (m, c, b) in rotas(sub_b) {
        let r = req(p, m, &c, TOK_BIA, b).await;
        assert!(!recusa_de_area(&r), "{m} {c}: {}", r.texto());
    }
    let d_b = semear_duvida_de_conversa(&pilha, "bia", sub_b).await;
    let r = req(
        p,
        "POST",
        &format!("/api/orq/duvidas/{d_b}/descartar"),
        TOK_BIA,
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
}

/// R4-1 (`R3-01` + armadilha `nucleo_passo.rs:84` + P2 da R3b):
/// - 50+1 avulsos de conta sem usuário (`409`) → os 50 encerram e o 51º de outra pessoa sai;
/// - série (`repetir > 0`) com `409` → avança `quando`, segue `agendado`, `vezes = 0`, anota
///   `agendado-recusado` e não reentra no passo seguinte;
/// - identidade ambígua → erro no relatório e pula linha sem disparar nem cancelar;
/// - clique manual (`POST /api/orq/agendados/{id}/mandar-agora`) só recusa sem cancelar
///   (tanto `409` sem usuário quanto `409` de conversa arquivada).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r4_1_recusa_409_avulso_serie_identidade_ambigua_e_manual() {
    use servico::nucleo::passo::executar_passo_unico;

    // 1) 50 avulsos de `ana@fora.com` (sem `usuario` local → 409) + 1 do `adm` (51º).
    {
        let dir = tempfile::tempdir().unwrap();
        let pilha = subir(dir.path()).await;
        let p = pilha.porta;
        let pool = pilha.nucleo.pool_nucleo();
        let agora = servico::nucleo::agora_ms();
        for i in 0..50i64 {
            sqlx::query(
                "INSERT INTO agendados (email, texto, quando, area_trabalho, criado_em, atualizado_em) \
                 VALUES ('ana@fora.com', ?1, ?2, 'trabalho', ?3, ?3)",
            )
            .bind(format!("fora {i}"))
            .bind(agora + 60_000 + i)
            .bind(agora)
            .execute(pool)
            .await
            .unwrap();
        }
        let c =
            json!({"texto": "do adm 51", "quando": agora + 90_000, "area_trabalho": "trabalho"})
                .to_string();
        let r = req(p, "POST", "/api/orq/agendados", TOK_ADM, Some(&c)).await;
        assert_eq!(r.status, 201, "{}", r.texto());

        let rel1 = executar_passo_unico(&pilha.nucleo, agora + 120_000).await;
        assert_eq!(rel1.agendados_disparados, 0, "{:?}", rel1.erros);
        let cancelados_log: Vec<&String> = rel1
            .erros
            .iter()
            .filter(|e| e.contains("cancelado"))
            .collect();
        assert_eq!(cancelados_log.len(), 50, "{:?}", rel1.erros.first());

        let rel2 = executar_passo_unico(&pilha.nucleo, agora + 135_000).await;
        assert_eq!(
            rel2.agendados_disparados, 1,
            "51º do adm sai: {:?}",
            rel2.erros
        );
        assert!(
            !rel2.erros.iter().any(|e| e.starts_with("agendado")),
            "{:?}",
            rel2.erros
        );
        let est = contar_estados(&pilha).await;
        assert_eq!(est.get("ana@fora.com:cancelado"), Some(&50), "{est:?}");
        assert_eq!(est.get("adm:mandado"), Some(&1), "{est:?}");
        let recusas: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM registro WHERE acao = 'agendado-recusado'")
                .fetch_one(pilha.nucleo.pool_eventos())
                .await
                .unwrap();
        assert_eq!(recusas, 50);
    }

    // 2) Série (`repetir = 60`) com 409 pula só esta ocorrência + clique manual não cancela.
    {
        let dir = tempfile::tempdir().unwrap();
        let pilha = subir(dir.path()).await;
        let p = pilha.porta;
        let pool = pilha.nucleo.pool_nucleo();
        let agora = servico::nucleo::agora_ms();

        let id_serie: i64 = sqlx::query_scalar(
            "INSERT INTO agendados (email, texto, quando, repetir, area_trabalho, criado_em, atualizado_em) \
             VALUES ('ana@fora.com', 'série sem usuário', ?1, 60, 'trabalho', ?2, ?2) RETURNING id",
        )
        .bind(agora + 60_000)
        .bind(agora)
        .fetch_one(pool)
        .await
        .unwrap();

        let t_passo = agora + 120_000;
        let rel = executar_passo_unico(&pilha.nucleo, t_passo).await;
        assert_eq!(rel.agendados_disparados, 0);
        assert!(
            rel.erros.iter().any(|e| e.contains("pulado")),
            "{:?}",
            rel.erros
        );
        let (est_s, q_s, v_s): (String, i64, i64) =
            sqlx::query_as("SELECT estado, quando, vezes FROM agendados WHERE id = ?1")
                .bind(id_serie)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(est_s, "agendado", "série não é cancelada");
        assert!(q_s > t_passo, "quando avançou: {q_s} > {t_passo}");
        assert_eq!(v_s, 0, "sem somar vezes");
        let recusas: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM registro WHERE acao = 'agendado-recusado'")
                .fetch_one(pilha.nucleo.pool_eventos())
                .await
                .unwrap();
        assert_eq!(recusas, 1);

        // Próximo passo imediato não reprocessa a série.
        let rel2 = executar_passo_unico(&pilha.nucleo, t_passo + 15_000).await;
        assert!(
            !rel2.erros.iter().any(|e| e.starts_with("agendado")),
            "{:?}",
            rel2.erros
        );

        // Clique manual ("mandar-agora") em avulso sem usuário → 409 e continua `agendado`.
        let id_av: i64 = sqlx::query_scalar(
            "INSERT INTO agendados (email, texto, quando, area_trabalho, criado_em, atualizado_em) \
             VALUES ('ana@fora.com', 'manual fora', ?1, 'trabalho', ?2, ?2) RETURNING id",
        )
        .bind(agora + 3_600_000)
        .bind(agora)
        .fetch_one(pool)
        .await
        .unwrap();
        let r = req(
            p,
            "POST",
            &format!("/api/orq/agendados/{id_av}/mandar-agora"),
            TOK_FORA,
            Some("{}"),
        )
        .await;
        assert_eq!(r.status, 409, "{}", r.texto());
        let est_av: String = sqlx::query_scalar("SELECT estado FROM agendados WHERE id = ?1")
            .bind(id_av)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(est_av, "agendado", "clique manual não cancela avulso");

        // Clique manual ("mandar-agora") em agendado de conversa arquivada → 409 e continua `agendado`.
        let conv = semear_conversa(&pilha, "ana", "fin", "arq manual").await;
        sqlx::query("UPDATE conversas SET estado = 'arquivada', sessao = 's-arq' WHERE id = ?1")
            .bind(conv)
            .execute(pool)
            .await
            .unwrap();
        let id_conv_arq: i64 = sqlx::query_scalar(
            "INSERT INTO agendados (email, conversa_id, texto, quando, area_trabalho, criado_em, atualizado_em) \
             VALUES ('ana', ?1, 'manual arq', ?2, 'fin', ?3, ?3) RETURNING id",
        )
        .bind(conv)
        .bind(agora + 3_600_000)
        .bind(agora)
        .fetch_one(pool)
        .await
        .unwrap();
        let r = req(
            p,
            "POST",
            &format!("/api/orq/agendados/{id_conv_arq}/mandar-agora"),
            TOK_ANA,
            Some("{}"),
        )
        .await;
        assert_eq!(r.status, 409, "{}", r.texto());
        let est_ca: String = sqlx::query_scalar("SELECT estado FROM agendados WHERE id = ?1")
            .bind(id_conv_arq)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(
            est_ca, "agendado",
            "clique manual não cancela agendado de conversa arquivada"
        );
    }

    // 3) Identidade ambígua em `nucleo_passo.rs`: registra erro e pula sem disparar nem cancelar.
    {
        let dir = tempfile::tempdir().unwrap();
        let pilha = subir(dir.path()).await;
        let p = pilha.porta;
        let pool = pilha.nucleo.pool_nucleo();
        let agora = servico::nucleo::agora_ms();
        let q_orig = agora + 60_000;
        pilha
            .nucleo
            .areas_srv
            .registrar_identidade("ana@fora.com", "ana@fora.com", Some("anafora"), 1)
            .await
            .unwrap();
        let c =
            json!({"texto": "identidade ambigua", "quando": q_orig, "area_trabalho": "trabalho"})
                .to_string();
        let r = req(p, "POST", "/api/orq/agendados", TOK_FORA, Some(&c)).await;
        assert_eq!(r.status, 201, "{}", r.texto());
        let id_amb = r.json()["id"].as_i64().unwrap();

        sqlx::query(
            "INSERT INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, criado_em, atualizado_em) VALUES \
             ('ana@fora.com', 'ana-real@empresa.com', 'Ana', 'usuario', 'completo', 'convite_pendente', 'local', 1, 1), \
             ('outra', 'ana@fora.com', 'Outra', 'usuario', 'completo', 'convite_pendente', 'local', 1, 1) \
             ON CONFLICT(pessoa) DO UPDATE SET email = excluded.email",
        )
        .execute(pool)
        .await
        .unwrap();
        pilha.nucleo.areas_srv.recarregar_cache().await.unwrap();

        let rel = executar_passo_unico(&pilha.nucleo, agora + 120_000).await;
        assert_eq!(rel.agendados_disparados, 0);
        assert!(
            rel.erros.iter().any(|e| e.contains("identidade")),
            "{:?}",
            rel.erros
        );
        let (est_a, q_a): (String, i64) =
            sqlx::query_as("SELECT estado, quando FROM agendados WHERE id = ?1")
                .bind(id_amb)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(est_a, "agendado", "identidade ambígua não cancela");
        assert_eq!(q_a, q_orig, "identidade ambígua não altera quando");
        let recusas: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM registro WHERE acao = 'agendado-recusado'")
                .fetch_one(pilha.nucleo.pool_eventos())
                .await
                .unwrap();
        assert_eq!(recusas, 0);
    }
}

/// R4-2 (`R3-02`): agendado com `conversa_id = Some(cid)` passa por `conferir_disparo` antes do
/// CAS: área arquivada ou dono rebaixado a `somente_leitura` cancela com motivo sem tocar em
/// `conversas.orquestrada`; com área ativa passa da conferência e fica retido (G8: sem executor).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r4_2_agendado_de_conversa_confere_disparo_antes_do_cas() {
    use servico::nucleo::passo::executar_passo_unico;

    for modo in ["arquivar", "rebaixar", "ativa"] {
        let dir = tempfile::tempdir().unwrap();
        let pilha = subir(dir.path()).await;
        let p = pilha.porta;
        let pool = pilha.nucleo.pool_nucleo();
        let agora = servico::nucleo::agora_ms();

        let conv = semear_conversa(&pilha, "ana", "fin", "conversa r4-2").await;
        sqlx::query(
            "UPDATE conversas SET estado = 'ativa', sessao = 's-r42', orquestrada = 0 WHERE id = ?1",
        )
        .bind(conv)
        .execute(pool)
        .await
        .unwrap();
        let ag_id: i64 = sqlx::query_scalar(
            "INSERT INTO agendados (email, conversa_id, texto, quando, area_trabalho, criado_em, atualizado_em) \
             VALUES ('ana', ?1, 'disparo conv', ?2, 'fin', ?3, ?3) RETURNING id",
        )
        .bind(conv)
        .bind(agora + 60_000)
        .bind(agora)
        .fetch_one(pool)
        .await
        .unwrap();

        if modo == "arquivar" {
            let r = req(p, "POST", "/api/v1/areas/fin/arquivar", TOK_ADM, Some("{}")).await;
            assert_eq!(r.status, 200, "{}", r.texto());
        } else if modo == "rebaixar" {
            let r = req(
                p,
                "PATCH",
                "/api/v1/areas/fin",
                TOK_ADM,
                Some(r#"{"membros":[{"pessoa":"ana","papel_area":"somente_leitura"},"adm"]}"#),
            )
            .await;
            assert_eq!(r.status, 200, "{}", r.texto());
        }

        let rel = executar_passo_unico(&pilha.nucleo, agora + 120_000).await;
        let (est, por): (String, String) =
            sqlx::query_as("SELECT estado, cancelado_por FROM agendados WHERE id = ?1")
                .bind(ag_id)
                .fetch_one(pool)
                .await
                .unwrap();
        let orq: i64 = sqlx::query_scalar("SELECT orquestrada FROM conversas WHERE id = ?1")
            .bind(conv)
            .fetch_one(pool)
            .await
            .unwrap();
        let recusas: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM registro WHERE acao = 'agendado-recusado'")
                .fetch_one(pilha.nucleo.pool_eventos())
                .await
                .unwrap();

        if modo == "ativa" {
            // G8: o assert antigo (`disparados == 1`, `est == "mandado"`) afirmava o defeito do
            // G8: o passo marcava `mandado` sem entregar nada à conversa. Autorizado, ele passa
            // da conferência, mas sem executor de sessão segue `agendado`, retido e contado.
            assert_eq!(rel.agendados_disparados, 0, "{modo}: {:?}", rel.erros);
            assert_eq!(rel.agendados_conversa_retidos, 1, "{modo}: {:?}", rel.erros);
            assert_eq!(est, "agendado", "{modo}: sem entrega não vira mandado");
            assert_eq!(orq, 1, "{modo}: marca orquestrada quando autorizada");
            assert_eq!(recusas, 0, "{modo}");
        } else {
            assert_eq!(rel.agendados_disparados, 0, "{modo}: {:?}", rel.erros);
            assert!(
                rel.erros.iter().any(|e| e.contains("cancelado")),
                "{modo}: {:?}",
                rel.erros
            );
            assert_eq!(est, "cancelado", "{modo}");
            assert_eq!(por, "sistema", "{modo}");
            assert_eq!(orq, 0, "{modo}: orquestrada tem que ficar intocada");
            assert_eq!(recusas, 1, "{modo}: motivo gravado na trilha");
        }
    }
}

/// R4-3 (`R3-03`):
/// - `GET /api/orq/equipe-conversa/subchats/{id}/ler` é leitura pura (`somente_leitura` passa da
///   área; `mandar`/`parar` continuam barrando escrita);
/// - `GET /api/orq/retomada/resumo` exige ao menos uma área ativa (`403` para conta sem área).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r4_3_ler_subchat_somente_leitura_e_retomada_resumo_sem_area() {
    let dir = tempfile::tempdir().unwrap();
    let pilha = subir(dir.path()).await;
    let p = pilha.porta;
    let pool = pilha.nucleo.pool_nucleo();
    let t = servico::nucleo::agora_ms();

    let mae = semear_conversa(&pilha, "ana", "fin", "mãe r4-3").await;
    let sub: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, estado, mae_id, sessao, area_trabalho, criado_em, atualizado_em) \
         VALUES ('ana', 'sub r4-3', 'ativa', ?1, 's-r43', 'fin', ?2, ?2) RETURNING id",
    )
    .bind(mae)
    .bind(t)
    .fetch_one(pool)
    .await
    .unwrap();

    // Rebaixa `ana` para `somente_leitura` em `fin`.
    let r = req(
        p,
        "PATCH",
        "/api/v1/areas/fin",
        TOK_ADM,
        Some(r#"{"membros":[{"pessoa":"ana","papel_area":"somente_leitura"},"adm"]}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());

    let recusa_de_area = |r: &Resp| r.status == 403 && r.texto().contains("área");
    // GET ler: passa da área mesmo como `somente_leitura` (sem motor, cai na regra do nó/motor).
    let r_ler = req(
        p,
        "GET",
        &format!("/api/orq/equipe-conversa/subchats/{sub}/ler"),
        TOK_ANA,
        None,
    )
    .await;
    assert!(
        !recusa_de_area(&r_ler),
        "somente_leitura deve passar da área em ler subchat: {} {}",
        r_ler.status,
        r_ler.texto()
    );
    // POST mandar e parar: continuam exigindo escrita na área.
    for (rota, corpo) in [
        (
            format!("/api/orq/equipe-conversa/subchats/{sub}/mandar"),
            r#"{"no_id":"x","mensagem":"oi"}"#,
        ),
        (
            format!("/api/orq/equipe-conversa/subchats/{sub}/parar"),
            r#"{"no_id":"x","motivo":"fim"}"#,
        ),
    ] {
        let r = req(p, "POST", &rota, TOK_ANA, Some(corpo)).await;
        assert!(
            recusa_de_area(&r),
            "escrita deve recusar somente_leitura em {rota}: {} {}",
            r.status,
            r.texto()
        );
    }

    // `GET /api/orq/retomada/resumo`: conta sem área (`TOK_VIS`) leva 403; `TOK_ANA` leva 200.
    let r_vis = req(p, "GET", "/api/orq/retomada/resumo", TOK_VIS, None).await;
    assert_eq!(r_vis.status, 403, "{}", r_vis.texto());
    let r_ana = req(p, "GET", "/api/orq/retomada/resumo", TOK_ANA, None).await;
    assert_eq!(r_ana.status, 200, "{}", r_ana.texto());
}
