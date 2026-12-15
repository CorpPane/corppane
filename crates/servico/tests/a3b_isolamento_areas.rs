//! A-3b: o isolamento por área vale no serviço (Drive, Wiki e Memórias).
//!
//! Antes, os invólucros do `servico` chamavam o domínio com `ChamadorArea::Sistema`, e o recorte
//! da A-3a não protegia ninguém pela API. Aqui, em processo (`montar_app` + domínio N2 com o
//! seed de `executar()`), provamos:
//!
//! - pessoa da área X não lê, não busca, não lista nem altera Drive, Wiki ou Memória da área Y,
//!   e o recurso alheio responde igual ao inexistente (404, sem oráculo);
//! - administrador fora da lista segue o C3 (lê áreas e arquivos: "Sim");
//! - o agente (token MCP de uma conversa) fica preso à área da conversa, mesmo que o dono seja
//!   membro de outras áreas.
//!
//! Escrito sem rodar (fatia sem `cargo`): o arranjo copia o de `onda1_regressao.rs`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, RegistroTokenMcp, sha256_hex};
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Srv, montar_app};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ORIGEM_OK: &str = "https://tela.exemplo";
/// Membro de `trabalho`, `fin` e `cofre`.
const TOK_ANA: &str = "tok-ana-a3b-0123456789abcdef";
/// Membro só de `trabalho` (a "pessoa A da área X").
const TOK_FORA: &str = "tok-fora-a3b-0123456789abcdef";
/// Administrador listado em `trabalho` e `fin`, fora da lista de `cofre`.
const TOK_ADM: &str = "tok-adm-a3b-0123456789abcdef";

/// Palavra única dos dados da área `fin` (a "área Y").
const SEGREDO: &str = "zarabatanafin";
/// Palavra única dos dados da área `cofre` (só `ana` na lista).
const SEGREDO_COFRE: &str = "quilombocofre";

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
}

async fn subir(dir: &Path) -> Pilha {
    let pasta_srv = dir.join("srv");
    std::fs::create_dir_all(&pasta_srv).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let raiz = dir.join("areas");
    for a in ["trabalho", "fin", "cofre"] {
        std::fs::create_dir_all(raiz.join(a)).unwrap();
    }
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
            token(TOK_FORA, "fora", Papel::Usuario),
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
            area("trabalho", &raiz.join("trabalho"), &["ana", "fora", "adm"]),
            area("fin", &raiz.join("fin"), &["ana", "adm"]),
            area("cofre", &raiz.join("cofre"), &["ana"]),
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
    let pessoas: Vec<String> = vec!["adm".into(), "ana".into(), "fora".into()];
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
    Pilha { porta, nucleo }
}

async fn area_ativa(p: u16, tok: &str, area: &str) {
    let r = req(
        p,
        "PUT",
        "/api/v1/sessao-web/area-ativa",
        tok,
        Some(&json!({ "area": area }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "área ativa {area}: {}", r.texto());
}

/// Ids do que `ana` gravou numa área: arquivo do Drive, memória, projeto e página da Wiki.
struct Semeado {
    arquivo: i64,
    memoria: i64,
    pagina: i64,
    slug_projeto: String,
}

/// `ana` grava, na área `area`, um arquivo, uma memória e uma página de Wiki com `palavra`.
async fn semear_area(p: u16, area: &str, palavra: &str) -> Semeado {
    area_ativa(p, TOK_ANA, area).await;
    let caminho = format!("relatorios/{palavra}.md");
    let r = req(
        p,
        "POST",
        "/api/orq/drive/arquivo",
        TOK_ANA,
        Some(
            &json!({ "caminho": caminho, "conteudo": format!("conteudo {palavra}"), "nota": "v1" })
                .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 201, "drive {area}: {}", r.texto());
    let r = req(
        p,
        "GET",
        &format!("/api/orq/drive?busca={palavra}"),
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let arquivo = r.json()["arquivos"]
        .as_array()
        .and_then(|l| {
            l.iter()
                .find(|a| a["caminho"].as_str().is_some_and(|c| c.contains(palavra)))
        })
        .and_then(|a| a["id"].as_i64())
        .unwrap_or_else(|| panic!("arquivo de {area} na listagem: {}", r.texto()));

    let r = req(
        p,
        "POST",
        "/api/orq/memorias",
        TOK_ANA,
        Some(
            &json!({
                "escopo": "global", "tipo": "regra",
                "titulo": format!("Regra {palavra}"),
                "conteudo": format!("margem {palavra} confidencial")
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 201, "memória {area}: {}", r.texto());
    let r = req(
        p,
        "GET",
        &format!("/api/orq/memorias?consulta={palavra}"),
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let memoria = r.json()["memorias"]
        .as_array()
        .and_then(|l| l.first())
        .and_then(|m| m["id"].as_i64())
        .unwrap_or_else(|| panic!("memória de {area} na busca: {}", r.texto()));

    let slug_projeto = format!("wiki-{palavra}");
    let r = req(
        p,
        "POST",
        "/api/orq/wiki/projetos",
        TOK_ANA,
        Some(
            &json!({
                "nome": format!("Wiki {palavra}"), "slug": slug_projeto,
                "descricao": "", "template": "geral", "auto_ingerir": false
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 201, "projeto wiki {area}: {}", r.texto());
    let r = req(
        p,
        "POST",
        "/api/orq/wiki/paginas",
        TOK_ANA,
        Some(
            &json!({
                "projeto": slug_projeto, "caminho": format!("wiki/{palavra}.md"),
                "conteudo": format!("# {palavra}\n\nmargem {palavra} confidencial"), "nota": "v1"
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 201, "página wiki {area}: {}", r.texto());
    let pagina = r.json()["id"]
        .as_i64()
        .or_else(|| r.json()["pagina"]["id"].as_i64())
        .unwrap_or_else(|| panic!("id da página de {area}: {}", r.texto()));
    Semeado {
        arquivo,
        memoria,
        pagina,
        slug_projeto,
    }
}

/// O recurso alheio responde exatamente como o inexistente (status e corpo do erro).
fn igual_a_inexistente(alheio: &Resp, inexistente: &Resp, rota: &str) {
    assert_eq!(alheio.status, 404, "{rota} alheio: {}", alheio.texto());
    assert_eq!(
        inexistente.status,
        404,
        "{rota} inexistente: {}",
        inexistente.texto()
    );
    assert_eq!(
        alheio.json()["erro"],
        inexistente.json()["erro"],
        "{rota}: o erro do alheio difere do inexistente (oráculo)"
    );
}

const ID_INEXISTENTE: i64 = 987_654_321;

// ------------------------------------------------------------ pessoa A (área X) × área Y

/// `fora` (só `trabalho`) não lista, não busca e não lê nada de `fin` no Drive, na Wiki e nas
/// Memórias; as listagens não trazem contagem que denuncie a outra área.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pessoa_de_x_nao_le_busca_nem_lista_y() {
    let dir = tempfile::tempdir().unwrap();
    let p = subir(dir.path()).await.porta;
    let fin = semear_area(p, "fin", SEGREDO).await;
    area_ativa(p, TOK_FORA, "trabalho").await;

    // Listagens e buscas: 200, mas sem nada de `fin` (nem nome, nem contagem).
    for c in [
        "/api/orq/drive".to_owned(),
        format!("/api/orq/drive?busca={SEGREDO}"),
        "/api/orq/drive?lixeira=1".to_owned(),
        format!("/api/orq/memorias?consulta={SEGREDO}"),
        "/api/orq/memorias?consulta=margem&incluir_disputas=1&limite=100".to_owned(),
        "/api/orq/wiki/projetos".to_owned(),
        format!("/api/orq/wiki/paginas?q={SEGREDO}"),
    ] {
        let r = req(p, "GET", &c, TOK_FORA, None).await;
        assert_eq!(r.status, 200, "GET {c}: {}", r.texto());
        // A busca devolve o termo pedido (`q` no Drive, `busca.consulta` na Wiki): é eco de
        // quem perguntou, não dado de `fin`.
        let mut corpo = r.json();
        if let Some(o) = corpo.as_object_mut() {
            o.remove("q");
            if let Some(b) = o.get_mut("busca").and_then(Value::as_object_mut) {
                b.remove("consulta");
            }
        }
        let corpo = corpo.to_string();
        assert!(
            !corpo.contains(SEGREDO),
            "GET {c} vazou {SEGREDO}: {}",
            r.texto()
        );
    }
    // A pasta que só tem arquivo de `fin` responde como a que não existe (A-3a, `drive.rs`:
    // 404 com o mesmo código e o mesmo texto, trocado só o nome pedido): nem 200 vazio, que
    // denunciaria a pasta, nem contagem.
    for pasta in ["relatorios", "pasta-que-nunca-existiu"] {
        let c = format!("/api/orq/drive?pasta={pasta}");
        let r = req(p, "GET", &c, TOK_FORA, None).await;
        assert_eq!(r.status, 404, "GET {c}: {}", r.texto());
        assert_eq!(
            r.json()["erro"]["codigo"],
            "recurso.nao_encontrado",
            "GET {c}: {}",
            r.texto()
        );
        assert_eq!(
            r.json()["erro"]["mensagem"],
            format!("A pasta {pasta} não existe mais."),
            "GET {c}: o texto difere do da pasta inexistente (oráculo)"
        );
        assert!(!r.texto().contains(SEGREDO), "GET {c} vazou {SEGREDO}");
    }
    // A busca de memória da área X volta vazia: nada de outra área entra no `LIMIT`.
    let r = req(
        p,
        "GET",
        &format!("/api/orq/memorias?consulta={SEGREDO}"),
        TOK_FORA,
        None,
    )
    .await;
    assert_eq!(r.json()["memorias"], json!([]), "{}", r.texto());
    // A lista de projetos não traz o de `fin` (nem os totais dele).
    let r = req(p, "GET", "/api/orq/wiki/projetos", TOK_FORA, None).await;
    let corpo_proj = r.json();
    let slugs: Vec<&str> = corpo_proj["projetos"]
        .as_array()
        .map(|l| l.iter().filter_map(|x| x["slug"].as_str()).collect())
        .unwrap_or_default();
    assert!(!slugs.contains(&fin.slug_projeto.as_str()), "{slugs:?}");

    // Por id: o alheio responde igual ao inexistente.
    for (alheio, inexistente) in [
        (
            format!("/api/orq/drive/arquivo/{}/conteudo", fin.arquivo),
            format!("/api/orq/drive/arquivo/{ID_INEXISTENTE}/conteudo"),
        ),
        (
            format!("/api/orq/drive/arquivo/{}/texto", fin.arquivo),
            format!("/api/orq/drive/arquivo/{ID_INEXISTENTE}/texto"),
        ),
        (
            format!("/api/orq/drive/arquivo/{}/miniatura", fin.arquivo),
            format!("/api/orq/drive/arquivo/{ID_INEXISTENTE}/miniatura"),
        ),
        (
            format!("/api/orq/drive/arquivo/{}/miniatura?lado=7", fin.arquivo),
            format!("/api/orq/drive/arquivo/{ID_INEXISTENTE}/miniatura?lado=7"),
        ),
        (
            format!(
                "/api/orq/drive/arquivo/{}/texto?inicio=0&limite=64",
                fin.arquivo
            ),
            format!("/api/orq/drive/arquivo/{ID_INEXISTENTE}/texto?inicio=0&limite=64"),
        ),
        (
            format!("/api/orq/drive/arquivo/{}/versoes", fin.arquivo),
            format!("/api/orq/drive/arquivo/{ID_INEXISTENTE}/versoes"),
        ),
        (
            format!("/api/orq/wiki/paginas/{}", fin.pagina),
            format!("/api/orq/wiki/paginas/{ID_INEXISTENTE}"),
        ),
    ] {
        let a = req(p, "GET", &alheio, TOK_FORA, None).await;
        let i = req(p, "GET", &inexistente, TOK_FORA, None).await;
        igual_a_inexistente(&a, &i, &alheio);
        assert!(!a.texto().contains(SEGREDO));
    }

    // Página por slug, com o projeto de `fin` nomeado: também não abre.
    let r = req(
        p,
        "GET",
        &format!(
            "/api/orq/wiki/paginas/{SEGREDO}?projeto={}",
            fin.slug_projeto
        ),
        TOK_FORA,
        None,
    )
    .await;
    assert!(
        r.status == 404 || r.status == 403,
        "slug alheio: {}",
        r.texto()
    );
    assert!(!r.texto().contains("confidencial"));

    // Controle: quem é de `fin` lê o mesmo arquivo (o teste não passa por vazio).
    let r = req(
        p,
        "GET",
        &format!("/api/orq/drive/arquivo/{}/conteudo", fin.arquivo),
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert!(r.texto().contains(SEGREDO));
}

/// `fora` não altera nada de `fin`: apagar, mover, restaurar, editar e apagar memória, gravar
/// página no projeto alheio. Tudo responde como inexistente e nada muda.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pessoa_de_x_nao_altera_y() {
    let dir = tempfile::tempdir().unwrap();
    let pilha = subir(dir.path()).await;
    let p = pilha.porta;
    let fin = semear_area(p, "fin", SEGREDO).await;
    area_ativa(p, TOK_FORA, "trabalho").await;

    let casos: Vec<(&str, String, String, Option<String>)> = vec![
        (
            "DELETE",
            format!("/api/orq/drive/arquivo/{}", fin.arquivo),
            format!("/api/orq/drive/arquivo/{ID_INEXISTENTE}"),
            None,
        ),
        (
            "POST",
            format!("/api/orq/drive/arquivo/{}/mover", fin.arquivo),
            format!("/api/orq/drive/arquivo/{ID_INEXISTENTE}/mover"),
            Some(r#"{"novo_caminho":"roubado/copia.md"}"#.to_owned()),
        ),
        (
            "POST",
            format!("/api/orq/drive/arquivo/{}/restaurar", fin.arquivo),
            format!("/api/orq/drive/arquivo/{ID_INEXISTENTE}/restaurar"),
            Some(r#"{"versao":1,"nota":"x"}"#.to_owned()),
        ),
        (
            "PATCH",
            format!("/api/orq/memorias/{}", fin.memoria),
            format!("/api/orq/memorias/{ID_INEXISTENTE}"),
            Some(r#"{"conteudo":"sobrescrito por fora"}"#.to_owned()),
        ),
        (
            "DELETE",
            format!("/api/orq/memorias/{}", fin.memoria),
            format!("/api/orq/memorias/{ID_INEXISTENTE}"),
            None,
        ),
    ];
    for (metodo, alheio, inexistente, corpo) in &casos {
        let a = req(p, metodo, alheio, TOK_FORA, corpo.as_deref()).await;
        let i = req(p, metodo, inexistente, TOK_FORA, corpo.as_deref()).await;
        igual_a_inexistente(&a, &i, &format!("{metodo} {alheio}"));
    }

    // Página no projeto de `fin`: recusa igual à de um projeto que não existe.
    let pagina = |projeto: &str| {
        json!({
            "projeto": projeto, "caminho": "wiki/invasao.md",
            "conteudo": "# invasão", "nota": "x"
        })
        .to_string()
    };
    let a = req(
        p,
        "POST",
        "/api/orq/wiki/paginas",
        TOK_FORA,
        Some(&pagina(&fin.slug_projeto)),
    )
    .await;
    let i = req(
        p,
        "POST",
        "/api/orq/wiki/paginas",
        TOK_FORA,
        Some(&pagina("projeto-que-nao-existe")),
    )
    .await;
    assert!(
        !(200..300).contains(&a.status),
        "gravou no alheio: {}",
        a.texto()
    );
    assert_eq!(a.status, i.status, "{} × {}", a.texto(), i.texto());
    assert_eq!(a.json()["erro"]["codigo"], i.json()["erro"]["codigo"]);

    // Nada mudou: o arquivo segue no lugar, ativo, e a memória segue com o texto de `ana`.
    let caminho: Option<(String, i64)> =
        sqlx::query_as("SELECT caminho, apagado_em FROM drive_arquivos WHERE id = ?1")
            .bind(fin.arquivo)
            .fetch_optional(pilha.nucleo.pool_nucleo())
            .await
            .unwrap();
    let (caminho, apagado) = caminho.expect("arquivo de fin");
    assert!(caminho.contains(SEGREDO), "{caminho}");
    assert_eq!(apagado, 0, "apagado por quem não é da área");
    let r = req(
        p,
        "GET",
        &format!("/api/orq/memorias?consulta={SEGREDO}"),
        TOK_ANA,
        None,
    )
    .await;
    assert!(r.texto().contains("confidencial"), "{}", r.texto());
    assert!(!r.texto().contains("sobrescrito"), "{}", r.texto());
}

// ------------------------------------------------------------ administrador

/// C3 (matriz de permissões): administrador lê áreas e arquivos ("Sim"), inclusive de área em
/// cuja lista não está (`cofre`). A recusa do `ServicoAreas` (PS-A4) não chega ao Drive, à Wiki
/// nem às Memórias, que seguem o domínio (A-3a).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn administrador_le_area_fora_da_lista() {
    let dir = tempfile::tempdir().unwrap();
    let p = subir(dir.path()).await.porta;
    let cofre = semear_area(p, "cofre", SEGREDO_COFRE).await;
    area_ativa(p, TOK_ADM, "trabalho").await;

    let r = req(
        p,
        "GET",
        &format!("/api/orq/drive/arquivo/{}/conteudo", cofre.arquivo),
        TOK_ADM,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert!(r.texto().contains(SEGREDO_COFRE));
    let r = req(
        p,
        "GET",
        &format!("/api/orq/memorias?consulta={SEGREDO_COFRE}"),
        TOK_ADM,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert!(r.texto().contains(SEGREDO_COFRE), "{}", r.texto());
    let r = req(
        p,
        "GET",
        &format!("/api/orq/wiki/paginas/{}", cofre.pagina),
        TOK_ADM,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());

    // E quem não é admin nem da lista segue sem ver (`fora`).
    area_ativa(p, TOK_FORA, "trabalho").await;
    let r = req(
        p,
        "GET",
        &format!("/api/orq/drive/arquivo/{}/conteudo", cofre.arquivo),
        TOK_FORA,
        None,
    )
    .await;
    assert_eq!(r.status, 404, "{}", r.texto());
}

// ------------------------------------------------------------ agente na conversa

async fn semear_conversa(pilha: &Pilha, email: &str, area: &str) -> i64 {
    let t = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO conversas (email, titulo, estado, criado_em, atualizado_em, area_trabalho) \
         VALUES (?1, 'a3b', 'ativa', ?2, ?2, ?3)",
    )
    .bind(email)
    .bind(t)
    .bind(area)
    .execute(pilha.nucleo.pool_nucleo())
    .await
    .unwrap()
    .last_insert_rowid()
}

fn token_mcp(pilha: &Pilha, tok: &str, email: &str, conversa_id: i64) {
    pilha
        .nucleo
        .registrar_token_mcp(
            tok,
            RegistroTokenMcp {
                email: email.to_owned(),
                nome: email.to_owned(),
                usuario: email.to_owned(),
                conversa_id,
                funcionario_id: 1,
                expira_em: None,
            },
        )
        .unwrap();
}

async fn chamar_mcp(p: u16, tok: &str, ferramenta: &str, args: Value) -> Resp {
    let corpo = json!({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": { "name": ferramenta, "arguments": args }
    })
    .to_string();
    req(p, "POST", "/api/orq/mcp", tok, Some(&corpo)).await
}

/// O corpo da resposta MCP sem o eco do termo pedido: o `orq_drive` devolve a busca em `q`
/// (`{"modo":"busca","q":…}`) por desenho, e o termo não é dado da área. O resto (arquivos,
/// pastas, totais) fica, e é nele que se procura o vazamento.
fn sem_eco_do_termo(r: &Resp) -> String {
    let mut v = r.json();
    if let Some(itens) = v["result"]["content"].as_array_mut() {
        for it in itens {
            let Some(t) = it["text"].as_str().map(str::to_owned) else {
                continue;
            };
            if let Ok(mut dentro) = serde_json::from_str::<Value>(&t)
                && let Some(o) = dentro.as_object_mut()
            {
                o.remove("q");
                it["text"] = Value::String(dentro.to_string());
            }
        }
    }
    v.to_string()
}

/// O agente de uma conversa de `trabalho` não vê `fin`, mesmo com dono (`ana`) membro de `fin`;
/// o de uma conversa de `fin` vê. Memória, Drive e Wiki pela ferramenta MCP.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agente_segue_a_area_da_conversa() {
    let dir = tempfile::tempdir().unwrap();
    let pilha = subir(dir.path()).await;
    let p = pilha.porta;
    let fin = semear_area(p, "fin", SEGREDO).await;

    let conv_trab = semear_conversa(&pilha, "ana", "trabalho").await;
    let conv_fin = semear_conversa(&pilha, "ana", "fin").await;
    let tok_trab = "mcp-a3b-trabalho-0123456789abcdef";
    let tok_fin = "mcp-a3b-fin-0123456789abcdef";
    token_mcp(&pilha, tok_trab, "ana", conv_trab);
    token_mcp(&pilha, tok_fin, "ana", conv_fin);

    let chamadas = [
        (
            "orq_memoria",
            json!({ "acao": "buscar", "consulta": SEGREDO }),
        ),
        ("orq_drive", json!({ "acao": "listar", "busca": SEGREDO })),
        ("orq_wiki", json!({ "acao": "projetos" })),
    ];
    for (ferramenta, args) in &chamadas {
        let r = chamar_mcp(p, tok_trab, ferramenta, args.clone()).await;
        assert_eq!(r.status, 200, "{ferramenta} trabalho: {}", r.texto());
        assert!(
            !sem_eco_do_termo(&r).contains(SEGREDO),
            "{ferramenta}: agente de `trabalho` viu `fin`: {}",
            r.texto()
        );
        // Controle: na conversa de `fin`, a mesma chamada acha o dado.
        let r = chamar_mcp(p, tok_fin, ferramenta, args.clone()).await;
        assert_eq!(r.status, 200, "{ferramenta} fin: {}", r.texto());
        assert!(
            sem_eco_do_termo(&r).contains(SEGREDO),
            "{ferramenta}: agente de `fin` não achou o dado da área: {}",
            r.texto()
        );
    }
    assert!(fin.memoria > 0);
}
