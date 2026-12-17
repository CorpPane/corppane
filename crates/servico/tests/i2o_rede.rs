//! I-2o: C11 rede e tráfego da base (`crates/servico/src/c11_rede.rs`).
//!
//! **Escritos e não rodados** (regra: a fatia não roda cargo); a I-2·Z roda e corrige.
//! Cobrem: matriz C11-41 (administrador, membro, `so_apps`, serviço), `X-Nucleo-Acao` e
//! `Idempotency-Key` nas mutações, entrada inválida, membro vendo só o resumo e as entidades
//! dele, `400 rede.janela_invalida`, o SSE `ao-vivo` (a cada 2 s, sem `id:` e sem repor por
//! `Last-Event-ID`), porta sem Nível 3, alteração vencida (`410`), bloqueio de camada 7 com
//! gestão `somente_leitura`, proteções, `etag_base` do PUT e as rotas que seguem em `501`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::time::{Duration, Instant};

use i2_comum::{
    Ambiente, ORIGEM_PORTAL, Resp, TOK_ADM, TOK_BOB, TOK_SO_APPS, TOK_SVC, acao, bearer, concreto,
    origem, pedir, subir,
};
use nucleo_regras::c11::banda_e_contagem::{AmostraBalde, GraoUsoRede, TipoEntidadeRede};
use serde_json::{Value, json};
use servico::c11_rede::{ROTAS, ROTAS_PUBLICAS};
use servico::rede_aplicacao::{AJUDANTE_ESCRITA_LIGADA, Aplicador, FILTRO_L7_LIGADO};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Rotas que seguem em `501 servidor.nao_ligado` para o administrador (Nível 3 ou ajudante),
/// com o corpo mínimo que passa da validação anterior ao `501`.
const AINDA_501: &[(&str, &str, Option<&str>)] = &[
    ("POST", "/api/v1/config/rede/portas", None),
    ("DELETE", "/api/v1/config/rede/portas/{id}", None),
    ("PUT", "/api/v1/config/rede/banda/classes", None),
    ("PUT", "/api/v1/config/rede/unidades", None),
];

fn idem(n: &str) -> (&'static str, String) {
    ("Idempotency-Key", format!("i2o-{n}-0123456789"))
}

async fn ler(a: &Ambiente, tok: &str, caminho: &str) -> Resp {
    pedir(a.porta, "GET", caminho, &[bearer(tok), origem()], None).await
}

/// Mutação completa: bearer, Origin, `X-Nucleo-Acao: 1` e `Idempotency-Key`.
async fn mudar(
    a: &Ambiente,
    tok: &str,
    metodo: &str,
    caminho: &str,
    chave: &str,
    corpo: Option<&Value>,
) -> Resp {
    let txt = corpo.map(Value::to_string);
    pedir(
        a.porta,
        metodo,
        caminho,
        &[bearer(tok), origem(), acao(), idem(chave)],
        txt.as_deref(),
    )
    .await
}

fn agora() -> i64 {
    servico::util::agora_unix()
}

/// Uma amostra de minuto: WAN `eth0`, a pessoa `bob` e a pessoa `ana`.
async fn com_amostras(a: &Ambiente) {
    let amostras = vec![
        AmostraBalde {
            entidade_tipo: TipoEntidadeRede::Interface,
            entidade_ref: "eth0".to_owned(),
            bytes_entrada: 600_000,
            bytes_saida: 1_200_000,
            inclui_laco: false,
        },
        AmostraBalde {
            entidade_tipo: TipoEntidadeRede::Pessoa,
            entidade_ref: "bob".to_owned(),
            bytes_entrada: 6_000,
            bytes_saida: 12_000,
            inclui_laco: true,
        },
        AmostraBalde {
            entidade_tipo: TipoEntidadeRede::Pessoa,
            entidade_ref: "ana".to_owned(),
            bytes_entrada: 9_000,
            bytes_saida: 18_000,
            inclui_laco: true,
        },
    ];
    a.nucleo
        .c11
        .registrar_amostras_balde(GraoUsoRede::Minuto, agora() - 60, Some("eth0"), amostras)
        .await
        .expect("registrar amostras");
}

/// `etag` atual de `rede_config` pela rota.
async fn etag(a: &Ambiente) -> String {
    let r = ler(a, TOK_ADM, "/api/v1/config/rede").await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    r.json()["config"]["etag"].as_str().unwrap().to_owned()
}

// ------------------------------------------------------------ costura e matriz

#[test]
fn rotas_sem_publicas_e_sem_duplicata() {
    assert!(ROTAS_PUBLICAS.is_empty());
    let mut vistos = std::collections::HashSet::new();
    for r in ROTAS {
        assert!(vistos.insert(*r), "rota duplicada: {r:?}");
    }
    assert_eq!(ROTAS.len(), 28);
}

#[tokio::test]
async fn sem_credencial_401_em_todas() {
    let a = subir().await;
    for (m, c) in ROTAS {
        let r = pedir(a.porta, m, &concreto(c), &[origem(), acao()], None).await;
        assert_eq!(r.status, 401, "{m} {c}: {}", r.status);
    }
}

#[tokio::test]
async fn so_apps_e_servico_recebem_403_em_todas() {
    let a = subir().await;
    for (m, c) in ROTAS {
        if *c == "/api/v1/rede/ao-vivo" {
            continue; // coberto em `ao_vivo_recusa_so_apps`
        }
        let cam = concreto(c);
        let r = mudar(&a, TOK_SO_APPS, m, &cam, "soapps", Some(&json!({}))).await;
        assert_eq!(r.status, 403, "so_apps {m} {c}: {}", r.status);
        let r = mudar(&a, TOK_SVC, m, &cam, "svc", Some(&json!({}))).await;
        assert_eq!(r.status, 403, "serviço {m} {c}: {}", r.status);
    }
    let r = ler(&a, TOK_SO_APPS, "/api/v1/rede/estado").await;
    assert_eq!(r.codigo(), "acesso.somente_apps");
}

#[tokio::test]
async fn membro_nao_le_config_nem_muda() {
    let a = subir().await;
    for c in [
        "/api/v1/config/rede",
        "/api/v1/config/rede/portas",
        "/api/v1/config/rede/bloqueios",
        "/api/v1/config/rede/protegidos",
        "/api/v1/config/rede/banda/classes",
        "/api/v1/config/rede/banda/limites",
        "/api/v1/config/rede/politica",
        "/api/v1/rede/exposicao",
        "/api/v1/rede/conexoes",
    ] {
        let r = ler(&a, TOK_BOB, c).await;
        assert_eq!(r.status, 403, "{c}");
    }
    let r = mudar(
        &a,
        TOK_BOB,
        "POST",
        "/api/v1/config/rede/bloqueios",
        "bob-blq",
        Some(
            &json!({ "cidr": "203.0.113.7/32", "camada": "l7", "motivo": "teste",
                      "expira_em": agora() + 3600 }),
        ),
    )
    .await;
    assert_eq!(r.status, 403);
}

#[tokio::test]
async fn mutacao_sem_cabecalho_de_acao_da_403() {
    let a = subir().await;
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/config/rede/protegidos",
        &[bearer(TOK_ADM), origem(), idem("sem-acao")],
        Some(&json!({ "cidr": "198.51.100.0/24", "motivo": "escritório" }).to_string()),
    )
    .await;
    assert_eq!(r.status, 403);
}

// ------------------------------------------------------------ estado e uso

#[tokio::test]
async fn membro_ve_so_o_resumo_do_estado() {
    let a = subir().await;
    let adm = ler(&a, TOK_ADM, "/api/v1/rede/estado").await;
    assert_eq!(adm.status, 200, "{:?}", adm.json());
    let v = adm.json();
    assert_eq!(v["ok"], true);
    assert_eq!(v["gestao_firewall"], "somente_leitura");
    assert!(v["etag"].is_string());
    assert!(v["alteracao_aberta"].is_null());
    assert_eq!(v["ajudante"], false);

    let bob = ler(&a, TOK_BOB, "/api/v1/rede/estado").await;
    assert_eq!(bob.status, 200);
    let v = bob.json();
    assert_eq!(v["visibilidade"], "proprias_entidades");
    for k in [
        "etag",
        "interface_wan",
        "gestao_firewall",
        "cota",
        "alteracao_aberta",
    ] {
        assert!(v.get(k).is_none(), "membro não deveria ver {k}");
    }
}

#[tokio::test]
async fn uso_membro_so_as_entidades_dele() {
    let a = subir().await;
    com_amostras(&a).await;
    let de = agora() - 3_600;
    let cam = format!("/api/v1/rede/uso?grao=minuto&de={de}&ate={}", agora());

    let adm = ler(&a, TOK_ADM, &cam).await;
    assert_eq!(adm.status, 200, "{:?}", adm.json());
    let refs: Vec<String> = adm.json()["series"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["entidade_ref"].as_str().unwrap().to_owned())
        .collect();
    assert!(refs.contains(&"eth0".to_owned()));
    assert!(refs.contains(&"ana".to_owned()));

    let bob = ler(&a, TOK_BOB, &cam).await;
    assert_eq!(bob.status, 200);
    let series = bob.json()["series"].as_array().unwrap().clone();
    assert!(!series.is_empty());
    for s in series {
        assert_eq!(s["entidade_tipo"], "pessoa");
        assert_eq!(s["entidade_ref"], "bob");
    }
}

#[tokio::test]
async fn janela_invalida_da_400() {
    let a = subir().await;
    let t = agora();
    for cam in [
        // `de` depois de `ate`.
        format!("/api/v1/rede/uso?grao=hora&de={}&ate={}", t, t - 3_600),
        // Mais de 48 h por minuto.
        format!("/api/v1/rede/uso?grao=minuto&de={}&ate={t}", t - 3 * 86_400),
        // Mais de 90 dias por hora.
        format!("/api/v1/rede/uso?grao=hora&de={}&ate={t}", t - 120 * 86_400),
        // Grão desconhecido e instante que não é número.
        "/api/v1/rede/uso?grao=semana".to_owned(),
        "/api/v1/rede/uso?de=ontem".to_owned(),
    ] {
        let r = ler(&a, TOK_ADM, &cam).await;
        assert_eq!(r.status, 400, "{cam}");
        assert_eq!(r.codigo(), "rede.janela_invalida", "{cam}");
    }
    let r = ler(&a, TOK_ADM, "/api/v1/rede/uso?limite=500").await;
    assert_eq!(r.status, 400);
}

// ------------------------------------------------------------ ao vivo (SSE)

/// Abre o SSE e lê até `n` eventos `rede.amostra` (prazo de 15 s). Devolve o cabeçalho, o
/// corpo bruto e o instante em que cada evento chegou.
async fn sse(
    porta: u16,
    tok: &str,
    extra: &[(&str, String)],
    n: usize,
) -> (String, String, Vec<Instant>) {
    let mut req = format!(
        "GET /api/v1/rede/ao-vivo HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\n\
         Accept: text/event-stream\r\nAuthorization: Bearer {tok}\r\nOrigin: {ORIGEM_PORTAL}\r\n"
    );
    for (k, v) in extra {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();

    let fim = Instant::now() + Duration::from_secs(15);
    let mut buf: Vec<u8> = Vec::new();
    let mut chegadas = Vec::new();
    let mut pedaco = [0u8; 4096];
    while chegadas.len() < n {
        let resta = fim.saturating_duration_since(Instant::now());
        assert!(!resta.is_zero(), "SSE sem {n} eventos em 15 s");
        let lidos = tokio::time::timeout(resta, s.read(&mut pedaco))
            .await
            .expect("SSE parado")
            .unwrap();
        if lidos == 0 {
            break;
        }
        buf.extend_from_slice(&pedaco[..lidos]);
        let txt = String::from_utf8_lossy(&buf);
        let vistos = txt.matches("event: rede.amostra").count();
        while chegadas.len() < vistos {
            chegadas.push(Instant::now());
        }
    }
    let txt = String::from_utf8_lossy(&buf).into_owned();
    let (cab, corpo) = txt.split_once("\r\n\r\n").unwrap_or((txt.as_str(), ""));
    (cab.to_owned(), corpo.to_owned(), chegadas)
}

#[tokio::test]
async fn ao_vivo_e_sse_a_cada_2s_sem_repor() {
    let a = subir().await;
    com_amostras(&a).await;
    let (cab, corpo, chegadas) = sse(a.porta, TOK_ADM, &[], 2).await;
    assert!(cab.starts_with("HTTP/1.1 200"), "{cab}");
    assert!(
        cab.to_ascii_lowercase().contains("text/event-stream"),
        "{cab}"
    );
    assert_eq!(chegadas.len(), 2);
    let intervalo = chegadas[1].duration_since(chegadas[0]);
    assert!(intervalo >= Duration::from_millis(1_500), "{intervalo:?}");
    assert!(intervalo <= Duration::from_millis(4_000), "{intervalo:?}");
    // Sem `id:`: nada para repor por `Last-Event-ID`.
    assert!(!corpo.lines().any(|l| l.starts_with("id:")), "{corpo}");
    assert!(corpo.contains("\"maiores\""), "{corpo}");

    // Com `Last-Event-ID`, a primeira resposta é uma amostra nova, igual a quem chega sem ele.
    let (cab2, corpo2, chegadas2) =
        sse(a.porta, TOK_ADM, &[("Last-Event-ID", "42".to_owned())], 1).await;
    assert!(cab2.starts_with("HTTP/1.1 200"), "{cab2}");
    assert_eq!(chegadas2.len(), 1);
    assert!(!corpo2.lines().any(|l| l.starts_with("id:")));
}

#[tokio::test]
async fn ao_vivo_membro_sem_wan_e_so_apps_recusado() {
    let a = subir().await;
    com_amostras(&a).await;
    let (_, corpo, _) = sse(a.porta, TOK_BOB, &[], 1).await;
    assert!(corpo.contains("\"wan\":null"), "{corpo}");
    assert!(!corpo.contains("\"ana\""), "{corpo}");
    assert!(!corpo.contains("\"eth0\""), "{corpo}");

    let r = ler(&a, TOK_SO_APPS, "/api/v1/rede/ao-vivo").await;
    assert_eq!(r.status, 403);
}

/// Abre o SSE e lê só o cabeçalho: devolve o status e a conexão aberta (a vaga fica presa
/// enquanto ela não for fechada).
async fn abrir_sse(porta: u16, tok: &str) -> (u16, TcpStream) {
    let req = format!(
        "GET /api/v1/rede/ao-vivo HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\n\
         Accept: text/event-stream\r\nAuthorization: Bearer {tok}\r\nOrigin: {ORIGEM_PORTAL}\r\n\r\n"
    );
    let mut s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf: Vec<u8> = Vec::new();
    let mut pedaco = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let lidos = tokio::time::timeout(Duration::from_secs(10), s.read(&mut pedaco))
            .await
            .expect("cabeçalho do SSE em 10 s")
            .unwrap();
        assert!(lidos > 0, "conexão fechada antes do cabeçalho");
        buf.extend_from_slice(&pedaco[..lidos]);
    }
    let cab = String::from_utf8_lossy(&buf).into_owned();
    let status = cab
        .lines()
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    (status, s)
}

#[tokio::test]
async fn ao_vivo_terceira_conexao_da_pessoa_da_429_e_a_vaga_volta() {
    let a = subir().await;
    let (s1, c1) = abrir_sse(a.porta, TOK_ADM).await;
    let (s2, _c2) = abrir_sse(a.porta, TOK_ADM).await;
    assert_eq!((s1, s2), (200, 200));

    // A terceira da mesma pessoa: 429 com Retry-After, sem prender vaga.
    let r = ler(&a, TOK_ADM, "/api/v1/rede/ao-vivo").await;
    assert_eq!(r.status, 429, "{:?}", r.json());
    assert_eq!(r.codigo(), "acesso.limite_excedido");
    assert!(r.h("retry-after").is_some_and(|v| v.parse::<u64>().is_ok()));

    // Outra pessoa não é afetada pelo teto da primeira.
    let (s_bob, _c_bob) = abrir_sse(a.porta, TOK_BOB).await;
    assert_eq!(s_bob, 200);

    // Fecha uma: o servidor percebe na próxima escrita (≤ 2 s) e a vaga volta.
    drop(c1);
    let fim = Instant::now() + Duration::from_secs(10);
    loop {
        let (st, c3) = abrir_sse(a.porta, TOK_ADM).await;
        if st == 200 {
            drop(c3);
            break;
        }
        assert_eq!(st, 429);
        assert!(Instant::now() < fim, "a vaga não voltou em 10 s");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

// ------------------------------------------------------------ portas e Nível 3

#[tokio::test]
async fn porta_sem_nivel3_nao_passa() {
    let a = subir().await;
    let corpo = json!({ "acao": "abrir", "proto": "tcp", "porta_inicio": 8443,
                        "origens": ["qualquer"] });
    // Membro: 403 pela matriz.
    let r = mudar(
        &a,
        TOK_BOB,
        "POST",
        "/api/v1/config/rede/portas",
        "p1",
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 403);
    // Administrador sem prova de Nível 3: falha fechada (N3-PENDENTE, fatia Z) e nada gravado.
    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        "/api/v1/config/rede/portas",
        "p2",
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 501);
    assert_eq!(r.codigo(), "servidor.nao_ligado");
    let lista = ler(&a, TOK_ADM, "/api/v1/config/rede/portas").await;
    assert_eq!(lista.status, 200);
    assert_eq!(lista.json()["portas"].as_array().map(Vec::len), Some(0));
}

#[tokio::test]
async fn rotas_ainda_501_para_o_administrador() {
    let a = subir().await;
    for (m, c, corpo) in AINDA_501 {
        let v = corpo.map(|t| serde_json::from_str::<Value>(t).unwrap());
        let r = mudar(&a, TOK_ADM, m, &concreto(c), "a501", v.as_ref()).await;
        assert_eq!(r.status, 501, "{m} {c}: {:?}", r.json());
        assert_eq!(r.codigo(), "servidor.nao_ligado", "{m} {c}");
    }

    // `GET /api/v1/rede/conexoes` e `GET /api/v1/config/rede/unidades` agora respondem 200.
    let rc = ler(&a, TOK_ADM, "/api/v1/rede/conexoes").await;
    assert_eq!(rc.status, 200, "{:?}", rc.json());
    assert_eq!(rc.json()["ok"], true);
    assert!(rc.json()["conexoes"].is_array());

    let ru = ler(&a, TOK_ADM, "/api/v1/config/rede/unidades").await;
    assert_eq!(ru.status, 200, "{:?}", ru.json());
    assert_eq!(ru.json()["ok"], true);
    assert!(
        ru.json()["unidades"]
            .as_array()
            .is_some_and(|u| !u.is_empty())
    );
}

// ------------------------------------------------------------ alterações em duas fases

/// Grava uma alteração `portas` já vencida (aplicada há 200 s, prazo de 90 s), como o
/// repositório gravaria; só para o teste.
async fn com_alteracao_vencida(a: &Ambiente, id: &str) {
    let pool = a.nucleo.c11.pool_nucleo();
    let t = agora();
    sqlx::query(
        "INSERT INTO rede_politica_versoes (versao, hash_sha256, documento_json, motivo, criado_por, criado_em) \
         VALUES (1, printf('%064d', 1), '{}', 'portas', 'adm', ?1)",
    )
    .bind(t - 200)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO rede_alteracoes (id, tipo, versao_anterior, versao_nova, token_confirmacao_hash, \
         exige_prova_ssh, solicitante_pessoa, desafio_n3_hash, aplicada_em, confirma_ate) \
         VALUES (?1, 'portas', 0, 1, printf('%064d', 7), 0, 'adm', printf('%064d', 9), ?2, ?3)",
    )
    .bind(id)
    .bind(t - 200)
    .bind(t - 110)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn alteracao_vencida_da_410() {
    let a = subir().await;
    let id = "alt-vencida-i2o-0001";
    com_alteracao_vencida(&a, id).await;
    let cam = format!("/api/v1/config/rede/alteracoes/{id}/confirmar");
    let corpo = json!({ "token_confirmacao": "qualquer-token-de-teste" });

    let r = mudar(&a, TOK_ADM, "POST", &cam, "conf1", Some(&corpo)).await;
    assert_eq!(r.status, 410, "{:?}", r.json());
    assert_eq!(r.codigo(), "rede.alteracao_vencida");

    // Voltou no banco (`revertida_timeout`) e segue 410 na repetição.
    let estado: String = sqlx::query_scalar("SELECT estado FROM rede_alteracoes WHERE id = ?1")
        .bind(id)
        .fetch_one(a.nucleo.c11.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(estado, "revertida_timeout");
    let r = mudar(&a, TOK_ADM, "POST", &cam, "conf2", Some(&corpo)).await;
    assert_eq!(r.status, 410);

    // Cancelar o que já voltou: 409. Membro: 403. Id desconhecido: 404.
    let canc = format!("/api/v1/config/rede/alteracoes/{id}/cancelar");
    let r = mudar(&a, TOK_ADM, "POST", &canc, "canc1", None).await;
    assert_eq!(r.status, 409);
    let r = mudar(&a, TOK_BOB, "POST", &cam, "conf3", Some(&corpo)).await;
    assert_eq!(r.status, 403);
    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        "/api/v1/config/rede/alteracoes/alt-que-nao-existe-01/confirmar",
        "conf4",
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 404);
}

// ------------------------------------------------------------ bloqueios e proteções

#[tokio::test]
async fn bloqueio_l7_caminho_feliz_e_limites() {
    let a = subir().await;
    let cam = "/api/v1/config/rede/bloqueios";
    let corpo = json!({ "cidr": "203.0.113.7/32", "camada": "l7", "motivo": "varredura",
                        "expira_em": agora() + 3_600 });
    let r = mudar(&a, TOK_ADM, "POST", cam, "blq1", Some(&corpo)).await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let b = r.json()["bloqueio"].clone();
    let id = b["id"].as_str().unwrap().to_owned();
    assert!(b.get("desafio_n3_hash").is_none());

    // Repetição com a mesma chave devolve a mesma resposta.
    let r2 = mudar(&a, TOK_ADM, "POST", cam, "blq1", Some(&corpo)).await;
    assert_eq!(r2.status, 201);
    assert_eq!(r2.json()["bloqueio"]["id"], id.as_str());

    let lista = ler(&a, TOK_ADM, &format!("{cam}?camada=l7")).await;
    assert_eq!(lista.status, 200);
    assert!(
        lista.json()["bloqueios"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["id"] == id.as_str())
    );

    // Camada 4 com gestão `somente_leitura`: 409.
    let l4 = json!({ "cidr": "203.0.113.8/32", "camada": "l4", "motivo": "x",
                     "expira_em": agora() + 3_600 });
    let r = mudar(&a, TOK_ADM, "POST", cam, "blq2", Some(&l4)).await;
    assert_eq!(r.status, 409);
    assert_eq!(r.codigo(), "rede.gestao_somente_leitura");

    // Permanente, privado ou acima de 7 dias: Nível 3 central de uma fase, `403` sem prova (Z10);
    // amplo: duas fases sem ajudante, `501`. Caminho feliz com prova em `z10_c7_c11.rs`.
    for (n, c) in [
        (
            "perm",
            json!({ "cidr": "203.0.113.9/32", "camada": "l7", "motivo": "x" }),
        ),
        (
            "amplo",
            json!({ "cidr": "203.0.0.0/16", "camada": "l7", "motivo": "x",
                          "expira_em": agora() + 3_600 }),
        ),
        (
            "priv",
            json!({ "cidr": "10.1.2.3/32", "camada": "l7", "motivo": "x",
                         "expira_em": agora() + 3_600 }),
        ),
        (
            "longo",
            json!({ "cidr": "203.0.113.10/32", "camada": "l7", "motivo": "x",
                          "expira_em": agora() + 10 * 86_400 }),
        ),
    ] {
        let r = mudar(&a, TOK_ADM, "POST", cam, n, Some(&c)).await;
        if n == "amplo" {
            assert_eq!(r.status, 501, "{n}: {:?}", r.json());
            assert_eq!(
                r.json()["erro"]["detalhes"]["motivo"],
                "rede.duas_fases_sem_ajudante"
            );
        } else {
            assert_eq!(r.status, 403, "{n}: {:?}", r.json());
            assert_eq!(r.codigo(), "auth.nivel3_obrigatorio", "{n}");
        }
    }

    // Entrada inválida: CIDR ruim, campo a mais, sem `Idempotency-Key`.
    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        cam,
        "blq3",
        Some(
            &json!({ "cidr": "não-é-cidr", "camada": "l7", "motivo": "x",
                      "expira_em": agora() + 60 }),
        ),
    )
    .await;
    assert_eq!(r.status, 400);
    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        cam,
        "blq4",
        Some(
            &json!({ "cidr": "203.0.113.11/32", "camada": "l7", "motivo": "x",
                      "expira_em": agora() + 60, "extra": 1 }),
        ),
    )
    .await;
    assert_eq!(r.status, 400);
    let r = pedir(
        a.porta,
        "POST",
        cam,
        &[bearer(TOK_ADM), origem(), acao()],
        Some(&corpo.to_string()),
    )
    .await;
    assert_eq!(r.status, 400);

    // Desbloquear.
    let r = mudar(&a, TOK_ADM, "DELETE", &format!("{cam}/{id}"), "des1", None).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert!(r.json()["bloqueio"]["removido_em"].is_i64());
    let r = mudar(
        &a,
        TOK_ADM,
        "DELETE",
        &format!("{cam}/blq-inexistente-01"),
        "des2",
        None,
    )
    .await;
    assert_eq!(r.status, 404);
}

#[tokio::test]
async fn protecao_encerra_bloqueio_coberto() {
    let a = subir().await;
    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        "/api/v1/config/rede/bloqueios",
        "pb1",
        Some(
            &json!({ "cidr": "198.51.100.20/32", "camada": "l7", "motivo": "x",
                      "expira_em": agora() + 3_600 }),
        ),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let blq = r.json()["bloqueio"]["id"].as_str().unwrap().to_owned();

    let cam = "/api/v1/config/rede/protegidos";
    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        cam,
        "prt1",
        Some(&json!({ "cidr": "198.51.100.0/24", "motivo": "escritório" })),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let v = r.json();
    assert!(
        v["bloqueios_encerrados_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x == blq.as_str())
    );
    let prt = v["protegido"]["id"].as_str().unwrap().to_owned();

    // Bloquear dentro da proteção: 409.
    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        "/api/v1/config/rede/bloqueios",
        "pb2",
        Some(
            &json!({ "cidr": "198.51.100.21/32", "camada": "l7", "motivo": "x",
                      "expira_em": agora() + 3_600 }),
        ),
    )
    .await;
    assert_eq!(r.status, 409);
    assert_eq!(r.codigo(), "rede.bloqueio_cobre_protegido");

    let lista = ler(&a, TOK_ADM, cam).await;
    assert_eq!(lista.json()["protegidos"].as_array().map(Vec::len), Some(1));
    let r = mudar(
        &a,
        TOK_ADM,
        "DELETE",
        &format!("{cam}?id={prt}"),
        "prt2",
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let r = mudar(
        &a,
        TOK_ADM,
        "DELETE",
        &format!("{cam}?id={prt}"),
        "prt3",
        None,
    )
    .await;
    assert_eq!(r.status, 404);
    let r = mudar(&a, TOK_ADM, "DELETE", cam, "prt4", None).await;
    assert_eq!(r.status, 400);
}

// ------------------------------------------------------------ configuração e banda

#[tokio::test]
async fn put_config_com_etag_e_campos_de_n3() {
    let a = subir().await;
    let e = etag(&a).await;
    let cam = "/api/v1/config/rede";
    let r = mudar(
        &a,
        TOK_ADM,
        "PUT",
        cam,
        "cfg1",
        Some(
            &json!({ "etag_base": e, "interface_wan": "eth0", "escudo_l7": "observar",
                      "cota_mensal_bytes": 2_147_483_648_u64 }),
        ),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let cfg = r.json()["config"].clone();
    assert_eq!(cfg["interface_wan"], "eth0");
    assert_eq!(cfg["escudo_l7"], "observar");
    assert_ne!(cfg["etag"], e.as_str());

    // `etag_base` velho: 409; sem `etag_base`: 400; campo desconhecido: 400.
    let r = mudar(
        &a,
        TOK_ADM,
        "PUT",
        cam,
        "cfg2",
        Some(&json!({ "etag_base": e, "contagem_ligada": false })),
    )
    .await;
    assert_eq!(r.status, 409);
    let r = mudar(
        &a,
        TOK_ADM,
        "PUT",
        cam,
        "cfg3",
        Some(&json!({ "contagem_ligada": false })),
    )
    .await;
    assert_eq!(r.status, 400);
    let e2 = etag(&a).await;
    let r = mudar(
        &a,
        TOK_ADM,
        "PUT",
        cam,
        "cfg4",
        Some(&json!({ "etag_base": e2, "nao_existe": 1 })),
    )
    .await;
    assert_eq!(r.status, 400);

    // Gestão e porta de emergência: duas fases sem ajudante (501); escudo `ligado`: Nível 3
    // central sem prova (403, Z10). Nada muda.
    for (n, c, st) in [
        (
            "g",
            json!({ "etag_base": e2, "gestao_firewall": "ufw" }),
            501,
        ),
        (
            "pe",
            json!({ "etag_base": e2, "porta_emergencia": 2222 }),
            501,
        ),
        (
            "esc",
            json!({ "etag_base": e2, "escudo_l4": "ligado" }),
            403,
        ),
    ] {
        let r = mudar(&a, TOK_ADM, "PUT", cam, n, Some(&c)).await;
        assert_eq!(r.status, st, "{n}");
    }
    assert_eq!(etag(&a).await, e2);

    // Com cota e WAN, o estado traz o bloco `cota`.
    let est = ler(&a, TOK_ADM, "/api/v1/rede/estado").await;
    assert_eq!(est.json()["cota"]["limite_bytes"], 2_147_483_648_u64);
}

#[tokio::test]
async fn limites_de_banda_crud() {
    let a = subir().await;
    let cam = "/api/v1/config/rede/banda/limites";
    let item = json!({ "alvo_tipo": "app", "alvo_ref": "demo", "classe": "pesado",
                       "teto_saida_kbit": 2_048 });
    let r = mudar(&a, TOK_ADM, "POST", cam, "lim1", Some(&item)).await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let id = r.json()["limite"]["id"].as_str().unwrap().to_owned();

    let novo = json!({ "alvo_tipo": "app", "alvo_ref": "demo", "classe": "pesado",
                       "teto_saida_kbit": 4_096 });
    let r = mudar(
        &a,
        TOK_ADM,
        "PATCH",
        &format!("{cam}?id={id}"),
        "lim2",
        Some(&novo),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.json()["limite"]["teto_saida_kbit"], 4_096);

    // Classe `interativo` e a unidade do `servico`: 409 rede.item_interativo.
    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        cam,
        "lim3",
        Some(&json!({ "alvo_tipo": "app", "alvo_ref": "demo", "classe": "interativo" })),
    )
    .await;
    assert_eq!(r.status, 409);
    assert_eq!(r.codigo(), "rede.item_interativo");
    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        cam,
        "lim4",
        Some(
            &json!({ "alvo_tipo": "unidade", "alvo_ref": "orq-servico.service",
                      "classe": "servicos", "teto_saida_kbit": 2_048 }),
        ),
    )
    .await;
    assert_eq!(r.status, 409, "{:?}", r.json());

    let lista = ler(&a, TOK_ADM, cam).await;
    assert_eq!(lista.json()["limites"].as_array().map(Vec::len), Some(1));
    let r = mudar(
        &a,
        TOK_ADM,
        "DELETE",
        &format!("{cam}?id={id}"),
        "lim5",
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    let r = mudar(
        &a,
        TOK_ADM,
        "DELETE",
        &format!("{cam}?id={id}"),
        "lim6",
        None,
    )
    .await;
    assert_eq!(r.status, 404);
}

#[tokio::test]
async fn leituras_do_administrador() {
    let a = subir().await;
    for c in [
        "/api/v1/config/rede/banda/classes",
        "/api/v1/config/rede/politica",
        "/api/v1/rede/exposicao",
    ] {
        let r = ler(&a, TOK_ADM, c).await;
        assert_eq!(r.status, 200, "{c}: {:?}", r.json());
        assert_eq!(r.json()["ok"], true, "{c}");
    }
    let classes = ler(&a, TOK_ADM, "/api/v1/config/rede/banda/classes").await;
    assert_eq!(classes.json()["classes"].as_array().map(Vec::len), Some(5));
    let exp = ler(&a, TOK_ADM, "/api/v1/rede/exposicao").await;
    assert!(exp.json()["verificado_em"].is_null());
    assert_eq!(exp.json()["total_itens"], 0);
    assert_eq!(exp.json()["total_expostos"], 0);

    let cfg_resp = ler(&a, TOK_ADM, "/api/v1/config/rede").await;
    assert_eq!(cfg_resp.status, 200);
    let cv = cfg_resp.json();
    assert_eq!(cv["ok"], true);
    assert!(cv["config"].is_object());
    assert!(cv["coletor_ligado"].is_boolean());
    assert_eq!(cv["filtro_l7_ligado"], true);
    assert!(cv["interfaces_disponiveis"].is_array());
    assert!(cv["resumo_escudos"].is_object());

    let un = ler(&a, TOK_ADM, "/api/v1/config/rede/unidades").await;
    assert_eq!(un.status, 200);
    assert_eq!(un.json()["ok"], true);
    assert!(un.json()["unidades"].is_array());
}

// ------------------------------------------------------------ aplicação (gravado × aplicado)

/// Toda resposta `2xx` de mutação de rede diz se a mudança já vale (`aplicacao.aplicado`) e,
/// quando não, quem falta (`aplicacao.pendente[].aplicador`). Gravar no banco não é aplicar.
fn conferir_aplicacao(r: &Resp, pendentes_esperados: &[&str]) {
    let v = r.json();
    let ap = &v["aplicacao"];
    assert!(ap["aplicado"].is_boolean(), "sem aplicacao.aplicado: {v:?}");
    let pend: Vec<String> = ap["pendente"]
        .as_array()
        .expect("aplicacao.pendente")
        .iter()
        .map(|p| p["aplicador"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ap["aplicado"], pend.is_empty(), "{v:?}");
    for p in &pend {
        assert!(
            pendentes_esperados.contains(&p.as_str()),
            "pendente inesperado {p}: {v:?}"
        );
    }
}

/// Os aplicadores que ainda faltam neste binário, entre os pedidos.
fn faltando(pedidos: &[Aplicador]) -> Vec<&'static str> {
    pedidos
        .iter()
        .filter(|a| !a.ligado())
        .map(|a| a.nome())
        .collect()
}

#[tokio::test]
async fn mutacoes_2xx_dizem_se_aplicaram() {
    let a = subir().await;
    // Bloqueio de camada 7: só o filtro L7 aplica.
    let cam = "/api/v1/config/rede/bloqueios";
    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        cam,
        "apl1",
        Some(
            &json!({ "cidr": "203.0.113.9/32", "camada": "l7", "motivo": "x",
                       "expira_em": agora() + 3_600 }),
        ),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let esperado = faltando(&[Aplicador::FiltroL7]);
    conferir_aplicacao(&r, &esperado);
    assert_eq!(r.json()["aplicacao"]["aplicado"], FILTRO_L7_LIGADO);
    let id = r.json()["bloqueio"]["id"].as_str().unwrap().to_owned();
    let r = mudar(&a, TOK_ADM, "DELETE", &format!("{cam}/{id}"), "apl2", None).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    conferir_aplicacao(&r, &esperado);

    // Proteção com gestão `somente_leitura` (padrão): só o filtro L7.
    let cam = "/api/v1/config/rede/protegidos";
    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        cam,
        "apl3",
        Some(&json!({ "cidr": "198.51.100.0/24", "motivo": "escritório" })),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    conferir_aplicacao(&r, &esperado);
    let prt = r.json()["protegido"]["id"].as_str().unwrap().to_owned();
    let r = mudar(
        &a,
        TOK_ADM,
        "DELETE",
        &format!("{cam}?id={prt}"),
        "apl4",
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    conferir_aplicacao(&r, &esperado);

    // Limite de banda: só o ajudante aplica, e ele não aplica rede neste binário.
    let cam = "/api/v1/config/rede/banda/limites";
    let item = json!({ "alvo_tipo": "app", "alvo_ref": "apl", "classe": "pesado",
                       "teto_saida_kbit": 2_048 });
    let r = mudar(&a, TOK_ADM, "POST", cam, "apl5", Some(&item)).await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    conferir_aplicacao(&r, &faltando(&[Aplicador::Ajudante]));
    assert_eq!(r.json()["aplicacao"]["aplicado"], AJUDANTE_ESCRITA_LIGADA);
    let lim = r.json()["limite"]["id"].as_str().unwrap().to_owned();
    let r = mudar(
        &a,
        TOK_ADM,
        "DELETE",
        &format!("{cam}?id={lim}"),
        "apl6",
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    conferir_aplicacao(&r, &faltando(&[Aplicador::Ajudante]));

    // PUT de configuração: cada campo traz o seu aplicador; `prazo_reversao_s` vale na hora.
    let e = etag(&a).await;
    let r = mudar(
        &a,
        TOK_ADM,
        "PUT",
        "/api/v1/config/rede",
        "apl7",
        Some(&json!({ "etag_base": e, "prazo_reversao_s": 120 })),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    conferir_aplicacao(&r, &[]);
    assert_eq!(r.json()["aplicacao"]["aplicado"], true);
    let e = etag(&a).await;
    let r = mudar(
        &a,
        TOK_ADM,
        "PUT",
        "/api/v1/config/rede",
        "apl8",
        Some(&json!({ "etag_base": e, "escudo_l7": "observar", "interface_wan": "eth0" })),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    conferir_aplicacao(&r, &faltando(&[Aplicador::FiltroL7, Aplicador::Coletor]));
}

// ------------------------------------------------------------ filtro de camada 7 (C11-23/24)

/// Ambiente com o laço como proxy confiável de teste e `x-real-ip` escolhido: cada rajada fala
/// de um IP de documentação próprio.
async fn subir_com_ip_encaminhado() -> Ambiente {
    // O IP vem do proxy pelo soquete Unix (`pedir_proxy`); o laço nunca é proxy confiável.
    i2_comum::subir_com(|c| {
        c.cadernos.ip_cliente.cabecalho = Some("x-real-ip".to_owned());
    })
    .await
}

async fn ler_de(a: &Ambiente, ip: &str, tok: Option<&str>, caminho: &str) -> Resp {
    let mut cab = vec![origem(), ("x-real-ip", ip.to_owned())];
    if let Some(t) = tok {
        cab.push(bearer(t));
    }
    i2_comum::pedir_proxy(a, "GET", caminho, &cab, None).await
}

/// Espera até `prazo` o pedido de `ip` dar `status`; devolve quanto levou.
async fn esperar_status(a: &Ambiente, ip: &str, status: u16, prazo: Duration) -> Duration {
    let t0 = Instant::now();
    loop {
        let r = ler_de(a, ip, Some(TOK_ADM), "/api/v1/rede/estado").await;
        if r.status == status {
            return t0.elapsed();
        }
        assert!(
            t0.elapsed() < prazo,
            "{ip}: esperava {status} em {prazo:?}, veio {}",
            r.status
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn bloqueio_l7_vale_em_ate_2s_e_desbloqueio_tambem() {
    let a = subir_com_ip_encaminhado().await;
    let alvo = "203.0.113.50";
    let outro = "203.0.113.51";
    let r = ler_de(&a, alvo, Some(TOK_ADM), "/api/v1/rede/estado").await;
    assert_eq!(r.status, 200, "{:?}", r.json());

    let corpo = json!({ "cidr": format!("{alvo}/32"), "camada": "l7", "motivo": "teste",
                        "expira_em": agora() + 3_600 });
    let r = i2_comum::pedir_proxy(
        &a,
        "POST",
        "/api/v1/config/rede/bloqueios",
        &[
            bearer(TOK_ADM),
            origem(),
            acao(),
            idem("l7a"),
            ("x-real-ip", "198.51.100.1".to_owned()),
        ],
        Some(&corpo.to_string()),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    assert_eq!(r.json()["aplicacao"]["aplicado"], true);
    let id = r.json()["bloqueio"]["id"].as_str().unwrap().to_owned();

    let levou = esperar_status(&a, alvo, 403, Duration::from_secs(2)).await;
    assert!(levou <= Duration::from_secs(2), "{levou:?}");
    let r = ler_de(&a, alvo, Some(TOK_ADM), "/api/v1/rede/estado").await;
    assert_eq!(r.codigo(), "rede.origem_bloqueada");
    assert!(
        r.json().to_string().find("expira").is_none(),
        "não diz até quando"
    );
    // Mesmo sem credencial: bloqueado antes de autenticar.
    let r = ler_de(&a, alvo, None, "/api/v1/rede/estado").await;
    assert_eq!(r.status, 403);
    // Outra origem segue normal.
    let r = ler_de(&a, outro, Some(TOK_ADM), "/api/v1/rede/estado").await;
    assert_eq!(r.status, 200);

    let r = i2_comum::pedir_proxy(
        &a,
        "DELETE",
        &format!("/api/v1/config/rede/bloqueios/{id}"),
        &[
            bearer(TOK_ADM),
            origem(),
            acao(),
            idem("l7b"),
            ("x-real-ip", "198.51.100.1".to_owned()),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    esperar_status(&a, alvo, 200, Duration::from_secs(2)).await;
}

#[tokio::test]
async fn bloqueio_gravado_por_fora_da_rota_vale_em_ate_2s() {
    // Linha escrita direto no banco (como faria outro processo): o laço de recarga pega sozinho.
    let a = subir_com_ip_encaminhado().await;
    let alvo = "203.0.113.70";
    sqlx::query(
        "INSERT INTO rede_bloqueios (id, cidr, familia, prefixo, inicio_hex, fim_hex, camada, \
         origem, motivo, criado_por, criado_em, expira_em) \
         VALUES ('blq_fora_0001', '203.0.113.70/32', 4, 32, 'cb007146', 'cb007146', 'l7', \
         'manual', 'por fora', 'adm', ?1, ?2)",
    )
    .bind(agora())
    .bind(agora() + 600)
    .execute(a.nucleo.c11.pool_nucleo())
    .await
    .expect("inserir bloqueio");
    esperar_status(&a, alvo, 403, Duration::from_secs(2)).await;
}

#[tokio::test]
async fn escudo_l7_ligado_bloqueia_quem_passa_do_teto_e_poupa_autenticado() {
    let a = subir_com_ip_encaminhado().await;
    sqlx::query(
        "UPDATE rede_config SET escudo_l7 = 'ligado', escudo_l7_por_min = 60, \
         escudo_l7_por_hora = 600 WHERE id = 1",
    )
    .execute(a.nucleo.c11.pool_nucleo())
    .await
    .expect("ligar escudo");
    // O laço relê a configuração em <= 1 s.
    tokio::time::sleep(Duration::from_millis(1_500)).await;

    // Pessoa autenticada não conta, por mais que peça.
    let autenticado = "203.0.113.80";
    for _ in 0..70 {
        let r = ler_de(&a, autenticado, Some(TOK_ADM), "/api/v1/rede/estado").await;
        assert_eq!(r.status, 200);
    }

    // Sem credencial: 61 pedidos no minuto passam do teto de 60.
    let robo = "203.0.113.81";
    let mut bloqueou = false;
    for _ in 0..80 {
        let r = ler_de(&a, robo, None, "/api/v1/rede/estado").await;
        if r.status == 403 && r.codigo() == "rede.origem_bloqueada" {
            bloqueou = true;
            break;
        }
    }
    assert!(bloqueou, "o escudo devia ter bloqueado {robo}");
    // A linha auto_l7 aparece no banco (gravada fora do caminho do pedido).
    let t0 = Instant::now();
    loop {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM rede_bloqueios WHERE cidr = '203.0.113.81/32' \
             AND origem = 'auto_l7' AND removido_em IS NULL",
        )
        .fetch_one(a.nucleo.c11.pool_nucleo())
        .await
        .unwrap();
        if n == 1 {
            break;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "linha auto_l7 não gravada"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let r = ler_de(&a, autenticado, Some(TOK_ADM), "/api/v1/rede/estado").await;
    assert_eq!(r.status, 200);
}

// ------------------------------------------------------------ coletor sem privilégio

const BOOT_ID: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";

/// `/proc/net/dev` com `eth0` em `rx`/`tx` dados.
fn dev(rx: u64, tx: u64) -> String {
    format!(
        "Inter-|   Receive |  Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n    lo: 500 5 0 0 0 0 0 0 500 5 0 0 0 0 0 0\n  eth0: {rx} 10 0 0 0 0 0 0 {tx} 10 0 0 0 0 0 0\ndocker0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
    )
}

/// Um `/proc` de exemplo: escutam `127.0.0.1:8080` (laço), `0.0.0.0:22`, `[::]:443`,
/// `[::1]:5432` (laço), UDP `0.0.0.0:53` e um UDP efêmero `0.0.0.0:40000`.
fn proc_de_exemplo(raiz: &std::path::Path) {
    let escrever = |rel: &str, txt: &str| {
        let p = raiz.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, txt).unwrap();
    };
    let cab = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    escrever(
        "net/tcp",
        &format!(
            "{cab}   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1 0 100 0 0 10 0\n   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0 100 0 0 10 0\n   2: 0500000A:01BB 0100000A:C350 01 00000000:00000000 00:00000000 00000000  1000        0 3 1 0 100 0 0 10 0\n"
        ),
    );
    escrever(
        "net/tcp6",
        &format!(
            "{cab}   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4 1 0 100 0 0 10 0\n   1: 00000000000000000000000001000000:1538 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5 1 0 100 0 0 10 0\n"
        ),
    );
    escrever(
        "net/udp",
        &format!(
            "{cab}  1: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 6 2 0 0\n  2: 00000000:9C40 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 7 2 0 0\n"
        ),
    );
    escrever("net/udp6", cab);
    escrever("sys/net/ipv4/ip_local_port_range", "32768\t60999\n");
    escrever(
        "net/route",
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\neth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n",
    );
    escrever("sys/kernel/random/boot_id", &format!("{BOOT_ID}\n"));
    escrever("net/dev", &dev(1_000_000, 500_000));
}

async fn subir_com_proc() -> (Ambiente, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    proc_de_exemplo(tmp.path());
    let raiz = tmp.path().to_owned();
    let a = i2_comum::subir_com(move |c| c.cadernos.c11_rede.raiz_proc = Some(raiz)).await;
    (a, tmp)
}

#[tokio::test]
async fn verificar_exposicao_le_o_proc_avisa_e_limita_a_1_por_minuto() {
    let (a, _proc) = subir_com_proc().await;
    let cam = "/api/v1/rede/exposicao/verificar";
    let r = mudar(&a, TOK_ADM, "POST", cam, "exp1", None).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let v = r.json();
    let chaves: Vec<&str> = v["itens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["item_chave"].as_str().unwrap())
        .collect();
    // Fora o laço (`127.0.0.1:8080`, `[::1]:5432`), a conexão estabelecida e o UDP efêmero.
    assert_eq!(chaves, ["tcp/0.0.0.0:22", "tcp/[::]:443", "udp/0.0.0.0:53"]);
    assert_eq!(v["firewall_conferido"], false);
    assert_eq!(v["aplicacao"]["aplicado"], true);
    assert_eq!(v["novos"].as_array().map(Vec::len), Some(3));
    assert_eq!(v["itens"][0]["proto"], "tcp");
    assert_eq!(v["itens"][0]["porta"], 22);
    assert_eq!(v["itens"][0]["classificacao"], "exposto");

    // O sino de cada administrador recebe um aviso por item novo.
    let avisos: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM avisos_central WHERE chave_dedupe LIKE 'rede.exposicao:%'",
    )
    .fetch_one(a.nucleo.c11.pool_nucleo())
    .await
    .unwrap();
    assert!(avisos >= 3, "avisos de exposição: {avisos}");

    // A segunda dentro do minuto: 429 com Retry-After, sem gravar nova rodada.
    let r = mudar(&a, TOK_ADM, "POST", cam, "exp2", None).await;
    assert_eq!(r.status, 429, "{:?}", r.json());
    let espera: u64 = r.h("retry-after").unwrap().parse().unwrap();
    assert!((1..=60).contains(&espera));

    // A leitura devolve a rodada com protocolo, endereço e porta.
    let r = ler(&a, TOK_ADM, "/api/v1/rede/exposicao").await;
    assert_eq!(r.status, 200);
    let v = r.json();
    assert_eq!(v["itens"].as_array().map(Vec::len), Some(3));
    let i = v["itens"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["item_chave"] == "tcp/[::]:443")
        .unwrap();
    assert_eq!(i["endereco"], "::");
    assert_eq!(i["porta"], 443);
    assert_eq!(v["firewall_conferido"], false);

    // Membro não pede auditoria.
    let r = mudar(&a, TOK_BOB, "POST", cam, "exp3", None).await;
    assert_eq!(r.status, 403);
}

#[tokio::test]
async fn coletor_grava_a_diferenca_da_wan_e_ignora_o_laco() {
    let (a, proc) = subir_com_proc().await;
    let t0 = agora();
    // Primeira volta: só a base (e o marco da WAN).
    assert_eq!(a.srv.coletor_rede.coletar(&a.srv, t0).await, Ok(0));
    let marco = a
        .nucleo
        .c11
        .obter_marco_interface("eth0")
        .await
        .unwrap()
        .unwrap();
    assert_eq!((marco.rx_bytes, marco.tx_bytes), (1_000_000, 500_000));
    std::fs::write(proc.path().join("net/dev"), dev(1_250_000, 600_000)).unwrap();
    assert_eq!(a.srv.coletor_rede.coletar(&a.srv, t0 + 10).await, Ok(1));
    let linhas: Vec<(String, String, i64, i64)> = sqlx::query_as(
        "SELECT entidade_tipo, entidade_ref, bytes_entrada, bytes_saida FROM rede_amostras_minuto",
    )
    .fetch_all(a.nucleo.c11.pool_eventos())
    .await
    .unwrap();
    assert_eq!(
        linhas,
        [("interface".to_owned(), "eth0".to_owned(), 250_000, 100_000)]
    );
    // Contador que voltou (interface recriada) só vira nova base.
    std::fs::write(proc.path().join("net/dev"), dev(10, 10)).unwrap();
    assert_eq!(a.srv.coletor_rede.coletar(&a.srv, t0 + 20).await, Ok(0));
}
