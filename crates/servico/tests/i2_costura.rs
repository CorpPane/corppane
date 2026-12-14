//! I-2: a costura das rotas dos cadernos 3 a 7 e 11 (PLANO-I2 §3.2, item 11; PLANO-Z, Z11).
//!
//! - (a) o `ROTAS` de cada um dos 15 módulos está em `api_v1::ROTAS`;
//! - (b) as listas não se cruzam e `api_v1::ROTAS` não repete (método, caminho);
//! - (c) nenhuma rota da I-2 tem o mesmo formato de outra com nome de marcador diferente
//!   (o matchit 0.8.4 recusa, e o axum entra em pânico ao montar);
//! - (d) (M4, Z11) no servidor de pé, toda rota da I-2 existe (nem `405`, nem o `404` de rota
//!   desconhecida) e tem a autenticação certa: sem credencial, `401 acesso.nao_autenticado` (fora
//!   das públicas); com credencial de administrador, nunca o `401` do filtro, e `501` só como
//!   `servidor.nao_ligado`. O SSE (`rede/ao-vivo`, `…/fluxo`) é aberto e lido só até a cabeça,
//!   como no `ct17` de `tests/casca.rs`. As rotas fora de `/api/v1` (`c4_ponte`) não dão `405`;
//!   o `POST` pré-login sem `Origin` dá `403`;
//! - (e) o laço `i2_manutencao` sobe, dá a primeira volta e para no `parar`;
//! - (f) (M5, Z11) todo `"/api/v1…"` dentro de `.route(` nos 15 `src/*.rs` está no `ROTAS` do
//!   arquivo, e todo caminho do `ROTAS` do arquivo tem `.route(` nele (o mesmo vale para
//!   `c4_ponte::ROTAS_FORA_V1`). `scripts/validar-esquema-api-v1.mjs` confere o mesmo sem cargo.
//!
//! Testes escritos e não rodados (regra): a rodada final da I-2·Z roda.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use i2_comum::{Resp, TOK_ADM, acao, bearer, concreto, origem, pedir, subir};

type Lista = &'static [(&'static str, &'static str)];

/// Os 15 módulos da I-2 (mais a borda): (nome, `ROTAS`, `ROTAS_PUBLICAS`).
fn modulos() -> Vec<(&'static str, Lista, Lista)> {
    vec![
        (
            "c3_pessoas",
            servico::c3_pessoas::ROTAS,
            servico::c3_pessoas::ROTAS_PUBLICAS,
        ),
        (
            "c3_conta",
            servico::c3_conta::ROTAS,
            servico::c3_conta::ROTAS_PUBLICAS,
        ),
        (
            "c3_admin",
            servico::c3_admin::ROTAS,
            servico::c3_admin::ROTAS_PUBLICAS,
        ),
        (
            "c4_apps",
            servico::c4_apps::ROTAS,
            servico::c4_apps::ROTAS_PUBLICAS,
        ),
        (
            "c4_ponte",
            servico::c4_ponte::ROTAS,
            servico::c4_ponte::ROTAS_PUBLICAS,
        ),
        (
            "c5_conteudo",
            servico::c5_conteudo::ROTAS,
            servico::c5_conteudo::ROTAS_PUBLICAS,
        ),
        (
            "c5_cofres",
            servico::c5_cofres::ROTAS,
            servico::c5_cofres::ROTAS_PUBLICAS,
        ),
        (
            "c5_ditado",
            servico::c5_ditado::ROTAS,
            servico::c5_ditado::ROTAS_PUBLICAS,
        ),
        (
            "c5_versoes",
            servico::c5_versoes::ROTAS,
            servico::c5_versoes::ROTAS_PUBLICAS,
        ),
        (
            "c6_agenda",
            servico::c6_agenda::ROTAS,
            servico::c6_agenda::ROTAS_PUBLICAS,
        ),
        (
            "c6_avisos",
            servico::c6_avisos::ROTAS,
            servico::c6_avisos::ROTAS_PUBLICAS,
        ),
        (
            "c7_conexoes",
            servico::c7_conexoes::ROTAS,
            servico::c7_conexoes::ROTAS_PUBLICAS,
        ),
        (
            "c7_extensao",
            servico::c7_extensao::ROTAS,
            servico::c7_extensao::ROTAS_PUBLICAS,
        ),
        (
            "c11_rede",
            servico::c11_rede::ROTAS,
            servico::c11_rede::ROTAS_PUBLICAS,
        ),
        (
            "borda",
            servico::borda::ROTAS,
            servico::borda::ROTAS_PUBLICAS,
        ),
    ]
}

fn formato(caminho: &str) -> String {
    let mut out = String::with_capacity(caminho.len());
    let mut dentro = false;
    for ch in caminho.chars() {
        match ch {
            '{' => dentro = true,
            '}' => {
                dentro = false;
                out.push_str("{}");
            }
            _ if dentro => {}
            _ => out.push(ch),
        }
    }
    out
}

#[test]
fn a_rotas_dos_modulos_estao_em_api_v1() {
    let todas: BTreeSet<(&str, &str)> = servico::api_v1::ROTAS.iter().copied().collect();
    for (nome, rotas, publicas) in modulos() {
        assert!(!rotas.is_empty(), "{nome} sem rotas");
        for r in rotas {
            assert!(todas.contains(r), "{nome}: {r:?} fora de api_v1::ROTAS");
        }
        for p in publicas {
            assert!(
                rotas.contains(p),
                "{nome}: pública {p:?} fora do ROTAS do módulo"
            );
        }
    }
    for r in servico::c4_ponte::ROTAS_FORA_V1 {
        assert!(!r.1.starts_with("/api/"), "c4_ponte fora de /api: {r:?}");
        assert!(
            !todas.contains(r),
            "c4_ponte: {r:?} não entra em api_v1::ROTAS"
        );
    }
}

#[test]
fn b_listas_nao_se_cruzam() {
    let mut contagem: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for r in servico::api_v1::ROTAS {
        *contagem.entry(*r).or_default() += 1;
    }
    let repetidas: Vec<_> = contagem.iter().filter(|(_, n)| **n > 1).collect();
    assert!(repetidas.is_empty(), "api_v1::ROTAS repete: {repetidas:?}");
    let mut dono: BTreeMap<(&str, &str), &str> = BTreeMap::new();
    for (nome, rotas, _) in modulos() {
        for r in rotas {
            if let Some(outro) = dono.insert(*r, nome) {
                panic!("{r:?} em {outro} e em {nome}");
            }
        }
    }
    for r in servico::c4_ponte::ROTAS_FORA_V1 {
        if let Some(outro) = dono.insert(*r, "c4_ponte (fora de /api/v1)") {
            panic!("{r:?} em {outro} e em c4_ponte");
        }
    }
}

#[test]
fn c_mesmo_formato_tem_os_mesmos_nomes() {
    let i2: BTreeSet<&str> = modulos()
        .iter()
        .flat_map(|(_, rotas, _)| rotas.iter().map(|r| r.1))
        .chain(servico::c4_ponte::ROTAS_FORA_V1.iter().map(|r| r.1))
        .collect();
    let mut por_formato: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for c in servico::api_v1::ROTAS
        .iter()
        .map(|r| r.1)
        .chain(servico::c4_ponte::ROTAS_FORA_V1.iter().map(|r| r.1))
    {
        por_formato.entry(formato(c)).or_default().insert(c);
    }
    for (f, nomes) in &por_formato {
        if nomes.len() > 1 && nomes.iter().any(|c| i2.contains(c)) {
            panic!("formato {f} com marcadores de nomes diferentes: {nomes:?}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d_toda_rota_da_i2_existe_com_a_autenticacao_certa() {
    let amb = subir().await;
    let p = amb.porta;
    let corpo_de = |m: &str| -> Option<&'static str> {
        if matches!(m, "POST" | "PUT" | "PATCH" | "DELETE") {
            Some("{}")
        } else {
            None
        }
    };
    for (nome, rotas, publicas) in modulos() {
        for (m, c) in rotas {
            let url = concreto(c);
            let publica = publicas.contains(&(*m, *c));
            let sse = eh_sse(c);

            // Sem credencial (com `Origin` permitido e `X-Nucleo-Acao`, para que só a credencial
            // falte): fora das públicas, `401 acesso.nao_autenticado` antes de qualquer outra
            // recusa. As públicas (pré-login, HMAC de app, `Bearer` da extensão, webhook) passam
            // do filtro e respondem pela própria regra.
            let r = pedir_ou_abrir(p, m, &url, &[origem(), acao()], corpo_de(m), sse).await;
            rota_existe(&r, nome, m, c, "sem credencial");
            if !publica {
                assert_eq!(r.status, 401, "{nome} {m} {c} sem credencial");
                if *m != "HEAD" {
                    assert_eq!(
                        r.codigo(),
                        "acesso.nao_autenticado",
                        "{nome} {m} {c} sem credencial"
                    );
                }
            }

            // Com credencial de administrador: a rota recebe o pedido (nunca o `401` do filtro),
            // existe (nem `405`, nem o `404` de rota desconhecida) e, se ainda não ligada, diz
            // `501 servidor.nao_ligado`.
            let r = pedir_ou_abrir(
                p,
                m,
                &url,
                &[bearer(TOK_ADM), origem(), acao()],
                corpo_de(m),
                sse,
            )
            .await;
            rota_existe(&r, nome, m, c, "com credencial");
            if !publica && *m != "HEAD" {
                assert!(
                    !(r.status == 401 && r.codigo() == "acesso.nao_autenticado"),
                    "{nome} {m} {c}: credencial de administrador recusada pelo filtro"
                );
            }
            if !publica && *m == "HEAD" {
                assert_ne!(r.status, 401, "{nome} {m} {c} com credencial");
            }
            if r.status == 501 && *m != "HEAD" {
                assert_eq!(r.codigo(), "servidor.nao_ligado", "{nome} {m} {c}");
            }
            if r.status >= 400 && *m != "HEAD" && !r.corpo.is_empty() {
                assert_eq!(r.json()["ok"], false, "{nome} {m} {c}: erro fora do S-44");
            }
            assert_eq!(r.h("cache-control"), Some("no-store"), "{nome} {m} {c}");
        }
    }

    // Fora de `/api/v1` (classe Ponte do filtro, sem `Identidade`). No host do portal,
    // `/_nucleo/*` é `404` pela porta de `Host` (o host isolado é coberto em `i2e_ponte.rs`);
    // os lançadores respondem no portal. Nenhuma dá `405`. A existência no roteador é o M5.
    for (m, c) in servico::c4_ponte::ROTAS_FORA_V1 {
        let r = pedir(p, m, &concreto(c), &[origem()], corpo_de(m)).await;
        assert_ne!(r.status, 405, "c4_ponte {m} {c}");
        if c.starts_with("/_nucleo/") {
            assert_eq!(r.status, 404, "c4_ponte {m} {c} no host do portal");
        }
    }

    // Pré-login de navegador sem `Origin`: 403 antes da rota.
    for c in [
        "/api/v1/convites/validar",
        "/api/v1/convites/aceitar",
        "/api/v1/sessao-web/recuperar-senha",
        "/api/v1/sessao-web/redefinir-senha",
        "/api/v1/sessao-web/passkey/iniciar",
        "/api/v1/sessao-web/passkey/concluir",
        "/api/v1/sessao-web/dois-passos/verificar",
    ] {
        let r = pedir(p, "POST", c, &[], Some("{}")).await;
        assert_eq!(r.status, 403, "{c} sem Origin");
        assert_eq!(r.codigo(), "acesso.origem_proibida", "{c} sem Origin");
    }

    // C6-04: nas rotas de agenda, Por ti e avisos, credencial ausente dá 401 mesmo com
    // `Origin` estranho (a autenticação vem antes da origem).
    let r = pedir(
        p,
        "POST",
        "/api/v1/agenda/rotinas",
        &[("Origin", "https://estranho.invalid".to_owned())],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 401, "agenda: 401 antes do 403 de origem");

    // Teto de corpo do ditado (15 MiB) e da fatia de upload (8 MiB) pelo `Content-Length`
    // declarado (o filtro recusa antes de ler o corpo; o teste nem o manda).
    for (m, c, teto) in [
        (
            "POST",
            "/api/v1/ditado/transcrever",
            servico::seguranca::LIMITE_CORPO_DITADO_BYTES,
        ),
        (
            "PATCH",
            "/api/v1/uploads/u1",
            servico::seguranca::LIMITE_CORPO_FATIA_UPLOAD_BYTES,
        ),
    ] {
        assert_eq!(
            so_cabecalho(p, m, c, teto + 1).await,
            413,
            "{m} {c} acima do teto"
        );
    }
}

/// SSE da I-2: `rede/ao-vivo` e os `…/fluxo` (como no `ct17` de `tests/casca.rs`).
fn eh_sse(caminho: &str) -> bool {
    caminho.ends_with("/fluxo") || caminho.ends_with("/ao-vivo")
}

/// A rota existe no servidor: nem `405`, nem o `404` de rota desconhecida do filtro.
fn rota_existe(r: &Resp, nome: &str, m: &str, c: &str, quando: &str) {
    assert_ne!(r.status, 405, "{nome} {m} {c} {quando}: 405");
    assert_ne!(r.status, 0, "{nome} {m} {c} {quando}: sem resposta");
    let desconhecida = r.status == 404
        && r.json()["erro"]["mensagem"] == "Rota desconhecida."
        && r.codigo() == "recurso.nao_encontrado";
    assert!(
        !desconhecida,
        "{nome} {m} {c} {quando}: rota desconhecida no servidor"
    );
}

/// `pedir` para as rotas comuns. Nas SSE, lê só a cabeça quando o servidor abre o fluxo
/// (`text/event-stream` nunca termina); um erro (JSON) é lido inteiro, como em `pedir`.
async fn pedir_ou_abrir(
    porta: u16,
    metodo: &str,
    caminho: &str,
    cab: &[(&str, String)],
    corpo: Option<&str>,
    sse: bool,
) -> Resp {
    if !sse {
        return pedir(porta, metodo, caminho, cab, corpo).await;
    }
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut req = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n\
         Accept: text/event-stream\r\n"
    );
    for (k, v) in cab {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", porta))
        .await
        .unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let mut pedaco = [0u8; 4096];
    let fim_cabeca = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        let n = tokio::time::timeout(Duration::from_secs(20), s.read(&mut pedaco))
            .await
            .expect("cabeça HTTP em 20 s")
            .unwrap();
        if n == 0 {
            break buf.len();
        }
        buf.extend_from_slice(&pedaco[..n]);
    };
    let cabeca = String::from_utf8_lossy(&buf[..fim_cabeca]).into_owned();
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
    let fluxo = cabs
        .get("content-type")
        .is_some_and(|v| v.iter().any(|x| x.starts_with("text/event-stream")));
    let mut corpo_lido = buf.get(fim_cabeca + 4..).unwrap_or_default().to_vec();
    if !fluxo {
        let _ = tokio::time::timeout(Duration::from_secs(20), s.read_to_end(&mut corpo_lido)).await;
        if cabs
            .get("transfer-encoding")
            .is_some_and(|v| v.iter().any(|x| x.eq_ignore_ascii_case("chunked")))
        {
            corpo_lido = desfazer_chunked(&corpo_lido);
        }
    } else {
        corpo_lido.clear();
    }
    Resp {
        status,
        cab: cabs,
        corpo: corpo_lido,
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

/// Manda só a cabeça do pedido, com `Content-Length` declarado e sem corpo; devolve o status.
async fn so_cabecalho(porta: u16, metodo: &str, caminho: &str, tamanho: usize) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let req = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n\
         Authorization: Bearer {TOK_ADM}\r\nOrigin: {}\r\nX-Nucleo-Acao: 1\r\n\
         Content-Type: application/octet-stream\r\nContent-Length: {tamanho}\r\n\r\n",
        i2_comum::ORIGEM_PORTAL
    );
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", porta))
        .await
        .unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(20), s.read_to_end(&mut buf)).await;
    String::from_utf8_lossy(&buf)
        .lines()
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e_laco_de_manutencao_sobe_e_para() {
    let amb = subir().await;
    let (parar_tx, parar_rx) = tokio::sync::watch::channel(false);
    let laco = servico::i2_manutencao::iniciar(amb.srv.clone(), parar_rx);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!laco.is_finished(), "o laço não pode sair sozinho");
    parar_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), laco)
        .await
        .expect("o laço para no `parar`")
        .expect("o laço não entra em pânico");
}

/// Os 15 fontes da I-2 (mais a borda), lidos em tempo de compilação: (nome, texto, `ROTAS` do arquivo).
fn fontes() -> Vec<(&'static str, &'static str, Lista)> {
    vec![
        (
            "c3_pessoas",
            include_str!("../src/c3_pessoas.rs"),
            servico::c3_pessoas::ROTAS,
        ),
        (
            "c3_conta",
            include_str!("../src/c3_conta.rs"),
            servico::c3_conta::ROTAS,
        ),
        (
            "c3_admin",
            include_str!("../src/c3_admin.rs"),
            servico::c3_admin::ROTAS,
        ),
        (
            "c4_apps",
            include_str!("../src/c4_apps.rs"),
            servico::c4_apps::ROTAS,
        ),
        (
            "c4_ponte",
            include_str!("../src/c4_ponte.rs"),
            servico::c4_ponte::ROTAS,
        ),
        (
            "c5_conteudo",
            include_str!("../src/c5_conteudo.rs"),
            servico::c5_conteudo::ROTAS,
        ),
        (
            "c5_cofres",
            include_str!("../src/c5_cofres.rs"),
            servico::c5_cofres::ROTAS,
        ),
        (
            "c5_ditado",
            include_str!("../src/c5_ditado.rs"),
            servico::c5_ditado::ROTAS,
        ),
        (
            "c5_versoes",
            include_str!("../src/c5_versoes.rs"),
            servico::c5_versoes::ROTAS,
        ),
        (
            "c6_agenda",
            include_str!("../src/c6_agenda.rs"),
            servico::c6_agenda::ROTAS,
        ),
        (
            "c6_avisos",
            include_str!("../src/c6_avisos.rs"),
            servico::c6_avisos::ROTAS,
        ),
        (
            "c7_conexoes",
            include_str!("../src/c7_conexoes.rs"),
            servico::c7_conexoes::ROTAS,
        ),
        (
            "c7_extensao",
            include_str!("../src/c7_extensao.rs"),
            servico::c7_extensao::ROTAS,
        ),
        (
            "c11_rede",
            include_str!("../src/c11_rede.rs"),
            servico::c11_rede::ROTAS,
        ),
        (
            "borda",
            include_str!("../src/borda.rs"),
            servico::borda::ROTAS,
        ),
    ]
}

/// Os caminhos literais passados a `.route(` no texto (comentários de linha fora).
fn caminhos_de_route(texto: &str) -> Vec<String> {
    let sem_comentarios: String = texto
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut out = Vec::new();
    let mut resto = sem_comentarios.as_str();
    while let Some(i) = resto.find(".route(") {
        resto = &resto[i + ".route(".len()..];
        let depois = resto.trim_start();
        if let Some(lit) = depois.strip_prefix('"')
            && let Some(f) = lit.find('"')
        {
            out.push(lit[..f].to_owned());
        }
    }
    out
}

#[test]
fn f_route_dos_fontes_esta_no_rotas_do_arquivo() {
    assert_eq!(
        fontes().len(),
        modulos().len(),
        "fontes() e modulos() divergem"
    );
    for (nome, texto, rotas) in fontes() {
        let declarados: BTreeSet<&str> = rotas.iter().map(|r| r.1).collect();
        let ligados: Vec<String> = caminhos_de_route(texto);
        assert!(!ligados.is_empty(), "{nome}: nenhum .route( achado");
        let mut ligados_v1: BTreeSet<&str> = BTreeSet::new();
        for c in &ligados {
            if c.starts_with("/api/v1") {
                assert!(
                    declarados.contains(c.as_str()),
                    "{nome}: .route(\"{c}\") fora do ROTAS do arquivo"
                );
                ligados_v1.insert(c.as_str());
            }
        }
        for c in &declarados {
            assert!(
                ligados_v1.contains(c),
                "{nome}: {c} no ROTAS sem .route( no arquivo"
            );
        }
        if nome == "c4_ponte" {
            let fora: BTreeSet<&str> = ligados
                .iter()
                .map(String::as_str)
                .filter(|c| !c.starts_with("/api/"))
                .collect();
            let esperado: BTreeSet<&str> = servico::c4_ponte::ROTAS_FORA_V1
                .iter()
                .map(|r| r.1)
                .collect();
            assert_eq!(fora, esperado, "c4_ponte: .route( × ROTAS_FORA_V1");
        }
    }
}
