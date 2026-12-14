//! Z1: filtro central (`seguranca.rs`) e `Retry-After` (`api.rs`).
//!
//! **Escritos e não rodados** (regra do Leo: nada compila nas fatias; o `cargo check` é do
//! a coordenação depois do merge). Cobrem: `429` do filtro com `Retry-After` igual a
//! `detalhes.retry_after_s`; `413` do ditado com `ditado.grande_demais` (e o geral com
//! `pedido.grande_demais`); `Origin: chrome-extension://` recusado com a lista vazia, aceito só
//! nas rotas da extensão com o id na lista; `ip_do_cliente` que ignora cabeçalho encaminhado sem
//! proxy confiável (mesmo do laço local) e o lê com proxy confiável; cabeçalho repetido de proxy
//! confiável recusado com `400`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use axum::http::{HeaderMap, HeaderValue};
use i2_comum::{Resp, TOK_ANA, bearer, origem, pedir, pedir_proxy, subir, subir_com};
use servico::seguranca::{PAR_SOQUETE_UNIX, Par, ViaPar, chave_ip, ip_do_cliente};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const EXT: &str = "/api/v1/conexoes/navegadores/extensao";
const ID_EXT: &str = "abcdefghijklmnopabcdefghijklmnop";

fn origem_ext(id: &str) -> (&'static str, String) {
    ("Origin", format!("chrome-extension://{id}"))
}

/// Pedido com `Content-Length` declarado e **sem** mandar o corpo: o filtro tem que recusar
/// pelo cabeçalho, antes de ler.
async fn pedir_so_cabecalho(
    porta: u16,
    caminho: &str,
    declarado: u64,
    cab: &[(&str, String)],
) -> Resp {
    let mut req = format!(
        "POST {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {declarado}\r\n"
    );
    for (k, v) in cab {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    // O servidor responde e fecha sem esperar o corpo; o prazo só evita travar o teste.
    let _ = tokio::time::timeout(Duration::from_secs(20), s.read_to_end(&mut buf)).await;
    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("resposta HTTP");
    let cabeca = String::from_utf8_lossy(&buf[..i]).into_owned();
    let mut linhas = cabeca.lines();
    let status = linhas
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let mut cabs = std::collections::HashMap::<String, Vec<String>>::new();
    for l in linhas {
        if let Some((k, v)) = l.split_once(':') {
            cabs.entry(k.trim().to_ascii_lowercase())
                .or_default()
                .push(v.trim().to_owned());
        }
    }
    Resp {
        status,
        cab: cabs,
        corpo: buf[i + 4..].to_vec(),
    }
}

#[tokio::test]
async fn z1_429_do_filtro_leva_retry_after() {
    let amb = subir_com(|c| c.limites.escritas_por_minuto = 1).await;
    let cab = [bearer(TOK_ANA), origem()];
    let r1 = pedir(amb.porta, "POST", "/api/v1/uploads", &cab, Some("{}")).await;
    assert_ne!(r1.status, 429, "a primeira escrita cabe no teto");
    assert!(r1.h("retry-after").is_none());
    let r2 = pedir(amb.porta, "POST", "/api/v1/uploads", &cab, Some("{}")).await;
    assert_eq!(r2.status, 429);
    assert_eq!(r2.codigo(), "acesso.taxa_excedida");
    let cabecalho: u64 = r2
        .h("retry-after")
        .expect("Retry-After no 429")
        .parse()
        .expect("Retry-After em segundos");
    assert!((1..=60).contains(&cabecalho), "{cabecalho}");
    assert_eq!(
        r2.json()["erro"]["detalhes"]["retry_after_s"].as_u64(),
        Some(cabecalho)
    );
}

#[tokio::test]
async fn z1_413_do_ditado_tem_codigo_proprio() {
    let amb = subir().await;
    let cab = [bearer(TOK_ANA), origem()];
    // 16 MiB declarados: acima dos 15 MiB do ditado.
    let r = pedir_so_cabecalho(amb.porta, "/api/v1/ditado/transcrever", 16 << 20, &cab).await;
    assert_eq!(r.status, 413);
    assert_eq!(r.codigo(), "ditado.grande_demais");
    // Fora do ditado, o código geral (3 MiB acima dos 2 MiB gerais).
    let r = pedir_so_cabecalho(amb.porta, "/api/v1/uploads", 3 << 20, &cab).await;
    assert_eq!(r.status, 413);
    assert_eq!(r.codigo(), "pedido.grande_demais");
}

#[tokio::test]
async fn z1_origin_da_extensao_fora_da_lista_403() {
    // Padrão: lista vazia, nenhuma extensão passa.
    let amb = subir().await;
    let r = pedir(
        amb.porta,
        "POST",
        &format!("{EXT}/poll"),
        &[origem_ext(ID_EXT)],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "acesso.origem_proibida");
}

#[tokio::test]
async fn z1_origin_da_extensao_na_lista_so_nas_rotas_dela() {
    let amb = subir_com(|c| {
        c.cadernos.ip_cliente.ids_extensao_chrome = vec![ID_EXT.to_owned()];
    })
    .await;
    // Rota da extensão, id na lista: passa a origem e para na autenticação (sem token: 401).
    let r = pedir(
        amb.porta,
        "POST",
        &format!("{EXT}/poll"),
        &[origem_ext(ID_EXT)],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 401, "{}", String::from_utf8_lossy(&r.corpo));
    // Outro id: 403.
    let r = pedir(
        amb.porta,
        "POST",
        &format!("{EXT}/poll"),
        &[origem_ext("pponmlkjihgfedcbapponmlkjihgfedcb")],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 403);
    // Mesmo id fora das rotas da extensão: 403.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/uploads",
        &[bearer(TOK_ANA), origem_ext(ID_EXT)],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "acesso.origem_proibida");
    // Com cookie (credencial de ambiente): 403 mesmo na rota da extensão.
    let r = pedir(
        amb.porta,
        "POST",
        &format!("{EXT}/poll"),
        &[origem_ext(ID_EXT), ("Cookie", "x=1".to_owned())],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 403);
}

fn cab_cf(ip: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert("cf-connecting-ip", HeaderValue::from_str(ip).unwrap());
    h.insert("x-forwarded-for", HeaderValue::from_str(ip).unwrap());
    h.insert("x-real-ip", HeaderValue::from_str(ip).unwrap());
    h
}

#[tokio::test]
async fn z1_ip_do_cliente_sem_proxy_confiavel_e_o_soquete() {
    let amb = subir().await;
    let par = Par::tcp("127.0.0.1:40000".parse::<SocketAddr>().unwrap());
    let ip = ip_do_cliente(&amb.srv, &par, &cab_cf("203.0.113.9"));
    assert_eq!(ip, "127.0.0.1".parse::<IpAddr>().unwrap());
    let par = Par::tcp("10.1.2.3:40000".parse::<SocketAddr>().unwrap());
    let ip = ip_do_cliente(&amb.srv, &par, &cab_cf("203.0.113.9"));
    assert_eq!(ip, "10.1.2.3".parse::<IpAddr>().unwrap());
    assert_eq!(chave_ip(ip), "10.1.2.3/32");
}

#[tokio::test]
async fn z1_ip_do_cliente_com_proxy_confiavel_le_o_cabecalho() {
    let amb = subir_com(|c| {
        c.cadernos.ip_cliente.proxies_confiaveis = vec!["10.1.0.0/16".to_owned()];
        c.cadernos.ip_cliente.cabecalho = Some("cf-connecting-ip".to_owned());
    })
    .await;
    // Par TCP da lista (fora do laço) e o soquete Unix do proxy: o cabeçalho.
    let rede = Par::tcp("10.1.2.3:40000".parse::<SocketAddr>().unwrap());
    let ip = ip_do_cliente(&amb.srv, &rede, &cab_cf("2001:db8:1:2::9"));
    assert_eq!(ip, "2001:db8:1:2::9".parse::<IpAddr>().unwrap());
    assert_eq!(chave_ip(ip), "2001:db8:1:2::/64");
    let uds = Par(PAR_SOQUETE_UNIX, ViaPar::ProxyUds { uid: 1000 });
    let ip = ip_do_cliente(&amb.srv, &uds, &cab_cf("203.0.113.9"));
    assert_eq!(ip, "203.0.113.9".parse::<IpAddr>().unwrap());
    // Par fora da lista forjando o cabeçalho: o soquete.
    let fora = Par::tcp("198.51.100.4:40000".parse::<SocketAddr>().unwrap());
    let ip = ip_do_cliente(&amb.srv, &fora, &cab_cf("203.0.113.9"));
    assert_eq!(ip, "198.51.100.4".parse::<IpAddr>().unwrap());
    // Laço local nunca é proxy confiável.
    let laco = Par::tcp("127.0.0.1:40000".parse::<SocketAddr>().unwrap());
    let ip = ip_do_cliente(&amb.srv, &laco, &cab_cf("203.0.113.9"));
    assert_eq!(ip, "127.0.0.1".parse::<IpAddr>().unwrap());
    // Pelo filtro, no soquete do proxy: cabeçalho repetido = 400.
    let r = pedir_proxy(
        &amb,
        "GET",
        "/api/v1/sessoes",
        &[
            bearer(TOK_ANA),
            ("cf-connecting-ip", "1.1.1.1".to_owned()),
            ("cf-connecting-ip", "2.2.2.2".to_owned()),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, 400);
    assert_eq!(r.codigo(), "pedido.invalido");
    // Um só e válido: segue normalmente (não é 400).
    let r = pedir_proxy(
        &amb,
        "GET",
        "/api/v1/sessoes",
        &[bearer(TOK_ANA), ("cf-connecting-ip", "1.1.1.1".to_owned())],
        None,
    )
    .await;
    assert_ne!(r.status, 400);
    // O mesmo cabeçalho repetido pelo laço TCP é ignorado (não é proxy): não dá 400.
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/sessoes",
        &[
            bearer(TOK_ANA),
            ("cf-connecting-ip", "1.1.1.1".to_owned()),
            ("cf-connecting-ip", "2.2.2.2".to_owned()),
        ],
        None,
    )
    .await;
    assert_ne!(r.status, 400);
}

/// no soquete do proxy, só o UID da lista entra; outro UID é fechado no `accept`.
#[tokio::test]
async fn proxy_soquete_do_proxy_recusa_uid_fora_da_lista() {
    use servico::ouvinte::{Ouvinte, soquete_proxy};
    let tmp = tempfile::tempdir().unwrap();
    let caminho = tmp.path().join("p.sock");
    let meu = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(tmp.path()).unwrap());
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ouvinte = Ouvinte::claro(tcp)
        .unwrap()
        .com_proxy_uds(soquete_proxy(&caminho).unwrap(), vec![meu.wrapping_add(1)]);
    let app = axum::Router::new().route("/", axum::routing::get(|| async { "ok" }));
    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>()).await;
    });
    let mut s = tokio::net::UnixStream::connect(&caminho).await.unwrap();
    let _ = s
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await;
    let mut buf = Vec::new();
    let r = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut buf)).await;
    assert!(
        r.is_ok(),
        "a conexão recusada é fechada, não fica pendurada"
    );
    assert!(
        buf.is_empty(),
        "nenhuma resposta HTTP para UID fora da lista"
    );
    // Arquivo comum no caminho do soquete: recusa, não apaga.
    let comum = tmp.path().join("comum");
    std::fs::write(&comum, b"x").unwrap();
    assert!(soquete_proxy(&comum).is_err());
    assert!(comum.exists());
}
