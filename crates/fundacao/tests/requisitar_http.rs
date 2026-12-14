//! `requisitar_http_seguro_com`: mesma guarda do POST de saída para os outros métodos.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nucleo_fundacao::recusa::Recusa;
use nucleo_fundacao::ssrf::{
    ConectorTransporte, DestinoPinado, FluxoHttp, FutConectar, OpcoesPostHttp, ResolvedorDns,
    requisitar_http_seguro_com,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct DnsPublico;
impl ResolvedorDns for DnsPublico {
    fn resolver<'a>(
        &'a self,
        _host: &'a str,
        porta: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, Recusa>> + Send + 'a>> {
        let ip: IpAddr = "93.184.216.34".parse().unwrap();
        Box::pin(async move { Ok(vec![SocketAddr::new(ip, porta)]) })
    }
}

struct ConectorLocal(u16);
impl ConectorTransporte for ConectorLocal {
    fn conectar<'a>(&'a self, _d: &'a DestinoPinado, _t: Duration) -> FutConectar<'a> {
        let porta = self.0;
        Box::pin(async move {
            let s = TcpStream::connect(("127.0.0.1", porta))
                .await
                .map_err(|e| Recusa::nova(502, format!("falha teste tcp: {e}")))?;
            Ok(Box::new(s) as Box<dyn FluxoHttp>)
        })
    }
}

async fn servidor() -> (u16, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    let vistos = Arc::new(Mutex::new(Vec::new()));
    let v2 = Arc::clone(&vistos);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let mut tudo = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = s.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                tudo.extend_from_slice(&buf[..n]);
                let t = String::from_utf8_lossy(&tudo).into_owned();
                if let Some(fim) = t.find("\r\n\r\n") {
                    let tam = t[..fim]
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if tudo.len() >= fim + 4 + tam {
                        break;
                    }
                }
            }
            v2.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&tudo).into_owned());
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
            let _ = s.shutdown().await;
        }
    });
    (porta, vistos)
}

#[tokio::test]
async fn metodos_aceitos_e_tipo_so_com_corpo() {
    let (porta, vistos) = servidor().await;
    let opc = OpcoesPostHttp {
        cabecalhos_extras: vec![("X-Teste".into(), "1".into())],
        ..OpcoesPostHttp::default()
    };
    let con = ConectorLocal(porta);

    let r = requisitar_http_seguro_com(
        "delete",
        "https://api.exemplo.com/itens/1",
        b"",
        &opc,
        &DnsPublico,
        &con,
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.corpo, b"ok");

    requisitar_http_seguro_com(
        "PUT",
        "https://api.exemplo.com/itens/1",
        b"{\"a\":1}",
        &opc,
        &DnsPublico,
        &con,
    )
    .await
    .unwrap();

    let v = vistos.lock().unwrap().clone();
    assert_eq!(v.len(), 2);
    assert!(v[0].starts_with("DELETE /itens/1 HTTP/1.1\r\n"));
    assert!(!v[0].contains("Content-Type:"));
    assert!(v[0].contains("X-Teste: 1\r\n"));
    assert!(v[1].starts_with("PUT /itens/1 HTTP/1.1\r\n"));
    assert!(v[1].contains("Content-Type: application/json\r\n"));
    assert!(v[1].ends_with("{\"a\":1}"));
}

#[tokio::test]
async fn metodo_fora_da_lista_e_recusado_sem_conectar() {
    let (porta, vistos) = servidor().await;
    let e = requisitar_http_seguro_com(
        "CONNECT",
        "https://api.exemplo.com/",
        b"",
        &OpcoesPostHttp::default(),
        &DnsPublico,
        &ConectorLocal(porta),
    )
    .await
    .unwrap_err();
    assert_eq!(e.status, 400);
    assert!(vistos.lock().unwrap().is_empty());
}
