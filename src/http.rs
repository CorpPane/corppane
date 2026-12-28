//! Cliente HTTP/1.1 mínimo sobre TLS estrito, para o repasse da ponte
//! (Streamable HTTP do MCP). Uma conexão por pedido (`Connection: close`).
//! Entende corpo com `Content-Length`, `chunked` ou até o fim da conexão.

use std::time::Duration;

use rustls_pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::tls;

const TETO_RESPOSTA: usize = 16 * 1024 * 1024;

pub struct Resposta {
    pub status: u16,
    pub cabecalhos: Vec<(String, String)>,
    pub corpo: Vec<u8>,
}

impl Resposta {
    pub fn cabecalho(&self, nome: &str) -> Option<&str> {
        self.cabecalhos
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(nome))
            .map(|(_, v)| v.as_str())
    }
}

/// Por que o pedido ficou sem resposta.
#[derive(Debug)]
pub struct Falha {
    pub motivo: String,
    /// O pedido já tinha começado a sair: o servidor pode ter recebido e feito.
    pub saiu: bool,
}

pub async fn post(
    url: &str,
    cabecalhos: &[(String, String)],
    corpo: &[u8],
) -> Result<Resposta, Falha> {
    let (mut s, cabeca) = ligar(url, cabecalhos, corpo.len())
        .await
        .map_err(|motivo| Falha {
            motivo,
            saiu: false,
        })?;
    trocar(&mut s, &cabeca, corpo)
        .await
        .map_err(|motivo| Falha { motivo, saiu: true })
}

/// Liga com o servidor e monta a cabeça do pedido. Daqui não sai nada dele.
async fn ligar(
    url: &str,
    cabecalhos: &[(String, String)],
    tamanho: usize,
) -> Result<(TlsStream<TcpStream>, String), String> {
    let (host, porta, caminho) = tls::separar_endereco(url).ok_or("endereço inválido")?;
    if !url.starts_with("https://") {
        return Err("só https".into());
    }
    let cfg = tls::config_cliente()?;
    let nome = ServerName::try_from(host.clone()).map_err(|e| e.to_string())?;
    let tcp = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect((host.as_str(), porta)),
    )
    .await
    .map_err(|_| "tempo esgotado ao conectar".to_owned())?
    .map_err(|e| e.to_string())?;
    let s = TlsConnector::from(cfg)
        .connect(nome, tcp)
        .await
        .map_err(|e| format!("TLS: {e}"))?;
    let mut pedido = format!(
        "POST {caminho} HTTP/1.1\r\nHost: {host}:{porta}\r\nConnection: close\r\nContent-Length: {tamanho}\r\n"
    );
    for (k, v) in cabecalhos {
        pedido.push_str(&format!("{k}: {v}\r\n"));
    }
    pedido.push_str("\r\n");
    Ok((s, pedido))
}

/// Manda o pedido e lê a resposta. Falha daqui não diz se o servidor o fez.
async fn trocar(
    s: &mut TlsStream<TcpStream>,
    cabeca: &str,
    corpo: &[u8],
) -> Result<Resposta, String> {
    s.write_all(cabeca.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    s.write_all(corpo).await.map_err(|e| e.to_string())?;
    s.flush().await.map_err(|e| e.to_string())?;
    let mut bruto = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        let n = match tokio::time::timeout(Duration::from_secs(60), s.read(&mut buf)).await {
            Ok(Ok(n)) => n,
            // Fechamento sem close_notify: vale o que chegou.
            Ok(Err(_)) => 0,
            Err(_) => return Err("tempo esgotado na resposta".into()),
        };
        if n == 0 {
            break;
        }
        bruto.extend_from_slice(&buf[..n]);
        if bruto.len() > TETO_RESPOSTA {
            return Err("resposta grande demais".into());
        }
    }
    interpretar(&bruto)
}

pub fn interpretar(bruto: &[u8]) -> Result<Resposta, String> {
    let fim = bruto
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("resposta sem cabeçalho")?;
    let cab = std::str::from_utf8(&bruto[..fim]).map_err(|_| "cabeçalho não é UTF-8")?;
    let mut linhas = cab.split("\r\n");
    let status: u16 = linhas
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or("linha de status inválida")?;
    let cabecalhos: Vec<(String, String)> = linhas
        .filter_map(|l| {
            l.split_once(':')
                .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        })
        .collect();
    let resto = &bruto[fim + 4..];
    let r = Resposta {
        status,
        cabecalhos,
        corpo: Vec::new(),
    };
    let corpo = if r
        .cabecalho("transfer-encoding")
        .is_some_and(|t| t.eq_ignore_ascii_case("chunked"))
    {
        //  (caça Lyber 1214): pedaço sem o CRLF final ou tamanho que estoura `usize` não
        // podem levar o índice além do corpo (pânico no fatiamento); param a leitura.
        let mut c = Vec::new();
        let mut i = 0usize;
        while i < resto.len() {
            let Some(p) = resto[i..].windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let tam = usize::from_str_radix(
                std::str::from_utf8(&resto[i..i + p])
                    .unwrap_or("0")
                    .split(';')
                    .next()
                    .unwrap_or("0")
                    .trim(),
                16,
            )
            .map_err(|_| "pedaço inválido")?;
            i += p + 2;
            let Some(fim) = i.checked_add(tam).filter(|&f| f <= resto.len()) else {
                break;
            };
            if tam == 0 {
                break;
            }
            c.extend_from_slice(&resto[i..fim]);
            i = fim.saturating_add(2);
        }
        c
    } else if let Some(n) = r
        .cabecalho("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        resto[..n.min(resto.len())].to_vec()
    } else {
        resto.to_vec()
    };
    Ok(Resposta { corpo, ..r })
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn chunked_e_tamanho() {
        let r = interpretar(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n").unwrap();
        assert_eq!(r.corpo, b"abcde");
        let r = interpretar(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\n\r\nnoXX").unwrap();
        assert_eq!((r.status, r.corpo.as_slice()), (401, b"no".as_slice()));
    }

    #[test]
    fn chunked_malformado_nao_entra_em_panico_6339() {
        // Último pedaço sem o CRLF final: vale o que chegou.
        let r =
            interpretar(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc").unwrap();
        assert_eq!(r.corpo, b"abc");
        let r = interpretar(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r")
            .unwrap();
        assert_eq!(r.corpo, b"abc");
        // Tamanho que estoura `i + tam`.
        let r = interpretar(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nab\r\n",
        )
        .unwrap();
        assert!(r.corpo.is_empty());
        // Tamanho maior que o corpo: para sem copiar.
        let r = interpretar(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\nff\r\nxy",
        )
        .unwrap();
        assert_eq!(r.corpo, b"ab");
    }
}
