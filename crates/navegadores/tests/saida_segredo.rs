//! Base comum de saída HTTP: o [`Segredo`] entra no cabeçalho e no corpo do [`ClienteHttpSsrf`],
//! chega ao fio e não aparece em `Debug`.
//!
//! Nada sai da máquina: o DNS é fixo e o transporte é um par em memória que grava o que o
//! cliente escreveu.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use nucleo_fundacao::Recusa;
use nucleo_fundacao::ssrf::{
    ConectorTransporte, DestinoPinado, FluxoHttp, FutConectar, ResolvedorDns,
};
use nucleo_navegadores::nuvem_provedores::{
    ClienteHttpNuvem, ClienteHttpSsrf, CodigoErroSaida, ErroProvedor, FutNuvem,
    RequisicaoHttpNuvem, RequisicaoSaida, RespostaHttpNuvem, TipoErroProvedor,
};
use nucleo_segredo::Segredo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

const MARCADOR: &str = "MARCADOR-SEGREDO-7f3a9c";
const URL: &str = "https://api.browserbase.com/v1/projects";

struct DnsFixo;

impl ResolvedorDns for DnsFixo {
    fn resolver<'a>(
        &'a self,
        _host: &'a str,
        porta: u16,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Vec<SocketAddr>, Recusa>> + Send + 'a>>
    {
        Box::pin(async move {
            Ok(vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                porta,
            )])
        })
    }
}

/// Responde `resposta` e guarda tudo o que o cliente escreveu até fechar.
struct ConectorGravador {
    resposta: Vec<u8>,
    escrito: Mutex<Option<JoinHandle<Vec<u8>>>>,
}

impl ConectorGravador {
    fn novo(resposta: &[u8]) -> Arc<Self> {
        Arc::new(Self {
            resposta: resposta.to_vec(),
            escrito: Mutex::new(None),
        })
    }

    async fn escrito(&self) -> String {
        let h = self.escrito.lock().unwrap().take().unwrap();
        String::from_utf8(h.await.unwrap()).unwrap()
    }
}

impl ConectorTransporte for ConectorGravador {
    fn conectar<'a>(&'a self, _destino: &'a DestinoPinado, _timeout: Duration) -> FutConectar<'a> {
        let dados = self.resposta.clone();
        Box::pin(async move {
            let (cliente, mut servidor) = tokio::io::duplex(64 * 1024);
            let h = tokio::spawn(async move {
                let _ = servidor.write_all(&dados).await;
                let _ = servidor.shutdown().await;
                let mut lido = Vec::new();
                let _ = servidor.read_to_end(&mut lido).await;
                lido
            });
            *self.escrito.lock().unwrap() = Some(h);
            Ok(Box::new(cliente) as Box<dyn FluxoHttp>)
        })
    }
}

fn cliente(c: &Arc<ConectorGravador>) -> ClienteHttpSsrf {
    ClienteHttpSsrf::novo(Arc::new(DnsFixo), c.clone())
}

fn pedido_com_segredo() -> RequisicaoSaida {
    RequisicaoSaida {
        metodo: "POST".to_owned(),
        url: URL.to_owned(),
        cabecalhos: vec![(
            "authorization".to_owned(),
            Segredo::novo(format!("Bearer {MARCADOR}")),
        )],
        corpo: Some(Segredo::novo(format!(r#"{{"secret":"{MARCADOR}"}}"#))),
        timeout_ms: 5_000,
    }
}

#[tokio::test]
async fn segredo_no_cabecalho_e_no_corpo_chega_ao_fio_e_some_do_debug() {
    let c = ConectorGravador::novo(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
    let req = pedido_com_segredo();
    for txt in [format!("{req:?}"), format!("{req:#?}")] {
        assert!(!txt.contains(MARCADOR), "{txt}");
        assert!(txt.contains("authorization"), "{txt}");
    }

    let r = cliente(&c).enviar_saida(req).await.unwrap();
    assert_eq!(r.status, 200);
    assert!(!format!("{r:?}").contains(MARCADOR));

    let fio = c.escrito().await;
    assert!(fio.starts_with("POST /v1/projects HTTP/1.1\r\n"), "{fio}");
    assert!(
        fio.contains(&format!("\r\nauthorization: Bearer {MARCADOR}\r\n")),
        "{fio}"
    );
    let corpo = format!(r#"{{"secret":"{MARCADOR}"}}"#);
    assert!(
        fio.contains(&format!("Content-Length: {}\r\n", corpo.len())),
        "{fio}"
    );
    assert!(fio.ends_with(&format!("\r\n\r\n{corpo}")), "{fio}");
}

#[tokio::test]
async fn requisicao_antiga_escreve_o_mesmo_no_fio() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
    let novo = ConectorGravador::novo(resp);
    cliente(&novo)
        .enviar_saida(pedido_com_segredo())
        .await
        .unwrap();
    let antigo = ConectorGravador::novo(resp);
    let r = cliente(&antigo)
        .enviar(RequisicaoHttpNuvem {
            metodo: "POST".to_owned(),
            url: URL.to_owned(),
            cabecalhos: vec![(
                "authorization".to_owned(),
                Zeroizing::new(format!("Bearer {MARCADOR}")),
            )],
            corpo: Some(format!(r#"{{"secret":"{MARCADOR}"}}"#)),
            timeout_ms: 5_000,
        })
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(novo.escrito().await, antigo.escrito().await);
}

#[tokio::test]
async fn cabecalho_com_quebra_de_linha_continua_recusado_sem_ecoar_o_valor() {
    let c = ConectorGravador::novo(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
    let mut req = pedido_com_segredo();
    req.cabecalhos = vec![(
        "authorization".to_owned(),
        Segredo::novo(format!("{MARCADOR}\r\nx-injetado: 1")),
    )];
    let e = cliente(&c).enviar_saida(req).await.unwrap_err();
    assert_eq!(e.status, 400);
    assert!(!format!("{e} {e:?}").contains(MARCADOR));
}

/// Transporte falso que só implementa `enviar`: o envio tipado passa pelo padrão do trait.
struct SoAntigo(Mutex<Option<RequisicaoHttpNuvem>>);

impl ClienteHttpNuvem for SoAntigo {
    fn enviar<'a>(
        &'a self,
        req: RequisicaoHttpNuvem,
    ) -> FutNuvem<'a, Result<RespostaHttpNuvem, ErroProvedor>> {
        *self.0.lock().unwrap() = Some(req);
        Box::pin(async {
            Ok(RespostaHttpNuvem {
                status: 204,
                corpo: String::new(),
            })
        })
    }
}

#[tokio::test]
async fn transporte_falso_antigo_recebe_o_envio_tipado() {
    let f = SoAntigo(Mutex::new(None));
    let dyn_f: &dyn ClienteHttpNuvem = &f;
    assert_eq!(
        dyn_f
            .enviar_saida(pedido_com_segredo())
            .await
            .unwrap()
            .status,
        204
    );
    let req = f.0.lock().unwrap().take().unwrap();
    assert_eq!(req.cabecalhos[0].1.as_str(), format!("Bearer {MARCADOR}"));
    assert_eq!(
        req.corpo.as_deref(),
        Some(format!(r#"{{"secret":"{MARCADOR}"}}"#).as_str())
    );
}

// ── Erro em código fixo: nada do texto de E/S sai do cliente ─────────────────────────────────

/// Conector que recusa com o marcador no texto (como o `Display` de um erro de E/S faria).
struct ConectorRecusa(u16, String);

impl ConectorTransporte for ConectorRecusa {
    fn conectar<'a>(&'a self, _destino: &'a DestinoPinado, _timeout: Duration) -> FutConectar<'a> {
        let r = Recusa::nova(self.0, self.1.clone());
        Box::pin(async move { Err(r) })
    }
}

/// Fluxo que aceita a escrita e falha a leitura com o marcador na mensagem.
struct FluxoQuebrado(std::io::ErrorKind);

impl AsyncRead for FluxoQuebrado {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Err(std::io::Error::new(
            self.0,
            format!("peer 10.9.8.7 ecoou {MARCADOR}"),
        )))
    }
}

impl AsyncWrite for FluxoQuebrado {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct ConectorFluxoQuebrado(std::io::ErrorKind);

impl ConectorTransporte for ConectorFluxoQuebrado {
    fn conectar<'a>(&'a self, _destino: &'a DestinoPinado, _timeout: Duration) -> FutConectar<'a> {
        let k = self.0;
        Box::pin(async move { Ok(Box::new(FluxoQuebrado(k)) as Box<dyn FluxoHttp>) })
    }
}

fn sem_marcador(e: &ErroProvedor) {
    let txt = format!("{e} | {e:?} | {}", e.mensagem);
    assert!(!txt.contains(MARCADOR), "{txt}");
    assert!(!txt.contains("10.9.8.7"), "{txt}");
}

async fn erro_com(conector: Arc<dyn ConectorTransporte>) -> ErroProvedor {
    ClienteHttpSsrf::novo(Arc::new(DnsFixo), conector)
        .enviar_saida(pedido_com_segredo())
        .await
        .unwrap_err()
}

#[tokio::test]
async fn falha_do_conector_vira_codigo_fixo_sem_o_texto() {
    let casos = [
        (
            502,
            format!("Falha ao conectar na URL: {MARCADOR}"),
            CodigoErroSaida::Conexao,
            502,
        ),
        (
            502,
            format!("Falha TLS ao conectar no webhook: {MARCADOR}"),
            CodigoErroSaida::Tls,
            502,
        ),
        (
            504,
            format!("Tempo esgotado {MARCADOR}"),
            CodigoErroSaida::Tempo,
            504,
        ),
    ];
    for (st, msg, codigo, status) in casos {
        let e = erro_com(Arc::new(ConectorRecusa(st, msg))).await;
        sem_marcador(&e);
        assert_eq!(e.codigo_saida(), Some(codigo));
        assert_eq!(e.tipo, TipoErroProvedor::Rede);
        assert_eq!(e.status, status);
        assert_eq!(
            e.mensagem,
            format!("Falha na saída HTTP: {}.", codigo.as_str())
        );
    }
}

#[tokio::test]
async fn erro_de_leitura_leva_no_maximo_o_error_kind() {
    let e = erro_com(Arc::new(ConectorFluxoQuebrado(
        std::io::ErrorKind::ConnectionReset,
    )))
    .await;
    sem_marcador(&e);
    assert_eq!(e.codigo_saida(), Some(CodigoErroSaida::Conexao));
    assert_eq!(
        e.saida.unwrap().tipo_es,
        Some(std::io::ErrorKind::ConnectionReset)
    );
    assert_eq!(
        e.mensagem,
        "Falha na saída HTTP: conexao (ConnectionReset)."
    );

    // O TLS por cima do fluxo devolve `InvalidData`.
    let e = erro_com(Arc::new(ConectorFluxoQuebrado(
        std::io::ErrorKind::InvalidData,
    )))
    .await;
    sem_marcador(&e);
    assert_eq!(e.codigo_saida(), Some(CodigoErroSaida::Tls));
}

#[tokio::test]
async fn resposta_fora_do_formato_marca_resposta_invalida() {
    for cru in [
        &b"lixo sem fim de cabecalho"[..],
        b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{}",
    ] {
        let c = ConectorGravador::novo(cru);
        let e = cliente(&c)
            .enviar_saida(pedido_com_segredo())
            .await
            .unwrap_err();
        sem_marcador(&e);
        assert_eq!(e.codigo_saida(), Some(CodigoErroSaida::RespostaInvalida));
        assert_eq!(e.status, 502);
    }
}

#[tokio::test]
async fn erro_de_pedido_nao_tem_codigo_de_saida() {
    let c = ConectorGravador::novo(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
    let mut req = pedido_com_segredo();
    req.metodo = "TRACE".to_owned();
    let e = cliente(&c).enviar_saida(req).await.unwrap_err();
    assert_eq!(e.tipo, TipoErroProvedor::Pedido);
    assert_eq!(e.codigo_saida(), None);
}
