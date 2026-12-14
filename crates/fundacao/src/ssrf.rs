//! Guarda SSRF única (R12) com bloqueio integral IPv4/IPv6, DNS pinning e leitura limitada.
//!
//! Compartilhada entre Wiki (Onda 2), Conectores/MCP/Code Mode (Onda 4) e Navegadores (Onda 7).
//! Regras obrigatórias:
//! - Aceita exclusivamente `http://` e `https://`, recusando credenciais (`user:pass@`), `\0`,
//!   quebras de linha e host vazio/interno (`localhost`, `*.local`, `*.internal`, `*.home.arpa`).
//! - Bloqueia integralmente endereços IPv4 e IPv6 privados, loopback, link-local (`169.254/16`,
//!   `fe80::/10`), CGNAT (`100.64/10`), `0.0.0.0/8`, `192.0.0.0/24`, `198.18.0.0/15`, documentação,
//!   multicast, broadcast, ULA (`fc00::/7`), Teredo, 6to4/NAT64 privados e **IPv4-mapped IPv6
//!   (`::ffff:0:0/96`)** desembrulhado e checado como IPv4.
//! - **DNS pinning:** resolve DNS uma única vez por salto, valida **todos** os IPs retornados e
//!   conecta diretamente nos `SocketAddr` validados (imune a DNS rebinding).
//! - **Redirects hop-by-hop:** revalida a guarda SSRF e refaz DNS pinning em cada salto até o teto
//!   configurado (`max_redirects`, padrão 5), com timeout e leitura em streaming (`AsyncReadExt::take`).

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

use crate::recusa::Recusa;

pub const MAX_REDIRECTS_PADRAO: usize = 5;
pub const MAX_CORPO_PADRAO: usize = 2 * 1024 * 1024;
pub const TIMEOUT_PADRAO_MS: u64 = 15_000;
pub const MAX_CABECALHOS_HTTP: usize = 64 * 1024;
pub const MAX_URL_LEN: usize = 2048;
pub const USER_AGENT_PADRAO: &str = "Nucleo-Wiki/1.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EsquemaHttp {
    Http,
    Https,
}

impl EsquemaHttp {
    pub const fn porta_padrao(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlValidada {
    pub url: Url,
    pub esquema: EsquemaHttp,
    pub host: String,
    pub porta: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinoPinado {
    pub url: Url,
    pub esquema: EsquemaHttp,
    pub host: String,
    pub porta: u16,
    pub ips_fixados: Vec<SocketAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpcoesBuscaHttp {
    pub max_redirects: usize,
    pub max_bytes: usize,
    pub timeout_ms: u64,
    pub accept: String,
    pub user_agent: String,
}

impl Default for OpcoesBuscaHttp {
    fn default() -> Self {
        Self {
            max_redirects: MAX_REDIRECTS_PADRAO,
            max_bytes: MAX_CORPO_PADRAO,
            timeout_ms: TIMEOUT_PADRAO_MS,
            accept: "text/markdown, text/html;q=0.9, text/plain;q=0.8".to_owned(),
            user_agent: USER_AGENT_PADRAO.to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RespostaHttp {
    pub url_final: String,
    pub status: u16,
    pub content_type: String,
    pub corpo: Vec<u8>,
}

/// Retorna `true` para qualquer endereço IPv4 privado, loopback, link-local, CGNAT, protocolo,
/// benchmark, documentação, multicast, broadcast ou reservado (RFC 6890 / R12).
pub fn ipv4_privado_ou_reservado(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    // 0.0.0.0/8 (rede atual / unspecified)
    if a == 0 {
        return true;
    }
    // 10.0.0.0/8 (RFC 1918)
    if a == 10 {
        return true;
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT)
    if a == 100 && (64..=127).contains(&b) {
        return true;
    }
    // 127.0.0.0/8 (loopback)
    if a == 127 {
        return true;
    }
    // 169.254.0.0/16 (link-local + metadados de nuvem 169.254.169.254)
    if a == 169 && b == 254 {
        return true;
    }
    // 172.16.0.0/12 (RFC 1918)
    if a == 172 && (16..=31).contains(&b) {
        return true;
    }
    // 192.0.0.0/24 (RFC 6890 IETF Protocol Assignments)
    if a == 192 && b == 0 && c == 0 {
        return true;
    }
    // 192.0.2.0/24 (TEST-NET-1)
    if a == 192 && b == 0 && c == 2 {
        return true;
    }
    // 192.88.99.0/24 (6to4 relay anycast)
    if a == 192 && b == 88 && c == 99 {
        return true;
    }
    // 192.168.0.0/16 (RFC 1918)
    if a == 192 && b == 168 {
        return true;
    }
    // 198.18.0.0/15 (RFC 2544 benchmark)
    if a == 198 && (b == 18 || b == 19) {
        return true;
    }
    // 198.51.100.0/24 (TEST-NET-2)
    if a == 198 && b == 51 && c == 100 {
        return true;
    }
    // 203.0.113.0/24 (TEST-NET-3)
    if a == 203 && b == 0 && c == 113 {
        return true;
    }
    // 224.0.0.0/4 (multicast) e 240.0.0.0/4 (reservado + broadcast 255.255.255.255)
    if a >= 224 {
        return true;
    }
    false
}

/// Retorna `true` para qualquer endereço IPv6 privado, reservado, loopback, link-local (`fe80::/10`),
/// ULA (`fc00::/7`), multicast, documentação, Teredo, ou qualquer formato com IPv4 embutido privado
/// (`::ffff:0:0/96`, `::/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`).
pub fn ipv6_privado_ou_reservado(ip: Ipv6Addr) -> bool {
    // IPv4-mapped (::ffff:0:0/96): desembrulha e valida como IPv4
    if let Some(v4) = ip.to_ipv4_mapped() {
        return ipv4_privado_ou_reservado(v4);
    }
    let segs = ip.segments();
    // IPv4-translated / SIIT RFC 2765 (::ffff:0:0:0/96 -> 0:0:0:0:ffff:0:x:y)
    if segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0 {
        return true;
    }
    // Unspecified (::) e Loopback (::1)
    if ip.is_unspecified() || ip.is_loopback() {
        return true;
    }
    // IPv4-compatible obsoleto (::/96 -> 0:0:0:0:0:0:x:y)
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return ipv4_privado_ou_reservado(v4);
    }
    // NAT64 well-known (64:ff9b::/96) e local (64:ff9b:1::/48)
    if segs[0] == 0x0064 && segs[1] == 0xff9b {
        if segs[2] == 0x0001 {
            return true;
        }
        if segs[2..6] == [0, 0, 0, 0] {
            let v4 = Ipv4Addr::new(
                (segs[6] >> 8) as u8,
                (segs[6] & 0xff) as u8,
                (segs[7] >> 8) as u8,
                (segs[7] & 0xff) as u8,
            );
            return ipv4_privado_ou_reservado(v4);
        }
    }
    // 6to4 (2002::/16): extrai o IPv4 embutido e valida
    if segs[0] == 0x2002 {
        let v4 = Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            (segs[1] & 0xff) as u8,
            (segs[2] >> 8) as u8,
            (segs[2] & 0xff) as u8,
        );
        return ipv4_privado_ou_reservado(v4);
    }
    // Discard-only (100::/64)
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return true;
    }
    // Teredo (2001::/32), Benchmarking (2001:2::/48), ORCHID (2001:10::/28, 2001:20::/28),
    // Documentação (2001:db8::/32)
    if segs[0] == 0x2001
        && (segs[1] == 0x0000
            || (segs[1] == 0x0002 && segs[2] == 0x0000)
            || segs[1] == 0x0db8
            || (segs[1] & 0xfff0) == 0x0010
            || (segs[1] & 0xfff0) == 0x0020)
    {
        return true;
    }
    // ULA (fc00::/7)
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Link-local (fe80::/10)
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // Site-local obsoleto (fec0::/10)
    if (segs[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // Multicast (ff00::/8)
    if (segs[0] & 0xff00) == 0xff00 {
        return true;
    }
    false
}

/// Retorna `true` se o endereço IP (v4 ou v6) for privado, local ou reservado.
pub fn ip_privado_ou_reservado(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => ipv4_privado_ou_reservado(v4),
        IpAddr::V6(v6) => ipv6_privado_ou_reservado(v6),
    }
}

/// Retorna `true` para nomes de host reconhecidamente internos ou locais.
pub fn host_interno(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return true;
    }
    h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".home.arpa")
        || h == "metadata.google.internal"
}

/// Valida sintaticamente uma URL pública (`http`/`https`, sem credenciais, sem `\0`, sem host interno).
pub fn validar_url_sintaxe(cru: &str) -> Result<UrlValidada, Recusa> {
    let trimmed = cru.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_URL_LEN {
        return Err(Recusa::entrada_invalida("URL inválida."));
    }
    if trimmed.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(Recusa::entrada_invalida("URL contém caracteres inválidos."));
    }
    let url = Url::parse(trimmed).map_err(|_| Recusa::entrada_invalida("URL inválida."))?;
    let esquema = match url.scheme() {
        "http" => EsquemaHttp::Http,
        "https" => EsquemaHttp::Https,
        _ => {
            return Err(Recusa::entrada_invalida(
                "Só URLs http:// ou https:// são permitidas.",
            ));
        }
    };
    if !url.username().is_empty() || url.password().is_some() {
        return Err(Recusa::entrada_invalida(
            "URL não pode conter usuário ou senha.",
        ));
    }
    let Some(host_enum) = url.host() else {
        return Err(Recusa::entrada_invalida("URL sem host válido."));
    };
    let host_str = match host_enum {
        url::Host::Domain(d) => {
            if host_interno(d) {
                return Err(Recusa::entrada_invalida(
                    "Endereço interno não é permitido na captura de URL.",
                ));
            }
            d.to_ascii_lowercase()
        }
        url::Host::Ipv4(v4) => {
            if ipv4_privado_ou_reservado(v4) {
                return Err(Recusa::entrada_invalida(
                    "IP privado ou reservado não é permitido.",
                ));
            }
            v4.to_string()
        }
        url::Host::Ipv6(v6) => {
            if ipv6_privado_ou_reservado(v6) {
                return Err(Recusa::entrada_invalida(
                    "IP privado ou reservado não é permitido.",
                ));
            }
            v6.to_string()
        }
    };
    let porta = url
        .port_or_known_default()
        .unwrap_or(esquema.porta_padrao());
    if porta == 0 {
        return Err(Recusa::entrada_invalida("Porta 0 não é permitida."));
    }
    Ok(UrlValidada {
        url,
        esquema,
        host: host_str,
        porta,
    })
}

/// Abstração de resolução DNS (permite injeção determinística em testes de DNS rebinding).
pub trait ResolvedorDns: Send + Sync {
    fn resolver<'a>(
        &'a self,
        host: &'a str,
        porta: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, Recusa>> + Send + 'a>>;
}

/// Resolvedor DNS padrão do sistema operacional via `tokio::net::lookup_host`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ResolvedorSistema;

impl ResolvedorDns for ResolvedorSistema {
    fn resolver<'a>(
        &'a self,
        host: &'a str,
        porta: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, Recusa>> + Send + 'a>> {
        Box::pin(async move {
            let iter = tokio::time::timeout(
                Duration::from_secs(5),
                tokio::net::lookup_host((host, porta)),
            )
            .await
            .map_err(|_| {
                Recusa::nova(
                    504,
                    format!("Tempo esgotado ao resolver o host \"{host}\"."),
                )
            })?
            .map_err(|_| {
                Recusa::entrada_invalida(format!("Não foi possível resolver o host \"{host}\"."))
            })?;
            Ok(iter.collect())
        })
    }
}

/// Valida a URL, resolve DNS uma única vez, bloqueia se **qualquer** IP retornado for privado ou
/// reservado, e devolve o `DestinoPinado` com os `SocketAddr` fixados (DNS pinning).
pub async fn resolver_e_validar_url_com(
    cru: &str,
    dns: &dyn ResolvedorDns,
) -> Result<DestinoPinado, Recusa> {
    let v = validar_url_sintaxe(cru)?;
    let ips_fixados = match v.url.host() {
        Some(url::Host::Ipv4(v4)) => {
            if ipv4_privado_ou_reservado(v4) {
                return Err(Recusa::entrada_invalida(
                    "IP privado ou reservado não é permitido.",
                ));
            }
            vec![SocketAddr::new(IpAddr::V4(v4), v.porta)]
        }
        Some(url::Host::Ipv6(v6)) => {
            if ipv6_privado_ou_reservado(v6) {
                return Err(Recusa::entrada_invalida(
                    "IP privado ou reservado não é permitido.",
                ));
            }
            vec![SocketAddr::new(IpAddr::V6(v6), v.porta)]
        }
        Some(url::Host::Domain(_)) => {
            let addrs = dns.resolver(&v.host, v.porta).await?;
            if addrs.is_empty() {
                return Err(Recusa::entrada_invalida(format!(
                    "Não foi possível resolver o host \"{}\".",
                    v.host
                )));
            }
            for addr in &addrs {
                if ip_privado_ou_reservado(addr.ip()) {
                    return Err(Recusa::entrada_invalida(
                        "O host resolve para um endereço interno bloqueado.",
                    ));
                }
            }
            addrs
        }
        None => return Err(Recusa::entrada_invalida("URL sem host válido.")),
    };
    Ok(DestinoPinado {
        url: v.url,
        esquema: v.esquema,
        host: v.host,
        porta: v.porta,
        ips_fixados,
    })
}

/// Versão padrão usando o resolvedor DNS do sistema.
pub async fn resolver_e_validar_url(cru: &str) -> Result<DestinoPinado, Recusa> {
    resolver_e_validar_url_com(cru, &ResolvedorSistema).await
}

/// Abre conexão TCP diretamente nos IPs já validados e fixados (zero segunda resolução DNS).
pub async fn conectar_tcp_pinado(
    destino: &DestinoPinado,
    timeout: Duration,
) -> Result<TcpStream, Recusa> {
    tokio::time::timeout(timeout, TcpStream::connect(destino.ips_fixados.as_slice()))
        .await
        .map_err(|_| Recusa::nova(504, "Tempo esgotado ao conectar na URL."))?
        .map_err(|e| Recusa::nova(502, format!("Falha ao conectar na URL: {e}")))
}

/// Fluxo bidirecional assíncrono abstraído para transporte HTTP/HTTPS pinado.
pub trait FluxoHttp: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> FluxoHttp for T {}

/// Futuro retornado por [`ConectorTransporte::conectar`].
pub type FutConectar<'a> =
    Pin<Box<dyn Future<Output = Result<Box<dyn FluxoHttp>, Recusa>> + Send + 'a>>;

/// Conector plugável de transporte sobre `DestinoPinado` (permite plugar TLS/SNI sobre o TCP
/// pinado ou transporte controlado em testes locais sem relaxar a guarda SSRF).
pub trait ConectorTransporte: Send + Sync {
    fn conectar<'a>(&'a self, destino: &'a DestinoPinado, timeout: Duration) -> FutConectar<'a>;
}

/// Conector padrão sobre TCP pinado (para `http://`; para `https://`, exige um conector TLS
/// plugado pelo serviço chamador para manter a fundação sem dependências fora da lista SPDX).
#[derive(Debug, Default, Clone, Copy)]
pub struct ConectorTcpPinado;

impl ConectorTransporte for ConectorTcpPinado {
    fn conectar<'a>(&'a self, destino: &'a DestinoPinado, timeout: Duration) -> FutConectar<'a> {
        Box::pin(async move {
            if destino.esquema == EsquemaHttp::Https {
                return Err(Recusa::nova(
                    501,
                    "Transporte HTTPS requer conector TLS configurado sobre o socket TCP pinado.",
                ));
            }
            let stream = conectar_tcp_pinado(destino, timeout).await?;
            Ok(Box::new(stream) as Box<dyn FluxoHttp>)
        })
    }
}

fn cabecalho_host(destino: &DestinoPinado) -> String {
    let host_fmt = if destino.host.contains(':') {
        format!("[{}]", destino.host)
    } else {
        destino.host.clone()
    };
    if destino.porta == destino.esquema.porta_padrao() {
        host_fmt
    } else {
        format!("{host_fmt}:{}", destino.porta)
    }
}

fn encontrar_fim_cabecalhos(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn ler_ate_fim_cabecalhos(
    stream: &mut (dyn FluxoHttp + '_),
) -> Result<(Vec<u8>, Vec<u8>), Recusa> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(pos) = encontrar_fim_cabecalhos(&buf) {
            let resto = buf.split_off(pos + 4);
            buf.truncate(pos);
            return Ok((buf, resto));
        }
        if buf.len() >= MAX_CABECALHOS_HTTP {
            return Err(Recusa::nova(502, "Cabeçalhos HTTP excedem o limite."));
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| Recusa::nova(502, format!("Falha ao ler resposta HTTP: {e}")))?;
        if n == 0 {
            return Err(Recusa::nova(
                502,
                "Conexão encerrada antes dos cabeçalhos HTTP.",
            ));
        }
        let limite_restante = MAX_CABECALHOS_HTTP.saturating_sub(buf.len());
        let usar = n.min(limite_restante);
        buf.extend_from_slice(&tmp[..usar]);
    }
}

struct CabecalhosLidos {
    status: u16,
    location: Option<String>,
    content_type: String,
    content_length: Option<usize>,
    chunked: bool,
}

fn parsear_cabecalhos_http(bruto: &[u8]) -> Result<CabecalhosLidos, Recusa> {
    let texto = std::str::from_utf8(bruto)
        .map_err(|_| Recusa::nova(502, "Cabeçalhos HTTP inválidos (UTF-8)."))?;
    let mut linhas = texto.split("\r\n");
    let status_line = linhas
        .next()
        .ok_or_else(|| Recusa::nova(502, "Resposta HTTP sem linha de status."))?;
    let mut partes = status_line.split_whitespace();
    let _versao = partes
        .next()
        .filter(|v| v.starts_with("HTTP/1."))
        .ok_or_else(|| Recusa::nova(502, "Protocolo HTTP incompatível."))?;
    let status: u16 = partes
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| Recusa::nova(502, "Código de status HTTP inválido."))?;

    let mut location = None;
    let mut content_type = "text/html".to_owned();
    let mut content_length = None;
    let mut chunked = false;

    for linha in linhas {
        let Some((k, v)) = linha.split_once(':') else {
            continue;
        };
        let chave = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match chave.as_str() {
            "location" => location = Some(val.to_owned()),
            "content-type" => {
                if let Some(mime) = val.split(';').next() {
                    let m = mime.trim().to_ascii_lowercase();
                    if !m.is_empty() {
                        content_type = m;
                    }
                }
            }
            "content-length" => {
                let n = val
                    .parse::<usize>()
                    .map_err(|_| Recusa::nova(502, "Cabeçalho Content-Length inválido."))?;
                if let Some(anterior) = content_length
                    && anterior != n
                {
                    return Err(Recusa::nova(
                        502,
                        "Cabeçalhos Content-Length duplicados conflitantes.",
                    ));
                }
                content_length = Some(n);
            }
            "transfer-encoding" => {
                let norm = val.trim().to_ascii_lowercase();
                if norm != "chunked" || chunked {
                    return Err(Recusa::nova(
                        502,
                        "Cabeçalho Transfer-Encoding não suportado ou duplicado.",
                    ));
                }
                chunked = true;
            }
            _ => {}
        }
    }

    if chunked && content_length.is_some() {
        return Err(Recusa::nova(
            502,
            "Resposta HTTP ambígua (Transfer-Encoding e Content-Length juntos).",
        ));
    }

    Ok(CabecalhosLidos {
        status,
        location,
        content_type,
        content_length,
        chunked,
    })
}

async fn ler_corpo_limitado(
    stream: &mut (dyn FluxoHttp + '_),
    sobra: Vec<u8>,
    cab: &CabecalhosLidos,
    max_bytes: usize,
) -> Result<Vec<u8>, Recusa> {
    let erro_413 = || {
        let mb = ((max_bytes as f64) / (1024.0 * 1024.0)).max(1.0).round() as u64;
        Recusa::nova(413, format!("A página passou do limite de {mb} MB."))
    };

    if let Some(cl) = cab.content_length
        && !cab.chunked
        && cl > max_bytes
    {
        return Err(erro_413());
    }

    if cab.chunked {
        return ler_corpo_chunked(stream, sobra, max_bytes).await;
    }

    let mut corpo = sobra;
    if let Some(cl) = cab.content_length
        && corpo.len() > cl
    {
        corpo.truncate(cl);
    }

    if corpo.len() > max_bytes {
        return Err(erro_413());
    }

    let alvo_leitura = match cab.content_length {
        Some(cl) => cl.saturating_sub(corpo.len()) as u64,
        None => (max_bytes.saturating_sub(corpo.len()) as u64).saturating_add(1),
    };
    if alvo_leitura > 0 {
        let mut limitado = stream.take(alvo_leitura);
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = limitado
                .read(&mut buf)
                .await
                .map_err(|e| Recusa::nova(502, format!("Falha ao ler corpo HTTP: {e}")))?;
            if n == 0 {
                break;
            }
            if corpo.len().saturating_add(n) > max_bytes {
                return Err(erro_413());
            }
            corpo.extend_from_slice(&buf[..n]);
        }
    }
    Ok(corpo)
}

async fn ler_corpo_chunked(
    stream: &mut (dyn FluxoHttp + '_),
    mut buf: Vec<u8>,
    max_bytes: usize,
) -> Result<Vec<u8>, Recusa> {
    let erro_413 = || {
        let mb = ((max_bytes as f64) / (1024.0 * 1024.0)).max(1.0).round() as u64;
        Recusa::nova(413, format!("A página passou do limite de {mb} MB."))
    };
    let mut saida = Vec::new();
    let mut tmp = [0u8; 16 * 1024];

    loop {
        // Lê linha de tamanho do chunk (<hex>[;ext]\r\n)
        let pos_crlf = loop {
            if let Some(p) = buf.windows(2).position(|w| w == b"\r\n") {
                break p;
            }
            if buf.len() > 4096 {
                return Err(Recusa::nova(502, "Cabeçalho de chunk HTTP inválido."));
            }
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| Recusa::nova(502, format!("Falha ao ler chunk HTTP: {e}")))?;
            if n == 0 {
                return Err(Recusa::nova(502, "Corpo chunked truncado."));
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let linha_tam = std::str::from_utf8(&buf[..pos_crlf])
            .map_err(|_| Recusa::nova(502, "Tamanho de chunk HTTP inválido."))?;
        let hex_str = linha_tam.split(';').next().unwrap_or("").trim();
        let tam = usize::from_str_radix(hex_str, 16)
            .map_err(|_| Recusa::nova(502, "Tamanho de chunk HTTP inválido."))?;
        buf.drain(..pos_crlf + 2);

        if tam == 0 {
            break;
        }
        if saida.len().saturating_add(tam) > max_bytes {
            return Err(erro_413());
        }

        let precisar = tam.saturating_add(2);
        while buf.len() < precisar {
            let falta = (precisar - buf.len()) as u64;
            let mut limitado = stream.take(falta);
            let n = limitado
                .read(&mut tmp)
                .await
                .map_err(|e| Recusa::nova(502, format!("Falha ao ler dados de chunk HTTP: {e}")))?;
            if n == 0 {
                return Err(Recusa::nova(502, "Corpo chunked truncado."));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if &buf[tam..tam + 2] != b"\r\n" {
            return Err(Recusa::nova(
                502,
                "Delimitador CRLF ausente após chunk HTTP.",
            ));
        }
        saida.extend_from_slice(&buf[..tam]);
        buf.drain(..precisar);
    }
    Ok(saida)
}

fn eh_redirect_http(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn validar_valor_cabecalho_http(nome: &str, valor: &str) -> Result<(), Recusa> {
    if valor.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(Recusa::entrada_invalida(format!(
            "Cabeçalho HTTP {nome} contém caracteres inválidos."
        )));
    }
    Ok(())
}

/// Busca uma URL pública com guarda SSRF completa (R12): valida sintaxe, fixa DNS por salto,
/// segue até `opc.max_redirects` redirects revalidando cada salto, impõe timeout e teto de corpo
/// em streaming (`AsyncReadExt::take`).
pub async fn buscar_http_seguro_com(
    url_inicial: &str,
    opc: &OpcoesBuscaHttp,
    dns: &dyn ResolvedorDns,
    conector: &dyn ConectorTransporte,
) -> Result<RespostaHttp, Recusa> {
    validar_valor_cabecalho_http("User-Agent", &opc.user_agent)?;
    validar_valor_cabecalho_http("Accept", &opc.accept)?;
    let mut destino = resolver_e_validar_url_com(url_inicial, dns).await?;
    let timeout = Duration::from_millis(opc.timeout_ms.max(100));

    for _salto in 0..=opc.max_redirects {
        let mut fluxo = conector.conectar(&destino, timeout).await?;
        let alvo_req = match destino.url.query() {
            Some(q) => format!("{}?{q}", destino.url.path()),
            None => destino.url.path().to_owned(),
        };
        let req_bytes = format!(
            "GET {alvo_req} HTTP/1.1\r\n\
             Host: {}\r\n\
             User-Agent: {}\r\n\
             Accept: {}\r\n\
             Accept-Encoding: identity\r\n\
             Connection: close\r\n\r\n",
            cabecalho_host(&destino),
            opc.user_agent,
            opc.accept
        );

        let (cab, corpo) =
            tokio::time::timeout(timeout, async {
                fluxo.write_all(req_bytes.as_bytes()).await.map_err(|e| {
                    Recusa::nova(502, format!("Falha ao enviar requisição HTTP: {e}"))
                })?;
                fluxo.flush().await.map_err(|e| {
                    Recusa::nova(502, format!("Falha ao enviar requisição HTTP: {e}"))
                })?;
                let (cab_raw, sobra) = ler_ate_fim_cabecalhos(fluxo.as_mut()).await?;
                let cab = parsear_cabecalhos_http(&cab_raw)?;
                if eh_redirect_http(cab.status) {
                    return Ok((cab, Vec::new()));
                }
                if !(200..300).contains(&cab.status) {
                    return Err(Recusa::nova(
                        502,
                        format!("A URL respondeu HTTP {}.", cab.status),
                    ));
                }
                let corpo = ler_corpo_limitado(fluxo.as_mut(), sobra, &cab, opc.max_bytes).await?;
                Ok((cab, corpo))
            })
            .await
            .map_err(|_| Recusa::nova(504, "Tempo esgotado ao buscar a URL."))??;

        if eh_redirect_http(cab.status) {
            let loc = cab.location.ok_or_else(|| {
                Recusa::nova(
                    502,
                    format!("Redirecionamento sem destino ({}).", cab.status),
                )
            })?;
            let prox = destino
                .url
                .join(&loc)
                .map_err(|_| Recusa::nova(502, "URL de redirecionamento inválida."))?;
            if destino.esquema == EsquemaHttp::Https && prox.scheme() == "http" {
                return Err(Recusa::entrada_invalida(
                    "Redirecionamento com downgrade de https:// para http:// não é permitido.",
                ));
            }
            let prox_destino = resolver_e_validar_url_com(prox.as_str(), dns).await?;
            if destino.esquema == EsquemaHttp::Https && prox_destino.esquema == EsquemaHttp::Http {
                return Err(Recusa::entrada_invalida(
                    "Redirecionamento com downgrade de https:// para http:// não é permitido.",
                ));
            }
            destino = prox_destino;
            continue;
        }

        return Ok(RespostaHttp {
            url_final: destino.url.to_string(),
            status: cab.status,
            content_type: cab.content_type,
            corpo,
        });
    }

    Err(Recusa::nova(
        502,
        "Muitos redirecionamentos ao buscar a URL.",
    ))
}

/// Versão padrão com `ResolvedorSistema` e `ConectorTcpPinado`.
pub async fn buscar_http_seguro(
    url_inicial: &str,
    opc: &OpcoesBuscaHttp,
) -> Result<RespostaHttp, Recusa> {
    buscar_http_seguro_com(url_inicial, opc, &ResolvedorSistema, &ConectorTcpPinado).await
}

/// Opções para envio `POST` externo (webhook de saída) sob guarda SSRF R12.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpcoesPostHttp {
    pub max_bytes_resposta: usize,
    pub timeout_ms: u64,
    pub content_type: String,
    pub user_agent: String,
    pub cabecalhos_extras: Vec<(String, String)>,
    /// Quando `true` (padrão), permite apenas portas padrão `80` e `443`.
    pub exigir_porta_padrao: bool,
}

impl Default for OpcoesPostHttp {
    fn default() -> Self {
        Self {
            max_bytes_resposta: 64 * 1024,
            timeout_ms: 8_000,
            content_type: "application/json".to_owned(),
            user_agent: USER_AGENT_PADRAO.to_owned(),
            cabecalhos_extras: Vec::new(),
            exigir_porta_padrao: true,
        }
    }
}

fn validar_nome_cabecalho_http(nome: &str) -> Result<(), Recusa> {
    if nome.is_empty() || nome.len() > 64 {
        return Err(Recusa::entrada_invalida(
            "Nome de cabeçalho HTTP inválido ou longo demais.",
        ));
    }
    let valido = nome
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    if !valido {
        return Err(Recusa::entrada_invalida(
            "Nome de cabeçalho HTTP contém caractere proibido.",
        ));
    }
    let lower = nome.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "host" | "content-length" | "transfer-encoding" | "connection" | "content-type"
    ) {
        return Err(Recusa::entrada_invalida(format!(
            "Cabeçalho reservado não permitido em cabecalhos_extras: {nome}."
        )));
    }
    Ok(())
}

/// Envia `POST` externo com guarda SSRF completa (R12):
/// - valida sintaxe e fixa DNS antes de conectar (zero rebinding);
/// - exige portas padrão 80/443 por padrão (bloqueia portas internas arbitrárias);
/// - nunca segue redirecionamentos automaticamente (evita vazar corpo/assinatura HMAC);
/// - valida anti-CRLF em todos os cabeçalhos;
/// - impõe timeout e leitura limitada da resposta.
pub async fn enviar_post_http_seguro_com(
    url_alvo: &str,
    corpo_req: &[u8],
    opc: &OpcoesPostHttp,
    dns: &dyn ResolvedorDns,
    conector: &dyn ConectorTransporte,
) -> Result<RespostaHttp, Recusa> {
    requisitar_http_seguro_com("POST", url_alvo, corpo_req, opc, dns, conector).await
}

/// Métodos aceitos por `requisitar_http_seguro_com`.
pub const METODOS_HTTP_SEGUROS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

/// Requisição externa com a mesma guarda SSRF do `POST` de saída (DNS fixado, portas padrão,
/// sem seguir redirecionamento, anti-CRLF, timeout e leitura limitada), para qualquer método de
/// `METODOS_HTTP_SEGUROS`. Sem seguir redirecionamento um cabeçalho com credencial nunca vai a
/// outro host. `GET`/`DELETE` sem corpo não mandam `Content-Type`.
pub async fn requisitar_http_seguro_com(
    metodo: &str,
    url_alvo: &str,
    corpo_req: &[u8],
    opc: &OpcoesPostHttp,
    dns: &dyn ResolvedorDns,
    conector: &dyn ConectorTransporte,
) -> Result<RespostaHttp, Recusa> {
    let metodo = metodo.trim().to_ascii_uppercase();
    if !METODOS_HTTP_SEGUROS.contains(&metodo.as_str()) {
        return Err(Recusa::entrada_invalida(format!(
            "Método HTTP não aceito: use um de {}.",
            METODOS_HTTP_SEGUROS.join(", ")
        )));
    }
    let manda_tipo = !corpo_req.is_empty() || !matches!(metodo.as_str(), "GET" | "DELETE");
    validar_valor_cabecalho_http("User-Agent", &opc.user_agent)?;
    validar_valor_cabecalho_http("Content-Type", &opc.content_type)?;
    if opc.cabecalhos_extras.len() > 12 {
        return Err(Recusa::entrada_invalida(
            "Limite de cabeçalhos extras excedido (máx. 12).",
        ));
    }
    for (nome, valor) in &opc.cabecalhos_extras {
        validar_nome_cabecalho_http(nome)?;
        validar_valor_cabecalho_http(nome, valor)?;
    }

    let destino = resolver_e_validar_url_com(url_alvo, dns).await?;
    if opc.exigir_porta_padrao && destino.porta != 80 && destino.porta != 443 {
        return Err(Recusa::entrada_invalida(
            "Webhook de saída permite apenas portas padrão 80 e 443.",
        ));
    }

    let timeout = Duration::from_millis(opc.timeout_ms.max(100));
    let mut fluxo = conector.conectar(&destino, timeout).await?;
    let alvo_req = match destino.url.query() {
        Some(q) => format!("{}?{q}", destino.url.path()),
        None => destino.url.path().to_owned(),
    };

    let tipo = if manda_tipo {
        format!("Content-Type: {}\r\n", opc.content_type)
    } else {
        String::new()
    };
    let mut head = format!(
        "{metodo} {alvo_req} HTTP/1.1\r\n\
         Host: {}\r\n\
         User-Agent: {}\r\n\
         {tipo}\
         Content-Length: {}\r\n\
         Accept: application/json, text/plain;q=0.8, */*;q=0.5\r\n\
         Accept-Encoding: identity\r\n\
         Connection: close\r\n",
        cabecalho_host(&destino),
        opc.user_agent,
        corpo_req.len()
    );
    for (nome, valor) in &opc.cabecalhos_extras {
        head.push_str(nome);
        head.push_str(": ");
        head.push_str(valor);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");

    let (cab, corpo) = tokio::time::timeout(timeout, async {
        fluxo
            .write_all(head.as_bytes())
            .await
            .map_err(|e| Recusa::nova(502, format!("Falha ao enviar cabeçalhos HTTP: {e}")))?;
        if !corpo_req.is_empty() {
            fluxo
                .write_all(corpo_req)
                .await
                .map_err(|e| Recusa::nova(502, format!("Falha ao enviar corpo HTTP: {e}")))?;
        }
        fluxo
            .flush()
            .await
            .map_err(|e| Recusa::nova(502, format!("Falha ao concluir envio HTTP: {e}")))?;
        let (cab_raw, sobra) = ler_ate_fim_cabecalhos(fluxo.as_mut()).await?;
        let cab = parsear_cabecalhos_http(&cab_raw)?;
        let corpo = if eh_redirect_http(cab.status) {
            Vec::new()
        } else {
            ler_corpo_limitado(fluxo.as_mut(), sobra, &cab, opc.max_bytes_resposta).await?
        };
        Ok::<_, Recusa>((cab, corpo))
    })
    .await
    .map_err(|_| Recusa::nova(504, "Tempo esgotado ao enviar webhook de saída."))??;

    Ok(RespostaHttp {
        url_final: destino.url.to_string(),
        status: cab.status,
        content_type: cab.content_type,
        corpo,
    })
}

/// Versão padrão de `enviar_post_http_seguro_com` usando DNS do sistema e TCP pinado.
pub async fn enviar_post_http_seguro(
    url_alvo: &str,
    corpo_req: &[u8],
    opc: &OpcoesPostHttp,
) -> Result<RespostaHttp, Recusa> {
    enviar_post_http_seguro_com(
        url_alvo,
        corpo_req,
        opc,
        &ResolvedorSistema,
        &ConectorTcpPinado,
    )
    .await
}
