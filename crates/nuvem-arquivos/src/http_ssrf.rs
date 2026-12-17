//! Cliente HTTP/1.1 + TLS 1.2/1.3 sobre a guarda SSRF única (`nucleo_fundacao::ssrf`, R12).
//!
//! - Valida `https://` + allowlist de host + DNS pinning antes de abrir qualquer socket;
//! - Recusa CRLF em método/caminho/cabeçalhos;
//! - Envelopa valores de cabeçalhos sensíveis em `Zeroizing<String>`;
//! - Suporta `Content-Length` e `Transfer-Encoding: chunked` na leitura com teto rígido de bytes;
//! - Expõe o trait [`TransporteNuvem`] para testes determinísticos sem rede real.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use nucleo_fundacao::Recusa;
use nucleo_fundacao::ssrf::{
    EsquemaHttp, ResolvedorDns, ResolvedorSistema, conectar_tcp_pinado, resolver_e_validar_url_com,
};
use rustls::ClientConfig;
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

pub const MAX_CABECALHOS_RESP_BYTES: usize = 64 * 1024;
pub const MAX_RESPOSTA_PADRAO_BYTES: usize = 16 * 1024 * 1024;
pub const TIMEOUT_PADRAO_MS: u64 = 60_000;

pub type FutNuvem<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Pedido HTTP de saída para provedores de nuvem.
#[derive(Clone)]
pub struct RequisicaoNuvem {
    pub metodo: String,
    pub url: String,
    pub cabecalhos: Vec<(String, Zeroizing<String>)>,
    pub corpo: Vec<u8>,
    pub max_resposta_bytes: usize,
    pub timeout_ms: u64,
    /// Permite seguir redirects (até 3 saltos, revalidando R12 + allowlist em cada salto).
    pub seguir_redirects: bool,
}

impl RequisicaoNuvem {
    pub fn nova(metodo: &str, url: impl Into<String>) -> Self {
        Self {
            metodo: metodo.to_owned(),
            url: url.into(),
            cabecalhos: Vec::new(),
            corpo: Vec::new(),
            max_resposta_bytes: MAX_RESPOSTA_PADRAO_BYTES,
            timeout_ms: TIMEOUT_PADRAO_MS,
            seguir_redirects: false,
        }
    }

    pub fn com_cabecalho(mut self, nome: impl Into<String>, valor: impl Into<String>) -> Self {
        self.cabecalhos
            .push((nome.into(), Zeroizing::new(valor.into())));
        self
    }

    pub fn com_corpo(mut self, corpo: Vec<u8>) -> Self {
        self.corpo = corpo;
        self
    }

    pub fn com_max_resposta(mut self, max: usize) -> Self {
        self.max_resposta_bytes = max;
        self
    }

    pub fn com_redirects(mut self, seguir: bool) -> Self {
        self.seguir_redirects = seguir;
        self
    }
}

/// Resposta HTTP recebida do provedor.
#[derive(Debug, Clone)]
pub struct RespostaNuvem {
    pub status: u16,
    /// Cabeçalhos normalizados em minúsculas.
    pub cabecalhos: BTreeMap<String, String>,
    pub corpo: Vec<u8>,
}

impl RespostaNuvem {
    pub fn cabecalho(&self, nome_minusculo: &str) -> Option<&str> {
        self.cabecalhos.get(nome_minusculo).map(String::as_str)
    }
}

/// Contrato de transporte substituível em testes.
pub trait TransporteNuvem: Send + Sync {
    fn enviar<'a>(
        &'a self,
        req: RequisicaoNuvem,
        hosts_permitidos: &'a [&'a str],
    ) -> FutNuvem<'a, Result<RespostaNuvem, Recusa>>;

    /// Envia uma requisição com corpo transmitido em fluxo a partir de `arq` (ex.: GitHub Release
    /// Asset até 2 GiB) sem carregar o arquivo inteiro na RAM nem duplicar buffers.
    /// Implementações de teste podem herdar o padrão abaixo (lê arquivos pequenos e delega a `enviar`).
    fn enviar_arquivo<'a>(
        &'a self,
        mut req: RequisicaoNuvem,
        arq: &'a mut tokio::fs::File,
        tamanho: u64,
        hosts_permitidos: &'a [&'a str],
    ) -> FutNuvem<'a, Result<RespostaNuvem, Recusa>> {
        Box::pin(async move {
            let mut dados =
                Vec::with_capacity(usize::try_from(tamanho.min(1024 * 1024)).unwrap_or(0));
            arq.read_to_end(&mut dados)
                .await
                .map_err(|e| Recusa::erro_interno(format!("ler arquivo para envio: {e}")))?;
            if dados.len() as u64 != tamanho {
                return Err(Recusa::conflito(
                    "Arquivo local mudou durante a leitura; envio abortado sem alterar nada.",
                ));
            }
            req.corpo = dados;
            self.enviar(req, hosts_permitidos).await
        })
    }
}

/// Verifica se `host` casa com a allowlist (aceita sufixo `.dominio` ou correspondência exata).
pub fn host_permitido(host: &str, allowlist: &[&str]) -> bool {
    if allowlist.is_empty() {
        return true;
    }
    let h = host.trim().to_ascii_lowercase();
    for regra in allowlist {
        let r = regra.trim().to_ascii_lowercase();
        if let Some(sufixo) = r.strip_prefix("*.") {
            if h.len() > sufixo.len() + 1 && h.ends_with(&format!(".{sufixo}")) {
                return true;
            }
        } else if h == r {
            return true;
        }
    }
    false
}

/// Cliente HTTPS real com guarda SSRF R12 e DNS pinning.
#[derive(Clone, Default)]
pub struct ClienteHttpsSsrf;

impl ClienteHttpsSsrf {
    pub fn novo() -> Self {
        Self
    }
}

fn tls_config() -> Result<Arc<ClientConfig>, Recusa> {
    static CFG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    let res = CFG.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        let nativos = rustls_native_certs::load_native_certs();
        for cert in nativos.certs {
            let _ = roots.add(cert);
        }
        if roots.is_empty() {
            return Err("nenhum certificado raiz TLS disponível no sistema".to_owned());
        }
        let cfg =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("versões TLS: {e}"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
        Ok(Arc::new(cfg))
    });
    res.clone().map_err(Recusa::erro_interno)
}

impl TransporteNuvem for ClienteHttpsSsrf {
    fn enviar<'a>(
        &'a self,
        req: RequisicaoNuvem,
        hosts_permitidos: &'a [&'a str],
    ) -> FutNuvem<'a, Result<RespostaNuvem, Recusa>> {
        Box::pin(async move {
            let mut atual = req;
            let max_saltos = if atual.seguir_redirects { 3 } else { 0 };
            for salto in 0..=max_saltos {
                let resp = enviar_unico(&atual, hosts_permitidos, &ResolvedorSistema).await?;
                if matches!(resp.status, 301 | 302 | 303 | 307 | 308) && salto < max_saltos {
                    let Some(loc) = resp.cabecalho("location") else {
                        return Ok(resp);
                    };
                    let base = url::Url::parse(&atual.url)
                        .map_err(|_| Recusa::entrada_invalida("URL base inválida."))?;
                    let prox = base
                        .join(loc)
                        .map_err(|_| Recusa::entrada_invalida("Location de redirect inválido."))?;
                    // Em redirect entre hosts distintos, remove Authorization para nunca vazar token.
                    let mudou_host = prox.host_str() != base.host_str();
                    if mudou_host {
                        atual
                            .cabecalhos
                            .retain(|(k, _)| !k.eq_ignore_ascii_case("authorization"));
                    }
                    atual.url = prox.to_string();
                    continue;
                }
                return Ok(resp);
            }
            Err(Recusa::indisponivel(
                "Muitos redirecionamentos no provedor.",
            ))
        })
    }

    fn enviar_arquivo<'a>(
        &'a self,
        req: RequisicaoNuvem,
        arq: &'a mut tokio::fs::File,
        tamanho: u64,
        hosts_permitidos: &'a [&'a str],
    ) -> FutNuvem<'a, Result<RespostaNuvem, Recusa>> {
        Box::pin(async move {
            enviar_arquivo_unico(&req, arq, tamanho, hosts_permitidos, &ResolvedorSistema).await
        })
    }
}

async fn conectar_e_montar_cabecalho(
    req: &RequisicaoNuvem,
    tamanho_corpo: u64,
    hosts_permitidos: &[&str],
    dns: &dyn ResolvedorDns,
) -> Result<
    (
        tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
        Zeroizing<Vec<u8>>,
        Duration,
    ),
    Recusa,
> {
    if req.metodo.is_empty()
        || !req
            .metodo
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b == b'-')
    {
        return Err(Recusa::entrada_invalida("Método HTTP inválido."));
    }
    for (k, v) in &req.cabecalhos {
        if k.is_empty()
            || k.bytes().any(|b| b <= 0x20 || b == b':' || b >= 0x7f)
            || v.as_str()
                .bytes()
                .any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            return Err(Recusa::entrada_invalida("Cabeçalho HTTP inválido."));
        }
    }

    let timeout = Duration::from_millis(req.timeout_ms.clamp(1_000, 300_000));
    let destino = resolver_e_validar_url_com(&req.url, dns).await?;
    if destino.esquema != EsquemaHttp::Https {
        return Err(Recusa::entrada_invalida(
            "Comunicação com provedores de nuvem exige HTTPS.",
        ));
    }
    if !host_permitido(&destino.host, hosts_permitidos) {
        return Err(Recusa::proibido(format!(
            "Host fora da allowlist do provedor: {}",
            destino.host
        )));
    }

    let caminho = match destino.url.query() {
        Some(q) => format!("{}?{q}", destino.url.path()),
        None => destino.url.path().to_owned(),
    };
    let host_cab = if destino.porta == 443 {
        destino.host.clone()
    } else {
        format!("{}:{}", destino.host, destino.porta)
    };

    let tcp = conectar_tcp_pinado(&destino, timeout).await?;
    let cfg = tls_config()?;
    let connector = TlsConnector::from(cfg);
    let server_name = ServerName::try_from(destino.host.clone())
        .map_err(|_| Recusa::entrada_invalida("Nome TLS inválido."))?;
    let tls = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| Recusa::indisponivel("Tempo esgotado no aperto TLS com o provedor."))?
        .map_err(|_| Recusa::indisponivel("Falha TLS ao conectar no provedor de nuvem."))?;

    let mut cab_buf = Zeroizing::new(Vec::<u8>::with_capacity(512));
    cab_buf.extend_from_slice(format!("{} {} HTTP/1.1\r\n", req.metodo, caminho).as_bytes());
    let tem_host = req
        .cabecalhos
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("host"));
    if !tem_host {
        cab_buf.extend_from_slice(format!("Host: {host_cab}\r\n").as_bytes());
    }
    let tem_ua = req
        .cabecalhos
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("user-agent"));
    if !tem_ua {
        cab_buf.extend_from_slice(b"User-Agent: CorpPane-Nuvem/1.0\r\n");
    }
    let tem_conn = req
        .cabecalhos
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("connection"));
    if !tem_conn {
        cab_buf.extend_from_slice(b"Connection: close\r\n");
    }
    let tem_cl = req
        .cabecalhos
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
    if !tem_cl && (tamanho_corpo > 0 || matches!(req.metodo.as_str(), "POST" | "PUT" | "PATCH")) {
        cab_buf.extend_from_slice(format!("Content-Length: {tamanho_corpo}\r\n").as_bytes());
    }
    for (k, v) in &req.cabecalhos {
        cab_buf.extend_from_slice(k.as_bytes());
        cab_buf.extend_from_slice(b": ");
        cab_buf.extend_from_slice(v.as_bytes());
        cab_buf.extend_from_slice(b"\r\n");
    }
    cab_buf.extend_from_slice(b"\r\n");
    Ok((tls, cab_buf, timeout))
}

async fn enviar_unico(
    req: &RequisicaoNuvem,
    hosts_permitidos: &[&str],
    dns: &dyn ResolvedorDns,
) -> Result<RespostaNuvem, Recusa> {
    let (mut tls, cab_buf, timeout) =
        conectar_e_montar_cabecalho(req, req.corpo.len() as u64, hosts_permitidos, dns).await?;

    tokio::time::timeout(timeout, async {
        tls.write_all(&cab_buf).await?;
        if !req.corpo.is_empty() {
            tls.write_all(&req.corpo).await?;
        }
        tls.flush().await
    })
    .await
    .map_err(|_| Recusa::indisponivel("Tempo esgotado ao enviar requisição ao provedor."))?
    .map_err(|_| Recusa::indisponivel("Erro de escrita TLS ao falar com o provedor."))?;

    ler_resposta_http(
        &mut tls,
        req.metodo == "HEAD",
        req.max_resposta_bytes,
        timeout,
    )
    .await
}

/// Transmite `tamanho` bytes diretamente de `arq` para o socket TLS em blocos de 64 KiB,
/// mantendo uso de memória O(1) mesmo em uploads de até 2 GiB (GitHub Release Assets).
async fn enviar_arquivo_unico(
    req: &RequisicaoNuvem,
    arq: &mut tokio::fs::File,
    tamanho: u64,
    hosts_permitidos: &[&str],
    dns: &dyn ResolvedorDns,
) -> Result<RespostaNuvem, Recusa> {
    let (mut tls, cab_buf, timeout) =
        conectar_e_montar_cabecalho(req, tamanho, hosts_permitidos, dns).await?;

    tokio::time::timeout(timeout, tls.write_all(&cab_buf))
        .await
        .map_err(|_| Recusa::indisponivel("Tempo esgotado ao enviar cabeçalhos ao provedor."))?
        .map_err(|_| Recusa::indisponivel("Erro de escrita TLS ao falar com o provedor."))?;

    let mut buf = vec![0u8; 64 * 1024];
    let mut enviados = 0u64;
    while enviados < tamanho {
        let falta =
            usize::try_from((tamanho - enviados).min(buf.len() as u64)).unwrap_or(buf.len());
        let n = arq
            .read(&mut buf[..falta])
            .await
            .map_err(|e| Recusa::erro_interno(format!("ler bloco de arquivo para envio: {e}")))?;
        if n == 0 {
            return Err(Recusa::conflito(
                "Arquivo local encurtou durante o envio em fluxo; operação abortada.",
            ));
        }
        tokio::time::timeout(timeout, tls.write_all(&buf[..n]))
            .await
            .map_err(|_| Recusa::indisponivel("Tempo esgotado ao transmitir dados ao provedor."))?
            .map_err(|_| Recusa::indisponivel("Erro de escrita TLS ao transmitir ao provedor."))?;
        enviados = enviados.saturating_add(n as u64);
    }
    // Confere que o arquivo não cresceu além de `tamanho` enquanto era lido.
    let mut extra = [0u8; 1];
    let n_extra = arq
        .read(&mut extra)
        .await
        .map_err(|e| Recusa::erro_interno(format!("conferir EOF do arquivo enviado: {e}")))?;
    if n_extra > 0 {
        return Err(Recusa::conflito(
            "Arquivo local cresceu durante o envio em fluxo; operação abortada.",
        ));
    }

    tokio::time::timeout(timeout, tls.flush())
        .await
        .map_err(|_| Recusa::indisponivel("Tempo esgotado ao finalizar envio ao provedor."))?
        .map_err(|_| Recusa::indisponivel("Erro ao finalizar escrita TLS no provedor."))?;

    ler_resposta_http(
        &mut tls,
        req.metodo == "HEAD",
        req.max_resposta_bytes,
        timeout,
    )
    .await
}

async fn ler_resposta_http<R: tokio::io::AsyncRead + Unpin>(
    leitor: &mut R,
    eh_head: bool,
    max_corpo: usize,
    timeout: Duration,
) -> Result<RespostaNuvem, Recusa> {
    tokio::time::timeout(timeout, async {
        let mut buf = Vec::<u8>::with_capacity(4096);
        let mut tmp = [0u8; 4096];
        let fim_cab = loop {
            if let Some(pos) = achar_fim_cabecalhos(&buf) {
                break pos;
            }
            if buf.len() >= MAX_CABECALHOS_RESP_BYTES {
                return Err(Recusa::indisponivel(
                    "Cabeçalhos HTTP do provedor excederam o teto.",
                ));
            }
            let n = leitor
                .read(&mut tmp)
                .await
                .map_err(|_| Recusa::indisponivel("Falha ao ler cabeçalhos do provedor."))?;
            if n == 0 {
                return Err(Recusa::indisponivel(
                    "Conexão encerrada antes dos cabeçalhos HTTP.",
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let cab_str = std::str::from_utf8(&buf[..fim_cab])
            .map_err(|_| Recusa::indisponivel("Cabeçalhos HTTP não UTF-8."))?;
        let mut linhas = cab_str.split("\r\n");
        let primeira = linhas
            .next()
            .ok_or_else(|| Recusa::indisponivel("Linha de status HTTP ausente."))?;
        let status: u16 = primeira
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| Recusa::indisponivel("Status HTTP inválido do provedor."))?;

        let mut cabecalhos = BTreeMap::new();
        for l in linhas {
            if let Some((k, v)) = l.split_once(':') {
                cabecalhos.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }

        let resto = buf[fim_cab + 4..].to_vec();
        if eh_head || matches!(status, 204 | 304) {
            return Ok(RespostaNuvem {
                status,
                cabecalhos,
                corpo: Vec::new(),
            });
        }

        let chunked = cabecalhos
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let corpo = if chunked {
            ler_chunked(leitor, resto, max_corpo).await?
        } else if let Some(cl_s) = cabecalhos.get("content-length") {
            let cl: usize = cl_s
                .parse()
                .map_err(|_| Recusa::indisponivel("Content-Length inválido do provedor."))?;
            if cl > max_corpo {
                return Err(Recusa::nova(
                    413,
                    "Resposta do provedor excede o limite de memória permitido.",
                ));
            }
            let mut out = resto;
            if out.len() > cl {
                out.truncate(cl);
            }
            while out.len() < cl {
                let falta = cl - out.len();
                let ped = falta.min(tmp.len());
                let n = leitor
                    .read(&mut tmp[..ped])
                    .await
                    .map_err(|_| Recusa::indisponivel("Erro ao ler corpo do provedor."))?;
                if n == 0 {
                    return Err(Recusa::indisponivel(
                        "Conexão encerrada antes de completar o Content-Length esperado.",
                    ));
                }
                out.extend_from_slice(&tmp[..n]);
            }
            out
        } else {
            let mut out = resto;
            if out.len() > max_corpo {
                return Err(Recusa::nova(
                    413,
                    "Resposta do provedor excede o limite permitido.",
                ));
            }
            loop {
                let n = leitor
                    .read(&mut tmp)
                    .await
                    .map_err(|_| Recusa::indisponivel("Erro ao ler corpo do provedor."))?;
                if n == 0 {
                    break;
                }
                if out.len().saturating_add(n) > max_corpo {
                    return Err(Recusa::nova(
                        413,
                        "Resposta do provedor excede o limite permitido.",
                    ));
                }
                out.extend_from_slice(&tmp[..n]);
            }
            out
        };

        Ok(RespostaNuvem {
            status,
            cabecalhos,
            corpo,
        })
    })
    .await
    .map_err(|_| Recusa::indisponivel("Tempo esgotado ao ler resposta do provedor."))?
}

fn achar_fim_cabecalhos(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn ler_chunked<R: tokio::io::AsyncRead + Unpin>(
    leitor: &mut R,
    inicial: Vec<u8>,
    max_corpo: usize,
) -> Result<Vec<u8>, Recusa> {
    let mut bruto = inicial;
    let mut tmp = [0u8; 8192];
    let mut saida = Vec::new();
    let mut cursor = 0usize;

    loop {
        // Garante linha de tamanho do chunk (`<hex>\r\n`)
        let crlf = loop {
            if let Some(rel) = bruto[cursor..].windows(2).position(|w| w == b"\r\n") {
                break cursor + rel;
            }
            let n = leitor
                .read(&mut tmp)
                .await
                .map_err(|_| Recusa::indisponivel("Erro ao ler chunk HTTP."))?;
            if n == 0 {
                return Err(Recusa::indisponivel("Chunk HTTP truncado."));
            }
            bruto.extend_from_slice(&tmp[..n]);
            if bruto.len() > max_corpo.saturating_add(64 * 1024) {
                return Err(Recusa::nova(413, "Resposta chunked excede o limite."));
            }
        };
        let linha = std::str::from_utf8(&bruto[cursor..crlf])
            .map_err(|_| Recusa::indisponivel("Tamanho de chunk inválido."))?;
        let hex_tam = linha.split(';').next().unwrap_or("").trim();
        let tam = usize::from_str_radix(hex_tam, 16)
            .map_err(|_| Recusa::indisponivel("Tamanho hexadecimal de chunk inválido."))?;
        cursor = crlf + 2;
        if tam == 0 {
            break;
        }
        if saida.len().saturating_add(tam) > max_corpo {
            return Err(Recusa::nova(413, "Resposta chunked excede o limite."));
        }
        let preciso = cursor.saturating_add(tam).saturating_add(2);
        while bruto.len() < preciso {
            let n = leitor
                .read(&mut tmp)
                .await
                .map_err(|_| Recusa::indisponivel("Erro ao ler dados de chunk HTTP."))?;
            if n == 0 {
                return Err(Recusa::indisponivel("Dados de chunk HTTP truncados."));
            }
            bruto.extend_from_slice(&tmp[..n]);
        }
        saida.extend_from_slice(&bruto[cursor..cursor + tam]);
        cursor += tam + 2;
        if cursor > 64 * 1024 {
            bruto.drain(..cursor);
            cursor = 0;
        }
    }
    Ok(saida)
}

#[cfg(test)]
mod testes {
    use super::*;

    #[tokio::test]
    async fn eof_prematuro_com_content_length_retorna_erro() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nso-dez-byt";
        let mut cursor = std::io::Cursor::new(&raw[..]);
        let res = ler_resposta_http(&mut cursor, false, 1024, Duration::from_secs(5)).await;
        assert!(
            res.is_err(),
            "EOF prematuro antes de Content-Length deve falhar"
        );

        let ok_raw = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789";
        let mut ok_cursor = std::io::Cursor::new(&ok_raw[..]);
        let ok = ler_resposta_http(&mut ok_cursor, false, 1024, Duration::from_secs(5)).await;
        assert!(ok.is_ok());
        assert_eq!(ok.map(|r| r.corpo).unwrap_or_default(), b"0123456789");
    }
}
