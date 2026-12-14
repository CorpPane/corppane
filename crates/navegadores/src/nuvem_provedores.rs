//! Adaptadores de provedores de navegador na nuvem (Browserbase e Browser Use),
//! classificação de erros, mascaramento de chaves e transporte HTTP protegido pela
//! guarda SSRF única R12 (`nucleo_fundacao::ssrf`).
//!
//! Segurança:
//! - Toda requisição de saída valida a URL com `nucleo_fundacao::ssrf::resolver_e_validar_url_com`,
//!   exige `https://` + host na allowlist oficial (`api.browserbase.com` / `api.browser-use.com`),
//!   não segue redirecionamento nem aceita downgrade HTTP, limita a leitura de resposta com
//!   `AsyncReadExt::take` (`413`) e envelopa cabeçalhos com chave de API em `Zeroizing<String>`;
//! - Toda mensagem de erro passa por [`mascarar_chaves`] antes de sair do adaptador.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use nucleo_fundacao::Recusa;
use nucleo_fundacao::ssrf::{
    ConectorTransporte, EsquemaHttp, ResolvedorDns, ResolvedorSistema, resolver_e_validar_url_com,
};
use nucleo_segredo::Segredo;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;
use zeroize::Zeroizing;

pub const BASE_BROWSERBASE: &str = "https://api.browserbase.com";
pub const BASE_BROWSER_USE: &str = "https://api.browser-use.com";
pub const MAX_RESPOSTA_PROVEDOR_BYTES: usize = 2 * 1024 * 1024;
pub const TIMEOUT_PROVEDOR_MS: u64 = 20_000;
const MAX_CABECALHOS_HTTP_BYTES: usize = 32 * 1024;

pub const HOSTS_PERMITIDOS_NUVEM: &[&str] = &["api.browserbase.com", "api.browser-use.com"];

pub type FutNuvem<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvedorNuvem {
    Browserbase,
    BrowserUse,
}

impl ProvedorNuvem {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Browserbase => "browserbase",
            Self::BrowserUse => "browser_use",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Recusa> {
        match s.trim().to_ascii_lowercase().as_str() {
            "browserbase" => Ok(Self::Browserbase),
            "browser_use" | "browser-use" | "browseruse" => Ok(Self::BrowserUse),
            _ => Err(Recusa::entrada_invalida(
                "Provedor de nuvem inválido (use browserbase ou browser_use).",
            )),
        }
    }

    pub fn nome_exibicao(self) -> &'static str {
        match self {
            Self::Browserbase => "Browserbase",
            Self::BrowserUse => "Browser Use",
        }
    }

    pub fn host_oficial(self) -> &'static str {
        match self {
            Self::Browserbase => "api.browserbase.com",
            Self::BrowserUse => "api.browser-use.com",
        }
    }

    pub fn base_url(self) -> &'static str {
        match self {
            Self::Browserbase => BASE_BROWSERBASE,
            Self::BrowserUse => BASE_BROWSER_USE,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoErroProvedor {
    Invalida,
    Credito,
    Limite,
    Pedido,
    Rede,
}

/// Código fixo de falha do transporte de saída: o que o [`ClienteHttpSsrf`] diz de uma falha
/// de rede, sem nunca repassar o texto do erro de E/S (que pode trazer endereço, certificado ou
/// pedaço do que foi escrito no fio).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodigoErroSaida {
    Conexao,
    Tls,
    Tempo,
    RespostaInvalida,
}

impl CodigoErroSaida {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Conexao => "conexao",
            Self::Tls => "tls",
            Self::Tempo => "tempo",
            Self::RespostaInvalida => "resposta_invalida",
        }
    }
}

/// Falha do transporte de saída: o código e, no máximo, o [`std::io::ErrorKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErroSaida {
    pub codigo: CodigoErroSaida,
    pub tipo_es: Option<std::io::ErrorKind>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErroProvedor {
    pub tipo: TipoErroProvedor,
    pub status: u16,
    pub mensagem: String,
    /// Preenchido só pelo [`ClienteHttpSsrf`] quando a falha é do transporte.
    pub saida: Option<ErroSaida>,
}

impl ErroProvedor {
    pub fn novo(tipo: TipoErroProvedor, status: u16, mensagem: impl Into<String>) -> Self {
        Self {
            tipo,
            status,
            mensagem: mascarar_chaves(&mensagem.into()),
            saida: None,
        }
    }

    /// Falha do transporte em código fixo. A mensagem é montada só do código e do
    /// `ErrorKind` (nome fixo da biblioteca padrão), nunca do `Display` do erro.
    pub fn de_saida(
        codigo: CodigoErroSaida,
        tipo_es: Option<std::io::ErrorKind>,
        status: u16,
    ) -> Self {
        let mensagem = match tipo_es {
            Some(k) => format!("Falha na saída HTTP: {} ({k:?}).", codigo.as_str()),
            None => format!("Falha na saída HTTP: {}.", codigo.as_str()),
        };
        Self {
            tipo: TipoErroProvedor::Rede,
            status,
            mensagem,
            saida: Some(ErroSaida { codigo, tipo_es }),
        }
    }

    /// Resposta fora do formato: mantém o texto fixo de cada caso e marca o código.
    fn resposta_invalida(status: u16, mensagem: &'static str) -> Self {
        let mut e = Self::novo(TipoErroProvedor::Rede, status, mensagem);
        e.saida = Some(ErroSaida {
            codigo: CodigoErroSaida::RespostaInvalida,
            tipo_es: None,
        });
        e
    }

    /// Código fixo da falha de transporte, se for uma.
    pub fn codigo_saida(&self) -> Option<CodigoErroSaida> {
        self.saida.map(|s| s.codigo)
    }
}

/// Classifica a recusa do conector (TCP pinado e TLS por cima) sem olhar o texto além de
/// saber se a falha foi no TLS: o texto vem com o `Display` do erro de E/S e não sai daqui.
fn erro_do_conector(r: &Recusa) -> ErroProvedor {
    let m = r.mensagem.as_str();
    let codigo = if r.status == 504 {
        CodigoErroSaida::Tempo
    } else if r.status == 503 || m.contains("TLS") || m.contains("SNI") {
        CodigoErroSaida::Tls
    } else {
        CodigoErroSaida::Conexao
    };
    let status = if codigo == CodigoErroSaida::Tempo {
        504
    } else {
        502
    };
    ErroProvedor::de_saida(codigo, None, status)
}

/// Erro de E/S na escrita ou na leitura: `InvalidData` é o que o TLS devolve por cima do fluxo.
fn erro_de_es(e: &std::io::Error) -> ErroProvedor {
    let k = e.kind();
    let codigo = match k {
        std::io::ErrorKind::InvalidData => CodigoErroSaida::Tls,
        std::io::ErrorKind::TimedOut => CodigoErroSaida::Tempo,
        _ => CodigoErroSaida::Conexao,
    };
    let status = if codigo == CodigoErroSaida::Tempo {
        504
    } else {
        502
    };
    ErroProvedor::de_saida(codigo, Some(k), status)
}

impl fmt::Display for ErroProvedor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.mensagem)
    }
}

impl std::error::Error for ErroProvedor {}

/// Mascara chaves de API (`bb_...` e `bu_...` com >= 8 caracteres de sufixo alfanumérico/`_`/`-`)
/// para impedir vazamento em mensagens de erro, banco ou logs.
pub fn mascarar_chaves(texto: &str) -> String {
    let bytes = texto.as_bytes();
    let mut out = String::with_capacity(texto.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let prefixo = if bytes[i..].starts_with(b"bb_") {
            Some("bb_")
        } else if bytes[i..].starts_with(b"bu_") {
            Some("bu_")
        } else {
            None
        };
        if let Some(pref) = prefixo {
            let mut j = i + 3;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'-')
            {
                j += 1;
            }
            let sufixo_len = j - (i + 3);
            if sufixo_len >= 8 {
                out.push_str(pref);
                out.push('…');
                i = j;
                continue;
            }
        }
        if let Some(ch) = texto[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Classifica o tipo de erro do provedor a partir do status HTTP e corpo de erro.
pub fn classificar_erro_http(status: u16, corpo: &str) -> TipoErroProvedor {
    if status == 401 || status == 403 {
        return TipoErroProvedor::Invalida;
    }
    if status == 402 {
        return TipoErroProvedor::Credito;
    }
    if status == 429 {
        return TipoErroProvedor::Limite;
    }
    let baixo = corpo.to_ascii_lowercase();
    if baixo.contains("credit")
        || baixo.contains("quota")
        || baixo.contains("billing")
        || baixo.contains("insufficient")
        || baixo.contains("payment required")
    {
        return TipoErroProvedor::Credito;
    }
    if baixo.contains("rate limit") || baixo.contains("too many") || baixo.contains("concurrenc") {
        return TipoErroProvedor::Limite;
    }
    if (400..500).contains(&status) {
        return TipoErroProvedor::Pedido;
    }
    TipoErroProvedor::Rede
}

/// Valida URL de tela ao vivo (live_url / debuggerFullscreenUrl): exige `https://`, sem
/// credenciais, sem caracteres de controle e host público não-interno (via guarda SSRF R12).
pub fn validar_live_url_segura(cru: &str) -> Option<String> {
    let t = cru.trim();
    if t.is_empty() || t.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let validada = nucleo_fundacao::ssrf::validar_url_sintaxe(t).ok()?;
    if validada.esquema != EsquemaHttp::Https || validada.host.is_empty() {
        return None;
    }
    Some(validada.url.to_string())
}

/// Valida URL de destino de provedor sob SSRF R12 + HTTPS obrigatório + allowlist estrita.
pub fn validar_url_provedor(url_cru: &str, host_esperado: Option<&str>) -> Result<Url, Recusa> {
    let validada = nucleo_fundacao::ssrf::validar_url_sintaxe(url_cru)?;
    if validada.esquema != EsquemaHttp::Https {
        return Err(Recusa::entrada_invalida(
            "Provedores de nuvem só aceitam conexões HTTPS.",
        ));
    }
    if !HOSTS_PERMITIDOS_NUVEM.contains(&validada.host.as_str()) {
        return Err(Recusa::proibido(
            "Host de provedor fora da lista oficial permitida.",
        ));
    }
    if let Some(esperado) = host_esperado
        && validada.host != esperado
    {
        return Err(Recusa::proibido(
            "Host não corresponde ao provedor configurado.",
        ));
    }
    Ok(validada.url)
}

/// Requisição HTTP de saída para provedores de nuvem (chave protegida em `Zeroizing` e `[REDACTED]`).
#[derive(Clone)]
pub struct RequisicaoHttpNuvem {
    pub metodo: String,
    pub url: String,
    pub cabecalhos: Vec<(String, Zeroizing<String>)>,
    pub corpo: Option<String>,
    pub timeout_ms: u64,
}

impl fmt::Debug for RequisicaoHttpNuvem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let nomes: Vec<&str> = self.cabecalhos.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("RequisicaoHttpNuvem")
            .field("metodo", &self.metodo)
            .field("url", &self.url)
            .field("cabecalhos_chaves", &nomes)
            .field("tem_corpo", &self.corpo.is_some())
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

/// Requisição de saída com o segredo tipado ([`Segredo`]) no cabeçalho e no corpo: os dois
/// zeram ao sair e nunca se imprimem. É o que o [`ClienteHttpSsrf`] envia por dentro;
/// [`RequisicaoHttpNuvem`] continua aceita e vira esta sem cópia dos valores.
#[derive(Clone)]
pub struct RequisicaoSaida {
    pub metodo: String,
    pub url: String,
    pub cabecalhos: Vec<(String, Segredo)>,
    pub corpo: Option<Segredo>,
    pub timeout_ms: u64,
}

impl fmt::Debug for RequisicaoSaida {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let nomes: Vec<&str> = self.cabecalhos.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("RequisicaoSaida")
            .field("metodo", &self.metodo)
            .field("url", &self.url)
            .field("cabecalhos_chaves", &nomes)
            .field("tem_corpo", &self.corpo.is_some())
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

impl From<RequisicaoHttpNuvem> for RequisicaoSaida {
    fn from(r: RequisicaoHttpNuvem) -> Self {
        Self {
            metodo: r.metodo,
            url: r.url,
            cabecalhos: r
                .cabecalhos
                .into_iter()
                .map(|(k, v)| (k, Segredo::from(v)))
                .collect(),
            corpo: r.corpo.map(Segredo::from),
            timeout_ms: r.timeout_ms,
        }
    }
}

impl From<RequisicaoSaida> for RequisicaoHttpNuvem {
    /// Volta ao formato antigo (para transportes falsos que só implementam
    /// [`ClienteHttpNuvem::enviar`]). O corpo vira `String` comum: é uma cópia que não zera.
    fn from(r: RequisicaoSaida) -> Self {
        Self {
            metodo: r.metodo,
            url: r.url,
            cabecalhos: r
                .cabecalhos
                .into_iter()
                .map(|(k, v)| (k, v.em_zeroizing()))
                .collect(),
            corpo: r.corpo.map(|c| c.expor().to_owned()),
            timeout_ms: r.timeout_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RespostaHttpNuvem {
    pub status: u16,
    pub corpo: String,
}

/// Transporte HTTP plugável para os adaptadores de provedor (produção via [`ClienteHttpSsrf`],
/// mocks determinísticos nos testes).
pub trait ClienteHttpNuvem: Send + Sync {
    fn enviar<'a>(
        &'a self,
        req: RequisicaoHttpNuvem,
    ) -> FutNuvem<'a, Result<RespostaHttpNuvem, ErroProvedor>>;

    /// Envio com segredo tipado. O padrão converte para [`RequisicaoHttpNuvem`] (servem os
    /// transportes falsos de teste); o [`ClienteHttpSsrf`] envia direto, sem cópia em claro.
    fn enviar_saida<'a>(
        &'a self,
        req: RequisicaoSaida,
    ) -> FutNuvem<'a, Result<RespostaHttpNuvem, ErroProvedor>> {
        self.enviar(req.into())
    }
}

/// Cliente HTTP/1.1 construído diretamente sobre a guarda SSRF R12 (`nucleo_fundacao::ssrf`):
/// valida HTTPS + allowlist oficial + DNS pinning único, recusa redirecionamento (`3xx`) e
/// lê no máximo `MAX_RESPOSTA_PROVEDOR_BYTES` com `AsyncReadExt::take`.
pub struct ClienteHttpSsrf {
    dns: Arc<dyn ResolvedorDns>,
    conector: Arc<dyn ConectorTransporte>,
    max_resposta_bytes: usize,
    /// Lista fechada de hosts no lugar de [`HOSTS_PERMITIDOS_NUVEM`] (outro cliente com a mesma
    /// guarda, por exemplo o da borda de rede). `None`: a lista dos provedores de navegador.
    hosts: Option<Vec<String>>,
}

impl ClienteHttpSsrf {
    pub fn novo(dns: Arc<dyn ResolvedorDns>, conector: Arc<dyn ConectorTransporte>) -> Self {
        Self {
            dns,
            conector,
            max_resposta_bytes: MAX_RESPOSTA_PROVEDOR_BYTES,
            hosts: None,
        }
    }

    /// Troca a lista de hosts permitidos por esta (exata, sem curinga). A guarda segue igual:
    /// HTTPS, DNS fixado, sem redirecionamento, resposta com teto.
    pub fn com_hosts_permitidos(mut self, hosts: Vec<String>) -> Self {
        self.hosts = Some(hosts);
        self
    }

    fn validar_url(&self, url: &str) -> Result<(), Recusa> {
        match &self.hosts {
            None => validar_url_provedor(url, None).map(|_| ()),
            Some(hosts) => {
                let v = nucleo_fundacao::ssrf::validar_url_sintaxe(url)?;
                if v.esquema != EsquemaHttp::Https {
                    return Err(Recusa::entrada_invalida("Só conexões HTTPS."));
                }
                if !hosts.iter().any(|h| h == &v.host) {
                    return Err(Recusa::proibido("Host fora da lista permitida."));
                }
                Ok(())
            }
        }
    }

    pub fn com_dns_sistema(conector: Arc<dyn ConectorTransporte>) -> Self {
        Self::novo(Arc::new(ResolvedorSistema), conector)
    }

    pub fn com_limite_resposta(mut self, max_bytes: usize) -> Self {
        self.max_resposta_bytes = max_bytes.max(1);
        self
    }
}

fn validar_nome_cabecalho_http(nome: &str) -> bool {
    !nome.is_empty()
        && nome
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn validar_valor_cabecalho_http(valor: &str) -> bool {
    !valor.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn extrair_status_http(cabecalho: &[u8]) -> Result<u16, ErroProvedor> {
    let linha_end = cabecalho
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(cabecalho.len());
    let linha = std::str::from_utf8(&cabecalho[..linha_end])
        .map_err(|_| ErroProvedor::resposta_invalida(502, "Resposta HTTP inválida."))?;
    let mut partes = linha.split_whitespace();
    let _versao = partes.next();
    let status_str = partes
        .next()
        .ok_or_else(|| ErroProvedor::resposta_invalida(502, "Status HTTP ausente."))?;
    status_str
        .parse::<u16>()
        .map_err(|_| ErroProvedor::resposta_invalida(502, "Status HTTP inválido."))
}

fn parsear_content_length_estrito(cabecalho_str: &str) -> Result<Option<usize>, ErroProvedor> {
    let mut encontrado: Option<usize> = None;
    for linha in cabecalho_str.split("\r\n").skip(1) {
        let Some((k, v)) = linha.split_once(':') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("content-length") {
            let limpo = v.trim();
            if limpo.is_empty() || !limpo.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ErroProvedor::resposta_invalida(
                    502,
                    "Cabeçalho Content-Length inválido na resposta do provedor.",
                ));
            }
            let n = limpo.parse::<usize>().map_err(|_| {
                ErroProvedor::resposta_invalida(502, "Cabeçalho Content-Length fora da faixa.")
            })?;
            if let Some(prev) = encontrado
                && prev != n
            {
                return Err(ErroProvedor::resposta_invalida(
                    502,
                    "Cabeçalhos Content-Length conflitantes na resposta do provedor.",
                ));
            }
            encontrado = Some(n);
        }
    }
    Ok(encontrado)
}

fn parsear_transfer_encoding_estrito(cabecalho_str: &str) -> Result<bool, ErroProvedor> {
    let mut viu = false;
    for linha in cabecalho_str.split("\r\n").skip(1) {
        let Some((k, v)) = linha.split_once(':') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("transfer-encoding") {
            if viu {
                return Err(ErroProvedor::resposta_invalida(
                    502,
                    "Múltiplos cabeçalhos Transfer-Encoding rejeitados (RFC 9112).",
                ));
            }
            let norm = v.trim().to_ascii_lowercase();
            if norm != "chunked" {
                return Err(ErroProvedor::resposta_invalida(
                    502,
                    "Cabeçalho Transfer-Encoding não suportado na resposta do provedor.",
                ));
            }
            viu = true;
        }
    }
    Ok(viu)
}

fn decodificar_chunked_limitado(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, ErroProvedor> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut terminou = false;

    while pos < raw.len() {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(ErroProvedor::resposta_invalida(
                502,
                "Resposta chunked truncada.",
            ));
        };
        let linha_tam = std::str::from_utf8(&raw[pos..pos + rel_crlf])
            .map_err(|_| ErroProvedor::resposta_invalida(502, "Chunk inválido."))?;
        let hex_tam = linha_tam.split(';').next().unwrap_or("").trim();
        if hex_tam.is_empty() || !hex_tam.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ErroProvedor::resposta_invalida(
                502,
                "Tamanho de chunk inválido.",
            ));
        }
        let tam = usize::from_str_radix(hex_tam, 16)
            .map_err(|_| ErroProvedor::resposta_invalida(502, "Tamanho de chunk inválido."))?;
        pos += rel_crlf + 2;
        if tam == 0 {
            let resto_final = &raw[pos..];
            if resto_final.starts_with(b"\r\n") {
                terminou = true;
                break;
            }
            if let Some(fim_trailers) = resto_final.windows(4).position(|w| w == b"\r\n\r\n")
                && fim_trailers <= MAX_CABECALHOS_HTTP_BYTES
            {
                terminou = true;
                break;
            }
            return Err(ErroProvedor::resposta_invalida(
                502,
                "Terminador chunked sem CRLF final.",
            ));
        }
        if out.len().saturating_add(tam) > max_bytes {
            return Err(ErroProvedor::resposta_invalida(
                413,
                "Resposta do provedor excedeu o limite máximo permitido.",
            ));
        }
        let fim_dados = pos.saturating_add(tam);
        if fim_dados.saturating_add(2) > raw.len() {
            return Err(ErroProvedor::resposta_invalida(
                502,
                "Corpo de chunk incompleto.",
            ));
        }
        if &raw[fim_dados..fim_dados + 2] != b"\r\n" {
            return Err(ErroProvedor::resposta_invalida(
                502,
                "Delimitador CRLF ausente ao final do chunk.",
            ));
        }
        out.extend_from_slice(&raw[pos..fim_dados]);
        pos = fim_dados + 2;
    }

    if !terminou {
        return Err(ErroProvedor::resposta_invalida(
            502,
            "Resposta chunked truncada sem terminador 0\\r\\n.",
        ));
    }
    Ok(out)
}

impl ClienteHttpNuvem for ClienteHttpSsrf {
    fn enviar<'a>(
        &'a self,
        req: RequisicaoHttpNuvem,
    ) -> FutNuvem<'a, Result<RespostaHttpNuvem, ErroProvedor>> {
        self.enviar_saida(req.into())
    }

    fn enviar_saida<'a>(
        &'a self,
        req: RequisicaoSaida,
    ) -> FutNuvem<'a, Result<RespostaHttpNuvem, ErroProvedor>> {
        Box::pin(async move {
            let metodo = req.metodo.trim().to_ascii_uppercase();
            if !matches!(metodo.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
                return Err(ErroProvedor::novo(
                    TipoErroProvedor::Pedido,
                    400,
                    "Método HTTP não permitido.",
                ));
            }
            self.validar_url(&req.url)
                .map_err(|r| ErroProvedor::novo(TipoErroProvedor::Pedido, r.status, r.mensagem))?;

            let destino = resolver_e_validar_url_com(&req.url, self.dns.as_ref())
                .await
                .map_err(|r| {
                    if r.status == 504 {
                        ErroProvedor::de_saida(CodigoErroSaida::Tempo, None, 504)
                    } else {
                        ErroProvedor::novo(TipoErroProvedor::Pedido, r.status, r.mensagem)
                    }
                })?;
            if destino.esquema != EsquemaHttp::Https {
                return Err(ErroProvedor::novo(
                    TipoErroProvedor::Pedido,
                    400,
                    "Provedores de nuvem exigem HTTPS.",
                ));
            }

            let timeout = Duration::from_millis(req.timeout_ms.clamp(1_000, 60_000));
            let mut fluxo = self
                .conector
                .conectar(&destino, timeout)
                .await
                .map_err(|r| erro_do_conector(&r))?;

            let caminho = match destino.url.query() {
                Some(q) => format!("{}?{q}", destino.url.path()),
                None => destino.url.path().to_owned(),
            };
            let host_header = if destino.porta == 443 {
                destino.host.clone()
            } else {
                format!("{}:{}", destino.host, destino.porta)
            };

            let corpo_bytes = req
                .corpo
                .as_ref()
                .map(Segredo::expor)
                .unwrap_or("")
                .as_bytes();
            let mut req_head = Zeroizing::new(format!(
                "{metodo} {caminho} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nAccept: application/json\r\n"
            ));
            for (k, v) in &req.cabecalhos {
                let v = v.expor();
                if !validar_nome_cabecalho_http(k) || !validar_valor_cabecalho_http(v) {
                    return Err(ErroProvedor::novo(
                        TipoErroProvedor::Pedido,
                        400,
                        "Cabeçalho HTTP inválido.",
                    ));
                }
                req_head.push_str(k);
                req_head.push_str(": ");
                req_head.push_str(v);
                req_head.push_str("\r\n");
            }
            if req.corpo.is_some() {
                req_head.push_str(&format!(
                    "Content-Type: application/json\r\nContent-Length: {}\r\n",
                    corpo_bytes.len()
                ));
            }
            req_head.push_str("\r\n");

            tokio::time::timeout(timeout, async {
                fluxo.write_all(req_head.as_bytes()).await?;
                if req.corpo.is_some() && !corpo_bytes.is_empty() {
                    fluxo.write_all(corpo_bytes).await?;
                }
                fluxo.flush().await?;
                Ok::<(), std::io::Error>(())
            })
            .await
            .map_err(|_| ErroProvedor::de_saida(CodigoErroSaida::Tempo, None, 504))?
            .map_err(|e| erro_de_es(&e))?;

            // Leitura estritamente limitada antes de alocar em RAM (`take`).
            let teto_leitura = (MAX_CABECALHOS_HTTP_BYTES + self.max_resposta_bytes + 1) as u64;
            let mut bruto = Vec::new();
            tokio::time::timeout(timeout, fluxo.take(teto_leitura).read_to_end(&mut bruto))
                .await
                .map_err(|_| ErroProvedor::de_saida(CodigoErroSaida::Tempo, None, 504))?
                .map_err(|e| erro_de_es(&e))?;

            let Some(fim_hdr) = bruto.windows(4).position(|w| w == b"\r\n\r\n") else {
                return Err(ErroProvedor::resposta_invalida(
                    502,
                    "Cabeçalho HTTP incompleto na resposta do provedor.",
                ));
            };
            if fim_hdr > MAX_CABECALHOS_HTTP_BYTES {
                return Err(ErroProvedor::resposta_invalida(
                    502,
                    "Cabeçalho HTTP grande demais na resposta do provedor.",
                ));
            }
            let status = extrair_status_http(&bruto[..fim_hdr])?;
            if (300..400).contains(&status) {
                return Err(ErroProvedor::resposta_invalida(
                    502,
                    "Redirecionamento inesperado bloqueado na chamada ao provedor.",
                ));
            }
            let hdr_str = std::str::from_utf8(&bruto[..fim_hdr])
                .map_err(|_| ErroProvedor::resposta_invalida(502, "Cabeçalhos HTTP inválidos."))?;
            let cl_opt = parsear_content_length_estrito(hdr_str)?;
            if let Some(cl) = cl_opt
                && cl > self.max_resposta_bytes
            {
                return Err(ErroProvedor::resposta_invalida(
                    413,
                    "Resposta do provedor excedeu o limite máximo permitido.",
                ));
            }
            let eh_chunked = parsear_transfer_encoding_estrito(hdr_str)?;
            if eh_chunked && cl_opt.is_some() {
                return Err(ErroProvedor::resposta_invalida(
                    502,
                    "Resposta HTTP ambígua do provedor (Transfer-Encoding e Content-Length simultâneos).",
                ));
            }

            let resto = &bruto[fim_hdr + 4..];
            let corpo_final = if eh_chunked {
                decodificar_chunked_limitado(resto, self.max_resposta_bytes)?
            } else {
                if resto.len() > self.max_resposta_bytes {
                    return Err(ErroProvedor::resposta_invalida(
                        413,
                        "Resposta do provedor excedeu o limite máximo permitido.",
                    ));
                }
                if let Some(cl) = cl_opt
                    && resto.len() != cl
                {
                    return Err(ErroProvedor::resposta_invalida(
                        502,
                        "Tamanho do corpo incompatível com Content-Length da resposta.",
                    ));
                }
                resto.to_vec()
            };

            let texto = String::from_utf8_lossy(&corpo_final).into_owned();
            Ok(RespostaHttpNuvem {
                status,
                corpo: texto,
            })
        })
    }
}

// ── Contratos de alto nível dos provedores ──────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConferenciaChave {
    pub projeto: String,
    pub concorrencia: i64,
    pub saldo: Option<f64>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NavegadorAberto {
    pub externo_id: String,
    pub cdp_url: Option<String>,
    pub live_url: Option<String>,
}

impl fmt::Debug for NavegadorAberto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NavegadorAberto")
            .field("externo_id", &self.externo_id)
            .field("tem_cdp_url", &self.cdp_url.is_some())
            .field("tem_live_url", &self.live_url.is_some())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EstadoTarefaProvedor {
    pub externo_id: String,
    pub estado: String,
    pub resultado: Option<String>,
    pub erro: Option<String>,
    pub custo: Option<f64>,
    pub live_url: Option<String>,
}

/// Adaptador unificado para Browserbase e Browser Use.
pub struct AdaptadorProvedores {
    http: Arc<dyn ClienteHttpNuvem>,
}

fn validar_segmento_id_externo(id: &str) -> Result<&str, ErroProvedor> {
    let t = id.trim();
    if t.is_empty()
        || t.len() > 128
        || t.contains("..")
        || !t
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ErroProvedor::novo(
            TipoErroProvedor::Pedido,
            400,
            "Identificador externo de sessão ou tarefa inválido.",
        ));
    }
    Ok(t)
}

impl AdaptadorProvedores {
    pub fn novo(http: Arc<dyn ClienteHttpNuvem>) -> Self {
        Self { http }
    }

    fn cabecalhos_auth(provedor: ProvedorNuvem, chave: &str) -> Vec<(String, Zeroizing<String>)> {
        match provedor {
            ProvedorNuvem::Browserbase => {
                vec![("x-bb-api-key".to_owned(), Zeroizing::new(chave.to_owned()))]
            }
            ProvedorNuvem::BrowserUse => vec![(
                "X-Browser-Use-API-Key".to_owned(),
                Zeroizing::new(chave.to_owned()),
            )],
        }
    }

    async fn chamar_json(
        &self,
        provedor: ProvedorNuvem,
        chave: &str,
        metodo: &str,
        caminho: &str,
        corpo: Option<Value>,
    ) -> Result<Value, ErroProvedor> {
        let url = format!("{}{}", provedor.base_url(), caminho);
        let resp = self
            .http
            .enviar(RequisicaoHttpNuvem {
                metodo: metodo.to_owned(),
                url,
                cabecalhos: Self::cabecalhos_auth(provedor, chave),
                corpo: corpo.map(|v| v.to_string()),
                timeout_ms: TIMEOUT_PROVEDOR_MS,
            })
            .await?;

        if !(200..300).contains(&resp.status) {
            let tipo = classificar_erro_http(resp.status, &resp.corpo);
            let msg = format!(
                "{} respondeu HTTP {}: {}",
                provedor.nome_exibicao(),
                resp.status,
                resp.corpo.chars().take(240).collect::<String>()
            );
            return Err(ErroProvedor::novo(tipo, resp.status, msg));
        }

        if resp.corpo.trim().is_empty() {
            return Ok(Value::Object(serde_json::Map::new()));
        }
        serde_json::from_str::<Value>(&resp.corpo).map_err(|_| {
            ErroProvedor::novo(
                TipoErroProvedor::Rede,
                502,
                format!("{} devolveu JSON inválido.", provedor.nome_exibicao()),
            )
        })
    }

    /// Confere se uma chave de API é válida e lê projeto/concorrência/saldo.
    pub async fn conferir(
        &self,
        provedor: ProvedorNuvem,
        chave: &str,
    ) -> Result<ConferenciaChave, ErroProvedor> {
        match provedor {
            ProvedorNuvem::Browserbase => {
                let v = self
                    .chamar_json(provedor, chave, "GET", "/v1/projects", None)
                    .await?;
                let lista = v.as_array().ok_or_else(|| {
                    ErroProvedor::novo(
                        TipoErroProvedor::Invalida,
                        401,
                        "Nenhum projeto encontrado na chave do Browserbase.",
                    )
                })?;
                let proj = lista.first().ok_or_else(|| {
                    ErroProvedor::novo(
                        TipoErroProvedor::Invalida,
                        401,
                        "Chave do Browserbase sem projetos ativos.",
                    )
                })?;
                let id = proj
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                if id.is_empty() {
                    return Err(ErroProvedor::novo(
                        TipoErroProvedor::Invalida,
                        401,
                        "Projeto sem identificador na chave do Browserbase.",
                    ));
                }
                let concorrencia = proj
                    .get("concurrency")
                    .and_then(Value::as_i64)
                    .unwrap_or(1)
                    .max(1);
                Ok(ConferenciaChave {
                    projeto: id,
                    concorrencia,
                    saldo: None,
                })
            }
            ProvedorNuvem::BrowserUse => {
                let v = self
                    .chamar_json(provedor, chave, "GET", "/api/v2/billing/account", None)
                    .await?;
                let saldo = v
                    .get("balance")
                    .or_else(|| v.get("credits"))
                    .or_else(|| v.get("totalCreditsBalanceUsd"))
                    .and_then(Value::as_f64);
                let concorrencia = v
                    .get("maxConcurrency")
                    .or_else(|| v.get("concurrency"))
                    .and_then(Value::as_i64)
                    .unwrap_or(1)
                    .max(1);
                let projeto = v
                    .get("id")
                    .or_else(|| v.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                Ok(ConferenciaChave {
                    projeto,
                    concorrencia,
                    saldo,
                })
            }
        }
    }

    /// Cria um perfil/contexto persistente de login no provedor.
    pub async fn criar_login(
        &self,
        provedor: ProvedorNuvem,
        chave: &str,
        projeto: &str,
        nome: &str,
    ) -> Result<String, ErroProvedor> {
        let v = match provedor {
            ProvedorNuvem::Browserbase => {
                self.chamar_json(
                    provedor,
                    chave,
                    "POST",
                    "/v1/contexts",
                    Some(json!({ "projectId": projeto })),
                )
                .await?
            }
            ProvedorNuvem::BrowserUse => {
                self.chamar_json(
                    provedor,
                    chave,
                    "POST",
                    "/api/v2/profiles",
                    Some(json!({ "name": nome })),
                )
                .await?
            }
        };
        let id = v
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        if id.is_empty() {
            return Err(ErroProvedor::novo(
                TipoErroProvedor::Rede,
                502,
                "Provedor não devolveu identificador para o perfil de login.",
            ));
        }
        Ok(id)
    }

    /// Abre uma sessão de navegador na nuvem (opcionalmente reutilizando um perfil de login).
    pub async fn abrir(
        &self,
        provedor: ProvedorNuvem,
        chave: &str,
        projeto: &str,
        login_externo_id: Option<&str>,
    ) -> Result<NavegadorAberto, ErroProvedor> {
        let v = match provedor {
            ProvedorNuvem::Browserbase => {
                let mut payload = json!({
                    "projectId": projeto,
                    "keepAlive": true,
                });
                if let Some(ctx_id) = login_externo_id
                    && !ctx_id.is_empty()
                {
                    payload["browserSettings"] = json!({
                        "context": { "id": ctx_id, "persist": true }
                    });
                }
                self.chamar_json(provedor, chave, "POST", "/v1/sessions", Some(payload))
                    .await?
            }
            ProvedorNuvem::BrowserUse => {
                let mut payload = json!({});
                if let Some(prof_id) = login_externo_id
                    && !prof_id.is_empty()
                {
                    payload["profileId"] = json!(prof_id);
                }
                self.chamar_json(provedor, chave, "POST", "/api/v2/sessions", Some(payload))
                    .await?
            }
        };
        let externo_id = v
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        if externo_id.is_empty() {
            return Err(ErroProvedor::novo(
                TipoErroProvedor::Rede,
                502,
                "Provedor não devolveu identificador da sessão.",
            ));
        }
        let cdp_url = v
            .get("connectUrl")
            .or_else(|| v.get("cdpUrl"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let live_url = v
            .get("liveUrl")
            .or_else(|| v.get("debuggerFullscreenUrl"))
            .and_then(Value::as_str)
            .and_then(validar_live_url_segura);
        Ok(NavegadorAberto {
            externo_id,
            cdp_url,
            live_url,
        })
    }

    /// Obtém a URL de tela ao vivo (debug/viewer) da sessão, validando esquema `https://`.
    pub async fn tela(
        &self,
        provedor: ProvedorNuvem,
        chave: &str,
        externo_id: &str,
    ) -> Result<Option<String>, ErroProvedor> {
        let id = validar_segmento_id_externo(externo_id)?;
        let v = match provedor {
            ProvedorNuvem::Browserbase => {
                self.chamar_json(
                    provedor,
                    chave,
                    "GET",
                    &format!("/v1/sessions/{id}/debug"),
                    None,
                )
                .await?
            }
            ProvedorNuvem::BrowserUse => {
                self.chamar_json(
                    provedor,
                    chave,
                    "GET",
                    &format!("/api/v2/sessions/{id}"),
                    None,
                )
                .await?
            }
        };
        let cru = v
            .get("debuggerFullscreenUrl")
            .or_else(|| v.get("debuggerUrl"))
            .or_else(|| v.get("liveUrl"))
            .and_then(Value::as_str)
            .unwrap_or("");
        Ok(validar_live_url_segura(cru))
    }

    /// Obtém a URL CDP (`wss://` ou `https://`) da sessão quando disponível.
    pub async fn cdp_de(
        &self,
        provedor: ProvedorNuvem,
        chave: &str,
        externo_id: &str,
    ) -> Result<Option<String>, ErroProvedor> {
        let id = validar_segmento_id_externo(externo_id)?;
        let v = match provedor {
            ProvedorNuvem::Browserbase => {
                self.chamar_json(provedor, chave, "GET", &format!("/v1/sessions/{id}"), None)
                    .await?
            }
            ProvedorNuvem::BrowserUse => {
                self.chamar_json(
                    provedor,
                    chave,
                    "GET",
                    &format!("/api/v2/sessions/{id}"),
                    None,
                )
                .await?
            }
        };
        Ok(v.get("connectUrl")
            .or_else(|| v.get("cdpUrl"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned))
    }

    /// Confere se a sessão ainda está ativa no provedor.
    pub async fn ativa(
        &self,
        provedor: ProvedorNuvem,
        chave: &str,
        externo_id: &str,
    ) -> Result<bool, ErroProvedor> {
        let id = validar_segmento_id_externo(externo_id)?;
        let caminho = match provedor {
            ProvedorNuvem::Browserbase => format!("/v1/sessions/{id}"),
            ProvedorNuvem::BrowserUse => format!("/api/v2/sessions/{id}"),
        };
        let v = self
            .chamar_json(provedor, chave, "GET", &caminho, None)
            .await?;
        let st = v
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_uppercase();
        Ok(matches!(st.as_str(), "RUNNING" | "ACTIVE" | "STARTED"))
    }

    /// Encerra a sessão no provedor.
    pub async fn fechar(
        &self,
        provedor: ProvedorNuvem,
        chave: &str,
        projeto: &str,
        externo_id: &str,
    ) -> Result<(), ErroProvedor> {
        let id = validar_segmento_id_externo(externo_id)?;
        match provedor {
            ProvedorNuvem::Browserbase => {
                let _ = self
                    .chamar_json(
                        provedor,
                        chave,
                        "POST",
                        &format!("/v1/sessions/{id}"),
                        Some(json!({ "projectId": projeto, "status": "REQUEST_RELEASE" })),
                    )
                    .await?;
            }
            ProvedorNuvem::BrowserUse => {
                let _ = self
                    .chamar_json(
                        provedor,
                        chave,
                        "PATCH",
                        &format!("/api/v2/sessions/{id}"),
                        Some(json!({ "action": "stop" })),
                    )
                    .await?;
            }
        }
        Ok(())
    }

    /// Cria uma tarefa autônoma no Browser Use (opcionalmente presa a um perfil/sessão).
    pub async fn criar_tarefa(
        &self,
        chave: &str,
        tarefa: &str,
        url_inicial: Option<&str>,
        sessao_externa_id: Option<&str>,
        max_passos: Option<i64>,
    ) -> Result<EstadoTarefaProvedor, ErroProvedor> {
        let mut payload = json!({
            "task": tarefa,
            "maxSteps": max_passos.unwrap_or(25).clamp(1, 100),
        });
        if let Some(u) = url_inicial
            && !u.trim().is_empty()
        {
            payload["startUrl"] = json!(u.trim());
        }
        if let Some(sid) = sessao_externa_id
            && !sid.trim().is_empty()
        {
            payload["sessionId"] = json!(sid.trim());
        }
        let v = self
            .chamar_json(
                ProvedorNuvem::BrowserUse,
                chave,
                "POST",
                "/api/v2/tasks",
                Some(payload),
            )
            .await?;
        let externo_id = v
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        if externo_id.is_empty() {
            return Err(ErroProvedor::novo(
                TipoErroProvedor::Rede,
                502,
                "Browser Use não devolveu identificador da tarefa.",
            ));
        }
        Ok(EstadoTarefaProvedor {
            externo_id,
            estado: "rodando".to_owned(),
            resultado: None,
            erro: None,
            custo: None,
            live_url: v
                .get("liveUrl")
                .and_then(Value::as_str)
                .and_then(validar_live_url_segura),
        })
    }

    /// Lê o andamento atual de uma tarefa do Browser Use.
    pub async fn ler_tarefa(
        &self,
        chave: &str,
        externo_id: &str,
    ) -> Result<EstadoTarefaProvedor, ErroProvedor> {
        let id = validar_segmento_id_externo(externo_id)?;
        let v = self
            .chamar_json(
                ProvedorNuvem::BrowserUse,
                chave,
                "GET",
                &format!("/api/v2/tasks/{id}"),
                None,
            )
            .await?;
        let st_raw = v
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("running")
            .to_ascii_lowercase();
        let estado = match st_raw.as_str() {
            "finished" | "completed" | "done" => "concluida",
            "failed" | "error" => "falhou",
            "stopped" | "cancelled" | "canceled" => "cancelada",
            _ => "rodando",
        }
        .to_owned();
        let resultado = v
            .get("output")
            .or_else(|| v.get("result"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let erro = v.get("error").and_then(Value::as_str).map(mascarar_chaves);
        let custo = v.get("cost").and_then(Value::as_f64);
        let live_url = v
            .get("liveUrl")
            .and_then(Value::as_str)
            .and_then(validar_live_url_segura);
        Ok(EstadoTarefaProvedor {
            externo_id: externo_id.to_owned(),
            estado,
            resultado,
            erro,
            custo,
            live_url,
        })
    }

    /// Cancela uma tarefa em andamento no Browser Use.
    pub async fn cancelar_tarefa(&self, chave: &str, externo_id: &str) -> Result<(), ErroProvedor> {
        let id = validar_segmento_id_externo(externo_id)?;
        let _ = self
            .chamar_json(
                ProvedorNuvem::BrowserUse,
                chave,
                "PATCH",
                &format!("/api/v2/tasks/{id}"),
                Some(json!({ "action": "stop" })),
            )
            .await?;
        Ok(())
    }
}
