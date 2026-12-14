//! Cliente MCP Streamable HTTP (JSON-RPC 2.0 sobre POST + SSE) construído sobre a Guarda SSRF
//! única R12 (`nucleo_fundacao::ssrf`), com DNS pinning, proibição de redirecionamentos, leitura
//! limitada por `AsyncReadExt::take`, validação anti-header-injection e mascaramento de segredos.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nucleo_arquivos_eventos::texto::cortar_chars;
use nucleo_fundacao::recusa::Recusa;
use nucleo_fundacao::ssrf::{
    ConectorTcpPinado, ConectorTransporte, DestinoPinado, EsquemaHttp, FluxoHttp,
    MAX_CABECALHOS_HTTP, ResolvedorDns, ResolvedorSistema, host_interno, ip_privado_ou_reservado,
    ipv4_privado_ou_reservado, ipv6_privado_ou_reservado,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use url::Url;
use zeroize::Zeroizing;

use crate::conectores_catalogo::OndeSegredo;

pub const PROTOCOLO_MCP: &str = "2025-06-18";
pub const MAX_FERRAMENTAS: usize = 500;
pub const MAX_RESULTADO: usize = 30_000;
pub const MAX_PAGINAS: usize = 25;
pub const MAX_BYTES_PADRAO: usize = 4 * 1024 * 1024;
pub const MAX_SESSOES_CACHE: usize = 300;
pub const MAX_PEDIDOS_SERVIDOR_SSE: usize = 16;
const AGENTE: &str = "nucleo-mcp/1 (cliente MCP)";

/// Segredo de autenticação de um conector MCP. O valor é zerado na queda (`Zeroizing`) e
/// redatado em `Debug` para impedir vazamento em logs ou diagnósticos.
#[derive(Clone, PartialEq, Eq)]
pub struct SegredoMcp {
    pub onde: OndeSegredo,
    pub nome: String,
    valor: Zeroizing<String>,
}

impl SegredoMcp {
    pub fn novo(onde: OndeSegredo, nome: impl Into<String>, valor: impl Into<String>) -> Self {
        Self {
            onde,
            nome: nome.into(),
            valor: Zeroizing::new(valor.into()),
        }
    }

    pub fn valor(&self) -> &str {
        self.valor.as_str()
    }
}

impl fmt::Debug for SegredoMcp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SegredoMcp")
            .field("onde", &self.onde)
            .field("nome", &self.nome)
            .field("valor", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Default)]
pub struct AlvoMcp {
    pub url: String,
    pub cabecalhos: BTreeMap<String, String>,
    pub segredos: Vec<SegredoMcp>,
}

impl fmt::Debug for AlvoMcp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let host = Url::parse(self.url.trim())
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_else(|| "[url-invalida]".to_owned());
        f.debug_struct("AlvoMcp")
            .field("host", &host)
            .field("cabecalhos_qtd", &self.cabecalhos.len())
            .field("segredos", &self.segredos)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FerramentaMcp {
    pub name: String,
    #[serde(default)]
    pub title: Option<Value>,
    #[serde(default)]
    pub description: Option<Value>,
    #[serde(default)]
    pub input_schema: Option<Value>,
    #[serde(default)]
    pub annotations: Option<Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CodigoErroMcp {
    Endereco,
    Rede,
    Prazo,
    Credencial,
    Http,
    Redirecionamento,
    Protocolo,
    Tamanho,
    Ferramenta,
}

impl CodigoErroMcp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Endereco => "endereco",
            Self::Rede => "rede",
            Self::Prazo => "prazo",
            Self::Credencial => "credencial",
            Self::Http => "http",
            Self::Redirecionamento => "redirecionamento",
            Self::Protocolo => "protocolo",
            Self::Tamanho => "tamanho",
            Self::Ferramenta => "ferramenta",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErroMcp {
    pub codigo: CodigoErroMcp,
    pub mensagem: String,
    pub status: Option<u16>,
}

impl ErroMcp {
    pub fn novo(codigo: CodigoErroMcp, mensagem: impl Into<String>, status: Option<u16>) -> Self {
        Self {
            codigo,
            mensagem: mensagem.into(),
            status,
        }
    }

    pub fn para_recusa(&self) -> Recusa {
        let st = match self.codigo {
            CodigoErroMcp::Endereco => 400,
            CodigoErroMcp::Tamanho => 413,
            CodigoErroMcp::Prazo => 504,
            CodigoErroMcp::Credencial => self.status.unwrap_or(401),
            CodigoErroMcp::Rede
            | CodigoErroMcp::Http
            | CodigoErroMcp::Redirecionamento
            | CodigoErroMcp::Protocolo
            | CodigoErroMcp::Ferramenta => 502,
        };
        Recusa::nova(st, self.mensagem.clone())
    }
}

impl fmt::Display for ErroMcp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.mensagem)
    }
}

impl std::error::Error for ErroMcp {}

// ── Guarda de rede (delegada para nucleo_fundacao::ssrf R12) ────────────────────────────────

/// Retorna `true` se o texto representa um IP público seguro para conexão externa (R12).
/// Rejeita qualquer IPv4/IPv6 privado, loopback, link-local, CGNAT, SIIT, NAT64, Teredo,
/// IPv4-mapped privado, multicast ou texto que não seja IP.
pub fn endereco_de_fora(ip: &str) -> bool {
    let mut limpo = ip.trim();
    if let Some(s) = limpo.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
        limpo = s;
    }
    if let Some((antes, _zona)) = limpo.split_once('%') {
        limpo = antes;
    }
    let Ok(addr) = limpo.parse::<IpAddr>() else {
        return false;
    };
    !ip_privado_ou_reservado(addr)
}

/// `"127.0.0.1, mcp.interno.exemplo:8443"` → `["127.0.0.1", "mcp.interno.exemplo:8443"]`
pub fn ler_locais(texto: Option<&str>) -> Vec<String> {
    let Some(t) = texto else {
        return Vec::new();
    };
    t.split(|c: char| c == ',' || c.is_whitespace())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlExaminada {
    pub url: Url,
    pub local: bool,
    pub host: String,
    pub porta: u16,
    pub esquema: EsquemaHttp,
}

fn tem_marcador_no_host(texto: &str) -> bool {
    let Some(idx) = texto.find("://") else {
        return false;
    };
    let esquema = &texto[..idx];
    let mut eb = esquema.bytes();
    let Some(p) = eb.next() else {
        return false;
    };
    if !p.is_ascii_alphabetic()
        || !eb.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
    {
        return false;
    }
    let depois = &texto[idx + 3..];
    let autoridade = depois.split(['/', '?', '#']).next().unwrap_or("");
    autoridade.contains('{') || autoridade.contains('}')
}

fn tem_marcador_entre_chaves(texto: &str) -> bool {
    let bytes = texto.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            let ini = i + 1;
            let mut j = ini;
            while j < bytes.len()
                && j - ini <= 64
                && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'.' | b'-'))
            {
                j += 1;
            }
            if j > ini && j - ini <= 64 && j < bytes.len() && bytes[j] == b'}' {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Valida sintaticamente o endereço do servidor MCP antes de tocar na rede (R12):
/// formato, `https://` obrigatório (exceto exceção explícita em `locais`), sem credenciais,
/// sem porta `0`, sem `\0`/CRLF, sem marcador `{...}` no host e sem IP/host interno.
pub fn examinar_url(cru: &str, locais: &[String]) -> Result<UrlExaminada, ErroMcp> {
    let texto = cru.trim();
    if texto.is_empty() {
        return Err(ErroMcp::novo(
            CodigoErroMcp::Endereco,
            "Falta o endereço do servidor MCP.",
            None,
        ));
    }
    if texto.chars().count() > 600 {
        return Err(ErroMcp::novo(
            CodigoErroMcp::Endereco,
            "Endereço longo demais (até 600 caracteres).",
            None,
        ));
    }
    if texto.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(ErroMcp::novo(
            CodigoErroMcp::Endereco,
            "Endereço contém caracteres inválidos.",
            None,
        ));
    }
    if tem_marcador_no_host(texto) {
        return Err(ErroMcp::novo(
            CodigoErroMcp::Endereco,
            "O marcador entre chaves não pode ficar no nome do servidor: só no caminho ou na consulta.",
            None,
        ));
    }
    let mut url = Url::parse(texto).map_err(|_| {
        ErroMcp::novo(
            CodigoErroMcp::Endereco,
            "Endereço inválido: use o endereço completo do servidor MCP, como https://exemplo.com/mcp.",
            None,
        )
    })?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ErroMcp::novo(
            CodigoErroMcp::Endereco,
            "Endereço com usuário e senha não entra: a credencial vai como segredo.",
            None,
        ));
    }
    url.set_fragment(None);
    let Some(host_enum) = url.host() else {
        return Err(ErroMcp::novo(
            CodigoErroMcp::Endereco,
            "Endereço sem o nome do servidor.",
            None,
        ));
    };
    let host = match host_enum {
        url::Host::Domain(d) => d.to_ascii_lowercase(),
        url::Host::Ipv4(v4) => v4.to_string(),
        url::Host::Ipv6(v6) => v6.to_string(),
    };
    if host.is_empty() {
        return Err(ErroMcp::novo(
            CodigoErroMcp::Endereco,
            "Endereço sem o nome do servidor.",
            None,
        ));
    }
    let esquema = match url.scheme() {
        "https" => EsquemaHttp::Https,
        "http" => EsquemaHttp::Http,
        _ => {
            return Err(ErroMcp::novo(
                CodigoErroMcp::Endereco,
                "Só endereço https:// (o token viaja no pedido, e sem https ele iria aberto).",
                None,
            ));
        }
    };
    let porta = url
        .port_or_known_default()
        .unwrap_or(esquema.porta_padrao());
    if porta == 0 {
        return Err(ErroMcp::novo(
            CodigoErroMcp::Endereco,
            "Porta 0 não é permitida.",
            None,
        ));
    }
    let host_porta = format!("{host}:{porta}");
    let local = locais.iter().any(|l| l == &host || l == &host_porta);
    if esquema != EsquemaHttp::Https && !(local && esquema == EsquemaHttp::Http) {
        return Err(ErroMcp::novo(
            CodigoErroMcp::Endereco,
            "Só endereço https:// (o token viaja no pedido, e sem https ele iria aberto).",
            None,
        ));
    }
    if !local {
        match url.host() {
            Some(url::Host::Ipv4(v4)) if ipv4_privado_ou_reservado(v4) => {
                return Err(ErroMcp::novo(
                    CodigoErroMcp::Endereco,
                    format!(
                        "O endereço {host} é interno (desta máquina ou de rede privada): conector só fala com servidor de fora."
                    ),
                    None,
                ));
            }
            Some(url::Host::Ipv6(v6)) if ipv6_privado_ou_reservado(v6) => {
                return Err(ErroMcp::novo(
                    CodigoErroMcp::Endereco,
                    format!(
                        "O endereço {host} é interno (desta máquina ou de rede privada): conector só fala com servidor de fora."
                    ),
                    None,
                ));
            }
            Some(url::Host::Domain(d)) if host_interno(d) => {
                return Err(ErroMcp::novo(
                    CodigoErroMcp::Endereco,
                    format!(
                        "O endereço {host} é interno (desta máquina ou de rede privada): conector só fala com servidor de fora."
                    ),
                    None,
                ));
            }
            _ => {}
        }
    }
    Ok(UrlExaminada {
        url,
        local,
        host,
        porta,
        esquema,
    })
}

const RESERVADOS: &[&str] = &[
    "host",
    "content-length",
    "content-type",
    "accept",
    "connection",
    "transfer-encoding",
    "upgrade",
    "te",
    "trailer",
    "expect",
    "keep-alive",
    "user-agent",
    "mcp-session-id",
    "mcp-protocol-version",
    "proxy-authorization",
    "proxy-connection",
];

pub fn cabecalho_reservado(nome: &str) -> bool {
    let low = nome.trim().to_ascii_lowercase();
    RESERVADOS.contains(&low.as_str())
}

pub fn nome_de_cabecalho_valido(nome: &str) -> bool {
    let bytes = nome.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
}

/// Aceita apenas ASCII imprimível `0x20..=0x7e` (1..=4000 bytes), bloqueando `\r`, `\n`, `\0` e controles.
pub fn valor_de_cabecalho_valido(valor: &str) -> bool {
    let bytes = valor.as_bytes();
    if bytes.is_empty() || bytes.len() > 4_000 {
        return false;
    }
    bytes.iter().all(|&b| (0x20..=0x7e).contains(&b))
}

fn percent_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        let manter = b.is_ascii_alphanumeric()
            || matches!(
                *b,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            );
        if manter {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn form_encode_component(s: &str) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .append_pair("v", s)
        .finish()
        .strip_prefix("v=")
        .unwrap_or("")
        .to_owned()
}

struct Montado {
    exame: UrlExaminada,
    cabecalhos: BTreeMap<String, Zeroizing<String>>,
    sensiveis: Vec<Zeroizing<String>>,
    assinatura: String,
    com_segredo: bool,
}

impl Montado {
    fn limpar(&self, texto: &str) -> String {
        let mut out = texto.to_owned();
        for s in &self.sensiveis {
            if !s.is_empty() {
                out = out.replace(s.as_str(), "•••");
            }
        }
        out
    }
}

fn montar(alvo: &AlvoMcp, locais: &[String]) -> Result<Montado, ErroMcp> {
    let mut texto = alvo.url.trim().to_owned();
    examinar_url(&texto, locais)?;

    for s in &alvo.segredos {
        if s.onde != OndeSegredo::Caminho {
            continue;
        }
        let marca_nome = format!("{{{}}}", s.nome);
        let marca = if texto.contains(&marca_nome) {
            marca_nome
        } else {
            "{segredo}".to_owned()
        };
        if !texto.contains(&marca) {
            return Err(ErroMcp::novo(
                CodigoErroMcp::Endereco,
                format!(
                    "O endereço não tem o marcador {{segredo}} (ou {{{}}}) no ponto onde esse segredo entra.",
                    s.nome
                ),
                None,
            ));
        }
        texto = texto.replace(&marca, &percent_encode_component(s.valor()));
    }
    if tem_marcador_entre_chaves(&texto) {
        return Err(ErroMcp::novo(
            CodigoErroMcp::Endereco,
            "O endereço tem um marcador entre chaves sem segredo do tipo \"caminho\" pra ele.",
            None,
        ));
    }

    let mut exame = examinar_url(&texto, locais)?;
    let tem_consulta = alvo
        .segredos
        .iter()
        .any(|s| s.onde == OndeSegredo::Consulta);
    if tem_consulta {
        let mut pares: Vec<(String, String)> = exame
            .url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        for s in &alvo.segredos {
            if s.onde != OndeSegredo::Consulta {
                continue;
            }
            pares.retain(|(k, _)| k != &s.nome);
            pares.push((s.nome.clone(), s.valor().to_owned()));
        }
        {
            let mut qp = exame.url.query_pairs_mut();
            qp.clear();
            for (k, v) in &pares {
                qp.append_pair(k, v);
            }
        }
    }

    let mut cabecalhos: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    let mut por = |nome: &str, valor: &str, o_que: &str| -> Result<(), ErroMcp> {
        if !nome_de_cabecalho_valido(nome) || cabecalho_reservado(nome) {
            return Err(ErroMcp::novo(
                CodigoErroMcp::Endereco,
                format!(
                    "O {o_que} \"{}\" não pode ser um cabeçalho do pedido.",
                    cortar_chars(nome, 64, false)
                ),
                None,
            ));
        }
        if !valor_de_cabecalho_valido(valor) {
            return Err(ErroMcp::novo(
                CodigoErroMcp::Endereco,
                format!(
                    "O valor do {o_que} \"{nome}\" tem caractere que não cabe num cabeçalho (só letras, números e sinais comuns, sem acento nem quebra de linha)."
                ),
                None,
            ));
        }
        cabecalhos.insert(nome.to_ascii_lowercase(), Zeroizing::new(valor.to_owned()));
        Ok(())
    };

    for (k, v) in &alvo.cabecalhos {
        por(k, v, "cabeçalho")?;
    }
    for s in &alvo.segredos {
        if s.onde != OndeSegredo::Cabecalho {
            continue;
        }
        let v_trim = s.valor().trim();
        let valor = if s.nome.eq_ignore_ascii_case("authorization")
            && !v_trim.chars().any(char::is_whitespace)
        {
            Zeroizing::new(format!("Bearer {v_trim}"))
        } else {
            Zeroizing::new(v_trim.to_owned())
        };
        por(&s.nome, valor.as_str(), "segredo")?;
    }

    let mut sensiveis_raw: Vec<String> = Vec::new();
    for s in &alvo.segredos {
        let v = s.valor().trim();
        if v.chars().count() >= 6 {
            for cand in [
                v.to_owned(),
                percent_encode_component(v),
                form_encode_component(v),
            ] {
                if !sensiveis_raw.contains(&cand) {
                    sensiveis_raw.push(cand);
                }
            }
        }
    }
    sensiveis_raw.sort_by_key(|b| std::cmp::Reverse(b.len()));
    let sensiveis: Vec<Zeroizing<String>> = sensiveis_raw.into_iter().map(Zeroizing::new).collect();

    let mut hasher = Sha256::new();
    hasher.update(exame.url.as_str().as_bytes());
    hasher.update(b"\n");
    for (k, v) in &cabecalhos {
        hasher.update(k.as_bytes());
        hasher.update(b":");
        hasher.update(v.as_bytes());
        hasher.update(b"\n");
    }
    let assinatura = hex_min(&hasher.finalize());

    Ok(Montado {
        exame,
        cabecalhos,
        sensiveis,
        assinatura,
        com_segredo: !alvo.segredos.is_empty(),
    })
}

fn hex_min(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

// ── Formatação de retorno de `tools/call` ───────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoTextoMcp {
    pub texto: String,
    pub erro: bool,
    pub cortado: bool,
}

fn tipo_de(v: Option<&Value>) -> String {
    let Some(s) = v.and_then(Value::as_str) else {
        return "tipo desconhecido".to_owned();
    };
    let limpo: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '_' | '.' | '+' | '/' | '-'))
        .take(60)
        .collect();
    if limpo.is_empty() {
        "tipo desconhecido".to_owned()
    } else {
        limpo
    }
}

fn bytes_de(v: Option<&Value>) -> usize {
    match v.and_then(Value::as_str) {
        Some(s) => (s.len() * 3) / 4,
        None => 0,
    }
}

fn json_indent_1(v: &Value) -> String {
    let mut buf = Vec::new();
    let fmt = serde_json::ser::PrettyFormatter::with_indent(b" ");
    let mut ser = serde_json::Serializer::with_formatter(&mut buf, fmt);
    if v.serialize(&mut ser).is_ok() {
        String::from_utf8(buf).unwrap_or_default()
    } else {
        String::new()
    }
}

/// Converte o objeto `result` de `tools/call` em texto seguro e limitado a `MAX_RESULTADO` chars.
pub fn texto_do_resultado(r: &Value) -> ResultadoTextoMcp {
    let obj = r.as_object();
    let mut partes: Vec<String> = Vec::new();
    let mut tem_texto = false;

    if let Some(arr) = obj.and_then(|m| m.get("content")).and_then(Value::as_array) {
        for item in arr {
            let Some(i) = item.as_object() else {
                continue;
            };
            let tipo = i.get("type").and_then(Value::as_str).unwrap_or("");
            match tipo {
                "text" => {
                    if let Some(t) = i.get("text").and_then(Value::as_str) {
                        partes.push(t.to_owned());
                        tem_texto = true;
                    } else {
                        partes.push(format!("[conteúdo omitido: {}]", tipo_de(i.get("type"))));
                    }
                }
                "image" => {
                    partes.push(format!(
                        "[imagem omitida: {}, {} bytes]",
                        tipo_de(i.get("mimeType")),
                        bytes_de(i.get("data"))
                    ));
                }
                "audio" => {
                    partes.push(format!(
                        "[áudio omitido: {}, {} bytes]",
                        tipo_de(i.get("mimeType")),
                        bytes_de(i.get("data"))
                    ));
                }
                "resource" => {
                    if let Some(rec) = i.get("resource").and_then(Value::as_object) {
                        if let Some(t) = rec.get("text").and_then(Value::as_str) {
                            partes.push(t.to_owned());
                            tem_texto = true;
                        } else {
                            partes.push(format!(
                                "[recurso omitido: {}, {} bytes]",
                                tipo_de(rec.get("mimeType")),
                                bytes_de(rec.get("blob"))
                            ));
                        }
                    } else {
                        partes.push(format!("[conteúdo omitido: {}]", tipo_de(i.get("type"))));
                    }
                }
                "resource_link" => {
                    let uri = i.get("uri").and_then(Value::as_str).unwrap_or("");
                    let corte: String = uri.chars().take(300).collect();
                    partes.push(format!("[link de recurso: {corte}]"));
                }
                _ => {
                    partes.push(format!("[conteúdo omitido: {}]", tipo_de(i.get("type"))));
                }
            }
        }
    }

    if !tem_texto
        && let Some(sc) = obj
            .and_then(|m| m.get("structuredContent"))
            .filter(|v| !v.is_null())
    {
        let j = json_indent_1(sc);
        if !j.is_empty() {
            partes.insert(0, j);
        }
    }

    let unido = partes.join("\n");
    let mut texto = unido.trim().to_owned();
    if texto.is_empty() {
        texto = "(a ferramenta respondeu sem conteúdo)".to_owned();
    }
    let total_chars = texto.chars().count();
    let cortado = total_chars > MAX_RESULTADO;
    if cortado {
        let prefixo: String = texto.chars().take(MAX_RESULTADO).collect();
        texto = format!(
            "{prefixo}\n[…cortado pelo Orquestrador: o resultado tinha {total_chars} caracteres e seguem os primeiros {MAX_RESULTADO}]"
        );
    }
    let erro = obj
        .and_then(|m| m.get("isError"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    ResultadoTextoMcp {
        texto,
        erro,
        cortado,
    }
}

// ── Cliente MCP Streamable HTTP sobre R12 ───────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InfoClienteMcp {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub version: String,
}

impl Default for InfoClienteMcp {
    fn default() -> Self {
        Self {
            name: "nucleo".to_owned(),
            title: Some("Núcleo".to_owned()),
            version: "1".to_owned(),
        }
    }
}

pub struct OpcoesClienteMcp {
    pub locais: Vec<String>,
    pub resolvedor: Arc<dyn ResolvedorDns>,
    pub transporte: Arc<dyn ConectorTransporte>,
    pub prazo_conexao_ms: u64,
    pub prazo_chamada_ms: u64,
    pub max_bytes: usize,
    pub sessao_ms: i64,
    pub cliente: InfoClienteMcp,
}

impl Default for OpcoesClienteMcp {
    fn default() -> Self {
        Self {
            locais: Vec::new(),
            resolvedor: Arc::new(ResolvedorSistema),
            transporte: Arc::new(ConectorTcpPinado),
            prazo_conexao_ms: 15_000,
            prazo_chamada_ms: 90_000,
            max_bytes: MAX_BYTES_PADRAO,
            sessao_ms: 5 * 60_000,
            cliente: InfoClienteMcp::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultadoApresentarMcp {
    pub servidor: String,
    pub versao_servidor: String,
    pub protocolo: String,
    pub tem_ferramentas: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultadoListarMcp {
    pub servidor: String,
    pub versao_servidor: String,
    pub protocolo: String,
    pub tem_ferramentas: bool,
    pub ferramentas: Vec<FerramentaMcp>,
    pub cortou: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoChamarMcp {
    pub texto: String,
    pub cortado: bool,
}

#[derive(Clone)]
struct SessaoGuardada {
    sessao: String,
    versao: String,
    assinatura: String,
    usada_em: i64,
}

struct ConexaoMcp {
    montado: Montado,
    destino: DestinoPinado,
    sessao: Option<String>,
    versao: Option<String>,
    fim_ms: i64,
    seq: u64,
}

struct RespostaPost {
    sessao: Option<String>,
    mensagem: Option<Map<String, Value>>,
}

struct CabecalhosMcpLidos {
    status: u16,
    location: Option<String>,
    content_type: String,
    mcp_session_id: Option<String>,
    content_length: Option<usize>,
    chunked: bool,
}

pub struct ClienteMcp {
    locais: Vec<String>,
    resolvedor: Arc<dyn ResolvedorDns>,
    transporte: Arc<dyn ConectorTransporte>,
    prazo_conexao_ms: u64,
    prazo_chamada_ms: u64,
    max_bytes: usize,
    sessao_ms: i64,
    cliente: InfoClienteMcp,
    sessoes: Mutex<HashMap<String, SessaoGuardada>>,
}

fn agora_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn host_para_cabecalho(destino: &DestinoPinado) -> String {
    let h = if destino.host.contains(':') {
        format!("[{}]", destino.host)
    } else {
        destino.host.clone()
    };
    if destino.porta == destino.esquema.porta_padrao() {
        h
    } else {
        format!("{h}:{}", destino.porta)
    }
}

fn url_host_porta(url: &Url) -> String {
    let h = url.host_str().unwrap_or("");
    match url.port() {
        Some(p) => format!("{h}:{p}"),
        None => h.to_owned(),
    }
}

fn encontrar_fim_cabecalhos(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn ler_ate_fim_cabecalhos(
    stream: &mut (dyn FluxoHttp + '_),
    host_rotulo: &str,
) -> Result<(Vec<u8>, Vec<u8>), ErroMcp> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(pos) = encontrar_fim_cabecalhos(&buf) {
            let resto = buf.split_off(pos + 4);
            buf.truncate(pos);
            return Ok((buf, resto));
        }
        if buf.len() >= MAX_CABECALHOS_HTTP {
            return Err(ErroMcp::novo(
                CodigoErroMcp::Protocolo,
                format!("Cabeçalhos HTTP de {host_rotulo} excedem o limite."),
                None,
            ));
        }
        let n = stream.read(&mut tmp).await.map_err(|e| {
            ErroMcp::novo(
                CodigoErroMcp::Rede,
                format!("Não deu pra falar com {host_rotulo}: {e}."),
                None,
            )
        })?;
        if n == 0 {
            return Err(ErroMcp::novo(
                CodigoErroMcp::Rede,
                format!("Não deu pra falar com {host_rotulo}: a conexão caiu no meio."),
                None,
            ));
        }
        let restante = MAX_CABECALHOS_HTTP.saturating_sub(buf.len());
        buf.extend_from_slice(&tmp[..n.min(restante)]);
    }
}

fn parsear_cabecalhos_mcp(bruto: &[u8], host_rotulo: &str) -> Result<CabecalhosMcpLidos, ErroMcp> {
    let texto = std::str::from_utf8(bruto).map_err(|_| {
        ErroMcp::novo(
            CodigoErroMcp::Protocolo,
            format!("Cabeçalhos HTTP inválidos de {host_rotulo}."),
            None,
        )
    })?;
    let mut linhas = texto.split("\r\n");
    let status_line = linhas.next().ok_or_else(|| {
        ErroMcp::novo(
            CodigoErroMcp::Protocolo,
            format!("Resposta HTTP sem linha de status de {host_rotulo}."),
            None,
        )
    })?;
    let mut partes = status_line.split_whitespace();
    let _versao = partes
        .next()
        .filter(|v| v.starts_with("HTTP/1."))
        .ok_or_else(|| {
            ErroMcp::novo(
                CodigoErroMcp::Protocolo,
                format!("Protocolo HTTP incompatível de {host_rotulo}."),
                None,
            )
        })?;
    let status: u16 = partes.next().and_then(|s| s.parse().ok()).ok_or_else(|| {
        ErroMcp::novo(
            CodigoErroMcp::Protocolo,
            format!("Código de status HTTP inválido de {host_rotulo}."),
            None,
        )
    })?;

    let mut location = None;
    let mut content_type = String::new();
    let mut mcp_session_id = None;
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
            "content-type" => content_type = val.to_ascii_lowercase(),
            "mcp-session-id" => mcp_session_id = Some(val.to_owned()),
            "content-length" => {
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ErroMcp::novo(
                        CodigoErroMcp::Protocolo,
                        format!("Cabeçalho Content-Length inválido de {host_rotulo}."),
                        Some(status),
                    ));
                }
                let n = val.parse::<usize>().map_err(|_| {
                    ErroMcp::novo(
                        CodigoErroMcp::Protocolo,
                        format!("Cabeçalho Content-Length inválido de {host_rotulo}."),
                        Some(status),
                    )
                })?;
                if let Some(ant) = content_length
                    && ant != n
                {
                    return Err(ErroMcp::novo(
                        CodigoErroMcp::Protocolo,
                        format!("Cabeçalhos Content-Length conflitantes de {host_rotulo}."),
                        Some(status),
                    ));
                }
                content_length = Some(n);
            }
            "transfer-encoding" => {
                let norm = val.to_ascii_lowercase();
                if norm != "chunked" || chunked {
                    return Err(ErroMcp::novo(
                        CodigoErroMcp::Protocolo,
                        format!("Transfer-Encoding inválido ou duplicado de {host_rotulo}."),
                        Some(status),
                    ));
                }
                chunked = true;
            }
            _ => {}
        }
    }

    if chunked && content_length.is_some() {
        return Err(ErroMcp::novo(
            CodigoErroMcp::Protocolo,
            format!(
                "Resposta HTTP ambígua de {host_rotulo} (Transfer-Encoding e Content-Length juntos)."
            ),
            Some(status),
        ));
    }

    Ok(CabecalhosMcpLidos {
        status,
        location,
        content_type,
        mcp_session_id,
        content_length,
        chunked,
    })
}

fn erro_tamanho(host_rotulo: &str, max_bytes: usize) -> ErroMcp {
    let mb = ((max_bytes as f64) / 1_048_576.0).round() as u64;
    ErroMcp::novo(
        CodigoErroMcp::Tamanho,
        format!("A resposta de {host_rotulo} passou de {mb} MB."),
        Some(413),
    )
}

async fn ler_corpo_limitado(
    stream: &mut (dyn FluxoHttp + '_),
    sobra: Vec<u8>,
    cab: &CabecalhosMcpLidos,
    max_bytes: usize,
    host_rotulo: &str,
) -> Result<Vec<u8>, ErroMcp> {
    if let Some(cl) = cab.content_length
        && !cab.chunked
        && cl > max_bytes
    {
        return Err(erro_tamanho(host_rotulo, max_bytes));
    }
    if cab.chunked {
        return ler_corpo_chunked(stream, sobra, max_bytes, host_rotulo).await;
    }

    let mut corpo = sobra;
    if let Some(cl) = cab.content_length
        && corpo.len() > cl
    {
        corpo.truncate(cl);
    }
    if corpo.len() > max_bytes {
        return Err(erro_tamanho(host_rotulo, max_bytes));
    }

    let alvo = match cab.content_length {
        Some(cl) => cl.saturating_sub(corpo.len()) as u64,
        None => (max_bytes.saturating_sub(corpo.len()) as u64).saturating_add(1),
    };
    if alvo > 0 {
        let mut limitado = stream.take(alvo);
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = limitado.read(&mut buf).await.map_err(|e| {
                ErroMcp::novo(
                    CodigoErroMcp::Rede,
                    format!("Não deu pra falar com {host_rotulo}: {e}."),
                    None,
                )
            })?;
            if n == 0 {
                break;
            }
            if corpo.len().saturating_add(n) > max_bytes {
                return Err(erro_tamanho(host_rotulo, max_bytes));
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
    host_rotulo: &str,
) -> Result<Vec<u8>, ErroMcp> {
    let mut saida = Vec::new();
    let mut tmp = [0u8; 16 * 1024];

    loop {
        let pos_crlf = loop {
            if let Some(p) = buf.windows(2).position(|w| w == b"\r\n") {
                break p;
            }
            if buf.len() > 4096 {
                return Err(ErroMcp::novo(
                    CodigoErroMcp::Protocolo,
                    format!("Cabeçalho de chunk HTTP inválido de {host_rotulo}."),
                    None,
                ));
            }
            let n = stream.read(&mut tmp).await.map_err(|e| {
                ErroMcp::novo(
                    CodigoErroMcp::Rede,
                    format!("Não deu pra falar com {host_rotulo}: {e}."),
                    None,
                )
            })?;
            if n == 0 {
                return Err(ErroMcp::novo(
                    CodigoErroMcp::Protocolo,
                    format!("{host_rotulo} fechou a conexão antes de responder."),
                    None,
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let linha = std::str::from_utf8(&buf[..pos_crlf]).map_err(|_| {
            ErroMcp::novo(
                CodigoErroMcp::Protocolo,
                format!("Tamanho de chunk HTTP inválido de {host_rotulo}."),
                None,
            )
        })?;
        let hex_str = linha.split(';').next().unwrap_or("").trim();
        let tam = usize::from_str_radix(hex_str, 16).map_err(|_| {
            ErroMcp::novo(
                CodigoErroMcp::Protocolo,
                format!("Tamanho de chunk HTTP inválido de {host_rotulo}."),
                None,
            )
        })?;
        buf.drain(..pos_crlf + 2);

        if tam == 0 {
            break;
        }
        if saida.len().saturating_add(tam) > max_bytes {
            return Err(erro_tamanho(host_rotulo, max_bytes));
        }

        let precisar = tam.saturating_add(2);
        while buf.len() < precisar {
            let falta = (precisar - buf.len()) as u64;
            let mut limitado = stream.take(falta);
            let n = limitado.read(&mut tmp).await.map_err(|e| {
                ErroMcp::novo(
                    CodigoErroMcp::Rede,
                    format!("Não deu pra falar com {host_rotulo}: {e}."),
                    None,
                )
            })?;
            if n == 0 {
                return Err(ErroMcp::novo(
                    CodigoErroMcp::Protocolo,
                    format!("{host_rotulo} fechou a conexão antes de responder."),
                    None,
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if &buf[tam..tam + 2] != b"\r\n" {
            return Err(ErroMcp::novo(
                CodigoErroMcp::Protocolo,
                format!("Delimitador CRLF ausente após chunk HTTP de {host_rotulo}."),
                None,
            ));
        }
        saida.extend_from_slice(&buf[..tam]);
        buf.drain(..precisar);
    }
    Ok(saida)
}

fn eh_sessao_valida(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b.len() <= 512 && b.iter().all(|&c| (0x21..=0x7e).contains(&c))
}

fn eh_versao_protocolo_valida(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn terminar_em_sse(path: &str) -> bool {
    path == "/sse" || path.ends_with("/sse") || path.ends_with("/sse/")
}

fn normalizar_espacos(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn extrair_eventos_sse(raw: &[u8]) -> Vec<Value> {
    let texto = String::from_utf8_lossy(raw);
    let norm = texto.replace("\r\n", "\n").replace('\r', "\n");
    let mut saida = Vec::new();
    for bloco in norm.split("\n\n") {
        let mut linhas_dado: Vec<&str> = Vec::new();
        for linha in bloco.split('\n') {
            if let Some(rest) = linha.strip_prefix("data:") {
                let limpo = rest.strip_prefix(' ').unwrap_or(rest);
                linhas_dado.push(limpo);
            }
        }
        if linhas_dado.is_empty() {
            continue;
        }
        let dado = linhas_dado.join("\n");
        if let Ok(val) = serde_json::from_str::<Value>(&dado) {
            match val {
                Value::Array(arr) => saida.extend(arr),
                outro => saida.push(outro),
            }
        }
    }
    saida
}

impl ClienteMcp {
    pub fn novo(opc: OpcoesClienteMcp) -> Self {
        Self {
            locais: opc.locais,
            resolvedor: opc.resolvedor,
            transporte: opc.transporte,
            prazo_conexao_ms: opc.prazo_conexao_ms.max(50),
            prazo_chamada_ms: opc.prazo_chamada_ms.max(100),
            max_bytes: opc.max_bytes.max(1024),
            sessao_ms: opc.sessao_ms,
            cliente: opc.cliente,
            sessoes: Mutex::new(HashMap::new()),
        }
    }

    pub async fn sessoes_guardadas(&self) -> usize {
        self.sessoes.lock().await.len()
    }

    fn erro_de_status(&self, m: &Montado, status: u16, corpo: &str, tipo: &str) -> ErroMcp {
        let host_rotulo = url_host_porta(&m.exame.url);
        let mut dito = String::new();
        if tipo.contains("json") {
            if let Ok(Value::Object(j)) = serde_json::from_str::<Value>(corpo) {
                let err_val = match j.get("error") {
                    Some(Value::Object(eo)) => eo.get("message"),
                    outro => outro,
                };
                for cand in [
                    j.get("error_description"),
                    err_val,
                    j.get("message"),
                    j.get("reason"),
                ] {
                    if let Some(s) = cand.and_then(Value::as_str)
                        && !s.trim().is_empty()
                    {
                        dito = s.to_owned();
                        break;
                    }
                }
            }
        } else if !tipo.contains("html") {
            dito = corpo.to_owned();
        }
        let dito_limpo = cortar_chars(&m.limpar(&normalizar_espacos(&dito)), 200, false);
        let disse = if dito_limpo.is_empty() {
            String::new()
        } else {
            format!(" O serviço disse: \"{dito_limpo}\".")
        };
        let antigo = if terminar_em_sse(m.exame.url.path()) {
            " Endereço terminado em /sse é o transporte antigo (HTTP+SSE), que este app não usa: procure o endereço /mcp do serviço."
        } else {
            ""
        };
        if status == 401 || status == 403 {
            let base = if m.com_segredo {
                format!(
                    "{host_rotulo} recusou o token (HTTP {status}): confira o segredo do conector."
                )
            } else {
                format!(
                    "{host_rotulo} pede uma credencial (HTTP {status}) e este conector não tem segredo cadastrado."
                )
            };
            return ErroMcp::novo(
                CodigoErroMcp::Credencial,
                format!("{base}{disse}"),
                Some(status),
            );
        }
        if status == 404 {
            return ErroMcp::novo(
                CodigoErroMcp::Http,
                format!(
                    "{host_rotulo} não achou esse endereço (HTTP 404): confira o caminho (costuma terminar em /mcp).{antigo}{disse}"
                ),
                Some(status),
            );
        }
        if status == 405 {
            return ErroMcp::novo(
                CodigoErroMcp::Http,
                format!(
                    "{host_rotulo} não aceita POST nesse endereço (HTTP 405): não parece o endereço MCP por HTTP. O transporte antigo (GET /sse) não é suportado.{antigo}{disse}"
                ),
                Some(status),
            );
        }
        if status == 406 || status == 415 {
            return ErroMcp::novo(
                CodigoErroMcp::Http,
                format!(
                    "{host_rotulo} recusou o formato do pedido (HTTP {status}): talvez só fale o transporte antigo (SSE), que este app não usa.{antigo}{disse}"
                ),
                Some(status),
            );
        }
        if status == 429 {
            return ErroMcp::novo(
                CodigoErroMcp::Http,
                format!("{host_rotulo} pediu pra esperar (HTTP 429: pedidos demais).{disse}"),
                Some(status),
            );
        }
        if status >= 500 {
            return ErroMcp::novo(
                CodigoErroMcp::Http,
                format!("{host_rotulo} falhou do lado de lá (HTTP {status}).{disse}"),
                Some(status),
            );
        }
        ErroMcp::novo(
            CodigoErroMcp::Http,
            format!("{host_rotulo} respondeu HTTP {status}.{antigo}{disse}"),
            Some(status),
        )
    }

    async fn abrir(&self, alvo: &AlvoMcp) -> Result<ConexaoMcp, ErroMcp> {
        let m = montar(alvo, &self.locais)?;
        let host_rotulo = url_host_porta(&m.exame.url);
        let ips_fixados: Vec<SocketAddr> = match m.exame.url.host() {
            Some(url::Host::Ipv4(v4)) => vec![SocketAddr::new(IpAddr::V4(v4), m.exame.porta)],
            Some(url::Host::Ipv6(v6)) => vec![SocketAddr::new(IpAddr::V6(v6), m.exame.porta)],
            Some(url::Host::Domain(_)) => {
                let res = tokio::time::timeout(
                    Duration::from_millis(self.prazo_conexao_ms),
                    self.resolvedor.resolver(&m.exame.host, m.exame.porta),
                )
                .await
                .map_err(|_| {
                    ErroMcp::novo(
                        CodigoErroMcp::Rede,
                        format!("Não deu pra falar com {host_rotulo}: o nome não foi encontrado."),
                        None,
                    )
                })?
                .map_err(|_| {
                    ErroMcp::novo(
                        CodigoErroMcp::Rede,
                        format!("Não deu pra falar com {host_rotulo}: o nome não foi encontrado."),
                        None,
                    )
                })?;
                if res.is_empty() {
                    return Err(ErroMcp::novo(
                        CodigoErroMcp::Rede,
                        format!("Não deu pra falar com {host_rotulo}: o nome não foi encontrado."),
                        None,
                    ));
                }
                res
            }
            None => {
                return Err(ErroMcp::novo(
                    CodigoErroMcp::Endereco,
                    "Endereço sem o nome do servidor.",
                    None,
                ));
            }
        };

        if !m.exame.local {
            for addr in &ips_fixados {
                if ip_privado_ou_reservado(addr.ip()) {
                    return Err(ErroMcp::novo(
                        CodigoErroMcp::Endereco,
                        format!(
                            "{} aponta pra um endereço interno ({}): conector só fala com servidor de fora.",
                            m.exame.host,
                            addr.ip()
                        ),
                        None,
                    ));
                }
            }
        }

        let destino = DestinoPinado {
            url: m.exame.url.clone(),
            esquema: m.exame.esquema,
            host: m.exame.host.clone(),
            porta: m.exame.porta,
            ips_fixados,
        };
        Ok(ConexaoMcp {
            montado: m,
            destino,
            sessao: None,
            versao: None,
            fim_ms: agora_epoch_ms().saturating_add(self.prazo_chamada_ms as i64),
            seq: 0,
        })
    }

    async fn postar(
        &self,
        c: &ConexaoMcp,
        corpo: Option<&Value>,
        espera: Option<u64>,
        curto: bool,
        metodo: &str,
    ) -> Result<RespostaPost, ErroMcp> {
        let host_rotulo = url_host_porta(&c.montado.exame.url);
        let resta_ms = c.fim_ms - agora_epoch_ms();
        if resta_ms <= 0 {
            return Err(ErroMcp::novo(
                CodigoErroMcp::Prazo,
                format!(
                    "{host_rotulo} não respondeu em {} s.",
                    (self.prazo_chamada_ms as f64 / 1000.0).round() as u64
                ),
                None,
            ));
        }

        let dados = match corpo {
            Some(v) => Some(
                serde_json::to_vec(v)
                    .map_err(|e| ErroMcp::novo(CodigoErroMcp::Protocolo, e.to_string(), None))?,
            ),
            None => None,
        };

        let alvo_req = Zeroizing::new(match c.destino.url.query() {
            Some(q) => format!("{}?{q}", c.destino.url.path()),
            None => c.destino.url.path().to_owned(),
        });
        let mut req_head = Zeroizing::new(format!(
            "{metodo} {} HTTP/1.1\r\n\
             Host: {}\r\n\
             Accept: application/json, text/event-stream\r\n\
             User-Agent: {AGENTE}\r\n\
             Accept-Encoding: identity\r\n\
             Connection: close\r\n",
            alvo_req.as_str(),
            host_para_cabecalho(&c.destino)
        ));
        for (k, v) in &c.montado.cabecalhos {
            req_head.push_str(k);
            req_head.push_str(": ");
            req_head.push_str(v.as_str());
            req_head.push_str("\r\n");
        }
        if let Some(ref sid) = c.sessao {
            req_head.push_str("mcp-session-id: ");
            req_head.push_str(sid);
            req_head.push_str("\r\n");
        }
        if let Some(ref ver) = c.versao {
            req_head.push_str("mcp-protocol-version: ");
            req_head.push_str(ver);
            req_head.push_str("\r\n");
        }
        if let Some(ref d) = dados {
            req_head.push_str("content-type: application/json\r\n");
            req_head.push_str(&format!("content-length: {}\r\n", d.len()));
        }
        req_head.push_str("\r\n");

        let prazo_con_ms = self.prazo_conexao_ms.min(resta_ms as u64);
        let prazo_io_ms = if curto { prazo_con_ms } else { resta_ms as u64 };

        let mut fluxo = self
            .transporte
            .conectar(&c.destino, Duration::from_millis(prazo_con_ms))
            .await
            .map_err(|e| {
                if e.status == 504 {
                    ErroMcp::novo(
                        CodigoErroMcp::Prazo,
                        format!(
                            "Não deu pra conectar em {host_rotulo} em {} s.",
                            (self.prazo_conexao_ms as f64 / 1000.0).round() as u64
                        ),
                        None,
                    )
                } else {
                    ErroMcp::novo(
                        CodigoErroMcp::Rede,
                        format!(
                            "Não deu pra falar com {host_rotulo}: {}.",
                            cortar_chars(&c.montado.limpar(&e.mensagem), 160, false)
                        ),
                        None,
                    )
                }
            })?;

        let (cab, corpo_bytes) = tokio::time::timeout(Duration::from_millis(prazo_io_ms), async {
            fluxo.write_all(req_head.as_bytes()).await.map_err(|e| {
                ErroMcp::novo(
                    CodigoErroMcp::Rede,
                    format!("Não deu pra falar com {host_rotulo}: {e}."),
                    None,
                )
            })?;
            if let Some(ref d) = dados {
                fluxo.write_all(d).await.map_err(|e| {
                    ErroMcp::novo(
                        CodigoErroMcp::Rede,
                        format!("Não deu pra falar com {host_rotulo}: {e}."),
                        None,
                    )
                })?;
            }
            fluxo.flush().await.map_err(|e| {
                ErroMcp::novo(
                    CodigoErroMcp::Rede,
                    format!("Não deu pra falar com {host_rotulo}: {e}."),
                    None,
                )
            })?;

            let (cab_raw, sobra) = ler_ate_fim_cabecalhos(fluxo.as_mut(), &host_rotulo).await?;
            let cab = parsear_cabecalhos_mcp(&cab_raw, &host_rotulo)?;
            if (300..400).contains(&cab.status) {
                return Ok((cab, Vec::new()));
            }
            if espera.is_none() && (200..300).contains(&cab.status) {
                return Ok((cab, Vec::new()));
            }
            let bytes =
                ler_corpo_limitado(fluxo.as_mut(), sobra, &cab, self.max_bytes, &host_rotulo)
                    .await?;
            Ok((cab, bytes))
        })
        .await
        .map_err(|_| {
            let seg = ((if curto {
                self.prazo_conexao_ms
            } else {
                self.prazo_chamada_ms
            }) as f64
                / 1000.0)
                .round() as u64;
            ErroMcp::novo(
                CodigoErroMcp::Prazo,
                format!("{host_rotulo} não respondeu em {seg} s."),
                None,
            )
        })??;

        if (300..400).contains(&cab.status) {
            let dest = cortar_chars(
                &c.montado.limpar(
                    cab.location
                        .as_deref()
                        .unwrap_or("um endereço que ele não disse"),
                ),
                200,
                false,
            );
            return Err(ErroMcp::novo(
                CodigoErroMcp::Redirecionamento,
                format!(
                    "{host_rotulo} respondeu com redirecionamento (HTTP {}) pra {dest}. O app não segue redirecionamento: cadastre o endereço final.",
                    cab.status
                ),
                Some(cab.status),
            ));
        }

        if espera.is_none() && (200..300).contains(&cab.status) {
            return Ok(RespostaPost {
                sessao: cab.mcp_session_id,
                mensagem: None,
            });
        }

        if !(200..300).contains(&cab.status) {
            let txt = String::from_utf8_lossy(&corpo_bytes);
            return Err(self.erro_de_status(&c.montado, cab.status, &txt, &cab.content_type));
        }

        let mut pedidos_servidor: Vec<Map<String, Value>> = Vec::new();
        let mut resposta_esperada: Option<Map<String, Value>> = None;

        if cab.status == 200 && cab.content_type.starts_with("text/event-stream") {
            for val in extrair_eventos_sse(&corpo_bytes) {
                let Some(obj) = val.as_object() else {
                    continue;
                };
                if let Some(esp_id) = espera
                    && obj.get("id").and_then(Value::as_u64) == Some(esp_id)
                    && (obj.contains_key("result") || obj.contains_key("error"))
                {
                    resposta_esperada = Some(obj.clone());
                    break;
                }
                if obj.get("method").and_then(Value::as_str).is_some()
                    && obj.get("id").is_some_and(|v| !v.is_null())
                    && pedidos_servidor.len() < MAX_PEDIDOS_SERVIDOR_SSE
                {
                    pedidos_servidor.push(obj.clone());
                }
            }
            for ps in pedidos_servidor {
                let id_val = ps.get("id").cloned().unwrap_or(Value::Null);
                let corpo_resp = if ps.get("method").and_then(Value::as_str) == Some("ping") {
                    json!({ "jsonrpc": "2.0", "id": id_val, "result": {} })
                } else {
                    json!({ "jsonrpc": "2.0", "id": id_val, "error": { "code": -32601, "message": "Method not found" } })
                };
                let _ = Box::pin(self.postar(c, Some(&corpo_resp), None, true, "POST")).await;
            }
            if let Some(msg) = resposta_esperada {
                return Ok(RespostaPost {
                    sessao: cab.mcp_session_id,
                    mensagem: Some(msg),
                });
            }
            return Err(ErroMcp::novo(
                CodigoErroMcp::Protocolo,
                format!("{host_rotulo} fechou a conexão antes de responder."),
                None,
            ));
        }

        let texto = String::from_utf8_lossy(&corpo_bytes);
        let nao_eh = || {
            let ct = cab.content_type.split(';').next().unwrap_or("").trim();
            let ct_rot = if ct.is_empty() { "sem tipo" } else { ct };
            let suf = if terminar_em_sse(c.montado.exame.url.path()) {
                " Endereço terminado em /sse é o transporte antigo, que este app não usa."
            } else {
                ""
            };
            ErroMcp::novo(
                CodigoErroMcp::Protocolo,
                format!(
                    "{host_rotulo} respondeu algo que não é MCP ({ct_rot}): confira se esse é o endereço do servidor MCP.{suf}"
                ),
                None,
            )
        };
        let val: Value = serde_json::from_str(&texto).map_err(|_| nao_eh())?;
        let lista = match val {
            Value::Array(arr) => arr,
            outro => vec![outro],
        };
        for item in lista {
            let Some(obj) = item.as_object() else {
                continue;
            };
            if let Some(esp_id) = espera
                && obj.get("id").and_then(Value::as_u64) == Some(esp_id)
                && (obj.contains_key("result") || obj.contains_key("error"))
            {
                return Ok(RespostaPost {
                    sessao: cab.mcp_session_id,
                    mensagem: Some(obj.clone()),
                });
            }
        }
        Err(nao_eh())
    }

    async fn pedir(
        &self,
        c: &mut ConexaoMcp,
        metodo: &str,
        params: Option<Value>,
        curto: bool,
    ) -> Result<(Map<String, Value>, Option<String>), ErroMcp> {
        c.seq += 1;
        let id = c.seq;
        let mut req = Map::new();
        req.insert("jsonrpc".to_owned(), Value::String("2.0".to_owned()));
        req.insert("id".to_owned(), Value::from(id));
        req.insert("method".to_owned(), Value::String(metodo.to_owned()));
        if let Some(p) = params {
            req.insert("params".to_owned(), p);
        }
        let resp = self
            .postar(c, Some(&Value::Object(req)), Some(id), curto, "POST")
            .await?;
        let host_rotulo = url_host_porta(&c.montado.exame.url);
        let msg = resp.mensagem.ok_or_else(|| {
            ErroMcp::novo(
                CodigoErroMcp::Protocolo,
                format!("{host_rotulo} respondeu \"{metodo}\" sem mensagem."),
                None,
            )
        })?;
        if let Some(err_val) = msg.get("error") {
            let eo = err_val.as_object();
            let raw_msg = eo
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("sem mensagem");
            let dito = cortar_chars(&c.montado.limpar(&normalizar_espacos(raw_msg)), 300, false);
            let cod = eo
                .and_then(|e| e.get("code"))
                .and_then(Value::as_i64)
                .map(|n| format!(" (código {n})"))
                .unwrap_or_default();
            return Err(ErroMcp::novo(
                CodigoErroMcp::Protocolo,
                format!("{host_rotulo} recusou \"{metodo}\": {dito}{cod}."),
                None,
            ));
        }
        let res_obj = msg
            .get("result")
            .and_then(Value::as_object)
            .cloned()
            .ok_or_else(|| {
                ErroMcp::novo(
                    CodigoErroMcp::Protocolo,
                    format!("{host_rotulo} respondeu \"{metodo}\" sem resultado: não parece um servidor MCP."),
                    None,
                )
            })?;
        Ok((res_obj, resp.sessao))
    }

    async fn apertar(&self, c: &mut ConexaoMcp) -> Result<ResultadoApresentarMcp, ErroMcp> {
        c.sessao = None;
        c.versao = None;
        let host_rotulo = url_host_porta(&c.montado.exame.url);
        let params = json!({
            "protocolVersion": PROTOCOLO_MCP,
            "capabilities": {},
            "clientInfo": self.cliente,
        });
        let (resultado, sessao) = self.pedir(c, "initialize", Some(params), true).await?;
        let versao = resultado
            .get("protocolVersion")
            .and_then(Value::as_str)
            .filter(|s| eh_versao_protocolo_valida(s))
            .ok_or_else(|| {
                ErroMcp::novo(
                    CodigoErroMcp::Protocolo,
                    format!(
                        "{host_rotulo} respondeu ao initialize sem a versão do protocolo: não parece um servidor MCP."
                    ),
                    None,
                )
            })?
            .to_owned();
        c.versao = Some(versao.clone());
        c.sessao = sessao.filter(|s| eh_sessao_valida(s));

        let notif = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        if let Err(e) = self.postar(c, Some(&notif), None, true, "POST").await
            && !matches!(e.codigo, CodigoErroMcp::Http | CodigoErroMcp::Protocolo)
        {
            return Err(e);
        }

        let info = resultado.get("serverInfo").and_then(Value::as_object);
        let servidor_raw = info
            .and_then(|i| i.get("title").or_else(|| i.get("name")))
            .and_then(Value::as_str)
            .unwrap_or("");
        let servidor = cortar_chars(&normalizar_espacos(servidor_raw), 80, false);
        let versao_servidor = cortar_chars(
            info.and_then(|i| i.get("version"))
                .and_then(Value::as_str)
                .unwrap_or(""),
            40,
            false,
        );
        let tem_ferramentas = resultado
            .get("capabilities")
            .and_then(Value::as_object)
            .and_then(|cap| cap.get("tools"))
            .is_some_and(|v| !v.is_null() && v != &Value::Bool(false));

        Ok(ResultadoApresentarMcp {
            servidor,
            versao_servidor,
            protocolo: versao,
            tem_ferramentas,
        })
    }

    async fn encerrar(&self, c: &mut ConexaoMcp) {
        if c.sessao.is_none() {
            return;
        }
        let teto = agora_epoch_ms().saturating_add(3_000);
        if c.fim_ms > teto {
            c.fim_ms = teto;
        }
        let _ = self.postar(c, None, None, true, "DELETE").await;
    }

    pub async fn apresentar(&self, alvo: &AlvoMcp) -> Result<ResultadoApresentarMcp, ErroMcp> {
        let mut c = self.abrir(alvo).await?;
        let r = self.apertar(&mut c).await?;
        self.encerrar(&mut c).await;
        Ok(r)
    }

    pub async fn listar(&self, alvo: &AlvoMcp) -> Result<ResultadoListarMcp, ErroMcp> {
        let mut c = self.abrir(alvo).await?;
        let quem = self.apertar(&mut c).await?;
        let mut ferramentas: Vec<FerramentaMcp> = Vec::new();
        let mut cursor: Option<String> = None;
        let mut paginas = 0usize;
        let mut cortou = false;

        loop {
            let params = match &cursor {
                Some(cur) => json!({ "cursor": cur }),
                None => json!({}),
            };
            let (resultado, _) = self.pedir(&mut c, "tools/list", Some(params), true).await?;
            if let Some(arr) = resultado.get("tools").and_then(Value::as_array) {
                for item in arr {
                    if ferramentas.len() >= MAX_FERRAMENTAS {
                        cortou = true;
                        break;
                    }
                    if let Ok(f) = serde_json::from_value::<FerramentaMcp>(item.clone()) {
                        ferramentas.push(f);
                    }
                }
            }
            cursor = resultado
                .get("nextCursor")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            paginas += 1;
            if cursor.is_some()
                && (cortou || ferramentas.len() >= MAX_FERRAMENTAS || paginas >= MAX_PAGINAS)
            {
                cortou = true;
                cursor = None;
            }
            if cursor.is_none() {
                break;
            }
        }
        self.encerrar(&mut c).await;

        Ok(ResultadoListarMcp {
            servidor: quem.servidor,
            versao_servidor: quem.versao_servidor,
            protocolo: quem.protocolo,
            tem_ferramentas: quem.tem_ferramentas,
            ferramentas,
            cortou,
        })
    }

    pub async fn chamar(
        &self,
        alvo: &AlvoMcp,
        nome: &str,
        argumentos: &Map<String, Value>,
        chave: Option<&str>,
    ) -> Result<ResultadoChamarMcp, ErroMcp> {
        let mut c = self.abrir(alvo).await?;
        let agora = agora_epoch_ms();
        let mut reusou = false;

        if let Some(k) = chave {
            let mut guard = self.sessoes.lock().await;
            if let Some(s) = guard.get(k)
                && s.assinatura == c.montado.assinatura
                && agora - s.usada_em < self.sessao_ms
            {
                c.sessao = Some(s.sessao.clone());
                c.versao = Some(s.versao.clone());
                reusou = true;
            } else {
                guard.remove(k);
            }
        }
        if !reusou {
            self.apertar(&mut c).await?;
        }

        let params = json!({
            "name": nome,
            "arguments": Value::Object(argumentos.clone()),
        });
        let resultado = match self
            .pedir(&mut c, "tools/call", Some(params.clone()), false)
            .await
        {
            Ok((r, _)) => r,
            Err(e)
                if reusou
                    && e.codigo == CodigoErroMcp::Http
                    && matches!(e.status, Some(400 | 404)) =>
            {
                if let Some(k) = chave {
                    self.sessoes.lock().await.remove(k);
                }
                self.apertar(&mut c).await?;
                self.pedir(&mut c, "tools/call", Some(params), false)
                    .await?
                    .0
            }
            Err(e) => return Err(e),
        };

        if let (Some(k), Some(sid), Some(ver)) = (chave, c.sessao.clone(), c.versao.clone()) {
            let mut guard = self.sessoes.lock().await;
            let t = agora_epoch_ms();
            guard.insert(
                k.to_owned(),
                SessaoGuardada {
                    sessao: sid,
                    versao: ver,
                    assinatura: c.montado.assinatura.clone(),
                    usada_em: t,
                },
            );
            if guard.len() > MAX_SESSOES_CACHE {
                let ttl = self.sessao_ms;
                guard.retain(|_, v| t - v.usada_em <= ttl);
                while guard.len() > MAX_SESSOES_CACHE {
                    let mais_antiga = guard
                        .iter()
                        .min_by_key(|(_, v)| v.usada_em)
                        .map(|(key, _)| key.clone());
                    if let Some(rm) = mais_antiga {
                        guard.remove(&rm);
                    } else {
                        break;
                    }
                }
            }
        } else {
            self.encerrar(&mut c).await;
        }

        let r = texto_do_resultado(&Value::Object(resultado));
        let texto = c.montado.limpar(&r.texto);
        if r.erro {
            return Err(ErroMcp::novo(CodigoErroMcp::Ferramenta, texto, None));
        }
        Ok(ResultadoChamarMcp {
            texto,
            cortado: r.cortado,
        })
    }
}
