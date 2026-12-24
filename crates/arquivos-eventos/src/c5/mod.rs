#![forbid(unsafe_code)]
//! Domínio do Caderno 5 (`C5-04..C5-38`):
//! - [`arquivos_e_previas`]: autorização fail-closed (`C5-04`), raízes e caminhos (`C5-05..C5-07`),
//!   árvore, busca, operações estruturais e editor otimista (`C5-08..C5-10`), upload resumível até
//!   `2 GiB` (`C5-11`), `Range 206` e autenticação de mídia (`C5-12..C5-13`), prévias seguras e
//!   evento efêmero `abrir_arquivo` (`C5-14..C5-17`);
//! - [`versoes`]: neutralização Git (`SEG-12`), classificação de caminhos `C5-07`, seleção de delta
//!   de turno, proteção de histórico (`ARQ-34`) e sincronização GitHub (`orq-envio`);
//! - [`terminal_e_ditado`]: terminal PTY persistente, ring buffer `O(1)`, encerramento de árvore,
//!   ambiente por lista branca (`C5-25..C5-29`) e motor local de ditado + glossário (`C5-35..C5-38`);
//! - [`instrucoes`]: gerador puro e determinístico de instruções fixas (`C5-30`);
//! - [`habilidades`]: catálogo em 3 camadas, 6 habilidades de fábrica, quarentena, importador
//!   seletivo de pacotes com licença SPDX e proveniência por item, inspeção estática, instalação
//!   controlada com preservação de edições locais (`HAB-08`), verificação de integridade e
//!   desinstalação limpa (`C5-31..C5-34.3`);
//! - [`prompts`]: prompts prontos customizados e ativações por escopo (`C5-34.4`, tabela
//!   `prompts_prontos` da migração oficial `052`);
//! - [`repositorio`]: camada de persistência SQLite (`sqlx`) tipada e atômica do Caderno 5 §8
//!   (`nucleo.db` + `eventos.db`, zero `redb`, `BEGIN IMMEDIATE`, cotas e CAS reais).

pub mod arquivos_e_previas;
pub mod cofre_externo;
pub mod habilidades;
pub mod ideias;
pub mod instrucoes;
pub mod prompts;
pub mod repositorio;
pub mod terminal_e_ditado;
pub mod versoes;

use std::collections::{HashMap, VecDeque};
use std::error::Error;
use std::fmt;
use std::sync::atomic::{Ordering as AtomicOrdering, compiler_fence};

use nucleo_fundacao::recusa::Recusa;
use nucleo_fundacao::ssrf::{
    EsquemaHttp, host_interno, ip_privado_ou_reservado, validar_url_sintaxe,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::texto::bytes_para_hex;

/// Erro tipado do domínio Caderno 5 alinhado ao envelope `S-44`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErroC5 {
    pub status: u16,
    pub codigo: String,
    pub mensagem: String,
    pub pode_repetir: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Em caixa: mantém o `Err` pequeno (`clippy::result_large_err`); o JSON sai igual.
    pub detalhes: Option<Box<serde_json::Value>>,
}

impl ErroC5 {
    pub fn novo(
        status: u16,
        codigo: impl Into<String>,
        mensagem: impl Into<String>,
        pode_repetir: bool,
    ) -> Self {
        Self {
            status,
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            pode_repetir,
            detalhes: None,
        }
    }

    pub fn com_detalhes(mut self, detalhes: serde_json::Value) -> Self {
        self.detalhes = Some(Box::new(detalhes));
        self
    }

    pub fn invalido(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(400, codigo, mensagem, false)
    }

    pub fn nao_autenticado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(401, codigo, mensagem, false)
    }

    pub fn proibido(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(403, codigo, mensagem, false)
    }

    pub fn nao_encontrado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(404, codigo, mensagem, false)
    }

    pub fn conflito(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(409, codigo, mensagem, false)
    }

    pub fn grande_demais(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(413, codigo, mensagem, false)
    }

    pub fn tipo_midia_nao_suportado(
        codigo: impl Into<String>,
        mensagem: impl Into<String>,
    ) -> Self {
        Self::novo(415, codigo, mensagem, false)
    }

    pub fn improprio(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(422, codigo, mensagem, false)
    }

    pub fn muitas_requisicoes(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(429, codigo, mensagem, true)
    }

    pub fn interno(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(500, codigo, mensagem, true)
    }

    pub fn nao_implementado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(501, codigo, mensagem, false)
    }

    pub fn gateway_ruim(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(502, codigo, mensagem, true)
    }

    pub fn indisponivel(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(503, codigo, mensagem, true)
    }

    pub fn espaco_insuficiente(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(507, codigo, mensagem, false)
    }

    /// Converte para o tipo `Recusa` da fundação mantendo status e mensagem.
    pub fn como_recusa(&self) -> Recusa {
        Recusa::nova(self.status, format!("[{}] {}", self.codigo, self.mensagem))
    }
}

impl fmt::Display for ErroC5 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}): {}", self.codigo, self.status, self.mensagem)
    }
}

impl Error for ErroC5 {}

impl From<ErroC5> for Recusa {
    fn from(erro: ErroC5) -> Self {
        erro.como_recusa()
    }
}

/// Tipo de ator autenticado (`S-8` / `S-24`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoAtor {
    Pessoa,
    Servico,
}

/// Papel da conta (`S-4` / `C5-04.1.4` / `C5-30.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PapelConta {
    Administrador,
    Membro,
    Usuario,
}

impl PapelConta {
    pub const fn eh_administrador(self) -> bool {
        matches!(self, Self::Administrador)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Administrador => "administrador",
            Self::Membro => "membro",
            Self::Usuario => "usuario",
        }
    }
}

/// Categorias normativas de anomalias Unicode (`M-73`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoSinalTexto {
    Direcao,
    LarguraZero,
    Controle,
}

/// Ocorrência detalhada de anomalia Unicode `M-73` com posição em linha e coluna.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnomaliaUnicodeM73 {
    pub tipo: TipoSinalTexto,
    pub codepoint: String,
    pub linha: usize,
    pub coluna: usize,
}

/// Classifica um escalar Unicode segundo `M-73`:
/// - `direcao`: `U+061C`, `U+200E`, `U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`
/// - `largura_zero`: `U+200B..=U+200D`, `U+2060`, `U+FEFF`, `U+E0000..=U+E007F`
/// - `controle`: `U+0000..=U+001F` (exceto `\t` e `\n`), `U+007F`, `U+0080..=U+009F`
pub const fn classificar_unicode_m73(c: char) -> Option<TipoSinalTexto> {
    let cp = c as u32;
    match cp {
        0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069 => {
            Some(TipoSinalTexto::Direcao)
        }
        0x200B..=0x200D | 0x2060 | 0xFEFF | 0xE0000..=0xE007F => Some(TipoSinalTexto::LarguraZero),
        0x09 | 0x0A => None,
        0x00..=0x1F | 0x7F | 0x80..=0x9F => Some(TipoSinalTexto::Controle),
        _ => None,
    }
}

/// Devolve os tipos distintos de anomalia `M-73` presentes num texto, em ordem determinística.
pub fn tipos_sinais_texto(s: &str) -> Vec<TipoSinalTexto> {
    let (mut dir, mut zero, mut ctrl) = (false, false, false);
    for c in s.chars() {
        match classificar_unicode_m73(c) {
            Some(TipoSinalTexto::Direcao) => dir = true,
            Some(TipoSinalTexto::LarguraZero) => zero = true,
            Some(TipoSinalTexto::Controle) => ctrl = true,
            None => {}
        }
    }
    let mut saida = Vec::new();
    if dir {
        saida.push(TipoSinalTexto::Direcao);
    }
    if zero {
        saida.push(TipoSinalTexto::LarguraZero);
    }
    if ctrl {
        saida.push(TipoSinalTexto::Controle);
    }
    saida
}

/// Lista todas as ocorrências `M-73` em `texto` com linha e coluna (1-indexadas).
pub fn detectar_anomalias_m73(texto: &str) -> Vec<AnomaliaUnicodeM73> {
    let mut achados = Vec::new();
    let mut linha: usize = 1;
    let mut coluna: usize = 1;

    for ch in texto.chars() {
        if let Some(tipo) = classificar_unicode_m73(ch) {
            let cp = ch as u32;
            achados.push(AnomaliaUnicodeM73 {
                tipo,
                codepoint: format!("U+{cp:04X}"),
                linha,
                coluna,
            });
        }
        if ch == '\n' {
            linha = linha.saturating_add(1);
            coluna = 1;
        } else {
            coluna = coluna.saturating_add(1);
        }
    }
    achados
}

/// Retorna `true` se o texto contém qualquer caractere sinalizado por `M-73`.
pub fn contem_anomalia_m73(texto: &str) -> bool {
    texto.chars().any(|c| classificar_unicode_m73(c).is_some())
}

/// Calcula o resumo SHA-256 em 64 caracteres hexadecimais minúsculos.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    bytes_para_hex(digest.as_slice())
}

/// Comparação de fatias de bytes em tempo constante (sem curto-circuito por conteúdo).
pub fn igualdade_tempo_constante(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// Gera `n_bytes` aleatórios (CSPRNG do SO via `getrandom`) em hexadecimal minúsculo.
pub fn gerar_token_csprng_hex(n_bytes: usize) -> Result<String, ErroC5> {
    let mut buf = vec![0u8; n_bytes];
    getrandom::fill(&mut buf).map_err(|e| {
        ErroC5::interno(
            "entropia.indisponivel",
            format!("Falha ao obter entropia criptográfica do sistema: {e}"),
        )
    })?;
    Ok(bytes_para_hex(&buf))
}

/// Valida um identificador de área segundo `C5-05.1` (`^[a-z0-9][a-z0-9-]{0,30}$`).
pub fn validar_id_area(area: &str) -> Result<(), ErroC5> {
    let bytes = area.as_bytes();
    if bytes.is_empty() || bytes.len() > 31 {
        return Err(ErroC5::invalido(
            "area.identificador_invalido",
            "Identificador de área deve ter entre 1 e 31 caracteres.",
        ));
    }
    let primeiro_ok = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    let resto_ok = bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !primeiro_ok || !resto_ok {
        return Err(ErroC5::invalido(
            "area.identificador_invalido",
            "Identificador de área aceita apenas letras minúsculas, dígitos e hífen.",
        ));
    }
    Ok(())
}

/// Retorna `true` se o texto contém qualquer caractere de controle ASCII/C1 (`U+0000..=U+001F`,
/// `U+007F..=U+009F`, incluindo `\t`, `\n` e `\r`) ou anomalia `M-73`.
pub(crate) fn contem_controle_ou_m73(texto: &str) -> bool {
    texto.chars().any(|c| {
        let cp = c as u32;
        cp <= 0x1F || (0x7F..=0x9F).contains(&cp) || classificar_unicode_m73(c).is_some()
    })
}

/// Retorna `true` se o segmento de caminho corresponde a um nome reservado de dispositivo Windows
/// (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`), inclusive com sufixo após `.` (ex.: `CON.txt`).
pub(crate) fn eh_nome_reservado_windows(segmento: &str) -> bool {
    let base = segmento
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ');
    let upper = base.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Composição canônica NFC para pares comuns NFD (letra base ASCII + marca combinante latina),
/// garantindo comparação consistente por componente conforme `C5-07.1`.
pub(crate) fn normalizar_nfc_basico(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut iter = s.chars().peekable();
    while let Some(ch) = iter.next() {
        if let Some(&prox) = iter.peek()
            && let Some(composto) = compor_latino_nfc(ch, prox)
        {
            out.push(composto);
            iter.next();
            continue;
        }
        out.push(ch);
    }
    out
}

const fn compor_latino_nfc(base: char, comb: char) -> Option<char> {
    match (base, comb) {
        ('A', '\u{0300}') => Some('À'),
        ('A', '\u{0301}') => Some('Á'),
        ('A', '\u{0302}') => Some('Â'),
        ('A', '\u{0303}') => Some('Ã'),
        ('A', '\u{0308}') => Some('Ä'),
        ('A', '\u{030A}') => Some('Å'),
        ('a', '\u{0300}') => Some('à'),
        ('a', '\u{0301}') => Some('á'),
        ('a', '\u{0302}') => Some('â'),
        ('a', '\u{0303}') => Some('ã'),
        ('a', '\u{0308}') => Some('ä'),
        ('a', '\u{030A}') => Some('å'),
        ('C', '\u{0327}') => Some('Ç'),
        ('c', '\u{0327}') => Some('ç'),
        ('E', '\u{0300}') => Some('È'),
        ('E', '\u{0301}') => Some('É'),
        ('E', '\u{0302}') => Some('Ê'),
        ('E', '\u{0308}') => Some('Ë'),
        ('e', '\u{0300}') => Some('è'),
        ('e', '\u{0301}') => Some('é'),
        ('e', '\u{0302}') => Some('ê'),
        ('e', '\u{0308}') => Some('ë'),
        ('I', '\u{0300}') => Some('Ì'),
        ('I', '\u{0301}') => Some('Í'),
        ('I', '\u{0302}') => Some('Î'),
        ('I', '\u{0308}') => Some('Ï'),
        ('i', '\u{0300}') => Some('ì'),
        ('i', '\u{0301}') => Some('í'),
        ('i', '\u{0302}') => Some('î'),
        ('i', '\u{0308}') => Some('ï'),
        ('N', '\u{0303}') => Some('Ñ'),
        ('n', '\u{0303}') => Some('ñ'),
        ('O', '\u{0300}') => Some('Ò'),
        ('O', '\u{0301}') => Some('Ó'),
        ('O', '\u{0302}') => Some('Ô'),
        ('O', '\u{0303}') => Some('Õ'),
        ('O', '\u{0308}') => Some('Ö'),
        ('o', '\u{0300}') => Some('ò'),
        ('o', '\u{0301}') => Some('ó'),
        ('o', '\u{0302}') => Some('ô'),
        ('o', '\u{0303}') => Some('õ'),
        ('o', '\u{0308}') => Some('ö'),
        ('U', '\u{0300}') => Some('Ù'),
        ('U', '\u{0301}') => Some('Ú'),
        ('U', '\u{0302}') => Some('Û'),
        ('U', '\u{0308}') => Some('Ü'),
        ('u', '\u{0300}') => Some('ù'),
        ('u', '\u{0301}') => Some('ú'),
        ('u', '\u{0302}') => Some('û'),
        ('u', '\u{0308}') => Some('ü'),
        ('Y', '\u{0301}') => Some('Ý'),
        ('Y', '\u{0308}') => Some('Ÿ'),
        ('y', '\u{0301}') => Some('ý'),
        ('y', '\u{0308}') => Some('ÿ'),
        _ => None,
    }
}

/// Valida estritamente uma URL `https://` pública sem credenciais embutidas e conforme a guarda
/// SSRF `R12` (`nucleo_fundacao::ssrf::validar_url_sintaxe`), recusando hosts privados, loopback,
/// locais, `.arpa`, link-local, RFC1918, ULA, IPv4-mapped IPv6 e nomes sem ponto (hosts internos).
pub(crate) fn validar_url_https_r12(
    cru: &str,
    proibir_arroba_em_toda_url: bool,
    codigo_erro: &str,
) -> Result<String, ErroC5> {
    let trimmed = cru.trim();
    if trimmed.is_empty() {
        return Err(ErroC5::invalido(
            codigo_erro,
            "URL remota não pode ser vazia.",
        ));
    }
    if trimmed.starts_with('-') {
        return Err(ErroC5::invalido(
            codigo_erro,
            "URL remota não pode começar com hífen.",
        ));
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || (c as u32) < 0x20 || (c as u32) == 0x7F)
        || contem_anomalia_m73(trimmed)
    {
        return Err(ErroC5::invalido(
            codigo_erro,
            "URL remota contém espaços, controles ou anomalias Unicode proibidas.",
        ));
    }
    if trimmed
        .as_bytes()
        .get(..8)
        .is_none_or(|pref| !pref.eq_ignore_ascii_case(b"https://"))
    {
        return Err(ErroC5::invalido(
            codigo_erro,
            "Apenas URLs https:// são permitidas.",
        ));
    }
    let Some(sem_esquema) = trimmed.get(8..) else {
        return Err(ErroC5::invalido(
            codigo_erro,
            "Apenas URLs https:// são permitidas.",
        ));
    };
    let autoridade = sem_esquema.split(['/', '?', '#']).next().unwrap_or("");
    if autoridade.is_empty() || autoridade.contains('@') {
        return Err(ErroC5::invalido(
            codigo_erro,
            "URL remota não pode conter credenciais (user:pass@) nem autoridade vazia.",
        ));
    }
    if proibir_arroba_em_toda_url && trimmed.contains('@') {
        return Err(ErroC5::invalido(
            codigo_erro,
            "URL remota não pode conter '@' (credenciais embutidas são proibidas).",
        ));
    }

    let validada =
        validar_url_sintaxe(trimmed).map_err(|r| ErroC5::invalido(codigo_erro, r.mensagem))?;
    if validada.esquema != EsquemaHttp::Https {
        return Err(ErroC5::invalido(
            codigo_erro,
            "Apenas URLs https:// são permitidas.",
        ));
    }
    // Rejeita host com ponto duplo ou ponto inicial (ex.: https://127.0.0.1../v1).
    if validada.host.contains("..") || validada.host.starts_with('.') {
        return Err(ErroC5::invalido(
            codigo_erro,
            "Host inválido com pontos consecutivos ou ponto inicial (R12).",
        ));
    }
    // Bloqueia nomes de host internos de rótulo único (ex.: https://intranet/repo),
    // IPs privados/loopback/reservados após normalização de ponto final e domínios locais.
    let host = validada.host.trim_end_matches('.');
    if host.is_empty() || host_interno(host) {
        return Err(ErroC5::invalido(
            codigo_erro,
            "Host privado, interno ou sem domínio público não é permitido (R12).",
        ));
    }
    let host_ip = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = host_ip.parse::<std::net::IpAddr>() {
        if ip_privado_ou_reservado(ip) {
            return Err(ErroC5::invalido(
                codigo_erro,
                "Endereço IP privado, loopback ou reservado não é permitido (R12).",
            ));
        }
    } else if !host.contains('.')
        || host == "arpa"
        || host.ends_with(".arpa")
        || host.ends_with(".localdomain")
        || host.ends_with(".lan")
        || host.ends_with(".corp")
        || host.ends_with(".home")
        || host.ends_with(".intranet")
        || host.ends_with(".private")
    {
        return Err(ErroC5::invalido(
            codigo_erro,
            "Host privado, interno ou sem domínio público não é permitido (R12).",
        ));
    }
    Ok(format!("https://{sem_esquema}"))
}

/// Zera um buffer de material secreto em memória usando `std::hint::black_box` e barreira de
/// compilação para impedir eliminação de escrita morta (zero `unsafe`).
pub fn zerar_segredo_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = std::hint::black_box(0u8);
    }
    std::hint::black_box(buf);
    compiler_fence(AtomicOrdering::SeqCst);
}

/// Calcula `HMAC-SHA256(chave, mensagem)` (RFC 2104) sobre `sha2::Sha256`, zerando blocos
/// intermediários da chave com [`zerar_segredo_bytes`] antes de retornar.
pub fn hmac_sha256(chave: &[u8], mensagem: &[u8]) -> [u8; 32] {
    const BLOCO: usize = 64;
    let mut k_bloco = [0u8; BLOCO];
    if chave.len() > BLOCO {
        let mut h = Sha256::new();
        h.update(chave);
        let d = h.finalize();
        k_bloco[..32].copy_from_slice(d.as_slice());
    } else {
        k_bloco[..chave.len()].copy_from_slice(chave);
    }

    let mut ipad = [0x36u8; BLOCO];
    let mut opad = [0x5cu8; BLOCO];
    for i in 0..BLOCO {
        ipad[i] ^= k_bloco[i];
        opad[i] ^= k_bloco[i];
    }

    let mut interno = Sha256::new();
    interno.update(ipad);
    interno.update(mensagem);
    let mut hash_interno = [0u8; 32];
    hash_interno.copy_from_slice(interno.finalize().as_slice());

    let mut externo = Sha256::new();
    externo.update(opad);
    externo.update(hash_interno);
    let mut saida = [0u8; 32];
    saida.copy_from_slice(externo.finalize().as_slice());

    zerar_segredo_bytes(&mut k_bloco);
    zerar_segredo_bytes(&mut ipad);
    zerar_segredo_bytes(&mut opad);
    zerar_segredo_bytes(&mut hash_interno);
    saida
}

/// Codifica `bytes` em Base32 RFC 4648 minúsculo sem padding (`a-z2-7`).
/// Para `16` bytes (`128` bits), produz exatamente `26` caracteres (`C5-15.2`).
pub fn codificar_base32_rfc4648_minusculo_sem_padding(bytes: &[u8]) -> String {
    const ALFABETO: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    if bytes.is_empty() {
        return String::new();
    }
    let mut saida = String::with_capacity(bytes.len().saturating_mul(8).div_ceil(5));
    let mut acumulador: u32 = 0;
    let mut bits: u32 = 0;

    for &b in bytes {
        acumulador = (acumulador << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((acumulador >> bits) & 0x1f) as usize;
            saida.push(char::from(ALFABETO[idx]));
        }
    }
    if bits > 0 {
        let idx = ((acumulador << (5 - bits)) & 0x1f) as usize;
        saida.push(char::from(ALFABETO[idx]));
    }
    saida
}

/// Decisão emitida pelo [`LimitadorTaxaLru`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisaoTaxaLru {
    Permitido { restantes: usize },
    Limitado { retry_after_s: i64 },
}

#[derive(Debug, Clone)]
struct NoTaxaLru {
    chave: String,
    emissoes_s: VecDeque<i64>,
    ant: Option<usize>,
    prox: Option<usize>,
}

/// Limitador de taxa por janela deslizante com:
/// - Evicção **LRU `O(1)` real** em arena duplamente encadeada (zero `unsafe`, sem `O(N)`);
/// - **Relógio estritamente fail-closed**: timestamps futuros (`ts > agora_s`, ex.: recuo NTP)
///   permanecem ativos (nunca esvaziando a janela) e `Retry-After` fica estritamente limitado a
///   `1..=janela_s`;
/// - Poda de chaves vazias em `O(1)`.
#[derive(Debug, Clone)]
pub struct LimitadorTaxaLru {
    capacidade_max: usize,
    janela_s: i64,
    max_por_janela: usize,
    indice: HashMap<String, usize>,
    nos: Vec<Option<NoTaxaLru>>,
    livres: Vec<usize>,
    cabeca: Option<usize>,
    cauda: Option<usize>,
}

impl LimitadorTaxaLru {
    pub fn novo(capacidade_max: usize, janela_s: i64, max_por_janela: usize) -> Self {
        Self {
            capacidade_max: capacidade_max.max(1),
            janela_s: janela_s.max(1),
            max_por_janela: max_por_janela.max(1),
            indice: HashMap::new(),
            nos: Vec::new(),
            livres: Vec::new(),
            cabeca: None,
            cauda: None,
        }
    }

    pub fn chaves_ativas(&self) -> usize {
        self.indice.len()
    }

    pub fn registrar(&mut self, chave: &str, agora_s: i64) -> DecisaoTaxaLru {
        let idx = if let Some(&existente) = self.indice.get(chave) {
            self.promover_cabeca(existente);
            existente
        } else {
            if self.indice.len() >= self.capacidade_max {
                self.evictar_cauda();
            }
            self.inserir_cabeca(chave.to_owned())
        };

        let janela_s = self.janela_s;
        let max_por_janela = self.max_por_janela;
        let Some(slot) = self.nos.get_mut(idx).and_then(Option::as_mut) else {
            return DecisaoTaxaLru::Limitado {
                retry_after_s: janela_s,
            };
        };

        // Poda apenas entradas estritamente antigas (`ts <= agora_s` e `agora_s - ts >= janela_s`).
        // Entradas com `ts > agora_s` (recuo de relógio) permanecem ativas (fail-closed).
        while let Some(&frente) = slot.emissoes_s.front() {
            if frente <= agora_s && agora_s.saturating_sub(frente) >= janela_s {
                slot.emissoes_s.pop_front();
            } else {
                break;
            }
        }

        if slot.emissoes_s.len() >= max_por_janela {
            let mais_antigo = slot.emissoes_s.front().copied().unwrap_or(agora_s);
            let efetivo = mais_antigo.min(agora_s);
            let decorrido = agora_s.saturating_sub(efetivo);
            let retry_after_s = janela_s.saturating_sub(decorrido).clamp(1, janela_s);
            return DecisaoTaxaLru::Limitado { retry_after_s };
        }

        // Mantém a fila em ordem não decrescente mesmo sob recuo de relógio (fail-closed).
        let ultimo = slot.emissoes_s.back().copied().unwrap_or(agora_s);
        slot.emissoes_s.push_back(agora_s.max(ultimo));
        let restantes = max_por_janela.saturating_sub(slot.emissoes_s.len());
        DecisaoTaxaLru::Permitido { restantes }
    }

    pub fn podar_chave_se_vazia(&mut self, chave: &str, agora_s: i64) -> bool {
        let Some(&idx) = self.indice.get(chave) else {
            return false;
        };
        let janela_s = self.janela_s;
        let vazia = match self.nos.get_mut(idx).and_then(Option::as_mut) {
            Some(slot) => {
                while let Some(&frente) = slot.emissoes_s.front() {
                    if frente <= agora_s && agora_s.saturating_sub(frente) >= janela_s {
                        slot.emissoes_s.pop_front();
                    } else {
                        break;
                    }
                }
                slot.emissoes_s.is_empty()
            }
            None => false,
        };
        if vazia {
            self.remover_indice(idx);
            true
        } else {
            false
        }
    }

    fn inserir_cabeca(&mut self, chave: String) -> usize {
        let no = NoTaxaLru {
            chave: chave.clone(),
            emissoes_s: VecDeque::new(),
            ant: None,
            prox: self.cabeca,
        };
        let idx = if let Some(livre) = self.livres.pop() {
            if let Some(slot) = self.nos.get_mut(livre) {
                *slot = Some(no);
            }
            livre
        } else {
            let novo = self.nos.len();
            self.nos.push(Some(no));
            novo
        };
        if let Some(ant_cab) = self.cabeca
            && let Some(slot) = self.nos.get_mut(ant_cab).and_then(Option::as_mut)
        {
            slot.ant = Some(idx);
        } else {
            self.cauda = Some(idx);
        }
        self.cabeca = Some(idx);
        self.indice.insert(chave, idx);
        idx
    }

    fn promover_cabeca(&mut self, idx: usize) {
        if self.cabeca == Some(idx) {
            return;
        }
        let (ant, prox) = match self.nos.get(idx).and_then(Option::as_ref) {
            Some(s) => (s.ant, s.prox),
            None => return,
        };
        if let Some(a) = ant
            && let Some(sa) = self.nos.get_mut(a).and_then(Option::as_mut)
        {
            sa.prox = prox;
        }
        if let Some(p) = prox
            && let Some(sp) = self.nos.get_mut(p).and_then(Option::as_mut)
        {
            sp.ant = ant;
        } else if self.cauda == Some(idx) {
            self.cauda = ant;
        }
        let ant_cab = self.cabeca;
        if let Some(s) = self.nos.get_mut(idx).and_then(Option::as_mut) {
            s.ant = None;
            s.prox = ant_cab;
        }
        if let Some(c) = ant_cab
            && let Some(sc) = self.nos.get_mut(c).and_then(Option::as_mut)
        {
            sc.ant = Some(idx);
        }
        self.cabeca = Some(idx);
        if self.cauda.is_none() {
            self.cauda = Some(idx);
        }
    }

    fn evictar_cauda(&mut self) {
        if let Some(idx) = self.cauda {
            self.remover_indice(idx);
        }
    }

    fn remover_indice(&mut self, idx: usize) {
        let Some(rem) = self.nos.get_mut(idx).and_then(Option::take) else {
            return;
        };
        self.indice.remove(&rem.chave);
        if let Some(a) = rem.ant {
            if let Some(sa) = self.nos.get_mut(a).and_then(Option::as_mut) {
                sa.prox = rem.prox;
            }
        } else if self.cabeca == Some(idx) {
            self.cabeca = rem.prox;
        }
        if let Some(p) = rem.prox {
            if let Some(sp) = self.nos.get_mut(p).and_then(Option::as_mut) {
                sp.ant = rem.ant;
            }
        } else if self.cauda == Some(idx) {
            self.cauda = rem.ant;
        }
        self.livres.push(idx);
    }
}

#[derive(Debug, Clone)]
struct NoCacheLru<V> {
    chave: String,
    valor: V,
    tamanho_bytes: u64,
    ultimo_acesso_em_s: i64,
    ant: Option<usize>,
    prox: Option<usize>,
}

/// Cache em memória com evicção **LRU `O(1)` real**, teto de bytes, teto de entradas e TTL
/// opcional com avaliação **fail-closed** sob recuo de relógio (`C5-14.3`, `C5-16.2`).
#[derive(Debug, Clone)]
pub struct CacheLruBytes<V> {
    capacidade_max_bytes: u64,
    capacidade_max_entradas: usize,
    ttl_s: Option<i64>,
    bytes_usados: u64,
    indice: HashMap<String, usize>,
    nos: Vec<Option<NoCacheLru<V>>>,
    livres: Vec<usize>,
    cabeca: Option<usize>,
    cauda: Option<usize>,
}

impl<V> CacheLruBytes<V> {
    pub fn novo(
        capacidade_max_bytes: u64,
        capacidade_max_entradas: usize,
        ttl_s: Option<i64>,
    ) -> Self {
        Self {
            capacidade_max_bytes: capacidade_max_bytes.max(1),
            capacidade_max_entradas: capacidade_max_entradas.max(1),
            ttl_s: ttl_s.map(|t| t.max(1)),
            bytes_usados: 0,
            indice: HashMap::new(),
            nos: Vec::new(),
            livres: Vec::new(),
            cabeca: None,
            cauda: None,
        }
    }

    pub fn bytes_usados(&self) -> u64 {
        self.bytes_usados
    }

    pub fn len(&self) -> usize {
        self.indice.len()
    }

    pub fn is_empty(&self) -> bool {
        self.indice.is_empty()
    }

    /// Insere ou substitui um item respeitando o teto de bytes e entradas; retorna `false` se o
    /// próprio item exceder `capacidade_max_bytes`.
    pub fn inserir(&mut self, chave: String, valor: V, tamanho_bytes: u64, agora_s: i64) -> bool {
        if tamanho_bytes > self.capacidade_max_bytes {
            return false;
        }
        if let Some(&existente) = self.indice.get(&chave) {
            self.remover_indice(existente);
        }
        while (self.bytes_usados.saturating_add(tamanho_bytes) > self.capacidade_max_bytes
            || self.indice.len() >= self.capacidade_max_entradas)
            && let Some(idx_cauda) = self.cauda
        {
            self.remover_indice(idx_cauda);
        }
        self.inserir_cabeca(chave, valor, tamanho_bytes, agora_s);
        true
    }

    /// Obtém referência promovendo para cabeça em `O(1)`. Se `ttl_s` estiver configurado e houver
    /// expiração por ociosidade (`agora_s - ultimo_acesso_em_s >= ttl_s`) ou recuo de relógio
    /// (`agora_s < ultimo_acesso_em_s`), remove a entrada e retorna `None`. Em hit válido, renova
    /// `ultimo_acesso_em_s = agora_s` (TTL deslizante "sem uso", `C5-16.2`).
    pub fn obter(&mut self, chave: &str, agora_s: i64) -> Option<&V> {
        let &idx = self.indice.get(chave)?;
        if let Some(ttl) = self.ttl_s
            && let Some(slot) = self.nos.get(idx).and_then(Option::as_ref)
        {
            let expirado = agora_s < slot.ultimo_acesso_em_s
                || agora_s.saturating_sub(slot.ultimo_acesso_em_s) >= ttl;
            if expirado {
                self.remover_indice(idx);
                return None;
            }
        }
        if let Some(slot) = self.nos.get_mut(idx).and_then(Option::as_mut) {
            slot.ultimo_acesso_em_s = agora_s;
        }
        self.promover_cabeca(idx);
        self.nos.get(idx).and_then(Option::as_ref).map(|n| &n.valor)
    }

    fn inserir_cabeca(&mut self, chave: String, valor: V, tamanho_bytes: u64, agora_s: i64) {
        let no = NoCacheLru {
            chave: chave.clone(),
            valor,
            tamanho_bytes,
            ultimo_acesso_em_s: agora_s,
            ant: None,
            prox: self.cabeca,
        };
        let idx = if let Some(livre) = self.livres.pop() {
            if let Some(slot) = self.nos.get_mut(livre) {
                *slot = Some(no);
            }
            livre
        } else {
            let novo = self.nos.len();
            self.nos.push(Some(no));
            novo
        };
        if let Some(ant_cab) = self.cabeca
            && let Some(slot) = self.nos.get_mut(ant_cab).and_then(Option::as_mut)
        {
            slot.ant = Some(idx);
        } else {
            self.cauda = Some(idx);
        }
        self.cabeca = Some(idx);
        self.indice.insert(chave, idx);
        self.bytes_usados = self.bytes_usados.saturating_add(tamanho_bytes);
    }

    fn promover_cabeca(&mut self, idx: usize) {
        if self.cabeca == Some(idx) {
            return;
        }
        let (ant, prox) = match self.nos.get(idx).and_then(Option::as_ref) {
            Some(s) => (s.ant, s.prox),
            None => return,
        };
        if let Some(a) = ant
            && let Some(sa) = self.nos.get_mut(a).and_then(Option::as_mut)
        {
            sa.prox = prox;
        }
        if let Some(p) = prox
            && let Some(sp) = self.nos.get_mut(p).and_then(Option::as_mut)
        {
            sp.ant = ant;
        } else if self.cauda == Some(idx) {
            self.cauda = ant;
        }
        let ant_cab = self.cabeca;
        if let Some(s) = self.nos.get_mut(idx).and_then(Option::as_mut) {
            s.ant = None;
            s.prox = ant_cab;
        }
        if let Some(c) = ant_cab
            && let Some(sc) = self.nos.get_mut(c).and_then(Option::as_mut)
        {
            sc.ant = Some(idx);
        }
        self.cabeca = Some(idx);
        if self.cauda.is_none() {
            self.cauda = Some(idx);
        }
    }

    fn remover_indice(&mut self, idx: usize) {
        let Some(rem) = self.nos.get_mut(idx).and_then(Option::take) else {
            return;
        };
        self.indice.remove(&rem.chave);
        self.bytes_usados = self.bytes_usados.saturating_sub(rem.tamanho_bytes);
        if let Some(a) = rem.ant {
            if let Some(sa) = self.nos.get_mut(a).and_then(Option::as_mut) {
                sa.prox = rem.prox;
            }
        } else if self.cabeca == Some(idx) {
            self.cabeca = rem.prox;
        }
        if let Some(p) = rem.prox {
            if let Some(sp) = self.nos.get_mut(p).and_then(Option::as_mut) {
                sp.ant = rem.ant;
            }
        } else if self.cauda == Some(idx) {
            self.cauda = rem.ant;
        }
        self.livres.push(idx);
    }
}
