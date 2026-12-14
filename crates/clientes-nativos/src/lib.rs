#![forbid(unsafe_code)]

//! Domínio e transportes reais `R$ 0` do servidor para Clientes Nativos (Desktop + Mobile —
//! `CADERNO-9`, `M1-DOM-1` + `M1-CRATE`).
//!
//! Camadas entregues pelo crate dedicado `nucleo-clientes-nativos`:
//! - [`migracoes_sql`]: abertura pela cadeia oficial e reaplicação idempotente da `057` (`nucleo.db`) e
//!   da `009` (`eventos.db`), promovidas a `nucleo_fundacao::esquema` no M1-WIRE-0;
//! - [`pareamento`]: pareamento Commit-then-Reveal (`CM-10`), código Crockford Base32 de 10
//!   símbolos, compromisso criptográfico e SAS determinístico de 4 dígitos;
//! - [`sessao_e_dpop`]: sessões de aparelho, refresh rotativo por família com janela de graça de
//!   `30 s` e revogação imediata em reuso (`401 aparelho_revogado`), escopos e validador `DPoP`;
//! - [`nivel3`]: desafios Nível 3 servidor-driven (`GET /api/v1/auth/nivel3/desafios/{id}`),
//!   vínculo canônico de rota/lote/payload e consumo atômico uso único;
//! - [`passkey_webauthn`]: cerimônias WebAuthn Passkey W3C (`userVerification: "required"`),
//!   verificação real `ES256`/`EdDSA`/`RS256`, persistência cifrada em `Cofre v2:` e adaptador
//!   [`passkey_webauthn::VerificadorPasskeyNivel3`] integrado ao fluxo de Nível 3 e pareamento `admin`;
//! - [`delta_e_a4`]: cursores versionados `g1:<n>`, sincronização delta determinística sem
//!   perda/duplicação e guarda estrita `A4` (`visto_ate_evento_id` monotônico e `origem_entrada`
//!   somente-rebaixamento);
//! - [`uploads`]: sessões de upload retomável (`<= 200 MiB`), `offset` monotônico (`409`),
//!   verificação integral `SHA-256`, limpeza de órfãos e validador HTTP `Range 206`/`416` + ETag forte;
//! - [`push`]: roteador estritamente neutro (`{"ref","cat","n"}`), supressão por foco
//!   ativo/DND, deduplicação, quarentena `410 Gone`, backoff e sincronização silenciosa de leitura;
//! - [`push_apns`]: transporte real APNs HTTP/2 (`R$ 0`, ES256 `.p8` JWT);
//! - [`push_fcm`]: transporte real FCM HTTP v1 (`R$ 0`, OAuth2 RS256, `data`-only);
//! - [`push_web`]: transporte real Web Push (`R$ 0`, VAPID ES256 + RFC 8291 `aes128gcm` + SSRF).
//! - [`verificadores`]: verificadores reais de prova de posse e `DPoP` (`ed25519`/`p256`, `jwk` igual
//!   à chave registrada) e assinador Ed25519 do servidor no pareamento (`M1-WIRE-1a`).
//! - [`atestacao`]: atestação da chave do aparelho (`M1-WIRE-1b-b1`, `CM-27`): desafio de uso único,
//!   verificador plugável que falha fechado, registro por aparelho (`058`) e asserção com verificação
//!   do usuário vinda da plataforma, nunca do cliente.
//! - [`primeira_entrada`]: registro do aparelho da primeira entrada por senha + TOTP (`CM-9.6`,
//!   `M1-WIRE-1b-b2`): prova de posse, elegibilidade reconferida na transação e escopo `leitura`.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::hint::black_box;
use std::time::{SystemTime, UNIX_EPOCH};

use nucleo_arquivos_eventos::texto::hex_aleatorio;
use nucleo_fundacao::Recusa;
use nucleo_subir::c4::{
    codificar_base64url_sem_padding, codificar_hex, decodificar_base64url_sem_padding, hmac_sha256,
    igual_tempo_constante, sha256_hex,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub mod atestacao;
pub mod atestacao_android;
pub mod delta_e_a4;
pub mod migracoes_sql;
pub mod nivel3;
pub mod pareamento;
pub mod passkey_webauthn;
pub mod primeira_entrada;
pub mod push;
pub mod push_apns;
pub mod push_fcm;
pub mod push_web;
pub mod sessao_e_dpop;
pub mod uploads;
pub mod verificadores;

/// Erro tipado do domínio de Clientes Nativos alinhado ao envelope único `S-44`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ErroClienteNativo {
    pub status: u16,
    pub codigo: String,
    pub mensagem: String,
    pub pode_repetir: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regra: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Em caixa: mantém o `Err` pequeno (`clippy::result_large_err`); o JSON sai igual.
    pub detalhes: Option<Box<serde_json::Value>>,
}

impl ErroClienteNativo {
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
            regra: None,
            detalhes: None,
        }
    }

    pub fn com_regra(mut self, regra: impl Into<String>) -> Self {
        self.regra = Some(regra.into());
        self
    }

    pub fn com_detalhes(mut self, detalhes: serde_json::Value) -> Self {
        self.detalhes = Some(Box::new(detalhes));
        self
    }

    pub fn entrada_invalida(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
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

    pub fn expirado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(410, codigo, mensagem, false)
    }

    pub fn grande_demais(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(413, codigo, mensagem, false)
    }

    pub fn range_nao_satisfazivel(
        codigo: impl Into<String>,
        mensagem: impl Into<String>,
        content_range: impl Into<String>,
    ) -> Self {
        Self::novo(416, codigo, mensagem, false)
            .com_detalhes(serde_json::json!({ "content_range": content_range.into() }))
    }

    pub fn muitas_requisicoes(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(429, codigo, mensagem, true)
    }

    pub fn erro_interno(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(500, codigo, mensagem, true)
    }

    /// Converte para [`Recusa`] preservando o status HTTP e o código de domínio.
    pub fn como_recusa(&self) -> Recusa {
        Recusa::nova(self.status, format!("[{}] {}", self.codigo, self.mensagem))
    }
}

impl fmt::Display for ErroClienteNativo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}): {}", self.codigo, self.status, self.mensagem)
    }
}

impl Error for ErroClienteNativo {}

impl From<Recusa> for ErroClienteNativo {
    fn from(r: Recusa) -> Self {
        Self::novo(r.status, "recusa_fundacao", r.mensagem, r.status >= 500)
    }
}

/// Wrapper de texto sensível que redige `Debug`, compara em tempo constante e zera a memória ao ser descartado.
#[derive(Clone, Eq)]
pub struct SegredoOpaco(Vec<u8>);

impl PartialEq for SegredoOpaco {
    fn eq(&self, other: &Self) -> bool {
        igual_tempo_constante(&self.0, &other.0)
    }
}

impl SegredoOpaco {
    pub fn de_texto(valor: impl Into<String>) -> Self {
        Self(valor.into().into_bytes())
    }

    pub fn como_str(&self) -> Result<&str, ErroClienteNativo> {
        std::str::from_utf8(&self.0).map_err(|_| {
            ErroClienteNativo::erro_interno("segredo_utf8_invalido", "segredo não é UTF-8 válido")
        })
    }

    pub fn como_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SegredoOpaco {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SegredoOpaco([REDACTED])")
    }
}

impl Drop for SegredoOpaco {
    fn drop(&mut self) {
        self.0.fill(0);
        let _ = black_box(&mut self.0);
    }
}

/// Plataforma fechada de cliente nativo (`CADERNO-9` / `049-banco-unico.sql`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlataformaCliente {
    DesktopWin,
    DesktopMac,
    DesktopLinux,
    Ios,
    Android,
    WebPwa,
}

impl PlataformaCliente {
    pub fn como_str(self) -> &'static str {
        match self {
            Self::DesktopWin => "desktop_win",
            Self::DesktopMac => "desktop_mac",
            Self::DesktopLinux => "desktop_linux",
            Self::Ios => "ios",
            Self::Android => "android",
            Self::WebPwa => "web_pwa",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "desktop_win" => Some(Self::DesktopWin),
            "desktop_mac" => Some(Self::DesktopMac),
            "desktop_linux" => Some(Self::DesktopLinux),
            "ios" => Some(Self::Ios),
            "android" => Some(Self::Android),
            "web_pwa" => Some(Self::WebPwa),
            _ => None,
        }
    }
}

/// Algoritmo de chave pública vinculada ao aparelho (`CM-10`, `CM-11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlgoritmoChaveAparelho {
    Ed25519,
    P256,
}

impl AlgoritmoChaveAparelho {
    pub fn como_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::P256 => "p256",
        }
    }

    pub fn alg_dpop(self) -> &'static str {
        match self {
            Self::Ed25519 => "EdDSA",
            Self::P256 => "ES256",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ed25519" => Some(Self::Ed25519),
            "p256" => Some(Self::P256),
            _ => None,
        }
    }
}

/// Escopo atribuído a um aparelho pareado (`CM-13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoAparelho {
    Leitura,
    Operacao,
    Admin,
}

impl EscopoAparelho {
    pub fn como_str(self) -> &'static str {
        match self {
            Self::Leitura => "leitura",
            Self::Operacao => "operacao",
            Self::Admin => "admin",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "leitura" => Some(Self::Leitura),
            "operacao" => Some(Self::Operacao),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }
}

/// Timestamp Unix atual em segundos.
pub fn agora_unix_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Gera exatamente `N` bytes aleatórios via CSPRNG do sistema operacional.
pub fn gerar_bytes_aleatorios<const N: usize>() -> Result<[u8; N], ErroClienteNativo> {
    let hex = hex_aleatorio(N).map_err(|e| {
        ErroClienteNativo::erro_interno(
            "entropia_indisponivel",
            format!("falha ao obter entropia CSPRNG: {e}"),
        )
    })?;
    let bytes = decodificar_hex_estrito(&hex).ok_or_else(|| {
        ErroClienteNativo::erro_interno("entropia_invalida", "saída hex CSPRNG malformada")
    })?;
    bytes.try_into().map_err(|_| {
        ErroClienteNativo::erro_interno("entropia_tamanho", "tamanho CSPRNG inesperado")
    })
}

/// Gera identificador opaco de 128 bits (`32` caracteres hexadecimais minúsculos).
pub fn gerar_id_hex_128bits() -> Result<String, ErroClienteNativo> {
    let bytes = gerar_bytes_aleatorios::<16>()?;
    Ok(codificar_hex(&bytes))
}

/// Gera identificador opaco de 256 bits (`64` caracteres hexadecimais minúsculos).
pub fn gerar_id_hex_256bits() -> Result<String, ErroClienteNativo> {
    let bytes = gerar_bytes_aleatorios::<32>()?;
    Ok(codificar_hex(&bytes))
}

/// Gera segredo de 256 bits em Base64URL sem padding (`43` caracteres).
pub fn gerar_token_256bits_b64url() -> Result<String, ErroClienteNativo> {
    let bytes = gerar_bytes_aleatorios::<32>()?;
    Ok(codificar_base64url_sem_padding(&bytes))
}

/// Calcula `SHA-256` em 32 bytes brutos.
pub fn sha256_bytes(dados: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(dados);
    let mut saida = [0u8; 32];
    saida.copy_from_slice(&digest);
    saida
}

/// Calcula `SHA-256` em 64 caracteres hexadecimais minúsculos.
pub fn calcular_sha256_hex(dados: &[u8]) -> String {
    sha256_hex(dados)
}

/// Calcula `SHA-256` codificado em Base64URL sem padding (ex.: `ath` do DPoP).
pub fn calcular_sha256_b64url(dados: &[u8]) -> String {
    let digest = sha256_bytes(dados);
    codificar_base64url_sem_padding(&digest)
}

/// Calcula `HMAC-SHA256` em 64 caracteres hexadecimais minúsculos.
pub fn calcular_hmac_sha256_hex(chave: &[u8], mensagem: &[u8]) -> String {
    let mac = hmac_sha256(chave, mensagem);
    codificar_hex(&mac)
}

/// Compara dois textos em tempo constante com `std::hint::black_box`.
pub fn igual_tempo_constante_str(a: &str, b: &str) -> bool {
    igual_tempo_constante(a.as_bytes(), b.as_bytes())
}

/// Codifica bytes em Base64URL sem padding.
pub fn b64url_codificar(dados: &[u8]) -> String {
    codificar_base64url_sem_padding(dados)
}

/// Decodifica Base64URL estrito sem padding.
pub fn b64url_decodificar(s: &str) -> Option<Vec<u8>> {
    decodificar_base64url_sem_padding(s)
}

pub(crate) fn codificar_b64url(dados: &[u8]) -> String {
    b64url_codificar(dados)
}

pub(crate) fn decodificar_b64url(s: &str) -> Result<Vec<u8>, ErroClienteNativo> {
    b64url_decodificar(s).ok_or_else(|| {
        ErroClienteNativo::entrada_invalida(
            "base64url_invalido",
            "valor base64url sem padding inválido",
        )
    })
}

/// Decodifica hexadecimal ASCII estrito (comprimento par, `[0-9a-fA-F]`).
pub fn decodificar_hex_estrito(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for &[hi_b, lo_b] in b.as_chunks::<2>().0 {
        let hi = nibble_hex(hi_b)?;
        let lo = nibble_hex(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn nibble_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Verifica se `s` tem exatamente 64 caracteres hexadecimais ASCII minúsculos.
pub fn eh_hex_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Retorna `true` se o texto contiver controles C0 (`<= 0x1F`), DEL (`0x7F`) ou C1 (`0x80..=0x9F`).
pub fn tem_controle_c0_c1(texto: &str) -> bool {
    texto.chars().any(|c| {
        let u = c as u32;
        u <= 0x1f || (0x7f..=0x9f).contains(&u)
    })
}

/// Anexa um campo delimitado por comprimento (`u32` big-endian) a um buffer canônico de assinatura/hash.
pub(crate) fn anexar_campo_canonico(buf: &mut Vec<u8>, dados: &[u8]) {
    let tam = u32::try_from(dados.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&tam.to_be_bytes());
    buf.extend_from_slice(dados);
}

/// Serializa `serde_json::Value` em JSON canônico determinístico com chaves de objeto ordenadas.
pub fn escrever_json_canonico(valor: &serde_json::Value) -> Result<String, ErroClienteNativo> {
    let mut out = String::new();
    escrever_valor_canonico(valor, &mut out)?;
    Ok(out)
}

fn escrever_valor_canonico(
    valor: &serde_json::Value,
    out: &mut String,
) -> Result<(), ErroClienteNativo> {
    match valor {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        serde_json::Value::Number(n) => out.push_str(&n.to_string()),
        serde_json::Value::String(s) => {
            let cod = serde_json::to_string(s).map_err(|e| {
                ErroClienteNativo::erro_interno(
                    "json_canonico_falha",
                    format!("falha ao serializar string JSON: {e}"),
                )
            })?;
            out.push_str(&cod);
        }
        serde_json::Value::Array(itens) => {
            out.push('[');
            for (idx, item) in itens.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                escrever_valor_canonico(item, out)?;
            }
            out.push(']');
        }
        serde_json::Value::Object(mapa) => {
            let ordenado: BTreeMap<&str, &serde_json::Value> =
                mapa.iter().map(|(k, v)| (k.as_str(), v)).collect();
            out.push('{');
            for (idx, (k, v)) in ordenado.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let chave_cod = serde_json::to_string(k).map_err(|e| {
                    ErroClienteNativo::erro_interno(
                        "json_canonico_falha",
                        format!("falha ao serializar chave JSON: {e}"),
                    )
                })?;
                out.push_str(&chave_cod);
                out.push(':');
                escrever_valor_canonico(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Inicia transação exclusiva `BEGIN IMMEDIATE` em SQLite (evita deadlock de upgrade de trava).
pub async fn iniciar_tx_imediata(
    pool: &sqlx::SqlitePool,
) -> Result<sqlx::Transaction<'_, sqlx::Sqlite>, ErroClienteNativo> {
    pool.begin_with("BEGIN IMMEDIATE").await.map_err(|e| {
        ErroClienteNativo::erro_interno(
            "sqlite_tx_imediata",
            format!("falha ao iniciar transação BEGIN IMMEDIATE: {e}"),
        )
    })
}

/// Registro estruturado para a trilha imutável `eventos_seguranca_aparelhos` (`009`).
#[derive(Debug, Clone)]
pub struct EventoSegurancaAparelho<'a> {
    pub evento_tipo: &'a str,
    pub pessoa: &'a str,
    pub aparelho_id: &'a str,
    pub familia_id: &'a str,
    pub referencia_id: &'a str,
    pub codigo_resultado: &'a str,
    pub detalhe: &'a serde_json::Value,
    pub agora_s: i64,
}

/// Registra um evento de segurança imutável na tabela `eventos_seguranca_aparelhos` (`009` de `eventos.db`).
pub async fn registrar_evento_seguranca(
    pool_eventos: &sqlx::SqlitePool,
    ev: EventoSegurancaAparelho<'_>,
) -> Result<i64, ErroClienteNativo> {
    let detalhe_json = escrever_json_canonico(ev.detalhe)?;
    let res = sqlx::query(
        "INSERT INTO eventos_seguranca_aparelhos \
         (evento_tipo, pessoa, aparelho_id, familia_id, referencia_id, codigo_resultado, detalhe_sanitizado_json, criado_em) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(ev.evento_tipo)
    .bind(ev.pessoa)
    .bind(ev.aparelho_id)
    .bind(ev.familia_id)
    .bind(ev.referencia_id)
    .bind(ev.codigo_resultado)
    .bind(&detalhe_json)
    .bind(ev.agora_s)
    .execute(pool_eventos)
    .await
    .map_err(|e| {
        ErroClienteNativo::erro_interno(
            "evento_seguranca_falha",
            format!("falha ao gravar trilha imutável de segurança: {e}"),
        )
    })?;
    Ok(res.last_insert_rowid())
}
