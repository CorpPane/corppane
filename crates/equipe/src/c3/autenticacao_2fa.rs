//! Domínio puro de Identidade, Login Completo, 2FA TOTP, Códigos de Recuperação, Passkey/WebAuthn,
//! Separação `admin_nivel3` vs `titular_reauth`, E-mail de Envio, Recuperação de Senha e Alertas
//! de Acesso Fora do Comum (`CADERNO-3` §2 `C3-06..C3-16`, `C3-13.2`).
//!
//! Usa as primitivas auditadas já presentes no workspace (`sha2::Sha256`, `hkdf::Hkdf<Sha256>`,
//! `zeroize::{Zeroize, Zeroizing}`), SHA-1/HMAC-SHA1 puro para TOTP RFC 6238, Base32 (RFC 4648),
//! Crockford Base32 e Base64/Base64url, somados a `nucleo_fundacao::{cofre, ssrf}`.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::fs::File;
use std::hash::Hash;
use std::hint::black_box;
use std::io::Read;
use std::net::Ipv6Addr;
use std::time::Duration;

use hkdf::Hkdf;
use nucleo_fundacao::cofre::{Cofre, EscopoCofre};
use nucleo_fundacao::ssrf::{
    DestinoPinado, EsquemaHttp, ResolvedorDns, UrlValidada, conectar_tcp_pinado,
    resolver_e_validar_url_com, validar_url_sintaxe,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use zeroize::{Zeroize, Zeroizing};

use crate::c3::middleware_e_ip::{
    DesafioConfirmacaoApresentado, EstadoContaAuth, MetodoConfirmacao,
    TTL_MAX_DESAFIO_CONFIRMACAO_S, validar_confirmacao_nivel3, validar_confirmacao_titular_reauth,
};
use crate::c3::pessoas_e_areas::{
    SENHA_MAX_CHARS, SENHA_MIN_CHARS, gerar_link_redefinicao_senha, validar_email,
};
use crate::c3::{
    ErroC3, EscopoAcesso, EscopoAparelho, EstadoConta, PapelContaS4, TipoAtor,
    TipoDesafioConfirmacao, eh_hex_64,
};

// =========================================================================
// Constantes normativas (`C3-06..C3-16`)
// =========================================================================

/// Versão obrigatória do Argon2id PHC (`C3-06.2`).
pub const ARGON2ID_VERSAO_OBRIGATORIA: u32 = 19;
/// Memória mínima do Argon2id em KiB (`19 MiB` = `19_456 KiB`, `C3-06.2`).
pub const ARGON2ID_MEMORIA_MIN_KIB: u32 = 19_456;
/// Iterações mínimas do Argon2id (`t >= 2`, `C3-06.2`).
pub const ARGON2ID_ITERACOES_MIN: u32 = 2;
/// Paralelismo mínimo do Argon2id (`p >= 1`, `C3-06.2`).
pub const ARGON2ID_PARALELISMO_MIN: u32 = 1;
/// Tamanho mínimo do sal em bytes no hash Argon2id PHC (`16 B`, `C3-06.2`).
pub const ARGON2ID_SAL_MIN_BYTES: usize = 16;
/// Tamanho exato da saída de hash Argon2id PHC (`32 B`, `C3-06.2`).
pub const ARGON2ID_HASH_EXATO_BYTES: usize = 32;
/// Validade máxima do convite `primeiro_admin` (`1 h`, `C3-06.1`).
pub const TTL_CONVITE_PRIMEIRO_ADMIN_S: i64 = 3_600;

/// TTL de inatividade da sessão web (`14 dias`, `C3-07.2`).
pub const TTL_SESSAO_WEB_INATIVIDADE_S: i64 = 14 * 86_400;
/// Teto absoluto de vida da sessão web (`30 dias`, `C3-07.2`).
pub const TTL_SESSAO_WEB_ABSOLUTO_S: i64 = 30 * 86_400;
/// Intervalo de amortização de escrita em `ultimo_uso_em` (`60 s`, `C3-07.2`).
pub const AMORTIZACAO_ULTIMO_USO_WEB_S: i64 = 60;
/// Prazo de purga de sessões expiradas/revogadas (`24 h`, `C3-07.2`).
pub const PURGA_SESSAO_WEB_S: i64 = 86_400;
/// Tamanho mínimo de entropia do identificador opaco de sessão web (`256 bits` = `32 B`, `C3-07.1`).
pub const MIN_ENTROPIA_SESSAO_WEB_BYTES: usize = 32;
/// Nome canônico do cookie de sessão web em produção (`C3-07.1`).
pub const NOME_COOKIE_SESSAO_WEB_PROD: &str = "__Host-motor_web";
/// Nome do cookie de sessão web exclusivamente sob flag de dev HTTP loopback (`C3-07.1`).
pub const NOME_COOKIE_SESSAO_WEB_DEV: &str = "motor_web";
/// Nome do cookie legado permanentemente bloqueado (`CM-3.2` / `C3-07.5`).
pub const NOME_COOKIE_LEGADO: &str = "motor_sessao";
/// Skew máximo tolerado para `iat` em tokens OIDC (`60 s`).
pub const SKEW_MAX_OIDC_S: i64 = 60;

/// TTL máximo de desafio pré-2FA (`300 s`, `C3-08.1`).
pub const TTL_DESAFIO_PRE_2FA_S: i64 = 300;
/// Número de tentativas inválidas que queima atomicamente um desafio pré-2FA (`C3-08.2`).
pub const MAX_FALHAS_DESAFIO_PRE_2FA: u8 = 5;
/// Comprimento mínimo de `desafio_id` (`>= 128 bits` em hex/base64url, `>= 32` chars, `C3-40`).
pub const MIN_LEN_DESAFIO_ID: usize = 32;

/// Dígitos TOTP obrigatórios (`6`, `C3-09.1`).
pub const TOTP_DIGITOS: u32 = 6;
/// Passo de tempo TOTP (`30 s`, `C3-09.1`).
pub const TOTP_PASSO_S: i64 = 30;
/// Janela de tolerância TOTP (`±1` passo, `C3-09.1`).
pub const TOTP_JANELA_PASSOS: i64 = 1;
/// Tamanho do segredo TOTP em bytes (`160 bits` = `20 B`, `C3-09.1`).
pub const TOTP_SEGREDO_BYTES: usize = 20;
/// TTL do segredo TOTP pendente de confirmação (`10 min`, `C3-09.4`).
pub const TTL_TOTP_PENDENTE_S: i64 = 600;
/// Validade do aparelho lembrado (`30 dias`, `C3-09.4`).
pub const TTL_APARELHO_LEMBRADO_S: i64 = 30 * 86_400;
/// Teto de aparelhos lembrados simultâneos por conta (`10`, `C3-09.4`).
pub const MAX_APARELHOS_LEMBRADOS_POR_CONTA: usize = 10;
/// Nome canônico do cookie de aparelho lembrado em produção (`C3-09.4`).
pub const NOME_COOKIE_MFA_TRUST_PROD: &str = "__Host-motor_mfa_trust";
/// Nome do cookie de aparelho lembrado exclusivamente sob dev HTTP loopback.
pub const NOME_COOKIE_MFA_TRUST_DEV: &str = "motor_mfa_trust";

/// Quantidade mínima de códigos de recuperação por lote (`8`, `C3-10.1`).
pub const CODIGOS_RECUPERACAO_MIN: usize = 8;
/// Quantidade máxima de códigos de recuperação por lote (`10`, `C3-10.1`).
pub const CODIGOS_RECUPERACAO_MAX: usize = 10;
/// Quantidade padrão de códigos de recuperação por lote (`10`, `C3-10.1`).
pub const CODIGOS_RECUPERACAO_PADRAO: usize = 10;
/// Símbolos Crockford Base32 por código de recuperação (`16` = `80 bits`, `C3-10.1`).
pub const CODIGO_RECUPERACAO_SIMBOLOS: usize = 16;
/// Bytes de entropia por código de recuperação (`10 B` = `80 bits`).
pub const CODIGO_RECUPERACAO_BYTES: usize = 10;
/// Tamanho do sal único por código de recuperação (`16 B`, `C3-10.2`).
pub const CODIGO_RECUPERACAO_SAL_BYTES: usize = 16;

/// TTL máximo de desafios WebAuthn (`120 s`, `C3-11.2`, `C3-11.3`).
pub const TTL_DESAFIO_WEBAUTHN_S: i64 = 120;

/// Teto de solicitações de recuperação de senha por conta na janela de 1 h (`C3-14.2`).
pub const MAX_RECUPERAR_SENHA_CONTA_HORA: usize = 3;
/// Teto de solicitações de recuperação de senha por IP na janela de 1 h (`C3-14.2`).
pub const MAX_RECUPERAR_SENHA_IP_HORA: usize = 10;
/// Janela deslizante de recuperação de senha (`1 h` = `3_600 s`, `C3-14.2`).
pub const JANELA_RECUPERAR_SENHA_S: i64 = 3_600;
/// Validade estrita do token de recuperação de senha (`1 h` = `3_600 s`, `C3-14.2`).
pub const TTL_TOKEN_RECUPERACAO_SENHA_S: i64 = 3_600;
/// Timeout do envio real de e-mail de teste antes de persistir (`15 s`, `C3-14.1`).
pub const TIMEOUT_TESTE_EMAIL_S: u64 = 15;
/// Mensagem neutra fixa devolvida em `POST /api/v1/sessao-web/recuperar-senha` (`C3-14.2`).
pub const MENSAGEM_RECUPERACAO_NEUTRA: &str = "Se a conta existir, enviaremos instruções.";

/// Máximo de origens conhecidas retidas por pessoa (`20`, `C3-15.1`).
pub const MAX_ORIGENS_CONHECIDAS_POR_PESSOA: usize = 20;
/// Janela de retenção de origens conhecidas (`90 dias`, `C3-15.1`).
pub const JANELA_ORIGENS_CONHECIDAS_S: i64 = 90 * 86_400;
/// Intervalo mínimo de deduplicação para alertas de rajada `429` (`15 min`, `C3-15.3`).
pub const COOLDOWN_ALERTA_RAJADA_429_S: i64 = 15 * 60;

/// Capacidade padrão dos mapas LRU de rate-limit e deduplicação (`O(1)` amortizado).
pub const CAPACIDADE_LRU_AUTH_PADRAO: usize = 16_384;
/// Intervalo mínimo entre podas completas no LRU para manter custo `O(1)` amortizado.
const INTERVALO_PODA_COMPLETA_LRU_S: i64 = 30;

// =========================================================================
// Envelopes de segredo com `Debug` `[REDACTED]`, `Zeroizing` integral e `PartialEq` constante
// =========================================================================

/// Texto sensível (senha, token, segredo TOTP, chave de API) com `Debug` sempre `[REDACTED]`,
/// comparação em tempo constante e zeragem completa (inclusive capacidade alocada) em `Drop` via `zeroize`.
#[derive(Clone)]
pub struct SegredoTexto(Zeroizing<String>);

impl SegredoTexto {
    pub fn novo(valor: impl Into<String>) -> Self {
        Self(Zeroizing::new(valor.into()))
    }

    pub fn expor(&self) -> &str {
        self.0.as_str()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl PartialEq for SegredoTexto {
    fn eq(&self, other: &Self) -> bool {
        igualdade_tempo_constante(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for SegredoTexto {}

impl<'de> Deserialize<'de> for SegredoTexto {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let valor = String::deserialize(deserializer)?;
        Ok(Self(Zeroizing::new(valor)))
    }
}

impl fmt::Debug for SegredoTexto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Buffer binário sensível (chaves derivadas, segredo bruto) com `Debug` sempre `[REDACTED]`,
/// comparação em tempo constante e zeragem completa (inclusive capacidade alocada) em `Drop` via `zeroize`.
#[derive(Clone)]
pub struct SegredoBytes(Zeroizing<Vec<u8>>);

impl SegredoBytes {
    pub fn novo(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl PartialEq for SegredoBytes {
    fn eq(&self, other: &Self) -> bool {
        igualdade_tempo_constante(self.0.as_slice(), other.0.as_slice())
    }
}

impl Eq for SegredoBytes {}

impl fmt::Debug for SegredoBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Lê bytes de entropia criptográfica do sistema operacional (`/dev/urandom`).
/// Falha fechado se a fonte de entropia não estiver disponível.
pub fn ler_entropia_csprng(destino: &mut [u8]) -> Result<(), ErroC3> {
    if destino.is_empty() {
        return Ok(());
    }
    let mut arq = File::open("/dev/urandom").map_err(|_| {
        ErroC3::indisponivel(
            "crypto.entropia_indisponivel",
            "Fonte de entropia do sistema operacional indisponível.",
        )
        .com_regra("C3-09")
    })?;
    arq.read_exact(destino).map_err(|_| {
        ErroC3::indisponivel(
            "crypto.entropia_indisponivel",
            "Falha ao ler entropia criptográfica do sistema operacional.",
        )
        .com_regra("C3-09")
    })
}

// =========================================================================
// Primitivas criptográficas puras e codificadores (zero dependência nova)
// =========================================================================

/// Comparação de fatias em tempo constante (sem curto-circuito sobre conteúdo).
pub fn igualdade_tempo_constante(a: &[u8], b: &[u8]) -> bool {
    let diff_len = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    let mut diff_bytes: u8 = 0;
    for i in 0..max_len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff_bytes |= x ^ y;
    }
    black_box(diff_len) == 0 && black_box(diff_bytes) == 0
}

/// SHA-1 puro (FIPS 180-4) — usado exclusivamente para HMAC-SHA1 / RFC 6238 TOTP (`C3-09.1`).
pub fn sha1(dados: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (dados.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(dados.len().saturating_add(72));
    msg.extend_from_slice(dados);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for bloco in msg.as_chunks::<64>().0 {
        for (i, palavra) in bloco.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*palavra);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let mut a = h0;
        let mut b = h1;
        let mut c = h2;
        let mut d = h3;
        let mut e = h4;

        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut saida = [0u8; 20];
    saida[0..4].copy_from_slice(&h0.to_be_bytes());
    saida[4..8].copy_from_slice(&h1.to_be_bytes());
    saida[8..12].copy_from_slice(&h2.to_be_bytes());
    saida[12..16].copy_from_slice(&h3.to_be_bytes());
    saida[16..20].copy_from_slice(&h4.to_be_bytes());
    saida
}

/// HMAC-SHA1 puro (RFC 2104 / RFC 2202) — base do TOTP RFC 6238 (`C3-09.1`).
pub fn hmac_sha1(chave: &[u8], mensagem: &[u8]) -> [u8; 20] {
    let mut k_bloco = Zeroizing::new([0u8; 64]);
    if chave.len() > 64 {
        let h = Zeroizing::new(sha1(chave));
        k_bloco[..20].copy_from_slice(&*h);
    } else {
        k_bloco[..chave.len()].copy_from_slice(chave);
    }

    let mut interno = Zeroizing::new(Vec::with_capacity(64 + mensagem.len()));
    for &b in k_bloco.iter() {
        interno.push(b ^ 0x36);
    }
    interno.extend_from_slice(mensagem);
    let hash_interno = Zeroizing::new(sha1(interno.as_slice()));

    let mut externo = Zeroizing::new(Vec::with_capacity(64 + 20));
    for &b in k_bloco.iter() {
        externo.push(b ^ 0x5c);
    }
    externo.extend_from_slice(&*hash_interno);
    sha1(externo.as_slice())
}

/// SHA-256 via `sha2::Sha256` (FIPS 180-4).
pub fn sha256(dados: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(dados);
    let mut saida = [0u8; 32];
    saida.copy_from_slice(digest.as_slice());
    saida
}

/// SHA-256 formatado em 64 caracteres hexadecimais minúsculos.
pub fn sha256_hex(dados: &[u8]) -> String {
    codificar_hex_minusculo(&sha256(dados))
}

/// HMAC-SHA256 via `sha2::Sha256` em streaming sem alocar buffers na heap (RFC 2104 / RFC 4231).
pub fn hmac_sha256(chave: &[u8], mensagem: &[u8]) -> [u8; 32] {
    let mut k_bloco = Zeroizing::new([0u8; 64]);
    if chave.len() > 64 {
        let h = Zeroizing::new(sha256(chave));
        k_bloco[..32].copy_from_slice(&*h);
    } else {
        k_bloco[..chave.len()].copy_from_slice(chave);
    }

    let mut ipad = Zeroizing::new([0u8; 64]);
    let mut opad = Zeroizing::new([0u8; 64]);
    for ((ip, op), &kb) in ipad.iter_mut().zip(opad.iter_mut()).zip(k_bloco.iter()) {
        *ip = kb ^ 0x36;
        *op = kb ^ 0x5c;
    }

    let mut h_in = Sha256::new();
    h_in.update(ipad.as_slice());
    h_in.update(mensagem);
    let mut hash_interno = Zeroizing::new([0u8; 32]);
    hash_interno.copy_from_slice(h_in.finalize().as_slice());

    let mut h_out = Sha256::new();
    h_out.update(opad.as_slice());
    h_out.update(hash_interno.as_slice());
    let mut saida = [0u8; 32];
    saida.copy_from_slice(h_out.finalize().as_slice());
    saida
}

/// HKDF-SHA256 Extract via `hkdf::Hkdf<Sha256>` (RFC 5869 §2.2).
pub fn hkdf_sha256_extract(sal: &[u8], ikm: &[u8]) -> [u8; 32] {
    let sal_opt = if sal.is_empty() { None } else { Some(sal) };
    let (prk, _) = Hkdf::<Sha256>::extract(sal_opt, ikm);
    let mut saida = [0u8; 32];
    saida.copy_from_slice(prk.as_slice());
    saida
}

/// HKDF-SHA256 Expand via `hkdf::Hkdf<Sha256>` (RFC 5869 §2.3).
pub fn hkdf_sha256_expand(prk: &[u8; 32], info: &[u8], tamanho: usize) -> Result<Vec<u8>, ErroC3> {
    let hk = Hkdf::<Sha256>::from_prk(prk).map_err(|_| {
        ErroC3::invalido("crypto.hkdf_prk_invalido", "PRK inválido para HKDF-SHA256.")
            .com_regra("R13")
    })?;
    if tamanho == 0 {
        return Ok(Vec::new());
    }
    let mut okm = vec![0u8; tamanho];
    hk.expand(info, &mut okm).map_err(|_| {
        ErroC3::invalido(
            "crypto.hkdf_tamanho_invalido",
            "Tamanho solicitado para HKDF-SHA256 excede o máximo RFC 5869 (8160 bytes).",
        )
        .com_regra("R13")
    })?;
    Ok(okm)
}

/// HKDF-SHA256 completo (`Extract` + `Expand`, RFC 5869) via `hkdf::Hkdf<Sha256>`.
pub fn hkdf_sha256(sal: &[u8], ikm: &[u8], info: &[u8], tamanho: usize) -> Result<Vec<u8>, ErroC3> {
    let sal_opt = if sal.is_empty() { None } else { Some(sal) };
    let hk = Hkdf::<Sha256>::new(sal_opt, ikm);
    if tamanho == 0 {
        return Ok(Vec::new());
    }
    let mut okm = vec![0u8; tamanho];
    hk.expand(info, &mut okm).map_err(|_| {
        ErroC3::invalido(
            "crypto.hkdf_tamanho_invalido",
            "Tamanho solicitado para HKDF-SHA256 excede o máximo RFC 5869 (8160 bytes).",
        )
        .com_regra("R13")
    })?;
    Ok(okm)
}

/// Codifica bytes em hexadecimal minúsculo.
pub fn codificar_hex_minusculo(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodifica hexadecimal ASCII (case-insensitive) de comprimento par.
pub fn decodificar_hex(hex: &str) -> Result<Vec<u8>, ErroC3> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(ErroC3::invalido(
            "crypto.hex_invalido",
            "Hexadecimal deve ter comprimento par.",
        ));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for par in bytes.as_chunks::<2>().0 {
        let hi = nibble_hex(par[0])?;
        let lo = nibble_hex(par[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn nibble_hex(b: u8) -> Result<u8, ErroC3> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(ErroC3::invalido(
            "crypto.hex_invalido",
            "Caractere hexadecimal inválido.",
        )),
    }
}

const ALFABETO_B64_URL: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Codifica bytes em Base64url sem padding (RFC 4648 §5).
pub fn codificar_base64_url_sem_pad(dados: &[u8]) -> String {
    let mut out = String::with_capacity((dados.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= dados.len() {
        let n =
            (u32::from(dados[i]) << 16) | (u32::from(dados[i + 1]) << 8) | u32::from(dados[i + 2]);
        out.push(ALFABETO_B64_URL[((n >> 18) & 0x3f) as usize] as char);
        out.push(ALFABETO_B64_URL[((n >> 12) & 0x3f) as usize] as char);
        out.push(ALFABETO_B64_URL[((n >> 6) & 0x3f) as usize] as char);
        out.push(ALFABETO_B64_URL[(n & 0x3f) as usize] as char);
        i += 3;
    }
    match dados.len() - i {
        1 => {
            let n = u32::from(dados[i]) << 16;
            out.push(ALFABETO_B64_URL[((n >> 18) & 0x3f) as usize] as char);
            out.push(ALFABETO_B64_URL[((n >> 12) & 0x3f) as usize] as char);
        }
        2 => {
            let n = (u32::from(dados[i]) << 16) | (u32::from(dados[i + 1]) << 8);
            out.push(ALFABETO_B64_URL[((n >> 18) & 0x3f) as usize] as char);
            out.push(ALFABETO_B64_URL[((n >> 12) & 0x3f) as usize] as char);
            out.push(ALFABETO_B64_URL[((n >> 6) & 0x3f) as usize] as char);
        }
        _ => {}
    }
    out
}

/// Decodifica Base64url estrito sem padding (rejeita bits finais não-zero).
pub fn decodificar_base64_url_sem_pad(texto: &str) -> Result<Vec<u8>, ErroC3> {
    decodificar_base64_interno(texto, true)
}

/// Decodifica Base64 padrão sem padding (formato PHC Argon2id, RFC 9106).
pub fn decodificar_base64_padrao_sem_pad(texto: &str) -> Result<Vec<u8>, ErroC3> {
    decodificar_base64_interno(texto, false)
}

fn decodificar_base64_interno(texto: &str, url_safe: bool) -> Result<Vec<u8>, ErroC3> {
    let bytes = texto.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(ErroC3::invalido(
            "crypto.base64_invalido",
            "Comprimento Base64 inválido.",
        ));
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' if url_safe => 62,
            b'_' if url_safe => 63,
            b'+' if !url_safe => 62,
            b'/' if !url_safe => 63,
            _ => {
                return Err(ErroC3::invalido(
                    "crypto.base64_invalido",
                    "Caractere Base64 inválido.",
                ));
            }
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
            buf &= (1u32 << bits).saturating_sub(1);
        }
    }
    if bits > 0 && buf != 0 {
        return Err(ErroC3::invalido(
            "crypto.base64_invalido",
            "Bits residuais não canônicos em Base64.",
        ));
    }
    Ok(out)
}

const ALFABETO_BASE32_RFC4648: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Codifica bytes em Base32 RFC 4648 sem padding (`C3-09.1`).
pub fn codificar_base32_rfc4648(dados: &[u8]) -> String {
    let mut out = String::with_capacity((dados.len() * 8).div_ceil(5));
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in dados {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALFABETO_BASE32_RFC4648[((buf >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALFABETO_BASE32_RFC4648[((buf << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// Decodifica Base32 RFC 4648 sem padding (case-insensitive, rejeita bits finais não-zero).
pub fn decodificar_base32_rfc4648(texto: &str) -> Result<Vec<u8>, ErroC3> {
    let limpa = texto.trim();
    if limpa.is_empty() {
        return Err(ErroC3::invalido(
            "crypto.base32_invalido",
            "Segredo Base32 vazio.",
        ));
    }
    let rem = limpa.len() % 8;
    if matches!(rem, 1 | 3 | 6) {
        return Err(ErroC3::invalido(
            "crypto.base32_invalido",
            "Comprimento Base32 inválido.",
        ));
    }
    let mut out = Vec::with_capacity((limpa.len() * 5) / 8);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in limpa.bytes() {
        let up = b.to_ascii_uppercase();
        let val = match up {
            b'A'..=b'Z' => up - b'A',
            b'2'..=b'7' => up - b'2' + 26,
            _ => {
                return Err(ErroC3::invalido(
                    "crypto.base32_invalido",
                    "Caractere fora do alfabeto Base32 RFC 4648.",
                ));
            }
        };
        buf = (buf << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
            buf &= (1u32 << bits).saturating_sub(1);
        }
    }
    if bits > 0 && buf != 0 {
        return Err(ErroC3::invalido(
            "crypto.base32_invalido",
            "Bits residuais não canônicos em Base32.",
        ));
    }
    Ok(out)
}

const ALFABETO_CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Codifica `10 bytes` (`80 bits`) em `16` símbolos Crockford Base32 (`XXXX-XXXX-XXXX-XXXX`).
pub fn codificar_crockford_80bits(bytes: &[u8; CODIGO_RECUPERACAO_BYTES]) -> String {
    let mut simbolos = String::with_capacity(CODIGO_RECUPERACAO_SIMBOLOS);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            simbolos.push(ALFABETO_CROCKFORD[((buf >> bits) & 0x1f) as usize] as char);
        }
    }
    let mut formatado = String::with_capacity(19);
    for (idx, ch) in simbolos.chars().enumerate() {
        if idx > 0 && idx.is_multiple_of(4) {
            formatado.push('-');
        }
        formatado.push(ch);
    }
    formatado
}

/// Normaliza código de recuperação Crockford Base32 com tolerância a `O/0`, `I/L/1`, hífens,
/// espaços e caixa, rejeitando `U` ou comprimento diferente de `16` símbolos (`C3-10.1`).
pub fn normalizar_codigo_recuperacao(entrada: &str) -> Result<String, ErroC3> {
    let mut canonico = String::with_capacity(CODIGO_RECUPERACAO_SIMBOLOS);
    for ch in entrada.chars() {
        if ch == '-' || ch.is_ascii_whitespace() {
            continue;
        }
        if !ch.is_ascii() {
            return Err(ErroC3::nao_autenticado(
                "auth.credenciais_invalidas",
                "Credenciais inválidas.",
            )
            .com_regra("C3-10.1"));
        }
        let up = ch.to_ascii_uppercase();
        let mapeado = match up {
            'O' => '0',
            'I' | 'L' => '1',
            c if ALFABETO_CROCKFORD.contains(&(c as u8)) => c,
            _ => {
                return Err(ErroC3::nao_autenticado(
                    "auth.credenciais_invalidas",
                    "Credenciais inválidas.",
                )
                .com_regra("C3-10.1"));
            }
        };
        canonico.push(mapeado);
        if canonico.len() > CODIGO_RECUPERACAO_SIMBOLOS {
            return Err(ErroC3::nao_autenticado(
                "auth.credenciais_invalidas",
                "Credenciais inválidas.",
            )
            .com_regra("C3-10.1"));
        }
    }
    if canonico.len() != CODIGO_RECUPERACAO_SIMBOLOS {
        return Err(ErroC3::nao_autenticado(
            "auth.credenciais_invalidas",
            "Credenciais inválidas.",
        )
        .com_regra("C3-10.1"));
    }
    Ok(canonico)
}

/// Decodifica código de recuperação Crockford Base32 normalizado de `16` símbolos em `10 bytes` (`80 bits`).
pub fn decodificar_crockford_80bits(
    entrada: &str,
) -> Result<[u8; CODIGO_RECUPERACAO_BYTES], ErroC3> {
    let norm = normalizar_codigo_recuperacao(entrada)?;
    let mut out = [0u8; CODIGO_RECUPERACAO_BYTES];
    let mut pos = 0usize;
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in norm.bytes() {
        let Some(val) = ALFABETO_CROCKFORD.iter().position(|&c| c == b) else {
            return Err(ErroC3::nao_autenticado(
                "auth.credenciais_invalidas",
                "Credenciais inválidas.",
            )
            .com_regra("C3-10.1"));
        };
        buf = (buf << 5) | (val as u32);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            if let Some(slot) = out.get_mut(pos) {
                *slot = ((buf >> bits) & 0xff) as u8;
                pos += 1;
            }
            buf &= (1u32 << bits).saturating_sub(1);
        }
    }
    Ok(out)
}

// =========================================================================
// Estrutura LRU `O(1)` amortizada com poda de chaves vazias e relógio fail-closed
// =========================================================================

#[derive(Debug, Clone)]
struct MapaJanelaLruAuth<K: Eq + Hash + Clone> {
    dados: HashMap<K, (Vec<i64>, u64)>,
    ordem: VecDeque<(K, u64)>,
    seq: u64,
    ultima_poda_s: Option<i64>,
    capacidade: usize,
}

impl<K: Eq + Hash + Clone> MapaJanelaLruAuth<K> {
    fn novo(capacidade: usize) -> Self {
        Self {
            dados: HashMap::new(),
            ordem: VecDeque::new(),
            seq: 0,
            ultima_poda_s: None,
            capacidade: capacidade.max(1),
        }
    }

    fn proximo_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1).max(1);
        self.seq
    }

    fn len(&self) -> usize {
        self.dados.len()
    }

    fn consultar_podando(&mut self, chave: &K, agora_s: i64, janela_s: i64) -> (usize, u64) {
        let mut ficou_vazia = false;
        let mut tocou = false;
        let resultado = match self.dados.get_mut(chave) {
            Some((v, _)) => {
                podar_janela_fail_closed(v, agora_s, janela_s);
                if v.is_empty() {
                    ficou_vazia = true;
                    (0, 1)
                } else {
                    tocou = true;
                    (v.len(), calcular_retry_after_clamped(v, agora_s, janela_s))
                }
            }
            None => (0, 1),
        };
        if ficou_vazia {
            self.dados.remove(chave);
            self.compactar_ordem_se_necessario();
        } else if tocou {
            let novo_seq = self.proximo_seq();
            if let Some((_, s)) = self.dados.get_mut(chave) {
                *s = novo_seq;
                self.ordem.push_back((chave.clone(), novo_seq));
                self.compactar_ordem_se_necessario();
            }
        }
        resultado
    }

    fn registrar(&mut self, chave: K, agora_s: i64, janela_s: i64) {
        if self.dados.contains_key(&chave) {
            let novo_seq = self.proximo_seq();
            if let Some((vec, s)) = self.dados.get_mut(&chave) {
                podar_janela_fail_closed(vec, agora_s, janela_s);
                vec.push(agora_s);
                *s = novo_seq;
            }
            self.ordem.push_back((chave, novo_seq));
            self.compactar_ordem_se_necessario();
            return;
        }
        if self.dados.len() >= self.capacidade {
            let pode_podar = match self.ultima_poda_s {
                None => true,
                Some(ult) => {
                    agora_s >= ult && agora_s.saturating_sub(ult) >= INTERVALO_PODA_COMPLETA_LRU_S
                }
            };
            if pode_podar {
                self.podar_todas(agora_s, janela_s);
            }
        }
        self.despejar_ate_caber();
        let novo_seq = self.proximo_seq();
        self.ordem.push_back((chave.clone(), novo_seq));
        self.dados.insert(chave, (vec![agora_s], novo_seq));
        self.compactar_ordem_se_necessario();
    }

    fn despejar_ate_caber(&mut self) {
        while self.dados.len() >= self.capacidade {
            let Some((candidata, s)) = self.ordem.pop_front() else {
                break;
            };
            if self
                .dados
                .get(&candidata)
                .is_some_and(|(_, atual)| *atual == s)
            {
                self.dados.remove(&candidata);
            }
        }
    }

    fn podar_todas(&mut self, agora_s: i64, janela_s: i64) {
        self.ultima_poda_s = Some(agora_s);
        self.dados.retain(|_, (v, _)| {
            podar_janela_fail_closed(v, agora_s, janela_s);
            !v.is_empty()
        });
        let dados = &self.dados;
        self.ordem
            .retain(|(k, s)| dados.get(k).is_some_and(|(_, atual)| *atual == *s));
    }

    fn compactar_ordem_se_necessario(&mut self) {
        let limite_fila = self.capacidade.saturating_mul(4).max(32);
        if self.ordem.len() <= limite_fila {
            return;
        }
        let dados = &self.dados;
        self.ordem
            .retain(|(k, s)| dados.get(k).is_some_and(|(_, atual)| *atual == *s));
    }
}

/// Poda timestamps expirados falhando fechado sob recuo de relógio (`ts > agora_s` continua ativo).
fn podar_janela_fail_closed(timestamps: &mut Vec<i64>, agora_s: i64, janela_s: i64) {
    timestamps.retain(|&ts| ts > agora_s || agora_s.saturating_sub(ts) < janela_s);
}

/// Calcula `Retry-After` sempre limitado a `[1, janela_s]`, inclusive sob recuo de relógio.
fn calcular_retry_after_clamped(timestamps: &[i64], agora_s: i64, janela_s: i64) -> u64 {
    let teto = u64::try_from(janela_s.max(1)).unwrap_or(1);
    let Some(&mais_antigo) = timestamps.iter().min() else {
        return 1;
    };
    let decorrido = agora_s.saturating_sub(mais_antigo).max(0);
    let restante = janela_s.saturating_sub(decorrido);
    let bruto = u64::try_from(restante.max(1)).unwrap_or(1);
    bruto.clamp(1, teto)
}

#[derive(Debug, Clone)]
struct MapaLruValor<K: Eq + Hash + Clone, V> {
    dados: HashMap<K, (V, u64)>,
    ordem: VecDeque<(K, u64)>,
    seq: u64,
    capacidade: usize,
}

impl<K: Eq + Hash + Clone, V> MapaLruValor<K, V> {
    fn novo(capacidade: usize) -> Self {
        Self {
            dados: HashMap::new(),
            ordem: VecDeque::new(),
            seq: 0,
            capacidade: capacidade.max(1),
        }
    }

    fn proximo_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1).max(1);
        self.seq
    }

    fn len(&self) -> usize {
        self.dados.len()
    }

    fn get_mut_tocando(&mut self, chave: &K) -> Option<&mut V> {
        if !self.dados.contains_key(chave) {
            return None;
        }
        let novo_seq = self.proximo_seq();
        if let Some((_, s)) = self.dados.get_mut(chave) {
            *s = novo_seq;
        }
        self.ordem.push_back((chave.clone(), novo_seq));
        self.compactar_ordem_se_necessario();
        self.dados.get_mut(chave).map(|(v, _)| v)
    }

    fn inserir(&mut self, chave: K, valor: V) {
        if self.dados.contains_key(&chave) {
            let novo_seq = self.proximo_seq();
            if let Some((v, s)) = self.dados.get_mut(&chave) {
                *v = valor;
                *s = novo_seq;
            }
            self.ordem.push_back((chave, novo_seq));
            self.compactar_ordem_se_necessario();
            return;
        }
        while self.dados.len() >= self.capacidade {
            let Some((cand, s)) = self.ordem.pop_front() else {
                break;
            };
            if self.dados.get(&cand).is_some_and(|(_, atual)| *atual == s) {
                self.dados.remove(&cand);
            }
        }
        let novo_seq = self.proximo_seq();
        self.ordem.push_back((chave.clone(), novo_seq));
        self.dados.insert(chave, (valor, novo_seq));
        self.compactar_ordem_se_necessario();
    }

    fn compactar_ordem_se_necessario(&mut self) {
        let limite = self.capacidade.saturating_mul(4).max(32);
        if self.ordem.len() <= limite {
            return;
        }
        let dados = &self.dados;
        self.ordem
            .retain(|(k, s)| dados.get(k).is_some_and(|(_, atual)| *atual == *s));
    }
}

// =========================================================================
// C3-06 — Política de senha, Argon2id PHC, Anti-enumeração e `?retornar=`
// =========================================================================

/// Parâmetros mínimos extraídos de um hash Argon2id PHC validado (`C3-06.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParametrosArgon2idPhc {
    pub versao: u32,
    pub memoria_kib: u32,
    pub iteracoes: u32,
    pub paralelismo: u32,
    pub tamanho_sal_bytes: usize,
    pub tamanho_hash_bytes: usize,
}

/// Valida comprimento da senha na criação/redefinição (`12..=128` caracteres UTF-8, `C3-06.2`).
pub fn validar_comprimento_senha(senha: &str) -> Result<(), ErroC3> {
    let chars = senha.chars().count();
    if !(SENHA_MIN_CHARS..=SENHA_MAX_CHARS).contains(&chars) {
        return Err(ErroC3::invalido(
            "auth.senha_tamanho_invalido",
            "Senha deve conter entre 12 e 128 caracteres UTF-8.",
        )
        .com_regra("C3-06.2"));
    }
    Ok(())
}

/// Valida política mínima de hash Argon2id no formato PHC (`$argon2id$v=19$m>=19456,t>=2,p>=1$...`,
/// sal `>= 16 B`, saída `32 B`, `C3-06.2`).
pub fn validar_hash_argon2id_phc(phc: &str) -> Result<ParametrosArgon2idPhc, ErroC3> {
    let Some(resto) = phc.strip_prefix('$') else {
        return Err(ErroC3::invalido(
            "auth.hash_argon2id_invalido",
            "Hash de senha deve seguir o formato PHC Argon2id.",
        )
        .com_regra("C3-06.2"));
    };
    let partes: Vec<&str> = resto.split('$').collect();
    if partes.len() != 5 || partes[0] != "argon2id" {
        return Err(ErroC3::invalido(
            "auth.hash_argon2id_invalido",
            "Algoritmo de senha obrigatório é Argon2id no formato PHC.",
        )
        .com_regra("C3-06.2"));
    }

    let Some(versao_str) = partes[1].strip_prefix("v=") else {
        return Err(ErroC3::invalido(
            "auth.hash_argon2id_invalido",
            "Versão Argon2id ausente no formato PHC.",
        )
        .com_regra("C3-06.2"));
    };
    let versao: u32 = versao_str.parse().map_err(|_| {
        ErroC3::invalido("auth.hash_argon2id_invalido", "Versão Argon2id inválida.")
            .com_regra("C3-06.2")
    })?;
    if versao != ARGON2ID_VERSAO_OBRIGATORIA {
        return Err(ErroC3::invalido(
            "auth.hash_argon2id_fraco",
            "Versão do Argon2id deve ser v=19.",
        )
        .com_regra("C3-06.2"));
    }

    let mut memoria: Option<u32> = None;
    let mut iteracoes: Option<u32> = None;
    let mut paralelismo: Option<u32> = None;
    for par in partes[2].split(',') {
        let Some((k, v)) = par.split_once('=') else {
            return Err(ErroC3::invalido(
                "auth.hash_argon2id_invalido",
                "Parâmetro Argon2id malformado.",
            )
            .com_regra("C3-06.2"));
        };
        let num: u32 = v.parse().map_err(|_| {
            ErroC3::invalido(
                "auth.hash_argon2id_invalido",
                "Valor numérico de parâmetro Argon2id inválido.",
            )
            .com_regra("C3-06.2")
        })?;
        match k {
            "m" if memoria.is_none() => memoria = Some(num),
            "t" if iteracoes.is_none() => iteracoes = Some(num),
            "p" if paralelismo.is_none() => paralelismo = Some(num),
            _ => {
                return Err(ErroC3::invalido(
                    "auth.hash_argon2id_invalido",
                    "Parâmetro Argon2id desconhecido ou duplicado.",
                )
                .com_regra("C3-06.2"));
            }
        }
    }

    let (Some(m), Some(t), Some(p)) = (memoria, iteracoes, paralelismo) else {
        return Err(ErroC3::invalido(
            "auth.hash_argon2id_invalido",
            "Parâmetros obrigatórios m, t e p ausentes no PHC Argon2id.",
        )
        .com_regra("C3-06.2"));
    };
    if m < ARGON2ID_MEMORIA_MIN_KIB || t < ARGON2ID_ITERACOES_MIN || p < ARGON2ID_PARALELISMO_MIN {
        return Err(ErroC3::invalido(
            "auth.hash_argon2id_fraco",
            "Parâmetros Argon2id abaixo do mínimo normativo (m>=19456, t>=2, p>=1).",
        )
        .com_regra("C3-06.2"));
    }

    let sal = decodificar_base64_padrao_sem_pad(partes[3]).map_err(|_| {
        ErroC3::invalido(
            "auth.hash_argon2id_invalido",
            "Sal Argon2id em Base64 PHC inválido.",
        )
        .com_regra("C3-06.2")
    })?;
    let hash = decodificar_base64_padrao_sem_pad(partes[4]).map_err(|_| {
        ErroC3::invalido(
            "auth.hash_argon2id_invalido",
            "Saída Argon2id em Base64 PHC inválida.",
        )
        .com_regra("C3-06.2")
    })?;

    if sal.len() < ARGON2ID_SAL_MIN_BYTES {
        return Err(ErroC3::invalido(
            "auth.hash_argon2id_fraco",
            "Sal Argon2id deve ter no mínimo 16 bytes.",
        )
        .com_regra("C3-06.2"));
    }
    if hash.len() != ARGON2ID_HASH_EXATO_BYTES {
        return Err(ErroC3::invalido(
            "auth.hash_argon2id_fraco",
            "Saída Argon2id deve ter exatamente 32 bytes.",
        )
        .com_regra("C3-06.2"));
    }

    Ok(ParametrosArgon2idPhc {
        versao,
        memoria_kib: m,
        iteracoes: t,
        paralelismo: p,
        tamanho_sal_bytes: sal.len(),
        tamanho_hash_bytes: hash.len(),
    })
}

/// Erro neutro único `401 auth.credenciais_invalidas` para anti-enumeração (`C3-06.3`).
pub fn erro_credenciais_invalidas() -> ErroC3 {
    ErroC3::nao_autenticado("auth.credenciais_invalidas", "Credenciais inválidas.")
        .com_regra("C3-06.3")
}

/// Plano de verificação de senha garantindo trabalho Argon2id indistinguível (`C3-06.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanoVerificacaoSenha {
    VerificarContraHashReal,
    VerificarContraHashEnfeite,
}

/// Decide se o login verifica contra o hash real da conta ou contra o hash-enfeite com mesmos
/// parâmetros `(m=19456, t=2, p=1)`, mantendo resposta `401` e latência indistinguíveis (`C3-06.3`).
pub fn planejar_verificacao_senha_login(
    conta_estado: Option<EstadoConta>,
    tem_senha_hash_local: bool,
    senha_apresentada: &str,
) -> PlanoVerificacaoSenha {
    let faixa_ok = (SENHA_MIN_CHARS..=SENHA_MAX_CHARS).contains(&senha_apresentada.chars().count());
    if conta_estado == Some(EstadoConta::Ativa) && tem_senha_hash_local && faixa_ok {
        PlanoVerificacaoSenha::VerificarContraHashReal
    } else {
        PlanoVerificacaoSenha::VerificarContraHashEnfeite
    }
}

/// Valida elegibilidade do convite `primeiro_admin` (ativo só com 0 admins ativos e TTL `<= 1 h`, `C3-06.1`).
pub fn validar_bootstrap_primeiro_admin(
    total_admins_ativos: usize,
    criado_em: i64,
    expira_em: i64,
    agora_s: i64,
) -> Result<(), ErroC3> {
    if total_admins_ativos > 0 {
        return Err(ErroC3::conflito(
            "auth.bootstrap_indisponivel",
            "Bootstrap do primeiro administrador só é aceito enquanto não houver administrador ativo.",
        )
        .com_regra("C3-06.1"));
    }
    if expira_em <= criado_em
        || expira_em.saturating_sub(criado_em) > TTL_CONVITE_PRIMEIRO_ADMIN_S
        || agora_s < criado_em
        || agora_s >= expira_em
    {
        return Err(ErroC3::nao_autenticado(
            "convite.expirado",
            "Link de bootstrap do primeiro administrador inválido ou expirado.",
        )
        .com_regra("C3-06.1"));
    }
    Ok(())
}

/// Detecta caracteres de controle ASCII/C1, bidi, separadores de linha/parágrafo,
/// invisíveis/fillers, largura zero e tags Unicode (`M-73`).
pub fn contem_caracteres_controle_ou_m73(texto: &str) -> bool {
    texto.chars().any(|c| {
        let cp = c as u32;
        cp <= 0x001F
            || (0x007F..=0x009F).contains(&cp)
            || cp == 0x00AD
            || cp == 0x034F
            || cp == 0x061C
            || cp == 0x115F
            || cp == 0x1160
            || cp == 0x180E
            || (0x200B..=0x200F).contains(&cp)
            || (0x2028..=0x202E).contains(&cp)
            || (0x2060..=0x206F).contains(&cp)
            || cp == 0x3164
            || cp == 0xFEFF
            || cp == 0xFFA0
            || (0xE0000..=0xE007F).contains(&cp)
    })
}

fn contem_percent_encoding_perigoso_retornar(texto: &str) -> bool {
    let bytes = texto.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return true;
            }
            let (Ok(hi), Ok(lo)) = (nibble_hex(bytes[i + 1]), nibble_hex(bytes[i + 2])) else {
                return true;
            };
            let dec = (hi << 4) | lo;
            if dec <= 0x1f || dec == 0x7f || dec == b'/' || dec == b'\\' {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

/// Sanitiza destino pós-login `?retornar=` contra Open Redirect e controles/`M-73` (`C3-06.3`, `W-92`).
///
/// Aceita exclusivamente caminho relativo interno começando por `/` único; recusa `//`, `\`, `/\`,
/// `http:`, `https:`, `javascript:`, `data:`, `vbscript:`, controles ASCII/Unicode (`M-73`) e
/// percent-encodings perigosos (`%2f`/`%2F`, `%5c`/`%5C`, `%00`..`%1f` incluindo `%09`/`%0a`/`%0d`,
/// `%7f` ou `%` malformado), caindo em `/caixa` (ou `/apps` para `so_apps`).
pub fn sanitizar_retornar_pos_login(retornar: Option<&str>, escopo: EscopoAcesso) -> String {
    let fallback = match escopo {
        EscopoAcesso::Completo => "/caixa",
        EscopoAcesso::SoApps => "/apps",
    };
    let Some(cru) = retornar.map(str::trim) else {
        return fallback.to_owned();
    };
    if cru.is_empty()
        || !cru.starts_with('/')
        || cru.starts_with("//")
        || cru.starts_with("/\\")
        || cru.contains('\\')
        || contem_caracteres_controle_ou_m73(cru)
        || contem_percent_encoding_perigoso_retornar(cru)
    {
        return fallback.to_owned();
    }
    let baixo = cru.to_ascii_lowercase();
    if baixo.contains("http:")
        || baixo.contains("https:")
        || baixo.contains("javascript:")
        || baixo.contains("data:")
        || baixo.contains("vbscript:")
    {
        return fallback.to_owned();
    }
    // Antes de `?` ou `#`, recusa `:` (esquema oculto) ou `//` repetido.
    let caminho_sem_query = baixo.split(['?', '#']).next().unwrap_or("");
    if caminho_sem_query.contains(':') || caminho_sem_query.contains("//") {
        return fallback.to_owned();
    }
    cru.to_owned()
}

// =========================================================================
// C3-07 — Sessões Web, Cookies `__Host-motor_web`, Legados e OIDC
// =========================================================================

/// Método de segundo fator registrado na sessão web (`C3-07.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetodoMfaSessao {
    Totp,
    Passkey,
    Recuperacao,
    AparelhoLembrado,
}

/// Registro de sessão web em `sessoes_web` (armazena somente `SHA-256(id)`, `C3-07.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessaoWebRegistro {
    pub sessao_hash: String,
    pub pessoa: String,
    pub versao_seguranca: u64,
    pub epoca_seguranca_global: u64,
    pub ip_criacao: String,
    pub ip_ultimo: String,
    pub ua_resumo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa_verificado_em: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa_metodo: Option<MetodoMfaSessao>,
    pub criado_em: i64,
    pub ultimo_uso_em: i64,
    pub expira_em: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revogada_em: Option<i64>,
}

/// Parâmetros para criar uma sessão web (`C3-07.1`).
#[derive(Clone)]
pub struct ParametrosCriarSessaoWeb {
    pub id_opaco: SegredoTexto,
    pub pessoa: String,
    pub versao_seguranca: u64,
    pub epoca_seguranca_global: u64,
    pub ip_criacao: String,
    pub ua_resumo: String,
    pub mfa_verificado_em: Option<i64>,
    pub mfa_metodo: Option<MetodoMfaSessao>,
    pub agora_s: i64,
}

impl fmt::Debug for ParametrosCriarSessaoWeb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParametrosCriarSessaoWeb")
            .field("id_opaco", &"[REDACTED]")
            .field("pessoa", &self.pessoa)
            .field("versao_seguranca", &self.versao_seguranca)
            .field("epoca_seguranca_global", &self.epoca_seguranca_global)
            .field("ip_criacao", &self.ip_criacao)
            .field("mfa_metodo", &self.mfa_metodo)
            .field("agora_s", &self.agora_s)
            .finish()
    }
}

/// Cria registro de sessão web persistindo somente `SHA-256(id_opaco)` com TTL `14 d` (teto `30 d`).
pub fn criar_sessao_web(params: &ParametrosCriarSessaoWeb) -> Result<SessaoWebRegistro, ErroC3> {
    let raw = params.id_opaco.expor();
    if raw.len() < MIN_ENTROPIA_SESSAO_WEB_BYTES
        || raw
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b';' || b == b',')
    {
        return Err(ErroC3::invalido(
            "auth.sessao_id_invalido",
            "Identificador opaco de sessão deve ter ao menos 256 bits e sem caracteres proibidos.",
        )
        .com_regra("C3-07.1"));
    }
    if params.versao_seguranca == 0 || params.epoca_seguranca_global == 0 {
        return Err(ErroC3::invalido(
            "auth.sessao_versao_invalida",
            "Versão de segurança e época global devem ser >= 1.",
        )
        .com_regra("C3-07.1"));
    }
    let expira_em = params.agora_s.saturating_add(TTL_SESSAO_WEB_INATIVIDADE_S);
    Ok(SessaoWebRegistro {
        sessao_hash: sha256_hex(raw.as_bytes()),
        pessoa: params.pessoa.trim().to_ascii_lowercase(),
        versao_seguranca: params.versao_seguranca,
        epoca_seguranca_global: params.epoca_seguranca_global,
        ip_criacao: params.ip_criacao.clone(),
        ip_ultimo: params.ip_criacao.clone(),
        ua_resumo: params.ua_resumo.chars().take(120).collect(),
        mfa_verificado_em: params.mfa_verificado_em,
        mfa_metodo: params.mfa_metodo,
        criado_em: params.agora_s,
        ultimo_uso_em: params.agora_s,
        expira_em,
        revogada_em: None,
    })
}

/// Resultado da validação de vigência de sessão web com amortização de `ultimo_uso_em` (`60 s`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoRenovacaoSessaoWeb {
    pub deve_atualizar_ultimo_uso: bool,
    pub novo_ultimo_uso_em: i64,
    pub novo_expira_em: i64,
}

/// Valida sessão web contra inatividade (`14 d`), teto absoluto (`30 d`), revogação,
/// `versao_seguranca`, `epoca_seguranca_global` e recuo de relógio fail-closed (`C3-07.2`).
pub fn validar_vigencia_sessao_web(
    sessao: &SessaoWebRegistro,
    conta: &EstadoContaAuth,
    epoca_seguranca_global_atual: u64,
    agora_s: i64,
) -> Result<EstadoRenovacaoSessaoWeb, ErroC3> {
    if !eh_hex_64(&sessao.sessao_hash)
        || sessao.revogada_em.is_some()
        || conta.estado != EstadoConta::Ativa
        || !sessao.pessoa.eq_ignore_ascii_case(&conta.pessoa)
        || sessao.versao_seguranca != conta.versao_seguranca
        || sessao.epoca_seguranca_global != epoca_seguranca_global_atual
        || conta.epoca_seguranca_global != epoca_seguranca_global_atual
    {
        return Err(ErroC3::nao_autenticado(
            "auth.sessao_invalida",
            "Sessão web inválida ou revogada.",
        )
        .com_regra("C3-07.2"));
    }

    let teto_absoluto = sessao.criado_em.saturating_add(TTL_SESSAO_WEB_ABSOLUTO_S);
    if sessao.expira_em <= sessao.criado_em
        || sessao.expira_em > teto_absoluto
        || sessao.ultimo_uso_em < sessao.criado_em
        || agora_s < sessao.criado_em
        || agora_s < sessao.ultimo_uso_em
    {
        return Err(ErroC3::nao_autenticado(
            "auth.sessao_invalida",
            "Sessão web rejeitada por violação de invariante temporal.",
        )
        .com_regra("C3-07.2"));
    }

    if agora_s >= sessao.expira_em
        || agora_s >= teto_absoluto
        || agora_s.saturating_sub(sessao.ultimo_uso_em) >= TTL_SESSAO_WEB_INATIVIDADE_S
    {
        return Err(
            ErroC3::nao_autenticado("auth.sessao_expirada", "Sessão web expirada.")
                .com_regra("C3-07.2"),
        );
    }

    let deve_atualizar =
        agora_s.saturating_sub(sessao.ultimo_uso_em) >= AMORTIZACAO_ULTIMO_USO_WEB_S;
    let novo_ultimo_uso_em = if deve_atualizar {
        agora_s
    } else {
        sessao.ultimo_uso_em
    };
    let novo_expira_em = if deve_atualizar {
        agora_s
            .saturating_add(TTL_SESSAO_WEB_INATIVIDADE_S)
            .min(teto_absoluto)
    } else {
        sessao.expira_em.min(teto_absoluto)
    };

    Ok(EstadoRenovacaoSessaoWeb {
        deve_atualizar_ultimo_uso: deve_atualizar,
        novo_ultimo_uso_em,
        novo_expira_em,
    })
}

/// Modo de emissão de cookie HTTP (`C3-07.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "modo", rename_all = "snake_case")]
pub enum ModoCookieWeb {
    ProducaoHttps,
    DevHttpLoopback {
        flag_dev_explicita: bool,
        host_loopback: String,
    },
}

fn eh_host_loopback_estrito(host: &str) -> bool {
    let h = host.trim();
    h.eq_ignore_ascii_case("localhost") || h == "127.0.0.1" || h == "::1" || h == "[::1]"
}

fn validar_valor_cookie(valor: &str, exigir_entropia: bool) -> Result<(), ErroC3> {
    if exigir_entropia && valor.len() < MIN_ENTROPIA_SESSAO_WEB_BYTES {
        return Err(ErroC3::invalido(
            "auth.cookie_valor_invalido",
            "Valor de cookie opaco abaixo do mínimo de entropia.",
        )
        .com_regra("C3-07.1"));
    }
    if valor
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b';' || b == b',' || b == b'"' || b == b'\\')
    {
        return Err(ErroC3::invalido(
            "auth.cookie_valor_invalido",
            "Valor de cookie contém caractere proibido.",
        )
        .com_regra("C3-07.1"));
    }
    Ok(())
}

/// Constrói `Set-Cookie` para `__Host-motor_web` (ou `motor_web` exclusivamente sob flag explícita
/// de dev HTTP em loopback local, `C3-07.1`).
pub fn construir_set_cookie_sessao_web(
    valor_opaco: &str,
    max_age_s: u64,
    modo: &ModoCookieWeb,
) -> Result<String, ErroC3> {
    validar_valor_cookie(valor_opaco, true)?;
    let max_age_limitado = max_age_s.min(TTL_SESSAO_WEB_ABSOLUTO_S as u64);
    match modo {
        ModoCookieWeb::ProducaoHttps => Ok(format!(
            "{NOME_COOKIE_SESSAO_WEB_PROD}={valor_opaco}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={max_age_limitado}"
        )),
        ModoCookieWeb::DevHttpLoopback {
            flag_dev_explicita,
            host_loopback,
        } => {
            if !*flag_dev_explicita || !eh_host_loopback_estrito(host_loopback) {
                return Err(ErroC3::proibido(
                    "auth.cookie_dev_proibido",
                    "Cookie sem __Host-/Secure exige flag explícita de desenvolvimento em loopback local.",
                )
                .com_regra("C3-07.1"));
            }
            Ok(format!(
                "{NOME_COOKIE_SESSAO_WEB_DEV}={valor_opaco}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age_limitado}"
            ))
        }
    }
}

/// Constrói `Set-Cookie` de limpeza (`Max-Age=0`) para a sessão web (`C3-16`).
pub fn construir_set_cookie_limpar_sessao_web(modo: &ModoCookieWeb) -> Result<String, ErroC3> {
    match modo {
        ModoCookieWeb::ProducaoHttps => Ok(format!(
            "{NOME_COOKIE_SESSAO_WEB_PROD}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"
        )),
        ModoCookieWeb::DevHttpLoopback {
            flag_dev_explicita,
            host_loopback,
        } => {
            if !*flag_dev_explicita || !eh_host_loopback_estrito(host_loopback) {
                return Err(ErroC3::proibido(
                    "auth.cookie_dev_proibido",
                    "Modo de cookie de desenvolvimento exige flag explícita em loopback local.",
                )
                .com_regra("C3-07.1"));
            }
            Ok(format!(
                "{NOME_COOKIE_SESSAO_WEB_DEV}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
            ))
        }
    }
}

/// Extrai cookie de sessão web recusando permanentemente o cookie legado `motor_sessao` (`401`, `C3-07.5`).
pub fn extrair_cookie_sessao_web(
    cookies: &[(String, String)],
    modo: &ModoCookieWeb,
) -> Result<Option<SegredoTexto>, ErroC3> {
    for (nome, _) in cookies {
        if nome.trim() == NOME_COOKIE_LEGADO {
            return Err(ErroC3::nao_autenticado(
                "auth.cookie_legado_bloqueado",
                "Cookie legado motor_sessao é permanentemente recusado.",
            )
            .com_regra("CM-3.2"));
        }
    }
    let nome_esperado = match modo {
        ModoCookieWeb::ProducaoHttps => NOME_COOKIE_SESSAO_WEB_PROD,
        ModoCookieWeb::DevHttpLoopback {
            flag_dev_explicita: true,
            host_loopback,
        } if eh_host_loopback_estrito(host_loopback) => NOME_COOKIE_SESSAO_WEB_DEV,
        ModoCookieWeb::DevHttpLoopback { .. } => {
            return Err(ErroC3::proibido(
                "auth.cookie_dev_proibido",
                "Configuração inválida de cookie de desenvolvimento fora de loopback.",
            )
            .com_regra("C3-07.1"));
        }
    };
    for (nome, valor) in cookies {
        if nome.trim() == nome_esperado {
            let limpo = valor.trim();
            if !limpo.is_empty() {
                return Ok(Some(SegredoTexto::novo(limpo.to_owned())));
            }
        }
    }
    Ok(None)
}

/// Item `[[token]]` de configuração estática avaliado na subida do `servico` (`C3-07.5` / `CM-3.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenEstaticoConfig {
    pub nome: String,
    pub tipo_ator: TipoAtor,
}

/// Bloqueia subida do `servico` em produção se existir qualquer `[[token]]` com `tipo_ator == pessoa` (`CM-3.1`).
pub fn validar_tokens_estaticos_subida(
    tokens: &[TokenEstaticoConfig],
    modo_producao: bool,
) -> Result<(), ErroC3> {
    if !modo_producao {
        return Ok(());
    }
    for tok in tokens {
        if tok.tipo_ator == TipoAtor::Pessoa {
            return Err(ErroC3::proibido(
                "auth.token_estatico_pessoa_proibido",
                "Token estático [[token]] com tipo_ator=pessoa impede a subida em produção.",
            )
            .com_regra("CM-3.1"));
        }
    }
    Ok(())
}

/// Resposta sanitizada de `GET /api/v1/sessao-web/atual` (`C3-07.3`, zero segredos/hashes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RespostaSessaoWebAtual {
    pub ok: bool,
    pub autenticado: bool,
    pub pessoa: String,
    pub email: String,
    pub nome: String,
    pub papel: PapelContaS4,
    pub escopo_acesso: EscopoAcesso,
    pub modo_auth: String,
    pub dois_passos_ativo: bool,
    pub tem_passkey: bool,
    pub exige_2fa: bool,
    pub areas: Vec<String>,
    pub area_ativa: Option<String>,
    pub capacidades: Vec<String>,
    pub versao_ativos: String,
}

/// Envelope HTTP de entrada para `POST /api/v1/sessao-web/entrar` (`C3-16`).
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeEntrarWeb {
    pub pessoa: String,
    pub senha: SegredoTexto,
    #[serde(default)]
    pub lembrar_aparelho: bool,
    #[serde(default)]
    pub retornar: Option<String>,
}

impl fmt::Debug for EnvelopeEntrarWeb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvelopeEntrarWeb")
            .field("pessoa", &self.pessoa)
            .field("senha", &"[REDACTED]")
            .field("lembrar_aparelho", &self.lembrar_aparelho)
            .field("retornar", &self.retornar)
            .finish()
    }
}

/// Envelope HTTP de entrada para `POST /api/v1/sessao-web/dois-passos/verificar` (`C3-08.2`, `C3-16`).
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeVerificarDoisPassos {
    pub desafio_id: String,
    #[serde(default)]
    pub codigo_totp: Option<SegredoTexto>,
    #[serde(default)]
    pub codigo_recuperacao: Option<SegredoTexto>,
    #[serde(default)]
    pub lembrar_aparelho: bool,
}

impl fmt::Debug for EnvelopeVerificarDoisPassos {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvelopeVerificarDoisPassos")
            .field("desafio_id", &self.desafio_id)
            .field(
                "codigo_totp",
                &self.codigo_totp.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "codigo_recuperacao",
                &self.codigo_recuperacao.as_ref().map(|_| "[REDACTED]"),
            )
            .field("lembrar_aparelho", &self.lembrar_aparelho)
            .finish()
    }
}

/// Envelope HTTP de entrada para `POST /api/v1/sessao-web/recuperar-senha` (`C3-14.2`, `C3-16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeRecuperarSenha {
    pub email: String,
}

/// Envelope HTTP de entrada para `POST /api/v1/sessao-web/redefinir-senha` (`C3-14.3`, `C3-16`).
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeRedefinirSenha {
    pub token: SegredoTexto,
    pub nova_senha: SegredoTexto,
}

impl fmt::Debug for EnvelopeRedefinirSenha {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvelopeRedefinirSenha")
            .field("token", &"[REDACTED]")
            .field("nova_senha", &"[REDACTED]")
            .finish()
    }
}

/// Parâmetros para montagem da resposta de `GET /api/v1/sessao-web/atual` (`C3-07.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DadosSessaoWebAtual<'a> {
    pub conta: &'a EstadoContaAuth,
    pub email: &'a str,
    pub nome: &'a str,
    pub modo_auth: &'a str,
    pub politica_2fa: &'a PoliticaDoisPassos,
    pub areas_disponiveis: Vec<String>,
    pub area_ativa: Option<String>,
    pub capacidades: Vec<String>,
    pub versao_ativos: &'a str,
}

/// Monta a resposta de `GET /api/v1/sessao-web/atual`, garantindo `areas = []` e `area_ativa = null`
/// para `so_apps` (`C3-07.3`).
pub fn montar_resposta_sessao_atual(dados: DadosSessaoWebAtual<'_>) -> RespostaSessaoWebAtual {
    let (areas, area_ativa_efetiva) = if dados.conta.escopo_acesso == EscopoAcesso::SoApps {
        (Vec::new(), None)
    } else {
        (dados.areas_disponiveis, dados.area_ativa)
    };
    RespostaSessaoWebAtual {
        ok: true,
        autenticado: true,
        pessoa: dados.conta.pessoa.clone(),
        email: dados.email.trim().to_ascii_lowercase(),
        nome: dados.nome.trim().to_owned(),
        papel: dados.conta.papel,
        escopo_acesso: dados.conta.escopo_acesso,
        modo_auth: dados.modo_auth.to_owned(),
        dois_passos_ativo: dados.conta.totp_ativo || dados.conta.tem_passkey,
        tem_passkey: dados.conta.tem_passkey,
        exige_2fa: conta_exige_2fa(dados.conta.papel, dados.politica_2fa),
        areas,
        area_ativa: area_ativa_efetiva,
        capacidades: dados.capacidades,
        versao_ativos: dados.versao_ativos.to_owned(),
    }
}

/// Configuração estática de provedor OIDC opcional (`C3-07.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigOidc {
    pub issuer_esperado: String,
    pub client_id: String,
    pub exigir_https_issuer: bool,
}

/// Estado efêmero de uso único de um fluxo OIDC + PKCE `S256` (`C3-07.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoFluxoOidc {
    pub state_hash: String,
    pub nonce_hash: String,
    pub code_challenge_s256: String,
    pub metodo_pkce: String,
    pub criado_em: i64,
    pub expira_em: i64,
    pub consumido: bool,
}

/// Claims estritas recebidas no ID Token OIDC (`C3-07.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimsIdTokenOidc {
    pub iss: String,
    pub aud: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub azp: Option<String>,
    pub sub: String,
    pub email: String,
    pub email_verified: bool,
    pub nonce: String,
    pub exp: i64,
    pub iat: i64,
    #[serde(default)]
    pub nbf: Option<i64>,
}

/// Calcula o desafio PKCE `S256` (`BASE64URL_NO_PAD(SHA-256(code_verifier))`, RFC 7636).
pub fn calcular_pkce_s256(code_verifier: &str) -> Result<String, ErroC3> {
    let bytes = code_verifier.as_bytes();
    if !(43..=128).contains(&bytes.len())
        || !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return Err(ErroC3::nao_autenticado(
            "auth.oidc_pkce_invalido",
            "PKCE code_verifier fora do padrão RFC 7636.",
        )
        .com_regra("C3-07.4"));
    }
    Ok(codificar_base64_url_sem_pad(&sha256(bytes)))
}

/// Valida conclusão de fluxo OIDC com PKCE `S256`, `state`/`nonce` de uso único, `iss`/`aud`/`exp`
/// e vinculação exclusivamente a conta já existente e ativa (`C3-07.4`).
pub fn validar_conclusao_oidc(
    config: &ConfigOidc,
    estado: &mut EstadoFluxoOidc,
    state_recebido: &str,
    code_verifier: &str,
    claims: &ClaimsIdTokenOidc,
    conta_existente_ativa: bool,
    agora_s: i64,
) -> Result<String, ErroC3> {
    if config.exigir_https_issuer && !config.issuer_esperado.starts_with("https://") {
        return Err(
            ErroC3::invalido("auth.oidc_issuer_inseguro", "Issuer OIDC deve usar HTTPS.")
                .com_regra("C3-07.4"),
        );
    }
    if estado.consumido {
        return Err(ErroC3::nao_autenticado(
            "auth.oidc_estado_reutilizado",
            "State/nonce OIDC já consumido.",
        )
        .com_regra("C3-07.4"));
    }
    if estado.expira_em <= estado.criado_em
        || estado.expira_em.saturating_sub(estado.criado_em) > TTL_DESAFIO_PRE_2FA_S
        || agora_s < estado.criado_em
        || agora_s >= estado.expira_em
    {
        return Err(ErroC3::nao_autenticado(
            "auth.oidc_estado_expirado",
            "Fluxo OIDC expirado ou com relógio inválido.",
        )
        .com_regra("C3-07.4"));
    }
    if estado.metodo_pkce != "S256" {
        return Err(ErroC3::nao_autenticado(
            "auth.oidc_pkce_invalido",
            "Fluxo OIDC exige PKCE S256 (plain proibido).",
        )
        .com_regra("C3-07.4"));
    }

    let state_hash_rec = sha256_hex(state_recebido.as_bytes());
    if !igualdade_tempo_constante(state_hash_rec.as_bytes(), estado.state_hash.as_bytes()) {
        return Err(ErroC3::nao_autenticado(
            "auth.oidc_state_invalido",
            "Parâmetro state OIDC divergente.",
        )
        .com_regra("C3-07.4"));
    }
    // Consome state/nonce atomicamente assim que o state válido é localizado,
    // impedindo replay mesmo em caso de falha nas validações seguintes (`C3-07.4`).
    estado.consumido = true;

    let challenge_calculado = calcular_pkce_s256(code_verifier)?;
    if !igualdade_tempo_constante(
        challenge_calculado.as_bytes(),
        estado.code_challenge_s256.as_bytes(),
    ) {
        return Err(ErroC3::nao_autenticado(
            "auth.oidc_pkce_invalido",
            "Verificação PKCE S256 falhou.",
        )
        .com_regra("C3-07.4"));
    }

    let nonce_hash_rec = sha256_hex(claims.nonce.as_bytes());
    if !igualdade_tempo_constante(nonce_hash_rec.as_bytes(), estado.nonce_hash.as_bytes()) {
        return Err(ErroC3::nao_autenticado(
            "auth.oidc_nonce_invalido",
            "Claim nonce do ID Token OIDC divergente.",
        )
        .com_regra("C3-07.4"));
    }

    if claims.iss != config.issuer_esperado {
        return Err(ErroC3::nao_autenticado(
            "auth.oidc_iss_invalido",
            "Claim iss do ID Token OIDC não corresponde ao provedor configurado.",
        )
        .com_regra("C3-07.4"));
    }
    if !claims.aud.iter().any(|a| a == &config.client_id) {
        return Err(ErroC3::nao_autenticado(
            "auth.oidc_aud_invalido",
            "Claim aud do ID Token OIDC não contém o client_id configurado.",
        )
        .com_regra("C3-07.4"));
    }
    if claims.aud.len() > 1 {
        let azp_ok = claims.azp.as_deref().is_some_and(|azp| {
            igualdade_tempo_constante(azp.as_bytes(), config.client_id.as_bytes())
        });
        if !azp_ok {
            return Err(ErroC3::nao_autenticado(
                "auth.oidc_azp_invalido",
                "ID Token OIDC com múltiplas audiências exige claim azp igual ao client_id.",
            )
            .com_regra("C3-07.4"));
        }
    } else if let Some(ref azp) = claims.azp
        && !igualdade_tempo_constante(azp.as_bytes(), config.client_id.as_bytes())
    {
        return Err(ErroC3::nao_autenticado(
            "auth.oidc_azp_invalido",
            "Claim azp do ID Token OIDC diverge do client_id configurado.",
        )
        .com_regra("C3-07.4"));
    }
    if claims.exp <= agora_s || claims.iat > agora_s.saturating_add(SKEW_MAX_OIDC_S) {
        return Err(ErroC3::nao_autenticado(
            "auth.oidc_token_expirado",
            "ID Token OIDC expirado ou emitido no futuro.",
        )
        .com_regra("C3-07.4"));
    }
    if let Some(nbf) = claims.nbf
        && nbf > agora_s.saturating_add(SKEW_MAX_OIDC_S)
    {
        return Err(ErroC3::nao_autenticado(
            "auth.oidc_token_expirado",
            "ID Token OIDC ainda não é válido (nbf).",
        )
        .com_regra("C3-07.4"));
    }
    if !claims.email_verified {
        return Err(ErroC3::proibido(
            "auth.oidc_email_nao_verificado",
            "Provedor OIDC não confirmou verificação do e-mail.",
        )
        .com_regra("C3-07.4"));
    }

    let email_norm = validar_email(&claims.email)?;

    if !conta_existente_ativa {
        return Err(ErroC3::proibido(
            "auth.oidc_conta_inexistente",
            "OIDC vincula apenas a conta já existente e ativa (nunca cria conta sem convite).",
        )
        .com_regra("C3-07.4"));
    }

    Ok(email_norm)
}

// =========================================================================
// C3-08 — Fluxo Pré-2FA Compartilhado (`auth_desafios`) + `primeira-entrada`
// =========================================================================

/// Tipo de desafio pré-2FA compartilhado entre Web e `primeira-entrada` (`C3-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoDesafioPre2fa {
    Pre2faWeb,
    Pre2faPrimeiraEntrada,
}

/// Estado do ciclo de vida de `auth_desafios` (`C3-08` / `C3-40`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoDesafioAuth {
    Aberto,
    Consumido,
    Queimado,
    Expirado,
}

/// Métodos de segundo fator anunciados no desafio pré-2FA (`C3-08.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetodoPre2fa {
    Totp,
    Recuperacao,
    Passkey,
}

/// Desafio pré-2FA persistido em `auth_desafios` com vínculo estrito `(pessoa, origem_http, ip_prefixo)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesafioPre2fa {
    pub id: String,
    pub tipo: TipoDesafioPre2fa,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pessoa: Option<String>,
    pub origem_http: String,
    pub ip_prefixo: String,
    pub tentativas: u8,
    pub estado: EstadoDesafioAuth,
    pub criado_em: i64,
    pub expira_em: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumido_em: Option<i64>,
}

/// Resposta pública uniforme ao abrir um desafio pré-2FA (`C3-08.1`, `C3-08.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RespostaDesafioPre2fa {
    pub ok: bool,
    pub requer_dois_passos: bool,
    pub desafio_id: String,
    pub expira_em: i64,
    pub metodos: Vec<MetodoPre2fa>,
}

/// Cria desafio pré-2FA com `TTL = 300 s`, vínculo estrito e resposta pública uniforme (`C3-08`).
pub fn criar_desafio_pre_2fa(
    id_opaco: impl Into<String>,
    tipo: TipoDesafioPre2fa,
    pessoa: Option<&str>,
    origem_http: &str,
    ip_prefixo: &str,
    metodos: Vec<MetodoPre2fa>,
    agora_s: i64,
) -> Result<(DesafioPre2fa, RespostaDesafioPre2fa), ErroC3> {
    let id = id_opaco.into();
    if id.len() < MIN_LEN_DESAFIO_ID || id.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(ErroC3::invalido(
            "auth.desafio_id_invalido",
            "Identificador do desafio pré-2FA deve ter ao menos 128 bits (>= 32 caracteres).",
        )
        .com_regra("C3-08.1"));
    }
    if tipo == TipoDesafioPre2fa::Pre2faWeb && pessoa.map(str::trim).unwrap_or("").is_empty() {
        return Err(ErroC3::invalido(
            "auth.desafio_pessoa_obrigatoria",
            "Desafio pre_2fa_web exige pessoa vinculada.",
        )
        .com_regra("C3-08.1"));
    }
    let origem = origem_http.trim().to_owned();
    let ip = ip_prefixo.trim().to_owned();
    if origem.is_empty() || ip.is_empty() {
        return Err(ErroC3::invalido(
            "auth.desafio_vinculo_invalido",
            "Desafio pré-2FA exige origem_http e ip_prefixo.",
        )
        .com_regra("C3-08.1"));
    }
    let expira_em = agora_s.saturating_add(TTL_DESAFIO_PRE_2FA_S);
    let desafio = DesafioPre2fa {
        id: id.clone(),
        tipo,
        pessoa: pessoa
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty()),
        origem_http: origem,
        ip_prefixo: ip,
        tentativas: 0,
        estado: EstadoDesafioAuth::Aberto,
        criado_em: agora_s,
        expira_em,
        consumido_em: None,
    };
    let resposta = RespostaDesafioPre2fa {
        ok: true,
        requer_dois_passos: true,
        desafio_id: id,
        expira_em,
        metodos,
    };
    Ok((desafio, resposta))
}

/// Verifica vínculo `(pessoa, origem_http, ip_prefixo)`, TTL `300 s` fail-closed, queima atômica na
/// 5ª falha e consumo único CAS de um desafio pré-2FA (`C3-08.2`).
pub fn verificar_e_consumir_desafio_pre_2fa(
    desafio: &mut DesafioPre2fa,
    pessoa_esperada: Option<&str>,
    origem_http: &str,
    ip_prefixo: &str,
    fator_valido: bool,
    agora_s: i64,
) -> Result<(), ErroC3> {
    if desafio.estado != EstadoDesafioAuth::Aberto {
        return Err(erro_credenciais_invalidas());
    }
    if desafio.expira_em <= desafio.criado_em
        || desafio.expira_em.saturating_sub(desafio.criado_em) > TTL_DESAFIO_PRE_2FA_S
        || agora_s < desafio.criado_em
    {
        return Err(erro_credenciais_invalidas());
    }
    if agora_s >= desafio.expira_em {
        desafio.estado = EstadoDesafioAuth::Expirado;
        return Err(erro_credenciais_invalidas());
    }

    let origem_ok = desafio.origem_http == origem_http.trim();
    let ip_ok = desafio.ip_prefixo == ip_prefixo.trim();
    let pessoa_ok = match (&desafio.pessoa, pessoa_esperada) {
        (Some(p_des), Some(p_esp)) => p_des.eq_ignore_ascii_case(p_esp.trim()),
        (Some(_), None) | (None, None) => true,
        (None, Some(_)) => false,
    };
    if !origem_ok || !ip_ok || !pessoa_ok {
        return Err(erro_credenciais_invalidas());
    }

    if !fator_valido {
        desafio.tentativas = desafio.tentativas.saturating_add(1);
        if desafio.tentativas >= MAX_FALHAS_DESAFIO_PRE_2FA {
            desafio.estado = EstadoDesafioAuth::Queimado;
        }
        return Err(erro_credenciais_invalidas());
    }

    // Consumo único CAS
    desafio.estado = EstadoDesafioAuth::Consumido;
    desafio.consumido_em = Some(agora_s);
    Ok(())
}

/// Entrada da etapa 2 de `primeira-entrada` (`POST /api/v1/aparelhos/dois-passos`, `C3-08.3` / `M-25`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntradaPrimeiraEntradaPasso2 {
    pub origem_http: String,
    pub ip_prefixo: String,
    pub senha_valida: bool,
    pub conta_existe_e_ativa: bool,
    pub totp_ativo: bool,
    pub totp_valido: bool,
    pub aparelhos_ativos_qtd: usize,
    pub passkeys_ativas_qtd: usize,
    pub agora_s: i64,
}

/// Decisão positiva de `primeira-entrada` elegível (`C3-08.3`): cria aparelho estritamente `leitura`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisaoPrimeiraEntrada {
    pub escopo_aparelho_criado: EscopoAparelho,
    pub emitir_aviso_sino: bool,
}

/// Avalia `primeira-entrada` mantendo estritamente a ordem anti-oráculo (`CM-9.6` / `M-25`):
/// - Antes dos 2 fatores corretos (senha + TOTP), toda falha devolve `401 auth.credenciais_invalidas`;
/// - `403 auth.primeira_entrada_inelegivel` sai **somente após** senha e TOTP válidos;
/// - Se elegível (0 aparelhos e 0 Passkeys), cria aparelho estritamente em `EscopoAparelho::Leitura`.
pub fn avaliar_primeira_entrada_passo2(
    desafio: &mut DesafioPre2fa,
    entrada: &EntradaPrimeiraEntradaPasso2,
) -> Result<DecisaoPrimeiraEntrada, ErroC3> {
    if desafio.tipo != TipoDesafioPre2fa::Pre2faPrimeiraEntrada {
        return Err(erro_credenciais_invalidas());
    }
    let dois_fatores_ok = entrada.senha_valida
        && entrada.conta_existe_e_ativa
        && entrada.totp_ativo
        && entrada.totp_valido;

    verificar_e_consumir_desafio_pre_2fa(
        desafio,
        None,
        &entrada.origem_http,
        &entrada.ip_prefixo,
        dois_fatores_ok,
        entrada.agora_s,
    )?;

    if entrada.aparelhos_ativos_qtd > 0 || entrada.passkeys_ativas_qtd > 0 {
        return Err(ErroC3::proibido(
            "auth.primeira_entrada_inelegivel",
            "Conta já possui aparelho pareado ou Passkey; use o pareamento pela tela confiável.",
        )
        .com_regra("C3-08.3"));
    }

    Ok(DecisaoPrimeiraEntrada {
        escopo_aparelho_criado: EscopoAparelho::Leitura,
        emitir_aviso_sino: true,
    })
}

// =========================================================================
// C3-09 — TOTP RFC 6238, Anti-Replay, Cofre `v2:`, Política e Aparelho Lembrado
// =========================================================================

/// Política global de 2FA e aparelho lembrado (`auth_instalacao_estado`, `C3-09.4`, `C3-09.5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoliticaDoisPassos {
    pub exigir_2fa_admin: bool,
    pub exigir_2fa_equipe: bool,
    pub permitir_lembrar_aparelho_admin: bool,
}

impl Default for PoliticaDoisPassos {
    fn default() -> Self {
        Self {
            exigir_2fa_admin: true,
            exigir_2fa_equipe: false,
            permitir_lembrar_aparelho_admin: false,
        }
    }
}

/// Retorna `true` se a política global exige 2FA para uma conta com este papel (`C3-09.5`).
pub const fn conta_exige_2fa(papel: PapelContaS4, politica: &PoliticaDoisPassos) -> bool {
    (matches!(papel, PapelContaS4::Administrador) && politica.exigir_2fa_admin)
        || politica.exigir_2fa_equipe
}

/// Gera TOTP RFC 6238 (HMAC-SHA1) com passo e quantidade de dígitos configuráveis (`6..=8`),
/// permitindo aferir os vetores oficiais de 8 dígitos da RFC 6238 Appendix B e os 6 dígitos de `C3-09.1`.
pub fn gerar_totp_digitos(
    segredo_bytes: &[u8],
    unix_s: i64,
    passo_s: i64,
    digitos: u32,
) -> Result<String, ErroC3> {
    if segredo_bytes.is_empty() || unix_s < 0 || passo_s <= 0 || !(6..=8).contains(&digitos) {
        return Err(ErroC3::invalido(
            "totp.parametros_invalidos",
            "Parâmetros inválidos para geração TOTP RFC 6238.",
        )
        .com_regra("C3-09.1"));
    }
    let passo = (unix_s / passo_s) as u64;
    Ok(hotp_sha1_passo(segredo_bytes, passo, digitos))
}

fn hotp_sha1_passo(segredo_bytes: &[u8], passo: u64, digitos: u32) -> String {
    let digest = Zeroizing::new(hmac_sha1(segredo_bytes, &passo.to_be_bytes()));
    let offset = (digest[19] & 0x0f) as usize;
    let bin_code = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    let modulo = 10u32.pow(digitos);
    let otp = bin_code % modulo;
    format!("{otp:0>largura$}", largura = digitos as usize)
}

/// Gera código TOTP normativo `C3-09.1` (`6` dígitos, passo `30 s`, HMAC-SHA1) a partir de segredo Base32.
pub fn gerar_totp_c3(segredo_b32: &str, unix_s: i64) -> Result<String, ErroC3> {
    let bytes = Zeroizing::new(decodificar_base32_rfc4648(segredo_b32)?);
    if bytes.len() < TOTP_SEGREDO_BYTES {
        return Err(ErroC3::invalido(
            "totp.segredo_curto",
            "Segredo TOTP deve ter ao menos 160 bits (20 bytes).",
        )
        .com_regra("C3-09.1"));
    }
    gerar_totp_digitos(bytes.as_slice(), unix_s, TOTP_PASSO_S, TOTP_DIGITOS)
}

/// Verifica código TOTP de `6` dígitos na janela `±1` passo (`30 s`) em tempo constante e impõe
/// **anti-replay estrito** (`passo_casado > totp_ultimo_passo`, `C3-09.3`).
pub fn verificar_totp_com_anti_replay(
    segredo_b32: &str,
    codigo_fornecido: &str,
    unix_s: i64,
    totp_ultimo_passo: Option<i64>,
) -> Result<i64, ErroC3> {
    if unix_s < 0 {
        return Err(erro_credenciais_invalidas());
    }
    let codigo_limpo = codigo_fornecido.trim();
    if codigo_limpo.len() != TOTP_DIGITOS as usize
        || !codigo_limpo.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(erro_credenciais_invalidas());
    }
    let segredo_bytes = Zeroizing::new(decodificar_base32_rfc4648(segredo_b32)?);
    if segredo_bytes.len() < TOTP_SEGREDO_BYTES {
        return Err(ErroC3::invalido(
            "totp.segredo_curto",
            "Segredo TOTP deve ter ao menos 160 bits.",
        )
        .com_regra("C3-09.1"));
    }

    let passo_atual = unix_s / TOTP_PASSO_S;
    let mut passo_casado: Option<i64> = None;

    // Avalia os 3 passos (-1, 0, +1) sem curto-circuito para não vazar deslocamento por tempo.
    for deslocamento in -TOTP_JANELA_PASSOS..=TOTP_JANELA_PASSOS {
        let candidato = passo_atual.saturating_add(deslocamento);
        if candidato < 0 {
            continue;
        }
        let esperado = Zeroizing::new(hotp_sha1_passo(
            segredo_bytes.as_slice(),
            candidato as u64,
            TOTP_DIGITOS,
        ));
        if igualdade_tempo_constante(codigo_limpo.as_bytes(), esperado.as_bytes())
            && passo_casado.is_none()
        {
            passo_casado = Some(candidato);
        }
    }

    let Some(casado) = passo_casado else {
        return Err(erro_credenciais_invalidas());
    };

    if let Some(ultimo) = totp_ultimo_passo
        && casado <= ultimo
    {
        return Err(ErroC3::nao_autenticado(
            "totp.replay_bloqueado",
            "Código TOTP já utilizado ou de passo anterior recusado (anti-replay).",
        )
        .com_regra("C3-09.3"));
    }

    Ok(casado)
}

/// Escopo canônico do `Cofre` para cifragem `v2:` do segredo TOTP da conta (`C3-09.2`).
pub fn escopo_cofre_totp(pessoa: &str) -> EscopoCofre {
    EscopoCofre::Personalizado {
        escopo: "totp".to_owned(),
        id: pessoa.trim().to_ascii_lowercase(),
    }
}

/// Cifra segredo TOTP Base32 no formato `v2:` vinculado à conta via `Cofre` (`R13`, `C3-09.2`).
pub fn cifrar_segredo_totp(
    cofre: &Cofre,
    pessoa: &str,
    segredo_b32: &str,
) -> Result<String, ErroC3> {
    let dec = Zeroizing::new(decodificar_base32_rfc4648(segredo_b32)?);
    if dec.len() < TOTP_SEGREDO_BYTES {
        return Err(ErroC3::invalido(
            "totp.segredo_curto",
            "Segredo TOTP deve ter ao menos 160 bits.",
        )
        .com_regra("C3-09.1"));
    }
    cofre
        .cifrar_no_escopo(&escopo_cofre_totp(pessoa), segredo_b32.trim())
        .map_err(|_| {
            ErroC3::indisponivel(
                "totp.cofre_indisponivel",
                "Falha ao cifrar segredo TOTP no cofre.",
            )
            .com_regra("C3-09.2")
        })
}

/// Decifra segredo TOTP exclusivamente no escopo `("totp", pessoa)` em formato `v2:` (`C3-09.2`).
pub fn decifrar_segredo_totp(
    cofre: &Cofre,
    pessoa: &str,
    cifrado: &str,
) -> Result<SegredoTexto, ErroC3> {
    if !cifrado.starts_with("v2:") {
        return Err(ErroC3::invalido(
            "totp.cifragem_invalida",
            "Segredo TOTP deve estar cifrado no formato v2:.",
        )
        .com_regra("C3-09.2"));
    }
    cofre
        .abrir_no_escopo(&escopo_cofre_totp(pessoa), cifrado)
        .map(SegredoTexto::novo)
        .ok_or_else(|| {
            ErroC3::nao_autenticado(
                "totp.decifragem_falhou",
                "Não foi possível abrir o segredo TOTP para esta conta.",
            )
            .com_regra("C3-09.2")
        })
}

fn percent_encode_rfc3986(texto: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(texto.len());
    for b in texto.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Constrói URI `otpauth://totp/...` seguro escapando rótulo e emissor (`C3-09.4`).
pub fn gerar_otpauth_uri(
    emissor: &str,
    conta: &str,
    segredo_b32: &str,
) -> Result<SegredoTexto, ErroC3> {
    let em = emissor.trim();
    let ct = conta.trim();
    if em.is_empty()
        || ct.is_empty()
        || contem_caracteres_controle_ou_m73(em)
        || contem_caracteres_controle_ou_m73(ct)
    {
        return Err(ErroC3::invalido(
            "totp.otpauth_invalido",
            "Emissor e conta do otpauth:// devem ser não vazios e sem caracteres de controle.",
        )
        .com_regra("C3-09.4"));
    }
    let dec = Zeroizing::new(decodificar_base32_rfc4648(segredo_b32)?);
    if dec.len() < TOTP_SEGREDO_BYTES {
        return Err(ErroC3::invalido(
            "totp.segredo_curto",
            "Segredo TOTP deve ter ao menos 160 bits.",
        )
        .com_regra("C3-09.1"));
    }
    let em_enc = percent_encode_rfc3986(em);
    let ct_enc = percent_encode_rfc3986(ct);
    let seg_norm = Zeroizing::new(segredo_b32.trim().to_ascii_uppercase());
    Ok(SegredoTexto::novo(format!(
        "otpauth://totp/{em_enc}:{ct_enc}?secret={}&issuer={em_enc}&algorithm=SHA1&digits={TOTP_DIGITOS}&period={TOTP_PASSO_S}",
        seg_norm.as_str()
    )))
}

/// Resultado de `POST /api/v1/config/conta/dois-passos/iniciar` (`C3-09.4`).
#[derive(Clone)]
pub struct TotpPendenteIniciado {
    pub otpauth_uri: SegredoTexto,
    pub segredo_manual: SegredoTexto,
    pub totp_pendente_enc: String,
    pub criado_em: i64,
    pub expira_em: i64,
}

impl fmt::Debug for TotpPendenteIniciado {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpPendenteIniciado")
            .field("otpauth_uri", &"[REDACTED]")
            .field("segredo_manual", &"[REDACTED]")
            .field("totp_pendente_enc", &"[REDACTED]")
            .field("criado_em", &self.criado_em)
            .field("expira_em", &self.expira_em)
            .finish()
    }
}

/// Inicia ativação/reconfiguração TOTP a partir de `20 bytes` de segredo (`160 bits`, `C3-09.4`).
pub fn iniciar_ativacao_totp_com_segredo(
    cofre: &Cofre,
    pessoa: &str,
    emissor: &str,
    segredo_20b: &[u8; TOTP_SEGREDO_BYTES],
    ja_tem_fator_ativo: bool,
    titular_reauth_validado: bool,
    agora_s: i64,
) -> Result<TotpPendenteIniciado, ErroC3> {
    if ja_tem_fator_ativo && !titular_reauth_validado {
        return Err(ErroC3::proibido(
            "auth.reauth_titular_obrigatoria",
            "Reconfigurar 2FA já ativo exige reautenticação pessoal do titular.",
        )
        .com_regra("C3-09.4"));
    }
    let segredo_b32 = codificar_base32_rfc4648(segredo_20b);
    let totp_pendente_enc = cifrar_segredo_totp(cofre, pessoa, &segredo_b32)?;
    let otpauth_uri = gerar_otpauth_uri(emissor, pessoa, &segredo_b32)?;
    Ok(TotpPendenteIniciado {
        otpauth_uri,
        segredo_manual: SegredoTexto::novo(segredo_b32),
        totp_pendente_enc,
        criado_em: agora_s,
        expira_em: agora_s.saturating_add(TTL_TOTP_PENDENTE_S),
    })
}

/// Efeitos de domínio da confirmação de TOTP (`C3-09.4` / `CM-15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EfeitoConfirmacaoTotp {
    pub totp_ultimo_passo: i64,
    pub incrementar_versao_seguranca: bool,
    pub revogar_aparelhos_lembrados: bool,
    pub disparar_cascata_cm15: bool,
    pub rotacionar_cookie_sessao_atual: bool,
    pub gravar_diario_a5_alterar_2fa: bool,
}

/// Confirma ativação/reconfiguração de TOTP pendente (verificando `TTL <= 10 min` fail-closed,
/// código contra segredo decifrado e regras de cascata `CM-15`, `C3-09.4`).
pub fn confirmar_ativacao_totp(
    cofre: &Cofre,
    pessoa: &str,
    pendente_enc: &str,
    pendente_criado_em: i64,
    pendente_expira_em: i64,
    codigo_totp: &str,
    contexto: &ContextoConfirmacaoTotp,
) -> Result<EfeitoConfirmacaoTotp, ErroC3> {
    if pendente_expira_em <= pendente_criado_em
        || pendente_expira_em.saturating_sub(pendente_criado_em) > TTL_TOTP_PENDENTE_S
        || contexto.agora_s < pendente_criado_em
        || contexto.agora_s >= pendente_expira_em
    {
        return Err(ErroC3::nao_autenticado(
            "totp.ativacao_expirada",
            "Segredo TOTP pendente expirado ou inválido.",
        )
        .com_regra("C3-09.4"));
    }
    let segredo = decifrar_segredo_totp(cofre, pessoa, pendente_enc)?;
    let ultimo_passo_previo = if contexto.totp_ja_estava_ativo {
        contexto.totp_ultimo_passo_anterior
    } else {
        None
    };
    let passo_casado = verificar_totp_com_anti_replay(
        segredo.expor(),
        codigo_totp,
        contexto.agora_s,
        ultimo_passo_previo,
    )?;

    let precisa_cascata =
        contexto.totp_ja_estava_ativo || contexto.existem_outras_sessoes_ou_aparelhos_sem_2fa;
    Ok(EfeitoConfirmacaoTotp {
        totp_ultimo_passo: passo_casado,
        incrementar_versao_seguranca: precisa_cascata,
        revogar_aparelhos_lembrados: precisa_cascata,
        disparar_cascata_cm15: precisa_cascata,
        rotacionar_cookie_sessao_atual: precisa_cascata,
        gravar_diario_a5_alterar_2fa: true,
    })
}

/// Contexto para confirmação de ativação/reconfiguração TOTP (`C3-09.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextoConfirmacaoTotp {
    pub totp_ja_estava_ativo: bool,
    pub totp_ultimo_passo_anterior: Option<i64>,
    pub existem_outras_sessoes_ou_aparelhos_sem_2fa: bool,
    pub agora_s: i64,
}

/// Efeitos de domínio da desativação de TOTP (`C3-09.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EfeitoDesativacaoTotp {
    pub limpar_totp: bool,
    pub revogar_codigos_recuperacao: bool,
    pub revogar_aparelhos_lembrados: bool,
    pub incrementar_versao_seguranca: bool,
    pub disparar_cascata_cm15: bool,
    pub gravar_diario_a5_alterar_2fa: bool,
}

/// Valida desativação de TOTP: exige reauth do titular + código TOTP atual e recusa com
/// `409 auth.ultimo_fator_obrigatorio` se a política exigir 2FA e não restar Passkey ativa (`C3-09.4`).
pub fn validar_desativacao_totp(
    papel: PapelContaS4,
    politica: &PoliticaDoisPassos,
    tem_passkey_ativa: bool,
    titular_reauth_validado: bool,
    totp_atual_valido: bool,
) -> Result<EfeitoDesativacaoTotp, ErroC3> {
    if !titular_reauth_validado {
        return Err(ErroC3::proibido(
            "auth.reauth_titular_obrigatoria",
            "Desativar TOTP exige reautenticação pessoal do titular.",
        )
        .com_regra("C3-09.4"));
    }
    if !totp_atual_valido {
        return Err(erro_credenciais_invalidas());
    }
    if conta_exige_2fa(papel, politica) && !tem_passkey_ativa {
        return Err(ErroC3::conflito(
            "auth.ultimo_fator_obrigatorio",
            "Não é possível desativar o último segundo fator enquanto 2FA for obrigatório para a conta.",
        )
        .com_regra("C3-09.4"));
    }
    Ok(EfeitoDesativacaoTotp {
        limpar_totp: true,
        revogar_codigos_recuperacao: true,
        revogar_aparelhos_lembrados: true,
        incrementar_versao_seguranca: true,
        disparar_cascata_cm15: true,
        gravar_diario_a5_alterar_2fa: true,
    })
}

/// Valida ativação de `exigir_2fa_equipe = 1`: recusa com `409` se o admin não tiver 2FA próprio (`C3-09.5`).
pub fn validar_ativar_exigir_2fa_equipe(
    admin_totp_ativo: bool,
    admin_tem_passkey: bool,
) -> Result<(), ErroC3> {
    if !admin_totp_ativo && !admin_tem_passkey {
        return Err(ErroC3::conflito(
            "auth.admin_sem_2fa_proprio",
            "Administrador precisa ter TOTP ou Passkey ativos antes de ligar exigir_2fa_equipe.",
        )
        .com_regra("C3-09.5"));
    }
    Ok(())
}

/// Finalidade para a qual um cookie de aparelho lembrado `__Host-motor_mfa_trust` está sendo testado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinalidadeMfaTrust {
    LoginWeb,
    AdminNivel3,
    TitularReauth,
    PareamentoAparelho,
}

/// Registro de aparelho lembrado (`auth_aparelhos_confiaveis`, `C3-09.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistroAparelhoLembrado {
    pub token_hash: String,
    pub pessoa: String,
    pub versao_seguranca: u64,
    pub epoca_seguranca_global: u64,
    pub ua_resumo: String,
    pub criado_em: i64,
    pub expira_em: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revogado_em: Option<i64>,
}

/// Resultado do registro de um novo aparelho lembrado (com eventuais hashes despejados acima de `10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoRegistroAparelhoLembrado {
    pub registro: RegistroAparelhoLembrado,
    pub despejados_token_hashes: Vec<String>,
    pub set_cookie: String,
}

/// Verifica se a política permite aparelho lembrado para este papel (`administrador` desligado por padrão).
pub const fn pode_lembrar_aparelho(papel: PapelContaS4, politica: &PoliticaDoisPassos) -> bool {
    match papel {
        PapelContaS4::Administrador => politica.permitir_lembrar_aparelho_admin,
        PapelContaS4::Usuario => true,
    }
}

/// Parâmetros para registrar um aparelho lembrado (`__Host-motor_mfa_trust`, `30 d`, máx. `10`, `C3-09.4`).
#[derive(Clone)]
pub struct ParametrosAparelhoLembrado {
    pub token_opaco: SegredoTexto,
    pub pessoa: String,
    pub papel: PapelContaS4,
    pub versao_seguranca: u64,
    pub epoca_seguranca_global: u64,
    pub ua_resumo: String,
    pub modo_cookie: ModoCookieWeb,
    pub agora_s: i64,
}

impl fmt::Debug for ParametrosAparelhoLembrado {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParametrosAparelhoLembrado")
            .field("token_opaco", &"[REDACTED]")
            .field("pessoa", &self.pessoa)
            .field("papel", &self.papel)
            .field("versao_seguranca", &self.versao_seguranca)
            .field("epoca_seguranca_global", &self.epoca_seguranca_global)
            .field("agora_s", &self.agora_s)
            .finish()
    }
}

/// Registra novo aparelho lembrado respeitando política de admin e teto de `10` por conta (despejando o mais antigo).
pub fn registrar_aparelho_lembrado(
    ativos: &mut Vec<RegistroAparelhoLembrado>,
    politica: &PoliticaDoisPassos,
    params: &ParametrosAparelhoLembrado,
) -> Result<ResultadoRegistroAparelhoLembrado, ErroC3> {
    if !pode_lembrar_aparelho(params.papel, politica) {
        return Err(ErroC3::proibido(
            "auth.lembrar_aparelho_proibido_admin",
            "Aparelho lembrado está desabilitado para administradores pela política atual.",
        )
        .com_regra("C3-09.4"));
    }
    validar_valor_cookie(params.token_opaco.expor(), true)?;

    // Poda revogados e expirados (fail-closed: timestamps futuros permanecem ativos).
    ativos.retain(|r| {
        r.revogado_em.is_none() && (r.criado_em > params.agora_s || r.expira_em > params.agora_s)
    });

    let mut despejados = Vec::new();
    while ativos.len() >= MAX_APARELHOS_LEMBRADOS_POR_CONTA {
        if let Some((idx_mais_antigo, _)) = ativos
            .iter()
            .enumerate()
            .min_by_key(|(_, r)| (r.criado_em, r.token_hash.as_str()))
        {
            let removido = ativos.remove(idx_mais_antigo);
            despejados.push(removido.token_hash);
        } else {
            break;
        }
    }

    let registro = RegistroAparelhoLembrado {
        token_hash: sha256_hex(params.token_opaco.expor().as_bytes()),
        pessoa: params.pessoa.trim().to_ascii_lowercase(),
        versao_seguranca: params.versao_seguranca,
        epoca_seguranca_global: params.epoca_seguranca_global,
        ua_resumo: params.ua_resumo.chars().take(120).collect(),
        criado_em: params.agora_s,
        expira_em: params.agora_s.saturating_add(TTL_APARELHO_LEMBRADO_S),
        revogado_em: None,
    };

    let set_cookie =
        construir_set_cookie_mfa_trust(params.token_opaco.expor(), &params.modo_cookie)?;
    ativos.push(registro.clone());

    Ok(ResultadoRegistroAparelhoLembrado {
        registro,
        despejados_token_hashes: despejados,
        set_cookie,
    })
}

/// Constrói `Set-Cookie` para `__Host-motor_mfa_trust` (`30 d`, `C3-09.4`).
pub fn construir_set_cookie_mfa_trust(
    valor_opaco: &str,
    modo: &ModoCookieWeb,
) -> Result<String, ErroC3> {
    validar_valor_cookie(valor_opaco, true)?;
    match modo {
        ModoCookieWeb::ProducaoHttps => Ok(format!(
            "{NOME_COOKIE_MFA_TRUST_PROD}={valor_opaco}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={TTL_APARELHO_LEMBRADO_S}"
        )),
        ModoCookieWeb::DevHttpLoopback {
            flag_dev_explicita,
            host_loopback,
        } => {
            if !*flag_dev_explicita || !eh_host_loopback_estrito(host_loopback) {
                return Err(ErroC3::proibido(
                    "auth.cookie_dev_proibido",
                    "Cookie de desenvolvimento exige flag explícita em loopback local.",
                )
                .com_regra("C3-09.4"));
            }
            Ok(format!(
                "{NOME_COOKIE_MFA_TRUST_DEV}={valor_opaco}; HttpOnly; SameSite=Strict; Path=/; Max-Age={TTL_APARELHO_LEMBRADO_S}"
            ))
        }
    }
}

/// Valida um registro de aparelho lembrado. **Jamais** dispensa Nível 3, reauth do titular ou pareamento (`C3-09.4`).
pub fn validar_aparelho_lembrado(
    registro: &RegistroAparelhoLembrado,
    conta: &EstadoContaAuth,
    politica: &PoliticaDoisPassos,
    epoca_global_atual: u64,
    finalidade: FinalidadeMfaTrust,
    agora_s: i64,
) -> Result<(), ErroC3> {
    if finalidade != FinalidadeMfaTrust::LoginWeb {
        return Err(ErroC3::proibido(
            "auth.aparelho_lembrado_nao_dispensa",
            "Aparelho lembrado jamais dispensa Nível 3, reautenticação do titular ou pareamento.",
        )
        .com_regra("C3-09.4"));
    }
    if !pode_lembrar_aparelho(conta.papel, politica) {
        return Err(ErroC3::proibido(
            "auth.lembrar_aparelho_proibido_admin",
            "Aparelho lembrado desabilitado para administradores.",
        )
        .com_regra("C3-09.4"));
    }
    if registro.revogado_em.is_some()
        || !registro.pessoa.eq_ignore_ascii_case(&conta.pessoa)
        || registro.versao_seguranca != conta.versao_seguranca
        || registro.epoca_seguranca_global != epoca_global_atual
        || conta.epoca_seguranca_global != epoca_global_atual
        || registro.expira_em <= registro.criado_em
        || registro.expira_em.saturating_sub(registro.criado_em) > TTL_APARELHO_LEMBRADO_S
        || agora_s < registro.criado_em
        || agora_s >= registro.expira_em
    {
        return Err(ErroC3::nao_autenticado(
            "auth.aparelho_lembrado_invalido",
            "Aparelho lembrado expirado ou revogado.",
        )
        .com_regra("C3-09.4"));
    }
    Ok(())
}

// =========================================================================
// C3-10 — Códigos de Recuperação Descartáveis (Crockford Base32, 80 bits, HKDF-SHA256)
// =========================================================================

/// Registro persistido em `auth_codigos_recuperacao` (zero texto claro, `C3-10.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodigoRecuperacaoArmazenado {
    pub id: u64,
    pub pessoa: String,
    pub lote_id: String,
    pub sal_b64: String,
    pub codigo_hash: String,
    pub criado_em: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usado_em: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revogado_em: Option<i64>,
}

/// Lote gerado: exibe os códigos em claro uma única vez (`Debug` redigido) e entrega os hashes para persistência.
#[derive(Clone)]
pub struct LoteCodigosRecuperacao {
    pub lote_id: String,
    pub codigos_exibir_uma_vez: Vec<SegredoTexto>,
    pub registros_banco: Vec<CodigoRecuperacaoArmazenado>,
}

impl fmt::Debug for LoteCodigosRecuperacao {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoteCodigosRecuperacao")
            .field("lote_id", &self.lote_id)
            .field("quantidade", &self.registros_banco.len())
            .field("codigos_exibir_uma_vez", &"[REDACTED]")
            .finish()
    }
}

/// Deriva `codigo_hash` com sal único `16 B` + HKDF-SHA256 (`info = "recuperacao_2fa:<pessoa>"`) + HMAC-SHA256 (`C3-10.2`).
pub fn derivar_hash_codigo_recuperacao(
    pepper_mestre: &[u8],
    pessoa: &str,
    sal_16b: &[u8; CODIGO_RECUPERACAO_SAL_BYTES],
    codigo_normalizado: &str,
) -> Result<String, ErroC3> {
    if pepper_mestre.len() < 32 {
        return Err(ErroC3::invalido(
            "auth.pepper_curto",
            "Pepper mestre para códigos de recuperação deve ter ao menos 32 bytes.",
        )
        .com_regra("C3-10.2"));
    }
    let info = format!("recuperacao_2fa:{}", pessoa.trim().to_ascii_lowercase());
    let k_rec = Zeroizing::new(hkdf_sha256(sal_16b, pepper_mestre, info.as_bytes(), 32)?);
    let mac = hmac_sha256(k_rec.as_slice(), codigo_normalizado.as_bytes());
    Ok(codificar_hex_minusculo(&mac))
}

/// Gera lote determinístico de `8..=10` códigos de recuperação (`80 bits`, Crockford Base32) a partir
/// de pares `(codigo_10b, sal_16b)` fornecidos (`C3-10.1`, `C3-10.2`).
pub fn gerar_lote_codigos_recuperacao_com_entropia(
    pessoa: &str,
    lote_id: &str,
    pepper_mestre: &[u8],
    entropias: &[(
        [u8; CODIGO_RECUPERACAO_BYTES],
        [u8; CODIGO_RECUPERACAO_SAL_BYTES],
    )],
    agora_s: i64,
) -> Result<LoteCodigosRecuperacao, ErroC3> {
    if !(CODIGOS_RECUPERACAO_MIN..=CODIGOS_RECUPERACAO_MAX).contains(&entropias.len()) {
        return Err(ErroC3::invalido(
            "auth.lote_recuperacao_tamanho_invalido",
            "Lote de códigos de recuperação deve ter entre 8 e 10 códigos.",
        )
        .com_regra("C3-10.1"));
    }
    if !(8..=64).contains(&lote_id.len()) {
        return Err(ErroC3::invalido(
            "auth.lote_recuperacao_id_invalido",
            "lote_id deve ter entre 8 e 64 bytes.",
        )
        .com_regra("C3-10.2"));
    }
    let pessoa_norm = pessoa.trim().to_ascii_lowercase();
    let mut exibir = Vec::with_capacity(entropias.len());
    let mut registros = Vec::with_capacity(entropias.len());

    for (idx, (cod_bytes, sal_bytes)) in entropias.iter().enumerate() {
        let formatado = codificar_crockford_80bits(cod_bytes);
        let norm = Zeroizing::new(normalizar_codigo_recuperacao(&formatado)?);
        let hash =
            derivar_hash_codigo_recuperacao(pepper_mestre, &pessoa_norm, sal_bytes, norm.as_str())?;
        exibir.push(SegredoTexto::novo(formatado));
        registros.push(CodigoRecuperacaoArmazenado {
            id: (idx as u64) + 1,
            pessoa: pessoa_norm.clone(),
            lote_id: lote_id.to_owned(),
            sal_b64: codificar_base64_url_sem_pad(sal_bytes),
            codigo_hash: hash,
            criado_em: agora_s,
            usado_em: None,
            revogado_em: None,
        });
    }

    Ok(LoteCodigosRecuperacao {
        lote_id: lote_id.to_owned(),
        codigos_exibir_uma_vez: exibir,
        registros_banco: registros,
    })
}

/// Gera lote de códigos de recuperação usando CSPRNG do sistema operacional (`C3-10.1`).
pub fn gerar_lote_codigos_recuperacao(
    pessoa: &str,
    lote_id: &str,
    quantidade: usize,
    pepper_mestre: &[u8],
    agora_s: i64,
) -> Result<LoteCodigosRecuperacao, ErroC3> {
    struct GuardaEntropias(
        Vec<(
            [u8; CODIGO_RECUPERACAO_BYTES],
            [u8; CODIGO_RECUPERACAO_SAL_BYTES],
        )>,
    );
    impl Drop for GuardaEntropias {
        fn drop(&mut self) {
            for (cod, sal) in &mut self.0 {
                cod.zeroize();
                sal.zeroize();
            }
        }
    }

    if !(CODIGOS_RECUPERACAO_MIN..=CODIGOS_RECUPERACAO_MAX).contains(&quantidade) {
        return Err(ErroC3::invalido(
            "auth.lote_recuperacao_tamanho_invalido",
            "Lote de códigos de recuperação deve ter entre 8 e 10 códigos.",
        )
        .com_regra("C3-10.1"));
    }
    let mut entropias = GuardaEntropias(Vec::with_capacity(quantidade));
    for _ in 0..quantidade {
        let mut cod = Zeroizing::new([0u8; CODIGO_RECUPERACAO_BYTES]);
        let mut sal = Zeroizing::new([0u8; CODIGO_RECUPERACAO_SAL_BYTES]);
        ler_entropia_csprng(&mut *cod)?;
        ler_entropia_csprng(&mut *sal)?;
        entropias.0.push((*cod, *sal));
    }
    gerar_lote_codigos_recuperacao_com_entropia(
        pessoa,
        lote_id,
        pepper_mestre,
        &entropias.0,
        agora_s,
    )
}

/// Resultado do consumo único de código de recuperação (`C3-10.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoConsumoCodigoRecuperacao {
    pub registro_id: u64,
    pub restantes: usize,
    pub aviso_sino: String,
}

/// Verifica em tempo constante, consome atomicamente (uso único) e produz o aviso do sino (`C3-10.3`).
pub fn consumir_codigo_recuperacao(
    registros: &mut [CodigoRecuperacaoArmazenado],
    pepper_mestre: &[u8],
    pessoa: &str,
    codigo_fornecido: &str,
    agora_s: i64,
) -> Result<ResultadoConsumoCodigoRecuperacao, ErroC3> {
    let norm = normalizar_codigo_recuperacao(codigo_fornecido)?;
    let pessoa_norm = pessoa.trim().to_ascii_lowercase();
    let mut indice_casado: Option<usize> = None;

    // Varre todos os registros ativos da conta sem curto-circuito.
    for (idx, reg) in registros.iter().enumerate() {
        if reg.usado_em.is_some()
            || reg.revogado_em.is_some()
            || !reg.pessoa.eq_ignore_ascii_case(&pessoa_norm)
        {
            continue;
        }
        let Ok(sal_vec) = decodificar_base64_url_sem_pad(&reg.sal_b64) else {
            continue;
        };
        let Ok(sal_arr): Result<[u8; CODIGO_RECUPERACAO_SAL_BYTES], _> = sal_vec.try_into() else {
            continue;
        };
        let Ok(calculado) =
            derivar_hash_codigo_recuperacao(pepper_mestre, &pessoa_norm, &sal_arr, &norm)
        else {
            continue;
        };
        if igualdade_tempo_constante(calculado.as_bytes(), reg.codigo_hash.as_bytes())
            && indice_casado.is_none()
        {
            indice_casado = Some(idx);
        }
    }

    let Some(idx) = indice_casado else {
        return Err(erro_credenciais_invalidas());
    };
    let Some(reg) = registros.get_mut(idx) else {
        return Err(erro_credenciais_invalidas());
    };
    reg.usado_em = Some(agora_s);
    let registro_id = reg.id;

    let restantes = registros
        .iter()
        .filter(|r| {
            r.pessoa.eq_ignore_ascii_case(&pessoa_norm)
                && r.usado_em.is_none()
                && r.revogado_em.is_none()
        })
        .count();

    Ok(ResultadoConsumoCodigoRecuperacao {
        registro_id,
        restantes,
        aviso_sino: format!("Código de recuperação utilizado · restam {restantes}"),
    })
}

/// Revoga atomicamente todos os códigos de recuperação pendentes de um lote anterior (`C3-10.4`).
pub fn revogar_codigos_recuperacao_anteriores(
    registros: &mut [CodigoRecuperacaoArmazenado],
    pessoa: &str,
    titular_reauth_validado: bool,
    agora_s: i64,
) -> Result<usize, ErroC3> {
    if !titular_reauth_validado {
        return Err(ErroC3::proibido(
            "auth.reauth_titular_obrigatoria",
            "Regenerar códigos de recuperação exige reautenticação pessoal do titular.",
        )
        .com_regra("C3-10.4"));
    }
    let pessoa_norm = pessoa.trim().to_ascii_lowercase();
    let mut revogados = 0usize;
    for reg in registros.iter_mut() {
        if reg.pessoa.eq_ignore_ascii_case(&pessoa_norm)
            && reg.usado_em.is_none()
            && reg.revogado_em.is_none()
        {
            reg.revogado_em = Some(agora_s);
            revogados += 1;
        }
    }
    Ok(revogados)
}

// =========================================================================
// C3-11 — Passkey / WebAuthn Domínio & Política
// =========================================================================

/// Configuração estática de WebAuthn (`rp_id` e `rp_origin` nunca vêm de `Host`/`Origin`, `C3-11.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigWebAuthn {
    pub rp_id: String,
    pub rp_origin: String,
    pub origens_permitidas: Vec<String>,
    pub origens_nativas: Vec<String>,
    #[serde(default)]
    pub permitir_localhost_teste: bool,
}

/// Valida `rp_id` e `rp_origin` estáticos de WebAuthn (`C3-11.1`).
pub fn validar_config_webauthn(cfg: &ConfigWebAuthn) -> Result<(), ErroC3> {
    let rp_id = cfg.rp_id.trim();
    if rp_id.is_empty()
        || rp_id.contains('*')
        || rp_id.contains('/')
        || rp_id.contains(':')
        || rp_id.contains('@')
        || rp_id.starts_with('.')
        || rp_id.ends_with('.')
        || !rp_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return Err(ErroC3::invalido(
            "passkey.rp_id_invalido",
            "rp_id WebAuthn deve ser um host público exato minúsculo sem curinga.",
        )
        .com_regra("C3-11.1"));
    }

    let origem = cfg.rp_origin.trim();
    if !cfg.origens_permitidas.iter().any(|o| o.trim() == origem) {
        return Err(ErroC3::invalido(
            "passkey.rp_origin_nao_permitida",
            "rp_origin WebAuthn deve pertencer a origens_permitidas.",
        )
        .com_regra("C3-11.1"));
    }
    if cfg.origens_nativas.iter().any(|o| o.trim() == origem) {
        return Err(ErroC3::proibido(
            "passkey.origem_nativa_proibida",
            "rp_origin WebAuthn não pode pertencer a origens_nativas.",
        )
        .com_regra("C3-11.3"));
    }

    let host_origem = extrair_host_origem_webauthn(origem, cfg.permitir_localhost_teste)?;
    if host_origem != rp_id && !host_origem.ends_with(&format!(".{rp_id}")) {
        return Err(ErroC3::invalido(
            "passkey.rp_origin_incompativel",
            "Host de rp_origin deve coincidir com rp_id ou ser subdomínio dele.",
        )
        .com_regra("C3-11.1"));
    }
    Ok(())
}

fn extrair_host_origem_webauthn(
    origem: &str,
    permitir_localhost_teste: bool,
) -> Result<String, ErroC3> {
    let autoridade = if let Some(r) = origem.strip_prefix("https://") {
        r
    } else if let Some(r) = origem.strip_prefix("http://") {
        if !permitir_localhost_teste {
            return Err(ErroC3::invalido(
                "passkey.https_obrigatorio",
                "rp_origin WebAuthn exige HTTPS fora de localhost de teste.",
            )
            .com_regra("C3-11.1"));
        }
        r
    } else {
        return Err(ErroC3::invalido(
            "passkey.https_obrigatorio",
            "rp_origin WebAuthn deve começar por https://.",
        )
        .com_regra("C3-11.1"));
    };

    if autoridade.is_empty()
        || autoridade.contains('/')
        || autoridade.contains('@')
        || autoridade.contains('?')
        || autoridade.contains('#')
    {
        return Err(ErroC3::invalido(
            "passkey.rp_origin_invalida",
            "rp_origin WebAuthn malformada.",
        )
        .com_regra("C3-11.1"));
    }

    let host = autoridade
        .split_once(':')
        .map_or(autoridade, |(h, _)| h)
        .to_ascii_lowercase();
    if origem.starts_with("http://") && host != "localhost" {
        return Err(ErroC3::invalido(
            "passkey.https_obrigatorio",
            "HTTP em rp_origin é permitido exclusivamente para localhost de teste.",
        )
        .com_regra("C3-11.1"));
    }
    Ok(host)
}

/// Escopo canônico do `Cofre` para cifragem `v2:` da credencial Passkey (`C3-11.2`).
pub fn escopo_cofre_passkey(pessoa: &str) -> EscopoCofre {
    EscopoCofre::Personalizado {
        escopo: "passkey".to_owned(),
        id: pessoa.trim().to_ascii_lowercase(),
    }
}

/// Cifra credencial Passkey serializada em `v2:` vinculada à conta (`C3-11.2`).
pub fn cifrar_passkey_json(
    cofre: &Cofre,
    pessoa: &str,
    passkey_json: &str,
) -> Result<String, ErroC3> {
    cofre
        .cifrar_no_escopo(&escopo_cofre_passkey(pessoa), passkey_json)
        .map_err(|_| {
            ErroC3::indisponivel(
                "passkey.cofre_indisponivel",
                "Falha ao cifrar credencial Passkey no cofre.",
            )
            .com_regra("C3-11.2")
        })
}

/// Registro de Passkey em `auth_passkeys` (`C3-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyRegistrada {
    pub id: String,
    pub pessoa: String,
    pub credencial_id_b64: String,
    pub apelido: String,
    pub passkey_json_enc: String,
    pub aaguid: String,
    pub sign_count: u32,
    pub suporta_uv: bool,
    pub backup_eligivel: bool,
    pub criado_em: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ultimo_uso_em: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revogada_em: Option<i64>,
}

/// Metadados públicos não secretos retornados por `GET /api/v1/config/conta/passkeys` (`C3-11.5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadadosPasskeyPublicos {
    pub id: String,
    pub apelido: String,
    pub criado_em: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ultimo_uso_em: Option<i64>,
    pub suporta_uv: bool,
}

impl PasskeyRegistrada {
    pub fn como_metadados_publicos(&self) -> MetadadosPasskeyPublicos {
        MetadadosPasskeyPublicos {
            id: self.id.clone(),
            apelido: self.apelido.clone(),
            criado_em: self.criado_em,
            ultimo_uso_em: self.ultimo_uso_em,
            suporta_uv: self.suporta_uv,
        }
    }
}

/// Tipo de desafio WebAuthn (`C3-11.2`, `C3-11.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoDesafioWebAuthn {
    WebauthnRegistro,
    WebauthnLogin,
}

/// Desafio efêmero WebAuthn (`TTL = 120 s`, uso único CAS, `C3-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesafioWebAuthn {
    pub id: String,
    pub tipo: TipoDesafioWebAuthn,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pessoa: Option<String>,
    pub criado_em: i64,
    pub expira_em: i64,
    pub estado: EstadoDesafioAuth,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumido_em: Option<i64>,
}

/// Cria desafio WebAuthn com `TTL = 120 s` (`C3-11.2`, `C3-11.3`).
pub fn criar_desafio_webauthn(
    id_opaco: impl Into<String>,
    tipo: TipoDesafioWebAuthn,
    pessoa: Option<&str>,
    origem_requisicao: &str,
    cfg: &ConfigWebAuthn,
    agora_s: i64,
) -> Result<DesafioWebAuthn, ErroC3> {
    validar_config_webauthn(cfg)?;
    validar_origem_requisicao_webauthn(origem_requisicao, cfg)?;
    let id = id_opaco.into();
    if id.len() < MIN_LEN_DESAFIO_ID {
        return Err(ErroC3::invalido(
            "passkey.desafio_id_invalido",
            "Identificador de desafio WebAuthn abaixo de 128 bits.",
        )
        .com_regra("C3-11"));
    }
    if tipo == TipoDesafioWebAuthn::WebauthnRegistro
        && pessoa.map(str::trim).unwrap_or("").is_empty()
    {
        return Err(ErroC3::invalido(
            "passkey.pessoa_obrigatoria",
            "Registro de Passkey exige conta autenticada.",
        )
        .com_regra("C3-11.2"));
    }
    Ok(DesafioWebAuthn {
        id,
        tipo,
        pessoa: pessoa
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty()),
        criado_em: agora_s,
        expira_em: agora_s.saturating_add(TTL_DESAFIO_WEBAUTHN_S),
        estado: EstadoDesafioAuth::Aberto,
        consumido_em: None,
    })
}

fn validar_origem_requisicao_webauthn(
    origem_req: &str,
    cfg: &ConfigWebAuthn,
) -> Result<(), ErroC3> {
    let orig = origem_req.trim();
    if orig.is_empty()
        || orig.eq_ignore_ascii_case("null")
        || cfg.origens_nativas.iter().any(|o| o.trim() == orig)
    {
        return Err(ErroC3::proibido(
            "passkey.origem_nativa_proibida",
            "Passkey/WebAuthn não é aceito em origens nativas ou Origin: null.",
        )
        .com_regra("C3-11.3"));
    }
    if orig != cfg.rp_origin.trim() {
        return Err(ErroC3::proibido(
            "passkey.origem_divergente",
            "Origem da requisição diverge de rp_origin estático configurado.",
        )
        .com_regra("C3-11.1"));
    }
    Ok(())
}

/// Asserção WebAuthn avaliada pela política de domínio (`C3-11.3`, `C3-11.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssercaoWebAuthn {
    pub desafio_id: String,
    pub origem_requisicao: String,
    pub rp_id_assercao: String,
    pub origem_assercao: String,
    pub credencial_id_b64: String,
    pub up: bool,
    pub uv: bool,
    pub sign_count: u32,
    pub assinatura_valida: bool,
    #[serde(default)]
    pub acao_hash_no_challenge: Option<String>,
}

/// Resultado positivo de asserção WebAuthn (`C3-11.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoAssercaoWebAuthn {
    pub mfa_metodo: MetodoMfaSessao,
    pub sign_count_atualizado: u32,
}

/// Valida asserção de login Passkey impondo trava estática `rp_id`/`rp_origin`, bloqueio em
/// `origens_nativas`, `TTL <= 120 s`, `UV == true` quando exigido e detecção de clonagem por
/// `sign_count` não-monotônico (revogando a Passkey + alerta crítico, `C3-11.3`).
pub fn validar_assercao_webauthn_login(
    cfg: &ConfigWebAuthn,
    desafio: &mut DesafioWebAuthn,
    passkey: &mut PasskeyRegistrada,
    assercao: &AssercaoWebAuthn,
    exige_uv: bool,
    agora_s: i64,
) -> Result<ResultadoAssercaoWebAuthn, ErroC3> {
    validar_config_webauthn(cfg)?;
    validar_origem_requisicao_webauthn(&assercao.origem_requisicao, cfg)?;

    if desafio.tipo != TipoDesafioWebAuthn::WebauthnLogin
        || desafio.estado != EstadoDesafioAuth::Aberto
        || desafio.id != assercao.desafio_id
        || desafio.expira_em <= desafio.criado_em
        || desafio.expira_em.saturating_sub(desafio.criado_em) > TTL_DESAFIO_WEBAUTHN_S
        || agora_s < desafio.criado_em
    {
        return Err(ErroC3::nao_autenticado(
            "passkey.desafio_invalido",
            "Desafio WebAuthn inválido ou já consumido.",
        )
        .com_regra("C3-11.3"));
    }
    if agora_s >= desafio.expira_em {
        desafio.estado = EstadoDesafioAuth::Expirado;
        return Err(ErroC3::nao_autenticado(
            "passkey.desafio_expirado",
            "Desafio WebAuthn expirado (> 120 s).",
        )
        .com_regra("C3-11.3"));
    }

    if assercao.rp_id_assercao.trim() != cfg.rp_id.trim()
        || assercao.origem_assercao.trim() != cfg.rp_origin.trim()
    {
        return Err(ErroC3::proibido(
            "passkey.rp_divergente",
            "rp_id ou origin da asserção WebAuthn diverge da configuração estática.",
        )
        .com_regra("C3-11.1"));
    }

    if let Some(ref pessoa_desafio) = desafio.pessoa
        && !passkey.pessoa.eq_ignore_ascii_case(pessoa_desafio.trim())
    {
        return Err(ErroC3::nao_autenticado(
            "passkey.assercao_invalida",
            "Passkey apresentada não pertence à conta vinculada ao desafio WebAuthn.",
        )
        .com_regra("C3-11.3"));
    }

    if passkey.revogada_em.is_some()
        || !igualdade_tempo_constante(
            passkey.credencial_id_b64.as_bytes(),
            assercao.credencial_id_b64.as_bytes(),
        )
        || !assercao.assinatura_valida
        || !assercao.up
    {
        return Err(ErroC3::nao_autenticado(
            "passkey.assercao_invalida",
            "Asserção Passkey inválida ou credencial revogada.",
        )
        .com_regra("C3-11.3"));
    }

    if exige_uv && !assercao.uv {
        return Err(ErroC3::proibido(
            "auth.verificacao_usuario_obrigatoria",
            "Asserção Passkey requer verificação do usuário (UV == true; apenas UP é recusado).",
        )
        .com_regra("C3-11.4"));
    }

    if passkey.sign_count > 0 && assercao.sign_count <= passkey.sign_count {
        let anterior = passkey.sign_count;
        passkey.revogada_em = Some(agora_s);
        desafio.estado = EstadoDesafioAuth::Queimado;
        return Err(ErroC3::nao_autenticado(
            "passkey.clonagem_suspeita",
            "Contador sign_count não-monotônico detectado: Passkey revogada por suspeita de clonagem.",
        )
        .com_regra("C3-11.3")
        .com_detalhes(json!({
            "revogada": true,
            "alerta_critico": true,
            "sign_count_anterior": anterior,
            "sign_count_novo": assercao.sign_count,
        })));
    }

    passkey.sign_count = assercao.sign_count;
    passkey.ultimo_uso_em = Some(agora_s);
    desafio.estado = EstadoDesafioAuth::Consumido;
    desafio.consumido_em = Some(agora_s);

    Ok(ResultadoAssercaoWebAuthn {
        mfa_metodo: MetodoMfaSessao::Passkey,
        sign_count_atualizado: passkey.sign_count,
    })
}

/// Calcula o `challenge` WebAuthn que incorpora `tipo`, `desafio_id` e `acao_hash_sha256` (`C3-11.4`).
pub fn calcular_challenge_webauthn_confirmacao(
    tipo: TipoDesafioConfirmacao,
    desafio_id: &str,
    acao_hash_sha256: &str,
) -> String {
    let mut preimagem = Vec::with_capacity(64 + desafio_id.len() + acao_hash_sha256.len());
    preimagem.extend_from_slice(b"nucleo-webauthn-confirmacao:v1\0");
    preimagem.extend_from_slice(rotulo_tipo_desafio(tipo).as_bytes());
    preimagem.push(0);
    preimagem.extend_from_slice(desafio_id.trim().as_bytes());
    preimagem.push(0);
    preimagem.extend_from_slice(acao_hash_sha256.trim().as_bytes());
    sha256_hex(&preimagem)
}

/// Valida asserção Passkey usada para confirmar `admin_nivel3` ou `titular_reauth` (`C3-11.4`):
/// exige sempre `UV == true` (`403 auth.verificacao_usuario_obrigatoria` se apenas `UP == true`),
/// valida `challenge` vinculado a `acao_hash_sha256 + desafio_id` e detecta clonagem `sign_count`.
pub fn validar_assercao_webauthn_confirmacao(
    cfg: &ConfigWebAuthn,
    desafio: &DesafioConfirmacaoDom,
    passkey: &mut PasskeyRegistrada,
    assercao: &AssercaoWebAuthn,
    agora_s: i64,
) -> Result<(), ErroC3> {
    validar_config_webauthn(cfg)?;
    validar_origem_requisicao_webauthn(&assercao.origem_requisicao, cfg)?;

    if desafio.estado != EstadoDesafioAuth::Aberto
        || desafio.id != assercao.desafio_id
        || desafio.expira_em <= desafio.criado_em
        || desafio.expira_em.saturating_sub(desafio.criado_em) > TTL_MAX_DESAFIO_CONFIRMACAO_S
        || agora_s < desafio.criado_em
        || agora_s >= desafio.expira_em
    {
        return Err(ErroC3::proibido(
            "auth.desafio_expirado",
            "Desafio de confirmação inválido ou expirado.",
        )
        .com_regra("C3-11.4"));
    }

    if assercao.rp_id_assercao.trim() != cfg.rp_id.trim()
        || assercao.origem_assercao.trim() != cfg.rp_origin.trim()
    {
        return Err(ErroC3::proibido(
            "passkey.rp_divergente",
            "rp_id ou origin da asserção diverge da configuração estática.",
        )
        .com_regra("C3-11.1"));
    }

    let challenge_esperado = calcular_challenge_webauthn_confirmacao(
        desafio.tipo,
        &desafio.id,
        &desafio.acao_hash_sha256,
    );
    let challenge_ok = assercao
        .acao_hash_no_challenge
        .as_deref()
        .is_some_and(|ch| igualdade_tempo_constante(ch.as_bytes(), challenge_esperado.as_bytes()));
    if !challenge_ok {
        return Err(ErroC3::proibido(
            "auth.desafio_acao_divergente",
            "Challenge WebAuthn não corresponde ao hash canônico da ação e do desafio.",
        )
        .com_regra("C3-11.4"));
    }

    if passkey.revogada_em.is_some()
        || !passkey.pessoa.eq_ignore_ascii_case(&desafio.pessoa_titular)
        || !igualdade_tempo_constante(
            passkey.credencial_id_b64.as_bytes(),
            assercao.credencial_id_b64.as_bytes(),
        )
        || !assercao.assinatura_valida
        || !assercao.up
    {
        return Err(ErroC3::nao_autenticado(
            "passkey.assercao_invalida",
            "Asserção Passkey inválida ou credencial revogada.",
        )
        .com_regra("C3-11.4"));
    }

    if !assercao.uv {
        return Err(ErroC3::proibido(
            "auth.verificacao_usuario_obrigatoria",
            "Passkey em Nível 3 ou reautenticação do titular exige UV == true.",
        )
        .com_regra("C3-11.4"));
    }

    if passkey.sign_count > 0 && assercao.sign_count <= passkey.sign_count {
        let anterior = passkey.sign_count;
        passkey.revogada_em = Some(agora_s);
        return Err(ErroC3::nao_autenticado(
            "passkey.clonagem_suspeita",
            "Contador sign_count não-monotônico detectado: Passkey revogada por suspeita de clonagem.",
        )
        .com_regra("C3-11.3")
        .com_detalhes(json!({
            "revogada": true,
            "alerta_critico": true,
            "sign_count_anterior": anterior,
            "sign_count_novo": assercao.sign_count,
        })));
    }

    passkey.sign_count = assercao.sign_count;
    passkey.ultimo_uso_em = Some(agora_s);
    Ok(())
}

/// Valida remoção de Passkey (`C3-11.5`): exige `titular_reauth` e recusa remover último segundo fator obrigatório.
pub fn validar_remocao_passkey(
    papel: PapelContaS4,
    politica: &PoliticaDoisPassos,
    totp_ativo: bool,
    passkeys_ativas_qtd: usize,
    titular_reauth_validado: bool,
) -> Result<(), ErroC3> {
    if !titular_reauth_validado {
        return Err(ErroC3::proibido(
            "auth.reauth_titular_obrigatoria",
            "Remover Passkey exige reautenticação pessoal do titular.",
        )
        .com_regra("C3-11.5"));
    }
    if conta_exige_2fa(papel, politica) && !totp_ativo && passkeys_ativas_qtd <= 1 {
        return Err(ErroC3::conflito(
            "auth.ultimo_fator_obrigatorio",
            "Não é possível remover a última Passkey enquanto 2FA for obrigatório e TOTP estiver desligado.",
        )
        .com_regra("C3-11.5"));
    }
    Ok(())
}

// =========================================================================
// C3-12 + C3-13.2 — Desafios `admin_nivel3` vs `titular_reauth` e `revogar-todos`
// =========================================================================

const fn rotulo_tipo_desafio(tipo: TipoDesafioConfirmacao) -> &'static str {
    match tipo {
        TipoDesafioConfirmacao::AdminNivel3 => "admin_nivel3",
        TipoDesafioConfirmacao::TitularReauth => "titular_reauth",
    }
}

/// Calcula `acao_hash_sha256` incluindo o `tipo` do desafio (`admin_nivel3` vs `titular_reauth`)
/// no domínio criptográfico para isolamento absoluto entre os dois protocolos (`C3-12.2`).
pub fn calcular_acao_hash_confirmacao(
    tipo: TipoDesafioConfirmacao,
    pessoa: &str,
    acao_codigo: &str,
    resumo_canonico_json: &str,
) -> String {
    let pessoa_norm = pessoa.trim().to_ascii_lowercase();
    let mut preimagem =
        Vec::with_capacity(64 + pessoa_norm.len() + acao_codigo.len() + resumo_canonico_json.len());
    preimagem.extend_from_slice(b"nucleo-auth-desafio:v1\0");
    preimagem.extend_from_slice(rotulo_tipo_desafio(tipo).as_bytes());
    preimagem.push(0);
    preimagem.extend_from_slice(pessoa_norm.as_bytes());
    preimagem.push(0);
    preimagem.extend_from_slice(acao_codigo.trim().as_bytes());
    preimagem.push(0);
    preimagem.extend_from_slice(resumo_canonico_json.as_bytes());
    sha256_hex(&preimagem)
}

/// Desafio de confirmação com resumo canônico soberano e isolamento criptográfico (`C3-12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesafioConfirmacaoDom {
    pub id: String,
    pub tipo: TipoDesafioConfirmacao,
    pub pessoa_titular: String,
    pub acao_codigo: String,
    pub acao_hash_sha256: String,
    pub resumo_canonico_json: String,
    pub criado_em: i64,
    pub expira_em: i64,
    pub estado: EstadoDesafioAuth,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumido_em: Option<i64>,
}

/// Parâmetros para confirmar e consumir um desafio `admin_nivel3` ou `titular_reauth` (`C3-12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PedidoConfirmarDesafio<'a> {
    pub tipo_exigido: TipoDesafioConfirmacao,
    pub conta: &'a EstadoContaAuth,
    pub eh_cookie_web: bool,
    pub escopo_aparelho: Option<EscopoAparelho>,
    pub acao_codigo_esperado: &'a str,
    pub resumo_canonico_esperado: &'a str,
    pub metodo: MetodoConfirmacao,
    pub em_primeiro_plano: bool,
    pub agora_s: i64,
}

impl DesafioConfirmacaoDom {
    /// Cria desafio `admin_nivel3` ou `titular_reauth` (`TTL <= 120 s`) incorporando `tipo` no hash.
    pub fn criar(
        id_opaco: impl Into<String>,
        tipo: TipoDesafioConfirmacao,
        pessoa_titular: &str,
        acao_codigo: &str,
        resumo_canonico_json: &str,
        ttl_s: i64,
        agora_s: i64,
    ) -> Result<Self, ErroC3> {
        let id = id_opaco.into();
        if id.len() < MIN_LEN_DESAFIO_ID {
            return Err(ErroC3::invalido(
                "auth.desafio_id_invalido",
                "desafio_id deve ter ao menos 128 bits.",
            )
            .com_regra("C3-12"));
        }
        if ttl_s <= 0 || ttl_s > TTL_MAX_DESAFIO_CONFIRMACAO_S {
            return Err(ErroC3::invalido(
                "auth.desafio_ttl_invalido",
                "TTL de desafio de confirmação deve estar entre 1 e 120 segundos.",
            )
            .com_regra("C3-12"));
        }
        let acao = acao_codigo.trim();
        let pessoa = pessoa_titular.trim().to_ascii_lowercase();
        if pessoa.is_empty() || acao.is_empty() || resumo_canonico_json.trim().is_empty() {
            return Err(ErroC3::invalido(
                "auth.desafio_campos_ausentes",
                "Titular, acao_codigo e resumo_canonico_json são obrigatórios.",
            )
            .com_regra("C3-12"));
        }
        let acao_hash_sha256 =
            calcular_acao_hash_confirmacao(tipo, &pessoa, acao, resumo_canonico_json);
        Ok(Self {
            id,
            tipo,
            pessoa_titular: pessoa,
            acao_codigo: acao.to_owned(),
            acao_hash_sha256,
            resumo_canonico_json: resumo_canonico_json.to_owned(),
            criado_em: agora_s,
            expira_em: agora_s.saturating_add(ttl_s),
            estado: EstadoDesafioAuth::Aberto,
            consumido_em: None,
        })
    }

    /// Devolve o resumo canônico soberano exclusivamente ao titular criador (`GET .../desafios/{id}`, `C3-12.1`).
    pub fn consultar_resumo_soberano(
        &self,
        pessoa_solicitante: &str,
        agora_s: i64,
    ) -> Result<&str, ErroC3> {
        if !self
            .pessoa_titular
            .eq_ignore_ascii_case(pessoa_solicitante.trim())
        {
            return Err(ErroC3::proibido(
                "auth.desafio_titular_divergente",
                "Resumo soberano do desafio só pode ser lido pelo titular criador.",
            )
            .com_regra("C3-12.1"));
        }
        if self.estado != EstadoDesafioAuth::Aberto
            || agora_s < self.criado_em
            || agora_s >= self.expira_em
        {
            return Err(ErroC3::proibido(
                "auth.desafio_expirado",
                "Desafio não está aberto ou já expirou.",
            )
            .com_regra("C3-12"));
        }
        Ok(&self.resumo_canonico_json)
    }

    /// Confirma e consome atomicamente o desafio impondo `C3-12.1` (`admin_nivel3`) ou `C3-12.2`
    /// (`titular_reauth`), verificando hash com isolamento de domínio e recusando TOTP sozinho em Nível 3.
    pub fn confirmar_e_consumir(
        &mut self,
        pedido: &PedidoConfirmarDesafio<'_>,
    ) -> Result<(), ErroC3> {
        let acao_hash_esperado = calcular_acao_hash_confirmacao(
            pedido.tipo_exigido,
            &pedido.conta.pessoa,
            pedido.acao_codigo_esperado,
            pedido.resumo_canonico_esperado,
        );
        let apresentado = DesafioConfirmacaoApresentado {
            tipo: self.tipo,
            pessoa_titular: self.pessoa_titular.clone(),
            acao_hash_sha256: self.acao_hash_sha256.clone(),
            metodo: pedido.metodo.clone(),
            criado_em: self.criado_em,
            expira_em: self.expira_em,
            consumido: self.estado != EstadoDesafioAuth::Aberto,
            em_primeiro_plano: pedido.em_primeiro_plano,
        };
        match pedido.tipo_exigido {
            TipoDesafioConfirmacao::AdminNivel3 => validar_confirmacao_nivel3(
                pedido.conta,
                pedido.escopo_aparelho,
                Some(&apresentado),
                &acao_hash_esperado,
                pedido.agora_s,
            )?,
            TipoDesafioConfirmacao::TitularReauth => validar_confirmacao_titular_reauth(
                pedido.conta,
                pedido.eh_cookie_web,
                pedido.escopo_aparelho,
                Some(&apresentado),
                &acao_hash_esperado,
                pedido.agora_s,
            )?,
        }
        self.estado = EstadoDesafioAuth::Consumido;
        self.consumido_em = Some(pedido.agora_s);
        Ok(())
    }
}

/// Parâmetros de confirmação para `POST /api/v1/aparelhos/revogar-todos` (`C3-13.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PedidoRevogarTodosAparelhos {
    pub eh_cookie_web: bool,
    pub escopo_aparelho: Option<EscopoAparelho>,
    pub resumo_canonico_json: String,
    pub metodo: MetodoConfirmacao,
    pub em_primeiro_plano: bool,
    pub agora_s: i64,
}

/// Efeito de domínio de `POST /api/v1/aparelhos/revogar-todos` (`C3-13.2`, emenda `ADR-004` §2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EfeitoRevogarTodosAparelhos {
    pub pessoa: String,
    pub nova_epoca_aparelhos: u64,
    pub preservar_sessao_web_atual: bool,
    pub namespace_derrubar: String,
    pub evento_diario_a5: String,
}

/// Valida e executa a decisão pura de `POST /api/v1/aparelhos/revogar-todos` (`C3-13.2`):
/// permitido sob `titular_reauth` para **qualquer** conta humana ativa (`administrador`, `membro`
/// e `so_apps`) em Web/PWA ou aparelho `operacao`/`admin`, recusando `leitura` e `servico` (`403`).
pub fn executar_revogar_todos_aparelhos(
    conta: &EstadoContaAuth,
    desafio: &mut DesafioConfirmacaoDom,
    pedido: &PedidoRevogarTodosAparelhos,
) -> Result<EfeitoRevogarTodosAparelhos, ErroC3> {
    if conta.estado != EstadoConta::Ativa {
        return Err(ErroC3::nao_autenticado(
            "auth.conta_inativa",
            "Conta precisa estar ativa para revogar aparelhos.",
        )
        .com_regra("C3-13.2"));
    }
    desafio.confirmar_e_consumir(&PedidoConfirmarDesafio {
        tipo_exigido: TipoDesafioConfirmacao::TitularReauth,
        conta,
        eh_cookie_web: pedido.eh_cookie_web,
        escopo_aparelho: pedido.escopo_aparelho,
        acao_codigo_esperado: "aparelhos.revogar_todos",
        resumo_canonico_esperado: &pedido.resumo_canonico_json,
        metodo: pedido.metodo.clone(),
        em_primeiro_plano: pedido.em_primeiro_plano,
        agora_s: pedido.agora_s,
    })?;
    let pessoa_norm = conta.pessoa.trim().to_ascii_lowercase();
    Ok(EfeitoRevogarTodosAparelhos {
        nova_epoca_aparelhos: conta.epoca_aparelhos.saturating_add(1),
        preservar_sessao_web_atual: pedido.eh_cookie_web,
        namespace_derrubar: format!("pessoa:{pessoa_norm}:aparelhos"),
        evento_diario_a5: "revogar_todos_aparelhos".to_owned(),
        pessoa: pessoa_norm,
    })
}

// =========================================================================
// C3-14 — E-mail de Envio (`ENT-10`) + Recuperação de Senha (`ENT-07`)
// =========================================================================

/// Modo TLS do transporte SMTP (`C3-14.1`): texto claro é explicitamente recusado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoTlsSmtp {
    StarttlsObrigatorio,
    SmtpsImplicito,
    TextoClaro,
}

/// Envelope de configuração de e-mail de envio (`PUT /api/v1/config/email-envio`, `C3-14.1`).
#[derive(Clone, Deserialize)]
#[serde(tag = "tipo", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConfigEmailEnvioEntrada {
    SmtpTls {
        host: String,
        porta: u16,
        modo_tls: ModoTlsSmtp,
        usuario: String,
        senha: SegredoTexto,
        remetente: String,
    },
    ApiHttps {
        endpoint_url: String,
        api_key: SegredoTexto,
        remetente: String,
    },
}

impl fmt::Debug for ConfigEmailEnvioEntrada {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SmtpTls {
                host,
                porta,
                modo_tls,
                usuario,
                remetente,
                ..
            } => f
                .debug_struct("SmtpTls")
                .field("host", host)
                .field("porta", porta)
                .field("modo_tls", modo_tls)
                .field("usuario", usuario)
                .field("senha", &"[REDACTED]")
                .field("remetente", remetente)
                .finish(),
            Self::ApiHttps {
                endpoint_url,
                remetente,
                ..
            } => f
                .debug_struct("ApiHttps")
                .field("endpoint_url", endpoint_url)
                .field("api_key", &"[REDACTED]")
                .field("remetente", remetente)
                .finish(),
        }
    }
}

/// Visão pública de `GET /api/v1/config/email-envio` (zero segredos, `C3-14.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigEmailEnvioPublica {
    pub habilitado: bool,
    pub tipo: Option<String>,
    pub remetente: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ou_endpoint: Option<String>,
}

/// Escopo canônico do `Cofre` para credenciais de e-mail de envio (`C3-14.1`).
pub fn escopo_cofre_email_envio() -> EscopoCofre {
    EscopoCofre::Personalizado {
        escopo: "email_envio".to_owned(),
        id: "padrao".to_owned(),
    }
}

fn montar_url_sintetica_smtp(host: &str, porta: u16) -> Result<String, ErroC3> {
    if porta == 0 {
        return Err(ErroC3::invalido(
            "email.porta_invalida",
            "Porta SMTP deve ser maior que zero.",
        )
        .com_regra("C3-14.1"));
    }
    let h_bruto = host.trim();
    if h_bruto.is_empty()
        || h_bruto.len() > 255
        || contem_caracteres_controle_ou_m73(h_bruto)
        || h_bruto.bytes().any(|b| {
            b.is_ascii_whitespace() || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#' | b'%')
        })
    {
        return Err(
            ErroC3::invalido("email.host_invalido", "Host SMTP inválido.").com_regra("C3-14.1"),
        );
    }
    let h_limpo = h_bruto.trim_end_matches('.').to_ascii_lowercase();
    if h_limpo.is_empty() {
        return Err(
            ErroC3::invalido("email.host_invalido", "Host SMTP inválido.").com_regra("C3-14.1"),
        );
    }

    let url_host = if h_limpo.starts_with('[') || h_limpo.ends_with(']') {
        let Some(interno) = h_limpo.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
            return Err(
                ErroC3::invalido("email.host_invalido", "Host SMTP IPv6 malformado.")
                    .com_regra("C3-14.1"),
            );
        };
        let v6: Ipv6Addr = interno.parse().map_err(|_| {
            ErroC3::invalido("email.host_invalido", "Host SMTP IPv6 inválido.").com_regra("C3-14.1")
        })?;
        format!("[{v6}]")
    } else if h_limpo.contains(':') {
        let v6: Ipv6Addr = h_limpo.parse().map_err(|_| {
            ErroC3::invalido(
                "email.host_invalido",
                "Host SMTP não pode conter porta embutida ou IPv6 inválido.",
            )
            .com_regra("C3-14.1")
        })?;
        format!("[{v6}]")
    } else {
        h_limpo
    };

    Ok(format!("https://{url_host}:{porta}/"))
}

/// Normaliza e valida `(host, porta)` SMTP pela guarda SSRF única (`nucleo_fundacao::ssrf::validar_url_sintaxe`),
/// bloqueando inclusive todas as formas `inet_aton` (`127.1`, `2130706433`, `0x7f000001`, `0177.0.0.1`,
/// `10.1`, `2852039166`, `0xa9fea9fe`, `0`), IPv6 privado/mapped e domínios internos (`R12`, `C3-14.1`).
pub fn validar_destino_smtp_ssrf(host: &str, porta: u16) -> Result<UrlValidada, ErroC3> {
    let url_sintetica = montar_url_sintetica_smtp(host, porta)?;
    let validada = validar_url_sintaxe(&url_sintetica).map_err(|_| {
        ErroC3::invalido(
            "email.ssrf_bloqueado",
            "Host SMTP recusado pela guarda SSRF única (R12).",
        )
        .com_regra("R12")
    })?;
    let host_baixo = validada.host.trim_end_matches('.').to_ascii_lowercase();
    if validada.porta != porta
        || validada.url.path() != "/"
        || validada.url.query().is_some()
        || validada.url.fragment().is_some()
        || host_baixo == "arpa"
        || host_baixo.ends_with(".arpa")
    {
        return Err(ErroC3::invalido(
            "email.ssrf_bloqueado",
            "Host SMTP recusado pela guarda SSRF única (R12).",
        )
        .com_regra("R12"));
    }
    Ok(validada)
}

/// Resolve DNS e fixa os `SocketAddr` públicos do destino SMTP via guarda SSRF única (`R12`),
/// prontos para conexão via [`conectar_smtp_tcp_pinado`] (imune a DNS rebinding).
pub async fn resolver_destino_smtp_pinado_com(
    host: &str,
    porta: u16,
    dns: &dyn ResolvedorDns,
) -> Result<DestinoPinado, ErroC3> {
    let validada = validar_destino_smtp_ssrf(host, porta)?;
    resolver_e_validar_url_com(validada.url.as_str(), dns)
        .await
        .map_err(|_| {
            ErroC3::invalido(
                "email.ssrf_bloqueado",
                "Resolução DNS do host SMTP bloqueada pela guarda SSRF única (R12).",
            )
            .com_regra("R12")
        })
}

/// Abre conexão TCP pinada nos IPs previamente validados por [`resolver_destino_smtp_pinado_com`] (`R12`).
pub async fn conectar_smtp_tcp_pinado(
    destino: &DestinoPinado,
    timeout: Duration,
) -> Result<TcpStream, ErroC3> {
    conectar_tcp_pinado(destino, timeout).await.map_err(|_| {
        ErroC3::novo(
            502,
            "email.conexao_smtp_falhou",
            "Falha ao conectar ao servidor SMTP via TCP pinado (R12).",
            true,
        )
        .com_regra("C3-14.1")
    })
}

/// Valida configuração de e-mail de envio: SMTP exige TLS (`STARTTLS`/`SMTPS`, zero texto claro) e
/// host público sob `nucleo_fundacao::ssrf::validar_url_sintaxe` (`R12`), e API exige `https://` sob `R12` (`C3-14.1`).
pub fn validar_config_email_envio(
    entrada: &ConfigEmailEnvioEntrada,
) -> Result<ConfigEmailEnvioPublica, ErroC3> {
    match entrada {
        ConfigEmailEnvioEntrada::SmtpTls {
            host,
            porta,
            modo_tls,
            usuario,
            senha,
            remetente,
        } => {
            if *modo_tls == ModoTlsSmtp::TextoClaro {
                return Err(ErroC3::invalido(
                    "email.tls_obrigatorio",
                    "SMTP em texto claro é proibido; use STARTTLS obrigatório ou SMTPS implícito.",
                )
                .com_regra("C3-14.1"));
            }
            let validada = validar_destino_smtp_ssrf(host, *porta)?;
            if usuario.trim().is_empty() || senha.is_empty() {
                return Err(ErroC3::invalido(
                    "email.credenciais_ausentes",
                    "Usuário e senha SMTP são obrigatórios.",
                )
                .com_regra("C3-14.1"));
            }
            let rem = validar_email(remetente)?;
            let host_fmt = if validada.host.contains(':') {
                format!("[{}]:{}", validada.host, validada.porta)
            } else {
                format!("{}:{}", validada.host, validada.porta)
            };
            Ok(ConfigEmailEnvioPublica {
                habilitado: true,
                tipo: Some("smtp_tls".to_owned()),
                remetente: rem,
                host_ou_endpoint: Some(host_fmt),
            })
        }
        ConfigEmailEnvioEntrada::ApiHttps {
            endpoint_url,
            api_key,
            remetente,
        } => {
            let validada = validar_url_sintaxe(endpoint_url).map_err(|_| {
                ErroC3::invalido(
                    "email.ssrf_bloqueado",
                    "URL da API de e-mail recusada pela guarda SSRF (R12).",
                )
                .com_regra("R12")
            })?;
            if validada.esquema != EsquemaHttp::Https {
                return Err(ErroC3::invalido(
                    "email.https_obrigatorio",
                    "API de envio de e-mail exige esquema https://.",
                )
                .com_regra("C3-14.1"));
            }
            let host_baixo = validada.host.trim_end_matches('.').to_ascii_lowercase();
            if host_baixo == "arpa" || host_baixo.ends_with(".arpa") {
                return Err(ErroC3::invalido(
                    "email.ssrf_bloqueado",
                    "Host interno .arpa recusado pela guarda SSRF (R12).",
                )
                .com_regra("R12"));
            }
            if api_key.expor().trim().is_empty() {
                return Err(ErroC3::invalido(
                    "email.credenciais_ausentes",
                    "Chave de API do provedor de e-mail é obrigatória.",
                )
                .com_regra("C3-14.1"));
            }
            let rem = validar_email(remetente)?;
            Ok(ConfigEmailEnvioPublica {
                habilitado: true,
                tipo: Some("api_https".to_owned()),
                remetente: rem,
                host_ou_endpoint: Some(validada.url.as_str().to_owned()),
            })
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "tipo", rename_all = "snake_case")]
enum PayloadEmailEnvioSecreto<'a> {
    SmtpTls {
        host: &'a str,
        porta: u16,
        modo_tls: ModoTlsSmtp,
        usuario: &'a str,
        senha: &'a str,
        remetente: &'a str,
    },
    ApiHttps {
        endpoint_url: &'a str,
        api_key: &'a str,
        remetente: &'a str,
    },
}

/// Persiste (cifrando no `Cofre` em `v2:`) a configuração de e-mail somente se o e-mail de teste
/// real ao administrador solicitante tiver sido aprovado (`C3-14.1`).
pub fn preparar_persistencia_email_envio(
    cofre: &Cofre,
    entrada: &ConfigEmailEnvioEntrada,
    teste_envio_aprovado: bool,
) -> Result<(ConfigEmailEnvioPublica, String), ErroC3> {
    let publica = validar_config_email_envio(entrada)?;
    if !teste_envio_aprovado {
        return Err(ErroC3::novo(
            502,
            "email.teste_envio_falhou",
            "Envio do e-mail de teste ao administrador falhou; configuração não foi salva.",
            true,
        )
        .com_regra("C3-14.1"));
    }
    let remetente_norm = publica.remetente.as_str();
    let payload_secreto = match entrada {
        ConfigEmailEnvioEntrada::SmtpTls {
            host,
            porta,
            modo_tls,
            usuario,
            senha,
            ..
        } => PayloadEmailEnvioSecreto::SmtpTls {
            host: host.trim(),
            porta: *porta,
            modo_tls: *modo_tls,
            usuario: usuario.trim(),
            senha: senha.expor(),
            remetente: remetente_norm,
        },
        ConfigEmailEnvioEntrada::ApiHttps {
            endpoint_url,
            api_key,
            ..
        } => PayloadEmailEnvioSecreto::ApiHttps {
            endpoint_url: endpoint_url.trim(),
            api_key: api_key.expor(),
            remetente: remetente_norm,
        },
    };
    let serializado = Zeroizing::new(serde_json::to_string(&payload_secreto).map_err(|_| {
        ErroC3::invalido(
            "email.serializacao_falhou",
            "Falha ao serializar credenciais de e-mail.",
        )
        .com_regra("C3-14.1")
    })?);
    let enc = cofre
        .cifrar_no_escopo(&escopo_cofre_email_envio(), serializado.as_str())
        .map_err(|_| {
            ErroC3::indisponivel(
                "email.cofre_indisponivel",
                "Falha ao cifrar credenciais de e-mail no cofre.",
            )
            .com_regra("C3-14.1")
        })?;
    Ok((publica, enc))
}

/// Limitador fail-closed de recuperação de senha (`3/conta/h` + `10/IP/h`) com teto LRU `O(1)` (`C3-14.2`).
#[derive(Debug, Clone)]
pub struct LimitadorRecuperacaoSenha {
    /// Contas reais fora do LRU (imunes a despejo por e-mails inventados).
    por_conta_real: HashMap<String, Vec<i64>>,
    /// Contas inexistentes em LRU separado com teto de memória.
    por_conta_inexistente: MapaJanelaLruAuth<String>,
    /// Por `IP_chave` em LRU com poda de chaves vazias.
    por_ip: MapaJanelaLruAuth<String>,
}

impl Default for LimitadorRecuperacaoSenha {
    fn default() -> Self {
        Self::novo(CAPACIDADE_LRU_AUTH_PADRAO)
    }
}

impl LimitadorRecuperacaoSenha {
    pub fn novo(capacidade_lru: usize) -> Self {
        Self {
            por_conta_real: HashMap::new(),
            por_conta_inexistente: MapaJanelaLruAuth::novo(capacidade_lru),
            por_ip: MapaJanelaLruAuth::novo(capacidade_lru),
        }
    }

    pub fn total_chaves_ip(&self) -> usize {
        self.por_ip.len()
    }

    pub fn total_chaves_inexistentes(&self) -> usize {
        self.por_conta_inexistente.len()
    }

    /// Verifica e contabiliza tentativa de recuperação de senha (`3/conta/h` e `10/IP/h`, fail-closed).
    pub fn verificar_e_registrar(
        &mut self,
        email: &str,
        ip_chave: &str,
        conta_existe: bool,
        agora_s: i64,
    ) -> Result<(), ErroC3> {
        let email_norm = validar_email(email)?;
        let ip = ip_chave.trim().to_owned();
        if ip.is_empty() {
            return Err(ErroC3::invalido(
                "auth.ip_ausente",
                "Chave IP ausente na solicitação de recuperação de senha.",
            )
            .com_regra("C3-14.2"));
        }

        // 1. Checagem por conta (3/h)
        let (qtd_conta, retry_conta) = if conta_existe {
            consultar_podando_conta_simples(
                &mut self.por_conta_real,
                &email_norm,
                agora_s,
                JANELA_RECUPERAR_SENHA_S,
            )
        } else {
            self.por_conta_inexistente.consultar_podando(
                &email_norm,
                agora_s,
                JANELA_RECUPERAR_SENHA_S,
            )
        };
        if qtd_conta >= MAX_RECUPERAR_SENHA_CONTA_HORA {
            return Err(ErroC3::muitas_requisicoes(
                "auth.muitas_tentativas",
                "Limite de solicitações de recuperação excedido para esta conta.",
                retry_conta,
            )
            .com_regra("C3-14.2"));
        }

        // 2. Checagem por IP (10/h)
        let (qtd_ip, retry_ip) =
            self.por_ip
                .consultar_podando(&ip, agora_s, JANELA_RECUPERAR_SENHA_S);
        if qtd_ip >= MAX_RECUPERAR_SENHA_IP_HORA {
            return Err(ErroC3::muitas_requisicoes(
                "auth.muitas_tentativas",
                "Limite de solicitações de recuperação excedido para esta origem.",
                retry_ip,
            )
            .com_regra("C3-14.2"));
        }

        // 3. Registra em ambos os baldes
        if conta_existe {
            let v = self.por_conta_real.entry(email_norm).or_default();
            podar_janela_fail_closed(v, agora_s, JANELA_RECUPERAR_SENHA_S);
            v.push(agora_s);
        } else {
            self.por_conta_inexistente
                .registrar(email_norm, agora_s, JANELA_RECUPERAR_SENHA_S);
        }
        self.por_ip.registrar(ip, agora_s, JANELA_RECUPERAR_SENHA_S);
        Ok(())
    }
}

fn consultar_podando_conta_simples(
    mapa: &mut HashMap<String, Vec<i64>>,
    chave: &str,
    agora_s: i64,
    janela_s: i64,
) -> (usize, u64) {
    let mut vazia = false;
    let res = match mapa.get_mut(chave) {
        Some(v) => {
            podar_janela_fail_closed(v, agora_s, janela_s);
            if v.is_empty() {
                vazia = true;
                (0, 1)
            } else {
                (v.len(), calcular_retry_after_clamped(v, agora_s, janela_s))
            }
        }
        None => (0, 1),
    };
    if vazia {
        mapa.remove(chave);
    }
    res
}

/// Registro persistido em `auth_recuperacao_senha` (`TTL = 1 h`, `SHA-256(token)`, `C3-14.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenRecuperacaoSenha {
    pub id: String,
    pub pessoa: String,
    pub token_hash: String,
    pub origem: String,
    pub ip_solicitante: String,
    pub criado_em: i64,
    pub expira_em: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumido_em: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revogado_em: Option<i64>,
}

/// Resposta pública fixa `200` de `POST /api/v1/sessao-web/recuperar-senha` (`C3-14.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RespostaRecuperarSenha {
    pub ok: bool,
    pub mensagem: String,
}

/// Decisão interna completa ao processar solicitação de recuperação de senha (`C3-14.2`).
#[derive(Clone)]
pub struct DecisaoSolicitarRecuperacao {
    pub resposta_http_200: RespostaRecuperarSenha,
    pub revogar_tokens_anteriores_da_pessoa: bool,
    pub novo_registro: Option<TokenRecuperacaoSenha>,
    pub link_fragmento: Option<SegredoTexto>,
}

impl fmt::Debug for DecisaoSolicitarRecuperacao {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecisaoSolicitarRecuperacao")
            .field("resposta_http_200", &self.resposta_http_200)
            .field(
                "revogar_tokens_anteriores_da_pessoa",
                &self.revogar_tokens_anteriores_da_pessoa,
            )
            .field("tem_novo_registro", &self.novo_registro.is_some())
            .field("link_fragmento", &"[REDACTED]")
            .finish()
    }
}

/// Parâmetros da solicitação de recuperação de senha (`C3-14.2`).
#[derive(Clone)]
pub struct PedidoSolicitarRecuperacao {
    pub email_envio_habilitado: bool,
    pub origem_publica: String,
    pub email: String,
    pub ip_chave: String,
    pub conta_estado: Option<EstadoConta>,
    pub pessoa_real: Option<String>,
    pub id_registro_novo: String,
    pub token_opaco_novo: SegredoTexto,
    pub agora_s: i64,
}

impl fmt::Debug for PedidoSolicitarRecuperacao {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PedidoSolicitarRecuperacao")
            .field("email_envio_habilitado", &self.email_envio_habilitado)
            .field("origem_publica", &self.origem_publica)
            .field("ip_chave", &self.ip_chave)
            .field("conta_estado", &self.conta_estado)
            .field("token_opaco_novo", &"[REDACTED]")
            .field("agora_s", &self.agora_s)
            .finish()
    }
}

/// Processa `POST /api/v1/sessao-web/recuperar-senha`:
/// - `404` se e-mail de envio desligado;
/// - `429` + `Retry-After` sob `3/conta/h` ou `10/IP/h`;
/// - resposta `200` neutra idêntica para conta existente, inexistente ou suspensa;
/// - gera link `/redefinir-senha#token=` (nunca `?token=`) e `TTL = 1 h` só para conta ativa (`C3-14.2`).
pub fn processar_solicitar_recuperacao_senha(
    limitador: &mut LimitadorRecuperacaoSenha,
    pedido: &PedidoSolicitarRecuperacao,
) -> Result<DecisaoSolicitarRecuperacao, ErroC3> {
    if !pedido.email_envio_habilitado {
        return Err(ErroC3::nao_encontrado(
            "auth.recuperacao_indisponivel",
            "Recuperação de senha por e-mail não está habilitada.",
        )
        .com_regra("C3-14.2"));
    }
    let conta_existe = pedido.conta_estado.is_some();
    limitador.verificar_e_registrar(
        &pedido.email,
        &pedido.ip_chave,
        conta_existe,
        pedido.agora_s,
    )?;

    let resposta_http_200 = RespostaRecuperarSenha {
        ok: true,
        mensagem: MENSAGEM_RECUPERACAO_NEUTRA.to_owned(),
    };

    if pedido.conta_estado != Some(EstadoConta::Ativa) {
        return Ok(DecisaoSolicitarRecuperacao {
            resposta_http_200,
            revogar_tokens_anteriores_da_pessoa: false,
            novo_registro: None,
            link_fragmento: None,
        });
    }

    let Some(ref pessoa) = pedido.pessoa_real else {
        return Ok(DecisaoSolicitarRecuperacao {
            resposta_http_200,
            revogar_tokens_anteriores_da_pessoa: false,
            novo_registro: None,
            link_fragmento: None,
        });
    };
    let tok_raw = pedido.token_opaco_novo.expor();
    if tok_raw.len() < MIN_ENTROPIA_SESSAO_WEB_BYTES {
        return Err(ErroC3::invalido(
            "auth.token_entropia_insuficiente",
            "Token de recuperação de senha deve ter ao menos 256 bits.",
        )
        .com_regra("C3-14.2"));
    }

    let link = gerar_link_redefinicao_senha(&pedido.origem_publica, tok_raw)?;
    let registro = TokenRecuperacaoSenha {
        id: pedido.id_registro_novo.clone(),
        pessoa: pessoa.trim().to_ascii_lowercase(),
        token_hash: sha256_hex(tok_raw.as_bytes()),
        origem: "email_proprio".to_owned(),
        ip_solicitante: pedido.ip_chave.trim().to_owned(),
        criado_em: pedido.agora_s,
        expira_em: pedido.agora_s.saturating_add(TTL_TOKEN_RECUPERACAO_SENHA_S),
        consumido_em: None,
        revogado_em: None,
    };

    Ok(DecisaoSolicitarRecuperacao {
        resposta_http_200,
        revogar_tokens_anteriores_da_pessoa: true,
        novo_registro: Some(registro),
        link_fragmento: Some(SegredoTexto::novo(link)),
    })
}

/// Efeitos de domínio da redefinição de senha bem-sucedida (`C3-14.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EfeitoRedefinicaoSenha {
    pub pessoa: String,
    pub incrementar_versao_seguranca: bool,
    pub revogar_todas_sessoes_web: bool,
    pub revogar_todos_aparelhos: bool,
    pub revogar_aparelhos_lembrados: bool,
    pub revogar_bilhetes_e_avisos: bool,
    pub gravar_diario_a5_trocar_senha: bool,
    pub namespace_derrubar: String,
    pub emitir_aviso_seguranca: bool,
}

/// Consome token de recuperação via CAS + comparação em tempo constante e retorna efeitos `CM-15` (`C3-14.3`).
pub fn redefinir_senha_com_token(
    registro: &mut TokenRecuperacaoSenha,
    token_corpo: &str,
    nova_senha: &str,
    agora_s: i64,
) -> Result<EfeitoRedefinicaoSenha, ErroC3> {
    validar_comprimento_senha(nova_senha)?;
    if registro.consumido_em.is_some()
        || registro.revogado_em.is_some()
        || registro.expira_em <= registro.criado_em
        || registro.expira_em.saturating_sub(registro.criado_em) > TTL_TOKEN_RECUPERACAO_SENHA_S
        || agora_s < registro.criado_em
        || agora_s >= registro.expira_em
    {
        return Err(ErroC3::nao_autenticado(
            "auth.token_recuperacao_invalido",
            "Token de recuperação inválido, consumido ou expirado.",
        )
        .com_regra("C3-14.3"));
    }

    let hash_fornecido = sha256_hex(token_corpo.trim().as_bytes());
    if !igualdade_tempo_constante(hash_fornecido.as_bytes(), registro.token_hash.as_bytes()) {
        return Err(ErroC3::nao_autenticado(
            "auth.token_recuperacao_invalido",
            "Token de recuperação inválido, consumido ou expirado.",
        )
        .com_regra("C3-14.3"));
    }

    // Consumo único CAS
    registro.consumido_em = Some(agora_s);
    let pessoa_norm = registro.pessoa.trim().to_ascii_lowercase();
    Ok(EfeitoRedefinicaoSenha {
        namespace_derrubar: format!("pessoa:{pessoa_norm}"),
        pessoa: pessoa_norm,
        incrementar_versao_seguranca: true,
        revogar_todas_sessoes_web: true,
        revogar_todos_aparelhos: true,
        revogar_aparelhos_lembrados: true,
        revogar_bilhetes_e_avisos: true,
        gravar_diario_a5_trocar_senha: true,
        emitir_aviso_seguranca: true,
    })
}

// =========================================================================
// C3-15 — Alertas de Acesso Fora do Comum (`ENT-05`) e Deduplicação de Rajada `429`
// =========================================================================

/// Origem conhecida registrada em `auth_origens_conhecidas` (até `20` por pessoa / `90 dias`, `C3-15.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrigemConhecida {
    pub ip_prefixo: String,
    pub ua_familia: String,
    pub pais: String,
    pub primeiro_visto_em: i64,
    pub ultimo_visto_em: i64,
}

/// Alerta sanitizado de acesso fora do comum (zero segredos, destinado a titular + admins, `C3-15.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertaAcessoIncomum {
    pub pessoa: String,
    pub ip_prefixo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pais: Option<String>,
    pub ua_familia: String,
    pub horario_utc_s: i64,
    pub motivo: String,
    pub destinatarios_titular_e_admins: bool,
}

/// Alerta deduplicado de rajada `429` (máx. `1`/conta/`15 min`, destinado a titular + admins, `C3-15.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertaRajada429 {
    pub pessoa: String,
    pub rota: String,
    pub ip_prefixo: String,
    pub horario_utc_s: i64,
    pub destinatarios_titular_e_admins: bool,
}

/// Resultado do registro de autenticação bem-sucedida no rastreador `ENT-05`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoOrigemAcesso {
    pub primeiro_acesso_historico: bool,
    pub origem_nova: bool,
    pub origens_despejadas: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alerta: Option<AlertaAcessoIncomum>,
}

#[derive(Debug, Clone)]
struct EstadoOrigensPessoa {
    origens: Vec<OrigemConhecida>,
}

/// Rastreador puro de origens conhecidas (`20` por pessoa / `90 dias`) e deduplicador de alertas
/// de rajada `429` (`1`/conta/`15 min`) com teto LRU `O(1)` amortizado (`C3-15`).
#[derive(Debug, Clone)]
pub struct RastreadorAlertasAcesso {
    origens_por_pessoa: MapaLruValor<String, EstadoOrigensPessoa>,
    ultimo_alerta_429_por_pessoa: MapaLruValor<String, i64>,
}

impl Default for RastreadorAlertasAcesso {
    fn default() -> Self {
        Self::novo(CAPACIDADE_LRU_AUTH_PADRAO)
    }
}

impl RastreadorAlertasAcesso {
    pub fn novo(capacidade_contas_lru: usize) -> Self {
        Self {
            origens_por_pessoa: MapaLruValor::novo(capacidade_contas_lru),
            ultimo_alerta_429_por_pessoa: MapaLruValor::novo(capacidade_contas_lru),
        }
    }

    pub fn total_contas_rastreadas(&self) -> usize {
        self.origens_por_pessoa.len()
    }

    pub fn total_contas_dedup_429(&self) -> usize {
        self.ultimo_alerta_429_por_pessoa.len()
    }

    /// Retorna as origens atualmente retidas para `pessoa`.
    pub fn origens_da_pessoa(&mut self, pessoa: &str) -> Vec<OrigemConhecida> {
        let p = pessoa.trim().to_ascii_lowercase();
        self.origens_por_pessoa
            .get_mut_tocando(&p)
            .map(|e| e.origens.clone())
            .unwrap_or_default()
    }

    /// Registra autenticação bem-sucedida (`C3-15.1`, `C3-15.2`):
    /// - ignora o 1º acesso histórico da conta (sem alerta);
    /// - retém até `20` origens `(ip_prefixo, ua_familia)` na janela de `90 dias` (fail-closed sob recuo);
    /// - despeja a origem mais antiga (`ultimo_visto_em`) se ultrapassar `20`;
    /// - emite alerta com metadados seguros (zero segredo) ao titular + admins para origem inédita.
    pub fn registrar_autenticacao_sucesso(
        &mut self,
        pessoa: &str,
        ip_prefixo: &str,
        ua_familia: &str,
        pais_proxy_confiavel: Option<&str>,
        agora_s: i64,
    ) -> ResultadoOrigemAcesso {
        let pessoa_norm = pessoa.trim().to_ascii_lowercase();
        let ip = ip_prefixo.trim().to_owned();
        let ua: String = ua_familia.trim().chars().take(64).collect();
        let pais_limpo = pais_proxy_confiavel
            .map(|p| p.trim().to_ascii_uppercase())
            .filter(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_uppercase()));

        if let Some(estado) = self.origens_por_pessoa.get_mut_tocando(&pessoa_norm) {
            // Poda origens com > 90 dias (fail-closed: timestamps futuros permanecem válidos).
            estado.origens.retain(|o| {
                o.ultimo_visto_em > agora_s
                    || agora_s.saturating_sub(o.ultimo_visto_em) < JANELA_ORIGENS_CONHECIDAS_S
            });

            if let Some(existente) = estado
                .origens
                .iter_mut()
                .find(|o| o.ip_prefixo == ip && o.ua_familia == ua)
            {
                existente.ultimo_visto_em = existente.ultimo_visto_em.max(agora_s);
                if let Some(ref pais) = pais_limpo {
                    existente.pais = pais.clone();
                }
                return ResultadoOrigemAcesso {
                    primeiro_acesso_historico: false,
                    origem_nova: false,
                    origens_despejadas: 0,
                    alerta: None,
                };
            }

            let mut despejadas = 0usize;
            while estado.origens.len() >= MAX_ORIGENS_CONHECIDAS_POR_PESSOA {
                if let Some((idx_antiga, _)) = estado
                    .origens
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, o)| (o.ultimo_visto_em, o.primeiro_visto_em))
                {
                    estado.origens.remove(idx_antiga);
                    despejadas += 1;
                } else {
                    break;
                }
            }

            estado.origens.push(OrigemConhecida {
                ip_prefixo: ip.clone(),
                ua_familia: ua.clone(),
                pais: pais_limpo.clone().unwrap_or_default(),
                primeiro_visto_em: agora_s,
                ultimo_visto_em: agora_s,
            });

            return ResultadoOrigemAcesso {
                primeiro_acesso_historico: false,
                origem_nova: true,
                origens_despejadas: despejadas,
                alerta: Some(AlertaAcessoIncomum {
                    pessoa: pessoa_norm,
                    ip_prefixo: ip,
                    pais: pais_limpo,
                    ua_familia: ua,
                    horario_utc_s: agora_s,
                    motivo: "origem_inedita_90d".to_owned(),
                    destinatarios_titular_e_admins: true,
                }),
            };
        }

        // Primeiro acesso histórico da conta: grava sem emitir alerta (`C3-15.2`).
        self.origens_por_pessoa.inserir(
            pessoa_norm,
            EstadoOrigensPessoa {
                origens: vec![OrigemConhecida {
                    ip_prefixo: ip,
                    ua_familia: ua,
                    pais: pais_limpo.unwrap_or_default(),
                    primeiro_visto_em: agora_s,
                    ultimo_visto_em: agora_s,
                }],
            },
        );
        ResultadoOrigemAcesso {
            primeiro_acesso_historico: true,
            origem_nova: true,
            origens_despejadas: 0,
            alerta: None,
        }
    }

    /// Deduplica alerta de rajada `429` contra conta existente (máx. `1`/conta/`15 min`,
    /// fail-closed sob recuo de relógio, `C3-15.3`).
    pub fn registrar_rajada_429(
        &mut self,
        pessoa: &str,
        conta_existe: bool,
        rota: &str,
        ip_prefixo: &str,
        agora_s: i64,
    ) -> Option<AlertaRajada429> {
        if !conta_existe {
            return None;
        }
        let pessoa_norm = pessoa.trim().to_ascii_lowercase();
        if pessoa_norm.is_empty() {
            return None;
        }

        if let Some(ultimo_s) = self
            .ultimo_alerta_429_por_pessoa
            .get_mut_tocando(&pessoa_norm)
        {
            if agora_s < *ultimo_s
                || agora_s.saturating_sub(*ultimo_s) < COOLDOWN_ALERTA_RAJADA_429_S
            {
                return None;
            }
            *ultimo_s = agora_s;
        } else {
            self.ultimo_alerta_429_por_pessoa
                .inserir(pessoa_norm.clone(), agora_s);
        }

        Some(AlertaRajada429 {
            pessoa: pessoa_norm,
            rota: rota.trim().to_owned(),
            ip_prefixo: ip_prefixo.trim().to_owned(),
            horario_utc_s: agora_s,
            destinatarios_titular_e_admins: true,
        })
    }
}
