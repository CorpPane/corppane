#![forbid(unsafe_code)]

//! Domínio puro do Caderno 11 (`N4f` · v1.5 — `C11-01..C11-39`, `C11-41..C11-44`):
//! Rede e Tráfego da Base.
//!
//! - [`mod.rs`]: constantes de nomes fixos do kernel (`C11-03.2`), envelope de erros `S-44`
//!   (`ErroC11`), CIDR canônico (`CidrCanonico`, `C11-21.1`/`C11-43`), faixas reservadas
//!   (`C11-21.4`), matriz fechada de autorização (`C11-05`/`C11-41`), tabela de origens do
//!   `ajudante` (`C11-36.4`/`C11-36.5`), SHA-256 puro em Rust, comparação em tempo constante e
//!   [`TokenConfirmacao`] com `Debug` `[REDACTED]`;
//! - [`firewall_e_emergencia`]: detecção de gestor, deriva de política (`C11-15.3`), validação de
//!   `rede_portas` (`C11-16`/`C11-17`), porta de emergência (`C11-18`), duas fases + prova `ct mark`
//!   e reconciliação pós-religada (`C11-19`), receita `firewall_base` (`C11-20`) e compilador JSON
//!   tipado para `nft` (`C11-06`/`C11-37.3`/`C11-43`);
//! - [`bloqueios_e_escudos`]: validação de `rede_bloqueios`, `rede_protegidos` e proteção dinâmica
//!   (`C11-21`), lotes do `ajudante` com teto global `65.536` e `600/h` (`C11-22`/`C11-36`/`C11-37`),
//!   índice L7 em trie binária comprimida `O(32)/O(128)` (`C11-23`/`C11-42`), escudo L7 fail-closed
//!   com LRU (`C11-24`) e escudo L4 `/32`+`/64` (`C11-25`);
//! - [`banda_e_contagem`]: contagem monotônica, WAN com `boot_id`, troca de sentido em contêiner,
//!   filtro de salto, isolamento de membro e cardinalidade (`C11-07..C11-11`/`C11-35`), cota mensal
//!   e picos (`C11-12`/`C11-13`), banda/classes/invariante `interativo`/limites (`C11-27..C11-31`) e
//!   auditoria de exposição (`C11-32..C11-34`).

use std::cmp::Ordering;
use std::error::Error;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use nucleo_fundacao::recusa::Recusa;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub mod banda_e_contagem;
pub mod bloqueios_e_escudos;
pub mod firewall_e_emergencia;
pub mod repositorio;

// ── Nomes fixos do kernel (`C11-03.2`) ──────────────────────────────────────────────────────

pub const TABELA_NFT_FAMILIA: &str = "inet";
pub const TABELA_NFT_NOME: &str = "orq_rede";
pub const TABELA_NFT_COMPLETA: &str = "inet orq_rede";

pub const CONJUNTO_BLOQUEIO_V4: &str = "bloqueio_v4";
pub const CONJUNTO_BLOQUEIO_V6: &str = "bloqueio_v6";
pub const CONJUNTO_BLOQUEIO_AMPLO_V4: &str = "bloqueio_amplo_v4";
pub const CONJUNTO_BLOQUEIO_AMPLO_V6: &str = "bloqueio_amplo_v6";
pub const CONJUNTO_PROTEGIDOS_V4: &str = "protegidos_v4";
pub const CONJUNTO_PROTEGIDOS_V6: &str = "protegidos_v6";
pub const CONJUNTO_EMERGENCIA_V4: &str = "emergencia_v4";
pub const CONJUNTO_EMERGENCIA_V6: &str = "emergencia_v6";

pub const CONJUNTO_BLOQUEIO_AUTO_V4: &str = "bloqueio_auto_v4";
pub const CONJUNTO_BLOQUEIO_AUTO_V6: &str = "bloqueio_auto_v6";
pub const CONJUNTO_ESCUDO_METER_V4: &str = "escudo_meter_v4";
pub const CONJUNTO_ESCUDO_METER_V6: &str = "escudo_meter_v6";
pub const CONJUNTO_PROVA_V4: &str = "prova_v4";
pub const CONJUNTO_PROVA_V6: &str = "prova_v6";

pub const CONJUNTO_TAMANHO_PADRAO: u32 = 65_536;
pub const CONJUNTO_PROVA_TAMANHO: u32 = 4_096;

pub const DISPOSITIVO_IFB_ENTRADA: &str = "orq-ifb0";
pub const PREFIXO_COMENTARIO_UFW: &str = "orq:";

/// TTL máximo de desafio Nível 3 administrativo (`CM-27`, `120 s`).
pub const TTL_DESAFIO_NIVEL3_MAX_S: i64 = 120;

// ── Códigos normativos de erro (`S-44`, `C11-05`..`C11-41`) ─────────────────────────────────

pub const ERRO_ORIGEM_INVALIDA: &str = "rede.origem_invalida";
pub const ERRO_PORTA_PROIBIDA: &str = "rede.porta_proibida";
pub const ERRO_PORTA_SO_ORIGEM_RESTRITA: &str = "rede.porta_so_origem_restrita";
pub const ERRO_USAR_FLUXO_EMERGENCIA: &str = "rede.usar_fluxo_emergencia";
pub const ERRO_GESTAO_SOMENTE_LEITURA: &str = "rede.gestao_somente_leitura";
pub const ERRO_EMERGENCIA_DIVERGENTE: &str = "rede.emergencia_divergente";
pub const ERRO_EMERGENCIA_COBERTA_POR_FECHAR: &str = "rede.emergencia_coberta_por_fechar";
pub const ERRO_EMERGENCIA_SEM_PROVA: &str = "rede.emergencia_sem_prova";
pub const ERRO_ORIGEM_PROVA_INVALIDA: &str = "rede.origem_prova_invalida";
pub const ERRO_ALTERACAO_EM_ANDAMENTO: &str = "rede.alteracao_em_andamento";
pub const ERRO_ALTERACAO_VENCIDA: &str = "rede.alteracao_vencida";
pub const ERRO_EXIGE_DUAS_FASES: &str = "rede.exige_duas_fases";
pub const ERRO_BLOQUEIO_COBRE_PROTEGIDO: &str = "rede.bloqueio_cobre_protegido";
pub const ERRO_BLOQUEIO_FAIXA_RESERVADA: &str = "rede.bloqueio_faixa_reservada";
pub const ERRO_BLOQUEIO_DERRUBA_SESSAO: &str = "rede.bloqueio_derruba_sessao";
pub const ERRO_BLOQUEIOS_MAXIMO: &str = "rede.bloqueios_maximo";
pub const ERRO_ORIGEM_BLOQUEADA: &str = "rede.origem_bloqueada";
pub const ERRO_INTERATIVO_ABAIXO_DO_PISO: &str = "rede.interativo_abaixo_do_piso";
pub const ERRO_ITEM_INTERATIVO: &str = "rede.item_interativo";
pub const ERRO_LIMITES_MAXIMO: &str = "rede.limites_maximo";
pub const ERRO_JANELA_INVALIDA: &str = "rede.janela_invalida";
pub const ERRO_SOMENTE_APPS: &str = "acesso.somente_apps";

pub const ERRO_NAO_AUTENTICADO: &str = "acesso.nao_autenticado";
pub const ERRO_ORIGEM_HTTP_NEGADA: &str = "acesso.origem_negada";
pub const ERRO_FRONTEIRA_NATIVA_NEGADA: &str = "acesso.fronteira_nativa";
pub const ERRO_DOIS_FATORES_PENDENTE: &str = "acesso.dois_fatores_pendente";
pub const ERRO_REQUER_ADMINISTRADOR: &str = "rede.requer_administrador";
pub const ERRO_REQUER_PESSOA: &str = "rede.requer_pessoa";
pub const ERRO_REQUER_NIVEL3: &str = "rede.requer_nivel3";
pub const ERRO_APARELHO_SOMENTE_LEITURA: &str = "rede.aparelho_somente_leitura";
pub const ERRO_ORIGEM_AUTORIZACAO_NEGADA: &str = "rede.origem_autorizacao_negada";
pub const ERRO_GARANTIAS_ACIMA_DE_100: &str = "rede.garantias_acima_de_100";
pub const ERRO_BLOQUEIO_AMPLO_SEM_ALTERACAO: &str = "rede.bloqueio_amplo_sem_alteracao";
pub const ERRO_PROTEGIDOS_MAXIMO: &str = "rede.protegidos_maximo";
pub const ERRO_RATE_LIMIT: &str = "rede.rate_limit_excedido";
pub const ERRO_ENTRADA_INVALIDA: &str = "rede.entrada_invalida";
pub const ERRO_CONFLITO: &str = "rede.conflito";
pub const ERRO_TOKEN_INVALIDO: &str = "rede.token_invalido";
pub const ERRO_HASH_DIVERGENTE: &str = "rede.hash_divergente";
pub const ERRO_APLICACAO_PENDENTE: &str = "rede.aplicacao_pendente";

/// Erro tipado de domínio de Rede e Tráfego alinhado ao envelope único `S-44`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ErroC11 {
    pub status: u16,
    pub codigo: String,
    pub mensagem: String,
    pub pode_repetir: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regra: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Em caixa: mantém o `Err` pequeno (`clippy::result_large_err`); o JSON sai igual.
    pub detalhes: Option<Box<Value>>,
}

impl ErroC11 {
    pub fn nova(
        status: u16,
        codigo: impl Into<String>,
        mensagem: impl Into<String>,
        pode_repetir: bool,
        regra: Option<&str>,
    ) -> Self {
        Self {
            status,
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            pode_repetir,
            regra: regra.map(str::to_owned),
            detalhes: None,
        }
    }

    pub fn entrada_invalida(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(400, codigo, mensagem, false, None)
    }

    pub fn nao_autenticado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(401, codigo, mensagem, false, None)
    }

    pub fn proibido(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(403, codigo, mensagem, false, None)
    }

    pub fn nao_encontrado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(404, codigo, mensagem, false, None)
    }

    pub fn conflito(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(409, codigo, mensagem, false, None)
    }

    pub fn expirado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(410, codigo, mensagem, false, None)
    }

    pub fn muitas_requisicoes(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(429, codigo, mensagem, true, None)
    }

    pub fn com_regra(mut self, regra: impl Into<String>) -> Self {
        self.regra = Some(regra.into());
        self
    }

    pub fn com_detalhes(mut self, detalhes: Value) -> Self {
        self.detalhes = Some(Box::new(detalhes));
        self
    }

    pub fn para_recusa(&self) -> Recusa {
        Recusa::nova(self.status, format!("{}: {}", self.codigo, self.mensagem))
    }
}

impl fmt::Display for ErroC11 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{} {}] {}", self.status, self.codigo, self.mensagem)
    }
}

impl Error for ErroC11 {}

impl From<ErroC11> for Recusa {
    fn from(erro: ErroC11) -> Self {
        erro.para_recusa()
    }
}

// ── SHA-256 puro em Rust e comparação em tempo constante ────────────────────────────────────

const SHA256_H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

fn comprimir_bloco_sha256(estado: &mut [u32; 8], bloco: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, word) in w.iter_mut().take(16).enumerate() {
        let base = i * 4;
        *word = u32::from_be_bytes([
            bloco[base],
            bloco[base + 1],
            bloco[base + 2],
            bloco[base + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *estado;
    for (&k, &wi) in SHA256_K.iter().zip(w.iter()) {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(k)
            .wrapping_add(wi);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    estado[0] = estado[0].wrapping_add(a);
    estado[1] = estado[1].wrapping_add(b);
    estado[2] = estado[2].wrapping_add(c);
    estado[3] = estado[3].wrapping_add(d);
    estado[4] = estado[4].wrapping_add(e);
    estado[5] = estado[5].wrapping_add(f);
    estado[6] = estado[6].wrapping_add(g);
    estado[7] = estado[7].wrapping_add(h);
}

/// SHA-256 puro em Rust (FIPS 180-4, zero dependência externa e zero `unsafe`).
pub fn sha256_bytes(dados: &[u8]) -> [u8; 32] {
    let mut estado = SHA256_H0;
    let (blocos, resto) = dados.as_chunks::<64>();
    for bloco in blocos {
        comprimir_bloco_sha256(&mut estado, bloco);
    }

    let mut final_bloco = [0u8; 64];
    let resto_len = resto.len();
    final_bloco[..resto_len].copy_from_slice(resto);
    final_bloco[resto_len] = 0x80;

    if resto_len >= 56 {
        comprimir_bloco_sha256(&mut estado, &final_bloco);
        final_bloco = [0u8; 64];
    }

    let bits = (dados.len() as u64).wrapping_mul(8);
    final_bloco[56..64].copy_from_slice(&bits.to_be_bytes());
    comprimir_bloco_sha256(&mut estado, &final_bloco);

    let mut saida = [0u8; 32];
    for (i, word) in estado.iter().enumerate() {
        saida[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    saida
}

/// Codifica bytes em hexadecimal minúsculo.
pub fn bytes_para_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Calcula SHA-256 em hexadecimal minúsculo (`64` dígitos).
pub fn sha256_hex(dados: &[u8]) -> String {
    bytes_para_hex(&sha256_bytes(dados))
}

/// Valida formato canônico de hash SHA-256 (`64` dígitos hexadecimais minúsculos).
pub fn validar_hash_sha256_hex(hash: &str) -> Result<(), ErroC11> {
    if hash.len() != 64 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(ErroC11::entrada_invalida(
            ERRO_HASH_DIVERGENTE,
            "Hash SHA-256 deve ter exatamente 64 dígitos hexadecimais minúsculos.",
        ));
    }
    Ok(())
}

/// Comparação em tempo constante para segredos, tokens e hashes (`token_confirmacao`, `hash_sha256`).
pub fn igual_tempo_constante(a: &[u8], b: &[u8]) -> bool {
    let mut diff: u8 = if a.len() == b.len() { 0 } else { 1 };
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// Token de confirmação de 256 bits de alteração em duas fases (`C11-19.2`), com `Debug`/`Display`
/// sempre redatados para `[REDACTED]`, comparação em tempo constante e limpeza de memória em `Drop`.
#[derive(Clone)]
pub struct TokenConfirmacao {
    valor: Vec<u8>,
}

impl PartialEq for TokenConfirmacao {
    fn eq(&self, other: &Self) -> bool {
        igual_tempo_constante(&self.valor, &other.valor)
    }
}

impl Eq for TokenConfirmacao {}

impl Serialize for TokenConfirmacao {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.como_str_sensivel())
    }
}

impl<'de> Deserialize<'de> for TokenConfirmacao {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let texto = String::deserialize(deserializer)?;
        Self::novo(texto).map_err(serde::de::Error::custom)
    }
}

impl TokenConfirmacao {
    /// Constrói um token de confirmação de entrada (`1..=256` ASCII imprimíveis sem espaço).
    pub fn novo(valor: impl Into<String>) -> Result<Self, ErroC11> {
        let s = valor.into();
        if s.is_empty() || s.len() > 256 || !s.bytes().all(|b| matches!(b, 0x21..=0x7e)) {
            return Err(ErroC11::entrada_invalida(
                ERRO_TOKEN_INVALIDO,
                "token_confirmacao deve ter entre 1 e 256 caracteres ASCII imprimíveis sem espaços.",
            )
            .com_regra("C11-19.2"));
        }
        Ok(Self {
            valor: s.into_bytes(),
        })
    }

    /// Constrói e valida um token gerado de alta entropia (`>= 32` caracteres ASCII imprimíveis).
    pub fn novo_alta_entropia(valor: impl Into<String>) -> Result<Self, ErroC11> {
        let token = Self::novo(valor)?;
        if token.valor.len() < 32 {
            return Err(ErroC11::entrada_invalida(
                ERRO_TOKEN_INVALIDO,
                "token_confirmacao gerado deve ter pelo menos 32 caracteres.",
            )
            .com_regra("C11-19.2"));
        }
        Ok(token)
    }

    /// Constrói token canônico de 256 bits (`64` dígitos hexadecimais minúsculos) a partir de 32 bytes.
    pub fn de_bytes_256(bytes: [u8; 32]) -> Self {
        Self {
            valor: bytes_para_hex(&bytes).into_bytes(),
        }
    }

    /// Acesso explícito para emissão única no corpo HTTP `202` (nunca URL nem log).
    pub fn como_str_sensivel(&self) -> &str {
        std::str::from_utf8(&self.valor).unwrap_or_default()
    }

    /// Calcula o SHA-256 hex gravado em `rede_alteracoes.token_confirmacao_hash`.
    pub fn hash_sha256_hex(&self) -> String {
        sha256_hex(&self.valor)
    }

    /// Confere este token contra um `token_confirmacao_hash` em tempo constante.
    pub fn conferir_hash(&self, hash_esperado_hex: &str) -> bool {
        if validar_hash_sha256_hex(hash_esperado_hex).is_err() {
            return false;
        }
        let calculado = self.hash_sha256_hex();
        igual_tempo_constante(calculado.as_bytes(), hash_esperado_hex.as_bytes())
    }
}

impl Drop for TokenConfirmacao {
    fn drop(&mut self) {
        for b in &mut self.valor {
            *b = std::hint::black_box(0);
        }
        for slot in self.valor.spare_capacity_mut() {
            slot.write(std::hint::black_box(0));
        }
        std::hint::black_box(self.valor.as_ptr());
        self.valor.clear();
    }
}

impl fmt::Debug for TokenConfirmacao {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenConfirmacao([REDACTED])")
    }
}

impl fmt::Display for TokenConfirmacao {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

// ── Utilitários de validação ASCII/UTF-8 seguros ────────────────────────────────────────────

/// Confere comentário UFW pertencente ao núcleo (`orq:<id>`, `C11-03.2`).
pub fn comentario_ufw_para_id(id: &str) -> Result<String, ErroC11> {
    if id.len() < 8
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Identificador de regra de porta inválido para comentário UFW orq:<id>.",
        )
        .com_regra("C11-03.2"));
    }
    Ok(format!("{PREFIXO_COMENTARIO_UFW}{id}"))
}

/// Retorna `true` se o comentário de regra UFW pertence ao núcleo (`orq:<id>`).
pub fn eh_comentario_ufw_do_nucleo(comentario: &str) -> bool {
    let Some(resto) = comentario.strip_prefix(PREFIXO_COMENTARIO_UFW) else {
        return false;
    };
    !resto.is_empty()
        && resto.len() <= 64
        && resto
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Valida nome de interface de rede Linux (`1..=15` caracteres `[a-zA-Z0-9._-]`).
pub fn validar_interface_rede(nome: &str) -> Result<(), ErroC11> {
    if nome.is_empty()
        || nome.len() > 15
        || !nome
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Nome de interface de rede inválido (esperado 1..=15 caracteres [a-zA-Z0-9._-]).",
        )
        .com_regra("C11-40"));
    }
    Ok(())
}

/// Valida nome de unidade do gerenciador de serviços (`C11-36.1`:
/// `^[a-zA-Z0-9@._-]{1,128}\.(service|scope|slice)$`).
pub fn validar_nome_unidade_systemd(nome: &str) -> Result<(), ErroC11> {
    let raiz = nome
        .strip_suffix(".service")
        .or_else(|| nome.strip_suffix(".scope"))
        .or_else(|| nome.strip_suffix(".slice"));
    let Some(stem) = raiz else {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Unidade deve terminar com .service, .scope ou .slice.",
        )
        .com_regra("C11-36.1"));
    };
    if stem.is_empty()
        || stem.len() > 128
        || stem.contains("..")
        || !stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'_' | b'-'))
    {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Nome de unidade fora do padrão fechado [a-zA-Z0-9@._-]{1,128}.(service|scope|slice).",
        )
        .com_regra("C11-36.1"));
    }
    Ok(())
}

/// Detecta caracteres de controle ASCII/Unicode (C0, DEL, C1) ou direcionais bidi.
pub fn contem_controle(texto: &str) -> bool {
    texto.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'
            )
    })
}

// ── CIDR canônico (`C11-21.1`, `C11-43`) ────────────────────────────────────────────────────

/// Família de endereço IP canônica (`4` ou `6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FamiliaIp {
    Ipv4,
    Ipv6,
}

impl FamiliaIp {
    pub const fn como_u8(self) -> u8 {
        match self {
            Self::Ipv4 => 4,
            Self::Ipv6 => 6,
        }
    }

    pub const fn max_prefixo(self) -> u8 {
        match self {
            Self::Ipv4 => 32,
            Self::Ipv6 => 128,
        }
    }
}

/// Normaliza endereço IP: IPv4 mapeado em IPv6 (`::ffff:a.b.c.d`) vira `IpAddr::V4` (`C11-43`).
pub fn normalizar_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Cobertura agregada de faixas IPv6 sem risco de estouro de `u128`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoberturaV6 {
    /// Espaço IPv6 integral (`2^128` endereços).
    EspacoInteiro,
    /// Quantidade exata de endereços estritamente menor que `2^128`.
    Enderecos(u128),
}

impl CoberturaV6 {
    /// Verdadeiro quando a cobertura soma metade (`2^127`) ou mais do espaço IPv6.
    pub const fn atinge_metade_ou_mais(self) -> bool {
        match self {
            Self::EspacoInteiro => true,
            Self::Enderecos(n) => n >= (1u128 << 127),
        }
    }
}

/// Faixa CIDR normalizada com bits de host zerados e intervalo numérico `[inicio, fim]`.
///
/// IPv4 mapeado em IPv6 (`::ffff:0:0/96` com prefixo `>= 96`) é convertido para IPv4 (`C11-43`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CidrCanonico {
    familia: FamiliaIp,
    prefixo: u8,
    inicio: u128,
    fim: u128,
}

impl CidrCanonico {
    /// Constrói CIDR IPv4 normalizado a partir de endereço e prefixo `0..=32`.
    pub fn de_v4(ip: Ipv4Addr, prefixo: u8) -> Result<Self, ErroC11> {
        if prefixo > 32 {
            return Err(ErroC11::entrada_invalida(
                ERRO_ORIGEM_INVALIDA,
                "Prefixo IPv4 fora da faixa 0..=32.",
            )
            .com_regra("C11-21.1"));
        }
        let bits = u32::from(ip);
        let mascara = if prefixo == 0 {
            0u32
        } else {
            u32::MAX << (32 - prefixo)
        };
        let inicio = bits & mascara;
        let fim = inicio | !mascara;
        Ok(Self {
            familia: FamiliaIp::Ipv4,
            prefixo,
            inicio: u128::from(inicio),
            fim: u128::from(fim),
        })
    }

    /// Constrói CIDR IPv6 normalizado (convertendo `::ffff:` com prefixo `>= 96` para IPv4).
    pub fn de_v6(ip: Ipv6Addr, prefixo: u8) -> Result<Self, ErroC11> {
        if prefixo > 128 {
            return Err(ErroC11::entrada_invalida(
                ERRO_ORIGEM_INVALIDA,
                "Prefixo IPv6 fora da faixa 0..=128.",
            )
            .com_regra("C11-21.1"));
        }
        let bits = u128::from(ip);
        let mascara = if prefixo == 0 {
            0u128
        } else {
            u128::MAX << (128 - prefixo)
        };
        let inicio = bits & mascara;
        let fim = inicio | !mascara;

        // Normalização obrigatória (`C11-43`): IPv4 mapeado em IPv6 (`::ffff:0:0/96`) vira IPv4.
        if prefixo >= 96 && (inicio >> 32) == 0xffff {
            let v4_inicio = (inicio & 0xffff_ffff) as u32;
            let prefixo_v4 = prefixo - 96;
            return Self::de_v4(Ipv4Addr::from(v4_inicio), prefixo_v4);
        }

        Ok(Self {
            familia: FamiliaIp::Ipv6,
            prefixo,
            inicio,
            fim,
        })
    }

    /// Constrói CIDR de endereço único (`/32` em IPv4 ou `/128` em IPv6, normalizando `::ffff:`).
    pub fn de_ip(ip: IpAddr) -> Self {
        match normalizar_ip(ip) {
            IpAddr::V4(v4) => {
                let n = u128::from(u32::from(v4));
                Self {
                    familia: FamiliaIp::Ipv4,
                    prefixo: 32,
                    inicio: n,
                    fim: n,
                }
            }
            IpAddr::V6(v6) => {
                let n = u128::from(v6);
                Self {
                    familia: FamiliaIp::Ipv6,
                    prefixo: 128,
                    inicio: n,
                    fim: n,
                }
            }
        }
    }

    /// Constrói CIDR com prefixo arbitrário a partir de `IpAddr` (normalizando `::ffff:`).
    pub fn de_ip_e_prefixo(ip: IpAddr, prefixo: u8) -> Result<Self, ErroC11> {
        match ip {
            IpAddr::V4(v4) => Self::de_v4(v4, prefixo),
            IpAddr::V6(v6) => Self::de_v6(v6, prefixo),
        }
    }

    /// Analisa estritamente `<ip>/<prefixo>` sem espaços nem caracteres de controle.
    pub fn parse(entrada: &str) -> Result<Self, ErroC11> {
        if entrada.is_empty()
            || entrada.len() > 49
            || entrada.trim() != entrada
            || contem_controle(entrada)
        {
            return Err(ErroC11::entrada_invalida(
                ERRO_ORIGEM_INVALIDA,
                "Faixa CIDR inválida ou com espaços/caracteres proibidos.",
            )
            .com_regra("C11-21.1"));
        }
        let Some((ip_str, pref_str)) = entrada.split_once('/') else {
            return Err(ErroC11::entrada_invalida(
                ERRO_ORIGEM_INVALIDA,
                "Faixa CIDR deve conter '/' seguido do prefixo numérico.",
            )
            .com_regra("C11-21.1"));
        };
        if pref_str.is_empty()
            || pref_str.len() > 3
            || !pref_str.bytes().all(|b| b.is_ascii_digit())
            || (pref_str.len() > 1 && pref_str.starts_with('0'))
        {
            return Err(ErroC11::entrada_invalida(
                ERRO_ORIGEM_INVALIDA,
                "Prefixo CIDR deve ser inteiro decimal sem zeros à esquerda.",
            )
            .com_regra("C11-21.1"));
        }
        let prefixo: u8 = pref_str.parse().map_err(|_| {
            ErroC11::entrada_invalida(ERRO_ORIGEM_INVALIDA, "Prefixo CIDR fora de faixa.")
                .com_regra("C11-21.1")
        })?;
        let ip: IpAddr = ip_str.parse().map_err(|_| {
            ErroC11::entrada_invalida(ERRO_ORIGEM_INVALIDA, "Endereço IP inválido na faixa CIDR.")
                .com_regra("C11-21.1")
        })?;
        Self::de_ip_e_prefixo(ip, prefixo)
    }

    pub const fn familia(&self) -> FamiliaIp {
        self.familia
    }

    pub const fn prefixo(&self) -> u8 {
        self.prefixo
    }

    pub const fn inicio_u128(&self) -> u128 {
        self.inicio
    }

    pub const fn fim_u128(&self) -> u128 {
        self.fim
    }

    pub const fn inicio_v4(&self) -> Option<u32> {
        match self.familia {
            FamiliaIp::Ipv4 => Some(self.inicio as u32),
            FamiliaIp::Ipv6 => None,
        }
    }

    pub const fn fim_v4(&self) -> Option<u32> {
        match self.familia {
            FamiliaIp::Ipv4 => Some(self.fim as u32),
            FamiliaIp::Ipv6 => None,
        }
    }

    /// Início do intervalo em hexadecimal minúsculo de largura fixa (`8` IPv4 / `32` IPv6).
    pub fn inicio_hex(&self) -> String {
        match self.familia {
            FamiliaIp::Ipv4 => format!("{:08x}", self.inicio as u32),
            FamiliaIp::Ipv6 => format!("{:032x}", self.inicio),
        }
    }

    /// Fim do intervalo em hexadecimal minúsculo de largura fixa (`8` IPv4 / `32` IPv6).
    pub fn fim_hex(&self) -> String {
        match self.familia {
            FamiliaIp::Ipv4 => format!("{:08x}", self.fim as u32),
            FamiliaIp::Ipv6 => format!("{:032x}", self.fim),
        }
    }

    /// Texto canônico `<rede>/<prefixo>` (RFC 5952 para IPv6).
    pub fn texto_canonico(&self) -> String {
        match self.familia {
            FamiliaIp::Ipv4 => format!("{}/{}", Ipv4Addr::from(self.inicio as u32), self.prefixo),
            FamiliaIp::Ipv6 => format!("{}/{}", Ipv6Addr::from(self.inicio), self.prefixo),
        }
    }

    /// Endereço de rede (bits de host zerados).
    pub fn ip_rede(&self) -> IpAddr {
        match self.familia {
            FamiliaIp::Ipv4 => IpAddr::V4(Ipv4Addr::from(self.inicio as u32)),
            FamiliaIp::Ipv6 => IpAddr::V6(Ipv6Addr::from(self.inicio)),
        }
    }

    /// Verdadeiro se `ip` (após normalização de IPv4-mapped) pertence a esta faixa.
    pub fn contem_ip(&self, ip: IpAddr) -> bool {
        match (self.familia, normalizar_ip(ip)) {
            (FamiliaIp::Ipv4, IpAddr::V4(v4)) => {
                let n = u128::from(u32::from(v4));
                (self.inicio..=self.fim).contains(&n)
            }
            (FamiliaIp::Ipv6, IpAddr::V6(v6)) => {
                let n = u128::from(v6);
                (self.inicio..=self.fim).contains(&n)
            }
            _ => false,
        }
    }

    /// Verdadeiro se esta faixa cobre integralmente `outro`.
    pub const fn cobre(&self, outro: &Self) -> bool {
        matches!(
            (self.familia, outro.familia),
            (FamiliaIp::Ipv4, FamiliaIp::Ipv4) | (FamiliaIp::Ipv6, FamiliaIp::Ipv6)
        ) && self.inicio <= outro.inicio
            && self.fim >= outro.fim
    }

    /// Verdadeiro se existe ao menos um endereço em comum entre `self` e `outro`.
    pub const fn intercepta(&self, outro: &Self) -> bool {
        matches!(
            (self.familia, outro.familia),
            (FamiliaIp::Ipv4, FamiliaIp::Ipv4) | (FamiliaIp::Ipv6, FamiliaIp::Ipv6)
        ) && self.inicio <= outro.fim
            && self.fim >= outro.inicio
    }
}

impl Ord for CidrCanonico {
    fn cmp(&self, other: &Self) -> Ordering {
        self.familia
            .cmp(&other.familia)
            .then_with(|| self.inicio.cmp(&other.inicio))
            .then_with(|| self.fim.cmp(&other.fim))
            .then_with(|| self.prefixo.cmp(&other.prefixo))
    }
}

impl PartialOrd for CidrCanonico {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for CidrCanonico {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.texto_canonico())
    }
}

impl Serialize for CidrCanonico {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.texto_canonico())
    }
}

impl<'de> Deserialize<'de> for CidrCanonico {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let texto = String::deserialize(deserializer)?;
        Self::parse(&texto).map_err(serde::de::Error::custom)
    }
}

/// Calcula a cobertura única (mesclando sobreposições e adjacências) das faixas IPv4.
pub fn soma_cobertura_v4(cidrs: &[CidrCanonico]) -> u64 {
    let mut intervalos: Vec<(u64, u64)> = cidrs
        .iter()
        .filter(|c| c.familia == FamiliaIp::Ipv4)
        .map(|c| (c.inicio as u64, c.fim as u64))
        .collect();
    if intervalos.is_empty() {
        return 0;
    }
    intervalos.sort_unstable();
    let mut total: u64 = 0;
    let mut iter = intervalos.into_iter();
    if let Some((mut cur_ini, mut cur_fim)) = iter.next() {
        for (ini, fim) in iter {
            if ini <= cur_fim.saturating_add(1) {
                if fim > cur_fim {
                    cur_fim = fim;
                }
            } else {
                total = total.saturating_add(cur_fim - cur_ini + 1);
                cur_ini = ini;
                cur_fim = fim;
            }
        }
        total = total.saturating_add(cur_fim - cur_ini + 1);
    }
    total
}

/// Calcula a cobertura única (mesclando sobreposições e adjacências) das faixas IPv6.
pub fn soma_cobertura_v6(cidrs: &[CidrCanonico]) -> CoberturaV6 {
    let mut intervalos: Vec<(u128, u128)> = cidrs
        .iter()
        .filter(|c| c.familia == FamiliaIp::Ipv6)
        .map(|c| (c.inicio, c.fim))
        .collect();
    if intervalos.is_empty() {
        return CoberturaV6::Enderecos(0);
    }
    intervalos.sort_unstable();
    let mut total: u128 = 0;
    let mut iter = intervalos.into_iter();
    if let Some((mut cur_ini, mut cur_fim)) = iter.next() {
        for (ini, fim) in iter {
            if ini <= cur_fim.saturating_add(1) {
                if fim > cur_fim {
                    cur_fim = fim;
                }
            } else {
                if cur_ini == 0 && cur_fim == u128::MAX {
                    return CoberturaV6::EspacoInteiro;
                }
                let tam = (cur_fim - cur_ini) + 1;
                match total.checked_add(tam) {
                    Some(v) => total = v,
                    None => return CoberturaV6::EspacoInteiro,
                }
                cur_ini = ini;
                cur_fim = fim;
            }
        }
        if cur_ini == 0 && cur_fim == u128::MAX {
            return CoberturaV6::EspacoInteiro;
        }
        let tam = (cur_fim - cur_ini) + 1;
        match total.checked_add(tam) {
            Some(v) => total = v,
            None => return CoberturaV6::EspacoInteiro,
        }
    }
    CoberturaV6::Enderecos(total)
}

/// Verdadeiro se a soma das faixas IPv4 ou das faixas IPv6 cobre `>= 50%` do respectivo espaço.
pub fn cobertura_atinge_metade_ou_mais(cidrs: &[CidrCanonico]) -> bool {
    soma_cobertura_v4(cidrs) >= (1u64 << 31) || soma_cobertura_v6(cidrs).atinge_metade_ou_mais()
}

/// Mascara um endereço IP para exibição padrão em conexões (`/24` em IPv4, `/48` em IPv6, `C11-38`).
pub fn mascarar_ip_conexao(ip: IpAddr) -> String {
    match normalizar_ip(ip) {
        IpAddr::V4(v4) => {
            let rede = u32::from(v4) & 0xffff_ff00;
            format!("{}/24", Ipv4Addr::from(rede))
        }
        IpAddr::V6(v6) => {
            let rede = u128::from(v6) & (u128::MAX << (128 - 48));
            format!("{}/48", Ipv6Addr::from(rede))
        }
    }
}

/// Converte um IP para a granularidade de prova de acesso e escudo L4 (`/32` IPv4, `/64` IPv6).
pub fn prefixo_l4_ou_prova(ip: IpAddr) -> CidrCanonico {
    match normalizar_ip(ip) {
        IpAddr::V4(v4) => {
            let n = u128::from(u32::from(v4));
            CidrCanonico {
                familia: FamiliaIp::Ipv4,
                prefixo: 32,
                inicio: n,
                fim: n,
            }
        }
        IpAddr::V6(v6) => {
            let mascara = u128::MAX << 64;
            let inicio = u128::from(v6) & mascara;
            let fim = inicio | !mascara;
            CidrCanonico {
                familia: FamiliaIp::Ipv6,
                prefixo: 64,
                inicio,
                fim,
            }
        }
    }
}

// ── Faixas reservadas embutidas (`C11-21.4`) ────────────────────────────────────────────────

/// Escopo de restrição de uma faixa reservada (`C11-21.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoFaixaReservada {
    /// Nunca pode ser bloqueada (nem com Nível 3) nem usada como origem de prova de acesso.
    Sempre,
    /// Faixa privada (`auto_e_sem_n3`): bloqueio automático proibido; manual só com Nível 3.
    Privada,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaixaReservadaDef {
    pub familia: FamiliaIp,
    pub inicio: u128,
    pub fim: u128,
    pub escopo: EscopoFaixaReservada,
    pub rotulo: &'static str,
}

impl FaixaReservadaDef {
    pub const fn intercepta(&self, cidr: &CidrCanonico) -> bool {
        matches!(
            (self.familia, cidr.familia),
            (FamiliaIp::Ipv4, FamiliaIp::Ipv4) | (FamiliaIp::Ipv6, FamiliaIp::Ipv6)
        ) && cidr.inicio <= self.fim
            && cidr.fim >= self.inicio
    }
}

/// Lista fechada e embutida das faixas reservadas (`C11-21.4`, alinhada a `rede_faixas_reservadas`).
/// Entradas `Sempre` precedem `Privada` para garantir precedência estrita em sobreposições.
pub const FAIXAS_RESERVADAS: &[FaixaReservadaDef] = &[
    // IPv4 — escopo = sempre
    FaixaReservadaDef {
        familia: FamiliaIp::Ipv4,
        inicio: 0x0000_0000,
        fim: 0x00ff_ffff,
        escopo: EscopoFaixaReservada::Sempre,
        rotulo: "0.0.0.0/8",
    },
    FaixaReservadaDef {
        familia: FamiliaIp::Ipv4,
        inicio: 0x7f00_0000,
        fim: 0x7fff_ffff,
        escopo: EscopoFaixaReservada::Sempre,
        rotulo: "127.0.0.0/8",
    },
    FaixaReservadaDef {
        familia: FamiliaIp::Ipv4,
        inicio: 0xa9fe_0000,
        fim: 0xa9fe_ffff,
        escopo: EscopoFaixaReservada::Sempre,
        rotulo: "169.254.0.0/16",
    },
    FaixaReservadaDef {
        familia: FamiliaIp::Ipv4,
        inicio: 0xe000_0000,
        fim: 0xefff_ffff,
        escopo: EscopoFaixaReservada::Sempre,
        rotulo: "224.0.0.0/4",
    },
    FaixaReservadaDef {
        familia: FamiliaIp::Ipv4,
        inicio: 0xf000_0000,
        fim: 0xffff_ffff,
        escopo: EscopoFaixaReservada::Sempre,
        rotulo: "240.0.0.0/4",
    },
    // IPv6 — escopo = sempre
    FaixaReservadaDef {
        familia: FamiliaIp::Ipv6,
        inicio: 0x0000_0000_0000_0000_0000_0000_0000_0000,
        fim: 0x0000_0000_0000_0000_0000_0000_0000_0001,
        escopo: EscopoFaixaReservada::Sempre,
        rotulo: "::/127",
    },
    FaixaReservadaDef {
        familia: FamiliaIp::Ipv6,
        inicio: 0x0000_0000_0000_0000_0000_ffff_0000_0000,
        fim: 0x0000_0000_0000_0000_0000_ffff_ffff_ffff,
        escopo: EscopoFaixaReservada::Sempre,
        rotulo: "::ffff:0:0/96",
    },
    FaixaReservadaDef {
        familia: FamiliaIp::Ipv6,
        inicio: 0xfe80_0000_0000_0000_0000_0000_0000_0000,
        fim: 0xfebf_ffff_ffff_ffff_ffff_ffff_ffff_ffff,
        escopo: EscopoFaixaReservada::Sempre,
        rotulo: "fe80::/10",
    },
    FaixaReservadaDef {
        familia: FamiliaIp::Ipv6,
        inicio: 0xff00_0000_0000_0000_0000_0000_0000_0000,
        fim: 0xffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff,
        escopo: EscopoFaixaReservada::Sempre,
        rotulo: "ff00::/8",
    },
    // IPv4 — escopo = privada (auto_e_sem_n3)
    FaixaReservadaDef {
        familia: FamiliaIp::Ipv4,
        inicio: 0x0a00_0000,
        fim: 0x0aff_ffff,
        escopo: EscopoFaixaReservada::Privada,
        rotulo: "10.0.0.0/8",
    },
    FaixaReservadaDef {
        familia: FamiliaIp::Ipv4,
        inicio: 0x6440_0000,
        fim: 0x647f_ffff,
        escopo: EscopoFaixaReservada::Privada,
        rotulo: "100.64.0.0/10",
    },
    FaixaReservadaDef {
        familia: FamiliaIp::Ipv4,
        inicio: 0xac10_0000,
        fim: 0xac1f_ffff,
        escopo: EscopoFaixaReservada::Privada,
        rotulo: "172.16.0.0/12",
    },
    FaixaReservadaDef {
        familia: FamiliaIp::Ipv4,
        inicio: 0xc0a8_0000,
        fim: 0xc0a8_ffff,
        escopo: EscopoFaixaReservada::Privada,
        rotulo: "192.168.0.0/16",
    },
    // IPv6 — escopo = privada (auto_e_sem_n3)
    FaixaReservadaDef {
        familia: FamiliaIp::Ipv6,
        inicio: 0xfc00_0000_0000_0000_0000_0000_0000_0000,
        fim: 0xfdff_ffff_ffff_ffff_ffff_ffff_ffff_ffff,
        escopo: EscopoFaixaReservada::Privada,
        rotulo: "fc00::/7",
    },
];

/// Classifica uma faixa CIDR contra `FAIXAS_RESERVADAS` com precedência de `Sempre` sobre `Privada`.
pub fn classificar_faixa_reservada(cidr: &CidrCanonico) -> Option<FaixaReservadaDef> {
    FAIXAS_RESERVADAS
        .iter()
        .copied()
        .find(|def| def.escopo == EscopoFaixaReservada::Sempre && def.intercepta(cidr))
        .or_else(|| {
            FAIXAS_RESERVADAS
                .iter()
                .copied()
                .find(|def| def.escopo == EscopoFaixaReservada::Privada && def.intercepta(cidr))
        })
}

/// Verdadeiro se o IP (normalizando `::ffff:`) está em qualquer faixa reservada `escopo = sempre`.
pub fn ip_em_faixa_reservada_sempre(ip: IpAddr) -> bool {
    let cidr = CidrCanonico::de_ip(ip);
    matches!(
        classificar_faixa_reservada(&cidr),
        Some(FaixaReservadaDef {
            escopo: EscopoFaixaReservada::Sempre,
            ..
        })
    )
}

// ── Matriz fechada de autorização (`C11-05`, `C11-41`) e origens do `ajudante` (`C11-36.4`) ─

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoAtorRede {
    Pessoa,
    Servico,
    Agente,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PapelContaRede {
    Administrador,
    Usuario,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoAcessoRede {
    Completo,
    SoApps,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoAparelhoRede {
    Leitura,
    Operacao,
    Admin,
}

/// Identidade e contexto autenticado de uma requisição nas rotas de rede (`C11-05`, `C11-41`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AtorRede {
    pub pessoa: String,
    pub tipo_ator: TipoAtorRede,
    pub papel: PapelContaRede,
    pub escopo_acesso: EscopoAcessoRede,
    pub escopo_aparelho: EscopoAparelhoRede,
    pub conta_ativa: bool,
    pub dois_fatores_pendente: bool,
}

impl AtorRede {
    pub const fn eh_administrador(&self) -> bool {
        matches!(self.papel, PapelContaRede::Administrador)
    }
}

/// Prova de confirmação de Nível 3 administrativo (`CM-27`, `C11-05.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ProvaNivel3Rede {
    pub desafio_id: String,
    pub pessoa: String,
    pub hash_acao: String,
    pub tela_segura_cm43: bool,
    pub emitido_em: i64,
    pub expira_em: i64,
    pub consumido: bool,
    pub via_notificacao_ou_offline: bool,
    pub via_ditado: bool,
}

/// Classe de operação HTTP coberta pela matriz fechada `C11-05` / `C11-41`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperacaoHttpRede {
    /// `GET /api/v1/rede/estado`, `/uso`, `/ao-vivo`.
    LerEstadoUsoAoVivo,
    /// `GET /api/v1/rede/conexoes`, `/exposicao`.
    LerConexoesExposicao,
    /// `GET /api/v1/config/rede`, `/politica`, `/unidades`, `/portas`, `/bloqueios`, `/protegidos`, `/banda/*`.
    LerConfigAdmin,
    /// Mutações de `administrador` + `pessoa` sem Nível 3 (bloqueio específico `<= 7 d` fora privada,
    /// proteções, limites por item, escudos em `observar`, `POST /exposicao/verificar`).
    MutarAdminSemNivel3,
    /// Mutações que exigem Nível 3 (`C11-05.3`).
    MutarAdminComNivel3,
    /// `POST /api/v1/config/rede/alteracoes/{id}/confirmar` ou `/cancelar`.
    ConfirmarOuCancelarAlteracao,
}

/// Escopo de leitura concedido ao ator após avaliação da matriz `C11-41`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisibilidadeLeituraRede {
    Tudo,
    SomentePropriasEntidades,
}

/// Contexto pré-autorização da cadeia `C8-04` / `C11-05.1` (credencial `401` antes de `Origin` `403`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextoCadeiaC804<'a> {
    pub tem_parametros_proibidos: bool,
    pub fronteira_nativa_ok: bool,
    pub autenticado: bool,
    pub origin_e_fetch_metadata_ok: bool,
    pub ator: Option<&'a AtorRede>,
}

/// Executa a ordem fechada de `C11-05.1` / `C8-04` e a matriz `C11-41`.
pub fn autorizar_operacao_http(
    ctx: &ContextoCadeiaC804<'_>,
    operacao: OperacaoHttpRede,
    prova_n3: Option<&ProvaNivel3Rede>,
    hash_acao_esperado: Option<&str>,
    agora_s: i64,
) -> Result<VisibilidadeLeituraRede, ErroC11> {
    // 1. Parâmetros proibidos (401)
    if ctx.tem_parametros_proibidos {
        return Err(ErroC11::nao_autenticado(
            ERRO_NAO_AUTENTICADO,
            "Parâmetros proibidos na requisição.",
        )
        .com_regra("C11-05.1"));
    }
    // 2. Fronteira nativa (403)
    if !ctx.fronteira_nativa_ok {
        return Err(
            ErroC11::proibido(ERRO_FRONTEIRA_NATIVA_NEGADA, "Fronteira nativa recusada.")
                .com_regra("C11-05.1"),
        );
    }
    // 3. Credencial (401 — SEMPRE antes de Origin/Fetch Metadata!)
    let ator = match (ctx.autenticado, ctx.ator) {
        (true, Some(ator)) if ator.conta_ativa => ator,
        _ => {
            return Err(ErroC11::nao_autenticado(
                ERRO_NAO_AUTENTICADO,
                "Credencial ausente, inválida ou conta inativa.",
            )
            .com_regra("C11-05.1"));
        }
    };
    // 4. Origin e Fetch Metadata (403)
    if !ctx.origin_e_fetch_metadata_ok {
        return Err(ErroC11::proibido(
            ERRO_ORIGEM_HTTP_NEGADA,
            "Cabeçalho Origin ou Fetch Metadata recusado.",
        )
        .com_regra("C11-05.1"));
    }
    // 5. 2FA pendente (403)
    if ator.dois_fatores_pendente {
        return Err(ErroC11::proibido(
            ERRO_DOIS_FATORES_PENDENTE,
            "Segundo fator de autenticação pendente.",
        )
        .com_regra("C11-05.1"));
    }
    // 6. escopo_acesso == so_apps -> 403 acesso.somente_apps em 100% das rotas (C11-05.2)
    if ator.escopo_acesso == EscopoAcessoRede::SoApps {
        return Err(ErroC11::proibido(
            ERRO_SOMENTE_APPS,
            "Contas com escopo so_apps não têm acesso às rotas de rede.",
        )
        .com_regra("C11-05.2"));
    }
    // 7. tipo_ator == servico -> 403 em todas as rotas HTTP (leitura e mutação, C11-41)
    if ator.tipo_ator == TipoAtorRede::Servico {
        return Err(ErroC11::proibido(
            ERRO_REQUER_PESSOA,
            "Ator do tipo servico não pode acionar rotas HTTP de rede.",
        )
        .com_regra("C11-41"));
    }

    match operacao {
        OperacaoHttpRede::LerEstadoUsoAoVivo => {
            if ator.eh_administrador() {
                Ok(VisibilidadeLeituraRede::Tudo)
            } else {
                Ok(VisibilidadeLeituraRede::SomentePropriasEntidades)
            }
        }
        OperacaoHttpRede::LerConfigAdmin => {
            if !ator.eh_administrador() {
                return Err(ErroC11::proibido(
                    ERRO_REQUER_ADMINISTRADOR,
                    "Operação restrita a administradores.",
                )
                .com_regra("C11-41"));
            }
            Ok(VisibilidadeLeituraRede::Tudo)
        }
        OperacaoHttpRede::LerConexoesExposicao => {
            if !ator.eh_administrador() {
                return Err(ErroC11::proibido(
                    ERRO_REQUER_ADMINISTRADOR,
                    "Operação restrita a administradores.",
                )
                .com_regra("C11-05.4"));
            }
            if ator.tipo_ator != TipoAtorRede::Pessoa {
                return Err(ErroC11::proibido(
                    ERRO_REQUER_PESSOA,
                    "Esta operação exige ator do tipo pessoa.",
                )
                .com_regra("C11-05.4"));
            }
            Ok(VisibilidadeLeituraRede::Tudo)
        }
        OperacaoHttpRede::MutarAdminSemNivel3 | OperacaoHttpRede::ConfirmarOuCancelarAlteracao => {
            if !ator.eh_administrador() {
                return Err(ErroC11::proibido(
                    ERRO_REQUER_ADMINISTRADOR,
                    "Operação restrita a administradores.",
                )
                .com_regra("C11-05.4"));
            }
            if ator.tipo_ator != TipoAtorRede::Pessoa {
                return Err(ErroC11::proibido(
                    ERRO_REQUER_PESSOA,
                    "Esta operação exige ator do tipo pessoa.",
                )
                .com_regra("C11-05.4"));
            }
            if ator.escopo_aparelho == EscopoAparelhoRede::Leitura {
                return Err(ErroC11::proibido(
                    ERRO_APARELHO_SOMENTE_LEITURA,
                    "Aparelho com escopo leitura não pode executar mutações ou confirmar/cancelar alterações.",
                )
                .com_regra("C11-05.1"));
            }
            Ok(VisibilidadeLeituraRede::Tudo)
        }
        OperacaoHttpRede::MutarAdminComNivel3 => {
            validar_nivel3_rede(ator, prova_n3, hash_acao_esperado, agora_s)?;
            Ok(VisibilidadeLeituraRede::Tudo)
        }
    }
}

/// Valida Nível 3 administrativo com relógio fail-closed (`CM-27`, `C11-05.3`).
pub fn validar_nivel3_rede(
    ator: &AtorRede,
    prova: Option<&ProvaNivel3Rede>,
    hash_acao_esperado: Option<&str>,
    agora_s: i64,
) -> Result<(), ErroC11> {
    if ator.escopo_acesso == EscopoAcessoRede::SoApps {
        return Err(ErroC11::proibido(
            ERRO_SOMENTE_APPS,
            "Contas com escopo so_apps não têm acesso às rotas de rede.",
        )
        .com_regra("C11-05.2"));
    }
    if ator.tipo_ator != TipoAtorRede::Pessoa {
        return Err(ErroC11::proibido(
            ERRO_REQUER_PESSOA,
            "Operação de Nível 3 exige ator do tipo pessoa.",
        )
        .com_regra("C11-05.3"));
    }
    if !ator.eh_administrador() || ator.escopo_aparelho != EscopoAparelhoRede::Admin {
        return Err(ErroC11::proibido(
            ERRO_REQUER_NIVEL3,
            "Operação exige administrador em aparelho com escopo admin.",
        )
        .com_regra("C11-05.3"));
    }
    let Some(p) = prova else {
        return Err(ErroC11::proibido(
            ERRO_REQUER_NIVEL3,
            "Desafio administrativo de Nível 3 obrigatório.",
        )
        .com_regra("C11-05.3"));
    };
    let hash_valido = match hash_acao_esperado {
        Some(esperado) => {
            validar_hash_sha256_hex(esperado).is_ok()
                && igual_tempo_constante(p.hash_acao.as_bytes(), esperado.as_bytes())
        }
        None => validar_hash_sha256_hex(&p.hash_acao).is_ok(),
    };
    // Fail-closed sob recuo de relógio (`agora_s < emitido_em`) ou expiração (`agora_s > expira_em`)
    let tempo_ok = p.expira_em > p.emitido_em
        && p.expira_em.saturating_sub(p.emitido_em) <= TTL_DESAFIO_NIVEL3_MAX_S
        && (p.emitido_em..=p.expira_em).contains(&agora_s);

    if !p.tela_segura_cm43
        || p.desafio_id.trim().is_empty()
        || p.desafio_id != p.desafio_id.trim()
        || contem_controle(&p.desafio_id)
        || p.consumido
        || p.via_notificacao_ou_offline
        || p.via_ditado
        || !p.pessoa.eq_ignore_ascii_case(&ator.pessoa)
        || !hash_valido
        || !tempo_ok
    {
        return Err(ErroC11::proibido(
            ERRO_REQUER_NIVEL3,
            "Desafio Nível 3 ausente, expirado, consumido, com recuo de relógio ou divergente.",
        )
        .com_regra("C11-05.3"));
    }
    Ok(())
}

/// Origem de autorização apresentada ao `ajudante` nas operações 13ª..15ª (`C11-36.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemAutorizacaoAjudante {
    Nivel3Direto,
    AdminSessao,
    VigiaRede,
    ColetaRede,
}

/// Operação e modo das 3 operações fechadas do `ajudante` (`C11-36.1`..`C11-36.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperacaoAjudanteRede {
    /// `rede_aplicar` modo `politica`.
    AplicarPolitica { diferenca_sem_risco_trancar: bool },
    /// `rede_aplicar` modo `bloqueio_delta`.
    AplicarBloqueioDelta {
        somente_especifico_publico_ate_7d: bool,
    },
    /// `rede_aplicar` modo `bloqueio_auto`.
    AplicarBloqueioAuto,
    /// `rede_aplicar` modo `unidades_contadas`.
    AplicarUnidadesContadas,
    /// `rede_confirmar` ação `confirmar`.
    Confirmar { alteracao_aberta_com_nivel3: bool },
    /// `rede_confirmar` ação `reverter`.
    Reverter { alteracao_aberta_com_nivel3: bool },
    /// `rede_ler` escopo `contadores`.
    LerContadores,
    /// `rede_ler` escopo `estado`.
    LerEstado,
    /// `rede_ler` escopo `conexoes`.
    LerConexoes,
    /// `rede_ler` escopo `exposicao`.
    LerExposicao,
}

/// Resultado da avaliação `op × modo × origem_autorizacao` (`C11-36.4`, `C11-36.5`, `EP11-01`/`EP11-11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct TrilhaAutorizacaoAjudante {
    pub verbo_canonico: &'static str,
    pub grava_ajudante_operacoes: bool,
    pub exige_solicitante_pessoa: bool,
    pub exige_desafio_n3_hash: bool,
}

/// Avalia a tabela fechada `C11-36.4` e as regras de trilha `C11-36.5` (`EP11-01` + `EP11-11`).
pub fn autorizar_operacao_ajudante(
    operacao: OperacaoAjudanteRede,
    origem: OrigemAutorizacaoAjudante,
) -> Result<TrilhaAutorizacaoAjudante, ErroC11> {
    let verbo_canonico = match operacao {
        OperacaoAjudanteRede::AplicarPolitica { .. } => "rede_politica",
        OperacaoAjudanteRede::AplicarBloqueioDelta { .. } => "rede_bloqueio_delta",
        OperacaoAjudanteRede::AplicarBloqueioAuto => "rede_bloqueio_auto",
        OperacaoAjudanteRede::AplicarUnidadesContadas => "rede_unidades_contadas",
        OperacaoAjudanteRede::Confirmar { .. } => "rede_confirmar",
        OperacaoAjudanteRede::Reverter { .. } => "rede_reverter",
        OperacaoAjudanteRede::LerContadores
        | OperacaoAjudanteRede::LerEstado
        | OperacaoAjudanteRede::LerConexoes
        | OperacaoAjudanteRede::LerExposicao => "rede_ler",
    };

    let permitido = matches!(
        (operacao, origem),
        (
            OperacaoAjudanteRede::AplicarPolitica { .. },
            OrigemAutorizacaoAjudante::Nivel3Direto
        ) | (
            OperacaoAjudanteRede::AplicarPolitica {
                diferenca_sem_risco_trancar: true,
            },
            OrigemAutorizacaoAjudante::AdminSessao
        ) | (
            OperacaoAjudanteRede::AplicarBloqueioDelta { .. },
            OrigemAutorizacaoAjudante::Nivel3Direto
        ) | (
            OperacaoAjudanteRede::AplicarBloqueioDelta {
                somente_especifico_publico_ate_7d: true,
            },
            OrigemAutorizacaoAjudante::AdminSessao
        ) | (
            OperacaoAjudanteRede::AplicarBloqueioAuto,
            OrigemAutorizacaoAjudante::VigiaRede
        ) | (
            OperacaoAjudanteRede::AplicarUnidadesContadas,
            OrigemAutorizacaoAjudante::Nivel3Direto
        ) | (
            OperacaoAjudanteRede::Confirmar { .. } | OperacaoAjudanteRede::Reverter { .. },
            OrigemAutorizacaoAjudante::Nivel3Direto
        ) | (
            OperacaoAjudanteRede::Confirmar {
                alteracao_aberta_com_nivel3: true,
            } | OperacaoAjudanteRede::Reverter {
                alteracao_aberta_com_nivel3: true,
            },
            OrigemAutorizacaoAjudante::AdminSessao
        ) | (
            OperacaoAjudanteRede::LerContadores | OperacaoAjudanteRede::LerEstado,
            OrigemAutorizacaoAjudante::Nivel3Direto
                | OrigemAutorizacaoAjudante::AdminSessao
                | OrigemAutorizacaoAjudante::ColetaRede
        ) | (
            OperacaoAjudanteRede::LerConexoes | OperacaoAjudanteRede::LerExposicao,
            OrigemAutorizacaoAjudante::Nivel3Direto | OrigemAutorizacaoAjudante::AdminSessao
        )
    );

    if !permitido {
        return Err(ErroC11::proibido(
            ERRO_ORIGEM_AUTORIZACAO_NEGADA,
            "Combinação operação/modo não permitida para a origem de autorização informada.",
        )
        .com_regra("C11-36.4"));
    }

    let (grava_ajudante_operacoes, exige_solicitante_pessoa, exige_desafio_n3_hash) = match origem {
        OrigemAutorizacaoAjudante::Nivel3Direto => (true, true, true),
        OrigemAutorizacaoAjudante::AdminSessao => (true, true, false),
        OrigemAutorizacaoAjudante::VigiaRede => (true, false, false),
        OrigemAutorizacaoAjudante::ColetaRede => (false, false, false),
    };

    Ok(TrilhaAutorizacaoAjudante {
        verbo_canonico,
        grava_ajudante_operacoes,
        exige_solicitante_pessoa,
        exige_desafio_n3_hash,
    })
}
