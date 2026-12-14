//! Domínio puro Rust + SQLite (`053` / `006`) do `CADERNO-8` v1.6 (`P11` — Instalador,
//! Atualização Assinada Minisign, Anti-Downgrade, CA Interna `D7`, Catálogo Pinado das 8 CLIs
//! com endurecimento `B-1`, Diagnóstico Local `F20` em 2 Passagens, Receitas/Endereço e Rollback `<= 30 s`).
//!
//! Implementado com `#![forbid(unsafe_code)]` (herdado do workspace), zero `unwrap`/`expect`/`panic!`,
//! zero `row.get(`, zero `INSERT OR REPLACE` e zero dependências externas novas (`D1-A`).

pub mod antidowngrade;
pub mod ca_interna;
pub mod clis;
pub mod diagnostico;
pub mod manifesto;
pub mod migracoes_sql;
pub mod receitas_endereco;
pub mod troca_rollback;

use std::fmt;

use nucleo_arquivos_eventos::texto::bytes_para_hex;
use sha2::{Digest, Sha256};

/// Sinal de anomalia Unicode / caractere de controle ou direcional (`M-73`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SinalTextoM73 {
    pub codigo_hex: String,
    pub categoria: String,
    pub offset_char: usize,
}

/// Wrapper de segredo em memória com `Debug` redigido (`[REDACTED]`) e zeragem no `Drop`
/// (pronto para migração a `zeroize::Zeroizing` em `D1-WIRE`, `C8-29.4`).
#[derive(Clone, PartialEq, Eq)]
pub struct SegredoEmMemoria {
    bytes: Vec<u8>,
}

impl SegredoEmMemoria {
    pub fn de_texto(valor: impl Into<String>) -> Self {
        Self {
            bytes: valor.into().into_bytes(),
        }
    }

    pub fn de_bytes(valor: Vec<u8>) -> Self {
        Self { bytes: valor }
    }

    pub fn como_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn como_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.bytes).ok()
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl fmt::Debug for SegredoEmMemoria {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for SegredoEmMemoria {
    fn drop(&mut self) {
        for b in &mut self.bytes {
            *b = std::hint::black_box(0u8);
        }
        std::hint::black_box(&self.bytes);
        self.bytes.clear();
    }
}

/// Calcula SHA-256 em hexadecimal minúsculo (`64` caracteres).
pub fn sha256_hex(dados: &[u8]) -> String {
    let digest = Sha256::digest(dados);
    bytes_para_hex(&digest)
}

/// Verifica se a string possui exatamente `len` caracteres hexadecimais ASCII (minúsculos quando `so_minusculo = true`).
pub fn eh_hex_exato(valor: &str, len: usize, so_minusculo: bool) -> bool {
    valor.len() == len
        && valor.bytes().all(|b| {
            if so_minusculo {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

/// Comparação de fatias em tempo constante (sem curto-circuito por conteúdo;
/// na promoção `D1-WIRE`, migrar para `subtle::ConstantTimeEq`).
pub fn comparar_tempo_constante(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut dif: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        dif |= x ^ y;
    }
    std::hint::black_box(dif) == 0
}

/// Detecta caracteres bidirecionais, invisíveis/largura zero, tags Unicode e controles C0/DEL/C1
/// (exceto `\t` e `\n` — `M-73`).
pub fn detectar_sinais_m73(texto: &str) -> Vec<SinalTextoM73> {
    let mut sinais = Vec::new();
    for (idx, ch) in texto.chars().enumerate() {
        let cp = ch as u32;
        let categoria = if matches!(
            cp,
            0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069
        ) {
            Some("bidi")
        } else if matches!(cp, 0x200B..=0x200D | 0x2060 | 0xFEFF) {
            Some("invisivel")
        } else if (0xE0000..=0xE007F).contains(&cp) {
            Some("tag_unicode")
        } else if ((cp < 0x20) && !matches!(ch, '\t' | '\n'))
            || cp == 0x7F
            || (0x80..=0x9F).contains(&cp)
        {
            Some("controle")
        } else {
            None
        };
        if let Some(cat) = categoria {
            let codigo_hex = if cp <= 0xFFFF {
                format!("U+{cp:04X}")
            } else {
                format!("U+{cp:05X}")
            };
            sinais.push(SinalTextoM73 {
                codigo_hex,
                categoria: cat.to_owned(),
                offset_char: idx,
            });
        }
    }
    sinais
}

/// Valida SemVer literal estrito `X.Y.Z` com pré-release/build opcional (`[0-9A-Za-z._+-]`),
/// recusando `latest`, faixas (`^`, `~`, `*`, `>=`, `<=`), `..`, `/` e `\`.
pub fn validar_semver_estrito(versao: &str, min_len: usize) -> bool {
    if versao.len() < min_len || versao.len() > 64 {
        return false;
    }
    if versao.eq_ignore_ascii_case("latest")
        || versao.contains("..")
        || versao.contains('/')
        || versao.contains('\\')
        || versao.contains('*')
        || versao.contains('^')
        || versao.contains('~')
        || versao.contains('>')
        || versao.contains('<')
        || versao.contains('=')
        || versao.contains(' ')
    {
        return false;
    }
    if !versao
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'_'))
    {
        return false;
    }
    let nucleo = versao.split(['-', '+']).next().unwrap_or("");
    let partes: Vec<&str> = nucleo.split('.').collect();
    if partes.len() != 3 {
        return false;
    }
    partes
        .iter()
        .all(|p| !p.is_empty() && p.len() <= 10 && p.bytes().all(|b| b.is_ascii_digit()))
}
