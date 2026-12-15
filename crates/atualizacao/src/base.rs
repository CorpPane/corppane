//! Peças pequenas copiadas, sem mudar comportamento, de `nucleo_redesenho::atualizacao_p11`
//! (`eh_hex_exato`, `comparar_tempo_constante`, `sha256_hex`) e o teste de `detectar_sinais_m73`
//! reduzido a "tem algum sinal". A paridade com os originais é provada em
//! `crates/nucleo-redesenho/tests/atualizacao_portavel_paridade.rs`.

use std::fmt::Write as _;

use sha2::{Digest, Sha256};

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

/// Calcula SHA-256 em hexadecimal minúsculo (`64` caracteres).
pub fn sha256_hex(dados: &[u8]) -> String {
    let digest = Sha256::digest(dados);
    let mut s = String::with_capacity(64);
    for b in digest {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// `true` se o texto tem caractere bidirecional, invisível/largura zero, tag Unicode ou
/// controle C0/DEL/C1 (exceto `\t` e `\n`): as mesmas categorias de `detectar_sinais_m73` (`M-73`).
pub fn tem_sinal_m73(texto: &str) -> bool {
    texto.chars().any(|ch| {
        let cp = ch as u32;
        matches!(
            cp,
            0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069
        ) || matches!(cp, 0x200B..=0x200D | 0x2060 | 0xFEFF)
            || (0xE0000..=0xE007F).contains(&cp)
            || ((cp < 0x20) && !matches!(ch, '\t' | '\n'))
            || cp == 0x7F
            || (0x80..=0x9F).contains(&cp)
    })
}
