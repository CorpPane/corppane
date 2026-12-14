//! Registro no journald (`C3-28.3`, `C3-31.3`): uma linha por evento na saída de erro, com o
//! prefixo de prioridade do `sd-daemon` (`<4>` aviso, `<6>` informação), que o journald entende
//! sozinho quando a unidade não mexe em `SyslogLevelPrefix`.
//!
//! Só campos `chave=valor` com valores já conferidos; qualquer byte fora de
//! `[A-Za-z0-9_.:@#-]` vira `?`. Nunca entra o corpo do pedido, a mensagem do validador nem a
//! saída de comando. Falha ao escrever não derruba nada (sem `eprintln!`, que entra em pânico).

use std::io::Write;

/// Prioridade do `sd-daemon`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prioridade {
    Aviso,
    Info,
}

fn limpo(v: &str) -> String {
    v.chars()
        .take(128)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '@' | '#' | '-') {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// Monta a linha (exposto para teste).
pub fn linha(prioridade: Prioridade, evento: &str, campos: &[(&str, &str)]) -> String {
    let p = match prioridade {
        Prioridade::Aviso => "<4>",
        Prioridade::Info => "<6>",
    };
    let mut s = format!("{p}ajudante evento={}", limpo(evento));
    for (k, v) in campos {
        s.push(' ');
        s.push_str(&limpo(k));
        s.push('=');
        s.push_str(&limpo(v));
    }
    s
}

/// Escreve a linha na saída de erro; erro de escrita é ignorado.
pub fn registrar(prioridade: Prioridade, evento: &str, campos: &[(&str, &str)]) {
    let texto = linha(prioridade, evento, campos);
    let mut err = std::io::stderr().lock();
    let _ = writeln!(err, "{texto}");
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn valores_de_fora_nao_quebram_a_linha() {
        let l = linha(
            Prioridade::Aviso,
            "peer_recusado",
            &[("uid", "1001"), ("x", "a\nb c=d")],
        );
        assert_eq!(l, "<4>ajudante evento=peer_recusado uid=1001 x=a?b?c?d");
    }
}
