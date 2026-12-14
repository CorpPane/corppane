//! Segredo em memória comum ao motor e ao servidor (chave de API, senha, token de saída).
//!
//! - O valor fica num [`Zeroizing<String>`]: a memória é zerada quando o último dono sai.
//! - `Debug` e `Display` escrevem sempre [`MASCARA`]; não há `Serialize` (o crate nem depende
//!   de `serde`) nem `PartialEq` (comparação de segredo, se precisar, é em tempo constante e fica
//!   com quem compara).
//! - O valor só sai por [`Segredo::expor`], que é o ponto a procurar numa revisão.

use std::fmt;

use zeroize::Zeroizing;

/// O que aparece no lugar do segredo em `Debug`, `Display` e nas respostas tapadas.
pub const MASCARA: &str = "***";

/// Segredo que zera ao sair e nunca se imprime.
#[derive(Clone, Default)]
pub struct Segredo(Zeroizing<String>);

impl Segredo {
    /// Guarda o valor. Uma `String` entra sem cópia; um `&str` é copiado (o original é de quem
    /// chamou).
    pub fn novo(valor: impl Into<String>) -> Self {
        Self(Zeroizing::new(valor.into()))
    }

    /// O valor em claro. Use só para escrever no fio (cabeçalho, corpo) ou para comparar.
    pub fn expor(&self) -> &str {
        self.0.as_str()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Ponte para APIs antigas que pedem `Zeroizing<String>` (o valor continua zerado ao sair).
    pub fn em_zeroizing(self) -> Zeroizing<String> {
        self.0
    }
}

impl From<String> for Segredo {
    fn from(valor: String) -> Self {
        Self(Zeroizing::new(valor))
    }
}

impl From<Zeroizing<String>> for Segredo {
    fn from(valor: Zeroizing<String>) -> Self {
        Self(valor)
    }
}

impl From<&str> for Segredo {
    fn from(valor: &str) -> Self {
        Self::novo(valor)
    }
}

impl fmt::Debug for Segredo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(MASCARA)
    }
}

impl fmt::Display for Segredo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(MASCARA)
    }
}

/// Troca cada ocorrência exata do valor de algum dos `segredos` em `texto` por [`MASCARA`].
///
/// Serve para a resposta de um serviço de fora que ecoe a chave que recebeu (num erro, num
/// eco de depuração) antes de ela ir a log, banco ou tela. Só o valor exato: não pega a
/// chave codificada (URL, base64) nem pedaços dela. Segredo vazio é ignorado; quando um
/// segredo contém outro, o mais longo é tapado primeiro.
pub fn tapar(texto: &str, segredos: &[&Segredo]) -> String {
    let mut valores: Vec<&str> = segredos
        .iter()
        .map(|s| s.expor())
        .filter(|v| !v.is_empty())
        .collect();
    if valores.is_empty() {
        return texto.to_owned();
    }
    valores.sort_by_key(|v| std::cmp::Reverse(v.len()));
    let mut out = String::with_capacity(texto.len());
    let mut resto = texto;
    'fora: while let Some(c) = resto.chars().next() {
        for v in &valores {
            if let Some(depois) = resto.strip_prefix(v) {
                out.push_str(MASCARA);
                resto = depois;
                continue 'fora;
            }
        }
        out.push(c);
        resto = &resto[c.len_utf8()..];
    }
    out
}

#[cfg(test)]
mod testes {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    const MARCADOR: &str = "MARCADOR-SEGREDO-7f3a9c";

    #[derive(Debug)]
    #[allow(dead_code)]
    struct Envelope {
        nome: &'static str,
        chave: Segredo,
        varias: Vec<(String, Segredo)>,
        talvez: Option<Segredo>,
    }

    #[test]
    fn debug_e_display_nunca_mostram_o_valor() {
        let s = Segredo::novo(MARCADOR);
        assert_eq!(format!("{s:?}"), MASCARA);
        assert_eq!(format!("{s}"), MASCARA);
        assert_eq!(format!("{s:#?}"), MASCARA);
        assert_eq!(s.to_string(), MASCARA);
        let e = Envelope {
            nome: "x",
            chave: s.clone(),
            varias: vec![("authorization".to_owned(), s.clone())],
            talvez: Some(s.clone()),
        };
        for txt in [format!("{e:?}"), format!("{e:#?}")] {
            assert!(!txt.contains(MARCADOR), "{txt}");
            assert!(txt.contains(MASCARA), "{txt}");
        }
        assert_eq!(s.expor(), MARCADOR);
        assert_eq!(s.len(), MARCADOR.len());
    }

    #[test]
    fn conversoes_guardam_o_valor_e_a_ponte_devolve_zeroizing() {
        let a = Segredo::from(MARCADOR.to_owned());
        let b = Segredo::from(Zeroizing::new(MARCADOR.to_owned()));
        let c = Segredo::from(MARCADOR);
        assert!(a.expor() == b.expor() && b.expor() == c.expor());
        let z: Zeroizing<String> = c.em_zeroizing();
        assert_eq!(z.as_str(), MARCADOR);
        assert!(Segredo::default().is_empty());
    }

    #[test]
    fn tapar_troca_o_valor_exato_e_so_ele() {
        let s = Segredo::novo(MARCADOR);
        let resp = format!(r#"{{"erro":"chave {MARCADOR} recusada","eco":"{MARCADOR}"}}"#);
        let t = tapar(&resp, &[&s]);
        assert!(!t.contains(MARCADOR), "{t}");
        assert_eq!(t, r#"{"erro":"chave *** recusada","eco":"***"}"#);

        // Sem ocorrência, sem segredo ou com segredo vazio: texto igual.
        assert_eq!(tapar("nada aqui", &[&s]), "nada aqui");
        assert_eq!(tapar(&resp, &[]), resp);
        assert_eq!(tapar(&resp, &[&Segredo::default()]), resp);

        // Pedaço da chave não é a chave.
        let pedaco = &MARCADOR[..10];
        assert_eq!(tapar(pedaco, &[&s]), pedaco);
    }

    #[test]
    fn tapar_com_varios_segredos_acentos_e_colados() {
        let curto = Segredo::novo("abc");
        let longo = Segredo::novo("abcdef");
        let acento = Segredo::novo("sênha-ç");
        let t = tapar("xabcdefy abc|abcabc ¿sênha-ç?", &[&curto, &longo, &acento]);
        assert_eq!(t, "x***y ***|****** ¿***?");
    }
}
