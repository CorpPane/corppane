use std::fmt;
use std::io;

/// Erro de um leitor de modelo.
#[derive(Debug)]
pub enum Erro {
    /// Entrada da pessoa recusada (variável ausente, slug fora do formato, parte desconhecida...).
    /// A mensagem é a mesma do leitor Node, pra pessoa.
    Uso(String),
    /// O modelo em si está errado (formato, arquivo citado ausente, variável não declarada no texto).
    Modelo(String),
    /// A raiz não é um diretório real e canônico.
    Raiz(String),
    /// No meio do aplicar, o disco mudou de um jeito que o plano não previa (atalho que apareceu,
    /// arquivo no lugar de pasta, índice que sumiu). O que já foi criado fica; nada é sobrescrito.
    Disco(String),
    /// Falha de entrada e saída.
    Io { caminho: String, fonte: io::Error },
}

impl Erro {
    pub(crate) fn io(caminho: impl Into<String>, fonte: io::Error) -> Self {
        Erro::Io {
            caminho: caminho.into(),
            fonte,
        }
    }

    /// Verdadeiro quando o erro é da entrada da pessoa (vira 400 numa API).
    pub fn de_uso(&self) -> bool {
        matches!(self, Erro::Uso(_))
    }
}

impl fmt::Display for Erro {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Erro::Uso(m) | Erro::Modelo(m) | Erro::Raiz(m) | Erro::Disco(m) => f.write_str(m),
            Erro::Io { caminho, fonte } => write!(f, "{caminho}: {fonte}"),
        }
    }
}

impl std::error::Error for Erro {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Erro::Io { fonte, .. } => Some(fonte),
            _ => None,
        }
    }
}
