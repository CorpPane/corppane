//! Crate `nucleo-modelos-area`: monta a organização de pastas de uma área a partir de um modelo
//! que é **dado**, não código (`dados/modelos-area/<id>/modelo.json`, formato `estrutura-casa/1`).
//!
//! O modelo embutido é o "casa" ([`Modelo::casa`]): contexto do negócio, marca, um produto por
//! pasta com catálogo, operação e conteúdo. Há um segundo leitor do mesmo formato, em Node
//! (`tests/referencia/montar-estrutura.mjs`), e os dois seguem as mesmas regras; o teste
//! `tests/equivalencia_node.rs` roda os dois em pastas iguais e compara plano e árvore byte a byte.
//!
//! As regras (iguais nos dois leitores):
//! 1. **Nunca sobrescreve.** Criar é exclusivo (`O_EXCL`): arquivo que aparece no meio conta como
//!    "já existe".
//! 2. **Plano antes.** [`planejar`] não escreve nada; cada item sai `criar`, `ja_existe`,
//!    `conflito` ou `aviso`. Só [`aplicar`] escreve.
//! 3. **Conflito não escreve nada:** arquivo onde o modelo quer pasta (e o contrário), atalho em
//!    qualquer ponto do caminho dentro da raiz, JSON de registro ilegível ou sem o objeto.
//! 4. **Caminho** relativo e portátil ([`validar_caminho`]).
//! 5. **Valor de variável** aparado, sem controle nem `{{`/`}}`, com teto e formato `slug`.
//! 6. **Registro** em JSON: chave existente não muda; entra em ordem se as chaves estavam em ordem;
//!    gravação atômica (temporário e `rename`), 2 espaços e `\n` no fim.
//! 7. **Índice** em Markdown: a linha já está lá se alguma linha da tabela tem a mesma primeira
//!    célula; senão entra no fim da tabela logo depois do marcador. Sem arquivo ou marcador: aviso.
//! 8. **Conferir** ([`conferir`]) é só leitura: o que falta da base, `CLAUDE.md` da raiz, catálogo
//!    contra o disco.
//!
//! A raiz é sempre um diretório real e já canônico ([`validar_raiz`]); nada aqui segue atalho
//! dentro dela, na mesma régua da criação de área do serviço.

mod aplicar;
mod conferir;
mod erro;
mod js;
mod modelo;
mod plano;

pub use aplicar::{aplicar, inserir_no_indice, registrar};
pub use conferir::{Conferencia, conferir};
pub use erro::Erro;
pub use modelo::{Data, Modelo, Parte, Variavel, Vars, validar_caminho};
pub use plano::{Estado, ItemPlano, Plano, TipoItem, planejar, tem_linha, validar_raiz};

/// Valores dados pela pessoa para as variáveis de uma parte (`empresa`, `slug`, `nome`...).
pub type Dados = std::collections::BTreeMap<String, String>;
