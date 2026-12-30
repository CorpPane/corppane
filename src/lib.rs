//! Motor de agentes (nome provisório). Esqueleto da primeira entrega.
//!
//! Módulos e requisitos (detalhe em PROVENANCE.md):
//! - `contrato`: formato de fio com o servidor (M-7, M-15, M-16, M-30..M-32).
//! - `resumo`: resumo do conteúdo de pedido de permissão (M-26).
//! - `identidade`: chaves do nó e transcrições do aperto de mão (M-1, M-2, M-4, M-67, M-68).
//! - `agentes`: tabela de particularidades por agente (M-61).
//! - `padroes`: valores padrão deixados em aberto pela especificação.
//! - `caminhos`: pastas do motor, permissões de arquivo (M-66, M-69, M-12).
//! - `sistema`: o que depende do sistema operacional, por interface (Linux e
//!   o esqueleto do Windows, que recusa tudo).
//! - `mascara`: máscara de segredos e sinais de texto (M-38, M-73).
//!
//! A camada do protocolo dos agentes (ACP) é a crate `motor-acp` (M-60).
//! Nada aqui depende da crate `agent-client-protocol` diretamente.

// `motor_contrato::contrato::Erro` carrega `Option<serde_json::Value>` por contrato.
#![allow(clippy::result_large_err)]

pub mod agentes;
pub mod anexos;
pub mod anfitriao;
pub mod armazenamento;
pub mod arquivo_ler;
pub mod caminhos;
pub mod carga;
pub mod conexao;
pub mod convite;
pub use motor_contrato::contrato;
pub mod http;
pub use motor_contrato::identidade;
pub mod importar;
pub mod login;
pub mod login_cli;
pub mod login_conduzido;
pub mod mascara;
pub mod mudanca;
pub mod nucleo;
pub mod orq_chave;
pub mod padroes;
pub mod politica;
pub mod ponte;
pub mod ponte_cliente;
pub mod processo;
pub mod repasse;
pub mod resumo;
pub mod revisor;
pub mod segredos;
pub mod sessao;
pub use sessao::CondutorAgente;
pub mod sistema;
pub mod tls;
pub mod unix_socket;
pub mod url_login;
pub mod voz_no;

/// Versão do motor.
pub const VERSAO_MOTOR: &str = env!("CARGO_PKG_VERSION");
