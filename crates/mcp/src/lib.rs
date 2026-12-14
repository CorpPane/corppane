//! Crate `nucleo-mcp` (Onda 8 — Ferramentas do Agente, Prompt, Pedido e JEV):
//! - [`prompt`]: construção de pedidos de roteamento, validação de modelo/esforço, marcas de item
//!   e leitura de decisão estruturada (`ESQUEMA_DECISAO`, `montar_pedido`, `ler_decisao`);
//! - [`pedido`]: extração e validação de pedido voltado à pessoa, pendências de aprovação,
//!   cortesias condicionais, detecção de espera por colega e `R06` (`colega_do_motivo` / campo
//!   estruturado);
//! - [`jev_orq`]: roteador semântico JEV com circuit-breaker diário, filtro anti-ping-pong,
//!   julgamento de aprendizado pós-turno e cliente HTTP sob guarda SSRF R12 + RFC 9112 §6.3;
//! - [`mcp`]: servidor/despachante JSON-RPC 2.0 MCP nativo (0 dependências externas novas) com
//!   as 26 ferramentas canônicas alinhadas a `nucleo_fundacao::topicos`, validação estrita de
//!   contexto/titularidade, `D17` (10 ações de `desktop`) e `D14` (`<sessao-pc-local>` em ponto
//!   fixo real + últimos `24.000` chars UTF-8 seguros).

pub mod jev_orq;
pub mod mcp;
pub mod pedido;
pub mod prompt;
