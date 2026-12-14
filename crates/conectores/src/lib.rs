//! Camada de Conectores MCP (Onda 4 — Lote A):
//! - [`esquema_para_ts`]: conversão segura de JSON Schema para assinaturas TypeScript enxutas.
//! - [`conectores_catalogo`]: catálogo de 27 modelos oficiais conferidos (sem OAuth de navegador).
//! - [`mcp_cliente`]: cliente MCP Streamable HTTP (JSON-RPC 2.0 + SSE) sobre a guarda SSRF única R12.
//! - [`conectores`]: CRUD, segredos cifrados com cofre HKDF-SHA256 R13, permissões por funcionário,
//!   aprovação em 2 passos, entrega com retentativa e APIs estruturadas pro Code Mode.
//! - [`c5_cofres`]: domínio puro do Caderno 5 §7 (`C5-39..C5-43` — cofres locais/externos HKDF-R13,
//!   `pedir_chave`, resolução determinística `orq-chave`, chaves soltas e estado de integrações).

pub mod c5_cofres;
pub mod conectores;
pub mod conectores_catalogo;
pub mod esquema_para_ts;
pub mod mcp_cliente;
