//! Módulo LLM Wiki nativo (Onda 2) portado para Rust na pista de porte.
//!
//! - `wiki_grafo`: motor algorítmico puro (frontmatter YAML, `[[wikilinks]]`, grafo 4 sinais,
//!   comunidades Louvain, insights/lacunas, expansão 2-hop, orçamento de contexto, lint estrutural,
//!   reconstrução de `wiki/index.md` e `wiki/log.md`, conversor HTML → Markdown e templates).
//! - `wiki`: serviço operacional sobre `nucleo.db` + `eventos.db` + `busca.db` (`wiki_paginas_fts`
//!   FTS5 sincronizado na escrita e reconstruível), transações atômicas, guarda SSRF única R12
//!   (`nucleo_fundacao::ssrf`), leitura limitada (`Read::take`), anti-symlink/traversal e export ZIP.

pub mod wiki;
pub mod wiki_grafo;
