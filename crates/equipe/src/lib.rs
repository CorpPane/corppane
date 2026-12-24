//! Camada organizacional da equipe, memórias FTS5 em `busca.db`, trocas/escopo e benchmarks
//! (Onda 3 — pista de porte).
//!
//! - `benchmarks`: catálogo calibrado, resolução de modelo/reserva cross-model, cálculo de custo e
//!   eficiência, sincronização Artificial Analysis e persistência transacional em `nucleo.db`.
//! - `memorias`: motor de memórias sobre `nucleo.db` + `busca.db` (`memorias_fts` FTS5 sincronizado
//!   na escrita e reconstruível), proteção de regra verificada (`em_disputa`) e aprendizado pós-turno
//!   unificado.
//! - `trocas`: colaboração entre funcionários/conversas, colisões de escopo com redação entre pessoas,
//!   ancestrais BFS, fios por assunto e fila FIFO de trocas com expiração de 2 h.
//! - `bastao`: passagem de bastão da conversa mãe (Fatia R): erro definitivo, sucessão em
//!   `ultimo_checkpoint`, mapa vivo das delegações, migração dos vínculos e teto anti-laço.
//! - `empresa`: CRUD transacional sem seed privado hardcoded (pessoas, startups, setores, funcionários,
//!   `empresa_config`), montagem de instruções UTF-8 segura (teto 7.800 chars) e snapshots de estado.
//! - `reservas`: lista explícita de modelos por funcionário (M4) e aplicação em massa pelo
//!   benchmark com prévia, transação e desfazer (M5).
//! - `c3`: domínio puro do Caderno 3 (`C3-04..C3-32` — `ip_do_cliente()`, limitador de força bruta,
//!   cadeia fechada de autorização, `so_apps`, pessoas/convites/áreas/`A7`/`derrubar` e `ajudante`).

pub mod bastao;
pub mod benchmarks;
pub mod c3;
pub mod cerca;
pub mod empresa;
pub mod memorias;
pub mod modelos_agente;
pub mod reservas;
pub mod trocas;
pub(crate) mod tx;
