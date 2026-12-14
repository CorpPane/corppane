//! Domínio puro do Caderno 6 v1.5 §2–§5 (`N4b`):
//! - [`execucao`]: `C6-07` chaves de disparo, `C6-08` políticas determinísticas, `C6-09` segurança
//!   de scripts (`argv`/`shell`, `env_nao_secreto`, hash canônico SHA-256 + selo HMAC-SHA256 em
//!   tempo constante com recusa `126`/`sem_aprovacao`) e `C6-11` avaliador `gate_cmd`;
//! - [`avisos`]: `C6-15` políticas de aviso e extração segura de `[avisar]`, `C6-16.1` validação
//!   de `rota_destino` e `ref_push` CSPRNG, `C6-17.1/.2` deduplicação, chave `rede.<tipo>:<ref>`
//!   e limites de taxa;
//! - [`redacao`]: `C6-10.3` + `C6-17.3` redator automático de segredos em memória (`Zeroizing`),
//!   detecção `M-73` e buffer de saída limitado a `256 KiB`;
//! - [`fontes_e_bastidores`]: `C6-04..C6-06`, `C6-12`, `C6-14`, `C6-30` (5 fontes unificadas,
//!   frontmatter `.md`, ciclo de vida da conta, CLIs `orq-cron`/`orq-aviso` via `SO_PEERCRED`,
//!   taxa LRU fail-closed, `AUT-14..16` e matriz de autorização);
//! - [`esperas_e_virada`]: `C6-23`, `C6-25`, `C6-27`, `C6-28` (`PC-10` + `A7`, importador
//!   idempotente sem segredo, máquina de virada em 4 lotes `N6` e validador `P14`).

#![forbid(unsafe_code)]

pub mod avisos;
pub mod esperas_e_virada;
pub mod execucao;
pub mod fontes_e_bastidores;
pub mod redacao;
pub mod repositorio;
