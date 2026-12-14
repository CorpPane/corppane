//! Crate `nucleo-regras` (N2 — Onda 9):
//! - [`conclusao`]: pipeline "Concluídas para conferir" (`calcular_conferir_em`), guarda de aprovação
//!   (`pendencia_para_esperar_no_atualizar`, `rebaixar_pendencia_no_turno_fim`), sino não-grave
//!   (`notificar_conclusao_se_elegivel`) e detecção de turno sem resumo (`avaliar_turno_sem_resumo`);
//! - [`fluxo`]: motor puro e determinístico de helpers (`R01..R03`), permissões, reabertura (`R15`),
//!   delegados (`EquipeSessao` em snake_case), `"Por ti"` (`S04..S08`), os **17 ramos** de
//!   `montar_fluxo_item` (`S10`) e grafo de colisões de escopo (`S12`);
//! - [`regras`]: `ServicoRegras` completo sobre o split SQLite (`nucleo.db` + `eventos.db`, 100%
//!   `try_get` sem `Row::get(` e sem tabelas legadas `envios`/`coletas`).

pub mod c11;
pub mod conclusao;
pub mod fluxo;
pub mod regras;
