//! Módulos redesenhados do Orquestrador sobre o núcleo Rust (Lote 1 — N2).
//!
//! Substituem os 5 módulos que no TS falavam com processos/filas legadas em disco por
//! contratos diretos em Rust sobre o motor, executor, nós e eventos:
//! - [`desktop`]: `desktop -> nós` (ponte de processamento pesado `__pc_processamento__`,
//!   espelho bidirecional de sessões descartando `papel == "ferramenta"`, cancelamento
//!   durável + cache RAM, reconciliação de órfãs com teto dinâmico, projeção `?aba=desktop`).
//! - [`computadores`]: `computadores -> executor` (cota compartilhada `MAX_LIGADOS` entre
//!   computadores de funcionários e navegadores de site excluindo `leve`, bloqueio `403`
//!   para ponte em `importar_cookies`/`clip`, ponte bidirecional com `nucleo_navegadores::chrome`,
//!   `orq_computador` vetando `ajuda` em `leve` e exigindo `funcionario_id` só para funcionários).
//! - [`equipe_conversa`]: `equipe-conversa -> motor` (contrato `EquipeSessao` alinhado com
//!   `crates/servico/src/equipe.rs` em `snake_case`, cascata até profundidade 3 com
//!   anticiclo/antiancestral, teto visual 16 preservando totais reais, default-deny S-22/S-23,
//!   evento `equipe.atualizada` em `Publico::Pessoa`, subchats e `contexto_conversa(..., sem_equipe)`).
//! - [`retomada`]: `retomada -> eventos` (retomada reativa sobre eventos do motor cobrindo
//!   todos os 25 cenários de `retomada.test.ts` + guarda antiduplicação em conversas com
//!   rate-limit / trava de escopo ativa, sem retrato periódico nem `envios`).
//! - [`sincronia`]: `sincronia -> modo nó` (diff puro + normalização segura de origin GitHub,
//!   trava granular `tela_com_login()` apenas em transições `false -> true`, `409` em
//!   `chaves_env` com `auth_ia == false`, cache de 3 min do retrato VPS, `sync_forcar` no
//!   heartbeat e ações web `ignorar`/`designorar`/`clonar_vps`/`atualizar_vps`/`retrato`/`sincronizar`).

pub mod atualizacao_p11;
pub mod clientes_nativos;
pub mod computadores;
pub mod desktop;
pub mod desktop_core;
pub mod equipe_conversa;
pub mod retomada;
pub mod sincronia;

pub(crate) fn cortar_chars(s: &str, max: usize) -> String {
    nucleo_arquivos_eventos::texto::cortar_chars(s, max, false)
}
