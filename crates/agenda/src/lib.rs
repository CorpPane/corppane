//! Crate `nucleo-agenda` (Onda 5):
//! - [`agendados`]: agendamentos pontuais, recorrentes e por evento sobre `nucleo.db` + `eventos.db`,
//!   com titularidade estrita (`403` anti-IDOR), `de_agente`, CAS atômico e guarda RAII anti-duplo-disparo.
//! - [`rotina_aprovacao`]: hash canônico SHA-256 (`exec`/`prompt`) e selo HMAC-SHA256 com
//!   `Zeroizing`, comparação em tempo constante (`subtle`) e recusa de symlinks.
//! - [`rotinas_so`]: rotinas recorrentes (agente + script + VPS/PC), propostas pelo chat (`propor`,
//!   sem teto de pendências), CAS atômico anti-TOCTOU (`condicao_cas_rotina`), titularidade + `tela_com_login`
//!   em todas as mutações (inclusive `apagar`), webhooks/gatilhos, vigia e recuperação de presas.
//! - [`c6`]: domínio puro do Caderno 6 §2–§3 (`C6-07..C6-17`: chaves de disparo, políticas de
//!   execução, segurança de scripts/HMAC, avaliador `gate_cmd`, avisos/`[avisar]`, redação de
//!   segredos, `M-73` e buffer limitado `256 KiB`).

pub mod agendados;
pub mod c6;
pub mod gatilhos;
pub mod rotina_aprovacao;
pub mod rotinas_so;
