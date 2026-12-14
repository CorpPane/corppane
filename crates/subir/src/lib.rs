//! Crate `nucleo-subir` (Onda 6 — Subir, Revisão por Risco, Release e Fiscal de Subidas):
//! - [`risco`]: classificação de risco (`risco.ts`), gatilho de diff/revisão (`revisao-risco.ts`) e
//!   revisão cross-model (`E23`: `iniciar_revisao_entrega` / `revisar_pelo_chat`);
//! - [`release`]: gestão de entregas e lotes (`entregas` + `lotes` em `nucleo.db`, auditoria em
//!   `eventos.db`), subida automática (`plano_sozinhas`), `@release`, `R19` (`sessoes_antes`),
//!   validação anti-injeção de argumentos (`git`/shell), CAS atômico e guardas RAII `Drop`;
//! - [`fiscal_regua`]: régua determinística de prazos, chaves acionáveis e `decidir_gate`;
//! - [`fiscal_git`]: inspeção git somente-leitura via trait plugável `RunnerGit` (`merge-tree`,
//!   empilhamento, colisão de prefixo de migração, orçamento de tempo);
//! - [`fiscal_subidas`]: raio-X (`diagnosticar_subidas`), cobrança com cooldown + poda RAM,
//!   `propor_acao` (dúvida 1-clique) e `executar_acao_fiscal` (`tela_com_login` estrito);
//! - [`c4`]: domínio puro do Caderno 4 (`C4-02..C4-06`, `C4-09`, `C4-11..C4-13`, `C4-27..C4-31`:
//!   dois domínios /PSL, `One-Time POST Exchange`, 5 travas do proxy + CSP `CM-21`,
//!   manifesto `nucleo-app.json`, acesso `papel_app`/`so_apps`, HMAC `x-nucleo-identidade`,
//!   publicados `foto`/`aovivo`/`docker`/`porta`, `PUB-15` e domínio próprio anti-SSRF).

pub mod c4;
pub mod fiscal_git;
pub mod fiscal_regua;
pub mod fiscal_subidas;
pub mod release;
pub mod risco;
