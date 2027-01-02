//! I-2k: C6 rotinas, scripts, agendados, gatilhos, webhooks, bastidores e esperas por nó.
//!
//! Fatia I-2k sobre o esqueleto da zero (PLANO-I2 §3.3, §4 I-2k, P1 e P2). O conjunto
//! (método, caminho) de `rotas()` continua igual a [`ROTAS`]; as rotas que ainda não podem ser
//! ligadas seguem em `i2_comum::nao_ligado` (`501 servidor.nao_ligado`), cada uma com o porquê.
//!
//! ## Quem manda em quê (P1, P2)
//!
//! - **Agendados (P1):** `/api/v1/agenda/agendados*` é fachada sobre `ServicoAgendados` (legado),
//!   com a mesma autorização por área das rotas `/api/orq/agendados*`. O disparo de fundo continua
//!   só no passo legado (`nucleo_passo::drenar_agendados`, G8 parte 2). O "mandar agora" daqui
//!   **nunca** usa `forcar` (não retoma um agendado em `mandando`, que é do passo) e recusa, sem
//!   mexer no estado, agendado ligado a conversa (a entrega real em conversa é só do passo).
//! - **Rotinas e scripts (P2):** o agendador A6 do C6 fica desligado. `agendador_ligado = true` é
//!   recusado na subida enquanto não houver executor A6 no `servico`: ligar os dois dispararia em
//!   dobro. Ficam ativas as leituras (listas, execuções, logs, timers de app); `rodar` fica em 501.
//! - **Gatilhos e webhook público:** as fontes, chaves e regras do `047` são do `ServicoGatilhos`
//!   (legado), que já serve `/api/orq/webhooks/*`; aqui é fachada. O `POST /api/v1/webhooks/{slug}`
//!   chama `receber_webhook_fonte`, que autentica (Bearer/cabeçalho em `ConstantTimeEq`, HMAC
//!   ±300 s em `ConstantTimeEq`) **antes** de qualquer efeito (taxa por fonte, gravação, fan-out).
//!
//! ## Estado das rotas
//!
//! Ligadas: `GET /agenda/rotinas`, `GET /agenda/rotinas/{id}/execucoes`, `GET /agenda/scripts`,
//! `GET /agenda/scripts/{id}/logs`, `GET /agenda/app-timers`, `GET /agenda/eventos`,
//! `POST /agenda/esperas/no`, `POST /agenda/esperas/no/{id}/{cancelar|seguir-sem-no}`,
//! `GET|POST /agenda/gatilhos/fontes`, `PATCH|DELETE /agenda/gatilhos/fontes/{id}`,
//! `GET|POST /agenda/gatilhos/chaves`, `DELETE /agenda/gatilhos/chaves/{id}`,
//! `GET|POST /agenda/gatilhos/regras`, `PATCH|DELETE /agenda/gatilhos/regras/{id}` (regra
//! `webhook_saida` com Nível 3 desde a Z13a), `POST /webhooks/{slug}`, `GET /apps/{app}/tarefas`,
//! `GET|POST /agenda/agendados`, `PATCH|DELETE /agenda/agendados/{id}`,
//! `POST /agenda/agendados/{id}/mandar-agora`.
//!
//! Z9 (PLANO-Z §Z9) ligou: `DELETE /agenda/rotinas/{id}` (R4: `remover_item` da Z5, dono ou
//! administrador e `etag_base` conferidos aqui), `PATCH|DELETE /agenda/scripts/{id}` e
//! `POST /agenda/dono-lote` (N4: administrador + Nível 3 por `i2_comum::exigir_nivel3`, com o
//! `alvo` montado pelo servidor, dentro de `i2_comum::com_idempotencia`).
//!
//! Z13a ligou, todas com administrador + pessoa + Nível 3 e `Idempotency-Key`:
//! - `POST /agenda/scripts/{id}/aprovar` e `POST /agenda/rotinas/{id}/aprovar` (C6-09.3):
//!   `aprovar_script_nivel3_com_prova` com a `ProvaUsada` de `exigir_nivel3` (ações
//!   `agenda.script.aprovar` e `agenda.rotina.aprovar`, ambas em `ACOES_APROVACAO_SCRIPT_N3`),
//!   `alvo { item_id, hash_exec_sha256 }` (o hash que a pessoa viu) e o selo HMAC com
//!   `NucleoDominio::chave_aprovacao`. Hash diferente do gravado: `409 script.hash_divergente`
//!   antes da prova; se mudar entre a conferência e a transação, o C6 dá o mesmo `409` e só a
//!   prova foi gasta.
//! - `POST /agenda/aprovar-lote`: os mesmos aprovar, para até
//!   `APROVACAO_LOTE_MAX_ITENS` itens com **um** desafio (ação `agenda.aprovar_lote`, `alvo
//!   { itens: [{ tipo, id, hash_exec_sha256 }] }` em ordem de `id`), gravados numa transação só
//!   por `aprovar_scripts_nivel3_lote_com_prova`. Tudo ou nada.
//! - `POST /agenda/rotinas/{id}/token` (W-50): `rotacionar_token_rotina` sobre `alvo { item_id }`
//!   (ação `agenda.rotina.token`). O token sai só na resposta (`no-store`) e nunca entra na
//!   idempotência; repetir a chave dá `409 agenda.token_ja_rotacionado`.
//! - Regra `webhook_saida` (criar/editar): ações `agenda.regra.webhook_saida.criar` (`alvo
//!   { regra }`) e `agenda.regra.webhook_saida.editar` (`alvo { regra_id, mudanca }`); o corpo vai
//!   no `alvo` sem `desafio_id` e com `acao_config.segredo` trocado por `segredo_definido`. O envio
//!   é do `ServicoGatilhos` legado (não do A6), que já sela a regra com a mesma chave.
//!
//! Em 501, com o porquê em `detalhes.motivo`:
//! - `POST /agenda/scripts`: P2 (criar item novo segue o critério de `POST /agenda/rotinas`: sem
//!   executor A6, um item novo nunca rodaria).
//! - `POST /agenda/rotinas` (P2), `POST /agenda/{rotinas,scripts}/{id}/rodar` (sem executor A6,
//!   P2), `PATCH /agenda/gatilhos/chaves/{id}` (o `047` não tem edição de chave),
//!   `GET /agenda/bastidores` (sem fonte dos timers da máquina no `servico`),
//!   `GET /areas/{area}/agenda/externas` (leitura `openat2` sem auxiliar no `servico`).
//!
//! ## Assinaturas usadas (conferidas por leitura, sem compilar)
//!
//! - `crates/agenda/src/c6/repositorio.rs`: `obter_item` :4599, `obter_script` :6249,
//!   `listar_execucoes_item` :7234, `reconciliar_leases_na_partida` :7160,
//!   `registrar_espera_no` :10179, `expirar_esperas_no_vencidas` :10573,
//!   `encerrar_espera_no_manual` :10660, `obter_log_execucao` :11533,
//!   `sincronizar_sequencia_outbox` :11706, `drenar_outbox_c6` :11776, `pool_nucleo` :4272,
//!   `From<ErroRepositorioC6> for Recusa` :395; tipos `ItemAgendaRegistro` :2777,
//!   `ScriptAgendaRegistro` :2962, `ExecucaoHistRegistro` :3166, `ResultadoEsperaNoSqlite` :4000.
//! - `crates/agenda/src/c6/esperas_e_virada.rs:252` `SolicitacaoEsperaNo` (`deny_unknown_fields`);
//!   `c6/fontes_e_bastidores.rs:232` `FonteAgenda` (`Copy`), `:3944` `validar_app_slug`;
//!   `c6/redacao.rs:178` `RedatorSegredos` (`Clone + Default`, `novo()`).
//! - `crates/agenda/src/gatilhos.rs`: `listar_fontes` :545, `criar_fonte` :558, `editar_fonte` :672,
//!   `apagar_fonte` :782, `receber_webhook_fonte` :845, `listar_chaves_eventos` :1289,
//!   `criar_chave_evento` :1305, `revogar_chave_evento` :1371, `listar_regras` :1574,
//!   `criar_regra` :1588, `editar_regra` :1693, `apagar_regra` :1814, `listar_entregas` :2113.
//! - `crates/agenda/src/agendados.rs`: `um_agendado` :1117, `agendar_pela_tela` :1232,
//!   `mandar_agendado` :2019, `agendado_voltou` :2406, `apagar_agendado` :2507,
//!   `mudar_agendado` :2535, `da_tela` :2675; `OpcoesMandarAgendado` :255,
//!   `ResultadoMandarAgendado` :308.
//! - `servico`: `nucleo::rotas_api::{autorizar_objeto, exigir_alguma_area, ObjetoOrq}`
//!   (`pub(crate)`, `nucleo_rotas_api.rs:359, :408, :295`), `nucleo::{ChamadorOrq, EstadoOrq,
//!   recusa_para_erro}`, `areas::ServicoAreas::{resolver_identidade_sync, autorizar,
//!   autorizar_ativa, area_ativa_efetiva}`, `Srv::conectado` (`lib.rs:477`),
//!   `banco::SESSOES` + `Banco::ler`, `NucleoDominio::{emitir_aviso_orq, pool_nucleo}`.
//!
//! ## Contrato
//!
//! Fonte: `operacao/nucleo-novo-20261127/cadernos/CADERNO-6-*.md` (linha da tabela de rotas em
//! "fonte"). "Na zero" diz o que o filtro exige hoje (`login` ou `público`); a permissão fina, a
//! entrada e a saída são as do caderno, resumidas. Todo erro sai no formato único S-44.
//! Toda mutação exige `X-Nucleo-Acao: 1` (`i2_comum::exigir_acao`), salvo as públicas.
//!
//! | Método | Caminho | Na zero | Permissão (caderno) | Entrada → saída (caderno) | Fonte |
//! |---|---|---|---|---|---|
//! | GET | `/api/v1/agenda/rotinas` | login | C6-04 (so_apps → 403) | Lista rotinas da pessoa (ou todas se administrador com ?todas=1), incluindo dono_motor, politica_aviso, proxima_em, último desfecho e estado_aprovacao se tiver gate_cmd. | C6:171 |
//! | POST | `/api/v1/agenda/rotinas` | login | C6-04 (operacao p/ rotina pura; Nível 3 se incluir gate_cmd), Idempotency-Key | Cria rotina de agente (e sincroniza .md se arquivo_md_rel informado). 201, 400, 403, 409. | C6:172 |
//! | DELETE | `/api/v1/agenda/rotinas/{id}` | login | C6-04 (dono ou administrador; Nível 3 se alterar gate_cmd ou mover pessoa/area_id/no_id com gate_cmd aprovado), etag_base | Lê, edita (concorrência otimista 409; mover item com gate_cmd aprovado exige revogar e reaprovar Nível 3 + novo HMAC) ou remove rotina (mantendo conversas). 200, 403, 404, 409. | C6:173 |
//! | GET | `/api/v1/agenda/rotinas/{id}/execucoes` | login | C6-04 (dono ou administrador) | Histórico paginado por cursor (S-43) com estado, fencing_token, duracao_ms, sessao_id, aviso_emitido. | C6:177 |
//! | POST | `/api/v1/agenda/rotinas/{id}/aprovar` | login | administrador + tipo_ator == pessoa + aparelho admin + Nível 3 (CM-27), Idempotency-Key | Aprova gate_cmd / proposta de rotina, gravando aprov_selo_hmac + desafio_n3_id. 200, 403, 404, 409. | C6:175 |
//! | POST | `/api/v1/agenda/rotinas/{id}/rodar` | login | C6-04 (dono ou administrador, escopo >= operacao), Idempotency-Key | Disparo imediato sob cerca A6 (chave_disparo = manual:<idem>). 202 { ok, execucao_id } ou 409 (já rodando / sem aprovação). | C6:174 |
//! | POST | `/api/v1/agenda/rotinas/{id}/token` | login | administrador + tipo_ator == pessoa + Nível 3, Idempotency-Key | Rotaciona token de gatilho externo da rotina e exibe 1× sob no-store (W-50). 200, 403, 404. | C6:176 |
//! | POST | `/api/v1/agenda/rotinas/{id}/pausar` | login | dono ou administrador, X-Nucleo-Acao, etag_base (If-Match ou ?etag_base=), sem Nível 3 | Pausa o item (ligada = 0; suspensa_por manual se não havia outro motivo) e a rotina espelhada (`rotinas_so`) na mesma transação. 200, 404, 409, 428. | |
//! | POST | `/api/v1/agenda/rotinas/{id}/ligar` | login | dono ou administrador, X-Nucleo-Acao, etag_base, sem Nível 3 | Regra do R2: só religa item parado à mão ou pelo freio; zera falhas_seguidas, grava o marco 77 e liga o espelho. 200, 404, 409 (etag ou agenda.item_suspenso), 428. | |
//! | GET | `/api/v1/agenda/scripts` | login | C6-04 (so_apps → 403) | Lista scripts (agenda_scripts + agenda_itens), último codigo_saida, estado_aprovacao e proxima_em. | C6:178 |
//! | POST | `/api/v1/agenda/scripts` | login | administrador + tipo_ator == pessoa + aparelho admin + Nível 3 (CM-27) (POST de proposta por membro/servico cria só pendente_n3), Idempoten… | Gerencia scripts argv ou shell (sempre exige aprovação Nível 3 + selo HMAC antes de rodar). 201/200, 400, 403, 409. | C6:179 |
//! | PATCH | `/api/v1/agenda/scripts/{id}` | login | administrador + tipo_ator == pessoa + aparelho admin + Nível 3 (CM-27) (POST de proposta por membro/servico cria só pendente_n3), Idempoten… | Gerencia scripts argv ou shell (sempre exige aprovação Nível 3 + selo HMAC antes de rodar). 201/200, 400, 403, 409. | C6:179 |
//! | DELETE | `/api/v1/agenda/scripts/{id}` | login | administrador + tipo_ator == pessoa + aparelho admin + Nível 3 (CM-27) (POST de proposta por membro/servico cria só pendente_n3), Idempoten… | Gerencia scripts argv ou shell (sempre exige aprovação Nível 3 + selo HMAC antes de rodar). 201/200, 400, 403, 409. | C6:179 |
//! | POST | `/api/v1/agenda/scripts/{id}/aprovar` | login | administrador + tipo_ator == pessoa + aparelho admin + Nível 3 (CM-27), Idempotency-Key | Valida hash_exec_sha256 exibido no resumo canônico do desafio Nível 3 e grava aprov_selo_hmac. 200, 403, 409. | C6:180 |
//! | POST | `/api/v1/agenda/scripts/{id}/rodar` | login | C6-04 (administrador ou dono com permissão; verifica aprov_selo_hmac), Idempotency-Key | Dispara script no executor sob cerca A6. 202 { ok, execucao_id }, 403, 409. | C6:181 |
//! | POST | `/api/v1/agenda/scripts/{id}/pausar` | login | administrador, X-Nucleo-Acao, etag_base (If-Match ou ?etag_base=), sem Nível 3 | Pausa o script (ligada = 0; suspensa_por manual se não havia outro motivo) e o espelho `rotinas_so` quando houver. 200, 403, 404, 409, 428. | |
//! | POST | `/api/v1/agenda/scripts/{id}/ligar` | login | administrador, X-Nucleo-Acao, etag_base, sem Nível 3 | Regra do R2: religa script parado à mão ou pelo freio; zera falhas_seguidas, grava o marco 77 e liga o espelho quando houver. 200, 403, 404, 409 (etag ou agenda.item_suspenso), 428. | |
//! | GET | `/api/v1/agenda/scripts/{id}/logs` | login | C6-04 (dono ou administrador) | Devolve stdout_stderr_redigido (≤ 256 KiB), codigo_saida, duracao_ms, truncado, sinais_texto (M-73). | C6:182 |
//! | GET | `/api/v1/agenda/app-timers` | login | C6-04 (rodar exige administrador + tipo_ator == pessoa) | Lista timers sincronizados de manifestos de apps (APP-24, máx. 10 ativos/app; projeção em GET /api/v1/apps/{slug}/tarefas no CADERNO-4 v1.1) e disparo manual sob cerca A6. | C6:184 |
//! | GET | `/api/v1/agenda/bastidores` | login | administrador + tipo_ator == pessoa (membro/so_apps → 403) | Retrato somente leitura dos timers do sistema e apps (AUT-15, cache 30 s, zero segredos). | C6:187 |
//! | GET | `/api/v1/agenda/eventos` | login | C6-04 (administrador + Nível 3 para webhook_saida/rotação de segredo), Idempotency-Key | Gestão das fontes, chaves externo.*, regras fan-out (047) e trilha de eventos recentes (W-50/EM-T7). | C6:185 |
//! | GET | `/api/v1/areas/{area}/agenda/externas` | login | C6-04 (membro da área) | Leitura segura (openat2) do mapa de automações externas da área (AUT-16, M-73). | C6:188 |
//! | POST | `/api/v1/agenda/dono-lote` | login | administrador + tipo_ator == pessoa + aparelho admin + Nível 3 (CM-27), Idempotency-Key | { item_ids: [...], de: "antigo"/"novo"/"pausado", para: "novo"/"antigo"/"pausado" } — troca atômica de dono na virada N6 (409 se algum item rodando). | C6:189 |
//! | POST | `/api/v1/agenda/aprovar-lote` | login | administrador + tipo_ator == pessoa + aparelho admin + Nível 3 (CM-27), Idempotency-Key | { itens: [{ tipo: "script"/"rotina", id, hash_exec_sha256 }] } (1..=100) — aprova todos com um desafio só, cujo resumo lista cada item e o seu hash; qualquer divergência recusa o lote inteiro. 200, 400, 403, 404, 409. | C6-09.3 |
//! | POST | `/api/v1/agenda/esperas/no` | login | C6-04 + S-22/A7 (so_apps → 403; nó de outro usuário OS → 403 no.isolamento_usuario_so), Idempotency-Key | POST { no_id, sessao_id? / item_id?, motivo, prazo_horas?: 12..72 } → 201 { ok, espera_id, expira_em } ou 200 { ok, ja_conectado: true }. 400, 403, 429. | C6:323 |
//! | POST | `/api/v1/agenda/esperas/no/{id}/cancelar` | login | C6-04 (dono ou administrador, escopo >= operacao), Idempotency-Key | Encerra espera por nó ou manda conversa prosseguir sem ele. 200, 403, 404, 409. | C6:324 |
//! | POST | `/api/v1/agenda/esperas/no/{id}/seguir-sem-no` | login | C6-04 (dono ou administrador, escopo >= operacao), Idempotency-Key | Encerra espera por nó ou manda conversa prosseguir sem ele. 200, 403, 404, 409. | C6:324 |
//! | GET | `/api/v1/agenda/gatilhos/fontes` | login | C6-04 (administrador + Nível 3 para webhook_saida/rotação de segredo), Idempotency-Key | Gestão das fontes, chaves externo.*, regras fan-out (047) e trilha de eventos recentes (W-50/EM-T7). | C6:185 |
//! | POST | `/api/v1/agenda/gatilhos/fontes` | login | C6-04 (administrador + Nível 3 para webhook_saida/rotação de segredo), Idempotency-Key | Gestão das fontes, chaves externo.*, regras fan-out (047) e trilha de eventos recentes (W-50/EM-T7). | C6:185 |
//! | PATCH | `/api/v1/agenda/gatilhos/fontes/{id}` | login | C6-04 (administrador + Nível 3 para webhook_saida/rotação de segredo), Idempotency-Key | Gestão das fontes, chaves externo.*, regras fan-out (047) e trilha de eventos recentes (W-50/EM-T7). | C6:185 |
//! | DELETE | `/api/v1/agenda/gatilhos/fontes/{id}` | login | C6-04 (administrador + Nível 3 para webhook_saida/rotação de segredo), Idempotency-Key | Gestão das fontes, chaves externo.*, regras fan-out (047) e trilha de eventos recentes (W-50/EM-T7). | C6:185 |
//! | GET | `/api/v1/agenda/gatilhos/chaves` | login | C6-04 (administrador + Nível 3 para webhook_saida/rotação de segredo), Idempotency-Key | Gestão das fontes, chaves externo.*, regras fan-out (047) e trilha de eventos recentes (W-50/EM-T7). | C6:185 |
//! | POST | `/api/v1/agenda/gatilhos/chaves` | login | C6-04 (administrador + Nível 3 para webhook_saida/rotação de segredo), Idempotency-Key | Gestão das fontes, chaves externo.*, regras fan-out (047) e trilha de eventos recentes (W-50/EM-T7). | C6:185 |
//! | PATCH | `/api/v1/agenda/gatilhos/chaves/{id}` | login | C6-04 (administrador + Nível 3 para webhook_saida/rotação de segredo), Idempotency-Key | Gestão das fontes, chaves externo.*, regras fan-out (047) e trilha de eventos recentes (W-50/EM-T7). | C6:185 |
//! | DELETE | `/api/v1/agenda/gatilhos/chaves/{id}` | login | C6-04 (administrador + Nível 3 para webhook_saida/rotação de segredo), Idempotency-Key | Gestão das fontes, chaves externo.*, regras fan-out (047) e trilha de eventos recentes (W-50/EM-T7). | C6:185 |
//! | GET | `/api/v1/agenda/gatilhos/regras` | login | C6-04 (administrador + Nível 3 para webhook_saida/rotação de segredo), Idempotency-Key | Gestão das fontes, chaves externo.*, regras fan-out (047) e trilha de eventos recentes (W-50/EM-T7). | C6:185 |
//! | POST | `/api/v1/agenda/gatilhos/regras` | login | C6-04 (administrador + Nível 3 para webhook_saida/rotação de segredo), Idempotency-Key | Gestão das fontes, chaves externo.*, regras fan-out (047) e trilha de eventos recentes (W-50/EM-T7). | C6:185 |
//! | PATCH | `/api/v1/agenda/gatilhos/regras/{id}` | login | C6-04 (administrador + Nível 3 para webhook_saida/rotação de segredo), Idempotency-Key | Gestão das fontes, chaves externo.*, regras fan-out (047) e trilha de eventos recentes (W-50/EM-T7). | C6:185 |
//! | DELETE | `/api/v1/agenda/gatilhos/regras/{id}` | login | C6-04 (administrador + Nível 3 para webhook_saida/rotação de segredo), Idempotency-Key | Gestão das fontes, chaves externo.*, regras fan-out (047) e trilha de eventos recentes (W-50/EM-T7). | C6:185 |
//! | POST | `/api/v1/webhooks/{slug}` | público | Auth própria da fonte (047: Bearer/Header/Path/HMAC ±300 s), ip_do_cliente(), webhook_dedup | Recebe payload ≤ 64 KiB, grava entrega, dispara regras/rotinas sempre com autoridade = "app". 202, 401, 413, 429. | C6:186 |
//! | GET | `/api/v1/apps/{app}/tarefas` | login | administrador + tipo_ator == pessoa | Projeção filtrada sobre os app_timer daquele slug em agenda_itens/agenda_execucoes_hist do CADERNO-6 (≤ 10 ativos, 1..=60 min, APP-23/APP-24). 403, 404. | C4:285 |
//! | GET | `/api/v1/agenda/agendados` | login | C6-04 (dono ou administrador, escopo >= operacao), Idempotency-Key | CRUD e disparo imediato de agendados (de_agente imutável, 60/pessoa, 5/conversa). 200/201, 400, 403, 409, 429. | C6:183 |
//! | POST | `/api/v1/agenda/agendados` | login | C6-04 (dono ou administrador, escopo >= operacao), Idempotency-Key | CRUD e disparo imediato de agendados (de_agente imutável, 60/pessoa, 5/conversa). 200/201, 400, 403, 409, 429. | C6:183 |
//! | PATCH | `/api/v1/agenda/agendados/{id}` | login | C6-04 (dono ou administrador, escopo >= operacao), Idempotency-Key | CRUD e disparo imediato de agendados (de_agente imutável, 60/pessoa, 5/conversa). 200/201, 400, 403, 409, 429. | C6:183 |
//! | DELETE | `/api/v1/agenda/agendados/{id}` | login | C6-04 (dono ou administrador, escopo >= operacao), Idempotency-Key | CRUD e disparo imediato de agendados (de_agente imutável, 60/pessoa, 5/conversa). 200/201, 400, 403, 409, 429. | C6:183 |
//! | POST | `/api/v1/agenda/agendados/{id}/mandar-agora` | login | C6-04 (dono ou administrador, escopo >= operacao), Idempotency-Key | CRUD e disparo imediato de agendados (de_agente imutável, 60/pessoa, 5/conversa). 200/201, 400, 403, 409, 429. | C6:183 |

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use nucleo_agenda::agendados::{
    EntradaCriarAgendado, EntradaMudarAgendado, OpcoesMandarAgendado, ResultadoMandarAgendado,
};
use nucleo_agenda::c6::esperas_e_virada::SolicitacaoEsperaNo;
use nucleo_agenda::c6::execucao::ModoExecScript;
use nucleo_agenda::c6::fontes_e_bastidores::{DonoMotor, FonteAgenda, validar_app_slug};
use nucleo_agenda::c6::redacao::RedatorSegredos;
use nucleo_agenda::c6::repositorio::{
    ACAO_APROVACAO_LOTE_N3, APROVACAO_LOTE_MAX_ITENS, ItemAgendaRegistro, ItemAprovacaoLoteC6,
    NovoScriptC6, OpcoesTrocaDonoLote, ResultadoEsperaNoSqlite, ScriptAgendaRegistro,
    TokenRotinaRotacionado,
};
use nucleo_agenda::gatilhos::{
    EntradaCriarChaveEvento, EntradaCriarFonteWebhook, EntradaCriarRegraGatilho,
    EntradaEditarFonteWebhook, EntradaEditarRegraGatilho,
};
use nucleo_arquivos_eventos::eventos::CATALOGO as CATALOGO_EVENTOS;
use nucleo_arquivos_eventos::tarefas::{
    AcaoTarefaTela, AreaTarefa, EntradaAcaoTarefaTela, id_tarefa_valido,
};
use nucleo_fundacao::Recusa;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::Srv;
use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::i2_comum::{
    agora_ms, chave_idempotencia, com_idempotencia, erro_c6, erro_nao_ligado, exigir_acao,
    exigir_chave_idempotencia, exigir_humano, exigir_nivel3, json_corpo, nao_ligado,
    resumo_corpo_idempotencia,
};
use crate::nucleo::rotas_api::{
    ObjetoOrq, autorizar_objeto, exigir_alguma_area, resolver_area_orq,
};
use crate::nucleo::{ChamadorOrq, EstadoOrq, NucleoDominio, recusa_para_erro};
use crate::seguranca::{Credencial, Identidade, IpCliente, chave_ip, muitos_em};

/// Rotas `/api/v1` desta fatia (método, caminho), na mesma ordem do bloco I-2k de `api_v1::ROTAS`.
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/agenda/rotinas"),
    ("POST", "/api/v1/agenda/rotinas"),
    ("DELETE", "/api/v1/agenda/rotinas/{id}"),
    ("GET", "/api/v1/agenda/rotinas/{id}/execucoes"),
    ("POST", "/api/v1/agenda/rotinas/{id}/aprovar"),
    ("POST", "/api/v1/agenda/rotinas/{id}/rodar"),
    ("POST", "/api/v1/agenda/rotinas/{id}/token"),
    ("POST", "/api/v1/agenda/rotinas/{id}/pausar"),
    ("POST", "/api/v1/agenda/rotinas/{id}/ligar"),
    ("GET", "/api/v1/agenda/scripts"),
    ("POST", "/api/v1/agenda/scripts"),
    ("PATCH", "/api/v1/agenda/scripts/{id}"),
    ("DELETE", "/api/v1/agenda/scripts/{id}"),
    ("POST", "/api/v1/agenda/scripts/{id}/aprovar"),
    ("POST", "/api/v1/agenda/scripts/{id}/rodar"),
    ("POST", "/api/v1/agenda/scripts/{id}/pausar"),
    ("POST", "/api/v1/agenda/scripts/{id}/ligar"),
    ("GET", "/api/v1/agenda/scripts/{id}/logs"),
    ("GET", "/api/v1/agenda/app-timers"),
    ("GET", "/api/v1/agenda/bastidores"),
    ("GET", "/api/v1/agenda/eventos"),
    ("GET", "/api/v1/areas/{area}/agenda/externas"),
    ("POST", "/api/v1/agenda/dono-lote"),
    ("POST", "/api/v1/agenda/aprovar-lote"),
    ("POST", "/api/v1/agenda/esperas/no"),
    ("POST", "/api/v1/agenda/esperas/no/{id}/cancelar"),
    ("POST", "/api/v1/agenda/esperas/no/{id}/seguir-sem-no"),
    ("GET", "/api/v1/agenda/gatilhos/fontes"),
    ("POST", "/api/v1/agenda/gatilhos/fontes"),
    ("PATCH", "/api/v1/agenda/gatilhos/fontes/{id}"),
    ("DELETE", "/api/v1/agenda/gatilhos/fontes/{id}"),
    ("GET", "/api/v1/agenda/gatilhos/chaves"),
    ("POST", "/api/v1/agenda/gatilhos/chaves"),
    ("PATCH", "/api/v1/agenda/gatilhos/chaves/{id}"),
    ("DELETE", "/api/v1/agenda/gatilhos/chaves/{id}"),
    ("GET", "/api/v1/agenda/gatilhos/regras"),
    ("POST", "/api/v1/agenda/gatilhos/regras"),
    ("PATCH", "/api/v1/agenda/gatilhos/regras/{id}"),
    ("DELETE", "/api/v1/agenda/gatilhos/regras/{id}"),
    ("POST", "/api/v1/webhooks/{slug}"),
    ("POST", "/api/v1/script/texto"),
    ("GET", "/api/v1/apps/{app}/tarefas"),
    ("GET", "/api/v1/agenda/agendados"),
    ("POST", "/api/v1/agenda/agendados"),
    ("PATCH", "/api/v1/agenda/agendados/{id}"),
    ("DELETE", "/api/v1/agenda/agendados/{id}"),
    ("POST", "/api/v1/agenda/agendados/{id}/mandar-agora"),
    ("POST", "/api/v1/agenda/tarefas/{id}/acao"),
];

/// Subconjunto de [`ROTAS`] em que o filtro não exige login (a fatia autentica por conta própria).
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[
    ("POST", "/api/v1/webhooks/{slug}"),
    // : autentica pelo token da execução do script (`script_texto`).
    ("POST", "/api/v1/script/texto"),
];

/// Sub-roteador da fatia, juntado em `api_v1::rotas()`.
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        // P2: rotina nova segue pelo legado (`/api/orq/rotinas-so`) até a virada por lote.
        .route(
            "/api/v1/agenda/rotinas",
            get(listar_rotinas).post(nao_ligado),
        )
        // Z9 (R4): `remover_item` da Z5; dono ou administrador e `etag_base` conferidos aqui.
        .route("/api/v1/agenda/rotinas/{id}", delete(remover_rotina))
        .route(
            "/api/v1/agenda/rotinas/{id}/execucoes",
            get(listar_execucoes_rotina),
        )
        // Z13a: Nível 3 + selo HMAC (`aprovar_script_nivel3_com_prova`).
        .route("/api/v1/agenda/rotinas/{id}/aprovar", post(aprovar_rotina))
        // A6: dispara rotina via executor A6 quando `agendador_ligado = true` (501 quando desligado).
        .route("/api/v1/agenda/rotinas/{id}/rodar", post(rodar_rotina))
        // Z13a: Nível 3; token só na resposta (`no-store`), nunca na idempotência.
        .route("/api/v1/agenda/rotinas/{id}/token", post(rotacionar_token))
        // : pausar/ligar o item do motor novo (dono ou administrador, `etag_base`, sem
        // Nível 3), na regra do R2; o espelho `rotinas_so` muda na mesma transação.
        .route("/api/v1/agenda/rotinas/{id}/pausar", post(pausar_rotina))
        .route("/api/v1/agenda/rotinas/{id}/ligar", post(ligar_rotina))
        // POST: 501 com motivo (P2: item novo sem executor A6 nunca rodaria).
        .route(
            "/api/v1/agenda/scripts",
            get(listar_scripts).post(criar_script_nao_ligado),
        )
        // Z9 (N4): administrador + Nível 3.
        .route(
            "/api/v1/agenda/scripts/{id}",
            patch(editar_script).delete(remover_script),
        )
        // Z13a: Nível 3 + selo HMAC (`aprovar_script_nivel3_com_prova`).
        .route("/api/v1/agenda/scripts/{id}/aprovar", post(aprovar_script))
        // A6: dispara script via executor A6 quando `agendador_ligado = true` (501 quando desligado).
        .route("/api/v1/agenda/scripts/{id}/rodar", post(rodar_script))
        // Pausar/ligar script do motor novo (administrador, `etag_base`, sem Nível 3; zera freio R2).
        .route("/api/v1/agenda/scripts/{id}/pausar", post(pausar_script))
        .route("/api/v1/agenda/scripts/{id}/ligar", post(ligar_script))
        .route("/api/v1/agenda/scripts/{id}/logs", get(logs_script))
        .route("/api/v1/agenda/app-timers", get(listar_app_timers))
        // Sem fonte dos timers da máquina (systemd/cron) no `servico`: pedido à Z.
        .route("/api/v1/agenda/bastidores", get(nao_ligado))
        .route("/api/v1/agenda/eventos", get(listar_eventos))
        // Leitura `openat2` do mapa da área sem auxiliar no `servico`: pedido à Z.
        .route("/api/v1/areas/{area}/agenda/externas", get(nao_ligado))
        // Z9 (N4): administrador + Nível 3.
        .route("/api/v1/agenda/dono-lote", post(dono_lote))
        // Uma prova de Nível 3 para N scripts/rotinas (`aprovar_scripts_nivel3_lote_com_prova`).
        .route("/api/v1/agenda/aprovar-lote", post(aprovar_lote))
        .route("/api/v1/agenda/esperas/no", post(criar_espera_no))
        .route(
            "/api/v1/agenda/esperas/no/{id}/cancelar",
            post(cancelar_espera_no),
        )
        .route(
            "/api/v1/agenda/esperas/no/{id}/seguir-sem-no",
            post(seguir_sem_no),
        )
        .route(
            "/api/v1/agenda/gatilhos/fontes",
            get(listar_fontes).post(criar_fonte),
        )
        .route(
            "/api/v1/agenda/gatilhos/fontes/{id}",
            patch(editar_fonte).delete(apagar_fonte),
        )
        .route(
            "/api/v1/agenda/gatilhos/chaves",
            get(listar_chaves).post(criar_chave),
        )
        // PATCH: o `047` não tem edição de chave (só criar e revogar): pedido à Z.
        .route(
            "/api/v1/agenda/gatilhos/chaves/{id}",
            patch(nao_ligado).delete(revogar_chave),
        )
        .route(
            "/api/v1/agenda/gatilhos/regras",
            get(listar_regras).post(criar_regra),
        )
        .route(
            "/api/v1/agenda/gatilhos/regras/{id}",
            patch(editar_regra).delete(apagar_regra),
        )
        .route("/api/v1/webhooks/{slug}", post(webhook_publico))
        .route(
            crate::script_texto::ROTA,
            post(crate::script_texto::pedir_texto),
        )
        .route("/api/v1/apps/{app}/tarefas", get(tarefas_do_app))
        .route(
            "/api/v1/agenda/agendados",
            get(listar_agendados).post(criar_agendado),
        )
        .route(
            "/api/v1/agenda/agendados/{id}",
            patch(mudar_agendado).delete(apagar_agendado),
        )
        .route(
            "/api/v1/agenda/agendados/{id}/mandar-agora",
            post(mandar_agendado_agora),
        )
        .route("/api/v1/agenda/tarefas/{id}/acao", post(acao_tarefa))
}

/// Configuração da fatia (`[cadernos.c6_agenda]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigC6Agenda {
    /// Liga o agendador e o executor A6 do C6. Padrão `false`; quando `true`, o executor A6
    /// roda apenas itens com `dono_motor = 'novo'` (sem sobrepor o agendador legado).
    pub agendador_ligado: bool,
    /// Intervalo do laço de agendamento A6 em segundos (`1..=300`, padrão `15`).
    pub intervalo_s: u64,
    /// TTL do lease A6 em segundos (`15..=600`, padrão `60`).
    pub lease_ttl_s: i64,
    /// Limite de execuções simultâneas no executor A6 (`1..=64`, padrão `8`).
    pub max_concorrentes: usize,
    /// Teto padrão de tempo para `gate_cmd` em minutos (`1..=60`, padrão `5`).
    pub gate_teto_padrao_min: u16,
    /// Arquivo opcional contendo o token de leitura exposto em `NUCLEO_TOKEN_ARQUIVO`.
    pub token_arquivo: Option<std::path::PathBuf>,
    /// Teto de memória de cada script ou timer de app, em MB (`256..=65536`, padrão `4096`;
    ///  ). Vale com o cgroup delegado (`teto_script`); sem ele, vale o da unidade.
    pub memoria_script_mb: u64,
}

impl Default for ConfigC6Agenda {
    fn default() -> Self {
        Self {
            agendador_ligado: false,
            intervalo_s: 15,
            lease_ttl_s: 60,
            max_concorrentes: 8,
            gate_teto_padrao_min: 5,
            token_arquivo: None,
            memoria_script_mb: crate::teto_script::MEMORIA_SCRIPT_MB_PADRAO,
        }
    }
}

impl ConfigC6Agenda {
    /// Conferência na subida (`Config::conferir`).
    pub fn conferir(&self) -> Result<(), String> {
        if !(1..=300).contains(&self.intervalo_s) {
            return Err(
                "cadernos.c6_agenda.intervalo_s deve estar entre 1 e 300 segundos.".to_owned(),
            );
        }
        if !(15..=600).contains(&self.lease_ttl_s) {
            return Err(
                "cadernos.c6_agenda.lease_ttl_s deve estar entre 15 e 600 segundos.".to_owned(),
            );
        }
        if !(1..=64).contains(&self.max_concorrentes) {
            return Err("cadernos.c6_agenda.max_concorrentes deve estar entre 1 e 64.".to_owned());
        }
        if !(256..=65536).contains(&self.memoria_script_mb) {
            return Err(
                "cadernos.c6_agenda.memoria_script_mb deve estar entre 256 e 65536 MB.".to_owned(),
            );
        }
        if !(1..=60).contains(&self.gate_teto_padrao_min) {
            return Err(
                "cadernos.c6_agenda.gate_teto_padrao_min deve estar entre 1 e 60 minutos."
                    .to_owned(),
            );
        }
        if let Some(ref p) = self.token_arquivo {
            let s = p.to_string_lossy();
            if p.as_os_str().is_empty() || !p.is_absolute() || s.chars().any(|c| c.is_control()) {
                return Err(
                    "cadernos.c6_agenda.token_arquivo deve ser caminho absoluto sem caracteres de controle."
                        .to_owned(),
                );
            }
        }
        Ok(())
    }
}

/// Detentor de lease deste processo (`agenda_leases.detentor_id`), compartilhado com `c6_executor`.
const DETENTOR_SERVICO: &str = crate::c6_executor::DETENTOR_SERVICO;

/// Chamada uma vez, na primeira volta do laço `i2_manutencao` (núcleo já aberto).
pub(crate) async fn ao_subir(_srv: &Srv, nucleo: &NucleoDominio) -> Result<(), Recusa> {
    let agora_s = agora_ms() / 1000;
    nucleo
        .c6
        .reconciliar_leases_na_partida(DETENTOR_SERVICO, agora_s)
        .await
        .map_err(Recusa::from)?;
    nucleo
        .c6
        .sincronizar_sequencia_outbox(agora_s)
        .await
        .map_err(Recusa::from)?;
    Ok(())
}

/// Chamada a cada 30 s pelo laço `i2_manutencao`, com prazo de 10 s.
///
/// - Z9 (D1): o dreno próprio do outbox do C6 (`drenar_outbox_c6`) saiu; o dreno central do
///   `i2_manutencao` copia o `eventos_outbox` de todos os cadernos. Esperas expiradas gravam
///   evento: a volta cutuca o dreno central.
/// - Z9 (D5): `expirar_restricoes_modelo` não entra. A parte por vencimento (TTL de
///   `credito_aparte`, `volta_em` de `limitado_modelo`) já é feita, com o mesmo SQL, por
///   `agentes_limites::limpar_restricoes_expiradas` (varredura global na partida e em cada
///   leitura de limites, por conta a cada uso); as partes por fim de turno e troca de plano são
///   eventos de uma conta, de quem troca o turno. Chamar aqui expiraria duas vezes.
pub(crate) async fn manutencao(
    srv: &Srv,
    nucleo: &NucleoDominio,
    agora_ms: i64,
) -> Vec<(String, u64)> {
    let agora_s = agora_ms / 1000;
    let mut out = Vec::new();
    let redator = RedatorSegredos::novo();
    match nucleo
        .c6
        .expirar_esperas_no_vencidas(agora_s, &redator)
        .await
    {
        Ok(v) => {
            if !v.is_empty() {
                crate::i2_manutencao::cutucar_dreno(srv);
            }
            out.push((
                "c6.esperas_no_expiradas".to_owned(),
                u64::try_from(v.len()).unwrap_or(u64::MAX),
            ));
        }
        Err(e) => crate::util::registrar(&format!(
            "i2k: expirar esperas por nó falhou ({})",
            e.codigo
        )),
    }
    out
}

// ------------------------------------------------------------ quem chama

type Res = Result<Response, ErroApi>;

/// Pessoa autenticada, já reconciliada com a identidade do domínio N2 (C-B1), no formato que as
/// funções legadas (`/api/orq/*`) esperam. `ator.pessoa` é a conta (`auth_contas.pessoa`, chave
/// do C6); `ch.email` é a chave do legado (`agendados.email`, `webhook_fontes.email`).
struct Quem {
    ator: Ator,
    ch: ChamadorOrq,
    st: EstadoOrq,
}

/// Z9 (M26): o legado dá `tela_com_login` a pessoa por cookie, proxy ou Bearer
/// (`nucleo.rs::ator_para_chamador`), e aqui vale o mesmo, mas com o escopo de aparelho do
/// `/api/v1` (`C3-08`): aparelho `leitura` (ou escopo desconhecido) não conta como tela com login,
/// e só Web/PWA (sem escopo) ou aparelho `admin` contam como administrador para `exigir_admin`
/// (gatilhos, chaves e regras). Antes, um Bearer de aparelho `operacao` de administrador passava.
fn quem_humano(srv: &Arc<Srv>, ident: &Identidade, cred: &Credencial) -> Result<Quem, ErroApi> {
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    let idt = nucleo
        .areas_srv
        .resolver_identidade_sync(&ator.pessoa)
        .map_err(recusa_para_erro)?;
    let aparelho = cred.escopo_aparelho.as_deref();
    let ch = ChamadorOrq {
        pessoa_casca: ator.pessoa.clone(),
        email: idt.email,
        nome: ator.nome.clone(),
        usuario: idt.usuario,
        papel: ator.papel,
        eh_admin: ator.admin() && matches!(aparelho, None | Some("admin")),
        eh_ponte: false,
        // `exigir_humano` já recusou ator de serviço.
        tela_com_login: matches!(aparelho, None | Some("operacao" | "admin")),
        via: "tela".to_owned(),
    };
    let st = EstadoOrq {
        srv: Arc::clone(srv),
        nucleo: Arc::clone(nucleo),
    };
    Ok(Quem { ator, ch, st })
}

/// Mutação: `X-Nucleo-Acao: 1` e `Idempotency-Key` bem formada, se vier.
fn exigir_mutacao(cab: &HeaderMap) -> Result<(), ErroApi> {
    exigir_acao(cab)?;
    chave_idempotencia(cab)?;
    Ok(())
}

/// `escopo_acesso = so_apps` não usa a Agenda (C6-04). Conta sem linha em `auth_contas`
/// (pessoa só de `Config.token`) segue: a autenticação já passou.
async fn exigir_nao_so_apps(nucleo: &NucleoDominio, ator: &Ator) -> Result<(), ErroApi> {
    let escopo: Option<String> =
        sqlx::query_scalar::<_, String>("SELECT escopo_acesso FROM auth_contas WHERE pessoa = ?1")
            .bind(&ator.pessoa)
            .fetch_optional(nucleo.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("i2k: ler escopo da conta: {e}")))?;
    if escopo.as_deref() == Some("so_apps") {
        return Err(ErroApi::novo(
            403,
            "acesso.somente_apps",
            "Conta com acesso só a apps não usa a Agenda.",
            false,
        ));
    }
    Ok(())
}

fn id_c6(bruto: &str) -> Result<&str, ErroApi> {
    let ok = !bruto.is_empty()
        && bruto.len() <= 64
        && bruto
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'));
    if ok {
        Ok(bruto)
    } else {
        Err(ErroApi::invalido("Identificador inválido."))
    }
}

fn id_numerico(bruto: &str) -> Result<i64, ErroApi> {
    match bruto.trim().parse::<i64>() {
        Ok(n) if n > 0 => Ok(n),
        _ => Err(ErroApi::invalido("Identificador numérico inválido.")),
    }
}

fn limite_de(q: &HashMap<String, String>, padrao: u32, teto: u32) -> u32 {
    q.get("limite")
        .and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(padrao)
        .clamp(1, teto)
}

fn resposta(status: StatusCode, corpo: Value) -> Response {
    (status, axum::Json(corpo)).into_response()
}

/// Resposta que carrega segredo exibido uma vez (W-50): nunca em cache.
fn resposta_sem_cache(status: StatusCode, corpo: Value) -> Response {
    let mut r = resposta(status, corpo);
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn para_json<T: serde::Serialize>(v: &T) -> Result<Value, ErroApi> {
    serde_json::to_value(v).map_err(|e| ErroApi::interno(&format!("i2k: serializar: {e}")))
}

// ------------------------------------------------------------ C6: itens, execuções, logs

fn erro_item_nao_encontrado() -> ErroApi {
    ErroApi::novo(
        404,
        "agenda.item_nao_encontrado",
        "Item da agenda não encontrado.",
        false,
    )
}

/// Revalida se o ator ainda tem acesso ativo à área do item (#7).
/// Quando `item.area_id` é `None`/vazio (item sem área vinculada), não há área a exigir.
/// Falhas de autorização/área arquivada viram `404` sem oráculo (como item inexistente).
async fn validar_area_item(
    nucleo: &NucleoDominio,
    ator: &Ator,
    item: &ItemAgendaRegistro,
    exigir_escrita: bool,
) -> Result<(), ErroApi> {
    let Some(area_id) = item
        .area_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(());
    };
    match nucleo
        .areas_srv
        .autorizar_ativa(ator, area_id, exigir_escrita)
        .await
    {
        Ok(_) => Ok(()),
        Err(e) if e.status >= 500 => Err(e),
        Err(_) => Err(erro_item_nao_encontrado()),
    }
}

async fn item_visivel_com_acesso(
    nucleo: &NucleoDominio,
    ator: &Ator,
    id: &str,
    tipo: FonteAgenda,
    exigir_escrita: bool,
) -> Result<ItemAgendaRegistro, ErroApi> {
    let item = nucleo.c6.obter_item(id).await.map_err(erro_c6)?;
    match item {
        Some(i) if i.tipo == tipo && (i.pessoa == ator.pessoa || ator.admin()) => {
            validar_area_item(nucleo, ator, &i, exigir_escrita).await?;
            Ok(i)
        }
        _ => Err(erro_item_nao_encontrado()),
    }
}

/// Item do C6 que o ator pode ver (leitura): o dele, ou qualquer um se administrador, com acesso
/// ativo à área do item quando houver. Alheio, outro tipo ou sem área ativa responde 404, sem oráculo.
async fn item_visivel(
    nucleo: &NucleoDominio,
    ator: &Ator,
    id: &str,
    tipo: FonteAgenda,
) -> Result<ItemAgendaRegistro, ErroApi> {
    item_visivel_com_acesso(nucleo, ator, id, tipo, false).await
}

/// Item do C6 que o ator pode mutar/disparar (escrita na área quando houver). Sem acesso ativo de
/// escrita na área responde 404, sem oráculo.
async fn item_visivel_escrita(
    nucleo: &NucleoDominio,
    ator: &Ator,
    id: &str,
    tipo: FonteAgenda,
) -> Result<ItemAgendaRegistro, ErroApi> {
    item_visivel_com_acesso(nucleo, ator, id, tipo, true).await
}

/// Ids de `agenda_itens` de um tipo, da pessoa (`Some`) ou de todos (`None`), mais novos primeiro.
async fn ids_itens(
    nucleo: &NucleoDominio,
    tipo: FonteAgenda,
    pessoa: Option<&str>,
    app_slug: Option<&str>,
    limite: u32,
) -> Result<Vec<String>, ErroApi> {
    sqlx::query_scalar::<_, String>(
        "SELECT id FROM agenda_itens \
          WHERE tipo = ?1 AND (?2 IS NULL OR pessoa = ?2) AND (?3 IS NULL OR app_slug = ?3) \
          ORDER BY criado_em DESC, id DESC LIMIT ?4",
    )
    .bind(tipo.as_str())
    .bind(pessoa)
    .bind(app_slug)
    .bind(i64::from(limite))
    .fetch_all(nucleo.c6.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("i2k: listar agenda_itens: {e}")))
}

/// Item + última execução, no formato das listas.
async fn visao_item(nucleo: &NucleoDominio, item: &ItemAgendaRegistro) -> Result<Value, ErroApi> {
    let ultima = nucleo
        .c6
        .listar_execucoes_item(&item.id, 1)
        .await
        .map_err(erro_c6)?;
    let mut v = para_json(item)?;
    if let Some(obj) = v.as_object_mut() {
        obj.insert("ultima_execucao".to_owned(), para_json(&ultima.first())?);
    }
    Ok(v)
}

/// Script sem o selo HMAC nem o resumo do desafio (não saem da API).
fn visao_script(s: &ScriptAgendaRegistro) -> Value {
    json!({
        "modo_exec": s.modo_exec,
        "executavel": s.executavel,
        "args": s.args,
        "comando_shell": s.comando_shell,
        "cwd_rel": s.cwd_rel,
        "env_nao_secreto": s.env_nao_secreto,
        "chaves_refs": s.chaves_refs,
        "codigo_vazia": s.codigo_vazia,
        "estado_aprovacao": s.estado_aprovacao,
        "hash_exec_sha256": s.hash_exec_sha256,
        "aprovado_por": s.aprovado_por,
        "aprovado_em": s.aprovado_em,
        "atualizado_em": s.atualizado_em,
    })
}

async fn anexar_visao_script(
    nucleo: &NucleoDominio,
    itens: Vec<(ItemAgendaRegistro, Value)>,
) -> Result<Vec<Value>, ErroApi> {
    let mut out = Vec::with_capacity(itens.len());
    for (item, mut v) in itens {
        let script = nucleo.c6.obter_script(&item.id).await.map_err(erro_c6)?;
        if let Some(obj) = v.as_object_mut() {
            obj.insert(
                "script".to_owned(),
                script.as_ref().map(visao_script).unwrap_or(Value::Null),
            );
        }
        out.push(v);
    }
    Ok(out)
}

/// Lista itens de um tipo: os da pessoa; com `?todas=1`, todos (só administrador).
async fn listar_do_tipo(
    nucleo: &NucleoDominio,
    ator: &Ator,
    q: &HashMap<String, String>,
    tipo: FonteAgenda,
) -> Result<Vec<(ItemAgendaRegistro, Value)>, ErroApi> {
    let todas = q.get("todas").is_some_and(|v| v == "1");
    if todas && !ator.admin() {
        return Err(ErroApi::proibido("?todas=1 exige administrador."));
    }
    let pessoa = (!todas).then_some(ator.pessoa.as_str());
    let limite = limite_de(q, 100, 200);
    let ids = ids_itens(nucleo, tipo, pessoa, None, limite).await?;
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(item) = nucleo.c6.obter_item(&id).await.map_err(erro_c6)? {
            match validar_area_item(nucleo, ator, &item, false).await {
                Ok(()) => {
                    let v = visao_item(nucleo, &item).await?;
                    out.push((item, v));
                }
                Err(e) if e.status < 500 => continue,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(out)
}

async fn listar_rotinas(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Query(q): Query<HashMap<String, String>>,
) -> Res {
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_nao_so_apps(nucleo, &ator).await?;
    let itens = listar_do_tipo(nucleo, &ator, &q, FonteAgenda::RotinaAgente).await?;
    let rotinas = anexar_visao_script(nucleo, itens).await?;
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "rotinas": rotinas }),
    ))
}

fn parsear_cursor_execucao(raw: &str) -> Result<(i64, String), ErroApi> {
    let Some((ts_str, id_str)) = raw.trim().split_once(':') else {
        return Err(ErroApi::invalido("Cursor de paginação inválido."));
    };
    let Ok(inicio_em) = ts_str.parse::<i64>() else {
        return Err(ErroApi::invalido("Cursor de paginação inválido."));
    };
    let id = id_c6(id_str)?.to_owned();
    Ok((inicio_em, id))
}

async fn listar_execucoes_rotina(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Res {
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_nao_so_apps(nucleo, &ator).await?;
    let id = id_c6(&id)?;
    let item = item_visivel(nucleo, &ator, id, FonteAgenda::RotinaAgente).await?;
    let limite = limite_de(&q, 50, 200);
    let cursor = q
        .get("cursor")
        .filter(|s| !s.trim().is_empty())
        .map(|s| parsear_cursor_execucao(s))
        .transpose()?;
    let (execucoes, proximo) = nucleo
        .c6
        .listar_execucoes_item_paginado(
            &item.id,
            limite,
            cursor.as_ref().map(|(ts, eid)| (*ts, eid.as_str())),
        )
        .await
        .map_err(erro_c6)?;
    let proximo_cursor = match proximo {
        Some((ts, eid)) => Value::String(format!("{ts}:{eid}")),
        None => Value::Null,
    };
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "execucoes": execucoes, "proximo_cursor": proximo_cursor }),
    ))
}

async fn listar_scripts(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Query(q): Query<HashMap<String, String>>,
) -> Res {
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_nao_so_apps(nucleo, &ator).await?;
    let itens = listar_do_tipo(nucleo, &ator, &q, FonteAgenda::Script).await?;
    let scripts = anexar_visao_script(nucleo, itens).await?;
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "scripts": scripts }),
    ))
}

async fn logs_script(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Res {
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_nao_so_apps(nucleo, &ator).await?;
    let id = id_c6(&id)?;
    let item = item_visivel(nucleo, &ator, id, FonteAgenda::Script).await?;
    let execucao_id = match q.get("execucao_id") {
        Some(e) => id_c6(e)?.to_owned(),
        None => {
            let ultima = nucleo
                .c6
                .listar_execucoes_item(&item.id, 1)
                .await
                .map_err(erro_c6)?;
            match ultima.into_iter().next() {
                Some(e) => e.id,
                None => {
                    return Ok(resposta(
                        StatusCode::OK,
                        json!({ "ok": true, "log": Value::Null }),
                    ));
                }
            }
        }
    };
    let log = nucleo
        .c6
        .obter_log_execucao_do_item(&execucao_id, &item.id, &ator.pessoa, ator.admin())
        .await
        .map_err(erro_c6)?;
    // Defesa em profundidade: `?execucao_id=` de outro item não vaza log por esta rota.
    if log.item_id != item.id {
        return Err(ErroApi::novo(
            404,
            "log.nao_encontrado",
            "Log de execução não encontrado.",
            false,
        ));
    }
    Ok(resposta(StatusCode::OK, json!({ "ok": true, "log": log })))
}

async fn listar_app_timers(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Query(q): Query<HashMap<String, String>>,
) -> Res {
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_nao_so_apps(nucleo, &ator).await?;
    let itens = listar_do_tipo(nucleo, &ator, &q, FonteAgenda::AppTimer).await?;
    let timers: Vec<Value> = itens.into_iter().map(|(_, v)| v).collect();
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "app_timers": timers }),
    ))
}

/// `GET /api/v1/apps/{app}/tarefas` (CADERNO-4:285): administrador + pessoa; projeção dos
/// `app_timer` daquele app.
async fn tarefas_do_app(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Path(app): Path<String>,
) -> Res {
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    if !ator.admin() {
        return Err(ErroApi::proibido("Esta rota exige administrador."));
    }
    let slug = app.trim().to_owned();
    validar_app_slug(&slug).map_err(|e| ErroApi::novo(400, &e.codigo, &e.mensagem, false))?;
    let ids = ids_itens(nucleo, FonteAgenda::AppTimer, None, Some(&slug), 50).await?;
    let mut tarefas = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(item) = nucleo.c6.obter_item(&id).await.map_err(erro_c6)? {
            match validar_area_item(nucleo, &ator, &item, false).await {
                Ok(()) => tarefas.push(visao_item(nucleo, &item).await?),
                Err(e) if e.status < 500 => continue,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "app": slug, "tarefas": tarefas }),
    ))
}

/// Trilha de eventos recentes da pessoa + entregas de webhook (W-50/EM-T7), como
/// `GET /api/orq/eventos` e `/api/orq/webhooks/entregas`.
async fn listar_eventos(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Query(q): Query<HashMap<String, String>>,
) -> Res {
    let quem = quem_humano(&srv, &ident, &cred)?;
    exigir_nao_so_apps(&quem.st.nucleo, &quem.ator).await?;
    exigir_alguma_area(&quem.st, &quem.ch, false).await?;
    let limite = i64::from(limite_de(&q, 50, 200));
    let n = &quem.st.nucleo;
    let recentes = n
        .eventos
        .listar_recentes(&quem.ch.email, limite)
        .await
        .map_err(recusa_para_erro)?;
    let resumo = n
        .eventos
        .resumo(&quem.ch.email)
        .await
        .map_err(recusa_para_erro)?;
    let entregas = n
        .gatilhos
        .listar_entregas(&quem.ch.email, limite)
        .await
        .map_err(recusa_para_erro)?;
    Ok(resposta(
        StatusCode::OK,
        json!({
            "ok": true,
            "catalogo": CATALOGO_EVENTOS,
            "eventos": recentes,
            "resumo": resumo,
            "entregas": entregas,
        }),
    ))
}

// ------------------------------------------------------------ Z9: remover, scripts N3, dono-lote

/// Ações do Nível 3 desta fatia (`acao_codigo` do desafio do C3). O `alvo` de cada uma é montado
/// pelo servidor e é o que a tela tem de mandar ao criar o desafio
/// (`POST /api/v1/auth/nivel3/desafios`), igual campo a campo.
pub(crate) const ACAO_EDITAR_SCRIPT: &str = "agenda.script.editar";
const ACAO_REMOVER_SCRIPT: &str = "agenda.script.remover";
pub(crate) const ACAO_DONO_LOTE: &str = "agenda.dono_lote";

/// Itens por pedido em `POST /agenda/dono-lote` (a transação do C6 valida todos antes de trocar).
pub(crate) const DONO_LOTE_MAX_ITENS: usize = 200;

/// `501 servidor.nao_ligado` com o porquê em `detalhes.motivo`; sem login, `401` (como
/// `i2_comum::nao_ligado`).
fn nao_ligado_com_motivo(ident: &Identidade, motivo: &str) -> Res {
    ident.ator()?;
    Err(erro_nao_ligado().com_detalhes(json!({ "motivo": motivo })))
}

async fn criar_script_nao_ligado(Extension(ident): Extension<Identidade>) -> Res {
    nao_ligado_com_motivo(
        &ident,
        "P2: criação direta de script novo ainda segue fechada; use importação/edição.",
    )
}

#[allow(clippy::too_many_arguments)]
async fn rodar_item_a6(
    srv: Arc<Srv>,
    ident: Identidade,
    cred: Credencial,
    id: String,
    headers: HeaderMap,
    corpo: Bytes,
    tipo: FonteAgenda,
    rota: String,
) -> Res {
    if !srv.cfg.cadernos.c6_agenda.agendador_ligado {
        return nao_ligado_com_motivo(&ident, MOTIVO_AGENDADOR_DESLIGADO);
    }
    exigir_acao(&headers)?;
    let chave = exigir_chave_idempotencia(&headers)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_nao_so_apps(nucleo, &ator).await?;
    if cred.escopo_aparelho.as_deref() == Some("leitura") {
        return Err(ErroApi::proibido(
            "Disparar rotina ou script exige aparelho com escopo operacao ou admin.",
        ));
    }
    let id = id_c6(&id)?.to_owned();
    let resumo = crate::util::sha256_hex(&corpo[..]);
    let srv_cl = Arc::clone(&srv);
    let nucleo_cl = Arc::clone(nucleo);
    let chave_cl = chave.clone();
    let ator_r: &Ator = &ator;
    com_idempotencia(
        &srv,
        &ator.pessoa,
        "POST",
        &rota,
        &chave,
        &resumo,
        || async move {
            let resp = efetivar_rodar_item(srv_cl, nucleo_cl, ator_r, &id, tipo, &chave_cl).await?;
            Ok(resposta(StatusCode::ACCEPTED, resp))
        },
    )
    .await
}

/// Motivo do `501` de `rodar` com o executor A6 desligado.
const MOTIVO_AGENDADOR_DESLIGADO: &str =
    "O executor A6 está desligado em [cadernos.c6_agenda] (agendador_ligado = false).";

/// Miolo de `POST /api/v1/agenda/{rotinas,scripts}/{id}/rodar`, depois de quem pede e da chave
/// : o item visível daquele tipo (dono ou administrador) e o disparo manual sob a cerca
/// A6 (`chave_disparo = manual:<chave>`). A rota e o operador local chamam este.
pub(crate) async fn efetivar_rodar_item(
    srv: Arc<Srv>,
    nucleo: Arc<NucleoDominio>,
    ator: &Ator,
    id: &str,
    tipo: FonteAgenda,
    chave: &str,
) -> Result<Value, ErroApi> {
    let item = item_visivel_escrita(&nucleo, ator, id, tipo).await?;
    crate::c6_executor::disparar_manual_a6(srv, nucleo, item, chave).await
}

/// Qual item `rotina rodar` / `scripts rodar` do operador dispara.
pub(crate) enum AlvoRodarOperador<'a> {
    /// `--item <id>` (o `{id}` da rota).
    Id(&'a str),
    /// `rotina rodar --slug <slug>`: a rotina de agente da pessoa do operador com esse slug.
    SlugDaPessoa(&'a str),
}

/// `servico operar rotina rodar` / `scripts rodar`: o mesmo
/// [`efetivar_rodar_item`] da rota, com a chave de disparo gerada aqui (`manual:operador-…`).
/// Recusa igual à rota com o executor A6 desligado (`501`). `ensaiar` acha o item e diz se o
/// disparo passaria nas conferências do executor (motor novo, ligado e sem suspensão, sem nó
/// remoto, script aprovado), sem disparar nem gravar.
pub(crate) async fn rodar_pelo_operador(
    srv: &Arc<Srv>,
    nucleo: Arc<NucleoDominio>,
    ator: &Ator,
    tipo: FonteAgenda,
    alvo: AlvoRodarOperador<'_>,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    if !srv.cfg.cadernos.c6_agenda.agendador_ligado {
        return Err(erro_nao_ligado().com_detalhes(json!({ "motivo": MOTIVO_AGENDADOR_DESLIGADO })));
    }
    let id = match alvo {
        AlvoRodarOperador::Id(bruto) => id_c6(bruto.trim())?.to_owned(),
        AlvoRodarOperador::SlugDaPessoa(slug) => nucleo
            .c6
            .obter_item_por_slug(&ator.pessoa, tipo, slug.trim())
            .await
            .map_err(erro_c6)?
            .map(|i| i.id)
            .ok_or_else(|| {
                ErroApi::novo(
                    404,
                    "agenda.item_nao_encontrado",
                    "Item da agenda não encontrado.",
                    false,
                )
            })?,
    };
    if ensaiar {
        let item = item_visivel(&nucleo, ator, &id, tipo).await?;
        let script = nucleo.c6.obter_script(&item.id).await.map_err(erro_c6)?;
        let mut motivos: Vec<&str> = Vec::new();
        if item.no_id.is_some() {
            motivos.push("item de nó remoto (no_id): não roda na VPS");
        }
        if item.dono_motor != DonoMotor::Novo {
            motivos.push("o item não é do motor novo (dono_motor)");
        }
        if !item.ligada
            || item.suspensa_por
                != nucleo_agenda::c6::fontes_e_bastidores::MotivoSuspensaoItem::Nenhum
        {
            motivos.push("item desligado ou suspenso");
        }
        let aprovado = script.as_ref().map(|s| {
            s.estado_aprovacao == nucleo_agenda::c6::execucao::EstadoAprovacaoScript::Aprovado
        });
        if (matches!(item.tipo, FonteAgenda::Script | FonteAgenda::AppTimer) || script.is_some())
            && aprovado != Some(true)
        {
            motivos.push(
                "script sem aprovação: o disparo seria bloqueado (126), o item desligado e os administradores avisados",
            );
        }
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "item": {
                "id": item.id,
                "slug": item.slug,
                "tipo": item.tipo.as_str(),
                "pessoa": item.pessoa,
                "dono_motor": item.dono_motor.as_str(),
                "ligada": item.ligada,
                "suspensa_por": item.suspensa_por.as_str_sql(),
                "no_id": item.no_id,
            },
            "aprovacao": script.as_ref().map(|s| s.estado_aprovacao.as_str()),
            "rodaria": motivos.is_empty(),
            "motivos": motivos,
        }));
    }
    let chave = crate::util::novo_id("operador").map_err(|e| ErroApi::interno(&e))?;
    let mut r = efetivar_rodar_item(srv.clone(), nucleo, ator, &id, tipo, &chave).await?;
    r["item_id"] = json!(id);
    r["chave_disparo"] = json!(format!("manual:{chave}"));
    Ok(r)
}

async fn rodar_script(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    let rota = format!("/api/v1/agenda/scripts/{id}/rodar");
    rodar_item_a6(
        srv,
        ident,
        cred,
        id,
        headers,
        corpo,
        FonteAgenda::Script,
        rota,
    )
    .await
}

async fn rodar_rotina(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    let rota = format!("/api/v1/agenda/rotinas/{id}/rodar");
    rodar_item_a6(
        srv,
        ident,
        cred,
        id,
        headers,
        corpo,
        FonteAgenda::RotinaAgente,
        rota,
    )
    .await
}

// ------------------------------------------------------------ Z13a: aprovar (selo) e token

/// Ações do Nível 3 da aprovação com selo (`C6-09.3`). Ambas estão em
/// `nucleo_agenda::c6::repositorio::ACOES_APROVACAO_SCRIPT_N3` (o C6 recusa outra).
pub(crate) const ACAO_APROVAR_SCRIPT: &str = "agenda.script.aprovar";
pub(crate) const ACAO_APROVAR_ROTINA: &str = "agenda.rotina.aprovar";
/// Ação do Nível 3 da edição do `gate_cmd` de rotina de agente. Por ora só o operador
/// local a usa (`scripts chaves` sobre rotina com gate): o C6 ainda não tem `PATCH` de rotina, e
/// a edição do gate grava proposta (`pendente_n3`), que só roda depois de `agenda.rotina.aprovar`.
pub(crate) const ACAO_EDITAR_GATE_ROTINA: &str = "agenda.rotina.gate.editar";
/// Ação do Nível 3 da rotação do token de gatilho externo de rotina (`C6:176`).
pub(crate) const ACAO_TOKEN_ROTINA: &str = "agenda.rotina.token";

/// Corpo de `POST /agenda/{scripts,rotinas}/{id}/aprovar`: o `hash_exec_sha256` que a pessoa viu
/// no resumo (vai no `alvo` do desafio) e o `desafio_id` do Nível 3.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoAprovar {
    #[serde(default)]
    hash_exec_sha256: String,
    #[serde(default)]
    desafio_id: Option<String>,
}

fn hash_hex_64(h: &str) -> bool {
    h.len() == 64
        && h.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hash_divergente() -> ErroApi {
    let mut e = ErroApi::novo(
        409,
        "script.hash_divergente",
        "O script mudou depois da confirmação; confira e confirme de novo.",
        false,
    );
    e.regra = Some(Box::new(Value::String("C6-09.3".to_owned())));
    e
}

/// Administrador (as aprovações e o token são só de administrador; o Nível 3 reconfere) e item do
/// tipo pedido. Alheio ou de outro tipo: `404`, sem oráculo.
async fn item_de_admin(
    nucleo: &NucleoDominio,
    ator: &Ator,
    id: &str,
    tipo: FonteAgenda,
) -> Result<ItemAgendaRegistro, ErroApi> {
    if !ator.admin() {
        return Err(ErroApi::proibido(
            "Aprovar ou rotacionar token da agenda exige administrador.",
        ));
    }
    item_visivel_escrita(nucleo, ator, id, tipo).await
}

/// `POST /api/v1/agenda/scripts/{id}/aprovar` (C6:180) e `POST /api/v1/agenda/rotinas/{id}/aprovar`
/// (C6:175): administrador + pessoa + Nível 3 sobre `{ item_id, hash_exec_sha256 }`, com
/// `Idempotency-Key`. Antes da prova (não a gastam): corpo, hash no formato, item visível do tipo
/// certo, especificação existente e hash igual ao gravado (`409 script.hash_divergente`). Depois,
/// `aprovar_script_nivel3_com_prova` recalcula o hash dentro da transação (o script pode ter
/// mudado entre a conferência e a aprovação: `409`, só a prova gasta) e grava o selo HMAC com
/// `NucleoDominio::chave_aprovacao`.
#[allow(clippy::too_many_arguments)]
async fn aprovar_item(
    srv: Arc<Srv>,
    ident: Identidade,
    cred: Credencial,
    id: String,
    headers: HeaderMap,
    corpo: Bytes,
    tipo: FonteAgenda,
    acao: &'static str,
    rota: String,
) -> Res {
    exigir_acao(&headers)?;
    let chave = exigir_chave_idempotencia(&headers)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    let id = id_c6(&id)?.to_owned();
    let c: CorpoAprovar = json_corpo(&corpo)?;
    let resumo = crate::util::sha256_hex(&corpo[..]);
    let (srv_r, ator_r, cred_r): (&Srv, &Ator, &Credencial) = (&*srv, &ator, &cred);
    com_idempotencia(
        &srv,
        &ator.pessoa,
        "POST",
        &rota,
        &chave,
        &resumo,
        || async move {
            let hash = c.hash_exec_sha256.trim().to_ascii_lowercase();
            if !hash_hex_64(&hash) {
                return Err(ErroApi::invalido(
                    "hash_exec_sha256 tem de ser o SHA-256 (64 hex) mostrado no resumo.",
                ));
            }
            let item = item_de_admin(nucleo, ator_r, &id, tipo).await?;
            let script = nucleo
                .c6
                .obter_script(&item.id)
                .await
                .map_err(erro_c6)?
                .ok_or_else(|| {
                    ErroApi::novo(
                        404,
                        "script.nao_encontrado",
                        "Especificação de script não encontrada para este item.",
                        false,
                    )
                })?;
            if !iguais_ct(&script.hash_exec_sha256.to_ascii_lowercase(), &hash) {
                return Err(hash_divergente());
            }
            let alvo = json!({ "item_id": item.id, "hash_exec_sha256": hash });
            let prova = exigir_nivel3(
                srv_r,
                nucleo,
                ator_r,
                cred_r,
                acao,
                &alvo,
                c.desafio_id.as_deref(),
            )
            .await?;
            let aprovado =
                aprovar_script_com_prova(srv_r, nucleo, &item.id, &ator_r.pessoa, &prova, &hash)
                    .await?;
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "id": item.id, "script": visao_script(&aprovado) }),
            ))
        },
    )
    .await
}

/// Miolo da aprovação Nível 3 de script, comum à rota e ao operador local: o C6 recalcula o hash
/// na transação, confere o desafio `admin_nivel3` consumido no banco e grava o selo HMAC.
pub(crate) async fn aprovar_script_com_prova(
    srv: &Srv,
    nucleo: &NucleoDominio,
    item_id: &str,
    aprovador: &str,
    prova: &crate::i2_comum::ProvaUsada,
    hash: &str,
) -> Result<ScriptAgendaRegistro, ErroApi> {
    let aprovado = nucleo
        .c6
        .aprovar_script_nivel3_com_prova(
            item_id,
            aprovador,
            &prova.desafio_id,
            &prova.acao_hash,
            hash,
            &nucleo.chave_aprovacao,
            agora_ms() / 1000,
            &RedatorSegredos::novo(),
        )
        .await
        .map_err(erro_c6)?;
    // A auditoria `script.aprovado` vai para `registro`, projetado no outbox por gatilho.
    crate::i2_manutencao::cutucar_dreno(srv);
    Ok(aprovado)
}

/// Variante de [`aprovar_script_com_prova`] para reaprovacões de configuração (`operador_local
/// scripts env` / `scripts chaves`): grava o selo HMAC sem alterar `agenda_itens.ligada` nem
/// `suspensa_por`.
pub(crate) async fn aprovar_script_com_prova_preservando_pausa(
    srv: &Srv,
    nucleo: &NucleoDominio,
    item_id: &str,
    aprovador: &str,
    prova: &crate::i2_comum::ProvaUsada,
    hash: &str,
) -> Result<ScriptAgendaRegistro, ErroApi> {
    let aprovado = nucleo
        .c6
        .aprovar_script_nivel3_com_prova_preservando_pausa(
            item_id,
            aprovador,
            &prova.desafio_id,
            &prova.acao_hash,
            hash,
            &nucleo.chave_aprovacao,
            agora_ms() / 1000,
            &RedatorSegredos::novo(),
        )
        .await
        .map_err(erro_c6)?;
    crate::i2_manutencao::cutucar_dreno(srv);
    Ok(aprovado)
}

/// Visão de um script aprovado, para respostas fora deste módulo (operador local).
pub(crate) fn visao_script_publica(s: &ScriptAgendaRegistro) -> Value {
    visao_script(s)
}

fn iguais_ct(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq as _;
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

async fn aprovar_script(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    let rota = format!("/api/v1/agenda/scripts/{id}/aprovar");
    aprovar_item(
        srv,
        ident,
        cred,
        id,
        headers,
        corpo,
        FonteAgenda::Script,
        ACAO_APROVAR_SCRIPT,
        rota,
    )
    .await
}

async fn aprovar_rotina(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    let rota = format!("/api/v1/agenda/rotinas/{id}/aprovar");
    aprovar_item(
        srv,
        ident,
        cred,
        id,
        headers,
        corpo,
        FonteAgenda::RotinaAgente,
        ACAO_APROVAR_ROTINA,
        rota,
    )
    .await
}

/// Tipo de item em `POST /agenda/aprovar-lote`: o mesmo par de rotas individuais.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum TipoItemLote {
    Script,
    Rotina,
}

impl TipoItemLote {
    fn as_str(self) -> &'static str {
        match self {
            Self::Script => "script",
            Self::Rotina => "rotina",
        }
    }

    fn fonte(self) -> FonteAgenda {
        match self {
            Self::Script => FonteAgenda::Script,
            Self::Rotina => FonteAgenda::RotinaAgente,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemCorpoAprovarLote {
    tipo: TipoItemLote,
    id: String,
    hash_exec_sha256: String,
}

/// Corpo de `POST /agenda/aprovar-lote`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoAprovarLote {
    itens: Vec<ItemCorpoAprovarLote>,
    #[serde(default)]
    desafio_id: Option<String>,
}

/// `alvo` do desafio de `POST /agenda/aprovar-lote`: cada item com tipo, id e o hash que a pessoa
/// viu, em ordem de `id` (bytes). É o que o resumo canônico mostra antes da Passkey.
fn alvo_aprovar_lote(itens: &[(TipoItemLote, String, String)]) -> Value {
    let lista: Vec<Value> = itens
        .iter()
        .map(
            |(tipo, id, hash)| json!({ "tipo": tipo.as_str(), "id": id, "hash_exec_sha256": hash }),
        )
        .collect();
    json!({ "itens": lista })
}

/// Normaliza o corpo de `aprovar-lote`: teto, id e hash no formato, sem item repetido, em ordem
/// de `id`. Recusa (`400`) antes de qualquer leitura.
fn itens_aprovar_lote(
    brutos: &[ItemCorpoAprovarLote],
) -> Result<Vec<(TipoItemLote, String, String)>, ErroApi> {
    if brutos.is_empty() || brutos.len() > APROVACAO_LOTE_MAX_ITENS {
        return Err(ErroApi::invalido(&format!(
            "itens deve ter de 1 a {APROVACAO_LOTE_MAX_ITENS} itens."
        )));
    }
    let mut itens = Vec::with_capacity(brutos.len());
    for b in brutos {
        let id = id_c6(b.id.trim())?.to_owned();
        let hash = b.hash_exec_sha256.trim().to_ascii_lowercase();
        if !hash_hex_64(&hash) {
            return Err(ErroApi::invalido(
                "hash_exec_sha256 tem de ser o SHA-256 (64 hex) mostrado no resumo.",
            ));
        }
        itens.push((b.tipo, id, hash));
    }
    itens.sort_by(|a, b| a.1.cmp(&b.1));
    if itens.windows(2).any(|w| w[0].1 == w[1].1) {
        return Err(ErroApi::invalido("Item repetido no lote."));
    }
    Ok(itens)
}

/// `POST /api/v1/agenda/aprovar-lote`: os `aprovar` de script e de rotina para N itens com
/// **um** desafio de Nível 3, com as mesmas exigências (administrador, pessoa, aparelho admin,
/// Nível 3, `Idempotency-Key`). Antes da prova (não a gastam): corpo e teto, cada item visível do
/// tipo pedido (`404` com `detalhes.item_id`), especificação existente e hash igual ao gravado
/// (`409 script.hash_divergente` com `detalhes.item_id`). Depois,
/// `aprovar_scripts_nivel3_lote_com_prova` refaz as conferências e grava todos os selos numa
/// transação só: qualquer divergência ali recusa o lote inteiro e nada é gravado.
async fn aprovar_lote(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    exigir_acao(&headers)?;
    let chave = exigir_chave_idempotencia(&headers)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    let c: CorpoAprovarLote = json_corpo(&corpo)?;
    let itens = itens_aprovar_lote(&c.itens)?;
    let resumo = crate::util::sha256_hex(&corpo[..]);
    let (srv_r, ator_r, cred_r): (&Srv, &Ator, &Credencial) = (&*srv, &ator, &cred);
    com_idempotencia(
        &srv,
        &ator.pessoa,
        "POST",
        "/api/v1/agenda/aprovar-lote",
        &chave,
        &resumo,
        || async move {
            for (tipo, id, hash) in &itens {
                let com_item = |e: ErroApi| e.com_detalhes(json!({ "item_id": id }));
                let item = item_de_admin(nucleo, ator_r, id, tipo.fonte())
                    .await
                    .map_err(com_item)?;
                let script = nucleo
                    .c6
                    .obter_script(&item.id)
                    .await
                    .map_err(erro_c6)?
                    .ok_or_else(|| {
                        com_item(ErroApi::novo(
                            404,
                            "script.nao_encontrado",
                            "Especificação de script não encontrada para este item.",
                            false,
                        ))
                    })?;
                if !iguais_ct(&script.hash_exec_sha256.to_ascii_lowercase(), hash) {
                    return Err(com_item(hash_divergente()));
                }
            }
            let alvo = alvo_aprovar_lote(&itens);
            let prova = exigir_nivel3(
                srv_r,
                nucleo,
                ator_r,
                cred_r,
                ACAO_APROVACAO_LOTE_N3,
                &alvo,
                c.desafio_id.as_deref(),
            )
            .await?;
            let pedido: Vec<ItemAprovacaoLoteC6> = itens
                .iter()
                .map(|(_, id, hash)| ItemAprovacaoLoteC6 {
                    item_id: id.clone(),
                    hash_exec_esperado: hash.clone(),
                })
                .collect();
            let aprovados = nucleo
                .c6
                .aprovar_scripts_nivel3_lote_com_prova(
                    &pedido,
                    &ator_r.pessoa,
                    &prova.desafio_id,
                    &prova.acao_hash,
                    &nucleo.chave_aprovacao,
                    agora_ms() / 1000,
                    &RedatorSegredos::novo(),
                )
                .await
                .map_err(erro_c6)?;
            crate::i2_manutencao::cutucar_dreno(srv_r);
            let saida: Vec<Value> = itens
                .iter()
                .zip(aprovados.iter())
                .map(|((tipo, id, _), s)| {
                    json!({ "tipo": tipo.as_str(), "id": id, "script": visao_script(s) })
                })
                .collect();
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "aprovados": saida.len(), "itens": saida }),
            ))
        },
    )
    .await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoTokenRotina {
    #[serde(default)]
    desafio_id: Option<String>,
}

/// `POST /api/v1/agenda/rotinas/{id}/token` (C6:176, W-50): administrador + pessoa + Nível 3 sobre
/// `{ item_id }`, com `Idempotency-Key` obrigatória. O token claro sai **só** nesta resposta,
/// com `no-store`, e nunca vai para a idempotência: o fecho de `com_idempotencia` devolve uma
/// marca sem o token (é ela que fica guardada) e entrega o token por fora. Repetir a mesma chave
/// responde `409 agenda.token_ja_rotacionado` (o token não é reexibido; rotacione de novo com
/// outra chave e outra prova). Antes da prova: corpo, item visível e rotina ligada a `rotinas_so`.
async fn rotacionar_token(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    exigir_acao(&headers)?;
    let chave = exigir_chave_idempotencia(&headers)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    let id = id_c6(&id)?.to_owned();
    let c: CorpoTokenRotina = json_corpo(&corpo)?;
    let resumo = crate::util::sha256_hex(&corpo[..]);
    let rota = format!("/api/v1/agenda/rotinas/{id}/token");
    let mut rotacionado: Option<TokenRotinaRotacionado> = None;
    let saida = &mut rotacionado;
    let (srv_r, ator_r, cred_r): (&Srv, &Ator, &Credencial) = (&*srv, &ator, &cred);
    com_idempotencia(
        &srv,
        &ator.pessoa,
        "POST",
        &rota,
        &chave,
        &resumo,
        || async move {
            let item = item_de_admin(nucleo, ator_r, &id, FonteAgenda::RotinaAgente).await?;
            if item.rotina_so_id.is_none() {
                return Err(ErroApi::novo(
                    404,
                    "rotina.nao_encontrada",
                    "Rotina não encontrada para este item.",
                    false,
                ));
            }
            let alvo = json!({ "item_id": item.id });
            let prova = exigir_nivel3(
                srv_r,
                nucleo,
                ator_r,
                cred_r,
                ACAO_TOKEN_ROTINA,
                &alvo,
                c.desafio_id.as_deref(),
            )
            .await?;
            let t = nucleo
                .c6
                .rotacionar_token_rotina(
                    &item.id,
                    &ator_r.pessoa,
                    &prova.desafio_id,
                    &prova.acao_hash,
                    agora_ms() / 1000,
                    &RedatorSegredos::novo(),
                )
                .await
                .map_err(erro_c6)?;
            crate::i2_manutencao::cutucar_dreno(srv_r);
            // Marca guardada na idempotência: sem o token.
            let marca = json!({
                "ok": true,
                "id": t.item_id,
                "rotina_so_id": t.rotina_so_id,
                "dica": t.dica,
                "token_exibido": true,
            });
            *saida = Some(t);
            Ok(resposta(StatusCode::OK, marca))
        },
    )
    .await?;
    let Some(t) = rotacionado else {
        // A mesma chave já rotacionou: a resposta guardada não tem (nem pode ter) o token.
        return Err(ErroApi::novo(
            409,
            "agenda.token_ja_rotacionado",
            "Este pedido já rotacionou o token, que só é mostrado uma vez; para um token novo, \
             confirme de novo com outra Idempotency-Key.",
            false,
        ));
    };
    Ok(resposta_sem_cache(
        StatusCode::OK,
        json!({
            "ok": true,
            "id": t.item_id,
            "rotina_so_id": t.rotina_so_id,
            "token": t.token.as_str(),
            "dica": t.dica,
        }),
    ))
}

/// `etag_base` de uma remoção: `If-Match` (aspas e `W/` ignorados) ou `?etag_base=`. Obrigatório.
fn etag_do_pedido(cab: &HeaderMap, q: &HashMap<String, String>) -> Result<String, ErroApi> {
    let do_cabecalho = cab
        .get(header::IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            v.trim()
                .trim_start_matches("W/")
                .trim_matches('"')
                .to_owned()
        });
    let etag = do_cabecalho
        .or_else(|| q.get("etag_base").map(|v| v.trim().to_owned()))
        .filter(|e| !e.is_empty());
    match etag {
        Some(e) if e.len() <= 128 && e.bytes().all(|b| b.is_ascii_graphic()) => Ok(e),
        Some(_) => Err(ErroApi::invalido("etag_base inválido.")),
        None => Err(ErroApi::novo(
            428,
            "agenda.etag_obrigatorio",
            "Remover item da agenda exige etag_base (If-Match ou ?etag_base=).",
            false,
        )),
    }
}

fn etag_divergente() -> ErroApi {
    ErroApi::novo(
        409,
        "agenda.etag_divergente",
        "O item mudou desde a leitura; leia de novo antes de mudar.",
        false,
    )
}

fn conferir_etag(item: &ItemAgendaRegistro, etag: &str) -> Result<(), ErroApi> {
    if item.etag == etag {
        Ok(())
    } else {
        Err(etag_divergente())
    }
}

/// `remover_item` devolve `false` se o item sumiu entre a leitura e a transação,
/// ou `409 agenda.etag_divergente` se a `etag` mudou dentro da transação (BF-16).
async fn remover_item_conferido(
    nucleo: &NucleoDominio,
    item: &ItemAgendaRegistro,
    etag_base: &str,
    ator: &Ator,
) -> Res {
    let removido = nucleo
        .c6
        .remover_item(&item.id, Some(etag_base), &ator.pessoa, agora_ms() / 1000)
        .await
        .map_err(erro_c6)?;
    if !removido {
        return Err(ErroApi::novo(
            404,
            "agenda.item_nao_encontrado",
            "Item da agenda não encontrado.",
            false,
        ));
    }
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "id": item.id, "removido": true }),
    ))
}

/// `DELETE /api/v1/agenda/rotinas/{id}` (R4, C6:173): dono ou administrador (alheio = `404`, sem
/// oráculo), `etag_base` obrigatório (`409` se mudou). As conversas ficam (não moram no C6).
/// Execução em voo é descartada pelo C6 (fencing que some na cascata). Sem Nível 3: o caderno só
/// o pede para mexer em `gate_cmd` ou mover item aprovado; remover queima o desafio do selo.
async fn remover_rotina(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Res {
    exigir_mutacao(&headers)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_nao_so_apps(nucleo, &ator).await?;
    let id = id_c6(&id)?;
    let etag = etag_do_pedido(&headers, &q)?;
    let item = item_visivel_escrita(nucleo, &ator, id, FonteAgenda::RotinaAgente).await?;
    conferir_etag(&item, &etag)?;
    remover_item_conferido(nucleo, &item, &etag, &ator).await
}

/// Miolo de pausar/ligar um item do C6, comum à rota e ao operador local
/// (`servico operar rotina pausar|ligar`): `RepositorioC6::pausar_ou_ligar_item` com o `etag`
/// dado. `via` vai para a auditoria e o resumo do marco de religada diz quem religou.
pub(crate) async fn pausar_ou_ligar_item_c6(
    nucleo: &NucleoDominio,
    item: &ItemAgendaRegistro,
    etag_base: &str,
    ligar: bool,
    ator: &str,
    via: &str,
) -> Result<Value, ErroApi> {
    let resumo = if via == crate::operador_local::ORIGEM {
        nucleo_agenda::rotinas_so::RESUMO_RELIGADA_OPERADOR_LOCAL
    } else {
        nucleo_agenda::rotinas_so::RESUMO_RELIGADA_TELA
    };
    let (novo, muda) = nucleo
        .c6
        .pausar_ou_ligar_item(
            &item.id,
            etag_base,
            ligar,
            ator,
            via,
            resumo,
            agora_ms() / 1000,
        )
        .await
        .map_err(erro_c6)?;
    Ok(json!({
        "ok": true,
        "id": novo.id,
        "slug": novo.slug,
        "ligada": novo.ligada,
        "suspensa_por": novo.suspensa_por.as_str_sql(),
        "falhas_seguidas": novo.falhas_seguidas,
        "proxima_em": novo.proxima_em,
        "etag": novo.etag,
        "muda": muda,
    }))
}

/// `POST /api/v1/agenda/rotinas/{id}/pausar` e `/ligar`: dono ou administrador (alheio =
/// `404`, sem oráculo), `etag_base` obrigatório (`If-Match` ou `?etag_base=`; `409
/// agenda.etag_divergente` se mudou). Sem Nível 3: pausar é a ação segura e ligar segue a regra
/// do R2 (só religa item parado à mão ou pelo freio, zera as falhas e grava o marco 77).
async fn pausar_ou_ligar_rotina(
    srv: &Srv,
    ident: &Identidade,
    id: &str,
    q: &HashMap<String, String>,
    headers: &HeaderMap,
    ligar: bool,
) -> Res {
    exigir_mutacao(headers)?;
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    exigir_nao_so_apps(nucleo, &ator).await?;
    let id = id_c6(id)?;
    let etag = etag_do_pedido(headers, q)?;
    let item = item_visivel_escrita(nucleo, &ator, id, FonteAgenda::RotinaAgente).await?;
    conferir_etag(&item, &etag)?;
    let corpo =
        pausar_ou_ligar_item_c6(nucleo, &item, &etag, ligar, &ator.pessoa, "agenda").await?;
    Ok(resposta(StatusCode::OK, corpo))
}

async fn pausar_rotina(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Res {
    pausar_ou_ligar_rotina(&srv, &ident, &id, &q, &headers, false).await
}

async fn ligar_rotina(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Res {
    pausar_ou_ligar_rotina(&srv, &ident, &id, &q, &headers, true).await
}

async fn pausar_ou_ligar_script(
    srv: &Srv,
    ident: &Identidade,
    id: &str,
    q: &HashMap<String, String>,
    headers: HeaderMap,
    ligar: bool,
) -> Res {
    exigir_mutacao(&headers)?;
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    exigir_nao_so_apps(nucleo, &ator).await?;
    let id = id_c6(id)?;
    let etag = etag_do_pedido(&headers, q)?;
    let item = script_do_item(nucleo, &ator, id).await?;
    conferir_etag(&item, &etag)?;
    let corpo =
        pausar_ou_ligar_item_c6(nucleo, &item, &etag, ligar, &ator.pessoa, "agenda").await?;
    Ok(resposta(StatusCode::OK, corpo))
}

async fn pausar_script(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Res {
    pausar_ou_ligar_script(&srv, &ident, &id, &q, headers, false).await
}

async fn ligar_script(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Res {
    pausar_ou_ligar_script(&srv, &ident, &id, &q, headers, true).await
}

/// Script de um item, para administrador (as rotas de script são só de administrador).
async fn script_do_item(
    nucleo: &NucleoDominio,
    ator: &Ator,
    id: &str,
) -> Result<ItemAgendaRegistro, ErroApi> {
    if !ator.admin() {
        return Err(ErroApi::proibido("Scripts da agenda exigem administrador."));
    }
    item_visivel_escrita(nucleo, ator, id, FonteAgenda::Script).await
}

/// Corpo de `PATCH /agenda/scripts/{id}`: a especificação inteira (C6-09.1/.2), o `etag_base`
/// do item e o `desafio_id` do Nível 3.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoEditarScript {
    etag_base: String,
    #[serde(default)]
    desafio_id: Option<String>,
    #[serde(default)]
    modo_exec: ModoExecScript,
    #[serde(default)]
    executavel: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    comando_shell: String,
    #[serde(default)]
    cwd_rel: String,
    #[serde(default)]
    env_nao_secreto: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    chaves_refs: Vec<String>,
    #[serde(default)]
    codigo_vazia: Option<u8>,
}

/// `PATCH /api/v1/agenda/scripts/{id}` (N4, C6:179): administrador + pessoa + Nível 3 sobre o
/// `alvo` `{ item_id, etag_base, script: {…a especificação nova…} }`. Grava como proposta: o C6
/// zera o selo e volta a `pendente_n3` (rodar exige aprovar de novo). Com `Idempotency-Key`.
async fn editar_script(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    exigir_acao(&headers)?;
    let chave = exigir_chave_idempotencia(&headers)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    let id = id_c6(&id)?.to_owned();
    let c: CorpoEditarScript = json_corpo(&corpo)?;
    let resumo = crate::util::sha256_hex(&corpo[..]);
    let rota = format!("/api/v1/agenda/scripts/{id}");
    // O fecho leva só referências: `srv`, `ator` e `cred` seguem emprestados nos argumentos.
    let (srv_r, ator_r, cred_r): (&Srv, &Ator, &Credencial) = (&*srv, &ator, &cred);
    com_idempotencia(
        &srv,
        &ator.pessoa,
        "PATCH",
        &rota,
        &chave,
        &resumo,
        || async move {
            let item = script_do_item(nucleo, ator_r, &id).await?;
            let spec = NovoScriptC6 {
                item_id: item.id.clone(),
                modo_exec: c.modo_exec,
                executavel: c.executavel,
                args: c.args,
                comando_shell: c.comando_shell,
                cwd_rel: c.cwd_rel,
                env_nao_secreto: c.env_nao_secreto,
                chaves_refs: c.chaves_refs,
                codigo_vazia: c.codigo_vazia,
            };
            let alvo = json!({
                "item_id": item.id,
                "etag_base": c.etag_base,
                "script": {
                    "modo_exec": spec.modo_exec.as_str(),
                    "executavel": spec.executavel,
                    "args": spec.args,
                    "comando_shell": spec.comando_shell,
                    "cwd_rel": spec.cwd_rel,
                    "env_nao_secreto": spec.env_nao_secreto,
                    "chaves_refs": spec.chaves_refs,
                    "codigo_vazia": spec.codigo_vazia,
                },
            });
            // Prova antes da etag: a etag está no `alvo`, então outra etag já não casa.
            exigir_nivel3(
                srv_r,
                nucleo,
                ator_r,
                cred_r,
                ACAO_EDITAR_SCRIPT,
                &alvo,
                c.desafio_id.as_deref(),
            )
            .await?;
            conferir_etag(&item, &c.etag_base)?;
            let script = nucleo
                .c6
                .salvar_proposta_script(&spec, agora_ms() / 1000)
                .await
                .map_err(erro_c6)?;
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "id": item.id, "script": visao_script(&script) }),
            ))
        },
    )
    .await
}

/// `DELETE /api/v1/agenda/scripts/{id}` (N4, C6:179): administrador + pessoa + Nível 3 sobre
/// `{ item_id, etag_base }`; `etag_base` por `If-Match` ou `?etag_base=`, `desafio_id` por
/// `?desafio_id=`. Remove o item inteiro (`remover_item` da Z5, que queima o desafio do selo).
async fn remover_script(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Res {
    exigir_mutacao(&headers)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    let id = id_c6(&id)?;
    let etag = etag_do_pedido(&headers, &q)?;
    let item = script_do_item(nucleo, &ator, id).await?;
    let alvo = json!({ "item_id": item.id, "etag_base": etag });
    exigir_nivel3(
        &srv,
        nucleo,
        &ator,
        &cred,
        ACAO_REMOVER_SCRIPT,
        &alvo,
        q.get("desafio_id").map(String::as_str),
    )
    .await?;
    conferir_etag(&item, &etag)?;
    remover_item_conferido(nucleo, &item, &etag, &ator).await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoDonoLote {
    item_ids: Vec<String>,
    de: DonoMotor,
    para: DonoMotor,
    #[serde(default)]
    desafio_id: Option<String>,
}

/// `POST /api/v1/agenda/dono-lote` (N4, C6:189, C6-27): administrador + pessoa + Nível 3 sobre
/// `{ item_ids: [ordenados, sem repetição], de, para }`. Troca atômica no C6 (`409` se algum item
/// está rodando ou em outro dono; nada muda pela metade). P2: `para = "novo"` é recusado
/// enquanto o executor A6 estiver desligado (o item sairia do legado e não rodaria em lugar
/// nenhum). Com `Idempotency-Key`.
async fn dono_lote(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    exigir_acao(&headers)?;
    let chave = exigir_chave_idempotencia(&headers)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    let c: CorpoDonoLote = json_corpo(&corpo)?;
    if c.item_ids.is_empty() || c.item_ids.len() > DONO_LOTE_MAX_ITENS {
        return Err(ErroApi::invalido("item_ids deve ter de 1 a 200 itens."));
    }
    let mut ids: Vec<String> = Vec::with_capacity(c.item_ids.len());
    for bruto in &c.item_ids {
        ids.push(id_c6(bruto)?.to_owned());
    }
    ids.sort();
    ids.dedup();
    conferir_virada(&srv, c.de, c.para)?;
    let resumo = crate::util::sha256_hex(&corpo[..]);
    // O fecho leva só referências: `srv`, `ator` e `cred` seguem emprestados nos argumentos.
    let (srv_r, ator_r, cred_r): (&Srv, &Ator, &Credencial) = (&*srv, &ator, &cred);
    com_idempotencia(
        &srv,
        &ator.pessoa,
        "POST",
        "/api/v1/agenda/dono-lote",
        &chave,
        &resumo,
        || async move {
            for id in &ids {
                if let Some(item) = nucleo.c6.obter_item(id).await.map_err(erro_c6)? {
                    validar_area_item(nucleo, ator_r, &item, true)
                        .await
                        .map_err(|e| e.com_detalhes(json!({ "item_id": id })))?;
                }
            }
            let alvo = json!({
                "item_ids": ids,
                "de": c.de.as_str(),
                "para": c.para.as_str(),
            });
            exigir_nivel3(
                srv_r,
                nucleo,
                ator_r,
                cred_r,
                ACAO_DONO_LOTE,
                &alvo,
                c.desafio_id.as_deref(),
            )
            .await?;
            let trocados = virar_lote_com_prova(nucleo, &ids, c.de, c.para, &ator_r.pessoa).await?;
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "trocados": trocados, "de": c.de.as_str(), "para": c.para.as_str() }),
            ))
        },
    )
    .await
}

/// Conferências da virada antes da prova (rota e operador local): `de != para` e, P2, nada vai
/// para o motor novo com o executor A6 desligado.
pub(crate) fn conferir_virada(srv: &Srv, de: DonoMotor, para: DonoMotor) -> Result<(), ErroApi> {
    if de == para {
        return Err(ErroApi::invalido("de e para devem ser diferentes."));
    }
    if para == DonoMotor::Novo && !srv.cfg.cadernos.c6_agenda.agendador_ligado {
        let mut e = ErroApi::novo(
            409,
            "agenda.agendador_a6_desligado",
            "O executor A6 está desligado: virar para o motor novo deixaria o item sem disparo.",
            false,
        );
        e.regra = Some(Box::new(Value::String("P2".to_owned())));
        return Err(e);
    }
    Ok(())
}

/// Miolo da virada por lote depois da prova (rota e operador local): troca atômica no C6, com os
/// scripts exigidos aprovados (`409` se algum está rodando, em outro dono ou sem aprovação).
pub(crate) async fn virar_lote_com_prova(
    nucleo: &NucleoDominio,
    ids: &[String],
    de: DonoMotor,
    para: DonoMotor,
    ator: &str,
) -> Result<usize, ErroApi> {
    nucleo
        .c6
        .trocar_dono_motor_lote(
            ids,
            &OpcoesTrocaDonoLote {
                de,
                para,
                exigir_scripts_aprovados: true,
                ator,
                agora_s: agora_ms() / 1000,
            },
            &RedatorSegredos::novo(),
        )
        .await
        .map_err(erro_c6)
}

// ------------------------------------------------------------ C6: esperas por nó (C6-23)

async fn criar_espera_no(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    exigir_mutacao(&headers)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_nao_so_apps(nucleo, &ator).await?;
    let sol: SolicitacaoEsperaNo = json_corpo(&corpo)?;
    if sol.no_id.is_empty() || sol.no_id.len() > 128 {
        return Err(ErroApi::invalido("no_id inválido."));
    }
    // O C6 só confere o formato de `conversa_id`: a sessão tem de ser da pessoa (S-22).
    if let Some(cid) = sol.conversa_id.as_deref() {
        let dono = srv
            .banco
            .ler::<Value>(crate::banco::SESSOES, cid)
            .ok()
            .flatten()
            .and_then(|s| {
                s.get("dono_sessao")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            });
        if dono.as_deref() != Some(ator.pessoa.as_str()) {
            return Err(ErroApi::novo(
                404,
                "espera_no.conversa_nao_encontrada",
                "Conversa não encontrada.",
                false,
            ));
        }
    }
    let no_conectado = srv.conectado(&sol.no_id);
    let redator = RedatorSegredos::novo();
    let res = nucleo
        .c6
        .registrar_espera_no(
            &ator.pessoa,
            no_conectado,
            &sol,
            agora_ms() / 1000,
            &redator,
        )
        .await
        .map_err(erro_c6)?;
    // Z9 (D1): espera criada grava evento no `eventos_outbox`; o dreno central copia.
    crate::i2_manutencao::cutucar_dreno(&srv);
    Ok(match res {
        ResultadoEsperaNoSqlite::JaConectado { no_id } => resposta(
            StatusCode::OK,
            json!({ "ok": true, "ja_conectado": true, "no_id": no_id }),
        ),
        ResultadoEsperaNoSqlite::Criada { espera } => resposta(
            StatusCode::CREATED,
            json!({ "ok": true, "espera_id": espera.id, "expira_em": espera.expira_em }),
        ),
        ResultadoEsperaNoSqlite::Deduplicada { espera } => resposta(
            StatusCode::OK,
            json!({
                "ok": true,
                "espera_id": espera.id,
                "expira_em": espera.expira_em,
                "deduplicada": true,
            }),
        ),
    })
}

async fn encerrar_espera(
    srv: &Arc<Srv>,
    ident: &Identidade,
    headers: &HeaderMap,
    id: &str,
    seguir_sem_no: bool,
) -> Res {
    exigir_mutacao(headers)?;
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    exigir_nao_so_apps(nucleo, &ator).await?;
    let id = id_c6(id)?;
    // Dono ou administrador: conferido dentro do C6 (`encerrar_espera_no_manual`).
    let espera = nucleo
        .c6
        .encerrar_espera_no_manual(id, &ator.pessoa, seguir_sem_no, agora_ms() / 1000)
        .await
        .map_err(erro_c6)?;
    // Z9 (D1): o encerramento grava evento no `eventos_outbox`; o dreno central copia.
    crate::i2_manutencao::cutucar_dreno(srv);
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "espera": espera }),
    ))
}

async fn cancelar_espera_no(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Res {
    encerrar_espera(&srv, &ident, &headers, &id, false).await
}

async fn seguir_sem_no(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Res {
    encerrar_espera(&srv, &ident, &headers, &id, true).await
}

// ------------------------------------------------------------ gatilhos do 047 (fachada)

fn base_url_webhook_publica() -> String {
    std::env::var("ORQ_WEBHOOK_BASE_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_owned())
        .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
        .unwrap_or_default()
}

/// Acrescenta `url_relativa_v1` às fontes que a rota pública v1 atende (todas menos
/// `path_token`, que segue só em `/api/orq/webhooks/gatilho/{token}`).
fn com_url_v1(mut fonte: Value) -> Value {
    let slug = fonte["slug"].as_str().map(str::to_owned);
    let modo = fonte["modo_auth"].as_str().map(str::to_owned);
    if let (Some(slug), Some(obj)) = (slug, fonte.as_object_mut())
        && modo.as_deref() != Some("path_token")
    {
        obj.insert(
            "url_relativa_v1".to_owned(),
            Value::String(format!("/api/v1/webhooks/{slug}")),
        );
    }
    fonte
}

async fn listar_fontes(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Res {
    let quem = quem_humano(&srv, &ident, &cred)?;
    exigir_alguma_area(&quem.st, &quem.ch, false).await?;
    let fontes = quem
        .st
        .nucleo
        .gatilhos
        .listar_fontes(&quem.ch.email)
        .await
        .map_err(recusa_para_erro)?;
    let mut lista = Vec::with_capacity(fontes.len());
    for f in &fontes {
        lista.push(com_url_v1(para_json(f)?));
    }
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "fontes": lista, "base_url_publica": base_url_webhook_publica() }),
    ))
}

async fn criar_fonte(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    exigir_mutacao(&headers)?;
    let quem = quem_humano(&srv, &ident, &cred)?;
    quem.ch.exigir_admin("Criar fonte de webhook")?;
    let ent: EntradaCriarFonteWebhook = json_corpo(&corpo)?;
    let (fonte, segredo) = quem
        .st
        .nucleo
        .gatilhos
        .criar_fonte(&quem.ch.como_pessoa_agenda(), &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    let fonte = com_url_v1(para_json(&fonte)?);
    // W-50: o segredo sai uma vez, sem cache.
    Ok(resposta_sem_cache(
        StatusCode::CREATED,
        json!({ "ok": true, "fonte": fonte, "segredo": segredo.as_str() }),
    ))
}

async fn editar_fonte(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    exigir_mutacao(&headers)?;
    let quem = quem_humano(&srv, &ident, &cred)?;
    quem.ch.exigir_admin("Editar fonte de webhook")?;
    let id = id_numerico(&id)?;
    let ent: EntradaEditarFonteWebhook = json_corpo(&corpo)?;
    let fonte = quem
        .st
        .nucleo
        .gatilhos
        .editar_fonte(&quem.ch.como_pessoa_agenda(), id, &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "fonte": com_url_v1(para_json(&fonte)?) }),
    ))
}

async fn apagar_fonte(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Res {
    exigir_mutacao(&headers)?;
    let quem = quem_humano(&srv, &ident, &cred)?;
    quem.ch.exigir_admin("Apagar fonte de webhook")?;
    let id = id_numerico(&id)?;
    quem.st
        .nucleo
        .gatilhos
        .apagar_fonte(&quem.ch.como_pessoa_agenda(), id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    Ok(resposta(StatusCode::OK, json!({ "ok": true })))
}

async fn listar_chaves(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Res {
    let quem = quem_humano(&srv, &ident, &cred)?;
    exigir_alguma_area(&quem.st, &quem.ch, false).await?;
    let chaves = quem
        .st
        .nucleo
        .gatilhos
        .listar_chaves_eventos(&quem.ch.email)
        .await
        .map_err(recusa_para_erro)?;
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "chaves": chaves }),
    ))
}

async fn criar_chave(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    exigir_mutacao(&headers)?;
    let quem = quem_humano(&srv, &ident, &cred)?;
    quem.ch.exigir_admin("Criar chave de API de eventos")?;
    let ent: EntradaCriarChaveEvento = json_corpo(&corpo)?;
    let (chave, token) = quem
        .st
        .nucleo
        .gatilhos
        .criar_chave_evento(&quem.ch.como_pessoa_agenda(), &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    Ok(resposta_sem_cache(
        StatusCode::CREATED,
        json!({ "ok": true, "chave": chave, "token": token.as_str() }),
    ))
}

async fn revogar_chave(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Res {
    exigir_mutacao(&headers)?;
    let quem = quem_humano(&srv, &ident, &cred)?;
    quem.ch.exigir_admin("Revogar chave de eventos")?;
    let id = id_numerico(&id)?;
    quem.st
        .nucleo
        .gatilhos
        .revogar_chave_evento(&quem.ch.como_pessoa_agenda(), id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    Ok(resposta(StatusCode::OK, json!({ "ok": true })))
}

/// Ações do Nível 3 de regra `webhook_saida` (C6:185).
const ACAO_CRIAR_REGRA_SAIDA: &str = "agenda.regra.webhook_saida.criar";
const ACAO_EDITAR_REGRA_SAIDA: &str = "agenda.regra.webhook_saida.editar";

/// Z13a: regra `webhook_saida` (criar ou editar) pede Nível 3 (C6:185). Não depende do executor
/// A6: quem envia é o `ServicoGatilhos` (legado), que já sela cada regra com a mesma
/// `ChaveAprovacao` (`calcular_selo_regra`) e não envia regra de selo inválido.
///
/// Corpo da regra (sem `desafio_id`) e `alvo` do desafio: o `alvo` é o próprio corpo enviado, sem
/// `desafio_id` e com `acao_config.segredo` trocado por `acao_config.segredo_definido: true` (o
/// segredo de assinatura nunca vai para o resumo do desafio no `auth_desafios`; o que a prova
/// prende é o destino, o evento, o filtro e o resto da configuração).
struct CorpoRegraSaida {
    /// Corpo sem `desafio_id` (o que se desserializa na entrada do legado).
    entrada: Value,
    /// `alvo` do Nível 3.
    alvo_regra: Value,
    desafio_id: Option<String>,
}

fn separar_corpo_regra(corpo: &Bytes) -> Result<CorpoRegraSaida, ErroApi> {
    let mut v: Value = json_corpo(corpo)?;
    let Some(obj) = v.as_object_mut() else {
        return Err(ErroApi::invalido(
            "Corpo da regra tem de ser um objeto JSON.",
        ));
    };
    let desafio_id = match obj.remove("desafio_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(d)) => Some(d),
        Some(_) => return Err(ErroApi::invalido("desafio_id tem de ser texto.")),
    };
    let mut alvo_regra = v.clone();
    if let Some(cfg) = alvo_regra
        .get_mut("acao_config")
        .and_then(Value::as_object_mut)
        && let Some(seg) = cfg.remove("segredo")
    {
        let definido = seg.as_str().is_some_and(|t| !t.trim().is_empty());
        cfg.insert("segredo_definido".to_owned(), Value::Bool(definido));
    }
    Ok(CorpoRegraSaida {
        entrada: v,
        alvo_regra,
        desafio_id,
    })
}

/// Conferência barata da configuração de saída antes da prova (o legado reconfere depois): URL
/// http(s) pública nas portas 80/443 e segredo, se vier, de 16 a 256 caracteres.
fn conferir_config_saida(cfg: &Value) -> Result<(), ErroApi> {
    let url = cfg
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .ok_or_else(|| ErroApi::invalido("webhook_saida exige url http(s) pública."))?;
    let validada = nucleo_fundacao::ssrf::validar_url_sintaxe(url).map_err(recusa_para_erro)?;
    if validada.porta != 80 && validada.porta != 443 {
        return Err(ErroApi::invalido(
            "webhook_saida permite apenas portas padrão 80 e 443.",
        ));
    }
    if let Some(seg) = cfg
        .get("segredo")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|t| !t.is_empty())
        && !(16..=256).contains(&seg.len())
    {
        return Err(ErroApi::invalido(
            "segredo de webhook_saida deve ter entre 16 e 256 caracteres.",
        ));
    }
    Ok(())
}

fn desserializar_regra<T: serde::de::DeserializeOwned>(v: Value) -> Result<T, ErroApi> {
    serde_json::from_value(v).map_err(|e| ErroApi::invalido(&format!("JSON inválido: {e}")))
}

async fn listar_regras(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Res {
    let quem = quem_humano(&srv, &ident, &cred)?;
    exigir_alguma_area(&quem.st, &quem.ch, false).await?;
    let regras = quem
        .st
        .nucleo
        .gatilhos
        .listar_regras(&quem.ch.email)
        .await
        .map_err(recusa_para_erro)?;
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "regras": regras }),
    ))
}

async fn criar_regra(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    exigir_mutacao(&headers)?;
    let quem = quem_humano(&srv, &ident, &cred)?;
    quem.ch.exigir_admin("Criar regra de gatilho")?;
    let partes = separar_corpo_regra(&corpo)?;
    let ent: EntradaCriarRegraGatilho = desserializar_regra(partes.entrada)?;
    if !ent.acao_tipo.trim().eq_ignore_ascii_case("webhook_saida") {
        if partes.desafio_id.is_some() {
            return Err(ErroApi::invalido(
                "desafio_id só vale para regra webhook_saida.",
            ));
        }
        let regra = quem
            .st
            .nucleo
            .gatilhos
            .criar_regra(&quem.ch.como_pessoa_agenda(), &ent, agora_ms())
            .await
            .map_err(recusa_para_erro)?;
        return Ok(resposta(
            StatusCode::CREATED,
            json!({ "ok": true, "regra": regra }),
        ));
    }
    // Z13a: webhook_saida com Nível 3, dentro da idempotência (chave obrigatória).
    conferir_config_saida(&ent.acao_config)?;
    let chave = exigir_chave_idempotencia(&headers)?;
    // O corpo pode trazer o segredo de assinatura: resumo por HMAC, nunca `sha256` puro.
    let resumo = crate::i2_comum::resumo_corpo_idempotencia(&srv, &corpo[..])?;
    let (ator_r, cred_r, quem_r): (&Ator, &Credencial, &Quem) = (&quem.ator, &cred, &quem);
    let alvo = json!({ "regra": partes.alvo_regra });
    let desafio_id = partes.desafio_id;
    com_idempotencia(
        &srv,
        &quem.ator.pessoa,
        "POST",
        "/api/v1/agenda/gatilhos/regras",
        &chave,
        &resumo,
        || async move {
            let n = &quem_r.st.nucleo;
            exigir_nivel3(
                &quem_r.st.srv,
                n,
                ator_r,
                cred_r,
                ACAO_CRIAR_REGRA_SAIDA,
                &alvo,
                desafio_id.as_deref(),
            )
            .await?;
            let regra = n
                .gatilhos
                .criar_regra(&quem_r.ch.como_pessoa_agenda(), &ent, agora_ms())
                .await
                .map_err(recusa_para_erro)?;
            Ok(resposta(
                StatusCode::CREATED,
                json!({ "ok": true, "regra": regra }),
            ))
        },
    )
    .await
}

async fn editar_regra(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    exigir_mutacao(&headers)?;
    let quem = quem_humano(&srv, &ident, &cred)?;
    quem.ch.exigir_admin("Editar regra de gatilho")?;
    let id = id_numerico(&id)?;
    let CorpoRegraSaida {
        entrada,
        alvo_regra,
        desafio_id,
    } = separar_corpo_regra(&corpo)?;
    let ent: EntradaEditarRegraGatilho = desserializar_regra(entrada)?;
    let n = &quem.st.nucleo;
    let atual = n
        .gatilhos
        .listar_regras(&quem.ch.email)
        .await
        .map_err(recusa_para_erro)?
        .into_iter()
        .find(|r| r.id == id);
    let Some(atual) = atual else {
        return Err(ErroApi::novo(
            404,
            "recurso.nao_encontrado",
            "Regra de gatilho não encontrada.",
            false,
        ));
    };
    if atual.acao_tipo == "webhook_saida" {
        return editar_regra_saida(
            &srv, &quem, &cred, id, ent, alvo_regra, desafio_id, &headers, &corpo,
        )
        .await;
    }
    if desafio_id.is_some() {
        return Err(ErroApi::invalido(
            "desafio_id só vale para regra webhook_saida.",
        ));
    }
    let regra = n
        .gatilhos
        .editar_regra(&quem.ch.como_pessoa_agenda(), id, &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "regra": regra }),
    ))
}

/// Z13a: `PATCH` de regra `webhook_saida`: Nível 3 sobre `{ regra_id, mudanca }` (`mudanca` é o
/// corpo sem `desafio_id` e com o segredo trocado por `segredo_definido`), dentro da idempotência.
#[allow(clippy::too_many_arguments)]
async fn editar_regra_saida(
    srv: &Arc<Srv>,
    quem: &Quem,
    cred: &Credencial,
    id: i64,
    ent: EntradaEditarRegraGatilho,
    alvo_regra: Value,
    desafio_id: Option<String>,
    headers: &HeaderMap,
    corpo: &Bytes,
) -> Res {
    if let Some(cfg) = &ent.acao_config {
        conferir_config_saida(cfg)?;
    }
    let chave = exigir_chave_idempotencia(headers)?;
    let resumo = crate::i2_comum::resumo_corpo_idempotencia(srv, &corpo[..])?;
    let alvo = json!({ "regra_id": id, "mudanca": alvo_regra });
    let rota = format!("/api/v1/agenda/gatilhos/regras/{id}");
    com_idempotencia(
        srv,
        &quem.ator.pessoa,
        "PATCH",
        &rota,
        &chave,
        &resumo,
        || async move {
            let n = &quem.st.nucleo;
            exigir_nivel3(
                srv,
                n,
                &quem.ator,
                cred,
                ACAO_EDITAR_REGRA_SAIDA,
                &alvo,
                desafio_id.as_deref(),
            )
            .await?;
            let regra = n
                .gatilhos
                .editar_regra(&quem.ch.como_pessoa_agenda(), id, &ent, agora_ms())
                .await
                .map_err(recusa_para_erro)?;
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "regra": regra }),
            ))
        },
    )
    .await
}

async fn apagar_regra(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Res {
    exigir_mutacao(&headers)?;
    let quem = quem_humano(&srv, &ident, &cred)?;
    quem.ch.exigir_admin("Apagar regra de gatilho")?;
    let id = id_numerico(&id)?;
    quem.st
        .nucleo
        .gatilhos
        .apagar_regra(&quem.ch.como_pessoa_agenda(), id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    Ok(resposta(StatusCode::OK, json!({ "ok": true })))
}

// ------------------------------------------------------------ webhook público (C6:186)

/// Z9 (F1/F4): tentativas por minuto em `POST /api/v1/webhooks/{slug}` por IP do cliente
/// (`seguranca::chave_ip`: IPv4 inteiro, IPv6 por `/64`), contadas **antes** de qualquer leitura
/// do banco e de qualquer decifração. Mapa anônimo da `Taxa` (teto rígido de chaves; um anônimo
/// nunca expulsa janela de pessoa). Igual ao teto geral por IP do `ServicoGatilhos`
/// (`RATE_IP_GERAL_MIN`), que só conta depois de autenticar.
const TENTATIVAS_WEBHOOK_POR_IP_MINUTO: usize = 300;

/// Z9 (M18): teto de fontes ativas candidatas por slug. O `receber_webhook_fonte` tenta a
/// autenticação de **cada** fonte do slug (decifração do segredo + HMAC); acima deste tanto, a
/// rota recusa antes de chamar o domínio, para um pedido anônimo nunca custar mais que isso.
const TETO_FONTES_POR_SLUG: i64 = 16;

/// Fontes ativas que a rota v1 tentaria autenticar para este slug, contadas até
/// `TETO_FONTES_POR_SLUG + 1` (a contagem nunca varre mais que isso). Slug fora do formato
/// conta `0`: o domínio responde (e conta a falha por IP).
async fn fontes_candidatas(nucleo: &NucleoDominio, slug: &str) -> Result<i64, ErroApi> {
    let slug = slug.trim().to_ascii_lowercase();
    // A mesma regra que o domínio usa (`rotinas_so::slug_valido`).
    if !nucleo_agenda::rotinas_so::slug_valido(&slug) {
        return Ok(0);
    }
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM ( \
            SELECT 1 FROM webhook_fontes \
             WHERE slug = ?1 AND ativa != 0 AND modo_auth != 'path_token' LIMIT ?2)",
    )
    .bind(&slug)
    .bind(TETO_FONTES_POR_SLUG + 1)
    .fetch_one(nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("z9: contar fontes do webhook: {e}")))
}

fn cabecalhos_para_mapa(headers: &HeaderMap) -> HashMap<String, String> {
    let mut mapa = HashMap::with_capacity(headers.len());
    for (k, v) in headers {
        if let Ok(s) = v.to_str() {
            mapa.insert(k.as_str().to_ascii_lowercase(), s.to_owned());
        }
    }
    mapa
}

/// `POST /api/v1/webhooks/{slug}`, sem login no filtro. Toda a autenticação é do
/// `ServicoGatilhos::receber_webhook_fonte`: o segredo (Bearer/cabeçalho, por resumo) e a
/// assinatura HMAC (±300 s) são comparados em tempo constante **antes** da taxa por fonte, da
/// gravação da entrega e do fan-out; 401 não grava nada. Erro sai no formato S-44.
async fn webhook_publico(
    State(srv): State<Arc<Srv>>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    Path(slug): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    if crate::autenticacao::parametro_proibido(uri.query()) {
        return Err(ErroApi::novo(
            401,
            "acesso.nao_autenticado",
            crate::autenticacao::TOKEN_NA_URL,
            false,
        ));
    }
    let Some(nucleo) = srv.nucleo() else {
        return Err(ErroApi::novo(
            503,
            "servidor.indisponivel",
            "Domínio do núcleo indisponível.",
            true,
        ));
    };
    // Z9 (F1/F4): IP do filtro (`IpCliente`), balde por IP antes de tudo; não há balde global
    // nesta rota (o teto por fonte é do domínio, depois de autenticar).
    let chave = chave_ip(ip);
    if let Err(espera) =
        srv.taxa
            .contar_anonimo(&chave, "webhook_ip", TENTATIVAS_WEBHOOK_POR_IP_MINUTO)
    {
        return Err(muitos_em(
            "Tentativas de webhook por minuto acima do limite.",
            espera,
        ));
    }
    // Z9 (M18): teto de fontes por slug antes de qualquer decifração ou HMAC.
    if fontes_candidatas(nucleo, &slug).await? > TETO_FONTES_POR_SLUG {
        crate::util::registrar("z9: webhook com fontes ativas demais no mesmo slug; recusado");
        return Err(ErroApi::novo(
            503,
            "webhook.fontes_demais_no_slug",
            "Fontes demais neste endereço de webhook; fale com quem administra.",
            false,
        ));
    }
    // O domínio conta falhas e o teto geral por IP com a mesma chave (IPv6 por `/64`).
    let mapa = cabecalhos_para_mapa(&headers);
    let resp = nucleo
        .gatilhos
        .receber_webhook_fonte(Some(&slug), None, &chave, &mapa, &corpo, agora_ms())
        .await;
    if (200..300).contains(&resp.status) {
        let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::ACCEPTED);
        return Ok(resposta(status, resp.corpo));
    }
    let (erro, retry_after_s) = erro_do_webhook(resp.status, &resp.corpo);
    let mut r = erro.into_response();
    if let Some(s) = retry_after_s
        && let Ok(v) = HeaderValue::from_str(&s.to_string())
    {
        r.headers_mut().insert(header::RETRY_AFTER, v);
    }
    Ok(r)
}

/// Resposta não-2xx do `receber_webhook_fonte` → S-44, status a status. O domínio responde
/// hoje 400, 401, 404, 413, 429, 500 e 503 (`gatilhos.rs:845-1122`); 409 e `Retry-After` ainda
/// não aparecem lá, mas ficam mapeados. `pode_repetir` vem do corpo do domínio quando ele diz;
/// senão, da tabela. Status fora de 4xx/5xx (1xx, 3xx, >= 600) vira `500` fixo: é defeito nosso.
fn erro_do_webhook(status: u16, corpo: &Value) -> (ErroApi, Option<u64>) {
    let (status, codigo, repetir_padrao) = match status {
        400 => (400, "pedido.invalido", false),
        401 => (401, "acesso.nao_autenticado", false),
        403 => (403, "acesso.proibido", false),
        404 => (404, "recurso.nao_encontrado", false),
        409 => (409, "recurso.conflito", false),
        413 => (413, "pedido.grande_demais", false),
        429 => (429, "acesso.taxa_excedida", true),
        402..=499 => (status, "pedido.invalido", false),
        500 => (500, "servidor.interno", true),
        502..=504 => (status, "servidor.indisponivel", true),
        501 | 505..=599 => (status, "servidor.interno", true),
        _ => (500, "servidor.interno", true),
    };
    let pode_repetir = corpo["pode_repetir"].as_bool().unwrap_or(repetir_padrao);
    let mensagem = corpo["erro"].as_str().unwrap_or("Webhook recusado.");
    let retry_after_s = corpo["retry_after_s"].as_u64();
    let mut erro = ErroApi::novo(status, codigo, mensagem, pode_repetir);
    if let Some(s) = retry_after_s {
        erro = erro.com_detalhes(json!({ "retry_after_s": s }));
    }
    (erro, retry_after_s)
}

// ------------------------------------------------------------ agendados (P1: fachada do legado)

/// Área da conversa como o domínio a grava (subchat antigo herda a da mãe); `None` quando a
/// conversa não é da pessoa (o domínio responde depois, como no legado).
async fn area_da_conversa(quem: &Quem, conversa_id: i64) -> Result<Option<String>, ErroApi> {
    let area: Option<String> = sqlx::query_scalar::<_, String>(
        "SELECT COALESCE(NULLIF(c.area_trabalho, ''), mae.area_trabalho, '') \
           FROM conversas c LEFT JOIN conversas mae ON mae.id = c.mae_id \
          WHERE c.id = ?1 AND c.email = ?2",
    )
    .bind(conversa_id)
    .bind(&quem.ch.email)
    .fetch_optional(quem.st.nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("i2k: ler área da conversa: {e}")))?;
    Ok(area.map(|a| {
        if a.trim().is_empty() {
            quem.st.nucleo.area_casa.clone()
        } else {
            a
        }
    }))
}

async fn listar_agendados(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Query(q): Query<HashMap<String, String>>,
) -> Res {
    let quem = quem_humano(&srv, &ident, &cred)?;
    let areas = &quem.st.nucleo.areas_srv;
    let alvo = match q.get("area").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(a) => a.to_owned(),
        None => areas.area_ativa_efetiva(&quem.ator).await?.0,
    };
    let (area, _) = areas.autorizar(&quem.ator, &alvo).await?;
    let lista = quem
        .st
        .nucleo
        .agendados
        .da_tela(&quem.ch.email, &area.id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "area": area.id, "agendados": lista }),
    ))
}

async fn criar_agendado(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    exigir_mutacao(&headers)?;
    let quem = quem_humano(&srv, &ident, &cred)?;
    let bruto: Value = json_corpo(&corpo)?;
    let mut ent: EntradaCriarAgendado = json_corpo(&corpo)?;
    // Como `/api/orq/agendados`: a área da conversa, se houver; senão a do corpo; senão a ativa.
    let area_pedida = match ent.conversa {
        Some(cid) => area_da_conversa(&quem, cid).await?,
        None => None,
    }
    .or_else(|| ent.area_trabalho.clone().filter(|s| !s.trim().is_empty()))
    .or_else(|| bruto.get("area").and_then(Value::as_str).map(str::to_owned));
    let areas = &quem.st.nucleo.areas_srv;
    let alvo = match area_pedida
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(a) => a.to_owned(),
        None => areas.area_ativa_efetiva(&quem.ator).await?.0,
    };
    let (area, _) = areas.autorizar_ativa(&quem.ator, &alvo, true).await?;
    ent.area_trabalho = Some(area.id.clone());
    let id = quem
        .st
        .nucleo
        .agendados
        .agendar_pela_tela(&quem.ch.como_pessoa_agenda(), &ent, &area.id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    quem.st.nucleo.emitir_aviso_orq(
        "agendado.criado",
        &area.id,
        Some(quem.ch.email.clone()),
        json!({ "id": id }),
    );
    Ok(resposta(
        StatusCode::CREATED,
        json!({ "ok": true, "id": id, "area": area.id }),
    ))
}

async fn mudar_agendado(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    exigir_mutacao(&headers)?;
    let quem = quem_humano(&srv, &ident, &cred)?;
    let id = id_numerico(&id)?;
    let ent: EntradaMudarAgendado = json_corpo(&corpo)?;
    autorizar_objeto(&quem.st, &quem.ch, ObjetoOrq::Agendado, id, true).await?;
    quem.st
        .nucleo
        .agendados
        .mudar_agendado(&quem.ch.como_pessoa_agenda(), id, &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    Ok(resposta(StatusCode::OK, json!({ "ok": true })))
}

async fn apagar_agendado(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Res {
    exigir_mutacao(&headers)?;
    let quem = quem_humano(&srv, &ident, &cred)?;
    let id = id_numerico(&id)?;
    autorizar_objeto(&quem.st, &quem.ch, ObjetoOrq::Agendado, id, true).await?;
    quem.st
        .nucleo
        .agendados
        .apagar_agendado(&quem.ch.como_pessoa_agenda(), id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    Ok(resposta(StatusCode::OK, json!({ "ok": true })))
}

fn conversa_fica_com_o_passo() -> ErroApi {
    ErroApi::novo(
        501,
        crate::i2_comum::CODIGO_NAO_LIGADO,
        "Agendado de conversa é entregue só pelo passo do servidor; o agendado foi mantido.",
        false,
    )
}

/// Disparo imediato sem disparo em dobro com o passo legado (G8 parte 2): `forcar = false`
/// (agendado já em `mandando` é do passo e responde 409), a trava por id do serviço e o CAS de
/// estado continuam valendo, e agendado de conversa é recusado **antes** de mudar o estado.
async fn mandar_agendado_agora(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Res {
    exigir_mutacao(&headers)?;
    let quem = quem_humano(&srv, &ident, &cred)?;
    let id = id_numerico(&id)?;
    autorizar_objeto(&quem.st, &quem.ch, ObjetoOrq::Agendado, id, true).await?;
    let n = &quem.st.nucleo;
    let lido = n
        .agendados
        .um_agendado(&quem.ch.email, id)
        .await
        .map_err(recusa_para_erro)?;
    if lido.conversa_id.is_some() {
        return Err(conversa_fica_com_o_passo());
    }
    let p = quem.ch.como_pessoa_agenda();
    let t = agora_ms();
    let res = n
        .agendados
        .mandar_agendado(
            &p,
            id,
            OpcoesMandarAgendado {
                agora: true,
                forcar: false,
                so_pessoa: true,
            },
            t,
        )
        .await
        .map_err(recusa_para_erro)?;
    match res {
        ResultadoMandarAgendado::Caixa { item, de_agente } => {
            n.emitir_aviso_orq(
                "item.criado",
                &lido.area_trabalho,
                Some(quem.ch.email.clone()),
                json!({ "item_id": item, "origem": "agendado" }),
            );
            n.cutucar_caixa();
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "via": "caixa", "item_id": item, "de_agente": de_agente }),
            ))
        }
        ResultadoMandarAgendado::Abrir { .. } => {
            // O agendado ganhou `conversa_id` entre a pré-leitura acima e o CAS do serviço
            // (`fixar`/regras mudam `conversa_id`). O CAS levou a linha a `mandando`; a trava
            // `adquirir_disparo` (a mesma do passo) já foi solta e o passo não toca `mandando`
            // recente (só recupera órfão velho). `agendado_voltou` desfaz exatamente o
            // `mandando` criado aqui: `agendado` com o mesmo `evento_dados` (o CAS regravou o
            // lido), ou, no teste de rotina `armado`, `armado` com `evento_dados` vazio, que é
            // como toda linha `armado` está; só `atualizado_em` muda.
            let _ = n.agendados.agendado_voltou(&p, id, t).await;
            Err(conversa_fica_com_o_passo())
        }
    }
}

// ------------------------------------------------------------ tarefas N3-B (ações da Agenda)

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoAcaoTarefaV1 {
    acao: String,
    #[serde(default)]
    area: Option<String>,
    #[serde(default)]
    motivo: Option<String>,
    #[serde(default)]
    nota: Option<String>,
    #[serde(default)]
    condicao: Option<String>,
    #[serde(default)]
    evidencia: Option<String>,
    #[serde(default)]
    dono: Option<String>,
    #[serde(default)]
    para: Option<String>,
}

#[derive(Default)]
struct EstadoFilaPendencias {
    rodando: bool,
    pendente: bool,
}

#[derive(Default)]
struct FilaPendenciasArea {
    estado: std::sync::Mutex<EstadoFilaPendencias>,
}

impl FilaPendenciasArea {
    /// Marca que uma nova atualização de `pendencias.md` é necessária.
    /// Retorna `true` somente para o chamador que deve subir o worker serializado da área.
    fn pedir(&self) -> bool {
        let mut st = self
            .estado
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.pendente = true;
        if st.rodando {
            return false;
        }
        st.rodando = true;
        st.pendente = false;
        true
    }

    /// Ao final de uma passada: se chegou novo pedido durante a execução e `continuar` é `true`,
    /// consome `pendente` e retorna `true` para rodar mais uma passada; senão encerra o worker.
    fn concluir_passada(&self, continuar: bool) -> bool {
        let mut st = self
            .estado
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if continuar && st.pendente {
            st.pendente = false;
            return true;
        }
        st.rodando = false;
        st.pendente = false;
        false
    }

    fn tem_pendente(&self) -> bool {
        self.estado
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pendente
    }

    fn soltar_em_abandono(&self) {
        let mut st = self
            .estado
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.rodando = false;
        st.pendente = false;
    }
}

struct GuardaFilaPendencias {
    fila: Arc<FilaPendenciasArea>,
    ativo: bool,
}

impl GuardaFilaPendencias {
    fn nova(fila: Arc<FilaPendenciasArea>) -> Self {
        Self { fila, ativo: true }
    }

    fn concluir(&mut self, continuar: bool) -> bool {
        let mais = self.fila.concluir_passada(continuar);
        if !mais {
            self.ativo = false;
        }
        mais
    }
}

impl Drop for GuardaFilaPendencias {
    fn drop(&mut self) {
        if self.ativo {
            self.fila.soltar_em_abandono();
        }
    }
}

static FILAS_PENDENCIAS: std::sync::OnceLock<
    std::sync::Mutex<HashMap<std::path::PathBuf, Arc<FilaPendenciasArea>>>,
> = std::sync::OnceLock::new();

fn fila_pendencias_da_area(caminho_area: &str) -> Arc<FilaPendenciasArea> {
    let chave = std::path::PathBuf::from(caminho_area.trim_end_matches('/'));
    let mapa = FILAS_PENDENCIAS.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mut g = mapa
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if g.len() > 256 {
        g.retain(|_, v| {
            Arc::strong_count(v) > 1
                || v.estado
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .rodando
        });
    }
    g.entry(chave)
        .or_insert_with(|| Arc::new(FilaPendenciasArea::default()))
        .clone()
}

async fn drenar_fila_pendencias<F, Fut>(
    fila: Arc<FilaPendenciasArea>,
    pode_continuar: impl Fn() -> bool,
    mut executar: F,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let mut guarda = GuardaFilaPendencias::nova(fila);
    loop {
        if !pode_continuar() {
            let _ = guarda.concluir(false);
            return;
        }
        executar().await;
        if !guarda.concluir(pode_continuar()) {
            return;
        }
    }
}

/// Atualiza `pendencias.md` em segundo plano, serializado por área e coalescendo rajadas.
/// Sem `kill_on_drop(true)` para não interromper o `finally { unlinkSync('pendencias.md.lock') }`
/// durante shutdown ou timeout curto.
fn disparar_pendencias_area(srv: &Arc<Srv>, caminho_area: String) {
    if cfg!(test) {
        return;
    }
    let dir = std::path::PathBuf::from(&caminho_area);
    let fila = fila_pendencias_da_area(&caminho_area);
    if !fila.pedir() {
        return;
    }
    let srv_w = Arc::downgrade(srv);
    tokio::spawn(async move {
        let srv_w_cont = srv_w.clone();
        let pode_continuar = move || {
            srv_w_cont
                .upgrade()
                .is_some_and(|s| !s.desligando.load(std::sync::atomic::Ordering::Relaxed))
        };
        let fila_obs = Arc::clone(&fila);
        drenar_fila_pendencias(fila, pode_continuar, move || {
            let dir_c = dir.clone();
            let srv_w_c = srv_w.clone();
            let fila_c = Arc::clone(&fila_obs);
            async move {
                let script = dir_c.join("scripts").join("pendencias.mjs");
                let eh_arquivo = tokio::fs::symlink_metadata(&script)
                    .await
                    .map(|m| !m.file_type().is_symlink() && m.is_file())
                    .unwrap_or(false);
                if !eh_arquivo {
                    return;
                }
                for tentativa in 0..2 {
                    let mut c = tokio::process::Command::new("node");
                    c.arg(&script)
                        .current_dir(&dir_c)
                        .env_remove("TAREFAS_AGORA")
                        .env_remove("NODE_OPTIONS")
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .kill_on_drop(false);
                    let Ok(mut filho) = c.spawn() else {
                        return;
                    };
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(60),
                        filho.wait(),
                    )
                    .await
                    {
                        Ok(Ok(st)) if st.success() => return,
                        Ok(Ok(_)) => {
                            // Se outra mutação chegou durante a leitura, o loop da fila já vai
                            // rodar outra passada imediatamente. Caso tenha sido alteração externa
                            // (ex.: CLI concorrente), repete uma vez após curta espera.
                            let desligando = srv_w_c.upgrade().is_none_or(|s| {
                                s.desligando.load(std::sync::atomic::Ordering::Relaxed)
                            });
                            if tentativa == 0 && !desligando && !fila_c.tem_pendente() {
                                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                                continue;
                            }
                            return;
                        }
                        Ok(Err(_)) => return,
                        Err(_) => {
                            crate::util::registrar(&format!(
                                "tarefas: pendencias.mjs excedeu 60 s em {}; encerrando processo",
                                dir_c.display()
                            ));
                            let _ = filho.kill().await;
                            let _ = filho.wait().await;
                            return;
                        }
                    }
                }
            }
        })
        .await;
    });
}

async fn executar_acao_tarefa_corpo(
    srv: &Arc<Srv>,
    quem: &Quem,
    area: &AreaTarefa,
    id: &str,
    acao: AcaoTarefaTela,
    entrada: EntradaAcaoTarefaTela,
) -> Res {
    let res = quem
        .st
        .nucleo
        .tarefas
        .executar_acao_tela(&quem.ch.como_pessoa_tarefa(), area, id, acao, entrada, agora_ms())
        .await
        .map_err(|r| {
            if r.status == 404 {
                // Código próprio (sem `nao_encontrad`): não dispara Auto-correção nem `ehFaltando`.
                ErroApi::novo(404, "tarefa.ausente", &r.mensagem, false)
            } else {
                recusa_para_erro(r)
            }
        })?;
    quem.st.nucleo.emitir_aviso_orq(
        "tarefas.executadas",
        &area.id,
        None,
        json!({ "feitos": 1, "erros": 0 }),
    );
    disparar_pendencias_area(srv, area.caminho.clone());
    Ok(resposta(
        StatusCode::OK,
        json!({
            "ok": true,
            "acao": res.acao,
            "pedido_id": res.pedido_id,
            "tarefa_id": res.tarefa_id,
            "area": area.id,
            "status": res.status,
            "status_anterior": res.status_anterior,
            "owner": res.owner,
        }),
    ))
}

/// `POST /api/v1/agenda/tarefas/{id}/acao`: executa `concluir`, `reabrir`, `aprovar`, `negar`,
/// `bloquear`, `dono` ou `mover` na fila da área (`operacao/tarefas`), com sessão de pessoa
/// (`tipo_ator == pessoa`, fora de `so_apps`, escrita na área) e idempotência opcional.
async fn acao_tarefa(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    exigir_mutacao(&headers)?;
    let quem = quem_humano(&srv, &ident, &cred)?;
    exigir_nao_so_apps(&quem.st.nucleo, &quem.ator).await?;
    quem.ch.exigir_tela_com_login("Ação em tarefa")?;
    if !id_tarefa_valido(&id) {
        return Err(ErroApi::invalido("Identificador de tarefa inválido."));
    }
    let ent: CorpoAcaoTarefaV1 = json_corpo(&corpo)?;
    let Some(acao) = AcaoTarefaTela::parse(&ent.acao) else {
        return Err(ErroApi::invalido(
            "acao de tarefa inválida (use concluir, reabrir, aprovar, negar, bloquear, dono ou mover).",
        ));
    };
    let area_pedida = ent
        .area
        .as_deref()
        .or_else(|| q.get("area").map(String::as_str));
    let reg = resolver_area_orq(&quem.st, &quem.ch, area_pedida, true).await?;
    let area = AreaTarefa {
        id: reg.id,
        caminho: reg.caminho,
    };
    let entrada = EntradaAcaoTarefaTela {
        motivo: ent.motivo,
        nota: ent.nota,
        condicao: ent.condicao,
        evidencia: ent.evidencia,
        dono: ent.dono,
        para: ent.para,
    };
    if let Some(chave) = chave_idempotencia(&headers)? {
        let mut canon = Vec::with_capacity(area.id.len() + 1 + corpo.len());
        canon.extend_from_slice(area.id.as_bytes());
        canon.push(0);
        canon.extend_from_slice(&corpo[..]);
        let resumo = resumo_corpo_idempotencia(&srv, &canon)?;
        let rota = format!("/api/v1/agenda/tarefas/{id}/acao");
        let (srv_r, quem_r, area_r, id_r) = (&srv, &quem, &area, &id);
        return com_idempotencia(
            &srv,
            &quem.ator.pessoa,
            "POST",
            &rota,
            &chave,
            &resumo,
            || async move { executar_acao_tarefa_corpo(srv_r, quem_r, area_r, id_r, acao, entrada).await },
        )
        .await;
    }
    executar_acao_tarefa_corpo(&srv, &quem, &area, &id, acao, entrada).await
}

#[cfg(test)]
mod testes {
    use axum::body::Bytes;
    use serde_json::json;

    use super::{
        ACAO_APROVAR_ROTINA, ACAO_APROVAR_SCRIPT, conferir_config_saida, erro_do_webhook,
        parsear_cursor_execucao, separar_corpo_regra,
    };

    #[test]
    fn webhook_409_vira_recurso_conflito() {
        let (e, ra) = erro_do_webhook(409, &json!({ "ok": false, "erro": "Já em uso." }));
        assert_eq!(
            (e.status, e.codigo.as_str(), e.pode_repetir),
            (409, "recurso.conflito", false)
        );
        assert_eq!(e.mensagem, "Já em uso.");
        assert_eq!(ra, None);
    }

    #[test]
    fn webhook_413_vira_pedido_grande_demais() {
        let (e, _) = erro_do_webhook(
            413,
            &json!({ "ok": false, "erro": "Corpo do webhook excede 64 KiB." }),
        );
        assert_eq!((e.status, e.codigo.as_str()), (413, "pedido.grande_demais"));
    }

    #[test]
    fn webhook_429_leva_retry_after_quando_o_dominio_da() {
        let (e, ra) = erro_do_webhook(429, &json!({ "erro": "Taxa.", "retry_after_s": 30 }));
        assert_eq!(
            (e.status, e.codigo.as_str(), e.pode_repetir),
            (429, "acesso.taxa_excedida", true)
        );
        assert_eq!(ra, Some(30));
        assert!(e.detalhes.is_some());
        let (_, sem) = erro_do_webhook(429, &json!({ "erro": "Taxa." }));
        assert_eq!(sem, None);
    }

    #[test]
    fn webhook_401_e_pode_repetir_do_dominio() {
        let (e, _) = erro_do_webhook(401, &json!({}));
        assert_eq!(
            (e.status, e.codigo.as_str(), e.pode_repetir),
            (401, "acesso.nao_autenticado", false)
        );
        let (e, _) = erro_do_webhook(503, &json!({ "pode_repetir": false }));
        assert_eq!((e.status, e.pode_repetir), (503, false));
        let (e, _) = erro_do_webhook(402, &json!({}));
        assert_eq!((e.status, e.codigo.as_str()), (402, "pedido.invalido"));
    }

    #[test]
    fn webhook_status_fora_de_4xx_5xx_vira_500_fixo() {
        for st in [0_u16, 100, 302, 600, 999] {
            let (e, _) = erro_do_webhook(st, &json!({}));
            assert_eq!(
                (e.status, e.codigo.as_str()),
                (500, "servidor.interno"),
                "{st}"
            );
        }
    }

    #[test]
    fn acoes_de_aprovacao_valem_no_c6() {
        use nucleo_agenda::c6::repositorio::ACOES_APROVACAO_SCRIPT_N3;
        assert!(ACOES_APROVACAO_SCRIPT_N3.contains(&ACAO_APROVAR_SCRIPT));
        assert!(ACOES_APROVACAO_SCRIPT_N3.contains(&ACAO_APROVAR_ROTINA));
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn alvo_da_regra_de_saida_nao_leva_o_segredo() {
        let corpo = Bytes::from(
            json!({
                "nome": "Saída",
                "acao_tipo": "webhook_saida",
                "acao_config": { "url": "https://exemplo.invalid/g", "segredo": "s".repeat(20) },
                "desafio_id": "d-1",
            })
            .to_string(),
        );
        let p = separar_corpo_regra(&corpo).unwrap();
        assert_eq!(p.desafio_id.as_deref(), Some("d-1"));
        assert!(p.entrada.get("desafio_id").is_none());
        assert_eq!(p.entrada["acao_config"]["segredo"], json!("s".repeat(20)));
        assert!(p.alvo_regra["acao_config"].get("segredo").is_none());
        assert_eq!(p.alvo_regra["acao_config"]["segredo_definido"], json!(true));
        assert!(!p.alvo_regra.to_string().contains(&"s".repeat(20)));
    }

    #[test]
    fn config_de_saida_conferida_antes_da_prova() {
        assert!(conferir_config_saida(&json!({ "url": "https://exemplo.com/g" })).is_ok());
        assert!(conferir_config_saida(&json!({})).is_err());
        assert!(conferir_config_saida(&json!({ "url": "https://exemplo.com:8443/g" })).is_err());
        assert!(conferir_config_saida(&json!({ "url": "http://localhost/g" })).is_err());
        assert!(
            conferir_config_saida(&json!({ "url": "https://exemplo.com/g", "segredo": "curto" }))
                .is_err()
        );
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn bf16_cursor_execucao_valido_e_invalido() {
        let (ts, id) = parsear_cursor_execucao("1700000000:agexec_log_0001").unwrap();
        assert_eq!(ts, 1_700_000_000);
        assert_eq!(id, "agexec_log_0001");
        assert!(parsear_cursor_execucao("sem-dois-pontos").is_err());
        assert!(parsear_cursor_execucao("abc:agexec_log_0001").is_err());
        assert!(parsear_cursor_execucao("1700000000:").is_err());
        assert!(parsear_cursor_execucao("1700000000:a b").is_err());
    }

    #[tokio::test]
    async fn fila_pendencias_serializa_e_coalesce_por_area() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let fila = Arc::new(super::FilaPendenciasArea::default());
        let ativas = Arc::new(AtomicUsize::new(0));
        let pico_concorrencia = Arc::new(AtomicUsize::new(0));
        let total_execucoes = Arc::new(AtomicUsize::new(0));

        // 5 pedidos simultâneos: apenas o primeiro sobe o worker; os outros 4 marcam pendente e
        // coalescem em no máximo 2 passadas sequenciais (nunca em paralelo).
        assert!(fila.pedir());
        for _ in 0..4 {
            assert!(!fila.pedir());
        }

        let f_cl = Arc::clone(&fila);
        let at_cl = Arc::clone(&ativas);
        let pico_cl = Arc::clone(&pico_concorrencia);
        let tot_cl = Arc::clone(&total_execucoes);
        super::drenar_fila_pendencias(
            f_cl,
            || true,
            move || {
                let at = Arc::clone(&at_cl);
                let pico = Arc::clone(&pico_cl);
                let tot = Arc::clone(&tot_cl);
                async move {
                    let cur = at.fetch_add(1, Ordering::SeqCst) + 1;
                    pico.fetch_max(cur, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
                    tot.fetch_add(1, Ordering::SeqCst);
                    at.fetch_sub(1, Ordering::SeqCst);
                }
            },
        )
        .await;

        assert_eq!(pico_concorrencia.load(Ordering::SeqCst), 1);
        assert_eq!(total_execucoes.load(Ordering::SeqCst), 2);
        // Após encerrar o dreno, novo pedido volta a iniciar normalmente.
        assert!(fila.pedir());
        assert!(!fila.concluir_passada(true));
    }
}
