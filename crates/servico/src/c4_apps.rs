//! I-2d: C4 administração de apps, atalhos e publicados.
//!
//! Liga as rotas do esqueleto da fatia zero ao `RepositorioC4` (`nucleo.c4`), sem acrescentar nem
//! tirar caminho (PLANO-I2 §3.3): o conjunto (método, caminho) de `rotas()` é igual a `ROTAS`.
//! Configuração só em `ConfigC4Apps`; repositório só por `nucleo.c4`, nunca `aplicar_esquema_*`.
//!
//! ## O que está ligado e o que segue em 501
//!
//! Ligadas: `GET /apps/manifestos`, `GET /apps/{app}`, `GET /apps/{app}/publicacoes`,
//! `GET /apps/{app}/chaves` (só nomes e estado, nunca valor), os quatro de `/apps/atalhos*`,
//! `GET|POST /publicados` (o `POST` nos modos `aovivo` e `foto`; a cópia da foto e o servidor de
//! conteúdo, que serve a cópia e a pasta do ao vivo, estão em `c4_estatico`, E1), `PATCH|DELETE /publicados/{slug}`,
//! `POST /publicados/{slug}/bilhete` e, com Nível 3 (Z7, PLANO-Z N4; T5),
//! `POST /apps/{app}/publicar` (manifesto v1 confinado via `openat2`, chaves obrigatórias,
//! persistência C4 + sincronização atômica de `app_timer` selados no C6; unidade/pacotes do
//! ajudante seguem marcados como `"unidade": "sem_ajudante"`), `POST /apps/{app}/parar`
//! (também suspende `app_timer` no C6), `PUT /apps/{app}/acessos` (só `pessoas`),
//! `POST /publicados/{slug}/liberar` e `PUT|DELETE /publicados/{slug}/dominio`.
//!
//! **Nível 3 (Z7):** toda rota que o caderno marca com `CM-27` chama
//! `i2_comum::exigir_nivel3` com a ação e o `alvo` montados AQUI (o `desafio_id` vem no corpo e
//! nunca entra no alvo). Tudo que pode falhar barato (corpo, slug, existência, campo em `501`)
//! é conferido antes, para a recusa não queimar a confirmação. Rota cujo efeito ainda não roda
//! responde `501` ANTES de pedir ou gastar a prova (padrão do c5 e do c11): quem não vai ser
//! atendido não queima a Passkey. A idempotência
//! (`i2_comum::com_idempotencia`) embrulha a prova: o replay da mesma chave e do mesmo corpo
//! devolve a resposta guardada sem pedir confirmação nova (a prova já foi gasta pelo pedido
//! original). Ações e alvos:
//!
//! | Rota | `acao` | `alvo` |
//! |---|---|---|
//! | `POST /apps/{app}/publicar` | `apps.publicar` | `{ app }` |
//! | `POST /apps/{app}/parar` | `apps.parar` | `{ app }` |
//! | `POST /apps/{app}/apagar/preparar` | `apps.apagar.preparar` | `{ app, apagar_dados }` |
//! | `DELETE /apps/{app}` | `apps.apagar` | `{ app, apagar_dados }` |
//! | `PUT /apps/{app}/acessos` | `apps.acessos` | `{ app, pessoas: [{ pessoa, papel_app, papel_custom }] }` |
//! | `POST /apps/{app}/chaves` | `apps.chaves.gravar` | `{ app, nome }` (nunca o valor) |
//! | `DELETE /apps/{app}/chaves/{nome}` | `apps.chaves.remover` | `{ app, nome }` |
//! | `POST /publicados/{slug}/liberar` | `publicados.liberar` | `{ publicado, config_hash_sha256 }` |
//! | `PUT /publicados/{slug}/dominio` | `publicados.dominio.definir` | `{ publicado, dominio }` |
//! | `DELETE /publicados/{slug}/dominio` | `publicados.dominio.remover` | `{ publicado }` |
//! | `DELETE /publicados/{slug}` | `publicados.remover` | `{ publicado }` |
//!
//! Domínio: o dono sem `desafio_id` muda e o publicado fica pendente de `liberar` (`PUB-15`);
//! com `desafio_id`, ou quem não é dono, passa pelo Nível 3 (só administrador) e grava a
//! aprovação. Remover publicado: Nível 3 só se ele é `publico` ou tem domínio próprio.
//!
//! Seguem em `501 servidor.nao_ligado`:
//! - **dependem do `ajudante`** (unidade, pacotes, cópia `v<N>`, cofre HKDF e republicação):
//!   `apagar/preparar`, `DELETE /apps/{app}` e `POST`/`DELETE /apps/{app}/chaves*`
//!   conferem quem pede, o corpo e o alvo e respondem `501` **antes** do Nível 3 (A2: a prova
//!   não é pedida nem gasta; a ação e o alvo da tabela valem quando o ajudante ligar e a prova
//!   entrar depois do `501`, no lugar dele); `GET /apps/{app}/registros` segue no
//!   `nao_ligado`.
//! - `POST /publicados/{slug}/republicar` troca a cópia (`foto`) com CAS por `etag`
//!   (`substituir_foto_publicado`) e apaga a antiga depois do commit; `aovivo` responde
//!   `422 publicado.republicar_so_foto` e `docker`/`porta` `501` com
//!   `detalhes.motivo = "publicado.modo_exige_ajudante"`.
//! - `POST /publicados/{slug}/ligar` liga e desliga página (`foto` e `aovivo`) com CAS por
//!   `etag` (`alternar_ligado_publicado`); `docker`/`porta` respondem `501` com
//!   `detalhes.motivo = "publicado.modo_exige_ajudante"`, antes da prova.
//!   `apagar/preparar` fica junto do passo 2: um código que nada consegue consumir não serve;
//! - `publicar` e `parar` fecham a camada do núcleo (manifesto v1, histórico de publicações,
//!   chaves obrigatórias, sincronia/suspensão atômica de `app_timer` no C6, revogação de sessões
//!   e bilhetes), mas ainda não sobem nem param a unidade systemd do app (`"unidade": "sem_ajudante"`);
//! - em `PUT /apps/{app}/acessos`, `acesso_padrao` e `palco_liberado` (sem função no
//!   repositório); no `POST /publicados`, os modos `docker` e `porta`; no `PATCH`,
//!   `porta_local` e `hibernar_inativo` (mexem em processo; `titulo` e `descricao` saíram na A3,
//!   no mesmo CAS por `atualizar_publicado_com_textos`); no `DELETE /publicados/{slug}`,
//!   os modos `docker` e `porta` (o container ou a porta tem de ser desligado antes).
//!
//! Sem Nível 3, nenhuma rota daqui grava aprovação `PUB-15`: visibilidade `senha`/`publico` fica
//! `pendente_liberacao` até o `liberar` (C4-30). `PATCH` de um publicado já liberado volta a
//! ficar pendente quando muda a configuração (`config_hash`); mudança que deixa o hash igual
//! mantém a liberação, e o domínio próprio mantido não passa por DNS (C4 da Z12b).
//!
//! Toda mutação que grava evento no `eventos_outbox` chama `i2_manutencao::cutucar_dreno`
//! depois do commit; o dreno é o central (Z3). `manutencao` daqui só poda `apps_avisos_nonces`
//! vencidos (PLANO-Z K3).
//!
//! ## Assinaturas usadas (`crates/subir/src/c4/repositorio.rs`, sobre `10c4446`)
//!
//! - `:2391` `obter_hospedagem_config(&self) -> Result<Option<HospedagemConfigLinha>, ErroC4>`
//! - `:2689` `obter_app(&self, slug: &str) -> Result<Option<AppHospedadoLinha>, ErroC4>`
//! - `:3428` `listar_publicacoes_app(&self, app_slug: &str, limite: i64) -> Result<Vec<PublicacaoAppLinha>, ErroC4>`
//! - `:3766` `resolver_acesso_app_efetivo(&self, app_slug: &str, pessoa: &str) -> Result<String, ErroC4>`
//! - `:3788` `salvar_atalho(&self, id, &EntradaAtalhoApp, icone_rel: Option<&str>, ordem: i64,
//!   criado_por, &DominiosHospedagemValidados, Option<&[IpAddr]>, agora) -> Result<AtalhoAppLinha, ErroC4>`
//! - `:3881` `listar_atalhos(&self) -> Result<Vec<AtalhoAppLinha>, ErroC4>`
//! - `:3892` `remover_atalho(&self, id: &str) -> Result<bool, ErroC4>`
//! - `:4366` `emitir_bilhete(&self, &EntradaEmitirBilhete, agora) -> Result<BilhetePersistidoEmitido, ErroC4>`
//! - `:6468` `criar_publicado(&self, &EntradaCriarPublicado, agora) -> Result<PublicadoLinha, ErroC4>`
//! - `:6728` `obter_publicado(&self, slug: &str) -> Result<Option<PublicadoLinha>, ErroC4>`
//! - `:6812` `atualizar_publicado(&self, slug, &AlteracaoPublicado, agora) -> Result<PublicadoLinha, ErroC4>`
//! - Z7 (sobre `b47c2b6`): `:3474` `parar_app(&self, &str, &str, i64) -> Result<ResultadoRevogacaoLote, ErroC4>`,
//!   `:3602` `definir_acesso_app_pessoa(&self, &str, &str, PapelBaseApp, Option<&str>, &str, i64)`,
//!   `:6494` `podar_nonces_avisos_expirados(&self, i64, u32) -> Result<u64, ErroC4>`,
//!   `:6788` `liberar_publicado_pub15(&self, &str, &str, &str, i64) -> Result<PublicadoLinha, ErroC4>`,
//!   `:7106` `remover_publicado(&self, &str, &str, i64) -> Result<bool, ErroC4>` (auditoria depois
//!   do commit), `:7641` `registrar_auditoria(&self, &str, &str, &str, &str, &str, i64)`
//! - `:2381` `nucleo(&self) -> &SqlitePool` (leituras tipadas sem função própria no repositório:
//!   lista de `apps_hospedados`, `apps_manuais`, `publicados`, nomes em `chaves_cofre` e
//!   `auth_contas.escopo_acesso`; só `SELECT`, como `apps.rs::carregar_app_manual`)
//! - `dominios_e_proxy.rs:508` `validar_dominios_hospedagem(&ConfiguracaoDominiosHospedagem, &[String])`
//! - `fundacao/src/ssrf.rs:267` `validar_url_sintaxe(&str) -> Result<UrlValidada, Recusa>`
//! - `servico`: `areas::ServicoAreas::autorizar_ativa` (`areas.rs:1201`), `eh_membro_sync` (`:868`),
//!   `caminho_area_sync` (`:905`); `sessao_web::derivar` (`:133`); `comandos::{verificar,salvar}_idempotencia_http`
//!   (`comandos.rs:42`, `:74`); `banco::epoca_seguranca_global` (`banco.rs:2172`).
//!
//! ## Contrato
//!
//! Fonte: `operacao/nucleo-novo-20261127/cadernos/CADERNO-4-*.md` (linha da tabela de rotas em
//! "fonte"). "Na zero" diz o que o filtro exige hoje (`login` ou `público`); a permissão fina, a
//! entrada e a saída são as do caderno, resumidas. Todo erro sai no formato único S-44.
//! Toda mutação exige `X-Nucleo-Acao: 1` (`i2_comum::exigir_acao`), salvo as públicas.
//!
//! | Método | Caminho | Na zero | Permissão (caderno) | Entrada → saída (caderno) | Fonte |
//! |---|---|---|---|---|---|
//! | GET | `/api/v1/apps/manifestos` | login | administrador + tipo_ator == pessoa | Lista descoberta de nucleo-app.json nas áreas, versões publicadas, pasta_ausente e apps_manuais (APP-45). 403. | C4:275 |
//! | GET | `/api/v1/apps/{app}` | login | Autorizado no app (*extensão aditiva explícita à allowlist C3-18.1 para so_apps restrita a slug autorizado em pessoas_apps_acesso, C4-12.4*… | Metadados seguros, estado, última publicação, ferramentas MCP disponíveis para o papel (omitidas p/ so_apps; zero segredos). 403, 404. | C4:276 |
//! | DELETE | `/api/v1/apps/{app}` | login | administrador + tipo_ator == pessoa + aparelho admin + novo Nível 3, Idempotency-Key | { confirmacao_codigo, confirmar_slug, apagar_dados } → remove app e seus app_timer no CADERNO-6 (30 d retenção ou remoção definitiva; nunca apaga código na área). 200, 400, 403, 409, 410. | C4:281 |
//! | POST | `/api/v1/apps/{app}/publicar` | login | administrador + tipo_ator == pessoa + aparelho admin + Nível 3, Idempotency-Key | Executa C4-15 (manifesto, chaves, pacotes via ajudante, cópia v<N>, saúde ≤ 60 s, sincronia app_timer no CADERNO-6, rollback automático). 202, 400, 403, 409. | C4:277 |
//! | POST | `/api/v1/apps/{app}/parar` | login | administrador + tipo_ator == pessoa + aparelho admin + Nível 3, Idempotency-Key | Para unidade via ajudante, suspende app_timer no CADERNO-6, derruba sessões/WS em ≤ 2 s, preserva dados e chaves (C4-16.1). 200, 403, 404. | C4:279 |
//! | POST | `/api/v1/apps/{app}/apagar/preparar` | login | administrador + tipo_ator == pessoa + aparelho admin + Nível 3, Idempotency-Key | { apagar_dados: bool } → gera código confirmação TTL 15 min + resumo de impacto (C4-16.2). 200, 403, 404. | C4:280 |
//! | PUT | `/api/v1/apps/{app}/acessos` | login | administrador + tipo_ator == pessoa + aparelho admin + Nível 3, Idempotency-Key | { acesso_padrao?, palco_liberado?, pessoas?: [{ pessoa, papel_app }] } → atualiza pessoas_apps_acesso (triggers limpam apps_papeis_pessoa órfãos) e derruba acessos revogados ≤ 2 s. 200, 400, 403, 404. | C4:282 |
//! | GET | `/api/v1/apps/{app}/publicacoes` | login | administrador + tipo_ator == pessoa | Histórico de publicações, estado atual, chaves faltantes (só nomes) e cauda sanitizada (APP-44). 403, 404. | C4:278 |
//! | GET | `/api/v1/apps/{app}/registros` | login | administrador + tipo_ator == pessoa | ?linhas=200 (1..=2000) → logs recentes redigidos (C5-42.4) com sinais_texto (M-73). 403, 404. | C4:284 |
//! | GET | `/api/v1/apps/{app}/chaves` | login | GET: administrador + pessoa; POST/DELETE: + aparelho admin + Nível 3 + tela segura CM-43.2 | Apenas nomes declarados em manifesto.chaves; grava em chaves_cofre HKDF (zero valores em GET); republica app. 200, 400, 403, 404. | C4:283 |
//! | POST | `/api/v1/apps/{app}/chaves` | login | GET: administrador + pessoa; POST/DELETE: + aparelho admin + Nível 3 + tela segura CM-43.2 | Apenas nomes declarados em manifesto.chaves; grava em chaves_cofre HKDF (zero valores em GET); republica app. 200, 400, 403, 404. | C4:283 |
//! | DELETE | `/api/v1/apps/{app}/chaves/{nome}` | login | GET: administrador + pessoa; POST/DELETE: + aparelho admin + Nível 3 + tela segura CM-43.2 | Apenas nomes declarados em manifesto.chaves; grava em chaves_cofre HKDF (zero valores em GET); republica app. 200, 400, 403, 404. | C4:283 |
//! | GET | `/api/v1/apps/atalhos` | login | Autorizado no app (*extensão aditiva explícita à allowlist C3-18.1 para so_apps restrita a slug autorizado em pessoas_apps_acesso, C4-12.4*… | Metadados seguros, estado, última publicação, ferramentas MCP disponíveis para o papel (omitidas p/ so_apps; zero segredos). 403, 404. | C4:276 |
//! | POST | `/api/v1/apps/atalhos` | login | GET: autenticada (so_apps → 403); mutações: administrador + pessoa, Idempotency-Key | Gerencia até 100 atalhos (APP-05), validando R12/W-2. 200, 201, 400, 403, 422. | C4:287 |
//! | PATCH | `/api/v1/apps/atalhos/{id}` | login | GET: autenticada (so_apps → 403); mutações: administrador + pessoa, Idempotency-Key | Gerencia até 100 atalhos (APP-05), validando R12/W-2. 200, 201, 400, 403, 422. | C4:287 |
//! | DELETE | `/api/v1/apps/atalhos/{id}` | login | GET: autenticada (so_apps → 403); mutações: administrador + pessoa, Idempotency-Key | Gerencia até 100 atalhos (APP-05), validando R12/W-2. 200, 201, 400, 403, 422. | C4:287 |
//! | GET | `/api/v1/publicados` | login | Autenticada escopo_acesso == completo (so_apps → 403) | Lista publicados (incl. estado, visibilidade [time exibido como "equipe" em W-63, senha, publico], pendente_liberacao, origem_alterada, dominio_proprio, acessos_total, erro_sanitizado PUB-19; zero senha_hash). 403. | C4:466 |
//! | POST | `/api/v1/publicados` | login | escopo_acesso == completo + acesso escrita/leitura na área (Nível 3 se admin já liberar publico/senha/dominio, ou em modo == 'porta' com pu… | { slug, titulo, descricao?, modo: "foto"/"aovivo"/"docker"/"porta", area_id, origem_rel, arquivos_permitidos?, porta_local?, confirmar_servico_proprio_ou_publico?, visibilidade, senha?, hibernar_inativo? } → 201 { ok, p… | C4:467 |
//! | PATCH | `/api/v1/publicados/{slug}` | login | Dono ou administrador (Nível 3 se admin liberar mudança externa; em modo == 'porta' com publico/senha, exige Nível 3 + confirmar_servico_pr… | Altera titulo, descricao, visibilidade, senha, arquivos_permitidos, porta_local (em porta, validando C4-28.6), confirmar_servico_proprio_ou_publico (em porta com publico/senha, 422 publicado.confirmacao_servico_obrigato… | C4:468 |
//! | DELETE | `/api/v1/publicados/{slug}` | login | Dono ou administrador (+ Nível 3 se docker com dados ou publico/dominio), Idempotency-Key | { confirmar_slug, apagar_volume? } → remove publicado, derruba sessões ≤ 2 s, nunca apaga arquivos originais da área (PUB-07/PUB-12). 200, 403, 404. | C4:474 |
//! | POST | `/api/v1/publicados/{slug}/bilhete` | login | tipo_ator == pessoa, escopo_acesso == completo (so_apps → 403), Idempotency-Key | { caminho_relativo? } → 200 { ok, bilhete, host_destino, url_lancador, url_troca, expira_em } (no-store). 400, 401, 403, 404. | C4:149 |
//! | POST | `/api/v1/publicados/{slug}/liberar` | login | administrador + tipo_ator == pessoa + aparelho admin + Nível 3 (CM-27), Idempotency-Key | { config_hash_sha256 } → grava aprovação exata PUB-15 (409 se configuração mudou entre leitura e aprovação). 200, 403, 404, 409. | C4:471 |
//! | POST | `/api/v1/publicados/{slug}/ligar` | login | Dono ou administrador, Idempotency-Key | Liga (docker start, ativa página ou sonda 127.0.0.1:<porta_local> em porta antes de ativar — 503 publicado.upstream_indisponivel se indisponível) ou desliga (docker stop ou tira link/rota do ar derrubando sessões ≤ 2 s,… | C4:470 |
//! | POST | `/api/v1/publicados/{slug}/republicar` | login | Dono ou administrador, Idempotency-Key | Reatualiza snapshot foto a partir da origem (≤ 200 itens / 50 MiB), zera origem_alterada, mantém senha atual se não informada (PUB-03/PUB-06). 200, 403, 404, 413. | C4:469 |
//! | PUT | `/api/v1/publicados/{slug}/dominio` | login | Dono (fica pendente PUB-15) ou administrador + Nível 3, Idempotency-Key | { dominio } → valida exclusividade, não colisão interna e DNS/TLS anti-SSRF (R12, C4-31). 200, 400, 403, 409. | C4:472 |
//! | DELETE | `/api/v1/publicados/{slug}/dominio` | login | Dono ou administrador + Nível 3, Idempotency-Key | Remove domínio próprio e certificado associado. 200, 403, 404. | C4:473 |

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use base64::Engine as _;
use nucleo_agenda::c6::execucao::{
    hash_exec_sha256_c6, selo_hmac_c6, validar_args_argv, validar_chave_env_nao_secreto,
    validar_env_nao_secreto, validar_executavel_argv,
};
use nucleo_agenda::c6::fontes_e_bastidores::{QuandoAgenda, validar_slug_agenda};
use nucleo_agenda::c6::redacao::{RedatorSegredos, detectar_sinais_m73, remover_controles_e_ansi};
use nucleo_agenda::c6::repositorio::{
    ProvaPublicacaoAppC6, SpecAppTimerPublicacaoC6, calcular_proximo_disparo_cron,
};
use nucleo_fundacao::Recusa;
use nucleo_fundacao::confinado::openat2_confinado;
use nucleo_subir::c4::ciclo_vida_e_ponte::{
    EntradaAtalhoApp, TipoAtalhoApp, escopo_cofre_app, planejar_sincronizacao_timers_app,
};
use nucleo_subir::c4::dominios_e_proxy::{
    BILHETE_TTL_PADRAO_S, ConfiguracaoDominiosHospedagem, DominiosHospedagemValidados,
    TipoAlvoBilhete, validar_dominios_hospedagem_com, validar_hospedagem_por_caminho,
};
use nucleo_subir::c4::manifesto_e_acesso::{
    ChaveDeclaradaApp, MAX_MANIFESTO_APP_BYTES, ManifestoApp, PapelBaseApp,
    parsear_e_validar_manifesto_app,
};
use nucleo_subir::c4::publicados::{
    AOVIVO_PASTA_INTEIRA, MAX_ITENS_FOTO, MAX_TAMANHO_FOTO_BYTES, ModoPublicado, PRINCIPAL_AOVIVO,
    TextosPublicado, VisibilidadePublicado, validar_origem_aovivo, validar_textos_publicado,
};
use nucleo_subir::c4::repositorio::{
    AlteracaoPublicado, AppHospedadoLinha, AppManualLinha, AtalhoAppLinha,
    ERRO_PUBLICADO_ETAG_CONFLITO, ERRO_PUBLICADO_EXIGE_CONFIRMACAO_HUMANA, EntradaAppHospedado,
    EntradaCriarPublicado, EntradaEmitirBilhete, EntradaHospedagemConfig,
    EntradaIniciarPublicacaoApp, HospedagemConfigLinha, OrigemBilhete, PublicacaoAppLinha,
    PublicadoLinha, RestricaoRemocaoPublicado,
};
use nucleo_subir::c4::{ERRO_ACESSO_SOMENTE_APPS, ERRO_PUBLICADO_REPUBLICAR_SO_FOTO};
#[cfg(unix)]
use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, fchmod, mkdirat, openat};
#[cfg(unix)]
use rustix::io::Errno;
use serde::Deserialize;
use serde_json::{Value, json};
#[cfg(unix)]
use std::os::fd::AsRawFd as _;
use zeroize::Zeroizing;

use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::i2_comum::{
    CODIGO_NAO_LIGADO, ComRegra, ProvaUsada, com_idempotencia, erro_c4, erro_c6, exigir_acao,
    exigir_admin_pessoa, exigir_chave_idempotencia, exigir_humano, exigir_nivel3, json_corpo,
};
use crate::nucleo::NucleoDominio;
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, comandos, util};

const MAX_ICONE_APP_BYTES: usize = 256 * 1024;
const BIBLIOTECA_JSON_EMBUTIDA: &str = include_str!("../../../catalogo/biblioteca.json");
const URL_BIBLIOTECA_PADRAO: &str = "https://corppane.com/api/biblioteca";
const TTL_CACHE_BIBLIOTECA_S: u64 = 300;
const MAX_BIBLIOTECA_REMOTA_BYTES: usize = 512 * 1024;
const TIMEOUT_BIBLIOTECA_REMOTA_MS: u64 = 4_000;

static CACHE_BIBLIOTECA_REMOTA: OnceLock<tokio::sync::RwLock<Option<(Instant, Value)>>> =
    OnceLock::new();
static CONECTOR_TLS_BIBLIOTECA: OnceLock<crate::nucleo::estado::ConectorTlsPinado> =
    OnceLock::new();

#[derive(Deserialize, Default)]
struct QueryBiblioteca {
    #[serde(default)]
    atualizar: Option<bool>,
}

fn cache_biblioteca() -> &'static tokio::sync::RwLock<Option<(Instant, Value)>> {
    CACHE_BIBLIOTECA_REMOTA.get_or_init(|| tokio::sync::RwLock::new(None))
}

fn conector_tls_biblioteca() -> &'static crate::nucleo::estado::ConectorTlsPinado {
    CONECTOR_TLS_BIBLIOTECA.get_or_init(crate::nucleo::estado::ConectorTlsPinado::sistema)
}

fn url_biblioteca_remota() -> Option<String> {
    match std::env::var("ORQ_BIBLIOTECA_URL") {
        Ok(v) => {
            let t = v.trim();
            if t.is_empty()
                || t.eq_ignore_ascii_case("offline")
                || t.eq_ignore_ascii_case("embutida")
            {
                None
            } else {
                Some(t.to_owned())
            }
        }
        Err(_) => Some(URL_BIBLIOTECA_PADRAO.to_owned()),
    }
}

async fn carregar_catalogo_biblioteca(forcar_atualizar: bool) -> (Value, &'static str) {
    let cache = cache_biblioteca();
    let ttl = Duration::from_secs(TTL_CACHE_BIBLIOTECA_S);
    if !forcar_atualizar {
        let guarda = cache.read().await;
        if let Some((quando, valor)) = guarda.as_ref()
            && quando.elapsed() < ttl
        {
            return (valor.clone(), "corppane.com (cache)");
        }
    }

    if let Some(url) = url_biblioteca_remota() {
        let opc = nucleo_fundacao::ssrf::OpcoesBuscaHttp {
            max_redirects: 2,
            max_bytes: MAX_BIBLIOTECA_REMOTA_BYTES,
            timeout_ms: TIMEOUT_BIBLIOTECA_REMOTA_MS,
            accept: "application/json".to_owned(),
            user_agent: "CorpPane-Biblioteca/1.0".to_owned(),
        };
        if let Ok(resp) = nucleo_fundacao::ssrf::buscar_http_seguro_com(
            &url,
            &opc,
            &nucleo_fundacao::ssrf::ResolvedorSistema,
            conector_tls_biblioteca(),
        )
        .await
            && resp.status == 200
            && let Ok(val) = serde_json::from_slice::<Value>(&resp.corpo)
            && val
                .get("itens")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
        {
            let mut guarda = cache.write().await;
            *guarda = Some((Instant::now(), val.clone()));
            return (val, "corppane.com");
        }
    }

    {
        let guarda = cache.read().await;
        if let Some((_, valor)) = guarda.as_ref() {
            return (valor.clone(), "corppane.com (cache)");
        }
    }

    let embutido = serde_json::from_str::<Value>(BIBLIOTECA_JSON_EMBUTIDA)
        .unwrap_or_else(|_| json!({ "versao_catalogo": 1, "itens": [] }));
    (embutido, "embutida")
}

/// Rotas `/api/v1` desta fatia (método, caminho), na mesma ordem do bloco I-2d de `api_v1::ROTAS`.
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/apps/manifestos"),
    ("GET", "/api/v1/apps/{app}"),
    ("GET", "/api/v1/apps/{app}/icone"),
    ("DELETE", "/api/v1/apps/{app}"),
    ("POST", "/api/v1/apps/{app}/publicar"),
    ("POST", "/api/v1/apps/{app}/parar"),
    ("POST", "/api/v1/apps/{app}/apagar/preparar"),
    ("PUT", "/api/v1/apps/{app}/acessos"),
    ("GET", "/api/v1/apps/{app}/publicacoes"),
    ("GET", "/api/v1/apps/{app}/registros"),
    ("GET", "/api/v1/apps/{app}/chaves"),
    ("POST", "/api/v1/apps/{app}/chaves"),
    ("DELETE", "/api/v1/apps/{app}/chaves/{nome}"),
    ("GET", "/api/v1/apps/atalhos"),
    ("POST", "/api/v1/apps/atalhos"),
    ("PATCH", "/api/v1/apps/atalhos/{id}"),
    ("DELETE", "/api/v1/apps/atalhos/{id}"),
    ("GET", "/api/v1/biblioteca"),
    ("GET", "/api/v1/publicados"),
    ("POST", "/api/v1/publicados"),
    ("PATCH", "/api/v1/publicados/{slug}"),
    ("DELETE", "/api/v1/publicados/{slug}"),
    ("POST", "/api/v1/publicados/{slug}/bilhete"),
    ("POST", "/api/v1/publicados/{slug}/liberar"),
    ("POST", "/api/v1/publicados/{slug}/ligar"),
    ("POST", "/api/v1/publicados/{slug}/republicar"),
    ("PUT", "/api/v1/publicados/{slug}/dominio"),
    ("DELETE", "/api/v1/publicados/{slug}/dominio"),
];

/// Subconjunto de [`ROTAS`] em que o filtro não exige login (a fatia autentica por conta própria).
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[];

/// Sub-roteador da fatia, juntado em `api_v1::rotas()`. Os `nao_ligado` restantes estão
/// explicados no topo do arquivo.
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/apps/manifestos", get(listar_manifestos))
        .route("/api/v1/apps/{app}", get(obter_app).delete(apagar_app))
        .route("/api/v1/apps/{app}/icone", get(obter_icone_app))
        .route("/api/v1/apps/{app}/publicar", post(publicar_app))
        .route("/api/v1/apps/{app}/parar", post(parar_app))
        .route(
            "/api/v1/apps/{app}/apagar/preparar",
            post(preparar_apagar_app),
        )
        .route("/api/v1/apps/{app}/acessos", put(definir_acessos_app))
        .route("/api/v1/apps/{app}/publicacoes", get(listar_publicacoes))
        .route("/api/v1/apps/{app}/registros", get(listar_registros_app))
        .route(
            "/api/v1/apps/{app}/chaves",
            get(listar_chaves_app).post(gravar_chave_app),
        )
        .route(
            "/api/v1/apps/{app}/chaves/{nome}",
            delete(remover_chave_app),
        )
        .route(
            "/api/v1/apps/atalhos",
            get(listar_atalhos).post(criar_atalho),
        )
        .route(
            "/api/v1/apps/atalhos/{id}",
            patch(alterar_atalho).delete(remover_atalho),
        )
        .route("/api/v1/biblioteca", get(listar_biblioteca))
        .route(
            "/api/v1/publicados",
            get(listar_publicados).post(criar_publicado),
        )
        .route(
            "/api/v1/publicados/{slug}",
            patch(alterar_publicado).delete(remover_publicado),
        )
        .route(
            "/api/v1/publicados/{slug}/bilhete",
            post(emitir_bilhete_publicado),
        )
        .route("/api/v1/publicados/{slug}/liberar", post(liberar_publicado))
        .route("/api/v1/publicados/{slug}/ligar", post(ligar_publicado))
        .route(
            "/api/v1/publicados/{slug}/republicar",
            post(republicar_publicado),
        )
        .route(
            "/api/v1/publicados/{slug}/dominio",
            put(definir_dominio_publicado).delete(remover_dominio_publicado),
        )
}

/// Configuração da fatia (`[cadernos.c4_apps]`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigC4Apps {
    /// Desliga a cópia do `eventos_outbox` pelo dreno central (`i2_manutencao`, Z3; padrão:
    /// ligado). Este módulo não drena mais nada (PLANO-Z D1); o nome ficou pela config.
    #[serde(default)]
    pub sem_dreno_outbox: bool,
    /// Diretório raiz de dados privados dos apps hospedados (`<pasta_dados_apps>/<slug>`).
    /// Quando omitido, usa `<pasta_dados>/apps`.
    #[serde(default)]
    pub pasta_dados_apps: Option<PathBuf>,
}

/// Raízes de sistema/credenciais estaticamente proibidas para `pasta_dados_apps`.
/// Diferente de `config::caminho_raiz_proibido` (PS-A1 de áreas de usuário), NÃO consulta
/// `raizes_proibidas_extras`, pois no host real a própria `pasta_dados_apps` reside sob o
/// prefixo de dados do serviço protegido contra áreas de usuário.
const RAIZES_SISTEMA_PROIBIDAS_DADOS_APPS: &[&str] = &[
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/root",
    "/boot",
    "/var/run/docker.sock",
    "/run/docker.sock",
];

fn canonicalizar_ancestral_dados_apps(p: &Path) -> Option<PathBuf> {
    let mut atual = p.to_path_buf();
    let mut resto: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(c) = std::fs::canonicalize(&atual) {
            let mut out = c;
            for r in resto.iter().rev() {
                out.push(r);
            }
            return Some(out);
        }
        resto.push(atual.file_name()?.to_owned());
        if !atual.pop() {
            return None;
        }
    }
}

/// Valida o diretório raiz de dados privados dos apps (`<pasta_dados_apps>`), recusando raízes
/// de sistema, credenciais, `docker.sock`, `.config`, componentes trancados PS-A6 e symlinks
/// que escapem para áreas proibidas, sem colidir com `raizes_proibidas_extras` (PS-A1 de áreas).
pub(crate) fn validar_raiz_dados_apps(p: &Path) -> Result<PathBuf, String> {
    if p.as_os_str().is_empty() || !p.is_absolute() {
        return Err("pasta_dados_apps deve ser caminho absoluto não vazio.".to_owned());
    }
    let Some(lexico) = crate::config::normalizar_lexico(p) else {
        return Err("pasta_dados_apps não pode conter '..' nem caminho relativo.".to_owned());
    };
    let checar = |cand: &Path| -> bool {
        let s = cand.to_string_lossy();
        let t = s.trim_end_matches('/');
        if t.is_empty() || t == "/home" {
            return true;
        }
        for pref in RAIZES_SISTEMA_PROIBIDAS_DADOS_APPS {
            if t == *pref
                || t.starts_with(&format!("{pref}/"))
                || pref.starts_with(&format!("{t}/"))
            {
                return true;
            }
        }
        if t.contains("/.config/") || t.ends_with("/.config") || t.contains("docker.sock") {
            return true;
        }
        if let Some(resto) = t.strip_prefix("/home/")
            && !resto.is_empty()
            && !resto.contains('/')
        {
            return true;
        }
        let mut anterior: Option<String> = None;
        for c in cand.components() {
            if let std::path::Component::Normal(nome) = c {
                let nome = nome.to_string_lossy();
                if crate::config::componente_trancado(&nome, anterior.as_deref()) {
                    return true;
                }
                anterior = Some(nome.into_owned());
            }
        }
        false
    };
    if checar(&lexico) {
        return Err(
            "pasta_dados_apps recusada pela política de segurança (raiz de sistema ou credencial)."
                .to_owned(),
        );
    }
    let Some(real) = canonicalizar_ancestral_dados_apps(&lexico) else {
        return Err("pasta_dados_apps não pôde ter o ancestral verificado.".to_owned());
    };
    if checar(&real) {
        return Err(
            "pasta_dados_apps resolve para raiz de sistema ou credencial proibida.".to_owned(),
        );
    }
    Ok(real)
}

impl ConfigC4Apps {
    /// Conferência na subida (`Config::conferir`).
    pub fn conferir(&self) -> Result<(), String> {
        if let Some(ref p) = self.pasta_dados_apps {
            validar_raiz_dados_apps(p)?;
        }
        Ok(())
    }
}

/// Diretório raiz efetivo onde ficam os dados privados dos apps hospedados (`<raiz>/<slug>`).
pub(crate) fn pasta_dados_apps(srv: &Srv) -> PathBuf {
    srv.cfg
        .cadernos
        .c4_apps
        .pasta_dados_apps
        .clone()
        .unwrap_or_else(|| srv.cfg.pasta_dados.join("apps"))
}

/// Chamada uma vez, na primeira volta do laço `i2_manutencao`. Nada a fazer na subida.
pub(crate) async fn ao_subir(_srv: &Srv, _nucleo: &NucleoDominio) -> Result<(), Recusa> {
    Ok(())
}

/// Lote de cada chamada da poda de nonces (o repositório limita a 5.000).
const PODA_NONCES_LOTE: u32 = 5_000;
/// Chamadas por volta: até 20.000 nonces vencidos a cada 30 s, bem dentro do prazo de 10 s.
const PODA_NONCES_VOLTAS: usize = 4;

/// A cada 30 s (prazo de 10 s): poda `apps_avisos_nonces` vencidos (`C4-26.2`, PLANO-Z K3).
/// O dreno do `eventos_outbox` saiu daqui: é o central do `i2_manutencao` (Z3, D1).
/// Pública só para o teste de integração (`tests/z7_c4.rs`) chamar uma volta.
pub async fn manutencao(_srv: &Srv, nucleo: &NucleoDominio, agora_ms: i64) -> Vec<(String, u64)> {
    let agora = agora_ms / 1000;
    let mut total = 0u64;
    for _ in 0..PODA_NONCES_VOLTAS {
        match nucleo
            .c4
            .podar_nonces_avisos_expirados(agora, PODA_NONCES_LOTE)
            .await
        {
            Ok(n) => {
                total = total.saturating_add(n);
                if n < u64::from(PODA_NONCES_LOTE) {
                    break;
                }
            }
            Err(e) => {
                util::registrar(&format!(
                    "z7: poda de apps_avisos_nonces falhou ({})",
                    e.codigo
                ));
                break;
            }
        }
    }
    if total == 0 {
        Vec::new()
    } else {
        vec![("c4.nonces_avisos_podados".to_owned(), total)]
    }
}

// ------------------------------------------------------------ peças locais

const MAX_PUBLICACOES: i64 = 200;
const PRAZO_DNS: Duration = Duration::from_secs(5);
const SENHA_MIN: usize = 8;
const SENHA_MAX: usize = 256;

fn agora_s() -> i64 {
    util::agora_unix()
}

fn unix_para_iso(ts: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ts)
        .map(util::hora_de)
        .unwrap_or_else(|_| util::agora())
}

fn unix_ms_ou_s_para_iso(ts: i64) -> String {
    let secs = if ts.abs() >= 100_000_000_000 {
        ts / 1_000
    } else {
        ts
    };
    unix_para_iso(secs)
}

fn opt_iso(ts: Option<i64>) -> Value {
    ts.map_or(Value::Null, |t| Value::String(unix_para_iso(t)))
}

fn erro_sqlx(oque: &str, e: sqlx::Error) -> ErroApi {
    ErroApi::interno(&format!("i2d {oque}: {e}"))
}

fn nao_ligado_aqui(oque: &str) -> ErroApi {
    ErroApi::novo(
        501,
        CODIGO_NAO_LIGADO,
        &format!("{oque} ainda não está ligado no núcleo."),
        false,
    )
}

/// Resposta única de app inexistente ou sem acesso (mesmo status, código e corpo).
fn app_nao_encontrado() -> ErroApi {
    ErroApi::nao_encontrado("App não encontrado.")
}

fn somente_apps() -> ErroApi {
    ErroApi::novo(
        403,
        "acesso.somente_apps",
        "Conta só de apps não tem acesso a esta rota.",
        false,
    )
}

fn json_resp(status: StatusCode, v: Value) -> Response {
    (status, axum::Json(v)).into_response()
}

/// `escopo_acesso` e `estado` da conta em `auth_contas` (só leitura).
async fn conta(nucleo: &NucleoDominio, pessoa: &str) -> Result<Option<(String, String)>, ErroApi> {
    sqlx::query_as::<_, (String, String)>(
        "SELECT escopo_acesso, estado FROM auth_contas WHERE pessoa = ?1",
    )
    .bind(pessoa)
    .fetch_optional(nucleo.c4.nucleo())
    .await
    .map_err(|e| erro_sqlx("ler auth_contas", e))
}

/// `true` quando a conta é `so_apps`. Conta ausente ou inativa → `403` (fail-closed).
async fn eh_so_apps(nucleo: &NucleoDominio, pessoa: &str) -> Result<bool, ErroApi> {
    match conta(nucleo, pessoa).await? {
        Some((escopo, estado)) if estado == "ativa" => Ok(escopo == "so_apps"),
        _ => Err(ErroApi::proibido("Conta sem acesso ativo.")),
    }
}

/// Pessoa com `escopo_acesso == completo` (C4-34: `so_apps` → `403 acesso.somente_apps`).
async fn exigir_completo(nucleo: &NucleoDominio, ator: &Ator) -> Result<(), ErroApi> {
    if eh_so_apps(nucleo, &ator.pessoa).await? {
        return Err(somente_apps());
    }
    Ok(())
}

/// Aparelho de escopo `leitura` não muta (C3-13, `M-08`).
fn exigir_aparelho_que_muta(cred: &Credencial) -> Result<(), ErroApi> {
    if cred.escopo_aparelho.as_deref() == Some("leitura") {
        return Err(ErroApi::proibido(
            "Aparelho de leitura não pode fazer esta mudança.",
        ));
    }
    Ok(())
}

/// Slug de app ou publicado na forma do caderno (`[a-z0-9-]`, 1..=32), antes de ir ao banco.
fn slug_valido(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b.first() != Some(&b'-')
        && b.last() != Some(&b'-')
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn exigir_slug(s: &str) -> Result<String, ErroApi> {
    let s = s.trim().to_ascii_lowercase();
    if slug_valido(&s) {
        Ok(s)
    } else {
        Err(ErroApi::invalido("Slug inválido."))
    }
}

// ---- idempotência (como `apps.rs::salvar_fixados`, chave obrigatória)

struct Idem {
    chave: String,
    corpo_sha256: String,
    metodo: &'static str,
    rota: String,
}

/// Lê `Idempotency-Key` (obrigatória) e devolve a resposta gravada se o pedido for repetido.
fn idem_inicio(
    srv: &Srv,
    pessoa: &str,
    metodo: &'static str,
    rota: String,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> Result<(Idem, Option<Response>), ErroApi> {
    let chave = exigir_chave_idempotencia(cab)?;
    let corpo_sha256 = util::sha256_hex(corpo);
    let gravada =
        comandos::verificar_idempotencia_http(srv, pessoa, metodo, &rota, &chave, &corpo_sha256)?;
    let repetida = gravada.and_then(|(st, txt)| {
        let v = serde_json::from_str::<Value>(&txt).ok()?;
        let status = StatusCode::from_u16(st).unwrap_or(StatusCode::OK);
        Some(json_resp(status, v))
    });
    Ok((
        Idem {
            chave,
            corpo_sha256,
            metodo,
            rota,
        },
        repetida,
    ))
}

fn idem_fim(srv: &Srv, pessoa: &str, idem: &Idem, status: StatusCode, v: &Value) -> Response {
    comandos::salvar_idempotencia_http(
        srv,
        pessoa,
        idem.metodo,
        &idem.rota,
        &idem.chave,
        &idem.corpo_sha256,
        status.as_u16(),
        &v.to_string(),
    );
    json_resp(status, v.clone())
}

// ---- domínios da instalação

/// Domínios validados: `hospedagem_config` (C4-02) e, sem ela, `[apps]` da configuração.
async fn dominios(
    srv: &Srv,
    nucleo: &NucleoDominio,
) -> Result<DominiosHospedagemValidados, ErroApi> {
    let mut mesmo_site_aceito = false;
    let cfg = match nucleo.c4.obter_hospedagem_config().await.map_err(erro_c4)? {
        // Modo caminho: o host único vale como apps e publicados.
        Some(hc) if hc.host_hospedagem.is_some() => {
            return validar_hospedagem_por_caminho(
                &hc.dominio_portal,
                hc.host_hospedagem.as_deref().unwrap_or_default(),
                hc.mesmo_site_aceito == 1,
                &srv.cfg.cadernos.borda.hosts_webhook_normalizados(),
                &[],
            )
            .map_err(erro_c4);
        }
        Some(hc) => {
            // Opção gravada: reavalia com ela, senão a hospedagem irmã no mesmo eTLD+1
            // aceita pelo operador seria recusada aqui.
            mesmo_site_aceito = hc.mesmo_site_aceito == 1;
            ConfiguracaoDominiosHospedagem {
                dominio_portal: hc.dominio_portal,
                dominio_apps: hc.dominio_apps,
                dominio_publicados: Some(hc.dominio_publicados).filter(|d| !d.trim().is_empty()),
            }
        }
        None => {
            let (Some(portal), Some(apps)) = (
                srv.cfg.apps.dominio_portal.clone(),
                srv.cfg.apps.dominio_apps.clone(),
            ) else {
                return Err(ErroApi::novo(
                    503,
                    "hospedagem.nao_configurada",
                    "Domínios de hospedagem não configurados.",
                    false,
                ));
            };
            ConfiguracaoDominiosHospedagem {
                dominio_portal: portal,
                dominio_apps: apps,
                dominio_publicados: None,
            }
        }
    };
    validar_dominios_hospedagem_com(&cfg, &[], mesmo_site_aceito).map_err(erro_c4)
}

/// IPs do host de uma URL `https://` (guarda SSRF R12 do C4-19.1). Falha de DNS → lista vazia,
/// que o validador do C4 recusa.
async fn resolver_ips(destino: &str) -> Vec<IpAddr> {
    let Ok(url) = nucleo_fundacao::ssrf::validar_url_sintaxe(destino) else {
        return Vec::new();
    };
    let host = url
        .host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    match tokio::time::timeout(PRAZO_DNS, tokio::net::lookup_host((host.as_str(), 443))).await {
        Ok(Ok(it)) => it.map(|sa| sa.ip()).collect(),
        _ => Vec::new(),
    }
}

// ------------------------------------------------------------ apps (leitura)

fn json_lista(txt: &str) -> Value {
    serde_json::from_str::<Value>(txt).unwrap_or_else(|_| json!([]))
}

async fn ultima_publicacao(
    nucleo: &NucleoDominio,
    slug: &str,
) -> Result<Option<PublicacaoAppLinha>, ErroApi> {
    Ok(nucleo
        .c4
        .listar_publicacoes_app(slug, 1)
        .await
        .map_err(erro_c4)?
        .into_iter()
        .next())
}

fn publicacao_json(p: &PublicacaoAppLinha) -> Value {
    json!({
        "id": p.id,
        "versao_num": p.versao_num,
        "estado": p.estado,
        "manifesto_sha256": p.manifesto_sha256,
        "chaves_faltantes": json_lista(&p.chaves_faltantes_json),
        "iniciado_por": p.iniciado_por,
        "iniciado_em": unix_para_iso(p.iniciado_em),
        "concluido_em": opt_iso(p.concluido_em),
        "duracao_ms": p.duracao_ms,
        "motivo_sanitizado": p.motivo_sanitizado,
        "cauda_log_sanitizada": p.cauda_log_sanitizada,
    })
}

/// `apps/<pasta>/nucleo-app.json` sumiu da área? `None` quando a área não está no cache.
async fn pasta_ausente(nucleo: &NucleoDominio, app: &AppHospedadoLinha) -> Option<bool> {
    let raiz = nucleo
        .areas_srv
        .caminho_area_sync(app.area_id.as_deref()?)?;
    let rel = app.pasta_rel.trim_matches('/');
    if rel.is_empty()
        || rel
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Some(true);
    }
    let alvo = Path::new(&raiz).join(rel).join("nucleo-app.json");
    // `symlink_metadata`: um link no lugar do manifesto conta como ausente (C5-06).
    // `std::fs` fora do laço (o `servico` não liga a feature `fs` do tokio).
    let presente = tokio::task::spawn_blocking(
        move || matches!(std::fs::symlink_metadata(&alvo), Ok(m) if m.is_file()),
    )
    .await
    .ok()?;
    Some(!presente)
}

async fn listar_manifestos(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Result<Response, ErroApi> {
    let (_ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
    let hospedados = sqlx::query_as::<_, AppHospedadoLinha>(
        "SELECT slug, titulo, descricao, area_id, pasta_rel, visibilidade_areas, suporta_areas, \
         acesso_padrao, papeis_json, transporte_tipo, porta_local, socket_nome, saude_caminho, \
         saude_timeout_s, websocket_habilitado, palco_permitido_manifesto, palco_liberado, \
         cartoes_prefixos_json, rotas_publicas_json, coop_popups, cookies_proprios_json, \
         pacotes_sistema_json, chaves_declaradas_json, memoria_max_mb, cpu_quota_pct, \
         tarefas_max, dados_compartilhados_area, mcp_habilitado, mcp_caminho, \
         mcp_instrucoes_rel, versao_ativa, estado, erro_sanitizado, icone_rel, publicado_por, \
         publicado_em, dados_retidos_ate, criado_em, atualizado_em, etag \
         FROM apps_hospedados ORDER BY slug ASC",
    )
    .fetch_all(nucleo.c4.nucleo())
    .await
    .map_err(|e| erro_sqlx("listar apps_hospedados", e))?;

    let mut apps = Vec::with_capacity(hospedados.len());
    for a in &hospedados {
        let ultima = ultima_publicacao(nucleo, &a.slug).await?;
        let ausente = pasta_ausente(nucleo, a).await;
        apps.push(json!({
            "slug": a.slug,
            "titulo": a.titulo,
            "descricao": a.descricao,
            "area_id": a.area_id,
            "pasta_rel": a.pasta_rel,
            "estado": a.estado,
            "versao_ativa": a.versao_ativa,
            "publicado_em": opt_iso(a.publicado_em),
            "erro_sanitizado": a.erro_sanitizado,
            "pasta_ausente": ausente,
            "ultima_publicacao": ultima.as_ref().map(publicacao_json),
        }));
    }

    // `apps_manuais` não é STRICT: a PK aceita `NULL` (o CHECK passa com NULL), e uma linha
    // assim derrubaria a decodificação da lista inteira.
    let manuais = sqlx::query_as::<_, AppManualLinha>(
        "SELECT slug, titulo, descricao, upstream_url, strip_prefix, acesso_padrao, \
         websocket_habilitado, ativo, atualizado_em FROM apps_manuais \
         WHERE slug IS NOT NULL ORDER BY slug ASC",
    )
    .fetch_all(nucleo.c4.nucleo())
    .await
    .map_err(|e| erro_sqlx("listar apps_manuais", e))?;
    // `upstream_url` é local (C4-19.2) e só vai para quem administra.
    let manuais: Vec<Value> = manuais
        .iter()
        .map(|m| {
            json!({
                "slug": m.slug,
                "titulo": m.titulo,
                "descricao": m.descricao,
                "upstream_url": m.upstream_url,
                "acesso_padrao": m.acesso_padrao,
                "ativo": m.ativo != 0,
                "atualizado_em": unix_para_iso(m.atualizado_em),
            })
        })
        .collect();

    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "apps": apps,
            "apps_manuais": manuais,
            // A varredura de `nucleo-app.json` ainda não publicados pede leitura confinada da
            // área (openat2, C5-06) e fica para quando o `publicar` for ligado.
            "descoberta_em_areas": false,
        }),
    ))
}

async fn obter_app(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath(app): AxumPath<String>,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    let slug = exigir_slug(&app)?;
    // Sem oráculo de existência para quem não administra (C4-12.3: app sem acesso "nunca
    // aparece"): sem acesso e inexistente dão a MESMA resposta, `404 recurso.nao_encontrado`.
    // `so_apps` sem concessão recebe `403 acesso.somente_apps` para qualquer slug (C4-12.4); o
    // C4 decide isso antes de olhar se o app existe (C4-12.2.2), então também é uniforme.
    // Só quem administra (que tem acesso a todo app que existe) vê o `404` real.
    let papel_app = match nucleo
        .c4
        .resolver_acesso_app_efetivo(&slug, &ator.pessoa)
        .await
    {
        Ok(p) => p,
        Err(e)
            if !ator.admin()
                && matches!(e.status, 403 | 404)
                && e.codigo != ERRO_ACESSO_SOMENTE_APPS =>
        {
            return Err(app_nao_encontrado());
        }
        Err(e) => return Err(erro_c4(e)),
    };
    let so_apps = eh_so_apps(nucleo, &ator.pessoa).await?;

    if let Some(a) = nucleo.c4.obter_app(&slug).await.map_err(erro_c4)? {
        let mut v = json!({
            "ok": true,
            "slug": a.slug,
            "titulo": a.titulo,
            "descricao": a.descricao,
            "estado": a.estado,
            "origem": "hospedado",
            "papel_app": papel_app,
            "palco_liberado": a.palco_liberado != 0,
            "versao_ativa": a.versao_ativa,
            "publicado_em": opt_iso(a.publicado_em),
        });
        if !so_apps {
            // Fora de `so_apps`: área e MCP (C4-12.4 tira os dois de quem é só de apps).
            v["area_id"] = json!(a.area_id);
            v["visibilidade_areas"] = json!(a.visibilidade_areas);
            v["mcp"] = json!({ "habilitado": a.mcp_habilitado != 0 });
        }
        if ator.admin() {
            let ultima = ultima_publicacao(nucleo, &slug).await?;
            v["acesso_padrao"] = json!(a.acesso_padrao);
            v["erro_sanitizado"] = json!(a.erro_sanitizado);
            v["ultima_publicacao"] = json!(ultima.as_ref().map(publicacao_json));
        }
        return Ok(json_resp(StatusCode::OK, v));
    }

    let manual = sqlx::query_as::<_, AppManualLinha>(
        "SELECT slug, titulo, descricao, upstream_url, strip_prefix, acesso_padrao, \
         websocket_habilitado, ativo, atualizado_em FROM apps_manuais WHERE slug = ?1 AND ativo = 1",
    )
    .bind(&slug)
    .fetch_optional(nucleo.c4.nucleo())
    .await
    .map_err(|e| erro_sqlx("ler app manual", e))?;
    let Some(m) = manual else {
        return Err(app_nao_encontrado());
    };
    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "slug": m.slug,
            "titulo": m.titulo,
            "descricao": m.descricao,
            "estado": "no_ar",
            "origem": "manual",
            "papel_app": papel_app,
            "palco_liberado": false,
        }),
    ))
}

fn validar_rel_icone_app(bruto: &str) -> Option<String> {
    let limpa = bruto.trim().trim_start_matches("./").trim_matches('/');
    if limpa.is_empty() || limpa.len() > 240 || limpa.contains('\\') {
        return None;
    }
    if limpa
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return None;
    }
    Some(limpa.to_owned())
}

fn tipo_midia_icone(caminho_rel: &str, bytes: &[u8]) -> &'static str {
    let lower = caminho_rel.to_ascii_lowercase();
    if lower.ends_with(".svg") || bytes.starts_with(b"<svg") || bytes.starts_with(b"<?xml") {
        "image/svg+xml; charset=utf-8"
    } else if lower.ends_with(".png") || bytes.starts_with(&[0x89, b'P', b'N', b'G']) {
        "image/png"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".ico") {
        "image/x-icon"
    } else {
        "application/octet-stream"
    }
}

fn ler_icone_confinado_sync(
    raiz_area: &Path,
    pasta_rel: &str,
    candidatos: &[String],
) -> Result<Option<(String, Vec<u8>)>, ErroApi> {
    let raiz_real = match std::fs::canonicalize(raiz_area) {
        Ok(p) => p,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(ErroApi::interno(&format!("c4 icone raiz: {e}"))),
    };
    if crate::config::caminho_raiz_proibido(&raiz_real) {
        return Err(ErroApi::proibido(
            "Raiz da área recusada pela política de segurança.",
        ));
    }
    #[cfg(unix)]
    let raiz_fd = openat(
        CWD,
        &raiz_real,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| ErroApi::interno(&format!("c4 abrir raiz icone: {e}")))?;

    for cand in candidatos {
        let rel = if cand.starts_with(&format!("{pasta_rel}/")) {
            cand.clone()
        } else {
            format!("{pasta_rel}/{cand}")
        };
        #[cfg(unix)]
        let arq_opt = match openat2_confinado(
            &raiz_fd,
            &rel,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            RESOLVE_CONFINADO_APP,
        ) {
            Ok(fd) => Some(std::fs::File::from(fd)),
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::XDEV) => None,
            Err(_) => None,
        };
        #[cfg(not(unix))]
        let arq_opt = std::fs::File::open(raiz_real.join(&rel)).ok();
        let Some(arq) = arq_opt else {
            continue;
        };
        let Ok(meta) = arq.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        use std::io::Read as _;
        let mut buf = Vec::new();
        let limite = u64::try_from(MAX_ICONE_APP_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
        if arq.take(limite).read_to_end(&mut buf).is_err()
            || buf.is_empty()
            || buf.len() > MAX_ICONE_APP_BYTES
        {
            continue;
        }
        return Ok(Some((rel, buf)));
    }
    Ok(None)
}

async fn obter_icone_app(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath(app): AxumPath<String>,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    let slug = exigir_slug(&app)?;
    match nucleo
        .c4
        .resolver_acesso_app_efetivo(&slug, &ator.pessoa)
        .await
    {
        Ok(_) => {}
        Err(e)
            if !ator.admin()
                && matches!(e.status, 403 | 404)
                && e.codigo != ERRO_ACESSO_SOMENTE_APPS =>
        {
            return Err(app_nao_encontrado());
        }
        Err(e) => return Err(erro_c4(e)),
    }
    let Some(a) = nucleo.c4.obter_app(&slug).await.map_err(erro_c4)? else {
        return Err(ErroApi::nao_encontrado(
            "Ícone não encontrado para este app.",
        ));
    };
    let Some(area_id) = a.area_id.as_deref() else {
        return Err(ErroApi::nao_encontrado(
            "Ícone não encontrado para este app.",
        ));
    };
    let Some(raiz) = nucleo.areas_srv.caminho_area_sync(area_id) else {
        return Err(ErroApi::nao_encontrado(
            "Ícone não encontrado para este app.",
        ));
    };
    let pasta_rel = validar_pasta_rel_app(&a.pasta_rel)?;
    let mut candidatos = Vec::new();
    if let Some(rel) = a.icone_rel.as_deref().and_then(validar_rel_icone_app) {
        candidatos.push(rel);
    }
    for padrao in [
        "icone.svg",
        "icon.svg",
        "icone.png",
        "icon.png",
        "favicon.svg",
    ] {
        candidatos.push(padrao.to_owned());
    }
    let achado = tokio::task::spawn_blocking(move || {
        ler_icone_confinado_sync(Path::new(&raiz), &pasta_rel, &candidatos)
    })
    .await
    .map_err(|_| ErroApi::interno("c4 tarefa de ícone interrompida"))??;
    let Some((rel, bytes)) = achado else {
        return Err(ErroApi::nao_encontrado(
            "Ícone não encontrado para este app.",
        ));
    };
    let ct = HeaderValue::from_static(tipo_midia_icone(&rel, &bytes));
    let mut resp = (StatusCode::OK, [(header::CONTENT_TYPE, ct)], bytes).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(resp)
}

async fn listar_biblioteca(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Query(q): Query<QueryBiblioteca>,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    if eh_so_apps(nucleo, &ator.pessoa).await? {
        return Err(somente_apps());
    }
    let forcar = q.atualizar.unwrap_or(false);
    let (catalogo, fonte) = carregar_catalogo_biblioteca(forcar).await;
    let versao_catalogo = catalogo
        .get("versao_catalogo")
        .and_then(Value::as_i64)
        .unwrap_or(1);
    let nota = catalogo
        .get("nota")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();

    let mut slugs_instalados: HashSet<String> =
        sqlx::query_scalar::<_, String>("SELECT slug FROM apps_hospedados")
            .fetch_all(nucleo.c4.nucleo())
            .await
            .map_err(|e| erro_sqlx("listar apps instalados", e))?
            .into_iter()
            .collect();
    let manuais: Vec<String> = sqlx::query_scalar("SELECT slug FROM apps_manuais WHERE ativo = 1")
        .fetch_all(nucleo.c4.nucleo())
        .await
        .map_err(|e| erro_sqlx("listar apps manuais", e))?;
    slugs_instalados.extend(manuais);

    let mut itens = Vec::new();
    let mut apps = Vec::new();
    let mut plugins = Vec::new();
    let mut skills = Vec::new();
    let mut templates = Vec::new();
    if let Some(arr) = catalogo.get("itens").and_then(Value::as_array) {
        for item in arr {
            let Some(mut obj) = item.as_object().cloned() else {
                continue;
            };
            let id = obj.get("id").and_then(Value::as_str).unwrap_or("");
            let slug_item = obj.get("slug").and_then(Value::as_str).unwrap_or(id);
            let slug_pasta = obj
                .get("pasta_sugerida")
                .and_then(Value::as_str)
                .and_then(|s| s.rsplit('/').next())
                .unwrap_or(slug_item);
            let instalado = slugs_instalados.contains(id)
                || slugs_instalados.contains(slug_item)
                || slugs_instalados.contains(slug_pasta);
            obj.insert("instalado".to_owned(), Value::Bool(instalado));
            let tipo = obj
                .get("tipo")
                .and_then(Value::as_str)
                .unwrap_or("app")
                .to_owned();
            let v = Value::Object(obj);
            match tipo.as_str() {
                "plugin" => plugins.push(v.clone()),
                "skill" => skills.push(v.clone()),
                "template" => templates.push(v.clone()),
                _ => apps.push(v.clone()),
            }
            itens.push(v);
        }
    }
    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "versao_catalogo": versao_catalogo,
            "fonte": fonte,
            "url_comunidade": "https://corppane.com/biblioteca",
            "url_ideias": "https://corppane.com/ideias",
            "nota": nota,
            "apps": apps,
            "plugins": plugins,
            "skills": skills,
            "templates": templates,
            "itens": itens,
            "total": itens.len(),
        }),
    ))
}

#[derive(Deserialize)]
struct QueryPublicacoes {
    #[serde(default)]
    limite: Option<i64>,
}

async fn listar_publicacoes(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath(app): AxumPath<String>,
    Query(q): Query<QueryPublicacoes>,
) -> Result<Response, ErroApi> {
    let (_ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
    let slug = exigir_slug(&app)?;
    let Some(a) = nucleo.c4.obter_app(&slug).await.map_err(erro_c4)? else {
        return Err(ErroApi::nao_encontrado("App não encontrado."));
    };
    let limite = q.limite.unwrap_or(50).clamp(1, MAX_PUBLICACOES);
    let lista = nucleo
        .c4
        .listar_publicacoes_app(&slug, limite)
        .await
        .map_err(erro_c4)?;
    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "slug": a.slug,
            "estado": a.estado,
            "versao_ativa": a.versao_ativa,
            "publicacoes": lista.iter().map(publicacao_json).collect::<Vec<_>>(),
        }),
    ))
}

#[derive(Deserialize)]
struct QueryRegistrosApp {
    #[serde(default)]
    linhas: Option<usize>,
    #[serde(default)]
    formato: Option<String>,
}

const TETO_BYTES_LOG_APP: u64 = 64 * 1024;

fn ler_cauda_arquivo_registros(caminho: &Path) -> Vec<String> {
    use std::io::{Read as _, Seek as _, SeekFrom};

    let Ok(meta) = std::fs::symlink_metadata(caminho) else {
        return Vec::new();
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
        return Vec::new();
    }
    let Ok(mut arq) = std::fs::File::open(caminho) else {
        return Vec::new();
    };
    let inicio = meta.len().saturating_sub(TETO_BYTES_LOG_APP);
    if inicio > 0 && arq.seek(SeekFrom::Start(inicio)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    if arq.take(TETO_BYTES_LOG_APP).read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let bruto = String::from_utf8_lossy(&buf);
    let linhas = bruto.lines().map(str::to_owned).collect::<Vec<_>>();
    if inicio > 0 && linhas.len() > 1 {
        linhas.into_iter().skip(1).collect()
    } else {
        linhas
    }
}

async fn listar_registros_app(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath(app): AxumPath<String>,
    Query(q): Query<QueryRegistrosApp>,
) -> Result<Response, ErroApi> {
    let (_ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
    let slug = exigir_slug(&app)?;
    let Some(a) = nucleo.c4.obter_app(&slug).await.map_err(erro_c4)? else {
        return Err(app_nao_encontrado());
    };
    let max_linhas = q.linhas.unwrap_or(200).clamp(1, 2000);
    let mut brutas: Vec<String> = Vec::new();

    if let Ok(pubs) = nucleo.c4.listar_publicacoes_app(&slug, 20).await {
        for p in pubs.into_iter().rev() {
            let ts = unix_para_iso(p.iniciado_em);
            let mut cab = format!("[{ts}] publicacao v{} ({})", p.versao_num, p.estado);
            if !p.motivo_sanitizado.trim().is_empty() {
                cab.push_str(&format!(" — {}", p.motivo_sanitizado.trim()));
            }
            brutas.push(cab);
            for l in p.cauda_log_sanitizada.lines() {
                let lt = l.trim();
                if !lt.is_empty() {
                    brutas.push(lt.to_owned());
                }
            }
        }
    }

    let filtro_alvo = format!("app:{slug}%");
    let filtro_det = format!("%{slug}%");
    if let Ok(evs) = sqlx::query_as::<_, (String, String, String, String, i64)>(
        "SELECT via, acao, alvo, detalhe, em \
           FROM registro \
          WHERE alvo = ?1 OR alvo LIKE ?2 OR detalhe LIKE ?3 \
          ORDER BY id DESC LIMIT ?4",
    )
    .bind(&slug)
    .bind(&filtro_alvo)
    .bind(&filtro_det)
    .bind(max_linhas as i64)
    .fetch_all(nucleo.pool_eventos())
    .await
    {
        for (via, acao, alvo, det, em) in evs.into_iter().rev() {
            let mut linha = format!("[{}] {via} {acao} {alvo}", unix_ms_ou_s_para_iso(em));
            if !det.trim().is_empty() {
                linha.push_str(&format!(" — {}", det.trim()));
            }
            brutas.push(linha);
        }
    }

    let caminho_log = srv
        .cfg
        .pasta_dados
        .join("apps")
        .join(&a.slug)
        .join("registros.log");
    let cauda_arq = tokio::task::spawn_blocking(move || ler_cauda_arquivo_registros(&caminho_log))
        .await
        .unwrap_or_default();
    brutas.extend(cauda_arq);

    let inicio = brutas.len().saturating_sub(max_linhas);
    let linhas: Vec<String> = brutas[inicio..]
        .iter()
        .map(|l| nucleo_segredo::tapar(&remover_controles_e_ansi(l), &[]))
        .collect();
    let texto = linhas.join("\n");
    if q.formato.as_deref() == Some("texto") {
        return Ok((
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            )],
            texto,
        )
            .into_response());
    }
    let sinais_texto = detectar_sinais_m73(&texto);
    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "slug": a.slug,
            "linhas": linhas,
            "texto": texto,
            "sinais_texto": sinais_texto,
        }),
    ))
}

async fn listar_chaves_app(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath(app): AxumPath<String>,
) -> Result<Response, ErroApi> {
    let (_ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
    let slug = exigir_slug(&app)?;
    let Some(a) = nucleo.c4.obter_app(&slug).await.map_err(erro_c4)? else {
        return Err(ErroApi::nao_encontrado("App não encontrado."));
    };
    let declaradas: Vec<ChaveDeclaradaApp> = serde_json::from_str(&a.chaves_declaradas_json)
        .map_err(|_| ErroApi::interno("i2d: chaves_declaradas_json ilegível"))?;
    // Só nome, sufixo mascarado e data: o valor cifrado nunca é lido (C4-17.2).
    let gravadas = sqlx::query_as::<_, (String, String, i64)>(
        "SELECT nome, sufixo_mascarado, rotacionado_em FROM chaves_cofre \
          WHERE escopo = 'app' AND dono_ou_app_id = ?1",
    )
    .bind(&slug)
    .fetch_all(nucleo.c4.nucleo())
    .await
    .map_err(|e| erro_sqlx("ler nomes em chaves_cofre", e))?;

    let chaves: Vec<Value> = declaradas
        .iter()
        .map(|d| {
            let g = gravadas.iter().find(|(n, _, _)| n == &d.nome);
            json!({
                "nome": d.nome,
                "obrigatoria": d.obrigatoria,
                "descricao": d.descricao,
                "configurada": g.is_some(),
                "sufixo_mascarado": g.map(|(_, s, _)| s.clone()),
                "rotacionada_em": g.map(|(_, _, r)| unix_para_iso(*r)),
            })
        })
        .collect();
    Ok(json_resp(
        StatusCode::OK,
        json!({ "ok": true, "slug": slug, "chaves": chaves }),
    ))
}

// ------------------------------------------------------------ atalhos (C4-19.1)

fn atalho_json(a: &AtalhoAppLinha) -> Value {
    json!({
        "id": a.id,
        "nome": a.nome,
        "descricao": a.descricao,
        "tipo": a.tipo,
        "destino": a.destino,
        "icone_rel": a.icone_rel,
        "ordem": a.ordem,
        "criado_por": a.criado_por,
        "criado_em": unix_para_iso(a.criado_em),
        "atualizado_em": unix_para_iso(a.atualizado_em),
    })
}

async fn listar_atalhos(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_completo(nucleo, &ator).await?;
    let lista = nucleo.c4.listar_atalhos().await.map_err(erro_c4)?;
    Ok(json_resp(
        StatusCode::OK,
        json!({ "ok": true, "atalhos": lista.iter().map(atalho_json).collect::<Vec<_>>() }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoAtalho {
    nome: String,
    #[serde(default)]
    descricao: String,
    tipo: TipoAtalhoApp,
    destino: String,
    #[serde(default)]
    ordem: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoAlterarAtalho {
    #[serde(default)]
    nome: Option<String>,
    #[serde(default)]
    descricao: Option<String>,
    #[serde(default)]
    tipo: Option<TipoAtalhoApp>,
    #[serde(default)]
    destino: Option<String>,
    #[serde(default)]
    ordem: Option<i64>,
}

/// Valida e grava (upsert) pelo C4, resolvendo DNS só para `url_externa`.
async fn gravar_atalho(
    srv: &Srv,
    nucleo: &NucleoDominio,
    id: &str,
    entrada: &EntradaAtalhoApp,
    icone_rel: Option<&str>,
    ordem: i64,
    pessoa: &str,
) -> Result<AtalhoAppLinha, ErroApi> {
    let doms = dominios(srv, nucleo).await?;
    let ips = match entrada.tipo {
        TipoAtalhoApp::UrlExterna => Some(resolver_ips(&entrada.destino).await),
        TipoAtalhoApp::PaginaEstatica => None,
    };
    nucleo
        .c4
        .salvar_atalho(
            id,
            entrada,
            icone_rel,
            ordem.clamp(0, 10_000),
            pessoa,
            &doms,
            ips.as_deref(),
            agora_s(),
        )
        .await
        .map_err(erro_c4)
}

async fn criar_atalho(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    exigir_acao(&cab)?;
    let (ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
    exigir_aparelho_que_muta(&cred)?;
    let (idem, repetida) = idem_inicio(
        &srv,
        &ator.pessoa,
        "POST",
        "/api/v1/apps/atalhos".to_owned(),
        &cab,
        &corpo,
    )?;
    if let Some(r) = repetida {
        return Ok(r);
    }
    let c: CorpoAtalho = json_corpo(&corpo)?;
    let entrada = EntradaAtalhoApp {
        nome: c.nome,
        descricao: c.descricao,
        tipo: c.tipo,
        destino: c.destino,
    };
    let id = util::novo_id("atl").map_err(|e| ErroApi::interno(&e))?;
    let linha = gravar_atalho(
        &srv,
        nucleo,
        &id,
        &entrada,
        None,
        c.ordem.unwrap_or(0),
        &ator.pessoa,
    )
    .await?;
    let v = json!({ "ok": true, "atalho": atalho_json(&linha) });
    Ok(idem_fim(&srv, &ator.pessoa, &idem, StatusCode::CREATED, &v))
}

fn id_atalho_valido(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

async fn alterar_atalho(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    exigir_acao(&cab)?;
    let (ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
    exigir_aparelho_que_muta(&cred)?;
    if !id_atalho_valido(&id) {
        return Err(ErroApi::invalido("Identificador de atalho inválido."));
    }
    let (idem, repetida) = idem_inicio(
        &srv,
        &ator.pessoa,
        "PATCH",
        format!("/api/v1/apps/atalhos/{id}"),
        &cab,
        &corpo,
    )?;
    if let Some(r) = repetida {
        return Ok(r);
    }
    let c: CorpoAlterarAtalho = json_corpo(&corpo)?;
    let atual = nucleo
        .c4
        .listar_atalhos()
        .await
        .map_err(erro_c4)?
        .into_iter()
        .find(|a| a.id == id)
        .ok_or_else(|| ErroApi::nao_encontrado("Atalho não encontrado."))?;
    let tipo_atual = match atual.tipo.as_str() {
        "url_externa" => TipoAtalhoApp::UrlExterna,
        _ => TipoAtalhoApp::PaginaEstatica,
    };
    // O destino é revalidado inteiro (R12 de novo, inclusive DNS) mesmo sem mudança.
    let entrada = EntradaAtalhoApp {
        nome: c.nome.unwrap_or(atual.nome),
        descricao: c.descricao.unwrap_or(atual.descricao),
        tipo: c.tipo.unwrap_or(tipo_atual),
        destino: c.destino.unwrap_or(atual.destino),
    };
    let linha = gravar_atalho(
        &srv,
        nucleo,
        &id,
        &entrada,
        atual.icone_rel.as_deref(),
        c.ordem.unwrap_or(atual.ordem),
        &ator.pessoa,
    )
    .await?;
    let v = json!({ "ok": true, "atalho": atalho_json(&linha) });
    Ok(idem_fim(&srv, &ator.pessoa, &idem, StatusCode::OK, &v))
}

async fn remover_atalho(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    exigir_acao(&cab)?;
    let (ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
    exigir_aparelho_que_muta(&cred)?;
    if !id_atalho_valido(&id) {
        return Err(ErroApi::invalido("Identificador de atalho inválido."));
    }
    let (idem, repetida) = idem_inicio(
        &srv,
        &ator.pessoa,
        "DELETE",
        format!("/api/v1/apps/atalhos/{id}"),
        &cab,
        &Bytes::new(),
    )?;
    if let Some(r) = repetida {
        return Ok(r);
    }
    if !nucleo.c4.remover_atalho(&id).await.map_err(erro_c4)? {
        return Err(ErroApi::nao_encontrado("Atalho não encontrado."));
    }
    let v = json!({ "ok": true, "id": id });
    Ok(idem_fim(&srv, &ator.pessoa, &idem, StatusCode::OK, &v))
}

// ------------------------------------------------------------ publicados (C4-27..C4-34)

/// Exposição externa ainda sem a aprovação `PUB-15` exata da configuração atual.
fn pendente_liberacao(p: &PublicadoLinha) -> bool {
    let externo = p.visibilidade != "time" || p.dominio_proprio.is_some();
    externo && p.aprovacao_hash_sha256.as_deref() != Some(p.config_hash_sha256.as_str())
}

/// Nunca inclui `senha_hash` (a linha tipada do C4 nem a lê).
fn publicado_json(p: &PublicadoLinha) -> Value {
    json!({
        "slug": p.slug,
        "titulo": p.titulo,
        "descricao": p.descricao,
        "modo": p.modo,
        "area_id": p.area_id,
        "origem_rel": p.origem_rel,
        "arquivos_permitidos": json_lista(&p.arquivos_permitidos_json),
        "visibilidade": p.visibilidade,
        // W-63: a tela mostra `time` como "equipe".
        "visibilidade_exibida": if p.visibilidade == "time" { "equipe" } else { p.visibilidade.as_str() },
        "estado": p.estado,
        "pendente_liberacao": pendente_liberacao(p),
        "config_hash_sha256": p.config_hash_sha256,
        "origem_alterada": p.origem_alterada != 0,
        "dominio_proprio": p.dominio_proprio,
        "dominio_tls_estado": p.dominio_tls_estado,
        "permitir_indexacao": p.permitir_indexacao != 0,
        "permitir_embed_midia": p.permitir_embed_midia != 0,
        "acessos_total": p.acessos_total,
        "ultimo_acesso_em": opt_iso(p.ultimo_acesso_em),
        "erro_sanitizado": p.erro_sanitizado,
        "criado_por": p.criado_por,
        "criado_em": unix_para_iso(p.criado_em),
        "atualizado_em": unix_para_iso(p.atualizado_em),
        "etag": p.etag,
    })
}

/// Quem vê um publicado: administrador, quem criou ou membro ativo da área dele.
fn pode_ver_publicado(nucleo: &NucleoDominio, ator: &Ator, p: &PublicadoLinha) -> bool {
    ator.admin()
        || p.criado_por == ator.pessoa
        || nucleo.areas_srv.eh_membro_sync(&ator.pessoa, &p.area_id)
}

/// Publicado que a pessoa pode ver; os demais dão `404` (sem oráculo de existência).
async fn publicado_visivel(
    nucleo: &NucleoDominio,
    ator: &Ator,
    slug: &str,
) -> Result<PublicadoLinha, ErroApi> {
    match nucleo.c4.obter_publicado(slug).await.map_err(erro_c4)? {
        Some(p) if pode_ver_publicado(nucleo, ator, &p) => Ok(p),
        _ => Err(ErroApi::nao_encontrado("Publicado não encontrado.")),
    }
}

async fn listar_publicados(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_completo(nucleo, &ator).await?;
    let linhas = sqlx::query_as::<_, PublicadoLinha>(
        "SELECT slug, titulo, descricao, modo, area_id, origem_rel, arquivos_permitidos_json, \
         itens_qtd, tamanho_total_bytes, visibilidade, versao_senha, dominio_proprio, \
         dominio_tls_estado, porta_local, container_nome, memoria_max_mb, cpu_quota_pct, \
         hibernar_inativo, permitir_indexacao, permitir_embed_midia, estado, origem_sha256, \
         origem_alterada, config_hash_sha256, aprovacao_hash_sha256, liberado_por, liberado_em, \
         criado_por, ultimo_acesso_em, acessos_total, erro_sanitizado, criado_em, atualizado_em, \
         etag FROM publicados ORDER BY criado_em DESC, slug ASC",
    )
    .fetch_all(nucleo.c4.nucleo())
    .await
    .map_err(|e| erro_sqlx("listar publicados", e))?;
    let publicados: Vec<Value> = linhas
        .iter()
        .filter(|p| pode_ver_publicado(nucleo, &ator, p))
        .map(publicado_json)
        .collect();
    Ok(json_resp(
        StatusCode::OK,
        json!({ "ok": true, "publicados": publicados }),
    ))
}

/// Senha de publicado em Argon2id (`$argon2id$v=19$…`, C4-29.2), fora do laço do tokio.
async fn derivar_senha(senha: String) -> Result<String, ErroApi> {
    let n = senha.chars().count();
    if !(SENHA_MIN..=SENHA_MAX).contains(&n) || senha.chars().any(char::is_control) {
        return Err(ErroApi::novo(
            400,
            "publicado.senha_invalida",
            "A senha precisa ter de 8 a 256 caracteres, sem controle.",
            false,
        ));
    }
    tokio::task::spawn_blocking(move || crate::sessao_web::derivar(&senha))
        .await
        .map_err(|e| ErroApi::interno(&format!("i2d derivar senha: {e}")))?
        .map_err(|e| ErroApi::interno(&format!("i2d derivar senha: {e}")))
}

/// `origem_rel` existe como pasta dentro da raiz da área (sem escapar por link).
async fn conferir_origem_na_area(raiz: &str, origem_rel: &str) -> Result<(), ErroApi> {
    let raiz = raiz.to_owned();
    let alvo = Path::new(&raiz).join(origem_rel);
    // `std::fs` fora do laço (o `servico` não liga a feature `fs` do tokio).
    let ok = tokio::task::spawn_blocking(move || {
        let (Ok(raiz_c), Ok(alvo_c)) = (std::fs::canonicalize(&raiz), std::fs::canonicalize(&alvo))
        else {
            return false;
        };
        alvo_c.starts_with(&raiz_c)
            && alvo_c != raiz_c
            && std::fs::metadata(&alvo_c).is_ok_and(|m| m.is_dir())
    })
    .await
    .unwrap_or(false);
    if ok {
        Ok(())
    } else {
        Err(ErroApi::novo(
            400,
            "publicado.origem_invalida",
            "A pasta de origem não existe nesta área.",
            false,
        ))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoCriarPublicado {
    slug: String,
    titulo: String,
    #[serde(default)]
    descricao: String,
    modo: ModoPublicado,
    area_id: String,
    origem_rel: String,
    #[serde(default)]
    arquivos_permitidos: Vec<String>,
    #[serde(default)]
    porta_local: Option<u16>,
    #[serde(default)]
    confirmar_servico_proprio_ou_publico: Option<bool>,
    #[serde(default)]
    visibilidade: VisibilidadePublicado,
    #[serde(default)]
    senha: Option<String>,
    #[serde(default)]
    hibernar_inativo: Option<bool>,
}

/// Modos de publicado que o núcleo serve hoje (rota e operador): `docker` e `porta` são `501`.
fn exigir_modo_publicado_ligado(modo: ModoPublicado) -> Result<(), ErroApi> {
    match modo {
        ModoPublicado::Aovivo | ModoPublicado::Foto => Ok(()),
        ModoPublicado::Docker => Err(nao_ligado_aqui("O modo docker")),
        ModoPublicado::Porta => Err(nao_ligado_aqui("O modo porta")),
    }
}

/// Pedido já conferido de criar publicado (rota `POST /api/v1/publicados` e operador local).
struct PedidoCriarPublicado {
    slug: String,
    titulo: String,
    descricao: String,
    modo: ModoPublicado,
    origem_rel: String,
    arquivos_permitidos: Vec<String>,
    visibilidade: VisibilidadePublicado,
    senha_hash: Option<String>,
    confirmar_servico_proprio_ou_publico: Option<bool>,
}

/// Miolo de criar publicado depois das conferências de quem pede e da área (escrita): origem
/// ao vivo, cópia da foto, linha no C4 (desfaz a cópia se a linha não entra).
async fn efeito_criar_publicado(
    srv: &Srv,
    nucleo: &NucleoDominio,
    pessoa: &str,
    area: &crate::areas::AreaRegistro,
    c: PedidoCriarPublicado,
) -> Result<Value, ErroApi> {
    let textos = validar_textos_publicado(&TextosPublicado {
        titulo: Some(c.titulo),
        descricao: Some(c.descricao),
    })
    .map_err(erro_c4)?;
    let titulo = textos.titulo.unwrap_or_default();
    let descricao = textos.descricao.unwrap_or_default();
    if c.modo == ModoPublicado::Aovivo {
        conferir_origem_na_area(&area.caminho, &c.origem_rel).await?;
    }
    // E1 (C4-27.2): no modo foto, a cópia imutável é feita antes da linha; se a linha não
    // entrar, a cópia criada por este pedido sai (`desfazer_foto`). `arquivos_permitidos` são os
    // vizinhos escolhidos, relativos à pasta do arquivo principal.
    let foto = if c.modo == ModoPublicado::Foto {
        Some(
            crate::c4_estatico::preparar_foto(
                srv,
                Path::new(&area.caminho),
                &c.slug,
                &c.origem_rel,
                &c.arquivos_permitidos,
            )
            .await?,
        )
    } else {
        None
    };
    let (itens_snapshot_foto, origem_sha256, ignorados) = match &foto {
        Some(f) => (f.itens.clone(), f.origem_sha256.clone(), f.ignorados),
        None => (Vec::new(), String::new(), 0),
    };
    let entrada = EntradaCriarPublicado {
        slug: c.slug,
        titulo,
        descricao,
        modo: c.modo,
        area_id: area.id.clone(),
        origem_rel: c.origem_rel,
        arquivos_permitidos: c.arquivos_permitidos,
        itens_snapshot_foto,
        visibilidade: c.visibilidade,
        senha_hash: c.senha_hash,
        dominio_proprio: None,
        ips_resolvidos_dominio: Vec::new(),
        porta_local: None,
        container_nome: None,
        memoria_max_mb: None,
        cpu_quota_pct: None,
        hibernar_inativo: None,
        confirmar_servico_proprio_ou_publico: c.confirmar_servico_proprio_ou_publico,
        portas_nucleo_reservadas: Vec::new(),
        permitir_indexacao: false,
        permitir_embed_midia: false,
        criado_por: pessoa.to_owned(),
        // Sem Nível 3 ligado: exposição externa nasce pendente de `liberar` (PUB-15).
        aprovado_por_admin_nivel3: false,
        origem_sha256,
        etag: util::novo_id("et").map_err(|e| ErroApi::interno(&e))?,
    };
    let gravado = nucleo.c4.criar_publicado(&entrada, agora_s()).await;
    let linha = match gravado {
        Ok(l) => l,
        Err(e) => {
            if let Some(f) = foto {
                crate::c4_estatico::desfazer_foto(f).await;
            }
            return Err(erro_c4(e));
        }
    };
    drop(foto);
    crate::i2_manutencao::cutucar_dreno(srv);
    crate::c4_ponte::invalidar_dominios();
    let mut v = json!({
        "ok": true,
        "publicado": publicado_json(&linha),
        "pendente_liberacao": pendente_liberacao(&linha),
    });
    if linha.modo == "foto" {
        v["foto"] = json!({
            "itens": linha.itens_qtd,
            "tamanho_bytes": linha.tamanho_total_bytes,
            "ignorados": ignorados,
        });
    }
    Ok(v)
}

async fn criar_publicado(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    exigir_acao(&cab)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_completo(nucleo, &ator).await?;
    exigir_aparelho_que_muta(&cred)?;
    let (idem, repetida) = idem_inicio(
        &srv,
        &ator.pessoa,
        "POST",
        "/api/v1/publicados".to_owned(),
        &cab,
        &corpo,
    )?;
    if let Some(r) = repetida {
        return Ok(r);
    }
    let c: CorpoCriarPublicado = json_corpo(&corpo)?;
    exigir_modo_publicado_ligado(c.modo)?;
    if c.porta_local.is_some() || c.hibernar_inativo.is_some() {
        return Err(ErroApi::invalido(
            "porta_local e hibernar_inativo só valem nos modos docker e porta.",
        ));
    }
    let slug = exigir_slug(&c.slug)?;
    // Escrita na área: publicar expõe o conteúdo dela.
    let (area, _papel) = nucleo
        .areas_srv
        .autorizar_ativa(&ator, &c.area_id, true)
        .await?;
    let origem_rel = c.origem_rel.trim().to_owned();

    let senha_hash = match (c.visibilidade, c.senha) {
        (VisibilidadePublicado::Senha, Some(s)) => Some(derivar_senha(s).await?),
        (VisibilidadePublicado::Senha, None) => {
            return Err(ErroApi::novo(
                400,
                "publicado.senha_invalida",
                "Visibilidade senha exige senha.",
                false,
            ));
        }
        (_, Some(_)) => {
            return Err(ErroApi::invalido("senha só vale com visibilidade senha."));
        }
        (_, None) => None,
    };

    let v = efeito_criar_publicado(
        &srv,
        nucleo,
        &ator.pessoa,
        &area,
        PedidoCriarPublicado {
            slug,
            titulo: c.titulo,
            descricao: c.descricao,
            modo: c.modo,
            origem_rel,
            arquivos_permitidos: c.arquivos_permitidos,
            visibilidade: c.visibilidade,
            senha_hash,
            confirmar_servico_proprio_ou_publico: c.confirmar_servico_proprio_ou_publico,
        },
    )
    .await?;
    Ok(idem_fim(&srv, &ator.pessoa, &idem, StatusCode::CREATED, &v))
}

// ── Operador local: hospedagem e publicado ─────────────────────────────────────────

/// Modo de roteamento da hospedagem pedido ao operador.
pub(crate) enum ModoHospedagemOperador<'a> {
    /// Um subdomínio por app e por publicado sob `apps` e `publicados` (o padrão).
    Subdominio { apps: &'a str, publicados: &'a str },
    /// Tudo em `https://<host>/<nome>/`; o portal fica no host dele.
    Caminho { host: &'a str },
}

/// `servico operar hospedagem configurar`: valida os domínios e grava por
/// `salvar_hospedagem_config` (que audita `hospedagem.config.salvar` em nome da pessoa),
/// mantendo o resto da configuração gravada (TTL do bilhete, modo dev e, no modo subdomínio, a
/// prévia). `ensaiar`: só valida e mostra o diff contra o gravado.
/// - `--modo subdominio` (padrão): `--apps --publicados` por `validar_dominios_hospedagem_com`;
/// - `--modo caminho --host`: `validar_hospedagem_por_caminho` contra o portal, os hosts de
///   webhook (`[cadernos.borda] hosts_webhook`) e os domínios próprios de publicados; grava
///   `dominio_apps` e `dominio_publicados` vazios e desliga a prévia isolada.
///
/// `mesmo_site_aceito` (`--mesmo-site-aceito`) é explícito a cada chamada: sem a opção,
/// grava desligado e o mesmo eTLD+1 volta a ser recusado.
pub(crate) async fn configurar_hospedagem_pelo_operador(
    nucleo: &NucleoDominio,
    pessoa: &str,
    portal: &str,
    modo: ModoHospedagemOperador<'_>,
    mesmo_site_aceito: bool,
    hosts_webhook: &[String],
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let atual = nucleo.c4.obter_hospedagem_config().await.map_err(erro_c4)?;
    let dominios_pub: Vec<String> = sqlx::query_scalar(
        "SELECT dominio_proprio FROM publicados WHERE dominio_proprio IS NOT NULL",
    )
    .fetch_all(nucleo.c4.nucleo())
    .await
    .map_err(|e| erro_sqlx("ler domínios próprios de publicados", e))?;
    let validados = match modo {
        ModoHospedagemOperador::Subdominio { apps, publicados } => validar_dominios_hospedagem_com(
            &ConfiguracaoDominiosHospedagem {
                dominio_portal: portal.to_owned(),
                dominio_apps: apps.to_owned(),
                dominio_publicados: Some(publicados.to_owned()),
            },
            &dominios_pub,
            mesmo_site_aceito,
        ),
        ModoHospedagemOperador::Caminho { host } => validar_hospedagem_por_caminho(
            portal,
            host,
            mesmo_site_aceito,
            hosts_webhook,
            &dominios_pub,
        ),
    }
    .map_err(erro_c4)?;
    let caminho = validados.host_caminho.is_some();
    let depois = if caminho {
        json!({
            "modo": "caminho",
            "dominio_portal": validados.dominio_portal,
            "dominio_apps": "",
            "dominio_publicados": "",
            "host_hospedagem": validados.host_caminho,
            "mesmo_site_aceito": mesmo_site_aceito,
        })
    } else {
        json!({
            "modo": "subdominio",
            "dominio_portal": validados.dominio_portal,
            "dominio_apps": validados.dominio_apps,
            "dominio_publicados": validados.dominio_publicados.clone().unwrap_or_default(),
            "host_hospedagem": Value::Null,
            "mesmo_site_aceito": mesmo_site_aceito,
        })
    };
    let gravado = |h: &HospedagemConfigLinha| {
        json!({
            "modo": if h.host_hospedagem.is_some() { "caminho" } else { "subdominio" },
            "dominio_portal": h.dominio_portal,
            "dominio_apps": h.dominio_apps,
            "dominio_publicados": h.dominio_publicados,
            "host_hospedagem": h.host_hospedagem,
            "mesmo_site_aceito": h.mesmo_site_aceito == 1,
        })
    };
    let antes = atual.as_ref().map(gravado);
    let mut diff = serde_json::Map::new();
    for k in [
        "modo",
        "dominio_portal",
        "dominio_apps",
        "dominio_publicados",
        "host_hospedagem",
        "mesmo_site_aceito",
    ] {
        let a = antes.as_ref().map_or(Value::Null, |x| x[k].clone());
        if a != depois[k] {
            diff.insert(k.to_owned(), json!({ "antes": a, "depois": depois[k] }));
        }
    }
    let muda = !diff.is_empty();
    // A prévia isolada exige domínio de publicados separado: o modo caminho a desliga.
    let previa_isolada = !caminho
        && atual
            .as_ref()
            .is_some_and(|h| h.previa_isolada_habilitada != 0);
    if ensaiar {
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "gravado": antes,
            "ficaria": depois,
            "diff": diff,
            "muda": muda,
            "previa_isolada_desligada": caminho
                && atual.as_ref().is_some_and(|h| h.previa_isolada_habilitada != 0),
        }));
    }
    let entrada = EntradaHospedagemConfig {
        dominio_portal: validados.dominio_portal,
        dominio_apps: if caminho {
            String::new()
        } else {
            validados.dominio_apps
        },
        dominio_publicados: if caminho {
            None
        } else {
            validados.dominio_publicados
        },
        modo_dev_loopback: atual.as_ref().is_some_and(|h| h.modo_dev_loopback != 0),
        bilhete_ttl_s: atual
            .as_ref()
            .and_then(|h| u16::try_from(h.bilhete_ttl_s).ok())
            .unwrap_or(BILHETE_TTL_PADRAO_S),
        previa_isolada_habilitada: previa_isolada,
        previa_estado_habilitado: previa_isolada
            && atual
                .as_ref()
                .is_some_and(|h| h.previa_estado_habilitado != 0),
        previa_segredo_enc: atual.as_ref().and_then(|h| h.previa_segredo_enc.clone()),
        etag: util::novo_id("et").map_err(|e| ErroApi::interno(&e))?,
        ator_pessoa: pessoa.to_owned(),
        mesmo_site_aceito,
        host_hospedagem: validados.host_caminho,
    };
    let linha = nucleo
        .c4
        .salvar_hospedagem_config(&entrada, agora_s())
        .await
        .map_err(erro_c4)?;
    crate::c4_ponte::invalidar_dominios();
    Ok(json!({
        "ok": true,
        "gravado": gravado(&linha),
        "diff": diff,
        "muda": muda,
    }))
}

/// `playground/<nome>/nucleo-play.json`: dado de terceiro, lido com esquema
/// estrito (campo desconhecido recusa).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestoPlay {
    nome: String,
    tipo: String,
    titulo: String,
    #[serde(default)]
    descricao: String,
    #[serde(default)]
    #[allow(dead_code)]
    dono: String,
    #[serde(default)]
    acesso: String,
    #[serde(default)]
    entrada: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    publicado_em: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    publicado_por: Option<String>,
    #[serde(default)]
    pasta: Option<String>,
    #[serde(default)]
    junto: Option<Vec<String>>,
    #[serde(default)]
    #[allow(dead_code)]
    origem: Option<String>,
    #[serde(default)]
    modo: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    dominio: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    criado_na_conversa: Option<i64>,
    #[serde(default)]
    #[allow(dead_code)]
    criado_na_sessao: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    criado_por_agente: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    origem_sessao_id: Option<String>,
}

/// Teto do `nucleo-play.json`.
const MAX_MANIFESTO_PLAY_BYTES: usize = 16 * 1024;

fn manifesto_play_invalido(msg: &str) -> ErroApi {
    ErroApi::novo(400, "publicado.manifesto_invalido", msg, false)
}

/// Caminho do `nucleo-play.json` relativo à área: absoluto só se começa pela raiz da área
/// (comparação léxica, sem resolver links); depois, sem `..`, oculto nem barra invertida.
fn rel_na_area(raiz: &Path, bruto: &str) -> Result<String, ErroApi> {
    let bruto = bruto.trim();
    let rel = if bruto.starts_with('/') {
        let raiz_txt = raiz.to_string_lossy();
        let raiz_txt = raiz_txt.trim_end_matches('/');
        bruto
            .strip_prefix(raiz_txt)
            .and_then(|r| r.strip_prefix('/'))
            .ok_or_else(|| {
                ErroApi::novo(
                    400,
                    "publicado.manifesto_fora_da_area",
                    "O nucleo-play.json tem de estar dentro da área.",
                    false,
                )
            })?
    } else {
        bruto
    };
    let rel = validar_pasta_rel_app(rel).map_err(|_| {
        ErroApi::novo(
            400,
            "publicado.manifesto_fora_da_area",
            "Caminho do nucleo-play.json inválido (relativo à área, sem '..' nem oculto).",
            false,
        )
    })?;
    if rel.rsplit('/').next() != Some("nucleo-play.json") {
        return Err(manifesto_play_invalido(
            "O arquivo tem de se chamar nucleo-play.json.",
        ));
    }
    Ok(rel)
}

/// Lê o `nucleo-play.json` confinado à área (`openat2` sem links simbólicos em nenhum
/// componente, sem sair da área), arquivo regular de até 16 KiB.
fn ler_manifesto_play_confinado(raiz_area: &Path, rel: &str) -> Result<Vec<u8>, ErroApi> {
    let raiz_fd = openat(
        CWD,
        raiz_area,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| ErroApi::interno(&format!("c4 abrir raiz da área: {e}")))?;
    let fd = match openat2_confinado(
        &raiz_fd,
        rel,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW,
        Mode::empty(),
        RESOLVE_CONFINADO_APP,
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT | Errno::NOTDIR) => {
            return Err(ErroApi::novo(
                404,
                "publicado.manifesto_nao_encontrado",
                "nucleo-play.json não encontrado na área.",
                false,
            ));
        }
        Err(Errno::LOOP) => {
            return Err(ErroApi::novo(
                400,
                "publicado.manifesto_symlink_proibido",
                "O caminho do nucleo-play.json passa por link simbólico.",
                false,
            ));
        }
        Err(Errno::XDEV) => {
            return Err(ErroApi::novo(
                400,
                "publicado.manifesto_fora_da_area",
                "O nucleo-play.json está fora da área.",
                false,
            ));
        }
        Err(e) => {
            return Err(ErroApi::interno(&format!("c4 openat2 '{rel}': {e}")));
        }
    };
    let arq = std::fs::File::from(fd);
    let meta = arq
        .metadata()
        .map_err(|e| ErroApi::interno(&format!("c4 stat nucleo-play: {e}")))?;
    if !meta.is_file() {
        return Err(manifesto_play_invalido(
            "nucleo-play.json tem de ser arquivo regular.",
        ));
    }
    use std::io::Read as _;
    let mut buf = Vec::new();
    arq.take(MAX_MANIFESTO_PLAY_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| ErroApi::interno(&format!("c4 ler nucleo-play: {e}")))?;
    if buf.len() > MAX_MANIFESTO_PLAY_BYTES {
        return Err(manifesto_play_invalido("nucleo-play.json maior que 16 KiB."));
    }
    Ok(buf)
}

/// O que o operador vai publicar, já mapeado (das opções ou do `nucleo-play.json`).
#[derive(Debug)]
struct PlanoPublicadoOperador {
    slug: String,
    titulo: String,
    descricao: String,
    modo: ModoPublicado,
    /// Pasta da página, relativa à área.
    pasta_rel: String,
    /// Arquivo principal dentro da pasta.
    entrada: String,
    /// Alcance do ao vivo (`arquivos_permitidos`, `C4-27.3`): `["*"]` é a pasta inteira; senão os
    /// nomes que vão junto, cada um valendo pelo primeiro segmento. Vazio fora do `aovivo`.
    alcance_aovivo: Vec<String>,
}

fn texto_de<'a>(dados: &'a Value, nome: &str) -> Option<&'a str> {
    dados[nome]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn plano_de_manifesto(bytes: &[u8], rel_json: &str) -> Result<PlanoPublicadoOperador, ErroApi> {
    let p: ManifestoPlay = serde_json::from_slice(bytes)
        .map_err(|e| manifesto_play_invalido(&format!("nucleo-play.json fora do esquema: {e}")))?;
    if let Some(m) = p.modo.as_deref()
        && m != "foto"
        && m != "aovivo"
    {
        return Err(manifesto_play_invalido("modo tem de ser foto ou aovivo."));
    }
    // Página sem `modo` serve a pasta inteira (menos oculto e manifesto): vira
    // `aovivo` com `["*"]`. `modo: "aovivo"` serve a entrada e o `junto`; `modo: "foto"`, a cópia.
    let (modo, alcance_aovivo) = match (p.tipo.as_str(), p.modo.as_deref()) {
        ("pagina", None) => (ModoPublicado::Aovivo, vec![AOVIVO_PASTA_INTEIRA.to_owned()]),
        ("pagina", Some("aovivo")) => (ModoPublicado::Aovivo, p.junto.clone().unwrap_or_default()),
        ("pagina", _) => (ModoPublicado::Foto, Vec::new()),
        ("programa", _) => (ModoPublicado::Porta, Vec::new()),
        _ => return Err(manifesto_play_invalido("tipo tem de ser pagina ou programa.")),
    };
    if p.acesso != "time" {
        return Err(visibilidade_so_time());
    }
    let pasta_rel = match p.pasta.as_deref() {
        Some(pasta) => pasta.to_owned(),
        None => rel_json
            .rsplit_once('/')
            .map(|(d, _)| d.to_owned())
            .ok_or_else(|| manifesto_play_invalido("nucleo-play.json sem pasta."))?,
    };
    Ok(PlanoPublicadoOperador {
        slug: p.nome,
        titulo: p.titulo,
        descricao: p.descricao,
        modo,
        pasta_rel,
        entrada: p.entrada.unwrap_or_else(|| PRINCIPAL_AOVIVO.to_owned()),
        alcance_aovivo,
    })
}

fn visibilidade_so_time() -> ErroApi {
    ErroApi::novo(
        400,
        "publicado.visibilidade_so_time",
        "Pelo operador local só a visibilidade time; senha e público pedem Nível 3.",
        false,
    )
}

/// Vizinhos da página: o que está na pasta dela (a pasta inteira), fora o principal,
/// o `nucleo-play.json`, ocultos e links simbólicos.
fn vizinhos_da_pasta(
    raiz_area: &Path,
    pasta_rel: &str,
    entrada: &str,
) -> Result<Vec<String>, ErroApi> {
    let raiz_fd = openat(
        CWD,
        raiz_area,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| ErroApi::interno(&format!("c4 abrir raiz da área: {e}")))?;
    let dir = match openat2_confinado(
        &raiz_fd,
        pasta_rel,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        RESOLVE_CONFINADO_APP,
    ) {
        Ok(fd) => fd,
        Err(Errno::LOOP) => {
            return Err(ErroApi::novo(
                400,
                "publicado.origem_symlink_proibido",
                "A pasta da página passa por link simbólico.",
                false,
            ));
        }
        Err(_) => {
            return Err(ErroApi::novo(
                400,
                "publicado.origem_invalida",
                "A pasta da página não existe nesta área.",
                false,
            ));
        }
    };
    let mut nomes = Vec::new();
    let it = rustix::fs::Dir::read_from(&dir)
        .map_err(|e| ErroApi::interno(&format!("c4 listar pasta da página: {e}")))?;
    for ent in it {
        let ent = ent.map_err(|e| ErroApi::interno(&format!("c4 listar pasta da página: {e}")))?;
        let nome = ent.file_name().to_string_lossy().into_owned();
        if nome.starts_with('.') || nome == "nucleo-play.json" || nome == entrada {
            continue;
        }
        // `d_type` pode vir desconhecido: o tipo sai do `statat` sem seguir link.
        let tipo = rustix::fs::statat(&dir, nome.as_str(), rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
            .map(|st| rustix::fs::FileType::from_raw_mode(st.st_mode))
            .ok();
        if matches!(
            tipo,
            Some(rustix::fs::FileType::RegularFile | rustix::fs::FileType::Directory)
        ) {
            nomes.push(nome);
        }
    }
    nomes.sort();
    Ok(nomes)
}

/// Arquivos e bytes que a cópia levaria (para o ensaio): principal + vizinhos, pastas
/// percorridas sem seguir link e sem ocultos.
fn medir_copia(
    raiz_area: &Path,
    pasta_rel: &str,
    entrada: &str,
    vizinhos: &[String],
) -> (usize, u64, bool) {
    let base = raiz_area.join(pasta_rel);
    let mut itens = 0usize;
    let mut bytes = 0u64;
    let principal_ok = std::fs::symlink_metadata(base.join(entrada)).is_ok_and(|m| m.is_file());
    if principal_ok {
        itens += 1;
        bytes += std::fs::symlink_metadata(base.join(entrada)).map_or(0, |m| m.len());
    }
    let mut pilha: Vec<PathBuf> = vizinhos.iter().map(|v| base.join(v)).collect();
    let mut lidas = 0usize;
    while let Some(p) = pilha.pop() {
        lidas += 1;
        if lidas > 20_000 {
            break;
        }
        let Ok(m) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if m.is_file() {
            itens += 1;
            bytes = bytes.saturating_add(m.len());
        } else if m.is_dir()
            && let Ok(rd) = std::fs::read_dir(&p)
        {
            for e in rd.flatten() {
                if !e.file_name().to_string_lossy().starts_with('.') {
                    pilha.push(e.path());
                }
            }
        }
    }
    (itens, bytes, principal_ok)
}

/// : endereço de um app ou publicado na hospedagem por caminho (`https://<host>/<nome>/`);
/// `None` no modo subdomínio.
pub(crate) fn endereco_por_caminho(
    h: Option<&HospedagemConfigLinha>,
    nome: &str,
) -> Option<String> {
    h.and_then(|h| h.host_hospedagem.as_deref())
        .map(|host| format!("https://{host}/{nome}/"))
}

/// `servico operar publicado criar`: o miolo de `POST /api/v1/publicados`
/// (`efeito_criar_publicado`) com a área autorizada para escrita como na rota. Campos pelas
/// opções (`--slug --titulo --modo foto|aovivo|porta --origem-rel <pasta> [--entrada]
/// [--junto a,b] [--porta]`) ou por `--de-manifesto <playground/x/nucleo-play.json>` (esquema
/// estrito, confinado à área, sem link simbólico; `pagina` sem `modo` vira `aovivo` da pasta
/// inteira, `modo: "aovivo"` vira `aovivo` da entrada mais o `junto`, `modo: "foto"` vira foto;
/// `programa` vira porta). Só visibilidade `time`. A foto leva o principal (`entrada`, padrão
/// `index.html`) e o que está na pasta dele; o ao vivo aponta para a pasta (`origem_rel`), com
/// o `index.html` dela de principal e `arquivos_permitidos` `["*"]` ou o `junto` (`C4-27.3`).
pub(crate) async fn criar_publicado_pelo_operador(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let area_id = texto_de(dados, "area")
        .ok_or_else(|| crate::agentes_contas::erro_campo_invalido("/area"))?;
    if let Some(v) = texto_de(dados, "visibilidade")
        && v != "time"
    {
        return Err(visibilidade_so_time());
    }
    let (area, _papel) = nucleo
        .areas_srv
        .autorizar_ativa(ator, area_id, true)
        .await?;
    let raiz = PathBuf::from(&area.caminho);
    let plano = if let Some(caminho) = texto_de(dados, "de_manifesto") {
        if [
            "slug",
            "titulo",
            "modo",
            "origem_rel",
            "entrada",
            "descricao",
            "junto",
        ]
        .iter()
        .any(|k| texto_de(dados, k).is_some())
        {
            return Err(ErroApi::invalido(
                "--de-manifesto já traz slug, título, modo, pasta, entrada e junto; não misture com as opções.",
            ));
        }
        let rel = rel_na_area(&raiz, caminho)?;
        let raiz2 = raiz.clone();
        let rel2 = rel.clone();
        let bytes = tokio::task::spawn_blocking(move || ler_manifesto_play_confinado(&raiz2, &rel2))
            .await
            .map_err(|e| ErroApi::interno(&format!("c4 ler nucleo-play: {e}")))??;
        plano_de_manifesto(&bytes, &rel)?
    } else {
        let campo = |k: &str| {
            texto_de(dados, k)
                .map(str::to_owned)
                .ok_or_else(|| crate::agentes_contas::erro_campo_invalido(&format!("/{k}")))
        };
        let modo = match campo("modo")?.as_str() {
            "foto" => ModoPublicado::Foto,
            "aovivo" => ModoPublicado::Aovivo,
            "porta" => ModoPublicado::Porta,
            _ => return Err(ErroApi::invalido("--modo é foto, aovivo ou porta.")),
        };
        // `--junto a,b,pasta`: o que vai junto da entrada no ao vivo; sem ele, a pasta inteira.
        let junto = texto_de(dados, "junto");
        if junto.is_some() && modo != ModoPublicado::Aovivo {
            return Err(ErroApi::invalido("--junto só vale no modo aovivo."));
        }
        let alcance_aovivo = match (modo, junto) {
            (ModoPublicado::Aovivo, Some(j)) => j
                .split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_owned)
                .collect(),
            (ModoPublicado::Aovivo, None) => vec![AOVIVO_PASTA_INTEIRA.to_owned()],
            _ => Vec::new(),
        };
        PlanoPublicadoOperador {
            slug: campo("slug")?,
            titulo: campo("titulo")?,
            descricao: texto_de(dados, "descricao").unwrap_or_default().to_owned(),
            modo,
            pasta_rel: campo("origem_rel")?,
            entrada: texto_de(dados, "entrada")
                .unwrap_or(PRINCIPAL_AOVIVO)
                .to_owned(),
            alcance_aovivo,
        }
    };
    if texto_de(dados, "porta").is_some() && plano.modo != ModoPublicado::Porta {
        return Err(ErroApi::invalido("--porta só vale no modo porta."));
    }
    exigir_modo_publicado_ligado(plano.modo)?;
    let slug = exigir_slug(&plano.slug)?;
    let pasta_rel = validar_pasta_rel_app(&plano.pasta_rel).map_err(|_| {
        ErroApi::novo(
            400,
            "publicado.origem_invalida",
            "Pasta da página inválida (relativa à área, sem '..' nem oculto).",
            false,
        )
    })?;
    if plano.entrada.contains('/') || plano.entrada.starts_with('.') {
        return Err(ErroApi::novo(
            400,
            "publicado.origem_invalida",
            "A entrada é o nome de um arquivo da pasta.",
            false,
        ));
    }
    let ao_vivo = plano.modo == ModoPublicado::Aovivo;
    // Ao vivo: a pasta é a origem e o principal é o `index.html` dela (é o que o servidor de
    // conteúdo abre em `/`); outra entrada não teria como abrir.
    if ao_vivo && plano.entrada != PRINCIPAL_AOVIVO {
        return Err(ErroApi::novo(
            400,
            "publicado.origem_invalida",
            "No modo aovivo a entrada é o index.html da pasta.",
            false,
        ));
    }
    let entrada = plano.entrada.clone();
    // Lista a pasta pelo `openat2` confinado nos dois modos: pasta por link simbólico ou fora da
    // área é recusada já aqui (o servidor do ao vivo daria `404` em tudo).
    let (raiz2, pasta2, entrada2) = (raiz.clone(), pasta_rel.clone(), entrada.clone());
    let vizinhos =
        tokio::task::spawn_blocking(move || vizinhos_da_pasta(&raiz2, &pasta2, &entrada2))
            .await
            .map_err(|e| ErroApi::interno(&format!("c4 listar pasta: {e}")))??;
    let (origem_rel, arquivos_permitidos) = if ao_vivo {
        (pasta_rel.clone(), plano.alcance_aovivo.clone())
    } else {
        (format!("{pasta_rel}/{entrada}"), vizinhos.clone())
    };
    // Mesma validação do repositório, antes do ensaio também: `junto` com oculto, trancado,
    // manifesto ou `*` misturado não passa (`C4-27.3`), e título/descrição seguem `C4-34`.
    if ao_vivo {
        validar_origem_aovivo(&origem_rel, &arquivos_permitidos).map_err(erro_c4)?;
    }
    let textos = validar_textos_publicado(&TextosPublicado {
        titulo: Some(plano.titulo),
        descricao: Some(plano.descricao),
    })
    .map_err(erro_c4)?;
    let titulo = textos.titulo.unwrap_or_default();
    let descricao = textos.descricao.unwrap_or_default();
    if ensaiar {
        // O que sairia: na foto, o que a cópia leva; no ao vivo, o alcance de hoje (a pasta
        // inteira ou o `junto`), só para informar (o ao vivo não tem teto).
        let medir: Vec<String> = if ao_vivo
            && !matches!(arquivos_permitidos.as_slice(), [x] if x == AOVIVO_PASTA_INTEIRA)
        {
            arquivos_permitidos
                .iter()
                .filter(|x| x.as_str() != entrada)
                .cloned()
                .collect()
        } else {
            vizinhos.clone()
        };
        let (raiz2, pasta2, entrada2, viz2) =
            (raiz.clone(), pasta_rel.clone(), entrada.clone(), medir);
        let (itens, bytes, principal_ok) =
            tokio::task::spawn_blocking(move || medir_copia(&raiz2, &pasta2, &entrada2, &viz2))
                .await
                .map_err(|e| ErroApi::interno(&format!("c4 medir cópia: {e}")))?;
        let slug_em_uso: i64 = sqlx::query_scalar(
            "SELECT (SELECT COUNT(*) FROM publicados WHERE slug = ?1) \
                  + (SELECT COUNT(*) FROM apps_hospedados WHERE slug = ?1) \
                  + (SELECT COUNT(*) FROM apps_manuais WHERE slug = ?1)",
        )
        .bind(&slug)
        .fetch_one(nucleo.c4.nucleo())
        .await
        .map_err(|e| erro_sqlx("checar slug do publicado", e))?;
        let hospedagem = nucleo.c4.obter_hospedagem_config().await.map_err(erro_c4)?;
        // : no modo caminho o host único faz as vezes do domínio de publicados.
        let dominio_publicados = hospedagem.as_ref().is_some_and(|h| {
            !h.dominio_publicados.trim().is_empty() || h.host_hospedagem.is_some()
        });
        let endereco = endereco_por_caminho(hospedagem.as_ref(), &slug);
        let mut motivos = Vec::new();
        if !principal_ok {
            motivos.push(format!("principal ausente: {pasta_rel}/{entrada}"));
        }
        if !ao_vivo && itens > MAX_ITENS_FOTO {
            motivos.push(format!("itens demais: {itens} > {MAX_ITENS_FOTO}"));
        }
        if !ao_vivo && bytes > MAX_TAMANHO_FOTO_BYTES {
            motivos.push(format!(
                "cópia grande demais: {bytes} > {MAX_TAMANHO_FOTO_BYTES} bytes"
            ));
        }
        if slug_em_uso > 0 {
            motivos.push("slug em uso".to_owned());
        }
        if !dominio_publicados {
            motivos.push("hospedagem sem dominio_publicados".to_owned());
        }
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "slug": slug,
            "titulo": titulo,
            "modo": plano.modo.as_str(),
            "area_id": area.id,
            "origem_rel": origem_rel,
            "arquivos_permitidos": arquivos_permitidos,
            "itens": itens,
            "tamanho_bytes": bytes,
            "visibilidade": "time",
            "endereco": endereco,
            "criaria": motivos.is_empty(),
            "motivos": motivos,
        }));
    }
    let mut v = efeito_criar_publicado(
        srv,
        nucleo,
        &ator.pessoa,
        &area,
        PedidoCriarPublicado {
            slug: slug.clone(),
            titulo,
            descricao,
            modo: plano.modo,
            origem_rel,
            arquivos_permitidos,
            visibilidade: VisibilidadePublicado::Time,
            senha_hash: None,
            confirmar_servico_proprio_ou_publico: None,
        },
    )
    .await?;
    // : no modo caminho, o endereço do publicado é `https://<host>/<slug>/`.
    if let Some(e) = endereco_por_caminho(
        nucleo
            .c4
            .obter_hospedagem_config()
            .await
            .map_err(erro_c4)?
            .as_ref(),
        &slug,
    ) {
        v["endereco"] = json!(e);
    }
    Ok(v)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoAlterarPublicado {
    etag_base: String,
    #[serde(default)]
    visibilidade: Option<VisibilidadePublicado>,
    #[serde(default)]
    senha: Option<String>,
    #[serde(default)]
    arquivos_permitidos: Option<Vec<String>>,
    #[serde(default)]
    permitir_indexacao: Option<bool>,
    #[serde(default)]
    permitir_embed_midia: Option<bool>,
    #[serde(default)]
    confirmar_servico_proprio_ou_publico: Option<bool>,
    // A3: título e descrição (C4-34) na mesma transação e CAS do resto
    // (`atualizar_publicado_com_textos`, validados por `validar_textos_publicado`).
    #[serde(default)]
    titulo: Option<String>,
    #[serde(default)]
    descricao: Option<String>,
    // Previstos no C4-34, mexem em processo (unidade/contêiner): respondem 501.
    #[serde(default)]
    porta_local: Option<u16>,
    #[serde(default)]
    hibernar_inativo: Option<bool>,
}

fn visibilidade_de(s: &str) -> Result<VisibilidadePublicado, ErroApi> {
    serde_json::from_value(Value::String(s.to_owned()))
        .map_err(|_| ErroApi::interno("i2d: visibilidade gravada desconhecida"))
}

async fn alterar_publicado(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(slug): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    exigir_acao(&cab)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_completo(nucleo, &ator).await?;
    exigir_aparelho_que_muta(&cred)?;
    let slug = exigir_slug(&slug)?;
    let (idem, repetida) = idem_inicio(
        &srv,
        &ator.pessoa,
        "PATCH",
        format!("/api/v1/publicados/{slug}"),
        &cab,
        &corpo,
    )?;
    if let Some(r) = repetida {
        return Ok(r);
    }
    let c: CorpoAlterarPublicado = json_corpo(&corpo)?;
    let atual = publicado_visivel(nucleo, &ator, &slug).await?;
    // C4-34: só quem criou ou quem administra muda o publicado.
    if !(ator.admin() || atual.criado_por == ator.pessoa) {
        return Err(ErroApi::proibido(
            "Só quem criou ou quem administra altera este publicado.",
        ));
    }
    if c.porta_local.is_some() || c.hibernar_inativo.is_some() {
        return Err(nao_ligado_aqui("Trocar porta ou hibernação do publicado"));
    }
    // E1: na foto, a lista de vizinhos é a da cópia gravada; trocá-la sem copiar de novo
    // deixaria a configuração liberada (PUB-15) diferente do que é servido.
    if atual.modo == "foto" && c.arquivos_permitidos.is_some() {
        return Err(ErroApi::novo(
            422,
            "publicado.foto_exige_republicar",
            "Na cópia (foto), os arquivos mudam só republicando.",
            false,
        ));
    }
    // `atualizar_publicado` com `dominio_proprio = None` tira o domínio: o `PATCH` mantém o que
    // está gravado (trocar ou tirar é `PUT|DELETE .../dominio`). Domínio igual ao gravado não é
    // revalidado pelo C4, então o `PATCH` não resolve DNS (Z13c item 1).
    let (dominio_proprio, ips_dominio) = dominio_mantido(&atual);
    let senha_hash_nova = match c.senha {
        Some(s) => Some(derivar_senha(s).await?),
        None => None,
    };
    let arquivos_atuais: Vec<String> =
        serde_json::from_str(&atual.arquivos_permitidos_json).unwrap_or_default();
    let alteracao = AlteracaoPublicado {
        visibilidade: match c.visibilidade {
            Some(v) => v,
            None => visibilidade_de(&atual.visibilidade)?,
        },
        senha_hash_nova,
        dominio_proprio,
        ips_resolvidos_dominio: ips_dominio,
        arquivos_permitidos: c.arquivos_permitidos.unwrap_or(arquivos_atuais),
        permitir_indexacao: c
            .permitir_indexacao
            .unwrap_or(atual.permitir_indexacao != 0),
        permitir_embed_midia: c
            .permitir_embed_midia
            .unwrap_or(atual.permitir_embed_midia != 0),
        confirmar_servico_proprio_ou_publico: c.confirmar_servico_proprio_ou_publico,
        ator_pessoa: ator.pessoa.clone(),
        aprovado_por_admin_nivel3: false,
        etag_base: c.etag_base,
        etag: util::novo_id("et").map_err(|e| ErroApi::interno(&e))?,
    };
    let textos = TextosPublicado {
        titulo: c.titulo,
        descricao: c.descricao,
    };
    let mut linha = nucleo
        .c4
        .atualizar_publicado_com_textos(&slug, &alteracao, &textos, agora_s())
        .await
        .map_err(erro_c4)?;
    limpar_erro_publicado(nucleo, &mut linha).await;
    crate::i2_manutencao::cutucar_dreno(&srv);
    // A aprovação muda (o C4 a zera): a lista de domínios próprios da ponte também.
    crate::c4_ponte::invalidar_dominios();
    let v = json!({
        "ok": true,
        "publicado": publicado_json(&linha),
        "pendente_liberacao": pendente_liberacao(&linha),
    });
    Ok(idem_fim(&srv, &ator.pessoa, &idem, StatusCode::OK, &v))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoBilhetePublicado {
    #[serde(default)]
    caminho_relativo: Option<String>,
}

/// C4-03: bilhete de troca única para abrir o publicado no Domínio 2. Não grava a resposta na
/// idempotência (o bilhete em claro não pode ficar guardado), como o bilhete de app.
/// Publicado `senha`/`publico`/com domínio próprio sem liberação PUB-15 vigente: o C4 recusa com
/// `404 publicado.nao_encontrado` (Z12b item 2), repassado como está por `erro_c4`.
async fn emitir_bilhete_publicado(
    srv: State<Arc<Srv>>,
    ident: Extension<Identidade>,
    cred: Extension<Credencial>,
    slug: AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let alvo = slug.0.clone();
    let r = emitir_bilhete_publicado_dentro(srv, ident, cred, slug, cab, corpo).await;
    if let Err(e) = &r {
        crate::api::registrar_recusa_bilhete("publicado", &alvo, e);
    }
    r
}

async fn emitir_bilhete_publicado_dentro(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(slug): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    exigir_acao(&cab)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_completo(nucleo, &ator).await?;
    let slug = exigir_slug(&slug)?;
    let c: CorpoBilhetePublicado = json_corpo(&corpo)?;
    let p = publicado_visivel(nucleo, &ator, &slug).await?;
    let doms = dominios(&srv, nucleo).await?;
    let Some(dom_pub) = doms.dominio_publicados.as_deref() else {
        return Err(ErroApi::novo(
            503,
            "hospedagem.dominio_publicados_ausente",
            "Domínio de publicados não configurado.",
            false,
        ));
    };
    // C4-31.2: o domínio próprio liberado e com TLS ativo é o host da troca; senão o padrão
    // (no modo caminho,, o host único com `/<slug>/_nucleo/entrar`).
    let (host, url_troca) =
        crate::c4_estatico::troca_publicado(&p, dom_pub, doms.host_caminho.as_deref());

    let (origem_tipo, sessao_origem_ref) = match cred.sessao_web.as_deref() {
        Some(h) if h.len() >= 16 => (OrigemBilhete::Web, h.to_owned()),
        _ => (
            OrigemBilhete::Aparelho,
            format!("bearer:{}", util::sha256_hex(ator.pessoa.as_bytes())),
        ),
    };
    let entrada = EntradaEmitirBilhete {
        tipo_alvo: TipoAlvoBilhete::Publicado,
        alvo_slug: p.slug.clone(),
        host_exato_destino: host.clone(),
        caminho_relativo: c.caminho_relativo,
        pessoa: ator.pessoa.clone(),
        origem_tipo,
        sessao_origem_ref,
        modo_embutido: false,
        origem_fragmento: false,
        area_previa_id: None,
        pasta_previa_rel: None,
        epoca_seguranca_global: srv.banco.epoca_seguranca_global().unwrap_or(1).max(1),
        ttl_s: None,
    };
    let agora = agora_s();
    let emitido = nucleo
        .c4
        .emitir_bilhete(&entrada, agora)
        .await
        .map_err(erro_c4)?;
    registrar_acesso_publicado(nucleo, &p.slug, agora).await;
    let mut r = json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "bilhete": emitido.bilhete_claro.expor(),
            "host_destino": emitido.host_destino,
            "caminho_relativo": emitido.caminho_relativo,
            "url_lancador": format!("/publicados/{}/abrir", p.slug),
            "url_troca": url_troca,
            "expira_em": unix_para_iso(emitido.expira_em),
            "expira_em_unix": emitido.expira_em,
        }),
    );
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

// ------------------------------------------------------------ Z7: Nível 3 (CM-27) e remoção

/// Teto de pessoas num `PUT /apps/{app}/acessos`.
const MAX_PESSOAS_ACESSO: usize = 200;
/// Teto do valor de uma chave de app (`POST /apps/{app}/chaves`).
const MAX_VALOR_CHAVE: usize = 8 * 1024;

/// Corpo das rotas de Nível 3 sem outro campo.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoNivel3 {
    #[serde(default)]
    desafio_id: Option<String>,
}

/// Rota de ação de administrador já conferida: `X-Nucleo-Acao`, administrador pessoa, aparelho
/// que muta e `Idempotency-Key`. O Nível 3 vem depois (dentro da idempotência, quando há efeito).
struct PedidoAdmin<'a> {
    ator: Ator,
    nucleo: &'a Arc<NucleoDominio>,
    chave: String,
}

fn pedido_admin<'a>(
    srv: &'a Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
) -> Result<PedidoAdmin<'a>, ErroApi> {
    exigir_acao(cab)?;
    let (ator, nucleo) = exigir_admin_pessoa(srv, ident)?;
    exigir_aparelho_que_muta(cred)?;
    let chave = exigir_chave_idempotencia(cab)?;
    Ok(PedidoAdmin {
        ator,
        nucleo,
        chave,
    })
}

/// App hospedado que existe (quem chama já é administrador: o `404` real não é oráculo).
async fn app_existente(nucleo: &NucleoDominio, slug: &str) -> Result<AppHospedadoLinha, ErroApi> {
    nucleo
        .c4
        .obter_app(slug)
        .await
        .map_err(erro_c4)?
        .ok_or_else(app_nao_encontrado)
}

/// Rotas cujo efeito depende do `ajudante`: `501 servidor.nao_ligado` com `detalhes { motivo,
/// acao, prova_exigida }`, ANTES de pedir ou gastar o Nível 3 (A2, padrão do c5 e do c11). Quem
/// chama já conferiu quem pede, o corpo e o alvo; com o ajudante ligado, a prova
/// (`exigir_nivel3` com `acao` e o alvo da tabela do módulo) entra aqui, depois dessas recusas.
fn sem_ajudante(acao: &'static str, oque: &str) -> ErroApi {
    nao_ligado_aqui(oque).com_detalhes(json!({
        "motivo": "depende do ajudante, que o núcleo ainda não tem",
        "acao": acao,
        "prova_exigida": "nivel3_admin",
    }))
}

#[cfg(unix)]
const RESOLVE_CONFINADO_APP: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);

const MAX_VARREDURA_APPS_AREA: usize = 200;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPublicarApp {
    #[serde(default)]
    area_id: Option<String>,
    #[serde(default)]
    pasta_rel: Option<String>,
    #[serde(default)]
    desafio_id: Option<String>,
}

fn validar_pasta_rel_app(bruto: &str) -> Result<String, ErroApi> {
    let rel = bruto.trim().trim_matches('/');
    if rel.is_empty()
        || rel.len() > 240
        || rel.contains('\\')
        || rel.contains('\0')
        || rel.chars().any(char::is_control)
        || rel
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('.'))
    {
        return Err(ErroApi::novo(
            400,
            "app.pasta_rel_invalida",
            "pasta_rel do app deve ser caminho relativo seguro dentro da área.",
            false,
        ));
    }
    Ok(rel.to_owned())
}

/// Lê `nucleo-app.json` confinado à raiz da área via `openat2` (`RESOLVE_BENEATH | NO_SYMLINKS`),
/// recusando symlinks, travessias e arquivos acima de `MAX_MANIFESTO_APP_BYTES` (`64 KiB`).
async fn ler_manifesto_confinado(
    raiz_area: PathBuf,
    pasta_rel: String,
) -> Result<Option<Vec<u8>>, ErroApi> {
    tokio::task::spawn_blocking(move || ler_manifesto_confinado_sync(&raiz_area, &pasta_rel))
        .await
        .map_err(|e| ErroApi::interno(&format!("c4 ler manifesto: {e}")))?
}

fn ler_manifesto_confinado_sync(
    raiz_area: &Path,
    pasta_rel: &str,
) -> Result<Option<Vec<u8>>, ErroApi> {
    let raiz_real = match std::fs::canonicalize(raiz_area) {
        Ok(p) => p,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(ErroApi::interno(&format!(
                "c4 raiz da área indisponível: {e}"
            )));
        }
    };
    if crate::config::caminho_raiz_proibido(&raiz_real) {
        return Err(ErroApi::proibido(
            "Raiz da área recusada pela política de segurança.",
        ));
    }
    let rel_manifesto = format!("{pasta_rel}/nucleo-app.json");
    #[cfg(unix)]
    let arq = {
        let raiz_fd = openat(
            CWD,
            &raiz_real,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|e| ErroApi::interno(&format!("c4 abrir raiz da área: {e}")))?;
        match openat2_confinado(
            &raiz_fd,
            &rel_manifesto,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            RESOLVE_CONFINADO_APP,
        ) {
            Ok(fd) => std::fs::File::from(fd),
            Err(Errno::NOENT | Errno::NOTDIR) => return Ok(None),
            Err(Errno::LOOP) => {
                return Err(ErroApi::novo(
                    400,
                    "app.manifesto_symlink_proibido",
                    "Manifesto ou pasta do app contém link simbólico proibido (C5-06).",
                    false,
                ));
            }
            Err(Errno::XDEV) => {
                return Err(ErroApi::novo(
                    400,
                    "app.manifesto_fora_da_area",
                    "Manifesto fora dos limites da área.",
                    false,
                ));
            }
            Err(e) => {
                return Err(ErroApi::interno(&format!(
                    "c4 openat2 '{rel_manifesto}': {e}"
                )));
            }
        }
    };
    #[cfg(not(unix))]
    let arq = match std::fs::File::open(raiz_real.join(&rel_manifesto)) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(ErroApi::interno(&format!(
                "c4 abrir '{rel_manifesto}': {e}"
            )));
        }
    };

    let meta = arq
        .metadata()
        .map_err(|e| ErroApi::interno(&format!("c4 stat manifesto: {e}")))?;
    if !meta.is_file() {
        return Err(ErroApi::novo(
            400,
            "app.manifesto_invalido",
            "nucleo-app.json deve ser arquivo regular.",
            false,
        ));
    }
    use std::io::Read as _;
    let mut buf = Vec::new();
    let limite = u64::try_from(MAX_MANIFESTO_APP_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
    arq.take(limite)
        .read_to_end(&mut buf)
        .map_err(|e| ErroApi::interno(&format!("c4 ler manifesto: {e}")))?;
    if buf.len() > MAX_MANIFESTO_APP_BYTES {
        return Err(ErroApi::novo(
            400,
            "app.manifesto_invalido",
            "nucleo-app.json excede o limite de 64 KiB.",
            false,
        ));
    }
    Ok(Some(buf))
}

/// Descobre pastas filhas não-symlink em `<raiz_area>/apps` para localização determinística por `manifesto.nome`.
async fn listar_subpastas_apps_confinado(raiz_area: PathBuf) -> Vec<String> {
    tokio::task::spawn_blocking(move || {
        let Ok(raiz_real) = std::fs::canonicalize(&raiz_area) else {
            return Vec::new();
        };
        if crate::config::caminho_raiz_proibido(&raiz_real) {
            return Vec::new();
        }
        let dir_apps = raiz_real.join("apps");
        let Ok(meta_apps) = std::fs::symlink_metadata(&dir_apps) else {
            return Vec::new();
        };
        if meta_apps.file_type().is_symlink() || !meta_apps.is_dir() {
            return Vec::new();
        }
        let Ok(entries) = std::fs::read_dir(&dir_apps) else {
            return Vec::new();
        };
        let mut pastas = Vec::new();
        for entry in entries.flatten().take(MAX_VARREDURA_APPS_AREA) {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            let Some(nome) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if nome.starts_with('.') || nome.contains('/') || nome.contains('\\') {
                continue;
            }
            pastas.push(format!("apps/{nome}"));
        }
        pastas.sort();
        pastas
    })
    .await
    .unwrap_or_default()
}

/// Localiza e lê o manifesto `nucleo-app.json` do app em áreas ativas (confinado via `openat2`).
async fn localizar_manifesto_app(
    nucleo: &NucleoDominio,
    slug: &str,
    app_atual: Option<&AppHospedadoLinha>,
    area_id_req: Option<&str>,
    pasta_rel_req: Option<&str>,
) -> Result<(String, String, Vec<u8>), ErroApi> {
    let mut defs = nucleo
        .areas_srv
        .areas_definicoes()
        .await
        .map_err(|e| ErroApi::interno(&format!("c4 listar áreas ativas: {}", e.mensagem)))?;
    defs.sort_by(|a, b| a.id.cmp(&b.id));

    let area_explicita = area_id_req
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| app_atual.and_then(|a| a.area_id.clone()));

    let pasta_explicita = match pasta_rel_req {
        Some(p) => Some(validar_pasta_rel_app(p)?),
        None => app_atual
            .map(|a| a.pasta_rel.trim())
            .filter(|s| !s.is_empty())
            .map(validar_pasta_rel_app)
            .transpose()?,
    };

    if let Some(area_id) = area_explicita {
        let Some(area) = defs.into_iter().find(|a| a.id == area_id) else {
            return Err(ErroApi::novo(
                404,
                "area.nao_encontrada",
                "Área do app não existe ou está arquivada.",
                false,
            ));
        };
        let pasta_rel = pasta_explicita.unwrap_or_else(|| format!("apps/{slug}"));
        let Some(bytes) =
            ler_manifesto_confinado(PathBuf::from(&area.caminho), pasta_rel.clone()).await?
        else {
            return Err(ErroApi::novo(
                404,
                "app.manifesto_nao_encontrado",
                "Manifesto nucleo-app.json não encontrado na pasta do app.",
                false,
            ));
        };
        return Ok((area.id, pasta_rel, bytes));
    }

    let pasta_padrao = pasta_explicita
        .clone()
        .unwrap_or_else(|| format!("apps/{slug}"));
    let mut encontrados: Vec<(String, String, Vec<u8>)> = Vec::new();
    for area in &defs {
        if let Some(bytes) =
            ler_manifesto_confinado(PathBuf::from(&area.caminho), pasta_padrao.clone()).await?
        {
            encontrados.push((area.id.clone(), pasta_padrao.clone(), bytes));
        }
    }

    if encontrados.is_empty() && pasta_explicita.is_none() {
        for area in &defs {
            let subpastas = listar_subpastas_apps_confinado(PathBuf::from(&area.caminho)).await;
            for pasta_rel in subpastas {
                if pasta_rel == pasta_padrao {
                    continue;
                }
                let Ok(Some(bytes)) =
                    ler_manifesto_confinado(PathBuf::from(&area.caminho), pasta_rel.clone()).await
                else {
                    continue;
                };
                if serde_json::from_slice::<Value>(&bytes)
                    .ok()
                    .and_then(|v| v.get("nome").and_then(Value::as_str).map(str::to_owned))
                    .as_deref()
                    == Some(slug)
                {
                    encontrados.push((area.id.clone(), pasta_rel, bytes));
                }
            }
        }
    }

    match encontrados.len() {
        0 => Err(ErroApi::novo(
            404,
            "app.manifesto_nao_encontrado",
            "Manifesto nucleo-app.json não encontrado nas áreas ativas.",
            false,
        )),
        1 => {
            let Some(unico) = encontrados.into_iter().next() else {
                return Err(ErroApi::interno("c4 manifesto ausente após contagem 1"));
            };
            Ok(unico)
        }
        _ => Err(ErroApi::novo(
            409,
            "app.manifesto_ambiguo",
            "Mais de uma área contém manifesto para este app; informe area_id.",
            false,
        )),
    }
}

/// Pré-valida campos de `tarefas_periodicas`, `chaves` e `env_publico` contra as restrições do C6
/// (`C6-09`) ANTES de consumir a prova Nível 3, evitando queimar Passkey em manifesto rejeitado.
fn prevalidar_manifesto_para_c6(slug: &str, manifesto: &ManifestoApp) -> Result<(), ErroApi> {
    if manifesto.nome != slug {
        return Err(ErroApi::novo(
            400,
            "app.manifesto_invalido",
            "manifesto.nome diverge do slug informado na rota.",
            false,
        )
        .com_regra_texto("C4-15.2.1"));
    }
    validar_env_nao_secreto(&manifesto.env_publico).map_err(|e| {
        ErroApi::novo(400, "app.manifesto_invalido", &e.mensagem, false).com_regra_texto("C6-09.4")
    })?;
    if manifesto.env_publico.contains_key("ORQ_RUNTIME") {
        return Err(ErroApi::novo(
            400,
            "app.manifesto_invalido",
            "env_publico não pode sobrescrever ORQ_RUNTIME.",
            false,
        )
        .com_regra_texto("C6-09.4"));
    }
    let mut nomes_chaves = HashSet::with_capacity(manifesto.chaves.len());
    for k in &manifesto.chaves {
        if k.nome == "ORQ_RUNTIME" || k.nome.starts_with("NUCLEO_") {
            return Err(ErroApi::novo(
                400,
                "app.manifesto_invalido",
                &format!(
                    "Chave declarada '{}' não pode sobrescrever variável protegida.",
                    k.nome
                ),
                false,
            )
            .com_regra_texto("C6-09.4"));
        }
        validar_chave_env_nao_secreto(&k.nome).map_err(|e| {
            ErroApi::novo(
                400,
                "app.manifesto_invalido",
                &format!("Chave declarada '{}': {}", k.nome, e.mensagem),
                false,
            )
            .com_regra_texto("C6-09.4")
        })?;
        nomes_chaves.insert(k.nome.as_str());
    }
    for k in manifesto.env_publico.keys() {
        if nomes_chaves.contains(k.as_str()) {
            return Err(ErroApi::novo(
                400,
                "app.manifesto_invalido",
                &format!("env_publico['{k}'] colide com chave secreta declarada no manifesto."),
                false,
            )
            .com_regra_texto("C4-09.3"));
        }
    }
    for t in &manifesto.tarefas_periodicas {
        let item_id = format!("app_timer:{slug}:{}", t.id);
        if item_id.len() < 8 || item_id.len() > 64 {
            return Err(ErroApi::novo(
                400,
                "app.manifesto_invalido",
                &format!(
                    "Identificador composto '{item_id}' da tarefa '{}' excede o teto de 64 bytes do C6.",
                    t.id
                ),
                false,
            )
            .com_regra_texto("C4-18.2"));
        }
        let timer_slug = format!("{slug}.{}", t.id);
        validar_slug_agenda(&timer_slug).map_err(|e| {
            ErroApi::novo(400, "app.manifesto_invalido", &e.mensagem, false)
                .com_regra_texto("C4-18.2")
        })?;
        let Some((exec, args)) = t.comando.split_first() else {
            return Err(ErroApi::novo(
                400,
                "app.manifesto_invalido",
                &format!("Comando argv vazio na tarefa '{}'.", t.id),
                false,
            )
            .com_regra_texto("C4-18.2"));
        };
        validar_executavel_argv(exec).map_err(|e| {
            ErroApi::novo(400, "app.manifesto_invalido", &e.mensagem, false)
                .com_regra_texto("C6-09.1")
        })?;
        validar_args_argv(args).map_err(|e| {
            ErroApi::novo(400, "app.manifesto_invalido", &e.mensagem, false)
                .com_regra_texto("C6-09.1")
        })?;
        if t.comando.iter().any(|a| {
            a.is_empty()
                || a.chars().any(|ch| {
                    let u = ch as u32;
                    u <= 0x1F || u == 0x7F || (0x80..=0x9F).contains(&u)
                })
        }) {
            return Err(ErroApi::novo(
                400,
                "app.manifesto_invalido",
                &format!(
                    "Comando argv inválido na tarefa '{}' (não aceita controles C0/C1 nem vazio).",
                    t.id
                ),
                false,
            )
            .com_regra_texto("C4-18.2"));
        }
    }
    Ok(())
}

/// Garante `<raiz_dados_apps>/<slug>` como diretório real (nunca symlink) com modo `0700`,
/// usando `openat(O_DIRECTORY|O_NOFOLLOW)` + `mkdirat(0o700)` + `openat2(RESOLVE_CONFINADO_APP)`
/// para eliminar janela TOCTOU.
async fn garantir_dir_dados_app(raiz_dados: PathBuf, slug: String) -> Result<PathBuf, ErroApi> {
    tokio::task::spawn_blocking(move || {
        validar_raiz_dados_apps(&raiz_dados).map_err(|msg| ErroApi::proibido(&msg))?;
        if let Ok(m) = std::fs::symlink_metadata(&raiz_dados) {
            if m.file_type().is_symlink() || !m.is_dir() {
                return Err(ErroApi::interno(
                    "c4 pasta_dados_apps não é diretório real (symlink proibido).",
                ));
            }
        } else {
            std::fs::create_dir_all(&raiz_dados)
                .map_err(|e| ErroApi::interno(&format!("c4 criar pasta_dados_apps: {e}")))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let _ =
                    std::fs::set_permissions(&raiz_dados, std::fs::Permissions::from_mode(0o700));
            }
        }
        let raiz_real = std::fs::canonicalize(&raiz_dados)
            .map_err(|e| ErroApi::interno(&format!("c4 canonicalizar pasta_dados_apps: {e}")))?;
        validar_raiz_dados_apps(&raiz_real).map_err(|msg| ErroApi::proibido(&msg))?;

        #[cfg(unix)]
        {
            let raiz_fd = openat(
                CWD,
                &raiz_real,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .map_err(|e| ErroApi::interno(&format!("c4 abrir pasta_dados_apps: {e}")))?;
            let criado = match mkdirat(&raiz_fd, &slug, Mode::from_bits_truncate(0o700)) {
                Ok(()) => true,
                Err(Errno::EXIST) => false,
                Err(e) => {
                    return Err(ErroApi::interno(&format!(
                        "c4 criar pasta de dados do app: {e}"
                    )));
                }
            };
            let dir_fd = openat2_confinado(
                &raiz_fd,
                &slug,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
                RESOLVE_CONFINADO_APP,
            )
            .map_err(|e| match e {
                Errno::LOOP | Errno::NOTDIR | Errno::XDEV => ErroApi::novo(
                    400,
                    "app.pasta_dados_invalida",
                    "Diretório de dados do app não pode ser link simbólico.",
                    false,
                ),
                _ => ErroApi::interno(&format!("c4 abrir pasta de dados do app: {e}")),
            })?;
            if criado {
                let _ = fchmod(&dir_fd, Mode::from_bits_truncate(0o700));
            }
            let proc_fd = PathBuf::from(format!("/proc/self/fd/{}", dir_fd.as_raw_fd()));
            if proc_fd.exists() {
                std::fs::canonicalize(&proc_fd).map_err(|e| {
                    ErroApi::interno(&format!("c4 canonicalizar pasta de dados do app: {e}"))
                })
            } else {
                Ok(raiz_real.join(&slug))
            }
        }
        #[cfg(not(unix))]
        {
            let dir_app = raiz_real.join(&slug);
            if let Ok(m) = std::fs::symlink_metadata(&dir_app) {
                if m.file_type().is_symlink() || !m.is_dir() {
                    return Err(ErroApi::novo(
                        400,
                        "app.pasta_dados_invalida",
                        "Diretório de dados do app não pode ser link simbólico.",
                        false,
                    ));
                }
            } else {
                std::fs::create_dir(&dir_app).map_err(|e| {
                    ErroApi::interno(&format!("c4 criar pasta de dados do app: {e}"))
                })?;
            }
            std::fs::canonicalize(&dir_app).map_err(|e| {
                ErroApi::interno(&format!("c4 canonicalizar pasta de dados do app: {e}"))
            })
        }
    })
    .await
    .map_err(|e| ErroApi::interno(&format!("c4 garantir dir dados app: {e}")))?
}

/// Pré-checagem barata de colisão de slug/porta ANTES de consumir Nível 3 (`C4-09`).
async fn verificar_colisao_slug_ou_porta_pre_n3(
    nucleo: &NucleoDominio,
    slug: &str,
    porta_local: Option<u16>,
) -> Result<(), ErroApi> {
    let colisao_slug: i64 = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM publicados WHERE slug = ?1) \
              + (SELECT COUNT(*) FROM apps_manuais WHERE slug = ?1)",
    )
    .bind(slug)
    .fetch_one(nucleo.c4.nucleo())
    .await
    .map_err(|e| erro_sqlx("checar colisao slug hospedagem", e))?;
    if colisao_slug > 0 {
        return Err(ErroApi::novo(
            409,
            "hospedagem.colisao_slug_ou_porta",
            "Slug já está em uso por outro publicado ou app manual.",
            false,
        )
        .com_regra_texto("C4-09"));
    }
    if let Some(porta) = porta_local {
        let p_i64 = i64::from(porta);
        let prefixo_url = format!("http://127.0.0.1:{porta}");
        let prefixo_url_barra = format!("{prefixo_url}/%");
        let colisao_porta: i64 = sqlx::query_scalar(
            "SELECT (SELECT COUNT(*) FROM apps_hospedados WHERE slug != ?1 AND porta_local = ?2) \
                  + (SELECT COUNT(*) FROM publicados WHERE porta_local = ?2) \
                  + (SELECT COUNT(*) FROM apps_manuais \
                      WHERE upstream_url = ?3 OR upstream_url LIKE ?4)",
        )
        .bind(slug)
        .bind(p_i64)
        .bind(&prefixo_url)
        .bind(&prefixo_url_barra)
        .fetch_one(nucleo.c4.nucleo())
        .await
        .map_err(|e| erro_sqlx("checar colisao porta hospedagem", e))?;
        if colisao_porta > 0 {
            return Err(ErroApi::novo(
                409,
                "hospedagem.colisao_slug_ou_porta",
                "Porta local já está em uso por outro app ou publicado.",
                false,
            )
            .com_regra_texto("C4-09"));
        }
    }
    Ok(())
}

/// Cancela todos os `item_id`s em voo no executor A6 em paralelo sob um prazo compartilhado (`<= 2 s`).
async fn cancelar_itens_a6_em_paralelo(
    executor: &crate::c6_executor::EstadoExecutorA6,
    item_ids: &[String],
    prazo_total: Duration,
) {
    if item_ids.is_empty() {
        return;
    }
    let futuros = item_ids.iter().map(|item_id| {
        executor.cancelar_e_aguardar(
            item_id,
            crate::c6_executor::MotivoCancelamento::Desligamento,
            prazo_total,
        )
    });
    let _ = tokio::time::timeout(prazo_total, futures_util::future::join_all(futuros)).await;
}

/// Reverte a publicação em andamento e, se o app estava `parado` antes da tentativa, restaura
/// `estado = 'parado'` sem ressuscitá-lo para `no_ar` (`C4-15`, `C4-16.1`).
async fn reverter_publicacao_preservando_estado(
    nucleo: &NucleoDominio,
    slug: &str,
    pub_id: &str,
    era_parado: bool,
    motivo: &str,
    redator: &RedatorSegredos,
) {
    let _ = nucleo
        .c4
        .reverter_publicacao_app(slug, pub_id, motivo, "", redator, agora_s())
        .await;
    if era_parado {
        let _ = sqlx::query(
            "UPDATE apps_hospedados \
                SET estado = 'parado', atualizado_em = ?1 \
              WHERE slug = ?2 AND estado = 'no_ar'",
        )
        .bind(agora_s())
        .bind(slug)
        .execute(nucleo.c4.nucleo())
        .await;
    }
}

/// Gera segredo HMAC-SHA256 de 256 bits cifrado no escopo HKDF `app:<slug>` (`C4-11`, `C4-17.1`).
fn gerar_segredo_hmac_app_enc(nucleo: &NucleoDominio, slug: &str) -> Result<String, ErroApi> {
    let mut bruto = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *bruto).map_err(|_| {
        ErroApi::interno("c4 publicar: entropia CSPRNG indisponível para segredo HMAC do app")
    })?;
    let claro =
        Zeroizing::new(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bruto.as_slice()));
    let escopo = escopo_cofre_app(slug).map_err(erro_c4)?;
    nucleo
        .cofre
        .cifrar_no_escopo(&escopo, claro.as_str())
        .map_err(|e| ErroApi::interno(&format!("c4 cifrar segredo HMAC do app: {e}")))
}

/// Nome reservado da chave de escopo `app` que guarda o segredo de identidade do app
/// importado pelo operador (`cofre gravar --escopo app:<app> --nome NUCLEO_IDENTIDADE_APP`): o
/// mesmo segredo com que o processo vivo do app já valida a identidade, para a fase dupla não
/// trocar credencial. `NUCLEO_*` é reservado no manifesto (`C4-17.3`): nenhum app declara esse
/// nome e o C6 nunca o injeta em `app_timer`.
pub(crate) const NOME_CHAVE_IDENTIDADE_APP: &str = "NUCLEO_IDENTIDADE_APP";

/// O segredo de identidade importado pelo operador, ainda cifrado no escopo `app:<slug>` (o mesmo
/// escopo HKDF de `apps_hospedados.segredo_hmac_enc`), se houver e estiver válido.
async fn segredo_identidade_importado(
    nucleo: &NucleoDominio,
    slug: &str,
) -> Result<Option<String>, ErroApi> {
    sqlx::query_scalar::<_, String>(
        "SELECT valor_enc FROM chaves_cofre \
          WHERE escopo = 'app' AND dono_ou_app_id = ?1 AND nome = ?2 \
            AND tipo_valor = 'secreto_local' AND valor_enc LIKE 'v2:%' \
            AND (expira_em IS NULL OR expira_em > ?3)",
    )
    .bind(slug)
    .bind(NOME_CHAVE_IDENTIDADE_APP)
    .bind(agora_s())
    .fetch_optional(nucleo.c4.nucleo())
    .await
    .map_err(|e| erro_sqlx("ler segredo de identidade importado", e))
}

/// Segredo de identidade que a publicação grava em `apps_hospedados.segredo_hmac_enc` e de onde
/// ele vem: `importado` (a chave [`NOME_CHAVE_IDENTIDADE_APP`] do operador vence),
/// `preservado` (o `v2:` que o app já tem) ou `novo` (CSPRNG, como antes). Com `gerar = false`
/// (ensaio) só diz a origem e não gera nada (o texto volta vazio).
async fn segredo_identidade_para_publicar(
    nucleo: &NucleoDominio,
    slug: &str,
    gerar: bool,
) -> Result<(String, &'static str), ErroApi> {
    if let Some(enc) = segredo_identidade_importado(nucleo, slug).await? {
        return Ok((enc, "importado"));
    }
    if let Some((enc, _)) = nucleo
        .c4
        .obter_segredo_hmac_app(slug)
        .await
        .map_err(erro_c4)?
        && enc.starts_with("v2:")
    {
        return Ok((enc, "preservado"));
    }
    if gerar {
        Ok((gerar_segredo_hmac_app_enc(nucleo, slug)?, "novo"))
    } else {
        Ok((String::new(), "novo"))
    }
}

/// Depois de `cofre gravar` do segredo de identidade: se o app já está em
/// `apps_hospedados`, passa a assinar com o segredo importado na hora (o proxy e a ponte leem
/// `segredo_hmac_enc` a cada pedido). Devolve se adotou.
pub(crate) async fn adotar_segredo_identidade(
    nucleo: &NucleoDominio,
    slug: &str,
) -> Result<bool, ErroApi> {
    let Some(enc) = segredo_identidade_importado(nucleo, slug).await? else {
        return Ok(false);
    };
    let r = sqlx::query(
        "UPDATE apps_hospedados SET segredo_hmac_enc = ?1, atualizado_em = ?2 WHERE slug = ?3",
    )
    .bind(&enc)
    .bind(agora_s())
    .bind(slug)
    .execute(nucleo.c4.nucleo())
    .await
    .map_err(|e| erro_sqlx("adotar segredo de identidade do app", e))?;
    Ok(r.rows_affected() > 0)
}

/// O app de `cofre gravar --escopo app:<app>` existe e que chaves ele declara: o app já
/// registrado em `apps_hospedados` (chaves gravadas na última publicação) e, com `--manifesto`,
/// as do manifesto que vai ser publicado (o mesmo validador do `app publicar`; o `nome` tem de
/// ser o app). Nem registrado nem com manifesto: `404 app.nao_encontrado`. Devolve o slug
/// normalizado, as chaves declaradas e se o app já está registrado.
pub(crate) async fn app_para_chave_do_operador(
    nucleo: &NucleoDominio,
    app: &str,
    manifesto: Option<&[u8]>,
) -> Result<(String, HashSet<String>, bool), ErroApi> {
    let slug = exigir_slug(app)?;
    let registrado = nucleo.c4.obter_app(&slug).await.map_err(erro_c4)?;
    if registrado.is_none() && manifesto.is_none() {
        return Err(ErroApi::novo(
            404,
            "app.nao_encontrado",
            "App não registrado no núcleo; passe --manifesto <nucleo-app.json> do app.",
            false,
        ));
    }
    let mut declaradas: HashSet<String> = HashSet::new();
    if let Some(a) = &registrado {
        let lista: Vec<ChaveDeclaradaApp> = serde_json::from_str(&a.chaves_declaradas_json)
            .map_err(|_| ErroApi::interno("c4: chaves_declaradas_json ilegível"))?;
        declaradas.extend(lista.into_iter().map(|k| k.nome));
    }
    if let Some(bytes) = manifesto {
        let m = parsear_e_validar_manifesto_app(bytes).map_err(erro_c4)?;
        if m.nome != slug {
            return Err(ErroApi::novo(
                400,
                "app.manifesto_invalido",
                "O nome do manifesto não é o do --escopo app:<app>.",
                false,
            ));
        }
        declaradas.extend(m.chaves.into_iter().map(|k| k.nome));
    }
    Ok((slug, declaradas, registrado.is_some()))
}

/// O núcleo ainda não roda processo de app hospedado: um `app_timer` rodaria como o
/// usuário do serviço, sem a pasta de dados nem as chaves do app. Enquanto for assim, `app
/// tarefas ligar` recusa (`409 app.sem_processo_no_nucleo`); vira junto com o runtime de apps.
const NUCLEO_RODA_PROCESSO_DE_APP: bool = false;

/// `servico operar app tarefas ligar|desligar --app <slug> [--tarefa <id>]`: vira os
/// `app_timer` do app junto com o processo no corte da fase dupla, pelo mesmo miolo do
/// pausar/ligar da tela (`c6_agenda::pausar_ou_ligar_item_c6`: `etag`, marco de religada,
/// auditoria com `via = operador_local`). `--tarefa` é o `id` da tarefa no manifesto. Antes de
/// mudar qualquer um, confere todos: ligar exige processo do app sob o núcleo (hoje nunca:
/// [`NUCLEO_RODA_PROCESSO_DE_APP`]), app `no_ar` e pausa à mão (ou da publicação com
/// `--tarefas desligadas`). `ensaiar` diz o que mudaria.
pub(crate) async fn tarefas_pelo_operador(
    nucleo: &NucleoDominio,
    pessoa: &str,
    app: &str,
    tarefa: Option<&str>,
    ligar: bool,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    use nucleo_agenda::c6::fontes_e_bastidores::MotivoSuspensaoItem as M;
    let slug = exigir_slug(app)?;
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM agenda_itens WHERE tipo = 'app_timer' AND app_slug = ?1 ORDER BY id",
    )
    .bind(&slug)
    .fetch_all(nucleo.c4.nucleo())
    .await
    .map_err(|e| erro_sqlx("ler app_timer do app", e))?;
    let mut itens = Vec::with_capacity(ids.len());
    for id in &ids {
        if let Some(i) = nucleo.c6.obter_item(id).await.map_err(erro_c6)? {
            itens.push(i);
        }
    }
    if let Some(t) = tarefa.map(str::trim).filter(|t| !t.is_empty()) {
        let id_alvo = format!("app_timer:{slug}:{t}");
        let slug_alvo = format!("{slug}.{t}");
        itens.retain(|i| i.id == id_alvo || i.slug == slug_alvo);
        if itens.is_empty() {
            return Err(ErroApi::novo(
                404,
                "app.tarefa_nao_encontrada",
                &format!("O app '{slug}' não tem a tarefa '{t}' publicada."),
                false,
            ));
        }
    } else if itens.is_empty() {
        return Err(ErroApi::novo(
            404,
            "app.sem_tarefas",
            &format!("O app '{slug}' não tem tarefa periódica publicada."),
            false,
        ));
    }
    if ligar && !NUCLEO_RODA_PROCESSO_DE_APP {
        return Err(ErroApi::novo(
            409,
            "app.sem_processo_no_nucleo",
            "O processo deste app não roda sob o núcleo (fase dupla: o app e as tarefas dele \
             seguem no sistema anterior). As tarefas só se ligam junto com o processo, quando \
             o núcleo rodar o app com o usuário e a pasta de dados dele.",
            false,
        )
        .com_detalhes(json!({ "app": slug })));
    }
    if ligar {
        let estado = nucleo
            .c4
            .obter_app(&slug)
            .await
            .map_err(erro_c4)?
            .map(|a| a.estado);
        if estado.as_deref() != Some("no_ar") {
            return Err(ErroApi::novo(
                409,
                "app.nao_no_ar",
                "Só se ligam as tarefas de app no ar.",
                false,
            )
            .com_detalhes(json!({ "estado": estado })));
        }
        if let Some(i) = itens
            .iter()
            .find(|i| !matches!(i.suspensa_por, M::Nenhum | M::Manual))
        {
            return Err(ErroApi::novo(
                409,
                "agenda.item_suspenso",
                &format!(
                    "A tarefa {} está suspensa por '{}'; resolva o motivo antes de ligar.",
                    i.id,
                    i.suspensa_por.as_str_sql()
                ),
                false,
            )
            .com_detalhes(json!({ "id": i.id, "suspensa_por": i.suspensa_por.as_str_sql() })));
        }
    }
    let operacao = if ligar { "ligar" } else { "desligar" };
    if ensaiar {
        let mut mudariam = 0usize;
        let tarefas: Vec<Value> = itens
            .iter()
            .map(|i| {
                let ativo = i.ligada && i.suspensa_por == M::Nenhum;
                let muda = if ligar { !ativo } else { i.ligada };
                mudariam += usize::from(muda);
                json!({
                    "id": i.id,
                    "slug": i.slug,
                    "ligada": i.ligada,
                    "suspensa_por": i.suspensa_por.as_str_sql(),
                    "proxima_em": i.proxima_em,
                    "ficaria_ligada": ligar,
                    "muda": muda,
                })
            })
            .collect();
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "app": slug,
            "operacao": operacao,
            "tarefas": tarefas,
            "mudariam": mudariam,
        }));
    }
    let mut tarefas = Vec::with_capacity(itens.len());
    for i in &itens {
        let r = crate::c6_agenda::pausar_ou_ligar_item_c6(
            nucleo,
            i,
            &i.etag,
            ligar,
            pessoa,
            crate::operador_local::ORIGEM,
        )
        .await?;
        tarefas.push(r);
    }
    Ok(json!({
        "ok": true,
        "app": slug,
        "operacao": operacao,
        "tarefas": tarefas,
    }))
}

async fn queimar_desafio_n3_db(nucleo: &NucleoDominio, desafio_id: &str) {
    let _ = sqlx::query(
        "UPDATE auth_desafios SET estado = 'queimado' WHERE id = ?1 AND estado = 'consumido'",
    )
    .bind(desafio_id)
    .execute(nucleo.c4.nucleo())
    .await;
}

/// Estado do app que deixa publicar (`C4-16.2`, `C4-15.1`): arquivado e publicação em curso
/// recusam. Devolve a linha atual (ou `None` na 1ª publicação). Rota e operador local.
async fn conferir_app_para_publicar(
    nucleo: &NucleoDominio,
    slug: &str,
) -> Result<Option<AppHospedadoLinha>, ErroApi> {
    let app_atual = nucleo.c4.obter_app(slug).await.map_err(erro_c4)?;
    if let Some(ref a) = app_atual {
        if a.estado == "arquivado" {
            return Err(ErroApi::novo(
                409,
                "app.publicacao_transicao_invalida",
                "Não é possível publicar app arquivado/excluído.",
                false,
            )
            .com_regra_texto("C4-16.2"));
        }
        let em_curso: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM apps_publicacoes WHERE app_slug = ?1 AND estado = 'publicando'",
        )
        .bind(slug)
        .fetch_one(nucleo.c4.nucleo())
        .await
        .map_err(|e| erro_sqlx("checar publicacao em curso", e))?;
        if a.estado == "publicando" || em_curso > 0 {
            return Err(ErroApi::novo(
                409,
                "app.publicacao_em_curso",
                "Já existe publicação em andamento para este app.",
                false,
            )
            .com_regra_texto("C4-15.1"));
        }
    }
    Ok(app_atual)
}

/// Manifesto v1 estrito + conferências do C6 e de colisão, antes do Nível 3 (rota e operador).
async fn validar_manifesto_pre_n3(
    srv: &Srv,
    nucleo: &NucleoDominio,
    slug: &str,
    bytes_manifesto: &[u8],
) -> Result<ManifestoApp, ErroApi> {
    let manifesto = parsear_e_validar_manifesto_app(bytes_manifesto).map_err(erro_c4)?;
    prevalidar_manifesto_para_c6(slug, &manifesto)?;
    verificar_colisao_slug_ou_porta_pre_n3(nucleo, slug, manifesto.transporte.porta).await?;
    validar_raiz_dados_apps(&pasta_dados_apps(srv)).map_err(|msg| ErroApi::proibido(&msg))?;
    Ok(manifesto)
}

/// Chaves obrigatórias do manifesto ainda sem valor válido no cofre `app:<slug>` (`C4-15.2.2`).
async fn chaves_obrigatorias_faltantes(
    nucleo: &NucleoDominio,
    slug: &str,
    manifesto: &ManifestoApp,
    agora: i64,
) -> Result<Vec<String>, ErroApi> {
    let gravadas: Vec<String> = sqlx::query_scalar(
        "SELECT nome FROM chaves_cofre \
          WHERE escopo = 'app' \
            AND dono_ou_app_id = ?1 \
            AND tipo_valor = 'secreto_local' \
            AND valor_enc LIKE 'v2:%' \
            AND (expira_em IS NULL OR expira_em > ?2)",
    )
    .bind(slug)
    .bind(agora)
    .fetch_all(nucleo.c4.nucleo())
    .await
    .map_err(|e| erro_sqlx("ler chaves configuradas do app", e))?;
    let gravadas_set: HashSet<&str> = gravadas.iter().map(String::as_str).collect();
    Ok(manifesto
        .chaves
        .iter()
        .filter(|k| k.obrigatoria && !gravadas_set.contains(k.nome.as_str()))
        .map(|k| k.nome.clone())
        .collect())
}

/// Ação do Nível 3 da publicação (a mesma da rota `POST /apps/{app}/publicar`).
const ACAO_PUBLICAR_APP: &str = "apps.publicar";

/// Área e pasta do app para o operador local, que traz o manifesto por arquivo: `--area` ou a
/// área já gravada do app; sem nenhuma, a única área ativa que tem a pasta (`--pasta`, a já
/// gravada ou `apps/<slug>`). Nenhuma: `404 app.pasta_nao_encontrada`; mais de uma:
/// `409 app.area_ambigua` (os ids vão em `detalhes`).
async fn resolver_area_pasta_operador(
    nucleo: &NucleoDominio,
    slug: &str,
    app_atual: Option<&AppHospedadoLinha>,
    area_req: Option<&str>,
    pasta_req: Option<&str>,
) -> Result<(String, String), ErroApi> {
    let mut defs = nucleo
        .areas_srv
        .areas_definicoes()
        .await
        .map_err(|e| ErroApi::interno(&format!("c4 listar áreas ativas: {}", e.mensagem)))?;
    defs.sort_by(|a, b| a.id.cmp(&b.id));
    let pasta_rel = match pasta_req.map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) => validar_pasta_rel_app(p)?,
        None => match app_atual
            .map(|a| a.pasta_rel.trim())
            .filter(|s| !s.is_empty())
        {
            Some(p) => validar_pasta_rel_app(p)?,
            None => format!("apps/{slug}"),
        },
    };
    let area_explicita = area_req
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| app_atual.and_then(|a| a.area_id.clone()));
    if let Some(area_id) = area_explicita {
        if !defs.iter().any(|a| a.id == area_id) {
            return Err(ErroApi::novo(
                404,
                "area.nao_encontrada",
                "Área do app não existe ou está arquivada.",
                false,
            ));
        }
        return Ok((area_id, pasta_rel));
    }
    let com_pasta: Vec<String> = defs
        .iter()
        .filter(|a| {
            std::fs::symlink_metadata(Path::new(&a.caminho).join(&pasta_rel))
                .is_ok_and(|m| m.is_dir())
        })
        .map(|a| a.id.clone())
        .collect();
    match com_pasta.as_slice() {
        [um] => Ok((um.clone(), pasta_rel)),
        [] => Err(ErroApi::novo(
            404,
            "app.pasta_nao_encontrada",
            &format!("Nenhuma área ativa tem a pasta '{pasta_rel}'; informe --area e --pasta."),
            false,
        )),
        varias => Err(ErroApi::novo(
            409,
            "app.area_ambigua",
            &format!("Mais de uma área tem a pasta '{pasta_rel}'; informe --area."),
            false,
        )
        .com_detalhes(json!({ "areas": varias }))),
    }
}

/// `servico operar app publicar`: o mesmo miolo de `POST /api/v1/apps/{app}/publicar`
/// com o manifesto vindo do arquivo (não da pasta do app) e o Nível 3 gerado pelo operador local
/// (`c3_pessoas::prova_nivel3_operador_local`), na mesma ação e alvo da rota.
/// `ensaiar`: valida o manifesto inteiro (esquema v1, C6, colisão, área, timers planejados e
/// selados com uma prova fictícia) e diz o que mudaria, sem gravar nada.
/// Pedido de `app publicar` do operador local: o app, o manifesto lido do arquivo e, se dados,
/// a área e a pasta.
pub(crate) struct PedidoPublicarOperador<'a> {
    pub app: &'a str,
    pub manifesto: &'a [u8],
    pub area: Option<&'a str>,
    pub pasta: Option<&'a str>,
    /// `--tarefas desligadas`: os `app_timer` entram desligados (fase dupla).
    pub tarefas_ligadas: bool,
}

pub(crate) async fn publicar_pelo_operador(
    srv: &Srv,
    nucleo: &NucleoDominio,
    pessoa: &str,
    pedido: PedidoPublicarOperador<'_>,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let slug = exigir_slug(pedido.app)?;
    let app_atual = conferir_app_para_publicar(nucleo, &slug).await?;
    let manifesto = validar_manifesto_pre_n3(srv, nucleo, &slug, pedido.manifesto).await?;
    let (area_id, pasta_rel) =
        resolver_area_pasta_operador(nucleo, &slug, app_atual.as_ref(), pedido.area, pedido.pasta)
            .await?;
    let pub_app = PublicacaoApp {
        pessoa,
        slug: &slug,
        app_atual: app_atual.as_ref(),
        area_id: &area_id,
        pasta_rel: &pasta_rel,
        manifesto: &manifesto,
        tarefas_ligadas: pedido.tarefas_ligadas,
    };
    if ensaiar {
        return ensaio_publicar(nucleo, pub_app, pedido.manifesto).await;
    }
    let alvo = json!({ "app": slug });
    let prova = crate::c3_pessoas::prova_nivel3_operador_local(
        srv,
        nucleo,
        pessoa,
        ACAO_PUBLICAR_APP,
        &alvo,
    )
    .await?;
    let r = efeito_publicar_pos_nivel3(srv, nucleo, pub_app, &prova).await;
    if r.is_err() {
        queimar_desafio_n3_db(nucleo, &prova.desafio_id).await;
    }
    r
}

async fn ensaio_publicar(
    nucleo: &NucleoDominio,
    pub_app: PublicacaoApp<'_>,
    bytes_manifesto: &[u8],
) -> Result<Value, ErroApi> {
    let PublicacaoApp {
        slug,
        app_atual,
        area_id,
        pasta_rel,
        manifesto,
        tarefas_ligadas,
        ..
    } = pub_app;
    let agora = agora_s();
    let (_, origem_segredo) = segredo_identidade_para_publicar(nucleo, slug, false).await?;
    // Prova fictícia: o selo sai e é jogado fora; só valida planejamento e entrada C6.
    let specs = montar_specs_timers_app(nucleo, pub_app, &"0".repeat(64), agora)?;
    let chaves_faltantes = chaves_obrigatorias_faltantes(nucleo, slug, manifesto, agora).await?;
    let versao_nova: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(versao_num), 0) + 1 FROM apps_publicacoes WHERE app_slug = ?1",
    )
    .bind(slug)
    .fetch_one(nucleo.c4.nucleo())
    .await
    .map_err(|e| erro_sqlx("ler versão do app", e))?;
    let existentes: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT id, slug, ligada FROM agenda_itens \
          WHERE tipo = 'app_timer' AND app_slug = ?1 ORDER BY id",
    )
    .bind(slug)
    .fetch_all(nucleo.c4.nucleo())
    .await
    .map_err(|e| erro_sqlx("ler app_timer do app", e))?;
    let desejados: HashSet<&str> = specs.iter().map(|t| t.item_id.as_str()).collect();
    let atuais: HashSet<&str> = existentes.iter().map(|(id, ..)| id.as_str()).collect();
    let entram: Vec<Value> = specs
        .iter()
        .filter(|t| !atuais.contains(t.item_id.as_str()))
        .map(|t| json!({ "id": t.item_id, "slug": t.slug, "quando": t.quando.como_texto_frontmatter() }))
        .collect();
    let ficam: Vec<Value> = specs
        .iter()
        .filter(|t| atuais.contains(t.item_id.as_str()))
        .map(|t| json!({ "id": t.item_id, "slug": t.slug, "quando": t.quando.como_texto_frontmatter() }))
        .collect();
    let saem: Vec<Value> = existentes
        .iter()
        .filter(|(id, ..)| !desejados.contains(id.as_str()))
        .map(|(id, s, ligada)| json!({ "id": id, "slug": s, "ligada": *ligada != 0 }))
        .collect();
    Ok(json!({
        "ok": true,
        "ensaio": true,
        "slug": slug,
        "area_id": area_id,
        "pasta_rel": pasta_rel,
        "manifesto_sha256": util::sha256_hex(bytes_manifesto),
        "estado_atual": app_atual.map(|a| a.estado.clone()),
        "versao_ativa": app_atual.map(|a| a.versao_ativa),
        "versao_nova": versao_nova,
        "chaves_faltantes": chaves_faltantes,
        "publicaria": chaves_faltantes.is_empty(),
        "segredo_identidade": origem_segredo,
        "tarefas": if tarefas_ligadas { "ligadas" } else { "desligadas" },
        "timers": { "entram": entram, "ficam": ficam, "saem": saem },
    }))
}

/// `POST /api/v1/apps/{app}/publicar` (`C4-15`, `C4-18`):
/// administrador + pessoa + aparelho que muta + `Idempotency-Key` + Nível 3 (`apps.publicar`).
/// Lê `nucleo-app.json` confinado via `openat2`, valida esquema estrito v1 e limites C6 antes de
/// consumir a prova, verifica chaves obrigatórias no cofre `app:<slug>`, registra a publicação no
/// C4 e sincroniza atomicamente `agenda_itens` + `agenda_leases` + `agenda_scripts` selados no C6.
async fn publicar_app(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(app): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let p = pedido_admin(&srv, &ident, &cred, &cab)?;
    let slug = exigir_slug(&app)?;
    let c: CorpoPublicarApp = json_corpo(&corpo)?;
    let rota = format!("/api/v1/apps/{slug}/publicar");
    let resumo = util::sha256_hex(&corpo);
    let (nucleo, ator) = (p.nucleo, &p.ator);
    com_idempotencia(&srv, &ator.pessoa, "POST", &rota, &p.chave, &resumo, || {
        efeito_publicar(&srv, nucleo, ator, &cred, &slug, c)
    })
    .await
}

async fn efeito_publicar(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    cred: &Credencial,
    slug: &str,
    c: CorpoPublicarApp,
) -> Result<Response, ErroApi> {
    // 1. Conferências baratas ANTES de consumir Nível 3 (estado do app, manifesto v1 e C6-09).
    let app_atual = conferir_app_para_publicar(nucleo, slug).await?;

    let (area_id, pasta_rel, bytes_manifesto) = localizar_manifesto_app(
        nucleo,
        slug,
        app_atual.as_ref(),
        c.area_id.as_deref(),
        c.pasta_rel.as_deref(),
    )
    .await?;
    let manifesto = validar_manifesto_pre_n3(srv, nucleo, slug, &bytes_manifesto).await?;

    // 2. Prova Nível 3 (`CM-27`, `C4-15`: `acao = "apps.publicar"`, `alvo = { app }`).
    let alvo = json!({ "app": slug });
    let prova = exigir_nivel3(
        srv,
        nucleo,
        ator,
        cred,
        ACAO_PUBLICAR_APP,
        &alvo,
        c.desafio_id.as_deref(),
    )
    .await?;

    // Toda saída de erro após `exigir_nivel3` queima incondicionalmente `auth_desafios` para nunca
    // deixar desafio em `'consumido'` no SQLite (`C3-12`, `C4-15`).
    let resultado = efeito_publicar_pos_nivel3(
        srv,
        nucleo,
        PublicacaoApp {
            pessoa: &ator.pessoa,
            slug,
            app_atual: app_atual.as_ref(),
            area_id: &area_id,
            pasta_rel: &pasta_rel,
            manifesto: &manifesto,
            tarefas_ligadas: true,
        },
        &prova,
    )
    .await;
    if resultado.is_err() {
        queimar_desafio_n3_db(nucleo, &prova.desafio_id).await;
    }
    resultado.map(|v| json_resp(StatusCode::ACCEPTED, v))
}

/// Publicação de app já conferida (antes do Nível 3): quem, qual app, onde e com que manifesto.
/// Rota e operador montam igual e passam adiante.
#[derive(Clone, Copy)]
struct PublicacaoApp<'a> {
    pessoa: &'a str,
    slug: &'a str,
    app_atual: Option<&'a AppHospedadoLinha>,
    area_id: &'a str,
    pasta_rel: &'a str,
    manifesto: &'a ManifestoApp,
    /// `false` só pelo operador (`--tarefas desligadas`); a rota sempre liga.
    tarefas_ligadas: bool,
}

/// Planeja e sela os `app_timer` do manifesto (`C4-18.3`, `C6-09.3`): `cwd_rel = pasta_rel`,
/// `env_nao_secreto = env_publico`, selo HMAC sobre a prova. Puro (não grava): o ensaio do
/// operador chama com um hash de prova fictício só para validar.
fn montar_specs_timers_app(
    nucleo: &NucleoDominio,
    pub_app: PublicacaoApp<'_>,
    acao_hash: &str,
    agora: i64,
) -> Result<Vec<SpecAppTimerPublicacaoC6>, ErroApi> {
    let PublicacaoApp {
        pessoa,
        slug,
        area_id,
        pasta_rel,
        manifesto,
        ..
    } = pub_app;
    let chaves_refs_app: Vec<String> = manifesto.chaves.iter().map(|k| k.nome.clone()).collect();
    let plano_c4 = planejar_sincronizacao_timers_app(
        slug,
        pessoa,
        Some(area_id),
        &chaves_refs_app,
        &manifesto.tarefas_periodicas,
        &[],
        acao_hash,
        &nucleo.chave_aprovacao,
    )
    .map_err(erro_c4)?;

    let mut specs = Vec::with_capacity(plano_c4.criar_ou_atualizar.len());
    for t in plano_c4.criar_ou_atualizar {
        let quando = match (t.cron, t.intervalo_min) {
            (Some(expressao), None) => QuandoAgenda::Cron { expressao },
            (None, Some(minutos)) => QuandoAgenda::IntervaloMin { minutos },
            _ => {
                return Err(ErroApi::novo(
                    400,
                    "app.manifesto_invalido",
                    &format!("Agendamento inválido na tarefa '{}'.", t.id),
                    false,
                ));
            }
        };
        let cron_txt = quando.como_texto_frontmatter();
        let proxima_em = calcular_proximo_disparo_cron(&cron_txt, "UTC", agora);
        let mut entrada_selada = t.entrada_script_c6;
        entrada_selada.cwd_rel = pasta_rel.to_owned();
        entrada_selada.env_nao_secreto = manifesto.env_publico.clone();
        entrada_selada.validar().map_err(|e| {
            ErroApi::novo(400, "app.manifesto_invalido", &e.mensagem, false)
                .com_regra_texto("C6-09.3")
        })?;
        let hash_selado = hash_exec_sha256_c6(&entrada_selada);
        let selo_hmac = selo_hmac_c6(&nucleo.chave_aprovacao, &hash_selado).map_err(|e| {
            ErroApi::interno(&format!("c4 selar app_timer '{}': {}", t.id, e.mensagem))
        })?;
        specs.push(SpecAppTimerPublicacaoC6 {
            item_id: t.item_id_c6,
            slug: format!("{slug}.{}", t.id),
            nome: t.titulo,
            descricao: format!("Tarefa periódica '{}' do app '{}'", t.id, manifesto.titulo),
            quando,
            fuso: "UTC".to_owned(),
            teto_min: Some(t.teto_min),
            recuperar_perdida: t.politica_misfire == "executar_uma_vez",
            proxima_em,
            entrada_script: entrada_selada,
            hash_exec_sha256: hash_selado,
            aprov_selo_hmac: selo_hmac,
        });
    }
    Ok(specs)
}

async fn efeito_publicar_pos_nivel3(
    srv: &Srv,
    nucleo: &NucleoDominio,
    pub_app: PublicacaoApp<'_>,
    prova: &ProvaUsada,
) -> Result<Value, ErroApi> {
    let PublicacaoApp {
        pessoa,
        slug,
        app_atual,
        area_id,
        pasta_rel,
        manifesto,
        tarefas_ligadas,
    } = pub_app;
    let agora = agora_s();
    let redator = RedatorSegredos::novo();
    let era_parado = app_atual.is_some_and(|a| a.estado == "parado");

    let preparar_entrada_app = |segredo_hmac_enc: String, etag: String| EntradaAppHospedado {
        manifesto: manifesto.clone(),
        area_id: Some(area_id.to_owned()),
        pasta_rel: pasta_rel.to_owned(),
        palco_liberado: app_atual
            .is_some_and(|a| a.palco_liberado != 0 && manifesto.palco_permitido),
        segredo_hmac_enc,
        etag,
    };

    // 3. Verifica chaves obrigatórias no cofre HKDF `app:<slug>` ANTES de mutar metadados de app
    // já existente (`C4-15.2.2`), preservando intacta a v1 em caso de rejeição `422`.
    let chaves_faltantes = chaves_obrigatorias_faltantes(nucleo, slug, manifesto, agora).await?;

    if !chaves_faltantes.is_empty() {
        // Só registra linha inicial em `apps_hospedados` se o app ainda não existir (1ª publicação),
        // permitindo consulta das chaves faltantes em `GET /apps/{slug}/chaves` sem corromper v1.
        if app_atual.is_none() {
            let (segredo_hmac_enc, _) =
                segredo_identidade_para_publicar(nucleo, slug, true).await?;
            let etag_app = util::novo_id("et").map_err(|e| ErroApi::interno(&e))?;
            nucleo
                .c4
                .registrar_ou_atualizar_app(
                    &preparar_entrada_app(segredo_hmac_enc, etag_app),
                    agora,
                )
                .await
                .map_err(erro_c4)?;
        }
        let pub_id = util::novo_id("pub").map_err(|e| ErroApi::interno(&e))?;
        let pub_falha = nucleo
            .c4
            .iniciar_publicacao_app(
                &EntradaIniciarPublicacaoApp {
                    id: pub_id,
                    app_slug: slug.to_owned(),
                    manifesto: manifesto.clone(),
                    chaves_faltantes: chaves_faltantes.clone(),
                    ajudante_op_id: None,
                    iniciado_por: pessoa.to_owned(),
                },
                agora,
            )
            .await
            .map_err(erro_c4)?;
        let motivo = format!(
            "Chaves obrigatórias faltantes: {}",
            chaves_faltantes.join(", ")
        );
        reverter_publicacao_preservando_estado(
            nucleo,
            slug,
            &pub_falha.id,
            era_parado,
            &motivo,
            &redator,
        )
        .await;
        crate::i2_manutencao::cutucar_dreno(srv);
        return Err(ErroApi::novo(
            422,
            "app.chaves_obrigatorias_faltantes",
            "Configure as chaves obrigatórias do app antes de publicar.",
            false,
        )
        .com_regra_texto("C4-15.2.2")
        .com_detalhes(json!({
            "slug": slug,
            "chaves_faltantes": chaves_faltantes,
            "publicacao_id": pub_falha.id,
        })));
    }

    // 4. Garante pasta de dados privada `<pasta_dados_apps>/<slug>` ANTES de mutar `apps_hospedados`
    // ou entrar em estado `'publicando'`.
    garantir_dir_dados_app(pasta_dados_apps(srv), slug.to_owned()).await?;

    // 5. Prepara segredo HMAC preservado; para 1ª publicação cria a linha base (FK de `apps_publicacoes`).
    // Para app já existente, `apps_hospedados` só é promovido após trava `'publicando'` + C6 OK.
    // : o segredo importado pelo operador (`cofre gravar --escopo app:<app>`) vence.
    let (segredo_hmac_enc, _) = segredo_identidade_para_publicar(nucleo, slug, true).await?;
    let etag_app = util::novo_id("et").map_err(|e| ErroApi::interno(&e))?;
    let entrada_app = preparar_entrada_app(segredo_hmac_enc, etag_app);
    if app_atual.is_none() {
        nucleo
            .c4
            .registrar_ou_atualizar_app(&entrada_app, agora)
            .await
            .map_err(erro_c4)?;
    }

    // 6. Adquire trava exclusiva `estado = 'publicando'` (`apps_publicacoes`, `C4-15.1`).
    let pub_id = util::novo_id("pub").map_err(|e| ErroApi::interno(&e))?;
    let pub_linha = nucleo
        .c4
        .iniciar_publicacao_app(
            &EntradaIniciarPublicacaoApp {
                id: pub_id,
                app_slug: slug.to_owned(),
                manifesto: manifesto.clone(),
                chaves_faltantes: Vec::new(),
                ajudante_op_id: None,
                iniciado_por: pessoa.to_owned(),
            },
            agora,
        )
        .await
        .map_err(erro_c4)?;
    let _ = crate::c4_roteador::sincronizar_manifesto_roteador(
        nucleo.pool_nucleo(),
        slug,
        manifesto.roteador.as_ref(),
        agora,
    )
    .await;

    // 7. Planeja e sela `app_timer` no C6 vinculando `pasta_rel` (`cwd_rel`) e `env_publico`
    // (`env_nao_secreto`) dentro do `aprov_selo_hmac` (`C4-18.3`, `C6-09.3`).
    let specs_res = montar_specs_timers_app(nucleo, pub_app, &prova.acao_hash, agora);

    let specs = match specs_res {
        Ok(s) => s,
        Err(e) => {
            let motivo = format!("Falha ao preparar timers do app ({})", e.codigo);
            reverter_publicacao_preservando_estado(
                nucleo,
                slug,
                &pub_linha.id,
                era_parado,
                &motivo,
                &redator,
            )
            .await;
            crate::i2_manutencao::cutucar_dreno(srv);
            return Err(e);
        }
    };

    let prova_c6 = ProvaPublicacaoAppC6 {
        aprovador: pessoa.to_owned(),
        desafio_n3_id: prova.desafio_id.clone(),
        desafio_n3_hash: prova.acao_hash.clone(),
    };
    let sinc_c6 = match nucleo
        .c6
        .sincronizar_app_timers_publicacao(
            pessoa,
            slug,
            Some(area_id),
            &specs,
            &prova_c6,
            &nucleo.chave_aprovacao,
            agora,
            &redator,
            tarefas_ligadas,
        )
        .await
    {
        Ok(res) => res,
        Err(e) => {
            let motivo = format!(
                "Falha ao sincronizar app_timer no C6 ({}): {}",
                e.codigo, e.mensagem
            );
            reverter_publicacao_preservando_estado(
                nucleo,
                slug,
                &pub_linha.id,
                era_parado,
                &motivo,
                &redator,
            )
            .await;
            crate::i2_manutencao::cutucar_dreno(srv);
            return Err(erro_c6(e));
        }
    };

    // 8. Promove metadados em `apps_hospedados` para app existente SOMENTE após C6 OK e mantendo
    // a guarda de que o app ainda está em `'publicando'` (não foi parado concorrentemente).
    if app_atual.is_some() {
        let estado_vivo = match nucleo.c4.obter_app(slug).await {
            Ok(a) => a.map(|x| x.estado),
            Err(e) => {
                let susp = nucleo.c6.suspender_app_timers(slug, agora_s()).await;
                if let Ok(ref s) = susp {
                    cancelar_itens_a6_em_paralelo(
                        &srv.executor_a6,
                        &s.item_ids,
                        Duration::from_secs(2),
                    )
                    .await;
                }
                let motivo = format!(
                    "Falha ao reler estado do app ({}): {}",
                    e.codigo, e.mensagem
                );
                reverter_publicacao_preservando_estado(
                    nucleo,
                    slug,
                    &pub_linha.id,
                    era_parado,
                    &motivo,
                    &redator,
                )
                .await;
                crate::i2_manutencao::cutucar_dreno(srv);
                return Err(erro_c4(e));
            }
        };
        if estado_vivo.as_deref() != Some("publicando") {
            let susp = nucleo.c6.suspender_app_timers(slug, agora_s()).await;
            if let Ok(ref s) = susp {
                cancelar_itens_a6_em_paralelo(
                    &srv.executor_a6,
                    &s.item_ids,
                    Duration::from_secs(2),
                )
                .await;
            }
            let _ = nucleo
                .c4
                .concluir_publicacao_app(slug, &pub_linha.id, agora_s())
                .await;
            crate::i2_manutencao::cutucar_dreno(srv);
            return Err(ErroApi::novo(
                409,
                "app.publicacao_transicao_invalida",
                "App deixou o estado publicando durante a publicação; timers suspensos.",
                false,
            )
            .com_regra_texto("C4-15.2.7"));
        }
        if let Err(e) = nucleo
            .c4
            .registrar_ou_atualizar_app(&entrada_app, agora_s())
            .await
        {
            let susp = nucleo.c6.suspender_app_timers(slug, agora_s()).await;
            if let Ok(ref s) = susp {
                cancelar_itens_a6_em_paralelo(
                    &srv.executor_a6,
                    &s.item_ids,
                    Duration::from_secs(2),
                )
                .await;
            }
            let motivo = format!(
                "Falha ao atualizar metadados do app ({}): {}",
                e.codigo, e.mensagem
            );
            reverter_publicacao_preservando_estado(
                nucleo,
                slug,
                &pub_linha.id,
                era_parado,
                &motivo,
                &redator,
            )
            .await;
            crate::i2_manutencao::cutucar_dreno(srv);
            return Err(erro_c4(e));
        }
    }

    // 9. Conclui publicação (`publicando -> ok`, `apps_hospedados.estado = 'no_ar'`).
    let concluida = match nucleo
        .c4
        .concluir_publicacao_app(slug, &pub_linha.id, agora_s())
        .await
    {
        Ok(res) => res,
        Err(e) => {
            // Se o app foi parado/alterado durante a publicação, suspende os timers recém-sincronizados.
            // Se foi erro transitório (não conflito de estado), reverte `'publicando'` para não travar o app.
            let susp = nucleo.c6.suspender_app_timers(slug, agora_s()).await;
            if let Ok(ref s) = susp {
                cancelar_itens_a6_em_paralelo(
                    &srv.executor_a6,
                    &s.item_ids,
                    Duration::from_secs(2),
                )
                .await;
            }
            if e.codigo != "app.publicacao_transicao_invalida" {
                let motivo = format!(
                    "Falha ao concluir publicação ({}): {}",
                    e.codigo, e.mensagem
                );
                reverter_publicacao_preservando_estado(
                    nucleo,
                    slug,
                    &pub_linha.id,
                    era_parado,
                    &motivo,
                    &redator,
                )
                .await;
            }
            crate::i2_manutencao::cutucar_dreno(srv);
            return Err(erro_c4(e));
        }
    };

    // 10. Cancela em voo (em paralelo, prazo total <= 2 s) os timers removidos do manifesto.
    cancelar_itens_a6_em_paralelo(
        &srv.executor_a6,
        &sinc_c6.removidos_item_ids,
        Duration::from_secs(2),
    )
    .await;

    crate::i2_manutencao::cutucar_dreno(srv);
    Ok(json!({
            "ok": true,
            "slug": concluida.app.slug,
            "estado": concluida.app.estado,
            "versao_ativa": concluida.app.versao_ativa,
            "area_id": concluida.app.area_id,
            "pasta_rel": concluida.app.pasta_rel,
            "publicacao": publicacao_json(&concluida.publicacao),
            "timers": {
                "ativos": sinc_c6.plano.upsert_ativos,
                "desativados": sinc_c6.plano.desativar_primeiro,
                "total_ativos": sinc_c6.plano.total_ativos_final,
            },
            // A unidade systemd / pacotes do app é gerida pelo ajudante, que o núcleo ainda não tem.
            "unidade": "sem_ajudante",
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPrepararApagar {
    // Lidos pela prova (`alvo { app, apagar_dados }`) quando o ajudante ligar (A2).
    #[allow(dead_code)]
    apagar_dados: bool,
    #[serde(default)]
    #[allow(dead_code)]
    desafio_id: Option<String>,
}

/// `POST /api/v1/apps/{app}/apagar/preparar` (`C4-16.2`, passo 1): administrador, corpo e app
/// existente; depois `501` sem pedir a prova. O passo 2 depende do ajudante; um código de
/// confirmação que nada consome não é emitido.
async fn preparar_apagar_app(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(app): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let p = pedido_admin(&srv, &ident, &cred, &cab)?;
    let slug = exigir_slug(&app)?;
    let _: CorpoPrepararApagar = json_corpo(&corpo)?;
    app_existente(p.nucleo, &slug).await?;
    Err(sem_ajudante(
        "apps.apagar.preparar",
        "Apagar app (unidade, dados, chaves e app_timer pelo ajudante e pelo C6)",
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoApagarApp {
    confirmacao_codigo: String,
    confirmar_slug: String,
    apagar_dados: bool,
    #[serde(default)]
    confirmar_apagar_dados: bool,
    // Lido pela prova quando o ajudante ligar (A2).
    #[serde(default)]
    #[allow(dead_code)]
    desafio_id: Option<String>,
}

/// `DELETE /api/v1/apps/{app}` (`C4-16.2`, passo 2): confere o corpo e o app e responde `501`
/// sem pedir a prova (com o ajudante, Nível 3 novo depois destas recusas).
async fn apagar_app(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(app): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let p = pedido_admin(&srv, &ident, &cred, &cab)?;
    let slug = exigir_slug(&app)?;
    let c: CorpoApagarApp = json_corpo(&corpo)?;
    if c.confirmar_slug.trim().to_ascii_lowercase() != slug {
        return Err(ErroApi::invalido("confirmar_slug não confere com o app."));
    }
    if c.confirmacao_codigo.trim().is_empty() {
        return Err(ErroApi::invalido("confirmacao_codigo obrigatório."));
    }
    if c.apagar_dados && !c.confirmar_apagar_dados {
        return Err(ErroApi::invalido(
            "apagar_dados exige confirmar_apagar_dados = true.",
        ));
    }
    app_existente(p.nucleo, &slug).await?;
    Err(sem_ajudante(
        "apps.apagar",
        "Apagar app (unidade, dados, chaves e app_timer pelo ajudante e pelo C6)",
    ))
}

/// `POST /api/v1/apps/{app}/parar` (`C4-16.1`): Nível 3; grava `parado` e derruba sessões,
/// bilhetes e vínculos MCP numa transação (`parar_app`). A unidade em si é do ajudante.
async fn parar_app(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(app): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let p = pedido_admin(&srv, &ident, &cred, &cab)?;
    let slug = exigir_slug(&app)?;
    let c: CorpoNivel3 = json_corpo(&corpo)?;
    app_existente(p.nucleo, &slug).await?;
    let rota = format!("/api/v1/apps/{slug}/parar");
    let resumo = util::sha256_hex(&corpo);
    let (nucleo, ator) = (p.nucleo, &p.ator);
    com_idempotencia(&srv, &ator.pessoa, "POST", &rota, &p.chave, &resumo, || {
        efeito_parar(&srv, nucleo, ator, &cred, &slug, c.desafio_id)
    })
    .await
}

async fn efeito_parar(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    cred: &Credencial,
    slug: &str,
    desafio_id: Option<String>,
) -> Result<Response, ErroApi> {
    let alvo = json!({ "app": slug });
    exigir_nivel3(
        srv,
        nucleo,
        ator,
        cred,
        ACAO_PARAR_APP,
        &alvo,
        desafio_id.as_deref(),
    )
    .await?;
    Ok(json_resp(
        StatusCode::OK,
        efetivar_parar_app(srv, nucleo, &ator.pessoa, slug).await?,
    ))
}

/// Ação do Nível 3 de `POST /apps/{app}/parar`.
const ACAO_PARAR_APP: &str = "apps.parar";
/// Ação do Nível 3 de `PUT /apps/{app}/acessos`.
const ACAO_ACESSOS_APP: &str = "apps.acessos";

/// Miolo de `POST /apps/{app}/parar` depois da prova (a rota e o operador local): grava
/// `parado` e derruba sessões, bilhetes e vínculos MCP (`parar_app`, que audita
/// `c4.ciclo_vida app.parar`), suspende os `app_timer` no C6 e cancela as execuções em voo.
async fn efetivar_parar_app(
    srv: &Srv,
    nucleo: &NucleoDominio,
    pessoa: &str,
    slug: &str,
) -> Result<Value, ErroApi> {
    let agora = agora_s();
    let r = nucleo
        .c4
        .parar_app(slug, pessoa, agora)
        .await
        .map_err(erro_c4)?;
    let timers_susp = nucleo
        .c6
        .suspender_app_timers(slug, agora)
        .await
        .map_err(erro_c6)?;
    cancelar_itens_a6_em_paralelo(
        &srv.executor_a6,
        &timers_susp.item_ids,
        Duration::from_secs(2),
    )
    .await;
    crate::i2_manutencao::cutucar_dreno(srv);
    Ok(json!({
        "ok": true,
        "slug": slug,
        "estado": "parado",
        "sessoes_revogadas": r.sessoes_revogadas,
        "bilhetes_revogados": r.bilhetes_revogados,
        "timers_suspensos": timers_susp.itens_afetados,
        // A unidade do app é gerida pelo ajudante, que o núcleo ainda não tem.
        "unidade": "sem_ajudante",
    }))
}

/// Uma contagem `SELECT COUNT(*) … WHERE … = ?1` para o ensaio do operador.
async fn contar_do_app(nucleo: &NucleoDominio, sql: &str, slug: &str) -> Result<i64, ErroApi> {
    sqlx::query_scalar(sql)
        .bind(slug)
        .fetch_one(nucleo.c4.nucleo())
        .await
        .map_err(|e| erro_sqlx("contar para o ensaio", e))
}

/// `servico operar app parar --app <slug>`: o miolo de `POST /apps/{app}/parar`
/// ([`efetivar_parar_app`]) com a prova Nível 3 `apps.parar` gerada pelo operador, como em
/// `app publicar`. Religar um app parado é `app publicar` de novo (não há rota de religar).
/// `ensaiar` diz o estado e o que cairia (sessões, bilhetes, `app_timer`), sem prova nem
/// gravação.
pub(crate) async fn parar_pelo_operador(
    srv: &Srv,
    nucleo: &NucleoDominio,
    pessoa: &str,
    app: &str,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let slug = exigir_slug(app)?;
    let atual = app_existente(nucleo, &slug).await?;
    if ensaiar {
        let sessoes = contar_do_app(
            nucleo,
            "SELECT COUNT(*) FROM apps_sessoes \
              WHERE tipo_alvo = 'app' AND alvo_slug = ?1 AND revogada_em IS NULL",
            &slug,
        )
        .await?;
        let bilhetes = contar_do_app(
            nucleo,
            "SELECT COUNT(*) FROM bilhetes_app \
              WHERE tipo_alvo = 'app' AND alvo_slug = ?1 \
                AND consumido_em IS NULL AND revogado_em IS NULL",
            &slug,
        )
        .await?;
        let timers = contar_do_app(
            nucleo,
            "SELECT COUNT(*) FROM agenda_itens \
              WHERE tipo = 'app_timer' AND app_slug = ?1 AND ligada = 1",
            &slug,
        )
        .await?;
        let mut motivos: Vec<&str> = Vec::new();
        match atual.estado.as_str() {
            "publicando" => motivos.push("publicação em curso"),
            "arquivado" => motivos.push("app arquivado"),
            _ => {}
        }
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "slug": slug,
            "estado_atual": atual.estado,
            "versao_ativa": atual.versao_ativa,
            "sessoes_ativas": sessoes,
            "bilhetes_abertos": bilhetes,
            "timers_ligados": timers,
            "pararia": motivos.is_empty(),
            "motivos": motivos,
        }));
    }
    let alvo = json!({ "app": slug });
    let prova =
        crate::c3_pessoas::prova_nivel3_operador_local(srv, nucleo, pessoa, ACAO_PARAR_APP, &alvo)
            .await?;
    let r = efetivar_parar_app(srv, nucleo, pessoa, &slug).await;
    if r.is_err() {
        queimar_desafio_n3_db(nucleo, &prova.desafio_id).await;
    }
    r
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AcessoPessoaApp {
    pessoa: String,
    papel_app: PapelBaseApp,
    #[serde(default)]
    papel_custom: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoAcessos {
    #[serde(default)]
    acesso_padrao: Option<String>,
    #[serde(default)]
    palco_liberado: Option<bool>,
    #[serde(default)]
    pessoas: Option<Vec<AcessoPessoaApp>>,
    #[serde(default)]
    desafio_id: Option<String>,
}

fn pessoa_valida(p: &str) -> bool {
    !p.is_empty() && p.len() <= 254 && !p.chars().any(char::is_control) && p.trim() == p
}

/// `PUT /api/v1/apps/{app}/acessos` (`C4-12`): Nível 3; grava `pessoas_apps_acesso` pessoa a
/// pessoa (`definir_acesso_app_pessoa`, que derruba sessões, bilhetes e MCP de quem perde o
/// acesso). Cada pessoa é uma transação: um erro no meio deixa as anteriores gravadas (a
/// resposta é o erro; repetir com a mesma lista converge). `acesso_padrao` e `palco_liberado`
/// respondem `501` (sem função no repositório).
async fn definir_acessos_app(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(app): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let p = pedido_admin(&srv, &ident, &cred, &cab)?;
    let slug = exigir_slug(&app)?;
    let c: CorpoAcessos = json_corpo(&corpo)?;
    if c.acesso_padrao.is_some() || c.palco_liberado.is_some() {
        return Err(nao_ligado_aqui(
            "Trocar acesso_padrao ou palco_liberado do app",
        ));
    }
    let pessoas = c.pessoas.unwrap_or_default();
    conferir_pessoas_acesso(&pessoas)?;
    app_existente(p.nucleo, &slug).await?;
    let alvo = alvo_acessos(&slug, &pessoas);
    let rota = format!("/api/v1/apps/{slug}/acessos");
    let resumo = util::sha256_hex(&corpo);
    let (nucleo, ator) = (p.nucleo, &p.ator);
    com_idempotencia(&srv, &ator.pessoa, "PUT", &rota, &p.chave, &resumo, || {
        efeito_acessos(
            &srv,
            nucleo,
            ator,
            &cred,
            &slug,
            alvo,
            pessoas,
            c.desafio_id,
        )
    })
    .await
}

/// O `alvo` do Nível 3 `apps.acessos` (o mesmo campo a campo na rota e no operador).
fn alvo_acessos(slug: &str, pessoas: &[AcessoPessoaApp]) -> Value {
    json!({
        "app": slug,
        "pessoas": pessoas
            .iter()
            .map(|a| json!({
                "pessoa": a.pessoa,
                "papel_app": a.papel_app.as_str(),
                "papel_custom": a.papel_custom,
            }))
            .collect::<Vec<_>>(),
    })
}

/// As conferências baratas do corpo de `PUT /apps/{app}/acessos`: de 1 a 200 pessoas, cada uma
/// válida e sem repetir.
fn conferir_pessoas_acesso(pessoas: &[AcessoPessoaApp]) -> Result<(), ErroApi> {
    if pessoas.is_empty() || pessoas.len() > MAX_PESSOAS_ACESSO {
        return Err(ErroApi::invalido("pessoas precisa ter de 1 a 200 itens."));
    }
    let mut vistas: Vec<&str> = Vec::with_capacity(pessoas.len());
    for a in pessoas {
        if !pessoa_valida(&a.pessoa) || vistas.contains(&a.pessoa.as_str()) {
            return Err(ErroApi::invalido("pessoa inválida ou repetida."));
        }
        vistas.push(&a.pessoa);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn efeito_acessos(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    cred: &Credencial,
    slug: &str,
    alvo: Value,
    pessoas: Vec<AcessoPessoaApp>,
    desafio_id: Option<String>,
) -> Result<Response, ErroApi> {
    exigir_nivel3(
        srv,
        nucleo,
        ator,
        cred,
        ACAO_ACESSOS_APP,
        &alvo,
        desafio_id.as_deref(),
    )
    .await?;
    Ok(json_resp(
        StatusCode::OK,
        efetivar_acessos_app(nucleo, &ator.pessoa, slug, &pessoas).await?,
    ))
}

/// Miolo de `PUT /apps/{app}/acessos` depois da prova (a rota e o operador local):
/// `definir_acesso_app_pessoa` pessoa a pessoa (cada uma uma transação, auditada pelo C4 como
/// `c4.acesso app.acesso.definir`).
async fn efetivar_acessos_app(
    nucleo: &NucleoDominio,
    concedido_por: &str,
    slug: &str,
    pessoas: &[AcessoPessoaApp],
) -> Result<Value, ErroApi> {
    let agora = agora_s();
    let mut feitas = Vec::with_capacity(pessoas.len());
    for a in pessoas {
        let r = nucleo
            .c4
            .definir_acesso_app_pessoa(
                slug,
                &a.pessoa,
                a.papel_app,
                a.papel_custom.as_deref(),
                concedido_por,
                agora,
            )
            .await
            .map_err(erro_c4)?;
        feitas.push(json!({
            "pessoa": a.pessoa,
            "papel_app": a.papel_app.as_str(),
            "papel_custom": a.papel_custom,
            "sessoes_revogadas": r.sessoes_revogadas,
            "bilhetes_revogados": r.bilhetes_revogados,
        }));
    }
    Ok(json!({ "ok": true, "slug": slug, "pessoas": feitas }))
}

/// `--pessoas <pessoa>=<papel>[:<papel_custom>][,…]` do operador, no formato do corpo da rota.
fn pessoas_do_operador(bruto: &str) -> Result<Vec<AcessoPessoaApp>, ErroApi> {
    let mut pessoas = Vec::new();
    for parte in bruto.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let Some((pessoa, papel)) = parte.rsplit_once('=') else {
            return Err(ErroApi::invalido(
                "--pessoas: cada item é pessoa=papel ou pessoa=papel:papel_custom.",
            ));
        };
        let (base, custom) = match papel.split_once(':') {
            Some((b, c)) => (b.trim(), Some(c.trim().to_owned())),
            None => (papel.trim(), None),
        };
        let papel_app: PapelBaseApp = serde_json::from_value(json!(base)).map_err(|_| {
            ErroApi::invalido(
                "--pessoas: o papel é administrador, operador, leitura ou sem_acesso.",
            )
        })?;
        pessoas.push(AcessoPessoaApp {
            pessoa: pessoa.trim().to_owned(),
            papel_app,
            papel_custom: custom,
        });
    }
    Ok(pessoas)
}

/// `servico operar app acessos --app <slug> --pessoas …`: o miolo de
/// `PUT /apps/{app}/acessos` ([`efetivar_acessos_app`]) com as mesmas conferências do corpo e a
/// prova Nível 3 `apps.acessos` gerada pelo operador, com o mesmo `alvo`. `--acesso-padrao` e
/// `--palco-liberado` respondem `501` como a rota. `ensaiar` mostra o acesso de hoje e o novo de
/// cada pessoa e o que o C4 recusaria, sem prova nem gravação.
pub(crate) async fn acessos_pelo_operador(
    srv: &Srv,
    nucleo: &NucleoDominio,
    pessoa: &str,
    app: &str,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let slug = exigir_slug(app)?;
    let presente = |n: &str| dados.get(n).is_some_and(|v| !v.is_null());
    if presente("acesso_padrao") || presente("palco_liberado") {
        return Err(nao_ligado_aqui(
            "Trocar acesso_padrao ou palco_liberado do app",
        ));
    }
    let bruto = texto_de(dados, "pessoas")
        .ok_or_else(|| crate::agentes_contas::erro_campo_invalido("/pessoas"))?;
    let pessoas = pessoas_do_operador(bruto)?;
    conferir_pessoas_acesso(&pessoas)?;
    let atual = app_existente(nucleo, &slug).await?;
    if ensaiar {
        let papeis: Vec<String> = serde_json::from_str(&atual.papeis_json).unwrap_or_default();
        let mut linhas = Vec::with_capacity(pessoas.len());
        let mut recusas = 0usize;
        for a in &pessoas {
            let hoje: Option<String> = sqlx::query_scalar(
                "SELECT papel_app FROM pessoas_apps_acesso WHERE app_slug = ?1 AND pessoa = ?2",
            )
            .bind(&slug)
            .bind(&a.pessoa)
            .fetch_optional(nucleo.c4.nucleo())
            .await
            .map_err(|e| erro_sqlx("ler pessoas_apps_acesso", e))?;
            let custom_hoje: Option<String> = sqlx::query_scalar(
                "SELECT papel_custom FROM apps_papeis_pessoa WHERE app_slug = ?1 AND pessoa = ?2",
            )
            .bind(&slug)
            .bind(&a.pessoa)
            .fetch_optional(nucleo.c4.nucleo())
            .await
            .map_err(|e| erro_sqlx("ler apps_papeis_pessoa", e))?;
            let recusa = match a.papel_custom.as_deref() {
                Some(_) if a.papel_app == PapelBaseApp::SemAcesso => {
                    Some("papel customizado com sem_acesso")
                }
                Some(c) if !papeis.iter().any(|p| p == c) => {
                    Some("papel customizado fora do manifesto")
                }
                _ => None,
            };
            recusas += usize::from(recusa.is_some());
            linhas.push(json!({
                "pessoa": a.pessoa,
                "hoje": { "papel_app": hoje, "papel_custom": custom_hoje },
                "novo": { "papel_app": a.papel_app.as_str(), "papel_custom": a.papel_custom },
                "recusa": recusa,
            }));
        }
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "slug": slug,
            "pessoas": linhas,
            "gravaria": recusas == 0,
        }));
    }
    let alvo = alvo_acessos(&slug, &pessoas);
    let prova = crate::c3_pessoas::prova_nivel3_operador_local(
        srv,
        nucleo,
        pessoa,
        ACAO_ACESSOS_APP,
        &alvo,
    )
    .await?;
    let r = efetivar_acessos_app(nucleo, pessoa, &slug, &pessoas).await;
    if r.is_err() {
        queimar_desafio_n3_db(nucleo, &prova.desafio_id).await;
    }
    r
}

/// Nome de chave de app (`C4-17`): `[A-Z0-9_]`, 1..=64, começando por letra.
fn nome_chave_valido(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b.first().is_some_and(u8::is_ascii_uppercase)
        && b.iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
}

/// A chave está declarada no manifesto do app (`C4-17.2`: só nomes declarados).
fn chave_declarada(app: &AppHospedadoLinha, nome: &str) -> Result<bool, ErroApi> {
    let declaradas: Vec<ChaveDeclaradaApp> = serde_json::from_str(&app.chaves_declaradas_json)
        .map_err(|_| ErroApi::interno("z7: chaves_declaradas_json ilegível"))?;
    Ok(declaradas.iter().any(|d| d.nome == nome))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoGravarChave {
    nome: String,
    valor: String,
    // Lido pela prova quando o ajudante ligar (A2).
    #[serde(default)]
    #[allow(dead_code)]
    desafio_id: Option<String>,
}

/// `POST /api/v1/apps/{app}/chaves` (`C4-17`): nome e valor válidos, app existente e nome
/// declarado; depois `501` sem pedir a prova (gravar no cofre HKDF e republicar é do ajudante).
/// O valor nunca entra no `alvo` nem em log.
async fn gravar_chave_app(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(app): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let p = pedido_admin(&srv, &ident, &cred, &cab)?;
    let slug = exigir_slug(&app)?;
    let c: CorpoGravarChave = json_corpo(&corpo)?;
    if !nome_chave_valido(&c.nome) {
        return Err(ErroApi::invalido("Nome de chave inválido."));
    }
    if c.valor.is_empty() || c.valor.len() > MAX_VALOR_CHAVE {
        return Err(ErroApi::invalido("valor precisa ter de 1 a 8.192 bytes."));
    }
    let a = app_existente(p.nucleo, &slug).await?;
    if !chave_declarada(&a, &c.nome)? {
        return Err(ErroApi::invalido(
            "Chave não declarada no manifesto do app.",
        ));
    }
    Err(sem_ajudante(
        "apps.chaves.gravar",
        "Gravar chave de app (cofre HKDF e republicação pelo ajudante)",
    ))
}

/// `DELETE /api/v1/apps/{app}/chaves/{nome}` (`C4-17`): nome válido, corpo e app existente;
/// depois `501` sem pedir a prova (como o `POST`).
async fn remover_chave_app(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath((app, nome)): AxumPath<(String, String)>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let p = pedido_admin(&srv, &ident, &cred, &cab)?;
    let slug = exigir_slug(&app)?;
    if !nome_chave_valido(&nome) {
        return Err(ErroApi::invalido("Nome de chave inválido."));
    }
    let _: CorpoNivel3 = json_corpo(&corpo)?;
    app_existente(p.nucleo, &slug).await?;
    Err(sem_ajudante(
        "apps.chaves.remover",
        "Remover chave de app (cofre HKDF e republicação pelo ajudante)",
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoLiberar {
    config_hash_sha256: String,
    #[serde(default)]
    desafio_id: Option<String>,
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `POST /api/v1/publicados/{slug}/liberar` (`C4-30`, `PUB-15`): Nível 3 e a aprovação exata da
/// configuração lida (`409` se ela mudou entre a leitura e a aprovação).
async fn liberar_publicado(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(slug): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let p = pedido_admin(&srv, &ident, &cred, &cab)?;
    let slug = exigir_slug(&slug)?;
    let c: CorpoLiberar = json_corpo(&corpo)?;
    if !hex64(&c.config_hash_sha256) {
        return Err(ErroApi::invalido(
            "config_hash_sha256 precisa ter 64 hex minúsculos.",
        ));
    }
    if p.nucleo
        .c4
        .obter_publicado(&slug)
        .await
        .map_err(erro_c4)?
        .is_none()
    {
        return Err(ErroApi::nao_encontrado("Publicado não encontrado."));
    }
    let rota = format!("/api/v1/publicados/{slug}/liberar");
    let resumo = util::sha256_hex(&corpo);
    let (nucleo, ator) = (p.nucleo, &p.ator);
    com_idempotencia(&srv, &ator.pessoa, "POST", &rota, &p.chave, &resumo, || {
        efeito_liberar(
            &srv,
            nucleo,
            ator,
            &cred,
            &slug,
            c.config_hash_sha256,
            c.desafio_id,
        )
    })
    .await
}

async fn efeito_liberar(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    cred: &Credencial,
    slug: &str,
    config_hash: String,
    desafio_id: Option<String>,
) -> Result<Response, ErroApi> {
    let alvo = json!({ "publicado": slug, "config_hash_sha256": config_hash });
    exigir_nivel3(
        srv,
        nucleo,
        ator,
        cred,
        "publicados.liberar",
        &alvo,
        desafio_id.as_deref(),
    )
    .await?;
    let mut linha = nucleo
        .c4
        .liberar_publicado_pub15(slug, &config_hash, &ator.pessoa, agora_s())
        .await
        .map_err(erro_c4)?;
    limpar_erro_publicado(nucleo, &mut linha).await;
    crate::i2_manutencao::cutucar_dreno(srv);
    // Liberado, o domínio próprio entra na porta de Host da ponte.
    crate::c4_ponte::invalidar_dominios();
    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "publicado": publicado_json(&linha),
            "pendente_liberacao": pendente_liberacao(&linha),
        }),
    ))
}

/// Revisão (item 1): a conferência que roda antes do efeito (publicado existe, ainda tem
/// domínio) falha quando o efeito já aconteceu, e a repetição nunca chegaria à resposta guardada.
/// Passa pela idempotência com um efeito que só devolve `erro`: guardada para a mesma pessoa,
/// método, rota, chave e corpo, ela volta; senão, `erro` (que não é guardado). Sem oráculo: a
/// consulta é por pessoa e chave dela.
async fn guardada_ou(
    srv: &Srv,
    pessoa: &str,
    metodo: &str,
    rota: &str,
    chave: &str,
    resumo: &str,
    erro: ErroApi,
) -> Result<Response, ErroApi> {
    com_idempotencia(srv, pessoa, metodo, rota, chave, resumo, || async move {
        Err::<Response, ErroApi>(erro)
    })
    .await
}

/// Domínio próprio gravado, mandado de volta para o `atualizar_publicado` não tirá-lo.
///
/// O C4 (Z12b item 1a) não revalida domínio igual ao gravado (sem DNS, sem checagem de zona) e
/// mantém a liberação quando o `config_hash` não muda (item 1b): por isso a lista de IPs vai
/// vazia e o `PATCH` não depende de DNS. Revalidar (R12) é do `PUT .../dominio`, que resolve.
fn dominio_mantido(atual: &PublicadoLinha) -> (Option<String>, Vec<IpAddr>) {
    (atual.dominio_proprio.clone(), Vec::new())
}

/// Publicado que a pessoa pode mudar: visível e dela, ou ela administra (`C4-34`).
async fn publicado_mutavel(
    nucleo: &NucleoDominio,
    ator: &Ator,
    slug: &str,
) -> Result<PublicadoLinha, ErroApi> {
    let atual = publicado_visivel(nucleo, ator, slug).await?;
    if !(ator.admin() || atual.criado_por == ator.pessoa) {
        return Err(ErroApi::proibido(
            "Só quem criou ou quem administra altera este publicado.",
        ));
    }
    Ok(atual)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoDominio {
    dominio: String,
    etag_base: String,
    #[serde(default)]
    desafio_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoTirarDominio {
    etag_base: String,
    #[serde(default)]
    desafio_id: Option<String>,
}

/// `PUT /api/v1/publicados/{slug}/dominio` (`C4-31`): o C4 valida exclusividade, colisão com os
/// domínios da instalação e os IPs resolvidos (R12). Dono sem `desafio_id`: fica pendente de
/// `liberar`. Com `desafio_id` ou não dono: Nível 3 (administrador) e aprovação gravada.
async fn definir_dominio_publicado(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(slug): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    exigir_acao(&cab)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_completo(nucleo, &ator).await?;
    exigir_aparelho_que_muta(&cred)?;
    let slug = exigir_slug(&slug)?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let c: CorpoDominio = json_corpo(&corpo)?;
    let dominio = c.dominio.trim().trim_end_matches('.').to_ascii_lowercase();
    if !(4..=253).contains(&dominio.len()) {
        return Err(ErroApi::invalido("Domínio inválido."));
    }
    let atual = publicado_mutavel(nucleo, &ator, &slug).await?;
    let rota = format!("/api/v1/publicados/{slug}/dominio");
    let resumo = util::sha256_hex(&corpo);
    com_idempotencia(&srv, &ator.pessoa, "PUT", &rota, &chave, &resumo, || {
        efeito_dominio(
            &srv,
            nucleo,
            &ator,
            &cred,
            &atual,
            Some(dominio),
            c.etag_base,
            c.desafio_id,
        )
    })
    .await
}

/// `DELETE /api/v1/publicados/{slug}/dominio` (`C4-31`): tira o domínio próprio. Mesma regra de
/// prova do `PUT`.
async fn remover_dominio_publicado(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(slug): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    exigir_acao(&cab)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_completo(nucleo, &ator).await?;
    exigir_aparelho_que_muta(&cred)?;
    let slug = exigir_slug(&slug)?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let c: CorpoTirarDominio = json_corpo(&corpo)?;
    let rota = format!("/api/v1/publicados/{slug}/dominio");
    let resumo = util::sha256_hex(&corpo);
    let atual = publicado_mutavel(nucleo, &ator, &slug).await?;
    if atual.dominio_proprio.is_none() {
        // Já tirado por este mesmo pedido? A repetição devolve a resposta guardada.
        let e = ErroApi::nao_encontrado("Este publicado não tem domínio próprio.");
        return guardada_ou(&srv, &ator.pessoa, "DELETE", &rota, &chave, &resumo, e).await;
    }
    com_idempotencia(&srv, &ator.pessoa, "DELETE", &rota, &chave, &resumo, || {
        efeito_dominio(
            &srv,
            nucleo,
            &ator,
            &cred,
            &atual,
            None,
            c.etag_base,
            c.desafio_id,
        )
    })
    .await
}

#[allow(clippy::too_many_arguments)]
async fn efeito_dominio(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    cred: &Credencial,
    atual: &PublicadoLinha,
    dominio: Option<String>,
    etag_base: String,
    desafio_id: Option<String>,
) -> Result<Response, ErroApi> {
    let dono = atual.criado_por == ator.pessoa;
    let com_nivel3 = desafio_id.is_some() || !dono;
    if com_nivel3 {
        let (acao, alvo) = match dominio.as_deref() {
            Some(d) => (
                "publicados.dominio.definir",
                json!({ "publicado": atual.slug, "dominio": d }),
            ),
            None => (
                "publicados.dominio.remover",
                json!({ "publicado": atual.slug }),
            ),
        };
        exigir_nivel3(srv, nucleo, ator, cred, acao, &alvo, desafio_id.as_deref()).await?;
    }
    let ips = match dominio.as_deref() {
        Some(d) => resolver_ips(&format!("https://{d}/")).await,
        None => Vec::new(),
    };
    let alteracao = AlteracaoPublicado {
        visibilidade: visibilidade_de(&atual.visibilidade)?,
        senha_hash_nova: None,
        dominio_proprio: dominio,
        ips_resolvidos_dominio: ips,
        arquivos_permitidos: serde_json::from_str(&atual.arquivos_permitidos_json)
            .unwrap_or_default(),
        permitir_indexacao: atual.permitir_indexacao != 0,
        permitir_embed_midia: atual.permitir_embed_midia != 0,
        confirmar_servico_proprio_ou_publico: None,
        ator_pessoa: ator.pessoa.clone(),
        aprovado_por_admin_nivel3: com_nivel3,
        etag_base,
        etag: util::novo_id("et").map_err(|e| ErroApi::interno(&e))?,
    };
    let mut linha = nucleo
        .c4
        .atualizar_publicado(&atual.slug, &alteracao, agora_s())
        .await
        .map_err(erro_c4)?;
    limpar_erro_publicado(nucleo, &mut linha).await;
    crate::i2_manutencao::cutucar_dreno(srv);
    // A porta de `Host` da ponte reconhece o domínio próprio pelo cache de domínios (M23/M25).
    crate::c4_ponte::invalidar_dominios();
    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "publicado": publicado_json(&linha),
            "pendente_liberacao": pendente_liberacao(&linha),
        }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoRemoverPublicado {
    confirmar_slug: String,
    #[serde(default)]
    apagar_volume: Option<bool>,
    #[serde(default)]
    desafio_id: Option<String>,
}

/// `DELETE /api/v1/publicados/{slug}` (`C4-34`, `PUB-07`, `PUB-12`, PLANO-Z R9): dono ou
/// administrador; Nível 3 se o publicado é `publico` ou tem domínio próprio. Remove a linha,
/// revoga sessões e bilhetes (`remover_publicado`, Z4); nunca toca nos arquivos da área.
/// `docker` e `porta` respondem `501` (o processo tem de ser desligado antes, pelo ajudante).
async fn remover_publicado(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(slug): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    exigir_acao(&cab)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_completo(nucleo, &ator).await?;
    exigir_aparelho_que_muta(&cred)?;
    let slug = exigir_slug(&slug)?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let c: CorpoRemoverPublicado = json_corpo(&corpo)?;
    if c.confirmar_slug.trim().to_ascii_lowercase() != slug {
        return Err(ErroApi::novo(
            400,
            "publicado.confirmacao_divergente",
            "confirmar_slug não confere com o publicado.",
            false,
        ));
    }
    let rota = format!("/api/v1/publicados/{slug}");
    let resumo = util::sha256_hex(&corpo);
    let atual = match publicado_mutavel(nucleo, &ator, &slug).await {
        Ok(p) => p,
        // Já removido por este mesmo pedido? A repetição devolve a resposta guardada.
        Err(e) if e.status == 404 => {
            return guardada_ou(&srv, &ator.pessoa, "DELETE", &rota, &chave, &resumo, e).await;
        }
        Err(e) => return Err(e),
    };
    if matches!(atual.modo.as_str(), "docker" | "porta") {
        return Err(nao_ligado_aqui(
            "Remover publicado docker ou porta (desligar o processo pelo ajudante)",
        ));
    }
    if c.apagar_volume == Some(true) {
        return Err(ErroApi::invalido("apagar_volume só vale no modo docker."));
    }
    com_idempotencia(&srv, &ator.pessoa, "DELETE", &rota, &chave, &resumo, || {
        efeito_remover_publicado(&srv, nucleo, &ator, &cred, &atual, c.desafio_id)
    })
    .await
}

async fn efeito_remover_publicado(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    cred: &Credencial,
    atual: &PublicadoLinha,
    desafio_id: Option<String>,
) -> Result<Response, ErroApi> {
    if atual.visibilidade == "publico" || atual.dominio_proprio.is_some() {
        let alvo = json!({ "publicado": atual.slug });
        exigir_nivel3(
            srv,
            nucleo,
            ator,
            cred,
            "publicados.remover",
            &alvo,
            desafio_id.as_deref(),
        )
        .await?;
    }
    efetivar_remocao_publicado(
        srv,
        nucleo,
        ator,
        atual,
        &RestricaoRemocaoPublicado::default(),
        None,
    )
    .await?;
    Ok(json_resp(
        StatusCode::OK,
        json!({ "ok": true, "slug": atual.slug, "removido": true }),
    ))
}

/// Efetiva a remoção de um publicado já autorizado (`DELETE /api/v1/publicados/{slug}`,
/// `orq_publicados(acao="apagar")` e `servico operar publicado remover`): remove a linha,
/// revoga sessões e bilhetes, grava auditoria `c4.publicado`/`publicado.remover`, cutuca o dreno,
/// invalida domínios da ponte e, no modo `foto`, apaga a cópia privada (`PUB-07`: nunca toca nos
/// arquivos da área).
async fn efetivar_remocao_publicado(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    atual: &PublicadoLinha,
    restricao: &RestricaoRemocaoPublicado<'_>,
    origem_auditoria: Option<&str>,
) -> Result<(), ErroApi> {
    let agora = agora_s();
    let modo_removido = match nucleo
        .c4
        .remover_publicado_com_restricao(&atual.slug, &ator.pessoa, restricao, origem_auditoria, agora)
        .await
    {
        Ok(Some(modo)) => modo,
        Ok(None) => return Err(ErroApi::nao_encontrado("Publicado não encontrado.")),
        Err(e) if matches!(e.status, 400 | 403 | 404 | 409 | 422 | 501) => {
            return Err(erro_c4(e));
        }
        Err(e) => {
            let ok = auditoria_pos_commit(srv, nucleo, ator, atual, origem_auditoria, agora, e)
                .await?;
            if !ok {
                return Err(ErroApi::nao_encontrado("Publicado não encontrado."));
            }
            atual.modo.clone()
        }
    };
    crate::i2_manutencao::cutucar_dreno(srv);
    crate::c4_ponte::invalidar_dominios();
    if modo_removido == "foto" {
        // PUB-07: tira a cópia privada (nunca a origem na área).
        crate::c4_estatico::apagar_fotos(srv, &atual.slug).await;
    }
    Ok(())
}

/// Trava de segurança para remoção sem tela (`orq_publicados` e `servico operar publicado remover`):
/// apenas páginas internas (`visibilidade == "time"`, sem `dominio_proprio`, modos `foto`/`aovivo`)
/// podem ser removidas sem confirmação humana Nível 3 (`PUB-12`/`C4-34`).
fn exigir_publicado_removivel_sem_tela(atual: &PublicadoLinha) -> Result<(), ErroApi> {
    if matches!(atual.modo.as_str(), "docker" | "porta") {
        return Err(nao_ligado_aqui(
            "Remover publicado docker ou porta (desligar o processo pelo ajudante)",
        ));
    }
    if !matches!(atual.modo.as_str(), "foto" | "aovivo")
        || atual.visibilidade != "time"
        || atual.dominio_proprio.is_some()
    {
        return Err(ErroApi::novo(
            403,
            ERRO_PUBLICADO_EXIGE_CONFIRMACAO_HUMANA,
            "Publicados públicos, com senha ou com domínio próprio exigem confirmação humana (Nível 3) pela tela.",
            false,
        )
        .com_detalhes(json!({
            "slug": atual.slug,
            "modo": atual.modo,
            "visibilidade": atual.visibilidade,
            "dominio_proprio": atual.dominio_proprio,
        })));
    }
    Ok(())
}

/// `servico operar publicado remover --slug <slug>`: remove publicado interno (`visibilidade = time`,
/// sem domínio próprio, modos `foto`/`aovivo`) pelo mesmo miolo de `DELETE /api/v1/publicados/{slug}`,
/// sem exigir confirmação interativa nem tocar nos arquivos da área (`PUB-07`).
pub(crate) async fn remover_publicado_pelo_operador(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    slug: &str,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let slug = exigir_slug(slug)?;
    let atual = publicado_mutavel(nucleo, ator, &slug).await?;
    exigir_publicado_removivel_sem_tela(&atual)?;
    if ensaiar {
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "publicado": publicado_json(&atual),
            "removeria": true,
            "arquivos_area_preservados": true,
        }));
    }
    let restricao = RestricaoRemocaoPublicado {
        somente_interno_time: true,
        criado_por: None,
    };
    efetivar_remocao_publicado(
        srv,
        nucleo,
        ator,
        &atual,
        &restricao,
        Some(&format!("via={}", crate::operador_local::ORIGEM)),
    )
    .await?;
    Ok(json!({
        "ok": true,
        "slug": atual.slug,
        "titulo": atual.titulo,
        "modo": atual.modo,
        "visibilidade": atual.visibilidade,
        "area_id": atual.area_id,
        "origem_rel": atual.origem_rel,
        "removido": true,
        "arquivos_area_preservados": true,
    }))
}

// ------------------------------------------------------------ ligar e desligar publicado

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoLigarPublicado {
    ligado: bool,
    etag_base: String,
    #[serde(default)]
    desafio_id: Option<String>,
}

/// `501` de publicado com processo (`docker`/`porta`): só o ajudante liga, desliga ou republica.
fn processo_sem_ajudante(oque: &str) -> ErroApi {
    nao_ligado_aqui(oque).com_detalhes(json!({
        "motivo": "publicado.modo_exige_ajudante",
        "explicacao": "Programa e serviço têm processo; isto depende do ajudante do sistema, que o núcleo ainda não tem.",
    }))
}

/// Recusa barata, antes de qualquer prova ou cópia: o `etag_base` já não é o gravado. A
/// transação confere de novo (é a que vale); aqui só evita gastar Nível 3 ou copiar à toa.
fn exigir_etag_atual(atual: &PublicadoLinha, etag_base: &str) -> Result<(), ErroApi> {
    if atual.etag == etag_base {
        return Ok(());
    }
    Err(ErroApi::novo(
        409,
        ERRO_PUBLICADO_ETAG_CONFLITO,
        "O publicado mudou desde a última leitura; leia de novo.",
        false,
    )
    .com_detalhes(json!({ "etag_atual": atual.etag })))
}

/// Auditoria `c4.publicado` depois do commit (`registro` fica em `eventos.db`, outro banco: não
/// entra na transação, como em `criar_publicado`/`remover_publicado`). Duas tentativas; falhando
/// as duas, `500 publicado.auditoria_falhou` com `detalhes.aplicado = true` (nada é engolido; o
/// `500` não fica na idempotência).
async fn auditar_publicado(
    nucleo: &NucleoDominio,
    ator: &Ator,
    acao: &str,
    slug: &str,
    detalhe: &str,
    agora: i64,
) -> Result<(), ErroApi> {
    for tentativa in 1..=2 {
        match nucleo
            .c4
            .registrar_auditoria(&ator.pessoa, "c4.publicado", acao, slug, detalhe, agora)
            .await
        {
            Ok(_) => return Ok(()),
            Err(e) => util::registrar(&format!(
                "c4: auditoria de {acao} em {slug} falhou na tentativa {tentativa} ({})",
                e.codigo
            )),
        }
    }
    Err(ErroApi::novo(
        500,
        "publicado.auditoria_falhou",
        "A mudança foi gravada, mas o registro de auditoria não.",
        true,
    )
    .com_detalhes(json!({ "aplicado": true, "acao": acao })))
}

/// Conferências de `ligar` que não gastam nada, na ordem: quem pode mudar (dono ou quem
/// administra; quem não vê o publicado recebe `404`), modo, `etag_base` e, para quem não
/// administra e quer **ligar**, escrita ativa na área (ligar volta a expor o conteúdo dela;
/// desligar só reduz exposição e o dono pode sempre).
async fn conferir_ligar(
    nucleo: &NucleoDominio,
    ator: &Ator,
    slug: &str,
    c: &CorpoLigarPublicado,
) -> Result<PublicadoLinha, ErroApi> {
    let atual = publicado_mutavel(nucleo, ator, slug).await?;
    match atual.modo.as_str() {
        "foto" | "aovivo" => {}
        _ => {
            return Err(processo_sem_ajudante(
                "Ligar ou desligar programa ou serviço",
            ));
        }
    }
    exigir_etag_atual(&atual, &c.etag_base)?;
    if c.ligado && !ator.admin() {
        nucleo
            .areas_srv
            .autorizar_ativa(ator, &atual.area_id, true)
            .await?;
    }
    Ok(atual)
}

/// `POST /api/v1/publicados/{slug}/ligar` (`C4-34`): `{ligado, etag_base, desafio_id?}`.
///
/// Dono ou administrador; `so_apps` e aparelho de leitura recusados. Página (`foto` e `aovivo`):
/// o servidor de conteúdo serve só `estado = 'ativo'`, então desligar tira do ar na hora (a
/// pasta do ao vivo fica intacta). `docker`/`porta` respondem `501` com o motivo, antes de
/// qualquer prova. Ligar um publicado
/// `desligado` ou `hibernado` que é `publico` ou tem domínio próprio volta a expô-lo na internet:
/// Nível 3 `publicados.ligar` com `alvo {publicado}`. Desligar não pede prova. CAS por `etag` na
/// transação: de dois pedidos com o mesmo `etag_base`, um grava e o outro recebe
/// `409 publicado.etag_conflito`. Pedir o estado em que já está responde `200` com
/// `mudou: false`, sem gravar nem auditar.
async fn ligar_publicado(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(slug): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    exigir_acao(&cab)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_completo(nucleo, &ator).await?;
    exigir_aparelho_que_muta(&cred)?;
    let slug = exigir_slug(&slug)?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let c: CorpoLigarPublicado = json_corpo(&corpo)?;
    let rota = format!("/api/v1/publicados/{slug}/ligar");
    let resumo = util::sha256_hex(&corpo);
    // Depois de um sucesso o `etag` muda: a repetição do mesmo pedido cairia no `409` daqui.
    // `guardada_ou` devolve a resposta guardada antes de recusar.
    let atual = match conferir_ligar(nucleo, &ator, &slug, &c).await {
        Ok(p) => p,
        Err(e) => {
            return guardada_ou(&srv, &ator.pessoa, "POST", &rota, &chave, &resumo, e).await;
        }
    };
    com_idempotencia(&srv, &ator.pessoa, "POST", &rota, &chave, &resumo, || {
        efeito_ligar_publicado(&srv, nucleo, &ator, &cred, &atual, c)
    })
    .await
}

async fn efeito_ligar_publicado(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    cred: &Credencial,
    atual: &PublicadoLinha,
    c: CorpoLigarPublicado,
) -> Result<Response, ErroApi> {
    let expoe = atual.visibilidade == "publico" || atual.dominio_proprio.is_some();
    if c.ligado && matches!(atual.estado.as_str(), "desligado" | "hibernado") && expoe {
        let alvo = json!({ "publicado": atual.slug });
        exigir_nivel3(
            srv,
            nucleo,
            ator,
            cred,
            "publicados.ligar",
            &alvo,
            c.desafio_id.as_deref(),
        )
        .await?;
    }
    Ok(json_resp(
        StatusCode::OK,
        efetivar_ligar_publicado(srv, nucleo, ator, atual, c.ligado, &c.etag_base, None).await?,
    ))
}

/// Miolo de `POST /publicados/{slug}/ligar` depois das conferências e da prova (a rota
/// e o operador local): CAS por `etag` (`alternar_ligado_publicado`) e, se mudou, auditoria
/// `c4.publicado publicado.ligar|desligar`; `origem` vai no detalhe da auditoria.
async fn efetivar_ligar_publicado(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    atual: &PublicadoLinha,
    ligado: bool,
    etag_base: &str,
    origem: Option<&str>,
) -> Result<Value, ErroApi> {
    let agora = agora_s();
    let etag_novo = util::novo_id("et").map_err(|e| ErroApi::interno(&e))?;
    let mut r = nucleo
        .c4
        .alternar_ligado_publicado(
            &atual.slug,
            ligado,
            etag_base,
            &etag_novo,
            &ator.pessoa,
            agora,
        )
        .await
        .map_err(erro_c4)?;
    if ligado {
        limpar_erro_publicado(nucleo, &mut r.linha).await;
    }
    if r.mudou {
        crate::i2_manutencao::cutucar_dreno(srv);
        crate::c4_ponte::invalidar_dominios();
        let acao = if ligado {
            "publicado.ligar"
        } else {
            "publicado.desligar"
        };
        let mut detalhe = format!(
            "modo={} de={} para={}",
            r.linha.modo, r.estado_anterior, r.linha.estado
        );
        if let Some(o) = origem {
            detalhe.push_str(&format!(" origem={o}"));
        }
        auditar_publicado(nucleo, ator, acao, &atual.slug, &detalhe, agora).await?;
    }
    Ok(json!({
        "ok": true,
        "publicado": publicado_json(&r.linha),
        "mudou": r.mudou,
        "pendente_liberacao": pendente_liberacao(&r.linha),
    }))
}

/// `servico operar publicado ligar|desligar --slug <slug>`: as conferências de
/// `POST /publicados/{slug}/ligar` (`conferir_ligar`, com o `etag` lido agora) e o miolo
/// [`efetivar_ligar_publicado`], com `origem=operador_local` na auditoria. Desligar sempre.
/// Religar só o que não fica exposto na internet (visibilidade `time` e sem domínio próprio),
/// o mesmo limite do `publicado criar`; o resto é `409 operador.exposicao_pela_tela` (a rota
/// pede Nível 3 a `publico` e domínio; o operador não gera essa prova). `ensaiar` diz o estado
/// e se mudaria.
pub(crate) async fn ligar_publicado_pelo_operador(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    slug: &str,
    ligado: bool,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let slug = exigir_slug(slug)?;
    let lido = publicado_mutavel(nucleo, ator, &slug).await?;
    let c = CorpoLigarPublicado {
        ligado,
        etag_base: lido.etag,
        desafio_id: None,
    };
    let atual = conferir_ligar(nucleo, ator, &slug, &c).await?;
    let religa = ligado && matches!(atual.estado.as_str(), "desligado" | "hibernado");
    if religa && (atual.visibilidade != "time" || atual.dominio_proprio.is_some()) {
        return Err(ErroApi::novo(
            409,
            "operador.exposicao_pela_tela",
            "Religar este publicado volta a expô-lo na internet (visibilidade senha ou público, \
             ou domínio próprio): isso é pela tela, com Nível 3.",
            false,
        )
        .com_detalhes(json!({
            "visibilidade": atual.visibilidade,
            "dominio_proprio": atual.dominio_proprio,
        })));
    }
    if ensaiar {
        let (muda, aceita) = match (atual.estado.as_str(), ligado) {
            ("ativo", true) | ("desligado", false) => (false, true),
            ("desligado" | "hibernado", true) | ("ativo" | "hibernado", false) => (true, true),
            _ => (false, false),
        };
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "publicado": publicado_json(&atual),
            "ficaria": if ligado { "ativo" } else { "desligado" },
            "muda": muda,
            "aceita": aceita,
        }));
    }
    efetivar_ligar_publicado(
        srv,
        nucleo,
        ator,
        &atual,
        ligado,
        &c.etag_base,
        Some(crate::operador_local::ORIGEM),
    )
    .await
}

// ------------------------------------------------------------ republicar a cópia

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoRepublicarPublicado {
    etag_base: String,
}

/// Conferências de `republicar` que não copiam nada, na ordem: quem pode mudar (dono ou quem
/// administra; quem não vê recebe `404`), modo, `etag_base` e escrita ativa na área de origem
/// (a cópia nova sai de lá e vai ao ar). Devolve a linha e a pasta da área.
async fn conferir_republicar(
    nucleo: &NucleoDominio,
    ator: &Ator,
    slug: &str,
    c: &CorpoRepublicarPublicado,
) -> Result<(PublicadoLinha, String), ErroApi> {
    let atual = publicado_mutavel(nucleo, ator, slug).await?;
    match atual.modo.as_str() {
        "foto" => {}
        "aovivo" => {
            return Err(ErroApi::novo(
                422,
                ERRO_PUBLICADO_REPUBLICAR_SO_FOTO,
                "Página ao vivo acompanha a pasta; não há cópia para republicar.",
                false,
            ));
        }
        _ => return Err(processo_sem_ajudante("Republicar programa ou serviço")),
    }
    exigir_etag_atual(&atual, &c.etag_base)?;
    // Escrita, como criar e religar: republicar põe no ar o que está hoje na pasta (inclusive o
    // que colegas mudaram), sem nova liberação; quem só lê a área não faz isso.
    let (area, _papel) = nucleo
        .areas_srv
        .autorizar_ativa(ator, &atual.area_id, true)
        .await?;
    Ok((atual, area.caminho))
}

/// `POST /api/v1/publicados/{slug}/republicar` (C4:469): `{etag_base}`.
///
/// Dono ou administrador com escrita ativa na área (administrador fora da lista da área também é
/// recusado); `so_apps` e aparelho de leitura recusados.
/// Só a cópia (`foto`): `aovivo` responde `422 publicado.republicar_so_foto` e `docker`/`porta`
/// `501` com o motivo. Sem Nível 3 (o caderno não pede; senha, visibilidade e liberação ficam).
/// A cópia nova é feita fora da transação, com a trava de preparo do slug (um segundo pedido
/// simultâneo recebe `409 publicado.em_preparo`); a transação troca a linha com CAS por `etag`
/// (o perdedor recebe `409 publicado.etag_conflito` e a cópia dele sai). Depois do commit, a
/// cópia antiga é apagada ainda com a trava.
async fn republicar_publicado(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(slug): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    exigir_acao(&cab)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_completo(nucleo, &ator).await?;
    exigir_aparelho_que_muta(&cred)?;
    let slug = exigir_slug(&slug)?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let c: CorpoRepublicarPublicado = json_corpo(&corpo)?;
    let rota = format!("/api/v1/publicados/{slug}/republicar");
    let resumo = util::sha256_hex(&corpo);
    let (atual, raiz_area) = match conferir_republicar(nucleo, &ator, &slug, &c).await {
        Ok(v) => v,
        Err(e) => {
            return guardada_ou(&srv, &ator.pessoa, "POST", &rota, &chave, &resumo, e).await;
        }
    };
    com_idempotencia(&srv, &ator.pessoa, "POST", &rota, &chave, &resumo, || {
        efeito_republicar_publicado(&srv, nucleo, &ator, &atual, &raiz_area, c)
    })
    .await
}

async fn efeito_republicar_publicado(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    atual: &PublicadoLinha,
    raiz_area: &str,
    c: CorpoRepublicarPublicado,
) -> Result<Response, ErroApi> {
    let v = efetivar_republicar_publicado(srv, nucleo, ator, atual, raiz_area, &c.etag_base, None)
        .await?;
    Ok(json_resp(StatusCode::OK, v))
}

/// Miolo de `POST /publicados/{slug}/republicar` depois das conferências (a rota e o
/// operador local): cópia nova fora da transação, troca com CAS por `etag`
/// (`substituir_foto_publicado`), cópia antiga apagada e auditoria
/// `c4.publicado publicado.republicado`; `origem` vai no detalhe da auditoria.
async fn efetivar_republicar_publicado(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    atual: &PublicadoLinha,
    raiz_area: &str,
    etag_base: &str,
    origem: Option<&str>,
) -> Result<Value, ErroApi> {
    let vizinhos: Vec<String> =
        serde_json::from_str(&atual.arquivos_permitidos_json).unwrap_or_default();
    let foto = match crate::c4_estatico::preparar_foto(
        srv,
        Path::new(raiz_area),
        &atual.slug,
        &atual.origem_rel,
        &vizinhos,
    )
    .await
    {
        Ok(f) => f,
        Err(e) => {
            gravar_erro_publicado(nucleo, &atual.slug, &e.mensagem).await;
            return Err(e);
        }
    };
    let agora = agora_s();
    let etag_novo = match util::novo_id("et") {
        Ok(e) => e,
        Err(e) => {
            crate::c4_estatico::desfazer_foto(foto).await;
            return Err(ErroApi::interno(&e));
        }
    };
    let mut r = match nucleo
        .c4
        .substituir_foto_publicado(
            &atual.slug,
            etag_base,
            &etag_novo,
            &foto.itens,
            &foto.origem_sha256,
            &ator.pessoa,
            agora,
        )
        .await
    {
        Ok(r) => r,
        Err(e) => {
            // A cópia com o sha que a linha já usa nunca sai daqui: pode ser a que está no ar.
            if foto.origem_sha256 == atual.origem_sha256 {
                drop(foto);
            } else {
                crate::c4_estatico::desfazer_foto(foto).await;
            }
            if e.status != 409 {
                gravar_erro_publicado(nucleo, &atual.slug, &e.mensagem).await;
            }
            return Err(erro_c4(e));
        }
    };
    limpar_erro_publicado(nucleo, &mut r.linha).await;
    crate::c4_estatico::apagar_foto_antiga(&foto, &r.sha_anterior).await;
    let ignorados = foto.ignorados;
    drop(foto);
    crate::i2_manutencao::cutucar_dreno(srv);
    let mut detalhe = format!(
        "sha_de={} sha_para={} itens={} bytes={}",
        r.sha_anterior, r.linha.origem_sha256, r.linha.itens_qtd, r.linha.tamanho_total_bytes
    );
    if let Some(o) = origem {
        detalhe.push_str(&format!(" origem={o}"));
    }
    auditar_publicado(
        nucleo,
        ator,
        "publicado.republicado",
        &atual.slug,
        &detalhe,
        agora,
    )
    .await?;
    Ok(json!({
        "ok": true,
        "publicado": publicado_json(&r.linha),
        "pendente_liberacao": pendente_liberacao(&r.linha),
        "foto": {
            "itens": r.linha.itens_qtd,
            "tamanho_bytes": r.linha.tamanho_total_bytes,
            "ignorados": ignorados,
        },
    }))
}

/// `servico operar publicado republicar --slug <slug>`: as conferências de
/// `POST /publicados/{slug}/republicar` (`conferir_republicar`: só `foto`, escrita ativa na área
/// de origem, com o `etag` lido agora) e o miolo [`efetivar_republicar_publicado`], com
/// `origem=operador_local` na auditoria. Sem Nível 3, como a rota (senha, visibilidade e
/// liberação ficam). `ensaiar` mede a cópia que sairia da pasta, sem copiar nem gravar.
pub(crate) async fn republicar_pelo_operador(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    slug: &str,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let slug = exigir_slug(slug)?;
    let lido = publicado_mutavel(nucleo, ator, &slug).await?;
    let c = CorpoRepublicarPublicado {
        etag_base: lido.etag,
    };
    let (atual, raiz_area) = conferir_republicar(nucleo, ator, &slug, &c).await?;
    if ensaiar {
        let vizinhos: Vec<String> =
            serde_json::from_str(&atual.arquivos_permitidos_json).unwrap_or_default();
        let (pasta, entrada) = match atual.origem_rel.rsplit_once('/') {
            Some((p, e)) => (p.to_owned(), e.to_owned()),
            None => (String::new(), atual.origem_rel.clone()),
        };
        let raiz = PathBuf::from(&raiz_area);
        let (itens, bytes, principal_ok) =
            tokio::task::spawn_blocking(move || medir_copia(&raiz, &pasta, &entrada, &vizinhos))
                .await
                .map_err(|e| ErroApi::interno(&format!("c4 medir cópia: {e}")))?;
        let mut motivos = Vec::new();
        if !principal_ok {
            motivos.push(format!("principal ausente: {}", atual.origem_rel));
        }
        if itens > MAX_ITENS_FOTO {
            motivos.push(format!("itens demais: {itens} > {MAX_ITENS_FOTO}"));
        }
        if bytes > MAX_TAMANHO_FOTO_BYTES {
            motivos.push(format!(
                "cópia grande demais: {bytes} > {MAX_TAMANHO_FOTO_BYTES} bytes"
            ));
        }
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "publicado": publicado_json(&atual),
            "origem_rel": atual.origem_rel,
            "itens": itens,
            "tamanho_bytes": bytes,
            "republicaria": motivos.is_empty(),
            "motivos": motivos,
        }));
    }
    efetivar_republicar_publicado(
        srv,
        nucleo,
        ator,
        &atual,
        &raiz_area,
        &c.etag_base,
        Some(crate::operador_local::ORIGEM),
    )
    .await
}

/// `remover_publicado` falhou. Se o publicado ainda existe, a transação não fechou: o erro vai
/// como veio. Se sumiu, o commit aconteceu e só a auditoria `publicado.remover` (gravada depois
/// do commit, Z4) falhou: grava de novo; falhando outra vez, responde
/// `500 publicado.auditoria_falhou` com `detalhes.removido = true` (nada é engolido). Esse `500`
/// não fica na idempotência: repetir o pedido dá `404`.
async fn auditoria_pos_commit(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    atual: &PublicadoLinha,
    origem_auditoria: Option<&str>,
    agora: i64,
    e: nucleo_subir::c4::ErroC4,
) -> Result<bool, ErroApi> {
    if !matches!(nucleo.c4.obter_publicado(&atual.slug).await, Ok(None)) {
        return Err(erro_c4(e));
    }
    crate::i2_manutencao::cutucar_dreno(srv);
    crate::c4_ponte::invalidar_dominios();
    util::registrar(&format!(
        "z7: auditoria de publicado.remover falhou depois do commit ({}); gravando de novo",
        e.codigo
    ));
    let detalhe = match origem_auditoria.map(str::trim).filter(|s| !s.is_empty()) {
        Some(extra) => format!("modo={} {extra} auditoria=segunda_tentativa", atual.modo),
        None => format!("modo={} auditoria=segunda_tentativa", atual.modo),
    };
    match nucleo
        .c4
        .registrar_auditoria(
            &ator.pessoa,
            "c4.publicado",
            "publicado.remover",
            &atual.slug,
            &detalhe,
            agora,
        )
        .await
    {
        Ok(_) => Ok(true),
        Err(e2) => {
            util::registrar(&format!(
                "z7: auditoria de publicado.remover não gravada ({})",
                e2.codigo
            ));
            Err(ErroApi::novo(
                500,
                "publicado.auditoria_falhou",
                "O publicado foi removido, mas o registro de auditoria não foi gravado.",
                false,
            )
            .com_detalhes(json!({ "slug": atual.slug, "removido": true })))
        }
    }
}

async fn registrar_acesso_publicado(nucleo: &NucleoDominio, slug: &str, agora: i64) {
    if let Err(e) = sqlx::query(
        "UPDATE publicados \
            SET acessos_total = acessos_total + 1, ultimo_acesso_em = ?1 \
          WHERE slug = ?2",
    )
    .bind(agora)
    .bind(slug)
    .execute(nucleo.c4.nucleo())
    .await
    {
        util::registrar(&format!("c4_apps: registrar acesso publicado {slug}: {e}"));
    }
}

async fn gravar_erro_publicado(nucleo: &NucleoDominio, slug: &str, bruto: &str) {
    let sanitizado = nucleo_subir::c4::publicados::sanitizar_erro_publicado(bruto);
    if let Err(e) = sqlx::query("UPDATE publicados SET erro_sanitizado = ?1 WHERE slug = ?2")
        .bind(&sanitizado)
        .bind(slug)
        .execute(nucleo.c4.nucleo())
        .await
    {
        util::registrar(&format!("c4_apps: gravar erro publicado {slug}: {e}"));
    }
}

async fn limpar_erro_publicado(nucleo: &NucleoDominio, linha: &mut PublicadoLinha) {
    if !linha.erro_sanitizado.is_empty() {
        if let Err(e) = sqlx::query("UPDATE publicados SET erro_sanitizado = '' WHERE slug = ?1")
            .bind(&linha.slug)
            .execute(nucleo.c4.nucleo())
            .await
        {
            util::registrar(&format!(
                "c4_apps: limpar erro publicado {}: {e}",
                linha.slug
            ));
            return;
        }
        linha.erro_sanitizado.clear();
    }
}

// ------------------------------------------------------------ Porta MCP: orq_publicados

fn endereco_publicado(h: Option<&HospedagemConfigLinha>, p: &PublicadoLinha) -> Option<String> {
    if let Some(ref dom) = p.dominio_proprio
        && !dom.trim().is_empty()
        && p.dominio_tls_estado == "ativo"
    {
        return Some(format!("https://{}/", dom.trim()));
    }
    if let Some(url) = endereco_por_caminho(h, &p.slug) {
        return Some(url);
    }
    h.map(|cfg| cfg.dominio_publicados.trim())
        .filter(|d| !d.is_empty())
        .map(|d| format!("https://{}.{d}/", p.slug))
}

fn erro_api_publicado_para_recusa(e: ErroApi) -> Recusa {
    Recusa::nova(e.status, format!("{}: {}", e.codigo, e.mensagem))
}

async fn resolver_ator_mcp_publicados(
    nucleo: &NucleoDominio,
    ctx: &nucleo_mcp::mcp::ContextoChamadaMcp,
) -> Result<Ator, Recusa> {
    if ctx.externo.is_some() {
        return Err(Recusa::proibido(
            "orq_publicados é restrita a conversas internas autenticadas.",
        ));
    }
    let email = ctx.email.trim().to_ascii_lowercase();
    if email.is_empty() || ctx.conversa_id <= 0 {
        return Err(Recusa::nao_autenticado(
            "Titular ou conversa da chamada MCP ausente.",
        ));
    }
    let conv_existe: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM conversas \
          WHERE id = ?1 AND lower(email) = ?2 AND estado <> 'arquivada' \
          LIMIT 1",
    )
    .bind(ctx.conversa_id)
    .bind(&email)
    .fetch_optional(nucleo.c4.nucleo())
    .await
    .map_err(|e| Recusa::erro_interno(format!("publicados mcp: ler conversa: {e}")))?;
    if conv_existe.is_none() {
        return Err(Recusa::nao_encontrado(
            "Conversa chamadora não encontrada ou sem permissão.",
        ));
    }
    let conta: Option<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT pessoa, nome, papel, escopo_acesso, estado \
           FROM auth_contas \
          WHERE lower(email) = ?1 OR lower(pessoa) = ?1 \
          LIMIT 1",
    )
    .bind(&email)
    .fetch_optional(nucleo.c4.nucleo())
    .await
    .map_err(|e| Recusa::erro_interno(format!("publicados mcp: ler conta: {e}")))?;
    let Some((pessoa, nome, papel_str, escopo_acesso, estado)) = conta else {
        return Err(Recusa::proibido(
            "Conta sem cadastro ativo para operar publicados.",
        ));
    };
    if estado != "ativa" {
        return Err(Recusa::proibido(
            "Conta inativa não pode operar publicados.",
        ));
    }
    if escopo_acesso != "completo" {
        return Err(Recusa::proibido(
            "Contas somente apps não têm acesso à ferramenta de publicados.",
        ));
    }
    let papel = if papel_str == "administrador" {
        crate::config::Papel::Administrador
    } else {
        crate::config::Papel::Usuario
    };
    Ok(Ator {
        pessoa,
        nome,
        papel,
        tipo_ator: crate::config::TipoAtor::Pessoa,
        escopos: Vec::new(),
    })
}

/// Porta MCP da ferramenta `orq_publicados` (`orq.publicados.*` no Code Mode):
/// lista publicados visíveis e apaga páginas internas (`visibilidade = time`, sem domínio próprio,
/// modos `foto`/`aovivo`) diretamente via API sem precisar de Chrome nem confirmação humana,
/// preservando os arquivos de origem na área (`PUB-07`) e mantendo `publico`/`senha`/domínio
/// próprio protegidos pela tela (`PUB-12`).
pub struct PortaPublicadosMcp {
    pub vinculo: crate::servidores_rotas::VinculoSrv,
}

impl nucleo_mcp::mcp::PortaFerramentaMcp for PortaPublicadosMcp {
    fn chamar<'a>(
        &'a self,
        _nome_canonico: &'a str,
        ctx: &'a nucleo_mcp::mcp::ContextoChamadaMcp,
        args: Value,
    ) -> nucleo_mcp::mcp::FutMcp<'a, Result<String, Recusa>> {
        Box::pin(async move {
            let srv = self
                .vinculo
                .get()
                .and_then(std::sync::Weak::upgrade)
                .ok_or_else(|| {
                    Recusa::indisponivel("Servidor ainda não conectado ao módulo de publicados.")
                })?;
            let nucleo = srv
                .nucleo()
                .ok_or_else(|| Recusa::indisponivel("Domínio do núcleo indisponível."))?;
            let ator = resolver_ator_mcp_publicados(nucleo, ctx).await?;
            let Some(obj) = args.as_object() else {
                return Err(Recusa::entrada_invalida(
                    "Argumentos de orq_publicados devem ser um objeto JSON.",
                ));
            };
            let acao = obj
                .get("acao")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            match acao {
                "listar" => {
                    let filtro_area = obj
                        .get("area")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let filtro_slug = obj
                        .get("slug")
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty());
                    let hospedagem = nucleo
                        .c4
                        .obter_hospedagem_config()
                        .await
                        .map_err(|e| erro_api_publicado_para_recusa(erro_c4(e)))?;
                    let linhas = sqlx::query_as::<_, PublicadoLinha>(
                        "SELECT slug, titulo, descricao, modo, area_id, origem_rel, arquivos_permitidos_json, \
                         itens_qtd, tamanho_total_bytes, visibilidade, versao_senha, dominio_proprio, \
                         dominio_tls_estado, porta_local, container_nome, memoria_max_mb, cpu_quota_pct, \
                         hibernar_inativo, permitir_indexacao, permitir_embed_midia, estado, origem_sha256, \
                         origem_alterada, config_hash_sha256, aprovacao_hash_sha256, liberado_por, liberado_em, \
                         criado_por, ultimo_acesso_em, acessos_total, erro_sanitizado, criado_em, atualizado_em, \
                         etag FROM publicados ORDER BY criado_em DESC, slug ASC",
                    )
                    .fetch_all(nucleo.c4.nucleo())
                    .await
                    .map_err(|e| Recusa::erro_interno(format!("listar publicados mcp: {e}")))?;
                    let publicados: Vec<Value> = linhas
                        .iter()
                        .filter(|p| pode_ver_publicado(nucleo, &ator, p))
                        .filter(|p| filtro_area.is_none_or(|a| p.area_id == a))
                        .filter(|p| filtro_slug.as_deref().is_none_or(|s| p.slug == s))
                        .map(|p| {
                            let mut item = publicado_json(p);
                            if let Some(m) = item.as_object_mut() {
                                m.insert(
                                    "endereco".to_owned(),
                                    endereco_publicado(hospedagem.as_ref(), p)
                                        .map_or(Value::Null, Value::String),
                                );
                                m.insert(
                                    "removivel_via_mcp".to_owned(),
                                    Value::Bool(
                                        (ator.admin() || p.criado_por == ator.pessoa)
                                            && p.visibilidade == "time"
                                            && p.dominio_proprio.is_none()
                                            && matches!(p.modo.as_str(), "foto" | "aovivo"),
                                    ),
                                );
                            }
                            item
                        })
                        .collect();
                    Ok(json!({
                        "ok": true,
                        "total": publicados.len(),
                        "publicados": publicados,
                    })
                    .to_string())
                }
                "apagar" => {
                    let agora_ms = crate::nucleo::agora_ms();
                    if nucleo
                        .codemode
                        .conversa_contaminada_agora(ctx.conversa_id, agora_ms)
                        .await
                    {
                        return Err(Recusa::proibido(
                            "publicado.conversa_contaminada: A conversa leu dado externo recentemente; apagar publicado via orq_publicados foi bloqueado (trava A4).",
                        ));
                    }
                    let slug_raw = obj
                        .get("slug")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            Recusa::entrada_invalida(
                                "Informe \"slug\" em orq_publicados(acao=\"apagar\").",
                            )
                        })?;
                    let slug = exigir_slug(slug_raw).map_err(erro_api_publicado_para_recusa)?;
                    let atual = publicado_mutavel(nucleo, &ator, &slug)
                        .await
                        .map_err(erro_api_publicado_para_recusa)?;
                    exigir_publicado_removivel_sem_tela(&atual)
                        .map_err(erro_api_publicado_para_recusa)?;
                    let restricao = RestricaoRemocaoPublicado {
                        somente_interno_time: true,
                        criado_por: (!ator.admin()).then_some(ator.pessoa.as_str()),
                    };
                    let origem = format!("via=mcp conversa={}", ctx.conversa_id);
                    efetivar_remocao_publicado(
                        &srv,
                        nucleo,
                        &ator,
                        &atual,
                        &restricao,
                        Some(&origem),
                    )
                    .await
                    .map_err(erro_api_publicado_para_recusa)?;
                    Ok(json!({
                        "ok": true,
                        "slug": atual.slug,
                        "titulo": atual.titulo,
                        "modo": atual.modo,
                        "visibilidade": atual.visibilidade,
                        "area_id": atual.area_id,
                        "origem_rel": atual.origem_rel,
                        "removido": true,
                        "arquivos_area_preservados": true,
                    })
                    .to_string())
                }
                outra => Err(Recusa::entrada_invalida(format!(
                    "Ação \"{outra}\" inválida em orq_publicados. Use: listar ou apagar."
                ))),
            }
        })
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn slug_segue_o_caderno() {
        assert!(slug_valido("achados"));
        assert!(slug_valido("a1-b2"));
        assert!(!slug_valido(""));
        assert!(!slug_valido("-a"));
        assert!(!slug_valido("a-"));
        assert!(!slug_valido("A"));
        assert!(!slug_valido("a.b"));
        assert!(!slug_valido(&"a".repeat(33)));
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn bf24_acessos_e_erro_sanitizado_publicado_no_nucleo() {
        let dir = tempfile::tempdir().unwrap();
        let bancos = nucleo_fundacao::esquema::abrir_conjunto_bancos(dir.path())
            .await
            .unwrap();
        let agora = 1_700_000_000i64;
        sqlx::query(
            "INSERT INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, \
                senha_hash, criado_em, atualizado_em) \
             VALUES ('ana', 'ana@exemplo.invalid', 'Ana', 'usuario', 'completo', 'ativa', 'local', \
                '$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g', ?1, ?1)",
        )
        .bind(agora)
        .execute(&bancos.nucleo.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO areas (id, nome, descricao, dono_pessoa, raiz_rel, criado_em, atualizado_em, etag) \
             VALUES ('area-bf24', 'Area BF24', '', 'ana', 'areas/bf24', ?1, ?1, 'et-area')",
        )
        .bind(agora)
        .execute(&bancos.nucleo.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO publicados (slug, titulo, descricao, modo, area_id, origem_rel, config_hash_sha256, criado_por, criado_em, atualizado_em, etag) \
             VALUES ('pub-bf24', 'Pub', '', 'foto', 'area-bf24', 'site/index.html', '0000000000000000000000000000000000000000000000000000000000000000', 'ana', ?1, ?1, 'et-1')",
        )
        .bind(agora)
        .execute(&bancos.nucleo.pool)
        .await
        .unwrap();

        let sanitizado = nucleo_subir::c4::publicados::sanitizar_erro_publicado(
            "falha em /srv/dados/segredo\nlinha2",
        );
        sqlx::query(
            "UPDATE publicados SET acessos_total = acessos_total + 1, ultimo_acesso_em = ?1, erro_sanitizado = ?2 WHERE slug = 'pub-bf24'",
        )
        .bind(agora + 5)
        .bind(&sanitizado)
        .execute(&bancos.nucleo.pool)
        .await
        .unwrap();

        let (acessos, ult, erro): (i64, Option<i64>, String) = sqlx::query_as(
            "SELECT acessos_total, ultimo_acesso_em, erro_sanitizado FROM publicados WHERE slug = 'pub-bf24'",
        )
        .fetch_one(&bancos.nucleo.pool)
        .await
        .unwrap();
        assert_eq!(acessos, 1);
        assert_eq!(ult, Some(agora + 5));
        assert!(!erro.contains("/srv/"));
        assert!(erro.contains("[redigido]"));
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn biblioteca_embutida_valida_e_url_padrao() {
        let v: Value = serde_json::from_str(BIBLIOTECA_JSON_EMBUTIDA).unwrap();
        let itens = v.get("itens").and_then(Value::as_array).unwrap();
        assert!(!itens.is_empty());
        assert_eq!(URL_BIBLIOTECA_PADRAO, "https://corppane.com/api/biblioteca");
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn manifesto_play_aceita_metadados_criador_e_bloqueia_campo_desconhecido() {
        let ok = br#"{
            "nome": "estudo-antes-depois",
            "tipo": "pagina",
            "titulo": "Estudo",
            "acesso": "time",
            "entrada": "index.html",
            "criado_na_conversa": 12345,
            "criado_na_sessao": "c68154d1-e297-4523-a5de-8dfc37e6a087",
            "criado_por_agente": "@dev",
            "origem_sessao_id": "c68154d1-e297-4523-a5de-8dfc37e6a087"
        }"#;
        let parsed: ManifestoPlay = serde_json::from_slice(ok).unwrap();
        assert_eq!(parsed.nome, "estudo-antes-depois");
        assert_eq!(parsed.criado_na_conversa, Some(12345));
        assert_eq!(
            parsed.criado_na_sessao.as_deref(),
            Some("c68154d1-e297-4523-a5de-8dfc37e6a087")
        );

        let desconhecido = br#"{
            "nome": "estudo-antes-depois",
            "tipo": "pagina",
            "titulo": "Estudo",
            "campo_inesperado": true
        }"#;
        assert!(serde_json::from_slice::<ManifestoPlay>(desconhecido).is_err());
    }
}
