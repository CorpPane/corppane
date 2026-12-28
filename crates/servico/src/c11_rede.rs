//! I-2o: C11 rede e tráfego da base (gestão `somente_leitura` até haver ajudante).
//!
//! Ligado pela fatia I-2o sobre o esqueleto da I-2·0 (PLANO-I2 §3.3): só troca handlers, sem
//! acrescentar nem tirar caminho; o conjunto (método, caminho) de `rotas()` é igual a `ROTAS`.
//! Configuração só em `ConfigC11Rede` (`[cadernos.c11_rede]` no TOML), com `#[serde(default)]` em todo campo.
//! Repositório só por `nucleo.cN` (aberto em `nucleo_estado.rs`), nunca `aplicar_esquema_*`.
//!
//! Gestão `somente_leitura` até haver ajudante (P8). `ao_subir`: `reconciliar_alteracao_aberta`.
//! `manutencao`: `reverter_alteracao_por_timeout`, `expirar_bloqueios_vencidos`, `agregar_*`,
//! `limpar_amostras_expiradas`, `emitir_resumo_diario_escudo`; **sem** `drenar_auditoria_outbox`.
//!
//! ## Contrato
//!
//! Fonte: `operacao/nucleo-novo-20261127/cadernos/CADERNO-11-*.md` (linha da tabela de rotas em
//! "fonte"). "Na zero" diz o que o filtro exige hoje (`login` ou `público`); a permissão fina, a
//! entrada e a saída são as do caderno, resumidas. Todo erro sai no formato único S-44.
//! Toda mutação exige `X-Nucleo-Acao: 1` (`i2_comum::exigir_acao`), salvo as públicas.
//!
//! | Método | Caminho | Na zero | Permissão (caderno) | Entrada → saída (caderno) | Fonte |
//! |---|---|---|---|---|---|
//! | GET | `/api/v1/rede/estado` | login | administrador; membro recebe só o resumo dele; so_apps → 403 | { ok, contagem_ligada, interface_wan, gestao_firewall, gestor_detectado, portas_emergencia, banda_ligada, escudo_l7, escudo_l4, alteracao_aberta?, cota?, deriva, etag }; alteracao_aberta = { id, tipo, confirma_ate, exig… | C11:254 |
//! | GET | `/api/v1/rede/uso` | login | administrador; membro só as entidades dele | ?de&ate&grao=minuto/hora/dia&por=interface/unidade/app/publicado/conteiner/pessoa/classe&limite<=100 → { ok, grao, series: [{ entidade_tipo, entidade_ref, inclui_laco, pontos: [[inicio, bytes_entrada, bytes_saida]] }] }… | C11:255 |
//! | GET | `/api/v1/rede/ao-vivo` | login | idem | rede.amostra a cada 2 s (C11-11); Last-Event-ID não repõe amostra. | C11:256 |
//! | GET | `/api/v1/rede/conexoes` | login | administrador + pessoa | ?completo=0/1 → até 2.000 linhas; endereço remoto mascarado em /24 ou /48 por padrão; completo=1 fica no registro. | C11:257 |
//! | GET | `/api/v1/rede/exposicao` | login | administrador (POST: + pessoa e Idempotency-Key) | Última auditoria e a diferença para a anterior; POST até 1 por minuto (429). | C11:258 |
//! | POST | `/api/v1/rede/exposicao/verificar` | login | administrador (POST: + pessoa e Idempotency-Key) | Última auditoria e a diferença para a anterior; POST até 1 por minuto (429). | C11:258 |
//! | GET | `/api/v1/config/rede` | login | GET: administrador; PUT: administrador + pessoa + etag_base (+ Nível 3 nos campos de C11-05.3) | Campo de duas fases responde 202 { alteracao } (porta_emergencia e emergencia_origens_json abrem alteração emergencia); o resto, 200. 400, 403, 409, 409 rede.emergencia_coberta_por_fechar, 409 rede.item_interativo, 409… | C11:259 |
//! | PUT | `/api/v1/config/rede` | login | GET: administrador; PUT: administrador + pessoa + etag_base (+ Nível 3 nos campos de C11-05.3) | Campo de duas fases responde 202 { alteracao } (porta_emergencia e emergencia_origens_json abrem alteração emergencia); o resto, 200. 400, 403, 409, 409 rede.emergencia_coberta_por_fechar, 409 rede.item_interativo, 409… | C11:259 |
//! | GET | `/api/v1/config/rede/portas` | login | administrador + pessoa + aparelho admin + Nível 3, Idempotency-Key | { acao, proto, porta_inicio, porta_fim?, origens, gancho?, comentario? } → 202 { alteracao } ou 200 (C11-17.4). 400 rede.origem_invalida, 403 rede.porta_proibida, 409 rede.porta_so_origem_restrita, 409 rede.usar_fluxo_e… | C11:260 |
//! | POST | `/api/v1/config/rede/portas` | login | administrador + pessoa + aparelho admin + Nível 3, Idempotency-Key | { acao, proto, porta_inicio, porta_fim?, origens, gancho?, comentario? } → 202 { alteracao } ou 200 (C11-17.4). 400 rede.origem_invalida, 403 rede.porta_proibida, 409 rede.porta_so_origem_restrita, 409 rede.usar_fluxo_e… | C11:260 |
//! | DELETE | `/api/v1/config/rede/portas/{id}` | login | administrador + pessoa + aparelho admin + Nível 3, Idempotency-Key | { acao, proto, porta_inicio, porta_fim?, origens, gancho?, comentario? } → 202 { alteracao } ou 200 (C11-17.4). 400 rede.origem_invalida, 403 rede.porta_proibida, 409 rede.porta_so_origem_restrita, 409 rede.usar_fluxo_e… | C11:260 |
//! | GET | `/api/v1/config/rede/bloqueios` | login | administrador + pessoa (+ Nível 3 em amplo, permanente ou privado), Idempotency-Key | { cidr, camada, motivo, expira_em?, confirmar_derrubar? } → 201; bloqueio amplo → 202 { alteracao }, em duas fases; DELETE de amplo, com Nível 3, aplica a versão nova da política numa fase só (C11-21.2). 409 rede.bloque… | C11:261 |
//! | POST | `/api/v1/config/rede/bloqueios` | login | administrador + pessoa (+ Nível 3 em amplo, permanente ou privado), Idempotency-Key | { cidr, camada, motivo, expira_em?, confirmar_derrubar? } → 201; bloqueio amplo → 202 { alteracao }, em duas fases; DELETE de amplo, com Nível 3, aplica a versão nova da política numa fase só (C11-21.2). 409 rede.bloque… | C11:261 |
//! | DELETE | `/api/v1/config/rede/bloqueios/{id}` | login | administrador + pessoa (+ Nível 3 em amplo, permanente ou privado), Idempotency-Key | { cidr, camada, motivo, expira_em?, confirmar_derrubar? } → 201; bloqueio amplo → 202 { alteracao }, em duas fases; DELETE de amplo, com Nível 3, aplica a versão nova da política numa fase só (C11-21.2). 409 rede.bloque… | C11:261 |
//! | GET | `/api/v1/config/rede/protegidos` | login | administrador + pessoa | { cidr, motivo } → 201, encerrando os bloqueios cobertos. | C11:262 |
//! | POST | `/api/v1/config/rede/protegidos` | login | administrador + pessoa | { cidr, motivo } → 201, encerrando os bloqueios cobertos. | C11:262 |
//! | DELETE | `/api/v1/config/rede/protegidos` | login | administrador + pessoa | { cidr, motivo } → 201, encerrando os bloqueios cobertos. | C11:262 |
//! | GET | `/api/v1/config/rede/banda/classes` | login | PUT: administrador + pessoa + Nível 3, duas fases | { classes: [{ classe, garantia_pct, teto_pct }] } → 202 { alteracao }; 409 rede.interativo_abaixo_do_piso. | C11:263 |
//! | PUT | `/api/v1/config/rede/banda/classes` | login | PUT: administrador + pessoa + Nível 3, duas fases | { classes: [{ classe, garantia_pct, teto_pct }] } → 202 { alteracao }; 409 rede.interativo_abaixo_do_piso. | C11:263 |
//! | GET | `/api/v1/config/rede/banda/limites` | login | administrador + pessoa, Idempotency-Key | C11-30. 409 rede.limites_maximo. | C11:264 |
//! | POST | `/api/v1/config/rede/banda/limites` | login | administrador + pessoa, Idempotency-Key | C11-30. 409 rede.limites_maximo. | C11:264 |
//! | PATCH | `/api/v1/config/rede/banda/limites` | login | administrador + pessoa, Idempotency-Key | C11-30. 409 rede.limites_maximo. | C11:264 |
//! | DELETE | `/api/v1/config/rede/banda/limites` | login | administrador + pessoa, Idempotency-Key | C11-30. 409 rede.limites_maximo. | C11:264 |
//! | POST | `/api/v1/config/rede/alteracoes/{id}/confirmar` | login | administrador + pessoa, Idempotency-Key | { token_confirmacao }; o servico repassa ao ajudante a origem do pedido (ip_do_cliente()) → 200; 400 rede.origem_prova_invalida; 409 rede.emergencia_sem_prova (o vigia continua armado, e a resposta traz confirma_ate); 4… | C11:265 |
//! | POST | `/api/v1/config/rede/alteracoes/{id}/cancelar` | login | administrador + pessoa | Volta na hora. 200, 409. | C11:266 |
//! | GET | `/api/v1/config/rede/politica` | login | administrador | As últimas 50 versões, com versao, hash, motivo, quem, quando e se é a aplicada. | C11:267 |
//! | GET | `/api/v1/config/rede/unidades` | login | GET: administrador; PUT: + Nível 3 | Unidades com contagem ligada e as que podem ligar (C11-07.2). | C11:268 |
//! | PUT | `/api/v1/config/rede/unidades` | login | GET: administrador; PUT: + Nível 3 | Unidades com contagem ligada e as que podem ligar (C11-07.2). | C11:268 |
//!
//! ## O que a I-2o ligou (e o que ficou em 501)
//!
//! A fatia só lê e grava estado no banco (`nucleo.c11`) e responde HTTP: nenhuma rota executa
//! comando, lê o kernel nem fala com o `ajudante` (que ainda não existe). Gestão em
//! `somente_leitura` (P8, C11-14.3, C11 §15.1 item 2).
//!
//! - **Ligadas:** `rede/estado`, `rede/uso`, `rede/ao-vivo` (SSE, a partir do último balde de
//!   minuto gravado, em cache compartilhado de 5 s; até 2 fluxos por pessoa e 32 no total, 429
//!   `acesso.limite_excedido` com `Retry-After`; no máximo 30 min, com `rede.fim`; a leitura rápida
//!   da WAN e o "para 60 s depois do último ouvinte" do C11-11 ficam para a fatia do coletor),
//!   `rede/exposicao` (GET), `config/rede` (GET e PUT dos campos de uma fase),
//!   `config/rede/portas` (GET), `config/rede/bloqueios` (GET, POST específico `<= 7 dias` sem faixa
//!   privada, DELETE de bloqueio não amplo), `config/rede/protegidos` (GET, POST, DELETE `?id=`),
//!   `config/rede/banda/classes` (GET), `config/rede/banda/limites` (GET, POST, PATCH `?id=`,
//!   DELETE `?id=`), `config/rede/alteracoes/{id}/cancelar`, `config/rede/politica`.
//! - **Nível 3 central (Z10, `i2_comum::exigir_nivel3`; `alvo` = corpo sem `desafio_id`, mais o
//!   parâmetro do caminho, como no C3):** PUT de configuração com escudo em `ligado`
//!   ([`ACAO_N3_CONFIG_REDE`]); bloqueio permanente, acima de 7 dias ou em faixa privada
//!   ([`ACAO_N3_BLOQUEIO_CRIAR`]); DELETE de bloqueio amplo ([`ACAO_N3_BLOQUEIO_REMOVER`]). A
//!   prova vira `ProvaNivel3Rede` e o repositório a reconfere na transação. Tudo o que recusa sem
//!   prova (matriz, corpo, camada 4, duas fases) vem antes: nenhuma confirmação é queimada à toa.
//! - **Duas fases sem ajudante (501, `detalhes.motivo = "rede.duas_fases_sem_ajudante"`, antes
//!   de pedir a prova):** POST e DELETE de porta; PUT de classes de banda; PUT de configuração com
//!   campo de duas fases (`gestao_firewall`, `porta_emergencia`, `emergencia_origens(_json)`,
//!   `banda_ligada`, `link_*_kbit`); bloqueio amplo. A Fase 2 (`confirmar`) depende do ajudante.
//! - **Proteções dinâmicas (M11, `C11-21.5`):** o bloqueio manual leva o IP de quem pede e os IPs
//!   de administradores com sessão web ou aparelho `admin` nas últimas 24 h.
//! - **Sem ajudante (501):** `rede/conexoes` (tabela de conexões do kernel), `GET` e `PUT
//!   config/rede/unidades` (unidades do gerenciador de serviços) e a Fase 2 de
//!   `alteracoes/{id}/confirmar` (prova de acesso no kernel); o `confirmar` responde antes `404`,
//!   `409` e `410 rede.alteracao_vencida`.
//! - **Coletor sem privilégio (`rede_coletor.rs`):** contagem por interface (`/proc/net/dev`) e
//!   auditoria de exposição (`/proc/net/{tcp,udp}*`) a cada 15 min e no `POST
//!   rede/exposicao/verificar` (até 1 por minuto, `429` com `Retry-After`). O firewall não é
//!   conferido (`firewall_conferido: false`): "exposto" é "escutando fora do laço".
//! - **Resumo do membro** em `rede/estado` (o caderno não o detalha): `{ ok, contagem_ligada,
//!   visibilidade: "proprias_entidades" }`. `contagem_ligada` fica: é global, mas sem ela a tela
//!   do membro não distingue "sem tráfego" de "contagem desligada"; o uso dele vem de `rede/uso`.
//! - **Filtro de camada 7 (`rede_filtro_l7.rs`):** os bloqueios `l7`/`ambas` valem na entrada
//!   HTTP em `<= 2 s` (as rotas acordam a recarga); o escudo L7 conta e bloqueia em `ligado`.
//!   Toda resposta `2xx` de mutação diz em `aplicacao` (`rede_aplicacao.rs`) se já vale.
//! - Bloqueio de camada `l4`/`ambas` com gestão `somente_leitura` → `409 rede.gestao_somente_leitura`
//!   (C11-14.3: só a camada 7 continua).
//!
//! ## Assinaturas usadas (`crates/regras/src/c11/`, conferidas por leitura)
//!
//! - `repositorio.rs:3287` `pool_nucleo(&self) -> &SqlitePool` (só `SELECT` em `auth_contas` e em
//!   `rede_bloqueios`, provados com `sqlite3` sobre `046..052`)
//! - `:3521` `obter_config(&self) -> Result<LinhaConfigRede, ErroC11>`
//! - `:3535` `atualizar_config_simples(&self, &EntradaConfigSimplesRede, &AtorRede,
//!   Option<&ProvaNivel3Rede>, Option<&str>, i64) -> Result<LinhaConfigRede, ErroC11>`
//! - `:3788` `listar_versoes_politica(&self, u32) -> Result<Vec<LinhaPoliticaVersao>, ErroC11>`
//! - `:3820` `obter_alteracao(&self, &str) -> Result<Option<LinhaAlteracaoRede>, ErroC11>`
//! - `:3829` `obter_alteracao_aberta(&self) -> Result<Option<LinhaAlteracaoRede>, ErroC11>`
//! - `:4258` `cancelar_alteracao(&self, &str, &AtorRede, &str, i64) -> Result<ResultadoReversaoAlteracao, ErroC11>`
//! - `:4277` `reverter_alteracao_por_timeout(&self, &str, i64, bool) -> Result<ResultadoReversaoAlteracao, ErroC11>`
//! - `:4329` `reconciliar_alteracao_aberta(&self, &EstadoVigiaAjudante, i64) -> Result<ResultadoReconciliacaoPersistida, ErroC11>`
//! - `:5150` `listar_portas(&self, bool) -> Result<Vec<LinhaRegraPorta>, ErroC11>`
//! - `:5205` `inserir_protegido(&self, &str, &str, &str, &AtorRede, i64) -> Result<ProtegidoInseridoPersistido, ErroC11>`
//! - `:5327` `remover_protegido(&self, &str, &AtorRede, i64) -> Result<bool, ErroC11>`
//! - `:5371` `listar_protegidos(&self) -> Result<Vec<LinhaProtegidoRede>, ErroC11>`
//! - `:5383` `inserir_bloqueio(&self, EntradaPersistirBloqueio<'_>) -> Result<LinhaBloqueioRede, ErroC11>`
//! - `:5992` `desbloquear_por_id(&self, &str, &AtorRede, Option<&ProvaNivel3Rede>, Option<&str>,
//!   Option<&str>, i64) -> Result<ResultadoDesbloqueio, ErroC11>`
//! - `:6176` `expirar_bloqueios_vencidos(&self, i64) -> Result<u64, ErroC11>`
//! - `:6196` `listar_bloqueios_ativos(&self, i64, Option<CamadaBloqueio>, u32) -> Result<Vec<LinhaBloqueioRede>, ErroC11>`
//! - `:6351` `emitir_resumo_diario_escudo(&self, i64, i64) -> Result<Vec<ResumoDiarioEscudoOrigem>, ErroC11>`
//! - `:6598` `listar_classes_banda(&self) -> Result<Vec<LinhaClasseBanda>, ErroC11>`
//! - `:6766` `inserir_limite_banda(&self, &str, &EntradaLimiteItem, &AtorRede, &ContextoAlvosInterativos, i64) -> Result<LinhaLimiteBanda, ErroC11>`
//! - `:6881` `atualizar_limite_banda(` mesma forma `) -> Result<LinhaLimiteBanda, ErroC11>`
//! - `:6986` `remover_limite_banda(&self, &str, &AtorRede, i64) -> Result<bool, ErroC11>`
//! - `:7029` `listar_limites_banda(&self) -> Result<Vec<LinhaLimiteBanda>, ErroC11>`
//! - `:7247` `consultar_uso_rede(&self, &AtorRede, &MapaDonosEntidades, &ConsultaUsoRede) -> Result<Vec<SerieUsoRede>, ErroC11>`
//! - `:7752` `agregar_minuto_para_hora(&self, i64, Option<&str>) -> Result<usize, ErroC11>`
//! - `:7811` `agregar_hora_para_dia(&self, i64, Option<&str>) -> Result<usize, ErroC11>`
//! - `:7867` `limpar_amostras_expiradas(&self, GraoUsoRede, i64, usize) -> Result<u64, ErroC11>`
//! - `:7928` `somar_consumo_wan_horas(&self, &str, i64, i64) -> Result<(u64, u64), ErroC11>` (entrada, saída)
//! - `:8041` `listar_ultima_exposicao(&self) -> Result<(Option<i64>, Vec<LinhaExposicaoHist>), ErroC11>`
//! - `mod.rs:1316` `autorizar_operacao_http(&ContextoCadeiaC804, OperacaoHttpRede, Option<&ProvaNivel3Rede>,
//!   Option<&str>, i64) -> Result<VisibilidadeLeituraRede, ErroC11>`; `:757` `CidrCanonico::parse`;
//!   `:1187` `classificar_faixa_reservada`; `:559` `validar_nome_unidade_systemd`
//! - `bloqueios_e_escudos.rs:87` `eh_bloqueio_amplo(&CidrCanonico) -> bool`; `:29-30`
//!   `BLOQUEIO_MANUAL_MAX_S`, `BLOQUEIO_MANUAL_SEM_N3_MAX_S`
//! - `banda_e_contagem.rs:810` `avaliar_cota_mensal(&ConfigCotaMensal, &CicloCotaMensal, i64, u64, u64,
//!   i64, &BTreeSet<String>) -> Result<Option<ResultadoAvaliacaoCota>, ErroC11>`; `:750` `bytes_na_direcao_cota`
//! - `servico`: `i2_comum::{exigir_ator, exigir_acao, exigir_chave_idempotencia, json_corpo, erro_c11,
//!   agora_ms}`; `comandos::{verificar,salvar}_idempotencia_http` (`comandos.rs:42`, `:74`); `util::{novo_id, sha256_hex}`.

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::{BTreeSet, HashMap};
use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use nucleo_fundacao::Recusa;
use nucleo_regras::c11::banda_e_contagem::{
    CicloCotaMensal, ConfigCotaMensal, ContextoAlvosInterativos, EntradaLimiteItem, GraoUsoRede,
    MapaDonosEntidades, SerieUsoRede, SituacaoExposicao, TipoEntidadeRede, avaliar_cota_mensal,
};
use nucleo_regras::c11::bloqueios_e_escudos::{
    BLOQUEIO_MANUAL_MAX_S, BLOQUEIO_MANUAL_SEM_N3_MAX_S, CamadaBloqueio, EntradaNovoBloqueio,
    ModoEscudo, OrigemBloqueio, OrigemDinamicaProtegida, eh_bloqueio_amplo,
};
use nucleo_regras::c11::firewall_e_emergencia::{
    EstadoAlteracaoRede, EstadoVigiaAjudante, ModoGestaoFirewall,
};
use nucleo_regras::c11::repositorio::{
    ConsultaUsoRede, EntradaConfigSimplesRede, EntradaPersistirBloqueio, LinhaAlteracaoRede,
    LinhaConfigRede, ResultadoReconciliacaoPersistida,
};
use nucleo_regras::c11::{
    AtorRede, CidrCanonico, ContextoCadeiaC804, ERRO_ALTERACAO_VENCIDA, ERRO_CONFLITO,
    ERRO_ENTRADA_INVALIDA, ERRO_GESTAO_SOMENTE_LEITURA, ERRO_JANELA_INVALIDA, EscopoAcessoRede,
    EscopoAparelhoRede, EscopoFaixaReservada, OperacaoHttpRede, PapelContaRede, ProvaNivel3Rede,
    TipoAtorRede, VisibilidadeLeituraRede, autorizar_operacao_http, classificar_faixa_reservada,
    validar_nome_unidade_systemd,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::i2_comum::{
    ProvaUsada, agora_ms, erro_c11, exigir_acao, exigir_ator, exigir_chave_idempotencia,
    exigir_nivel3, json_corpo,
};
use crate::nucleo::NucleoDominio;
use crate::rede_aplicacao::{
    Aplicador, EfeitoRota, aplicacao, aplicadores_da_protecao, aplicadores_do_bloqueio,
    aplicadores_do_campo, efeito_da_rota,
};
use crate::seguranca::{Credencial, Identidade, IpCliente};
use crate::{Srv, comandos, util};

/// Rotas `/api/v1` desta fatia (método, caminho), na mesma ordem do bloco I-2o de `api_v1::ROTAS`.
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/rede/estado"),
    ("GET", "/api/v1/rede/uso"),
    ("GET", "/api/v1/rede/ao-vivo"),
    ("GET", "/api/v1/rede/conexoes"),
    ("GET", "/api/v1/rede/exposicao"),
    ("POST", "/api/v1/rede/exposicao/verificar"),
    ("GET", "/api/v1/config/rede"),
    ("PUT", "/api/v1/config/rede"),
    ("GET", "/api/v1/config/rede/portas"),
    ("POST", "/api/v1/config/rede/portas"),
    ("DELETE", "/api/v1/config/rede/portas/{id}"),
    ("GET", "/api/v1/config/rede/bloqueios"),
    ("POST", "/api/v1/config/rede/bloqueios"),
    ("DELETE", "/api/v1/config/rede/bloqueios/{id}"),
    ("GET", "/api/v1/config/rede/protegidos"),
    ("POST", "/api/v1/config/rede/protegidos"),
    ("DELETE", "/api/v1/config/rede/protegidos"),
    ("GET", "/api/v1/config/rede/banda/classes"),
    ("PUT", "/api/v1/config/rede/banda/classes"),
    ("GET", "/api/v1/config/rede/banda/limites"),
    ("POST", "/api/v1/config/rede/banda/limites"),
    ("PATCH", "/api/v1/config/rede/banda/limites"),
    ("DELETE", "/api/v1/config/rede/banda/limites"),
    ("POST", "/api/v1/config/rede/alteracoes/{id}/confirmar"),
    ("POST", "/api/v1/config/rede/alteracoes/{id}/cancelar"),
    ("GET", "/api/v1/config/rede/politica"),
    ("GET", "/api/v1/config/rede/unidades"),
    ("PUT", "/api/v1/config/rede/unidades"),
];

/// Subconjunto de [`ROTAS`] em que o filtro não exige login (a fatia autentica por conta própria).
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[];

/// Sub-roteador da fatia, juntado em `api_v1::rotas()`.
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/rede/estado", get(estado))
        .route("/api/v1/rede/uso", get(uso))
        .route("/api/v1/rede/ao-vivo", get(ao_vivo))
        .route("/api/v1/rede/conexoes", get(conexoes))
        .route("/api/v1/rede/exposicao", get(exposicao))
        .route(
            "/api/v1/rede/exposicao/verificar",
            post(exposicao_verificar),
        )
        .route("/api/v1/config/rede", get(config_ler).put(config_gravar))
        .route(
            "/api/v1/config/rede/portas",
            get(portas_listar).post(porta_criar),
        )
        .route("/api/v1/config/rede/portas/{id}", delete(porta_remover))
        .route(
            "/api/v1/config/rede/bloqueios",
            get(bloqueios_listar).post(bloqueio_criar),
        )
        .route(
            "/api/v1/config/rede/bloqueios/{id}",
            delete(bloqueio_remover),
        )
        .route(
            "/api/v1/config/rede/protegidos",
            get(protegidos_listar)
                .post(protegido_criar)
                .delete(protegido_remover),
        )
        .route(
            "/api/v1/config/rede/banda/classes",
            get(classes_listar).put(classes_gravar),
        )
        .route(
            "/api/v1/config/rede/banda/limites",
            get(limites_listar)
                .post(limite_criar)
                .patch(limite_atualizar)
                .delete(limite_remover),
        )
        .route(
            "/api/v1/config/rede/alteracoes/{id}/confirmar",
            post(alteracao_confirmar),
        )
        .route(
            "/api/v1/config/rede/alteracoes/{id}/cancelar",
            post(alteracao_cancelar),
        )
        .route("/api/v1/config/rede/politica", get(politica_listar))
        .route(
            "/api/v1/config/rede/unidades",
            get(unidades_ler).put(unidades_gravar),
        )
}

// ------------------------------------------------------------ configuração

fn unidade_servico_padrao() -> String {
    "orq-servico.service".to_owned()
}

/// Configuração da fatia (`[cadernos.c11_rede]`): as unidades que pertencem à classe
/// `interativo` e não aceitam teto de banda (C11-30, `ContextoAlvosInterativos`).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigC11Rede {
    /// Unidade do `servico` (padrão `orq-servico.service`).
    #[serde(default = "unidade_servico_padrao")]
    pub unidade_servico: String,
    /// Unidade do túnel da borda, se houver (C8-17).
    #[serde(default)]
    pub unidade_tunel_borda: Option<String>,
    /// Coletor sem privilégio (`rede_coletor`): contagem por interface e auditoria de exposição
    /// periódica. Ligado por padrão; os testes de integração desligam.
    #[serde(default = "coletor_padrao")]
    pub coletor: bool,
    /// Raiz de `/proc` para o coletor (testes apontam para arquivos de exemplo).
    #[serde(default)]
    pub raiz_proc: Option<std::path::PathBuf>,
}

fn coletor_padrao() -> bool {
    true
}

impl Default for ConfigC11Rede {
    fn default() -> Self {
        Self {
            unidade_servico: unidade_servico_padrao(),
            unidade_tunel_borda: None,
            coletor: coletor_padrao(),
            raiz_proc: None,
        }
    }
}

impl ConfigC11Rede {
    /// Conferência na subida (`Config::conferir`): nomes de unidade no padrão fechado (C11-36.1).
    pub fn conferir(&self) -> Result<(), String> {
        validar_nome_unidade_systemd(&self.unidade_servico)
            .map_err(|e| format!("unidade_servico: {}", e.mensagem))?;
        if let Some(u) = &self.unidade_tunel_borda {
            validar_nome_unidade_systemd(u)
                .map_err(|e| format!("unidade_tunel_borda: {}", e.mensagem))?;
        }
        Ok(())
    }
}

// ------------------------------------------------------------ executor

/// Chamada uma vez, na primeira volta do laço `i2_manutencao`: reconcilia a alteração aberta na
/// partida (C11-19.5). Sem `ajudante`, o estado do vigia é vazio: alteração vencida ou já
/// aplicada sem vigia volta como `revertida_timeout`; a que ainda nasce, dentro do prazo, fica.
pub(crate) async fn ao_subir(_srv: &Srv, nucleo: &NucleoDominio) -> Result<(), Recusa> {
    let res = nucleo
        .c11
        .reconciliar_alteracao_aberta(&EstadoVigiaAjudante::default(), agora_s())
        .await
        .map_err(Recusa::from)?;
    if let ResultadoReconciliacaoPersistida::RevertidaTimeout(r) = res {
        util::registrar(&format!(
            "rede: alteração {} revertida na partida",
            r.alteracao.id
        ));
    }
    Ok(())
}

/// Chamada a cada 30 s pelo laço `i2_manutencao`, com prazo de 10 s. **Sem**
/// `drenar_auditoria_outbox` (o dreno do `servico` leva essas linhas).
pub(crate) async fn manutencao(
    _srv: &Srv,
    nucleo: &NucleoDominio,
    agora_ms: i64,
) -> Vec<(String, u64)> {
    let agora = agora_ms.div_euclid(1000);
    let repo = &nucleo.c11;
    let mut out: Vec<(String, u64)> = Vec::new();

    // Alteração vencida volta sozinha (C11-19.4).
    match repo.obter_alteracao_aberta().await {
        Ok(Some(a)) if agora >= a.confirma_ate || agora < a.aplicada_em => {
            match repo
                .reverter_alteracao_por_timeout(&a.id, agora, false)
                .await
            {
                Ok(_) => out.push(("alteracoes_revertidas".to_owned(), 1)),
                Err(e) => registrar_erro("reverter_alteracao_por_timeout", &e.codigo),
            }
        }
        Ok(_) => {}
        Err(e) => registrar_erro("obter_alteracao_aberta", &e.codigo),
    }

    match repo.expirar_bloqueios_vencidos(agora).await {
        Ok(n) => out.push(("bloqueios_expirados".to_owned(), n)),
        Err(e) => registrar_erro("expirar_bloqueios_vencidos", &e.codigo),
    }

    let wan = match repo.obter_config().await {
        Ok(c) => c.interface_wan,
        Err(e) => {
            registrar_erro("obter_config", &e.codigo);
            String::new()
        }
    };
    let wan_opt = Some(wan.as_str()).filter(|w| !w.is_empty());
    let plano = planejar_manutencao(agora, &Marcos::ler());
    let mut agregadas: u64 = 0;

    // Agregação (C11-10), por carimbos (`Marcos`): a hora fechada e o dia fechado uma vez ao virar,
    // a hora corrente e o dia corrente no máximo a cada 5 e 10 min. Carimbo só avança no sucesso.
    if let Some(h) = plano.hora_fechada {
        match repo.agregar_minuto_para_hora(h, wan_opt).await {
            Ok(n) => {
                agregadas = agregadas.saturating_add(n as u64);
                MARCO_HORA_FECHADA.store(h, Ordering::Relaxed);
            }
            Err(e) => registrar_erro("agregar_minuto_para_hora", &e.codigo),
        }
    }
    if plano.hora_corrente {
        match repo.agregar_minuto_para_hora(agora, wan_opt).await {
            Ok(n) => {
                agregadas = agregadas.saturating_add(n as u64);
                MARCO_HORA_CORRENTE.store(agora, Ordering::Relaxed);
            }
            Err(e) => registrar_erro("agregar_minuto_para_hora", &e.codigo),
        }
    }
    // O dia fechado só depois que a última hora dele fechou (mesma volta, logo acima).
    if let Some(d) = plano.dia_fechado
        && MARCO_HORA_FECHADA.load(Ordering::Relaxed) >= d + 86_400 - 3_600
    {
        match repo.agregar_hora_para_dia(d, wan_opt).await {
            Ok(n) => {
                agregadas = agregadas.saturating_add(n as u64);
                MARCO_DIA_FECHADO.store(d, Ordering::Relaxed);
            }
            Err(e) => registrar_erro("agregar_hora_para_dia", &e.codigo),
        }
    }
    if plano.dia_corrente {
        match repo.agregar_hora_para_dia(agora, wan_opt).await {
            Ok(n) => {
                agregadas = agregadas.saturating_add(n as u64);
                MARCO_DIA_CORRENTE.store(agora, Ordering::Relaxed);
            }
            Err(e) => registrar_erro("agregar_hora_para_dia", &e.codigo),
        }
    }
    out.push(("amostras_agregadas".to_owned(), agregadas));

    // Limpeza pela chave primária, em lotes de 5.000 (C11-10.3), uma vez por hora.
    if plano.limpeza {
        let mut limpas: u64 = 0;
        let mut tudo_ok = true;
        for grao in [GraoUsoRede::Minuto, GraoUsoRede::Hora, GraoUsoRede::Dia] {
            match repo.limpar_amostras_expiradas(grao, agora, 5_000).await {
                Ok(n) => limpas = limpas.saturating_add(n),
                Err(e) => {
                    tudo_ok = false;
                    registrar_erro("limpar_amostras_expiradas", &e.codigo);
                }
            }
        }
        if tudo_ok {
            MARCO_LIMPEZA.store(agora, Ordering::Relaxed);
        }
        out.push(("amostras_limpas".to_owned(), limpas));
    }

    // Resumo diário dos escudos (C11-26), uma vez por dia fechado (o repositório é idempotente).
    if let Some(d) = plano.resumo_escudo {
        match repo.emitir_resumo_diario_escudo(d, agora).await {
            Ok(v) => {
                MARCO_RESUMO_ESCUDO.store(d, Ordering::Relaxed);
                out.push((
                    "resumos_escudo".to_owned(),
                    v.iter().filter(|r| r.emitido_agora).count() as u64,
                ));
            }
            Err(e) => registrar_erro("emitir_resumo_diario_escudo", &e.codigo),
        }
    }
    out
}

fn registrar_erro(oque: &str, codigo: &str) {
    util::registrar(&format!(
        "manutenção I-2: c11_rede.{oque} falhou ({codigo})"
    ));
}

/// Carimbos da manutenção (segundos Unix; `0` = nunca), como a purga da I-2m: o laço roda a cada
/// 30 s, mas cada passo tem o próprio ritmo e só avança o carimbo quando deu certo.
static MARCO_HORA_CORRENTE: AtomicI64 = AtomicI64::new(0);
static MARCO_HORA_FECHADA: AtomicI64 = AtomicI64::new(0);
static MARCO_DIA_CORRENTE: AtomicI64 = AtomicI64::new(0);
static MARCO_DIA_FECHADO: AtomicI64 = AtomicI64::new(0);
static MARCO_LIMPEZA: AtomicI64 = AtomicI64::new(0);
static MARCO_RESUMO_ESCUDO: AtomicI64 = AtomicI64::new(0);

/// Hora corrente reagregada no máximo a cada 5 min; dia corrente a cada 10 min; limpeza a cada hora.
const PASSO_HORA_CORRENTE_S: i64 = 300;
const PASSO_DIA_CORRENTE_S: i64 = 600;
const PASSO_LIMPEZA_S: i64 = 3_600;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Marcos {
    hora_corrente: i64,
    hora_fechada: i64,
    dia_corrente: i64,
    dia_fechado: i64,
    limpeza: i64,
    resumo_escudo: i64,
}

impl Marcos {
    fn ler() -> Self {
        Self {
            hora_corrente: MARCO_HORA_CORRENTE.load(Ordering::Relaxed),
            hora_fechada: MARCO_HORA_FECHADA.load(Ordering::Relaxed),
            dia_corrente: MARCO_DIA_CORRENTE.load(Ordering::Relaxed),
            dia_fechado: MARCO_DIA_FECHADO.load(Ordering::Relaxed),
            limpeza: MARCO_LIMPEZA.load(Ordering::Relaxed),
            resumo_escudo: MARCO_RESUMO_ESCUDO.load(Ordering::Relaxed),
        }
    }
}

/// O que a volta de manutenção roda. `hora_fechada`, `dia_fechado` e `resumo_escudo` trazem o
/// início (UTC) do balde fechado ainda não feito.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct PlanoManutencao {
    hora_corrente: bool,
    hora_fechada: Option<i64>,
    dia_corrente: bool,
    dia_fechado: Option<i64>,
    limpeza: bool,
    resumo_escudo: Option<i64>,
}

/// Decide o que roda, só por carimbos (não depende de o laço cair numa janela do relógio).
fn planejar_manutencao(agora: i64, m: &Marcos) -> PlanoManutencao {
    let hora_anterior = agora - agora.rem_euclid(3_600) - 3_600;
    let dia_anterior = agora - agora.rem_euclid(86_400) - 86_400;
    PlanoManutencao {
        hora_corrente: agora.saturating_sub(m.hora_corrente) >= PASSO_HORA_CORRENTE_S,
        hora_fechada: (hora_anterior >= 0 && hora_anterior > m.hora_fechada)
            .then_some(hora_anterior),
        dia_corrente: agora.saturating_sub(m.dia_corrente) >= PASSO_DIA_CORRENTE_S,
        dia_fechado: (dia_anterior >= 0 && dia_anterior > m.dia_fechado).then_some(dia_anterior),
        limpeza: agora.saturating_sub(m.limpeza) >= PASSO_LIMPEZA_S,
        resumo_escudo: (dia_anterior >= 0 && dia_anterior > m.resumo_escudo)
            .then_some(dia_anterior),
    }
}

// ------------------------------------------------------------ peças comuns

fn agora_s() -> i64 {
    agora_ms().div_euclid(1000)
}

fn json_resp(status: StatusCode, v: Value) -> Response {
    (status, axum::Json(v)).into_response()
}

fn ok_json(v: Value) -> Response {
    json_resp(StatusCode::OK, v)
}

fn erro_sqlx(oque: &str, e: sqlx::Error) -> ErroApi {
    ErroApi::interno(&format!("i2o {oque}: {e}"))
}

fn erro_entrada(m: &str) -> ErroApi {
    ErroApi::novo(400, ERRO_ENTRADA_INVALIDA, m, false)
}

/// Código da ação de Nível 3 do `PUT config/rede` com escudo em `ligado` (`C11-05.3`).
pub const ACAO_N3_CONFIG_REDE: &str = "rede.config.atualizar";
/// Código da ação de Nível 3 do bloqueio permanente, acima de 7 dias ou em faixa privada.
pub const ACAO_N3_BLOQUEIO_CRIAR: &str = "rede.bloqueio.criar";
/// Código da ação de Nível 3 do desbloqueio amplo (versão nova da política, `C11-21.2`).
pub const ACAO_N3_BLOQUEIO_REMOVER: &str = "rede.bloqueio.remover";
/// Validade da `ProvaNivel3Rede` montada da prova central (o C11 aceita até 120 s).
const PRAZO_PROVA_REDE_S: i64 = 60;

/// Z10: a prova central (`i2_comum::exigir_nivel3`: Passkey confirmada no `/confirmar`, tipo,
/// pessoa, ação e `alvo` conferidos, uso único já queimado) no formato que o repositório do C11
/// confere de novo dentro da transação (`validar_nivel3_rede`). `desafio_id` é o id opaco do
/// desafio consumido; `hash_acao` é o `acao_hash` do C3, o hash de `{acao, alvo}` (canônico), e
/// vai também como `hash_acao_esperado`: quem amarra a ação ao `alvo` é o `exigir_nivel3`; o
/// C11 só repete pessoa, prazo, papel e aparelho.
fn prova_rede(pessoa: &str, p: &ProvaUsada, agora: i64) -> ProvaNivel3Rede {
    ProvaNivel3Rede {
        desafio_id: p.desafio_id.clone(),
        pessoa: pessoa.to_owned(),
        hash_acao: p.acao_hash.clone(),
        tela_segura_cm43: true,
        emitido_em: agora,
        expira_em: agora.saturating_add(PRAZO_PROVA_REDE_S),
        consumido: false,
        via_notificacao_ou_offline: false,
        via_ditado: false,
    }
}

/// Nível 3 central para uma mutação de rede; devolve a prova no formato do C11 e o hash.
async fn exigir_n3_rede(
    srv: &Srv,
    ctx: &Ctx,
    cred: &Credencial,
    acao: &str,
    alvo: &Value,
    desafio_id: Option<&str>,
    agora: i64,
) -> Result<(ProvaNivel3Rede, String), ErroApi> {
    let p = exigir_nivel3(srv, &ctx.nucleo, &ctx.ator, cred, acao, alvo, desafio_id).await?;
    let hash = p.acao_hash.clone();
    Ok((prova_rede(&ctx.rede.pessoa, &p, agora), hash))
}

/// Tira o `desafio_id` do corpo (convenção do C3: o `alvo` é o corpo sem ele, mais o parâmetro
/// do caminho).
fn tirar_desafio(m: &mut Map<String, Value>) -> Result<Option<String>, ErroApi> {
    match m.remove("desafio_id") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(erro_entrada("desafio_id deve ser texto.")),
    }
}

/// Operação de duas fases (`C11-19`): sem o ajudante não há Fase 2 (`confirmar` em `501`) nem
/// quem aplique a política, então abrir a alteração só a deixaria vencer. Para **antes** de pedir
/// o Nível 3 (nenhuma confirmação é queimada à toa).
fn duas_fases_sem_ajudante(oque: &str) -> ErroApi {
    sem_ajudante(oque).com_detalhes(json!({ "motivo": "rede.duas_fases_sem_ajudante" }))
}

/// Operação que depende do `ajudante` (leitura do kernel ou do gerenciador de serviços).
fn sem_ajudante(oque: &str) -> ErroApi {
    ErroApi::novo(
        501,
        crate::i2_comum::CODIGO_NAO_LIGADO,
        &format!("{oque} depende do ajudante, ainda não ligado no núcleo."),
        false,
    )
}

/// `aplicacao` de uma rota de efeito fixo (`rede_aplicacao::EFEITOS`). Rota sem efeito fixo
/// declarado sai como pendente do ajudante: nunca "aplicado" por omissão.
fn aplicacao_da_rota(metodo: &str, caminho: &str) -> Value {
    match efeito_da_rota(metodo, caminho) {
        Some(EfeitoRota::Fixo(a)) => aplicacao(a),
        _ => aplicacao(&[Aplicador::Ajudante]),
    }
}

/// A gestão do firewall saiu de `somente_leitura` (o kernel entra no efeito).
async fn gestao_ligada(nucleo: &NucleoDominio) -> Result<bool, ErroApi> {
    let cfg = nucleo.c11.obter_config().await.map_err(erro_c11)?;
    Ok(cfg.gestao_firewall != ModoGestaoFirewall::SomenteLeitura)
}

fn gestao_somente_leitura() -> ErroApi {
    ErroApi::novo(
        409,
        ERRO_GESTAO_SOMENTE_LEITURA,
        "A gestão do firewall está em somente leitura: só o bloqueio de camada 7 vale.",
        false,
    )
}

/// Serializa uma linha do repositório tirando os resumos de desafio e de token.
fn linha_json<T: serde::Serialize>(linha: &T) -> Result<Value, ErroApi> {
    let mut v =
        serde_json::to_value(linha).map_err(|e| ErroApi::interno(&format!("i2o json: {e}")))?;
    if let Some(o) = v.as_object_mut() {
        o.remove("desafio_n3_hash");
        o.remove("token_confirmacao_hash");
    }
    Ok(v)
}

fn linhas_json<T: serde::Serialize>(linhas: &[T]) -> Result<Vec<Value>, ErroApi> {
    linhas.iter().map(linha_json).collect()
}

fn alteracao_json(a: &LinhaAlteracaoRede) -> Value {
    json!({
        "id": a.id,
        "tipo": a.tipo,
        "estado": a.estado,
        "confirma_ate": a.confirma_ate,
        "exige_prova": a.exige_prova_ssh,
        "prova_vista": a.prova_ok,
        "aplicacao_ok": a.aplicacao_ok,
        "aplicada_em": a.aplicada_em,
        "concluida_em": a.concluida_em,
    })
}

/// Valor de enum `snake_case` a partir do texto da consulta.
fn enum_de<T: DeserializeOwned>(s: &str) -> Option<T> {
    serde_json::from_value(Value::String(s.to_owned())).ok()
}

/// Identificador de recurso na URL ou na consulta (8..=64, `[A-Za-z0-9_-]`).
fn id_valido(id: &str) -> bool {
    (8..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn id_da_consulta(q: &HashMap<String, String>) -> Result<String, ErroApi> {
    match q.get("id") {
        Some(id) if id_valido(id) => Ok(id.clone()),
        _ => Err(erro_entrada("Parâmetro id ausente ou inválido.")),
    }
}

/// Quem chama, já como `AtorRede`, com a matriz C11-05/C11-41 aplicada.
struct Ctx {
    nucleo: Arc<NucleoDominio>,
    rede: AtorRede,
    vis: VisibilidadeLeituraRede,
    /// O ator autenticado (para o Nível 3 central).
    ator: Ator,
}

/// `AtorRede` a partir do ator autenticado, de `auth_contas` (papel, escopo e estado, só
/// `SELECT`) e do escopo do aparelho. Administrador só quando o token **e** a conta dizem.
async fn ator_rede(
    nucleo: &NucleoDominio,
    ator: &Ator,
    cred: &Credencial,
) -> Result<AtorRede, ErroApi> {
    let escopo_aparelho = match cred.escopo_aparelho.as_deref() {
        None | Some("admin") => EscopoAparelhoRede::Admin,
        Some("operacao") => EscopoAparelhoRede::Operacao,
        Some(_) => EscopoAparelhoRede::Leitura,
    };
    if !ator.humano() {
        // C11-41: `tipo_ator == servico` → 403 em toda rota HTTP (a matriz recusa).
        return Ok(AtorRede {
            pessoa: ator.pessoa.clone(),
            tipo_ator: TipoAtorRede::Servico,
            papel: PapelContaRede::Usuario,
            escopo_acesso: EscopoAcessoRede::Completo,
            escopo_aparelho,
            conta_ativa: true,
            dois_fatores_pendente: false,
        });
    }
    let conta = sqlx::query_as::<_, (String, String, String)>(
        "SELECT papel, escopo_acesso, estado FROM auth_contas WHERE pessoa = ?1",
    )
    .bind(&ator.pessoa)
    .fetch_optional(nucleo.c11.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("ler auth_contas", e))?;
    let Some((papel, escopo, estado)) = conta else {
        return Err(ErroApi::proibido("Conta sem acesso ativo."));
    };
    if estado != "ativa" {
        return Err(ErroApi::proibido("Conta sem acesso ativo."));
    }
    let papel = if papel == "administrador" && ator.admin() {
        PapelContaRede::Administrador
    } else {
        PapelContaRede::Usuario
    };
    let escopo_acesso = if escopo == "completo" {
        EscopoAcessoRede::Completo
    } else {
        EscopoAcessoRede::SoApps
    };
    Ok(AtorRede {
        pessoa: ator.pessoa.clone(),
        tipo_ator: TipoAtorRede::Pessoa,
        papel,
        escopo_acesso,
        escopo_aparelho,
        conta_ativa: true,
        dois_fatores_pendente: false,
    })
}

/// Autentica, monta o `AtorRede` e aplica a matriz para `op` (nunca `MutarAdminComNivel3`:
/// rota de Nível 3 confere `MutarAdminSemNivel3` aqui e pede a prova com [`exigir_n3_rede`]; o
/// repositório reconfere tudo dentro da transação).
async fn preparar(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    op: OperacaoHttpRede,
) -> Result<Ctx, ErroApi> {
    let (ator, nucleo) = exigir_ator(srv, ident)?;
    let nucleo = Arc::clone(nucleo);
    let rede = ator_rede(&nucleo, &ator, cred).await?;
    let ctx = ContextoCadeiaC804 {
        tem_parametros_proibidos: false,
        fronteira_nativa_ok: true,
        autenticado: true,
        origin_e_fetch_metadata_ok: true,
        ator: Some(&rede),
    };
    let vis = autorizar_operacao_http(&ctx, op, None, None, agora_s()).map_err(erro_c11)?;
    Ok(Ctx {
        nucleo,
        rede,
        vis,
        ator,
    })
}

/// Mutação de administrador + pessoa: matriz + `X-Nucleo-Acao: 1`.
async fn preparar_mutacao(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    op: OperacaoHttpRede,
) -> Result<Ctx, ErroApi> {
    let ctx = preparar(srv, ident, cred, op).await?;
    exigir_acao(cab)?;
    Ok(ctx)
}

/// Administrador de rede pela matriz do C11, para as rotas da borda (`borda.rs`): leitura de
/// configuração, ou mutação sem Nível 3 quando vem `cab` (`X-Nucleo-Acao: 1`). Devolve o domínio
/// e a pessoa.
pub(crate) async fn exigir_admin_rede(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: Option<&HeaderMap>,
) -> Result<(Arc<NucleoDominio>, String), ErroApi> {
    let ctx = match cab {
        Some(cab) => {
            preparar_mutacao(srv, ident, cred, cab, OperacaoHttpRede::MutarAdminSemNivel3).await?
        }
        None => preparar(srv, ident, cred, OperacaoHttpRede::LerConfigAdmin).await?,
    };
    Ok((ctx.nucleo, ctx.rede.pessoa))
}

// ---- idempotência (como `c4_apps.rs`, chave obrigatória)

struct Idem {
    chave: String,
    corpo_sha256: String,
    metodo: &'static str,
    rota: String,
}

fn idem_inicio(
    srv: &Srv,
    pessoa: &str,
    metodo: &'static str,
    rota: String,
    cab: &HeaderMap,
    corpo: &[u8],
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

fn idem_fim(srv: &Srv, pessoa: &str, idem: &Idem, status: StatusCode, v: Value) -> Response {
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
    json_resp(status, v)
}

fn resposta(r: Result<Response, ErroApi>) -> Response {
    r.unwrap_or_else(IntoResponse::into_response)
}

// ------------------------------------------------------------ rede/estado

/// Ciclo da cota em UTC a partir de `cota_dia_inicio` (1..=28). `None` se o calendário recusar.
fn ciclo_cota_utc(agora: i64, dia_inicio: u8) -> Option<CicloCotaMensal> {
    let hoje = time::OffsetDateTime::from_unix_timestamp(agora)
        .ok()?
        .date();
    let (mut ano, mut mes) = (hoje.year(), hoje.month());
    if hoje.day() < dia_inicio {
        if mes == time::Month::January {
            ano -= 1;
        }
        mes = mes.previous();
    }
    let inicio = time::Date::from_calendar_date(ano, mes, dia_inicio).ok()?;
    let (ano_fim, mes_fim) = if mes == time::Month::December {
        (ano + 1, mes.next())
    } else {
        (ano, mes.next())
    };
    let fim = time::Date::from_calendar_date(ano_fim, mes_fim, dia_inicio).ok()?;
    let inicio_em = inicio.midnight().assume_utc().unix_timestamp();
    let fim_em = fim.midnight().assume_utc().unix_timestamp();
    let dia_no_ciclo = u8::try_from(agora.saturating_sub(inicio_em).div_euclid(86_400) + 1).ok()?;
    Some(CicloCotaMensal {
        // Como o domínio (`banda_e_contagem.rs:765`): `AAAA-MM-DD` do dia de início do ciclo,
        // para a chave de dedup `rede.cota:<ciclo>:<limiar>` bater quando o emissor existir.
        id_ciclo: format!("{ano:04}-{:02}-{dia_inicio:02}", u8::from(mes)),
        inicio_em,
        fim_em,
        dia_no_ciclo,
    })
}

/// Bloco `cota` do estado (C11-12, C11-38). O ciclo é contado em UTC; com `cota_fuso` diferente,
/// a resposta diz `fuso_aplicado: "UTC"` (o `servico` não tem base de fusos IANA).
async fn cota_json(nucleo: &NucleoDominio, cfg: &LinhaConfigRede, agora: i64) -> Value {
    if cfg.cota_mensal_bytes.is_none() || cfg.interface_wan.is_empty() {
        return Value::Null;
    }
    let Some(ciclo) = ciclo_cota_utc(agora, cfg.cota_dia_inicio) else {
        return Value::Null;
    };
    let repo = &nucleo.c11;
    let fim_soma = agora.min(ciclo.fim_em).max(ciclo.inicio_em);
    let Ok((ent, sai)) = repo
        .somar_consumo_wan_horas(&cfg.interface_wan, ciclo.inicio_em, fim_soma)
        .await
    else {
        return Value::Null;
    };
    let janela_7d = 7 * 86_400;
    let Ok((ent7, sai7)) = repo
        .somar_consumo_wan_horas(
            &cfg.interface_wan,
            agora.saturating_sub(janela_7d).max(0),
            agora,
        )
        .await
    else {
        return Value::Null;
    };
    let direcao = cfg.cota_direcao;
    let usado = nucleo_regras::c11::banda_e_contagem::bytes_na_direcao_cota(direcao, ent, sai);
    let usado_7d = nucleo_regras::c11::banda_e_contagem::bytes_na_direcao_cota(direcao, ent7, sai7);
    let cfg_cota = ConfigCotaMensal {
        cota_mensal_bytes: cfg.cota_mensal_bytes,
        cota_direcao: cfg.cota_direcao,
        cota_dia_inicio: cfg.cota_dia_inicio,
        cota_fuso: cfg.cota_fuso.clone(),
        cota_acao: cfg.cota_acao,
        cota_limitar_kbit: cfg.cota_limitar_kbit,
        banda_ligada: cfg.banda_ligada,
    };
    match avaliar_cota_mensal(
        &cfg_cota,
        &ciclo,
        agora,
        usado,
        usado_7d,
        janela_7d,
        &BTreeSet::new(),
    ) {
        Ok(Some(r)) => json!({
            "ciclo_inicio": r.ciclo_inicio,
            "ciclo_fim": r.ciclo_fim,
            "usado_bytes": r.usado_bytes,
            "limite_bytes": r.limite_bytes,
            "pct": r.pct,
            "projecao_ciclo_bytes": r.projecao_ciclo_bytes,
            "projecao_7d_bytes": r.projecao_7d_bytes,
            "fuso_aplicado": "UTC",
        }),
        _ => Value::Null,
    }
}

async fn estado(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Response {
    resposta(estado_impl(&srv, &ident, &cred).await)
}

async fn detectar_estado_ajudante_rede(srv: &Srv) -> (bool, Value, Option<String>) {
    let mut ajudante_ok = false;
    let mut gestor_detectado = Value::Null;
    let mut rota_padrao = None;
    if let Some(cli) =
        crate::ajudante_cliente::ClienteAjudante::de_config(&srv.cfg.cadernos.c3_admin.ajudante)
        && cli.consultar_estado().await.is_ok()
    {
        ajudante_ok = true;
        if let Some(nucleo_equipe::c3::ajudante_fio::DadosOperacao::RedeEstado(est)) =
            consultar_rede_ajudante(srv, nucleo_equipe::c3::ajudante::EscopoRedeLer::Estado).await
        {
            if est.tabela_orq_presente {
                gestor_detectado = json!("nftables");
            }
            rota_padrao = est.rota_padrao_v4;
        }
    }
    (ajudante_ok, gestor_detectado, rota_padrao)
}

async fn estado_impl(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
) -> Result<Response, ErroApi> {
    let ctx = preparar(srv, ident, cred, OperacaoHttpRede::LerEstadoUsoAoVivo).await?;
    let repo = &ctx.nucleo.c11;
    let cfg = repo.obter_config().await.map_err(erro_c11)?;
    if ctx.vis != VisibilidadeLeituraRede::Tudo {
        // Membro: só o resumo dele (C11-38); o uso das entidades dele vem por `/rede/uso`.
        return Ok(ok_json(json!({
            "ok": true,
            "contagem_ligada": cfg.contagem_ligada,
            "visibilidade": "proprias_entidades",
        })));
    }
    let agora = agora_s();
    let aberta = repo
        .obter_alteracao_aberta()
        .await
        .map_err(erro_c11)?
        .map(|a| alteracao_json(&a));
    let cota = cota_json(&ctx.nucleo, &cfg, agora).await;
    let (interfaces_disponiveis, interface_wan_detectada) =
        crate::rede_coletor::listar_interfaces_proc(srv);
    let (ajudante_ok, gestor_detectado, rota_ajudante) = detectar_estado_ajudante_rede(srv).await;
    let interface_wan = if !cfg.interface_wan.is_empty() {
        cfg.interface_wan.clone()
    } else if let Some(rota) = rota_ajudante {
        rota
    } else {
        interface_wan_detectada.clone().unwrap_or_default()
    };
    let resumo_escudos = repo
        .obter_resumo_escudos(agora)
        .await
        .ok()
        .and_then(|r| serde_json::to_value(r).ok())
        .unwrap_or(Value::Null);
    Ok(ok_json(json!({
        "ok": true,
        "contagem_ligada": cfg.contagem_ligada,
        "coletor_ligado": srv.cfg.cadernos.c11_rede.coletor,
        "filtro_l7_ligado": crate::rede_aplicacao::FILTRO_L7_LIGADO,
        "interface_wan": interface_wan,
        "interfaces_disponiveis": interfaces_disponiveis,
        "interface_wan_detectada": interface_wan_detectada,
        "gestao_firewall": cfg.gestao_firewall,
        "gestor_detectado": gestor_detectado,
        "portas_emergencia": [cfg.porta_emergencia],
        "banda_ligada": cfg.banda_ligada,
        "escudo_l7": cfg.escudo_l7,
        "escudo_l4": cfg.escudo_l4,
        "resumo_escudos": resumo_escudos,
        "alteracao_aberta": aberta,
        "cota": cota,
        "deriva": Value::Null,
        "ajudante": ajudante_ok,
        "etag": cfg.etag,
    })))
}

// ------------------------------------------------------------ rede/uso

fn consulta_uso(q: &HashMap<String, String>, agora: i64) -> Result<ConsultaUsoRede, ErroApi> {
    let grao = match q.get("grao") {
        None => GraoUsoRede::Hora,
        Some(g) => enum_de::<GraoUsoRede>(g).ok_or_else(|| {
            ErroApi::novo(
                400,
                ERRO_JANELA_INVALIDA,
                "grao deve ser minuto, hora ou dia.",
                false,
            )
        })?,
    };
    let num = |k: &str| -> Result<Option<i64>, ErroApi> {
        match q.get(k) {
            None => Ok(None),
            Some(v) => v.trim().parse::<i64>().map(Some).map_err(|_| {
                ErroApi::novo(
                    400,
                    ERRO_JANELA_INVALIDA,
                    &format!("{k} deve ser um instante Unix em segundos."),
                    false,
                )
            }),
        }
    };
    let ate = num("ate")?.unwrap_or(agora);
    let de_padrao = ate.saturating_sub(grao.janela_max_s().min(86_400));
    let de = num("de")?.unwrap_or(de_padrao);
    let por = match q.get("por") {
        None => None,
        Some(p) => Some(
            enum_de::<TipoEntidadeRede>(p)
                .filter(|t| *t != TipoEntidadeRede::Outros)
                .ok_or_else(|| erro_entrada("por inválido."))?,
        ),
    };
    let limite = match q.get("limite") {
        None => 20,
        Some(l) => l
            .trim()
            .parse::<usize>()
            .map_err(|_| erro_entrada("limite deve estar entre 1 e 100."))?,
    };
    Ok(ConsultaUsoRede {
        de,
        ate,
        grao,
        por,
        limite,
    })
}

async fn uso(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    resposta(uso_impl(&srv, &ident, &cred, &q).await)
}

async fn uso_impl(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    q: &HashMap<String, String>,
) -> Result<Response, ErroApi> {
    let ctx = preparar(srv, ident, cred, OperacaoHttpRede::LerEstadoUsoAoVivo).await?;
    let consulta = consulta_uso(q, agora_s())?;
    // Donos de app, publicado e unidade ainda não mapeados: membro vê só a entidade `pessoa` dele
    // (falha fechada, C11-09.3).
    let series: Vec<SerieUsoRede> = ctx
        .nucleo
        .c11
        .consultar_uso_rede(&ctx.rede, &MapaDonosEntidades::default(), &consulta)
        .await
        .map_err(erro_c11)?;
    Ok(ok_json(json!({
        "ok": true,
        "grao": consulta.grao,
        "series": series,
    })))
}

// ------------------------------------------------------------ rede/ao-vivo (SSE)

/// Uma amostra `rede.amostra` (C11-11) a partir do último balde de minuto gravado: taxa da WAN
/// e as 10 maiores entidades. Sem coletor rápido no `servico`, é a leitura mais nova do banco.
async fn amostra(nucleo: &NucleoDominio, ator: &AtorRede, wan: &str) -> Value {
    let agora = agora_s();
    let consulta = ConsultaUsoRede {
        de: agora.saturating_sub(180).max(0),
        ate: agora,
        grao: GraoUsoRede::Minuto,
        por: None,
        limite: 11,
    };
    let series = match nucleo
        .c11
        .consultar_uso_rede(ator, &MapaDonosEntidades::default(), &consulta)
        .await
    {
        Ok(s) => s,
        Err(e) => return json!({ "ok": false, "em": agora, "erro": e.codigo }),
    };
    let mut wan_v = Value::Null;
    let mut maiores: Vec<(u64, Value)> = Vec::new();
    for s in &series {
        let Some(&(inicio, ent, sai)) = s.pontos.iter().max_by_key(|p| p.0) else {
            continue;
        };
        if s.entidade_tipo == TipoEntidadeRede::Interface
            && !wan.is_empty()
            && s.entidade_ref == wan
        {
            wan_v = json!({
                "interface": s.entidade_ref,
                "inicio": inicio,
                "bytes_entrada": ent,
                "bytes_saida": sai,
                "entrada_bytes_s": ent / 60,
                "saida_bytes_s": sai / 60,
            });
            continue;
        }
        maiores.push((
            ent.saturating_add(sai),
            json!({
                "entidade_tipo": s.entidade_tipo,
                "entidade_ref": s.entidade_ref,
                "inclui_laco": s.inclui_laco,
                "inicio": inicio,
                "bytes_entrada": ent,
                "bytes_saida": sai,
            }),
        ));
    }
    maiores.sort_by_key(|a| std::cmp::Reverse(a.0));
    let maiores: Vec<Value> = maiores.into_iter().take(10).map(|(_, v)| v).collect();
    json!({
        "ok": true,
        "em": agora,
        "fonte": "balde_minuto",
        "wan": wan_v,
        "maiores": maiores,
    })
}

/// Teto de ouvintes do `ao-vivo` por pessoa e no total (por domínio do núcleo).
const AO_VIVO_POR_PESSOA: u32 = 2;
const AO_VIVO_TOTAL: u32 = 32;
/// Duração máxima de um fluxo; no fim sai `rede.fim` e o cliente reconecta.
const AO_VIVO_DURACAO_MAX: Duration = Duration::from_secs(30 * 60);
/// Validade da amostra em cache compartilhado (o balde de minuto muda no máximo a cada 60 s).
const AO_VIVO_CACHE_VALIDADE: Duration = Duration::from_secs(5);
const AO_VIVO_RETRY_AFTER_S: u64 = 10;

/// Ouvintes abertos por (domínio do núcleo, pessoa). A chave do domínio é o endereço do
/// `NucleoDominio`: cada servidor (e cada teste) conta à parte. Só se trava em código síncrono.
static OUVINTES: LazyLock<Mutex<HashMap<(usize, String), u32>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Última amostra por (domínio, visibilidade): `"*<wan>"` para administrador, a pessoa para membro.
type CacheAmostras = HashMap<(usize, String), (Instant, Value)>;
static AMOSTRAS: LazyLock<Mutex<CacheAmostras>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn travar<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn chave_dominio(nucleo: &Arc<NucleoDominio>) -> usize {
    Arc::as_ptr(nucleo) as usize
}

/// Vaga de ouvinte; devolve-se sozinha quando o fluxo cai (`Drop`).
struct VagaAoVivo {
    chave: (usize, String),
}

impl VagaAoVivo {
    fn pegar(dominio: usize, pessoa: &str) -> Option<Self> {
        let mut mapa = travar(&OUVINTES);
        let total: u32 = mapa
            .iter()
            .filter(|((d, _), _)| *d == dominio)
            .map(|(_, n)| *n)
            .sum();
        let chave = (dominio, pessoa.to_owned());
        let da_pessoa = mapa.get(&chave).copied().unwrap_or(0);
        if total >= AO_VIVO_TOTAL || da_pessoa >= AO_VIVO_POR_PESSOA {
            return None;
        }
        mapa.insert(chave.clone(), da_pessoa + 1);
        Some(Self { chave })
    }
}

impl Drop for VagaAoVivo {
    fn drop(&mut self) {
        let mut mapa = travar(&OUVINTES);
        if let Some(n) = mapa.get_mut(&self.chave) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                mapa.remove(&self.chave);
            }
        }
    }
}

fn limite_ao_vivo() -> Response {
    let mut r = ErroApi::novo(
        429,
        "acesso.limite_excedido",
        "Muitos painéis de rede ao vivo abertos; feche um e tente de novo.",
        true,
    )
    .into_response();
    r.headers_mut().insert(
        header::RETRY_AFTER,
        HeaderValue::from(AO_VIVO_RETRY_AFTER_S),
    );
    r
}

/// Amostra do cache compartilhado ou, vencida, uma consulta nova (a trava nunca atravessa `.await`).
async fn amostra_em_cache(
    nucleo: &Arc<NucleoDominio>,
    ator: &AtorRede,
    vis: VisibilidadeLeituraRede,
    wan: &str,
) -> Value {
    let chave = (
        chave_dominio(nucleo),
        if vis == VisibilidadeLeituraRede::Tudo {
            format!("*{wan}")
        } else {
            ator.pessoa.clone()
        },
    );
    let agora = Instant::now();
    let em_cache = {
        let cache = travar(&AMOSTRAS);
        cache
            .get(&chave)
            .filter(|(em, _)| agora.duration_since(*em) < AO_VIVO_CACHE_VALIDADE)
            .map(|(_, v)| v.clone())
    };
    if let Some(v) = em_cache {
        return v;
    }
    let v = amostra(nucleo, ator, wan).await;
    let mut cache = travar(&AMOSTRAS);
    cache.retain(|_, (em, _)| agora.duration_since(*em) < Duration::from_secs(60));
    cache.insert(chave, (agora, v.clone()));
    v
}

/// Estado do fluxo: domínio, ator, visibilidade, WAN, vaga, início e passo (0 = primeira).
struct FluxoAoVivo {
    nucleo: Arc<NucleoDominio>,
    ator: AtorRede,
    vis: VisibilidadeLeituraRede,
    wan: String,
    _vaga: VagaAoVivo,
    inicio: Instant,
    passo: u64,
    acabou: bool,
}

/// `rede.amostra` a cada 2 s (C11-11), sem `id:` (`Last-Event-ID` não repõe), até 30 min; no fim,
/// `rede.fim`. Teto de 2 fluxos por pessoa e 32 no total (`429 acesso.limite_excedido`).
/// A amostra vem do último balde de minuto, num cache compartilhado de 5 s; a leitura rápida da
/// WAN e o "para 60 s depois do último ouvinte" do C11-11 ficam para a fatia do coletor.
async fn ao_vivo(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Response {
    let ctx = match preparar(&srv, &ident, &cred, OperacaoHttpRede::LerEstadoUsoAoVivo).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let wan = if ctx.vis == VisibilidadeLeituraRede::Tudo {
        match ctx.nucleo.c11.obter_config().await {
            Ok(c) => c.interface_wan,
            Err(e) => return erro_c11(e).into_response(),
        }
    } else {
        String::new()
    };
    let Some(vaga) = VagaAoVivo::pegar(chave_dominio(&ctx.nucleo), &ctx.rede.pessoa) else {
        return limite_ao_vivo();
    };
    let inicial = FluxoAoVivo {
        nucleo: ctx.nucleo,
        ator: ctx.rede,
        vis: ctx.vis,
        wan,
        _vaga: vaga,
        inicio: Instant::now(),
        passo: 0,
        acabou: false,
    };
    let corrente = futures_util::stream::unfold(inicial, |mut f| async move {
        if f.acabou {
            return None;
        }
        if f.passo > 0 {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        f.passo = f.passo.saturating_add(1);
        let ev = if f.inicio.elapsed() >= AO_VIVO_DURACAO_MAX {
            f.acabou = true;
            Event::default()
                .event("rede.fim")
                .data(json!({ "motivo": "duracao_maxima", "reconectar": true }).to_string())
        } else {
            let dados = amostra_em_cache(&f.nucleo, &f.ator, f.vis, &f.wan).await;
            Event::default()
                .event("rede.amostra")
                .data(dados.to_string())
        };
        Some((Ok::<Event, Infallible>(ev), f))
    });
    Sse::new(corrente)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(20))
                .text("pulso"),
        )
        .into_response()
}

// ------------------------------------------------------------ rede/conexoes e exposição

async fn consultar_rede_ajudante(
    srv: &Srv,
    escopo: nucleo_equipe::c3::ajudante::EscopoRedeLer,
) -> Option<nucleo_equipe::c3::ajudante_fio::DadosOperacao> {
    let cli =
        crate::ajudante_cliente::ClienteAjudante::de_config(&srv.cfg.cadernos.c3_admin.ajudante)?;
    let req = nucleo_equipe::c3::ajudante::RequisicaoAjudante {
        v: nucleo_equipe::c3::ajudante::VERSAO_PROTOCOLO_AJUDANTE,
        id_operacao: util::novo_id("rede").ok()?,
        origem_autorizacao: nucleo_equipe::c3::ajudante::OrigemAutorizacaoAjudante::ColetaRede,
        convite_id: None,
        solicitante_pessoa: None,
        desafio_n3_hash: None,
        acao: nucleo_equipe::c3::ajudante::AcaoAjudante::RedeLer { escopo },
    };
    match cli.pedir(&req).await {
        Ok(nucleo_equipe::c3::ajudante_fio::RespostaAjudante::Concluida { dados, .. }) => {
            Some(dados)
        }
        _ => None,
    }
}

fn estado_conexao_ajudante(e: nucleo_equipe::c3::ajudante_fio::EstadoConexaoRede) -> &'static str {
    use nucleo_equipe::c3::ajudante_fio::EstadoConexaoRede as E;
    match e {
        E::Estabelecida => "ESTAB",
        E::SynEnviado => "SYN_SENT",
        E::SynRecebido => "SYN_RECV",
        E::FinWait1 => "FIN_WAIT1",
        E::FinWait2 => "FIN_WAIT2",
        E::TimeWait => "TIME_WAIT",
        E::Fechada => "CLOSE",
        E::CloseWait => "CLOSE_WAIT",
        E::LastAck => "LAST_ACK",
        E::Escuta => "LISTEN",
        E::Fechando => "CLOSING",
        E::Outro => "OUTRO",
    }
}

async fn conexoes(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    resposta(
        async {
            let ctx = preparar(&srv, &ident, &cred, OperacaoHttpRede::LerConexoesExposicao).await?;
            let completo = match q.get("completo").map(String::as_str) {
                None | Some("") | Some("0") | Some("false") => false,
                Some("1") | Some("true") => true,
                Some(_) => return Err(erro_entrada("completo deve ser 0 ou 1.")),
            };
            if completo {
                util::registrar(&format!("rede.conexoes.completo: {}", ctx.rede.pessoa));
            }
            if let Some(nucleo_equipe::c3::ajudante_fio::DadosOperacao::RedeConexoes(cr)) =
                consultar_rede_ajudante(&srv, nucleo_equipe::c3::ajudante::EscopoRedeLer::Conexoes)
                    .await
            {
                let conexoes: Vec<Value> = cr
                    .itens
                    .into_iter()
                    .map(|c| {
                        let proto = match c.proto {
                            nucleo_equipe::c3::ajudante_fio::ProtocoloRede::Tcp => "tcp",
                            nucleo_equipe::c3::ajudante_fio::ProtocoloRede::Udp => "udp",
                        };
                        let remoto = if c.remoto.is_unspecified() && c.remoto_porta == 0 {
                            "—".to_owned()
                        } else if completo {
                            crate::rede_coletor::formatar_ip_porta(c.remoto, c.remoto_porta)
                        } else {
                            crate::rede_coletor::mascarar_ip_remoto(c.remoto)
                        };
                        json!({
                            "proto": proto,
                            "local": format!(":{}", c.local_porta),
                            "remoto": remoto,
                            "estado": estado_conexao_ajudante(c.estado),
                            "processo": Value::Null,
                        })
                    })
                    .collect();
                return Ok::<Response, ErroApi>(ok_json(json!({
                    "ok": true,
                    "conexoes": conexoes,
                    "completo": completo,
                    "truncado": cr.truncado,
                    "fonte": "ajudante",
                })));
            }
            match crate::rede_coletor::ler_conexoes_proc(&srv, completo).await {
                Ok((conexoes, truncado)) => Ok::<Response, ErroApi>(ok_json(json!({
                    "ok": true,
                    "conexoes": conexoes,
                    "completo": completo,
                    "truncado": truncado,
                    "fonte": "proc",
                }))),
                Err(_) => Ok::<Response, ErroApi>(ok_json(json!({
                    "ok": true,
                    "conexoes": [],
                    "completo": completo,
                    "truncado": false,
                    "fonte": "indisponivel",
                }))),
            }
        }
        .await,
    )
}

async fn exposicao(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Response {
    resposta(
        async {
            let ctx = preparar(&srv, &ident, &cred, OperacaoHttpRede::LerConexoesExposicao).await?;
            let (verificado_em, itens) = ctx
                .nucleo
                .c11
                .listar_ultima_exposicao()
                .await
                .map_err(erro_c11)?;
            let total_expostos = itens
                .iter()
                .filter(|i| {
                    matches!(
                        i.situacao,
                        SituacaoExposicao::Exposto | SituacaoExposicao::ExpostoPorConteiner
                    )
                })
                .count();
            let novos: Vec<&str> = itens
                .iter()
                .filter(|i| i.novo)
                .map(|i| i.item_chave.as_str())
                .collect();
            let itens: Vec<Value> = itens
                .iter()
                .map(|i| item_exposicao_json(&i.item_chave, i.situacao, i.novo))
                .collect();
            let total_itens = itens.len();
            Ok::<Response, ErroApi>(ok_json(json!({
                "ok": true,
                "verificado_em": verificado_em,
                "itens": itens,
                "novos": novos,
                "total_itens": total_itens,
                "total_expostos": total_expostos,
                "firewall_conferido": false,
            })))
        }
        .await,
    )
}

async fn exposicao_verificar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
) -> Response {
    resposta(
        async {
            preparar_mutacao(
                &srv,
                &ident,
                &cred,
                &cab,
                OperacaoHttpRede::MutarAdminSemNivel3,
            )
            .await?;
            let aud = match srv.coletor_rede.auditar_sob_demanda(&srv, agora_s()).await {
                Ok(Ok(a)) => a,
                Ok(Err(codigo)) => {
                    return Err(ErroApi::novo(
                        503,
                        "rede.coletor_indisponivel",
                        &format!(
                            "Não foi possível ler as portas abertas desta máquina ({codigo})."
                        ),
                        true,
                    ));
                }
                Err(e) => {
                    let espera = e
                        .detalhes
                        .as_ref()
                        .and_then(|d| d.get("retry_after_s"))
                        .and_then(Value::as_u64)
                        .unwrap_or(60);
                    let mut r = erro_c11(e).into_response();
                    r.headers_mut()
                        .insert(header::RETRY_AFTER, HeaderValue::from(espera));
                    return Ok(r);
                }
            };
            let novos: BTreeSet<&str> = aud
                .diff
                .itens_novos_expostos
                .iter()
                .map(|i| i.item_chave.as_str())
                .collect();
            let itens: Vec<Value> = aud
                .itens
                .iter()
                .map(|i| {
                    item_exposicao_json(
                        &i.item_chave,
                        i.situacao,
                        novos.contains(i.item_chave.as_str()),
                    )
                })
                .collect();
            Ok::<Response, ErroApi>(ok_json(json!({
                "ok": true,
                "verificado_em": aud.verificado_em,
                "itens": itens,
                "novos": novos,
                "firewall_conferido": false,
                "aplicacao": aplicacao_da_rota("POST", "/api/v1/rede/exposicao/verificar"),
            })))
        }
        .await,
    )
}

/// Item de exposição para a tela: a chave (`tcp/0.0.0.0:22`) aberta em protocolo, endereço e
/// porta. O dono do soquete não é lido sem o ajudante (`processo` vazio).
fn item_exposicao_json(chave: &str, situacao: SituacaoExposicao, novo: bool) -> Value {
    let (proto, endereco, porta) = crate::rede_coletor::partes_da_chave(chave)
        .map(|(p, e, n)| (p, e, Some(n)))
        .unwrap_or(("", "", None));
    json!({
        "item_chave": chave,
        "proto": proto,
        "endereco": endereco,
        "porta": porta,
        "classificacao": situacao,
        "processo": "",
        "novo": novo,
        "diferenca": if novo { "novo" } else { "" },
    })
}

// ------------------------------------------------------------ config/rede

async fn config_ler(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Response {
    resposta(
        async {
            let ctx = preparar(&srv, &ident, &cred, OperacaoHttpRede::LerConfigAdmin).await?;
            let repo = &ctx.nucleo.c11;
            let cfg = repo.obter_config().await.map_err(erro_c11)?;
            let (ajudante_ok, gestor_detectado, _) = detectar_estado_ajudante_rede(&srv).await;
            let (interfaces_disponiveis, interface_wan_detectada) =
                crate::rede_coletor::listar_interfaces_proc(&srv);
            let resumo_escudos = repo
                .obter_resumo_escudos(agora_s())
                .await
                .ok()
                .and_then(|r| serde_json::to_value(r).ok())
                .unwrap_or(Value::Null);
            Ok::<Response, ErroApi>(ok_json(json!({
                "ok": true,
                "config": linha_json(&cfg)?,
                "ajudante": ajudante_ok,
                "gestor_detectado": gestor_detectado,
                "coletor_ligado": srv.cfg.cadernos.c11_rede.coletor,
                "filtro_l7_ligado": crate::rede_aplicacao::FILTRO_L7_LIGADO,
                "interfaces_disponiveis": interfaces_disponiveis,
                "interface_wan_detectada": interface_wan_detectada,
                "resumo_escudos": resumo_escudos,
            })))
        }
        .await,
    )
}

/// Campos do PUT de uma fase (`EntradaConfigSimplesRede`).
const CAMPOS_UMA_FASE: &[&str] = &[
    "etag_base",
    "contagem_ligada",
    "intervalo_coleta_s",
    "interface_wan",
    "prazo_reversao_s",
    "escudo_l7",
    "escudo_l7_por_min",
    "escudo_l7_por_hora",
    "escudo_l4",
    "escudo_l4_novas_por_min",
    "cota_mensal_bytes",
    "cota_direcao",
    "cota_dia_inicio",
    "cota_fuso",
    "cota_acao",
    "cota_limitar_kbit",
    "pico_piso_kbit",
];

/// Campos de duas fases e Nível 3 (C11-05.3, C11-18, C11-19, C11-28).
const CAMPOS_NIVEL3: &[&str] = &[
    "gestao_firewall",
    "porta_emergencia",
    "emergencia_origens",
    "emergencia_origens_json",
    "banda_ligada",
    "link_subida_kbit",
    "link_descida_kbit",
];

async fn config_gravar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    resposta(config_gravar_impl(&srv, &ident, &cred, &cab, &corpo).await)
}

async fn config_gravar_impl(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let ctx =
        preparar_mutacao(srv, ident, cred, cab, OperacaoHttpRede::MutarAdminSemNivel3).await?;
    let mut bruto: Map<String, Value> = json_corpo(corpo)?;
    let desafio_id = tirar_desafio(&mut bruto)?;
    if let Some(k) = bruto
        .keys()
        .find(|k| !CAMPOS_UMA_FASE.contains(&k.as_str()) && !CAMPOS_NIVEL3.contains(&k.as_str()))
    {
        return Err(erro_entrada(&format!("Campo desconhecido: {k}.")));
    }
    // `etag_base` obrigatório (C11-38); vale `""` enquanto `rede_config` nunca foi gravada.
    if !bruto.get("etag_base").is_some_and(Value::is_string) {
        return Err(erro_entrada("etag_base é obrigatório."));
    }
    let escudo_ligado = |k: &str| {
        bruto
            .get(k)
            .and_then(Value::as_str)
            .and_then(enum_de::<ModoEscudo>)
            == Some(ModoEscudo::Ligado)
    };
    // Gestão, porta de emergência e raiz da banda: duas fases (Nível 3 + ajudante).
    if bruto.keys().any(|k| CAMPOS_NIVEL3.contains(&k.as_str())) {
        return Err(duas_fases_sem_ajudante(
            "A mudança de gestão, porta de emergência ou raiz da banda",
        ));
    }
    let exige_n3 = escudo_ligado("escudo_l7") || escudo_ligado("escudo_l4");
    let aplicadores: Vec<Aplicador> = bruto
        .keys()
        .filter(|k| k.as_str() != "etag_base")
        .flat_map(|k| aplicadores_do_campo(k).iter().copied())
        .collect();
    // `alvo` do Nível 3: o corpo sem `desafio_id` (convenção do C3).
    let alvo = Value::Object(bruto.clone());
    let limpar_cota = bruto.get("cota_mensal_bytes").is_some_and(Value::is_null);
    let mut entrada: EntradaConfigSimplesRede = serde_json::from_value(Value::Object(bruto))
        .map_err(|e| erro_entrada(&format!("JSON inválido: {e}")))?;
    if limpar_cota {
        entrada.cota_mensal_bytes = Some(None);
    }
    let agora = agora_s();
    // Escudo em `ligado`: Nível 3 central de uma fase (`C11-05.3`), depois de validar o corpo.
    let prova = if exige_n3 {
        Some(
            exigir_n3_rede(
                srv,
                &ctx,
                cred,
                ACAO_N3_CONFIG_REDE,
                &alvo,
                desafio_id.as_deref(),
                agora,
            )
            .await?,
        )
    } else {
        None
    };
    let cfg = ctx
        .nucleo
        .c11
        .atualizar_config_simples(
            &entrada,
            &ctx.rede,
            prova.as_ref().map(|(p, _)| p),
            prova.as_ref().map(|(_, h)| h.as_str()),
            agora,
        )
        .await
        .map_err(erro_c11)?;
    srv.filtro_l7.acordar();
    Ok(ok_json(json!({
        "ok": true,
        "config": linha_json(&cfg)?,
        "aplicacao": aplicacao(&aplicadores),
    })))
}

// ------------------------------------------------------------ portas

async fn portas_listar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Response {
    resposta(
        async {
            let ctx = preparar(&srv, &ident, &cred, OperacaoHttpRede::LerConfigAdmin).await?;
            let portas = ctx
                .nucleo
                .c11
                .listar_portas(false)
                .await
                .map_err(erro_c11)?;
            Ok::<Response, ErroApi>(ok_json(
                json!({ "ok": true, "portas": linhas_json(&portas)? }),
            ))
        }
        .await,
    )
}

async fn porta_criar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
) -> Response {
    resposta(
        async {
            preparar_mutacao(
                &srv,
                &ident,
                &cred,
                &cab,
                OperacaoHttpRede::MutarAdminSemNivel3,
            )
            .await?;
            // Abrir e fechar porta: Nível 3 e duas fases (C11-05.3, C11-17).
            Err::<Response, ErroApi>(duas_fases_sem_ajudante("Abrir ou fechar porta"))
        }
        .await,
    )
}

async fn porta_remover(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(_id): Path<String>,
    cab: HeaderMap,
) -> Response {
    resposta(
        async {
            preparar_mutacao(
                &srv,
                &ident,
                &cred,
                &cab,
                OperacaoHttpRede::MutarAdminSemNivel3,
            )
            .await?;
            // Remover regra de porta: Nível 3 e duas fases (C11-05.3, C11-17).
            Err::<Response, ErroApi>(duas_fases_sem_ajudante("Remover regra de porta"))
        }
        .await,
    )
}

// ------------------------------------------------------------ bloqueios

async fn bloqueios_listar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    resposta(
        async {
            let ctx = preparar(&srv, &ident, &cred, OperacaoHttpRede::LerConfigAdmin).await?;
            let camada = match q.get("camada") {
                None => None,
                Some(c) => Some(
                    enum_de::<CamadaBloqueio>(c)
                        .ok_or_else(|| erro_entrada("camada deve ser l4, l7 ou ambas."))?,
                ),
            };
            let agora = agora_s();
            let linhas = ctx
                .nucleo
                .c11
                .listar_bloqueios_ativos(agora, camada, 2_000)
                .await
                .map_err(erro_c11)?;
            let resumo_escudos = ctx
                .nucleo
                .c11
                .obter_resumo_escudos(agora)
                .await
                .ok()
                .and_then(|r| serde_json::to_value(r).ok())
                .unwrap_or(Value::Null);
            Ok::<Response, ErroApi>(ok_json(json!({
                "ok": true,
                "bloqueios": linhas_json(&linhas)?,
                "resumo_escudos": resumo_escudos,
            })))
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoBloqueio {
    cidr: String,
    camada: CamadaBloqueio,
    motivo: String,
    #[serde(default)]
    expira_em: Option<i64>,
    #[serde(default)]
    confirmar_derrubar: bool,
    /// Prova de Nível 3 (permanente, acima de 7 dias ou faixa privada); fora do `alvo`.
    #[serde(default)]
    desafio_id: Option<String>,
}

/// Teto de origens de administradores levantadas para as proteções dinâmicas.
const TETO_PROTECOES_DINAMICAS: i64 = 256;

/// M11 (Z10, `C11-21.5`): origens que um bloqueio manual não derruba sem `confirmar_derrubar`:
/// o IP de quem pede agora (`IpCliente`) e os IPs de administradores ativos com sessão web
/// (`sessoes_web.ip_ultimo`) ou aparelho `admin` (`sessoes_dispositivo.ultimo_ip`) usados nas
/// últimas 24 h. Nós conectados ficam de fora: o `servico` não guarda IP de nó em tabela
/// (PLANO-Z §6). O filtro de camada 7 (`rede_filtro_l7.rs`) usa a mesma lista no escudo.
async fn protecoes_dinamicas(
    nucleo: &NucleoDominio,
    ip_pedido: IpAddr,
    agora: i64,
) -> Result<Vec<OrigemDinamicaProtegida>, ErroApi> {
    let linhas = origens_de_administradores(nucleo.c11.pool_nucleo(), agora)
        .await
        .map_err(|e| erro_sqlx("ler origens de administradores", e))?;
    let mut v = vec![OrigemDinamicaProtegida {
        ip: ip_pedido,
        rotulo: "pedido_atual".to_owned(),
        ultimo_acesso_em: Some(agora),
    }];
    for (ip, em) in linhas {
        if v.iter().any(|o| o.ip == ip) {
            continue;
        }
        v.push(OrigemDinamicaProtegida {
            ip,
            rotulo: "administrador_24h".to_owned(),
            ultimo_acesso_em: Some(em),
        });
    }
    Ok(v)
}

/// IPs de administradores ativos com sessão web ou aparelho `admin` usados nas últimas 24 h
/// (`C11-21.5`), do mais recente para o mais antigo. Também alimenta as proteções dinâmicas do
/// filtro de camada 7 (`rede_filtro_l7.rs`). Texto que não é IP fica de fora.
pub(crate) async fn origens_de_administradores(
    pool: &sqlx::SqlitePool,
    agora: i64,
) -> Result<Vec<(IpAddr, i64)>, sqlx::Error> {
    let linhas: Vec<(String, i64)> = sqlx::query_as(
        "SELECT ip, MAX(em) FROM ( \
            SELECT s.ip_ultimo AS ip, s.ultimo_uso_em AS em FROM sessoes_web s \
              JOIN auth_contas c ON c.pessoa = s.pessoa \
             WHERE c.papel = 'administrador' AND c.estado = 'ativa' \
               AND s.revogada_em IS NULL AND s.ultimo_uso_em >= ?1 AND s.ip_ultimo != '' \
            UNION ALL \
            SELECT d.ultimo_ip AS ip, d.ultimo_uso_em AS em FROM sessoes_dispositivo d \
              JOIN auth_contas c ON c.pessoa = d.pessoa \
             WHERE c.papel = 'administrador' AND c.estado = 'ativa' AND d.escopo = 'admin' \
               AND d.revogado_em IS NULL AND d.ultimo_uso_em >= ?1 AND d.ultimo_ip != '' \
         ) GROUP BY ip ORDER BY MAX(em) DESC LIMIT ?2",
    )
    .bind(agora.saturating_sub(86_400))
    .bind(TETO_PROTECOES_DINAMICAS)
    .fetch_all(pool)
    .await?;
    Ok(linhas
        .into_iter()
        .filter_map(|(ip, em)| ip.trim().parse::<IpAddr>().ok().map(|ip| (ip, em)))
        .collect())
}

/// Bloqueio que pede Nível 3 de uma fase (C11-21.2): permanente, mais de 7 dias (até o teto
/// de 365, acima dele o repositório responde `400`) ou em faixa privada. O amplo também é
/// Nível 3 no caderno, mas em duas fases: para em `501` antes daqui e fica fora do predicado.
fn bloqueio_exige_n3(c: &CorpoBloqueio, cidr: &CidrCanonico, agora: i64) -> bool {
    let por_prazo = match c.expira_em {
        None => true,
        Some(e) => {
            let d = e.saturating_sub(agora);
            d > BLOQUEIO_MANUAL_SEM_N3_MAX_S && d <= BLOQUEIO_MANUAL_MAX_S
        }
    };
    let privada = classificar_faixa_reservada(cidr)
        .is_some_and(|f| f.escopo == EscopoFaixaReservada::Privada);
    por_prazo || privada
}

async fn bloqueio_criar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    resposta(bloqueio_criar_impl(&srv, &ident, &cred, ip, &cab, &corpo).await)
}

async fn bloqueio_criar_impl(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    ip: IpAddr,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let ctx =
        preparar_mutacao(srv, ident, cred, cab, OperacaoHttpRede::MutarAdminSemNivel3).await?;
    let (idem, repetida) = idem_inicio(
        srv,
        &ctx.rede.pessoa,
        "POST",
        "/api/v1/config/rede/bloqueios".to_owned(),
        cab,
        corpo,
    )?;
    if let Some(r) = repetida {
        return Ok(r);
    }
    let c: CorpoBloqueio = json_corpo(corpo)?;
    let agora = agora_s();
    let cidr = CidrCanonico::parse(&c.cidr).map_err(erro_c11)?;
    let repo = &ctx.nucleo.c11;
    // Tudo o que recusa sem prova vem antes do Nível 3 (nenhuma confirmação queimada à toa).
    if c.camada.inclui_l4() {
        let cfg = repo.obter_config().await.map_err(erro_c11)?;
        if cfg.gestao_firewall == ModoGestaoFirewall::SomenteLeitura {
            return Err(gestao_somente_leitura());
        }
        // Gestão ligada exige o ajudante para levar o bloqueio ao kernel (`bloqueio_delta`).
        return Err(sem_ajudante("O bloqueio de camada 4"));
    }
    if eh_bloqueio_amplo(&cidr) {
        // Amplo abre alteração `bloqueio_amplo` em duas fases (C11-21.2, C11-19).
        return Err(duas_fases_sem_ajudante("O bloqueio amplo"));
    }
    // Permanente, acima de 7 dias ou em faixa privada: Nível 3 central (C11-21.2).
    let prova = if bloqueio_exige_n3(&c, &cidr, agora) {
        let mut alvo: Map<String, Value> = json_corpo(corpo)?;
        alvo.remove("desafio_id");
        Some(
            exigir_n3_rede(
                srv,
                &ctx,
                cred,
                ACAO_N3_BLOQUEIO_CRIAR,
                &Value::Object(alvo),
                c.desafio_id.as_deref(),
                agora,
            )
            .await?,
        )
    } else {
        None
    };
    let protecoes = protecoes_dinamicas(&ctx.nucleo, ip, agora).await?;
    let aplicadores = aplicadores_do_bloqueio(c.camada.inclui_l4(), c.camada.inclui_l7());
    let id = util::novo_id("blq").map_err(|e| ErroApi::interno(&e))?;
    let entrada = EntradaNovoBloqueio {
        cidr: c.cidr,
        camada: c.camada,
        origem: OrigemBloqueio::Manual,
        motivo: c.motivo,
        expira_em: c.expira_em,
        confirmar_derrubar: c.confirmar_derrubar,
        alteracao_id: None,
    };
    // Sem `ajudante` não há cópia das proteções dele nem lista de endereços da máquina; as
    // proteções dinâmicas (C11-21.5) vêm de [`protecoes_dinamicas`] (M11 da Z10).
    let linha = repo
        .inserir_bloqueio(EntradaPersistirBloqueio {
            id: &id,
            entrada: &entrada,
            ator: Some(&ctx.rede),
            prova_n3: prova.as_ref().map(|(p, _)| p),
            desafio_n3_hash: prova.as_ref().map(|(_, h)| h.as_str()),
            protegidos_ajudante: &[],
            protecoes_dinamicas: &protecoes,
            ips_locais_maquina: &[],
            agora_s: agora,
        })
        .await
        .map_err(erro_c11)?;
    srv.filtro_l7.acordar();
    let v = json!({
        "ok": true,
        "bloqueio": linha_json(&linha)?,
        "aplicacao": aplicacao(&aplicadores),
    });
    Ok(idem_fim(
        srv,
        &ctx.rede.pessoa,
        &idem,
        StatusCode::CREATED,
        v,
    ))
}

async fn bloqueio_remover(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    resposta(bloqueio_remover_impl(&srv, &ident, &cred, &cab, &id, &corpo).await)
}

/// `DELETE config/rede/bloqueios/{id}`: corpo opcional `{ desafio_id }` (só o desbloqueio amplo
/// pede Nível 3; `alvo` = `{ id }`).
/// A idempotência própria resume o corpo: a repetição com a mesma `Idempotency-Key` manda o
/// MESMO corpo (com o mesmo `desafio_id`, já gasto), senão `409`; a resposta guardada volta sem
/// pedir prova nova.
async fn bloqueio_remover_impl(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    id: &str,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let ctx =
        preparar_mutacao(srv, ident, cred, cab, OperacaoHttpRede::MutarAdminSemNivel3).await?;
    let rota = format!("/api/v1/config/rede/bloqueios/{id}");
    let (idem, repetida) = idem_inicio(srv, &ctx.rede.pessoa, "DELETE", rota, cab, corpo)?;
    if let Some(r) = repetida {
        return Ok(r);
    }
    if !id_valido(id) {
        return Err(ErroApi::nao_encontrado("Bloqueio não encontrado."));
    }
    let desafio_id = if corpo.is_empty() {
        None
    } else {
        let mut m: Map<String, Value> = json_corpo(corpo)?;
        let d = tirar_desafio(&mut m)?;
        if !m.is_empty() {
            return Err(erro_entrada("Esta rota só aceita desafio_id no corpo."));
        }
        d
    };
    let repo = &ctx.nucleo.c11;
    let cidr: Option<String> =
        sqlx::query_scalar("SELECT cidr FROM rede_bloqueios WHERE id = ?1 AND removido_em IS NULL")
            .bind(id)
            .fetch_optional(repo.pool_nucleo())
            .await
            .map_err(|e| erro_sqlx("ler rede_bloqueios", e))?;
    let agora = agora_s();
    // Desbloquear amplo é versão nova da política numa fase só, com Nível 3 (C11-21.2).
    let prova = if let Some(c) = cidr
        && CidrCanonico::parse(&c).is_ok_and(|c| eh_bloqueio_amplo(&c))
    {
        let alvo = json!({ "id": id });
        Some(
            exigir_n3_rede(
                srv,
                &ctx,
                cred,
                ACAO_N3_BLOQUEIO_REMOVER,
                &alvo,
                desafio_id.as_deref(),
                agora,
            )
            .await?,
        )
    } else {
        None
    };
    let r = repo
        .desbloquear_por_id(
            id,
            &ctx.rede,
            prova.as_ref().map(|(p, _)| p),
            prova.as_ref().map(|(_, h)| h.as_str()),
            None,
            agora,
        )
        .await
        .map_err(erro_c11)?;
    srv.filtro_l7.acordar();
    let v = json!({
        "ok": true,
        "bloqueio": linha_json(&r.bloqueio)?,
        "bloqueios_ativos_total": r.bloqueios_ativos_total,
        "aplicacao": aplicacao(&aplicadores_do_bloqueio(
            r.bloqueio.camada.inclui_l4(),
            r.bloqueio.camada.inclui_l7(),
        )),
    });
    Ok(idem_fim(srv, &ctx.rede.pessoa, &idem, StatusCode::OK, v))
}

// ------------------------------------------------------------ protegidos

async fn protegidos_listar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Response {
    resposta(
        async {
            let ctx = preparar(&srv, &ident, &cred, OperacaoHttpRede::LerConfigAdmin).await?;
            let linhas = ctx.nucleo.c11.listar_protegidos().await.map_err(erro_c11)?;
            Ok::<Response, ErroApi>(ok_json(
                json!({ "ok": true, "protegidos": linhas_json(&linhas)? }),
            ))
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoProtegido {
    cidr: String,
    motivo: String,
}

async fn protegido_criar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    resposta(
        async {
            let ctx = preparar_mutacao(
                &srv,
                &ident,
                &cred,
                &cab,
                OperacaoHttpRede::MutarAdminSemNivel3,
            )
            .await?;
            let c: CorpoProtegido = json_corpo(&corpo)?;
            let aplicadores = aplicadores_da_protecao(gestao_ligada(&ctx.nucleo).await?);
            let id = util::novo_id("prt").map_err(|e| ErroApi::interno(&e))?;
            let r = ctx
                .nucleo
                .c11
                .inserir_protegido(&id, &c.cidr, &c.motivo, &ctx.rede, agora_s())
                .await
                .map_err(erro_c11)?;
            srv.filtro_l7.acordar();
            Ok::<Response, ErroApi>(json_resp(
                StatusCode::CREATED,
                json!({
                    "ok": true,
                    "protegido": linha_json(&r.protegido)?,
                    "bloqueios_encerrados_ids": r.bloqueios_encerrados_ids,
                    "bloqueios_ativos_restantes": r.bloqueios_ativos_restantes,
                    "aplicacao": aplicacao(&aplicadores),
                }),
            ))
        }
        .await,
    )
}

async fn protegido_remover(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Query(q): Query<HashMap<String, String>>,
    cab: HeaderMap,
) -> Response {
    resposta(
        async {
            let ctx = preparar_mutacao(
                &srv,
                &ident,
                &cred,
                &cab,
                OperacaoHttpRede::MutarAdminSemNivel3,
            )
            .await?;
            let id = id_da_consulta(&q)?;
            let removido = ctx
                .nucleo
                .c11
                .remover_protegido(&id, &ctx.rede, agora_s())
                .await
                .map_err(erro_c11)?;
            if !removido {
                return Err(ErroApi::nao_encontrado("Proteção não encontrada."));
            }
            srv.filtro_l7.acordar();
            let aplicadores = aplicadores_da_protecao(gestao_ligada(&ctx.nucleo).await?);
            Ok::<Response, ErroApi>(ok_json(json!({
                "ok": true,
                "id": id,
                "aplicacao": aplicacao(&aplicadores),
            })))
        }
        .await,
    )
}

// ------------------------------------------------------------ banda

async fn classes_listar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Response {
    resposta(
        async {
            let ctx = preparar(&srv, &ident, &cred, OperacaoHttpRede::LerConfigAdmin).await?;
            let linhas = ctx
                .nucleo
                .c11
                .listar_classes_banda()
                .await
                .map_err(erro_c11)?;
            Ok::<Response, ErroApi>(ok_json(
                json!({ "ok": true, "classes": linhas_json(&linhas)? }),
            ))
        }
        .await,
    )
}

async fn classes_gravar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
) -> Response {
    resposta(
        async {
            preparar_mutacao(
                &srv,
                &ident,
                &cred,
                &cab,
                OperacaoHttpRede::MutarAdminSemNivel3,
            )
            .await?;
            // Raiz da banda: Nível 3 e duas fases (C11-05.3, C11-28).
            Err::<Response, ErroApi>(duas_fases_sem_ajudante("A mudança das classes de banda"))
        }
        .await,
    )
}

async fn limites_listar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Response {
    resposta(
        async {
            let ctx = preparar(&srv, &ident, &cred, OperacaoHttpRede::LerConfigAdmin).await?;
            let linhas = ctx
                .nucleo
                .c11
                .listar_limites_banda()
                .await
                .map_err(erro_c11)?;
            Ok::<Response, ErroApi>(ok_json(
                json!({ "ok": true, "limites": linhas_json(&linhas)? }),
            ))
        }
        .await,
    )
}

/// Caminho das rotas de teto e cota por item (chave de idempotência leva `?id=`).
const ROTA_LIMITES: &str = "/api/v1/config/rede/banda/limites";

/// Alvos da classe `interativo` (C11-30); a porta de emergência o repositório lê de `rede_config`.
fn alvos_interativos(srv: &Srv) -> ContextoAlvosInterativos {
    let cfg = &srv.cfg.cadernos.c11_rede;
    ContextoAlvosInterativos {
        porta_emergencia: 0,
        unidade_tunel_borda: cfg.unidade_tunel_borda.clone(),
        unidade_servico: cfg.unidade_servico.clone(),
        unidades_nos: Vec::new(),
        portas_nos: Vec::new(),
    }
}

async fn limite_criar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    resposta(limite_gravar_impl(&srv, &ident, &cred, &cab, None, &corpo).await)
}

async fn limite_atualizar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Query(q): Query<HashMap<String, String>>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    resposta(limite_gravar_impl(&srv, &ident, &cred, &cab, Some(&q), &corpo).await)
}

/// POST (`consulta == None`, cria) e PATCH (`?id=`, substitui o item inteiro, como
/// `atualizar_limite_banda`). O `id` só é lido depois da autorização.
async fn limite_gravar_impl(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    consulta: Option<&HashMap<String, String>>,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let ctx =
        preparar_mutacao(srv, ident, cred, cab, OperacaoHttpRede::MutarAdminSemNivel3).await?;
    let id = consulta.map(id_da_consulta).transpose()?;
    let (metodo, rota) = match &id {
        None => ("POST", ROTA_LIMITES.to_owned()),
        Some(i) => ("PATCH", format!("{ROTA_LIMITES}?id={i}")),
    };
    let (idem, repetida) = idem_inicio(srv, &ctx.rede.pessoa, metodo, rota, cab, corpo)?;
    if let Some(r) = repetida {
        return Ok(r);
    }
    let entrada: EntradaLimiteItem = json_corpo(corpo)?;
    let alvos = alvos_interativos(srv);
    let repo = &ctx.nucleo.c11;
    let agora = agora_s();
    let (status, linha) = match id {
        None => {
            let novo = util::novo_id("lim").map_err(|e| ErroApi::interno(&e))?;
            let l = repo
                .inserir_limite_banda(&novo, &entrada, &ctx.rede, &alvos, agora)
                .await
                .map_err(erro_c11)?;
            (StatusCode::CREATED, l)
        }
        Some(i) => {
            let l = repo
                .atualizar_limite_banda(&i, &entrada, &ctx.rede, &alvos, agora)
                .await
                .map_err(erro_c11)?;
            (StatusCode::OK, l)
        }
    };
    let v = json!({
        "ok": true,
        "limite": linha_json(&linha)?,
        "aplicacao": aplicacao_da_rota(metodo, ROTA_LIMITES),
    });
    Ok(idem_fim(srv, &ctx.rede.pessoa, &idem, status, v))
}

async fn limite_remover(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Query(q): Query<HashMap<String, String>>,
    cab: HeaderMap,
) -> Response {
    resposta(
        async {
            let ctx = preparar_mutacao(
                &srv,
                &ident,
                &cred,
                &cab,
                OperacaoHttpRede::MutarAdminSemNivel3,
            )
            .await?;
            let id = id_da_consulta(&q)?;
            let rota = format!("{ROTA_LIMITES}?id={id}");
            let (idem, repetida) = idem_inicio(&srv, &ctx.rede.pessoa, "DELETE", rota, &cab, b"")?;
            if let Some(r) = repetida {
                return Ok(r);
            }
            let removido = ctx
                .nucleo
                .c11
                .remover_limite_banda(&id, &ctx.rede, agora_s())
                .await
                .map_err(erro_c11)?;
            if !removido {
                return Err(ErroApi::nao_encontrado("Limite não encontrado."));
            }
            Ok::<Response, ErroApi>(idem_fim(
                &srv,
                &ctx.rede.pessoa,
                &idem,
                StatusCode::OK,
                json!({
                    "ok": true,
                    "id": id,
                    "aplicacao": aplicacao_da_rota("DELETE", ROTA_LIMITES),
                }),
            ))
        }
        .await,
    )
}

// ------------------------------------------------------------ alterações em duas fases

/// Alteração pelo id da URL: `404` se não existe (ou o id é inválido).
async fn carregar_alteracao(ctx: &Ctx, id: &str) -> Result<LinhaAlteracaoRede, ErroApi> {
    let valido = (16..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !valido {
        return Err(ErroApi::nao_encontrado("Alteração não encontrada."));
    }
    ctx.nucleo
        .c11
        .obter_alteracao(id)
        .await
        .map_err(erro_c11)?
        .ok_or_else(|| ErroApi::nao_encontrado("Alteração não encontrada."))
}

fn alteracao_vencida() -> ErroApi {
    ErroApi::novo(
        410,
        ERRO_ALTERACAO_VENCIDA,
        "O prazo de confirmação desta alteração acabou; a rede voltou ao estado anterior.",
        false,
    )
}

fn alteracao_encerrada() -> ErroApi {
    ErroApi::novo(
        409,
        ERRO_CONFLITO,
        "Esta alteração já foi encerrada.",
        false,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoConfirmar {
    token_confirmacao: String,
}

async fn alteracao_confirmar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    resposta(alteracao_confirmar_impl(&srv, &ident, &cred, &cab, &id, &corpo).await)
}

async fn alteracao_confirmar_impl(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    id: &str,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let ctx = preparar_mutacao(
        srv,
        ident,
        cred,
        cab,
        OperacaoHttpRede::ConfirmarOuCancelarAlteracao,
    )
    .await?;
    exigir_chave_idempotencia(cab)?;
    let c: CorpoConfirmar = json_corpo(corpo)?;
    if c.token_confirmacao.is_empty() || c.token_confirmacao.len() > 256 {
        return Err(erro_entrada("token_confirmacao inválido."));
    }
    let alt = carregar_alteracao(&ctx, id).await?;
    let agora = agora_s();
    match alt.estado {
        EstadoAlteracaoRede::RevertidaTimeout => return Err(alteracao_vencida()),
        EstadoAlteracaoRede::AguardandoConfirmacao => {}
        _ => return Err(alteracao_encerrada()),
    }
    if agora >= alt.confirma_ate || agora < alt.aplicada_em {
        // Volta já, sem esperar a manutenção (só banco: sem ajudante não há vigia a desarmar).
        if let Err(e) = ctx
            .nucleo
            .c11
            .reverter_alteracao_por_timeout(&alt.id, agora, false)
            .await
        {
            registrar_erro("reverter_alteracao_por_timeout", &e.codigo);
        }
        return Err(alteracao_vencida());
    }
    // A Fase 2 confere a prova de acesso no kernel pelo ajudante (C11-19.3).
    Err(sem_ajudante("A confirmação da alteração"))
}

async fn alteracao_cancelar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    cab: HeaderMap,
) -> Response {
    resposta(
        async {
            let ctx = preparar_mutacao(
                &srv,
                &ident,
                &cred,
                &cab,
                OperacaoHttpRede::ConfirmarOuCancelarAlteracao,
            )
            .await?;
            let alt = carregar_alteracao(&ctx, &id).await?;
            if alt.estado != EstadoAlteracaoRede::AguardandoConfirmacao {
                return Err(alteracao_encerrada());
            }
            if alt.aplicacao_ok {
                // Já aplicada na máquina: voltar é trabalho do ajudante.
                return Err(sem_ajudante("Voltar uma alteração já aplicada"));
            }
            let r = ctx
                .nucleo
                .c11
                .cancelar_alteracao(&alt.id, &ctx.rede, "cancelada pela pessoa", agora_s())
                .await
                .map_err(erro_c11)?;
            Ok::<Response, ErroApi>(ok_json(json!({
                "ok": true,
                "alteracao": alteracao_json(&r.alteracao),
                "versao_restaurada": r.versao_restaurada,
                "aplicacao": aplicacao_da_rota(
                    "POST",
                    "/api/v1/config/rede/alteracoes/{id}/cancelar",
                ),
            })))
        }
        .await,
    )
}

// ------------------------------------------------------------ política e unidades

async fn politica_listar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Response {
    resposta(
        async {
            let ctx = preparar(&srv, &ident, &cred, OperacaoHttpRede::LerConfigAdmin).await?;
            let repo = &ctx.nucleo.c11;
            let cfg = repo.obter_config().await.map_err(erro_c11)?;
            let versoes = repo.listar_versoes_politica(50).await.map_err(erro_c11)?;
            let auditoria = repo.listar_auditoria_rede(50).await.unwrap_or_default();
            let lista: Vec<Value> = versoes
                .iter()
                .map(|v| {
                    json!({
                        "versao": v.versao,
                        "hash": v.hash_sha256,
                        "motivo": v.motivo,
                        "quem": v.criado_por,
                        "quando": v.criado_em,
                        "aplicada": v.versao == cfg.politica_versao,
                    })
                })
                .collect();
            let lista_aud: Vec<Value> = auditoria
                .iter()
                .map(|a| {
                    json!({
                        "id": a.id,
                        "quem": a.email,
                        "via": a.via,
                        "acao": a.acao,
                        "alvo": a.alvo,
                        "detalhe": a.detalhe,
                        "quando": a.em / 1000,
                    })
                })
                .collect();
            Ok::<Response, ErroApi>(ok_json(json!({
                "ok": true,
                "versao_aplicada": cfg.politica_versao,
                "gestao_firewall": cfg.gestao_firewall,
                "versoes": lista,
                "auditoria": lista_aud,
            })))
        }
        .await,
    )
}

async fn unidades_ler(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Response {
    resposta(
        async {
            let ctx = preparar(&srv, &ident, &cred, OperacaoHttpRede::LerConfigAdmin).await?;
            let ajudante = match crate::ajudante_cliente::ClienteAjudante::de_config(
                &srv.cfg.cadernos.c3_admin.ajudante,
            ) {
                Some(cli) => cli.consultar_estado().await.is_ok(),
                None => false,
            };
            let mut vistas = BTreeSet::new();
            let mut unidades = Vec::new();
            let mut empurrar = |nome: &str, classe: &str| {
                let limpo = nome.trim();
                if !limpo.is_empty() && vistas.insert(limpo.to_owned()) {
                    unidades.push(json!({
                        "unidade": limpo,
                        "classe": classe,
                        "contagem_ligada": true,
                    }));
                }
            };
            empurrar(&srv.cfg.cadernos.c11_rede.unidade_servico, "interativo");
            if let Some(borda) = &srv.cfg.cadernos.c11_rede.unidade_tunel_borda {
                empurrar(borda, "interativo");
            }
            if let Ok(limites) = ctx.nucleo.c11.listar_limites_banda().await {
                use nucleo_regras::c11::banda_e_contagem::{AlvoLimiteTipo, ClasseBanda};
                for l in limites {
                    if l.alvo_tipo == AlvoLimiteTipo::Unidade {
                        let classe_str = match l.classe {
                            ClasseBanda::Interativo => "interativo",
                            ClasseBanda::Servicos => "servicos",
                            ClasseBanda::Agentes => "agentes",
                            ClasseBanda::Outros => "outros",
                            ClasseBanda::Pesado => "pesado",
                        };
                        empurrar(&l.alvo_ref, classe_str);
                    }
                }
            }
            Ok::<Response, ErroApi>(ok_json(json!({
                "ok": true,
                "ajudante": ajudante,
                "unidades": unidades,
            })))
        }
        .await,
    )
}

async fn unidades_gravar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
) -> Response {
    resposta(
        async {
            preparar_mutacao(
                &srv,
                &ident,
                &cred,
                &cab,
                OperacaoHttpRede::MutarAdminSemNivel3,
            )
            .await?;
            // Contagem em unidade de fora exige Nível 3 (C11-07.2), mas a lista de unidades que
            // a valida vem do gerenciador de serviços (ajudante): para antes da prova.
            Err::<Response, ErroApi>(sem_ajudante("A lista de unidades"))
        }
        .await,
    )
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn ciclo_cota_utc_vira_o_ano() {
        // 2026-01-03T00:00:00Z, dia de início 5 → ciclo de 2025-12-05 a 2026-01-05.
        let c = ciclo_cota_utc(1_767_398_400, 5);
        assert!(c.is_some_and(|c| c.id_ciclo == "2025-12-05"
            && c.inicio_em == 1_764_892_800
            && c.fim_em == 1_767_571_200));
    }

    #[test]
    fn planejador_roda_cada_passo_uma_vez_por_carimbo() {
        // 2026-01-03T00:00:10Z, nada feito ainda: tudo roda, com hora e dia fechados de ontem.
        let agora = 1_767_398_410;
        let p = planejar_manutencao(agora, &Marcos::default());
        assert!(p.hora_corrente && p.dia_corrente && p.limpeza);
        assert_eq!(p.hora_fechada, Some(1_767_394_800));
        assert_eq!(p.dia_fechado, Some(1_767_312_000));
        assert_eq!(p.resumo_escudo, Some(1_767_312_000));

        // Feito tudo nessa volta: 30 s depois não roda nada.
        let m = Marcos {
            hora_corrente: agora,
            hora_fechada: 1_767_394_800,
            dia_corrente: agora,
            dia_fechado: 1_767_312_000,
            limpeza: agora,
            resumo_escudo: 1_767_312_000,
        };
        assert_eq!(
            planejar_manutencao(agora + 30, &m),
            PlanoManutencao::default()
        );

        // Volta defasada (laço atrasado 7 min): hora corrente roda; dia corrente ainda não.
        let p = planejar_manutencao(agora + 420, &m);
        assert!(p.hora_corrente && !p.dia_corrente);

        // Virou a hora: a hora fechada (00:00) roda uma vez, mesmo sem cair em janela nenhuma.
        let p = planejar_manutencao(agora + 3_600 + 17, &m);
        assert_eq!(p.hora_fechada, Some(1_767_398_400));

        // Falha não avança carimbo: com o mesmo `Marcos`, o passo volta na próxima volta.
        assert_eq!(
            planejar_manutencao(agora + 3_647, &m).hora_fechada,
            Some(1_767_398_400)
        );
    }

    #[test]
    fn ids_validos() {
        assert!(id_valido("blq-abcdefgh"));
        assert!(!id_valido("curto"));
        assert!(!id_valido("tem espaço aqui"));
    }
}
