//! I-2h: C5 ditado (transcrição) e glossário.
//!
//! Esqueleto da fatia zero (I-2·0) preenchido pela I-2h (PLANO-I2 §3.3): o conjunto
//! (método, caminho) de `rotas()` continua igual a `ROTAS`. Configuração só em `ConfigC5Ditado`
//! (`[cadernos.c5_ditado]` no TOML); repositório só por `nucleo.c5`, nunca `aplicar_esquema_*`.
//!
//! Teto de corpo de `POST /api/v1/ditado/transcrever` (15 MiB) no filtro (`seguranca.rs`):
//! `Content-Length` acima do teto dá `413` antes de ler; sem ele, o filtro lê com
//! `http_body_util::Limited` e corta no teto (nunca guarda mais que 15 MiB). `Permissions-Policy:
//! microphone=(self)` no portal sai quando `ConfigC5Ditado::microfone_no_portal()` devolve `true`,
//! isto é, com `ligado = true` (o ponto de chamada é o de `seguranca::permissions_policy_do_portal`).
//! Motor: o de hoje (`nucleo.ditado`, `nucleo_navegadores::ditado::ServicoDitado`), com config e
//! glossário do C5 (P5). Esta rota não chama serviço de fora nem executa binário.
//!
//! ## Contrato
//!
//! Fonte: `operacao/nucleo-novo-20261127/cadernos/CADERNO-5-*.md` (linha da tabela de rotas em
//! "fonte"). "Na zero" diz o que o filtro exige hoje (`login` ou `público`); a permissão fina, a
//! entrada e a saída são as do caderno, resumidas. Todo erro sai no formato único S-44.
//! Toda mutação exige `X-Nucleo-Acao: 1` (`i2_comum::exigir_acao`), salvo as públicas.
//!
//! | Método | Caminho | Na zero | Permissão (caderno) | Entrada → saída (caderno) | Fonte |
//! |---|---|---|---|---|---|
//! | GET | `/api/v1/config/ditado` | login | C5-04 | { ok, modo, motor_efetivo, idioma_padrao, modelo_local_disponivel, provedor_externo, chave_configurada: bool, origem_chave, ociosidade_min, etag } (nunca valor da chave). | C5:466 |
//! | PUT | `/api/v1/config/ditado` | login | administrador + tipo_ator == pessoa + Nível 3, Idempotency-Key | { modo, idioma_padrao, provedor_externo?, chave_externa?, ociosidade_min?, etag_base } — testa chave externa antes de gravar (DIT-08). 400, 403, 409, 502. | C5:467 |
//! | GET | `/api/v1/ditado/glossario` | login | C5-04 | ?escopo=global/area/pessoa&area= → { ok, termos: [...], total, limite: 100 }. 403. | C5:470 |
//! | POST | `/api/v1/ditado/glossario` | login | C5-04 (conforme escopo C5-37.1), Idempotency-Key | { escopo, area?, termo_canonico, variacoes? } → 201 { ok, termo }. 400, 403, 409, 422. | C5:471 |
//! | DELETE | `/api/v1/ditado/glossario/{id}` | login | C5-04 (dono do escopo ou administrador), Idempotency-Key | Edita ou remove termo do glossário. 400, 403, 404. | C5:472 |
//! | PATCH | `/api/v1/ditado/glossario/{id}` | login | C5-04 (dono do escopo ou administrador), Idempotency-Key | Edita ou remove termo do glossário: { termo_canonico, variacoes } → 200 { ok, termo }. 400, 403, 404, 409. (Z8 M6) | C5:472 |
//! | POST | `/api/v1/ditado/transcrever` | login | C5-04 (tipo_ator == pessoa), Idempotency-Key | Multipart/binário ≤ 15 MiB + ?area=&idioma= (ou referência de /api/v1/uploads destino: "ditado"). 200 { ok, pedido_id, texto, duracao_ms, motor_usado, idioma, sinais_texto }. 400, 403, 413, 415, 429, 503. | C5:469 |
//! | POST | `/api/v1/ditado/aquecer` | login | C5-04 (tipo_ator == pessoa) | Pré-carrega motor local (cooldown 30 s). 202 { ok, aquecendo } ou 200 { ok, pronto }. 403, 429, 503. | C5:468 |
//!
//! ## O que a I-2h ligou (e o que ficou em 501)
//!
//! - `GET /config/ditado`: leitura do `ditado_config` (o repositório semeia a linha 1 se faltar).
//!   `modelo_local_disponivel` = `ligado` (o motor de hoje roda no próprio servidor); nunca devolve
//!   valor de chave.
//! - `PUT /config/ditado` (Z8): administrador pessoa + Nível 3 (`i2_comum::exigir_nivel3`, ação
//!   `config.ditado.atualizar`, `alvo` = corpo sem `desafio_id`), por `com_idempotencia` com
//!   resumo HMAC. Corpo com `nova_chave_externa` segue `501` (teste `DIT-08` e cofre), antes da
//!   prova.
//! - `PATCH /ditado/glossario/{id}` (Z8 M6): `editar_termo_glossario`, mesmo `404` sem oráculo.
//! - Glossário (`GET`, `POST`, `DELETE /{id}`): por escopo `pessoa` (só a própria pessoa: o
//!   titular é sempre quem chama, nunca vem do pedido), `area` (papel real na área) e `global`
//!   (escrita só de administrador). `DELETE` de termo inexistente, malformado ou alheio dá o
//!   mesmo `404 ditado.glossario_nao_encontrado` (sem oráculo).
//! - `POST /transcrever`: `multipart/form-data` (campo `audio`, mais `idioma`, `area`,
//!   `duracao_ms`) ou corpo cru `audio/*` com os mesmos parâmetros na query. A referência a
//!   `/api/v1/uploads` (`destino: "ditado"`) não é aceita aqui (`415`): o upload resumível com
//!   transcrição assíncrona e o evento `ditado.pronto` ficam para a fatia Z.
//!   Ordem: login, `X-Nucleo-Acao`, `Idempotency-Key`, C5-04, `ligado` (503), limite por pessoa
//!   (429), vaga de leitura (`transcrever_simultaneos`, 429), e só então a leitura do corpo
//!   (multipart em uma passada linear, KMP), a validação, o replay de idempotência, a área, o
//!   glossário e o motor.
//! - `POST /aquecer`: aquece o motor de hoje (cooldown de 30 s por pessoa → `429`).
//!
//! Áudio é dado da pessoa: nunca vai para registro, erro, auditoria nem idempotência. A
//! idempotência guarda só o hash (`sha256` do áudio mais os parâmetros) e um **recibo sem a
//! transcrição** (Z8, decisão Q8): `pedido_id`, área, idioma, duração e motor. O replay busca o
//! texto no motor de hoje (memória, 10 min, só da mesma pessoa) e aplica o glossário de novo;
//! depois disso, `410 ditado.resultado_expirado`. Nenhum arquivo em disco: o áudio vive só na
//! memória do pedido e é solto ao responder.
//!
//! ## Assinaturas usadas (conferidas no código, sem compilar)
//!
//! `crates/arquivos-eventos/src/c5/repositorio.rs`:
//! - `:9656` `obter_config_ditado(&self, bool, Option<&str>) -> Result<RespostaGetConfigDitado, ErroC5>`
//! - `:9875` `adicionar_termo_glossario(&self, &ContextoAutorizacaoC5, EscopoGlossario, Option<&str>, &str, &str, &[String], i64) -> Result<TermoGlossario, ErroC5>`
//! - `:10053` `remover_termo_glossario(&self, &ContextoAutorizacaoC5, &str, &str) -> Result<(), ErroC5>`
//! - `:10102` `listar_glossario_escopo(&self, &ContextoAutorizacaoC5, EscopoGlossario, Option<&str>, &str, Option<&str>) -> Result<Vec<TermoGlossario>, ErroC5>`
//! - `:10150` `resolver_glossario_cumulativo(&self, &ContextoAutorizacaoC5, &str, Option<&str>) -> Result<Vec<TermoGlossario>, ErroC5>`
//!
//! `crates/arquivos-eventos/src/c5/terminal_e_ditado.rs`:
//! - `:1586` `validar_formato_audio_ditado(&str, &[u8]) -> Result<FormatoAudioDitado, ErroC5>`
//! - `:1658` `validar_limites_audio_ditado(u64, u64) -> Result<(), ErroC5>`
//! - `:2440` `montar_resposta_transcricao_ditado(&str, &str, &[TermoGlossario], u64, MotorDitadoEfetivo, &str) -> RespostaTranscricaoDitado`
//! - constantes `DITADO_DURACAO_MIN_MS` (`:86`), `DITADO_TAMANHO_MAX_BYTES` (`:88`),
//!   `DITADO_AQUECER_COOLDOWN_S` (`:90`), `GLOSSARIO_MAX_TERMOS_ESCOPO` (`:106`).
//!
//! `crates/arquivos-eventos/src/c5/mod.rs:663` `LimitadorTaxaLru::{novo(usize, i64, usize), registrar(&mut self, &str, i64) -> DecisaoTaxaLru}`;
//! `c5/arquivos_e_previas.rs:291` `validar_autorizacao_c5(&ContextoAutorizacaoC5, TipoOperacaoC5, bool, bool)`.
//!
//! `crates/navegadores/src/ditado.rs`: `:328` `ServicoDitado::transcrever(&self, EntradaTranscricao) -> Result<RespostaTranscricao, Recusa>`,
//! `:486` `consultar(&self, &str, &str) -> Result<RespostaTranscricao, Recusa>`, `:514` `aquecer(&self, &str) -> Result<bool, Recusa>`,
//! `:545` `varrer(&self) -> usize`.
//!
//! `crate::comandos::{verificar_idempotencia_http, salvar_idempotencia_http}` (`comandos.rs:41`, `:72`);
//! `crate::areas::ServicoAreas::{autorizar, autorizar_ativa}` (`areas.rs:1142`, `:1201`).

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
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path as AxPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use nucleo_arquivos_eventos::c5::arquivos_e_previas::{
    ContextoAutorizacaoC5, EscopoAcessoConta, EscopoAparelho, FetchSite, PapelArea, TipoOperacaoC5,
    validar_autorizacao_c5,
};
use nucleo_arquivos_eventos::c5::terminal_e_ditado::{
    DITADO_AQUECER_COOLDOWN_S, DITADO_DURACAO_MIN_MS, DITADO_TAMANHO_MAX_BYTES, EscopoGlossario,
    GLOSSARIO_MAX_TERMOS_ESCOPO, MotorDitadoEfetivo, PedidoAtualizarConfigDitado,
    RespostaGetConfigDitado, RespostaTranscricaoDitado, TermoGlossario,
    montar_resposta_transcricao_ditado, validar_formato_audio_ditado, validar_limites_audio_ditado,
};
use nucleo_arquivos_eventos::c5::{
    DecisaoTaxaLru, LimitadorTaxaLru, PapelConta, TipoAtor as TipoAtorC5,
};
use nucleo_fundacao::Recusa;
use nucleo_navegadores::ditado::{EntradaTranscricao, EstadoFala};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::config::Papel;
use crate::i2_comum::{
    agora_ms, com_idempotencia, erro_c5, erro_nao_ligado, exigir_acao, exigir_chave_idempotencia,
    exigir_humano, exigir_nivel3, json_corpo, resumo_corpo_idempotencia,
};
use crate::nucleo::NucleoDominio;
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, travar, util};

/// Rotas `/api/v1` desta fatia (método, caminho), na mesma ordem do bloco I-2h de `api_v1::ROTAS`.
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/config/ditado"),
    ("PUT", "/api/v1/config/ditado"),
    ("GET", "/api/v1/ditado/glossario"),
    ("POST", "/api/v1/ditado/glossario"),
    ("DELETE", "/api/v1/ditado/glossario/{id}"),
    // Z8 M6: edição de termo (`C5:472`, "edita ou remove").
    ("PATCH", "/api/v1/ditado/glossario/{id}"),
    ("POST", "/api/v1/ditado/transcrever"),
    ("POST", "/api/v1/ditado/aquecer"),
];

/// Subconjunto de [`ROTAS`] em que o filtro não exige login (a fatia autentica por conta própria).
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[];

/// Sub-roteador da fatia, juntado em `api_v1::rotas()`.
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route(
            "/api/v1/config/ditado",
            get(obter_config).put(atualizar_config),
        )
        .route(
            "/api/v1/ditado/glossario",
            get(listar_glossario).post(adicionar_termo),
        )
        .route(
            "/api/v1/ditado/glossario/{id}",
            delete(remover_termo).patch(editar_termo),
        )
        .route("/api/v1/ditado/transcrever", post(transcrever))
        .route("/api/v1/ditado/aquecer", post(aquecer))
}

// ------------------------------------------------------------ configuração

/// Pedidos de transcrição por pessoa por minuto, se a config não disser.
const TRANSCREVER_POR_MINUTO_PADRAO: u32 = 20;
const TRANSCREVER_POR_MINUTO_MAX: u32 = 600;

fn transcrever_por_minuto_padrao() -> u32 {
    TRANSCREVER_POR_MINUTO_PADRAO
}

/// Áudios lidos ao mesmo tempo no servidor, se a config não disser.
const TRANSCREVER_SIMULTANEOS_PADRAO: u32 = 4;
const TRANSCREVER_SIMULTANEOS_MAX: u32 = 64;

fn transcrever_simultaneos_padrao() -> u32 {
    TRANSCREVER_SIMULTANEOS_PADRAO
}

/// Configuração da fatia (`[cadernos.c5_ditado]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigC5Ditado {
    /// Liga o ditado: `transcrever` e `aquecer` usam o motor de hoje e o portal libera o
    /// microfone (`Permissions-Policy: microphone=(self)`). Desligado (padrão), as duas rotas
    /// respondem `503 ditado.indisponivel` e o portal segue com `microphone=()`.
    #[serde(default)]
    pub ligado: bool,
    /// Teto de pedidos de `POST /api/v1/ditado/transcrever` por pessoa por minuto (`429` acima).
    #[serde(default = "transcrever_por_minuto_padrao")]
    pub transcrever_por_minuto: u32,
    /// Teto de áudios sendo lidos ao mesmo tempo no servidor (leitura do multipart, hash e
    /// cópia): acima, `429 ditado.ocupado`. Limita as threads de bloqueio e a memória presa.
    #[serde(default = "transcrever_simultaneos_padrao")]
    pub transcrever_simultaneos: u32,
}

impl Default for ConfigC5Ditado {
    fn default() -> Self {
        Self {
            ligado: false,
            transcrever_por_minuto: TRANSCREVER_POR_MINUTO_PADRAO,
            transcrever_simultaneos: TRANSCREVER_SIMULTANEOS_PADRAO,
        }
    }
}

impl ConfigC5Ditado {
    /// Conferência na subida (`Config::conferir`).
    pub fn conferir(&self) -> Result<(), String> {
        if !(1..=TRANSCREVER_POR_MINUTO_MAX).contains(&self.transcrever_por_minuto) {
            return Err(format!(
                "transcrever_por_minuto deve estar entre 1 e {TRANSCREVER_POR_MINUTO_MAX}"
            ));
        }
        if !(1..=TRANSCREVER_SIMULTANEOS_MAX).contains(&self.transcrever_simultaneos) {
            return Err(format!(
                "transcrever_simultaneos deve estar entre 1 e {TRANSCREVER_SIMULTANEOS_MAX}"
            ));
        }
        Ok(())
    }

    /// Liga `Permissions-Policy: microphone=(self)` nas páginas do portal (`seguranca.rs`).
    /// Só com o ditado ligado.
    pub fn microfone_no_portal(&self) -> bool {
        self.ligado
    }
}

// ------------------------------------------------------------ executor

/// Chamada uma vez, na primeira volta do laço `i2_manutencao` (núcleo já aberto). Nada a fazer:
/// o motor de hoje é aberto em `nucleo_estado.rs`.
pub(crate) async fn ao_subir(_srv: &Srv, _nucleo: &NucleoDominio) -> Result<(), Recusa> {
    Ok(())
}

/// Chamada a cada 30 s pelo laço `i2_manutencao`, com prazo de 10 s: tira da memória os
/// resultados de transcrição vencidos do motor de hoje. Não drena outbox (o dreno do C5 é da I-2f).
pub(crate) async fn manutencao(
    _srv: &Srv,
    nucleo: &NucleoDominio,
    _agora_ms: i64,
) -> Vec<(String, u64)> {
    let varridas = u64::try_from(nucleo.ditado.varrer()).unwrap_or(u64::MAX);
    if varridas > 0 {
        vec![("c5_ditado.resultados_varridos".to_owned(), varridas)]
    } else {
        Vec::new()
    }
}

// ------------------------------------------------------------ quem chama (C5-04)

/// Ator humano, domínio e o contexto `C5-04` (mesma montagem de `c5_conteudo.rs::quem`).
struct Quem<'a> {
    ator: Ator,
    nucleo: &'a Arc<NucleoDominio>,
    ctx: ContextoAutorizacaoC5,
}

async fn quem<'a>(
    srv: &'a Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    area: Option<&str>,
    escrita: bool,
) -> Result<Quem<'a>, ErroApi> {
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    let escopo_acesso = escopo_acesso_conta(srv, &ator.pessoa).await?;
    let (papel_area, area_arquivada) = match area {
        Some(a) => {
            let (reg, papel) = if escrita {
                nucleo.areas_srv.autorizar_ativa(&ator, a, true).await?
            } else {
                nucleo.areas_srv.autorizar(&ator, a).await?
            };
            (Some(papel_area_de(&papel)), reg.arquivada)
        }
        None => (None, false),
    };
    let papel_conta = match ator.papel {
        Papel::Administrador => PapelConta::Administrador,
        Papel::Usuario => PapelConta::Usuario,
    };
    // Sem token de aparelho (sessão web ou token configurado), o aparelho vale pelo papel.
    let escopo_aparelho = match cred.escopo_aparelho.as_deref() {
        Some("leitura") => EscopoAparelho::Leitura,
        Some("operacao") => EscopoAparelho::Operacao,
        Some("admin") => EscopoAparelho::Admin,
        Some(_) => return Err(ErroApi::proibido("Escopo de aparelho inválido.")),
        None if papel_conta.eh_administrador() => EscopoAparelho::Admin,
        None => EscopoAparelho::Operacao,
    };
    let fetch_site =
        FetchSite::parsear_cabecalho(cab.get("sec-fetch-site").and_then(|v| v.to_str().ok()));
    let ctx = ContextoAutorizacaoC5 {
        autenticado: true,
        // O filtro já recusou cookie legado e credencial na query (CM-18) antes da rota.
        cookie_legado_ou_auxiliar: false,
        parametro_proibido_na_query: false,
        autenticado_por_cookie: cred.modo == "cookie",
        origem_nativa_com_cookie: false,
        // O filtro (`conferir_origem`, S-6/C-15) já exigiu `Origin` da lista nas mutações.
        origem_valida: true,
        fetch_site,
        tipo_ator: TipoAtorC5::Pessoa,
        papel_conta,
        escopo_acesso,
        escopo_aparelho,
        // Z8: só o `PUT /config/ditado` liga, depois de `i2_comum::exigir_nivel3` aceitar.
        nivel3_confirmado: false,
        papel_area,
        area_arquivada,
        autorizado_no_s22: true,
    };
    Ok(Quem { ator, nucleo, ctx })
}

/// `auth_contas.escopo_acesso`; conta sem linha falha fechado.
async fn escopo_acesso_conta(srv: &Srv, pessoa: &str) -> Result<EscopoAcessoConta, ErroApi> {
    let p = pessoa.trim().to_ascii_lowercase();
    let escopo: Option<String> = sqlx::query_scalar(
        "SELECT escopo_acesso FROM auth_contas WHERE lower(pessoa) = ?1 OR lower(email) = ?1 LIMIT 1",
    )
    .bind(&p)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("c5_ditado: consultar escopo_acesso: {e}")))?;
    match escopo.as_deref() {
        Some("completo") => Ok(EscopoAcessoConta::Completo),
        Some("so_apps") => Ok(EscopoAcessoConta::SoApps),
        _ => Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Conta sem escopo de acesso registrado.",
            false,
        )),
    }
}

fn papel_area_de(papel: &str) -> PapelArea {
    match papel {
        "administrador" => PapelArea::Administrador,
        "operador" => PapelArea::Operador,
        // Qualquer valor desconhecido vale o mínimo (falha fechado).
        _ => PapelArea::SomenteLeitura,
    }
}

fn conferir(ctx: &ContextoAutorizacaoC5, op: TipoOperacaoC5, area: bool) -> Result<(), ErroApi> {
    validar_autorizacao_c5(ctx, op, area, false).map_err(erro_c5)
}

// ------------------------------------------------------------ pedido e resposta

fn texto_param<'a>(q: &'a HashMap<String, String>, k: &str) -> Option<&'a str> {
    q.get(k).map(|s| s.trim()).filter(|s| !s.is_empty())
}

fn resposta(status: StatusCode, v: Value) -> Response {
    (status, axum::Json(v)).into_response()
}

pub(crate) fn com_retry_after(err: ErroApi, segundos: i64) -> Response {
    let s = u64::try_from(segundos.max(1)).unwrap_or(1);
    let err = err.com_detalhes(json!({ "retry_after_s": s }));
    let mut r = err.into_response();
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(s));
    r
}

/// `Idempotency-Key` obrigatória de uma mutação: replay da resposta `2xx` já gravada, ou a
/// chave para gravar depois (CM-31, `comandos::{verificar,salvar}_idempotencia_http`).
struct Idem {
    chave: String,
    corpo_sha256: String,
    metodo: &'static str,
    rota: String,
}

fn idem_inicio(
    srv: &Srv,
    pessoa: &str,
    chave: String,
    metodo: &'static str,
    rota: String,
    corpo_sha256: String,
) -> Result<Result<Idem, Response>, ErroApi> {
    if let Some((status, json)) = crate::comandos::verificar_idempotencia_http(
        srv,
        pessoa,
        metodo,
        &rota,
        &chave,
        &corpo_sha256,
    )? {
        let st = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
        let r = (st, [(header::CONTENT_TYPE, "application/json")], json).into_response();
        return Ok(Err(r));
    }
    Ok(Ok(Idem {
        chave,
        corpo_sha256,
        metodo,
        rota,
    }))
}

fn idem_fim(srv: &Srv, pessoa: &str, idem: Idem, status: StatusCode, v: Value) -> Response {
    crate::comandos::salvar_idempotencia_http(
        srv,
        pessoa,
        idem.metodo,
        &idem.rota,
        &idem.chave,
        &idem.corpo_sha256,
        status.as_u16(),
        &v.to_string(),
    );
    resposta(status, v)
}

// ------------------------------------------------------------ GET /config/ditado

async fn obter_config(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let q = quem(&srv, &ident, &cred, &cab, None, false).await?;
    conferir(&q.ctx, TipoOperacaoC5::Leitura, false)?;
    let ligado = srv.cfg.cadernos.c5_ditado.ligado;
    let c = q
        .nucleo
        .c5
        .obter_config_ditado(ligado, None)
        .await
        .map_err(erro_c5)?;
    Ok(resposta(StatusCode::OK, config_json(&c)))
}

/// Visão pública de `ditado_config` (nunca valor de chave; `origem_chave` é a referência).
fn config_json(c: &RespostaGetConfigDitado) -> Value {
    json!({
        "ok": true,
        "modo": c.modo,
        "motor_efetivo": c.motor_efetivo,
        "idioma_padrao": c.idioma_padrao,
        "modelo_local_disponivel": c.modelo_local_disponivel,
        "provedor_externo": c.provedor_externo,
        "chave_configurada": c.chave_configurada,
        "origem_chave": c.origem_chave,
        "ociosidade_min": c.ociosidade_min,
        "etag": c.etag,
    })
}

// ------------------------------------------------------------ PUT /config/ditado (Z8 N4)

const ROTA_CONFIG: &str = "/api/v1/config/ditado";
/// Código da confirmação de Nível 3 (`auth_desafios.acao_codigo`).
const ACAO_CONFIG_DITADO: &str = "config.ditado.atualizar";
/// Campos aceitos no corpo (os de `PedidoAtualizarConfigDitado` mais `desafio_id`).
const CAMPOS_CONFIG: &[&str] = &[
    "modo",
    "idioma_padrao",
    "provedor_externo",
    "endpoint_externo",
    "nova_chave_externa",
    "remover_chave_externa",
    "ociosidade_min",
    "etag_base",
];
/// Motivo do `501` quando o corpo traz chave nova: o caderno manda testar a chave externa antes
/// de gravar (`DIT-08`) e guardá-la no cofre (só a referência vai para `ditado_config`); esta
/// rota não chama serviço de fora nem grava no cofre.
const MOTIVO_CHAVE_EXTERNA: &str =
    "chave_externa: o teste da chave (DIT-08) e a gravação no cofre não rodam nesta rota";

fn corpo_config_invalido() -> ErroApi {
    ErroApi::novo(
        400,
        "pedido.invalido",
        "Corpo JSON inválido, com tipo errado ou campo desconhecido.",
        false,
    )
}

/// `PUT /api/v1/config/ditado` (`C5:467`, `C5-38.3`): administrador pessoa + Nível 3.
///
/// Corpo: `{ modo, idioma_padrao, provedor_externo?, endpoint_externo?, remover_chave_externa?,
/// ociosidade_min?, etag_base, desafio_id? }`. Prova: `config.ditado.atualizar`, com `alvo` = o
/// corpo enviado sem `desafio_id` (a tela cria o desafio com o mesmo objeto). Corpo com
/// `nova_chave_externa` → `501` com `detalhes.motivo`, antes de pedir a prova. Resposta: a mesma
/// visão do `GET`.
async fn atualizar_config(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    exigir_acao(&cab)?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let q = quem(&srv, &ident, &cred, &cab, None, true).await?;
    conferir(&q.ctx, TipoOperacaoC5::Mutacao, false)?;
    // Só administrador: 403 antes de olhar o corpo (sem oráculo).
    if !q.ator.admin() {
        return Err(ErroApi::novo(
            403,
            "acesso.requer_nivel3_admin",
            "Só administrador com Nível 3 muda a configuração do ditado.",
            false,
        ));
    }
    // Erro de corpo com texto fixo (o corpo pode trazer chave): nunca o trecho do `serde`.
    let Ok(Value::Object(mut mapa)) = serde_json::from_slice::<Value>(&corpo) else {
        return Err(corpo_config_invalido());
    };
    let desafio_id = match mapa.remove("desafio_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(d)) => Some(d),
        Some(_) => return Err(corpo_config_invalido()),
    };
    if mapa.keys().any(|k| !CAMPOS_CONFIG.contains(&k.as_str())) {
        return Err(corpo_config_invalido());
    }
    let chave_nova = mapa.get("nova_chave_externa").is_some_and(|v| !v.is_null());
    let pedido: PedidoAtualizarConfigDitado =
        serde_json::from_value(Value::Object(mapa.clone())).map_err(|_| corpo_config_invalido())?;
    if chave_nova {
        return Err(erro_nao_ligado().com_detalhes(json!({
            "prova_exigida": "nivel3_admin",
            "motivo": MOTIVO_CHAVE_EXTERNA,
        })));
    }
    mapa.remove("nova_chave_externa");
    let alvo = Value::Object(mapa);
    // O corpo pode carregar chave (recusada acima): resumo por HMAC, nunca `sha256` (M14).
    let resumo = resumo_corpo_idempotencia(&srv, &corpo)?;
    let pessoa = q.ator.pessoa.clone();
    let srv_r: &Srv = &srv;
    let cred_r = &cred;
    com_idempotencia(
        srv_r,
        &pessoa,
        "PUT",
        ROTA_CONFIG,
        &chave,
        &resumo,
        || async move {
            let mut q = q;
            exigir_nivel3(
                srv_r,
                q.nucleo,
                &q.ator,
                cred_r,
                ACAO_CONFIG_DITADO,
                &alvo,
                desafio_id.as_deref(),
            )
            .await?;
            q.ctx.nivel3_confirmado = true;
            let ligado = srv_r.cfg.cadernos.c5_ditado.ligado;
            let c = q
                .nucleo
                .c5
                .atualizar_config_ditado(
                    &q.ctx,
                    &q.ator.pessoa,
                    &pedido,
                    None,
                    None,
                    None,
                    ligado,
                    agora_ms() / 1000,
                )
                .await
                .map_err(erro_c5)?;
            Ok(resposta(StatusCode::OK, config_json(&c)))
        },
    )
    .await
}

// ------------------------------------------------------------ glossário (C5-37)

const ROTA_GLOSSARIO: &str = "/api/v1/ditado/glossario";

fn escopo_de(v: &str) -> Result<EscopoGlossario, ErroApi> {
    match v {
        "pessoa" => Ok(EscopoGlossario::Pessoa),
        "area" => Ok(EscopoGlossario::Area),
        "global" => Ok(EscopoGlossario::Global),
        _ => Err(ErroApi::novo(
            400,
            "ditado.glossario_escopo_invalido",
            "Escopo do glossário deve ser pessoa, area ou global.",
            false,
        )),
    }
}

/// `area` só no escopo `area` (e obrigatória nele).
fn area_do_escopo(escopo: EscopoGlossario, area: Option<&str>) -> Result<Option<&str>, ErroApi> {
    match (escopo, area) {
        (EscopoGlossario::Area, Some(a)) => Ok(Some(a)),
        (EscopoGlossario::Area, None) => Err(ErroApi::novo(
            400,
            "ditado.glossario_area_obrigatoria",
            "Escopo 'area' do glossário exige a área.",
            false,
        )),
        (_, Some(_)) => Err(ErroApi::novo(
            400,
            "ditado.glossario_area_indevida",
            "A área só vale no escopo 'area'.",
            false,
        )),
        (_, None) => Ok(None),
    }
}

/// Projeção pública do termo: o `escopo_id` de pessoa nunca sai (é sempre quem chama).
fn termo_json(t: &TermoGlossario) -> Value {
    let area = (t.escopo == EscopoGlossario::Area).then(|| t.escopo_id.clone());
    json!({
        "id": t.id,
        "escopo": t.escopo,
        "area": area,
        "termo_canonico": t.termo_canonico,
        "variacoes": t.variacoes,
    })
}

/// Mesmo `404` para termo inexistente, malformado ou alheio (sem oráculo de existência).
fn termo_nao_encontrado() -> ErroApi {
    ErroApi::novo(
        404,
        "ditado.glossario_nao_encontrado",
        "Termo do glossário não encontrado.",
        false,
    )
}

/// Id de termo do C5: `gls_` + 32 hexadecimais minúsculos (`repositorio.rs:9919`).
fn id_termo_valido(id: &str) -> bool {
    id.strip_prefix("gls_").is_some_and(|h| {
        h.len() == 32
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

async fn listar_glossario(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Query(qs): Query<HashMap<String, String>>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let escopo = escopo_de(texto_param(&qs, "escopo").unwrap_or("pessoa"))?;
    let area = area_do_escopo(escopo, texto_param(&qs, "area"))?;
    let q = quem(&srv, &ident, &cred, &cab, area, false).await?;
    conferir(&q.ctx, TipoOperacaoC5::Leitura, area.is_some())?;
    // Escopo pessoal: o titular é sempre quem chama (nunca um parâmetro do pedido).
    let dono = (escopo == EscopoGlossario::Pessoa).then_some(q.ator.pessoa.as_str());
    let termos = q
        .nucleo
        .c5
        .listar_glossario_escopo(&q.ctx, escopo, area, &q.ator.pessoa, dono)
        .await
        .map_err(erro_c5)?;
    let lista: Vec<Value> = termos.iter().map(termo_json).collect();
    Ok(resposta(
        StatusCode::OK,
        json!({
            "ok": true,
            "termos": lista,
            "total": termos.len(),
            "limite": GLOSSARIO_MAX_TERMOS_ESCOPO,
        }),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoNovoTermo {
    escopo: String,
    #[serde(default)]
    area: Option<String>,
    termo_canonico: String,
    #[serde(default)]
    variacoes: Vec<String>,
}

async fn adicionar_termo(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    exigir_acao(&cab)?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let pedido: CorpoNovoTermo = json_corpo(&corpo)?;
    let escopo = escopo_de(pedido.escopo.trim())?;
    let area_bruta = pedido
        .area
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let area = area_do_escopo(escopo, area_bruta)?;
    let q = quem(&srv, &ident, &cred, &cab, area, true).await?;
    conferir(&q.ctx, TipoOperacaoC5::Mutacao, area.is_some())?;

    let idem = match idem_inicio(
        &srv,
        &q.ator.pessoa,
        chave,
        "POST",
        ROTA_GLOSSARIO.to_owned(),
        util::sha256_hex(&corpo),
    )? {
        Ok(i) => i,
        Err(replay) => return Ok(replay),
    };

    let termo = q
        .nucleo
        .c5
        .adicionar_termo_glossario(
            &q.ctx,
            escopo,
            area,
            &q.ator.pessoa,
            &pedido.termo_canonico,
            &pedido.variacoes,
            agora_ms() / 1000,
        )
        .await
        .map_err(erro_c5)?;
    Ok(idem_fim(
        &srv,
        &q.ator.pessoa,
        idem,
        StatusCode::CREATED,
        json!({ "ok": true, "termo": termo_json(&termo) }),
    ))
}

async fn remover_termo(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    exigir_acao(&cab)?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let q = quem(&srv, &ident, &cred, &cab, None, true).await?;
    // As recusas que não dependem do termo (so_apps, aparelho leitura) saem como 403 aqui,
    // antes de qualquer leitura; daqui em diante, toda recusa vira o mesmo 404.
    conferir(&q.ctx, TipoOperacaoC5::Mutacao, false)?;
    if !id_termo_valido(&id) {
        return Err(termo_nao_encontrado());
    }
    let rota = format!("{ROTA_GLOSSARIO}/{id}");
    let idem = match idem_inicio(
        &srv,
        &q.ator.pessoa,
        chave,
        "DELETE",
        rota,
        util::sha256_hex(b""),
    )? {
        Ok(i) => i,
        Err(replay) => return Ok(replay),
    };
    match q
        .nucleo
        .c5
        .remover_termo_glossario(&q.ctx, &id, &q.ator.pessoa)
        .await
    {
        Ok(()) => Ok(idem_fim(
            &srv,
            &q.ator.pessoa,
            idem,
            StatusCode::OK,
            json!({ "ok": true, "id": id }),
        )),
        // Termo de outra pessoa, de área sem acesso ou global sem ser administrador: igual a
        // inexistente (IDOR por id sem oráculo).
        Err(e) if e.status == 403 || e.status == 404 => Err(termo_nao_encontrado()),
        Err(e) => Err(erro_c5(e)),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoEditarTermo {
    termo_canonico: String,
    variacoes: Vec<String>,
}

/// `PATCH /api/v1/ditado/glossario/{id}` (Z8 M6, `C5:472`): troca `termo_canonico` e
/// `variacoes` (os dois obrigatórios: o C5 grava o par inteiro). Mesma autorização e mesmo `404`
/// sem oráculo do `DELETE`; `409 ditado.glossario_duplicado` se colidir no escopo.
async fn editar_termo(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    exigir_acao(&cab)?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let pedido: CorpoEditarTermo = json_corpo(&corpo)?;
    let q = quem(&srv, &ident, &cred, &cab, None, true).await?;
    conferir(&q.ctx, TipoOperacaoC5::Mutacao, false)?;
    if !id_termo_valido(&id) {
        return Err(termo_nao_encontrado());
    }
    let rota = format!("{ROTA_GLOSSARIO}/{id}");
    let idem = match idem_inicio(
        &srv,
        &q.ator.pessoa,
        chave,
        "PATCH",
        rota,
        util::sha256_hex(&corpo),
    )? {
        Ok(i) => i,
        Err(replay) => return Ok(replay),
    };
    match q
        .nucleo
        .c5
        .editar_termo_glossario(
            &q.ctx,
            &id,
            &q.ator.pessoa,
            &pedido.termo_canonico,
            &pedido.variacoes,
            agora_ms() / 1000,
        )
        .await
    {
        Ok(t) => Ok(idem_fim(
            &srv,
            &q.ator.pessoa,
            idem,
            StatusCode::OK,
            json!({ "ok": true, "termo": termo_json(&t) }),
        )),
        // Igual ao `DELETE`: alheio, de área sem acesso ou global sem ser administrador vale
        // como inexistente.
        Err(e) if e.status == 403 || e.status == 404 => Err(termo_nao_encontrado()),
        Err(e) => Err(erro_c5(e)),
    }
}

// ------------------------------------------------------------ transcrever (C5-35, C5-38)

const ROTA_TRANSCREVER: &str = "/api/v1/ditado/transcrever";
/// Partes aceitas num `multipart/form-data` (áudio + 3 campos, com folga).
const MAX_PARTES: usize = 8;
/// Teto do cabeçalho de cada parte e do valor de cada campo de texto.
const MAX_CABECALHO_PARTE: usize = 2048;
const MAX_CAMPO_TEXTO: usize = 64;
/// Espera além dos 25 s do motor de hoje, até completar o prazo de parede de 90 s (C5-36.3).
const ESPERA_EXTRA: Duration = Duration::from_secs(65);
const INTERVALO_CONSULTA: Duration = Duration::from_millis(250);
/// Capacidade do limitador de taxa (pessoas distintas na memória, LRU).
const CAPACIDADE_LIMITADOR: usize = 4096;

/// Áudio recebido e parâmetros (o áudio é só uma fatia do corpo do pedido, sem cópia).
pub(crate) struct AudioRecebido {
    pub(crate) audio: Bytes,
    pub(crate) mime: String,
    pub(crate) idioma: Option<String>,
    pub(crate) area: Option<String>,
    pub(crate) duracao_ms: Option<u64>,
}

fn multipart_invalido() -> ErroApi {
    ErroApi::novo(
        400,
        "ditado.multipart_invalido",
        "Corpo multipart/form-data malformado.",
        false,
    )
}

fn formato_invalido() -> ErroApi {
    ErroApi::novo(
        415,
        "ditado.formato_invalido",
        "Envie o áudio como multipart/form-data (campo 'audio') ou com Content-Type de áudio.",
        false,
    )
}

fn sem_fala() -> ErroApi {
    ErroApi::novo(
        422,
        "ditado.sem_fala",
        "Nenhuma fala detectada no áudio.",
        false,
    )
}

fn indisponivel() -> ErroApi {
    ErroApi::novo(
        503,
        "ditado.indisponivel",
        "Ditado indisponível neste servidor agora.",
        true,
    )
}

/// Divide `s` nos `;` que estão fora de aspas (parâmetros de `Content-Type` e de
/// `Content-Disposition`): `x="a;b"; boundary=c` dá `["x=\"a;b\"", " boundary=c"]`.
fn dividir_parametros(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut ini = 0usize;
    let mut aspas = false;
    let mut escape = false;
    for (i, c) in s.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        match c {
            '\\' if aspas => escape = true,
            '"' => aspas = !aspas,
            ';' if !aspas => {
                out.push(s.get(ini..i).unwrap_or_default());
                ini = i.saturating_add(1);
            }
            _ => {}
        }
    }
    out.push(s.get(ini..).unwrap_or_default());
    out
}

/// Valor de um parâmetro sem as aspas de fora (`"a b"` → `a b`).
fn valor_parametro(v: &str) -> &str {
    let v = v.trim();
    v.strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .unwrap_or(v)
}

/// RFC 2046 §5.1.1: 1 a 70 `bchars` (letras, dígitos, `'()+_,-./:=?` e espaço), sem espaço no fim.
fn boundary_valido(b: &str) -> bool {
    (1..=70).contains(&b.len())
        && !b.ends_with(' ')
        && b.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(&c))
}

/// Como o corpo chegou.
enum TipoCorpo {
    /// `multipart/form-data` com o `boundary` já validado.
    Multipart(String),
    /// Corpo cru `audio/*` (o `Content-Type` inteiro, com parâmetros).
    Audio(String),
}

/// `multipart/form-data` sem `boundary` válido é `400 ditado.multipart_invalido` (não cai no
/// ramo de corpo cru); nem multipart nem `audio/*` é `415`.
fn tipo_do_corpo(ct: &str) -> Result<TipoCorpo, ErroApi> {
    let partes = dividir_parametros(ct);
    let base = partes
        .first()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if base == "multipart/form-data" {
        let mut boundary: Option<&str> = None;
        for p in partes.iter().skip(1) {
            let Some((k, v)) = p.split_once('=') else {
                continue;
            };
            if k.trim().eq_ignore_ascii_case("boundary") {
                if boundary.is_some() {
                    return Err(multipart_invalido());
                }
                boundary = Some(valor_parametro(v));
            }
        }
        return match boundary {
            Some(b) if boundary_valido(b) => Ok(TipoCorpo::Multipart(b.to_owned())),
            _ => Err(multipart_invalido()),
        };
    }
    if base.starts_with("audio/") {
        return Ok(TipoCorpo::Audio(ct.trim().to_owned()));
    }
    Err(formato_invalido())
}

/// Busca linear (Knuth–Morris–Pratt): no pior caso, menos de `2·n` passos sobre o palheiro,
/// qualquer que seja o corpo. Um corpo hostil (15 MiB de `\r`, boundary que quase casa) custa
/// o mesmo que um normal: nada de `O(n·m)` numa thread de bloqueio.
struct Agulha {
    p: Vec<u8>,
    falha: Vec<usize>,
}

impl Agulha {
    fn nova(p: &[u8]) -> Self {
        let mut falha = vec![0usize; p.len()];
        let mut k = 0usize;
        for i in 1..p.len() {
            while k > 0 && p.get(i) != p.get(k) {
                k = falha.get(k - 1).copied().unwrap_or(0);
            }
            if p.get(i) == p.get(k) {
                k += 1;
            }
            if let Some(f) = falha.get_mut(i) {
                *f = k;
            }
        }
        Self {
            p: p.to_vec(),
            falha,
        }
    }

    /// Primeira ocorrência em `h[desde..ate]` e os passos gastos (o teste confere o orçamento).
    fn achar(&self, h: &[u8], desde: usize, ate: usize) -> (Option<usize>, u64) {
        let m = self.p.len();
        let mut passos = 0u64;
        if m == 0 {
            return (None, 0);
        }
        let fim = ate.min(h.len());
        let mut k = 0usize;
        let mut i = desde;
        while i < fim {
            let c = h.get(i);
            while k > 0 && self.p.get(k) != c {
                k = self.falha.get(k - 1).copied().unwrap_or(0);
                passos += 1;
            }
            passos += 1;
            if self.p.get(k) == c {
                k += 1;
                if k == m {
                    return (Some(i + 1 - m), passos);
                }
            }
            i += 1;
        }
        (None, passos)
    }
}

/// `(name, content-type)` dos cabeçalhos de uma parte.
fn cabecalho_parte(cab: &str) -> Result<(String, Option<String>), ErroApi> {
    let mut nome: Option<String> = None;
    let mut tipo: Option<String> = None;
    for linha in cab.split("\r\n") {
        let Some((k, v)) = linha.split_once(':') else {
            continue;
        };
        let k = k.trim();
        if k.eq_ignore_ascii_case("content-disposition") {
            if nome.is_some() {
                return Err(multipart_invalido());
            }
            let ps = dividir_parametros(v);
            let disp = ps.first().copied().unwrap_or_default().trim();
            if !disp.eq_ignore_ascii_case("form-data") {
                return Err(multipart_invalido());
            }
            for p in ps.iter().skip(1) {
                if let Some((pk, pv)) = p.split_once('=')
                    && pk.trim().eq_ignore_ascii_case("name")
                {
                    if nome.is_some() {
                        return Err(multipart_invalido());
                    }
                    nome = Some(valor_parametro(pv).to_owned());
                }
            }
        } else if k.eq_ignore_ascii_case("content-type") {
            if tipo.is_some() {
                return Err(multipart_invalido());
            }
            tipo = Some(v.trim().to_owned());
        }
    }
    let nome = nome.ok_or_else(multipart_invalido)?;
    Ok((nome, tipo))
}

fn campo_texto(b: &[u8]) -> Result<String, ErroApi> {
    if b.len() > MAX_CAMPO_TEXTO {
        return Err(multipart_invalido());
    }
    let s = std::str::from_utf8(b).map_err(|_| multipart_invalido())?;
    Ok(s.trim().to_owned())
}

/// Campo de texto que só pode vir uma vez (repetido é `400`, como o `audio`).
fn uma_vez(destino: &mut Option<String>, conteudo: &[u8]) -> Result<(), ErroApi> {
    if destino.is_some() {
        return Err(multipart_invalido());
    }
    *destino = Some(campo_texto(conteudo)?);
    Ok(())
}

fn duracao_invalida() -> ErroApi {
    ErroApi::novo(
        400,
        "ditado.duracao_invalida",
        "duracao_ms inválida.",
        false,
    )
}

/// Lê um `multipart/form-data` já em memória (até 15 MiB, teto do filtro), em uma passada
/// linear. O áudio sai como fatia de `corpo` (`Bytes::slice`, sem cópia).
fn ler_multipart(corpo: &Bytes, boundary: &str) -> Result<AudioRecebido, ErroApi> {
    let delim = format!("--{boundary}").into_bytes();
    let sep = Agulha::nova(format!("\r\n--{boundary}").as_bytes());
    let fim_cabecalho = Agulha::nova(b"\r\n\r\n");
    let b: &[u8] = corpo;
    // Sem preâmbulo (o que os navegadores mandam) ou com preâmbulo antes do primeiro separador.
    let mut pos = if b.starts_with(&delim) {
        delim.len()
    } else {
        sep.achar(b, 0, b.len())
            .0
            .ok_or_else(multipart_invalido)?
            .saturating_add(sep.p.len())
    };
    let mut audio: Option<(Bytes, Option<String>)> = None;
    let mut idioma: Option<String> = None;
    let mut area: Option<String> = None;
    let mut duracao: Option<String> = None;
    let mut partes = 0usize;
    loop {
        let resto = b.get(pos..).ok_or_else(multipart_invalido)?;
        if resto.starts_with(b"--") {
            break;
        }
        if !resto.starts_with(b"\r\n") {
            return Err(multipart_invalido());
        }
        pos = pos.saturating_add(2);
        partes = partes.saturating_add(1);
        if partes > MAX_PARTES {
            return Err(multipart_invalido());
        }
        // O cabeçalho da parte só é procurado dentro do seu teto.
        let teto_cab = pos.saturating_add(MAX_CABECALHO_PARTE).saturating_add(4);
        let fim_cab = fim_cabecalho
            .achar(b, pos, teto_cab)
            .0
            .ok_or_else(multipart_invalido)?;
        let cab = b
            .get(pos..fim_cab)
            .and_then(|c| std::str::from_utf8(c).ok())
            .ok_or_else(multipart_invalido)?;
        let ini = fim_cab.saturating_add(4);
        let fim = sep
            .achar(b, ini, b.len())
            .0
            .ok_or_else(multipart_invalido)?;
        let conteudo = b.get(ini..fim).ok_or_else(multipart_invalido)?;
        let (nome, tipo) = cabecalho_parte(cab)?;
        match nome.as_str() {
            "audio" => {
                if audio.is_some() {
                    return Err(multipart_invalido());
                }
                audio = Some((corpo.slice(ini..fim), tipo));
            }
            "idioma" => uma_vez(&mut idioma, conteudo)?,
            "area" => uma_vez(&mut area, conteudo)?,
            "duracao_ms" => uma_vez(&mut duracao, conteudo)?,
            // Campo desconhecido: ignorado (conta no teto de partes).
            _ => {}
        }
        pos = fim.saturating_add(sep.p.len());
    }
    let (audio, tipo) = audio.ok_or_else(|| {
        ErroApi::novo(
            400,
            "ditado.audio_ausente",
            "Envie o áudio no campo 'audio'.",
            false,
        )
    })?;
    let mime = tipo.ok_or_else(formato_invalido)?;
    let duracao_ms = match duracao.as_deref() {
        None => None,
        Some(t) => Some(t.parse::<u64>().map_err(|_| duracao_invalida())?),
    };
    Ok(AudioRecebido {
        audio,
        mime,
        idioma: idioma.filter(|s| !s.is_empty()),
        area: area.filter(|s| !s.is_empty()),
        duracao_ms,
    })
}

/// Corpo do pedido → áudio e parâmetros (multipart ou cru `audio/*`; a query completa o que faltar).
pub(crate) fn ler_pedido_audio(
    content_type: &str,
    corpo: &Bytes,
    qs: &HashMap<String, String>,
) -> Result<AudioRecebido, ErroApi> {
    let mut r = match tipo_do_corpo(content_type)? {
        TipoCorpo::Multipart(boundary) => ler_multipart(corpo, &boundary)?,
        TipoCorpo::Audio(mime) => AudioRecebido {
            audio: corpo.clone(),
            mime,
            idioma: None,
            area: None,
            duracao_ms: None,
        },
    };
    if r.idioma.is_none() {
        r.idioma = texto_param(qs, "idioma").map(str::to_owned);
    }
    if r.area.is_none() {
        r.area = texto_param(qs, "area").map(str::to_owned);
    }
    if r.duracao_ms.is_none()
        && let Some(d) = texto_param(qs, "duracao_ms")
    {
        r.duracao_ms = Some(d.parse::<u64>().map_err(|_| duracao_invalida())?);
    }
    Ok(r)
}

/// Idioma BCP 47 simples (`pt-BR`, `en`), como o motor de hoje aceita.
fn idioma_valido(s: &str) -> bool {
    (2..=16).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Formato (MIME × assinatura), tamanho e duração (C5-35.2, C5-35.3). Áudio abaixo de 0,5 s
/// é "sem fala" (`422`).
pub(crate) fn validar_audio(a: &AudioRecebido) -> Result<(), ErroApi> {
    let tamanho = u64::try_from(a.audio.len()).unwrap_or(u64::MAX);
    if tamanho == 0 {
        return Err(sem_fala());
    }
    if tamanho > DITADO_TAMANHO_MAX_BYTES {
        return Err(ErroApi::novo(
            413,
            "ditado.grande_demais",
            "O áudio passou de 15 MiB.",
            false,
        ));
    }
    let cabeca = a.audio.get(..a.audio.len().min(64)).unwrap_or_default();
    validar_formato_audio_ditado(&a.mime, cabeca).map_err(erro_c5)?;
    if let Some(d) = a.duracao_ms {
        if d < DITADO_DURACAO_MIN_MS {
            return Err(sem_fala());
        }
        validar_limites_audio_ditado(tamanho, d).map_err(erro_c5)?;
    }
    if let Some(i) = a.idioma.as_deref()
        && !idioma_valido(i)
    {
        return Err(ErroApi::novo(
            400,
            "ditado.idioma_invalido",
            "Idioma inválido.",
            false,
        ));
    }
    Ok(())
}

/// Hash do pedido para a idempotência: `sha256` do áudio mais os parâmetros. O áudio nunca é
/// gravado; o hash não depende do `boundary` (a tela repete com outro corpo multipart).
pub(crate) fn hash_pedido(a: &AudioRecebido) -> String {
    let h_audio = util::sha256_hex(&a.audio);
    let mime = a
        .mime
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let dur = a.duracao_ms.map(|d| d.to_string()).unwrap_or_default();
    util::sha256_hex(
        format!(
            "{h_audio}\n{mime}\n{}\n{}\n{dur}",
            a.area.as_deref().unwrap_or_default(),
            a.idioma.as_deref().unwrap_or_default(),
        )
        .as_bytes(),
    )
}

static LIMITADORES_TRANSCREVER: LazyLock<Mutex<HashMap<(usize, u32), LimitadorTaxaLru>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Limite de taxa por pessoa no `transcrever` (janela de 60 s). A chave inclui o `Srv`, para
/// servidores distintos no mesmo processo (testes) não dividirem a janela. A trava `std` só
/// vive dentro desta função, nunca atravessa `.await`.
pub(crate) fn conferir_taxa(
    srv: &Srv,
    pessoa: &str,
    por_minuto: u32,
    agora_s: i64,
) -> Result<(), i64> {
    let chave_srv = std::ptr::from_ref(srv).addr();
    let teto = usize::try_from(por_minuto).unwrap_or(usize::MAX);
    let mut mapa = travar(&*LIMITADORES_TRANSCREVER);
    let lim = mapa
        .entry((chave_srv, por_minuto))
        .or_insert_with(|| LimitadorTaxaLru::novo(CAPACIDADE_LIMITADOR, 60, teto));
    match lim.registrar(pessoa, agora_s) {
        DecisaoTaxaLru::Permitido { .. } => Ok(()),
        DecisaoTaxaLru::Limitado { retry_after_s } => Err(retry_after_s),
    }
}

/// `Retry-After` quando não há vaga de leitura.
pub(crate) const SEGUNDOS_VAGA_OCUPADA: i64 = 2;

/// Vagas de leitura por chave.
type VagasLeitura = Mutex<HashMap<(usize, u32), Arc<Semaphore>>>;

static VAGAS_LEITURA: LazyLock<VagasLeitura> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Vaga de leitura de áudio (`try_acquire`, sem fila): `None` quando as `teto` vagas do servidor
/// estão ocupadas. A vaga se solta ao cair a licença. Como em [`conferir_taxa`], a chave inclui
/// o `Srv` e a trava `std` não atravessa `.await`.
pub(crate) fn vaga_de_leitura(srv: &Srv, teto: u32) -> Option<OwnedSemaphorePermit> {
    vaga_na_chave(std::ptr::from_ref(srv).addr(), teto)
}

fn vaga_na_chave(chave_srv: usize, teto: u32) -> Option<OwnedSemaphorePermit> {
    let vagas = usize::try_from(teto).unwrap_or(1).max(1);
    let sem = {
        let mut mapa = travar(&*VAGAS_LEITURA);
        Arc::clone(
            mapa.entry((chave_srv, teto))
                .or_insert_with(|| Arc::new(Semaphore::new(vagas))),
        )
    };
    sem.try_acquire_owned().ok()
}

/// Recusa do motor de hoje → S-44 com código `ditado.*` e mensagem fixa (nada do áudio).
fn erro_motor(r: Recusa) -> ErroApi {
    match r.status {
        400 => ErroApi::novo(
            400,
            "ditado.entrada_invalida",
            "Pedido de ditado inválido.",
            false,
        ),
        401 => ErroApi::novo(
            401,
            "acesso.nao_autenticado",
            "Sessão de pessoa obrigatória.",
            false,
        ),
        403 => ErroApi::proibido("Sem permissão para esta transcrição."),
        413 => ErroApi::novo(
            413,
            "ditado.grande_demais",
            "O áudio passou do limite.",
            false,
        ),
        415 => formato_invalido(),
        429 => ErroApi::novo(
            429,
            "ditado.ocupado",
            "Muitas transcrições em andamento. Aguarde uma terminar.",
            true,
        ),
        _ => indisponivel(),
    }
}

async fn transcrever(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Query(qs): Query<HashMap<String, String>>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    exigir_acao(&cab)?;
    let chave = exigir_chave_idempotencia(&cab)?;
    // C5-04 sem área primeiro (so_apps, serviço, aparelho leitura: 403 antes de olhar o corpo).
    let q0 = quem(&srv, &ident, &cred, &cab, None, true).await?;
    conferir(&q0.ctx, TipoOperacaoC5::Mutacao, false)?;
    let pessoa = q0.ator.pessoa.clone();

    // Antes de tocar no corpo: ditado desligado (503), limite por pessoa (429) e vaga de leitura
    // (429). Um replay de pedido já respondido também passa por aqui e conta no limite: o hash
    // que o reconhece exige ler o áudio, e a leitura é justamente o que se quer limitar.
    let cfg = &srv.cfg.cadernos.c5_ditado;
    if !cfg.ligado {
        if crate::voz::stt_api_ativo(&srv).await {
            return crate::voz::transcrever_http_com_rota(
                &srv,
                &ident,
                &cab,
                &qs,
                corpo,
                ROTA_TRANSCREVER,
            )
            .await;
        }
        return Err(indisponivel());
    }
    if crate::voz::stt_api_preferido(&srv).await {
        return crate::voz::transcrever_http_com_rota(
            &srv,
            &ident,
            &cab,
            &qs,
            corpo,
            ROTA_TRANSCREVER,
        )
        .await;
    }
    let agora_s = agora_ms() / 1000;
    if let Err(retry) = conferir_taxa(&srv, &pessoa, cfg.transcrever_por_minuto, agora_s) {
        return Ok(com_retry_after(
            ErroApi::novo(
                429,
                "ditado.muitos_pedidos",
                "Muitos pedidos de ditado em pouco tempo. Aguarde um pouco.",
                true,
            ),
            retry,
        ));
    }
    let Some(vaga) = vaga_de_leitura(&srv, cfg.transcrever_simultaneos) else {
        return Ok(com_retry_after(
            ErroApi::novo(
                429,
                "ditado.ocupado",
                "Muitas transcrições ao mesmo tempo neste servidor. Aguarde um pouco.",
                true,
            ),
            SEGUNDOS_VAGA_OCUPADA,
        ));
    };

    let content_type = cab
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    // Leitura do multipart e hash de até 15 MiB fora do laço do tokio.
    let (pedido, hash) = tokio::task::spawn_blocking(move || {
        let a = ler_pedido_audio(&content_type, &corpo, &qs)?;
        validar_audio(&a)?;
        let h = hash_pedido(&a);
        Ok::<_, ErroApi>((a, h))
    })
    .await
    .map_err(|_| ErroApi::interno("c5_ditado: tarefa de leitura do áudio interrompida"))??;

    // Z8 (Q8, M15): a idempotência guarda só um RECIBO sem a transcrição (pedido_id, área,
    // idioma, duração, motor). O replay busca o texto no motor de hoje, que o mantém em memória
    // por `GUARDA_MS` (10 min); depois disso, `410 ditado.resultado_expirado`.
    if let Some((_, recibo)) = crate::comandos::verificar_idempotencia_http(
        &srv,
        &pessoa,
        "POST",
        ROTA_TRANSCREVER,
        &chave,
        &hash,
    )? {
        drop(pedido);
        drop(vaga);
        return replay_transcricao(&srv, &ident, &cred, &cab, &pessoa, &recibo).await;
    }
    let idem = Idem {
        chave,
        corpo_sha256: hash,
        metodo: "POST",
        rota: ROTA_TRANSCREVER.to_owned(),
    };

    // Área (se houver): acesso real e glossário cumulativo pessoa → área → global (C5-37.3).
    let area = pedido.area.as_deref();
    let area_recibo = area.map(str::to_owned);
    let q = if area.is_some() {
        quem(&srv, &ident, &cred, &cab, area, false).await?
    } else {
        q0
    };
    conferir(&q.ctx, TipoOperacaoC5::Leitura, area.is_some())?;
    let glossario = q
        .nucleo
        .c5
        .resolver_glossario_cumulativo(&q.ctx, &pessoa, area)
        .await
        .map_err(erro_c5)?;
    let idioma = match pedido.idioma.clone() {
        Some(i) => i,
        None => {
            q.nucleo
                .c5
                .obter_config_ditado(true, None)
                .await
                .map_err(erro_c5)?
                .idioma_padrao
        }
    };

    let AudioRecebido {
        audio,
        mime,
        duracao_ms,
        ..
    } = pedido;
    let entrada = EntradaTranscricao {
        email: pessoa.clone(),
        audio: audio.to_vec(),
        mime,
        nome: None,
        idioma: Some(idioma.clone()),
        duracao_ms: duracao_ms.and_then(|d| i64::try_from(d).ok()),
    };
    // O corpo do pedido sai da memória aqui; a cópia vai para o motor e morre com o pedido dele.
    // A vaga de leitura vale até este ponto (leitura, hash e cópia do áudio).
    drop(audio);
    drop(vaga);

    let mut res = q
        .nucleo
        .ditado
        .transcrever(entrada)
        .await
        .map_err(erro_motor)?;
    let prazo = Instant::now() + ESPERA_EXTRA;
    while res.estado == EstadoFala::Transcrevendo && Instant::now() < prazo {
        tokio::time::sleep(INTERVALO_CONSULTA).await;
        let id = res.id.clone();
        res = q
            .nucleo
            .ditado
            .consultar(&pessoa, &id)
            .map_err(erro_motor)?;
    }
    match res.estado {
        EstadoFala::Pronto => {}
        EstadoFala::Transcrevendo => {
            return Err(ErroApi::novo(
                503,
                "ditado.tempo_esgotado",
                "A transcrição passou do prazo. Tente de novo.",
                true,
            ));
        }
        EstadoFala::Erro => return Err(indisponivel()),
    }
    let texto = res.texto.as_deref().unwrap_or_default().trim();
    if texto.is_empty() {
        return Err(sem_fala());
    }
    let dur_ms = res
        .duracao_ms
        .and_then(|d| u64::try_from(d).ok())
        .or(duracao_ms)
        .unwrap_or(0);
    let idioma_usado = res.idioma.as_deref().unwrap_or(idioma.as_str());
    // O motor de hoje roda no servidor (equivale ao local do caderno): o glossário entra como
    // substituição determinística pós-transcrição (C5-37.3).
    let pronta = montar_resposta_transcricao_ditado(
        &res.id,
        texto,
        &glossario,
        dur_ms,
        MotorDitadoEfetivo::Local,
        idioma_usado,
    );
    let recibo = json!({
        "ok": true,
        "recibo": true,
        "pedido_id": pronta.pedido_id,
        "area": area_recibo,
        "duracao_ms": pronta.duracao_ms,
        "motor_usado": pronta.motor_usado,
        "idioma": pronta.idioma,
    });
    crate::comandos::salvar_idempotencia_http(
        &srv,
        &pessoa,
        idem.metodo,
        &idem.rota,
        &idem.chave,
        &idem.corpo_sha256,
        StatusCode::OK.as_u16(),
        &recibo.to_string(),
    );
    Ok(resposta(StatusCode::OK, transcricao_json(&pronta)))
}

fn transcricao_json(pronta: &RespostaTranscricaoDitado) -> Value {
    json!({
        "ok": true,
        "pedido_id": pronta.pedido_id,
        "texto": pronta.texto,
        "duracao_ms": pronta.duracao_ms,
        "motor_usado": pronta.motor_usado,
        "idioma": pronta.idioma,
        "sinais_texto": pronta.sinais_texto,
    })
}

fn resultado_expirado() -> ErroApi {
    ErroApi::novo(
        410,
        "ditado.resultado_expirado",
        "O resultado desta transcrição não está mais guardado. Envie o áudio de novo com outra Idempotency-Key.",
        false,
    )
}

/// Replay de `POST /ditado/transcrever` (Z8, Q8): o recibo guardado não tem texto; o texto
/// vem do motor de hoje (memória, 10 min, só da mesma pessoa) com o glossário aplicado de novo
/// (um termo editado no meio entra no replay). Recibo antigo, de antes da Z8, com `texto`: o
/// texto guardado é ignorado do mesmo jeito.
async fn replay_transcricao(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    pessoa: &str,
    recibo: &str,
) -> Result<Response, ErroApi> {
    let r: Value = serde_json::from_str(recibo)
        .map_err(|_| ErroApi::interno("c5_ditado: recibo de idempotência ilegível"))?;
    let Some(pedido_id) = r.get("pedido_id").and_then(Value::as_str) else {
        return Err(resultado_expirado());
    };
    let area = r
        .get("area")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let q = quem(srv, ident, cred, cab, area, false).await?;
    conferir(&q.ctx, TipoOperacaoC5::Leitura, area.is_some())?;
    let Ok(res) = q.nucleo.ditado.consultar(pessoa, pedido_id) else {
        return Err(resultado_expirado());
    };
    // O resultado tem de ser o do pedido do recibo (Z8); divergiu → `410`.
    if res.id != pedido_id || res.estado != EstadoFala::Pronto {
        return Err(resultado_expirado());
    }
    // O motor da resposta é o que o recibo registrou, não um padrão; recibo sem ele → `410`.
    let Some(motor) = r
        .get("motor_usado")
        .cloned()
        .and_then(|v| serde_json::from_value::<MotorDitadoEfetivo>(v).ok())
    else {
        return Err(resultado_expirado());
    };
    let texto = res.texto.as_deref().unwrap_or_default().trim();
    if texto.is_empty() {
        return Err(resultado_expirado());
    }
    let glossario = q
        .nucleo
        .c5
        .resolver_glossario_cumulativo(&q.ctx, pessoa, area)
        .await
        .map_err(erro_c5)?;
    let idioma = r
        .get("idioma")
        .and_then(Value::as_str)
        .or(res.idioma.as_deref())
        .unwrap_or_default()
        .to_owned();
    let dur_ms = r.get("duracao_ms").and_then(Value::as_u64).unwrap_or(0);
    let pronta =
        montar_resposta_transcricao_ditado(pedido_id, texto, &glossario, dur_ms, motor, &idioma);
    Ok(resposta(StatusCode::OK, transcricao_json(&pronta)))
}

// ------------------------------------------------------------ aquecer (C5-36.2)

async fn aquecer(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    exigir_acao(&cab)?;
    let q = quem(&srv, &ident, &cred, &cab, None, true).await?;
    conferir(&q.ctx, TipoOperacaoC5::Mutacao, false)?;
    if !srv.cfg.cadernos.c5_ditado.ligado {
        return Err(indisponivel());
    }
    let disparou = q
        .nucleo
        .ditado
        .aquecer(&q.ator.pessoa)
        .await
        .map_err(erro_motor)?;
    if !disparou {
        return Ok(com_retry_after(
            ErroApi::novo(
                429,
                "ditado.aquecer_cooldown",
                "Aguarde 30 s antes de aquecer de novo.",
                true,
            ),
            DITADO_AQUECER_COOLDOWN_S,
        ));
    }
    Ok(resposta(
        StatusCode::ACCEPTED,
        json!({ "ok": true, "aquecendo": true }),
    ))
}

#[cfg(test)]
mod testes {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    const WEBM: &[u8] = &[0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x86, 0x81, 0x01];

    fn multipart(boundary: &str, partes: &[(&str, Option<&str>, &[u8])]) -> Bytes {
        let mut v = Vec::new();
        for (nome, tipo, dados) in partes {
            v.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            v.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{nome}\"").as_bytes(),
            );
            if *nome == "audio" {
                v.extend_from_slice(b"; filename=\"fala.webm\"");
            }
            v.extend_from_slice(b"\r\n");
            if let Some(t) = tipo {
                v.extend_from_slice(format!("Content-Type: {t}\r\n").as_bytes());
            }
            v.extend_from_slice(b"\r\n");
            v.extend_from_slice(dados);
            v.extend_from_slice(b"\r\n");
        }
        v.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        Bytes::from(v)
    }

    #[test]
    fn multipart_le_audio_e_campos() {
        let corpo = multipart(
            "xYz123",
            &[
                ("audio", Some("audio/webm;codecs=opus"), WEBM),
                ("idioma", None, &b"pt-BR"[..]),
                ("area", None, &b"trabalho"[..]),
            ],
        );
        let a = ler_pedido_audio(
            "multipart/form-data; boundary=xYz123",
            &corpo,
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(&a.audio[..], WEBM);
        assert_eq!(a.mime, "audio/webm;codecs=opus");
        assert_eq!(a.idioma.as_deref(), Some("pt-BR"));
        assert_eq!(a.area.as_deref(), Some("trabalho"));
        validar_audio(&a).unwrap();
    }

    #[test]
    fn hash_nao_depende_do_boundary() {
        let um = multipart("aaa", &[("audio", Some("audio/webm"), WEBM)]);
        let dois = multipart("bbbbbb", &[("audio", Some("audio/webm"), WEBM)]);
        let a = ler_multipart(&um, "aaa").unwrap();
        let b = ler_multipart(&dois, "bbbbbb").unwrap();
        assert_eq!(hash_pedido(&a), hash_pedido(&b));
    }

    #[test]
    fn multipart_sem_audio_ou_truncado_recusa() {
        let so_campo = multipart("b1", &[("idioma", None, &b"pt"[..])]);
        assert_eq!(ler_multipart(&so_campo, "b1").err().unwrap().status, 400);
        let truncado =
            Bytes::from_static(b"--b1\r\nContent-Disposition: form-data; name=\"audio\"");
        assert_eq!(ler_multipart(&truncado, "b1").err().unwrap().status, 400);
    }

    #[test]
    fn formato_divergente_da_415_e_curto_da_422() {
        let a = AudioRecebido {
            audio: Bytes::from_static(b"OggS\0\0\0\0"),
            mime: "audio/webm".to_owned(),
            idioma: None,
            area: None,
            duracao_ms: None,
        };
        assert_eq!(validar_audio(&a).err().unwrap().status, 415);
        let b = AudioRecebido {
            audio: Bytes::from_static(WEBM),
            mime: "audio/webm".to_owned(),
            idioma: None,
            area: None,
            duracao_ms: Some(200),
        };
        let e = validar_audio(&b).err().unwrap();
        assert_eq!((e.status, e.codigo.as_str()), (422, "ditado.sem_fala"));
    }

    #[test]
    fn corpo_que_nao_e_audio_da_415() {
        let e = ler_pedido_audio(
            "application/json",
            &Bytes::from_static(b"{}"),
            &HashMap::new(),
        )
        .err()
        .unwrap();
        assert_eq!(e.status, 415);
    }

    #[test]
    fn id_de_termo() {
        assert!(id_termo_valido("gls_0123456789abcdef0123456789abcdef"));
        assert!(!id_termo_valido("gls_0123456789ABCDEF0123456789abcdef"));
        assert!(!id_termo_valido("gls_../x"));
        assert!(!id_termo_valido(""));
    }

    const MIB15: usize = 15 * 1024 * 1024;

    /// Orçamento do KMP: menos de `2·n` passos sobre o trecho lido.
    fn dentro_do_orcamento(passos: u64, n: usize) -> bool {
        passos <= 2 * u64::try_from(n).unwrap()
    }

    #[test]
    fn busca_linear_com_corpo_so_de_cr() {
        let corpo = vec![b'\r'; MIB15];
        let sep = Agulha::nova(b"\r\n--fronteira");
        let (achou, passos) = sep.achar(&corpo, 0, corpo.len());
        assert!(achou.is_none());
        assert!(dentro_do_orcamento(passos, corpo.len()), "{passos}");
        // O parser inteiro recusa (400) o mesmo corpo, sem travar.
        let e = ler_multipart(&Bytes::from(corpo), "fronteira")
            .err()
            .unwrap();
        assert_eq!(e.codigo, "ditado.multipart_invalido");
    }

    #[test]
    fn busca_linear_com_boundary_que_quase_casa() {
        let boundary = "a".repeat(70);
        let mut quase = b"\r\n--".to_vec();
        quase.extend_from_slice(&[b'a'; 69]);
        quase.push(b'b');
        let mut conteudo = Vec::with_capacity(MIB15);
        while conteudo.len() + quase.len() <= MIB15 - 256 {
            conteudo.extend_from_slice(&quase);
        }
        let sep = Agulha::nova(format!("\r\n--{boundary}").as_bytes());
        let (achou, passos) = sep.achar(&conteudo, 0, conteudo.len());
        assert!(achou.is_none());
        assert!(dentro_do_orcamento(passos, conteudo.len()), "{passos}");

        // Corpo multipart com essa parte e sem fechar: 400 dentro do orçamento.
        let mut corpo = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"audio\"\r\nContent-Type: audio/webm\r\n\r\n"
        )
        .into_bytes();
        corpo.extend_from_slice(&conteudo);
        let e = ler_multipart(&Bytes::from(corpo), &boundary).err().unwrap();
        assert_eq!(e.status, 400);
    }

    #[test]
    fn busca_acha_no_comeco_no_meio_e_no_fim() {
        let ag = Agulha::nova(b"abab");
        assert_eq!(ag.achar(b"abab", 0, 4).0, Some(0));
        assert_eq!(ag.achar(b"aabababx", 0, 8).0, Some(1));
        assert_eq!(ag.achar(b"xxxabab", 0, 7).0, Some(3));
        assert_eq!(ag.achar(b"ababab", 1, 6).0, Some(2));
        assert_eq!(ag.achar(b"ababab", 0, 3).0, None);
        assert_eq!(Agulha::nova(b"").achar(b"x", 0, 1).0, None);
    }

    #[test]
    fn multipart_sem_boundary_valido_da_400_e_nao_415() {
        for ct in [
            "multipart/form-data",
            "multipart/form-data; boundary=",
            "multipart/form-data; boundary=\"\"",
            "multipart/form-data; boundary=a<b",
            "multipart/form-data; boundary=a; boundary=b",
        ] {
            let e = tipo_do_corpo(ct).err().unwrap();
            assert_eq!(
                (e.status, e.codigo.as_str()),
                (400, "ditado.multipart_invalido"),
                "{ct}"
            );
        }
        let longo = format!("multipart/form-data; boundary={}", "x".repeat(71));
        assert_eq!(tipo_do_corpo(&longo).err().unwrap().status, 400);
        assert_eq!(tipo_do_corpo("text/plain").err().unwrap().status, 415);
    }

    #[test]
    fn boundary_entre_aspas_com_ponto_e_virgula_nao_quebra() {
        let ct = "multipart/form-data; x=\"p;boundary=errado\"; boundary=\"certo:1 2\"";
        match tipo_do_corpo(ct).unwrap() {
            TipoCorpo::Multipart(b) => assert_eq!(b, "certo:1 2"),
            TipoCorpo::Audio(_) => panic!("devia ser multipart"),
        }
        // `;` não é `bchar`: dentro de aspas não quebra o split, e o valor é recusado inteiro.
        let e = tipo_do_corpo("multipart/form-data; boundary=\"a;b\"")
            .err()
            .unwrap();
        assert_eq!(e.status, 400);
    }

    #[test]
    fn campos_de_texto_repetidos_dao_400() {
        for campo in ["idioma", "area", "duracao_ms"] {
            let corpo = multipart(
                "b1",
                &[
                    ("audio", Some("audio/webm"), WEBM),
                    (campo, None, &b"1"[..]),
                    (campo, None, &b"2"[..]),
                ],
            );
            let e = ler_multipart(&corpo, "b1").err().unwrap();
            assert_eq!(
                (e.status, e.codigo.as_str()),
                (400, "ditado.multipart_invalido"),
                "{campo}"
            );
        }
    }

    #[test]
    fn vagas_de_leitura_tem_teto_por_servidor() {
        // Chaves de servidor fictícias (endereços que nenhum `Srv` real ocupa).
        let a = vaga_na_chave(1, 2);
        let b = vaga_na_chave(1, 2);
        assert!(a.is_some() && b.is_some());
        assert!(vaga_na_chave(1, 2).is_none());
        // Outro servidor tem as próprias vagas.
        assert!(vaga_na_chave(3, 2).is_some());
        drop(a);
        assert!(vaga_na_chave(1, 2).is_some());
    }
}
