//! I-2i: C5 versões (diff, restaurar), prévia de Office e sincronização da área.
//!
//! **Esqueleto da fatia zero (I-2·0).** Toda rota abaixo já existe e responde
//! `501 servidor.nao_ligado` (as que exigem login, só depois de autenticar: sem credencial,
//! `401 acesso.nao_autenticado`). A fatia I-2i só preenche este arquivo (PLANO-I2 §3.3):
//! troca `nao_ligado`/`nao_ligado_publico` pelo handler, sem acrescentar nem tirar caminho;
//! o conjunto (método, caminho) de `rotas()` tem que continuar igual a `ROTAS`.
//! Configuração só em `ConfigC5Versoes` (`[cadernos.c5_versoes]` no TOML), com `#[serde(default)]` em todo campo.
//! Repositório só por `nucleo.cN` (aberto em `nucleo_estado.rs`), nunca `aplicar_esquema_*`.
//!
//! Dona também de `arquivos.rs` (mutações pela idempotência do C5). `manutencao`:
//! `reconciliar_rodadas_sync_orfas`, `limpar_estados_previa_expirados`. `/api/v1/arquivos/citaveis`
//! fica para a I-3 (P11).
//!
//! ## O que a I-2i ligou
//!
//! - `GET .../versoes/{sha}/diff`: `arquivos::versao_diff` (git só leitura, confinado, no
//!   `git-leitor-worker` que o `GET /versoes` já usa; teto de 1 MiB; caminhos conferidos contra PS-A6).
//! - `GET .../office/previa`: `arquivos::office_previa` (CSV/TSV pelo parser literal do C5, até
//!   4 MiB). Office binário: `501` (não há conversão em sandbox, C5-16.2).
//! - `GET .../versoes/sincronizacao`: `RepositorioC5::obter_sync_config`; a resposta nunca leva
//!   `cofre_ref`, `rodada_token` nem credencial (a URL sai sem `userinfo`, `query` e fragmento).
//! - `PUT .../sincronizacao` e `POST .../sincronizacao/pausar` (Z8, N4/N9): administrador +
//!   Nível 3 (`i2_comum::exigir_nivel3`; `salvar_sync_config` e `alternar_pausa_sync` exigem
//!   `Nivel3Administrativa`), por `com_idempotencia`. Ações `versoes.sincronizacao.salvar` e
//!   `versoes.sincronizacao.pausar`; `alvo` = corpo sem `desafio_id`, mais `area`. Só gravam a
//!   config (nenhum git, nenhum remoto).
//! - `POST .../versoes/restaurar`: só as checagens; depois, `501 servidor.nao_ligado` com
//!   `detalhes.motivo = executor_ausente`.
//! - `POST.../sincronizar`: dispara rodada `orq-envio` via
//!   `nucleo_nuvem_arquivos::github::executar_orq_envio` sob CAS (`iniciar_rodada_sync_cas` →
//!   `202 Accepted { ok, execucao_id, estado }`) e `com_idempotencia`, resolvendo o token no Cofre
//!   sem expor `rodada_token` nem credenciais e fechando sempre via `finalizar_rodada_sync`.
//!
//! ## Assinaturas usadas (conferidas por leitura, sem compilar)
//!
//! - `RepositorioC5::obter_sync_config(&self, area_id: &str) -> Result<Option<SyncConfigPersistida>, ErroC5>`
//!   (`crates/arquivos-eventos/src/c5/repositorio.rs:5892`);
//! - `RepositorioC5::reconciliar_rodadas_sync_orfas(&self, agora_s: i64, timeout_orfa_s: i64)
//!   -> Result<Vec<(SyncConfigPersistida, bool)>, ErroC5>` (`:6471`);
//! - `RepositorioC5::limpar_estados_previa_expirados(&self, agora_s: i64) -> Result<u64, ErroC5>` (`:5754`);
//! - `TIMEOUT_RODADA_SYNC_ORFA_PADRAO_S: i64` (`:103`); `SyncConfigPersistida` (`:2669`);
//! - `versoes::{ConfigSyncArea, ModoIntegracaoSync, validar_config_sync_area}` (`c5/versoes.rs:2289-2432`);
//! - `i2_comum::{erro_c5, erro_nao_ligado, exigir_acao, exigir_admin_pessoa, exigir_chave_idempotencia, json_corpo}`;
//! - `arquivos::{autorizar_area_versoes, conferir_restaurar, sha_versao_valido, versao_diff, office_previa}`.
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
//! | GET | `/api/v1/areas/{area}/arquivos/versoes/{sha}/diff` | login | C5-04, S-22 | ?caminho=<rel> (sha ^[0-9a-f]{7,40}$) → { ok, sha, estado: "alterado"/"criado"/"apagado"/"binario", diff, sinais_texto }. 400, 403, 404. | C5:270 |
//! | POST | `/api/v1/areas/{area}/arquivos/versoes/restaurar` | login | C5-04 (escrita), Idempotency-Key, Nível 3 se PS-A7 | { caminho, sha, etag_base? } → 200 { ok, caminho, etag, nova_versao_sha }. 400, 403, 404, 409. | C5:271 |
//! | GET | `/api/v1/areas/{area}/arquivos/office/previa` | login | C5-04, PS-A5, C5-16 | ?caminho=<rel>&aba=&pagina=1 → JSON estruturado (planilha/CSV) ou metadados de PDF rasterizado. 403, 404, 413, 422, 429, 501. | C5:202 |
//! | GET | `/api/v1/areas/{area}/versoes/sincronizacao` | login | C5-04, S-22 | Devolve { ok, habilitado, pausado, estado, remoto_seguro, ramo, intervalo_min, ultimo_sync_em, ultimo_commit, motivo_erro?, nada_perdido: true }. 403. | C5:272 |
//! | PUT | `/api/v1/areas/{area}/versoes/sincronizacao` | login | administrador + tipo_ator == pessoa + Nível 3, Idempotency-Key | { habilitado, pausado?, remoto_url, ramo, intervalo_min, cofre_ref, etag_base } → 200. Valida https:// + R12; recusa credencial embutida na URL (400). | C5:273 |
//! | POST | `/api/v1/areas/{area}/versoes/sincronizacao/pausar` | login | administrador + tipo_ator == pessoa, Idempotency-Key | { pausado: bool } → 200 { ok, pausado }. 403. | C5:275 |
//! | POST | `/api/v1/areas/{area}/versoes/sincronizar` | login | C5-04 (quem pode sincronizar), Idempotency-Key | Dispara rodada orq-envio (rate limit 1/15 s). 202 { ok, execucao_id } ou 409 (já rodando) / 429. | C5:274 |

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use nucleo_arquivos_eventos::c5::arquivos_e_previas::{
    ContextoAutorizacaoC5, EscopoAcessoConta, EscopoAparelho, FetchSite, PapelArea,
};
use nucleo_arquivos_eventos::c5::repositorio::{
    SyncConfigPersistida, TIMEOUT_RODADA_SYNC_ORFA_PADRAO_S,
};
use nucleo_arquivos_eventos::c5::versoes::{
    ConfigSyncArea, EstadoSync, ModoIntegracaoSync, validar_config_sync_area,
};
use nucleo_arquivos_eventos::c5::{PapelConta, TipoAtor as TipoAtorC5};
use nucleo_fundacao::Recusa;
use nucleo_nuvem_arquivos::github::ModoIntegracaoOrqEnvio;
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::i2_comum::{
    com_idempotencia, erro_c5, erro_nao_ligado, exigir_acao, exigir_admin_pessoa,
    exigir_chave_idempotencia, exigir_nivel3, json_corpo,
};
use crate::nucleo::NucleoDominio;
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, util};

/// Rotas `/api/v1` desta fatia (método, caminho), na mesma ordem do bloco I-2i de `api_v1::ROTAS`.
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/areas/{area}/arquivos/versoes/{sha}/diff"),
    ("POST", "/api/v1/areas/{area}/arquivos/versoes/restaurar"),
    ("GET", "/api/v1/areas/{area}/arquivos/office/previa"),
    ("GET", "/api/v1/areas/{area}/versoes/sincronizacao"),
    ("PUT", "/api/v1/areas/{area}/versoes/sincronizacao"),
    ("POST", "/api/v1/areas/{area}/versoes/sincronizacao/pausar"),
    ("POST", "/api/v1/areas/{area}/versoes/sincronizar"),
];

/// Subconjunto de [`ROTAS`] em que o filtro não exige login (a fatia autentica por conta própria).
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[];

/// Sub-roteador da fatia, juntado em `api_v1::rotas()`.
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route(
            "/api/v1/areas/{area}/arquivos/versoes/{sha}/diff",
            get(diff_versao),
        )
        .route(
            "/api/v1/areas/{area}/arquivos/versoes/restaurar",
            post(restaurar_versao),
        )
        .route(
            "/api/v1/areas/{area}/arquivos/office/previa",
            get(previa_office),
        )
        .route(
            "/api/v1/areas/{area}/versoes/sincronizacao",
            get(ler_sincronizacao).put(salvar_sincronizacao),
        )
        .route(
            "/api/v1/areas/{area}/versoes/sincronizacao/pausar",
            post(pausar_sincronizacao),
        )
        .route(
            "/api/v1/areas/{area}/versoes/sincronizar",
            post(sincronizar),
        )
}

/// Configuração da fatia (`[cadernos.c5_versoes]`). A I-2i não precisou de opção.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigC5Versoes {}

impl ConfigC5Versoes {
    /// Conferência na subida (`Config::conferir`). Nada a conferir.
    pub fn conferir(&self) -> Result<(), String> {
        Ok(())
    }
}

/// Chamada uma vez, na primeira volta do laço `i2_manutencao`. Nada a fazer na subida: as rodadas
/// de sync presas em `rodando` são reconciliadas pela [`manutencao`] (o C5 só toma rodada órfã
/// depois de `TIMEOUT_RODADA_SYNC_ORFA_PADRAO_S`).
pub(crate) async fn ao_subir(_srv: &Srv, _nucleo: &NucleoDominio) -> Result<(), Recusa> {
    Ok(())
}

/// Chamada a cada 30 s pelo laço `i2_manutencao`, com prazo de 10 s: reconcilia rodadas de sync
/// órfãs (o aviso deduplicado vai ao outbox do C5 dentro da mesma transação; o dreno é da fatia Z)
/// e apaga estados de prévia isolada vencidos. Erro vira registro só com o código.
pub(crate) async fn manutencao(
    _srv: &Srv,
    nucleo: &NucleoDominio,
    agora_ms: i64,
) -> Vec<(String, u64)> {
    let agora_s = agora_ms.div_euclid(1000);
    let mut contagens = Vec::new();
    match nucleo
        .c5
        .reconciliar_rodadas_sync_orfas(agora_s, TIMEOUT_RODADA_SYNC_ORFA_PADRAO_S)
        .await
    {
        Ok(v) => contagens.push((
            "c5_versoes.sync_orfas_reconciliadas".to_owned(),
            u64::try_from(v.len()).unwrap_or(u64::MAX),
        )),
        Err(e) => util::registrar(&format!(
            "i2i: reconciliar_rodadas_sync_orfas falhou ({})",
            e.codigo
        )),
    }
    match nucleo.c5.limpar_estados_previa_expirados(agora_s).await {
        Ok(n) => contagens.push(("c5_versoes.estados_previa_expirados".to_owned(), n)),
        Err(e) => util::registrar(&format!(
            "i2i: limpar_estados_previa_expirados falhou ({})",
            e.codigo
        )),
    }
    contagens
}

// ------------------------------------------------------------ peças locais

fn responder(r: Result<Response, ErroApi>) -> Response {
    match r {
        Ok(resp) => resp,
        Err(e) => e.into_response(),
    }
}

/// `501 servidor.nao_ligado` depois das checagens, com o porquê em `detalhes.motivo`
/// (`executor_ausente`).
fn nao_ligado_por(motivo: &str) -> ErroApi {
    erro_nao_ligado().com_detalhes(json!({ "motivo": motivo }))
}

/// `etag_base` opcional: no máximo 256 caracteres, sem controle.
fn conferir_etag_base(etag: Option<&str>) -> Result<(), ErroApi> {
    match etag {
        Some(e) if e.chars().count() > 256 || e.chars().any(char::is_control) => Err(
            ErroApi::novo(400, "contrato.campo_invalido", "etag_base inválida.", false),
        ),
        _ => Ok(()),
    }
}

/// URL do remoto para exibir: só `https://host/caminho`, sem `userinfo`, `query` nem fragmento
/// (a 049 já recusa `@` em `remoto_url`; aqui é a segunda trava, para nunca devolver credencial).
fn remoto_seguro(url: &str) -> Option<String> {
    let resto = url.trim().strip_prefix("https://")?;
    let fim = resto.find(['?', '#']).unwrap_or(resto.len());
    let resto = resto.get(..fim)?;
    let (autoridade, caminho) = match resto.find('/') {
        Some(i) => (resto.get(..i)?, resto.get(i..)?),
        None => (resto, ""),
    };
    let host = autoridade.rsplit('@').next().unwrap_or("");
    if host.is_empty() || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    Some(format!("https://{host}{caminho}"))
}

/// Visão pública de `versoes_sync_config` (C5:272). Nunca leva `cofre_ref` nem `rodada_token`.
fn visao_sync(cfg: Option<&SyncConfigPersistida>) -> Value {
    let Some(c) = cfg else {
        let padrao = ConfigSyncArea::default();
        return json!({
            "ok": true,
            "habilitado": false,
            "pausado": false,
            "estado": "inativo",
            "remoto_seguro": Value::Null,
            "ramo": padrao.ramo,
            "intervalo_min": padrao.intervalo_min,
            "ultimo_sync_em": Value::Null,
            "ultimo_commit": Value::Null,
            "etag": Value::Null,
            "nada_perdido": true,
        });
    };
    let mut v = json!({
        "ok": true,
        "habilitado": c.config.habilitado,
        "pausado": c.config.pausado,
        "estado": serde_json::to_value(c.estado).unwrap_or(Value::Null),
        "remoto_seguro": remoto_seguro(&c.config.remoto_url),
        "ramo": c.config.ramo,
        "intervalo_min": c.config.intervalo_min,
        "ultimo_sync_em": c.ultimo_sync_em,
        "ultimo_commit": c.ultimo_commit,
        "etag": c.etag,
        "nada_perdido": true,
    });
    if let Some(m) = &c.ultimo_erro_motivo {
        v["motivo_erro"] = json!(m);
    }
    v
}

// ------------------------------------------------------------ versões

/// `GET /api/v1/areas/{area}/arquivos/versoes/{sha}/diff?caminho=<rel>` (C5:270).
async fn diff_versao(
    State(srv): State<Arc<Srv>>,
    AxumPath((area, sha)): AxumPath<(String, String)>,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
) -> Response {
    responder(crate::arquivos::versao_diff(&srv, &area, &sha, &uri, &ident).await)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoRestaurar {
    caminho: String,
    sha: String,
    #[serde(default)]
    etag_base: Option<String>,
}

/// `POST /api/v1/areas/{area}/arquivos/versoes/restaurar` (C5:271): checagens e `501`.
async fn restaurar_versao(
    State(srv): State<Arc<Srv>>,
    AxumPath(area): AxumPath<String>,
    Extension(ident): Extension<Identidade>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(restaurar_interno(&srv, &area, &ident, &cab, &corpo).await)
}

async fn restaurar_interno(
    srv: &Srv,
    area: &str,
    ident: &Identidade,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    exigir_acao(cab)?;
    exigir_chave_idempotencia(cab)?;
    let ent: CorpoRestaurar = json_corpo(corpo)?;
    if !crate::arquivos::sha_versao_valido(ent.sha.trim()) {
        return Err(ErroApi::novo(
            400,
            "versoes.sha_invalido",
            "sha deve ter de 7 a 40 caracteres hexadecimais minúsculos.",
            false,
        ));
    }
    conferir_etag_base(ent.etag_base.as_deref())?;
    let execucao_automatica =
        crate::arquivos::conferir_restaurar(srv, ident, area, &ent.caminho).await?;
    // O C5 não tem função de restauração nem executor de git de escrita; a rota não roda git.
    // Arquivo de execução automática (PS-A7) vai pedir Nível 3 (C5:271) quando houver executor;
    // a prova não é pedida agora para não queimar uma confirmação numa ação que não roda.
    if execucao_automatica {
        return Err(erro_nao_ligado().com_detalhes(json!({
            "motivo": "executor_ausente",
            "prova_exigida": "nivel3_admin",
        })));
    }
    Err(nao_ligado_por("executor_ausente"))
}

/// `GET /api/v1/areas/{area}/arquivos/office/previa?caminho=<rel>&aba=&pagina=1` (C5:202).
async fn previa_office(
    State(srv): State<Arc<Srv>>,
    AxumPath(area): AxumPath<String>,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
) -> Response {
    responder(crate::arquivos::office_previa(&srv, &area, &uri, &ident).await)
}

// ------------------------------------------------------------ sincronização

/// `GET /api/v1/areas/{area}/versoes/sincronizacao` (C5:272): membro da área com acesso a arquivos.
async fn ler_sincronizacao(
    State(srv): State<Arc<Srv>>,
    AxumPath(area): AxumPath<String>,
    Extension(ident): Extension<Identidade>,
) -> Response {
    responder(ler_sincronizacao_interno(&srv, &area, &ident).await)
}

async fn ler_sincronizacao_interno(
    srv: &Srv,
    area: &str,
    ident: &Identidade,
) -> Result<Response, ErroApi> {
    let (_ator, area_id) = crate::arquivos::autorizar_area_versoes(srv, ident, area, false).await?;
    let Some(nucleo) = srv.nucleo() else {
        return Err(ErroApi::novo(
            503,
            "servidor.indisponivel",
            "Domínio do núcleo indisponível.",
            true,
        ));
    };
    let cfg = nucleo
        .c5
        .obter_sync_config(&area_id)
        .await
        .map_err(erro_c5)?;
    Ok((StatusCode::OK, axum::Json(visao_sync(cfg.as_ref()))).into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoSync {
    habilitado: bool,
    #[serde(default)]
    pausado: bool,
    #[serde(default)]
    remoto_url: String,
    ramo: String,
    #[serde(default = "intervalo_padrao")]
    intervalo_min: u32,
    #[serde(default)]
    modo_integracao: ModoIntegracaoSync,
    #[serde(default)]
    cofre_ref: Option<String>,
    #[serde(default)]
    etag_base: Option<String>,
    #[serde(default)]
    desafio_id: Option<String>,
}

fn intervalo_padrao() -> u32 {
    ConfigSyncArea::default().intervalo_min
}

// ------------------------------------------------------------ Nível 3 (Z8, N4/N9)

/// Códigos das confirmações de Nível 3 (`auth_desafios.acao_codigo`).
const ACAO_SYNC_SALVAR: &str = "versoes.sincronizacao.salvar";
const ACAO_SYNC_PAUSAR: &str = "versoes.sincronizacao.pausar";

/// Contexto `C5-04` de quem já passou por `exigir_admin_pessoa` e `autorizar_area_versoes`
/// (escrita, área ativa): administrador pessoa, escopo `completo` (o `autorizar_arquivos` recusa
/// o resto), aparelho pelo token (sem token, `admin`, como nos outros módulos do C5). O Nível 3
/// só liga depois de `exigir_nivel3` aceitar.
fn ctx_admin_area(
    cred: &Credencial,
    cab: &HeaderMap,
    papel_area: &str,
) -> Result<ContextoAutorizacaoC5, ErroApi> {
    let escopo_aparelho = match cred.escopo_aparelho.as_deref() {
        Some("leitura") => EscopoAparelho::Leitura,
        Some("operacao") => EscopoAparelho::Operacao,
        Some("admin") | None => EscopoAparelho::Admin,
        Some(_) => return Err(ErroApi::proibido("Escopo de aparelho inválido.")),
    };
    Ok(ContextoAutorizacaoC5 {
        autenticado: true,
        cookie_legado_ou_auxiliar: false,
        parametro_proibido_na_query: false,
        autenticado_por_cookie: cred.modo == "cookie",
        origem_nativa_com_cookie: false,
        // O filtro (`conferir_origem`) já exigiu `Origin` da lista nas mutações.
        origem_valida: true,
        fetch_site: FetchSite::parsear_cabecalho(
            cab.get("sec-fetch-site").and_then(|v| v.to_str().ok()),
        ),
        tipo_ator: TipoAtorC5::Pessoa,
        papel_conta: PapelConta::Administrador,
        escopo_acesso: EscopoAcessoConta::Completo,
        escopo_aparelho,
        nivel3_confirmado: false,
        // O papel real na área (de `autorizar_ativa`), nunca um papel fixo.
        papel_area: Some(match papel_area {
            "administrador" => PapelArea::Administrador,
            "operador" => PapelArea::Operador,
            _ => PapelArea::SomenteLeitura,
        }),
        // `autorizar_ativa` já recusou área arquivada (`409`): aqui ela é ativa de fato.
        area_arquivada: false,
        autorizado_no_s22: true,
    })
}

/// Z8: configurar ou pausar a sincronização da área (remoto, ramo, cofre) pede,
/// além do administrador de conta com Nível 3 (C5:273/275, "administrador"), o papel
/// `administrador` **na área**. O caderno não diz que o admin de conta dispensa o papel da área;
/// ficamos com a leitura mais estrita (PS-C1 + C5:273). Operador ou somente leitura: `403`.
fn exigir_admin_da_area(papel: &str) -> Result<(), ErroApi> {
    if papel == "administrador" {
        return Ok(());
    }
    Err(ErroApi::novo(
        403,
        "area.requer_administrador",
        "Configurar a sincronização exige papel de administrador na área.",
        false,
    ))
}

/// `alvo` da prova (convenção do C3 admin): o corpo enviado sem `desafio_id`, mais a área do
/// caminho em `area`. A tela cria o desafio com o mesmo objeto.
fn alvo_corpo_area(corpo: &Bytes, area_id: &str) -> Value {
    let mut m = match serde_json::from_slice::<Value>(corpo) {
        Ok(Value::Object(m)) => m,
        _ => serde_json::Map::new(),
    };
    m.remove("desafio_id");
    m.insert("area".to_owned(), Value::String(area_id.to_owned()));
    Value::Object(m)
}

fn dominio(srv: &Srv) -> Result<&Arc<NucleoDominio>, ErroApi> {
    srv.nucleo().ok_or_else(|| {
        ErroApi::novo(
            503,
            "servidor.indisponivel",
            "Domínio do núcleo indisponível.",
            true,
        )
    })
}

/// `PUT /api/v1/areas/{area}/versoes/sincronizacao` (C5:273): administrador + Nível 3 (N9:
/// vale o mais estrito entre caderno e C5). Prova `versoes.sincronizacao.salvar`, `alvo` = corpo
/// sem `desafio_id` + `area`. Não roda git nem fala com o remoto: só grava a config.
async fn salvar_sincronizacao(
    State(srv): State<Arc<Srv>>,
    AxumPath(area): AxumPath<String>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(salvar_sincronizacao_interno(&srv, &area, &ident, &cred, &cab, &corpo).await)
}

async fn salvar_sincronizacao_interno(
    srv: &Srv,
    area: &str,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    exigir_admin_pessoa(srv, ident)?;
    exigir_acao(cab)?;
    let chave = exigir_chave_idempotencia(cab)?;
    let ent: CorpoSync = json_corpo(corpo)?;
    conferir_etag_base(ent.etag_base.as_deref())?;
    let config = ConfigSyncArea {
        habilitado: ent.habilitado,
        pausado: ent.pausado,
        remoto_url: ent.remoto_url,
        ramo: ent.ramo,
        intervalo_min: ent.intervalo_min,
        modo_integracao: ent.modo_integracao,
        cofre_ref: ent.cofre_ref,
    };
    // R12 + https:// + credencial embutida na URL → 400 (as mensagens do C5 não ecoam a URL).
    validar_config_sync_area(&config).map_err(erro_c5)?;
    let (ator, area_id, papel) =
        crate::arquivos::autorizar_area_versoes_com_papel(srv, ident, area, true).await?;
    exigir_admin_da_area(&papel)?;
    let nucleo = dominio(srv)?;
    let ctx = ctx_admin_area(cred, cab, &papel)?;
    let alvo = alvo_corpo_area(corpo, &area_id);
    let rota = format!("/api/v1/areas/{area_id}/versoes/sincronizacao");
    // `remoto_url` com credencial já foi recusada acima; o corpo não tem segredo.
    let resumo = util::sha256_hex(corpo);
    let desafio_id = ent.desafio_id;
    let etag_base = ent.etag_base;
    let pessoa = ator.pessoa.clone();
    com_idempotencia(srv, &pessoa, "PUT", &rota, &chave, &resumo, || async move {
        let mut ctx = ctx;
        provar_nivel3(
            srv,
            nucleo,
            &ator,
            cred,
            ACAO_SYNC_SALVAR,
            &alvo,
            desafio_id.as_deref(),
        )
        .await?;
        ctx.nivel3_confirmado = true;
        let salvo = nucleo
            .c5
            .salvar_sync_config(
                &ctx,
                &area_id,
                &config,
                etag_base.as_deref(),
                util::agora_unix(),
            )
            .await
            .map_err(erro_c5)?;
        Ok((StatusCode::OK, axum::Json(visao_sync(Some(&salvo)))).into_response())
    })
    .await
}

async fn provar_nivel3(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    cred: &Credencial,
    acao: &str,
    alvo: &Value,
    desafio_id: Option<&str>,
) -> Result<(), ErroApi> {
    exigir_nivel3(srv, nucleo, ator, cred, acao, alvo, desafio_id)
        .await
        .map(|_| ())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPausar {
    pausado: bool,
    #[serde(default)]
    desafio_id: Option<String>,
}

/// `POST /api/v1/areas/{area}/versoes/sincronizacao/pausar` (C5:275). A tabela do caderno pede
/// administrador + pessoa; `alternar_pausa_sync` (C5-46:L899) exige `Nivel3Administrativa`, e
/// vale o mais estrito (N9). Prova `versoes.sincronizacao.pausar`, `alvo` `{ pausado, area }`.
async fn pausar_sincronizacao(
    State(srv): State<Arc<Srv>>,
    AxumPath(area): AxumPath<String>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(pausar_interno(&srv, &area, &ident, &cred, &cab, &corpo).await)
}

async fn pausar_interno(
    srv: &Srv,
    area: &str,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    exigir_admin_pessoa(srv, ident)?;
    exigir_acao(cab)?;
    let chave = exigir_chave_idempotencia(cab)?;
    let ent: CorpoPausar = json_corpo(corpo)?;
    let (ator, area_id, papel) =
        crate::arquivos::autorizar_area_versoes_com_papel(srv, ident, area, true).await?;
    exigir_admin_da_area(&papel)?;
    let nucleo = dominio(srv)?;
    let ctx = ctx_admin_area(cred, cab, &papel)?;
    let alvo = alvo_corpo_area(corpo, &area_id);
    let rota = format!("/api/v1/areas/{area_id}/versoes/sincronizacao/pausar");
    let resumo = util::sha256_hex(corpo);
    let desafio_id = ent.desafio_id;
    let pausado = ent.pausado;
    let pessoa = ator.pessoa.clone();
    com_idempotencia(
        srv,
        &pessoa,
        "POST",
        &rota,
        &chave,
        &resumo,
        || async move {
            let mut ctx = ctx;
            provar_nivel3(
                srv,
                nucleo,
                &ator,
                cred,
                ACAO_SYNC_PAUSAR,
                &alvo,
                desafio_id.as_deref(),
            )
            .await?;
            ctx.nivel3_confirmado = true;
            let salvo = nucleo
                .c5
                .alternar_pausa_sync(&ctx, &area_id, pausado, util::agora_unix())
                .await
                .map_err(erro_c5)?;
            Ok((StatusCode::OK, axum::Json(visao_sync(Some(&salvo)))).into_response())
        },
    )
    .await
}

/// `POST /api/v1/areas/{area}/versoes/sincronizar` (C5:274):
/// inicia rodada `orq-envio` com CAS exclusivo + idempotência e devolve `202 Accepted`.
async fn sincronizar(
    State(srv): State<Arc<Srv>>,
    AxumPath(area): AxumPath<String>,
    Extension(ident): Extension<Identidade>,
    cab: HeaderMap,
) -> Response {
    responder(sincronizar_interno(&srv, &area, &ident, &cab).await)
}

async fn sincronizar_interno(
    srv: &Srv,
    area: &str,
    ident: &Identidade,
    cab: &HeaderMap,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    exigir_acao(cab)?;
    let chave = exigir_chave_idempotencia(cab)?;
    let (ator, area_id) = crate::arquivos::autorizar_area_versoes(srv, ident, area, true).await?;
    let Some(nucleo) = srv.nucleo() else {
        return Err(ErroApi::novo(
            503,
            "servidor.indisponivel",
            "Domínio do núcleo indisponível.",
            true,
        ));
    };
    let rota = format!("/api/v1/areas/{area_id}/versoes/sincronizar");
    let resumo = util::sha256_hex(b"");
    let pessoa = ator.pessoa.clone();
    let eh_admin = ator.admin();
    let nucleo_arc = Arc::clone(nucleo);
    com_idempotencia(
        srv,
        &pessoa,
        "POST",
        &rota,
        &chave,
        &resumo,
        || async move {
            // Valida pré-condições, esquema de cofre_ref, pasta da área e entropia ANTES de
            // adquirir o lock CAS em `versoes_sync_config` (nunca deixa rodada órfã em `rodando`).
            let cfg_prev = nucleo_arc
                .c5
                .obter_sync_config(&area_id)
                .await
                .map_err(erro_c5)?
                .ok_or_else(|| {
                    ErroApi::novo(
                        404,
                        "versoes.sync_nao_configurado",
                        "Sincronização remota não configurada para esta área.",
                        false,
                    )
                })?;
            if !cfg_prev.config.habilitado {
                return Err(ErroApi::novo(
                    409,
                    "versoes.sync_inativo",
                    "Sincronização remota está desabilitada nesta área.",
                    false,
                ));
            }
            if cfg_prev.config.pausado {
                return Err(ErroApi::novo(
                    409,
                    "versoes.sync_pausado",
                    "Sincronização remota está pausada nesta área.",
                    false,
                ));
            }
            validar_cofre_ref_suportada_sync(cfg_prev.config.cofre_ref.as_deref())?;

            let raiz = nucleo_arc
                .areas_srv
                .caminho_area_sync(&area_id)
                .map(std::path::PathBuf::from)
                .filter(|p| p.is_dir())
                .ok_or_else(|| {
                    ErroApi::novo(
                        404,
                        "recurso.nao_encontrado",
                        "Pasta da área ausente.",
                        false,
                    )
                })?;
            let execucao_id = nucleo_nuvem_arquivos::dominio::gerar_id_opaco("sync")
                .map_err(|e| ErroApi::interno(&e.mensagem))?;

            let agora_s = util::agora_unix();
            let iniciada = nucleo_arc
                .c5
                .iniciar_rodada_sync_cas(&area_id, agora_s)
                .await
                .map_err(erro_c5)?;
            let Some(rodada_token) = iniciada.rodada_token.clone() else {
                return Err(ErroApi::interno("iniciar_rodada_sync_cas sem rodada_token"));
            };

            let cfg_sync = iniciada.config.clone();
            let nucleo_bg = Arc::clone(&nucleo_arc);
            let area_bg = area_id.clone();
            let pessoa_bg = ator.pessoa.clone();
            tokio::spawn(async move {
                let tok_opt: Option<Zeroizing<String>> = match resolver_token_sync_area(
                    &nucleo_bg,
                    &area_bg,
                    &pessoa_bg,
                    eh_admin,
                    cfg_sync.cofre_ref.as_deref(),
                )
                .await
                {
                    Ok(t) => t,
                    Err(motivo) => {
                        let _ = nucleo_bg
                            .c5
                            .finalizar_rodada_sync(
                                &area_bg,
                                &rodada_token,
                                EstadoSync::PausadoErro,
                                None,
                                Some(&motivo),
                                util::agora_unix(),
                            )
                            .await;
                        return;
                    }
                };

                let modo_git = match cfg_sync.modo_integracao {
                    ModoIntegracaoSync::FfOnly => ModoIntegracaoOrqEnvio::FfOnly,
                    ModoIntegracaoSync::Rebase => ModoIntegracaoOrqEnvio::Rebase,
                };
                let res = nucleo_nuvem_arquivos::github::executar_orq_envio_com_modo(
                    &raiz,
                    &cfg_sync.remoto_url,
                    &cfg_sync.ramo,
                    tok_opt.as_deref().map(String::as_str),
                    modo_git,
                    util::agora_unix(),
                )
                .await;

                match res {
                    Ok(ok) => {
                        let _ = nucleo_bg
                            .c5
                            .finalizar_rodada_sync(
                                &area_bg,
                                &rodada_token,
                                EstadoSync::Ok,
                                ok.commit_sha.as_deref(),
                                None,
                                util::agora_unix(),
                            )
                            .await;
                    }
                    Err(e) => {
                        let estado_erro = if e.mensagem.starts_with("travado:")
                            || e.mensagem.contains("estado intermediário")
                        {
                            EstadoSync::Travado
                        } else {
                            EstadoSync::PausadoErro
                        };
                        let _ = nucleo_bg
                            .c5
                            .finalizar_rodada_sync(
                                &area_bg,
                                &rodada_token,
                                estado_erro,
                                None,
                                Some(&e.mensagem),
                                util::agora_unix(),
                            )
                            .await;
                    }
                }
            });

            Ok((
                StatusCode::ACCEPTED,
                axum::Json(json!({
                    "ok": true,
                    "execucao_id": execucao_id,
                    "estado": "rodando",
                })),
            )
                .into_response())
        },
    )
    .await
}

/// Garante que `cofre_ref` não seja silenciosamente descartada quando usa provedor externo
/// ainda não ligado (`pass://` ou `op://`), devolvendo `501 servidor.nao_ligado`.
fn validar_cofre_ref_suportada_sync(cofre_ref: Option<&str>) -> Result<(), ErroApi> {
    let Some(cr) = cofre_ref.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    if cr.starts_with("pass://") || cr.starts_with("op://") {
        return Err(ErroApi::novo(
            501,
            "servidor.nao_ligado",
            "Cofres externos (pass://, op://) ainda não estão ligados para sincronização; use cofre://<nome>.",
            false,
        )
        .com_detalhes(json!({ "motivo": "cofre_externo_nao_ligado" })));
    }
    match cr.strip_prefix("cofre://").map(str::trim) {
        Some(nome) if !nome.is_empty() => Ok(()),
        _ => Err(ErroApi::invalido(
            "Referência de cofre inválida para sincronização; use cofre://<nome>.",
        )),
    }
}

/// Resolve o token configurado em `versoes_sync_config.cofre_ref` no contexto da área (evitando
/// falha 403/404 quando operador/membro dispara sync com PAT guardado em cofre restrito e evitando
/// que chave pessoal de um membro sobreponha a credencial configurada pelo administrador).
async fn resolver_token_sync_area(
    nucleo: &NucleoDominio,
    area_id: &str,
    pessoa_chamador: &str,
    eh_admin: bool,
    cofre_ref: Option<&str>,
) -> Result<Option<Zeroizing<String>>, String> {
    let Some(cr) = cofre_ref.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if cr.starts_with("pass://") || cr.starts_with("op://") {
        return Err(
            "Cofres externos (pass://, op://) ainda não estão ligados para sincronização; use cofre://<nome>."
                .to_owned(),
        );
    }
    let Some(nome_chave) = cr
        .strip_prefix("cofre://")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(
            "Referência de cofre inválida para sincronização; use cofre://<nome>.".to_owned(),
        );
    };

    let ctx_area = format!("area:{area_id}");
    let agora = util::agora_unix();
    let res = match nucleo
        .c5
        .resolver_chave_por_nome(
            &ctx_area,
            PapelConta::Administrador,
            EscopoAcessoConta::Completo,
            &nucleo.cofre,
            nome_chave,
            agora,
        )
        .await
    {
        Ok(r) => Ok(r),
        Err(e) if e.status == 404 && eh_admin => {
            nucleo
                .c5
                .resolver_chave_por_nome(
                    pessoa_chamador,
                    PapelConta::Administrador,
                    EscopoAcessoConta::Completo,
                    &nucleo.cofre,
                    nome_chave,
                    agora,
                )
                .await
        }
        Err(e) => Err(e),
    };

    match res {
        Ok(resolvida) => {
            let bruto = resolvida.valor_aberto.trim();
            let tok = serde_json::from_str::<Value>(bruto)
                .ok()
                .and_then(|v| v.get("token").and_then(Value::as_str).map(str::to_owned))
                .unwrap_or_else(|| bruto.to_owned());
            if tok.trim().is_empty() {
                Err("Credencial do cofre vazia para sincronização.".to_owned())
            } else {
                Ok(Some(Zeroizing::new(tok)))
            }
        }
        Err(e) => Err(format!(
            "Credencial do cofre indisponível para sincronização ({}).",
            e.codigo
        )),
    }
}
