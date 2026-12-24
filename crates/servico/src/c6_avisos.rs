//! I-2l: C6 avisos, Por ti e leituras.
//!
//! **Ligado na fatia I-2l** sobre o esqueleto da zero (I-2·0): as seis rotas abaixo saem do
//! `501` e chamam o `RepositorioC6` (`nucleo.c6`) e, na rota de app, o `RepositorioC4`
//! (`nucleo.c4`). O conjunto (método, caminho) de `rotas()` é o mesmo de `ROTAS`.
//! Repositório só por `nucleo.cN`, nunca `aplicar_esquema_*`.
//!
//! - SSE `por_ti.aviso` por `Srv::avisar(…, Publico::Pessoa)`, só com ids, contadores e
//!   gravidade (nunca título nem detalhe). O push (`C6-16.2`) fica sem entrega até a frente C9.
//! - P10: fica o nome do caderno, `marcar-lidos`; não há pseudônimo `/lidos` (a tela ajusta).
//! - `POST /api/v1/apps/{app}/avisos` é pública e autentica por HMAC do app
//!   (`x-nucleo-app-assinatura`, `C4-26.2`): teto de corpo de 16 KiB e baldes de tentativas
//!   por IP e global (nunca por slug), nessa ordem (Z9, F4), antes de olhar a assinatura; assinatura sobre o corpo bruto comparada em tempo
//!   constante **antes de qualquer gravação**; app inexistente, fora do ar, sem segredo
//!   legível e assinatura errada ou fora da janela de 5 min dão a mesma `401`; depois, os
//!   destinatários são resolvidos (só quem tem acesso efetivo ao app, `C4-12`; os outros são
//!   filtrados em silêncio) e só então o nonce entra em `apps_avisos_nonces` (`409` replay,
//!   `429` teto `60/h`).
//! - Avisos e Por ti: cada pessoa só lê e marca os seus. `ref`/`id` alheio, inexistente ou
//!   malformado dá o mesmo `404 aviso.nao_encontrado`.
//! - Z9 (D1): o dreno do `eventos_outbox` é o central (`i2_manutencao`); toda rota daqui que
//!   grava evento (`aviso.criado`/`aviso.atualizado`, `leitura.atualizada`) chama
//!   `i2_manutencao::cutucar_dreno` depois de gravar. Sem manutenção própria.
//! - Z9 (F1): o IP do cliente é o do filtro (`seguranca::IpCliente`), e o balde por IP conta
//!   `seguranca::chave_ip` no mapa anônimo da `Taxa` (`contar_anonimo`); o global, chave fixa,
//!   em `contar_com_espera`. O helper local que confiava em `cf-connecting-ip`/`x-real-ip` de
//!   qualquer par privado saiu.
//! - Serviço em `POST /api/v1/avisos/emitir` (`C6-14.3`; fecha a Q7 do PLANO-Z, que recusava
//!   todo serviço): token da configuração com o escopo `avisos:emitir` emite só para a conta
//!   dona dele (`[[token]].pessoa`), com origem `rotina` ou `script`, balde próprio por minuto
//!   e auditoria das recusas e dos avisos novos. Sem o escopo, o `403` de antes. A configuração
//!   segue sem lista de destinatários por token: a lista de um token é a conta dona.
//!
//! ## Assinaturas usadas (conferidas por leitura, sem compilar)
//!
//! `crates/agenda/src/c6/repositorio.rs`:
//! - `:7416` `RepositorioC6::emitir_aviso(&self, &NovoAvisoC6, &RedatorSegredos) -> Result<ResultadoEmissaoAvisoC6, ErroRepositorioC6>`
//! - `:7430` `obter_aviso_por_ref(&self, destinatario: &str, ref_push: &str) -> Result<AvisoCentralRegistro, _>`
//! - `:7475` `listar_avisos_por_ti(&self, &str, so_apps: bool, FiltroAvisosPorTi, area_id: Option<&str>, limite: u32) -> Result<ListaAvisosPorTi, _>`
//! - `:7545` `marcar_aviso_lido(&self, &str, aviso_id: &str, agora_s: i64) -> Result<ResultadoLeituraAviso, _>`
//! - `:7659` `marcar_avisos_lidos_lote(&self, &str, ids: Option<&[String]>, agora_s: i64) -> Result<ResultadoLeituraAviso, _>`
//! - `:7795` `obter_contadores_avisos(&self, pessoa: &str) -> Result<ContadoresAvisos, _>`
//! - tipos: `ErroRepositorioC6` `:238` (`status_http`, `codigo`), `AvisoCentralRegistro` `:3339`,
//!   `ContadoresAvisos` `:3405`, `NovoAvisoC6` `:3455`, `ResultadoEmissaoAvisoC6` `:3474`,
//!   `FiltroAvisosPorTi` `:3494`, `ResultadoLeituraAviso` `:3512`.
//!
//! `crates/agenda/src/c6/avisos.rs`: `GravidadeAviso` `:156` (`as_str`), `ref_push_valido` `:679`,
//! `OrigemTaxaAviso` `:798`. `crates/agenda/src/c6/redacao.rs`: `RedatorSegredos::novo` `:194`,
//! `registrar(&mut self, &str, &str) -> bool` `:212`.
//!
//! `crates/subir/src/c4/ciclo_vida_e_ponte.rs`: `CABECALHO_APP_ASSINATURA` `:184`,
//! `AVISO_APP_MAX_DESTINATARIOS` `:188` (e os tetos de título, detalhe e assunto `:189-191`),
//! `escopo_cofre_app(&str) -> Result<EscopoCofre, ErroC4>` `:2029`, `DestinoAvisoApp` `:4199`,
//! `PayloadAvisoApp` `:4226`, `verificar_assinatura_aviso_app(cabecalho: &str, segredo: &[u8],
//! corpo: &str, app_no_ar: bool, agora_unix_s: i64) -> Result<AssinaturaAvisoVerificada, ErroC4>`
//! `:4349`. `crates/subir/src/c4/repositorio.rs`: `resolver_acesso_app_efetivo(&self, slug,
//! pessoa) -> Result<String, ErroC4>` `:3766`, `registrar_nonce_aviso_app(&self, slug,
//! nonce_hash, assunto_id: Option<&str>, agora_unix_s) -> Result<(), (ErroC4, Option<i64>)>`
//! `:6356`.
//!
//! `crates/fundacao/src/cofre.rs:209` `Cofre::abrir_no_escopo(&self, &EscopoCofre, &str) ->
//! Option<String>`. `crates/servico/src/seguranca.rs` (Z1): `Taxa::contar_com_espera` `:204`,
//! `Taxa::contar_anonimo` `:225`, `muitos_em` `:1140`, `IpCliente` `:1517`, `chave_ip` `:1623`.
//! `crates/subir/src/c4/repositorio.rs:2699` (Z4, R7) `obter_segredo_hmac_app(&self, slug) ->
//! Result<Option<(String, bool)>, ErroC4>`. `i2_comum`: `exigir_ator`, `exigir_humano`,
//! `exigir_acao`, `chave_idempotencia`, `json_corpo`, `erro_c4`, `erro_c6`, `agora_ms`.
//!
//! SELECT direto (provado com `sqlite3` sobre `046..052`): `auth_contas(pessoa)` ativas
//! por página, para `destino.papel_app`; `auth_contas(estado, escopo_acesso)`; a página de
//! `avisos_central` com cursor (o repositório do C6 não pagina); e a chave `idem:` não lida em
//! `avisos_central` (conflito de `Idempotency-Key`).
//!
//! ## Contrato
//!
//! Fonte: `operacao/nucleo-novo-20261127/cadernos/CADERNO-6-*.md` (linha da tabela de rotas em
//! "fonte"). "Na zero" diz o que o filtro exige hoje (`login` ou `público`); a permissão fina, a
//! entrada e a saída são as do caderno, resumidas. Todo erro sai no formato único S-44.
//! Toda mutação exige `X-Nucleo-Acao: 1` (`i2_comum::exigir_acao`), salvo as públicas e a
//! emissão por credencial de serviço (`Authorization: Bearer` não é credencial de ambiente).
//!
//! | Método | Caminho | Na zero | Permissão (caderno) | Entrada → saída (caderno) | Fonte |
//! |---|---|---|---|---|---|
//! | GET | `/api/v1/avisos/{ref}` | login | Sessão/aparelho do destinatário ou token avisos:ler (CM-24.3, incl. so_apps próprio) | Devolve { ok, ref, titulo, detalhe, gravidade, categoria, rota_destino, area_id, criado_em, sinais_texto }. 404 sem oráculo para ref alheio/inexistente. | C6:250 |
//! | POST | `/api/v1/avisos/emitir` | login | C6-04 (so_apps → 403; pessoa p/ si, admin ou serviço avisos:emitir; apps entram via POST /api/v1/apps/{slug}/avisos do CADERNO-4 v1.1 deleg… | { destinatario?, titulo, detalhe?, categoria?, gravidade?, chave_dedupe?, rota_destino?, area_id?, silencioso? } → 201/200 { ok, aviso_id, deduplicado, ocorrencias }. 400, 403, 429. | C6:248 |
//! | GET | `/api/v1/por-ti/avisos` | login | Autenticada (incl. so_apps restrito a avisos de seus apps/conta C3-18.1) | ?filtro=todos/nao_lidos/precisa_de_ti/pessoas/rotinas&area=&cursor=&limite=50 → { ok, itens, contadores, proximo_cursor }. | C6:249 |
//! | POST | `/api/v1/por-ti/avisos/marcar-lidos` | login | C6-04 (escopo_acesso == "completo", aparelho >= operacao; so_apps e aparelho leitura → 403, devendo usar POST /api/v1/leituras recurso_tipo… | { ids?: [...], filtro?: "..." } → atualiza lido_em, avisos_contadores, emite leitura.atualizada e push silencioso de badge. 200, 403. | C6:251 |
//! | POST | `/api/v1/leituras` | login | Autenticada (incl. so_apps próprio e aparelho leitura), Idempotency-Key | { recurso_tipo: "aviso", recurso_id, lido_ate? } → marca aviso próprio como lido, atualiza avisos_contadores e sincroniza badge. 200, 403, 404. | C6:252 |
//! | POST | `/api/v1/apps/{app}/avisos` | público | Assinatura HMAC-SHA256 exclusiva do app (x-nucleo-app-assinatura, janela 5 min, nonce único apps_avisos_nonces) | Valida HMAC/replay/teto 60/h/≤ 50 destinatários do app e delega internamente ao pipeline C6-16 do CADERNO-6 (avisos_central, avisos_contadores, aviso.criado/aviso.atualizado, push neutro {ref, cat, n}). 202, 400, 401, 4… | C4:290 |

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
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use nucleo_agenda::c6::avisos::{
    GravidadeAviso, JANELA_DEDUPE_AVISO_S, OrigemTaxaAviso, ref_push_valido,
};
use nucleo_agenda::c6::redacao::RedatorSegredos;
use nucleo_agenda::c6::repositorio::{
    ContadoresAvisos, ErroRepositorioC6, FiltroAvisosPorTi, NovoAvisoC6, ResultadoEmissaoAvisoC6,
};
use nucleo_fundacao::Recusa;
use nucleo_subir::c4::ciclo_vida_e_ponte::{
    AVISO_APP_ASSUNTO_MAX_LEN, AVISO_APP_DETALHE_MAX_CHARS, AVISO_APP_MAX_DESTINATARIOS,
    AVISO_APP_TITULO_MAX_CHARS, CABECALHO_APP_ASSINATURA, DestinoAvisoApp, PayloadAvisoApp,
    escopo_cofre_app, verificar_assinatura_aviso_app,
};
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::i2_comum::{
    agora_ms, chave_idempotencia, erro_c4, erro_c6, exigir_acao, exigir_ator, exigir_humano,
    json_corpo,
};
use crate::nucleo::NucleoDominio;
use crate::seguranca::{Credencial, Identidade, IpCliente, chave_ip, muitos_em};
use crate::{Publico, Srv};

/// Rotas `/api/v1` desta fatia (método, caminho), na mesma ordem do bloco I-2l de `api_v1::ROTAS`.
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/avisos/{ref}"),
    ("POST", "/api/v1/avisos/emitir"),
    ("GET", "/api/v1/por-ti/avisos"),
    ("POST", "/api/v1/por-ti/avisos/marcar-lidos"),
    ("POST", "/api/v1/leituras"),
    ("POST", "/api/v1/apps/{app}/avisos"),
];

/// Subconjunto de [`ROTAS`] em que o filtro não exige login (a fatia autentica por conta própria).
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[("POST", "/api/v1/apps/{app}/avisos")];

/// Sub-roteador da fatia, juntado em `api_v1::rotas()`.
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/avisos/{ref}", get(obter_aviso))
        .route("/api/v1/avisos/emitir", post(emitir_aviso))
        .route("/api/v1/por-ti/avisos", get(listar_por_ti))
        .route("/api/v1/por-ti/avisos/marcar-lidos", post(marcar_lidos))
        .route("/api/v1/leituras", post(registrar_leitura))
        .route("/api/v1/apps/{app}/avisos", post(aviso_de_app))
}

/// Configuração da fatia (`[cadernos.c6_avisos]`). Sem campos: os tetos são do caderno.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigC6Avisos {}

impl ConfigC6Avisos {
    /// Conferência na subida (`Config::conferir`). Nada a conferir.
    pub fn conferir(&self) -> Result<(), String> {
        Ok(())
    }
}

/// Chamada uma vez, na primeira volta do laço `i2_manutencao`. Nada a fazer: a reconciliação
/// de leases e a sequência do outbox do C6 ficam com a I-2k (`c6_agenda::ao_subir`).
pub(crate) async fn ao_subir(_srv: &Srv, _nucleo: &NucleoDominio) -> Result<(), Recusa> {
    Ok(())
}

/// Chamada a cada 30 s pelo laço `i2_manutencao`. Nada a fazer: o outbox do C6 (`aviso.criado`,
/// `leitura.atualizada`) vai pelo dreno central (Z3/Z9), e a poda de `apps_avisos_nonces` é do
/// C4 (`podar_nonces_avisos_expirados`, Z4).
pub(crate) async fn manutencao(
    _srv: &Srv,
    _nucleo: &NucleoDominio,
    _agora_ms: i64,
) -> Vec<(String, u64)> {
    Vec::new()
}

// ------------------------------------------------------------ constantes

/// Teto de corpo de `POST /api/v1/apps/{app}/avisos`. O maior aviso válido (50 contas de até
/// 128 bytes, título de 140 e detalhe de 300 caracteres de até 4 bytes, `assunto_id` de 64)
/// fica abaixo de 10 KiB.
pub(crate) const LIMITE_CORPO_AVISO_APP_BYTES: usize = 16 * 1024;

/// Tentativas por minuto em `POST /api/v1/apps/{app}/avisos`, contadas antes de olhar slug ou
/// assinatura: um balde por IP do cliente (`chave_ip`: IPv6 por `/64`) e um global da rota.
/// Nenhum dos dois depende do slug, então nem inflam a `Taxa` com slugs inventados nem respondem
/// diferente para app que existe e que não existe. Z9 (F4): o por IP é contado **primeiro**, no
/// mapa anônimo com teto rígido (`contar_anonimo`), e só o pedido que passou nele conta no
/// global (`contar_com_espera`, chave fixa): um IP sozinho para no teto dele (120) e não esgota
/// o global (600) de todos. O por IP é folgado porque os apps locais chegam todos pelo mesmo
/// loopback. O teto por app (`60/h`, `C4-26.3`) vale depois da assinatura, em
/// `apps_avisos_nonces`.
const TENTATIVAS_AVISO_APP_GLOBAL_POR_MINUTO: usize = 600;
const TENTATIVAS_AVISO_APP_POR_IP_MINUTO: usize = 120;
/// Chave fixa do balde global (mapa por pessoa da `Taxa`, que nunca expulsa janela viva).
const CHAVE_GLOBAL_AVISO_APP: &str = "global:app_aviso";

/// `destino.papel_app`: contas ativas lidas por página (`pessoa > última`) até esgotar, com teto
/// de custo. O acesso de administrador e o de `acesso_padrao` (`area`, `todos_completos`) não
/// têm linha em `pessoas_apps_acesso` (`manifesto_e_acesso.rs:1164-1190`), então a varredura é
/// sobre `auth_contas`, e cada candidata passa por `resolver_acesso_app_efetivo`.
const PAGINA_CONTAS_PAPEL: i64 = 500;
const MAX_CONTAS_VARRIDAS_PAPEL: usize = 10_000;

/// Teto de itens por página de `GET /api/v1/por-ti/avisos` e de ids em `marcar-lidos`
/// (o repositório limita a 200; a central guarda até 200 avisos por pessoa, `C6-16.4`).
const MAX_ITENS_POR_TI: u32 = 200;
const LIMITE_PADRAO_POR_TI: u32 = 50;

const CHAVE_DEDUPE_MAX: usize = 128;
const TITULO_MAX: usize = 140;
const DETALHE_MAX: usize = 300;

// ------------------------------------------------------------ respostas e erros

type Res = Result<Response, ErroApi>;

fn resposta(status: StatusCode, corpo: Value) -> Response {
    (status, axum::Json(corpo)).into_response()
}

/// Aviso é dado pessoal: nunca em cache.
fn resposta_privada(status: StatusCode, corpo: Value) -> Response {
    let mut r = resposta(status, corpo);
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn com_retry_after(err: ErroApi, segundos: i64) -> Response {
    let mut r = err.into_response();
    let s = u64::try_from(segundos).unwrap_or(1).max(1);
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(s));
    r
}

/// O mesmo `404` para aviso alheio, inexistente ou de conta sem linha em `auth_contas`
/// (C6-16.2, sem oráculo).
fn aviso_nao_encontrado() -> ErroApi {
    ErroApi::novo(404, "aviso.nao_encontrado", "Aviso não encontrado.", false)
}

fn erro_c6_sem_oraculo(e: ErroRepositorioC6) -> ErroApi {
    if e.status_http == 404 {
        aviso_nao_encontrado()
    } else {
        erro_c6(e)
    }
}

fn somente_apps() -> ErroApi {
    ErroApi::novo(
        403,
        "acesso.somente_apps",
        "Conta com acesso só a apps não usa esta rota.",
        false,
    )
}

/// A única resposta de falha de autenticação do aviso de app (`C4-26.2`): app inexistente,
/// fora do ar, sem segredo legível, cabeçalho ausente ou malformado, fora da janela e
/// assinatura errada saem iguais.
pub(crate) fn falha_assinatura_app() -> ErroApi {
    let mut e = ErroApi::novo(
        401,
        "app.aviso_assinatura_invalida",
        "Assinatura de aviso de app inválida.",
        false,
    );
    e.regra = Some(Box::new(Value::String("C4-26.2".to_owned())));
    e
}

fn payload_app_invalido(m: &str) -> ErroApi {
    let mut e = ErroApi::novo(400, "app.aviso_payload_invalido", m, false);
    e.regra = Some(Box::new(Value::String("C4-26.3".to_owned())));
    e
}

fn destino_app_invalido(m: &str) -> ErroApi {
    let mut e = ErroApi::novo(400, "app.aviso_destino_invalido", m, false);
    e.regra = Some(Box::new(Value::String("C4-26.3".to_owned())));
    e
}

fn contadores_json(c: &ContadoresAvisos) -> Value {
    json!({
        "nao_lidos_total": c.nao_lidos_total,
        "nao_lidos_rotinas": c.nao_lidos_rotinas,
        "nao_lidos_criticos": c.nao_lidos_criticos,
        "atualizado_em": c.atualizado_em,
    })
}

/// SSE `por_ti.aviso` só para a pessoa: ids, gravidade e contadores (sem título nem detalhe).
fn avisar_por_ti(srv: &Srv, pessoa: &str, dados: Value) {
    srv.avisar("por_ti.aviso", dados, Publico::Pessoa(pessoa.to_owned()));
}

fn agora_s() -> i64 {
    agora_ms() / 1000
}

/// Primeiros 32 hex do SHA-256 (128 bits).
fn resumo32(dados: &[u8]) -> String {
    let h = crate::util::sha256_hex(dados);
    h.get(..32).unwrap_or(&h).to_owned()
}

// ------------------------------------------------------------ validação de entrada

/// Identificador de aviso (`aviso…`/`avsup…` do C6): curto e ASCII seguro.
fn id_aviso_valido(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// `auth_contas.pessoa` aceita `1..=128` bytes; aqui, sem controle nem espaço nas pontas.
fn pessoa_valida(p: &str) -> bool {
    !p.is_empty() && p.len() <= 128 && p.trim() == p && !p.chars().any(char::is_control)
}

fn area_valida(a: &str) -> bool {
    !a.is_empty()
        && a.len() <= 64
        && a.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Mesmo formato do caderno para `slug` de app hospedado (`apps_hospedados.slug`, até 32).
fn slug_app_valido(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b.first() != Some(&b'-')
        && b.last() != Some(&b'-')
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// `assunto_id` do aviso de app: `^[a-zA-Z0-9._:-]{1,64}$` (`C4-26.3`).
fn assunto_app_valido(s: &str) -> bool {
    (1..=AVISO_APP_ASSUNTO_MAX_LEN).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// `caminho_app` relativo: começa com `/`, sem `..`, `//`, `\` nem controle (`C4-26.3`).
fn caminho_app_valido(c: &str) -> bool {
    c.starts_with('/')
        && c.len() <= 512
        && !c.contains("..")
        && !c.contains("//")
        && !c.contains('\\')
        && !c.chars().any(char::is_control)
}

fn filtro_por_ti(bruto: Option<&str>) -> Result<FiltroAvisosPorTi, ErroApi> {
    match bruto.map(str::trim) {
        None | Some("") | Some("todos") => Ok(FiltroAvisosPorTi::Todos),
        Some("nao_lidos") => Ok(FiltroAvisosPorTi::NaoLidos),
        Some("precisa_de_ti") => Ok(FiltroAvisosPorTi::PrecisaDeTi),
        Some("pessoas") => Ok(FiltroAvisosPorTi::Pessoas),
        Some("rotinas") => Ok(FiltroAvisosPorTi::Rotinas),
        Some(_) => Err(ErroApi::invalido(
            "filtro deve ser todos, nao_lidos, precisa_de_ti, pessoas ou rotinas.",
        )),
    }
}

async fn escopo_acesso(nucleo: &NucleoDominio, pessoa: &str) -> Result<Option<String>, ErroApi> {
    sqlx::query_scalar::<_, String>("SELECT escopo_acesso FROM auth_contas WHERE pessoa = ?1")
        .bind(pessoa)
        .fetch_optional(nucleo.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("i2l: ler escopo da conta: {e}")))
}

// ------------------------------------------------------------ GET /api/v1/avisos/{ref}

/// Detalhe seguro de um aviso pelo `ref_push` (C6-16.2): só o destinatário (inclusive `so_apps`,
/// restrito pelo repositório a `app`/`sistema`/`seguranca`). Alheio, inexistente ou `ref`
/// malformado: o mesmo `404`.
async fn obter_aviso(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    cred: Option<Extension<Credencial>>,
    Path(referencia): Path<String>,
) -> Res {
    // M1-WIRE-2a: o token `avisos:ler` chega como ator de serviço com o escopo
    // `avisos:ler` e `Credencial.modo = "avisos"`; só esta rota o aceita. O resto: sessão de pessoa.
    let por_token_avisos = cred
        .as_ref()
        .is_some_and(|Extension(c)| c.modo == crate::m1_push::MODO_AVISOS);
    let (ator, nucleo) = if por_token_avisos {
        let ator = ident.ator()?;
        if !ator.tem_escopo(crate::m1_push::ESCOPO_AVISOS_LER) {
            return Err(ErroApi::novo(
                403,
                "escopo_proibido",
                "Credencial sem o escopo avisos:ler.",
                false,
            ));
        }
        (ator, crate::i2_comum::dominio(&srv)?)
    } else {
        exigir_humano(&srv, &ident)?
    };
    if referencia.len() > 128 || !ref_push_valido(&referencia) {
        return Err(aviso_nao_encontrado());
    }
    let a = nucleo
        .c6
        .obter_aviso_por_ref(&ator.pessoa, &referencia)
        .await
        .map_err(erro_c6_sem_oraculo)?;
    let mut corpo = json!({
        "ok": true,
        "ref": a.ref_push,
        "titulo": a.titulo,
        "detalhe": a.detalhe,
        "gravidade": a.gravidade.as_str(),
        "categoria": a.categoria_push,
        "rota_destino": a.rota_destino,
        "area_id": a.area_id,
        "criado_em": a.criado_em,
        "sinais_texto": a.sinais_texto,
    });
    if !por_token_avisos {
        let conta: Option<(String, String)> = sqlx::query_as(
            "SELECT escopo_acesso, COALESCE(email, '') FROM auth_contas WHERE pessoa = ?1",
        )
        .bind(&ator.pessoa)
        .fetch_optional(nucleo.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("i2l: ler conta do aviso: {e}")))?;
        if let Some((escopo, email)) = conta
            && escopo != "so_apps"
        {
            let alvos = [(a.origem_id.clone(), a.rota_destino.clone())];
            let vinculos = resolver_vinculos_sessao(
                nucleo,
                &ator.pessoa,
                &email.trim().to_ascii_lowercase(),
                &alvos,
            )
            .await?;
            if let Some(v) = vinculos.get(&0) {
                corpo["sessao"] = Value::String(v.sessao.clone());
                corpo["conversa_id"] = json!(v.conversa_id);
            }
        }
    }
    Ok(resposta_privada(StatusCode::OK, corpo))
}

// ------------------------------------------------------------ POST /api/v1/avisos/emitir

/// Escopo que a credencial de serviço precisa para emitir aviso (`C6-14.3`).
pub const ESCOPO_AVISOS_EMITIR: &str = "avisos:emitir";

/// Tentativas por minuto de credencial de serviço em `POST /api/v1/avisos/emitir`, por conta dona
/// do token, contadas antes de olhar escopo, conta ou corpo. É o que limita as recusas, que
/// gravam uma linha de auditoria cada. O teto de avisos gravados é o do pipeline (`60/h` por
/// emissor, `C6-17.2`), e o balde geral de escritas do filtro vale antes dos dois.
const TENTATIVAS_AVISO_SERVICO_POR_MINUTO: usize = 30;

/// Prefixo do `origem_id` dos avisos de serviço em `avisos_central`: `servico/<conta dona>`.
/// A deduplicação e o teto `60/h` contam por ele, separados dos avisos que a própria pessoa
/// emite (`origem_id = <pessoa>`). A `/` fica fora do alfabeto de conta (S-4,
/// [`crate::util::pessoa_valida`]): nenhuma conta, nem uma chamada `servico:ana`, tem o mesmo
/// `origem_id` do token de outra e divide com ele o teto, que é contado só por `origem_id`.
const PREFIXO_ORIGEM_SERVICO: &str = "servico/";

/// `origem_tipo`s que cada caminho grava. A conferência da `Idempotency-Key` olha todos os do
/// emissor: a mesma chave com outra origem é outro corpo (`409`), não um aviso a mais.
const ORIGENS_DE_PESSOA: [&str; 2] = ["pessoa", "pessoa"];
const ORIGENS_DE_SERVICO: [&str; 2] = ["rotina", "script"];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoEmitir {
    #[serde(default)]
    destinatario: Option<String>,
    titulo: String,
    #[serde(default)]
    detalhe: Option<String>,
    /// Pessoa: categoria de push (`duvida`, `permissao`, `aviso`, `entrega`); padrão `aviso`.
    /// Serviço: origem do aviso, no vocabulário da CLI `orq-aviso` (`rotina`, `script`); padrão
    /// `script`.
    #[serde(default)]
    categoria: Option<String>,
    #[serde(default)]
    gravidade: Option<GravidadeAviso>,
    #[serde(default)]
    chave_dedupe: Option<String>,
    #[serde(default)]
    rota_destino: Option<String>,
    #[serde(default)]
    area_id: Option<String>,
    #[serde(default)]
    silencioso: Option<bool>,
}

/// O aviso já autorizado e conferido, pronto para o pipeline do C6. Os dois caminhos (pessoa e
/// serviço) chegam aqui; o que muda entre eles é a origem gravada.
struct AvisoAEmitir {
    destinatario: String,
    /// `origem_tipo` gravado em `avisos_central`.
    origem_tipo: &'static str,
    /// `origem_id` gravado: quem emite. A deduplicação e o teto `60/h` contam por ele.
    origem_id: String,
    /// [`ORIGENS_DE_PESSOA`] ou [`ORIGENS_DE_SERVICO`].
    origens_do_emissor: [&'static str; 2],
    categoria_push: String,
    /// Categoria como entra no resumo canônico da `Idempotency-Key`: a do corpo, já com o padrão.
    categoria_canonica: String,
    titulo: String,
    detalhe: String,
    gravidade: GravidadeAviso,
    chave_dedupe: Option<String>,
    rota_destino: Option<String>,
    area_id: Option<String>,
    silencioso: bool,
}

/// Desfecho do pipeline, antes de virar resposta HTTP.
enum Emissao {
    Aceita {
        aviso_id: String,
        deduplicado: bool,
        ocorrencias: u32,
    },
    Limitada {
        retry_after_s: i64,
    },
}

/// Título aparado (`1..=140` caracteres) e detalhe (até `300`).
fn texto_do_aviso(titulo: &str, detalhe: Option<String>) -> Result<(String, String), ErroApi> {
    let titulo = titulo.trim().to_owned();
    let n_titulo = titulo.chars().count();
    if n_titulo == 0 || n_titulo > TITULO_MAX {
        return Err(ErroApi::invalido(
            "titulo deve ter entre 1 e 140 caracteres.",
        ));
    }
    let detalhe = detalhe.unwrap_or_default();
    if detalhe.chars().count() > DETALHE_MAX {
        return Err(ErroApi::invalido("detalhe excede 300 caracteres."));
    }
    Ok((titulo, detalhe))
}

fn area_do_aviso(area_id: Option<&str>) -> Result<(), ErroApi> {
    match area_id {
        Some(a) if !area_valida(a) => Err(ErroApi::invalido("area_id inválido.")),
        _ => Ok(()),
    }
}

/// Aviso emitido por pessoa ou por credencial de serviço (`C6-14.3`).
///
/// - Pessoa: para si, ou para outra conta se administrador. `so_apps` → `403`.
/// - Serviço: só token da configuração com o escopo `avisos:emitir`, e só para a conta dona do
///   token ([`emitir_como_servico`]). Sem o escopo, `403` antes de ler corpo ou cabeçalho.
async fn emitir_aviso(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    cred: Option<Extension<Credencial>>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    let (ator, nucleo) = exigir_ator(&srv, &ident)?;
    if !ator.humano() {
        let modo = cred.as_ref().map(|Extension(c)| c.modo);
        return emitir_como_servico(&srv, nucleo, &ator, modo, &headers, &corpo).await;
    }
    exigir_acao(&headers)?;
    let chave_idem = chave_idempotencia(&headers)?;
    let c: CorpoEmitir = json_corpo(&corpo)?;

    if escopo_acesso(nucleo, &ator.pessoa).await?.as_deref() == Some("so_apps") {
        return Err(somente_apps());
    }
    let destinatario = c.destinatario.unwrap_or_else(|| ator.pessoa.clone());
    if !pessoa_valida(&destinatario) {
        return Err(ErroApi::invalido("destinatario inválido."));
    }
    if destinatario != ator.pessoa && !ator.admin() {
        return Err(ErroApi::proibido(
            "Só administrador emite aviso para outra pessoa.",
        ));
    }

    let (titulo, detalhe) = texto_do_aviso(&c.titulo, c.detalhe)?;
    let categoria = c.categoria.unwrap_or_else(|| "aviso".to_owned());
    if !matches!(
        categoria.as_str(),
        "duvida" | "permissao" | "aviso" | "entrega"
    ) {
        return Err(ErroApi::invalido(
            "categoria deve ser duvida, permissao, aviso ou entrega.",
        ));
    }
    area_do_aviso(c.area_id.as_deref())?;

    let emissao = gravar_aviso(
        &srv,
        nucleo,
        AvisoAEmitir {
            destinatario,
            origem_tipo: "pessoa",
            origem_id: ator.pessoa.clone(),
            origens_do_emissor: ORIGENS_DE_PESSOA,
            categoria_push: categoria.clone(),
            categoria_canonica: categoria,
            titulo,
            detalhe,
            gravidade: c.gravidade.unwrap_or_default(),
            chave_dedupe: c.chave_dedupe,
            rota_destino: c.rota_destino.filter(|r| !r.is_empty()),
            area_id: c.area_id,
            silencioso: c.silencioso.unwrap_or(false),
        },
        chave_idem,
    )
    .await?;
    Ok(resposta_da_emissao(emissao))
}

/// Deduplicação, `Idempotency-Key`, pipeline do C6 (redação de segredos, teto `60/h`, outbox) e
/// o aviso ao vivo para o destinatário. Daqui para baixo, pessoa e serviço são iguais.
async fn gravar_aviso(
    srv: &Arc<Srv>,
    nucleo: &NucleoDominio,
    a: AvisoAEmitir,
    chave_idem: Option<String>,
) -> Result<Emissao, ErroApi> {
    // Sem `chave_dedupe`, a `Idempotency-Key` vira a chave de deduplicação
    // `idem:<resumo da chave>:<resumo do corpo canônico>` (70 caracteres, cabe nos 128): repetir o
    // pedido igual não cria um segundo aviso não lido, e a mesma chave com corpo diferente dá
    // `409`. Vale enquanto o aviso da primeira vez está não lido e dentro das 6 h da
    // deduplicação do C6 (`C6-17.1`); depois disso, a chave repetida cria aviso novo.
    let agora = agora_s();
    let mut prefixo_idem: Option<String> = None;
    let chave_dedupe = match (a.chave_dedupe, chave_idem) {
        (Some(k), _) => {
            if k.chars().count() > CHAVE_DEDUPE_MAX {
                return Err(ErroApi::invalido("chave_dedupe excede 128 caracteres."));
            }
            k
        }
        (None, Some(idem)) => {
            let canonico = json!([
                a.destinatario,
                a.titulo,
                a.detalhe,
                a.categoria_canonica,
                a.gravidade.as_str(),
                a.rota_destino,
                a.area_id,
                a.silencioso,
            ])
            .to_string();
            let prefixo = format!("idem:{}:", resumo32(idem.as_bytes()));
            let chave = format!("{prefixo}{}", resumo32(canonico.as_bytes()));
            prefixo_idem = Some(prefixo);
            chave
        }
        (None, None) => String::new(),
    };
    if let Some(prefixo) = prefixo_idem.as_deref() {
        let existente: Option<String> = sqlx::query_scalar(
            "SELECT chave_dedupe FROM avisos_central \
              WHERE destinatario = ?1 AND origem_tipo IN (?5, ?6) AND origem_id = ?2 \
                AND lido_em IS NULL AND atualizado_em >= ?3 \
                AND substr(chave_dedupe, 1, length(?4)) = ?4 \
              ORDER BY atualizado_em DESC LIMIT 1",
        )
        .bind(&a.destinatario)
        .bind(&a.origem_id)
        .bind(agora.saturating_sub(JANELA_DEDUPE_AVISO_S))
        .bind(prefixo)
        .bind(a.origens_do_emissor[0])
        .bind(a.origens_do_emissor[1])
        .fetch_optional(nucleo.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("i2l: conferir Idempotency-Key: {e}")))?;
        if existente.is_some_and(|k| k != chave_dedupe) {
            return Err(ErroApi::novo(
                409,
                "contrato.conflito_idempotencia",
                "Idempotency-Key já usada com outro corpo.",
                false,
            ));
        }
    }

    let req = NovoAvisoC6 {
        destinatario: a.destinatario.clone(),
        area_id: a.area_id,
        origem_tipo: a.origem_tipo.to_owned(),
        origem_id: a.origem_id,
        categoria_push: a.categoria_push,
        gravidade: a.gravidade,
        chave_dedupe,
        titulo: a.titulo,
        detalhe: a.detalhe,
        rota_destino: a.rota_destino,
        silencioso: a.silencioso,
        // O caderno dá `429` nesta rota sem classe própria: vale o teto do canal de pessoa
        // (`60/h` por emissor, contado em `avisos_central` por `origem_id`).
        origem_taxa: Some(OrigemTaxaAviso::CliOrqAviso),
        agora_s: agora,
    };
    let redator = RedatorSegredos::novo();
    match nucleo
        .c6
        .emitir_aviso(&req, &redator)
        .await
        .map_err(erro_c6)?
    {
        ResultadoEmissaoAvisoC6::Aceito {
            aviso,
            deduplicado,
            contadores,
            ..
        } => {
            crate::i2_manutencao::cutucar_dreno(srv);
            avisar_por_ti(
                srv,
                &a.destinatario,
                json!({
                    "tipo": if deduplicado { "atualizado" } else { "novo" },
                    "aviso_id": aviso.id,
                    "ref": aviso.ref_push,
                    "gravidade": aviso.gravidade.as_str(),
                    "nao_lidos_total": contadores.nao_lidos_total,
                }),
            );
            Ok(Emissao::Aceita {
                aviso_id: aviso.id.clone(),
                deduplicado,
                ocorrencias: aviso.ocorrencias,
            })
        }
        ResultadoEmissaoAvisoC6::Limitado { retry_after_s, .. } => {
            Ok(Emissao::Limitada { retry_after_s })
        }
    }
}

fn resposta_da_emissao(emissao: Emissao) -> Response {
    match emissao {
        Emissao::Aceita {
            aviso_id,
            deduplicado,
            ocorrencias,
        } => {
            let status = if deduplicado {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            };
            resposta(
                status,
                json!({
                    "ok": true,
                    "aviso_id": aviso_id,
                    "deduplicado": deduplicado,
                    "ocorrencias": ocorrencias,
                }),
            )
        }
        Emissao::Limitada { retry_after_s } => {
            let mut e = ErroApi::novo(
                429,
                "aviso.limite_taxa",
                "Limite de avisos por hora atingido.",
                true,
            );
            e.regra = Some(Box::new(Value::String("C6-17.2".to_owned())));
            com_retry_after(e, retry_after_s)
        }
    }
}

// ------------------------------------------------------------ emissão por credencial de serviço

/// Por que a credencial de serviço não emite. Toda recusa é `403` e vai para a auditoria.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecusaServico {
    /// Não chegou por `Authorization: Bearer`: só token da configuração carrega este escopo.
    CredencialNaoAceita,
    SemEscopo,
    /// Conta dona do token ausente de `auth_contas` ou fora de `ativa`.
    ContaDonaInativa,
    ContaDonaSoApps,
    DestinatarioForaDaLista,
    OrigemForjada,
}

impl RecusaServico {
    /// Motivo curto e estável, gravado na auditoria.
    const fn motivo(self) -> &'static str {
        match self {
            Self::CredencialNaoAceita => "credencial_nao_aceita",
            Self::SemEscopo => "sem_escopo",
            Self::ContaDonaInativa => "conta_dona_inativa",
            Self::ContaDonaSoApps => "conta_dona_so_apps",
            Self::DestinatarioForaDaLista => "destinatario_fora_da_lista",
            Self::OrigemForjada => "origem_forjada",
        }
    }

    fn erro(self) -> ErroApi {
        match self {
            Self::CredencialNaoAceita => ErroApi::proibido(
                "Só token de serviço da configuração, por Authorization: Bearer, emite avisos.",
            ),
            Self::SemEscopo => {
                ErroApi::proibido("Credencial de serviço sem o escopo avisos:emitir.")
            }
            Self::ContaDonaInativa => {
                ErroApi::proibido("A conta dona do token de serviço não está ativa.")
            }
            Self::ContaDonaSoApps => somente_apps(),
            Self::DestinatarioForaDaLista => {
                ErroApi::proibido("Token de serviço só emite aviso para a conta dona dele.")
            }
            Self::OrigemForjada => {
                let mut e = ErroApi::proibido(
                    "Serviço não emite aviso de origem sistema, seguranca ou app.",
                );
                e.regra = Some(Box::new(Value::String("C6-14.2".to_owned())));
                e
            }
        }
    }
}

/// A credencial: token da configuração (`[[token]]`, por `Authorization: Bearer`) com o escopo
/// explícito. Identidade de proxy, cookie e token de aparelho nunca carregam escopo; a conferência
/// do modo fica para o dia em que alguma carregar.
fn credencial_de_servico_emite(ator: &Ator, modo: Option<&str>) -> Result<(), RecusaServico> {
    if modo != Some("bearer") {
        return Err(RecusaServico::CredencialNaoAceita);
    }
    if !ator.tem_escopo(ESCOPO_AVISOS_EMITIR) {
        return Err(RecusaServico::SemEscopo);
    }
    Ok(())
}

/// A conta dona do token (`escopo_acesso`, `estado` de `auth_contas`) tem de estar ativa e com
/// acesso completo, como em `GET /api/v1/agentes/limites`. Sem linha, recusa.
fn conta_dona_emite(conta: Option<(&str, &str)>) -> Result<(), RecusaServico> {
    match conta {
        Some(("completo", "ativa")) => Ok(()),
        Some((_, "ativa")) => Err(RecusaServico::ContaDonaSoApps),
        _ => Err(RecusaServico::ContaDonaInativa),
    }
}

/// Destinatário de aviso de serviço. A lista de autorizados de um token é a conta dona dele
/// (`[[token]].pessoa`) e mais ninguém: a configuração não tem lista por token, e o papel do
/// token não alarga (token de administrador também só alcança a própria conta). Outro nome é
/// recusado sem consulta ao banco, igual para conta que existe e que não existe.
fn destinatario_do_servico(dona: &str, pedido: Option<&str>) -> Result<String, RecusaServico> {
    match pedido {
        Some(d) if d != dona => Err(RecusaServico::DestinatarioForaDaLista),
        _ => Ok(dona.to_owned()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OrigemServico {
    Aceita(&'static str),
    Forjada,
    Invalida,
}

/// Origem do aviso de serviço, pelo vocabulário da CLI `orq-aviso` (`C6-14.2`): `rotina` ou
/// `script` (o padrão). `sistema`, `seguranca` e `app` são origens do próprio núcleo e dos apps,
/// e passam por cima das restrições de conta `so_apps`: pedir uma delas é forja.
fn origem_do_servico(categoria: Option<&str>) -> OrigemServico {
    match categoria {
        None | Some("script") => OrigemServico::Aceita("script"),
        Some("rotina") => OrigemServico::Aceita("rotina"),
        Some("sistema" | "seguranca" | "app") => OrigemServico::Forjada,
        Some(_) => OrigemServico::Invalida,
    }
}

/// Recusa de aviso de serviço na auditoria (`registro` em `eventos.db`): a conta dona, o nome do
/// token e o motivo. Quando o motivo é o destinatário, também o nome pedido, se tiver forma de
/// conta. Nunca título, detalhe nem chave.
fn auditar_recusa_servico(
    srv: &Srv,
    ator: &Ator,
    recusa: RecusaServico,
    destinatario_pedido: Option<&str>,
) {
    let mut registro = json!({
        "tipo": "aviso.servico_recusado",
        "pessoa": ator.pessoa,
        "token": ator.nome,
        "motivo": recusa.motivo(),
    });
    if let Some(d) = destinatario_pedido {
        registro["destinatario_pedido"] = if pessoa_valida(d) {
            Value::String(d.to_owned())
        } else {
            Value::String("(inválido)".to_owned())
        };
    }
    srv.banco.auditar(registro);
}

/// Aviso emitido por credencial de serviço (`C6-14.3`), falha fechada:
///
/// 1. balde por minuto da conta dona, antes de tudo o que audita;
/// 2. token da configuração por `Authorization: Bearer`, com o escopo `avisos:emitir`;
/// 3. conta dona ativa e com acesso completo;
/// 4. destinatário: só a conta dona ([`destinatario_do_servico`]);
/// 5. origem `rotina` ou `script`, nunca `sistema`, `seguranca` ou `app`.
///
/// Sem `X-Nucleo-Acao`: ele é a trava de mutação de sessão de navegador, e `Authorization: Bearer`
/// não é credencial que o navegador manda sozinho. O aviso sai com `origem_id =
/// servico/<conta dona>` e categoria de push `aviso`. Recusa de autorização e aviso novo vão
/// para a auditoria; repetição deduplicada não, porque fica em `ocorrencias` do próprio aviso.
async fn emitir_como_servico(
    srv: &Arc<Srv>,
    nucleo: &NucleoDominio,
    ator: &Ator,
    modo: Option<&str>,
    headers: &HeaderMap,
    corpo: &Bytes,
) -> Res {
    if let Err(espera) = srv.taxa.contar_com_espera(
        &ator.pessoa,
        "aviso_servico",
        TENTATIVAS_AVISO_SERVICO_POR_MINUTO,
    ) {
        return Err(muitos_em(
            "Avisos de serviço por minuto acima do limite.",
            espera,
        ));
    }
    let recusar = |r: RecusaServico, pedido: Option<&str>| {
        auditar_recusa_servico(srv, ator, r, pedido);
        r.erro()
    };
    if let Err(r) = credencial_de_servico_emite(ator, modo) {
        return Err(recusar(r, None));
    }
    let conta: Option<(String, String)> =
        sqlx::query_as("SELECT escopo_acesso, estado FROM auth_contas WHERE pessoa = ?1")
            .bind(&ator.pessoa)
            .fetch_optional(nucleo.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("i2l: ler conta dona do token: {e}")))?;
    if let Err(r) = conta_dona_emite(conta.as_ref().map(|(e, s)| (e.as_str(), s.as_str()))) {
        return Err(recusar(r, None));
    }

    let chave_idem = chave_idempotencia(headers)?;
    let c: CorpoEmitir = json_corpo(corpo)?;
    let destinatario = match destinatario_do_servico(&ator.pessoa, c.destinatario.as_deref()) {
        Ok(d) => d,
        Err(r) => return Err(recusar(r, c.destinatario.as_deref())),
    };
    let (titulo, detalhe) = texto_do_aviso(&c.titulo, c.detalhe)?;
    let origem_tipo = match origem_do_servico(c.categoria.as_deref()) {
        OrigemServico::Aceita(o) => o,
        OrigemServico::Forjada => return Err(recusar(RecusaServico::OrigemForjada, None)),
        OrigemServico::Invalida => {
            return Err(ErroApi::invalido(
                "categoria de aviso de serviço deve ser rotina ou script.",
            ));
        }
    };
    area_do_aviso(c.area_id.as_deref())?;

    let emissao = gravar_aviso(
        srv,
        nucleo,
        AvisoAEmitir {
            destinatario: destinatario.clone(),
            origem_tipo,
            origem_id: format!("{PREFIXO_ORIGEM_SERVICO}{}", ator.pessoa),
            origens_do_emissor: ORIGENS_DE_SERVICO,
            categoria_push: "aviso".to_owned(),
            categoria_canonica: origem_tipo.to_owned(),
            titulo,
            detalhe,
            gravidade: c.gravidade.unwrap_or_default(),
            chave_dedupe: c.chave_dedupe,
            rota_destino: c.rota_destino.filter(|r| !r.is_empty()),
            area_id: c.area_id,
            silencioso: c.silencioso.unwrap_or(false),
        },
        chave_idem,
    )
    .await?;
    if let Emissao::Aceita {
        aviso_id,
        deduplicado: false,
        ..
    } = &emissao
    {
        srv.banco.auditar(json!({
            "tipo": "aviso.servico_emitido",
            "pessoa": ator.pessoa,
            "token": ator.nome,
            "destinatario": destinatario,
            "origem_tipo": origem_tipo,
            "aviso_id": aviso_id,
        }));
    }
    Ok(resposta_da_emissao(emissao))
}

// ------------------------------------------------------------ GET /api/v1/por-ti/avisos

/// Linha de `avisos_central` lida pela listagem paginada (colunas na ordem do SELECT).
type LinhaAviso = (
    String,         // id
    String,         // ref_push
    String,         // titulo
    String,         // detalhe
    String,         // gravidade
    String,         // categoria_push
    String,         // origem_tipo
    String,         // origem_id
    String,         // rota_destino
    Option<String>, // area_id
    i64,            // ocorrencias
    Option<i64>,    // lido_em
    String,         // sinais_texto_json
    i64,            // criado_em
    i64,            // atualizado_em
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OrigemVinculo {
    Duvida(i64),
    Conversa(i64),
    Agendado(i64),
    Troca(i64),
}

#[derive(Debug, Clone)]
struct VinculoSessao {
    sessao: String,
    conversa_id: i64,
}

fn parse_prefixo_id(valor: &str, prefixo: &str) -> Option<i64> {
    let resto = valor.strip_prefix(prefixo)?;
    let digitos = resto.split('-').next()?;
    if digitos.is_empty() || !digitos.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digitos.parse::<i64>().ok().filter(|&n| n > 0)
}

/// Identifica a entidade de conversa referenciada por um aviso (`origem_id` ou rota numérica
/// `/conversas/<id>`). Rotas que já carregam UUID de sessão ficam intactas.
fn origem_vinculo_aviso(origem_id: &str, rota_destino: &str) -> Option<OrigemVinculo> {
    let rota = rota_destino.trim();
    if !rota.is_empty() {
        let caminho = rota
            .split(['?', '#'])
            .next()
            .unwrap_or_default()
            .trim_end_matches('/');
        if let Some(seg) = caminho
            .strip_prefix("/conversas/")
            .or_else(|| caminho.strip_prefix("/sessoes/"))
            && !seg.is_empty()
            && !seg.contains('/')
        {
            if seg.bytes().all(|b| b.is_ascii_digit()) {
                return seg
                    .parse::<i64>()
                    .ok()
                    .filter(|&n| n > 0)
                    .map(OrigemVinculo::Conversa);
            }
            return None;
        }
    }
    let orig = origem_id.trim();
    if orig.is_empty() {
        return None;
    }
    if let Some(id) = parse_prefixo_id(orig, "duvida-")
        .or_else(|| parse_prefixo_id(orig, "fiscal-acao-"))
    {
        return Some(OrigemVinculo::Duvida(id));
    }
    if let Some(id) = parse_prefixo_id(orig, "concluida-") {
        return Some(OrigemVinculo::Conversa(id));
    }
    if let Some(id) = parse_prefixo_id(orig, "agendado-entregue-")
        .or_else(|| parse_prefixo_id(orig, "agendado-"))
    {
        return Some(OrigemVinculo::Agendado(id));
    }
    if let Some(id) = parse_prefixo_id(orig, "espera-troca-") {
        return Some(OrigemVinculo::Troca(id));
    }
    None
}

fn sessao_autorizada_no_aviso(
    nucleo: &NucleoDominio,
    pessoa: &str,
    sessao_id: &str,
    area_id: &str,
) -> bool {
    if sessao_id.is_empty() {
        return false;
    }
    if area_id.is_empty() {
        return true;
    }
    nucleo.areas_srv.eh_membro_sync(pessoa, area_id)
}

/// Resolve em lote a sessão viva (`servico_sessoes`) ligada a cada aviso da página, sempre
/// isolada pela conta (`dono_sessao = pessoa` + `lower(email) = email_lower`) e pela participação
/// na área. Só devolve sessões reais no banco (evita 404 em histórico antigo migrado).
async fn resolver_vinculos_sessao(
    nucleo: &NucleoDominio,
    pessoa: &str,
    email_lower: &str,
    alvos: &[(String, String)],
) -> Result<HashMap<usize, VinculoSessao>, ErroApi> {
    let mut out = HashMap::new();
    if email_lower.is_empty() || alvos.is_empty() {
        return Ok(out);
    }
    let mut duvidas_ids = BTreeSet::new();
    let mut conversas_ids = BTreeSet::new();
    let mut agendados_ids = BTreeSet::new();
    let mut trocas_ids = BTreeSet::new();
    let mut pedidos: Vec<(usize, OrigemVinculo)> = Vec::new();

    for (idx, (origem_id, rota_destino)) in alvos.iter().enumerate() {
        if let Some(v) = origem_vinculo_aviso(origem_id, rota_destino) {
            match v {
                OrigemVinculo::Duvida(id) => {
                    duvidas_ids.insert(id);
                }
                OrigemVinculo::Conversa(id) => {
                    conversas_ids.insert(id);
                }
                OrigemVinculo::Agendado(id) => {
                    agendados_ids.insert(id);
                }
                OrigemVinculo::Troca(id) => {
                    trocas_ids.insert(id);
                }
            }
            pedidos.push((idx, v));
        }
    }
    if pedidos.is_empty() {
        return Ok(out);
    }

    let pool = nucleo.pool_nucleo();
    let mut por_duvida: HashMap<i64, VinculoSessao> = HashMap::new();
    if !duvidas_ids.is_empty() {
        let ids_json = serde_json::to_string(&duvidas_ids)
            .map_err(|e| ErroApi::interno(&format!("i2l: serializar ids duvidas: {e}")))?;
        let linhas: Vec<(i64, i64, String, String)> = sqlx::query_as(
            "SELECT d.id, c.id, c.sessao, COALESCE(ss.area_id, '') \
               FROM duvidas d \
               JOIN conversas c ON c.id = d.conversa_id \
               JOIN servico_sessoes ss ON ss.sessao_id = c.sessao AND ss.dono_sessao = ?1 \
              WHERE lower(d.email) = ?2 \
                AND lower(c.email) = ?2 \
                AND d.id IN (SELECT value FROM json_each(?3))",
        )
        .bind(pessoa)
        .bind(email_lower)
        .bind(&ids_json)
        .fetch_all(pool)
        .await
        .map_err(|e| ErroApi::interno(&format!("i2l: resolver sessoes de duvidas: {e}")))?;
        for (did, cid, sid, area_id) in linhas {
            if sessao_autorizada_no_aviso(nucleo, pessoa, &sid, &area_id) {
                por_duvida.insert(
                    did,
                    VinculoSessao {
                        sessao: sid,
                        conversa_id: cid,
                    },
                );
            }
        }
    }

    let mut por_conversa: HashMap<i64, VinculoSessao> = HashMap::new();
    if !conversas_ids.is_empty() {
        let ids_json = serde_json::to_string(&conversas_ids)
            .map_err(|e| ErroApi::interno(&format!("i2l: serializar ids conversas: {e}")))?;
        let linhas: Vec<(i64, String, String)> = sqlx::query_as(
            "SELECT c.id, c.sessao, COALESCE(ss.area_id, '') \
               FROM conversas c \
               JOIN servico_sessoes ss ON ss.sessao_id = c.sessao AND ss.dono_sessao = ?1 \
              WHERE lower(c.email) = ?2 \
                AND c.id IN (SELECT value FROM json_each(?3))",
        )
        .bind(pessoa)
        .bind(email_lower)
        .bind(&ids_json)
        .fetch_all(pool)
        .await
        .map_err(|e| ErroApi::interno(&format!("i2l: resolver sessoes de conversas: {e}")))?;
        for (cid, sid, area_id) in linhas {
            if sessao_autorizada_no_aviso(nucleo, pessoa, &sid, &area_id) {
                por_conversa.insert(
                    cid,
                    VinculoSessao {
                        sessao: sid,
                        conversa_id: cid,
                    },
                );
            }
        }
    }

    let mut por_agendado: HashMap<i64, VinculoSessao> = HashMap::new();
    if !agendados_ids.is_empty() {
        let ids_json = serde_json::to_string(&agendados_ids)
            .map_err(|e| ErroApi::interno(&format!("i2l: serializar ids agendados: {e}")))?;
        let linhas: Vec<(i64, i64, String, String)> = sqlx::query_as(
            "SELECT a.id, c.id, c.sessao, COALESCE(ss.area_id, '') \
               FROM agendados a \
               JOIN conversas c ON c.id = a.conversa_id \
               JOIN servico_sessoes ss ON ss.sessao_id = c.sessao AND ss.dono_sessao = ?1 \
              WHERE lower(a.email) = ?2 \
                AND lower(c.email) = ?2 \
                AND a.id IN (SELECT value FROM json_each(?3))",
        )
        .bind(pessoa)
        .bind(email_lower)
        .bind(&ids_json)
        .fetch_all(pool)
        .await
        .map_err(|e| ErroApi::interno(&format!("i2l: resolver sessoes de agendados: {e}")))?;
        for (aid, cid, sid, area_id) in linhas {
            if sessao_autorizada_no_aviso(nucleo, pessoa, &sid, &area_id) {
                por_agendado.insert(
                    aid,
                    VinculoSessao {
                        sessao: sid,
                        conversa_id: cid,
                    },
                );
            }
        }
    }

    let mut por_troca: HashMap<i64, VinculoSessao> = HashMap::new();
    if !trocas_ids.is_empty() {
        let ids_json = serde_json::to_string(&trocas_ids)
            .map_err(|e| ErroApi::interno(&format!("i2l: serializar ids trocas: {e}")))?;
        let linhas: Vec<(i64, Option<i64>, Option<String>, String)> = sqlx::query_as(
            "SELECT t.id, \
                    COALESCE(CASE WHEN ss1.sessao_id IS NOT NULL THEN c1.id END, \
                             CASE WHEN ss2.sessao_id IS NOT NULL THEN c2.id END), \
                    COALESCE(ss1.sessao_id, ss2.sessao_id), \
                    COALESCE(CASE WHEN ss1.sessao_id IS NOT NULL THEN COALESCE(ss1.area_id, '') END, \
                             COALESCE(ss2.area_id, '')) \
               FROM trocas t \
               LEFT JOIN conversas c1 ON c1.id = t.origem_conversa_id AND lower(c1.email) = ?2 \
               LEFT JOIN servico_sessoes ss1 ON ss1.sessao_id = c1.sessao AND ss1.dono_sessao = ?1 \
               LEFT JOIN conversas c2 ON c2.id = t.destino_conversa_id AND lower(c2.email) = ?2 \
               LEFT JOIN servico_sessoes ss2 ON ss2.sessao_id = c2.sessao AND ss2.dono_sessao = ?1 \
              WHERE lower(t.email) = ?2 \
                AND t.id IN (SELECT value FROM json_each(?3)) \
                AND COALESCE(ss1.sessao_id, ss2.sessao_id) IS NOT NULL",
        )
        .bind(pessoa)
        .bind(email_lower)
        .bind(&ids_json)
        .fetch_all(pool)
        .await
        .map_err(|e| ErroApi::interno(&format!("i2l: resolver sessoes de trocas: {e}")))?;
        for (tid, cid, sid, area_id) in linhas {
            if let (Some(cid), Some(sid)) = (cid, sid)
                && sessao_autorizada_no_aviso(nucleo, pessoa, &sid, &area_id)
            {
                por_troca.insert(
                    tid,
                    VinculoSessao {
                        sessao: sid,
                        conversa_id: cid,
                    },
                );
            }
        }
    }

    for (idx, origem) in pedidos {
        let achado = match origem {
            OrigemVinculo::Duvida(id) => por_duvida.get(&id),
            OrigemVinculo::Conversa(id) => por_conversa.get(&id),
            OrigemVinculo::Agendado(id) => por_agendado.get(&id),
            OrigemVinculo::Troca(id) => por_troca.get(&id),
        };
        if let Some(v) = achado {
            out.insert(idx, v.clone());
        }
    }
    Ok(out)
}

fn visao_linha(l: &LinhaAviso, vinculo: Option<&VinculoSessao>) -> Value {
    let sinais: Vec<String> = serde_json::from_str(&l.12).unwrap_or_default();
    let mut obj = json!({
        "id": l.0,
        "ref": l.1,
        "titulo": l.2,
        "detalhe": l.3,
        "gravidade": l.4,
        "categoria": l.5,
        "origem_tipo": l.6,
        "origem_id": l.7,
        "rota_destino": l.8,
        "area_id": l.9,
        "ocorrencias": l.10,
        "lido": l.11.is_some(),
        "lido_em": l.11,
        "sinais_texto": sinais,
        "criado_em": l.13,
        "atualizado_em": l.14,
    });
    if let Some(v) = vinculo {
        obj["sessao"] = Value::String(v.sessao.clone());
        obj["conversa_id"] = json!(v.conversa_id);
    }
    obj
}

fn filtro_sql(f: FiltroAvisosPorTi) -> &'static str {
    match f {
        FiltroAvisosPorTi::Todos => "todos",
        FiltroAvisosPorTi::NaoLidos => "nao_lidos",
        FiltroAvisosPorTi::PrecisaDeTi => "precisa_de_ti",
        FiltroAvisosPorTi::Pessoas => "pessoas",
        FiltroAvisosPorTi::Rotinas => "rotinas",
    }
}

/// Cursor opaco: hex de `"<atualizado_em>:<id>"` do último item da página.
fn codificar_cursor(atualizado_em: i64, id: &str) -> String {
    use std::fmt::Write as _;
    let bruto = format!("{atualizado_em}:{id}");
    let mut out = String::with_capacity(bruto.len() * 2);
    for b in bruto.bytes() {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn decodificar_cursor(c: &str) -> Result<(i64, String), ErroApi> {
    let invalido = || ErroApi::invalido("cursor inválido.");
    if c.len() < 4
        || c.len() > 2 * (20 + 1 + 64)
        || !c.len().is_multiple_of(2)
        || !c
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalido());
    }
    let mut bytes = Vec::with_capacity(c.len() / 2);
    for par in c.as_bytes().chunks(2) {
        let txt = std::str::from_utf8(par).map_err(|_| invalido())?;
        bytes.push(u8::from_str_radix(txt, 16).map_err(|_| invalido())?);
    }
    let texto = String::from_utf8(bytes).map_err(|_| invalido())?;
    let (t, id) = texto.split_once(':').ok_or_else(invalido)?;
    let t: i64 = t.parse().map_err(|_| invalido())?;
    if t < 0 || !id_aviso_valido(id) {
        return Err(invalido());
    }
    Ok((t, id.to_owned()))
}

/// Sino da pessoa (C6-18): só os avisos dela; `so_apps` vê só `app`/`sistema`/`seguranca`.
/// O repositório do C6 não pagina (`listar_avisos_por_ti`, `repositorio.rs:7475`), então a
/// página é lida aqui com o mesmo filtro dele mais o cursor `(atualizado_em, id)`, na mesma
/// ordem (`atualizado_em DESC, id DESC`). Contadores: `avisos_contadores`, sem `COUNT(*)`.
async fn listar_por_ti(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Query(q): Query<HashMap<String, String>>,
) -> Res {
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    let filtro = filtro_por_ti(q.get("filtro").map(String::as_str))?;
    let area = match q.get("area").map(|a| a.trim()) {
        None | Some("") => None,
        Some(a) if area_valida(a) => Some(a.to_owned()),
        Some(_) => return Err(ErroApi::invalido("area inválida.")),
    };
    let limite = match q.get("limite").map(|l| l.trim()) {
        None | Some("") => LIMITE_PADRAO_POR_TI,
        Some(l) => l
            .parse::<u32>()
            .map_err(|_| ErroApi::invalido("limite inválido."))?
            .clamp(1, MAX_ITENS_POR_TI),
    };
    let cursor = match q.get("cursor").map(|c| c.trim()) {
        None | Some("") => None,
        Some(c) => Some(decodificar_cursor(c)?),
    };

    let conta: Option<(String, String, String)> = sqlx::query_as(
        "SELECT estado, escopo_acesso, COALESCE(email, '') FROM auth_contas WHERE pessoa = ?1",
    )
    .bind(&ator.pessoa)
    .fetch_optional(nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("i2l: ler conta: {e}")))?;
    let Some((estado, escopo, email)) = conta else {
        // Pessoa só de token, sem linha em `auth_contas`: não tem aviso nenhum.
        return Ok(resposta_privada(
            StatusCode::OK,
            json!({
                "ok": true,
                "itens": [],
                "contadores": contadores_json(&ContadoresAvisos::default()),
                "proximo_cursor": Value::Null,
            }),
        ));
    };
    if estado != "ativa" {
        return Err(ErroApi::novo(
            403,
            "conta.inativa",
            "Conta inativa não pode listar avisos.",
            false,
        ));
    }
    let so_apps = i64::from(escopo == "so_apps");
    let (cursor_t, cursor_id) = match cursor {
        Some((t, id)) => (Some(t), Some(id)),
        None => (None, None),
    };

    let mut linhas: Vec<LinhaAviso> = sqlx::query_as(
        "SELECT id, ref_push, titulo, detalhe, gravidade, categoria_push, origem_tipo, \
                origem_id, rota_destino, area_id, ocorrencias, lido_em, sinais_texto_json, \
                criado_em, atualizado_em \
           FROM avisos_central \
          WHERE destinatario = ?1 \
            AND (?2 = 0 OR origem_tipo IN ('app', 'sistema', 'seguranca')) \
            AND (?3 IS NULL OR area_id = ?3) \
            AND ( \
                ?4 = 'todos' \
                OR (?4 = 'nao_lidos' AND lido_em IS NULL) \
                OR (?4 = 'precisa_de_ti' AND lido_em IS NULL AND gravidade IN ('atencao', 'critico')) \
                OR (?4 = 'pessoas' AND origem_tipo = 'pessoa') \
                OR (?4 = 'rotinas' AND origem_tipo IN ('rotina', 'script')) \
            ) \
            AND (?5 IS NULL OR atualizado_em < ?5 OR (atualizado_em = ?5 AND id < ?6)) \
          ORDER BY atualizado_em DESC, id DESC \
          LIMIT ?7",
    )
    .bind(&ator.pessoa)
    .bind(so_apps)
    .bind(area.as_deref())
    .bind(filtro_sql(filtro))
    .bind(cursor_t)
    .bind(cursor_id.as_deref())
    .bind(i64::from(limite) + 1)
    .fetch_all(nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("i2l: listar avisos: {e}")))?;

    let limite_usize = usize::try_from(limite).unwrap_or(usize::MAX);
    let proximo_cursor = if linhas.len() > limite_usize {
        linhas.truncate(limite_usize);
        linhas.last().map(|l| codificar_cursor(l.14, &l.0))
    } else {
        None
    };
    let contadores = nucleo
        .c6
        .obter_contadores_avisos(&ator.pessoa)
        .await
        .map_err(erro_c6)?;
    let vinculos = if so_apps == 0 {
        let alvos: Vec<(String, String)> = linhas
            .iter()
            .map(|l| (l.7.clone(), l.8.clone()))
            .collect();
        resolver_vinculos_sessao(
            nucleo,
            &ator.pessoa,
            &email.trim().to_ascii_lowercase(),
            &alvos,
        )
        .await?
    } else {
        HashMap::new()
    };
    let itens: Vec<Value> = linhas
        .iter()
        .enumerate()
        .map(|(i, l)| visao_linha(l, vinculos.get(&i)))
        .collect();
    Ok(resposta_privada(
        StatusCode::OK,
        json!({
            "ok": true,
            "itens": itens,
            "contadores": contadores_json(&contadores),
            "proximo_cursor": proximo_cursor,
        }),
    ))
}

// ------------------------------------------------------------ POST /api/v1/por-ti/avisos/marcar-lidos

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoMarcarLidos {
    #[serde(default)]
    ids: Option<Vec<String>>,
    #[serde(default)]
    filtro: Option<String>,
}

/// Marca em lote (C6-16.3): `ids` (até 200) ou `filtro` (padrão: todos os não lidos). Só
/// contas `completo` (o repositório devolve `403 acesso.somente_apps`); aparelho `leitura`
/// já é barrado no filtro. Id alheio ou inexistente é ignorado: só os da pessoa contam.
async fn marcar_lidos(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_acao(&headers)?;
    chave_idempotencia(&headers)?;
    let c: CorpoMarcarLidos = json_corpo(&corpo)?;
    if escopo_acesso(nucleo, &ator.pessoa).await?.as_deref() == Some("so_apps") {
        return Err(somente_apps());
    }
    let agora = agora_s();

    let ids: Option<Vec<String>> = match (c.ids, c.filtro) {
        (Some(_), Some(_)) => {
            return Err(ErroApi::invalido("Use ids ou filtro, não os dois."));
        }
        (Some(lista), None) => {
            if lista.is_empty() || lista.len() > MAX_ITENS_POR_TI as usize {
                return Err(ErroApi::invalido("ids deve ter de 1 a 200 itens."));
            }
            if !lista.iter().all(|i| id_aviso_valido(i)) {
                return Err(ErroApi::invalido("ids contém identificador inválido."));
            }
            let mut unicos: Vec<String> = Vec::with_capacity(lista.len());
            for i in lista {
                if !unicos.contains(&i) {
                    unicos.push(i);
                }
            }
            Some(unicos)
        }
        (None, f) => match filtro_por_ti(f.as_deref())? {
            FiltroAvisosPorTi::Todos | FiltroAvisosPorTi::NaoLidos => None,
            outro => {
                let lista = nucleo
                    .c6
                    .listar_avisos_por_ti(&ator.pessoa, false, outro, None, MAX_ITENS_POR_TI)
                    .await
                    .map_err(erro_c6)?;
                let alvos: Vec<String> = lista
                    .itens
                    .into_iter()
                    .filter(|a| a.lido_em.is_none())
                    .map(|a| a.id)
                    .collect();
                if alvos.is_empty() {
                    return Ok(resposta(
                        StatusCode::OK,
                        json!({
                            "ok": true,
                            "marcados": 0,
                            "contadores": contadores_json(&lista.contadores),
                        }),
                    ));
                }
                Some(alvos)
            }
        },
    };

    let r = nucleo
        .c6
        .marcar_avisos_lidos_lote(&ator.pessoa, ids.as_deref(), agora)
        .await
        .map_err(erro_c6)?;
    if r.marcados_qtd > 0 {
        crate::i2_manutencao::cutucar_dreno(&srv);
        avisar_por_ti(
            &srv,
            &ator.pessoa,
            json!({
                "tipo": "lidos",
                "marcados": r.marcados_qtd,
                "nao_lidos_total": r.contadores.nao_lidos_total,
            }),
        );
    }
    Ok(resposta(
        StatusCode::OK,
        json!({
            "ok": true,
            "marcados": r.marcados_qtd,
            "contadores": contadores_json(&r.contadores),
        }),
    ))
}

// ------------------------------------------------------------ POST /api/v1/leituras

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoLeitura {
    recurso_tipo: String,
    recurso_id: String,
    /// Num aviso, lido é lido (não há posição). Nos outros recursos (M1-WIRE-2a), obrigatório:
    /// o cursor versionado `g1:<n>` (`crate::m1_push::leitura_de_recurso`).
    #[serde(default)]
    lido_ate: Option<Value>,
}

/// Marca um aviso próprio como lido (CM-25.3, C3-18.1): inclusive `so_apps` (nos avisos da
/// allowlist dele). Alheio ou inexistente: `404 aviso.nao_encontrado`, sem oráculo. Os outros
/// `recurso_tipo` (`sessao`, `conversa`, `duvida`, `entrega`, `permissao`) vão para o cursor
/// monotônico da M1-WIRE-2a (`crate::m1_push::leitura_de_recurso`); o push silencioso do aviso
/// sai do `leitura.atualizada` pelo despacho (`crate::m1_push`).
async fn registrar_leitura(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    ap: Option<Extension<crate::m1_aparelhos::AparelhoAutenticado>>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_acao(&headers)?;
    chave_idempotencia(&headers)?;
    let c: CorpoLeitura = json_corpo(&corpo)?;
    if c.recurso_tipo != "aviso" {
        if c.recurso_tipo.is_empty()
            || c.recurso_tipo.len() > 32
            || !c
                .recurso_tipo
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'_')
        {
            return Err(ErroApi::invalido("recurso_tipo inválido."));
        }
        let aparelho = ap.map(|Extension(a)| a.0.aparelho_id.clone());
        return crate::m1_push::leitura_de_recurso(
            &srv,
            &ator.pessoa,
            aparelho.as_deref(),
            &c.recurso_tipo,
            &c.recurso_id,
            c.lido_ate.as_ref(),
        )
        .await;
    }
    if !id_aviso_valido(&c.recurso_id) {
        return Err(aviso_nao_encontrado());
    }
    let r = nucleo
        .c6
        .marcar_aviso_lido(&ator.pessoa, &c.recurso_id, agora_s())
        .await
        .map_err(erro_c6_sem_oraculo)?;
    if r.marcados_qtd > 0 {
        crate::i2_manutencao::cutucar_dreno(&srv);
        avisar_por_ti(
            &srv,
            &ator.pessoa,
            json!({
                "tipo": "lidos",
                "marcados": r.marcados_qtd,
                "nao_lidos_total": r.contadores.nao_lidos_total,
            }),
        );
    }
    Ok(resposta(
        StatusCode::OK,
        json!({
            "ok": true,
            "recurso_tipo": "aviso",
            "recurso_id": c.recurso_id,
            "marcado": r.marcados_qtd > 0,
            "contadores": contadores_json(&r.contadores),
        }),
    ))
}

// ------------------------------------------------------------ POST /api/v1/apps/{app}/avisos

/// Segredo HMAC do app em claro (zerado ao sair) e se o app está `no_ar`. `None` quando o app
/// não existe, não tem segredo ou o cofre não abre: quem chama responde a mesma `401`.
/// Z9 (R7): leitura pelo leitor tipado do C4 (`obter_segredo_hmac_app`, Z4), não por SELECT.
pub(crate) async fn segredo_do_app(
    nucleo: &NucleoDominio,
    slug: &str,
) -> Result<Option<(Zeroizing<String>, bool)>, ErroApi> {
    let Some((cifrado, no_ar)) = nucleo
        .c4
        .obter_segredo_hmac_app(slug)
        .await
        .map_err(erro_c4)?
    else {
        return Ok(None);
    };
    let cifrado = Zeroizing::new(cifrado);
    if cifrado.is_empty() {
        return Ok(None);
    }
    // Escopo canônico do app no cofre (`app:<slug>`, HKDF-R13, `C4-17.1`).
    let Ok(escopo) = escopo_cofre_app(slug) else {
        return Ok(None);
    };
    Ok(nucleo
        .cofre
        .abrir_no_escopo(&escopo, &cifrado)
        .map(|claro| (Zeroizing::new(claro), no_ar)))
}

/// Papel efetivo da pessoa no app. `None` para as recusas esperadas do C4-12 (conta inexistente
/// ou inativa `401`, sem acesso `403`, app sumido `404`): a pessoa é filtrada em silêncio.
/// Qualquer outro erro (banco, `papeis_json` inválido) sobe como erro do servidor; o `5xx` do C4
/// sai como `503 servidor.interno` (PEND 52, item 4), antes do nonce, que não é gasto.
async fn papel_no_app(
    nucleo: &NucleoDominio,
    slug: &str,
    pessoa: &str,
) -> Result<Option<String>, ErroApi> {
    match nucleo.c4.resolver_acesso_app_efetivo(slug, pessoa).await {
        Ok(papel) => Ok(Some(papel)),
        Err(e) if matches!(e.status, 401 | 403 | 404) => Ok(None),
        Err(e) if e.status >= 500 => Err(ErroApi::interno(&format!(
            "i2l: resolver acesso ao app do aviso ({})",
            e.codigo
        ))),
        Err(e) => Err(erro_c4(e)),
    }
}

/// Quem recebe: só contas com acesso efetivo ao app (`C4-12`). Os outros são filtrados em
/// silêncio, sem dizer se existem. No máximo 50; por papel, mais de 50 ou varredura que não
/// esgota as contas é erro explícito, nunca entrega parcial calada.
pub(crate) async fn destinatarios_autorizados(
    nucleo: &NucleoDominio,
    slug: &str,
    destino: &DestinoAvisoApp,
) -> Result<Vec<String>, ErroApi> {
    let mut out: Vec<String> = Vec::new();
    match destino {
        DestinoAvisoApp::UmaPessoa(d) => {
            if papel_no_app(nucleo, slug, &d.pessoa).await?.is_some() {
                out.push(d.pessoa.clone());
            }
        }
        DestinoAvisoApp::ListaPessoas(d) => {
            for p in &d.pessoas {
                if out.contains(p) {
                    continue;
                }
                if papel_no_app(nucleo, slug, p).await?.is_some() {
                    out.push(p.clone());
                }
            }
        }
        DestinoAvisoApp::PorPapelApp(d) => {
            let mut ultima = String::new();
            let mut varridas: usize = 0;
            loop {
                let pagina: Vec<String> = sqlx::query_scalar(
                    "SELECT pessoa FROM auth_contas WHERE estado = 'ativa' AND pessoa > ?1 \
                     ORDER BY pessoa LIMIT ?2",
                )
                .bind(&ultima)
                .bind(PAGINA_CONTAS_PAPEL)
                .fetch_all(nucleo.pool_nucleo())
                .await
                .map_err(|e| ErroApi::interno(&format!("i2l: listar contas do papel: {e}")))?;
                let Some(fim) = pagina.last() else {
                    break;
                };
                ultima = fim.clone();
                let n = pagina.len();
                for p in pagina {
                    varridas += 1;
                    if papel_no_app(nucleo, slug, &p).await?.as_deref()
                        == Some(d.papel_app.as_str())
                    {
                        if out.len() >= AVISO_APP_MAX_DESTINATARIOS {
                            return Err(destino_app_invalido(
                                "destino.papel_app alcança mais de 50 pessoas; use destino.pessoas.",
                            ));
                        }
                        out.push(p);
                    }
                }
                if usize::try_from(PAGINA_CONTAS_PAPEL).is_ok_and(|t| n < t) {
                    break;
                }
                if varridas >= MAX_CONTAS_VARRIDAS_PAPEL {
                    crate::util::registrar(&format!(
                        "i2l: destino.papel_app truncado em {varridas} contas (app {slug})"
                    ));
                    let mut e = ErroApi::novo(
                        422,
                        "app.aviso_destino_grande_demais",
                        "Contas demais para resolver destino.papel_app; use destino.pessoas.",
                        false,
                    );
                    e.regra = Some(Box::new(Value::String("C4-26.3".to_owned())));
                    return Err(e);
                }
            }
        }
    }
    Ok(out)
}

pub(crate) fn validar_payload_app(p: &PayloadAvisoApp) -> Result<(), ErroApi> {
    match &p.destino {
        DestinoAvisoApp::UmaPessoa(d) => {
            if !pessoa_valida(&d.pessoa) {
                return Err(destino_app_invalido("destino.pessoa inválido."));
            }
        }
        DestinoAvisoApp::ListaPessoas(d) => {
            if d.pessoas.is_empty() || d.pessoas.len() > AVISO_APP_MAX_DESTINATARIOS {
                return Err(destino_app_invalido(
                    "destino.pessoas deve ter de 1 a 50 contas.",
                ));
            }
            if !d.pessoas.iter().all(|x| pessoa_valida(x)) {
                return Err(destino_app_invalido(
                    "destino.pessoas contém conta inválida.",
                ));
            }
        }
        DestinoAvisoApp::PorPapelApp(d) => {
            let papel = d.papel_app.as_str();
            if papel.is_empty() || papel.len() > 64 || papel.chars().any(char::is_control) {
                return Err(destino_app_invalido("destino.papel_app inválido."));
            }
        }
    }
    let n_titulo = p.titulo.trim().chars().count();
    if n_titulo == 0 || n_titulo > AVISO_APP_TITULO_MAX_CHARS {
        return Err(payload_app_invalido(
            "titulo deve ter entre 1 e 140 caracteres.",
        ));
    }
    if p.detalhe.chars().count() > AVISO_APP_DETALHE_MAX_CHARS {
        return Err(payload_app_invalido("detalhe excede 300 caracteres."));
    }
    if let Some(c) = p.caminho_app.as_deref()
        && !caminho_app_valido(c)
    {
        return Err(payload_app_invalido("caminho_app inválido."));
    }
    if let Some(a) = p.assunto_id.as_deref()
        && !assunto_app_valido(a)
    {
        return Err(payload_app_invalido(
            "assunto_id inválido (esperado ^[a-zA-Z0-9._:-]{1,64}$).",
        ));
    }
    Ok(())
}

/// Aviso assinado de app (C4-26 → pipeline C6-16). Ordem: teto de corpo → baldes por IP e global
/// (Z9, F4) → slug → segredo do app → assinatura (tempo constante, janela de 5 min, `no_ar`) → payload →
/// destinatários com acesso → nonce (`409`/`429`, primeira gravação) → emissão.
async fn aviso_de_app(
    State(srv): State<Arc<Srv>>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    if corpo.len() > LIMITE_CORPO_AVISO_APP_BYTES {
        return Err(ErroApi::novo(
            413,
            "pedido.grande_demais",
            "Corpo do pedido acima do limite.",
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
    contar_tentativa_aviso_app(&srv, ip)?;
    if !slug_app_valido(&slug) {
        return Err(falha_assinatura_app());
    }

    let cabecalho = headers
        .get(CABECALHO_APP_ASSINATURA)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let Ok(corpo_utf8) = std::str::from_utf8(&corpo) else {
        return Err(falha_assinatura_app());
    };
    let agora = agora_s();
    let segredo = segredo_do_app(nucleo, &slug).await?;
    // Sem app (ou sem segredo legível), a conferência roda sobre uma chave descartável e o
    // resultado é jogado fora. Isso aproxima o tempo dos casos, mas não o iguala: o caminho sem
    // app não abre o cofre, e `verificar_assinatura_aviso_app` sai antes do HMAC com o app fora do
    // ar ou cabeçalho vazio (`ciclo_vida_e_ponte.rs:4360-4362`). Igual é só a resposta (status e
    // corpo), em todos os casos.
    let verificada = match &segredo {
        Some((claro, no_ar)) => {
            verificar_assinatura_aviso_app(cabecalho, claro.as_bytes(), corpo_utf8, *no_ar, agora)
                .ok()
        }
        None => {
            let descartavel = [0x5au8; 32];
            let _ =
                verificar_assinatura_aviso_app(cabecalho, &descartavel, corpo_utf8, true, agora);
            None
        }
    };
    let (Some(verificada), Some((claro, _))) = (verificada, segredo) else {
        return Err(falha_assinatura_app());
    };

    let payload: PayloadAvisoApp = serde_json::from_str(corpo_utf8).map_err(|_| {
        payload_app_invalido("Payload JSON de aviso inválido ou com campos desconhecidos.")
    })?;
    validar_payload_app(&payload)?;

    // Destinatários antes do nonce: a assinatura já foi validada, e o C4-26.4 só pede as duas
    // coisas antes da entrega, sem ordem entre elas. Assim, um erro interno ao resolver o acesso
    // não gasta o nonce (o app pode repetir o mesmo pedido).
    let destinatarios = destinatarios_autorizados(nucleo, &slug, &payload.destino).await?;
    if let Err(r) = entregar_aviso_app(
        &srv,
        nucleo,
        &slug,
        &payload,
        destinatarios,
        &verificada.nonce_hash_sha256,
        claro,
        agora,
    )
    .await
    {
        return Ok(r);
    }

    // Nem contagem de entregues: o app não descobre quem tem ou não acesso.
    Ok(resposta(StatusCode::ACCEPTED, json!({ "ok": true })))
}

/// Baldes de tentativas de aviso de app, antes de qualquer leitura e nenhum pelo slug (Z9, F4):
/// por IP primeiro (mapa anônimo), depois o global (chave fixa). Recusa no por IP não gasta vaga
/// do global. Também para o aviso no contrato de compatibilidade dos apps.
pub(crate) fn contar_tentativa_aviso_app(srv: &Srv, ip: std::net::IpAddr) -> Result<(), ErroApi> {
    let msg_taxa = "Tentativas de aviso por minuto acima do limite.";
    if let Err(espera) = srv.taxa.contar_anonimo(
        &chave_ip(ip),
        "app_aviso_ip",
        TENTATIVAS_AVISO_APP_POR_IP_MINUTO,
    ) {
        return Err(muitos_em(msg_taxa, espera));
    }
    if let Err(espera) = srv.taxa.contar_com_espera(
        CHAVE_GLOBAL_AVISO_APP,
        "app_aviso_global",
        TENTATIVAS_AVISO_APP_GLOBAL_POR_MINUTO,
    ) {
        return Err(muitos_em(msg_taxa, espera));
    }
    Ok(())
}

/// Entrega de um aviso de app já autenticado e validado, aos `destinatarios` já filtrados pelo
/// acesso (`C4-12`): nonce (`409` replay, `429` teto de 60/h, primeira gravação), emissão no C6
/// com o segredo do app no redator e `por_ti.aviso` a cada um. Devolve quem recebeu; a recusa
/// sai pronta (com `Retry-After` no `429`). Também a usa o aviso no contrato de compatibilidade dos apps.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn entregar_aviso_app(
    srv: &Arc<Srv>,
    nucleo: &NucleoDominio,
    slug: &str,
    payload: &PayloadAvisoApp,
    destinatarios: Vec<String>,
    nonce_hash: &str,
    claro: Zeroizing<String>,
    agora: i64,
) -> Result<Vec<String>, Response> {
    // Primeira gravação: anti-replay e teto de 60/h por app, na mesma transação (C4-26.2/.3).
    if let Err((e, retry)) = nucleo
        .c4
        .registrar_nonce_aviso_app(slug, nonce_hash, payload.assunto_id.as_deref(), agora)
        .await
    {
        let err = erro_c4(e);
        return Err(match retry {
            Some(s) => com_retry_after(err, s),
            None => err.into_response(),
        });
    }

    // O próprio segredo do app entra no redator: o app não consegue vazá-lo pelo aviso.
    let mut redator = RedatorSegredos::novo();
    let _ = redator.registrar("segredo_app", claro.as_str());
    drop(claro);

    let gravidade = if payload.grave {
        GravidadeAviso::Critico
    } else {
        GravidadeAviso::Info
    };
    let rota = format!("/apps/{slug}/abrir");
    let chave_dedupe = payload.assunto_id.clone().unwrap_or_default();
    let mut falhas_internas: usize = 0;
    let mut entregues: Vec<String> = Vec::new();
    for pessoa in destinatarios {
        let req = NovoAvisoC6 {
            destinatario: pessoa.clone(),
            area_id: None,
            origem_tipo: "app".to_owned(),
            origem_id: slug.to_owned(),
            categoria_push: "aviso".to_owned(),
            gravidade,
            chave_dedupe: chave_dedupe.clone(),
            titulo: payload.titulo.trim().to_owned(),
            detalhe: payload.detalhe.trim().to_owned(),
            rota_destino: Some(rota.clone()),
            silencioso: false,
            // O teto de 60/h do app já foi cobrado por pedido em `apps_avisos_nonces`; contar
            // de novo por linha em `avisos_central` cortaria um aviso a 50 pessoas no 2º envio.
            origem_taxa: None,
            agora_s: agora,
        };
        match nucleo.c6.emitir_aviso(&req, &redator).await {
            Ok(ResultadoEmissaoAvisoC6::Aceito {
                aviso,
                deduplicado,
                contadores,
                ..
            }) => {
                avisar_por_ti(
                    srv,
                    &pessoa,
                    json!({
                        "tipo": if deduplicado { "atualizado" } else { "novo" },
                        "aviso_id": aviso.id,
                        "ref": aviso.ref_push,
                        "gravidade": aviso.gravidade.as_str(),
                        "nao_lidos_total": contadores.nao_lidos_total,
                    }),
                );
                entregues.push(pessoa);
            }
            Ok(ResultadoEmissaoAvisoC6::Limitado { .. }) => {}
            // Recusa do C6 para a pessoa (conta que ficou inativa entre a resolução e a emissão):
            // filtrada em silêncio, como no C4-12.
            Err(e) if e.status_http < 500 => {}
            // Falha interna: não derruba os outros destinatários, mas não sai como 202.
            Err(e) => {
                falhas_internas += 1;
                crate::util::registrar(&format!(
                    "i2l: aviso de app não entregue a um destinatário ({})",
                    e.codigo
                ));
            }
        }
    }
    if !entregues.is_empty() {
        crate::i2_manutencao::cutucar_dreno(srv);
    }
    if falhas_internas > 0 {
        // O nonce já foi gasto: o app reenvia com nonce novo; com `assunto_id`, quem já recebeu
        // ganha `ocorrencias + 1` em vez de aviso repetido.
        return Err(ErroApi::novo(
            503,
            "app.aviso_entrega_incompleta",
            "Falha interna ao entregar o aviso a parte dos destinatários; reenvie com nonce novo.",
            true,
        )
        .into_response());
    }
    Ok(entregues)
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn rotas_do_router_batem_com_rotas() {
        assert_eq!(ROTAS.len(), 6);
        assert!(ROTAS_PUBLICAS.iter().all(|r| ROTAS.contains(r)));
    }

    #[test]
    fn formatos() {
        assert!(slug_app_valido("achados"));
        assert!(!slug_app_valido("-x"));
        assert!(!slug_app_valido("Achados"));
        assert!(assunto_app_valido("pedido:42"));
        assert!(!assunto_app_valido("a b"));
        assert!(caminho_app_valido("/x/y"));
        assert!(!caminho_app_valido("//evil"));
        assert!(!caminho_app_valido("/../x"));
        assert!(id_aviso_valido("aviso_0123abcd"));
        assert!(!id_aviso_valido("x' OR 1=1"));
        assert!(pessoa_valida("ana"));
        assert!(!pessoa_valida(" ana"));
    }

    fn servico(escopos: &[&str]) -> Ator {
        Ator {
            pessoa: "ana".to_owned(),
            nome: "robo-da-ana".to_owned(),
            papel: crate::config::Papel::Usuario,
            tipo_ator: crate::config::TipoAtor::Servico,
            escopos: escopos.iter().map(|e| (*e).to_owned()).collect(),
        }
    }

    /// Só `Authorization: Bearer` com o escopo exato emite. O escopo sozinho, por outra forma
    /// de credencial, não basta; e escopo vizinho, prefixo ou outra caixa não valem.
    #[test]
    fn servico_so_emite_com_bearer_e_o_escopo_exato() {
        let com = servico(&[ESCOPO_AVISOS_EMITIR]);
        assert_eq!(ESCOPO_AVISOS_EMITIR, "avisos:emitir");
        assert_eq!(credencial_de_servico_emite(&com, Some("bearer")), Ok(()));
        let com_mais = servico(&["agentes:limites:ler", "avisos:emitir"]);
        assert_eq!(
            credencial_de_servico_emite(&com_mais, Some("bearer")),
            Ok(())
        );
        for modo in [
            None,
            Some("cookie"),
            Some("proxy"),
            Some("nenhum"),
            Some("Bearer"),
            Some(crate::m1_push::MODO_AVISOS),
            Some(crate::m1_aparelhos::MODO_DPOP),
        ] {
            assert_eq!(
                credencial_de_servico_emite(&com, modo),
                Err(RecusaServico::CredencialNaoAceita),
                "{modo:?}"
            );
        }
        let sem: [&[&str]; 7] = [
            &[],
            &["avisos:ler"],
            &["avisos:emitir:tudo"],
            &["avisos:emiti"],
            &["AVISOS:EMITIR"],
            &["avisos:*"],
            &["agentes:limites:ler"],
        ];
        for escopos in sem {
            assert_eq!(
                credencial_de_servico_emite(&servico(escopos), Some("bearer")),
                Err(RecusaServico::SemEscopo),
                "{escopos:?}"
            );
        }
    }

    #[test]
    fn conta_dona_do_token_tem_de_estar_ativa_e_completa() {
        assert_eq!(conta_dona_emite(Some(("completo", "ativa"))), Ok(()));
        assert_eq!(
            conta_dona_emite(Some(("so_apps", "ativa"))),
            Err(RecusaServico::ContaDonaSoApps)
        );
        // Escopo de acesso que o servidor não conhece: recusa, não deixa passar.
        assert_eq!(
            conta_dona_emite(Some(("outro", "ativa"))),
            Err(RecusaServico::ContaDonaSoApps)
        );
        for estado in ["suspensa", "convite_pendente", "", "Ativa"] {
            assert_eq!(
                conta_dona_emite(Some(("completo", estado))),
                Err(RecusaServico::ContaDonaInativa),
                "{estado:?}"
            );
        }
        assert_eq!(conta_dona_emite(None), Err(RecusaServico::ContaDonaInativa));
    }

    /// A lista de destinatários de um token é a conta dona e mais ninguém: comparação exata.
    #[test]
    fn destinatario_do_servico_e_so_a_conta_dona() {
        assert_eq!(destinatario_do_servico("ana", None), Ok("ana".to_owned()));
        assert_eq!(
            destinatario_do_servico("ana", Some("ana")),
            Ok("ana".to_owned())
        );
        for outro in [
            "bob", "adm", "", " ana", "ana ", "Ana", "ana\n", "*", "ana,bob",
        ] {
            assert_eq!(
                destinatario_do_servico("ana", Some(outro)),
                Err(RecusaServico::DestinatarioForaDaLista),
                "{outro:?}"
            );
        }
    }

    /// O `origem_id` do serviço nunca é nome de conta (S-4): uma conta `servico:ana` ou
    /// `servico` não divide com o token de `ana` o teto de 60/h, contado só por `origem_id`.
    #[test]
    fn origem_de_servico_fica_fora_do_alfabeto_de_conta() {
        for dona in ["ana", "a", "servico", "servico:ana", "ana@ex.com"] {
            assert!(crate::util::pessoa_valida(dona), "{dona}");
            let origem = format!("{PREFIXO_ORIGEM_SERVICO}{dona}");
            assert!(!crate::util::pessoa_valida(&origem), "{origem}");
        }
    }

    #[test]
    fn origem_do_servico_e_rotina_ou_script() {
        assert_eq!(origem_do_servico(None), OrigemServico::Aceita("script"));
        assert_eq!(
            origem_do_servico(Some("script")),
            OrigemServico::Aceita("script")
        );
        assert_eq!(
            origem_do_servico(Some("rotina")),
            OrigemServico::Aceita("rotina")
        );
        for forjada in ["sistema", "seguranca", "app"] {
            assert_eq!(
                origem_do_servico(Some(forjada)),
                OrigemServico::Forjada,
                "{forjada}"
            );
        }
        // Fora do vocabulário, inclusive as categorias de push da rota de pessoa e as outras
        // origens internas de `avisos_central`: inválida.
        for ruim in [
            "aviso",
            "duvida",
            "permissao",
            "entrega",
            "pessoa",
            "limite",
            "espera_no",
            "Rotina",
            " rotina",
            "",
        ] {
            assert_eq!(
                origem_do_servico(Some(ruim)),
                OrigemServico::Invalida,
                "{ruim:?}"
            );
        }
        // O que o caminho de serviço grava está na lista de origens dele.
        for aceita in [None, Some("script"), Some("rotina")] {
            let OrigemServico::Aceita(o) = origem_do_servico(aceita) else {
                continue;
            };
            assert!(ORIGENS_DE_SERVICO.contains(&o), "{o}");
        }
    }

    #[test]
    fn toda_recusa_de_servico_e_403_com_motivo_proprio() {
        let todas = [
            RecusaServico::CredencialNaoAceita,
            RecusaServico::SemEscopo,
            RecusaServico::ContaDonaInativa,
            RecusaServico::ContaDonaSoApps,
            RecusaServico::DestinatarioForaDaLista,
            RecusaServico::OrigemForjada,
        ];
        let mut motivos: Vec<&str> = todas.iter().map(|r| r.motivo()).collect();
        motivos.sort_unstable();
        motivos.dedup();
        assert_eq!(motivos.len(), todas.len());
        for r in todas {
            let e = r.erro();
            assert_eq!(e.status, 403, "{r:?}");
            assert!(!e.pode_repetir, "{r:?}");
        }
        assert_eq!(RecusaServico::SemEscopo.erro().codigo, "acesso.proibido");
        assert_eq!(
            RecusaServico::DestinatarioForaDaLista.erro().codigo,
            "acesso.proibido"
        );
        assert_eq!(
            RecusaServico::ContaDonaSoApps.erro().codigo,
            "acesso.somente_apps"
        );
    }

    #[test]
    fn texto_e_area_do_aviso() {
        assert_eq!(
            texto_do_aviso("  Oi  ", None).map_err(|e| e.status),
            Ok(("Oi".to_owned(), String::new()))
        );
        assert_eq!(
            texto_do_aviso(&"x".repeat(140), Some("y".repeat(300))).map_err(|e| e.status),
            Ok(("x".repeat(140), "y".repeat(300)))
        );
        for (titulo, detalhe) in [
            (String::new(), None),
            ("   ".to_owned(), None),
            ("x".repeat(141), None),
            ("ok".to_owned(), Some("y".repeat(301))),
        ] {
            assert_eq!(
                texto_do_aviso(&titulo, detalhe).map_err(|e| e.status),
                Err(400)
            );
        }
        assert!(area_do_aviso(None).is_ok());
        assert!(area_do_aviso(Some("trabalho")).is_ok());
        assert_eq!(area_do_aviso(Some("a b")).map_err(|e| e.status), Err(400));
        assert_eq!(area_do_aviso(Some("")).map_err(|e| e.status), Err(400));
    }
}
