//! M1-WIRE-2a: push direto `R$ 0` dos Clientes Nativos ligado ao servidor (`CADERNO-9` §5.1,
//! `CM-23` a `CM-26`). A regra mora na crate `nucleo-clientes-nativos` (`push`, `push_apns`,
//! `push_fcm`, `push_web`); aqui só fica a costura.
//!
//! - **Rotas** (`CM-25`, `CM-26`): `GET /api/v1/push/vapid`, `POST /api/v1/push/inscricoes`,
//!   `DELETE /api/v1/push/inscricoes/{id}` e `GET`/`PUT /api/v1/push/preferencias`.
//! - **Detalhe do aviso** (`CM-24.3`): `GET /api/v1/avisos/{ref}` continua no C6 (`c6_avisos`,
//!   `avisos_central.ref_push`). Este módulo só acrescenta a credencial estrita `avisos:ler`
//!   ([`autenticar_avisos`]): `Authorization: Avisos <token>`, conferido a cada pedido contra o
//!   banco (`validar_token_avisos`: token, aparelho, conta e épocas). Fora de
//!   `GET /api/v1/avisos/{ref}` é `403 escopo_proibido`; aparelho revogado é
//!   `401 aparelho_revogado` no pedido seguinte (sem cache, `<= 2 s`).
//! - **Leituras** (`CM-25.3`): `POST /api/v1/leituras` continua no C6 para `recurso_tipo = aviso`;
//!   os outros tipos (`sessao`, `conversa`, `duvida`, `entrega`, `permissao`) vêm para
//!   [`leitura_de_recurso`]: cursor `g1:<n>` monotônico em `estados_leitura`, push silencioso
//!   `cat = leitura` com `collapse_id` opaco para os outros aparelhos e evento
//!   `leitura.atualizada` no `eventos_outbox` (`cutucar_dreno` depois de gravar).
//! - **Despacho** ([`iniciar_despacho`], [`despachar_pendentes`]): ligado ao outbox existente. O
//!   C6 grava `aviso.criado`/`aviso.atualizado`/`leitura.atualizada` no `eventos_outbox` e chama
//!   `cutucar_dreno`; depois de cada dreno o laço central cutuca o despacho, que lê
//!   `eventos_consumo` além do próprio cursor (`LIMIT`), relê o aviso em `avisos_central` e manda
//!   o envelope neutro `{ref, cat, n}` só quando o C6 decidiu enviar naquele instante
//!   (`ultimo_push_em == criado_em` do evento: cobre `silencioso`, preferência e cooldown do C6).
//!   `n` vem de `avisos_contadores` (contador da escrita, nunca `COUNT`). O cursor é de memória:
//!   na subida ele começa nos eventos dos últimos [`JANELA_PARTIDA_S`] s, e a deduplicação da
//!   crate (`push_dedup_chaves`, `5 min`) segura repetição. Evento mais velho que
//!   [`IDADE_MAX_PUSH_S`] não vira push (aviso velho não toca o telefone).
//! - **Transporte**: [`EnviadorPushServidor`] escolhe o cliente real por canal (APNs `.p8`, FCM
//!   conta de serviço, Web Push VAPID), montado das chaves de escopo `time` em `chaves_cofre`
//!   (abertas pelo `Cofre`, nunca em arquivo nem log). Canal sem chave responde
//!   `ErroCredencialProvedor` (`push_desligado`): a crate não pune a inscrição. Os testes trocam o
//!   transporte por dublê ([`EstadoPush::trocar_enviador_para_teste`]); nada sai para a rede.
//!   A remoção de inscrição em `410`/`UNREGISTERED` é da crate (`enviar_push_neutro`).
//!
//! **Idempotência.** `POST inscricoes`, `DELETE inscricoes/{id}` e `PUT preferencias` usam
//! `com_idempotencia` por fora quando vem `Idempotency-Key` (o resumo do corpo da inscrição é HMAC:
//! leva o token do provedor). As respostas não têm segredo. `leituras` é upsert monotônico
//! (repetir não muda nada) e segue o C6 (chave aceita, não exigida).
//!
//! ## Assinaturas usadas (conferidas por leitura, sem compilar)
//!
//! `crates/clientes-nativos/src/push.rs`: `registrar_inscricao_push(&SqlitePool, &Cofre,
//! PedidoRegistrarInscricaoPush<'_>) -> Result<String, _>` `:767`; `salvar_preferencias_push(&SqlitePool,
//! &str, &PreferenciasPush, i64) -> Result<(), _>` `:1082`; `enviar_push_neutro(&SqlitePool,
//! &SqlitePool, &Cofre, &dyn EnviadorPush, PedidoRoteamentoPush<'_>) -> Result<RelatorioEnvioPush, _>`
//! `:1387`; `marcar_leitura_e_espelhar(.., PedidoMarcarLeituraEspelhar<'_>) -> Result<(u64,
//! RelatorioEnvioPush), _>` `:1920`; `trait EnviadorPush: Send + Sync { fn enviar(&self,
//! CanalPush, &str, &EnvelopePushProvedor, Option<&str>) -> Result<ResultadoEnvioPush, _> }` `:572`;
//! `RefOpacaPush::{gerar, parse_estrito}`, `CategoriaPush::parse`, `PayloadPushNeutro::novo`,
//! `derivar_collapse_id_opaco(&str, &str, &str) -> String`.
//! `crates/clientes-nativos/src/sessao_e_dpop.rs:1672` `validar_token_avisos(&SqlitePool, &str,
//! metodo: &str, rota: &str, agora_s: i64) -> Result<(pessoa, aparelho_id), _>`.
//! `push_apns.rs:112` `ConfigApns`, `:171` `ClienteApns::novo`; `push_fcm.rs:65` `ConfigFcm`,
//! `:145` `ClienteFcm::novo`; `push_web.rs:163` `ConfigWebPush`, `:215` `ClienteWebPush::novo`,
//! `:249` `chave_publica_vapid_b64url`. `delta_e_a4.rs:50` `CursorDelta::parse_estrito`.

#![allow(clippy::result_large_err)]

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use nucleo_clientes_nativos::ErroClienteNativo;
use nucleo_clientes_nativos::delta_e_a4::CursorDelta;
use nucleo_clientes_nativos::push::{
    CanalPush, CategoriaPush, EnvelopePushProvedor, EnviadorPush, PayloadPushNeutro,
    PedidoMarcarLeituraEspelhar, PedidoRegistrarInscricaoPush, PedidoRoteamentoPush,
    PreferenciasPush, RefOpacaPush, ResultadoEnvioPush, derivar_collapse_id_opaco,
    enviar_push_neutro, marcar_leitura_e_espelhar, registrar_inscricao_push,
    salvar_preferencias_push,
};
use nucleo_clientes_nativos::push_apns::{
    APNS_TIMEOUT_PADRAO_MS, AmbienteApns, ClienteApns, ConfigApns,
};
use nucleo_clientes_nativos::push_fcm::{ClienteFcm, ConfigFcm, FCM_TIMEOUT_PADRAO_MS};
use nucleo_clientes_nativos::push_web::{
    ClienteWebPush, ConfigWebPush, WEB_PUSH_TIMEOUT_PADRAO_MS, WEB_PUSH_TTL_PADRAO_S,
};
use nucleo_clientes_nativos::sessao_e_dpop::validar_token_avisos;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::api::{ErroApi, R};
use crate::autenticacao::Ator;
use crate::config::{Papel, TipoAtor};
use crate::i2_comum::{
    chave_idempotencia, com_idempotencia, exigir_acao, exigir_humano, json_corpo,
    resumo_corpo_idempotencia,
};
use crate::m1_aparelhos::{AparelhoAutenticado, erro};
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, util};

/// Dublê de transporte de push e a origem que ele declara (só testes).
type DublePush = (Arc<dyn EnviadorPush>, Option<String>);
/// `ref_push`, `categoria_push`, `destinatario`, `ultimo_push_em`, `lido_em` de um aviso.
type LinhaAvisoPush = (String, String, String, Option<i64>, Option<i64>);

/// Esquema de `Authorization` do token estrito `avisos:ler` (`CM-24.3`).
pub const ESQUEMA_AVISOS: &str = "Avisos";

/// Modo de autenticação gravado em [`Credencial::modo`] para o token `avisos:ler`.
pub const MODO_AVISOS: &str = "avisos";

/// Escopo único do [`Ator`] montado pelo token `avisos:ler`. O ator é `TipoAtor::Servico`
/// (nunca sessão de pessoa: `exigir_humano` e afins recusam), e só `obter_aviso` do C6 o aceita,
/// conferindo este escopo e [`MODO_AVISOS`].
pub const ESCOPO_AVISOS_LER: &str = "avisos:ler";

/// A única rota do token `avisos:ler`: `GET /api/v1/avisos/{ref}` com `ref` no formato do C6.
pub fn rota_do_token_avisos(metodo: &axum::http::Method, caminho: &str) -> bool {
    *metodo == axum::http::Method::GET
        && matches!(
            caminho.split('/').collect::<Vec<_>>().as_slice(),
            ["", "api", "v1", "avisos", r]
                if r.len() <= 128 && nucleo_agenda::c6::avisos::ref_push_valido(r)
        )
}

/// Na subida, o despacho começa nos eventos gravados a partir de `agora - JANELA_PARTIDA_S`.
pub const JANELA_PARTIDA_S: i64 = 120;

/// Evento de aviso mais velho que isso não vira push.
pub const IDADE_MAX_PUSH_S: i64 = 600;

/// Eventos lidos de `eventos_consumo` por lote do despacho.
const LOTE_DESPACHO: i64 = 200;

/// Lotes por passada (o resto fica para o próximo cutucão ou pulso).
const LOTES_POR_PASSADA: usize = 10;

/// Pulso do laço de despacho sem cutucão.
const PULSO_DESPACHO: Duration = Duration::from_secs(5);

/// Validade do transporte montado das chaves do cofre (rotação no cofre vale em até isso).
const TTL_TRANSPORTE: Duration = Duration::from_secs(300);

/// Corpo máximo de `POST /api/v1/push/inscricoes` e `PUT /api/v1/push/preferencias`.
const CORPO_MAX: usize = 8 * 1024;

/// Destino (token APNs/FCM ou `PushSubscription` em JSON) máximo.
const DESTINO_MAX: usize = 4096;

/// Nomes das chaves de escopo `time` (`dono_ou_app_id = '_'`) em `chaves_cofre`.
pub const CHAVE_VAPID_PEM: &str = "PUSH_VAPID_CHAVE_PEM";
pub const CHAVE_VAPID_CONTATO: &str = "PUSH_VAPID_CONTATO";
pub const CHAVE_APNS_P8: &str = "PUSH_APNS_CHAVE_P8";
pub const CHAVE_APNS_TEAM_ID: &str = "PUSH_APNS_TEAM_ID";
pub const CHAVE_APNS_KEY_ID: &str = "PUSH_APNS_KEY_ID";
pub const CHAVE_APNS_TOPICO: &str = "PUSH_APNS_TOPICO";
pub const CHAVE_APNS_AMBIENTE: &str = "PUSH_APNS_AMBIENTE";
pub const CHAVE_FCM_CONTA_SERVICO: &str = "PUSH_FCM_CONTA_SERVICO_JSON";

/// Tipos de recurso de leitura que este módulo atende (o `aviso` é do C6).
const RECURSOS_LEITURA: &[&str] = &["sessao", "conversa", "duvida", "entrega", "permissao"];

// ------------------------------------------------------------------ estado

/// Transporte montado e a chave pública VAPID (se houver), com a hora em que foi montado e a
/// impressão das chaves do cofre de onde saiu ([`impressao_chaves_push`]).
struct TransporteMontado {
    em: Instant,
    impressao: Option<String>,
    enviador: Arc<dyn EnviadorPush>,
    vapid_publica: Option<String>,
}

/// Chave pública VAPID guardada para `GET /api/v1/push/vapid`, com a impressão das chaves de que
/// saiu: só é derivada de novo (um PEM, nunca APNs/FCM) quando alguma chave de push muda.
struct VapidGuardada {
    impressao: String,
    publica: Option<String>,
}

/// Estado do push no servidor (um por processo, dentro de `EstadoClientesNativos`).
pub struct EstadoPush {
    /// Acorda o laço de despacho (cutucado depois de cada dreno do outbox).
    sinal: Notify,
    /// Cursor do despacho em `eventos_consumo` (`None` até a primeira passada). A trava também
    /// serializa as passadas.
    cursor: tokio::sync::Mutex<Option<u64>>,
    /// Hora da subida (base de [`JANELA_PARTIDA_S`]).
    subiu_em: i64,
    transporte: tokio::sync::Mutex<Option<TransporteMontado>>,
    /// Cache da chave pública VAPID (item 1).
    vapid: tokio::sync::Mutex<Option<VapidGuardada>>,
    /// Maior `seq` cuja anomalia do despacho já foi registrada: cada evento é
    /// registrado uma vez, mesmo relido depois (o despacho anda em ordem crescente de `seq`).
    anomalias_ate: std::sync::atomic::AtomicI64,
    /// Dublê de transporte (só testes). Com ele, nada lê o cofre nem vai à rede.
    dubles: Mutex<Option<DublePush>>,
}

impl Default for EstadoPush {
    fn default() -> Self {
        Self {
            sinal: Notify::new(),
            cursor: tokio::sync::Mutex::new(None),
            subiu_em: util::agora_unix(),
            transporte: tokio::sync::Mutex::new(None),
            vapid: tokio::sync::Mutex::new(None),
            anomalias_ate: std::sync::atomic::AtomicI64::new(0),
            dubles: Mutex::new(None),
        }
    }
}

impl std::fmt::Debug for EstadoPush {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EstadoPush")
            .field("subiu_em", &self.subiu_em)
            .finish_non_exhaustive()
    }
}

impl EstadoPush {
    /// Troca o transporte por um dublê (testes): nenhuma chave é lida e nada sai para a rede.
    /// `vapid_publica` é o que `GET /api/v1/push/vapid` devolve.
    pub fn trocar_enviador_para_teste(
        &self,
        enviador: Arc<dyn EnviadorPush>,
        vapid_publica: Option<String>,
    ) {
        *crate::travar(&self.dubles) = Some((enviador, vapid_publica));
    }
}

/// Acorda o despacho (chamado pelo dreno central depois de copiar o outbox).
pub fn cutucar_despacho(srv: &Srv) {
    srv.clientes_nativos.push.sinal.notify_one();
}

// ------------------------------------------------------------------ transporte

/// Escolhe o cliente real pelo canal. Canal sem chave no cofre: `ErroCredencialProvedor`
/// (`push_desligado`), que a crate registra sem punir a inscrição.
pub struct EnviadorPushServidor {
    apns: Option<ClienteApns>,
    fcm: Option<ClienteFcm>,
    web: Option<ClienteWebPush>,
}

impl EnviadorPushServidor {
    fn desligado() -> ResultadoEnvioPush {
        ResultadoEnvioPush::ErroCredencialProvedor {
            codigo_http: 503,
            motivo: "push_desligado".to_owned(),
        }
    }
}

impl EnviadorPush for EnviadorPushServidor {
    fn enviar(
        &self,
        canal: CanalPush,
        destino: &str,
        envelope: &EnvelopePushProvedor,
        collapse_id: Option<&str>,
    ) -> Result<ResultadoEnvioPush, ErroClienteNativo> {
        match canal {
            CanalPush::Apns => match &self.apns {
                Some(c) => c.enviar(canal, destino, envelope, collapse_id),
                None => Ok(Self::desligado()),
            },
            CanalPush::Fcm => match &self.fcm {
                Some(c) => c.enviar(canal, destino, envelope, collapse_id),
                None => Ok(Self::desligado()),
            },
            CanalPush::WebPush => match &self.web {
                Some(c) => c.enviar(canal, destino, envelope, collapse_id),
                None => Ok(Self::desligado()),
            },
        }
    }
}

/// Chave de escopo `time` aberta pelo cofre. Ausente, de outro tipo ou ilegível: `None` (sem log
/// do valor).
async fn chave_time(srv: &Srv, nome: &str) -> Option<Zeroizing<String>> {
    let linha: Option<(String, String)> = sqlx::query_as(
        "SELECT tipo_valor, valor_enc FROM chaves_cofre \
          WHERE nome = ?1 AND escopo = 'time' AND dono_ou_app_id = '_' LIMIT 1",
    )
    .bind(nome)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .ok()
    .flatten();
    let (tipo, enc) = linha?;
    if tipo != "secreto_local" {
        return None;
    }
    let escopo = crate::agentes_contas::escopo_cofre_chave("time", "_");
    srv.agentes
        .cofre
        .abrir_no_escopo(&escopo, &enc)
        .map(Zeroizing::new)
}

async fn montar_apns(srv: &Srv) -> Option<ClienteApns> {
    let p8 = chave_time(srv, CHAVE_APNS_P8).await?;
    let team = chave_time(srv, CHAVE_APNS_TEAM_ID).await?;
    let key = chave_time(srv, CHAVE_APNS_KEY_ID).await?;
    let topico = chave_time(srv, CHAVE_APNS_TOPICO).await?;
    let ambiente = match chave_time(srv, CHAVE_APNS_AMBIENTE)
        .await
        .as_deref()
        .map(|s| s.trim())
    {
        Some("sandbox") => AmbienteApns::Sandbox,
        _ => AmbienteApns::Producao,
    };
    let cfg = ConfigApns {
        team_id: team.trim().to_owned(),
        key_id: key.trim().to_owned(),
        topico_bundle_id: topico.trim().to_owned(),
        chave_p8_pem: p8,
        ambiente,
        timeout_ms: APNS_TIMEOUT_PADRAO_MS,
        expiracao_segundos_relativa: None,
        endpoint_loopback_teste: None,
    };
    match ClienteApns::novo(cfg) {
        Ok(c) => Some(c),
        Err(e) => {
            util::registrar(&format!("push: APNs desligado ({})", e.codigo));
            None
        }
    }
}

async fn montar_fcm(srv: &Srv) -> Option<ClienteFcm> {
    let bruto = chave_time(srv, CHAVE_FCM_CONTA_SERVICO).await?;
    let v: Value = serde_json::from_str(bruto.as_str()).ok()?;
    let texto = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
    let cfg = ConfigFcm {
        project_id: texto("project_id")?,
        client_email: texto("client_email")?,
        chave_privada_pkcs8_pem: Zeroizing::new(texto("private_key")?),
        timeout_ms: FCM_TIMEOUT_PADRAO_MS,
        endpoint_oauth_loopback_teste: None,
        endpoint_fcm_loopback_teste: None,
    };
    match ClienteFcm::novo(cfg) {
        Ok(c) => Some(c),
        Err(e) => {
            util::registrar(&format!("push: FCM desligado ({})", e.codigo));
            None
        }
    }
}

async fn montar_web(srv: &Srv) -> Option<ClienteWebPush> {
    let pem = chave_time(srv, CHAVE_VAPID_PEM).await?;
    let contato = chave_time(srv, CHAVE_VAPID_CONTATO).await?;
    let cfg = ConfigWebPush {
        subject: contato.trim().to_owned(),
        chave_vapid_pkcs8_pem: pem,
        vapid_jwt_ttl_s: 3_600,
        ttl_mensagem_s: WEB_PUSH_TTL_PADRAO_S,
        timeout_ms: WEB_PUSH_TIMEOUT_PADRAO_MS,
        endpoint_loopback_teste: None,
    };
    match ClienteWebPush::novo(cfg) {
        Ok(c) => Some(c),
        Err(e) => {
            util::registrar(&format!("push: Web Push desligado ({})", e.codigo));
            None
        }
    }
}

/// Impressão das chaves de push do cofre: SHA-256 dos nomes e dos valores **cifrados** das
/// linhas `PUSH_*` de escopo `time` (nada é aberto nem decodificado). Qualquer troca, criação ou
/// remoção de chave muda a impressão (o valor cifrado leva nonce novo). `None` se o banco falhar.
async fn impressao_chaves_push(srv: &Srv) -> Option<String> {
    let linhas: Vec<(String, String)> = sqlx::query_as(
        "SELECT nome, valor_enc FROM chaves_cofre \
          WHERE escopo = 'time' AND dono_ou_app_id = '_' AND nome GLOB 'PUSH_*' \
          ORDER BY nome LIMIT 32",
    )
    .fetch_all(srv.banco.pool_nucleo())
    .await
    .ok()?;
    let mut bruto = String::new();
    for (nome, enc) in &linhas {
        bruto.push_str(nome);
        bruto.push('\0');
        bruto.push_str(enc);
        bruto.push('\n');
    }
    Some(util::sha256_hex(bruto.as_bytes()))
}

/// Chave pública VAPID para `GET /api/v1/push/vapid` sem montar os clientes de envio: o dublê,
/// ou a guardada enquanto a impressão das chaves não muda; mudou, deriva só do PEM VAPID.
async fn vapid_publica(srv: &Srv) -> Option<String> {
    let est = &srv.clientes_nativos.push;
    let duble = crate::travar(&est.dubles).clone();
    if let Some((_, v)) = duble {
        return v;
    }
    let impressao = impressao_chaves_push(srv).await;
    let mut guardada = est.vapid.lock().await;
    if let Some(g) = guardada.as_ref()
        && impressao.as_deref().is_none_or(|i| g.impressao == i)
    {
        // Mesma impressão, ou leitura da impressão que falhou: fica a guardada;
        // só uma impressão lida e diferente remonta.
        return g.publica.clone();
    }
    let publica = montar_web(srv)
        .await
        .map(|c| c.chave_publica_vapid_b64url().to_owned());
    if let Some(i) = impressao {
        *guardada = Some(VapidGuardada {
            impressao: i,
            publica: publica.clone(),
        });
    }
    publica
}

/// O transporte em uso (dublê, ou o montado do cofre enquanto a impressão das chaves não muda e
/// há menos de [`TTL_TRANSPORTE`]) e a chave pública VAPID.
async fn transporte(srv: &Srv) -> (Arc<dyn EnviadorPush>, Option<String>) {
    let est = &srv.clientes_nativos.push;
    let duble = crate::travar(&est.dubles).clone();
    if let Some((e, v)) = duble {
        return (e, v);
    }
    let impressao = impressao_chaves_push(srv).await;
    let mut t = est.transporte.lock().await;
    if let Some(m) = t.as_ref()
        && (impressao.is_none() || (m.em.elapsed() < TTL_TRANSPORTE && m.impressao == impressao))
    {
        // Revisão: leitura da impressão que falhou (banco indisponível) mantém o
        // transporte em uso; só uma impressão lida e diferente (ou o TTL) remonta.
        return (Arc::clone(&m.enviador), m.vapid_publica.clone());
    }
    let web = montar_web(srv).await;
    let vapid_publica = web
        .as_ref()
        .map(|c| c.chave_publica_vapid_b64url().to_owned());
    let enviador: Arc<dyn EnviadorPush> = Arc::new(EnviadorPushServidor {
        apns: montar_apns(srv).await,
        fcm: montar_fcm(srv).await,
        web,
    });
    *t = Some(TransporteMontado {
        em: Instant::now(),
        impressao,
        enviador: Arc::clone(&enviador),
        vapid_publica: vapid_publica.clone(),
    });
    (enviador, vapid_publica)
}

// ------------------------------------------------------------------ autenticação avisos:ler

/// `Authorization: Avisos <token>`: o token estrito `avisos:ler` (`CM-24.3`). `None` quando o
/// pedido usa outro esquema. Só `GET /api/v1/avisos/{ref}` aceita (`403 escopo_proibido` nas
/// outras rotas, antes de olhar o token); aparelho, conta ou épocas inválidos dão
/// `401 aparelho_revogado`, relidos do banco a cada pedido.
pub(crate) async fn autenticar_avisos(
    srv: &Srv,
    partes: &Parts,
) -> Option<Result<(Result<Ator, &'static str>, Credencial), ErroApi>> {
    let auth = partes.headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (esquema, token) = auth.split_once(' ')?;
    if !esquema.eq_ignore_ascii_case(ESQUEMA_AVISOS) {
        return None;
    }
    let token = token.trim().to_owned();
    Some(autenticar_avisos_interno(srv, partes, &token).await)
}

async fn autenticar_avisos_interno(
    srv: &Srv,
    partes: &Parts,
    token: &str,
) -> Result<(Result<Ator, &'static str>, Credencial), ErroApi> {
    if partes.headers.get_all(header::AUTHORIZATION).iter().count() != 1 {
        return Err(ErroApi::novo(
            401,
            "token_avisos_invalido",
            "Mais de um cabeçalho Authorization.",
            false,
        ));
    }
    // Revisão (defesa em profundidade): a crate também confere método e rota, mas aqui a
    // trava vem antes de qualquer consulta ao banco.
    if !rota_do_token_avisos(&partes.method, partes.uri.path()) {
        return Err(ErroApi::novo(
            403,
            "escopo_proibido",
            "O token avisos:ler só lê o detalhe do aviso.",
            false,
        ));
    }
    let (pessoa, _aparelho_id) = validar_token_avisos(
        srv.banco.pool_nucleo(),
        token,
        partes.method.as_str(),
        partes.uri.path(),
        util::agora_unix(),
    )
    .await
    .map_err(|e| {
        if e.status >= 500 {
            erro(e)
        } else {
            ErroApi::novo(e.status, &e.codigo, &e.mensagem, false)
        }
    })?;
    let nome: String = sqlx::query_scalar("SELECT nome FROM auth_contas WHERE pessoa = ?1 LIMIT 1")
        .bind(&pessoa)
        .fetch_optional(srv.banco.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("ler nome da conta: {e}")))?
        .unwrap_or_default();
    // Marca própria: não é sessão de pessoa (`TipoAtor::Servico`, sem papel de administrador),
    // com o único escopo `avisos:ler`.
    let ator = Ator {
        pessoa,
        nome,
        papel: Papel::Usuario,
        tipo_ator: TipoAtor::Servico,
        escopos: vec![ESCOPO_AVISOS_LER.to_owned()],
    };
    Ok((
        Ok(ator),
        Credencial {
            modo: MODO_AVISOS,
            sessao_web: None,
            escopo_aparelho: None,
        },
    ))
}

// ------------------------------------------------------------------ rotas

pub fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/push/vapid", get(vapid))
        .route("/api/v1/push/inscricoes", post(inscrever))
        .route("/api/v1/push/inscricoes/{id}", delete(desinscrever))
        .route(
            "/api/v1/push/preferencias",
            get(ler_preferencias).put(gravar_preferencias),
        )
        .route(
            "/api/v1/config/avisos",
            get(ler_config_avisos).put(gravar_config_avisos),
        )
        .route(
            "/api/v1/config/avisos/aparelhos",
            post(testar_aparelho_avisos),
        )
}

fn responder(r: R) -> Response {
    r.unwrap_or_else(IntoResponse::into_response)
}

/// Dado da pessoa: nunca em cache.
fn privada(status: StatusCode, v: Value) -> Response {
    let mut r = (status, Json(v)).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn corpo_limitado(b: &Bytes) -> Result<(), ErroApi> {
    if b.len() > CORPO_MAX {
        return Err(ErroApi::novo(
            413,
            "pedido.grande_demais",
            "Corpo do pedido acima do limite.",
            false,
        ));
    }
    Ok(())
}

fn id_inscricao_valido(s: &str) -> bool {
    (16..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn inscricao_nao_encontrada() -> ErroApi {
    ErroApi::novo(
        404,
        "push.inscricao_nao_encontrada",
        "Inscrição de push não encontrada.",
        false,
    )
}

/// `GET /api/v1/push/vapid` (`CM-23`, `CM-25.1`): chave pública VAPID (não é segredo) para o
/// `applicationServerKey`. Sem chave no cofre: `ligado: false`.
async fn vapid(State(srv): State<Arc<Srv>>, Extension(ident): Extension<Identidade>) -> Response {
    responder(vapid_interno(&srv, &ident).await)
}

async fn vapid_interno(srv: &Srv, ident: &Identidade) -> R {
    exigir_humano(srv, ident)?;
    // Revisão: só a chave pública, em cache invalidado pela impressão das chaves do
    // cofre; APNs/FCM nunca são montados aqui.
    let publica = vapid_publica(srv).await;
    Ok(privada(
        StatusCode::OK,
        json!({ "ok": true, "ligado": publica.is_some(), "chave_publica": publica }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoInscricao {
    canal: String,
    /// Token APNs/FCM (texto) ou `PushSubscription` (objeto ou texto JSON) no Web Push.
    destino: Value,
    #[serde(default)]
    topico_app: Option<String>,
}

fn topico_valido(t: &str) -> bool {
    t.len() <= 255
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `POST /api/v1/push/inscricoes` (`CM-25.1`): vincula o token do provedor ao aparelho (DPoP) ou
/// à sessão de navegador (cookie, só `web_push`) que pede. O destino fica cifrado no cofre (escopo
/// da pessoa); a resposta não o devolve.
async fn inscrever(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    ap: Option<Extension<AparelhoAutenticado>>,
    c: HeaderMap,
    b: Bytes,
) -> Response {
    responder(inscrever_interno(&srv, &ident, &cred, ap, &c, &b).await)
}

async fn inscrever_interno(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    ap: Option<Extension<AparelhoAutenticado>>,
    c: &HeaderMap,
    b: &Bytes,
) -> R {
    let (ator, _) = exigir_humano(srv, ident)?;
    exigir_acao(c)?;
    let chave = chave_idempotencia(c)?;
    corpo_limitado(b)?;
    let d: CorpoInscricao = json_corpo(b)?;
    let canal = CanalPush::parse(d.canal.trim())
        .ok_or_else(|| ErroApi::invalido("canal deve ser apns, fcm ou web_push."))?;
    let destino = match (&d.destino, canal) {
        (Value::String(s), _) => s.clone(),
        (Value::Object(_), CanalPush::WebPush) => d.destino.to_string(),
        _ => return Err(ErroApi::invalido("destino inválido para o canal.")),
    };
    if destino.is_empty() || destino.len() > DESTINO_MAX {
        return Err(ErroApi::invalido("destino vazio ou acima de 4 KiB."));
    }
    let topico = d.topico_app.unwrap_or_default();
    if !topico_valido(&topico) {
        return Err(ErroApi::invalido("topico_app inválido."));
    }
    let aparelho = ap.map(|Extension(a)| a.0);
    let (aparelho_id, sessao_web) = match (&aparelho, cred.sessao_web.as_deref()) {
        (Some(a), _) => (Some(a.aparelho_id.clone()), None),
        (None, Some(h)) => {
            if canal != CanalPush::WebPush {
                return Err(ErroApi::novo(
                    400,
                    "push.canal_invalido",
                    "Sessão de navegador só se inscreve em web_push.",
                    false,
                ));
            }
            (None, Some(h.to_owned()))
        }
        (None, None) => {
            return Err(ErroApi::novo(
                403,
                "push.origem_obrigatoria",
                "Inscrição de push só por aparelho (DPoP) ou sessão de navegador.",
                false,
            ));
        }
    };
    let pessoa: &str = &ator.pessoa;
    let efeito = move || async move {
        let id = registrar_inscricao_push(
            srv.banco.pool_nucleo(),
            &srv.agentes.cofre,
            PedidoRegistrarInscricaoPush {
                pessoa,
                aparelho_id: aparelho_id.as_deref(),
                sessao_web_hash: sessao_web.as_deref(),
                canal,
                destino_claro: &destino,
                topico_app: &topico,
                agora_s: util::agora_unix(),
            },
        )
        .await
        .map_err(erro)?;
        Ok::<Response, ErroApi>(privada(
            StatusCode::CREATED,
            json!({ "ok": true, "inscricao_id": id, "canal": canal.como_str() }),
        ))
    };
    match chave {
        Some(k) => {
            // O corpo leva o token do provedor: resumo HMAC, nunca SHA-256 puro.
            let resumo = resumo_corpo_idempotencia(srv, b)?;
            com_idempotencia(
                srv,
                pessoa,
                "POST",
                "/api/v1/push/inscricoes",
                &k,
                &resumo,
                efeito,
            )
            .await
        }
        None => efeito().await,
    }
}

/// `DELETE /api/v1/push/inscricoes/{id}` (`CM-25.1`): só a pessoa dona; vindo de aparelho, só a
/// inscrição do próprio aparelho. Alheia ou inexistente: o mesmo `404`.
async fn desinscrever(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    ap: Option<Extension<AparelhoAutenticado>>,
    Path(id): Path<String>,
    c: HeaderMap,
) -> Response {
    responder(desinscrever_interno(&srv, &ident, ap, &id, &c).await)
}

async fn desinscrever_interno(
    srv: &Srv,
    ident: &Identidade,
    ap: Option<Extension<AparelhoAutenticado>>,
    id: &str,
    c: &HeaderMap,
) -> R {
    let (ator, _) = exigir_humano(srv, ident)?;
    exigir_acao(c)?;
    let chave = chave_idempotencia(c)?;
    if !id_inscricao_valido(id) {
        return Err(inscricao_nao_encontrada());
    }
    let aparelho_id = ap.map(|Extension(a)| a.0.aparelho_id.clone());
    let pessoa: &str = &ator.pessoa;
    let efeito = move || async move {
        let r = sqlx::query(
            "DELETE FROM push_inscricoes \
              WHERE id = ?1 AND pessoa = ?2 AND (?3 IS NULL OR aparelho_id = ?3)",
        )
        .bind(id)
        .bind(pessoa)
        .bind(aparelho_id.as_deref())
        .execute(srv.banco.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("remover inscrição de push: {e}")))?;
        if r.rows_affected() == 0 {
            return Err(inscricao_nao_encontrada());
        }
        Ok::<Response, ErroApi>(privada(
            StatusCode::OK,
            json!({ "ok": true, "inscricao_id": id, "removida": true }),
        ))
    };
    match chave {
        Some(k) => {
            let rota = format!("/api/v1/push/inscricoes/{id}");
            let resumo = util::sha256_hex(rota.as_bytes());
            com_idempotencia(srv, pessoa, "DELETE", &rota, &k, &resumo, efeito).await
        }
        None => efeito().await,
    }
}

/// Deslocamento fixo (minutos) do fuso aceito em `fuso_iana`. Lista fechada: `UTC`, os fusos do
/// Brasil (sem horário de verão desde 2019) e deslocamento fixo `±HH:MM`. Sem base de fusos no
/// servidor, outro nome IANA é recusado (`400`) em vez de ser lido errado.
pub fn deslocamento_do_fuso(fuso: &str) -> Option<i32> {
    let f = fuso.trim();
    let fixo = match f {
        "UTC" | "Etc/UTC" | "GMT" => Some(0),
        "America/Noronha" => Some(-120),
        "America/Sao_Paulo" | "America/Bahia" | "America/Fortaleza" | "America/Recife"
        | "America/Belem" | "America/Maceio" | "America/Araguaina" | "America/Santarem" => {
            Some(-180)
        }
        "America/Manaus"
        | "America/Cuiaba"
        | "America/Campo_Grande"
        | "America/Porto_Velho"
        | "America/Boa_Vista" => Some(-240),
        "America/Rio_Branco" | "America/Eirunepe" => Some(-300),
        _ => None,
    };
    if fixo.is_some() {
        return fixo;
    }
    // `±HH:MM`
    let b = f.as_bytes();
    if b.len() != 6 || b[3] != b':' {
        return None;
    }
    let sinal = match b[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let hh: i32 = f.get(1..3)?.parse().ok()?;
    let mm: i32 = f.get(4..6)?.parse().ok()?;
    if mm >= 60 {
        return None;
    }
    let total = sinal * (hh * 60 + mm);
    (-720..=840).contains(&total).then_some(total)
}

async fn preferencias_de(srv: &Srv, pessoa: &str) -> Result<PreferenciasPush, ErroApi> {
    let linha = sqlx::query(
        "SELECT duvida, permissao, aviso, entrega, silencio_inicio_min, silencio_fim_min, fuso_iana \
           FROM push_preferencias WHERE pessoa = ?1 LIMIT 1",
    )
    .bind(pessoa)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("ler preferências de push: {e}")))?;
    let Some(l) = linha else {
        return Ok(PreferenciasPush::default());
    };
    let bit = |c: &str| l.try_get::<i64, _>(c).map(|v| v == 1).unwrap_or(true);
    let minuto = |c: &str| {
        l.try_get::<Option<i64>, _>(c)
            .ok()
            .flatten()
            .and_then(|v| u16::try_from(v).ok())
    };
    Ok(PreferenciasPush {
        duvida: bit("duvida"),
        permissao: bit("permissao"),
        aviso: bit("aviso"),
        entrega: bit("entrega"),
        silencio_inicio_min: minuto("silencio_inicio_min"),
        silencio_fim_min: minuto("silencio_fim_min"),
        fuso_iana: l
            .try_get::<String, _>("fuso_iana")
            .unwrap_or_else(|_| "UTC".to_owned()),
    })
}

fn preferencias_json(p: &PreferenciasPush) -> Value {
    json!({
        "ok": true,
        "duvida": p.duvida,
        "permissao": p.permissao,
        "aviso": p.aviso,
        "entrega": p.entrega,
        "silencio_inicio_min": p.silencio_inicio_min,
        "silencio_fim_min": p.silencio_fim_min,
        "fuso_iana": p.fuso_iana,
    })
}

/// `GET /api/v1/push/preferencias` (`CM-26`). Sem linha: o padrão (tudo ligado, sem silêncio).
async fn ler_preferencias(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Response {
    responder(ler_preferencias_interno(&srv, &ident).await)
}

async fn ler_preferencias_interno(srv: &Srv, ident: &Identidade) -> R {
    let (ator, _) = exigir_humano(srv, ident)?;
    let p = preferencias_de(srv, &ator.pessoa).await?;
    Ok(privada(StatusCode::OK, preferencias_json(&p)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPreferencias {
    duvida: bool,
    permissao: bool,
    aviso: bool,
    entrega: bool,
    #[serde(default)]
    silencio_inicio_min: Option<u16>,
    #[serde(default)]
    silencio_fim_min: Option<u16>,
    fuso_iana: String,
}

/// `PUT /api/v1/push/preferencias` (`CM-26`): troca o conjunto inteiro (categorias, janela de
/// silêncio e fuso). Aparelho `leitura` recebe `403` (lista fechada da crate, `CM-13`).
async fn gravar_preferencias(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    c: HeaderMap,
    b: Bytes,
) -> Response {
    responder(gravar_preferencias_interno(&srv, &ident, &c, &b).await)
}

async fn gravar_preferencias_interno(srv: &Srv, ident: &Identidade, c: &HeaderMap, b: &Bytes) -> R {
    let (ator, _) = exigir_humano(srv, ident)?;
    exigir_acao(c)?;
    let chave = chave_idempotencia(c)?;
    corpo_limitado(b)?;
    let d: CorpoPreferencias = json_corpo(b)?;
    if deslocamento_do_fuso(&d.fuso_iana).is_none() {
        return Err(ErroApi::invalido(
            "fuso_iana fora da lista aceita (UTC, fusos do Brasil ou ±HH:MM).",
        ));
    }
    let prefs = PreferenciasPush {
        duvida: d.duvida,
        permissao: d.permissao,
        aviso: d.aviso,
        entrega: d.entrega,
        silencio_inicio_min: d.silencio_inicio_min,
        silencio_fim_min: d.silencio_fim_min,
        fuso_iana: d.fuso_iana.trim().to_owned(),
    };
    let pessoa: &str = &ator.pessoa;
    let efeito = move || async move {
        salvar_preferencias_push(srv.banco.pool_nucleo(), pessoa, &prefs, util::agora_unix())
            .await
            .map_err(erro)?;
        Ok::<Response, ErroApi>(privada(StatusCode::OK, preferencias_json(&prefs)))
    };
    match chave {
        Some(k) => {
            let resumo = util::sha256_hex(b);
            com_idempotencia(
                srv,
                pessoa,
                "PUT",
                "/api/v1/push/preferencias",
                &k,
                &resumo,
                efeito,
            )
            .await
        }
        None => efeito().await,
    }
}

// ------------------------------------------------------------------ /config/avisos (W-68.2)

const GATILHOS_AVISOS_VALIDOS: &[&str] = &[
    "permissao",
    "duvida",
    "entrega",
    "rotina_falhou",
    "conversa_parada",
    "limite_conta",
    "atualizacao",
    "resposta_colega",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoSilencioAvisos {
    #[serde(default)]
    ligado: bool,
    #[serde(default = "padrao_inicio_silencio")]
    inicio: String,
    #[serde(default = "padrao_fim_silencio")]
    fim: String,
    #[serde(default = "padrao_true")]
    excecoes_criticas: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoSomAvisos {
    #[serde(default = "padrao_true")]
    ligado: bool,
    #[serde(default = "padrao_timbre_sino")]
    timbre: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoConfigAvisos {
    #[serde(default)]
    navegador: bool,
    #[serde(default = "padrao_resumo_email")]
    resumo_email: String,
    #[serde(default)]
    gatilhos: serde_json::Map<String, Value>,
    silencio: CorpoSilencioAvisos,
    som: CorpoSomAvisos,
    #[serde(default)]
    etag_base: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoTestarAparelhoAvisos {
    acao: String,
    aparelho_id: String,
}

fn padrao_inicio_silencio() -> String {
    "22:00".to_owned()
}
fn padrao_fim_silencio() -> String {
    "07:00".to_owned()
}
fn padrao_timbre_sino() -> String {
    "sino".to_owned()
}
fn padrao_resumo_email() -> String {
    "nunca".to_owned()
}
fn padrao_true() -> bool {
    true
}

fn parse_hora_mm(bruto: &str) -> Option<(u16, String)> {
    let s = bruto.trim();
    let (h_txt, m_txt) = s.split_once(':')?;
    if h_txt.len() != 2 || m_txt.len() != 2 {
        return None;
    }
    let h: u16 = h_txt.parse().ok()?;
    let m: u16 = m_txt.parse().ok()?;
    if h >= 24 || m >= 60 {
        return None;
    }
    Some((h * 60 + m, format!("{h:02}:{m:02}")))
}

fn minutos_para_hhmm(min: Option<u16>, fallback: &str) -> String {
    match min {
        Some(v) if v < 1440 => format!("{:02}:{:02}", v / 60, v % 60),
        _ => fallback.to_owned(),
    }
}

fn trigger_push_ativo(
    gatilhos: &serde_json::Map<String, Value>,
    chave: &str,
    padrao: bool,
) -> bool {
    gatilhos
        .get(chave)
        .and_then(|v| v.get("push"))
        .and_then(Value::as_bool)
        .unwrap_or(padrao)
}

async fn config_avisos_json_de(srv: &Srv, pessoa: &str) -> Result<Value, ErroApi> {
    let linha = sqlx::query(
        "SELECT navegador, resumo_email, gatilhos_json, silencio_json, som_json, etag \
           FROM config_avisos_pessoa WHERE pessoa = ?1 LIMIT 1",
    )
    .bind(pessoa)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("ler config_avisos_pessoa: {e}")))?;

    if let Some(l) = linha {
        let navegador = l.try_get::<i64, _>("navegador").unwrap_or(0) == 1;
        let resumo_email = l
            .try_get::<String, _>("resumo_email")
            .unwrap_or_else(|_| "nunca".to_owned());
        let gatilhos: Value = l
            .try_get::<String, _>("gatilhos_json")
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .filter(Value::is_object)
            .unwrap_or_else(|| json!({}));
        let silencio: Value = l
            .try_get::<String, _>("silencio_json")
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .filter(Value::is_object)
            .unwrap_or_else(|| {
                json!({ "ligado": false, "inicio": "22:00", "fim": "07:00", "excecoes_criticas": true })
            });
        let som: Value = l
            .try_get::<String, _>("som_json")
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .filter(Value::is_object)
            .unwrap_or_else(|| json!({ "ligado": true, "timbre": "sino" }));
        let etag = l
            .try_get::<String, _>("etag")
            .unwrap_or_else(|_| "av1".to_owned());
        return Ok(json!({
            "ok": true,
            "navegador": navegador,
            "resumo_email": resumo_email,
            "gatilhos": gatilhos,
            "silencio": silencio,
            "som": som,
            "etag": etag,
        }));
    }

    let p = preferencias_de(srv, pessoa).await?;
    let silencio_ligado = p.silencio_inicio_min.is_some() && p.silencio_fim_min.is_some();
    Ok(json!({
        "ok": true,
        "navegador": false,
        "resumo_email": "nunca",
        "gatilhos": {
            "permissao": { "push": p.permissao, "email": false },
            "duvida": { "push": p.duvida, "email": false },
            "entrega": { "push": p.entrega, "email": false },
            "rotina_falhou": { "push": p.aviso, "email": false }
        },
        "silencio": {
            "ligado": silencio_ligado,
            "inicio": minutos_para_hhmm(p.silencio_inicio_min, "22:00"),
            "fim": minutos_para_hhmm(p.silencio_fim_min, "07:00"),
            "excecoes_criticas": true
        },
        "som": { "ligado": true, "timbre": "sino" },
        "etag": "av1",
    }))
}

async fn ler_config_avisos(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Response {
    responder(ler_config_avisos_interno(&srv, &ident).await)
}

async fn ler_config_avisos_interno(srv: &Srv, ident: &Identidade) -> R {
    let (ator, _) = exigir_humano(srv, ident)?;
    let v = config_avisos_json_de(srv, &ator.pessoa).await?;
    Ok(privada(StatusCode::OK, v))
}

async fn gravar_config_avisos(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    c: HeaderMap,
    b: Bytes,
) -> Response {
    responder(gravar_config_avisos_interno(&srv, &ident, &c, &b).await)
}

async fn gravar_config_avisos_interno(
    srv: &Srv,
    ident: &Identidade,
    c: &HeaderMap,
    b: &Bytes,
) -> R {
    let (ator, _) = exigir_humano(srv, ident)?;
    exigir_acao(c)?;
    let chave = chave_idempotencia(c)?;
    corpo_limitado(b)?;
    let d: CorpoConfigAvisos = json_corpo(b)?;

    if !matches!(d.resumo_email.as_str(), "nunca" | "diario" | "semanal") {
        return Err(ErroApi::invalido(
            "resumo_email inválido (nunca, diario ou semanal).",
        ));
    }
    let Some((ini_min, ini_norm)) = parse_hora_mm(&d.silencio.inicio) else {
        return Err(ErroApi::invalido("silencio.inicio inválido (use HH:MM)."));
    };
    let Some((fim_min, fim_norm)) = parse_hora_mm(&d.silencio.fim) else {
        return Err(ErroApi::invalido("silencio.fim inválido (use HH:MM)."));
    };
    if !matches!(d.som.timbre.as_str(), "sino" | "gota" | "madeira") {
        return Err(ErroApi::invalido(
            "som.timbre inválido (sino, gota ou madeira).",
        ));
    }
    if d.gatilhos.len() > 16 {
        return Err(ErroApi::invalido("Quantidade de gatilhos acima do limite."));
    }
    let mut gatilhos_norm = serde_json::Map::new();
    for (k, val) in &d.gatilhos {
        if !GATILHOS_AVISOS_VALIDOS.contains(&k.as_str()) {
            return Err(ErroApi::invalido(&format!("Gatilho desconhecido: {k}")));
        }
        let Some(obj) = val.as_object() else {
            return Err(ErroApi::invalido("Cada gatilho deve ser um objeto."));
        };
        let push = obj.get("push").and_then(Value::as_bool).unwrap_or(false);
        let email = obj.get("email").and_then(Value::as_bool).unwrap_or(false);
        gatilhos_norm.insert(k.clone(), json!({ "push": push, "email": email }));
    }

    let silencio_val = json!({
        "ligado": d.silencio.ligado,
        "inicio": ini_norm,
        "fim": fim_norm,
        "excecoes_criticas": d.silencio.excecoes_criticas,
    });
    let som_val = json!({
        "ligado": d.som.ligado,
        "timbre": d.som.timbre,
    });
    let gatilhos_val = Value::Object(gatilhos_norm.clone());
    let navegador = d.navegador;
    let resumo_email = d.resumo_email;
    let etag_base = d.etag_base.as_deref().unwrap_or("").trim().to_owned();
    let silencio_ligado = d.silencio.ligado;
    let pessoa = ator.pessoa.clone();

    let efeito = move || {
        let pessoa = pessoa.clone();
        let resumo_email = resumo_email.clone();
        let gatilhos_val = gatilhos_val.clone();
        let silencio_val = silencio_val.clone();
        let som_val = som_val.clone();
        let gatilhos_norm = gatilhos_norm.clone();
        let etag_base = etag_base.clone();
        async move {
            let atual_etag: Option<String> = sqlx::query_scalar(
                "SELECT etag FROM config_avisos_pessoa WHERE pessoa = ?1 LIMIT 1",
            )
            .bind(&pessoa)
            .fetch_optional(srv.banco.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("ler etag config_avisos_pessoa: {e}")))?;

            if let Some(ref atual) = atual_etag
                && !etag_base.is_empty()
                && atual != &etag_base
            {
                return Err(ErroApi::novo(
                    409,
                    "conflito.etag",
                    "As preferências de avisos mudaram em outra sessão; recarregue e tente de novo.",
                    false,
                ));
            }
            let seq_ant = atual_etag
                .as_deref()
                .and_then(|s| s.strip_prefix("av"))
                .and_then(|n| n.parse::<u64>().ok())
                .unwrap_or(1);
            let novo_etag = format!("av{}", seq_ant.saturating_add(1));
            let agora = util::agora_unix();
            let g_str = serde_json::to_string(&gatilhos_val)
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let sil_str = serde_json::to_string(&silencio_val)
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let som_str =
                serde_json::to_string(&som_val).map_err(|e| ErroApi::interno(&e.to_string()))?;

            sqlx::query(
                "INSERT INTO config_avisos_pessoa \
                 (pessoa, navegador, resumo_email, gatilhos_json, silencio_json, som_json, etag, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
                 ON CONFLICT(pessoa) DO UPDATE SET \
                     navegador = excluded.navegador, \
                     resumo_email = excluded.resumo_email, \
                     gatilhos_json = excluded.gatilhos_json, \
                     silencio_json = excluded.silencio_json, \
                     som_json = excluded.som_json, \
                     etag = excluded.etag, \
                     atualizado_em = excluded.atualizado_em",
            )
            .bind(&pessoa)
            .bind(if navegador { 1i64 } else { 0i64 })
            .bind(&resumo_email)
            .bind(&g_str)
            .bind(&sil_str)
            .bind(&som_str)
            .bind(&novo_etag)
            .bind(agora)
            .execute(srv.banco.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("gravar config_avisos_pessoa: {e}")))?;

            let prefs_atual = preferencias_de(srv, &pessoa).await?;
            let prefs_novo = PreferenciasPush {
                duvida: trigger_push_ativo(&gatilhos_norm, "duvida", prefs_atual.duvida),
                permissao: trigger_push_ativo(&gatilhos_norm, "permissao", prefs_atual.permissao),
                aviso: trigger_push_ativo(&gatilhos_norm, "rotina_falhou", prefs_atual.aviso),
                entrega: trigger_push_ativo(&gatilhos_norm, "entrega", prefs_atual.entrega),
                silencio_inicio_min: if silencio_ligado { Some(ini_min) } else { None },
                silencio_fim_min: if silencio_ligado { Some(fim_min) } else { None },
                fuso_iana: prefs_atual.fuso_iana,
            };
            salvar_preferencias_push(srv.banco.pool_nucleo(), &pessoa, &prefs_novo, agora)
                .await
                .map_err(erro)?;

            Ok::<Response, ErroApi>(privada(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "navegador": navegador,
                    "resumo_email": resumo_email,
                    "gatilhos": gatilhos_val,
                    "silencio": silencio_val,
                    "som": som_val,
                    "etag": novo_etag,
                }),
            ))
        }
    };

    match chave {
        Some(k) => {
            let resumo = util::sha256_hex(b);
            com_idempotencia(
                srv,
                &ator.pessoa,
                "PUT",
                "/api/v1/config/avisos",
                &k,
                &resumo,
                efeito,
            )
            .await
        }
        None => efeito().await,
    }
}

async fn testar_aparelho_avisos(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    c: HeaderMap,
    b: Bytes,
) -> Response {
    responder(testar_aparelho_avisos_interno(&srv, &ident, &c, &b).await)
}

async fn testar_aparelho_avisos_interno(
    srv: &Srv,
    ident: &Identidade,
    c: &HeaderMap,
    b: &Bytes,
) -> R {
    let (ator, _) = exigir_humano(srv, ident)?;
    exigir_acao(c)?;
    corpo_limitado(b)?;
    let d: CorpoTestarAparelhoAvisos = json_corpo(b)?;
    if d.acao.trim() != "teste" {
        return Err(ErroApi::invalido("Ação desconhecida para aparelho."));
    }
    let aparelho_id = d.aparelho_id.trim();
    if aparelho_id.is_empty() || aparelho_id.len() > 128 {
        return Err(ErroApi::invalido("aparelho_id inválido."));
    }

    let existe: Option<String> = sqlx::query_scalar(
        "SELECT aparelho_id FROM sessoes_dispositivo \
          WHERE aparelho_id = ?1 AND pessoa = ?2 AND revogado_em IS NULL LIMIT 1",
    )
    .bind(aparelho_id)
    .bind(&ator.pessoa)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("consultar aparelho: {e}")))?;

    if existe.is_none() {
        return Err(ErroApi::novo(
            404,
            "aparelho.nao_encontrado",
            "Aparelho não encontrado para esta conta.",
            false,
        ));
    }

    Ok(privada(
        StatusCode::OK,
        json!({
            "ok": true,
            "enviado": true,
            "aparelho_id": aparelho_id,
        }),
    ))
}

// ------------------------------------------------------------------ leituras (CM-25.3)

fn recurso_id_valido(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

/// Maior `seq_global` em `eventos_consumo` (borda da árvore B, sem `COUNT`).
async fn seq_atual(srv: &Srv) -> Result<u64, ErroApi> {
    let v: Option<i64> = sqlx::query_scalar(
        "SELECT seq_global FROM eventos_consumo ORDER BY seq_global DESC LIMIT 1",
    )
    .fetch_optional(srv.banco.pool_eventos())
    .await
    .map_err(|e| ErroApi::interno(&format!("ler seq_atual: {e}")))?;
    Ok(v.and_then(|s| u64::try_from(s).ok()).unwrap_or(0))
}

/// Pendências da pessoa para o `badge`: o contador mantido na escrita (`avisos_contadores`).
async fn pendentes(srv: &Srv, pessoa: &str) -> u32 {
    let v: Option<i64> = sqlx::query_scalar(
        "SELECT nao_lidos_total FROM avisos_contadores WHERE pessoa = ?1 LIMIT 1",
    )
    .bind(pessoa)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .ok()
    .flatten();
    v.and_then(|n| u32::try_from(n).ok()).unwrap_or(0)
}

/// `POST /api/v1/leituras` para `recurso_tipo != aviso` (chamado pelo C6, que já conferiu
/// pessoa, `X-Nucleo-Acao` e o formato do corpo). `lido_ate` é obrigatório (`g1:<n>`, nunca além
/// do `seq_atual`). O estado é só da própria pessoa (`estados_leitura` por pessoa): marcar um id
/// que ela não vê não revela nada nem mexe no de ninguém.
pub(crate) async fn leitura_de_recurso(
    srv: &Srv,
    pessoa: &str,
    aparelho_origem: Option<&str>,
    recurso_tipo: &str,
    recurso_id: &str,
    lido_ate: Option<&Value>,
) -> R {
    if !RECURSOS_LEITURA.contains(&recurso_tipo) {
        return Err(ErroApi::invalido(
            "recurso_tipo deve ser aviso, sessao, conversa, duvida, entrega ou permissao.",
        ));
    }
    if !recurso_id_valido(recurso_id) {
        return Err(ErroApi::invalido("recurso_id inválido."));
    }
    let cursor = lido_ate
        .and_then(Value::as_str)
        .map(CursorDelta::parse_estrito)
        .and_then(Result::ok)
        .ok_or_else(|| {
            ErroApi::novo(
                400,
                "leitura.cursor_invalido",
                "lido_ate deve ser o cursor versionado g1:<n>.",
                false,
            )
        })?;
    if cursor.seq() > seq_atual(srv).await? {
        return Err(ErroApi::novo(
            409,
            "leitura.cursor_adiantado",
            "lido_ate passa do último evento do servidor.",
            false,
        ));
    }
    let agora = util::agora_unix();
    let n = pendentes(srv, pessoa).await;
    let (enviador, _) = transporte(srv).await;
    let (seq_efetivo, _rel) = marcar_leitura_e_espelhar(
        srv.banco.pool_nucleo(),
        srv.banco.pool_eventos(),
        &srv.agentes.cofre,
        &*enviador,
        PedidoMarcarLeituraEspelhar {
            pessoa,
            aparelho_origem_id: aparelho_origem,
            recurso_tipo,
            recurso_id,
            lido_ate_seq: cursor.seq(),
            pendentes_restantes: n,
            agora_s: agora,
        },
    )
    .await
    .map_err(erro)?;
    // CorpPane 0.17.1: persiste `conversas.visto_em` ao registrar leitura de sessão/conversa,
    // evitando que `nao_lida` de lembrete sem texto (`lembrado_em > visto_em`) volte após F5.
    if (recurso_tipo == "sessao" || recurso_tipo == "conversa")
        && let Some(nucleo) = srv.nucleo()
        && let Ok(ident) = nucleo.areas_srv.resolver_identidade_sync(pessoa)
    {
        let agora_ms = crate::i2_comum::agora_ms();
        if recurso_tipo == "sessao" {
            if let Err(e) = sqlx::query(
                "UPDATE conversas \
                    SET visto_em = MAX(COALESCE(visto_em, 0), COALESCE((SELECT lembrado_em FROM conversas_lembretes WHERE conversa_id = conversas.id), 0), ?1), \
                        atualizado_em = MAX(atualizado_em, ?1) \
                  WHERE email = ?2 AND sessao = ?3",
            )
            .bind(agora_ms)
            .bind(&ident.email)
            .bind(recurso_id)
            .execute(nucleo.pool_nucleo())
            .await
            {
                util::registrar(&format!(
                    "m1_push: atualizar visto_em por sessao falhou: {e}"
                ));
            }
        } else if let Ok(conversa_id) = recurso_id.parse::<i64>()
            && let Err(e) = sqlx::query(
                "UPDATE conversas \
                    SET visto_em = MAX(COALESCE(visto_em, 0), COALESCE((SELECT lembrado_em FROM conversas_lembretes WHERE conversa_id = conversas.id), 0), ?1), \
                        atualizado_em = MAX(atualizado_em, ?1) \
                  WHERE email = ?2 AND id = ?3",
            )
            .bind(agora_ms)
            .bind(&ident.email)
            .bind(conversa_id)
            .execute(nucleo.pool_nucleo())
            .await
        {
            util::registrar(&format!(
                "m1_push: atualizar visto_em por conversa falhou: {e}"
            ));
        }
    }
    let lido = CursorDelta::novo(seq_efetivo).to_string();
    // CM-25.3: `leitura.atualizada` na linha do tempo (SSE e delta) pelo outbox de sempre.
    let envelope = json!({
        "nome": "leitura.atualizada",
        "pessoa": pessoa,
        "area_id": "",
        "sessao_id": "",
        "no_id": "",
        "em": agora,
        "dados": {
            "recurso_tipo": recurso_tipo,
            "recurso_id": recurso_id,
            "lido_ate": lido,
            "nao_lidos_total": n,
        },
    });
    sqlx::query(
        "INSERT INTO eventos_outbox (pessoa, nome, envelope_json, criado_em) \
         VALUES (?1, 'leitura.atualizada', ?2, ?3)",
    )
    .bind(pessoa)
    .bind(envelope.to_string())
    .bind(agora)
    .execute(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("gravar leitura.atualizada: {e}")))?;
    crate::i2_manutencao::cutucar_dreno(srv);
    Ok(privada(
        StatusCode::OK,
        json!({
            "ok": true,
            "recurso_tipo": recurso_tipo,
            "recurso_id": recurso_id,
            "lido_ate": lido,
            "marcado": true,
        }),
    ))
}

// ------------------------------------------------------------------ despacho

/// Sobe o laço de despacho (pulso de [`PULSO_DESPACHO`] mais o cutucão de cada dreno).
pub fn iniciar_despacho(srv: Arc<Srv>, mut parar: watch::Receiver<bool>) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if *parar.borrow() {
                break;
            }
            if let Err(e) = despachar_pendentes(&srv).await {
                util::registrar(&format!("push: despacho falhou: {e}"));
            }
            tokio::select! {
                _ = srv.clientes_nativos.push.sinal.notified() => {}
                _ = tokio::time::sleep(PULSO_DESPACHO) => {}
                _ = parar.changed() => break,
            }
        }
    })
}

/// Primeiro cursor: o evento anterior ao primeiro gravado desde `subiu_em - JANELA_PARTIDA_S`
/// (índice `idx_ev_consumo_criado`), ou o último, se não houver.
async fn cursor_inicial(srv: &Srv) -> Result<u64, String> {
    let pool = srv.banco.pool_eventos();
    let desde = srv
        .clientes_nativos
        .push
        .subiu_em
        .saturating_sub(JANELA_PARTIDA_S);
    let primeiro: Option<i64> = sqlx::query_scalar(
        "SELECT seq_global FROM eventos_consumo WHERE criado_em >= ?1 \
          ORDER BY criado_em ASC, seq_global ASC LIMIT 1",
    )
    .bind(desde)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("cursor inicial: {e}"))?;
    if let Some(p) = primeiro {
        return Ok(u64::try_from(p.saturating_sub(1)).unwrap_or(0));
    }
    let ultimo: Option<i64> = sqlx::query_scalar(
        "SELECT seq_global FROM eventos_consumo ORDER BY seq_global DESC LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("cursor inicial: {e}"))?;
    Ok(ultimo.and_then(|s| u64::try_from(s).ok()).unwrap_or(0))
}

/// Uma passada: lê `eventos_consumo` além do cursor (até [`LOTES_POR_PASSADA`] lotes de
/// [`LOTE_DESPACHO`]) e manda os pushes devidos. Devolve quantos eventos viraram despacho.
/// Pública para os testes chamarem depois de drenar o outbox.
pub async fn despachar_pendentes(srv: &Srv) -> Result<usize, String> {
    let est = &srv.clientes_nativos.push;
    let mut cursor = est.cursor.lock().await;
    let mut atual = match *cursor {
        Some(c) => c,
        None => cursor_inicial(srv).await?,
    };
    let mut despachados = 0usize;
    for _ in 0..LOTES_POR_PASSADA {
        let linhas = sqlx::query(
            "SELECT seq_global, pessoa, nome, envelope_json, criado_em FROM eventos_consumo \
              WHERE seq_global > ?1 ORDER BY seq_global ASC LIMIT ?2",
        )
        .bind(i64::try_from(atual).unwrap_or(i64::MAX))
        .bind(LOTE_DESPACHO)
        .fetch_all(srv.banco.pool_eventos())
        .await
        .map_err(|e| format!("ler eventos_consumo: {e}"))?;
        let n = linhas.len();
        for l in linhas {
            let seq: i64 = l.try_get("seq_global").map_err(|e| e.to_string())?;
            atual = u64::try_from(seq).unwrap_or(atual);
            let nome: String = l.try_get("nome").unwrap_or_default();
            if !matches!(
                nome.as_str(),
                "aviso.criado" | "aviso.atualizado" | "leitura.atualizada"
            ) {
                continue;
            }
            let pessoa: String = l.try_get("pessoa").unwrap_or_default();
            let criado_em: i64 = l.try_get("criado_em").unwrap_or(0);
            let envelope: Value = l
                .try_get::<String, _>("envelope_json")
                .ok()
                .and_then(|t| serde_json::from_str(&t).ok())
                .unwrap_or(Value::Null);
            if pessoa.is_empty() {
                // Revisão: aviso sem destinatário nunca vira push; fica o rastro (só o
                // `seq` e o nome do evento, nada da pessoa nem do conteúdo).
                if nome != "leitura.atualizada" {
                    registrar_anomalia(srv, seq, &nome, "sem destinatário");
                }
                continue;
            }
            if util::agora_unix().saturating_sub(criado_em) > IDADE_MAX_PUSH_S {
                continue;
            }
            let r = if nome == "leitura.atualizada" {
                despachar_leitura(srv, seq, &pessoa, &envelope["dados"]).await
            } else {
                despachar_aviso(srv, seq, &nome, &pessoa, criado_em, &envelope["dados"]).await
            };
            match r {
                Ok(true) => despachados += 1,
                Ok(false) => {}
                Err(e) => util::registrar(&format!("push: evento {seq} ({nome}): {e}")),
            }
        }
        if i64::try_from(n).unwrap_or(0) < LOTE_DESPACHO {
            break;
        }
    }
    *cursor = Some(atual);
    Ok(despachados)
}

/// Registra, sem dado pessoal, o evento que não vira push por anomalia, uma vez por `seq`
/// : o despacho lê em ordem crescente, então basta o maior `seq` já registrado.
fn registrar_anomalia(srv: &Srv, seq: i64, nome: &str, motivo: &str) {
    let anterior = srv
        .clientes_nativos
        .push
        .anomalias_ate
        .fetch_max(seq, std::sync::atomic::Ordering::Relaxed);
    if seq > anterior {
        util::registrar(&format!(
            "push: evento {seq} ({nome}) {motivo}; não vira push"
        ));
    }
}

/// `aviso.criado`/`aviso.atualizado`: push só se o C6 decidiu enviar neste instante.
async fn despachar_aviso(
    srv: &Srv,
    seq: i64,
    nome: &str,
    pessoa: &str,
    criado_em: i64,
    dados: &Value,
) -> Result<bool, String> {
    // Anomalia (não decisão do C6): registrada sem dado pessoal, para nenhum push sumir sem rastro.
    let anomalia = |motivo: &str| {
        registrar_anomalia(srv, seq, nome, motivo);
        Ok(false)
    };
    let Some(aviso_id) = dados["aviso_id"].as_str() else {
        return anomalia("sem aviso_id");
    };
    let linha: Option<LinhaAvisoPush> = sqlx::query_as(
        "SELECT ref_push, categoria_push, destinatario, ultimo_push_em, lido_em \
           FROM avisos_central WHERE id = ?1 LIMIT 1",
    )
    .bind(aviso_id)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(|e| format!("ler aviso: {e}"))?;
    let Some((ref_push, cat, destinatario, ultimo_push_em, lido_em)) = linha else {
        return anomalia("sem aviso no C6");
    };
    if destinatario.is_empty() {
        return anomalia("aviso sem destinatário");
    }
    if destinatario != pessoa {
        return anomalia("destinatário diferente do evento");
    }
    // Lido, silencioso, preferência ou cooldown: decisão do C6, sem registro.
    if lido_em.is_some() || ultimo_push_em != Some(criado_em) {
        return Ok(false);
    }
    let (Ok(ref_opaca), Some(categoria)) = (
        RefOpacaPush::parse_estrito(&ref_push),
        CategoriaPush::parse(&cat),
    ) else {
        return anomalia("ref ou categoria fora do formato");
    };
    let n = pendentes(srv, pessoa).await;
    let prefs = preferencias_de(srv, pessoa).await.map_err(|e| e.mensagem)?;
    let dedup = format!("av:{aviso_id}:{criado_em}");
    let (enviador, _) = transporte(srv).await;
    enviar_push_neutro(
        srv.banco.pool_nucleo(),
        srv.banco.pool_eventos(),
        &srv.agentes.cofre,
        &*enviador,
        PedidoRoteamentoPush {
            pessoa,
            payload: PayloadPushNeutro::novo(ref_opaca, categoria, n),
            recurso_tipo: "aviso",
            recurso_id: aviso_id,
            chave_dedup: &dedup,
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: deslocamento_do_fuso(&prefs.fuso_iana).unwrap_or(0),
            agora_s: util::agora_unix(),
        },
    )
    .await
    .map_err(|e| e.codigo)?;
    Ok(true)
}

/// `leitura.atualizada` de aviso (gravado pelo C6): push silencioso `cat = leitura` com o novo
/// `badge`. As leituras dos outros recursos já espelham na rota ([`leitura_de_recurso`]).
async fn despachar_leitura(
    srv: &Srv,
    seq: i64,
    pessoa: &str,
    dados: &Value,
) -> Result<bool, String> {
    if dados["recurso_tipo"].as_str() != Some("aviso") {
        return Ok(false);
    }
    let Some(recurso_id) = dados["recurso_id"].as_str() else {
        return Ok(false);
    };
    let n = pendentes(srv, pessoa).await;
    let ref_opaca = RefOpacaPush::gerar().map_err(|e| e.codigo)?;
    let collapse = derivar_collapse_id_opaco(pessoa, "aviso", recurso_id);
    let dedup = format!("lt:{seq}");
    let (enviador, _) = transporte(srv).await;
    enviar_push_neutro(
        srv.banco.pool_nucleo(),
        srv.banco.pool_eventos(),
        &srv.agentes.cofre,
        &*enviador,
        PedidoRoteamentoPush {
            pessoa,
            payload: PayloadPushNeutro::novo(ref_opaca, CategoriaPush::Leitura, n),
            recurso_tipo: "aviso",
            recurso_id,
            chave_dedup: &dedup,
            collapse_id: Some(&collapse),
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: util::agora_unix(),
        },
    )
    .await
    .map_err(|e| e.codigo)?;
    Ok(true)
}
