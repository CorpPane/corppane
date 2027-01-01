//! Governança de 3 etapas e API de roteamento de IA para apps hospedados no CorpPane.
//!
//! ## Cadeia de governança (manifesto → admin → pessoa)
//!
//! 1. **Manifesto** (`apps_roteador_manifesto`, sincronizado de `nucleo-app.json` / `ratoeira-app.json`):
//!    o app declara motivo, modo máximo pedido, visibilidade (`visivel | oculto | escolha`) e limite
//!    de chats simultâneos (`1..=12`).
//! 2. **Aprovação do administrador** (`apps_roteador_aprovacoes`): liga/desliga o roteador para o app
//!    e fixa os tetos efetivos. Se o manifesto escalar privilégio (modo maior, visibilidade mais
//!    ampla, mais concorrência ou motivo alterado após a aprovação), a aprovação fica pendente de
//!    reaprovação até o admin confirmar novamente.
//! 3. **Consentimento por pessoa** (`apps_roteador_consentimentos`): cada pessoa escolhe se permite
//!    o app acionar o roteador em seu nome, qual modo (≤ teto aprovado) e se libera chats ocultos.
//!    Sem consentimento, a chamada devolve `403 app.roteador_sem_consentimento` e envia aviso no
//!    sino com link direto para `/apps?consentir=<slug>` (cooldown de 6 h).
//!
//! ## Superfície
//!
//! | Método | Caminho | Acesso | Uso |
//! |---|---|---|---|
//! | GET | `/api/v1/apps/{app}/roteador` | login (acesso ao app ou admin) | Estado da governança (manifesto, aprovação, consentimento, efetivo) |
//! | PUT | `/api/v1/apps/{app}/roteador/aprovacao` | admin + `X-Nucleo-Acao` | Etapa 2: aprovar/revogar e definir tetos |
//! | PUT | `/api/v1/apps/{app}/roteador/consentimento` | pessoa com acesso + `X-Nucleo-Acao` | Etapa 3: consentimento, modo e chat oculto |
//! | POST | `/api/v1/apps/{app}/rotear` | público (HMAC `x-nucleo-app-assinatura`) | Enviar pedido ao roteador (visível ou oculto) |
//! | POST | `/api/v1/apps/{app}/conversas` | público (HMAC `x-nucleo-app-assinatura`) | Consultar/listar/ler/mandar/esperar/parar/visibilidade dos chats DO próprio app |
//! | POST | `/api/v1/apps/{app}/texto` | público (HMAC `x-nucleo-app-assinatura`) | Inferência sem ferramenta (`revisor.perguntar`, até 512 KiB) sob a mesma governança 3 etapas |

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
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_agenda::c6::avisos::GravidadeAviso;
use nucleo_agenda::c6::redacao::RedatorSegredos;
use nucleo_agenda::c6::repositorio::{NovoAvisoC6, ResultadoEmissaoAvisoC6};
use nucleo_regras::regras::EntradaCriarItemApp;
use nucleo_subir::c4::ciclo_vida_e_ponte::{
    CABECALHO_APP_ASSINATURA, verificar_assinatura_aviso_app,
};
use nucleo_subir::c4::manifesto_e_acesso::{
    ManifestoApp, ModoRoteadorApp, ROTEADOR_APP_MOTIVO_MAX_CHARS, ROTEADOR_APP_RODANDO_MAX,
    ROTEADOR_APP_RODANDO_MIN, RoteadorApp, VisibilidadeChatApp, validar_roteador_app,
};
use nucleo_subir::c4::repositorio::AppHospedadoLinha;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Row as _, SqlitePool};
use zeroize::Zeroizing;

use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::config::{Papel, TipoAtor};
use crate::i2_comum::{agora_ms, erro_c4, exigir_acao, exigir_humano, json_corpo};
use crate::nucleo::{NucleoDominio, recusa_para_erro};
use crate::seguranca::{Credencial, Identidade, IpCliente, chave_ip, muitos_em};
use crate::{Publico, Srv};

/// Rotas `/api/v1` desta fatia.
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/apps/{app}/roteador"),
    ("PUT", "/api/v1/apps/{app}/roteador/aprovacao"),
    ("PUT", "/api/v1/apps/{app}/roteador/consentimento"),
    ("POST", "/api/v1/apps/{app}/rotear"),
    ("POST", "/api/v1/apps/{app}/conversas"),
    ("POST", "/api/v1/apps/{app}/texto"),
];

/// Rotas públicas (autenticadas por assinatura HMAC exclusiva do app).
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[
    ("POST", "/api/v1/apps/{app}/rotear"),
    ("POST", "/api/v1/apps/{app}/conversas"),
    ("POST", "/api/v1/apps/{app}/texto"),
];

pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/apps/{app}/roteador", get(estado_roteador_app))
        .route(
            "/api/v1/apps/{app}/roteador/aprovacao",
            put(atualizar_aprovacao_admin),
        )
        .route(
            "/api/v1/apps/{app}/roteador/consentimento",
            put(atualizar_consentimento_pessoa),
        )
        .route("/api/v1/apps/{app}/rotear", post(rotear_hmac))
        .route("/api/v1/apps/{app}/conversas", post(conversas_hmac))
        .route("/api/v1/apps/{app}/texto", post(texto_hmac))
}

/// Limite de corpo das chamadas HMAC e da ponte ao roteador de apps (64 KiB).
pub(crate) const LIMITE_CORPO_ROTEADOR_APP_BYTES: usize = 64 * 1024;
/// Limite de corpo das chamadas HMAC de inferência sem ferramenta (`/apps/{app}/texto`: 512 KiB + envelope JSON).
pub(crate) const LIMITE_CORPO_TEXTO_APP_BYTES: usize = 540 * 1024;
/// Cooldown de envio do aviso no sino pedindo consentimento da pessoa (6 horas).
pub(crate) const COOLDOWN_AVISO_CONSENTIMENTO_S: i64 = 6 * 3600;
/// Janela de retenção de nonces para anti-replay (10 min; janela HMAC é ±5 min).
const JANELA_NONCE_ROTEADOR_S: i64 = 600;
/// Limite por app por janela nas chamadas HMAC de `/rotear` e `/conversas`.
const TETO_CHAMADAS_HORA_POR_APP: i64 = 240;
/// Limite separado por app para `/texto` (não compete com a cota de `/rotear`/`/conversas`).
const TETO_TEXTO_POR_APP: i64 = 600;
/// Baldes pré-assinatura (por IP e global).
const TENTATIVAS_ROTEADOR_POR_IP_MINUTO: usize = 120;
const TENTATIVAS_ROTEADOR_GLOBAL_MINUTO: usize = 600;
const CHAVE_GLOBAL_ROTEADOR_APP: &str = "global:app_roteador";
/// Teto de espera síncrona (`esperar_segundos`).
const MAX_ESPERAR_SEGUNDOS: u64 = 45;
/// Prazo padrão das chamadas de inferência sem ferramenta por app (`POST /api/v1/apps/{app}/texto`).
const PRAZO_TEXTO_APP_PADRAO_S: u64 = 180;

/// Contador em memória de chamadas `/texto` simultâneas por `(email, app_slug)`.
static TEXTO_APP_EM_VOO: LazyLock<Mutex<HashMap<(String, String), usize>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

struct GuardaTextoEmVoo {
    chave: (String, String),
}

impl GuardaTextoEmVoo {
    fn adquirir(email: &str, app_slug: &str, teto: u8) -> Result<Self, ErroApi> {
        let max = usize::from(teto.max(1));
        let chave = (email.to_owned(), app_slug.to_owned());
        let mut mapa = TEXTO_APP_EM_VOO
            .lock()
            .map_err(|_| ErroApi::interno("trava de concorrência do texto de app envenenada"))?;
        let atual = mapa.get(&chave).copied().unwrap_or(0);
        if atual >= max {
            return Err(ErroApi::novo(
                429,
                "app.roteador_limite_concorrencia",
                "Limite de chamadas simultâneas de texto deste app atingido; aguarde uma concluir.",
                true,
            ));
        }
        mapa.insert(chave.clone(), atual + 1);
        Ok(Self { chave })
    }
}

impl Drop for GuardaTextoEmVoo {
    fn drop(&mut self) {
        if let Ok(mut mapa) = TEXTO_APP_EM_VOO.lock()
            && let Some(n) = mapa.get_mut(&self.chave)
        {
            if *n <= 1 {
                mapa.remove(&self.chave);
            } else {
                *n -= 1;
            }
        }
    }
}

fn agora_s() -> i64 {
    agora_ms() / 1000
}

fn resposta_privada(status: StatusCode, corpo: Value) -> Response {
    let mut r = (status, axum::Json(corpo)).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn slug_app_valido(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b.first() != Some(&b'-')
        && b.last() != Some(&b'-')
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn falha_assinatura_roteador() -> ErroApi {
    ErroApi::novo(
        401,
        "app.roteador_assinatura_invalida",
        "Assinatura do app inválida ou expirada.",
        false,
    )
}

// ------------------------------------------------------------ modelos de governança

#[derive(Debug, Clone)]
pub(crate) struct ManifestoRoteadorLinha {
    pub motivo: String,
    pub modo: ModoRoteadorApp,
    pub visibilidade: VisibilidadeChatApp,
    pub rodando_max: u8,
    pub atualizado_em: i64,
}

#[derive(Debug, Clone)]
pub(crate) struct AprovacaoRoteadorLinha {
    pub habilitado: bool,
    pub motivo_aprovado: String,
    pub modo_teto_aprovado: ModoRoteadorApp,
    pub visibilidade_aprovada: VisibilidadeChatApp,
    pub rodando_max_aprovado: u8,
    pub aprovado_por: String,
    pub aprovado_em: i64,
    pub atualizado_em: i64,
}

#[derive(Debug, Clone)]
pub(crate) struct ConsentimentoRoteadorLinha {
    pub permitido: bool,
    pub modo_escolhido: ModoRoteadorApp,
    pub permite_chat_oculto: bool,
    pub ultimo_aviso_em: i64,
    pub atualizado_em: i64,
}

#[derive(Debug, Clone)]
pub(crate) struct PoliticaEfetivaApp {
    pub manifesto: Option<ManifestoRoteadorLinha>,
    pub aprovacao: Option<AprovacaoRoteadorLinha>,
    pub consentimento: Option<ConsentimentoRoteadorLinha>,
    pub precisa_reaprovacao: bool,
    pub admin_ativo: bool,
    pub modo_teto_admin: ModoRoteadorApp,
    pub permite_visivel_admin: bool,
    pub permite_oculto_admin: bool,
    pub rodando_max_efetivo: u8,
    pub modo_efetivo: ModoRoteadorApp,
    pub permite_visivel: bool,
    pub permite_oculto: bool,
    pub pode_rotear: bool,
    pub motivo_bloqueio: Option<&'static str>,
}

/// Calcula a política efetiva combinando as 3 etapas: manifesto → admin → consentimento.
pub(crate) fn avaliar_politica(
    manifesto: Option<ManifestoRoteadorLinha>,
    aprovacao: Option<AprovacaoRoteadorLinha>,
    consentimento: Option<ConsentimentoRoteadorLinha>,
) -> PoliticaEfetivaApp {
    let mut precisa_reaprovacao = false;
    let mut admin_ativo = false;
    let mut modo_teto_admin = ModoRoteadorApp::PerguntaSempre;
    let mut permite_visivel_admin = false;
    let mut permite_oculto_admin = false;
    let mut rodando_max_efetivo: u8 = 1;

    if let Some(ref ap) = aprovacao
        && ap.habilitado
    {
        if let Some(ref man) = manifesto {
            let escalou = man.atualizado_em > ap.aprovado_em
                && (man.modo.nivel() > ap.modo_teto_aprovado.nivel()
                    || !ap.visibilidade_aprovada.cobre(man.visibilidade)
                    || man.rodando_max > ap.rodando_max_aprovado
                    || (!ap.motivo_aprovado.is_empty() && man.motivo != ap.motivo_aprovado));
            if escalou {
                precisa_reaprovacao = true;
            } else {
                admin_ativo = true;
                modo_teto_admin = man.modo.minimo(ap.modo_teto_aprovado);
                permite_visivel_admin =
                    man.visibilidade.permite_visivel() && ap.visibilidade_aprovada.permite_visivel();
                permite_oculto_admin =
                    man.visibilidade.permite_oculto() && ap.visibilidade_aprovada.permite_oculto();
                rodando_max_efetivo = man.rodando_max.min(ap.rodando_max_aprovado).max(1);
            }
        } else {
            admin_ativo = true;
            modo_teto_admin = ap.modo_teto_aprovado;
            permite_visivel_admin = ap.visibilidade_aprovada.permite_visivel();
            permite_oculto_admin = ap.visibilidade_aprovada.permite_oculto();
            rodando_max_efetivo = ap.rodando_max_aprovado.max(1);
        }
    }

    let (consentido, modo_efetivo, permite_visivel, permite_oculto) = if admin_ativo {
        match &consentimento {
            Some(c) if c.permitido => (
                true,
                c.modo_escolhido.minimo(modo_teto_admin),
                permite_visivel_admin,
                permite_oculto_admin && c.permite_chat_oculto,
            ),
            _ => (false, ModoRoteadorApp::PerguntaSempre, false, false),
        }
    } else {
        (false, ModoRoteadorApp::PerguntaSempre, false, false)
    };

    let (pode_rotear, motivo_bloqueio) = if precisa_reaprovacao {
        (false, Some("reaprovacao_admin_necessaria"))
    } else if !admin_ativo {
        (false, Some("aprovacao_admin_pendente"))
    } else if !consentido {
        (false, Some("consentimento_pessoa_pendente"))
    } else if !permite_visivel && !permite_oculto {
        (false, Some("nenhuma_visibilidade_habilitada"))
    } else {
        (true, None)
    };

    PoliticaEfetivaApp {
        manifesto,
        aprovacao,
        consentimento,
        precisa_reaprovacao,
        admin_ativo,
        modo_teto_admin,
        permite_visivel_admin,
        permite_oculto_admin,
        rodando_max_efetivo,
        modo_efetivo,
        permite_visivel,
        permite_oculto,
        pode_rotear,
        motivo_bloqueio,
    }
}

/// Persiste a declaração `roteador` lida de um `ManifestoApp` em `apps_roteador_manifesto`.
/// Se a declaração não mudou, preserva `atualizado_em` para não disparar reaprovação à toa.
pub(crate) async fn sincronizar_manifesto_roteador(
    pool: &SqlitePool,
    app_slug: &str,
    decl: Option<&RoteadorApp>,
    agora: i64,
) -> Result<(), ErroApi> {
    let Some(r) = decl else {
        return Ok(());
    };
    validar_roteador_app(r).map_err(erro_c4)?;
    let motivo = r.motivo.trim();
    let modo_s = r.modo.como_str();
    let vis_s = r.visibilidade.como_str();
    let rodando = i64::from(r.rodando);

    let atual: Option<(String, String, String, i64)> = sqlx::query_as(
        "SELECT motivo, modo, visibilidade, rodando_max FROM apps_roteador_manifesto WHERE app_slug = ?1",
    )
    .bind(app_slug)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("c4_roteador ler manifesto: {e}")))?;

    if let Some((m_cur, mod_cur, vis_cur, rod_cur)) = atual
        && m_cur == motivo
        && mod_cur == modo_s
        && vis_cur == vis_s
        && rod_cur == rodando
    {
        return Ok(());
    }

    sqlx::query(
        "INSERT INTO apps_roteador_manifesto (app_slug, motivo, modo, visibilidade, rodando_max, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
         ON CONFLICT(app_slug) DO UPDATE SET \
           motivo = excluded.motivo, \
           modo = excluded.modo, \
           visibilidade = excluded.visibilidade, \
           rodando_max = excluded.rodando_max, \
           atualizado_em = excluded.atualizado_em",
    )
    .bind(app_slug)
    .bind(motivo)
    .bind(modo_s)
    .bind(vis_s)
    .bind(rodando)
    .bind(agora)
    .execute(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("c4_roteador gravar manifesto: {e}")))?;
    Ok(())
}

/// Tenta ler `nucleo-app.json` ou `ratoeira-app.json` da pasta do app no disco (confinado à área)
/// e sincronizar o bloco `roteador` / `conversas` em `apps_roteador_manifesto`.
async fn sincronizar_manifesto_do_disco(
    nucleo: &NucleoDominio,
    app: &AppHospedadoLinha,
) -> Result<(), ErroApi> {
    let area_id = app
        .area_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&nucleo.area_casa);
    let Ok(defs) = nucleo.areas_srv.areas_definicoes().await else {
        return Ok(());
    };
    let Some(area) = defs.into_iter().find(|a| a.id == area_id) else {
        return Ok(());
    };
    let raiz = area.caminho;
    let pasta_rel = app.pasta_rel.clone();
    let lido = tokio::task::spawn_blocking(move || {
        ler_roteador_de_pasta(Path::new(&raiz), &pasta_rel)
    })
        .await
        .map_err(|e| ErroApi::interno(&format!("c4_roteador spawn_blocking: {e}")))?;
    if let Some(decl) = lido {
        let _ = sincronizar_manifesto_roteador(
            nucleo.pool_nucleo(),
            &app.slug,
            Some(&decl),
            agora_s(),
        )
        .await;
    }
    Ok(())
}

fn ler_roteador_de_pasta(raiz: &Path, pasta_rel: &str) -> Option<RoteadorApp> {
    let rel = pasta_rel.trim().trim_start_matches(['/', '\\']);
    if rel.is_empty() || rel.split(['/', '\\']).any(|s| s == ".." || s.is_empty()) {
        return None;
    }
    let raiz_real = std::fs::canonicalize(raiz).ok()?;
    let pasta_app = std::fs::canonicalize(raiz_real.join(rel)).ok()?;
    if !pasta_app.starts_with(&raiz_real) {
        return None;
    }
    for arq in ["nucleo-app.json", "ratoeira-app.json"] {
        let caminho = pasta_app.join(arq);
        let Ok(real) = std::fs::canonicalize(&caminho) else {
            continue;
        };
        if !real.starts_with(&pasta_app) {
            continue;
        }
        let Ok(bytes) = std::fs::read(&real) else {
            continue;
        };
        if bytes.len() > 64 * 1024 {
            continue;
        }
        if let Ok(m) = serde_json::from_slice::<ManifestoApp>(&bytes)
            && let Some(r) = m.roteador
            && validar_roteador_app(&r).is_ok()
        {
            return Some(r);
        }
        // Compatibilidade com `ratoeira-app.json` que traz o objeto `roteador` ou `conversas`.
        if let Ok(v) = serde_json::from_slice::<Value>(&bytes)
            && let Some(sub) = v.get("roteador").or_else(|| v.get("conversas"))
            && let Ok(r) = serde_json::from_value::<RoteadorApp>(sub.clone())
            && validar_roteador_app(&r).is_ok()
        {
            return Some(r);
        }
    }
    None
}

async fn carregar_politica_banco(
    pool: &SqlitePool,
    app_slug: &str,
    pessoa: &str,
) -> Result<PoliticaEfetivaApp, ErroApi> {
    let man_row = sqlx::query(
        "SELECT motivo, modo, visibilidade, rodando_max, atualizado_em \
           FROM apps_roteador_manifesto WHERE app_slug = ?1",
    )
    .bind(app_slug)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("c4_roteador ler manifesto db: {e}")))?;
    let manifesto = man_row.map(|r| ManifestoRoteadorLinha {
        motivo: r.try_get("motivo").unwrap_or_default(),
        modo: ModoRoteadorApp::do_str(&r.try_get::<String, _>("modo").unwrap_or_default())
            .unwrap_or_default(),
        visibilidade: VisibilidadeChatApp::do_str(
            &r.try_get::<String, _>("visibilidade").unwrap_or_default(),
        )
        .unwrap_or_default(),
        rodando_max: u8::try_from(r.try_get::<i64, _>("rodando_max").unwrap_or(3))
            .unwrap_or(3)
            .clamp(ROTEADOR_APP_RODANDO_MIN, ROTEADOR_APP_RODANDO_MAX),
        atualizado_em: r.try_get("atualizado_em").unwrap_or(0),
    });

    let ap_row = sqlx::query(
        "SELECT habilitado, motivo_aprovado, modo_teto_aprovado, visibilidade_aprovada, \
                rodando_max_aprovado, aprovado_por, aprovado_em, atualizado_em \
           FROM apps_roteador_aprovacoes WHERE app_slug = ?1",
    )
    .bind(app_slug)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("c4_roteador ler aprovacao db: {e}")))?;
    let aprovacao = ap_row.map(|r| AprovacaoRoteadorLinha {
        habilitado: r.try_get::<i64, _>("habilitado").unwrap_or(0) != 0,
        motivo_aprovado: r.try_get("motivo_aprovado").unwrap_or_default(),
        modo_teto_aprovado: ModoRoteadorApp::do_str(
            &r.try_get::<String, _>("modo_teto_aprovado")
                .unwrap_or_default(),
        )
        .unwrap_or_default(),
        visibilidade_aprovada: VisibilidadeChatApp::do_str(
            &r.try_get::<String, _>("visibilidade_aprovada")
                .unwrap_or_default(),
        )
        .unwrap_or_default(),
        rodando_max_aprovado: u8::try_from(r.try_get::<i64, _>("rodando_max_aprovado").unwrap_or(3))
            .unwrap_or(3)
            .clamp(ROTEADOR_APP_RODANDO_MIN, ROTEADOR_APP_RODANDO_MAX),
        aprovado_por: r.try_get("aprovado_por").unwrap_or_default(),
        aprovado_em: r.try_get("aprovado_em").unwrap_or(0),
        atualizado_em: r.try_get("atualizado_em").unwrap_or(0),
    });

    let cons_row = sqlx::query(
        "SELECT permitido, modo_escolhido, permite_chat_oculto, ultimo_aviso_em, atualizado_em \
           FROM apps_roteador_consentimentos WHERE app_slug = ?1 AND pessoa = ?2",
    )
    .bind(app_slug)
    .bind(pessoa)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("c4_roteador ler consentimento db: {e}")))?;
    let consentimento = cons_row.map(|r| ConsentimentoRoteadorLinha {
        permitido: r.try_get::<i64, _>("permitido").unwrap_or(0) != 0,
        modo_escolhido: ModoRoteadorApp::do_str(
            &r.try_get::<String, _>("modo_escolhido")
                .unwrap_or_default(),
        )
        .unwrap_or_default(),
        permite_chat_oculto: r.try_get::<i64, _>("permite_chat_oculto").unwrap_or(0) != 0,
        ultimo_aviso_em: r.try_get("ultimo_aviso_em").unwrap_or(0),
        atualizado_em: r.try_get("atualizado_em").unwrap_or(0),
    });

    Ok(avaliar_politica(manifesto, aprovacao, consentimento))
}

async fn montar_json_estado(
    nucleo: &NucleoDominio,
    app: &AppHospedadoLinha,
    pessoa: &str,
    sou_admin: bool,
) -> Result<Value, ErroApi> {
    let pol = carregar_politica_banco(nucleo.pool_nucleo(), &app.slug, pessoa).await?;
    let mut chats_ativos: i64 = 0;
    let mut chats_ocultos: i64 = 0;
    if let Ok(idt) = nucleo.areas_srv.resolver_identidade_sync(pessoa) {
        let email = idt.email.trim().to_ascii_lowercase();
        if let Ok((ativos, ocultos)) = sqlx::query_as::<_, (i64, i64)>(
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN coa.oculta != 0 THEN 1 ELSE 0 END), 0) \
               FROM conversas_origem_app coa \
               JOIN conversas c ON c.id = coa.conversa_id \
              WHERE coa.email = ?1 AND coa.origem_app = ?2 AND c.estado != 'arquivada'",
        )
        .bind(&email)
        .bind(&app.slug)
        .fetch_one(nucleo.pool_nucleo())
        .await
        {
            chats_ativos = ativos;
            chats_ocultos = ocultos;
        }
    }

    Ok(json!({
        "ok": true,
        "app": {
            "slug": app.slug,
            "titulo": app.titulo,
            "estado": app.estado,
        },
        "sou_admin": sou_admin,
        "manifesto": pol.manifesto.as_ref().map(|m| json!({
            "declarado": true,
            "motivo": m.motivo,
            "modo": m.modo.como_str(),
            "visibilidade": m.visibilidade.como_str(),
            "rodando_max": m.rodando_max,
            "atualizado_em": m.atualizado_em,
        })).unwrap_or_else(|| json!({ "declarado": false })),
        "aprovacao": pol.aprovacao.as_ref().map(|a| json!({
            "habilitado": a.habilitado,
            "motivo_aprovado": a.motivo_aprovado,
            "modo_teto": a.modo_teto_aprovado.como_str(),
            "visibilidade": a.visibilidade_aprovada.como_str(),
            "rodando_max": a.rodando_max_aprovado,
            "aprovado_por": a.aprovado_por,
            "aprovado_em": a.aprovado_em,
            "atualizado_em": a.atualizado_em,
            "precisa_reaprovacao": pol.precisa_reaprovacao,
            "ativa": pol.admin_ativo,
        })).unwrap_or_else(|| json!({
            "habilitado": false,
            "modo_teto": "pergunta_sempre",
            "visibilidade": "visivel",
            "rodando_max": 3,
            "precisa_reaprovacao": false,
            "ativa": false,
        })),
        "consentimento": pol.consentimento.as_ref().map(|c| json!({
            "permitido": c.permitido,
            "modo_escolhido": c.modo_escolhido.como_str(),
            "permite_chat_oculto": c.permite_chat_oculto,
            "ultimo_aviso_em": c.ultimo_aviso_em,
            "atualizado_em": c.atualizado_em,
        })).unwrap_or_else(|| json!({
            "permitido": false,
            "modo_escolhido": "pergunta_sempre",
            "permite_chat_oculto": false,
            "ultimo_aviso_em": 0,
            "atualizado_em": 0,
        })),
        "efetivo": {
            "pode_rotear": pol.pode_rotear,
            "motivo_bloqueio": pol.motivo_bloqueio,
            "modo_teto_admin": pol.modo_teto_admin.como_str(),
            "permite_visivel_admin": pol.permite_visivel_admin,
            "permite_oculto_admin": pol.permite_oculto_admin,
            "rodando_max": pol.rodando_max_efetivo,
            "modo": pol.modo_efetivo.como_str(),
            "permite_visivel": pol.permite_visivel,
            "permite_oculto": pol.permite_oculto,
            "chats_ativos": chats_ativos,
            "chats_ocultos": chats_ocultos,
        }
    }))
}

// ------------------------------------------------------------ rotas de governança (login)

async fn carregar_app_com_acesso(
    nucleo: &NucleoDominio,
    slug: &str,
    ator: &Ator,
) -> Result<AppHospedadoLinha, ErroApi> {
    if !slug_app_valido(slug) {
        return Err(ErroApi::nao_encontrado("App não encontrado."));
    }
    let Some(app) = nucleo.c4.obter_app(slug).await.map_err(erro_c4)? else {
        return Err(ErroApi::nao_encontrado("App não encontrado."));
    };
    if !ator.admin() {
        nucleo
            .c4
            .resolver_acesso_app_efetivo(slug, &ator.pessoa)
            .await
            .map_err(|e| {
                if e.status >= 500 {
                    erro_c4(e)
                } else {
                    ErroApi::nao_encontrado("App não encontrado.")
                }
            })?;
    }
    Ok(app)
}

async fn estado_roteador_app(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath(app_slug): AxumPath<String>,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        let (ator, nucleo) = exigir_humano(&srv, &ident)?;
        let app = carregar_app_com_acesso(&nucleo, &app_slug, &ator).await?;
        let _ = sincronizar_manifesto_do_disco(&nucleo, &app).await;
        let json = montar_json_estado(&nucleo, &app, &ator.pessoa, ator.admin()).await?;
        Ok(resposta_privada(StatusCode::OK, json))
    }
    .await;
    match res {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoAprovacaoAdmin {
    habilitado: bool,
    #[serde(default)]
    modo_teto: Option<String>,
    #[serde(default)]
    visibilidade: Option<String>,
    #[serde(default)]
    rodando_max: Option<u8>,
    #[serde(default)]
    motivo: Option<String>,
}

async fn atualizar_aprovacao_admin(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(app_slug): AxumPath<String>,
    corpo: Bytes,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        exigir_acao(&headers)?;
        let (ator, nucleo) = exigir_humano(&srv, &ident)?;
        if !ator.admin() {
            return Err(ErroApi::proibido(
                "Apenas administradores podem aprovar o uso do roteador por um app.",
            ));
        }
        if cred.escopo_aparelho.as_deref() == Some("leitura") {
            return Err(ErroApi::novo(
                403,
                "auth.aparelho_somente_leitura",
                "Aparelho com acesso de leitura não pode aprovar apps.",
                false,
            ));
        }
        let app = carregar_app_com_acesso(&nucleo, &app_slug, &ator).await?;
        let _ = sincronizar_manifesto_do_disco(&nucleo, &app).await;
        let ent: CorpoAprovacaoAdmin = json_corpo(&corpo)?;
        let pol_atual =
            carregar_politica_banco(nucleo.pool_nucleo(), &app.slug, &ator.pessoa).await?;

        let modo_teto = match ent.modo_teto.as_deref() {
            Some(s) => ModoRoteadorApp::do_str(s)
                .ok_or_else(|| ErroApi::invalido("modo_teto inválido."))?,
            None => pol_atual
                .manifesto
                .as_ref()
                .map(|m| m.modo)
                .or_else(|| pol_atual.aprovacao.as_ref().map(|a| a.modo_teto_aprovado))
                .unwrap_or(ModoRoteadorApp::PerguntaSempre),
        };
        let visibilidade = match ent.visibilidade.as_deref() {
            Some(s) => VisibilidadeChatApp::do_str(s)
                .ok_or_else(|| ErroApi::invalido("visibilidade inválida."))?,
            None => pol_atual
                .manifesto
                .as_ref()
                .map(|m| m.visibilidade)
                .or_else(|| {
                    pol_atual
                        .aprovacao
                        .as_ref()
                        .map(|a| a.visibilidade_aprovada)
                })
                .unwrap_or(VisibilidadeChatApp::Visivel),
        };
        let rodando_max = ent
            .rodando_max
            .or_else(|| pol_atual.manifesto.as_ref().map(|m| m.rodando_max))
            .or_else(|| pol_atual.aprovacao.as_ref().map(|a| a.rodando_max_aprovado))
            .unwrap_or(3);
        if !(ROTEADOR_APP_RODANDO_MIN..=ROTEADOR_APP_RODANDO_MAX).contains(&rodando_max) {
            return Err(ErroApi::invalido(&format!(
                "rodando_max deve estar entre {ROTEADOR_APP_RODANDO_MIN} e {ROTEADOR_APP_RODANDO_MAX}."
            )));
        }
        let motivo_aprovado = ent
            .motivo
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| pol_atual.manifesto.as_ref().map(|m| m.motivo.clone()))
            .unwrap_or_default();
        if motivo_aprovado.chars().count() > ROTEADOR_APP_MOTIVO_MAX_CHARS {
            return Err(ErroApi::invalido("motivo excede o limite de caracteres."));
        }
        let agora = agora_s();
        sqlx::query(
            "INSERT INTO apps_roteador_aprovacoes \
             (app_slug, habilitado, motivo_aprovado, modo_teto_aprovado, visibilidade_aprovada, \
              rodando_max_aprovado, aprovado_por, aprovado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8) \
             ON CONFLICT(app_slug) DO UPDATE SET \
               habilitado = excluded.habilitado, \
               motivo_aprovado = excluded.motivo_aprovado, \
               modo_teto_aprovado = excluded.modo_teto_aprovado, \
               visibilidade_aprovada = excluded.visibilidade_aprovada, \
               rodando_max_aprovado = excluded.rodando_max_aprovado, \
               aprovado_por = excluded.aprovado_por, \
               aprovado_em = excluded.aprovado_em, \
               atualizado_em = excluded.atualizado_em",
        )
        .bind(&app.slug)
        .bind(i64::from(ent.habilitado))
        .bind(&motivo_aprovado)
        .bind(modo_teto.como_str())
        .bind(visibilidade.como_str())
        .bind(i64::from(rodando_max))
        .bind(&ator.pessoa)
        .bind(agora)
        .execute(nucleo.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("c4_roteador salvar aprovacao: {e}")))?;

        let json = montar_json_estado(&nucleo, &app, &ator.pessoa, true).await?;
        Ok(resposta_privada(StatusCode::OK, json))
    }
    .await;
    match res {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoConsentimentoPessoa {
    permitido: bool,
    #[serde(default)]
    modo_escolhido: Option<String>,
    #[serde(default)]
    permite_chat_oculto: Option<bool>,
}

async fn atualizar_consentimento_pessoa(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(app_slug): AxumPath<String>,
    corpo: Bytes,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        exigir_acao(&headers)?;
        let (ator, nucleo) = exigir_humano(&srv, &ident)?;
        if cred.escopo_aparelho.as_deref() == Some("leitura") {
            return Err(ErroApi::novo(
                403,
                "auth.aparelho_somente_leitura",
                "Aparelho com acesso de leitura não pode alterar consentimento de apps.",
                false,
            ));
        }
        let app = carregar_app_com_acesso(&nucleo, &app_slug, &ator).await?;
        let _ = sincronizar_manifesto_do_disco(&nucleo, &app).await;
        let ent: CorpoConsentimentoPessoa = json_corpo(&corpo)?;
        let pol = carregar_politica_banco(nucleo.pool_nucleo(), &app.slug, &ator.pessoa).await?;

        let modo_bruto = match ent.modo_escolhido.as_deref() {
            Some(s) => ModoRoteadorApp::do_str(s)
                .ok_or_else(|| ErroApi::invalido("modo_escolhido inválido."))?,
            None => pol
                .consentimento
                .as_ref()
                .map(|c| c.modo_escolhido)
                .unwrap_or(pol.modo_teto_admin),
        };
        let modo_clamped = if pol.admin_ativo {
            modo_bruto.minimo(pol.modo_teto_admin)
        } else {
            modo_bruto
        };
        let oculto_pedido = ent
            .permite_chat_oculto
            .or_else(|| pol.consentimento.as_ref().map(|c| c.permite_chat_oculto))
            .unwrap_or(false);
        let permite_oculto = if pol.admin_ativo {
            oculto_pedido && pol.permite_oculto_admin
        } else {
            oculto_pedido
        };
        let agora = agora_s();
        sqlx::query(
            "INSERT INTO apps_roteador_consentimentos \
             (app_slug, pessoa, permitido, modo_escolhido, permite_chat_oculto, ultimo_aviso_em, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6) \
             ON CONFLICT(app_slug, pessoa) DO UPDATE SET \
               permitido = excluded.permitido, \
               modo_escolhido = excluded.modo_escolhido, \
               permite_chat_oculto = excluded.permite_chat_oculto, \
               atualizado_em = excluded.atualizado_em",
        )
        .bind(&app.slug)
        .bind(&ator.pessoa)
        .bind(i64::from(ent.permitido))
        .bind(modo_clamped.como_str())
        .bind(i64::from(permite_oculto))
        .bind(agora)
        .execute(nucleo.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("c4_roteador salvar consentimento: {e}")))?;

        let json = montar_json_estado(&nucleo, &app, &ator.pessoa, ator.admin()).await?;
        Ok(resposta_privada(StatusCode::OK, json))
    }
    .await;
    match res {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

// ------------------------------------------------------------ emissão automática de aviso de consentimento

async fn emitir_aviso_consentimento_se_fora_do_cooldown(
    srv: &Srv,
    nucleo: &NucleoDominio,
    app: &AppHospedadoLinha,
    pessoa: &str,
    motivo_manifesto: &str,
    ultimo_aviso_em: i64,
    agora: i64,
) -> bool {
    if ultimo_aviso_em > 0 && agora.saturating_sub(ultimo_aviso_em) < COOLDOWN_AVISO_CONSENTIMENTO_S {
        return false;
    }
    let titulo_app = if app.titulo.trim().is_empty() {
        app.slug.as_str()
    } else {
        app.titulo.trim()
    };
    let titulo = format!("App {titulo_app} quer usar o roteador de IA");
    let detalhe = if motivo_manifesto.trim().is_empty() {
        format!(
            "O app {} tentou enviar um pedido ao roteador em teu nome. Libere ou recuse em Apps.",
            app.slug
        )
    } else {
        format!(
            "{} — Libere ou ajuste o modo e chats ocultos em Apps.",
            motivo_manifesto.trim()
        )
    };
    let rota = format!("/apps?consentir={}", app.slug);
    let chave_dedupe = format!("app-roteador-consentir:{}:{}", app.slug, pessoa);
    let req = NovoAvisoC6 {
        destinatario: pessoa.to_owned(),
        area_id: app.area_id.clone(),
        origem_tipo: "app".to_owned(),
        origem_id: app.slug.clone(),
        categoria_push: "aviso".to_owned(),
        gravidade: GravidadeAviso::Atencao,
        chave_dedupe,
        titulo,
        detalhe,
        rota_destino: Some(rota),
        silencioso: false,
        origem_taxa: None,
        agora_s: agora,
    };
    let redator = RedatorSegredos::novo();
    let enviou = match nucleo.c6.emitir_aviso(&req, &redator).await {
        Ok(ResultadoEmissaoAvisoC6::Aceito {
            aviso,
            deduplicado,
            contadores,
            ..
        }) => {
            srv.avisar(
                "por_ti.aviso",
                json!({
                    "tipo": if deduplicado { "atualizado" } else { "novo" },
                    "aviso_id": aviso.id,
                    "ref": aviso.ref_push,
                    "gravidade": aviso.gravidade.as_str(),
                    "contadores": {
                        "nao_lidos_total": contadores.nao_lidos_total,
                        "nao_lidos_rotinas": contadores.nao_lidos_rotinas,
                        "nao_lidos_criticos": contadores.nao_lidos_criticos,
                        "atualizado_em": contadores.atualizado_em,
                    },
                }),
                Publico::Pessoa(pessoa.to_owned()),
            );
            crate::i2_manutencao::cutucar_dreno(srv);
            true
        }
        _ => false,
    };
    if enviou {
        let _ = sqlx::query(
            "INSERT INTO apps_roteador_consentimentos \
             (app_slug, pessoa, permitido, modo_escolhido, permite_chat_oculto, ultimo_aviso_em, atualizado_em) \
             VALUES (?1, ?2, 0, 'pergunta_sempre', 0, ?3, ?3) \
             ON CONFLICT(app_slug, pessoa) DO UPDATE SET ultimo_aviso_em = excluded.ultimo_aviso_em",
        )
        .bind(&app.slug)
        .bind(pessoa)
        .bind(agora)
        .execute(nucleo.pool_nucleo())
        .await;
    }
    enviou
}

// ------------------------------------------------------------ motor compartilhado: rotear e conversas

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EntradaRotearApp {
    /// Pessoa ou e-mail (usado nas chamadas HMAC/loopback; ignorado na ponte browser).
    #[serde(default)]
    pub pessoa: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    pub texto: String,
    #[serde(default)]
    pub chat_visivel: Option<bool>,
    #[serde(default)]
    pub nova_conversa: bool,
    #[serde(default)]
    pub conversa_id: Option<i64>,
    #[serde(default)]
    pub area: Option<String>,
    #[serde(default)]
    pub funcionario: Option<String>,
    #[serde(default)]
    pub modelo: Option<String>,
    #[serde(default)]
    pub esforco: Option<String>,
    #[serde(default)]
    pub modo: Option<String>,
    #[serde(default)]
    pub titulo: Option<String>,
    #[serde(default)]
    pub esperar_segundos: Option<u64>,
    /// Carimbo unix (usado pela compatibilidade `/_ratoeira/rotear`).
    #[serde(default)]
    pub em: Option<i64>,
}

/// Resolve um identificador de pessoa (conta `pessoa` ou `email`) para a conta ativa.
pub(crate) async fn resolver_pessoa_alvo(
    nucleo: &NucleoDominio,
    pessoa_opt: Option<&str>,
    email_opt: Option<&str>,
) -> Result<String, ErroApi> {
    if let Some(p) = pessoa_opt.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(encontrada) = sqlx::query_scalar::<_, String>(
            "SELECT pessoa FROM auth_contas WHERE pessoa = ?1 AND estado = 'ativa' LIMIT 1",
        )
        .bind(p)
        .fetch_optional(nucleo.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("c4_roteador resolver pessoa: {e}")))?
        {
            return Ok(encontrada);
        }
        if p.contains('@')
            && let Some(encontrada) = sqlx::query_scalar::<_, String>(
                "SELECT pessoa FROM auth_contas WHERE email = ?1 COLLATE NOCASE AND estado = 'ativa' LIMIT 1",
            )
            .bind(p)
            .fetch_optional(nucleo.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("c4_roteador resolver email: {e}")))?
        {
            return Ok(encontrada);
        }
    }
    if let Some(em) = email_opt.map(str::trim).filter(|s| !s.is_empty())
        && let Some(encontrada) = sqlx::query_scalar::<_, String>(
            "SELECT pessoa FROM auth_contas WHERE email = ?1 COLLATE NOCASE AND estado = 'ativa' LIMIT 1",
        )
        .bind(em)
        .fetch_optional(nucleo.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("c4_roteador resolver email: {e}")))?
    {
        return Ok(encontrada);
    }
    Err(ErroApi::novo(
        400,
        "app.roteador_pessoa_invalida",
        "Informe uma pessoa ou e-mail ativo com acesso ao app.",
        false,
    ))
}

async fn validar_governanca_para_acao(
    srv: &Srv,
    nucleo: &NucleoDominio,
    slug: &str,
    pessoa: &str,
) -> Result<(AppHospedadoLinha, PoliticaEfetivaApp), ErroApi> {
    let Some(app) = nucleo.c4.obter_app(slug).await.map_err(erro_c4)? else {
        return Err(ErroApi::nao_encontrado("App não encontrado."));
    };
    if app.estado != "no_ar" {
        return Err(ErroApi::novo(
            409,
            "app.nao_no_ar",
            "O app precisa estar no ar para usar o roteador.",
            false,
        ));
    }
    nucleo
        .c4
        .resolver_acesso_app_efetivo(slug, pessoa)
        .await
        .map_err(|e| {
            if e.status >= 500 {
                erro_c4(e)
            } else {
                ErroApi::proibido("Esta pessoa não tem acesso ao app.")
            }
        })?;
    let _ = sincronizar_manifesto_do_disco(nucleo, &app).await;
    let pol = carregar_politica_banco(nucleo.pool_nucleo(), slug, pessoa).await?;
    if pol.precisa_reaprovacao {
        return Err(ErroApi::novo(
            403,
            "app.roteador_reaprovacao_necessaria",
            "O manifesto do app pediu mais permissões no roteador e aguarda nova aprovação do administrador.",
            false,
        ));
    }
    if !pol.admin_ativo {
        return Err(ErroApi::novo(
            403,
            "app.roteador_nao_aprovado",
            "O administrador ainda não liberou este app para usar o roteador.",
            false,
        ));
    }
    let cons_ok = pol.consentimento.as_ref().is_some_and(|c| c.permitido);
    if !cons_ok {
        let ultimo_av = pol
            .consentimento
            .as_ref()
            .map(|c| c.ultimo_aviso_em)
            .unwrap_or(0);
        let motivo_m = pol
            .manifesto
            .as_ref()
            .map(|m| m.motivo.as_str())
            .unwrap_or("");
        let enviou = emitir_aviso_consentimento_se_fora_do_cooldown(
            srv,
            nucleo,
            &app,
            pessoa,
            motivo_m,
            ultimo_av,
            agora_s(),
        )
        .await;
        let mut e = ErroApi::novo(
            403,
            "app.roteador_sem_consentimento",
            "A pessoa ainda não liberou este app para acionar o roteador em seu nome.",
            false,
        );
        e.detalhes = Some(Box::new(json!({
            "aviso_enviado": enviou,
            "rota_consentimento": format!("/apps?consentir={}", app.slug),
        })));
        return Err(e);
    }
    Ok((app, pol))
}

/// Executa o envio de um pedido ao roteador em nome de um app (usado por HMAC, ponte browser e Ratoeira).
pub(crate) async fn executar_rotear_app(
    srv: &Arc<Srv>,
    nucleo: &NucleoDominio,
    app_slug: &str,
    pessoa: &str,
    via: &str,
    entrada: &EntradaRotearApp,
) -> Result<(StatusCode, Value), ErroApi> {
    let (app, pol) = validar_governanca_para_acao(srv, nucleo, app_slug, pessoa).await?;

    let texto = entrada.texto.trim();
    if texto.is_empty() {
        return Err(ErroApi::invalido("O texto do pedido não pode ser vazio."));
    }

    // Decide visibilidade do chat dentro dos limites aprovados + consentidos.
    let chat_visivel = match entrada.chat_visivel {
        Some(v) => v,
        None => {
            if !pol.permite_visivel && pol.permite_oculto {
                false
            } else {
                true
            }
        }
    };
    if chat_visivel && !pol.permite_visivel {
        return Err(ErroApi::novo(
            403,
            "app.roteador_chat_visivel_nao_permitido",
            "Este app não tem permissão para criar chats visíveis.",
            false,
        ));
    }
    if !chat_visivel && !pol.permite_oculto {
        return Err(ErroApi::novo(
            403,
            "app.roteador_chat_oculto_nao_permitido",
            "Chats ocultos não estão liberados para este app nesta conta.",
            false,
        ));
    }

    // Resolve modo efetivo (nunca acima do teto consentido nem do teto admin).
    let modo_pedido = match entrada.modo.as_deref() {
        Some(s) if !s.trim().is_empty() => ModoRoteadorApp::do_str(s)
            .ok_or_else(|| ErroApi::invalido("modo inválido."))?,
        _ => pol.modo_efetivo,
    };
    let modo_final = modo_pedido.minimo(pol.modo_efetivo);

    // Identidade e área da pessoa.
    let idt = nucleo
        .areas_srv
        .resolver_identidade_sync(pessoa)
        .map_err(recusa_para_erro)?;
    let email = idt.email.trim().to_ascii_lowercase();
    let area_alvo = entrada
        .area
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(app.area_id.as_deref().filter(|s| !s.trim().is_empty()))
        .unwrap_or(&nucleo.area_casa)
        .to_owned();

    // Teto de concorrência por (pessoa, app).
    let ativos_agora: i64 = sqlx::query_scalar(
        "SELECT \
           (SELECT COUNT(*) FROM itens i \
              JOIN itens_origem_app ioa ON ioa.item_id = i.id \
             WHERE i.email = ?1 AND ioa.origem_app = ?2 AND i.estado IN ('pendente', 'decidido')) \
         + (SELECT COUNT(*) FROM conversas c \
              JOIN conversas_origem_app coa ON coa.conversa_id = c.id \
             WHERE coa.email = ?1 AND coa.origem_app = ?2 AND c.rodando != 0 AND c.estado != 'arquivada')",
    )
    .bind(&email)
    .bind(&app.slug)
    .fetch_one(nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("c4_roteador checar concorrencia: {e}")))?;
    if ativos_agora >= i64::from(pol.rodando_max_efetivo) {
        return Err(ErroApi::novo(
            429,
            "app.roteador_limite_concorrencia",
            "Limite de chats simultâneos deste app atingido; aguarde um concluir.",
            true,
        ));
    }

    // Resolve funcionário opcional por slug (`@dev-infra` ou `dev-infra`).
    let func_id = if let Some(raw) = entrada.funcionario.as_deref() {
        let slug_f = raw.trim().trim_start_matches('@').to_ascii_lowercase();
        if slug_f.is_empty() {
            None
        } else {
            sqlx::query_scalar::<_, i64>(
                "SELECT id FROM funcionarios WHERE slug = ?1 AND ativo = 1 LIMIT 1",
            )
            .bind(&slug_f)
            .fetch_optional(nucleo.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("c4_roteador buscar funcionario: {e}")))?
        }
    } else {
        None
    };

    let nome_pessoa: String = sqlx::query_scalar("SELECT nome FROM auth_contas WHERE pessoa = ?1")
        .bind(pessoa)
        .fetch_optional(nucleo.pool_nucleo())
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| pessoa.to_owned());

    let p_agenda = PessoaAgenda {
        email: email.clone(),
        nome: nome_pessoa,
        via: via.to_owned(),
        usuario: idt.usuario,
        eh_ponte: true,
    };
    let forcar_modelo = entrada
        .modelo
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || entrada
            .esforco
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());

    let ent_regras = EntradaCriarItemApp {
        app_slug: app.slug.clone(),
        texto: texto.to_owned(),
        area: Some(area_alvo),
        conversa: entrada.conversa_id,
        funcionario_id: func_id,
        modelo_tarefa: entrada.modelo.clone(),
        esforco_tarefa: entrada.esforco.clone(),
        forcar_modelo,
        modo: Some(json!({ "classe": modo_final.como_str() })),
        chat_visivel,
        nova_conversa: entrada.nova_conversa,
        titulo: entrada.titulo.clone(),
    };

    let regras = nucleo.regras_vivas().await.map_err(recusa_para_erro)?;
    let criado = regras
        .criar_item_app(&p_agenda, &ent_regras, nucleo.roteador_vivo(), agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    nucleo.cutucar_caixa();

    let esperar = entrada.esperar_segundos.unwrap_or(0).min(MAX_ESPERAR_SEGUNDOS);
    if esperar > 0 {
        let prazo = tokio::time::Instant::now() + Duration::from_secs(esperar);
        while tokio::time::Instant::now() < prazo {
            let snap = consultar_item_do_app(nucleo.pool_nucleo(), &email, &app.slug, criado.id)
                .await?;
            let est = snap["estado"].as_str().unwrap_or("");
            let rodando = snap["rodando"].as_bool().unwrap_or(false);
            if est == "erro" || (est == "entregue" && !rodando && snap["sessao_id"].is_string()) {
                return Ok((StatusCode::OK, snap));
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
    }

    let mut snap =
        consultar_item_do_app(nucleo.pool_nucleo(), &email, &app.slug, criado.id).await?;
    if let Some(obj) = snap.as_object_mut() {
        obj.insert("modo".to_owned(), json!(modo_final.como_str()));
        obj.insert("area".to_owned(), json!(criado.area));
    }
    Ok((StatusCode::CREATED, snap))
}

pub(crate) async fn consultar_item_do_app(
    pool: &SqlitePool,
    email: &str,
    app_slug: &str,
    item_id: i64,
) -> Result<Value, ErroApi> {
    let row = sqlx::query(
        "SELECT i.id, i.estado, i.destino, i.conversa_id, i.area, i.area_trabalho, i.motivo, \
                i.erro, ioa.chat_visivel, i.criado_em, i.decidido_em, i.entregue_em, \
                c.sessao AS c_sessao, c.titulo AS c_titulo, c.estado AS c_estado, \
                coa.oculta AS c_oculta, c.rodando AS c_rodando, c.ultima_resposta AS c_resp, \
                c.situacao AS c_situacao \
           FROM itens i \
           JOIN itens_origem_app ioa ON ioa.item_id = i.id \
           LEFT JOIN conversas c ON c.id = i.conversa_id AND c.email = i.email \
           LEFT JOIN conversas_origem_app coa ON coa.conversa_id = c.id \
          WHERE i.id = ?1 AND i.email = ?2 AND ioa.origem_app = ?3",
    )
    .bind(item_id)
    .bind(email)
    .bind(app_slug)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("c4_roteador consultar item: {e}")))?
    .ok_or_else(|| ErroApi::nao_encontrado("Item não encontrado para este app."))?;

    let sessao: Option<String> = row
        .try_get::<Option<String>, _>("c_sessao")
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty());
    let url_sessao = sessao.as_ref().map(|s| format!("/sessoes/{s}"));
    let chat_visivel = row.try_get::<i64, _>("chat_visivel").unwrap_or(1) != 0;
    let oculta = row
        .try_get::<Option<i64>, _>("c_oculta")
        .ok()
        .flatten()
        .map(|v| v != 0)
        .unwrap_or(!chat_visivel);

    Ok(json!({
        "ok": true,
        "item_id": row.try_get::<i64, _>("id").unwrap_or(item_id),
        "estado": row.try_get::<String, _>("estado").unwrap_or_default(),
        "destino": row.try_get::<Option<String>, _>("destino").ok().flatten(),
        "conversa_id": row.try_get::<Option<i64>, _>("conversa_id").ok().flatten(),
        "sessao_id": sessao,
        "url_sessao": url_sessao,
        "titulo": row.try_get::<Option<String>, _>("c_titulo").ok().flatten(),
        "conversa_estado": row.try_get::<Option<String>, _>("c_estado").ok().flatten(),
        "situacao": row.try_get::<Option<String>, _>("c_situacao").ok().flatten(),
        "rodando": row.try_get::<Option<i64>, _>("c_rodando").ok().flatten().unwrap_or(0) != 0,
        "ultima_resposta": row.try_get::<Option<String>, _>("c_resp").ok().flatten().unwrap_or_default(),
        "chat_visivel": chat_visivel,
        "oculta": oculta,
        "motivo": row.try_get::<String, _>("motivo").unwrap_or_default(),
        "erro": row.try_get::<String, _>("erro").unwrap_or_default(),
        "criado_em": row.try_get::<i64, _>("criado_em").unwrap_or(0),
        "decidido_em": row.try_get::<Option<i64>, _>("decidido_em").ok().flatten(),
        "entregue_em": row.try_get::<Option<i64>, _>("entregue_em").ok().flatten(),
    }))
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EntradaConversasApp {
    #[serde(default)]
    pub pessoa: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    pub acao: String,
    #[serde(default)]
    pub item_id: Option<i64>,
    #[serde(default)]
    pub conversa_id: Option<i64>,
    #[serde(default)]
    pub sessao_id: Option<String>,
    #[serde(default)]
    pub texto: Option<String>,
    #[serde(default)]
    pub oculta: Option<bool>,
    #[serde(default)]
    pub incluir_ocultas: Option<bool>,
    #[serde(default)]
    pub limite: Option<i64>,
    #[serde(default)]
    pub esperar_segundos: Option<u64>,
    #[serde(default)]
    pub em: Option<i64>,
}

async fn buscar_conversa_do_app(
    pool: &SqlitePool,
    email: &str,
    app_slug: &str,
    conversa_id: Option<i64>,
    sessao_id: Option<&str>,
) -> Result<(i64, Option<String>, String, String, String, bool, bool, String), ErroApi> {
    let row = if let Some(cid) = conversa_id {
        sqlx::query(
            "SELECT c.id, c.sessao, c.titulo, c.estado, c.situacao, coa.oculta, c.rodando, c.ultima_resposta \
               FROM conversas c \
               JOIN conversas_origem_app coa ON coa.conversa_id = c.id \
              WHERE c.id = ?1 AND coa.email = ?2 AND coa.origem_app = ?3 LIMIT 1",
        )
        .bind(cid)
        .bind(email)
        .bind(app_slug)
        .fetch_optional(pool)
        .await
    } else if let Some(sid) = sessao_id.map(str::trim).filter(|s| !s.is_empty()) {
        sqlx::query(
            "SELECT c.id, c.sessao, c.titulo, c.estado, c.situacao, coa.oculta, c.rodando, c.ultima_resposta \
               FROM conversas c \
               JOIN conversas_origem_app coa ON coa.conversa_id = c.id \
              WHERE c.sessao = ?1 AND coa.email = ?2 AND coa.origem_app = ?3 LIMIT 1",
        )
        .bind(sid)
        .bind(email)
        .bind(app_slug)
        .fetch_optional(pool)
        .await
    } else {
        return Err(ErroApi::invalido("Informe conversa_id ou sessao_id."));
    }
    .map_err(|e| ErroApi::interno(&format!("c4_roteador buscar conversa app: {e}")))?
    .ok_or_else(|| ErroApi::nao_encontrado("Conversa não encontrada para este app."))?;

    Ok((
        row.try_get::<i64, _>("id").unwrap_or(0),
        row.try_get::<Option<String>, _>("sessao")
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty()),
        row.try_get::<String, _>("titulo").unwrap_or_default(),
        row.try_get::<String, _>("estado").unwrap_or_default(),
        row.try_get::<String, _>("situacao").unwrap_or_default(),
        row.try_get::<i64, _>("oculta").unwrap_or(0) != 0,
        row.try_get::<i64, _>("rodando").unwrap_or(0) != 0,
        row.try_get::<String, _>("ultima_resposta")
            .unwrap_or_default(),
    ))
}

/// Executa ações sobre conversas criadas pelo próprio app (sempre isolado a `origem_app == app`).
pub(crate) async fn executar_conversas_app(
    srv: &Arc<Srv>,
    nucleo: &NucleoDominio,
    app_slug: &str,
    pessoa: &str,
    via: &str,
    entrada: &EntradaConversasApp,
) -> Result<(StatusCode, Value), ErroApi> {
    let (_app, pol) = validar_governanca_para_acao(srv, nucleo, app_slug, pessoa).await?;
    let idt = nucleo
        .areas_srv
        .resolver_identidade_sync(pessoa)
        .map_err(recusa_para_erro)?;
    let email = idt.email.trim().to_ascii_lowercase();

    match entrada.acao.trim().to_ascii_lowercase().as_str() {
        "consultar_item" => {
            let item_id = entrada
                .item_id
                .ok_or_else(|| ErroApi::invalido("Informe item_id."))?;
            let snap = consultar_item_do_app(nucleo.pool_nucleo(), &email, app_slug, item_id).await?;
            Ok((StatusCode::OK, snap))
        }
        "listar" => {
            let incluir_ocultas = entrada.incluir_ocultas.unwrap_or(true);
            let limite = entrada.limite.unwrap_or(30).clamp(1, 100);
            let sql = if incluir_ocultas {
                "SELECT c.id, c.sessao, c.titulo, c.estado, c.situacao, coa.oculta, c.rodando, c.ultima_resposta, c.criado_em, c.atualizado_em \
                   FROM conversas c \
                   JOIN conversas_origem_app coa ON coa.conversa_id = c.id \
                  WHERE coa.email = ?1 AND coa.origem_app = ?2 AND c.estado != 'arquivada' \
                  ORDER BY COALESCE(c.ultima_atividade, c.criado_em) DESC LIMIT ?3"
            } else {
                "SELECT c.id, c.sessao, c.titulo, c.estado, c.situacao, coa.oculta, c.rodando, c.ultima_resposta, c.criado_em, c.atualizado_em \
                   FROM conversas c \
                   JOIN conversas_origem_app coa ON coa.conversa_id = c.id \
                  WHERE coa.email = ?1 AND coa.origem_app = ?2 AND coa.oculta = 0 AND c.estado != 'arquivada' \
                  ORDER BY COALESCE(c.ultima_atividade, c.criado_em) DESC LIMIT ?3"
            };
            let rows = sqlx::query(sql)
                .bind(&email)
                .bind(app_slug)
                .bind(limite)
                .fetch_all(nucleo.pool_nucleo())
                .await
                .map_err(|e| ErroApi::interno(&format!("c4_roteador listar conversas: {e}")))?;
            let lista: Vec<Value> = rows
                .into_iter()
                .map(|r| {
                    let sid: Option<String> = r
                        .try_get::<Option<String>, _>("sessao")
                        .ok()
                        .flatten()
                        .filter(|s| !s.trim().is_empty());
                    json!({
                        "conversa_id": r.try_get::<i64, _>("id").unwrap_or(0),
                        "sessao_id": sid,
                        "url_sessao": sid.as_ref().map(|s| format!("/sessoes/{s}")),
                        "titulo": r.try_get::<String, _>("titulo").unwrap_or_default(),
                        "estado": r.try_get::<String, _>("estado").unwrap_or_default(),
                        "situacao": r.try_get::<String, _>("situacao").unwrap_or_default(),
                        "oculta": r.try_get::<i64, _>("oculta").unwrap_or(0) != 0,
                        "rodando": r.try_get::<i64, _>("rodando").unwrap_or(0) != 0,
                        "ultima_resposta": r.try_get::<String, _>("ultima_resposta").unwrap_or_default(),
                        "criado_em": r.try_get::<i64, _>("criado_em").unwrap_or(0),
                        "atualizado_em": r.try_get::<i64, _>("atualizado_em").unwrap_or(0),
                    })
                })
                .collect();
            Ok((
                StatusCode::OK,
                json!({ "ok": true, "app": app_slug, "conversas": lista }),
            ))
        }
        "ler" => {
            let (cid, sid, tit, est, sit, oculta, rodando, resp) = buscar_conversa_do_app(
                nucleo.pool_nucleo(),
                &email,
                app_slug,
                entrada.conversa_id,
                entrada.sessao_id.as_deref(),
            )
            .await?;
            Ok((
                StatusCode::OK,
                json!({
                    "ok": true,
                    "conversa_id": cid,
                    "sessao_id": sid,
                    "url_sessao": sid.as_ref().map(|s| format!("/sessoes/{s}")),
                    "titulo": tit,
                    "estado": est,
                    "situacao": sit,
                    "oculta": oculta,
                    "rodando": rodando,
                    "ultima_resposta": resp,
                }),
            ))
        }
        "mandar" => {
            let (cid, _sid, _tit, _est, _sit, oculta, _rodando, _resp) = buscar_conversa_do_app(
                nucleo.pool_nucleo(),
                &email,
                app_slug,
                entrada.conversa_id,
                entrada.sessao_id.as_deref(),
            )
            .await?;
            let texto = entrada
                .texto
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ErroApi::invalido("Informe o texto a enviar."))?;
            let sub = EntradaRotearApp {
                pessoa: Some(pessoa.to_owned()),
                email: None,
                texto: texto.to_owned(),
                chat_visivel: Some(!oculta),
                nova_conversa: false,
                conversa_id: Some(cid),
                area: None,
                funcionario: None,
                modelo: None,
                esforco: None,
                modo: None,
                titulo: None,
                esperar_segundos: entrada.esperar_segundos,
                em: None,
            };
            executar_rotear_app(srv, nucleo, app_slug, pessoa, via, &sub).await
        }
        "esperar" => {
            let segundos = entrada.esperar_segundos.unwrap_or(15).clamp(1, MAX_ESPERAR_SEGUNDOS);
            let prazo = tokio::time::Instant::now() + Duration::from_secs(segundos);
            if let Some(item_id) = entrada.item_id {
                loop {
                    let snap =
                        consultar_item_do_app(nucleo.pool_nucleo(), &email, app_slug, item_id)
                            .await?;
                    let est = snap["estado"].as_str().unwrap_or("");
                    let rodando = snap["rodando"].as_bool().unwrap_or(false);
                    if est == "erro"
                        || (est == "entregue" && !rodando && snap["sessao_id"].is_string())
                        || tokio::time::Instant::now() >= prazo
                    {
                        return Ok((StatusCode::OK, snap));
                    }
                    tokio::time::sleep(Duration::from_millis(400)).await;
                }
            }
            loop {
                let (cid, sid, tit, est, sit, oculta, rodando, resp) = buscar_conversa_do_app(
                    nucleo.pool_nucleo(),
                    &email,
                    app_slug,
                    entrada.conversa_id,
                    entrada.sessao_id.as_deref(),
                )
                .await?;
                if (!rodando && sid.is_some()) || tokio::time::Instant::now() >= prazo {
                    return Ok((
                        StatusCode::OK,
                        json!({
                            "ok": true,
                            "conversa_id": cid,
                            "sessao_id": sid,
                            "url_sessao": sid.as_ref().map(|s| format!("/sessoes/{s}")),
                            "titulo": tit,
                            "estado": est,
                            "situacao": sit,
                            "oculta": oculta,
                            "rodando": rodando,
                            "ultima_resposta": resp,
                        }),
                    ));
                }
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
        }
        "parar" => {
            let (cid, sid_opt, _, _, _, _, _, _) = buscar_conversa_do_app(
                nucleo.pool_nucleo(),
                &email,
                app_slug,
                entrada.conversa_id,
                entrada.sessao_id.as_deref(),
            )
            .await?;
            let Some(sid) = sid_opt else {
                return Err(ErroApi::novo(
                    409,
                    "app.roteador_sem_sessao",
                    "Esta conversa ainda não tem sessão ativa para parar.",
                    false,
                ));
            };
            let ator_pessoa = Ator {
                pessoa: pessoa.to_owned(),
                nome: pessoa.to_owned(),
                papel: Papel::Usuario,
                tipo_ator: TipoAtor::Pessoa,
                escopos: Vec::new(),
            };
            match crate::api::parar_na_sessao(srv, &ator_pessoa, &sid, &HeaderMap::new()).await {
                Ok(_) => Ok((
                    StatusCode::OK,
                    json!({ "ok": true, "conversa_id": cid, "sessao_id": sid, "parado": true }),
                )),
                Err(r) if r.status() == StatusCode::ACCEPTED => Ok((
                    StatusCode::ACCEPTED,
                    json!({ "ok": true, "conversa_id": cid, "sessao_id": sid, "em_andamento": true }),
                )),
                Err(_) => Err(ErroApi::novo(
                    502,
                    "app.roteador_parar_falhou",
                    "Não foi possível parar a sessão agora.",
                    true,
                )),
            }
        }
        "visibilidade" => {
            let oculta = entrada
                .oculta
                .ok_or_else(|| ErroApi::invalido("Informe oculta: true ou false."))?;
            if oculta && !pol.permite_oculto {
                return Err(ErroApi::novo(
                    403,
                    "app.roteador_chat_oculto_nao_permitido",
                    "Chats ocultos não estão liberados para este app nesta conta.",
                    false,
                ));
            }
            if !oculta && !pol.permite_visivel {
                return Err(ErroApi::novo(
                    403,
                    "app.roteador_chat_visivel_nao_permitido",
                    "Chats visíveis não estão liberados para este app nesta conta.",
                    false,
                ));
            }
            let (cid, sid, _, _, _, _, _, _) = buscar_conversa_do_app(
                nucleo.pool_nucleo(),
                &email,
                app_slug,
                entrada.conversa_id,
                entrada.sessao_id.as_deref(),
            )
            .await?;
            sqlx::query(
                "UPDATE conversas_origem_app SET oculta = ?1 \
                  WHERE conversa_id = ?2 AND email = ?3 AND origem_app = ?4",
            )
            .bind(i64::from(oculta))
            .bind(cid)
            .bind(&email)
            .bind(app_slug)
            .execute(nucleo.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("c4_roteador visibilidade: {e}")))?;
            let _ = sqlx::query(
                "UPDATE conversas SET atualizado_em = ?1 WHERE id = ?2 AND email = ?3",
            )
            .bind(agora_ms())
            .bind(cid)
            .bind(&email)
            .execute(nucleo.pool_nucleo())
            .await;
            nucleo.situacao.emitir_da_conversa(cid).await;
            Ok((
                StatusCode::OK,
                json!({ "ok": true, "conversa_id": cid, "sessao_id": sid, "oculta": oculta }),
            ))
        }
        _ => Err(ErroApi::invalido(
            "acao inválida: use consultar_item, listar, ler, mandar, esperar, parar ou visibilidade.",
        )),
    }
}

// ------------------------------------------------------------ autenticação HMAC e nonces

pub(crate) fn contar_tentativa_roteador_app(
    srv: &Srv,
    ip: std::net::IpAddr,
) -> Result<(), ErroApi> {
    let msg = "Tentativas de chamada ao roteador por app acima do limite.";
    if let Err(espera) = srv.taxa.contar_anonimo(
        &chave_ip(ip),
        "app_roteador_ip",
        TENTATIVAS_ROTEADOR_POR_IP_MINUTO,
    ) {
        return Err(muitos_em(msg, espera));
    }
    if let Err(espera) = srv.taxa.contar_com_espera(
        CHAVE_GLOBAL_ROTEADOR_APP,
        "app_roteador_global",
        TENTATIVAS_ROTEADOR_GLOBAL_MINUTO,
    ) {
        return Err(muitos_em(msg, espera));
    }
    Ok(())
}

pub(crate) async fn registrar_nonce_roteador_app(
    pool: &SqlitePool,
    app_slug: &str,
    nonce_hash: &str,
    agora: i64,
) -> Result<(), ErroApi> {
    registrar_nonce_escopo(pool, app_slug, nonce_hash, agora, TETO_CHAMADAS_HORA_POR_APP).await
}

pub(crate) async fn registrar_nonce_texto_app(
    pool: &SqlitePool,
    app_slug: &str,
    nonce_hash: &str,
    agora: i64,
) -> Result<(), ErroApi> {
    let escopo = format!("{app_slug}:texto");
    registrar_nonce_escopo(pool, &escopo, nonce_hash, agora, TETO_TEXTO_POR_APP).await
}

async fn registrar_nonce_escopo(
    pool: &SqlitePool,
    escopo: &str,
    nonce_hash: &str,
    agora: i64,
    teto_janela: i64,
) -> Result<(), ErroApi> {
    let corte_nonce = agora.saturating_sub(JANELA_NONCE_ROTEADOR_S);
    let _ = sqlx::query("DELETE FROM apps_roteador_nonces WHERE criado_em < ?1")
        .bind(corte_nonce)
        .execute(pool)
        .await;
    let corte_hora = agora.saturating_sub(3600);
    let usados_hora: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM apps_roteador_nonces WHERE app_slug = ?1 AND criado_em >= ?2",
    )
    .bind(escopo)
    .bind(corte_hora)
    .fetch_one(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("c4_roteador contar nonces: {e}")))?;
    if usados_hora >= teto_janela {
        return Err(ErroApi::novo(
            429,
            "app.roteador_taxa_excedida",
            "Limite de chamadas ao roteador atingido para este app.",
            true,
        ));
    }
    let ins = sqlx::query(
        "INSERT INTO apps_roteador_nonces (app_slug, nonce_hash, criado_em) VALUES (?1, ?2, ?3)",
    )
    .bind(escopo)
    .bind(nonce_hash)
    .bind(agora)
    .execute(pool)
    .await;
    match ins {
        Ok(_) => Ok(()),
        Err(sqlx::Error::Database(db)) if db.is_unique_violation() => Err(ErroApi::novo(
            409,
            "app.roteador_nonce_repetido",
            "Requisição assinada já processada (replay detectado).",
            false,
        )),
        Err(e) => Err(ErroApi::interno(&format!("c4_roteador gravar nonce: {e}"))),
    }
}

async fn autenticar_hmac_app<'a>(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ip: std::net::IpAddr,
    slug: &str,
    headers: &HeaderMap,
    corpo: &'a [u8],
) -> Result<(&'a str, String, Zeroizing<String>), ErroApi> {
    autenticar_hmac_app_com_limite(
        srv,
        nucleo,
        ip,
        slug,
        headers,
        corpo,
        LIMITE_CORPO_ROTEADOR_APP_BYTES,
    )
    .await
}

async fn autenticar_hmac_app_com_limite<'a>(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ip: std::net::IpAddr,
    slug: &str,
    headers: &HeaderMap,
    corpo: &'a [u8],
    limite_bytes: usize,
) -> Result<(&'a str, String, Zeroizing<String>), ErroApi> {
    if corpo.len() > limite_bytes {
        return Err(ErroApi::novo(
            413,
            "pedido.grande_demais",
            "Corpo do pedido acima do limite.",
            false,
        ));
    }
    contar_tentativa_roteador_app(srv, ip)?;
    if !slug_app_valido(slug) {
        return Err(falha_assinatura_roteador());
    }
    let cab = headers
        .get(CABECALHO_APP_ASSINATURA)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let Ok(corpo_utf8) = std::str::from_utf8(corpo) else {
        return Err(falha_assinatura_roteador());
    };
    let agora = agora_s();
    let segredo = crate::c6_avisos::segredo_do_app(nucleo, slug).await?;
    let verificada = match &segredo {
        Some((claro, no_ar)) => {
            verificar_assinatura_aviso_app(cab, claro.as_bytes(), corpo_utf8, *no_ar, agora).ok()
        }
        None => {
            let descartavel = [0x5au8; 32];
            let _ = verificar_assinatura_aviso_app(cab, &descartavel, corpo_utf8, true, agora);
            None
        }
    };
    let (Some(ver), Some((claro, _))) = (verificada, segredo) else {
        return Err(falha_assinatura_roteador());
    };
    Ok((corpo_utf8, ver.nonce_hash_sha256, claro))
}

async fn rotear_hmac(
    State(srv): State<Arc<Srv>>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    AxumPath(slug): AxumPath<String>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        let Some(nucleo) = srv.nucleo() else {
            return Err(ErroApi::novo(
                503,
                "servidor.indisponivel",
                "Domínio do núcleo indisponível.",
                true,
            ));
        };
        let (corpo_utf8, nonce_hash, _segredo) =
            autenticar_hmac_app(&srv, nucleo, ip, &slug, &headers, &corpo).await?;
        let entrada: EntradaRotearApp = serde_json::from_str(corpo_utf8)
            .map_err(|_| ErroApi::invalido("Payload JSON inválido ou com campos desconhecidos."))?;
        let pessoa = resolver_pessoa_alvo(
            nucleo,
            entrada.pessoa.as_deref(),
            entrada.email.as_deref(),
        )
        .await?;
        registrar_nonce_roteador_app(nucleo.pool_nucleo(), &slug, &nonce_hash, agora_s()).await?;
        let (st, json) =
            executar_rotear_app(&srv, nucleo, &slug, &pessoa, "app_hmac", &entrada).await?;
        Ok(resposta_privada(st, json))
    }
    .await;
    match res {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

async fn conversas_hmac(
    State(srv): State<Arc<Srv>>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    AxumPath(slug): AxumPath<String>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        let Some(nucleo) = srv.nucleo() else {
            return Err(ErroApi::novo(
                503,
                "servidor.indisponivel",
                "Domínio do núcleo indisponível.",
                true,
            ));
        };
        let (corpo_utf8, nonce_hash, _segredo) =
            autenticar_hmac_app(&srv, nucleo, ip, &slug, &headers, &corpo).await?;
        let entrada: EntradaConversasApp = serde_json::from_str(corpo_utf8)
            .map_err(|_| ErroApi::invalido("Payload JSON inválido ou com campos desconhecidos."))?;
        let pessoa = resolver_pessoa_alvo(
            nucleo,
            entrada.pessoa.as_deref(),
            entrada.email.as_deref(),
        )
        .await?;
        registrar_nonce_roteador_app(nucleo.pool_nucleo(), &slug, &nonce_hash, agora_s()).await?;
        let (st, json) =
            executar_conversas_app(&srv, nucleo, &slug, &pessoa, "app_hmac", &entrada).await?;
        Ok(resposta_privada(st, json))
    }
    .await;
    match res {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EntradaTextoApp {
    #[serde(default)]
    pub pessoa: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    pub pedido: String,
    #[serde(default)]
    pub prazo_s: Option<u64>,
    #[serde(default)]
    pub agente: Option<String>,
    #[serde(default)]
    pub modelo: Option<String>,
    /// Carimbo unix (usado pela compatibilidade `/_ratoeira/texto`).
    #[serde(default)]
    pub em: Option<i64>,
}

/// Executa inferência sem ferramenta (`revisor.perguntar`) em nome de um app hospedado,
/// sob a mesma governança em 3 etapas (`manifesto → admin → pessoa`) e limite de concorrência.
pub(crate) async fn executar_texto_app(
    srv: &Arc<Srv>,
    nucleo: &NucleoDominio,
    app_slug: &str,
    pessoa: &str,
    via: &str,
    entrada: &EntradaTextoApp,
) -> Result<(StatusCode, Value), ErroApi> {
    let (app, pol) = validar_governanca_para_acao(srv, nucleo, app_slug, pessoa).await?;
    let agente_preferido =
        crate::script_texto::PreferenciaAgenteTexto::parsear(entrada.agente.as_deref())?;
    let modelo_preferido =
        crate::script_texto::validar_modelo_seguro_app(entrada.modelo.as_deref())?;
    let idt = nucleo
        .areas_srv
        .resolver_identidade_sync(pessoa)
        .map_err(recusa_para_erro)?;
    let email = idt.email.trim().to_ascii_lowercase();
    let _guarda = GuardaTextoEmVoo::adquirir(&email, &app.slug, pol.rodando_max_efetivo)?;
    let origem_log = format!("app/{} ({via})", app.slug);
    let resp = crate::script_texto::executar_texto_sem_ferramenta(
        srv,
        nucleo,
        &crate::script_texto::PedidoTextoSemFerramenta {
            pessoa,
            pedido: &entrada.pedido,
            prazo_s: entrada.prazo_s.unwrap_or(PRAZO_TEXTO_APP_PADRAO_S),
            imagens: &[],
            origem_log: &origem_log,
            agente_preferido,
            modelo_preferido,
            rotacionar_antigravity: true,
        },
    )
    .await?;
    Ok((
        StatusCode::OK,
        json!({
            "ok": true,
            "app": app.slug,
            "texto": resp.texto,
            "agente": resp.agente,
            "conta": resp.conta,
            "modelo": resp.modelo,
            "tokens_entrada": resp.tokens_entrada,
            "tokens_saida": resp.tokens_saida,
            "duracao_ms": resp.duracao_ms,
        }),
    ))
}

async fn texto_hmac(
    State(srv): State<Arc<Srv>>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    AxumPath(slug): AxumPath<String>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        let Some(nucleo) = srv.nucleo() else {
            return Err(ErroApi::novo(
                503,
                "servidor.indisponivel",
                "Domínio do núcleo indisponível.",
                true,
            ));
        };
        let (corpo_utf8, nonce_hash, _segredo) = autenticar_hmac_app_com_limite(
            &srv,
            nucleo,
            ip,
            &slug,
            &headers,
            &corpo,
            LIMITE_CORPO_TEXTO_APP_BYTES,
        )
        .await?;
        let entrada: EntradaTextoApp = serde_json::from_str(corpo_utf8)
            .map_err(|_| ErroApi::invalido("Payload JSON inválido ou com campos desconhecidos."))?;
        let pessoa = resolver_pessoa_alvo(
            nucleo,
            entrada.pessoa.as_deref(),
            entrada.email.as_deref(),
        )
        .await?;
        registrar_nonce_texto_app(nucleo.pool_nucleo(), &slug, &nonce_hash, agora_s()).await?;
        let (st, json) =
            executar_texto_app(&srv, nucleo, &slug, &pessoa, "app_hmac", &entrada).await?;
        Ok(resposta_privada(st, json))
    }
    .await;
    match res {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    fn man(
        modo: ModoRoteadorApp,
        vis: VisibilidadeChatApp,
        rod: u8,
        motivo: &str,
        em: i64,
    ) -> ManifestoRoteadorLinha {
        ManifestoRoteadorLinha {
            motivo: motivo.to_owned(),
            modo,
            visibilidade: vis,
            rodando_max: rod,
            atualizado_em: em,
        }
    }

    fn ap(
        hab: bool,
        modo: ModoRoteadorApp,
        vis: VisibilidadeChatApp,
        rod: u8,
        motivo: &str,
        em: i64,
    ) -> AprovacaoRoteadorLinha {
        AprovacaoRoteadorLinha {
            habilitado: hab,
            motivo_aprovado: motivo.to_owned(),
            modo_teto_aprovado: modo,
            visibilidade_aprovada: vis,
            rodando_max_aprovado: rod,
            aprovado_por: "admin".to_owned(),
            aprovado_em: em,
            atualizado_em: em,
        }
    }

    fn cons(perm: bool, modo: ModoRoteadorApp, oculto: bool) -> ConsentimentoRoteadorLinha {
        ConsentimentoRoteadorLinha {
            permitido: perm,
            modo_escolhido: modo,
            permite_chat_oculto: oculto,
            ultimo_aviso_em: 0,
            atualizado_em: 100,
        }
    }

    #[test]
    fn governanca_tres_etapas_e_tetos_efetivos() {
        let m = man(
            ModoRoteadorApp::Automatico,
            VisibilidadeChatApp::Escolha,
            4,
            "Triar ofertas",
            100,
        );
        // Sem aprovação do admin → bloqueado
        let p0 = avaliar_politica(Some(m.clone()), None, None);
        assert!(!p0.pode_rotear);
        assert_eq!(p0.motivo_bloqueio, Some("aprovacao_admin_pendente"));

        // Admin aprova com teto mais restrito (AceitaEdicoes, rodando 2)
        let a = ap(
            true,
            ModoRoteadorApp::AceitaEdicoes,
            VisibilidadeChatApp::Escolha,
            2,
            "Triar ofertas",
            120,
        );
        // Sem consentimento da pessoa → bloqueado
        let p1 = avaliar_politica(Some(m.clone()), Some(a.clone()), None);
        assert!(!p1.pode_rotear);
        assert_eq!(p1.motivo_bloqueio, Some("consentimento_pessoa_pendente"));

        // Pessoa consente pedindo SemPermissao + oculto → modo fica limitado ao teto admin (AceitaEdicoes)
        let c = cons(true, ModoRoteadorApp::SemPermissao, true);
        let p2 = avaliar_politica(Some(m), Some(a), Some(c));
        assert!(p2.pode_rotear);
        assert_eq!(p2.modo_efetivo, ModoRoteadorApp::AceitaEdicoes);
        assert!(p2.permite_visivel);
        assert!(p2.permite_oculto);
        assert_eq!(p2.rodando_max_efetivo, 2);
    }

    #[test]
    fn escalonamento_no_manifesto_invalida_aprovacao_admin() {
        let a = ap(
            true,
            ModoRoteadorApp::PerguntaSempre,
            VisibilidadeChatApp::Visivel,
            2,
            "Resumo simples",
            100,
        );
        let c = cons(true, ModoRoteadorApp::PerguntaSempre, true);
        // Manifesto sobe para Oculto após a aprovação (t = 200 > 100)
        let m_escalado = man(
            ModoRoteadorApp::PerguntaSempre,
            VisibilidadeChatApp::Escolha,
            2,
            "Resumo simples",
            200,
        );
        let pol = avaliar_politica(Some(m_escalado), Some(a), Some(c));
        assert!(pol.precisa_reaprovacao);
        assert!(!pol.pode_rotear);
        assert_eq!(pol.motivo_bloqueio, Some("reaprovacao_admin_necessaria"));
    }

    #[test]
    fn chat_oculto_so_libera_quando_admin_e_pessoa_autorizam() {
        let m = man(
            ModoRoteadorApp::PerguntaSempre,
            VisibilidadeChatApp::Escolha,
            3,
            "Automação",
            100,
        );
        let a = ap(
            true,
            ModoRoteadorApp::PerguntaSempre,
            VisibilidadeChatApp::Escolha,
            3,
            "Automação",
            110,
        );
        // Pessoa permite rotear, mas desliga chat oculto
        let c_vis = cons(true, ModoRoteadorApp::PerguntaSempre, false);
        let pol = avaliar_politica(Some(m), Some(a), Some(c_vis));
        assert!(pol.pode_rotear);
        assert!(pol.permite_visivel);
        assert!(!pol.permite_oculto);
    }

    #[test]
    fn guarda_texto_em_voo_respeita_teto_e_libera_ao_cair() {
        let email = "teste-guarda-texto@exemplo.invalid";
        let app = "artex-guarda-unit";
        let g1 = GuardaTextoEmVoo::adquirir(email, app, 2);
        assert!(g1.is_ok());
        let g2 = GuardaTextoEmVoo::adquirir(email, app, 2);
        assert!(g2.is_ok());
        let g3 = GuardaTextoEmVoo::adquirir(email, app, 2);
        assert!(g3.is_err());
        if let Err(e) = g3 {
            assert_eq!(e.status, 429);
            assert_eq!(e.codigo, "app.roteador_limite_concorrencia");
        }
        drop(g1);
        let g4 = GuardaTextoEmVoo::adquirir(email, app, 2);
        assert!(g4.is_ok());
        drop(g2);
        drop(g4);
    }

    #[test]
    fn preferencia_agente_e_modelo_seguro_app() {
        use crate::script_texto::{PreferenciaAgenteTexto, validar_modelo_seguro_app};
        assert_eq!(
            PreferenciaAgenteTexto::parsear(None).ok(),
            Some(PreferenciaAgenteTexto::Auto)
        );
        assert_eq!(
            PreferenciaAgenteTexto::parsear(Some("antigravity")).ok(),
            Some(PreferenciaAgenteTexto::Antigravity)
        );
        assert_eq!(
            PreferenciaAgenteTexto::parsear(Some("CLAUDE")).ok(),
            Some(PreferenciaAgenteTexto::Claude)
        );
        assert_eq!(
            PreferenciaAgenteTexto::parsear(Some("deepseek")).ok(),
            Some(PreferenciaAgenteTexto::Deepseek)
        );
        assert_eq!(
            PreferenciaAgenteTexto::parsear(Some("LYBER")).ok(),
            Some(PreferenciaAgenteTexto::Deepseek)
        );
        assert!(PreferenciaAgenteTexto::parsear(Some("openai")).is_err());

        assert_eq!(validar_modelo_seguro_app(None).ok(), Some(None));
        assert_eq!(validar_modelo_seguro_app(Some("auto")).ok(), Some(None));
        assert_eq!(
            validar_modelo_seguro_app(Some("gemini-4-neon")).ok(),
            Some(Some("gemini-4-neon"))
        );
        assert_eq!(
            validar_modelo_seguro_app(Some("claude-opus-5-5")).ok(),
            Some(Some("claude-opus-5-5"))
        );
        assert_eq!(
            validar_modelo_seguro_app(Some("claude-sonnet-5-5")).ok(),
            Some(Some("claude-sonnet-5-5"))
        );
        assert_eq!(
            validar_modelo_seguro_app(Some("lyber:cyberseek-1214")).ok(),
            Some(Some("lyber:cyberseek-1214"))
        );
        assert_eq!(
            validar_modelo_seguro_app(Some("deepseek-official:deepseek-v4-flash")).ok(),
            Some(Some("deepseek-official:deepseek-v4-flash"))
        );
        assert!(validar_modelo_seguro_app(Some("gpt-5")).is_err());
    }
}
