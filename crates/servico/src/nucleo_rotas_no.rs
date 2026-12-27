//! Rotas HTTP dos 5 módulos redesenhados (`nucleo-redesenho`) + endpoints de nó (`/no/*`).
//!
//! - Rotas humanas/ponte (`/desktop/*`, `/computadores/*`, `/equipe-conversa/*`, `/retomada/*`,
//!   `/sincronia/*`) usam `autenticar_humano_ou_ponte`: quando autenticadas via `x-orq-desktop-token`,
//!   recebem `eh_ponte = true` e `tela_com_login = false`, garantindo bloqueio `403` em toda ação
//!   restrita a sessão web humana (`cookies`, `clip`, `clonar_vps`, `atualizar_vps`, `auth_ia`).
//! - Rotas `/no/*` exigem estritamente `x-orq-desktop-token` validado com SHA-256 + `ConstantTimeEq`
//!   + rate limit por IP/nó + `409` em nó revogado.

use std::collections::HashMap;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use nucleo_fundacao::Recusa;
use nucleo_redesenho::computadores::{ModoNavegador, PedidoChatComputador, PedidoCriarSite};
use nucleo_redesenho::desktop::{
    ArquivoSaidaPonte, HeartbeatNo, PedidoAtualizarTarefaNo, PedidoProcessamento,
    SessaoSyncItemEntrada,
};
use nucleo_redesenho::sincronia::{
    AcaoSyncRegistro, PedidoAcaoSyncWeb, RetratoWorkspace, SyncConfigPatch,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::nucleo::rotas_api::{ObjetoOrq, autorizar_objeto, exigir_alguma_area};
use crate::nucleo::{
    EstadoOrq, ResOrq, agora_ms, autenticar_humano_ou_ponte, autenticar_humano_resolvido,
    autenticar_no_desktop, criado_json, ok_json, parsear_json, recusa_para_erro,
};
use crate::seguranca::Par;

pub const LIMITE_CORPO_NO_PADRAO: usize = 256 * 1024;
pub const LIMITE_CORPO_NO_SYNC: usize = 2 * 1024 * 1024;

pub fn rotas() -> Router<EstadoOrq> {
    let padrao = Router::new()
        // Desktop (controle humano / ponte)
        .route("/desktop/resumo", get(desktop_resumo))
        .route("/desktop/aba", get(desktop_aba))
        .route("/desktop/processar", post(desktop_processar))
        .route("/desktop/tarefas/{id}", get(desktop_obter_tarefa))
        .route(
            "/desktop/tarefas/{id}/cancelar",
            post(desktop_cancelar_tarefa),
        )
        .route("/desktop/nos/{id}/reconectar", post(desktop_reconectar_no))
        .route("/desktop/sessoes", get(desktop_listar_sessoes))
        .route("/desktop/sessoes/{id}", get(desktop_obter_sessao))
        .route("/desktop/sessoes/{id}/enviar", post(desktop_enviar_sessao))
        // Computadores (navegadores persistentes)
        .route("/computadores/resumo", get(comp_resumo))
        .route("/computadores/sites", get(comp_listar_sites))
        .route("/computadores/sites", post(comp_criar_site))
        .route("/computadores/sites/{id}", delete(comp_apagar_site))
        .route("/computadores/sites/{id}/ligar", post(comp_ligar_site))
        .route(
            "/computadores/sites/{id}/cookies",
            post(comp_importar_cookies),
        )
        .route("/computadores/sites/{id}/clip", get(comp_ler_clip))
        .route("/computadores/chat", post(comp_chat))
        // Equipe-Conversa
        .route("/equipe-conversa/{id}/contexto", get(eq_conv_contexto))
        .route(
            "/equipe-conversa/{id}/subchats",
            post(eq_conv_abrir_subchat),
        )
        .route(
            "/equipe-conversa/subchats/{id}/mandar",
            post(eq_conv_mandar_subchat),
        )
        .route(
            "/equipe-conversa/subchats/{id}/ler",
            get(eq_conv_ler_subchat),
        )
        .route(
            "/equipe-conversa/subchats/{id}/parar",
            post(eq_conv_parar_subchat),
        )
        // Retomada
        .route("/retomada/resumo", get(retomada_resumo))
        .route("/retomada/itens/{id}/manual", post(retomada_manual))
        // Fatia R: o caminho do legado (`/api/itens/:id/retomar`) sob `/api/orq`.
        .route("/itens/{id}/retomar", post(retomada_manual))
        // Sincronia (controle web / ponte)
        .route("/sincronia/{no_id}/config", post(sincronia_config))
        .route("/sincronia/{no_id}/acao", post(sincronia_acao))
        // Nó desktop (endpoints leves)
        .route("/no/heartbeat", post(no_heartbeat))
        .route("/no/tarefas/{id}", post(no_atualizar_tarefa))
        .route("/no/arquivos/iniciar", post(no_iniciar_arquivo))
        .route("/no/arquivos/{id}/fechar", post(no_fechar_arquivo))
        .route("/no/arquivos/{id}", get(no_baixar_arquivo))
        .layer(DefaultBodyLimit::max(LIMITE_CORPO_NO_PADRAO));

    let sync_pesado = Router::new()
        .route("/no/sessoes/sincronizar", post(no_sincronizar_sessoes))
        .route("/no/sincronia/estado", post(no_sincronizar_estado))
        .layer(DefaultBodyLimit::max(LIMITE_CORPO_NO_SYNC));

    let upload_parte = Router::new()
        .route("/no/arquivos/{id}/parte", post(no_parte_arquivo))
        .layer(DefaultBodyLimit::max(
            crate::desktop_arquivos::CHUNK_MAX_BYTES,
        ));

    padrao.merge(sync_pesado).merge(upload_parte)
}

// ------------------------------------------------------------ Desktop

async fn desktop_resumo(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_ou_ponte(&st, &headers, uri.query(), &metodo, &par).await?;
    let res = st
        .nucleo
        .desktop
        .resumo(&ch.email, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(res)
}

async fn desktop_aba(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_ou_ponte(&st, &headers, uri.query(), &metodo, &par).await?;
    let res = st
        .nucleo
        .desktop
        .projetar_aba_desktop(&ch.email, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(res)
}

async fn desktop_processar(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_ou_ponte(&st, &headers, uri.query(), &metodo, &par).await?;
    let req: PedidoProcessamento = parsear_json(&corpo)?;
    let tar = st
        .nucleo
        .desktop
        .despachar_processamento(&ch.email, Some(&ch.usuario), &ch.via, req, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    criado_json(tar)
}

async fn desktop_obter_tarefa(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_ou_ponte(&st, &headers, uri.query(), &metodo, &par).await?;
    let tar = st
        .nucleo
        .desktop
        .obter_tarefa(&ch.email, id)
        .await
        .map_err(recusa_para_erro)?;
    ok_json(tar)
}

async fn desktop_cancelar_tarefa(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_ou_ponte(&st, &headers, uri.query(), &metodo, &par).await?;
    let tar = st
        .nucleo
        .desktop
        .cancelar_tarefa(&ch.email, &ch.via, id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(tar)
}

/// Botão **Reconectar** da tela Computadores: só a pessoa, com login. O segredo do próprio
/// computador não serve aqui (`401`) e a credencial de serviço também não (`403`): acesso vencido
/// não se renova sem gente.
async fn desktop_reconectar_no(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let no = st
        .nucleo
        .desktop
        .reconectar_no(&ch.email, &ch.via, id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(no)
}

async fn desktop_listar_sessoes(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_ou_ponte(&st, &headers, uri.query(), &metodo, &par).await?;
    let no_slug = q.get("no_slug").map(String::as_str);
    let busca = q.get("busca").map(String::as_str);
    let limite = q.get("limite").and_then(|s| s.parse::<i64>().ok());
    let lista = st
        .nucleo
        .desktop
        .listar_sessoes(&ch.email, no_slug, busca, limite, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "sessoes": lista }))
}

async fn desktop_obter_sessao(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_ou_ponte(&st, &headers, uri.query(), &metodo, &par).await?;
    let det = st
        .nucleo
        .desktop
        .obter_sessao(&ch.email, Some(id), None, None, None, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(det)
}

#[derive(Deserialize)]
struct CorpoEnviarSessao {
    texto: String,
    #[serde(default)]
    modelo_local: Option<String>,
    #[serde(default)]
    esforco: Option<String>,
}

async fn desktop_enviar_sessao(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_ou_ponte(&st, &headers, uri.query(), &metodo, &par).await?;
    let ent: CorpoEnviarSessao = parsear_json(&corpo)?;
    let tar = st
        .nucleo
        .desktop
        .enviar_para_sessao(
            &ch.email,
            &ch.via,
            id,
            &ent.texto,
            ent.modelo_local.as_deref(),
            ent.esforco.as_deref(),
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    criado_json(tar)
}

// ------------------------------------------------------------ Computadores

async fn comp_resumo(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_ou_ponte(&st, &headers, uri.query(), &metodo, &par).await?;
    let res = st
        .nucleo
        .computadores
        .resumo(&ch.email)
        .await
        .map_err(recusa_para_erro)?;
    ok_json(res)
}

async fn comp_listar_sites(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_ou_ponte(&st, &headers, uri.query(), &metodo, &par).await?;
    let sites = st
        .nucleo
        .computadores
        .listar_sites(&ch.email)
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "sites": sites }))
}

async fn comp_criar_site(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_ou_ponte(&st, &headers, uri.query(), &metodo, &par).await?;
    let req: PedidoCriarSite = parsear_json(&corpo)?;
    let site = st
        .nucleo
        .computadores
        .criar_site(&ch.como_chamador_comp(), req, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    criado_json(site)
}

async fn comp_apagar_site(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    st.nucleo
        .computadores
        .apagar_site(&ch.email, id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true }))
}

#[derive(Deserialize)]
struct CorpoLigarSite {
    #[serde(default = "default_modo_chrome")]
    modo: ModoNavegador,
}

fn default_modo_chrome() -> ModoNavegador {
    ModoNavegador::Chrome
}

async fn comp_ligar_site(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_ou_ponte(&st, &headers, uri.query(), &metodo, &par).await?;
    let ent: CorpoLigarSite = if corpo.is_empty() {
        CorpoLigarSite {
            modo: ModoNavegador::Chrome,
        }
    } else {
        parsear_json(&corpo)?
    };
    let res = st
        .nucleo
        .computadores
        .ligar_site(&ch.email, id, ent.modo, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(res)
}

#[derive(Deserialize)]
struct CorpoImportarCookies {
    #[serde(default)]
    cookies: Vec<Value>,
    #[serde(default)]
    storage: Vec<Value>,
    #[serde(default)]
    origem: String,
}

async fn comp_importar_cookies(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_ou_ponte(&st, &headers, uri.query(), &metodo, &par).await?;
    let ent: CorpoImportarCookies = parsear_json(&corpo)?;
    let site = st
        .nucleo
        .computadores
        .importar_cookies_site(
            &ch.como_chamador_comp(),
            id,
            ent.cookies,
            ent.storage,
            &ent.origem,
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    ok_json(site)
}

async fn comp_ler_clip(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_ou_ponte(&st, &headers, uri.query(), &metodo, &par).await?;
    let texto = st
        .nucleo
        .computadores
        .ler_clip_site(&ch.como_chamador_comp(), id)
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "texto": texto }))
}

async fn comp_chat(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_ou_ponte(&st, &headers, uri.query(), &metodo, &par).await?;
    let req: PedidoChatComputador = parsear_json(&corpo)?;
    let res = st
        .nucleo
        .computadores
        .executar_pelo_chat(&ch.email, req, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(res)
}

// ------------------------------------------------------------ Equipe-Conversa

async fn eq_conv_contexto(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    // C-B2 (R2 M-2): a área do objeto, além do dono.
    autorizar_objeto(&st, &ch, ObjetoOrq::Conversa, id, false).await?;
    let sem_equipe = q
        .get("sem_equipe")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let res = st
        .nucleo
        .equipe_conversa
        .contexto_conversa(&ch.email, id, sem_equipe, &[])
        .await
        .map_err(recusa_para_erro)?;
    ok_json(res)
}

#[derive(Deserialize)]
struct CorpoAbrirSubchat {
    no_id: String,
    destino_funcionario_id: i64,
    #[serde(default)]
    agente: String,
    assunto: String,
    mensagem: String,
}

async fn eq_conv_abrir_subchat(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    // C-B2 (R2 M-2): a área do objeto, além do dono.
    autorizar_objeto(&st, &ch, ObjetoOrq::Conversa, id, true).await?;
    let ent: CorpoAbrirSubchat = parsear_json(&corpo)?;
    let criado = st
        .nucleo
        .equipe_conversa
        .abrir_subchat(
            &ch.email,
            &ent.no_id,
            id,
            ent.destino_funcionario_id,
            &ent.agente,
            &ent.assunto,
            &ent.mensagem,
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    criado_json(criado)
}

#[derive(Deserialize)]
struct CorpoMandarSubchat {
    no_id: String,
    mensagem: String,
}

async fn eq_conv_mandar_subchat(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    // C-B2 (R2 M-2): a área do objeto, além do dono.
    autorizar_objeto(&st, &ch, ObjetoOrq::Conversa, id, true).await?;
    let ent: CorpoMandarSubchat = parsear_json(&corpo)?;
    st.nucleo
        .equipe_conversa
        .mandar_subchat(
            &ch.email,
            &ent.no_id,
            id,
            &ent.mensagem,
            // A mensagem repetida pelo cliente (mesma `Idempotency-Key`) não chega duas vezes.
            headers
                .get("idempotency-key")
                .and_then(|v| v.to_str().ok())
                .filter(|k| !k.trim().is_empty()),
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true }))
}

async fn eq_conv_ler_subchat(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    // C-B2 (R2 M-2 / R4-3): leitura pura do subchat (permite `somente_leitura`).
    autorizar_objeto(&st, &ch, ObjetoOrq::Conversa, id, false).await?;
    let no_id = q.get("no_id").map(String::as_str).unwrap_or("");
    let texto = st
        .nucleo
        .equipe_conversa
        .ler_subchat(&ch.email, no_id, id)
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "texto": texto }))
}

#[derive(Deserialize)]
struct CorpoPararSubchat {
    no_id: String,
    #[serde(default)]
    motivo: String,
}

async fn eq_conv_parar_subchat(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    // C-B2 (R2 M-2): a área do objeto, além do dono.
    autorizar_objeto(&st, &ch, ObjetoOrq::Conversa, id, true).await?;
    let ent: CorpoPararSubchat = parsear_json(&corpo)?;
    let res = st
        .nucleo
        .equipe_conversa
        .parar_subchat(&ch.email, &ent.no_id, id, &ent.motivo, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(res)
}

// ------------------------------------------------------------ Retomada

async fn retomada_resumo(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    // R4-3 (R3-03): paridade com N-03 — leitura global exige ao menos uma área ativa.
    exigir_alguma_area(&st, &ch, false).await?;
    let res = st
        .nucleo
        .retomada
        .resumo(&ch.email)
        .await
        .map_err(recusa_para_erro)?;
    ok_json(res)
}

#[derive(Deserialize)]
struct CorpoRetomadaManual {
    #[serde(default, alias = "instrucaoExtra")]
    instrucao_extra: Option<String>,
    /// Fatia R: `true` continua o item numa conversa nova (passagem de bastão pedida pela
    /// pessoa), levando delegados, retornos, dúvidas, entregas e agendados.
    #[serde(default, alias = "novaConversa")]
    nova_conversa: bool,
}

async fn retomada_manual(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    // C-B2 (R2 M-2): a área do objeto, além do dono.
    autorizar_objeto(&st, &ch, ObjetoOrq::Item, id, true).await?;
    let ent: CorpoRetomadaManual = if corpo.is_empty() {
        CorpoRetomadaManual {
            instrucao_extra: None,
            nova_conversa: false,
        }
    } else {
        parsear_json(&corpo)?
    };
    if ent.nova_conversa {
        let r = st
            .nucleo
            .retomada
            .retomar_em_nova_conversa(&ch.email, id, ent.instrucao_extra.as_deref(), agora_ms())
            .await
            .map_err(recusa_para_erro)?;
        // : sucessora = a própria conversa é a mãe que já está rodando (nada mudou).
        if r.sucessora_id == r.recuperada_de_id {
            return ok_json(json!({
                "ok": true,
                "modo": "ja_rodando",
                "conversaId": r.sucessora_id,
            }));
        }
        return ok_json(json!({
            "ok": true,
            "modo": "nova_conversa",
            "novaConversa": true,
            "conversaId": r.sucessora_id,
            "recuperadaDeId": r.recuperada_de_id,
            "jaSubstituida": r.ja_substituida,
            "retornosEntregues": r.retornos_entregues,
            "delegadosAtivos": r.delegados_ativos,
        }));
    }
    let reg = st
        .nucleo
        .retomada
        .retomar_manual(&ch.email, id, ent.instrucao_extra.as_deref(), agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(reg)
}

// ------------------------------------------------------------ Sincronia

async fn sincronia_config(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(no_id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_ou_ponte(&st, &headers, uri.query(), &metodo, &par).await?;
    let patch: SyncConfigPatch = parsear_json(&corpo)?;
    let res = st
        .nucleo
        .sincronia
        .atualizar_config(&ch.como_chamador_sync(), no_id, patch, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(res)
}

async fn sincronia_acao(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(no_id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_ou_ponte(&st, &headers, uri.query(), &metodo, &par).await?;
    let req: PedidoAcaoSyncWeb = parsear_json(&corpo)?;
    let res = st
        .nucleo
        .sincronia
        .executar_acao_web(&ch.como_chamador_sync(), no_id, req, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(res)
}

// ------------------------------------------------------------ Endpoints de Nó (/no/*)

async fn no_heartbeat(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let no = autenticar_no_desktop(&st, &headers, uri.query(), &par).await?;
    let hb: HeartbeatNo = if corpo.is_empty() {
        HeartbeatNo {
            versao: None,
            so: None,
            arquitetura: None,
            capacidades: None,
            em_execucao: None,
        }
    } else {
        parsear_json(&corpo)?
    };
    let res = st
        .nucleo
        .desktop
        .processar_heartbeat_e_reconciliar_orfas(&no, hb, None, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(res)
}

async fn no_atualizar_tarefa(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let no = autenticar_no_desktop(&st, &headers, uri.query(), &par).await?;
    let ent: PedidoAtualizarTarefaNo = parsear_json(&corpo)?;
    let res = st
        .nucleo
        .desktop
        .atualizar_tarefa_pelo_no(&no, id, ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(res)
}

#[derive(Deserialize)]
struct CorpoSyncSessoes {
    #[serde(default)]
    sessoes: Vec<SessaoSyncItemEntrada>,
}

async fn no_sincronizar_sessoes(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let no = autenticar_no_desktop(&st, &headers, uri.query(), &par).await?;
    let ent: CorpoSyncSessoes = parsear_json(&corpo)?;
    let gravadas = st
        .nucleo
        .desktop
        .sincronizar_sessoes_do_no(&no, ent.sessoes, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "gravadas": gravadas }))
}

#[derive(Deserialize)]
struct CorpoSyncEstadoPc {
    retrato_pc: RetratoWorkspace,
    #[serde(default)]
    forcar_retrato_vps: bool,
    #[serde(default)]
    acoes_pc: Vec<AcaoSyncRegistro>,
}

async fn no_sincronizar_estado(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let no = autenticar_no_desktop(&st, &headers, uri.query(), &par).await?;
    let ent: CorpoSyncEstadoPc = parsear_json(&corpo)?;
    let res = st
        .nucleo
        .sincronia
        .sincronizar_estado_do_pc(
            &no.email,
            no.id,
            ent.retrato_pc,
            ent.forcar_retrato_vps,
            ent.acoes_pc,
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    ok_json(res)
}

#[derive(Deserialize)]
struct CorpoIniciarUploadArquivo {
    #[serde(alias = "tarefaId")]
    tarefa_id: i64,
    nome: String,
    tamanho: u64,
    sha256: String,
}

async fn no_iniciar_arquivo(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let no = autenticar_no_desktop(&st, &headers, uri.query(), &par).await?;
    let ent: CorpoIniciarUploadArquivo = parsear_json(&corpo)?;

    let row =
        sqlx::query("SELECT estado FROM desktop_tarefas WHERE id = ?1 AND no_id = ?2 LIMIT 1")
            .bind(ent.tarefa_id)
            .bind(no.id)
            .fetch_optional(&st.nucleo.bancos.nucleo.pool)
            .await
            .map_err(|e| {
                recusa_para_erro(Recusa::erro_interno(format!(
                    "Falha ao consultar tarefa: {e}"
                )))
            })?;

    let Some(row) = row else {
        return Err(recusa_para_erro(Recusa::nao_encontrado(
            "Tarefa Desktop não encontrada para este computador.",
        )));
    };
    let estado: String = sqlx::Row::try_get(&row, "estado").unwrap_or_default();
    if estado != "pendente" && estado != "rodando" {
        return Err(recusa_para_erro(Recusa::nova(
            409,
            format!(
                "A tarefa #{} já está encerrada ({estado}) e não aceita novos arquivos.",
                ent.tarefa_id
            ),
        )));
    }

    let usuario: Option<String> =
        sqlx::query_scalar("SELECT usuario FROM pessoas WHERE email = ?1 LIMIT 1")
            .bind(&no.email)
            .fetch_optional(&st.nucleo.bancos.nucleo.pool)
            .await
            .ok()
            .flatten();

    let res = st
        .nucleo
        .ponte_arquivos
        .iniciar_upload(crate::desktop_arquivos::PedidoIniciarUpload {
            no_id: no.id,
            email: &no.email,
            usuario: usuario.as_deref(),
            tarefa_id: ent.tarefa_id,
            nome_cru: &ent.nome,
            tamanho: ent.tamanho,
            sha256_cru: &ent.sha256,
            agora_ms: agora_ms(),
        })
        .map_err(recusa_para_erro)?;
    ok_json(res)
}

async fn no_parte_arquivo(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let no = autenticar_no_desktop(&st, &headers, uri.query(), &par).await?;
    let offset_str = q
        .get("offset")
        .map(String::as_str)
        .or_else(|| headers.get("x-orq-offset").and_then(|v| v.to_str().ok()))
        .unwrap_or("0");
    let offset: u64 = offset_str
        .trim()
        .parse()
        .map_err(|_| recusa_para_erro(Recusa::entrada_invalida("Parâmetro offset inválido.")))?;

    let res = st
        .nucleo
        .ponte_arquivos
        .receber_parte(&id, no.id, offset, &corpo, agora_ms())
        .map_err(recusa_para_erro)?;
    let status = StatusCode::from_u16(res.status).unwrap_or(StatusCode::OK);
    Ok((status, axum::Json(res)).into_response())
}

async fn no_fechar_arquivo(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let no = autenticar_no_desktop(&st, &headers, uri.query(), &par).await?;
    let res = st
        .nucleo
        .ponte_arquivos
        .fechar_upload(&id, no.id)
        .map_err(recusa_para_erro)?;
    let agora = agora_ms();
    st.nucleo
        .desktop
        .registrar_saida_verificada(
            res.tarefa_id,
            ArquivoSaidaPonte {
                nome: res.nome.clone(),
                caminho_vps: res.caminho_vps.clone(),
                tamanho: res.tamanho,
                sha256: res.sha256.clone(),
            },
            agora,
        )
        .map_err(recusa_para_erro)?;
    ok_json(res)
}

async fn no_baixar_arquivo(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<String>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let no = autenticar_no_desktop(&st, &headers, uri.query(), &par).await?;
    let apenas_head = metodo == Method::HEAD;
    let agora = agora_ms();
    match st
        .nucleo
        .ponte_arquivos
        .servir_download(&id, no.id, &headers, apenas_head, agora)
    {
        Ok(resp) => Ok(resp),
        Err(e) if e.status == 404 || e.status == 410 => {
            if reidratar_entrada_tarefa_no(&st, &no, &id).await {
                st.nucleo
                    .ponte_arquivos
                    .servir_download(&id, no.id, &headers, apenas_head, agora)
                    .map_err(recusa_para_erro)
            } else {
                Err(recusa_para_erro(e))
            }
        }
        Err(e) => Err(recusa_para_erro(e)),
    }
}

async fn reidratar_entrada_tarefa_no(
    st: &EstadoOrq,
    no: &nucleo_redesenho::desktop::NoDesktop,
    arquivo_id: &str,
) -> bool {
    let Ok(rows) = sqlx::query(
        "SELECT id, contexto_json FROM desktop_tarefas \
         WHERE no_id = ?1 AND estado IN ('pendente', 'rodando') \
         ORDER BY id DESC LIMIT 20",
    )
    .bind(no.id)
    .fetch_all(&st.nucleo.bancos.nucleo.pool)
    .await
    else {
        return false;
    };

    let usuario: Option<String> =
        sqlx::query_scalar("SELECT usuario FROM pessoas WHERE email = ?1 LIMIT 1")
            .bind(&no.email)
            .fetch_optional(&st.nucleo.bancos.nucleo.pool)
            .await
            .ok()
            .flatten();

    for row in rows {
        let tarefa_id: i64 = sqlx::Row::try_get(&row, "id").unwrap_or(0);
        let ctx_json: String = sqlx::Row::try_get(&row, "contexto_json").unwrap_or_default();
        let Ok(val) = serde_json::from_str::<Value>(&ctx_json) else {
            continue;
        };
        let Some(entradas) = val.get("entradas").and_then(Value::as_array) else {
            continue;
        };
        for ent in entradas {
            let Some(id) = ent.get("id").and_then(Value::as_str) else {
                continue;
            };
            if id != arquivo_id {
                continue;
            }
            let Some(caminho_vps) = ent.get("caminhoVps").and_then(Value::as_str) else {
                continue;
            };
            let nome = ent
                .get("nome")
                .and_then(Value::as_str)
                .unwrap_or("arquivo.bin");
            let destino_pc = ent.get("destinoPc").and_then(Value::as_str).unwrap_or(nome);
            let extrair = ent.get("extrair").and_then(Value::as_bool).unwrap_or(false);
            let tamanho = ent.get("tamanho").and_then(Value::as_u64).unwrap_or(0);
            let sha256 = ent.get("sha256").and_then(Value::as_str).unwrap_or("");
            let user_pasta = val
                .get("usuarioPasta")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .or_else(|| usuario.clone());
            use nucleo_redesenho::desktop::PortaArquivosPonte;
            return st.nucleo.ponte_arquivos.reidratar_download(
                nucleo_redesenho::desktop::ReidratacaoDownload {
                    id: id.to_owned(),
                    no_id: no.id,
                    email: no.email.clone(),
                    usuario: user_pasta,
                    tarefa_id,
                    nome: nome.to_owned(),
                    destino_pc: destino_pc.to_owned(),
                    extrair,
                    caminho_vps: caminho_vps.to_owned(),
                    tamanho,
                    sha256: sha256.to_owned(),
                },
            );
        }
    }
    false
}
