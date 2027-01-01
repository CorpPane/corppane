//! Rotas HTTP do núcleo de domínio N2 (`/api/orq/*` — Ondas 0–9).
//!
//! Grupos com `DefaultBodyLimit::max(...)` explícito:
//! - Padrão JSON: `256 KiB`
//! - Wiki fontes: `2.2 MiB` (`2_306_867` bytes)
//! - Chrome caixa: `7 MiB`
//! - Ditado: `15 MiB`
//! - Webhook público de rotinas: `POST /api/orq/webhooks/rotinas/{id}` (`256 KiB` no transporte;
//!   `64 KiB` pré-cota + `ConstantTimeEq` dentro de `ServicoRotinasSo::webhook_publico`).

use std::collections::{HashMap, HashSet};
use std::fs;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::IntoResponse;
use axum::routing::{delete, get, patch, post, put};
use nucleo_agenda::agendados::{
    EntradaCriarAgendado, EntradaMudarAgendado, OpcoesMandarAgendado, PessoaAgenda,
    ResultadoMandarAgendado,
};
use nucleo_agenda::c6::redacao::RedatorSegredos;
use nucleo_agenda::c6::repositorio::EntradaAuditoriaC6;
use nucleo_agenda::gatilhos::{
    EntradaCriarChaveEvento, EntradaCriarFonteWebhook, EntradaCriarRegraGatilho,
    EntradaEditarFonteWebhook, EntradaEditarRegraGatilho, EntradaSimularEvento,
};
use nucleo_agenda::rotinas_so::{
    EntradaAprovarRotina, EntradaCriarRotina, EntradaEditarRotina, EntradaRecusarProposta,
    campos_efetivos_de, hash_token_webhook, ler_proposta, token_webhook_valido,
};
use nucleo_arquivos_eventos::drive::{autorizar_objeto_pool, eh_texto};
use nucleo_arquivos_eventos::escopo::{OndeEscopo, OrigemEscopo, declarar_escopo, soltar_escopo};
use nucleo_arquivos_eventos::eventos::CATALOGO as CATALOGO_EVENTOS;
use nucleo_arquivos_eventos::tarefas::{
    AreaTarefa, ComandoCliTarefa, EntradaAnotarTarefa, EntradaCriarTarefa, IDADE_RETRATO_MS,
    PessoaDoPedido, RelatorioExecutor, ResultadoCli, fila_da_area, interpretar_saida_cli,
};
use nucleo_arquivos_eventos::texto::usuario_seguro;
use nucleo_codemode::codemode::EntradaCodigo;
use nucleo_conectores::conectores::{
    ConversaConector, EntradaDefinirUso, EntradaSalvarConector, EntradaSegredoConector,
};
use nucleo_equipe::benchmarks::{EntradaBenchmarkManual, OpcoesAgentes};
use nucleo_equipe::empresa::{
    EntradaConfigEmpresa, EntradaFuncionario, EntradaSetor, EntradaStartup,
};
use nucleo_equipe::memorias::{
    ACOES_DISPUTA, CONFIANCAS_MEMORIA, EntradaSalvarMemoria, FiltroBuscaMemoria, Memoria,
    TIPOS_MEMORIA, remover_fts_memoria, sincronizar_fts_memoria,
};
use nucleo_navegadores::chrome::EntradaCaixaChrome;
use nucleo_navegadores::ditado::EntradaTranscricao;
use nucleo_navegadores::nuvem::EntradaAdicionarChave;
use nucleo_navegadores::nuvem_provedores::ProvedorNuvem;
use nucleo_regras::regras::{
    EntradaConfig, EntradaCriarItem, EntradaMudarConversa, EntradaResponderDuvida, OpcoesEstado,
    validar_anexos_ids_item, validar_no_id_item,
};
use nucleo_subir::fiscal_subidas::{EntradaExecutarAcao, EntradaProporAcao};
use nucleo_subir::release::{AcaoMudarEntrega, EntradaAprovarLote, mesmo_sha};
use nucleo_wiki::wiki::{
    EntradaBuscarWiki, EntradaCriarProjeto, EntradaFonteTexto, slug_projeto_valido,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use zeroize::Zeroizing;

use crate::Publico;
use crate::api::ErroApi;
use crate::areas::AreaRegistro;
use crate::config::{normalizar_caminho_area, normalizar_lexico};
use crate::nucleo::estado::comparar_hex_constante;
use crate::nucleo::{
    ChamadorOrq, EstadoOrq, ResOrq, agora_ms, autenticar_humano_ou_ponte,
    autenticar_humano_resolvido, criado_json, ok_json, parsear_json, recusa_para_erro,
};
use crate::seguranca::Par;

pub const LIMITE_CORPO_JSON_PADRAO: usize = 256 * 1024;
pub const LIMITE_CORPO_WIKI_FONTES: usize = 2_306_867; // 2.2 MiB
pub const LIMITE_CORPO_CHROME_CAIXA: usize = 7 * 1024 * 1024; // 7 MiB
pub const LIMITE_CORPO_DITADO: usize = 15 * 1024 * 1024; // 15 MiB

pub fn rotas() -> Router<EstadoOrq> {
    let padrao = Router::new()
        // Regras / estado / caixa / conversas / dúvidas / por-ti
        .route("/estado", get(get_estado))
        .route("/por-ti/resumo", get(get_por_ti_resumo))
        .route("/configurar", post(post_configurar))
        .route("/area", post(post_definir_area))
        .route("/itens", post(post_criar_item))
        .route("/itens/{id}/destinar", post(post_destinar_item))
        .route("/itens/{id}/descartar", post(post_descartar_item))
        .route("/itens/{id}/entregar", post(post_entregar_item))
        .route("/itens/{id}/entregue", post(post_marcar_entregue))
        .route("/conversas/conferir-todas", post(post_conferir_todas))
        .route("/conversas/concluir-lote", post(post_concluir_lote))
        .route("/conversas/{id}/mudar", post(post_mudar_conversa))
        .route("/conversas/{id}/concluir", post(post_concluir_conversa))
        .route("/duvidas/{id}/responder", post(post_responder_duvida))
        .route("/duvidas/{id}/reabrir", post(post_reabrir_duvida))
        .route("/duvidas/{id}/descartar", post(post_descartar_duvida))
        // Subir / entregas / lotes / fiscal
        .route("/subidas/entregas", get(get_subidas_entregas))
        .route(
            "/subidas/entregas/{id}/aprovar",
            post(post_aprovar_entrega),
        )
        .route(
            "/subidas/entregas/{id}/retirar",
            post(post_subida_entrega_retirar),
        )
        .route("/subidas/lotes/aprovar", post(post_aprovar_lote))
        .route("/subidas/lotes/{id}/mandar", post(post_mandar_lote))
        .route("/subidas/lotes/{id}/voltar", post(post_voltar_lote))
        .route("/subidas/fiscal", get(get_fiscal_diagnostico))
        .route("/subidas/fiscal/propor", post(post_fiscal_propor))
        .route("/subidas/fiscal/executar", post(post_fiscal_executar))
        // Agendados
        .route("/agendados", get(get_agendados))
        .route("/agendados", post(post_agendados))
        .route("/agendados/{id}", patch(patch_agendado))
        .route("/agendados/{id}", delete(delete_agendado))
        .route("/agendados/{id}/mandar-agora", post(post_mandar_agendado))
        .route("/agendados/{id}/cancelar", post(post_cancelar_agendado))
        // Rotinas SO + webhooks + eventos + regras fan-out
        .route("/rotinas-so", get(get_rotinas_so))
        .route("/rotinas-so", post(post_criar_rotina_so))
        .route("/rotinas-so/{id}", patch(patch_rotina_so))
        .route("/rotinas-so/{id}/alternar", post(post_alternar_rotina_so))
        .route("/rotinas-so/{id}/rodar", post(post_rodar_rotina_so))
        .route(
            "/rotinas-so/{id}/webhook",
            post(post_gerar_webhook_rotina_so),
        )
        .route(
            "/rotinas-so/{id}/webhook",
            delete(delete_tirar_webhook_rotina_so),
        )
        .route("/rotinas-so/{id}/execucoes", get(get_execucoes_rotina_so))
        .route("/rotinas-so/{id}/aprovar", post(post_aprovar_rotina_so))
        .route("/rotinas-so/{id}/recusar", post(post_recusar_rotina_so))
        .route("/rotinas-so/{id}", delete(delete_rotina_so))
        .route("/webhooks/rotinas/{id}", post(post_webhook_rotina))
        .route("/webhooks/fontes", get(get_webhook_fontes))
        .route("/webhooks/fontes", post(post_criar_webhook_fonte))
        .route(
            "/webhooks/fontes/{id}",
            patch(patch_webhook_fonte)
                .delete(delete_webhook_fonte)
                .post(post_webhook_fonte_publico),
        )
        .route(
            "/webhooks/fontes/{id}/rotacionar",
            post(post_rotacionar_webhook_fonte),
        )
        .route(
            "/webhooks/gatilho/{token}",
            post(post_webhook_gatilho_token),
        )
        .route("/webhooks/entregas", get(get_webhook_entregas))
        .route(
            "/webhooks/entregas/{id}/reenviar",
            post(post_reenviar_entrega),
        )
        .route("/eventos", get(get_eventos))
        .route("/eventos/externo", post(post_evento_externo))
        .route("/eventos/simular", post(post_simular_evento))
        .route("/eventos/chaves", get(get_eventos_chaves))
        .route("/eventos/chaves", post(post_criar_evento_chave))
        .route("/eventos/chaves/{id}", delete(delete_evento_chave))
        .route("/gatilhos/regras", get(get_gatilho_regras))
        .route("/gatilhos/regras", post(post_criar_gatilho_regra))
        .route("/gatilhos/regras/{id}", patch(patch_gatilho_regra))
        .route("/gatilhos/regras/{id}", delete(delete_gatilho_regra))
        // Equipe + Memórias
        .route("/equipe", get(get_equipe))
        .route("/equipe/configurar", post(post_equipe_configurar))
        .route("/equipe/startups", post(post_equipe_startup))
        .route("/equipe/startups/{id}", delete(delete_equipe_startup))
        .route("/equipe/setores", post(post_equipe_setor))
        .route("/equipe/setores/{id}", delete(delete_equipe_setor))
        .route("/equipe/funcionarios", post(post_equipe_funcionario))
        .route(
            "/equipe/funcionarios/{id}",
            delete(delete_equipe_funcionario),
        )
        .route("/equipe/trocas", get(get_equipe_trocas))
        .route("/equipe/benchmarks", put(put_equipe_benchmarks))
        .route("/equipe/benchmarks/sync", post(post_equipe_benchmarks_sync))
        .route("/memorias", get(get_memorias))
        .route("/memorias", post(post_memorias))
        .route(
            "/memorias/{id}",
            patch(patch_memoria).delete(delete_memoria),
        )
        .route(
            "/memorias/disputas/{id}/responder",
            post(post_responder_disputa_memoria),
        )
        // Drive + Tarefas + Escopo
        .route("/drive", get(get_drive))
        .route("/drive/pasta", post(post_drive_pasta))
        .route("/drive/arquivo", post(post_drive_salvar))
        .route("/drive/arquivo/{id}", delete(delete_drive_arquivo))
        .route(
            "/drive/arquivo/{id}/conteudo",
            get(get_drive_arquivo_conteudo),
        )
        .route("/drive/arquivo/{id}/texto", get(get_drive_arquivo_texto))
        .route(
            "/drive/arquivo/{id}/miniatura",
            get(get_drive_arquivo_miniatura),
        )
        .route(
            "/drive/arquivo/{id}/versoes",
            get(get_drive_arquivo_versoes),
        )
        .route(
            "/drive/arquivo/{id}/restaurar",
            post(post_drive_arquivo_restaurar),
        )
        .route("/drive/arquivo/{id}/mover", post(post_drive_arquivo_mover))
        .route("/tarefas", get(get_tarefas))
        .route("/tarefas", post(post_tarefas))
        .route("/tarefas/sincronizar", post(post_tarefas_sincronizar))
        .route("/tarefas/{id}", patch(patch_tarefa))
        .route("/tarefas/{id}/acao", post(post_tarefa_acao))
        .route("/tarefas/{id}/gasto", get(get_tarefa_gasto))
        .route(
            "/tarefas/pedidos/{id}/cancelar",
            post(post_tarefa_pedido_cancelar),
        )
        .route("/gasto", get(get_gasto_area))
        .route("/shell/metricas", get(get_shell_metricas))
        .route("/escopo/{conversa_id}", post(post_declarar_escopo))
        .route("/escopo/{conversa_id}", delete(delete_soltar_escopo))
        // Wiki (leitura/projetos/páginas/grafo/lint/revisões/fontes)
        .route("/wiki/projetos", get(get_wiki_projetos))
        .route("/wiki/projetos", post(post_wiki_projeto))
        .route(
            "/wiki/paginas",
            get(get_wiki_paginas).post(post_wiki_pagina),
        )
        .route("/wiki/paginas/{id}", get(get_wiki_pagina_por_id))
        .route("/wiki/grafo", get(get_wiki_grafo))
        .route("/wiki/checagem", get(get_wiki_checagem))
        .route("/wiki/revisoes", get(get_wiki_revisoes))
        .route(
            "/wiki/revisoes/{id}/responder",
            post(post_wiki_revisao_responder),
        )
        .route("/wiki/fontes", get(get_wiki_fontes))
        // Conectores + CodeMode
        .route("/conectores", get(get_conectores))
        .route("/conectores", post(post_conectores))
        .route("/conectores/{id}", delete(delete_conector))
        .route("/conectores/{id}/estado", post(post_conector_estado))
        .route("/conectores/{id}/permissoes", put(put_conector_permissoes))
        .route("/conectores/pedidos", get(get_conectores_pedidos))
        .route(
            "/conectores/pedidos/{id}/responder",
            post(post_conector_pedido_responder),
        )
        .route("/conectores/usos", get(get_conectores_usos))
        .route("/codemode/executar", post(post_codemode_executar))
        // Chrome + Nuvem (leves)
        .route("/chrome/sessoes", get(get_chrome_sessoes))
        .route("/chrome/parear-codigo", post(post_chrome_parear))
        .route("/nuvem/chaves", get(get_nuvem_chaves))
        .route("/nuvem/chaves", post(post_nuvem_chave))
        .route("/nuvem/chaves/{id}", delete(delete_nuvem_chave))
        .layer(DefaultBodyLimit::max(LIMITE_CORPO_JSON_PADRAO));

    let wiki_upload = Router::new()
        .route("/wiki/fontes", post(post_wiki_fonte))
        .layer(DefaultBodyLimit::max(LIMITE_CORPO_WIKI_FONTES));

    let chrome_caixa = Router::new()
        .route("/chrome/caixa", post(post_chrome_caixa))
        .layer(DefaultBodyLimit::max(LIMITE_CORPO_CHROME_CAIXA));

    let ditado = Router::new()
        .route("/ditado/transcrever", post(post_ditado_transcrever))
        .layer(DefaultBodyLimit::max(LIMITE_CORPO_DITADO));

    padrao.merge(wiki_upload).merge(chrome_caixa).merge(ditado)
}

// ------------------------------------------------------------ Regras + Áreas + Por ti

#[allow(clippy::result_large_err)]
pub(crate) async fn resolver_area_orq(
    st: &EstadoOrq,
    ch: &ChamadorOrq,
    area_pedida: Option<&str>,
    exigir_escrita: bool,
) -> Result<AreaRegistro, ErroApi> {
    let ator = ch.como_ator();
    let alvo = match area_pedida.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => id.to_owned(),
        None => st.nucleo.areas_srv.area_ativa_efetiva(&ator).await?.0,
    };
    let (reg, _) = if exigir_escrita {
        st.nucleo
            .areas_srv
            .autorizar_ativa(&ator, &alvo, true)
            .await?
    } else {
        st.nucleo.areas_srv.autorizar(&ator, &alvo).await?
    };
    Ok(reg)
}

/// Objetos de `/api/orq/*` que mudam (ou se leem) por id (C-B2).
#[derive(Clone, Copy, Debug)]
pub(crate) enum ObjetoOrq {
    Item,
    Conversa,
    Duvida,
    Agendado,
    Rotina,
    Entrega,
    PedidoConector,
}

/// C-B2 (R A-2, G B-02): a área de um objeto da pessoa, como o domínio a grava (vazia =
/// área da casa). `None` quando o objeto não é dela: o domínio responde depois como
/// sempre (403 ou 404), sem oráculo novo por aqui.
pub(crate) async fn area_do_objeto(
    st: &EstadoOrq,
    ch: &ChamadorOrq,
    obj: ObjetoOrq,
    id: i64,
) -> Result<Option<String>, ErroApi> {
    let sql = match obj {
        ObjetoOrq::Item => "SELECT area_trabalho FROM itens WHERE id = ?1 AND email = ?2",
        ObjetoOrq::Conversa => {
            // R3-M2: subchat antigo nasceu sem área; vale a da conversa mãe.
            "SELECT COALESCE(NULLIF(c.area_trabalho, ''), mae.area_trabalho, '') \
             FROM conversas c LEFT JOIN conversas mae ON mae.id = c.mae_id \
             WHERE c.id = ?1 AND c.email = ?2"
        }
        // R2 A-1: dúvida de conversa nasce sem `area_trabalho` (`regras.rs:3404`); vale a
        // área da conversa, como o domínio a situa.
        ObjetoOrq::Duvida => {
            "SELECT CASE WHEN d.area_trabalho != '' THEN d.area_trabalho \
                    ELSE COALESCE(NULLIF(c.area_trabalho, ''), mae.area_trabalho, '') END \
             FROM duvidas d LEFT JOIN conversas c ON c.id = d.conversa_id AND c.email = d.email LEFT JOIN conversas mae ON mae.id = c.mae_id \
             WHERE d.id = ?1 AND d.email = ?2"
        }
        ObjetoOrq::Agendado => "SELECT area_trabalho FROM agendados WHERE id = ?1 AND email = ?2",
        ObjetoOrq::Rotina => "SELECT area_trabalho FROM rotinas_so WHERE id = ?1 AND email = ?2",
        ObjetoOrq::Entrega => {
            "SELECT COALESCE(NULLIF(c.area_trabalho, ''), mae.area_trabalho, '') FROM entregas e \
             LEFT JOIN conversas c ON c.id = e.conversa_id LEFT JOIN conversas mae ON mae.id = c.mae_id WHERE e.id = ?1 AND e.email = ?2"
        }
        ObjetoOrq::PedidoConector => {
            "SELECT COALESCE(NULLIF(c.area_trabalho, ''), mae.area_trabalho, '') FROM conector_chamadas p \
             LEFT JOIN conversas c ON c.id = p.conversa_id LEFT JOIN conversas mae ON mae.id = c.mae_id WHERE p.id = ?1 AND p.email = ?2"
        }
    };
    let area: Option<String> = sqlx::query_scalar(sql)
        .bind(id)
        .bind(&ch.email)
        .fetch_optional(st.nucleo.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("ler área do objeto {obj:?}: {e}")))?;
    Ok(area.map(|a| {
        if a.trim().is_empty() {
            st.nucleo.area_casa.clone()
        } else {
            a
        }
    }))
}

/// C-B2: autoriza a área do objeto antes de mexer nele por id (`escrita` nos comandos):
/// quem saiu da área, foi rebaixado a `somente_leitura` ou teve a área arquivada para
/// aqui, mesmo com o objeto criado antes.
pub(crate) async fn autorizar_objeto(
    st: &EstadoOrq,
    ch: &ChamadorOrq,
    obj: ObjetoOrq,
    id: i64,
    escrita: bool,
) -> Result<(), ErroApi> {
    if let Some(area) = area_do_objeto(st, ch, obj, id).await? {
        resolver_area_orq(st, ch, Some(&area), escrita).await?;
    }
    Ok(())
}

/// C-B2: um lote de subida junta entregas de conversas que podem ser de áreas
/// diferentes; mandar ou voltar o lote pede escrita em todas elas.
async fn autorizar_lote(st: &EstadoOrq, ch: &ChamadorOrq, lote: i64) -> Result<(), ErroApi> {
    let areas: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT COALESCE(NULLIF(c.area_trabalho, ''), mae.area_trabalho, '') FROM entregas e \
         LEFT JOIN conversas c ON c.id = e.conversa_id LEFT JOIN conversas mae ON mae.id = c.mae_id WHERE e.email = ?1 AND e.lote = ?2",
    )
    .bind(&ch.email)
    .bind(lote)
    .fetch_all(st.nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("ler áreas do lote: {e}")))?;
    for a in areas {
        let area = if a.trim().is_empty() {
            st.nucleo.area_casa.clone()
        } else {
            a
        };
        resolver_area_orq(st, ch, Some(&area), true).await?;
    }
    Ok(())
}

/// C-B2 (R §6): lista que filtra por área (`?area=`) autoriza a área pedida; sem ela,
/// vale a área ativa da pessoa (também autorizada). Devolve o id autorizado.
async fn area_da_lista(
    st: &EstadoOrq,
    ch: &ChamadorOrq,
    pedida: Option<&str>,
) -> Result<String, ErroApi> {
    Ok(resolver_area_orq(st, ch, pedida, false).await?.id)
}

/// C-B5 (A-3, a parte que vale nas duas opções da): o que é da empresa toda
/// (Drive, Wiki, Memórias, Equipe, Conectores, Nuvem) pede ao menos uma área ativa; para
/// mudar, uma em que a pessoa escreve. Conta sem nenhuma área leva 403.
pub(crate) async fn exigir_alguma_area(
    st: &EstadoOrq,
    ch: &ChamadorOrq,
    escrita: bool,
) -> Result<(), ErroApi> {
    let lista = st
        .nucleo
        .areas_srv
        .listar_para_ator(&ch.como_ator(), false)
        .await?;
    let tem = lista.iter().any(|(a, papel, _)| {
        !a.arquivada
            && papel
                .as_deref()
                .is_some_and(|p| !escrita || p != "somente_leitura")
    });
    if tem {
        return Ok(());
    }
    Err(ErroApi::novo(
        403,
        "acesso.proibido",
        if escrita {
            "Mudar o que é da empresa exige escrita em ao menos uma área ativa."
        } else {
            "Ver o que é da empresa exige ao menos uma área ativa."
        },
        false,
    ))
}

/// C-B5: startup ligada a uma área pede escrita nela, e a pasta padrão (`cwd_padrao`) fica
/// dentro da raiz dessa área (sem `area_trabalho`, a da casa). Comparação por componente,
/// com os links resolvidos até onde a pasta existe.
pub(crate) async fn conferir_area_da_startup(
    st: &EstadoOrq,
    ch: &ChamadorOrq,
    ent: &EntradaStartup,
) -> Result<(), ErroApi> {
    let area = ent.area_trabalho.trim();
    let cwd = ent.cwd_padrao.trim();
    if area.is_empty() && cwd.is_empty() {
        return Ok(());
    }
    let alvo = if area.is_empty() {
        st.nucleo.area_casa.as_str()
    } else {
        area
    };
    let reg = resolver_area_orq(st, ch, Some(alvo), true).await?;
    if cwd.is_empty() {
        return Ok(());
    }
    let p = std::path::Path::new(cwd);
    let raiz = normalizar_caminho_area(std::path::Path::new(&reg.caminho));
    let dentro = normalizar_lexico(p).is_some() && normalizar_caminho_area(p).starts_with(&raiz);
    if !dentro {
        return Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "cwd_padrao precisa ficar dentro da pasta da área da startup (PS-A1).",
            false,
        ));
    }
    Ok(())
}

/// Área de uma conversa da pessoa, como o domínio a usa (vazia = área da casa).
/// `None` quando a conversa não é dela: o domínio recusa depois com o próprio 404.
async fn area_da_conversa(
    st: &EstadoOrq,
    ch: &ChamadorOrq,
    conversa_id: i64,
) -> Result<Option<String>, ErroApi> {
    // R3-M2: a mesma leitura da autorização por objeto (subchat antigo herda a área da mãe).
    area_do_objeto(st, ch, ObjetoOrq::Conversa, conversa_id).await
}

/// Área do evento de tela de uma ação que já aconteceu: nunca falha (um erro aqui
/// não pode virar 5xx de uma mudança que já foi gravada).
async fn area_do_evento(st: &EstadoOrq, ch: &ChamadorOrq) -> String {
    match st
        .nucleo
        .areas_srv
        .area_ativa_efetiva(&ch.como_ator())
        .await
    {
        Ok((a, _)) => a,
        Err(_) => st.nucleo.area_casa.clone(),
    }
}

/// Trilha (`registro`, em `eventos.db`) do que a tela muda sem passar por um serviço
/// de domínio que já anota (o mesmo formato de `ServicoEquipe::anotar`).
async fn anotar_tela(st: &EstadoOrq, ch: &ChamadorOrq, acao: &str, alvo: &str, detalhe: &str) {
    let _ = sqlx::query(
        "INSERT INTO registro (email, via, acao, alvo, detalhe, em) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(&ch.email)
    .bind(&ch.via)
    .bind(acao)
    .bind(alvo)
    .bind(detalhe)
    .bind(agora_ms())
    .execute(&st.nucleo.bancos.eventos.pool)
    .await;
}

async fn get_estado(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    // R2 M-1: a casca sempre decide a área (sem `?area=`, a ativa), com 403 para quem não
    // tem nenhuma, e o domínio usa essa mesma área em vez de derivar pelo `usuario`.
    let area = resolver_area_orq(&st, &ch, q.get("area").map(String::as_str), false).await?;
    ligar_sinc_tarefas(
        &st,
        &AreaTarefa {
            id: area.id.clone(),
            caminho: area.caminho.clone(),
        },
        &ch.usuario,
    );
    let area_id = area.id;
    let aba = q.get("aba").cloned().unwrap_or_default();
    let busca = q.get("busca").cloned();
    let chave = crate::nucleo::estado::ChaveEstadoOrq {
        pessoa_casca: ch.pessoa_casca.clone(),
        email: ch.email.clone(),
        area_id: area_id.clone(),
        aba: aba.clone(),
        busca: busca.clone(),
    };
    let pedido_inc = crate::nucleo::estado::PedidoEstadoOrqIncremental {
        versao_base: q.get("versao").cloned(),
        modo_delta: q
            .get("modo")
            .is_some_and(|m| m.trim().eq_ignore_ascii_case("delta")),
        if_none_match: headers
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
    };

    let srv = std::sync::Arc::clone(&st.srv);
    let nucleo = std::sync::Arc::clone(&st.nucleo);
    let ator_orq = ch.como_ator();
    let eh_admin_orq = ch.eh_admin;
    let pessoa_agenda = ch.como_pessoa_agenda();
    let pessoa_casca = ch.pessoa_casca;
    let email = ch.email;

    let saida = st
        .nucleo
        .resolver_estado_orq_incremental(
            chave,
            pedido_inc,
            move |agora, (roteador_ligado, roteador_motivo)| async move {
                let op = OpcoesEstado {
                    area_pedida: Some(area_id.clone()),
                    aba,
                    busca,
                    envios_subida: HashMap::new(),
                    area_autorizada: true,
                    roteador_ligado,
                    roteador_motivo,
                };
                let regras = nucleo.regras_vivas().await.map_err(recusa_para_erro)?;
                let est = regras
                    .estado(&pessoa_agenda, &op, agora)
                    .await
                    .map_err(recusa_para_erro)?;
                let mut val = serde_json::to_value(&est)
                    .map_err(|e| ErroApi::interno(&format!("serializar estado orq: {e}")))?;
                nucleo
                    .enriquecer_gasto_estado_orq_cacheado(
                        &srv,
                        &pessoa_casca,
                        &email,
                        &area_id,
                        &mut val,
                    )
                    .await;
                crate::n3a_por_ti::enriquecer_estado_orq_duvidas(
                    &nucleo,
                    &ator_orq,
                    &email,
                    eh_admin_orq,
                    &mut val,
                )
                .await;
                Ok(val)
            },
        )
        .await
        .map_err(ErroApi::from)?;

    let hdr_versao_nome = axum::http::header::HeaderName::from_static("x-orq-estado-versao");
    let hdr_modo_nome = axum::http::header::HeaderName::from_static("x-orq-estado-modo");
    let hdr_cache_nome = axum::http::header::HeaderName::from_static("x-orq-estado-cache");

    let (bytes, versao, etag, eh_delta, do_cache) = match saida {
        crate::nucleo::estado::SaidaEstadoOrq::NaoModificado { versao, etag } => {
            let etag_hdr = HeaderValue::from_str(&etag)
                .unwrap_or_else(|_| HeaderValue::from_static("W/\"0\""));
            let ver_hdr = HeaderValue::from_str(&versao)
                .unwrap_or_else(|_| HeaderValue::from_static("e1:0"));
            return Ok((
                StatusCode::NOT_MODIFIED,
                [
                    (header::ETAG, etag_hdr),
                    (hdr_versao_nome, ver_hdr),
                    (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
                    (header::VARY, HeaderValue::from_static("Accept-Encoding")),
                ],
            )
                .into_response());
        }
        crate::nucleo::estado::SaidaEstadoOrq::Corpo {
            bytes,
            versao,
            etag,
            eh_delta,
            do_cache,
            ..
        } => (bytes, versao, etag, eh_delta, do_cache),
    };

    let etag_hdr =
        HeaderValue::from_str(&etag).unwrap_or_else(|_| HeaderValue::from_static("W/\"0\""));
    let ver_hdr =
        HeaderValue::from_str(&versao).unwrap_or_else(|_| HeaderValue::from_static("e1:0"));
    let modo_hdr = HeaderValue::from_static(if eh_delta { "delta" } else { "completo" });
    let cache_hdr = HeaderValue::from_static(if do_cache { "hit" } else { "miss" });

    let aceita_gzip = headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',').any(|p| {
                p.split(';')
                    .next()
                    .is_some_and(|c| c.trim().eq_ignore_ascii_case("gzip"))
            })
        });
    if aceita_gzip && bytes.len() >= 1024 {
        use std::io::Write as _;
        let mut enc = flate2::write::GzEncoder::new(
            Vec::with_capacity(bytes.len() / 4),
            flate2::Compression::fast(),
        );
        if enc.write_all(&bytes).is_ok()
            && let Ok(comprimido) = enc.finish()
            && comprimido.len() < bytes.len()
        {
            return Ok((
                StatusCode::OK,
                [
                    (
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    ),
                    (header::CONTENT_ENCODING, HeaderValue::from_static("gzip")),
                    (header::ETAG, etag_hdr),
                    (hdr_versao_nome, ver_hdr),
                    (hdr_modo_nome, modo_hdr),
                    (hdr_cache_nome, cache_hdr),
                    (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
                    (header::VARY, HeaderValue::from_static("Accept-Encoding")),
                ],
                Bytes::from(comprimido),
            )
                .into_response());
        }
    }

    Ok((
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
            (header::ETAG, etag_hdr),
            (hdr_versao_nome, ver_hdr),
            (hdr_modo_nome, modo_hdr),
            (hdr_cache_nome, cache_hdr),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
            (header::VARY, HeaderValue::from_static("Accept-Encoding")),
        ],
        bytes,
    )
        .into_response())
}

async fn get_por_ti_resumo(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let ator = ch.como_ator();
    let area_filtro = match q
        .get("area")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(aid) => {
            let (reg, _) = st.nucleo.areas_srv.autorizar(&ator, aid).await?;
            Some(reg.id)
        }
        None => None,
    };
    let padrao = st.nucleo.areas_srv.area_padrao().to_owned();
    // C-B4 (G M-05): `por_area` e os totais só contam áreas que a pessoa vê agora (membro de
    // área ativa); área de onde saiu, ou arquivada, não aparece nem como número.
    let visivel = |aid: &str| st.nucleo.areas_srv.eh_membro_sync(&ch.pessoa_casca, aid);

    // 1) Dúvidas abertas por área
    let mut duvidas_total = 0usize;
    let mut por_area: HashMap<String, usize> = HashMap::new();
    let rows_duv = sqlx::query(
        "SELECT CASE WHEN d.area_trabalho != '' THEN d.area_trabalho \
                ELSE COALESCE(NULLIF(c.area_trabalho, ''), mae.area_trabalho, '') END AS area_trabalho, COUNT(*) AS qtd \
         FROM duvidas d LEFT JOIN conversas c ON c.id = d.conversa_id AND c.email = d.email LEFT JOIN conversas mae ON mae.id = c.mae_id \
         WHERE d.email = ?1 AND d.estado = 'aberta' GROUP BY 1",
    )
    .bind(&ch.email)
    .fetch_all(st.nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("contar duvidas por-ti: {e}")))?;
    for r in rows_duv {
        let a_raw: String = r.try_get("area_trabalho").unwrap_or_default();
        let aid = if a_raw.trim().is_empty() {
            padrao.clone()
        } else {
            a_raw
        };
        let qtd = usize::try_from(r.try_get::<i64, _>("qtd").unwrap_or(0).max(0)).unwrap_or(0);
        if !visivel(&aid) {
            continue;
        }
        *por_area.entry(aid.clone()).or_insert(0) += qtd;
        if area_filtro.as_deref().is_none_or(|f| f == aid) {
            duvidas_total += qtd;
        }
    }

    // 2) Permissões ACP pendentes no SQLite da casca via SQL direto (sem carregar todas as
    // sessões/permissões em memória).
    let mut permissoes_acp = 0usize;
    let perm_por_area = st
        .nucleo
        .areas_srv
        .permissoes_acp_pendentes_por_area(st.nucleo.pool_nucleo(), &ch.pessoa_casca)
        .await
        .map_err(|e| ErroApi::interno(&format!("contar permissoes por-ti: {e}")))?;
    for (aid, qtd) in perm_por_area {
        if !visivel(&aid) {
            continue;
        }
        *por_area.entry(aid.clone()).or_insert(0) += qtd;
        if area_filtro.as_deref().is_none_or(|f| f == aid) {
            permissoes_acp += qtd;
        }
    }

    // 3) Memórias em disputa: são da empresa toda, então só contam para quem vê o que é
    // da empresa (ao menos uma área ativa, C-B5).
    let memorias_disputa = if exigir_alguma_area(&st, &ch, false).await.is_ok() {
        let mem_disputa_i: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM memorias WHERE estado = 'em_disputa'")
                .fetch_one(st.nucleo.pool_nucleo())
                .await
                .map_err(|e| ErroApi::interno(&format!("contar disputas por-ti: {e}")))?;
        usize::try_from(mem_disputa_i.max(0)).unwrap_or(0)
    } else {
        0
    };

    // 4) Pedidos de conector aguardando aprovação, pela área da conversa (R2 G N-04):
    // só os de área visível e, com `?area=`, só os dela.
    let rows_con = sqlx::query(
        "SELECT COALESCE(NULLIF(c.area_trabalho, ''), mae.area_trabalho, '') AS area_trabalho, COUNT(*) AS qtd \
         FROM conector_chamadas p LEFT JOIN conversas c ON c.id = p.conversa_id LEFT JOIN conversas mae ON mae.id = c.mae_id \
         WHERE p.email = ?1 AND p.estado = 'pendente' GROUP BY 1",
    )
    .bind(&ch.email)
    .fetch_all(st.nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("contar pedidos de conector por-ti: {e}")))?;
    let mut pedidos_conector = 0usize;
    for r in rows_con {
        let a_raw: String = r.try_get("area_trabalho").unwrap_or_default();
        let aid = if a_raw.trim().is_empty() {
            padrao.clone()
        } else {
            a_raw
        };
        let qtd = usize::try_from(r.try_get::<i64, _>("qtd").unwrap_or(0).max(0)).unwrap_or(0);
        if visivel(&aid) && area_filtro.as_deref().is_none_or(|f| f == aid) {
            pedidos_conector += qtd;
        }
    }

    // 5) Pedidos administrativos pendentes do chat/Caixa (`admin_chat_pedidos`, Fase 1).
    let mut pedidos_admin_chat = 0usize;
    if let Ok(rows_ac) = crate::admin_chat::contar_pendentes_por_area(&st.nucleo, &ch.email).await {
        for (aid, qtd) in rows_ac {
            if visivel(&aid) && area_filtro.as_deref().is_none_or(|f| f == aid) {
                pedidos_admin_chat += qtd;
            }
        }
    }

    // 6) Pedidos S-24 de Servidores SSH pendentes (`servidores_ssh_pedidos_s24`).
    let mut pedidos_servidor_s24 = 0usize;
    if let Ok(rows_s24) = crate::servidores_rotas::contar_pendentes_s24_por_area(
        &st.nucleo,
        &ch.pessoa_casca,
        &ch.email,
    )
    .await
    {
        for (aid, qtd) in rows_s24 {
            if visivel(&aid) {
                *por_area.entry(aid.clone()).or_insert(0) += qtd;
                if area_filtro.as_deref().is_none_or(|f| f == aid) {
                    pedidos_servidor_s24 += qtd;
                }
            }
        }
    }

    // 7) Propostas e pendências de aprovação de rotinas (`rotinas_so`).
    let mut rotinas_pendentes = 0usize;
    if let Ok(res_rot) = st
        .nucleo
        .rotinas_so
        .resumo(&ch.como_pessoa_agenda(), agora_ms())
        .await
    {
        for r in res_rot.pendentes_aprovacao {
            let aid = if r.area_trabalho.trim().is_empty() {
                padrao.clone()
            } else {
                r.area_trabalho
            };
            if visivel(&aid) {
                *por_area.entry(aid.clone()).or_insert(0) += 1;
                if area_filtro.as_deref().is_none_or(|f| f == aid) {
                    rotinas_pendentes += 1;
                }
            }
        }
    }

    let total = duvidas_total
        + permissoes_acp
        + memorias_disputa
        + pedidos_conector
        + pedidos_admin_chat
        + pedidos_servidor_s24
        + rotinas_pendentes;
    ok_json(json!({
        "ok": true,
        "area": area_filtro,
        "total": total,
        "duvidas": duvidas_total,
        "permissoes_acp": permissoes_acp,
        "memorias_disputa": memorias_disputa,
        "pedidos_conector": pedidos_conector + pedidos_admin_chat + pedidos_servidor_s24,
        "pedidos_admin_chat": pedidos_admin_chat,
        "pedidos_servidor_s24": pedidos_servidor_s24,
        "rotinas_pendentes": rotinas_pendentes,
        "por_area": por_area,
    }))
}

async fn post_configurar(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_tela_com_login("Configurar preferências")?;
    let ent: EntradaConfig = parsear_json(&corpo)?;
    let linha = st
        .nucleo
        .regras
        .configurar(&ch.como_pessoa_agenda(), &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(linha)
}

#[derive(Deserialize)]
struct CorpoArea {
    area: String,
}

async fn post_definir_area(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let ent: CorpoArea = parsear_json(&corpo)?;
    let area = st
        .nucleo
        .areas_srv
        .definir_area_ativa(&ch.como_ator(), &ent.area, agora_ms())
        .await?;
    st.srv.avisar(
        "area.ativa",
        json!({ "area_ativa": area.id, "nome": area.nome, "cor": area.cor }),
        Publico::Pessoa(ch.pessoa_casca.clone()),
    );
    ok_json(json!({
        "ok": true,
        "area": area.id,
        "area_ativa": area.id,
    }))
}

#[derive(Deserialize)]
struct CorpoCriarItem {
    texto: String,
    #[serde(default)]
    modelo_tarefa: Option<String>,
    #[serde(default)]
    esforco_tarefa: Option<String>,
    #[serde(default)]
    conversa: Option<i64>,
    #[serde(default)]
    funcionario_id: Option<i64>,
    #[serde(default)]
    startup_id: Option<i64>,
    #[serde(default)]
    forcar_modelo: bool,
    #[serde(default)]
    area: Option<String>,
    #[serde(default)]
    origem: Option<String>,
    #[serde(default)]
    autoridade: Option<String>,
    #[serde(default)]
    anexos_ids: Vec<String>,
    #[serde(default)]
    no_id: Option<String>,
    #[serde(default)]
    pasta: Option<String>,
    #[serde(default)]
    conta_id: Option<String>,
    #[serde(default)]
    modo: Option<Value>,
    #[serde(default)]
    origem_entrada: Option<String>,
    #[serde(default)]
    auxiliado_por_ditado: Option<bool>,
    #[serde(default)]
    contexto_tela: Option<Value>,
}

async fn resolver_meta_anexos_item(
    pool: &sqlx::SqlitePool,
    pessoa_casca: &str,
    anexos_ids: &[String],
) -> Vec<Value> {
    let mut out = Vec::with_capacity(anexos_ids.len());
    for id in anexos_ids {
        // Sem oráculo: busca apenas uploads concluídos pertencentes à própria pessoa.
        let row: Option<(Option<String>, Option<i64>)> = sqlx::query_as(
            "SELECT nome, tamanho_bytes \
               FROM uploads_sessoes \
              WHERE upload_id = ?1 AND pessoa = ?2 AND estado = 'concluida' \
              LIMIT 1",
        )
        .bind(id)
        .bind(pessoa_casca)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
        if let Some((nome, tam)) = row {
            let nome_limpo = nome
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(id.as_str());
            let tamanho = u64::try_from(tam.unwrap_or(0).max(0)).unwrap_or(0);
            out.push(json!({ "id": id, "nome": nome_limpo, "tamanho": tamanho }));
        } else {
            out.push(json!({ "id": id, "nome": id, "tamanho": 0 }));
        }
    }
    out
}

const PREFIXO_AUTO_ERRO: &str =
    "[Auto-correção CorpPane] Erro detectado automaticamente na interface.";

fn extrair_versao_ativos_texto(texto: &str) -> Option<String> {
    let mut resto = texto;
    while let Some(i) = resto.find("/ativos/") {
        let apos = &resto[i + "/ativos/".len()..];
        let seg = apos.split('/').next().unwrap_or("");
        if apos.as_bytes().get(seg.len()) == Some(&b'/') {
            let norm = seg.strip_prefix(['v', 'V']).unwrap_or(seg);
            if (6..=64).contains(&norm.len()) && norm.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(norm.to_ascii_lowercase());
            }
        }
        resto = apos;
    }
    None
}

fn eh_auto_erro_import_modulo(texto: &str) -> bool {
    let mut eh_js = false;
    let mut msg_import = false;
    for linha in texto.lines() {
        let l = linha.trim();
        if l.starts_with("Área:") && l.ends_with("Origem: js") {
            eh_js = true;
        } else if let Some(msg) = l.strip_prefix("Mensagem:") {
            let low = msg.to_ascii_lowercase();
            if low.contains("dynamically imported module")
                || low.contains("importing a module script failed")
            {
                msg_import = true;
            }
        }
    }
    eh_js && msg_import
}

/// Recusa pedidos automáticos do auto-erro vindos de aba com versão de ativos anterior à do
/// servidor (ex.: 404 em `/ativos/<hash-antigo>/js/lazy/conexoes.js` após deploy) ou de erro
/// de carga de módulo dinâmico (rede/aba antiga sem URL, ex.: Safari). Pedidos escritos por
/// pessoas (sem `PREFIXO_AUTO_ERRO`) passam sem interferência.
fn validar_auto_erro_ativo(texto: &str, versao_servidor: &str) -> Result<(), ErroApi> {
    if !texto.trim_start().starts_with(PREFIXO_AUTO_ERRO) {
        return Ok(());
    }
    let srv_trim = versao_servidor.trim();
    let srv_norm = srv_trim
        .strip_prefix(['v', 'V'])
        .unwrap_or(srv_trim)
        .to_ascii_lowercase();
    if !srv_norm.is_empty()
        && let Some(versao_texto) = extrair_versao_ativos_texto(texto)
        && versao_texto != srv_norm
    {
        return Err(ErroApi::novo(
            409,
            "auto_erro.cliente_desatualizado",
            "Esta aba está numa versão antiga do portal. Recarregue a página para continuar.",
            false,
        )
        .com_detalhes(json!({
            "versao_ativos_texto": versao_texto,
            "versao_servidor": srv_norm,
        })));
    }
    if eh_auto_erro_import_modulo(texto) {
        return Err(ErroApi::novo(
            422,
            "auto_erro.nao_acionavel",
            "Falha de carga de módulo dinâmico (atualização ou rede) não abre pedido automático.",
            false,
        ));
    }
    Ok(())
}

async fn post_criar_item(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let chave_idem = headers.get("idempotency-key").and_then(|v| v.to_str().ok());
    let corpo_hash = crate::util::sha256_hex(&corpo);
    if let Some(k) = chave_idem
        && let Some((code, resp_json)) = crate::comandos::verificar_idempotencia_http(
            &st.srv,
            &ch.pessoa_casca,
            "POST",
            "/api/orq/itens",
            k,
            &corpo_hash,
        )?
        && let Ok(v) = serde_json::from_str::<Value>(&resp_json)
    {
        let status = StatusCode::from_u16(code).unwrap_or(StatusCode::CREATED);
        return Ok((status, axum::Json(v)).into_response());
    }
    if let Ok(val) = serde_json::from_slice::<Value>(&corpo) {
        crate::api::validar_visto_ate(&st.srv, &ch.como_ator(), &val)?;
    }
    let raw: CorpoCriarItem = parsear_json(&corpo)?;
    validar_auto_erro_ativo(&raw.texto, &st.srv.ativos.versao)?;
    // Com `conversa`, o domínio grava o item na área da conversa: é ela que se autoriza.
    let area_pedida = match raw.conversa {
        Some(cid) => area_da_conversa(&st, &ch, cid).await?,
        None => None,
    }
    .or_else(|| raw.area.clone());
    let area_reg = resolver_area_orq(&st, &ch, area_pedida.as_deref(), true).await?;

    let ator = ch.como_ator();
    let pessoa_ag = ch.como_pessoa_agenda();

    // Validação prévia de `anexos_ids` (formato + exigência de pessoa autenticada).
    let anexos_ids = validar_anexos_ids_item(&raw.anexos_ids).map_err(|m| ErroApi::invalido(&m))?;
    if !anexos_ids.is_empty()
        && (!pessoa_ag.tela_com_login() || raw.autoridade.as_deref() == Some("app"))
    {
        return Err(ErroApi::proibido(
            "Só uma pessoa manda anexo por referência.",
        ));
    }

    // Validação prévia de `no_id` (máquina autorizada S-22 ou PC pareado `pc:<id>`).
    let no_id_norm = match raw.no_id.as_deref() {
        Some(v) => {
            let n = validar_no_id_item(v).map_err(|m| ErroApi::invalido(&m))?;
            (!n.is_empty()).then_some(n)
        }
        None => None,
    };
    if let Some(ref nid) = no_id_norm {
        if nid.starts_with("pc:") {
            if !anexos_ids.is_empty() {
                return Err(ErroApi::invalido(
                    "Pedido direcionado a um PC pareado não suporta anexos por referência.",
                ));
            }
            st.nucleo
                .desktop
                .validar_no_caixa(&ch.email, nid, false)
                .await
                .map_err(recusa_para_erro)?;
        } else {
            crate::api::no_utilizavel(&st.srv, &ator, nid)?;
        }
    }

    // Validação prévia de `conta_id` (EP10-09 Fase B, paridade com POST /api/v1/sessoes).
    if let Some(cid) = raw
        .conta_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !pessoa_ag.tela_com_login() || raw.autoridade.as_deref() == Some("app") {
            return Err(ErroApi::novo(
                403,
                "conta.escolha_so_pessoa",
                "Credencial de serviço não pode escolher conta ou perfil explicitamente.",
                false,
            ));
        }
        let prov_esperado = raw
            .modelo_tarefa
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|m| {
                m.split_once('/')
                    .map(|(ag, _)| ag.to_owned())
                    .unwrap_or_else(|| "claude".to_owned())
            });
        crate::agentes_contas::validar_conta_para_item(
            &st.srv,
            &ator,
            cid,
            &area_reg.id,
            prov_esperado.as_deref(),
        )
        .await?;
    }

    let anexos_meta = if !anexos_ids.is_empty() {
        resolver_meta_anexos_item(st.nucleo.pool_nucleo(), &ch.pessoa_casca, &anexos_ids).await
    } else {
        Vec::new()
    };

    let ent = EntradaCriarItem {
        texto: raw.texto,
        modelo_tarefa: raw.modelo_tarefa,
        esforco_tarefa: raw.esforco_tarefa,
        conversa: raw.conversa,
        funcionario_id: raw.funcionario_id,
        startup_id: raw.startup_id,
        forcar_modelo: raw.forcar_modelo,
        nova_conversa: false,
        area: Some(area_reg.id.clone()),
        origem: raw.origem,
        autoridade: raw.autoridade,
        anexos_ids,
        anexos_meta,
        no_id: no_id_norm,
        pasta: raw.pasta,
        conta_id: raw.conta_id,
        modo: raw.modo,
        origem_entrada: raw.origem_entrada,
        auxiliado_por_ditado: raw.auxiliado_por_ditado,
        contexto_tela: raw.contexto_tela,
    };
    let regras = st.nucleo.regras_vivas().await.map_err(recusa_para_erro)?;
    let roteador_vivo = st.nucleo.roteador_vivo();
    let res = regras
        .criar_item(&pessoa_ag, &ent, roteador_vivo, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    let (item_estado, item_conversa_id) = match regras.um_item(&ch.email, res.id).await {
        Ok(it) => (it.estado, it.conversa_id),
        Err(_) => ("pendente".to_owned(), None),
    };
    st.nucleo.emitir_aviso_orq(
        "item.criado",
        &area_reg.id,
        Some(ch.email.clone()),
        json!({ "item_id": res.id, "estado": item_estado }),
    );
    st.nucleo.cutucar_caixa();
    let resp_val = json!({
        "id": res.id,
        "area": res.area,
        "estado": item_estado,
        "conversa_id": item_conversa_id,
        "roteador_vivo": roteador_vivo,
    });
    if let Some(k) = chave_idem
        && let Ok(resp_json) = serde_json::to_string(&resp_val)
    {
        crate::comandos::salvar_idempotencia_http(
            &st.srv,
            &ch.pessoa_casca,
            "POST",
            "/api/orq/itens",
            k,
            &corpo_hash,
            StatusCode::CREATED.as_u16(),
            &resp_json,
        );
    }
    criado_json(resp_val)
}

#[derive(Deserialize)]
struct CorpoDestinarItem {
    #[serde(default)]
    conversa_id: Option<i64>,
    #[serde(default)]
    area: Option<String>,
    #[serde(default)]
    titulo: Option<String>,
    #[serde(default)]
    rotear: bool,
}

async fn post_destinar_item(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let ent: CorpoDestinarItem = parsear_json(&corpo)?;
    // C-B2: escrita na área do item e na do destino (a conversa escolhida ou a área nova).
    autorizar_objeto(&st, &ch, ObjetoOrq::Item, id, true).await?;
    let area_item = area_do_objeto(&st, &ch, ObjetoOrq::Item, id)
        .await?
        .unwrap_or_else(|| st.nucleo.area_casa.clone());
    let regras = st.nucleo.regras_vivas().await.map_err(recusa_para_erro)?;
    let p = ch.como_pessoa_agenda();
    let t = agora_ms();
    let tipo_aviso = if ent.rotear {
        regras
            .rotear_de_novo(&p, id, t)
            .await
            .map_err(recusa_para_erro)?;
        "item.criado"
    } else if let Some(cid) = ent.conversa_id {
        autorizar_objeto(&st, &ch, ObjetoOrq::Conversa, cid, true).await?;
        regras
            .escolher_destino_conversa(&p, id, cid, t)
            .await
            .map_err(recusa_para_erro)?;
        "item.decidido"
    } else {
        let area = ent.area.as_deref().unwrap_or("");
        if !area.trim().is_empty() {
            resolver_area_orq(&st, &ch, Some(area), true).await?;
        }
        let titulo = ent.titulo.as_deref().unwrap_or("Nova conversa");
        regras
            .escolher_destino_nova(&p, id, area, titulo, t)
            .await
            .map_err(recusa_para_erro)?;
        "item.decidido"
    };
    st.nucleo.limpar_backoff_item(id);
    st.nucleo.emitir_aviso_orq(
        tipo_aviso,
        &area_item,
        Some(ch.email.clone()),
        json!({ "item_id": id }),
    );
    st.nucleo.cutucar_caixa();
    ok_json(json!({ "ok": true }))
}

async fn post_descartar_item(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    autorizar_objeto(&st, &ch, ObjetoOrq::Item, id, true).await?;
    let area_item = area_do_objeto(&st, &ch, ObjetoOrq::Item, id)
        .await?
        .unwrap_or_else(|| st.nucleo.area_casa.clone());
    st.nucleo
        .regras_vivas()
        .await
        .map_err(recusa_para_erro)?
        .descartar_item(&ch.como_pessoa_agenda(), id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    st.nucleo.limpar_backoff_item(id);
    st.nucleo.emitir_aviso_orq(
        "item.descartado",
        &area_item,
        Some(ch.email.clone()),
        json!({ "item_id": id }),
    );
    ok_json(json!({ "ok": true }))
}

#[derive(Deserialize)]
struct CorpoEntregarItem {
    #[serde(default)]
    forcar: bool,
    #[serde(default)]
    so_pessoa: bool,
    #[serde(default)]
    colega_secundario: Option<String>,
}

async fn post_entregar_item(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let ent: CorpoEntregarItem = if corpo.is_empty() {
        CorpoEntregarItem {
            forcar: false,
            so_pessoa: false,
            colega_secundario: None,
        }
    } else {
        parsear_json(&corpo)?
    };
    autorizar_objeto(&st, &ch, ObjetoOrq::Item, id, true).await?;
    let res = st
        .nucleo
        .regras_vivas()
        .await
        .map_err(recusa_para_erro)?
        .entregar(
            &ch.como_pessoa_agenda(),
            id,
            ent.forcar,
            ent.so_pessoa,
            ent.colega_secundario.as_deref(),
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    ok_json(res)
}

#[derive(Deserialize)]
struct CorpoMarcarEntregue {
    #[serde(default)]
    aviso: Option<String>,
}

async fn post_marcar_entregue(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let ent: CorpoMarcarEntregue = if corpo.is_empty() {
        CorpoMarcarEntregue { aviso: None }
    } else {
        parsear_json(&corpo)?
    };
    autorizar_objeto(&st, &ch, ObjetoOrq::Item, id, true).await?;
    let mudou = st
        .nucleo
        .regras_vivas()
        .await
        .map_err(recusa_para_erro)?
        .marcar_entregue(
            &ch.como_pessoa_agenda(),
            id,
            ent.aviso.as_deref(),
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "mudou": mudou }))
}

#[derive(Deserialize)]
struct CorpoConferirTodas {
    #[serde(default)]
    ids: Vec<i64>,
}

/// Marca como lidos os avisos do sino central correspondentes a `origens_exatas` ou
/// `prefixos_origem` e notifica o cliente via SSE `por_ti.aviso` quando houver alteração.
async fn marcar_avisos_lidos_e_notificar(
    st: &EstadoOrq,
    pessoa_casca: &str,
    origens_exatas: &[String],
    prefixos_origem: &[String],
) {
    if origens_exatas.is_empty() && prefixos_origem.is_empty() {
        return;
    }
    match st
        .nucleo
        .c6
        .marcar_avisos_lidos_por_origem(
            pessoa_casca,
            origens_exatas,
            prefixos_origem,
            crate::util::agora_unix(),
        )
        .await
    {
        Ok(r) if r.marcados_qtd > 0 => {
            crate::i2_manutencao::cutucar_dreno(&st.srv);
            st.srv.avisar(
                "por_ti.aviso",
                json!({
                    "tipo": "lidos",
                    "marcados": r.marcados_qtd,
                    "nao_lidos_total": r.contadores.nao_lidos_total,
                }),
                Publico::Pessoa(pessoa_casca.to_owned()),
            );
        }
        Ok(_) => {}
        Err(e) => crate::util::registrar(&format!(
            "nucleo_rotas_api: falha ao marcar avisos resolvidos como lidos ({})",
            e.codigo
        )),
    }
}

async fn post_conferir_todas(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let ent: CorpoConferirTodas = if corpo.is_empty() {
        CorpoConferirTodas { ids: Vec::new() }
    } else {
        parsear_json(&corpo)?
    };
    // C-B2: marcar como vista é leitura, mas só em conversa de área que a pessoa ainda vê.
    for cid in &ent.ids {
        autorizar_objeto(&st, &ch, ObjetoOrq::Conversa, *cid, false).await?;
    }
    let marcadas = st
        .nucleo
        .regras_vivas()
        .await
        .map_err(recusa_para_erro)?
        .marcar_conversas_vistas(&ch.como_pessoa_agenda(), &ent.ids, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    let prefixos: Vec<String> = ent
        .ids
        .iter()
        .filter(|&&cid| cid > 0)
        .map(|cid| format!("concluida-{cid}-"))
        .collect();
    marcar_avisos_lidos_e_notificar(&st, &ch.pessoa_casca, &[], &prefixos).await;
    ok_json(json!({ "ok": true, "marcadas": marcadas }))
}

const MAX_IDS_CONCLUIR_LOTE: usize = 500;
const LIMITE_CONCLUIR_LOTE_FILTRO: i64 = 2_000;
const AMOSTRA_CONCLUIR_LOTE: usize = 50;
const JANELA_ZUMBI_MS: i64 = 24 * 3_600_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoConcluirLote {
    modo: String,
    #[serde(default)]
    ids: Option<Vec<i64>>,
    #[serde(default)]
    dry_run: bool,
}

async fn post_concluir_lote(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    // C6-04: conta ativa e completa (recusa `so_apps` e conta inativa quando presente em auth_contas).
    let conta_c6: Option<(String, String)> =
        sqlx::query_as("SELECT escopo_acesso, estado FROM auth_contas WHERE pessoa = ?1 LIMIT 1")
            .bind(&ch.pessoa_casca)
            .fetch_optional(st.nucleo.pool_nucleo())
            .await
            .map_err(|e| {
                ErroApi::interno(&format!("Falha ao consultar conta em concluir-lote: {e}"))
            })?;
    if let Some((escopo_acesso, estado_conta)) = conta_c6 {
        if estado_conta != "ativa" {
            return Err(ErroApi::novo(
                403,
                "conta.inativa",
                "Conta inativa não pode concluir conversas em lote.",
                false,
            ));
        }
        if escopo_acesso == "so_apps" {
            return Err(ErroApi::novo(
                403,
                "acesso.somente_apps",
                "Conta com acesso só a apps não pode concluir conversas em lote.",
                false,
            ));
        }
    }
    exigir_alguma_area(&st, &ch, true).await?;

    let ent: CorpoConcluirLote = parsear_json(&corpo)?;
    let modo_str = ent.modo.trim();
    enum ModoConcluirLote {
        Legadas,
        ZumbisSemPendencia,
        Ids,
    }
    let modo_enum = match modo_str {
        "legadas" => ModoConcluirLote::Legadas,
        "zumbis_sem_pendencia" => ModoConcluirLote::ZumbisSemPendencia,
        "ids" => ModoConcluirLote::Ids,
        _ => {
            return Err(ErroApi::invalido(
                "modo inválido: use \"legadas\", \"zumbis_sem_pendencia\" ou \"ids\".",
            ));
        }
    };
    let modo = modo_str;

    let pool = st.nucleo.pool_nucleo();
    let email = ch.email.trim().to_ascii_lowercase();
    let agora = agora_ms();
    let agora_s = crate::util::agora_unix();

    // Conjunto de áreas ativas em que a pessoa tem permissão de escrita (C-B2).
    let lista_areas = st
        .nucleo
        .areas_srv
        .listar_para_ator(&ch.como_ator(), false)
        .await?;
    let areas_escrita: HashSet<String> = lista_areas
        .into_iter()
        .filter(|(a, papel, _)| {
            !a.arquivada && papel.as_deref().is_some_and(|p| p != "somente_leitura")
        })
        .map(|(a, _, _)| a.id)
        .collect();

    let mut candidatas: Vec<(i64, String, String, String, Option<String>)> = Vec::new();
    match modo_enum {
        ModoConcluirLote::Ids => {
            let lista = ent.ids.ok_or_else(|| {
                ErroApi::invalido("modo \"ids\" exige lista não vazia em ids (1..=500).")
            })?;
            if lista.is_empty() || lista.len() > MAX_IDS_CONCLUIR_LOTE {
                return Err(ErroApi::invalido(
                    "Informe entre 1 e 500 IDs positivos em ids.",
                ));
            }
            if lista.iter().any(|&cid| cid <= 0) {
                return Err(ErroApi::invalido(
                    "Todos os IDs em ids devem ser positivos.",
                ));
            }
            let mut vistos = HashSet::with_capacity(lista.len());
            let mut unicos = Vec::with_capacity(lista.len());
            for cid in lista {
                if vistos.insert(cid) {
                    unicos.push(cid);
                }
            }
            for &cid in &unicos {
                autorizar_objeto(&st, &ch, ObjetoOrq::Conversa, cid, true).await?;
            }
            for cid in unicos {
                let row: Option<(i64, String, String, String, Option<String>)> = sqlx::query_as(
                    "SELECT c.id, c.titulo, c.situacao, \
                            COALESCE(NULLIF(c.area_trabalho, ''), mae.area_trabalho, ''), \
                            c.sessao \
                       FROM conversas c \
                       LEFT JOIN conversas mae ON mae.id = c.mae_id \
                      WHERE c.id = ?1 AND c.email = ?2 \
                        AND c.estado = 'ativa' \
                        AND c.situacao != 'concluida' \
                        AND c.rodando = 0 \
                        AND NOT EXISTS ( \
                            SELECT 1 FROM duvidas d \
                             WHERE d.email = c.email AND d.conversa_id = c.id \
                               AND d.estado IN ('aberta', 'respondida') \
                        ) \
                        AND NOT EXISTS ( \
                            SELECT 1 FROM entregas e \
                             WHERE e.conversa_id = c.id \
                               AND e.estado IN ('pronta', 'aprovada', 'subindo') \
                        ) \
                      LIMIT 1",
                )
                .bind(cid)
                .bind(&email)
                .fetch_optional(pool)
                .await
                .map_err(|e| {
                    ErroApi::interno(&format!("Falha ao consultar conversa {cid}: {e}"))
                })?;
                if let Some(r) = row {
                    candidatas.push(r);
                }
            }
        }
        ModoConcluirLote::Legadas => {
            let rows: Vec<(i64, String, String, String, Option<String>)> = sqlx::query_as(
                "SELECT c.id, c.titulo, c.situacao, \
                        COALESCE(NULLIF(c.area_trabalho, ''), mae.area_trabalho, ''), \
                        c.sessao \
                   FROM conversas c \
                   LEFT JOIN conversas mae ON mae.id = c.mae_id \
                  WHERE c.email = ?1 \
                    AND c.estado = 'ativa' \
                    AND c.situacao != 'concluida' \
                    AND c.rodando = 0 \
                    AND ( \
                        c.id < 10000 \
                        OR c.sessao IS NULL \
                        OR trim(c.sessao) = '' \
                        OR NOT EXISTS (SELECT 1 FROM servico_sessoes ss WHERE ss.sessao_id = c.sessao) \
                    ) \
                    AND NOT EXISTS ( \
                        SELECT 1 FROM duvidas d \
                         WHERE d.email = c.email AND d.conversa_id = c.id \
                           AND d.estado IN ('aberta', 'respondida') \
                    ) \
                    AND NOT EXISTS ( \
                        SELECT 1 FROM entregas e \
                         WHERE e.conversa_id = c.id \
                           AND e.estado IN ('pronta', 'aprovada', 'subindo') \
                    ) \
                    AND NOT EXISTS ( \
                        SELECT 1 FROM agendados a \
                         WHERE a.email = c.email AND a.conversa_id = c.id \
                           AND a.estado IN ('agendado', 'armado', 'mandando') \
                    ) \
                  ORDER BY c.id ASC \
                  LIMIT ?2",
            )
            .bind(&email)
            .bind(LIMITE_CONCLUIR_LOTE_FILTRO)
            .fetch_all(pool)
            .await
            .map_err(|e| ErroApi::interno(&format!("Falha ao listar legadas: {e}")))?;
            candidatas = rows;
        }
        ModoConcluirLote::ZumbisSemPendencia => {
            let corte = agora.saturating_sub(JANELA_ZUMBI_MS);
            let rows: Vec<(i64, String, String, String, Option<String>)> = sqlx::query_as(
                "SELECT c.id, c.titulo, c.situacao, \
                        COALESCE(NULLIF(c.area_trabalho, ''), mae.area_trabalho, ''), \
                        c.sessao \
                   FROM conversas c \
                   LEFT JOIN conversas mae ON mae.id = c.mae_id \
                  WHERE c.email = ?1 \
                    AND c.estado = 'ativa' \
                    AND c.situacao != 'concluida' \
                    AND c.rodando = 0 \
                    AND COALESCE(c.ultima_atividade, c.atualizado_em, c.criado_em) <= ?2 \
                    AND NOT EXISTS ( \
                        SELECT 1 FROM duvidas d \
                         WHERE d.email = c.email AND d.conversa_id = c.id \
                           AND d.estado IN ('aberta', 'respondida') \
                    ) \
                    AND NOT EXISTS ( \
                        SELECT 1 FROM entregas e \
                         WHERE e.conversa_id = c.id \
                           AND e.estado IN ('pronta', 'aprovada', 'subindo') \
                    ) \
                    AND NOT EXISTS ( \
                        SELECT 1 FROM agendados a \
                         WHERE a.email = c.email AND a.conversa_id = c.id \
                           AND a.estado IN ('agendado', 'armado', 'mandando') \
                    ) \
                  ORDER BY c.id ASC \
                  LIMIT ?3",
            )
            .bind(&email)
            .bind(corte)
            .bind(LIMITE_CONCLUIR_LOTE_FILTRO)
            .fetch_all(pool)
            .await
            .map_err(|e| ErroApi::interno(&format!("Falha ao listar zumbis: {e}")))?;
            candidatas = rows;
        }
    }

    let elegiveis: Vec<(i64, String, String, Option<String>)> = candidatas
        .into_iter()
        .filter(|(_, _, _, area_raw, _)| {
            let area_ef = if area_raw.trim().is_empty() {
                st.nucleo.area_casa.as_str()
            } else {
                area_raw.trim()
            };
            areas_escrita.contains(area_ef)
        })
        .map(|(id, titulo, situacao, _, sessao)| (id, titulo, situacao, sessao))
        .collect();

    let total = elegiveis.len();
    if ent.dry_run {
        let ids_saida: Vec<i64> = elegiveis.iter().map(|(id, _, _, _)| *id).collect();
        let amostra: Vec<Value> = elegiveis
            .iter()
            .take(AMOSTRA_CONCLUIR_LOTE)
            .map(|(id, titulo, situacao, _)| {
                json!({
                    "id": id,
                    "titulo": titulo,
                    "situacao": situacao,
                })
            })
            .collect();
        return ok_json(json!({
            "ok": true,
            "dry_run": true,
            "total": total,
            "concluidas": 0,
            "ids": ids_saida,
            "amostra": amostra,
        }));
    }

    let mut concluidas: Vec<(i64, String, Option<String>)> = Vec::with_capacity(elegiveis.len());
    let mut trocas_ids: Vec<i64> = Vec::new();
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| ErroApi::interno(&format!("Falha ao iniciar transação concluir-lote: {e}")))?;

    for (cid, titulo, _, sessao) in &elegiveis {
        let res = sqlx::query(
            "UPDATE conversas \
                SET situacao = 'concluida', situacao_em = ?1, situacao_de = 'pessoa', \
                    espera = '', escopo = '', pede_subir = '', \
                    visto_em = COALESCE(visto_em, ?1), atualizado_em = ?1 \
              WHERE id = ?2 AND email = ?3 \
                AND estado = 'ativa' AND situacao != 'concluida' AND rodando = 0 \
                AND NOT EXISTS ( \
                    SELECT 1 FROM duvidas d \
                     WHERE d.email = conversas.email AND d.conversa_id = conversas.id \
                       AND d.estado IN ('aberta', 'respondida') \
                ) \
                AND NOT EXISTS ( \
                    SELECT 1 FROM entregas e \
                     WHERE e.conversa_id = conversas.id \
                       AND e.estado IN ('pronta', 'aprovada', 'subindo') \
                )",
        )
        .bind(agora)
        .bind(cid)
        .bind(&email)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroApi::interno(&format!("Falha ao concluir conversa {cid}: {e}")))?;
        if res.rows_affected() == 1 {
            concluidas.push((*cid, titulo.clone(), sessao.clone()));
            let tids: Vec<i64> = sqlx::query_scalar(
                "SELECT id FROM trocas \
                  WHERE email = ?1 \
                    AND (origem_conversa_id = ?2 OR destino_conversa_id = ?2)",
            )
            .bind(&email)
            .bind(cid)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| ErroApi::interno(&format!("Falha ao listar trocas de {cid}: {e}")))?;
            trocas_ids.extend(tids);
            sqlx::query(
                "UPDATE trocas \
                    SET estado = 'bloqueada', resposta = 'Encerrada em lote com a conversa.', \
                        fim_em = ?1, atualizado_em = ?1 \
                  WHERE email = ?2 AND estado = 'entregue' \
                    AND (origem_conversa_id = ?3 OR destino_conversa_id = ?3)",
            )
            .bind(agora)
            .bind(&email)
            .bind(cid)
            .execute(&mut *tx)
            .await
            .map_err(|e| ErroApi::interno(&format!("Falha ao encerrar trocas de {cid}: {e}")))?;
        }
    }
    tx.commit()
        .await
        .map_err(|e| ErroApi::interno(&format!("Falha ao commitar concluir-lote: {e}")))?;

    let concluidas_ids: Vec<i64> = concluidas.iter().map(|(id, _, _)| *id).collect();
    let prefixos_concluidas: Vec<String> = concluidas_ids
        .iter()
        .map(|cid| format!("concluida-{cid}-"))
        .collect();
    let origens_espera: Vec<String> = {
        let mut vistos = HashSet::with_capacity(trocas_ids.len());
        let mut out = Vec::new();
        for tid in trocas_ids {
            if vistos.insert(tid) {
                out.push(format!("espera-troca-{tid}"));
            }
        }
        out
    };
    marcar_avisos_lidos_e_notificar(&st, &ch.pessoa_casca, &origens_espera, &prefixos_concluidas)
        .await;

    for (cid, _, sessao) in &concluidas {
        if sessao.as_deref().is_some_and(|s| !s.trim().is_empty()) {
            st.nucleo.situacao.emitir_da_conversa(*cid).await;
        }
    }

    let detalhe_auditoria = json!({
        "modo": modo,
        "total": total,
        "concluidas": concluidas_ids.len(),
        "ids_amostra": concluidas_ids.iter().take(20).copied().collect::<Vec<i64>>(),
    });
    let _ = st
        .nucleo
        .c6
        .registrar_auditoria(
            &EntradaAuditoriaC6 {
                email: &email,
                via: &ch.via,
                acao: "conversas.concluir_lote",
                alvo: modo,
                detalhe_json: &detalhe_auditoria,
                em_s: agora_s,
            },
            &RedatorSegredos::novo(),
        )
        .await;

    let amostra: Vec<Value> = concluidas
        .iter()
        .take(AMOSTRA_CONCLUIR_LOTE)
        .map(|(id, titulo, _)| {
            json!({
                "id": id,
                "titulo": titulo,
                "situacao": "concluida",
            })
        })
        .collect();

    ok_json(json!({
        "ok": true,
        "dry_run": false,
        "total": total,
        "concluidas": concluidas_ids.len(),
        "ids": concluidas_ids,
        "amostra": amostra,
    }))
}

async fn post_mudar_conversa(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let ent: EntradaMudarConversa = parsear_json(&corpo)?;
    autorizar_objeto(&st, &ch, ObjetoOrq::Conversa, id, true).await?;
    st.nucleo
        .regras_vivas()
        .await
        .map_err(recusa_para_erro)?
        .mudar_conversa(&ch.como_pessoa_agenda(), id, &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    if ent.concluir || ent.visto || ent.fora == Some(true) {
        marcar_avisos_lidos_e_notificar(&st, &ch.pessoa_casca, &[], &[format!("concluida-{id}-")])
            .await;
    }
    ok_json(json!({ "ok": true }))
}

async fn post_concluir_conversa(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    autorizar_objeto(&st, &ch, ObjetoOrq::Conversa, id, true).await?;
    let pessoa = ch.como_pessoa_agenda();
    let email = pessoa.email.trim().to_ascii_lowercase();
    let ent = EntradaMudarConversa {
        area: None,
        fora: None,
        concluir: true,
        visto: true,
    };
    st.nucleo
        .regras_vivas()
        .await
        .map_err(recusa_para_erro)?
        .mudar_conversa(&pessoa, id, &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    sqlx::query("UPDATE conversas SET pede_subir = '' WHERE id = ?1 AND email = ?2")
        .bind(id)
        .bind(&email)
        .execute(st.nucleo.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("Falha ao limpar pede_subir: {e}")))?;
    marcar_avisos_lidos_e_notificar(&st, &ch.pessoa_casca, &[], &[format!("concluida-{id}-")])
        .await;
    st.nucleo.situacao.emitir_da_conversa(id).await;
    ok_json(json!({ "ok": true, "conversa_id": id, "situacao": "concluida" }))
}

async fn post_responder_duvida(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    if let Ok(val) = serde_json::from_slice::<Value>(&corpo) {
        crate::api::validar_visto_ate(&st.srv, &ch.como_ator(), &val)?;
    }
    let ent: EntradaResponderDuvida = parsear_json(&corpo)?;
    autorizar_objeto(&st, &ch, ObjetoOrq::Duvida, id, true).await?;
    let res = st
        .nucleo
        .regras_vivas()
        .await
        .map_err(recusa_para_erro)?
        .responder_duvida(&ch.como_pessoa_agenda(), id, &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    marcar_avisos_lidos_e_notificar(
        &st,
        &ch.pessoa_casca,
        &[format!("duvida-{id}"), format!("fiscal-acao-{id}")],
        &[],
    )
    .await;
    if res.executor {
        // C6-26.1: a resposta é para o executor da rotina; o despacho acorda na hora.
        crate::c6_despacho_duvidas::acordar(&st.srv);
    } else {
        // : a resposta de dúvida de conversa sai no passo da Caixa
        // (`entregar_duvidas_respondidas`); acorda na hora em vez de esperar a volta de 15 s.
        st.nucleo.cutucar_caixa();
    }
    ok_json(res)
}

async fn post_reabrir_duvida(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    autorizar_objeto(&st, &ch, ObjetoOrq::Duvida, id, true).await?;
    // C6-26.1: a reabertura reserva a resposta antes de chamar o domínio, para não reabrir o que
    // o executor da rotina já pegou (a pessoa responderia de novo com o primeiro envio saindo).
    crate::c6_despacho_duvidas::reabrir_duvida_guardada(
        &st.srv,
        &st.nucleo,
        ch.como_pessoa_agenda(),
        ch.pessoa_casca.clone(),
        id,
    )
    .await
    .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true }))
}

async fn post_descartar_duvida(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    autorizar_objeto(&st, &ch, ObjetoOrq::Duvida, id, true).await?;
    st.nucleo
        .regras_vivas()
        .await
        .map_err(recusa_para_erro)?
        .descartar_duvida(&ch.como_pessoa_agenda(), id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    marcar_avisos_lidos_e_notificar(
        &st,
        &ch.pessoa_casca,
        &[format!("duvida-{id}"), format!("fiscal-acao-{id}")],
        &[],
    )
    .await;
    ok_json(json!({ "ok": true }))
}

// ------------------------------------------------------------ Subir / Fiscal

async fn get_subidas_entregas(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let estado_filtro = q
        .get("estado")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let produto_filtro = q
        .get("produto")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let limite = q
        .get("limite")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(100)
        .clamp(1, 300);
    // C-B2 / PS-G9: só entregas de conversas em áreas que a pessoa ainda vê (ativas); com
    // `?area=`, só as dessa área (autorizada antes).
    let area_filtro = match q.get("area").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(a) => Some(area_da_lista(&st, &ch, Some(a)).await?),
        None => None,
    };

    let rows = sqlx::query(
        "SELECT e.id, e.email, e.conversa_id, e.produto, e.repo, e.branch, e.sha, e.muda, e.alvo, \
                e.testes, e.migracao, e.estado, e.estado_de, e.resultado, e.criado_em, \
                e.atualizado_em, COALESCE(NULLIF(c.area_trabalho, ''), mae.area_trabalho, '') AS area_conversa \
         FROM entregas e LEFT JOIN conversas c ON c.id = e.conversa_id LEFT JOIN conversas mae ON mae.id = c.mae_id \
         WHERE e.email = ?1 \
           AND (?2 IS NULL OR e.estado = ?2) \
           AND (?3 IS NULL OR e.produto = ?3) \
         ORDER BY e.atualizado_em DESC, e.id DESC LIMIT ?4",
    )
    .bind(&ch.email)
    .bind(&estado_filtro)
    .bind(&produto_filtro)
    .bind(limite)
    .fetch_all(st.nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("listar entregas: {e}")))?;

    let mut entregas = Vec::with_capacity(rows.len());
    for r in rows {
        let area_raw: String = r.try_get("area_conversa").unwrap_or_default();
        let area = if area_raw.trim().is_empty() {
            st.nucleo.area_casa.clone()
        } else {
            area_raw
        };
        let visivel = match &area_filtro {
            Some(f) => f == &area,
            None => st.nucleo.areas_srv.eh_membro_sync(&ch.pessoa_casca, &area),
        };
        if !visivel {
            continue;
        }
        entregas.push(json!({
            "id": r.try_get::<i64, _>("id").unwrap_or(0),
            "area": area,
            "conversa_id": r.try_get::<i64, _>("conversa_id").unwrap_or(0),
            "produto": r.try_get::<String, _>("produto").unwrap_or_default(),
            "repo": r.try_get::<String, _>("repo").unwrap_or_default(),
            "branch": r.try_get::<String, _>("branch").unwrap_or_default(),
            "sha": r.try_get::<String, _>("sha").unwrap_or_default(),
            "muda": r.try_get::<String, _>("muda").unwrap_or_default(),
            "alvo": r.try_get::<String, _>("alvo").unwrap_or_default(),
            "testes": r.try_get::<String, _>("testes").unwrap_or_default(),
            "migracao": r.try_get::<String, _>("migracao").unwrap_or_default(),
            "estado": r.try_get::<String, _>("estado").unwrap_or_default(),
            "estado_de": r.try_get::<String, _>("estado_de").unwrap_or_default(),
            "resultado": r.try_get::<String, _>("resultado").unwrap_or_default(),
            "criado_em": r.try_get::<i64, _>("criado_em").unwrap_or(0),
            "atualizado_em": r.try_get::<i64, _>("atualizado_em").unwrap_or(0),
        }));
    }
    ok_json(json!({ "ok": true, "entregas": entregas }))
}

#[derive(Debug, Default, Deserialize)]
struct EntradaAprovarEntrega {
    #[serde(default)]
    sha_esperado: Option<String>,
    #[serde(default)]
    commit_confirmado: Option<String>,
}

async fn post_aprovar_entrega(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_tela_com_login("Aprovar entrega de subida")?;
    autorizar_objeto(&st, &ch, ObjetoOrq::Entrega, id, true).await?;
    let ent: EntradaAprovarEntrega = if corpo.is_empty() {
        EntradaAprovarEntrega::default()
    } else {
        parsear_json(&corpo)?
    };
    let sha_confirmado = ent
        .commit_confirmado
        .as_deref()
        .or(ent.sha_esperado.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(esperado) = sha_confirmado {
        let sha_atual: Option<String> = sqlx::query_scalar(
            "SELECT sha FROM entregas WHERE id = ?1 AND email = ?2",
        )
        .bind(id)
        .bind(&ch.email)
        .fetch_optional(st.nucleo.pool_nucleo())
        .await
        .map_err(|err| {
            recusa_para_erro(nucleo_fundacao::Recusa::erro_interno(format!(
                "erro ao ler commit da entrega: {err}"
            )))
        })?;
        if let Some(atual) = sha_atual
            && !mesmo_sha(&atual, esperado)
        {
            return Err(recusa_para_erro(nucleo_fundacao::Recusa::conflito(
                "O commit da entrega mudou. Confira e aprove de novo.",
            )));
        }
    }
    st.nucleo
        .subida
        .aprovar_entrega(&ch.como_pessoa_agenda(), id, false, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    emitir_situacao_por_entregas(&st, &ch.email, &[id]).await;
    let area_ativa = area_do_evento(&st, &ch).await;
    st.nucleo.emitir_aviso_orq(
        "entrega.aprovada",
        &area_ativa,
        Some(ch.email.clone()),
        json!({ "entrega_id": id, "auto": false }),
    );
    ok_json(json!({ "ok": true, "id": id, "estado": "aprovada" }))
}

async fn emitir_situacao_por_entregas(st: &EstadoOrq, email: &str, entrega_ids: &[i64]) {
    if entrega_ids.is_empty() {
        return;
    }
    let ids_json = json!(entrega_ids).to_string();
    let Ok(convs) = sqlx::query_scalar::<_, i64>(
        "SELECT DISTINCT conversa_id FROM entregas \
         WHERE email = ?1 AND id IN (SELECT value FROM json_each(?2)) AND conversa_id > 0",
    )
    .bind(email)
    .bind(&ids_json)
    .fetch_all(st.nucleo.pool_nucleo())
    .await
    else {
        return;
    };
    for cid in convs {
        st.nucleo.situacao.emitir_da_conversa(cid).await;
    }
}

async fn emitir_situacao_por_lote(st: &EstadoOrq, email: &str, lote_id: i64) {
    let Ok(convs) = sqlx::query_scalar::<_, i64>(
        "SELECT DISTINCT conversa_id FROM entregas \
         WHERE email = ?1 AND lote = ?2 AND conversa_id > 0",
    )
    .bind(email)
    .bind(lote_id)
    .fetch_all(st.nucleo.pool_nucleo())
    .await
    else {
        return;
    };
    for cid in convs {
        st.nucleo.situacao.emitir_da_conversa(cid).await;
    }
}

async fn post_subida_entrega_retirar(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_tela_com_login("Retirar entrega da fila de subida")?;
    autorizar_objeto(&st, &ch, ObjetoOrq::Entrega, id, true).await?;
    st.nucleo
        .subida
        .mudar_entrega(
            &ch.como_pessoa_agenda(),
            id,
            AcaoMudarEntrega::Dispensar,
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    emitir_situacao_por_entregas(&st, &ch.email, &[id]).await;
    let area_ativa = area_do_evento(&st, &ch).await;
    st.nucleo.emitir_aviso_orq(
        "entrega.retirada",
        &area_ativa,
        Some(ch.email.clone()),
        json!({ "entrega_id": id }),
    );
    ok_json(json!({ "ok": true, "id": id, "estado": "retirada" }))
}

async fn post_aprovar_lote(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_tela_com_login("Aprovar lote de subida")?;
    let ent: EntradaAprovarLote = parsear_json(&corpo)?;
    for eid in &ent.entregas {
        autorizar_objeto(&st, &ch, ObjetoOrq::Entrega, *eid, true).await?;
    }
    let lote_id = st
        .nucleo
        .subida
        .aprovar_lote(&ch.como_pessoa_agenda(), &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    emitir_situacao_por_entregas(&st, &ch.email, &ent.entregas).await;
    let area_ativa = area_do_evento(&st, &ch).await;
    st.nucleo.emitir_aviso_orq(
        "entrega.aprovada",
        &area_ativa,
        Some(ch.email.clone()),
        json!({ "lote_id": lote_id, "entregas": ent.entregas }),
    );
    criado_json(json!({ "ok": true, "lote_id": lote_id }))
}

async fn post_mandar_lote(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_tela_com_login("Mandar lote de subida")?;
    autorizar_lote(&st, &ch, id).await?;
    let ordem = st
        .nucleo
        .subida
        .mandar_lote(&ch.como_pessoa_agenda(), id, false, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    emitir_situacao_por_lote(&st, &ch.email, id).await;
    let area_ativa = area_do_evento(&st, &ch).await;
    st.nucleo.emitir_aviso_orq(
        "entrega.subindo",
        &area_ativa,
        Some(ch.email.clone()),
        json!({ "lote_id": id }),
    );
    ok_json(ordem)
}

async fn post_voltar_lote(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_tela_com_login("Voltar lote de subida")?;
    autorizar_lote(&st, &ch, id).await?;
    st.nucleo
        .subida
        .voltar_lote(&ch.como_pessoa_agenda(), id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true }))
}

async fn get_fiscal_diagnostico(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    // R2 G N-03: leitura do que é da empresa pede ao menos uma área ativa.
    exigir_alguma_area(&st, &ch, false).await?;
    let prod = q.get("produto").map(String::as_str);
    let diag = st
        .nucleo
        .fiscal
        .diagnosticar_subidas(Some(&ch.email), prod, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(diag)
}

#[derive(Deserialize)]
struct CorpoProporFiscal {
    conversa_id: i64,
    #[serde(flatten)]
    entrada: EntradaProporAcao,
}

async fn post_fiscal_propor(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let ent: CorpoProporFiscal = parsear_json(&corpo)?;
    autorizar_objeto(&st, &ch, ObjetoOrq::Conversa, ent.conversa_id, true).await?;
    let res = st
        .nucleo
        .fiscal
        .propor_acao(
            &ch.como_pessoa_agenda(),
            ent.conversa_id,
            &ent.entrada,
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    criado_json(res)
}

async fn post_fiscal_executar(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_tela_com_login("Executar ação fiscal")?;
    let ent: EntradaExecutarAcao = parsear_json(&corpo)?;
    for eid in &ent.entregas {
        autorizar_objeto(&st, &ch, ObjetoOrq::Entrega, *eid, true).await?;
    }
    if let Some(did) = ent.duvida_id {
        autorizar_objeto(&st, &ch, ObjetoOrq::Duvida, did, true).await?;
    }
    let res = st
        .nucleo
        .fiscal
        .executar_acao_fiscal(&ch.como_pessoa_agenda(), &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    emitir_situacao_por_entregas(&st, &ch.email, &ent.entregas).await;
    ok_json(res)
}

// ------------------------------------------------------------ Agendados

async fn get_agendados(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    // C-B2 (R §6): a área da lista é autorizada (sem `?area=`, a área ativa).
    let area = area_da_lista(&st, &ch, q.get("area").map(String::as_str)).await?;
    let lista = st
        .nucleo
        .agendados
        .da_tela(&ch.email, &area, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "agendados": lista }))
}

async fn post_agendados(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let bruto: Value = parsear_json(&corpo)?;
    let mut ent: EntradaCriarAgendado = parsear_json(&corpo)?;
    // A área autorizada é a que o domínio grava: a da conversa, se houver; senão o
    // `area_trabalho` (ou `area`) do corpo, que depois é fixado no autorizado.
    let area_pedida = match ent.conversa {
        Some(cid) => area_da_conversa(&st, &ch, cid).await?,
        None => None,
    }
    .or_else(|| ent.area_trabalho.clone().filter(|s| !s.trim().is_empty()))
    .or_else(|| bruto.get("area").and_then(Value::as_str).map(str::to_owned));
    let area_reg = resolver_area_orq(&st, &ch, area_pedida.as_deref(), true).await?;
    ent.area_trabalho = Some(area_reg.id.clone());
    let id = st
        .nucleo
        .agendados
        .agendar_pela_tela(&ch.como_pessoa_agenda(), &ent, &area_reg.id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    st.nucleo.emitir_aviso_orq(
        "agendado.criado",
        &area_reg.id,
        Some(ch.email.clone()),
        json!({ "id": id }),
    );
    criado_json(json!({ "ok": true, "id": id, "area": area_reg.id }))
}

async fn patch_agendado(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let ent: EntradaMudarAgendado = parsear_json(&corpo)?;
    autorizar_objeto(&st, &ch, ObjetoOrq::Agendado, id, true).await?;
    st.nucleo
        .agendados
        .mudar_agendado(&ch.como_pessoa_agenda(), id, &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true }))
}

async fn delete_agendado(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    autorizar_objeto(&st, &ch, ObjetoOrq::Agendado, id, true).await?;
    st.nucleo
        .agendados
        .apagar_agendado(&ch.como_pessoa_agenda(), id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true }))
}

// ------------------------------------------------------------ Rotinas SO + Webhook

async fn get_rotinas_so(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    // C-B2 (R §6): a área da lista é autorizada (sem `?area=`, a área ativa).
    let area = area_da_lista(&st, &ch, q.get("area").map(String::as_str)).await?;
    let lista = st
        .nucleo
        .rotinas_so
        .listar_da_tela(&ch.como_pessoa_agenda(), Some(&area), agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "rotinas": lista }))
}

async fn post_criar_rotina_so(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_tela_com_login("Criar rotina do SO")?;
    let bruto: Value = parsear_json(&corpo)?;
    let mut ent: EntradaCriarRotina = parsear_json(&corpo)?;
    if ent.modo.trim().eq_ignore_ascii_case("script")
        || !ent.comando.trim().is_empty()
        || !ent.gate_cmd.trim().is_empty()
        || ent.webhook
    {
        ch.exigir_admin("Criar rotina com script ou webhook")?;
    }
    let area_pedida = ent
        .area_trabalho
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| bruto.get("area").and_then(Value::as_str).map(str::to_owned));
    let area_reg = resolver_area_orq(&st, &ch, area_pedida.as_deref(), true).await?;
    // A conversa ligada à rotina também tem de ser de uma área onde a pessoa escreve.
    if let Some(cid) = ent.conversa_id
        && let Some(area_conv) = area_da_conversa(&st, &ch, cid).await?
        && area_conv != area_reg.id
    {
        resolver_area_orq(&st, &ch, Some(&area_conv), true).await?;
    }
    ent.area_trabalho = Some(area_reg.id.clone());
    let (id, slug, aprovada, token_webhook) = st
        .nucleo
        .rotinas_so
        .criar(&ch.como_pessoa_agenda(), &ent, &area_reg.id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    st.nucleo.emitir_aviso_orq(
        "rotina.criada",
        &area_reg.id,
        Some(ch.email.clone()),
        json!({ "id": id, "slug": slug }),
    );
    criado_json(json!({
        "ok": true,
        "id": id,
        "slug": slug,
        "area": area_reg.id,
        "aprovada": aprovada,
        "token_webhook": token_webhook,
    }))
}

async fn post_aprovar_rotina_so(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_tela_com_login("Aprovar proposta de rotina")?;
    autorizar_objeto(&st, &ch, ObjetoOrq::Rotina, id, true).await?;
    let mut ent: EntradaAprovarRotina = parsear_json(&corpo)?;
    let p = ch.como_pessoa_agenda();
    // G8: aprovar dá selo de execução ao estado efetivo (a proposta `atualizar` gravada, ou a
    // rotina como está). O corpo só traz `ligar` e as travas de versão, não muda modo nem
    // comando. Mesmo critério da criação: script, comando, gate_cmd ou webhook exigem admin.
    let lida = st
        .nucleo
        .rotinas_so
        .uma_rotina(&p.email, id)
        .await
        .map_err(recusa_para_erro)?;
    let prop = ler_proposta(&lida.proposta);
    let efetivo = campos_efetivos_de(&lida, prop.as_ref());
    if efetivo.modo.trim().eq_ignore_ascii_case("script")
        || !efetivo.comando.trim().is_empty()
        || !efetivo.gate_cmd.trim().is_empty()
        || !lida.webhook_hash.is_empty()
    {
        ch.exigir_admin("Aprovar rotina com script ou webhook")?;
    }
    // Fecha a janela entre esta checagem e a aprovação: o domínio só aprova a mesma versão
    // (`atualizado_em`) que foi conferida aqui. Se o corpo pediu outra versão, a rotina mudou
    // entre a tela e esta leitura: conflito, sem aprovar.
    match ent.esperado_atualizado_em {
        Some(esp) if esp != lida.atualizado_em => {
            return Err(recusa_para_erro(nucleo_fundacao::Recusa::conflito(
                "Esta rotina mudou enquanto tu olhava. Confira os novos detalhes antes de aprovar.",
            )));
        }
        _ => ent.esperado_atualizado_em = Some(lida.atualizado_em),
    }
    let (ligada, proxima) = st
        .nucleo
        .rotinas_so
        .aprovar_proposta(&p, id, &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    let area_rot = if lida.area_trabalho.trim().is_empty() {
        st.nucleo.areas_srv.area_padrao().to_owned()
    } else {
        lida.area_trabalho.clone()
    };
    st.nucleo.emitir_aviso_orq(
        "rotina.aprovada",
        &area_rot,
        Some(ch.email.clone()),
        json!({ "id": id, "slug": lida.slug, "ligada": ligada }),
    );
    st.srv.avisar(
        "por_ti.envio",
        json!({ "tipo": "rotina_aprovada", "id": id.to_string() }),
        Publico::Pessoa(ch.pessoa_casca.clone()),
    );
    ok_json(json!({ "ok": true, "ligada": ligada, "proxima_em": proxima }))
}

async fn post_recusar_rotina_so(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_tela_com_login("Recusar proposta de rotina")?;
    let area_rot = area_do_objeto(&st, &ch, ObjetoOrq::Rotina, id)
        .await?
        .unwrap_or_else(|| st.nucleo.areas_srv.area_padrao().to_owned());
    autorizar_objeto(&st, &ch, ObjetoOrq::Rotina, id, true).await?;
    let ent: EntradaRecusarProposta = parsear_json(&corpo)?;
    let acao = st
        .nucleo
        .rotinas_so
        .recusar_proposta(&ch.como_pessoa_agenda(), id, &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    st.nucleo.emitir_aviso_orq(
        "rotina.recusada",
        &area_rot,
        Some(ch.email.clone()),
        json!({ "id": id, "acao": acao }),
    );
    st.srv.avisar(
        "por_ti.envio",
        json!({ "tipo": "rotina_recusada", "id": id.to_string() }),
        Publico::Pessoa(ch.pessoa_casca.clone()),
    );
    ok_json(json!({ "ok": true, "acao": acao }))
}

async fn delete_rotina_so(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_tela_com_login("Apagar rotina do SO")?;
    autorizar_objeto(&st, &ch, ObjetoOrq::Rotina, id, true).await?;
    st.nucleo
        .rotinas_so
        .apagar(&ch.como_pessoa_agenda(), id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true }))
}

async fn post_webhook_rotina(
    State(st): State<EstadoOrq>,
    Path(id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    if crate::autenticacao::parametro_proibido(uri.query()) {
        return Err(ErroApi::novo(
            401,
            "acesso.nao_autenticado",
            crate::autenticacao::TOKEN_NA_URL,
            false,
        ));
    }
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let token = auth.and_then(|h| {
        let t = h.trim();
        let pref = t.as_bytes().get(..7)?;
        if pref.eq_ignore_ascii_case(b"bearer ") {
            let resto = t.get(7..).map(str::trim)?;
            if resto.is_empty() { None } else { Some(resto) }
        } else {
            None
        }
    });
    let Some(token) = token else {
        return Err(ErroApi::novo(
            401,
            "acesso.nao_autenticado",
            "Authorization: Bearer obrigatório no webhook de rotina.",
            false,
        ));
    };

    // Resposta uniforme 404 (sem oráculo) se o token não é válido ou não pertence ao {id}/{slug}.
    let nao_encontrado = || {
        Ok((
            StatusCode::NOT_FOUND,
            axum::Json(json!({ "erro": "Gatilho não encontrado." })),
        )
            .into_response())
    };
    let id_limpo = id.trim();
    if id_limpo.is_empty() || !token_webhook_valido(token) {
        return nao_encontrado();
    }
    let hash = hash_token_webhook(token);
    let row = sqlx::query(
        "SELECT id, slug, webhook_hash FROM rotinas_so WHERE webhook_hash = ?1 LIMIT 1",
    )
    .bind(&hash)
    .fetch_optional(st.nucleo.pool_nucleo())
    .await
    .map_err(|e| {
        recusa_para_erro(nucleo_fundacao::Recusa::erro_interno(format!(
            "Falha ao validar dono do webhook: {e}"
        )))
    })?;
    let Some(row) = row else {
        return nao_encontrado();
    };
    let hash_db: String = row.try_get("webhook_hash").unwrap_or_default();
    let row_id: i64 = row.try_get("id").unwrap_or(0);
    let row_slug: String = row.try_get("slug").unwrap_or_default();
    let bate_hash = comparar_hex_constante(&hash_db, &hash);
    let bate_id = (row_id > 0 && id_limpo == row_id.to_string())
        || (!row_slug.is_empty() && id_limpo == row_slug);
    if !bate_hash || !bate_id {
        return nao_encontrado();
    }

    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json");
    let resp = st
        .nucleo
        .rotinas_so
        .webhook_publico("POST", "/gatilho", auth, content_type, &corpo, agora_ms())
        .await;
    let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    Ok((status, axum::Json(resp.corpo)).into_response())
}

// ------------------------------------------------------------ Agendados ações extras + Rotinas SO extras

async fn post_mandar_agendado(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_tela_com_login("Disparar agendado imediatamente")?;
    autorizar_objeto(&st, &ch, ObjetoOrq::Agendado, id, true).await?;
    let p = ch.como_pessoa_agenda();
    let t = agora_ms();
    let res = st
        .nucleo
        .agendados
        .mandar_agendado(
            &p,
            id,
            OpcoesMandarAgendado {
                agora: true,
                so_pessoa: true,
                forcar: true,
            },
            t,
        )
        .await
        .map_err(recusa_para_erro)?;
    let saida = match res {
        ResultadoMandarAgendado::Caixa { item, de_agente } => {
            json!({ "ok": true, "via": "caixa", "item_id": item, "de_agente": de_agente })
        }
        ResultadoMandarAgendado::Abrir { .. } => {
            // M7 (G8): devolve de 'mandando' para 'armado' (limpando teste) ou 'agendado' enquanto não houver executor ACP conectado.
            let _ = st.nucleo.agendados.agendado_voltou(&p, id, t).await;
            return Err(ErroApi::novo(
                501,
                "recurso.nao_implementado",
                "Disparo imediato de agendado vinculado a conversa aguarda ligação com o executor ACP; o agendado foi mantido intacto.",
                false,
            ));
        }
    };
    ok_json(saida)
}

async fn post_cancelar_agendado(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_tela_com_login("Cancelar agendado")?;
    autorizar_objeto(&st, &ch, ObjetoOrq::Agendado, id, true).await?;
    st.nucleo
        .agendados
        .cancelar_agendado(&ch.como_pessoa_agenda(), id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true }))
}

async fn patch_rotina_so(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Editar rotina do SO")?;
    autorizar_objeto(&st, &ch, ObjetoOrq::Rotina, id, true).await?;
    let ent: EntradaEditarRotina = parsear_json(&corpo)?;
    // A conversa nova ligada à rotina também tem de ser de área onde a pessoa escreve.
    if let Some(Some(cid)) = ent.conversa_id {
        autorizar_objeto(&st, &ch, ObjetoOrq::Conversa, cid, true).await?;
    }
    let (soltou_conversa, pendencias) = st
        .nucleo
        .rotinas_so
        .editar(&ch.como_pessoa_agenda(), id, &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({
        "ok": true,
        "soltou_conversa": soltou_conversa,
        "pendencias": pendencias,
    }))
}

#[derive(Deserialize)]
struct CorpoAlternarRotina {
    #[serde(default)]
    ligada: Option<bool>,
}

async fn post_alternar_rotina_so(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_tela_com_login("Ligar ou pausar rotina")?;
    autorizar_objeto(&st, &ch, ObjetoOrq::Rotina, id, true).await?;
    let ent: CorpoAlternarRotina = if corpo.is_empty() {
        CorpoAlternarRotina { ligada: None }
    } else {
        parsear_json(&corpo)?
    };
    let (ligada, proxima_em) = st
        .nucleo
        .rotinas_so
        .alternar(&ch.como_pessoa_agenda(), id, ent.ligada, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "ligada": ligada, "proxima_em": proxima_em }))
}

async fn post_rodar_rotina_so(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_tela_com_login("Disparar rotina manualmente")?;
    autorizar_objeto(&st, &ch, ObjetoOrq::Rotina, id, true).await?;
    let res = st
        .nucleo
        .rotinas_so
        .disparar_manual(&ch.como_pessoa_agenda(), id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({
        "ok": true,
        "chave": res.chave,
        "via": res.via,
        "tarefa_id": res.tarefa_id,
        "no_slug": res.no_slug,
    }))
}

async fn post_gerar_webhook_rotina_so(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Gerar ou rotacionar webhook da rotina")?;
    autorizar_objeto(&st, &ch, ObjetoOrq::Rotina, id, true).await?;
    let token = Zeroizing::new(
        st.nucleo
            .rotinas_so
            .gerar_webhook(&ch.como_pessoa_agenda(), id, agora_ms())
            .await
            .map_err(recusa_para_erro)?,
    );
    let url_relativa = format!("/api/orq/webhooks/rotinas/{id}");
    let base = base_url_webhook_publica();
    ok_json(json!({
        "ok": true,
        "token": token.as_str(),
        "url_relativa": url_relativa,
        "base_url_publica": base,
    }))
}

async fn delete_tirar_webhook_rotina_so(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Remover webhook da rotina")?;
    autorizar_objeto(&st, &ch, ObjetoOrq::Rotina, id, true).await?;
    st.nucleo
        .rotinas_so
        .tirar_webhook(&ch.como_pessoa_agenda(), id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true }))
}

async fn get_execucoes_rotina_so(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let lim = q
        .get("limite")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(25)
        .clamp(1, 50);
    autorizar_objeto(&st, &ch, ObjetoOrq::Rotina, id, false).await?;
    let execucoes = st
        .nucleo
        .rotinas_so
        .listar_execucoes(&ch.email, id, lim)
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "execucoes": execucoes }))
}

// ------------------------------------------------------------ Fontes de Webhook, Eventos Externos e Regras Fan-out

/// Z9 (F1): chave de IP das taxas dos webhooks e eventos externos legados. O IP vem de
/// `seguranca::ip_do_cliente` (proxy só se estiver em `[cadernos.ip_cliente]`; senão, o do
/// soquete) e a chave é a de `seguranca::chave_ip` (IPv6 por `/64`), a mesma da rota
/// `/api/v1/webhooks/{slug}`. O helper que confiava em `cf-connecting-ip`/`x-real-ip` de
/// qualquer par privado saiu.
fn extrair_ip_origem_publico(st: &EstadoOrq, par: &Par, headers: &HeaderMap) -> String {
    crate::seguranca::chave_ip(crate::seguranca::ip_do_cliente(&st.srv, par, headers))
}

fn base_url_webhook_publica() -> String {
    std::env::var("ORQ_WEBHOOK_BASE_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_owned())
        .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
        .unwrap_or_default()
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

async fn get_webhook_fontes(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    // R2 G N-03: leitura do que é da empresa pede ao menos uma área ativa.
    exigir_alguma_area(&st, &ch, false).await?;
    let fontes = st
        .nucleo
        .gatilhos
        .listar_fontes(&ch.email)
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({
        "ok": true,
        "fontes": fontes,
        "base_url_publica": base_url_webhook_publica(),
    }))
}

async fn post_criar_webhook_fonte(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Criar fonte de webhook")?;
    let ent: EntradaCriarFonteWebhook = parsear_json(&corpo)?;
    let (fonte, segredo) = st
        .nucleo
        .gatilhos
        .criar_fonte(&ch.como_pessoa_agenda(), &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    criado_json(json!({
        "ok": true,
        "fonte": fonte,
        "segredo": segredo.as_str(),
    }))
}

async fn patch_webhook_fonte(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Editar fonte de webhook")?;
    let ent: EntradaEditarFonteWebhook = parsear_json(&corpo)?;
    let fonte = st
        .nucleo
        .gatilhos
        .editar_fonte(&ch.como_pessoa_agenda(), id, &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "fonte": fonte }))
}

#[derive(Deserialize)]
struct CorpoRotacionarFonte {
    #[serde(default)]
    segredo_manual: Option<String>,
}

async fn post_rotacionar_webhook_fonte(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Rotacionar segredo de fonte de webhook")?;
    let ent: CorpoRotacionarFonte = if corpo.is_empty() {
        CorpoRotacionarFonte {
            segredo_manual: None,
        }
    } else {
        parsear_json(&corpo)?
    };
    let (fonte, segredo) = st
        .nucleo
        .gatilhos
        .rotacionar_segredo_fonte(
            &ch.como_pessoa_agenda(),
            id,
            ent.segredo_manual.as_deref(),
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({
        "ok": true,
        "fonte": fonte,
        "segredo": segredo.as_str(),
    }))
}

async fn delete_webhook_fonte(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Apagar fonte de webhook")?;
    st.nucleo
        .gatilhos
        .apagar_fonte(&ch.como_pessoa_agenda(), id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true }))
}

async fn post_webhook_fonte_publico(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(slug): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    if crate::autenticacao::parametro_proibido(uri.query()) {
        return Err(ErroApi::novo(
            401,
            "acesso.nao_autenticado",
            crate::autenticacao::TOKEN_NA_URL,
            false,
        ));
    }
    let ip = extrair_ip_origem_publico(&st, &par, &headers);
    let mapa = cabecalhos_para_mapa(&headers);
    let resp = st
        .nucleo
        .gatilhos
        .receber_webhook_fonte(Some(&slug), None, &ip, &mapa, &corpo, agora_ms())
        .await;
    let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    Ok((status, axum::Json(resp.corpo)).into_response())
}

async fn post_webhook_gatilho_token(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(token): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    if crate::autenticacao::parametro_proibido(uri.query()) {
        return Err(ErroApi::novo(
            401,
            "acesso.nao_autenticado",
            crate::autenticacao::TOKEN_NA_URL,
            false,
        ));
    }
    let ip = extrair_ip_origem_publico(&st, &par, &headers);
    let mapa = cabecalhos_para_mapa(&headers);
    let resp = st
        .nucleo
        .gatilhos
        .receber_webhook_fonte(None, Some(&token), &ip, &mapa, &corpo, agora_ms())
        .await;
    let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    Ok((status, axum::Json(resp.corpo)).into_response())
}

async fn get_webhook_entregas(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    // R2 G N-03: leitura do que é da empresa pede ao menos uma área ativa.
    exigir_alguma_area(&st, &ch, false).await?;
    let limite = q
        .get("limite")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(50)
        .clamp(1, 200);
    let entregas = st
        .nucleo
        .gatilhos
        .listar_entregas(&ch.email, limite)
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "entregas": entregas }))
}

async fn post_reenviar_entrega(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Reenviar entrega de webhook")?;
    let res = st
        .nucleo
        .gatilhos
        .reenviar_entrega(&ch.como_pessoa_agenda(), id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(res)
}

async fn get_eventos(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    // R2 G N-03: leitura do que é da empresa pede ao menos uma área ativa.
    exigir_alguma_area(&st, &ch, false).await?;
    let limite = q
        .get("limite")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(50)
        .clamp(1, 200);
    let recentes = st
        .nucleo
        .eventos
        .listar_recentes(&ch.email, limite)
        .await
        .map_err(recusa_para_erro)?;
    let resumo = st
        .nucleo
        .eventos
        .resumo(&ch.email)
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({
        "ok": true,
        "catalogo": CATALOGO_EVENTOS,
        "eventos": recentes,
        "recentes": recentes,
        "resumo": resumo,
    }))
}

#[derive(Deserialize)]
struct CorpoEventoExterno {
    evento: String,
    #[serde(default)]
    dados: serde_json::Value,
    #[serde(default)]
    chave_idempotencia: Option<String>,
}

async fn post_evento_externo(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    if crate::autenticacao::parametro_proibido(uri.query()) {
        return Err(ErroApi::novo(
            401,
            "acesso.nao_autenticado",
            crate::autenticacao::TOKEN_NA_URL,
            false,
        ));
    }
    if corpo.len() > nucleo_agenda::gatilhos::WEBHOOK_FONTE_MAX_CORPO {
        return Err(ErroApi::novo(
            413,
            "pedido.grande_demais",
            "Corpo do evento excede 64 KiB.",
            false,
        ));
    }
    let ent: CorpoEventoExterno = parsear_json(&corpo)?;
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let ip = extrair_ip_origem_publico(&st, &par, &headers);
    let chave_idemp = ent
        .chave_idempotencia
        .as_deref()
        .or_else(|| headers.get("idempotency-key").and_then(|v| v.to_str().ok()));
    let res = st
        .nucleo
        .gatilhos
        .ingerir_evento_externo_por_chave(
            auth,
            &ip,
            &ent.evento,
            &ent.dados,
            chave_idemp,
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    let status = if res.get("situacao").and_then(|v| v.as_str()) == Some("duplicado") {
        StatusCode::OK
    } else {
        StatusCode::ACCEPTED
    };
    Ok((status, axum::Json(res)).into_response())
}

async fn post_simular_evento(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Simular evento")?;
    let ent: EntradaSimularEvento = parsear_json(&corpo)?;
    let res = st
        .nucleo
        .gatilhos
        .simular_evento(&ch.como_pessoa_agenda(), &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "resultado": res }))
}

async fn get_eventos_chaves(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    // R2 G N-03: leitura do que é da empresa pede ao menos uma área ativa.
    exigir_alguma_area(&st, &ch, false).await?;
    let chaves = st
        .nucleo
        .gatilhos
        .listar_chaves_eventos(&ch.email)
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "chaves": chaves }))
}

async fn post_criar_evento_chave(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Criar chave de API de eventos")?;
    let ent: EntradaCriarChaveEvento = parsear_json(&corpo)?;
    let (chave, token) = st
        .nucleo
        .gatilhos
        .criar_chave_evento(&ch.como_pessoa_agenda(), &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    criado_json(json!({
        "ok": true,
        "chave": chave,
        "token": token.as_str(),
    }))
}

async fn delete_evento_chave(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Revogar chave de eventos")?;
    st.nucleo
        .gatilhos
        .revogar_chave_evento(&ch.como_pessoa_agenda(), id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true }))
}

async fn get_gatilho_regras(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    // R2 G N-03: leitura do que é da empresa pede ao menos uma área ativa.
    exigir_alguma_area(&st, &ch, false).await?;
    let regras = st
        .nucleo
        .gatilhos
        .listar_regras(&ch.email)
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "regras": regras }))
}

async fn post_criar_gatilho_regra(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Criar regra de gatilho")?;
    let ent: EntradaCriarRegraGatilho = parsear_json(&corpo)?;
    let regra = st
        .nucleo
        .gatilhos
        .criar_regra(&ch.como_pessoa_agenda(), &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    criado_json(json!({ "ok": true, "regra": regra }))
}

async fn patch_gatilho_regra(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Editar regra de gatilho")?;
    let ent: EntradaEditarRegraGatilho = parsear_json(&corpo)?;
    let regra = st
        .nucleo
        .gatilhos
        .editar_regra(&ch.como_pessoa_agenda(), id, &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "regra": regra }))
}

async fn delete_gatilho_regra(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Apagar regra de gatilho")?;
    st.nucleo
        .gatilhos
        .apagar_regra(&ch.como_pessoa_agenda(), id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true }))
}

// ------------------------------------------------------------ Equipe + Memórias

async fn get_equipe(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, false).await?;
    let sem_memorias = q
        .get("sem_memorias")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let ac = ch.chamador_area(&st).await?;
    let estado = st
        .nucleo
        .equipe
        .estado_empresa_na_area(
            &ac,
            &ch.email,
            &OpcoesAgentes::default(),
            sem_memorias,
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    let mut estado_val = serde_json::to_value(estado)
        .map_err(|e| ErroApi::interno(&format!("serializar estado equipe: {e}")))?;
    let versoes_disp = crate::modelos_descoberta::listar_versoes_disponiveis_cache(&st.srv).await;
    if let Some(obj) = estado_val.as_object_mut() {
        obj.insert(
            "versoesDisponiveis".to_owned(),
            serde_json::to_value(versoes_disp).unwrap_or_else(|_| json!([])),
        );
    }
    ok_json(estado_val)
}

async fn post_equipe_configurar(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Configurar a empresa")?;
    let ent: EntradaConfigEmpresa = parsear_json(&corpo)?;
    let cfg = st
        .nucleo
        .equipe
        .configurar_empresa(&ch.como_pessoa_equipe(), &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(cfg)
}

async fn post_equipe_startup(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Salvar startup")?;
    let ent: EntradaStartup = parsear_json(&corpo)?;
    conferir_area_da_startup(&st, &ch, &ent).await?;
    let stp = st
        .nucleo
        .equipe
        .salvar_startup(&ch.como_pessoa_equipe(), &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    criado_json(stp)
}

async fn post_equipe_setor(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Salvar setor")?;
    let ent: EntradaSetor = parsear_json(&corpo)?;
    let setor = st
        .nucleo
        .equipe
        .salvar_setor(&ch.como_pessoa_equipe(), &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    criado_json(setor)
}

async fn post_equipe_funcionario(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Salvar funcionário")?;
    let ent: EntradaFuncionario = parsear_json(&corpo)?;
    let func = st
        .nucleo
        .equipe
        .salvar_funcionario(
            &ch.como_pessoa_equipe(),
            &ent,
            &OpcoesAgentes::default(),
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    avisar_funcionario_salvo(&st, &ch, func.id, &func.slug).await;
    criado_json(func)
}

/// : a ficha do funcionário mudou (aparência, cargo, papel…): as telas que desenham o
/// personagem nas sessões redesenham. Mesmo canal das outras mudanças da tela
/// (`orq.atualizado` na área ativa de quem salvou, para todos os membros dela).
async fn avisar_funcionario_salvo(st: &EstadoOrq, ch: &ChamadorOrq, id: i64, slug: &str) {
    let area = area_do_evento(st, ch).await;
    st.nucleo.emitir_aviso_orq(
        "funcionario.salvo",
        &area,
        None,
        json!({ "id": id, "slug": slug }),
    );
}

async fn get_memorias(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, false).await?;
    let filtro = FiltroBuscaMemoria {
        consulta: q.get("consulta").cloned().unwrap_or_default(),
        escopo: q.get("escopo").cloned().unwrap_or_default(),
        escopo_id: q.get("escopo_id").cloned().unwrap_or_default(),
        incluir_disputas: q
            .get("incluir_disputas")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true")),
        limite: q
            .get("limite")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(20)
            .clamp(1, 100),
    };
    // A-3b: só as áreas que a conta lê, recortadas antes do `LIMIT` (sem contagem de fora).
    let ac = ch.chamador_area(&st).await?;
    let lista = st
        .nucleo
        .memorias
        .buscar_na_area(&ac, None, &filtro)
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "memorias": lista }))
}

#[derive(Deserialize)]
struct CorpoSalvarMemoria {
    #[serde(default)]
    escopo: String,
    #[serde(default)]
    escopo_id: String,
    #[serde(default)]
    tipo: String,
    #[serde(default)]
    titulo: String,
    #[serde(default)]
    conteudo: String,
    #[serde(default)]
    confianca: Option<String>,
    #[serde(default)]
    quote_humano: String,
}

async fn post_memorias(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, true).await?;
    let raw: CorpoSalvarMemoria = parsear_json(&corpo)?;
    let ent = EntradaSalvarMemoria {
        escopo: raw.escopo,
        escopo_id: raw.escopo_id,
        tipo: raw.tipo,
        titulo: raw.titulo,
        conteudo: raw.conteudo,
        confianca: raw.confianca,
        quote_humano: raw.quote_humano,
    };
    // A-3b: grava na área ativa da pessoa; o domínio confere escrita nela.
    let ac = ch.chamador_area(&st).await?;
    let area = area_do_evento(&st, &ch).await;
    let res = st
        .nucleo
        .memorias
        .salvar_na_area(&ac, &area, &ch.email, &ch.via, &ent, None, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    criado_json(res)
}

/// `DELETE` desativa (`ativa: false`) pelo próprio domínio, que anota na trilha:
/// apagar a linha deixaria conversas, rotinas e conectores apontando pro nada.
async fn delete_equipe_startup(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Desativar startup")?;
    let t = agora_ms();
    let estado = st
        .nucleo
        .equipe
        .estado_empresa(&ch.email, &OpcoesAgentes::default(), true, t)
        .await
        .map_err(recusa_para_erro)?;
    let Some(atual) = estado.startups.into_iter().find(|x| x.id == id) else {
        return Err(ErroApi::novo(
            404,
            "recurso.nao_encontrado",
            "Startup não encontrada.",
            false,
        ));
    };
    let ent = EntradaStartup {
        id: Some(atual.id),
        slug: atual.slug,
        nome: atual.nome,
        descricao: atual.descricao,
        area_trabalho: atual.area_trabalho,
        cwd_padrao: atual.cwd_padrao,
        repos: atual.repos,
        cor: Some(atual.cor),
        regras: atual.regras,
        subida_auto: atual.subida_auto,
        ativa: Some(false),
    };
    let salva = st
        .nucleo
        .equipe
        .salvar_startup(&ch.como_pessoa_equipe(), &ent, t)
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "id": id, "ativa": salva.ativa }))
}

async fn delete_equipe_setor(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Desativar setor")?;
    let ent = EntradaSetor {
        id: Some(id),
        ativo: Some(false),
        ..EntradaSetor::default()
    };
    let salvo = st
        .nucleo
        .equipe
        .salvar_setor(&ch.como_pessoa_equipe(), &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "id": id, "ativo": salvo.ativo }))
}

async fn delete_equipe_funcionario(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Desativar funcionário")?;
    let ent = EntradaFuncionario {
        id: Some(id),
        ativo: Some(false),
        ..EntradaFuncionario::default()
    };
    let salvo = st
        .nucleo
        .equipe
        .salvar_funcionario(
            &ch.como_pessoa_equipe(),
            &ent,
            &OpcoesAgentes::default(),
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    avisar_funcionario_salvo(&st, &ch, salvo.id, &salvo.slug).await;
    ok_json(json!({ "ok": true, "id": id, "ativo": salvo.ativo }))
}

async fn get_equipe_trocas(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, false).await?;
    let estado_filtro = q
        .get("estado")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let limite = q
        .get("limite")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(50)
        .clamp(1, 200);
    let rows = sqlx::query(
        "SELECT id, tipo, origem_conversa_id, origem_funcionario_id, destino_funcionario_id, \
                destino_conversa_id, entrega_id, rodada, assunto, mensagem, estado, parecer, \
                resposta, criado_em \
         FROM trocas \
         WHERE email = ?1 AND (?2 IS NULL OR estado = ?2) \
         ORDER BY id DESC LIMIT ?3",
    )
    .bind(&ch.email)
    .bind(&estado_filtro)
    .bind(limite)
    .fetch_all(st.nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("listar trocas: {e}")))?;
    let mut trocas = Vec::with_capacity(rows.len());
    for r in rows {
        trocas.push(json!({
            "id": r.try_get::<i64, _>("id").unwrap_or(0),
            "tipo": r.try_get::<String, _>("tipo").unwrap_or_default(),
            "origem_conversa_id": r.try_get::<Option<i64>, _>("origem_conversa_id").ok().flatten(),
            "origem_funcionario_id": r.try_get::<Option<i64>, _>("origem_funcionario_id").ok().flatten(),
            "destino_funcionario_id": r.try_get::<i64, _>("destino_funcionario_id").unwrap_or(0),
            "destino_conversa_id": r.try_get::<Option<i64>, _>("destino_conversa_id").ok().flatten(),
            "entrega_id": r.try_get::<Option<i64>, _>("entrega_id").ok().flatten(),
            "rodada": r.try_get::<i64, _>("rodada").unwrap_or(1),
            "assunto": r.try_get::<String, _>("assunto").unwrap_or_default(),
            "mensagem": r.try_get::<String, _>("mensagem").unwrap_or_default(),
            "estado": r.try_get::<String, _>("estado").unwrap_or_default(),
            "parecer": r.try_get::<String, _>("parecer").unwrap_or_default(),
            "resposta": r.try_get::<String, _>("resposta").unwrap_or_default(),
            "criado_em": r.try_get::<i64, _>("criado_em").unwrap_or(0),
        }));
    }
    ok_json(json!({ "ok": true, "trocas": trocas }))
}

#[derive(Deserialize)]
struct CorpoBenchmark {
    especialidade: String,
    #[serde(default)]
    acao: Option<String>,
    #[serde(default)]
    restaurar: bool,
    #[serde(default)]
    harness: Option<String>,
    #[serde(default)]
    modelo: Option<String>,
    #[serde(default)]
    esforco: Option<String>,
    #[serde(default)]
    esforco_economico: Option<String>,
    #[serde(default)]
    promover: bool,
    #[serde(default)]
    nome: Option<String>,
}

async fn put_equipe_benchmarks(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Atualizar benchmarks da equipe")?;
    let raw: CorpoBenchmark = parsear_json(&corpo)?;
    let p = ch.como_pessoa_equipe();
    let t = agora_ms();
    let res = match raw.acao.as_deref() {
        Some("aceitar" | "promover") => st
            .nucleo
            .equipe
            .resolver_proposta_benchmark(&p, &raw.especialidade, true, t)
            .await
            .map_err(recusa_para_erro)?,
        Some("recusar") => st
            .nucleo
            .equipe
            .resolver_proposta_benchmark(&p, &raw.especialidade, false, t)
            .await
            .map_err(recusa_para_erro)?,
        Some(outra) if !outra.trim().is_empty() => {
            return Err(ErroApi::invalido(
                "acao inválida (use aceitar, promover ou recusar; sem acao, define à mão).",
            ));
        }
        _ => {
            let ent = EntradaBenchmarkManual {
                restaurar: raw.restaurar,
                harness: raw.harness,
                modelo: raw.modelo,
                esforco: raw.esforco,
                esforco_economico: raw.esforco_economico,
                promover: raw.promover,
                nome: raw.nome,
            };
            st.nucleo
                .equipe
                .definir_benchmark_manual(
                    &p,
                    &raw.especialidade,
                    &ent,
                    &OpcoesAgentes::default(),
                    t,
                )
                .await
                .map_err(recusa_para_erro)?
        }
    };
    ok_json(json!({ "ok": true, "especialidade": raw.especialidade, "benchmark": res }))
}

async fn post_equipe_benchmarks_sync(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Sincronizar benchmarks da equipe")?;
    let p = ch.como_pessoa_equipe();
    let (res, radar, novos_bm) = crate::benchmarks_sync::buscar_e_sincronizar_benchmarks_com_radar(
        &st.srv,
        &st.nucleo,
        &p,
        agora_ms(),
        true,
    )
    .await?;
    ok_json(json!({
        "ok": true,
        "boardsConsultados": res.boards_consultados,
        "boardsComSucesso": res.boards_com_sucesso,
        "linhasLidasKaggle": res.linhas_lidas_kaggle,
        "modelosAaLidos": res.modelos_aa_lidos,
        "mapeados": res.mapeados,
        "propostas": res.propostas,
        "aplicadas": res.aplicadas,
        "mudancas": res.mudancas,
        "versoesDisponiveis": radar.disponiveis,
        "modelosNovosBenchmarks": novos_bm,
    }))
}

#[derive(Deserialize)]
struct CorpoPatchMemoria {
    #[serde(default)]
    titulo: Option<String>,
    #[serde(default)]
    conteudo: Option<String>,
    #[serde(default)]
    tipo: Option<String>,
    #[serde(default)]
    confianca: Option<String>,
    #[serde(default)]
    estado: Option<String>,
}

/// Estados que a tela põe à mão. `em_disputa` e `substituida` só mudam pela
/// resolução da disputa (`resolver_disputa`), que também cuida de `conflita_com`.
const ESTADOS_MEMORIA_TELA: &[&str] = &["ativa", "arquivada"];

fn campo_memoria<'r, T>(row: &'r sqlx::sqlite::SqliteRow, nome: &str) -> Result<T, ErroApi>
where
    T: sqlx::Decode<'r, sqlx::Sqlite> + sqlx::Type<sqlx::Sqlite>,
{
    row.try_get(nome)
        .map_err(|e| ErroApi::interno(&format!("ler memorias.{nome}: {e}")))
}

/// A-3b: a memória `id` é de uma área que a conta lê (e grava, com `escrita`). Fora dela responde
/// igual a memória inexistente (404, sem oráculo); só leitura na área dela, 403.
async fn exigir_memoria_na_area(
    st: &EstadoOrq,
    ch: &ChamadorOrq,
    id: i64,
    escrita: bool,
) -> Result<(), ErroApi> {
    let ac = ch.chamador_area(st).await?;
    let area: Option<Option<String>> =
        sqlx::query_scalar("SELECT area_id FROM memorias WHERE id = ?1")
            .bind(id)
            .fetch_optional(st.nucleo.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("ler área da memória: {e}")))?;
    let Some(area) = area else {
        return Err(ErroApi::novo(
            404,
            "recurso.nao_encontrado",
            "Memória não encontrada.",
            false,
        ));
    };
    autorizar_objeto_pool(
        st.nucleo.pool_nucleo(),
        &ac,
        area.as_deref(),
        escrita,
        "Memória não encontrada.",
    )
    .await
    .map_err(recusa_para_erro)
}

/// Lê a memória sem somar uso: `ServicoMemorias::abrir` conta `usos`, que é a conta
/// dos agentes, e quem edita pela tela não está usando a memória.
async fn ler_memoria_sem_uso(st: &EstadoOrq, id: i64) -> Result<Memoria, ErroApi> {
    let row = sqlx::query(
        "SELECT id, escopo, escopo_id, tipo, titulo, conteudo, confianca, estado, conflita_com, \
                fonte_conversa_id, quote_humano, usos, acertos, criado_em, atualizado_em \
         FROM memorias WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(st.nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("ler memoria: {e}")))?
    .ok_or_else(|| {
        ErroApi::novo(
            404,
            "recurso.nao_encontrado",
            "Memória não encontrada.",
            false,
        )
    })?;
    Ok(Memoria {
        id: campo_memoria(&row, "id")?,
        escopo: campo_memoria(&row, "escopo")?,
        escopo_id: campo_memoria(&row, "escopo_id")?,
        tipo: campo_memoria(&row, "tipo")?,
        titulo: campo_memoria(&row, "titulo")?,
        conteudo: campo_memoria(&row, "conteudo")?,
        confianca: campo_memoria(&row, "confianca")?,
        estado: campo_memoria(&row, "estado")?,
        conflita_com: campo_memoria(&row, "conflita_com")?,
        fonte_conversa_id: campo_memoria(&row, "fonte_conversa_id")?,
        quote_humano: campo_memoria(&row, "quote_humano")?,
        usos: campo_memoria(&row, "usos")?,
        acertos: campo_memoria(&row, "acertos")?,
        criado_em: campo_memoria(&row, "criado_em")?,
        atualizado_em: campo_memoria(&row, "atualizado_em")?,
    })
}

fn texto_ou(novo: Option<String>, atual: &str) -> String {
    novo.map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| atual.to_owned())
}

async fn patch_memoria(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, true).await?;
    ch.exigir_tela_com_login("Editar memória")?;
    let ent: CorpoPatchMemoria = parsear_json(&corpo)?;
    exigir_memoria_na_area(&st, &ch, id, true).await?;
    let atual = ler_memoria_sem_uso(&st, id).await?;
    let titulo = texto_ou(ent.titulo, &atual.titulo);
    let conteudo = texto_ou(ent.conteudo, &atual.conteudo);
    let tipo = texto_ou(ent.tipo, &atual.tipo);
    let confianca = texto_ou(ent.confianca, &atual.confianca);
    let estado = texto_ou(ent.estado, &atual.estado);
    // Os mesmos tetos de `validar_entrada_memoria` no domínio.
    if !(2..=160).contains(&titulo.chars().count()) {
        return Err(ErroApi::invalido(
            "Título da memória deve ter entre 2 e 160 caracteres.",
        ));
    }
    if !(2..=4000).contains(&conteudo.chars().count()) {
        return Err(ErroApi::invalido(
            "Conteúdo da memória deve ter entre 2 e 4000 caracteres.",
        ));
    }
    if !TIPOS_MEMORIA.contains(&tipo.as_str()) {
        return Err(ErroApi::invalido("tipo de memória inválido."));
    }
    if !CONFIANCAS_MEMORIA.contains(&confianca.as_str()) {
        return Err(ErroApi::invalido("confianca de memória inválida."));
    }
    if estado != atual.estado
        && !(ESTADOS_MEMORIA_TELA.contains(&atual.estado.as_str())
            && ESTADOS_MEMORIA_TELA.contains(&estado.as_str()))
    {
        return Err(ErroApi::novo(
            409,
            "recurso.conflito",
            "Memória em disputa ou substituída só muda pela resolução da disputa.",
            false,
        ));
    }
    let agora = agora_ms();
    // Troca condicionada ao `atualizado_em` lido: duas edições ao mesmo tempo não se apagam.
    let res = sqlx::query(
        "UPDATE memorias SET titulo = ?1, conteudo = ?2, tipo = ?3, confianca = ?4, \
         estado = ?5, atualizado_em = ?6 WHERE id = ?7 AND atualizado_em = ?8",
    )
    .bind(&titulo)
    .bind(&conteudo)
    .bind(&tipo)
    .bind(&confianca)
    .bind(&estado)
    .bind(agora)
    .bind(id)
    .bind(atual.atualizado_em)
    .execute(st.nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("atualizar memoria: {e}")))?;
    if res.rows_affected() == 0 {
        return Err(ErroApi::novo(
            409,
            "recurso.conflito",
            "A memória mudou agora há pouco; recarregue antes de salvar.",
            false,
        ));
    }
    let atualizada = ler_memoria_sem_uso(&st, id).await?;
    sincronizar_fts_memoria(&st.nucleo.bancos.busca.pool, &atualizada)
        .await
        .map_err(recusa_para_erro)?;
    anotar_tela(
        &st,
        &ch,
        "memoria-editar",
        &id.to_string(),
        &atualizada.estado,
    )
    .await;
    ok_json(json!({ "ok": true, "memoria": atualizada }))
}

/// `DELETE` arquiva: o domínio nunca apaga memória (a disputa só arquiva ou
/// substitui), e uma linha apagada deixaria `conflita_com` apontando pro nada.
async fn delete_memoria(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, true).await?;
    ch.exigir_tela_com_login("Arquivar memória")?;
    exigir_memoria_na_area(&st, &ch, id, true).await?;
    let atual = ler_memoria_sem_uso(&st, id).await?;
    if atual.estado == "em_disputa" {
        return Err(ErroApi::novo(
            409,
            "recurso.conflito",
            "Memória em disputa: resolva a disputa (arquivar é uma das saídas).",
            false,
        ));
    }
    if atual.estado != "arquivada" {
        sqlx::query("UPDATE memorias SET estado = 'arquivada', atualizado_em = ?1 WHERE id = ?2")
            .bind(agora_ms())
            .bind(id)
            .execute(st.nucleo.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("arquivar memoria: {e}")))?;
        anotar_tela(&st, &ch, "memoria-arquivar", &id.to_string(), &atual.titulo).await;
    }
    remover_fts_memoria(&st.nucleo.bancos.busca.pool, id)
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "id": id, "estado": "arquivada" }))
}

#[derive(Deserialize)]
struct CorpoDisputaMemoria {
    acao: String,
}

async fn post_responder_disputa_memoria(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, true).await?;
    ch.exigir_tela_com_login("Resolver disputa de memória")?;
    let ent: CorpoDisputaMemoria = parsear_json(&corpo)?;
    // Apelidos curtos da tela, depois a lista do domínio (inclui `confirmar`).
    let acao_norm = match ent.acao.trim() {
        "aceitar" => "aceitar_nova",
        "manter" => "manter_antiga",
        outra => outra,
    };
    if !ACOES_DISPUTA.contains(&acao_norm) {
        return Err(ErroApi::invalido(
            "acao inválida (use aceitar_nova, manter_antiga, arquivar ou confirmar).",
        ));
    }
    let ac = ch.chamador_area(&st).await?;
    let mem = st
        .nucleo
        .equipe
        .resolver_disputa_memoria_na_area(&ac, &ch.como_pessoa_equipe(), id, acao_norm, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    let area_ativa = area_do_evento(&st, &ch).await;
    st.nucleo.emitir_aviso_orq(
        "memoria.disputa_resolvida",
        &area_ativa,
        Some(ch.email.clone()),
        json!({ "id": id, "acao": acao_norm }),
    );
    ok_json(json!({ "ok": true, "memoria": mem }))
}

// ------------------------------------------------------------ Drive / Tarefas / Escopo

async fn get_drive(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, false).await?;
    let pasta = q.get("pasta").map(String::as_str).unwrap_or("");
    let busca = q.get("busca").map(String::as_str).unwrap_or("");
    let lixeira = q
        .get("lixeira")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let ac = ch.chamador_area(&st).await?;
    let lista = st
        .nucleo
        .drive
        .listar_na_area(&ac, pasta, busca, lixeira)
        .await
        .map_err(recusa_para_erro)?;
    let areas_filtro: Option<Vec<String>> =
        match nucleo_arquivos_eventos::drive::areas_legiveis_pool(st.nucleo.pool_nucleo(), &ac)
            .await
        {
            Ok(nucleo_arquivos_eventos::drive::AreasLegiveis::Todas) => None,
            Ok(nucleo_arquivos_eventos::drive::AreasLegiveis::Lista(set)) => {
                Some(set.into_iter().collect())
            }
            Err(_) => Some(vec![area_do_evento(&st, &ch).await]),
        };
    let mut val = serde_json::to_value(&lista)
        .map_err(|e| ErroApi::interno(&format!("serializar lista do drive: {e}")))?;

    // Mapeia a área efetiva de cada arquivo listado (multi-área) para que o portal poste
    // ações de nuvem na área dona do arquivo, não apenas na área ativa.
    let area_padrao = st.nucleo.areas_srv.area_padrao().to_owned();
    let ids_listados: Vec<i64> = lista.arquivos.iter().map(|a| a.id).collect();
    let mut area_por_id: HashMap<i64, String> = HashMap::with_capacity(ids_listados.len());
    if !ids_listados.is_empty() {
        let mut qb =
            sqlx::QueryBuilder::new("SELECT id, area_id FROM drive_arquivos WHERE id IN (");
        let mut sep = qb.separated(", ");
        for did in &ids_listados {
            sep.push_bind(did);
        }
        qb.push(")");
        if let Ok(rows) = qb.build().fetch_all(st.nucleo.pool_nucleo()).await {
            for r in rows {
                if let Ok(did) = sqlx::Row::try_get::<i64, _>(&r, "id") {
                    let area_arq: Option<String> = sqlx::Row::try_get(&r, "area_id").ok().flatten();
                    let efetiva = area_arq
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| area_padrao.clone());
                    area_por_id.insert(did, efetiva);
                }
            }
        }
    }

    let selos = st
        .nucleo
        .nuvem_arquivos
        .selos_drive_das_areas(areas_filtro.as_deref())
        .await
        .unwrap_or_default();
    if let Some(arqs) = val.get_mut("arquivos").and_then(Value::as_array_mut) {
        for it in arqs {
            if let Some(did) = it.get("id").and_then(Value::as_i64)
                && let Some(obj) = it.as_object_mut()
            {
                if let Some(area_arq) = area_por_id.get(&did) {
                    obj.insert("area_id".to_owned(), json!(area_arq));
                }
                if let Some(selo) = selos.get(&did) {
                    obj.insert(
                        "somente_nuvem".to_owned(),
                        json!(
                            selo.estado_local
                                == nucleo_nuvem_arquivos::dominio::EstadoLocalVinculo::SomenteNuvem
                        ),
                    );
                    obj.insert(
                        "nuvem".to_owned(),
                        json!({
                            "vinculo_id": selo.vinculo_id,
                            "destino_id": selo.destino_id,
                            "destino_nome": selo.destino_nome,
                            "provedor": selo.provedor.as_str(),
                            "estado": selo.estado_local.as_str(),
                            "estado_local": selo.estado_local.as_str(),
                            "chave_remota": selo.chave_remota,
                            "sincronizado_em": selo.sincronizado_em,
                        }),
                    );
                }
            }
        }
    }
    if let Ok(uso_n) = st
        .nucleo
        .nuvem_arquivos
        .uso_nuvem_drive_das_areas(areas_filtro.as_deref())
        .await
        && let Some(uso_obj) = val.get_mut("uso").and_then(Value::as_object_mut)
    {
        uso_obj.insert(
            "nuvem_arquivos".to_owned(),
            json!(uso_n.somente_nuvem_arquivos),
        );
        uso_obj.insert("nuvem_bytes".to_owned(), json!(uso_n.somente_nuvem_bytes));
    }
    ok_json(val)
}

#[derive(Deserialize)]
struct CorpoDrivePasta {
    caminho: String,
}

async fn post_drive_pasta(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, true).await?;
    let ent: CorpoDrivePasta = parsear_json(&corpo)?;
    let ac = ch.chamador_area(&st).await?;
    let area = area_do_evento(&st, &ch).await;
    let res = st
        .nucleo
        .drive
        .criar_pasta_na_area(&ac, &area, &ch.como_quem_drive(), &ent.caminho, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    criado_json(res)
}

#[derive(Deserialize)]
struct CorpoDriveSalvar {
    caminho: String,
    conteudo: String,
    #[serde(default)]
    nota: String,
    #[serde(default)]
    base: Option<i64>,
}

async fn post_drive_salvar(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, true).await?;
    let ent: CorpoDriveSalvar = parsear_json(&corpo)?;
    let ac = ch.chamador_area(&st).await?;
    let area = area_do_evento(&st, &ch).await;
    let res = st
        .nucleo
        .drive
        .salvar_bytes_na_area(
            &ac,
            &area,
            &ch.como_quem_drive(),
            &ent.caminho,
            ent.conteudo.as_bytes(),
            &ent.nota,
            ent.base,
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    criado_json(res)
}

async fn delete_drive_arquivo(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, true).await?;
    let ac = ch.chamador_area(&st).await?;
    let res = st
        .nucleo
        .drive
        .apagar_na_area(&ac, &ch.como_quem_drive(), id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(res)
}

fn codificar_filename_rfc5987(nome: &str) -> String {
    let mut out = String::with_capacity(nome.len());
    for b in nome.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'-' | b'_') {
            out.push(*b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    if out.is_empty() {
        "arquivo".to_owned()
    } else {
        out
    }
}

/// Bytes do começo do arquivo lidos para conferir a assinatura do tipo.
const PREFIXO_ASSINATURA_DRIVE: usize = 1024;

/// Cabeçalhos de toda resposta de conteúdo do Drive (com ou sem corpo).
fn cabecalhos_conteudo_drive(
    h: &mut HeaderMap,
    tipo: &'static str,
    nome: &str,
    etag: Option<&str>,
) {
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(tipo));
    let disp = format!(
        "attachment; filename*=UTF-8''{}",
        codificar_filename_rfc5987(nome)
    );
    if let Ok(v) = HeaderValue::from_str(&disp) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    if let Some(e) = etag {
        h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        if let Ok(v) = HeaderValue::from_str(e) {
            h.insert(header::ETAG, v);
        }
    }
    // C-B7: nenhuma outra origem embute o conteúdo (nem por `<img>`, `<video>` ou `<script>`).
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
}

/// Autorização de toda leitura de conteúdo do Drive, **antes** de abrir arquivo ou olhar
/// cabeçalho condicional: pessoa autenticada, pedido da própria origem quando vem com cookie,
/// leitura na área do arquivo (alheio responde igual a inexistente) e arquivo fora da lixeira.
async fn autorizar_leitura_drive(
    st: &EstadoOrq,
    headers: &HeaderMap,
    uri: &Uri,
    metodo: &Method,
    par: &crate::seguranca::Par,
    id: i64,
) -> Result<
    (
        ChamadorOrq,
        nucleo_arquivos_eventos::drive::ChamadorArea,
        nucleo_arquivos_eventos::drive::DetalheArquivo,
    ),
    ErroApi,
> {
    let ch = autenticar_humano_resolvido(st, headers, uri.query(), metodo, par).await?;
    // C-B7 (R B-5, G M-01): com cookie, só pedido da própria origem (ou navegação direta)
    // leva o conteúdo; `<img src>` de um subdomínio irmão manda o cookie e leva 403.
    if matches!(
        crate::autenticacao::via(headers),
        crate::autenticacao::Via::Cookie
    ) {
        let site = headers
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !matches!(site, "same-origin" | "none") {
            return Err(ErroApi::novo(
                403,
                "acesso.origem_proibida",
                "Conteúdo do Drive com cookie exige Sec-Fetch-Site: same-origin ou none.",
                false,
            ));
        }
    }
    exigir_alguma_area(st, &ch, false).await?;
    let ac = ch.chamador_area(st).await?;
    let det = st
        .nucleo
        .drive
        .detalhe_na_area(&ac, &ch.email, id)
        .await
        .map_err(recusa_para_erro)?;
    // Na lixeira o arquivo saiu de `atual/`, e o caminho pode ser de outro arquivo agora.
    if det.arquivo.apagado_em.is_some_and(|t| t > 0) {
        return Err(ErroApi::novo(
            404,
            "recurso.nao_encontrado",
            "Arquivo na lixeira do Drive.",
            false,
        ));
    }
    Ok((ch, ac, det))
}

/// `GET/HEAD /api/orq/drive/arquivo/{id}/conteudo` (D3 do visualizador de mídia).
///
/// A versão atual sai **em fluxo** do descritor aberto (blocos de 64 KiB por `pread`, nunca o
/// arquivo inteiro na memória), com `Range` (`206`/`416`), `If-Range` forte, `If-None-Match` e
/// `ETag` forte. Sem `Range`, `200` com o arquivo todo, como antes. O `Content-Type` sai da lista
/// fechada de `arquivos::mime_conteudo_seguro` (extensão **e** assinatura); o resto é
/// `application/octet-stream`. Sempre `attachment`, `nosniff` e `CSP_CONTEUDO`. Autorização da
/// pessoa na área vem antes de abrir o arquivo e de olhar qualquer cabeçalho condicional.
async fn get_drive_arquivo_conteudo(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let (ch, ac, det) = autorizar_leitura_drive(&st, &headers, &uri, &metodo, &par, id).await?;
    let versao_pedida = match q.get("versao").map(|v| v.trim()).filter(|v| !v.is_empty()) {
        Some(v) => match v.parse::<i64>() {
            Ok(n) if n > 0 => Some(n),
            _ => return Err(ErroApi::invalido("versao inválida.")),
        },
        None => None,
    };
    let nome_arq = det
        .arquivo
        .caminho
        .rsplit('/')
        .next()
        .unwrap_or("arquivo")
        .to_owned();

    if let Some(v) = versao_pedida.filter(|v| *v != det.arquivo.versao) {
        // Versão antiga: o domínio é quem sabe onde ela mora (`versoes/<id>/<n>-<nome>`).
        if !eh_texto(&det.arquivo.tipo) {
            return Err(ErroApi::novo(
                409,
                "recurso.conflito",
                "Versão anterior de arquivo binário: restaure a versão para baixar.",
                false,
            ));
        }
        let tv = st
            .nucleo
            .drive
            .ler_texto_na_area(&ac, id, Some(v))
            .await
            .map_err(recusa_para_erro)?;
        if tv.cortado {
            return Err(ErroApi::novo(
                413,
                "recurso.grande_demais",
                "Arquivo grande demais para esta rota.",
                false,
            ));
        }
        let mut resp = (StatusCode::OK, tv.texto.into_bytes()).into_response();
        cabecalhos_conteudo_drive(
            resp.headers_mut(),
            "application/octet-stream",
            &nome_arq,
            None,
        );
        return Ok(resp);
    }

    let base_dir = st.nucleo.drive.raiz().to_path_buf();
    let caminho_disco = base_dir.join(&det.arquivo.caminho);
    let aberto =
        tokio::task::spawn_blocking(move || abrir_drive_pelo_descritor(&base_dir, &caminho_disco))
            .await
            .map_err(|e| ErroApi::interno(&format!("abrir drive: {e}")))?;
    let (arquivo, total, mtime_ns, prefixo) = match aberto {
        Ok(v) => v,
        Err(e) if e.status == 404 => {
            // Vínculo da versão atual no Drive é salvo com `drive_versao = NULL`; ao pedir
            // `?versao=<atual>`, tenta a versão exata e cai para `None` (atual).
            let vinc_opt = match versao_pedida {
                Some(v) if v == det.arquivo.versao => match st
                    .nucleo
                    .nuvem_arquivos
                    .obter_vinculo_drive(id, Some(v))
                    .await
                {
                    Ok(Some(vinc)) => Some(vinc),
                    _ => st
                        .nucleo
                        .nuvem_arquivos
                        .obter_vinculo_drive(id, None)
                        .await
                        .ok()
                        .flatten(),
                },
                outro => st
                    .nucleo
                    .nuvem_arquivos
                    .obter_vinculo_drive(id, outro)
                    .await
                    .ok()
                    .flatten(),
            };
            if let Some(vinc) = vinc_opt {
                let ator = ch.como_ator();
                return Ok(crate::nuvem_rotas::servir_conteudo_nuvem(
                    &st.srv,
                    &st.nucleo,
                    &ator.pessoa,
                    ator.admin(),
                    &headers,
                    metodo == Method::HEAD,
                    &vinc,
                )
                .await);
            }
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    let tipo = crate::arquivos::mime_conteudo_seguro(&nome_arq, &prefixo);
    // ETag forte: muda com a versão do Drive, o tamanho e a data de modificação do arquivo.
    let etag = format!("\"drv-{id}-{}-{total}-{mtime_ns}\"", det.arquivo.versao);

    if crate::arquivos::casa_if_none_match(&headers, &etag) {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        cabecalhos_conteudo_drive(resp.headers_mut(), tipo, &nome_arq, Some(&etag));
        return Ok(resp);
    }
    let range_cab = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
    let (status, ini, len, content_range) = match range_cab {
        Some(rc) if crate::arquivos::if_range_permite(&headers, &etag) => {
            match crate::arquivos::analisar_range(rc, total) {
                crate::arquivos::FaixaResultado::Insatisfazivel => {
                    // Erro em JSON (formato único S-44): o invólucro de `/api/orq` troca
                    // resposta de erro que não é JSON e levaria o `Content-Range` junto.
                    let mut resp = ErroApi::novo(
                        416,
                        "recurso.faixa_invalida",
                        "Faixa pedida fora do tamanho do arquivo.",
                        false,
                    )
                    .into_response();
                    if let Ok(v) = HeaderValue::from_str(&format!("bytes */{total}")) {
                        resp.headers_mut().insert(header::CONTENT_RANGE, v);
                    }
                    return Ok(resp);
                }
                crate::arquivos::FaixaResultado::Parcial { ini, fim } => (
                    StatusCode::PARTIAL_CONTENT,
                    ini,
                    fim - ini + 1,
                    Some(format!("bytes {ini}-{fim}/{total}")),
                ),
                crate::arquivos::FaixaResultado::Ignorar => (StatusCode::OK, 0, total, None),
            }
        }
        _ => (StatusCode::OK, 0, total, None),
    };

    let mut resp = if metodo == Method::HEAD || len == 0 {
        axum::response::Response::new(axum::body::Body::empty())
    } else {
        // Mesmos tetos de fluxo dos arquivos da área (PS-A11): 8 por pessoa e 48 no servidor.
        let chave_pessoa = format!("p:{}", ch.email);
        let Some(vaga_pessoa) = st
            .srv
            .streams_arquivos
            .pegar(&chave_pessoa, crate::arquivos::TETO_STREAMS_PESSOA)
        else {
            return Ok(crate::arquivos::erro_429(
                "Limite de streams simultâneos por pessoa atingido.",
                5,
            ));
        };
        let Some(vaga_global) = st
            .srv
            .streams_arquivos
            .pegar("__global__", crate::arquivos::TETO_STREAMS_GLOBAL)
        else {
            return Ok(crate::arquivos::erro_429(
                "Limite global de streams de arquivos atingido.",
                5,
            ));
        };
        axum::response::Response::new(axum::body::Body::from_stream(
            crate::arquivos::StreamArquivo::novo(arquivo, vaga_pessoa, vaga_global, ini, len),
        ))
    };
    *resp.status_mut() = status;
    cabecalhos_conteudo_drive(resp.headers_mut(), tipo, &nome_arq, Some(&etag));
    if let Some(cr) = content_range
        && let Ok(v) = HeaderValue::from_str(&cr)
    {
        resp.headers_mut().insert(header::CONTENT_RANGE, v);
    }
    resp.headers_mut()
        .insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    Ok(resp)
}

/// C-B7 (G M-01): abre o arquivo do Drive pelo descritor, sem a janela entre conferir e
/// abrir. Abre com `O_NOFOLLOW` (o último componente não pode ser link), confere no
/// `fstat` do próprio fd que é arquivo regular e, no Linux, que o caminho real do fd
/// (`/proc/self/fd/N`) fica dentro da raiz do Drive: trocar uma pasta do meio por link antes
/// do `open` cai fora da raiz e é recusado. Depois só se lê do fd.
///
/// Devolve o arquivo aberto, o tamanho, a data de modificação (ns) e o começo do conteúdo
/// (até [`PREFIXO_ASSINATURA_DRIVE`] bytes, para conferir a assinatura do tipo). Não lê o resto.
fn abrir_drive_pelo_descritor(
    base_dir: &std::path::Path,
    caminho: &std::path::Path,
) -> Result<(fs::File, u64, i128, Vec<u8>), ErroApi> {
    use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
    let nao_achado = || {
        ErroApi::novo(
            404,
            "recurso.nao_encontrado",
            "Conteúdo do arquivo não encontrado no Drive.",
            false,
        )
    };
    let invalido = || ErroApi::novo(403, "acesso.proibido", "Arquivo inválido no Drive.", false);
    let fora = || {
        ErroApi::novo(
            403,
            "acesso.proibido",
            "Caminho fora da raiz do Drive.",
            false,
        )
    };
    let base_canon = fs::canonicalize(base_dir).map_err(|e| ErroApi::interno(&e.to_string()))?;
    let arq = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(caminho)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                invalido()
            } else {
                nao_achado()
            }
        })?;
    let meta = arq.metadata().map_err(|_| nao_achado())?;
    if !meta.is_file() {
        return Err(invalido());
    }
    #[cfg(target_os = "linux")]
    let real = {
        use std::os::fd::AsRawFd;
        fs::read_link(format!("/proc/self/fd/{}", arq.as_raw_fd()))
            .map_err(|e| ErroApi::interno(&format!("conferir descritor do drive: {e}")))?
    };
    #[cfg(not(target_os = "linux"))]
    let real = fs::canonicalize(caminho).map_err(|_| nao_achado())?;
    if !real.starts_with(&base_canon) {
        return Err(fora());
    }
    let mut prefixo = vec![0u8; PREFIXO_ASSINATURA_DRIVE];
    let mut lido = 0usize;
    while lido < prefixo.len() {
        match arq.read_at(&mut prefixo[lido..], lido as u64) {
            Ok(0) => break,
            Ok(n) => lido += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(ErroApi::interno(&format!("ler drive: {e}"))),
        }
    }
    prefixo.truncate(lido);
    let mtime_ns = i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec());
    Ok((arq, meta.len(), mtime_ns, prefixo))
}

/// `GET /api/orq/drive/arquivo/{id}/texto?inicio=&limite=&etag=` (visualizador de mídia):
/// uma faixa de texto UTF-8 do arquivo atual, em JSON, sem carregar o resto. Padrão de 256 KiB
/// por faixa, teto de 1 MiB; corta no último fim de linha e nunca no meio de um caractere
/// (`arquivos::recortar_faixa_texto`). `etag` de outra leitura: `409` (o arquivo mudou).
async fn get_drive_arquivo_texto(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    use std::os::unix::fs::FileExt;
    let (ch, _ac, det) = autorizar_leitura_drive(&st, &headers, &uri, &metodo, &par, id).await?;
    let (inicio, limite) = crate::arquivos::ler_parametros_faixa_texto(
        q.get("inicio").map(String::as_str),
        q.get("limite").map(String::as_str),
    )
    .map_err(|()| crate::arquivos::erro_parametros_faixa_texto())?
    .unwrap_or((0, crate::arquivos::FAIXA_TEXTO_PADRAO));
    let base_dir = st.nucleo.drive.raiz().to_path_buf();
    let caminho_disco = base_dir.join(&det.arquivo.caminho);
    let lido_res = tokio::task::spawn_blocking(move || {
        let (arq, total, mtime_ns, _) = abrir_drive_pelo_descritor(&base_dir, &caminho_disco)?;
        if inicio > total {
            return Ok((total, mtime_ns, Vec::new()));
        }
        let mut buf = vec![0u8; limite];
        let mut lido = 0usize;
        while lido < limite {
            match arq.read_at(&mut buf[lido..], inicio.saturating_add(lido as u64)) {
                Ok(0) => break,
                Ok(n) => lido += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(ErroApi::interno(&format!("ler drive: {e}"))),
            }
        }
        buf.truncate(lido);
        Ok::<_, ErroApi>((total, mtime_ns, buf))
    })
    .await
    .map_err(|e| ErroApi::interno(&format!("ler texto do drive: {e}")))?;
    let (total, mtime_ns, bruto) = match lido_res {
        Ok(v) => v,
        Err(e) if e.status == 404 => {
            if let Ok(Some(vinc)) = st.nucleo.nuvem_arquivos.obter_vinculo_drive(id, None).await {
                let ator = ch.como_ator();
                return crate::nuvem_rotas::ler_texto_nuvem(
                    &st.nucleo,
                    &ator.pessoa,
                    ator.admin(),
                    &vinc,
                    inicio,
                    limite,
                    q.get("etag").map(String::as_str),
                )
                .await;
            }
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    let etag = format!("\"drv-{id}-{}-{total}-{mtime_ns}\"", det.arquivo.versao);
    if q.get("etag").is_some_and(|e| *e != etag) {
        return Err(ErroApi::novo(
            409,
            "arquivo.mudou",
            "O arquivo mudou desde a primeira faixa; recarregue do começo.",
            false,
        ));
    }
    let f = crate::arquivos::recortar_faixa_texto(&bruto, inicio, total)
        .map_err(|r| crate::arquivos::erro_faixa_texto(&r))?;
    ok_json(json!({
        "ok": true,
        "id": id,
        "versao": det.arquivo.versao,
        "etag": etag,
        "conteudo": f.conteudo,
        "inicio": f.inicio,
        "fim": f.fim,
        "total": total,
        "tem_mais": f.tem_mais,
        "linha_cortada": f.linha_cortada,
    }))
}

/// `GET /api/orq/drive/arquivo/{id}/miniatura?lado=256|1024` (visualizador de mídia): miniatura
/// de PNG, JPEG ou WebP do Drive, desenhada em subprocesso confinado (`arquivos_mini.rs`) e
/// guardada em cache por área + arquivo + `ETag`. Mesma autorização do `/conteudo`, antes de
/// abrir o arquivo, de consultar o cache e de olhar `If-None-Match`.
async fn get_drive_arquivo_miniatura(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let (ch, _ac, det) = autorizar_leitura_drive(&st, &headers, &uri, &metodo, &par, id).await?;
    let lado = crate::arquivos_mini::lado_da_query(q.get("lado").map(String::as_str))
        .ok_or_else(crate::arquivos_mini::erro_lado_invalido)?;
    let base_dir = st.nucleo.drive.raiz().to_path_buf();
    let caminho_disco = base_dir.join(&det.arquivo.caminho);
    let aberto =
        tokio::task::spawn_blocking(move || abrir_drive_pelo_descritor(&base_dir, &caminho_disco))
            .await
            .map_err(|e| ErroApi::interno(&format!("abrir drive: {e}")))?;
    let id_txt = id.to_string();
    // Dono do cache: a área do arquivo (quem não lê a área não passa da autorização acima).
    let dono = st
        .nucleo
        .drive
        .area_do_arquivo(id)
        .await
        .map_err(recusa_para_erro)?
        .unwrap_or_default();
    let (arquivo, total, mtime_ns, prefixo) = match aberto {
        Ok(v) => v,
        Err(e) if e.status == 404 => {
            if let Ok(Some(vinc)) = st.nucleo.nuvem_arquivos.obter_vinculo_drive(id, None).await {
                let ator = ch.como_ator();
                return crate::nuvem_rotas::servir_miniatura_nuvem(
                    &st.srv,
                    &st.nucleo,
                    &ator.pessoa,
                    ator.admin(),
                    &headers,
                    lado,
                    "drive",
                    &dono,
                    &id_txt,
                    &vinc,
                )
                .await;
            }
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    let etag = format!("\"drv-{id}-{}-{total}-{mtime_ns}\"", det.arquivo.versao);
    Ok(crate::arquivos_mini::responder_miniatura(
        &st.srv,
        &headers,
        lado,
        crate::arquivos_mini::OriginalMini {
            origem: "drive",
            dono: &dono,
            recurso: &id_txt,
            pessoa: &ch.email,
            etag_original: &etag,
            arquivo,
            tamanho: total,
            prefixo: &prefixo,
        },
    )
    .await)
}

async fn get_drive_arquivo_versoes(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, false).await?;
    let ac = ch.chamador_area(&st).await?;
    let det = st
        .nucleo
        .drive
        .detalhe_na_area(&ac, &ch.email, id)
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({
        "ok": true,
        "arquivo": det.arquivo,
        "versoes": det.versoes,
    }))
}

#[derive(Deserialize)]
struct CorpoDriveRestaurar {
    versao: i64,
    #[serde(default)]
    nota: String,
}

async fn post_drive_arquivo_restaurar(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, true).await?;
    let ent: CorpoDriveRestaurar = parsear_json(&corpo)?;
    let ac = ch.chamador_area(&st).await?;
    let res = st
        .nucleo
        .drive
        .restaurar_na_area(
            &ac,
            &ch.como_quem_drive(),
            id,
            ent.versao,
            &ent.nota,
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    ok_json(res)
}

#[derive(Deserialize)]
struct CorpoDriveMover {
    #[serde(alias = "caminho", alias = "para")]
    novo_caminho: String,
}

async fn post_drive_arquivo_mover(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, true).await?;
    let ent: CorpoDriveMover = parsear_json(&corpo)?;
    let ac = ch.chamador_area(&st).await?;
    let res = st
        .nucleo
        .drive
        .mover_na_area(
            &ac,
            &ch.como_quem_drive(),
            id,
            &ent.novo_caminho,
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    ok_json(res)
}

async fn resolver_area_tarefa(
    st: &EstadoOrq,
    ch: &ChamadorOrq,
    area_pedida: Option<&str>,
    exigir_escrita: bool,
) -> Result<AreaTarefa, ErroApi> {
    let reg = resolver_area_orq(st, ch, area_pedida, exigir_escrita).await?;
    Ok(AreaTarefa {
        id: reg.id,
        caminho: reg.caminho,
    })
}

// ------------------------------------------------------------ Tarefas: retrato direto e executor
//
// A aba Tarefas lê o retrato gravado em `<dados>/tarefas/area-<id>.json`. Quem o grava agora é
// o próprio servidor, que tem a pasta da área com escrita: lê `operacao/tarefas` direto
// (`GerenciadorTarefas::sincronizar_area`) e roda os pedidos da tela (`Criar`, `Fazer`,
// `Anotar`, `Desbloquear`) com `node scripts/tarefas.mjs` (lista fechada, sem shell, `--op-id`,
// claim por `rename` e recibo gravado antes de aplicar: `GerenciadorTarefas::executar_pedidos`).
//
// Quando roda:
// - `GET /tarefas` relê a fila na hora quando alguma pasta de status mudou ou o retrato passou
//   de 30 s, antes de responder;
// - criar/anotar/desbloquear/fazer disparam o executor na hora, em segundo plano;
// - um laço por servidor (ligado na primeira visita a `/estado` ou `/tarefas`) varre a cada
//   30 s todas as áreas ativas que possuem fila (`operacao/tarefas/prontas`);
// - `POST /api/orq/tarefas/sincronizar` (`{"area":"<id>"}`, humano ou ponte com escrita na área)
//   força uma volta imediata e religa o laço depois de um reinício.

const INTERVALO_SINC_TAREFAS: std::time::Duration = std::time::Duration::from_secs(30);
const PRAZO_CLI_TAREFAS: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Default)]
struct SincTarefas {
    /// área → (área, último usuário seguro que a abriu).
    areas: HashMap<String, (AreaTarefa, String)>,
    ligado: bool,
}

/// Um laço por `NucleoDominio` vivo (chave = endereço do `Arc`).
static SINC_TAREFAS: std::sync::LazyLock<std::sync::Mutex<HashMap<usize, SincTarefas>>> =
    std::sync::LazyLock::new(Default::default);

fn chave_sinc_tarefas(st: &EstadoOrq) -> usize {
    std::sync::Arc::as_ptr(&st.nucleo).addr()
}

fn sinc_tarefas() -> std::sync::MutexGuard<'static, HashMap<usize, SincTarefas>> {
    SINC_TAREFAS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn usuario_retrato(u: &str) -> &str {
    if usuario_seguro(u) { u } else { "servidor" }
}

/// Põe a área no laço de sincronia e liga o laço deste servidor, se ainda não estava.
fn ligar_sinc_tarefas(st: &EstadoOrq, area: &AreaTarefa, usuario: &str) {
    let chave = chave_sinc_tarefas(st);
    let u = usuario_retrato(usuario).to_owned();
    let ligar = {
        let mut mapa = sinc_tarefas();
        let e = mapa.entry(chave).or_default();
        e.areas.insert(area.id.clone(), (area.clone(), u));
        !std::mem::replace(&mut e.ligado, true)
    };
    if !ligar || cfg!(test) {
        return;
    }
    let srv = std::sync::Arc::downgrade(&st.srv);
    let nucleo = std::sync::Arc::downgrade(&st.nucleo);
    tokio::spawn(async move {
        let mut intervalo = tokio::time::interval(INTERVALO_SINC_TAREFAS);
        intervalo.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        intervalo.tick().await;
        loop {
            intervalo.tick().await;
            let (Some(srv), Some(nucleo)) = (srv.upgrade(), nucleo.upgrade()) else {
                sinc_tarefas().remove(&chave);
                return;
            };
            if srv.desligando.load(std::sync::atomic::Ordering::Relaxed) {
                sinc_tarefas().remove(&chave);
                return;
            }
            let st = EstadoOrq { srv, nucleo };
            let usuarios_por_area: HashMap<String, String> = sinc_tarefas()
                .get(&chave)
                .map(|e| {
                    e.areas
                        .iter()
                        .map(|(k, (_, u))| (k.clone(), u.clone()))
                        .collect()
                })
                .unwrap_or_default();
            let areas_ativas: Vec<(AreaTarefa, String)> =
                match st.nucleo.areas_srv.areas_definicoes().await {
                    Ok(defs) => defs
                        .into_iter()
                        .filter(|d| fila_da_area(std::path::Path::new(&d.caminho)).is_some())
                        .map(|d| {
                            let u = usuarios_por_area
                                .get(&d.id)
                                .cloned()
                                .unwrap_or_else(|| "servidor".to_owned());
                            (
                                AreaTarefa {
                                    id: d.id,
                                    caminho: d.caminho,
                                },
                                u,
                            )
                        })
                        .collect(),
                    Err(_) => sinc_tarefas()
                        .get(&chave)
                        .map(|e| e.areas.values().cloned().collect())
                        .unwrap_or_default(),
                };
            for (area, usuario) in areas_ativas {
                ciclo_tarefas(&st, &area, &usuario, IDADE_RETRATO_MS).await;
            }
        }
    });
}

/// Relê a fila da área (fora do laço de I/O assíncrono) se mudou ou passou de `idade_ms`.
async fn sincronizar_retrato_tarefas(
    st: &EstadoOrq,
    area: &AreaTarefa,
    usuario: &str,
    idade_ms: i64,
) {
    let nucleo = std::sync::Arc::clone(&st.nucleo);
    let a = area.clone();
    let u = usuario_retrato(usuario).to_owned();
    let res = tokio::task::spawn_blocking(move || {
        nucleo
            .tarefas
            .sincronizar_area(&a, &u, agora_ms(), idade_ms)
    })
    .await;
    match res {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => crate::util::registrar(&format!(
            "tarefas: retrato da área {} não sincronizou: {}",
            area.id, e.mensagem
        )),
        Err(e) => crate::util::registrar(&format!(
            "tarefas: leitura da fila da área {} caiu: {e}",
            area.id
        )),
    }
}

/// Roda `node <área>/scripts/tarefas.mjs <args>` sem shell, na pasta da área, com prazo.
async fn rodar_cli_tarefas(cmd: ComandoCliTarefa) -> ResultadoCli {
    let script = cmd.area.join("scripts").join("tarefas.mjs");
    let eh_arquivo = fs::symlink_metadata(&script)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false);
    if !eh_arquivo {
        return ResultadoCli::Recusado(
            "A área não tem scripts/tarefas.mjs (a ponte da fila de tarefas).".to_owned(),
        );
    }
    let mut c = tokio::process::Command::new("node");
    c.arg(&script)
        .args(&cmd.args)
        .current_dir(&cmd.area)
        .env_remove("TAREFAS_AGORA")
        .env_remove("NODE_OPTIONS")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let saida = match tokio::time::timeout(PRAZO_CLI_TAREFAS, c.output()).await {
        Err(_) => {
            return ResultadoCli::Incerto(format!(
                "a CLI passou de {} s",
                PRAZO_CLI_TAREFAS.as_secs()
            ));
        }
        Ok(Err(e)) => return ResultadoCli::Incerto(format!("a CLI não abriu: {e}")),
        Ok(Ok(s)) => s,
    };
    interpretar_saida_cli(
        saida.status.code(),
        &String::from_utf8_lossy(&saida.stdout),
        &String::from_utf8_lossy(&saida.stderr),
        &cmd.tarefa,
    )
}

/// Executa os pedidos pendentes da área. O item da Caixa do "criar e mandar fazer" nasce em
/// nome de quem pediu, preservando a autoridade (`pessoa` somente quando veio da tela).
pub(crate) async fn executar_pedidos_tarefas<R, Fut>(
    st: &EstadoOrq,
    area: &AreaTarefa,
    rodar: R,
) -> Result<RelatorioExecutor, nucleo_fundacao::recusa::Recusa>
where
    R: Fn(ComandoCliTarefa) -> Fut,
    Fut: std::future::Future<Output = ResultadoCli>,
{
    let nucleo = std::sync::Arc::clone(&st.nucleo);
    let criar = move |p: PessoaDoPedido, area_id: String, texto: String| {
        let nucleo = std::sync::Arc::clone(&nucleo);
        async move {
            let regras = nucleo.regras_vivas().await?;
            let autoridade = if p.como_pessoa { "pessoa" } else { "app" }.to_owned();
            let pa = PessoaAgenda {
                email: p.email,
                nome: p.nome,
                via: p.via,
                usuario: p.usuario,
                eh_ponte: !p.como_pessoa,
            };
            let res = regras
                .criar_item(
                    &pa,
                    &EntradaCriarItem {
                        texto,
                        area: Some(area_id),
                        origem: Some("tarefa".to_owned()),
                        autoridade: Some(autoridade),
                        ..EntradaCriarItem::default()
                    },
                    nucleo.roteador_vivo(),
                    agora_ms(),
                )
                .await?;
            Ok::<i64, nucleo_fundacao::recusa::Recusa>(res.id)
        }
    };
    let rel = st
        .nucleo
        .tarefas
        .executar_pedidos(area, agora_ms(), rodar, criar)
        .await?;
    if rel.feitos > 0 {
        st.nucleo.cutucar_caixa();
    }
    Ok(rel)
}

/// Uma volta: relê a fila, roda os pedidos e, se algum rodou, relê de novo e avisa a tela.
async fn ciclo_tarefas(
    st: &EstadoOrq,
    area: &AreaTarefa,
    usuario: &str,
    idade_ms: i64,
) -> RelatorioExecutor {
    sincronizar_retrato_tarefas(st, area, usuario, idade_ms).await;
    let rel = match executar_pedidos_tarefas(st, area, rodar_cli_tarefas).await {
        Ok(r) => r,
        Err(e) => {
            crate::util::registrar(&format!(
                "tarefas: executor da área {} falhou: {}",
                area.id, e.mensagem
            ));
            RelatorioExecutor::default()
        }
    };
    if rel.feitos + rel.erros > 0 {
        sincronizar_retrato_tarefas(st, area, usuario, 0).await;
        st.nucleo.emitir_aviso_orq(
            "tarefas.executadas",
            &area.id,
            None,
            json!({ "feitos": rel.feitos, "erros": rel.erros }),
        );
    }
    rel
}

/// Depois de um pedido novo: uma volta em segundo plano, sem segurar a resposta.
fn disparar_ciclo_tarefas(st: &EstadoOrq, area: &AreaTarefa, usuario: &str) {
    ligar_sinc_tarefas(st, area, usuario);
    if cfg!(test) || fila_da_area(std::path::Path::new(&area.caminho)).is_none() {
        return;
    }
    let srv = std::sync::Arc::downgrade(&st.srv);
    let nucleo = std::sync::Arc::downgrade(&st.nucleo);
    let area = area.clone();
    let usuario = usuario_retrato(usuario).to_owned();
    tokio::spawn(async move {
        let (Some(srv), Some(nucleo)) = (srv.upgrade(), nucleo.upgrade()) else {
            return;
        };
        if srv.desligando.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        let st = EstadoOrq { srv, nucleo };
        ciclo_tarefas(&st, &area, &usuario, IDADE_RETRATO_MS).await;
    });
}

/// Antes de ler ou mexer na fila pela tela: retrato atualizado (instantâneo se pasta mudou,
/// ou no máximo 30 s).
async fn preparar_tarefas(st: &EstadoOrq, ch: &ChamadorOrq, area: &AreaTarefa) {
    ligar_sinc_tarefas(st, area, &ch.usuario);
    sincronizar_retrato_tarefas(st, area, &ch.usuario, IDADE_RETRATO_MS).await;
}

async fn post_tarefas_sincronizar(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_ou_ponte(&st, &headers, uri.query(), &metodo, &par).await?;
    let bruto: Value = if corpo.iter().all(u8::is_ascii_whitespace) {
        json!({})
    } else {
        parsear_json(&corpo)?
    };
    let area_pedida = bruto
        .get("area")
        .and_then(Value::as_str)
        .or_else(|| q.get("area").map(String::as_str));
    let area = resolver_area_tarefa(&st, &ch, area_pedida, true).await?;
    ligar_sinc_tarefas(&st, &area, &ch.usuario);
    let rel = ciclo_tarefas(&st, &area, &ch.usuario, 0).await;
    let resumo = st.nucleo.tarefas.resumo(&ch.como_pessoa_tarefa(), &area.id);
    ok_json(json!({
        "ok": true,
        "area": area.id,
        "retrato_em": resumo.em,
        "abertas": resumo.abertas,
        "pendentes": resumo.pendentes,
        "executor": rel,
    }))
}

async fn get_tarefas(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let area = resolver_area_tarefa(&st, &ch, q.get("area").map(String::as_str), false).await?;
    preparar_tarefas(&st, &ch, &area).await;
    let lista = st
        .nucleo
        .tarefas
        .lista(&ch.como_pessoa_tarefa(), &area, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    if lista.resumo.pendentes > 0 {
        disparar_ciclo_tarefas(&st, &area, &ch.usuario);
    }
    let enriquecida = crate::gasto::enriquecer_lista_tarefas_json(
        &st.srv,
        st.nucleo.pool_nucleo(),
        &ch.pessoa_casca,
        &ch.email,
        &area.id,
        &lista,
    )
    .await;
    ok_json(enriquecida)
}

async fn get_tarefa_gasto(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    if !nucleo_arquivos_eventos::tarefas::id_tarefa_valido(&id) {
        return Err(ErroApi::invalido("Identificador de tarefa inválido."));
    }
    let area = resolver_area_tarefa(&st, &ch, q.get("area").map(String::as_str), false).await?;
    preparar_tarefas(&st, &ch, &area).await;
    let lista = st
        .nucleo
        .tarefas
        .lista(&ch.como_pessoa_tarefa(), &area, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    let Some(detalhe) = crate::gasto::detalhe_gasto_tarefa(
        &st.srv,
        st.nucleo.pool_nucleo(),
        &ch.pessoa_casca,
        &ch.email,
        &area.id,
        &lista,
        &id,
    )
    .await
    else {
        return Err(ErroApi::nao_encontrado("Tarefa não encontrada nesta área."));
    };
    ok_json(json!({
        "ok": true,
        "area": area.id,
        "tarefa_id": detalhe.tarefa_id,
        "titulo": detalhe.titulo,
        "resumo": detalhe.resumo,
        "por_sessao": detalhe.por_sessao,
        "por_modelo": detalhe.por_modelo,
    }))
}

async fn get_gasto_area(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let area = resolver_area_tarefa(&st, &ch, q.get("area").map(String::as_str), false).await?;
    preparar_tarefas(&st, &ch, &area).await;
    let lista = st
        .nucleo
        .tarefas
        .lista(&ch.como_pessoa_tarefa(), &area, agora_ms())
        .await
        .ok();
    let res = crate::gasto::resumo_gasto_area(
        &st.srv,
        st.nucleo.pool_nucleo(),
        &ch.pessoa_casca,
        &ch.email,
        &area.id,
        lista.as_ref(),
    )
    .await;
    ok_json(res)
}

async fn get_shell_metricas(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let _ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let resumo = st.nucleo.shell_rapido.resumo_metricas();
    ok_json(serde_json::to_value(resumo).unwrap_or_else(|_| json!({})))
}

async fn post_tarefas(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let bruto: Value = parsear_json(&corpo)?;
    let area_pedida = bruto
        .get("area")
        .and_then(Value::as_str)
        .or_else(|| q.get("area").map(String::as_str));
    let area = resolver_area_tarefa(&st, &ch, area_pedida, true).await?;
    preparar_tarefas(&st, &ch, &area).await;
    let p = ch.como_pessoa_tarefa();
    let t = agora_ms();
    // Garante retrato inicial da área antes de criar a primeira tarefa pós-boot.
    let _ = st.nucleo.tarefas.lista(&p, &area, t).await;
    let ent: EntradaCriarTarefa = parsear_json(&corpo)?;
    let (id, caminho) = st
        .nucleo
        .tarefas
        .criar(&p, &area, ent, t)
        .await
        .map_err(recusa_para_erro)?;
    st.nucleo.emitir_aviso_orq(
        "tarefa.criada",
        &area.id,
        Some(ch.email.clone()),
        json!({ "id": id }),
    );
    disparar_ciclo_tarefas(&st, &area, &ch.usuario);
    criado_json(json!({ "ok": true, "id": id, "caminho": caminho, "area": area.id }))
}

#[derive(Deserialize)]
struct CorpoPatchTarefa {
    #[serde(default)]
    area: Option<String>,
    #[serde(default)]
    nota: Option<String>,
    #[serde(default)]
    prioridade: Option<i64>,
}

async fn patch_tarefa(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<String>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    // `?area=` só como reserva do campo `area` do corpo (a consulta já passou pela
    // conferência de parâmetros proibidos em `autenticar_humano`).
    let q: HashMap<String, String> = Query::try_from_uri(&uri)
        .map(|Query(m)| m)
        .unwrap_or_default();
    let ent: CorpoPatchTarefa = parsear_json(&corpo)?;
    let area = resolver_area_tarefa(
        &st,
        &ch,
        ent.area
            .as_deref()
            .or_else(|| q.get("area").map(String::as_str)),
        true,
    )
    .await?;
    preparar_tarefas(&st, &ch, &area).await;
    let p = ch.como_pessoa_tarefa();
    let t = agora_ms();
    let _ = st.nucleo.tarefas.lista(&p, &area, t).await;
    let pedido_id = st
        .nucleo
        .tarefas
        .anotar(
            &p,
            &area,
            &id,
            EntradaAnotarTarefa {
                nota: ent.nota,
                prioridade: ent.prioridade,
            },
            t,
        )
        .await
        .map_err(recusa_para_erro)?;
    disparar_ciclo_tarefas(&st, &area, &ch.usuario);
    ok_json(json!({ "ok": true, "pedido_id": pedido_id, "area": area.id }))
}

#[derive(Deserialize)]
struct CorpoAcaoTarefa {
    acao: String,
    #[serde(default)]
    area: Option<String>,
    #[serde(default)]
    nota: Option<String>,
    #[serde(default)]
    texto: Option<String>,
    #[serde(default)]
    prioridade: Option<i64>,
    #[serde(default)]
    funcionario_id: Option<i64>,
}

async fn post_tarefa_acao(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<String>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    // `?area=` só como reserva do campo `area` do corpo (a consulta já passou pela
    // conferência de parâmetros proibidos em `autenticar_humano`).
    let q: HashMap<String, String> = Query::try_from_uri(&uri)
        .map(|Query(m)| m)
        .unwrap_or_default();
    let ent: CorpoAcaoTarefa = parsear_json(&corpo)?;
    let area = resolver_area_tarefa(
        &st,
        &ch,
        ent.area
            .as_deref()
            .or_else(|| q.get("area").map(String::as_str)),
        true,
    )
    .await?;
    preparar_tarefas(&st, &ch, &area).await;
    let p = ch.como_pessoa_tarefa();
    let t = agora_ms();
    let _ = st.nucleo.tarefas.lista(&p, &area, t).await;
    match ent.acao.trim() {
        "anotar" => {
            let pedido_id = st
                .nucleo
                .tarefas
                .anotar(
                    &p,
                    &area,
                    &id,
                    EntradaAnotarTarefa {
                        nota: ent.nota.or(ent.texto),
                        prioridade: ent.prioridade,
                    },
                    t,
                )
                .await
                .map_err(recusa_para_erro)?;
            disparar_ciclo_tarefas(&st, &area, &ch.usuario);
            ok_json(json!({ "ok": true, "acao": "anotar", "pedido_id": pedido_id }))
        }
        "desbloquear" => {
            ch.exigir_tela_com_login("Desbloquear tarefa")?;
            let nota = ent.nota.or(ent.texto).unwrap_or_default();
            let pedido_id = st
                .nucleo
                .tarefas
                .desbloquear(&p, &area, &id, &nota, t)
                .await
                .map_err(recusa_para_erro)?;
            disparar_ciclo_tarefas(&st, &area, &ch.usuario);
            ok_json(json!({ "ok": true, "acao": "desbloquear", "pedido_id": pedido_id }))
        }
        "fazer" => {
            ch.exigir_tela_com_login("Mandar fazer tarefa")?;
            let regras = st.nucleo.regras_vivas().await.map_err(recusa_para_erro)?;
            let pessoa_agenda = ch.como_pessoa_agenda();
            let area_id_clone = area.id.clone();
            let roteador_vivo = st.nucleo.roteador_vivo();
            let item_id = st
                .nucleo
                .tarefas
                .fazer(
                    &p,
                    &area,
                    &id,
                    ent.texto.as_deref().or(ent.nota.as_deref()),
                    ent.funcionario_id,
                    t,
                    move |texto_final, func_id| {
                        let pa = pessoa_agenda.clone();
                        let aid = area_id_clone.clone();
                        async move {
                            let res = regras
                                .criar_item(
                                    &pa,
                                    &EntradaCriarItem {
                                        texto: texto_final,
                                        modelo_tarefa: None,
                                        esforco_tarefa: None,
                                        conversa: None,
                                        funcionario_id: func_id,
                                        startup_id: None,
                                        forcar_modelo: false,
                                        area: Some(aid),
                                        origem: Some("tarefa".to_owned()),
                                        autoridade: None,
                                        ..EntradaCriarItem::default()
                                    },
                                    roteador_vivo,
                                    t,
                                )
                                .await?;
                            Ok(res.id)
                        }
                    },
                )
                .await
                .map_err(recusa_para_erro)?;
            st.nucleo.cutucar_caixa();
            disparar_ciclo_tarefas(&st, &area, &ch.usuario);
            ok_json(json!({ "ok": true, "acao": "fazer", "item_id": item_id }))
        }
        _ => Err(ErroApi::invalido(
            "acao de tarefa inválida (use anotar, desbloquear ou fazer).",
        )),
    }
}

#[derive(Default, Deserialize)]
struct CorpoCancelarPedidoTarefa {
    #[serde(default)]
    area: Option<String>,
}

/// `POST /api/orq/tarefas/pedidos/{id}/cancelar`: quem pediu a mudança (criar, anotar,
/// desbloquear) tira da fila a que o executor não pegou em 10 min ou dispensa a que falhou.
/// É o botão do bloco "Mudanças pedidas na fila" da Agenda, que lê os pedidos de
/// `GET /api/orq/tarefas`. Só o dono do pedido cancela (`GerenciadorTarefas::cancelar`).
async fn post_tarefa_pedido_cancelar(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<String>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    // `?area=` só como reserva do campo `area` do corpo (a consulta já passou pela
    // conferência de parâmetros proibidos em `autenticar_humano`).
    let q: HashMap<String, String> = Query::try_from_uri(&uri)
        .map(|Query(m)| m)
        .unwrap_or_default();
    let ent: CorpoCancelarPedidoTarefa = if corpo.iter().all(u8::is_ascii_whitespace) {
        CorpoCancelarPedidoTarefa::default()
    } else {
        parsear_json(&corpo)?
    };
    let area = resolver_area_tarefa(
        &st,
        &ch,
        ent.area
            .as_deref()
            .or_else(|| q.get("area").map(String::as_str)),
        true,
    )
    .await?;
    st.nucleo
        .tarefas
        .cancelar(&ch.como_pessoa_tarefa(), &area, &id, agora_ms())
        .map_err(|r| {
            if r.status == 404 {
                // Pedido que já saiu da lista (dispensado em outra aba) ou que é de outra
                // pessoa: código próprio, para a tela não confundir com rota que falta.
                ErroApi::novo(404, "tarefa.pedido_nao_encontrado", &r.mensagem, false)
            } else {
                recusa_para_erro(r)
            }
        })?;
    ok_json(json!({ "ok": true, "pedido_id": id, "area": area.id }))
}

#[derive(Deserialize)]
struct CorpoEscopo {
    #[serde(default)]
    arquivos: Vec<String>,
    #[serde(default)]
    recursos: Vec<String>,
    #[serde(default)]
    area_trabalho: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
}

async fn post_declarar_escopo(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(conversa_id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let conv = st
        .nucleo
        .regras
        .uma_conversa(&ch.email, conversa_id)
        .await
        .map_err(recusa_para_erro)?;
    let Some(conv) = conv else {
        return Err(ErroApi::novo(
            404,
            "recurso.nao_encontrado",
            "Conversa não encontrada para este usuário.",
            false,
        ));
    };
    let ent: CorpoEscopo = parsear_json(&corpo)?;
    // O escopo é da conversa: vale a área dela, e declarar escrita pede escrita nela.
    let area_conv = if conv.area_trabalho.trim().is_empty() {
        st.nucleo.area_casa.clone()
    } else {
        conv.area_trabalho.clone()
    };
    if let Some(pedida) = ent.area_trabalho.as_deref().map(str::trim)
        && !pedida.is_empty()
        && pedida != area_conv
    {
        // Quem não pode na área pedida leva 403 (sem dizer se ela existe); quem pode, 400.
        resolver_area_orq(&st, &ch, Some(pedida), false).await?;
        return Err(ErroApi::invalido(
            "area_trabalho diferente da área da conversa.",
        ));
    }
    let area = resolver_area_orq(&st, &ch, Some(&area_conv), true).await?;
    let onde = OndeEscopo {
        raiz: Some(&area.caminho),
        cwd: ent.cwd.as_deref(),
    };
    let (guardado, fora) = declarar_escopo(
        st.nucleo.pool_nucleo(),
        conversa_id,
        &ent.arquivos,
        &ent.recursos,
        onde,
        OrigemEscopo::Conversa,
        agora_ms(),
    )
    .await
    .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "escopo": guardado, "fora": fora }))
}

async fn delete_soltar_escopo(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(conversa_id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let conv = st
        .nucleo
        .regras
        .uma_conversa(&ch.email, conversa_id)
        .await
        .map_err(recusa_para_erro)?;
    let Some(conv) = conv else {
        return Err(ErroApi::novo(
            404,
            "recurso.nao_encontrado",
            "Conversa não encontrada para este usuário.",
            false,
        ));
    };
    // C-B2 (G B-02.4): soltar a trava de escopo é escrita na área da conversa, como declarar.
    let area_conv = if conv.area_trabalho.trim().is_empty() {
        st.nucleo.area_casa.clone()
    } else {
        conv.area_trabalho.clone()
    };
    resolver_area_orq(&st, &ch, Some(&area_conv), true).await?;
    let soltou = soltar_escopo(st.nucleo.pool_nucleo(), conversa_id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "soltou": soltou }))
}

// ------------------------------------------------------------ Wiki

async fn get_wiki_projetos(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, false).await?;
    let ac = ch.chamador_area(&st).await?;
    let lista = st
        .nucleo
        .wiki
        .listar_projetos_na_area(&ac, &ch.como_pessoa_wiki(), agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "projetos": lista }))
}

async fn post_wiki_projeto(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, true).await?;
    let ent: EntradaCriarProjeto = parsear_json(&corpo)?;
    let ac = ch.chamador_area(&st).await?;
    let area = area_do_evento(&st, &ch).await;
    let proj = st
        .nucleo
        .wiki
        .criar_projeto_na_area(&ac, &area, &ch.como_pessoa_wiki(), ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    criado_json(proj)
}

#[derive(Deserialize)]
struct CorpoWikiPagina {
    #[serde(default)]
    projeto: Option<String>,
    caminho: String,
    conteudo: String,
    #[serde(default)]
    nota: String,
}

async fn post_wiki_pagina(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, true).await?;
    let ent: CorpoWikiPagina = parsear_json(&corpo)?;
    let ac = ch.chamador_area(&st).await?;
    let pag = st
        .nucleo
        .wiki
        .salvar_pagina_na_area(
            &ac,
            &ch.como_pessoa_wiki(),
            ent.projeto.as_deref(),
            &ent.caminho,
            &ent.conteudo,
            &ent.nota,
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    criado_json(pag)
}

#[derive(Deserialize)]
struct CorpoWikiFonte {
    #[serde(default)]
    projeto: Option<String>,
    #[serde(flatten)]
    entrada: EntradaFonteTexto,
}

async fn post_wiki_fonte(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, true).await?;
    let ent: CorpoWikiFonte = parsear_json(&corpo)?;
    let ac = ch.chamador_area(&st).await?;
    let res = st
        .nucleo
        .wiki
        .adicionar_fonte_texto_na_area(
            &ac,
            &ch.como_pessoa_wiki(),
            ent.projeto.as_deref(),
            ent.entrada,
            None,
            false,
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    criado_json(res)
}

/// Projetos da Wiki das áreas que a conta lê (A-3b).
async fn projetos_wiki_legiveis(
    st: &EstadoOrq,
    ch: &ChamadorOrq,
) -> Result<Vec<nucleo_wiki::wiki::ProjetoWiki>, ErroApi> {
    let ac = ch.chamador_area(st).await?;
    st.nucleo
        .wiki
        .listar_projetos_na_area(&ac, &ch.como_pessoa_wiki(), agora_ms())
        .await
        .map_err(recusa_para_erro)
}

async fn resolver_projeto_wiki_id(
    st: &EstadoOrq,
    ch: &ChamadorOrq,
    slug_opt: Option<&str>,
) -> Result<(i64, String), ErroApi> {
    // A-3b: só projetos de áreas que a conta lê; o de outra área responde como inexistente.
    let projetos = projetos_wiki_legiveis(st, ch).await?;
    // Como `resolver_projeto` do domínio: vazio, `atual` e `current` são o `principal`.
    let pedido = slug_opt
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "atual" && *s != "current");
    if let Some(slug) = pedido {
        if !slug_projeto_valido(slug) {
            return Err(ErroApi::invalido(
                "Slug do projeto inválido (use 2–48 letras minúsculas, números e hífen).",
            ));
        }
        if let Some(p) = projetos.iter().find(|p| p.slug == slug) {
            return Ok((p.id, p.slug.clone()));
        }
        return Err(ErroApi::novo(
            404,
            "recurso.nao_encontrado",
            "Projeto Wiki não encontrado.",
            false,
        ));
    }
    if let Some(p) = projetos
        .iter()
        .find(|p| p.slug == "principal")
        .or_else(|| projetos.first())
    {
        return Ok((p.id, p.slug.clone()));
    }
    Err(ErroApi::novo(
        404,
        "recurso.nao_encontrado",
        "Nenhum projeto Wiki encontrado.",
        false,
    ))
}

async fn get_wiki_paginas(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, false).await?;
    let proj_slug = q.get("projeto").map(String::as_str);
    if let Some(consulta_q) = q
        .get("q")
        .or_else(|| q.get("busca"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        let limite = q
            .get("limite")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(20)
            .clamp(1, 40);
        let ac = ch.chamador_area(&st).await?;
        let res = st
            .nucleo
            .wiki
            .buscar_na_area(
                &ac,
                &ch.como_pessoa_wiki(),
                proj_slug,
                EntradaBuscarWiki {
                    q: consulta_q.to_owned(),
                    limite,
                    expandir_grafo: true,
                    orcamento_tokens: 16_000,
                    incluir_fontes: false,
                },
                agora_ms(),
            )
            .await
            .map_err(recusa_para_erro)?;
        return ok_json(json!({ "ok": true, "busca": res }));
    }

    let (proj_id, slug) = resolver_projeto_wiki_id(&st, &ch, proj_slug).await?;
    let tipo = q
        .get("tipo")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let limite = q
        .get("limite")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(200)
        .clamp(1, 500);

    let rows = sqlx::query(
        "SELECT id, projeto_id, caminho, slug, titulo, tipo, resumo, palavras, atualizado_por \
         FROM wiki_paginas \
         WHERE projeto_id = ?1 AND (?2 IS NULL OR tipo = ?2) \
         ORDER BY caminho ASC LIMIT ?3",
    )
    .bind(proj_id)
    .bind(&tipo)
    .bind(limite)
    .fetch_all(st.nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("listar wiki_paginas: {e}")))?;

    let mut paginas = Vec::with_capacity(rows.len());
    for r in rows {
        paginas.push(json!({
            "id": r.try_get::<i64, _>("id").unwrap_or(0),
            "projeto_id": r.try_get::<i64, _>("projeto_id").unwrap_or(0),
            "caminho": r.try_get::<String, _>("caminho").unwrap_or_default(),
            "slug": r.try_get::<String, _>("slug").unwrap_or_default(),
            "titulo": r.try_get::<String, _>("titulo").unwrap_or_default(),
            "tipo": r.try_get::<String, _>("tipo").unwrap_or_default(),
            "resumo": r.try_get::<String, _>("resumo").unwrap_or_default(),
            "palavras": r.try_get::<i64, _>("palavras").unwrap_or(0),
            "atualizado_por": r.try_get::<String, _>("atualizado_por").unwrap_or_default(),
        }));
    }
    ok_json(json!({ "ok": true, "projeto": slug, "paginas": paginas }))
}

async fn get_wiki_pagina_por_id(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id_ou_slug): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, false).await?;
    let row = if let Ok(id_num) = id_ou_slug.parse::<i64>() {
        sqlx::query(
            "SELECT id, projeto_id, caminho, slug, titulo, tipo, resumo, tags_json, fontes_json, \
                    links_json, conteudo, palavras, atualizado_por \
             FROM wiki_paginas WHERE id = ?1 LIMIT 1",
        )
        .bind(id_num)
        .fetch_optional(st.nucleo.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("ler wiki_pagina id: {e}")))?
    } else {
        let (proj_id, _) =
            resolver_projeto_wiki_id(&st, &ch, q.get("projeto").map(String::as_str)).await?;
        sqlx::query(
            "SELECT id, projeto_id, caminho, slug, titulo, tipo, resumo, tags_json, fontes_json, \
                    links_json, conteudo, palavras, atualizado_por \
             FROM wiki_paginas WHERE projeto_id = ?1 AND (slug = ?2 OR caminho = ?2) LIMIT 1",
        )
        .bind(proj_id)
        .bind(&id_ou_slug)
        .fetch_optional(st.nucleo.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("ler wiki_pagina slug: {e}")))?
    };

    // A-3b: página de projeto de outra área responde igual a página inexistente.
    let legivel = match &row {
        Some(r) => {
            let proj: i64 = r.try_get("projeto_id").unwrap_or(0);
            projetos_wiki_legiveis(&st, &ch)
                .await?
                .iter()
                .any(|p| p.id == proj)
        }
        None => false,
    };
    let Some(r) = row.filter(|_| legivel) else {
        return Err(ErroApi::novo(
            404,
            "recurso.nao_encontrado",
            "Página da Wiki não encontrada.",
            false,
        ));
    };
    let tags: Value =
        serde_json::from_str(&r.try_get::<String, _>("tags_json").unwrap_or_default())
            .unwrap_or_else(|_| json!([]));
    let fontes: Value =
        serde_json::from_str(&r.try_get::<String, _>("fontes_json").unwrap_or_default())
            .unwrap_or_else(|_| json!([]));
    let links: Value =
        serde_json::from_str(&r.try_get::<String, _>("links_json").unwrap_or_default())
            .unwrap_or_else(|_| json!([]));
    ok_json(json!({
        "ok": true,
        "pagina": {
            "id": r.try_get::<i64, _>("id").unwrap_or(0),
            "projeto_id": r.try_get::<i64, _>("projeto_id").unwrap_or(0),
            "caminho": r.try_get::<String, _>("caminho").unwrap_or_default(),
            "slug": r.try_get::<String, _>("slug").unwrap_or_default(),
            "titulo": r.try_get::<String, _>("titulo").unwrap_or_default(),
            "tipo": r.try_get::<String, _>("tipo").unwrap_or_default(),
            "resumo": r.try_get::<String, _>("resumo").unwrap_or_default(),
            "tags": tags,
            "fontes": fontes,
            "links": links,
            "conteudo": r.try_get::<String, _>("conteudo").unwrap_or_default(),
            "palavras": r.try_get::<i64, _>("palavras").unwrap_or(0),
            "atualizado_por": r.try_get::<String, _>("atualizado_por").unwrap_or_default(),
        }
    }))
}

async fn get_wiki_grafo(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, false).await?;
    let incluir_meta = q
        .get("incluir_meta")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let profundidade = q
        .get("profundidade")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1);
    let ac = ch.chamador_area(&st).await?;
    let (projeto, grafo) = st
        .nucleo
        .wiki
        .obter_grafo_na_area(
            &ac,
            &ch.como_pessoa_wiki(),
            q.get("projeto").map(String::as_str),
            incluir_meta,
            q.get("tipo").map(String::as_str),
            q.get("q").map(String::as_str),
            q.get("foco").map(String::as_str),
            profundidade,
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "projeto": projeto, "grafo": grafo }))
}

async fn get_wiki_checagem(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, false).await?;
    // GET não muda nada: reconstruir o índice e abrir revisões gravam, e pedido GET
    // escapa da conferência de origem e do teto de escritas.
    let pede_escrita = ["reconstruir", "abrir_revisoes"].iter().any(|k| {
        q.get(*k)
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    });
    if pede_escrita {
        return Err(ErroApi::invalido(
            "reconstruir e abrir_revisoes gravam dados: não valem na leitura da checagem.",
        ));
    }
    let ac = ch.chamador_area(&st).await?;
    let res = st
        .nucleo
        .wiki
        .rodar_lint_na_area(
            &ac,
            &ch.como_pessoa_wiki(),
            q.get("projeto").map(String::as_str),
            false,
            false,
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "checagem": res }))
}

async fn get_wiki_revisoes(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, false).await?;
    let estado = q.get("estado").map(String::as_str).unwrap_or("aberta");
    let limite = q
        .get("limite")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(50);
    let ac = ch.chamador_area(&st).await?;
    let lista = st
        .nucleo
        .wiki
        .listar_revisoes_na_area(
            &ac,
            &ch.como_pessoa_wiki(),
            q.get("projeto").map(String::as_str),
            estado,
            q.get("tipo").map(String::as_str),
            limite,
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "revisoes": lista }))
}

#[derive(Deserialize)]
struct CorpoResponderRevisaoWiki {
    #[serde(default)]
    projeto: Option<String>,
    #[serde(alias = "acao")]
    estado: String,
    #[serde(default)]
    resolucao: String,
}

async fn post_wiki_revisao_responder(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, true).await?;
    ch.exigir_tela_com_login("Responder revisão da Wiki")?;
    let ent: CorpoResponderRevisaoWiki = parsear_json(&corpo)?;
    let estado_norm = match ent.estado.trim() {
        "resolver" | "resolvida" | "aprovar" => "resolvida",
        "ignorar" | "ignorada" | "descartar" => "ignorada",
        "reabrir" | "aberta" => "aberta",
        outro => outro,
    };
    let ac = ch.chamador_area(&st).await?;
    st.nucleo
        .wiki
        .resolver_revisao_na_area(
            &ac,
            &ch.como_pessoa_wiki(),
            ent.projeto.as_deref(),
            id,
            estado_norm,
            &ent.resolucao,
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "id": id, "estado": estado_norm }))
}

async fn get_wiki_fontes(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, false).await?;
    let (proj_id, slug) =
        resolver_projeto_wiki_id(&st, &ch, q.get("projeto").map(String::as_str)).await?;
    let estado = q
        .get("estado")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let limite = q
        .get("limite")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(100)
        .clamp(1, 300);
    let rows = sqlx::query(
        "SELECT id, projeto_id, caminho, titulo, origem, url_origem, mime, tamanho, estado, \
                ultimo_erro, item_caixa_id, conversa_id, ingerida_em, criado_por, criado_em \
         FROM wiki_fontes \
         WHERE projeto_id = ?1 AND (?2 IS NULL OR estado = ?2) \
         ORDER BY id DESC LIMIT ?3",
    )
    .bind(proj_id)
    .bind(&estado)
    .bind(limite)
    .fetch_all(st.nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("listar wiki_fontes: {e}")))?;
    let mut fontes = Vec::with_capacity(rows.len());
    for r in rows {
        fontes.push(json!({
            "id": r.try_get::<i64, _>("id").unwrap_or(0),
            "projeto_id": r.try_get::<i64, _>("projeto_id").unwrap_or(0),
            "caminho": r.try_get::<String, _>("caminho").unwrap_or_default(),
            "titulo": r.try_get::<String, _>("titulo").unwrap_or_default(),
            "origem": r.try_get::<String, _>("origem").unwrap_or_default(),
            "url_origem": r.try_get::<String, _>("url_origem").unwrap_or_default(),
            "mime": r.try_get::<String, _>("mime").unwrap_or_default(),
            "tamanho": r.try_get::<i64, _>("tamanho").unwrap_or(0),
            "estado": r.try_get::<String, _>("estado").unwrap_or_default(),
            "ultimo_erro": r.try_get::<String, _>("ultimo_erro").unwrap_or_default(),
            "item_caixa_id": r.try_get::<Option<i64>, _>("item_caixa_id").ok().flatten(),
            "conversa_id": r.try_get::<Option<i64>, _>("conversa_id").ok().flatten(),
            "ingerida_em": r.try_get::<Option<i64>, _>("ingerida_em").ok().flatten(),
            "criado_por": r.try_get::<String, _>("criado_por").unwrap_or_default(),
            "criado_em": r.try_get::<i64, _>("criado_em").unwrap_or(0),
        }));
    }
    ok_json(json!({ "ok": true, "projeto": slug, "fontes": fontes }))
}

// ------------------------------------------------------------ Conectores + CodeMode

async fn get_conectores(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, false).await?;
    let dados = st
        .nucleo
        .conectores
        .da_tela(&ch.como_pessoa_conector(), agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(dados)
}

#[derive(Deserialize)]
struct CorpoSegredoConector {
    onde: String,
    nome: String,
    #[serde(default)]
    valor: Option<String>,
}

#[derive(Deserialize)]
struct CorpoSalvarConector {
    #[serde(default)]
    id: Option<i64>,
    slug: String,
    nome: String,
    #[serde(default)]
    descricao: String,
    #[serde(default)]
    modelo: String,
    url: String,
    #[serde(default)]
    cabecalhos: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    segredos: Option<Vec<CorpoSegredoConector>>,
}

async fn post_conectores(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Salvar conector")?;
    let raw: CorpoSalvarConector = parsear_json(&corpo)?;
    let ent = EntradaSalvarConector {
        id: raw.id,
        slug: raw.slug,
        nome: raw.nome,
        descricao: raw.descricao,
        modelo: raw.modelo,
        url: raw.url,
        cabecalhos: raw.cabecalhos,
        segredos: raw.segredos.map(|v| {
            v.into_iter()
                .map(|s| EntradaSegredoConector::novo(s.onde, s.nome, s.valor))
                .collect()
        }),
    };
    let res = st
        .nucleo
        .conectores
        .salvar(&ch.como_pessoa_conector(), &ent, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    criado_json(res)
}

#[derive(Deserialize)]
struct CorpoEstadoConector {
    ligado: bool,
}

async fn post_conector_estado(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Ligar ou desligar conector")?;
    let ent: CorpoEstadoConector = parsear_json(&corpo)?;
    let res = st
        .nucleo
        .conectores
        .mudar_estado(&ch.como_pessoa_conector(), id, ent.ligado, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(res)
}

async fn delete_conector(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Apagar conector")?;
    let negados = st
        .nucleo
        .conectores
        .apagar(&ch.como_pessoa_conector(), id, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "id": id, "pedidos_negados": negados }))
}

#[derive(Deserialize)]
struct CorpoPermissoesConector {
    #[serde(alias = "funcionarioId")]
    funcionario_id: i64,
    #[serde(default)]
    nivel: String,
    /// Ausente (cliente do formato antigo `{funcionarioId, nivel}`): mantém as do vínculo, e o
    /// novo nasce com `["*"]`. Só `[]` explícito nega tudo.
    permitidas: Option<Vec<String>>,
}

async fn put_conector_permissoes(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Alterar permissões de conector")?;
    let raw: CorpoPermissoesConector = parsear_json(&corpo)?;
    let manter = raw.permitidas.is_none();
    let ent = EntradaDefinirUso {
        funcionario_id: raw.funcionario_id,
        nivel: raw.nivel,
        permitidas: raw.permitidas.unwrap_or_default(),
    };
    let conectores = &st.nucleo.conectores;
    let pessoa = ch.como_pessoa_conector();
    let res = if manter {
        conectores
            .definir_uso_mantendo_permitidas(&pessoa, id, &ent, agora_ms())
            .await
    } else {
        conectores.definir_uso(&pessoa, id, &ent, agora_ms()).await
    }
    .map_err(recusa_para_erro)?;
    ok_json(res)
}

/// Teto de `argumentos` devolvidos por pedido (o `MAX_ARGUMENTOS_REGISTRO` do domínio).
const MAX_ARGUMENTOS_PEDIDO: usize = 20_000;

async fn get_conectores_pedidos(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, false).await?;
    let estado = q.get("estado").map(String::as_str).unwrap_or("pendente");
    let limite = q
        .get("limite")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(50)
        .clamp(1, 200);
    let rows = if estado == "todos" {
        sqlx::query(
            "SELECT c.id, c.conector_id, co.slug AS conector_slug, co.nome AS conector_nome, \
                    c.funcionario_id, c.conversa_id, c.ferramenta, c.argumentos, c.leitura, \
                    c.estado, c.erro, c.decidido_por, c.decidido_em, c.criado_em \
             FROM conector_chamadas c \
             LEFT JOIN conectores co ON co.id = c.conector_id \
             WHERE c.email = ?1 \
             ORDER BY c.id DESC LIMIT ?2",
        )
        .bind(&ch.email)
        .bind(limite)
        .fetch_all(st.nucleo.pool_nucleo())
        .await
    } else {
        sqlx::query(
            "SELECT c.id, c.conector_id, co.slug AS conector_slug, co.nome AS conector_nome, \
                    c.funcionario_id, c.conversa_id, c.ferramenta, c.argumentos, c.leitura, \
                    c.estado, c.erro, c.decidido_por, c.decidido_em, c.criado_em \
             FROM conector_chamadas c \
             LEFT JOIN conectores co ON co.id = c.conector_id \
             WHERE c.email = ?1 AND c.estado = ?2 \
             ORDER BY c.id DESC LIMIT ?3",
        )
        .bind(&ch.email)
        .bind(estado)
        .bind(limite)
        .fetch_all(st.nucleo.pool_nucleo())
        .await
    }
    .map_err(|e| ErroApi::interno(&format!("listar pedidos conector: {e}")))?;

    let mut pedidos = Vec::with_capacity(rows.len());
    for r in rows {
        // Mesmo teto do registro no domínio: argumento enorme vai só com o tamanho.
        let args_cru = r.try_get::<String, _>("argumentos").unwrap_or_default();
        let args: Value = if args_cru.chars().count() > MAX_ARGUMENTOS_PEDIDO {
            json!({ "cortado": true, "tamanho": args_cru.len() })
        } else {
            serde_json::from_str(&args_cru).unwrap_or_else(|_| json!({}))
        };
        pedidos.push(json!({
            "id": r.try_get::<i64, _>("id").unwrap_or(0),
            "conector_id": r.try_get::<i64, _>("conector_id").unwrap_or(0),
            "conector_slug": r.try_get::<Option<String>, _>("conector_slug").ok().flatten().unwrap_or_default(),
            "conector_nome": r.try_get::<Option<String>, _>("conector_nome").ok().flatten().unwrap_or_default(),
            "funcionario_id": r.try_get::<i64, _>("funcionario_id").unwrap_or(0),
            "conversa_id": r.try_get::<Option<i64>, _>("conversa_id").ok().flatten(),
            "ferramenta": r.try_get::<String, _>("ferramenta").unwrap_or_default(),
            "argumentos": args,
            "leitura": r.try_get::<i64, _>("leitura").unwrap_or(0) != 0,
            "estado": r.try_get::<String, _>("estado").unwrap_or_default(),
            "erro": r.try_get::<String, _>("erro").unwrap_or_default(),
            "decidido_por": r.try_get::<String, _>("decidido_por").unwrap_or_default(),
            "decidido_em": r.try_get::<Option<i64>, _>("decidido_em").ok().flatten(),
            "criado_em": r.try_get::<i64, _>("criado_em").unwrap_or(0),
        }));
    }
    ok_json(json!({ "ok": true, "pedidos": pedidos }))
}

#[derive(Deserialize)]
struct CorpoResponderPedidoConector {
    acao: String,
    #[serde(default)]
    motivo: Option<String>,
}

async fn post_conector_pedido_responder(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_tela_com_login("Decidir pedido de conector")?;
    autorizar_objeto(&st, &ch, ObjetoOrq::PedidoConector, id, true).await?;
    let ent: CorpoResponderPedidoConector = parsear_json(&corpo)?;
    let p = ch.como_pessoa_conector();
    let t = agora_ms();
    let res = match ent.acao.trim() {
        "aprovar" => st
            .nucleo
            .conectores
            .aprovar(&p, id, t)
            .await
            .map_err(recusa_para_erro)?,
        "negar" | "recusar" => st
            .nucleo
            .conectores
            .negar(&p, id, ent.motivo.as_deref(), t)
            .await
            .map_err(recusa_para_erro)?,
        _ => {
            return Err(ErroApi::invalido("acao inválida (use aprovar ou negar)."));
        }
    };
    let area_ativa = area_do_evento(&st, &ch).await;
    st.nucleo.emitir_aviso_orq(
        "conector.pedido_decidido",
        &area_ativa,
        Some(ch.email.clone()),
        json!({ "id": id, "acao": ent.acao }),
    );
    ok_json(res)
}

async fn get_conectores_usos(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, false).await?;
    let limite = q
        .get("limite")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(100)
        .clamp(1, 300);
    let rows_perm = sqlx::query(
        "SELECT cf.id, cf.conector_id, co.slug AS conector_slug, cf.funcionario_id, \
                cf.nivel, cf.permitidas, cf.atualizado_em \
         FROM conectores_funcionario cf \
         LEFT JOIN conectores co ON co.id = cf.conector_id \
         ORDER BY cf.conector_id ASC, cf.funcionario_id ASC LIMIT 1000",
    )
    .fetch_all(st.nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("listar conectores_funcionario: {e}")))?;

    let mut permissoes = Vec::with_capacity(rows_perm.len());
    for r in rows_perm {
        let perm_list: Value =
            serde_json::from_str(&r.try_get::<String, _>("permitidas").unwrap_or_default())
                .unwrap_or_else(|_| json!([]));
        permissoes.push(json!({
            "id": r.try_get::<i64, _>("id").unwrap_or(0),
            "conector_id": r.try_get::<i64, _>("conector_id").unwrap_or(0),
            "conector_slug": r.try_get::<Option<String>, _>("conector_slug").ok().flatten().unwrap_or_default(),
            "funcionario_id": r.try_get::<i64, _>("funcionario_id").unwrap_or(0),
            "nivel": r.try_get::<String, _>("nivel").unwrap_or_default(),
            "permitidas": perm_list,
            "atualizado_em": r.try_get::<i64, _>("atualizado_em").unwrap_or(0),
        }));
    }

    let rows_hist = sqlx::query(
        "SELECT c.id, c.conector_id, co.slug AS conector_slug, c.funcionario_id, c.ferramenta, \
                c.leitura, c.estado, c.duracao_ms, c.erro, c.criado_em \
         FROM conector_chamadas c \
         LEFT JOIN conectores co ON co.id = c.conector_id \
         WHERE c.email = ?1 \
         ORDER BY c.id DESC LIMIT ?2",
    )
    .bind(&ch.email)
    .bind(limite)
    .fetch_all(st.nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("listar historico conector: {e}")))?;

    let mut chamadas = Vec::with_capacity(rows_hist.len());
    for r in rows_hist {
        chamadas.push(json!({
            "id": r.try_get::<i64, _>("id").unwrap_or(0),
            "conector_id": r.try_get::<i64, _>("conector_id").unwrap_or(0),
            "conector_slug": r.try_get::<Option<String>, _>("conector_slug").ok().flatten().unwrap_or_default(),
            "funcionario_id": r.try_get::<i64, _>("funcionario_id").unwrap_or(0),
            "ferramenta": r.try_get::<String, _>("ferramenta").unwrap_or_default(),
            "leitura": r.try_get::<i64, _>("leitura").unwrap_or(0) != 0,
            "estado": r.try_get::<String, _>("estado").unwrap_or_default(),
            "duracao_ms": r.try_get::<Option<i64>, _>("duracao_ms").ok().flatten(),
            "erro": r.try_get::<String, _>("erro").unwrap_or_default(),
            "criado_em": r.try_get::<i64, _>("criado_em").unwrap_or(0),
        }));
    }
    ok_json(json!({ "ok": true, "permissoes": permissoes, "chamadas": chamadas }))
}

#[derive(Deserialize)]
struct CorpoCodeMode {
    conversa_id: i64,
    codigo: String,
}

async fn post_codemode_executar(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let ent: CorpoCodeMode = parsear_json(&corpo)?;
    let conv_db = st
        .nucleo
        .regras
        .uma_conversa(&ch.email, ent.conversa_id)
        .await
        .map_err(recusa_para_erro)?
        .ok_or_else(|| {
            ErroApi::novo(
                404,
                "recurso.nao_encontrado",
                "Conversa não encontrada para este usuário.",
                false,
            )
        })?;
    // C-B2: o código roda em nome da conversa: escrita na área dela.
    let area_conv = if conv_db.area_trabalho.trim().is_empty() {
        st.nucleo.area_casa.clone()
    } else {
        conv_db.area_trabalho.clone()
    };
    resolver_area_orq(&st, &ch, Some(&area_conv), true).await?;
    let conv = ConversaConector {
        id: conv_db.id,
        email: ch.email.clone(),
        funcionario_id: conv_db.funcionario_id,
        agente: conv_db.agente,
        sessao: conv_db.sessao,
        cwd: conv_db.cwd,
    };
    let saida = st
        .nucleo
        .codemode
        .executar_pelo_chat(
            &ch.como_pessoa_conector(),
            &conv,
            &EntradaCodigo { codigo: ent.codigo },
            agora_ms(),
        )
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "saida": saida }))
}

// ------------------------------------------------------------ Chrome / Nuvem / Ditado

async fn get_chrome_sessoes(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    // R2 G N-03: leitura do que é da empresa pede ao menos uma área ativa.
    exigir_alguma_area(&st, &ch, false).await?;
    let sessoes = st
        .nucleo
        .chrome
        .listar_sessoes(&ch.como_pessoa_agenda())
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "sessoes": sessoes }))
}

#[derive(Deserialize)]
struct CorpoParearChrome {
    #[serde(default)]
    nome_sugerido: Option<String>,
    #[serde(default)]
    sessao_id: Option<i64>,
}

async fn post_chrome_parear(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let ent: CorpoParearChrome = if corpo.is_empty() {
        CorpoParearChrome {
            nome_sugerido: None,
            sessao_id: None,
        }
    } else {
        parsear_json(&corpo)?
    };
    let cod = st
        .nucleo
        .chrome
        .criar_codigo_pareamento(
            &ch.como_pessoa_agenda(),
            ent.nome_sugerido.as_deref(),
            ent.sessao_id,
        )
        .await
        .map_err(recusa_para_erro)?;
    criado_json(cod)
}

#[derive(Deserialize)]
struct CorpoCaixaChrome {
    #[serde(default)]
    pedido: String,
    #[serde(default)]
    titulo: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    selecao: Option<String>,
    #[serde(default)]
    texto_pagina: Option<String>,
    #[serde(default)]
    imagem_base64: Option<String>,
    #[serde(default)]
    funcionario_slug: Option<String>,
}

async fn post_chrome_caixa(
    State(st): State<EstadoOrq>,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    if crate::autenticacao::parametro_proibido(uri.query()) {
        return Err(ErroApi::novo(
            401,
            "acesso.nao_autenticado",
            crate::autenticacao::TOKEN_NA_URL,
            false,
        ));
    }
    let token = headers
        .get("x-chrome-token")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ErroApi::novo(
                401,
                "acesso.nao_autenticado",
                "Cabeçalho x-chrome-token obrigatório.",
                false,
            )
        })?;
    let raw: CorpoCaixaChrome = parsear_json(&corpo)?;
    // Rota antiga: sem domínio do portal resolvido aqui, o rascunho é recusado com 503 claro
    // (a extensão usa `POST /api/v1/extensao/caixa`).
    let ent = EntradaCaixaChrome {
        origem_portal: None,
        pedido: raw.pedido,
        titulo: raw.titulo,
        url: raw.url,
        selecao: raw.selecao,
        texto_pagina: raw.texto_pagina,
        imagem_base64: raw.imagem_base64,
        funcionario_slug: raw.funcionario_slug,
    };
    let res = st
        .nucleo
        .chrome
        .enviar_para_caixa(token, ent)
        .await
        .map_err(recusa_para_erro)?;
    criado_json(res)
}

async fn get_nuvem_chaves(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    exigir_alguma_area(&st, &ch, false).await?;
    let chaves = st
        .nucleo
        .nuvem
        .listar_chaves()
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true, "chaves": chaves }))
}

#[derive(Deserialize)]
struct CorpoNuvemChave {
    provedor: ProvedorNuvem,
    segredo: String,
    #[serde(default)]
    apelido: String,
}

async fn post_nuvem_chave(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Cadastrar chave de navegador em nuvem")?;
    let ent: CorpoNuvemChave = parsear_json(&corpo)?;
    let chave = st
        .nucleo
        .nuvem
        .adicionar_chave(
            &ch.como_pessoa_agenda(),
            EntradaAdicionarChave {
                provedor: ent.provedor,
                segredo: Zeroizing::new(ent.segredo),
                apelido: ent.apelido,
            },
        )
        .await
        .map_err(recusa_para_erro)?;
    criado_json(chave)
}

async fn delete_nuvem_chave(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Path(id): Path<i64>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    ch.exigir_admin("Apagar chave de navegador em nuvem")?;
    st.nucleo
        .nuvem
        .apagar_chave(&ch.como_pessoa_agenda(), id)
        .await
        .map_err(recusa_para_erro)?;
    ok_json(json!({ "ok": true }))
}

async fn post_ditado_transcrever(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    Query(q): Query<HashMap<String, String>>,
    metodo: Method,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    let ch = autenticar_humano_resolvido(&st, &headers, uri.query(), &metodo, &par).await?;
    let mime = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("audio/webm")
        .to_owned();
    let res = st
        .nucleo
        .ditado
        .transcrever(EntradaTranscricao {
            email: ch.email,
            audio: corpo.to_vec(),
            mime,
            nome: q.get("nome").cloned(),
            idioma: q.get("idioma").cloned(),
            duracao_ms: q.get("duracao_ms").and_then(|s| s.parse::<i64>().ok()),
        })
        .await
        .map_err(recusa_para_erro)?;
    ok_json(res)
}

#[cfg(test)]
mod testes_auto_erro_ativo {
    use super::*;

    const V_ATUAL: &str = "93cc5b4ab3ff50d9";

    #[test]
    fn recusa_auto_erro_de_aba_desatualizada_com_hash_antigo() {
        let texto = "[Auto-correção CorpPane] Erro detectado automaticamente na interface.\n\
Área: trabalho · Página: /config/agentes · Origem: js\n\
Mensagem: Failed to fetch dynamically imported module: https://corppane.nerdofertas.com/ativos/89017a2e3d8a3a11/js/lazy/conexoes.js\n\
Stack:\n\
TypeError: Failed to fetch dynamically imported module: https://corppane.nerdofertas.com/ativos/89017a2e3d8a3a11/js/lazy/conexoes.js\n\
Investigue a causa raiz, corrija com testes e prepare a entrega para revisão.";
        let res = validar_auto_erro_ativo(texto, V_ATUAL);
        assert!(res.is_err(), "hash antigo deve ser recusado com 409");
        if let Err(err) = res {
            assert_eq!(err.status, 409);
            assert_eq!(err.codigo, "auto_erro.cliente_desatualizado");
            assert_eq!(
                err.detalhes
                    .as_ref()
                    .and_then(|d| d.get("versao_ativos_texto"))
                    .and_then(Value::as_str),
                Some("89017a2e3d8a3a11")
            );
            assert_eq!(
                err.detalhes
                    .as_ref()
                    .and_then(|d| d.get("versao_servidor"))
                    .and_then(Value::as_str),
                Some(V_ATUAL)
            );
        }
    }

    #[test]
    fn recusa_auto_erro_import_modulo_sem_url_ex_safari() {
        let texto = "[Auto-correção CorpPane] Erro detectado automaticamente na interface.\n\
Área: trabalho · Página: /config/agentes · Origem: js\n\
Mensagem: Importing a module script failed.\n\
Investigue a causa raiz, corrija com testes e prepare a entrega para revisão.";
        let res = validar_auto_erro_ativo(texto, V_ATUAL);
        assert!(
            res.is_err(),
            "erro de import dinâmico sem URL deve ser recusado com 422"
        );
        if let Err(err) = res {
            assert_eq!(err.status, 422);
            assert_eq!(err.codigo, "auto_erro.nao_acionavel");
        }
    }

    #[test]
    fn aceita_auto_erro_js_real_na_versao_atual_e_pedidos_humanos() {
        let erro_atual = format!(
            "[Auto-correção CorpPane] Erro detectado automaticamente na interface.\n\
Área: trabalho · Página: /conexoes/servidores · Origem: js\n\
Mensagem: TypeError: Cannot read properties of undefined\n\
Stack:\n\
at render (https://corppane.nerdofertas.com/ativos/{V_ATUAL}/js/lazy/conexoes.js:12:5)"
        );
        assert!(validar_auto_erro_ativo(&erro_atual, V_ATUAL).is_ok());

        let humano = "Investigue por que /ativos/89017a2e3d8a3a11/js/lazy/conexoes.js deu 404";
        assert!(validar_auto_erro_ativo(humano, V_ATUAL).is_ok());
    }

    #[test]
    fn extrai_versao_ignorando_segmentos_nao_hex_e_normalizando_prefixo_v() {
        assert_eq!(
            extrair_versao_ativos_texto("erro em /ativos/js/a.js e /ativos/vABCDEF12/js/b.js"),
            Some("abcdef12".to_owned())
        );
        assert_eq!(
            extrair_versao_ativos_texto("sem versao /ativos/js/lazy/conexoes.js"),
            None
        );
    }
}

/// Aba Tarefas de ponta a ponta pela API: retrato lido da pasta da área e pedido da tela
/// executado uma vez só.
#[cfg(test)]
mod testes_tarefas_retrato_executor {
    use std::net::SocketAddr;
    use std::path::{Path as Caminho, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use nucleo_regras::regras::AreaDefinicao;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::watch;

    use super::*;
    use crate::config::{Config, Limites, Papel, TipoAtor, Token};
    use crate::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, sha256_hex};

    type Res<T> = Result<T, Box<dyn std::error::Error>>;

    const TOKEN_ANA: &str = "tok-tarefas-ana-0123456789abcdef";
    const TOKEN_BOB: &str = "tok-tarefas-bob-0123456789abcdef";

    struct Ambiente {
        _dir: tempfile::TempDir,
        porta: u16,
        st: EstadoOrq,
        area: AreaTarefa,
        pasta_n2: PathBuf,
        parar: watch::Sender<bool>,
    }

    impl Drop for Ambiente {
        fn drop(&mut self) {
            let _ = self.parar.send(true);
        }
    }

    async fn subir() -> Res<Ambiente> {
        let dir = tempfile::tempdir()?;
        let pasta_srv = dir.path().join("srv");
        let pasta_n2 = dir.path().join("n2");
        fs::create_dir_all(&pasta_srv)?;
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&pasta_srv, fs::Permissions::from_mode(0o700))?;
        }
        let pasta_trab = pasta_n2.join("areas").join("trabalho");
        for st in [
            "prontas",
            "em-andamento",
            "bloqueadas",
            "retomar",
            "concluidas",
        ] {
            fs::create_dir_all(pasta_trab.join("operacao/tarefas").join(st))?;
        }
        let pasta_rest = pasta_n2.join("areas").join("restrita");
        fs::create_dir_all(&pasta_rest)?;
        let cfg_srv = Config {
            pasta_dados: pasta_srv.clone(),
            endereco_nos: "127.0.0.1:0".parse::<SocketAddr>()?,
            nome_publico: "localhost".to_owned(),
            endereco_publico: None,
            certificado: pasta_srv.join("dummy.crt"),
            chave_tls: pasta_srv.join("dummy.key"),
            endereco_api: "127.0.0.1:0".parse::<SocketAddr>()?,
            validade_conexao_s: 600,
            validade_codigo_s: 600,
            prazo_comando_s: 30,
            prazo_abrir_s: 60,
            token: vec![
                Token {
                    resumo: format!("sha256:{}", sha256_hex(TOKEN_ANA)),
                    pessoa: "ana@exemplo.com".to_owned(),
                    nome: "Ana".to_owned(),
                    papel: Papel::Administrador,
                    tipo_ator: TipoAtor::Pessoa,
                    escopos: Vec::new(),
                },
                Token {
                    resumo: format!("sha256:{}", sha256_hex(TOKEN_BOB)),
                    pessoa: "bob@exemplo.com".to_owned(),
                    nome: "Bob".to_owned(),
                    papel: Papel::Usuario,
                    tipo_ator: TipoAtor::Pessoa,
                    escopos: Vec::new(),
                },
            ],
            origens_permitidas: vec!["https://tela.exemplo".to_owned()],
            limites: Limites::default(),
            proxy_confiavel: None,
            tls_consumo: None,
            servidor_ferramentas: Vec::new(),
            introspeccao_resumo: None,
            validade_credencial_s: 600,
            retencao: crate::retencao::Retencao::default(),
            pasta_ativos: None,
            raiz_areas: None,
            raizes_proibidas_extras: Vec::new(),
            area_padrao: None,
            area: Vec::new(),
            navegador: Default::default(),
            terminal: Default::default(),
            apps: Default::default(),
            origens_apps_permitidas: Vec::new(),
            instalacao: Default::default(),
            gasto: crate::config::GastoConfig {
                semanal_20x_usd: None,
            },
            distribuicao: Default::default(),
            permitir_token_pessoa_teste: true,
            cadernos: Default::default(),
        };
        let srv = crate::Srv::novo(cfg_srv)?;
        let mut cfg_n2 = ConfigNucleoDominio::padrao(pasta_n2.clone());
        let caminho = pasta_trab.to_string_lossy().into_owned();
        cfg_n2.areas = vec![
            AreaDefinicao {
                id: "trabalho".to_owned(),
                nome: "Trabalho".to_owned(),
                caminho: caminho.clone(),
                membros: Vec::new(),
            },
            AreaDefinicao {
                id: "restrita".to_owned(),
                nome: "Restrita".to_owned(),
                caminho: pasta_rest.to_string_lossy().into_owned(),
                membros: vec!["bob@exemplo.com".to_owned()],
            },
        ];
        let nucleo =
            NucleoDominio::abrir_com_bancos(cfg_n2, srv.banco.conjunto().clone(), &[], &[]).await?;
        for (email, u) in [("ana@exemplo.com", "ana"), ("bob@exemplo.com", "bob")] {
            nucleo
                .areas_srv
                .registrar_identidade(email, email, Some(u), agora_ms())
                .await?;
        }
        let app = crate::montar_app(srv.clone(), Some(nucleo.clone()));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let porta = listener.local_addr()?.port();
        let ouvinte = crate::ouvinte::Ouvinte::claro(listener)?;
        let (parar, mut parar_rx) = watch::channel(false);
        tokio::spawn(async move {
            let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>())
                .with_graceful_shutdown(async move {
                    let _ = parar_rx.changed().await;
                })
                .await;
        });
        Ok(Ambiente {
            _dir: dir,
            porta,
            st: EstadoOrq { srv, nucleo },
            area: AreaTarefa {
                id: "trabalho".to_owned(),
                caminho,
            },
            pasta_n2,
            parar,
        })
    }

    async fn pedir_com_token(
        porta: u16,
        metodo: &str,
        caminho: &str,
        token: Option<&str>,
        corpo: Option<&str>,
    ) -> Res<(u16, Value)> {
        let dados = corpo.unwrap_or("");
        let mut req = format!(
            "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n\
             Content-Length: {}\r\n",
            dados.len()
        );
        if let Some(tok) = token {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        if !dados.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
        }
        req.push_str("\r\n");
        req.push_str(dados);
        let mut s = TcpStream::connect(("127.0.0.1", porta)).await?;
        s.write_all(req.as_bytes()).await?;
        let mut buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(15), s.read_to_end(&mut buf)).await??;
        let i = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or("resposta sem cabeçalho")?;
        let cabeca = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
        let status: u16 = cabeca
            .split(' ')
            .nth(1)
            .and_then(|x| x.parse().ok())
            .unwrap_or(0);
        let mut resto = buf.get(i + 4..).unwrap_or_default().to_vec();
        if cabeca.contains("transfer-encoding: chunked") {
            let mut out = Vec::new();
            let mut r: &[u8] = &resto;
            while let Some(j) = r.windows(2).position(|w| w == b"\r\n") {
                let n =
                    usize::from_str_radix(String::from_utf8_lossy(&r[..j]).trim(), 16).unwrap_or(0);
                r = &r[j + 2..];
                if n == 0 || r.len() < n {
                    break;
                }
                out.extend_from_slice(&r[..n]);
                r = r[n..].strip_prefix(b"\r\n").unwrap_or(&r[n..]);
            }
            resto = out;
        }
        Ok((
            status,
            serde_json::from_slice(&resto).unwrap_or(Value::Null),
        ))
    }

    async fn pedir(
        porta: u16,
        metodo: &str,
        caminho: &str,
        corpo: Option<&str>,
    ) -> Res<(u16, Value)> {
        pedir_com_token(porta, metodo, caminho, Some(TOKEN_ANA), corpo).await
    }

    /// `task.json` como `node scripts/tarefas.mjs criar` grava.
    fn criar_pela_cli(area: &AreaTarefa, id: &str, titulo: &str) -> Res<()> {
        let dir = Caminho::new(&area.caminho)
            .join("operacao/tarefas/prontas")
            .join(id);
        fs::create_dir(&dir)?;
        let agora = "2026-12-24T12:00:00.000Z";
        fs::write(
            dir.join("task.json"),
            json!({
                "id": id, "titulo": titulo, "objetivo": "Aparecer na aba", "status": "prontas",
                "prioridade": 4, "onde": "vps", "created_at": agora, "updated_at": agora,
                "completed_at": null, "owner": null, "agente": null,
                "checkpoint": { "quando": null, "nota": null, "proxima_acao": null },
                "bloqueio": null, "tentativas": [],
                "historico": [{ "quando": agora, "evento": "criada", "por": "cli-teste", "nota": null }],
                "evidencias": []
            })
            .to_string(),
        )?;
        Ok(())
    }

    fn task_json(area: &AreaTarefa, status: &str, id: &str) -> PathBuf {
        Caminho::new(&area.caminho)
            .join("operacao/tarefas")
            .join(status)
            .join(id)
            .join("task.json")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tarefa_da_cli_aparece_no_get_tarefas_com_retrato_fresco() -> Res<()> {
        let amb = subir().await?;
        let (st0, j0) = pedir(amb.porta, "GET", "/api/orq/tarefas?area=trabalho", None).await?;
        assert_eq!(st0, 200, "{j0}");
        assert_eq!(j0["tarefas"].as_array().map(Vec::len), Some(0));

        // A tarefa nasce pela CLI, fora do servidor: o GET /tarefas detecta a mudança da pasta
        // prontas e devolve a tarefa com retrato fresco na hora, sem depender de push manual.
        criar_pela_cli(&amb.area, "tarefa-da-cli-20261224", "Criada pela CLI")?;
        let antes = agora_ms();
        let (st1, j1) = pedir(amb.porta, "GET", "/api/orq/tarefas?area=trabalho", None).await?;
        assert_eq!(st1, 200, "{j1}");
        let achou = j1["tarefas"]
            .as_array()
            .and_then(|a| a.iter().find(|t| t["id"] == "tarefa-da-cli-20261224"))
            .ok_or("a tarefa criada pela CLI não veio no GET /tarefas")?;
        assert_eq!(achou["titulo"], "Criada pela CLI");
        assert_eq!(achou["prioridade"], 4);
        assert_eq!(j1["velha"], false, "retrato não pode estar velho");
        let recebido = j1["recebido"].as_i64().ok_or("sem recebido")?;
        assert!(
            antes - recebido < 120_000,
            "retrato tem que ter menos de 2 min"
        );

        // Rota autenticada POST /api/orq/tarefas/sincronizar força volta e barra não autorizados.
        let (st_unauth, _) = pedir_com_token(
            amb.porta,
            "POST",
            "/api/orq/tarefas/sincronizar",
            None,
            Some(r#"{"area":"trabalho"}"#),
        )
        .await?;
        assert_eq!(st_unauth, 401);
        let (st_forb, _) = pedir_com_token(
            amb.porta,
            "POST",
            "/api/orq/tarefas/sincronizar",
            Some(TOKEN_ANA),
            Some(r#"{"area":"restrita"}"#),
        )
        .await?;
        assert_eq!(st_forb, 403);
        let (st_bob, j_bob) = pedir_com_token(
            amb.porta,
            "POST",
            "/api/orq/tarefas/sincronizar",
            Some(TOKEN_BOB),
            Some(r#"{"area":"restrita"}"#),
        )
        .await?;
        assert_eq!(st_bob, 200, "{j_bob}");
        assert_eq!(j_bob["executor"]["sem_fila"], true, "{j_bob}");
        let (st_sync, j_sync) = pedir(
            amb.porta,
            "POST",
            "/api/orq/tarefas/sincronizar",
            Some(r#"{"area":"trabalho"}"#),
        )
        .await?;
        assert_eq!(st_sync, 200, "{j_sync}");
        assert_eq!(j_sync["abertas"], 1);

        // Retrato com mais de 30 s: a própria GET relê mesmo sem mudança de pasta (ex.: anotar in-place).
        let arq = amb.pasta_n2.join("tarefas").join("area-trabalho.json");
        let mut v: Value = serde_json::from_slice(&fs::read(&arq)?)?;
        v["recebido"] = json!(agora_ms() - 3_600_000);
        fs::write(&arq, v.to_string())?;
        let arq_t = task_json(&amb.area, "prontas", "tarefa-da-cli-20261224");
        let mut tv: Value = serde_json::from_slice(&fs::read(&arq_t)?)?;
        tv["prioridade"] = json!(1);
        fs::write(&arq_t, tv.to_string())?;
        let (_, j3) = pedir(amb.porta, "GET", "/api/orq/tarefas?area=trabalho", None).await?;
        let atual = j3["tarefas"]
            .as_array()
            .and_then(|a| a.iter().find(|t| t["id"] == "tarefa-da-cli-20261224"))
            .ok_or("tarefa ausente após reler retrato velho")?;
        assert_eq!(atual["prioridade"], 1, "{j3}");
        assert_eq!(j3["velha"], false);
        Ok(())
    }

    /// CLI falsa com o efeito de `tarefas.mjs` (`criar` e `anotar`).
    fn cli_falsa(cmd: &ComandoCliTarefa) -> Res<Option<String>> {
        let arg = |k: &str| {
            cmd.args
                .iter()
                .position(|a| a == k)
                .and_then(|i| cmd.args.get(i + 1))
                .cloned()
        };
        match cmd.args.first().map(String::as_str) {
            Some("criar") => {
                let dir = cmd
                    .area
                    .join("operacao/tarefas/prontas")
                    .join(&cmd.tarefa);
                fs::create_dir(&dir)?;
                let agora = "2026-12-24T12:00:01.000Z";
                fs::write(
                    dir.join("task.json"),
                    json!({
                        "id": cmd.tarefa,
                        "titulo": arg("--titulo"),
                        "objetivo": arg("--objetivo"),
                        "status": "prontas",
                        "prioridade": arg("--prioridade").and_then(|p| p.parse::<i64>().ok()),
                        "created_at": agora,
                        "updated_at": agora,
                        "checkpoint": { "quando": null, "nota": null, "proxima_acao": arg("--proxima") },
                        "historico": [{ "quando": agora, "evento": "criada", "por": arg("--por"), "nota": null }],
                        "tentativas": [],
                        "evidencias": []
                    })
                    .to_string(),
                )?;
                Ok(Some("prontas".to_owned()))
            }
            Some("anotar") => {
                let arq = cmd
                    .area
                    .join("operacao/tarefas/prontas")
                    .join(&cmd.tarefa)
                    .join("task.json");
                let mut t: Value = serde_json::from_slice(&fs::read(&arq)?)?;
                if let Some(h) = t["historico"].as_array_mut() {
                    h.push(json!({
                        "quando": "2026-12-24T12:00:02.000Z",
                        "evento": "nota",
                        "por": arg("--por"),
                        "nota": arg("--nota")
                    }));
                }
                fs::write(&arq, t.to_string())?;
                Ok(Some("prontas".to_owned()))
            }
            _ => Err("ação inesperada".into()),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fazer_pela_tela_roda_uma_vez() -> Res<()> {
        let amb = subir().await?;
        criar_pela_cli(&amb.area, "alvo-20261224", "Alvo do Fazer")?;
        let (st0, j0) = pedir(amb.porta, "GET", "/api/orq/tarefas?area=trabalho", None).await?;
        assert_eq!(st0, 200, "{j0}");

        let (st1, j1) = pedir(
            amb.porta,
            "POST",
            "/api/orq/tarefas/alvo-20261224/acao",
            Some(r#"{"area":"trabalho","acao":"fazer","texto":"pode tocar"}"#),
        )
        .await?;
        assert_eq!(st1, 200, "{j1}");
        let item_id = j1["item_id"].as_i64().ok_or("sem item_id")?;

        let rodadas = Arc::new(AtomicUsize::new(0));
        let r2 = Arc::clone(&rodadas);
        let rodar = move |cmd: ComandoCliTarefa| {
            r2.fetch_add(1, Ordering::SeqCst);
            let saida = match cli_falsa(&cmd) {
                Ok(status) => ResultadoCli::Feito { status },
                Err(e) => ResultadoCli::Recusado(e.to_string()),
            };
            async move { saida }
        };
        let rel1 = executar_pedidos_tarefas(&amb.st, &amb.area, &rodar).await?;
        let rel2 = executar_pedidos_tarefas(&amb.st, &amb.area, &rodar).await?;
        assert_eq!(
            (rel1.feitos, rel1.erros, rel2.feitos, rel2.erros),
            (1, 0, 0, 0)
        );
        assert_eq!(rodadas.load(Ordering::SeqCst), 1, "a CLI roda uma vez só");

        let itens: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM itens WHERE email = 'ana@exemplo.com'")
                .fetch_one(amb.st.nucleo.pool_nucleo())
                .await?;
        assert_eq!(itens, 1, "exatamente 1 item na Caixa");

        let (_, j2) = pedir(amb.porta, "GET", "/api/orq/tarefas?area=trabalho", None).await?;
        let ped = j2["pedidos"]
            .as_array()
            .and_then(|a| a.iter().find(|p| p["acao"] == "fazer"))
            .ok_or("pedido do Fazer sumiu")?;
        assert_eq!(ped["estado"], "feito", "{j2}");
        assert_eq!(ped["item"], item_id);

        let t: Value =
            serde_json::from_slice(&fs::read(task_json(&amb.area, "prontas", "alvo-20261224"))?)?;
        let notas = t["historico"]
            .as_array()
            .map(|h| h.iter().filter(|x| x["evento"] == "nota").count())
            .unwrap_or(0);
        assert_eq!(notas, 1, "a nota do Fazer entra uma vez");
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn criar_com_fazer_pela_tela_cria_um_item_com_autoridade_pessoa() -> Res<()> {
        let amb = subir().await?;
        let (st0, j0) = pedir(
            amb.porta,
            "POST",
            "/api/orq/tarefas",
            Some(r#"{"area":"trabalho","titulo":"Criar e fazer","objetivo":"Provar idempotencia","fazer":true}"#),
        )
        .await?;
        assert_eq!(st0, 201, "{j0}");

        let rodadas = Arc::new(AtomicUsize::new(0));
        let r2 = Arc::clone(&rodadas);
        let rodar = move |cmd: ComandoCliTarefa| {
            r2.fetch_add(1, Ordering::SeqCst);
            let saida = match cli_falsa(&cmd) {
                Ok(status) => ResultadoCli::Feito { status },
                Err(e) => ResultadoCli::Recusado(e.to_string()),
            };
            async move { saida }
        };
        let rel1 = executar_pedidos_tarefas(&amb.st, &amb.area, &rodar).await?;
        let rel2 = executar_pedidos_tarefas(&amb.st, &amb.area, &rodar).await?;
        assert_eq!(
            (rel1.feitos, rel1.erros, rel2.feitos, rel2.erros),
            (1, 0, 0, 0)
        );
        assert_eq!(rodadas.load(Ordering::SeqCst), 1);

        let rows = sqlx::query(
            "SELECT id, autoridade FROM itens WHERE email = 'ana@exemplo.com'",
        )
        .fetch_all(amb.st.nucleo.pool_nucleo())
        .await?;
        assert_eq!(rows.len(), 1, "exatamente 1 item na Caixa");
        assert_eq!(
            rows[0].try_get::<String, _>("autoridade").unwrap_or_default(),
            "pessoa"
        );
        Ok(())
    }

    /// Registro curto dos pedidos da tela (`<dados>/tarefas/area-<id>-pedidos.json`).
    fn mexer_pedido(amb: &Ambiente, id: &str, f: impl FnOnce(&mut Value)) -> Res<()> {
        let arq = amb
            .pasta_n2
            .join("tarefas")
            .join("area-trabalho-pedidos.json");
        let mut v: Value = serde_json::from_slice(&fs::read(&arq)?)?;
        let ped = v
            .as_array_mut()
            .and_then(|a| a.iter_mut().find(|p| p["id"] == id))
            .ok_or("pedido fora do registro")?;
        f(ped);
        fs::write(&arq, v.to_string())?;
        Ok(())
    }

    /// O pedido como `GET /api/orq/tarefas` mostra à tela (`None` = saiu da lista).
    async fn pedido_na_tela(amb: &Ambiente, id: &str) -> Res<Option<Value>> {
        let (st, j) = pedir(amb.porta, "GET", "/api/orq/tarefas?area=trabalho", None).await?;
        if st != 200 {
            return Err(format!("GET /tarefas devolveu {st}: {j}").into());
        }
        Ok(j["pedidos"]
            .as_array()
            .and_then(|a| a.iter().find(|p| p["id"] == id).cloned()))
    }

    async fn anotar_pela_tela(amb: &Ambiente, tarefa: &str, nota: &str) -> Res<String> {
        let corpo = json!({ "area": "trabalho", "acao": "anotar", "nota": nota }).to_string();
        let (st, j) = pedir(
            amb.porta,
            "POST",
            &format!("/api/orq/tarefas/{tarefa}/acao"),
            Some(&corpo),
        )
        .await?;
        if st != 200 {
            return Err(format!("anotar devolveu {st}: {j}").into());
        }
        Ok(j["pedido_id"].as_str().ok_or("sem pedido_id")?.to_owned())
    }

    /// #106026: o bloco "Mudanças pedidas na fila" da Agenda lê os pedidos de
    /// `GET /api/orq/tarefas` e desfaz por `POST /api/orq/tarefas/pedidos/{id}/cancelar`
    /// (antes a tela pedia `/api/v1/agenda/fila-mudancas`, rota que o servidor nunca teve).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelar_pedido_de_tarefa_pela_tela() -> Res<()> {
        let amb = subir().await?;
        criar_pela_cli(&amb.area, "alvo-20261227", "Alvo das mudanças")?;
        let cancelar = |id: &str| format!("/api/orq/tarefas/pedidos/{id}/cancelar");
        // O pedido à espera do executor: `<dados>/fila/<usuário>/tarefa-<id>.json`.
        let na_fila = |id: &str| {
            fs::read_dir(amb.pasta_n2.join("fila"))
                .map(|d| {
                    d.flatten()
                        .any(|u| u.path().join(format!("tarefa-{id}.json")).is_file())
                })
                .unwrap_or(false)
        };

        // 1) Pedido novo: aparece pendente e ainda não pode ser cancelado (o executor pode pegar).
        let ped1 = anotar_pela_tela(&amb, "alvo-20261227", "primeira nota").await?;
        let visto = pedido_na_tela(&amb, &ped1)
            .await?
            .ok_or("pedido 1 ausente")?;
        assert_eq!(visto["estado"], "pendente", "{visto}");
        assert_eq!(visto["acao"], "anotar");
        assert_eq!(visto["tarefa"], "alvo-20261227");
        assert_eq!(visto["minha"], true);
        assert_eq!(visto["pode_cancelar"], false, "{visto}");
        assert!(na_fila(&ped1), "o pedido tem que estar na fila");
        let (st_cedo, j_cedo) = pedir(
            amb.porta,
            "POST",
            &cancelar(&ped1),
            Some(r#"{"area":"trabalho"}"#),
        )
        .await?;
        assert_eq!(st_cedo, 409, "{j_cedo}");
        assert_eq!(j_cedo["erro"]["codigo"], "recurso.conflito");
        assert!(na_fila(&ped1), "recusa não mexe na fila");

        // 2) Sem credencial, e em área onde a pessoa não escreve: barrado antes de olhar o pedido.
        let (st_anon, _) = pedir_com_token(
            amb.porta,
            "POST",
            &cancelar(&ped1),
            None,
            Some(r#"{"area":"trabalho"}"#),
        )
        .await?;
        assert_eq!(st_anon, 401);
        let (st_area, _) = pedir(
            amb.porta,
            "POST",
            &cancelar(&ped1),
            Some(r#"{"area":"restrita"}"#),
        )
        .await?;
        assert_eq!(st_area, 403);

        // 3) Passados os 10 min, a lista libera o botão; pedido de outra pessoa continua fora
        //    do alcance (404 com código próprio, que a tela não confunde com rota faltando).
        mexer_pedido(&amb, &ped1, |p| {
            p["criadoEm"] =
                json!(agora_ms() - nucleo_arquivos_eventos::tarefas::PEDIDO_VELHO_MS - 60_000);
        })?;
        let velho = pedido_na_tela(&amb, &ped1).await?.ok_or("pedido 1 sumiu")?;
        assert_eq!(velho["pode_cancelar"], true, "{velho}");
        mexer_pedido(&amb, &ped1, |p| p["email"] = json!("outra@exemplo.com"))?;
        let (st_alheio, j_alheio) = pedir(
            amb.porta,
            "POST",
            &cancelar(&ped1),
            Some(r#"{"area":"trabalho"}"#),
        )
        .await?;
        assert_eq!(st_alheio, 404, "{j_alheio}");
        assert_eq!(j_alheio["erro"]["codigo"], "tarefa.pedido_nao_encontrado");
        assert!(na_fila(&ped1), "pedido alheio segue na fila");
        mexer_pedido(&amb, &ped1, |p| p["email"] = json!("ana@exemplo.com"))?;

        // 4) Cancelar de verdade: sai da fila, some da lista e o executor não roda nada.
        let (st_ok, j_ok) = pedir(
            amb.porta,
            "POST",
            &cancelar(&ped1),
            Some(r#"{"area":"trabalho"}"#),
        )
        .await?;
        assert_eq!(st_ok, 200, "{j_ok}");
        assert_eq!(j_ok["ok"], true);
        assert_eq!(j_ok["pedido_id"], ped1.as_str());
        assert_eq!(j_ok["area"], "trabalho");
        assert!(!na_fila(&ped1), "cancelado sai da fila");
        assert!(pedido_na_tela(&amb, &ped1).await?.is_none());
        let rodadas = Arc::new(AtomicUsize::new(0));
        let r2 = Arc::clone(&rodadas);
        let rodar_ok = move |cmd: ComandoCliTarefa| {
            r2.fetch_add(1, Ordering::SeqCst);
            let saida = match cli_falsa(&cmd) {
                Ok(status) => ResultadoCli::Feito { status },
                Err(e) => ResultadoCli::Recusado(e.to_string()),
            };
            async move { saida }
        };
        let rel = executar_pedidos_tarefas(&amb.st, &amb.area, &rodar_ok).await?;
        assert_eq!((rel.feitos, rel.erros), (0, 0));
        assert_eq!(
            rodadas.load(Ordering::SeqCst),
            0,
            "pedido cancelado não roda"
        );
        let t: Value =
            serde_json::from_slice(&fs::read(task_json(&amb.area, "prontas", "alvo-20261227"))?)?;
        let notas = t["historico"]
            .as_array()
            .map(|h| h.iter().filter(|x| x["evento"] == "nota").count())
            .unwrap_or(0);
        assert_eq!(notas, 0, "a nota cancelada não entra na tarefa");

        // 5) Pedido que falhou no executor: aparece com o motivo e pode ser dispensado na hora
        //    (área pela consulta, corpo vazio).
        let ped2 = anotar_pela_tela(&amb, "alvo-20261227", "segunda nota").await?;
        let recusar = |_cmd: ComandoCliTarefa| async {
            ResultadoCli::Recusado("a ponte recusou a nota".to_owned())
        };
        let rel_erro = executar_pedidos_tarefas(&amb.st, &amb.area, recusar).await?;
        assert_eq!((rel_erro.feitos, rel_erro.erros), (0, 1));
        let falhou = pedido_na_tela(&amb, &ped2)
            .await?
            .ok_or("pedido 2 ausente")?;
        assert_eq!(falhou["estado"], "erro", "{falhou}");
        assert_eq!(falhou["erro"], "a ponte recusou a nota");
        assert_eq!(falhou["pode_cancelar"], true);
        let (st_disp, j_disp) = pedir(
            amb.porta,
            "POST",
            &format!("{}?area=trabalho", cancelar(&ped2)),
            None,
        )
        .await?;
        assert_eq!(st_disp, 200, "{j_disp}");
        assert!(pedido_na_tela(&amb, &ped2).await?.is_none());

        // 6) Clique repetido (lista velha em outra aba) e id fora do formato: 404 próprio.
        for id in [ped2.as_str(), "0123456789abcdef", "x"] {
            let (st, j) = pedir(
                amb.porta,
                "POST",
                &cancelar(id),
                Some(r#"{"area":"trabalho"}"#),
            )
            .await?;
            assert_eq!(st, 404, "{id}: {j}");
            assert_eq!(j["erro"]["codigo"], "tarefa.pedido_nao_encontrado", "{id}");
        }
        Ok(())
    }
}
