#![forbid(unsafe_code)]
//! Rotas HTTP `/api/v1/config/agentes/*` (parte 1: contas, chaves, acessos,
//! fluxos de login conduzido, conferência, verificação sob demanda `EP12-04`
//! e modelos `EP12-03`).

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};
use zeroize::Zeroizing;

use crate::agentes_catalogo::CatalogoAgentes;
use crate::agentes_contas::{
    AVISO_COBRANCA_VERSAO, AVISO_RISCO_TIME_VERSAO, AVISO_TROCA_AUTO_VERSAO,
    GuardaChaveCandidataEmVoo, GuardaConferenciaEmVoo, MAX_LOGINS_EM_15_MIN, MAX_LOGINS_EM_24_H,
    MAX_REAUTH_EM_15_MIN, PRAZO_LOGIN_AGUARDANDO_ADMIN_S, PRAZO_LOGIN_EXECUCAO_S,
    ResultadoConferenciaBanco, ResultadoIsolamento, TTL_CODIGO_RAM_S,
    agendar_dreno_filas_perfil_bloqueado, aplicar_identidade_conferencia,
    aplicar_resultado_conferencia_no_banco, auditar_agentes,
    avaliar_isolamento_conferencia, contar_turnos_ativos_da_conta, emitir_aviso_dedup,
    emitir_evento_conta_alterada, emitir_evento_login, encaminhar_no, erro_campo_invalido,
    erro_com_detalhes, escopo_cofre_chave, estado_provedor_no_no, exigir_pessoa_completa,
    exigir_prova_agentes, expirar_logins_vencidos, garantir_cofre_local,
    garantir_linhas_cota_da_conta, garantir_no_em_nos_usuarios_so, listar_admins_ativos,
    marcar_provedor_desligado_no_no, nome_perfil_para_conta, novo_etag, novo_id_c10,
    prazo_conferencia_no, prazo_conferencia_no_comando_s, recomputar_estado_conta,
    tentar_concluir_remocao_conta, traduzir_erro_sql, validar_campos_permitidos,
    validar_url_verificacao_servidor,
};
use crate::agentes_url::{
    SegredoVolatil, apelido_valido, extrair_host_seguro, mascarar_chave_api, validar_codigo_colado,
    validar_formato_chave_api, validar_url_login,
};
use crate::api::{ErroApi, R};
use crate::autenticacao::Ator;
use crate::banco::NOS;
use crate::canal::No;
use crate::comandos;
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, util};

/// Prova opcional da criação de conta: com `desafio_id`, valida como antes; sem ele, a
/// sessão autenticada basta, mas as travas de quem pede continuam (pessoa, conta ativa, aparelho
/// e, na conta do time, administrador com acesso completo). O hash do resumo fica gravado.
/// `acao` é o código da ação do desafio (`agente_conta.criar`; estende a
/// `agente_conta.importar` e `agente_conta.adotar`).
pub(crate) async fn prova_opcional_criacao_conta(
    srv: &Srv,
    a: &Ator,
    cred: &Credencial,
    tipo_desafio: &'static str,
    acao: &str,
    resumo_acao: &Value,
    desafio_id: Option<&str>,
) -> Result<(Option<String>, String), ErroApi> {
    if let Some(id) = desafio_id.filter(|s| !s.trim().is_empty()) {
        let p =
            exigir_prova_agentes(srv, a, cred, tipo_desafio, acao, resumo_acao, Some(id)).await?;
        return Ok((Some(p.desafio_id), p.acao_hash));
    }
    let nucleo = srv.nucleo().ok_or_else(|| {
        ErroApi::novo(
            503,
            "servidor.indisponivel",
            "Domínio do núcleo indisponível.",
            true,
        )
    })?;
    let tipo = match tipo_desafio {
        "admin_nivel3" => crate::i2_comum::TipoProva::Nivel3,
        "titular_reauth" => crate::i2_comum::TipoProva::Titular,
        _ => {
            return Err(ErroApi::interno(
                "prova_opcional_criacao_conta: tipo de prova desconhecido",
            ));
        }
    };
    if let Err(e) = crate::i2_comum::exigir_travas_sem_desafio(nucleo, tipo, a, cred).await {
        if e.status == 403 {
            auditar_agentes(
                srv,
                &a.pessoa,
                "pessoa",
                "recusa_autorizacao",
                "",
                "",
                "",
                "",
                "negado",
                &e.codigo,
                tipo_desafio,
            )
            .await;
        }
        return Err(e);
    }
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(resumo_acao.to_string().as_bytes());
    let mut hash = String::with_capacity(64);
    for b in hasher.finalize().iter() {
        use std::fmt::Write as _;
        let _ = write!(hash, "{b:02x}");
    }
    Ok((None, hash))
}

// =========================================================================
// Helpers HTTP / Idempotência compartilhados com `agentes_rotas_extra`
// =========================================================================

pub(crate) fn json_resp(status: StatusCode, v: Value) -> Response {
    (status, axum::Json(v)).into_response()
}

pub(crate) fn erro_429_retry(codigo: &str, msg: &str, retry_s: u64) -> Response {
    let mut r = ErroApi::novo(429, codigo, msg, true).into_response();
    if let Ok(hv) = HeaderValue::from_str(&retry_s.max(1).to_string()) {
        r.headers_mut().insert(axum::http::header::RETRY_AFTER, hv);
    }
    r
}

/// M4 / A8 (revisão R1) / H10 / C10-15.6: verifica se a pessoa enxerga uma conta do time
/// (administrador ou alcance efetivo em `agentes_contas_alcance`, que respeita `so_propria`,
/// `quem_usa = 'todos'` e `agentes_contas_acessos`).
/// Quem não enxerga recebe sempre `404 conta.nao_encontrada` sem oráculo.
pub(crate) async fn pessoa_ve_conta_time(
    pool: &SqlitePool,
    pessoa: &str,
    conta_id: &str,
    eh_admin: bool,
) -> Result<bool, ErroApi> {
    if eh_admin {
        return Ok(true);
    }
    let ok: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM agentes_contas_alcance WHERE pessoa = ?1 AND conta_id = ?2 LIMIT 1",
    )
    .bind(pessoa)
    .bind(conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;
    Ok(ok.is_some())
}

/// A8 (revisão R1): valida que o nó não está revogado em `nos_usuarios_so` e que o provedor
/// não está desligado naquele nó (`409 provedor.desligado_no_no`).
async fn verificar_no_ativo_e_provedor_ligado(
    pool: &SqlitePool,
    no_id: &str,
    provedor: &str,
) -> Result<(), ErroApi> {
    let revogado: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM nos_usuarios_so WHERE no_id = ?1 AND revogado_em IS NOT NULL LIMIT 1",
    )
    .bind(no_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;
    if revogado.is_some() {
        return Err(ErroApi::novo(
            409,
            "no.revogado",
            "Este nó foi revogado e não aceita conferência ou verificação.",
            false,
        ));
    }
    let (desligado, _, mot) = estado_provedor_no_no(pool, no_id, provedor).await?;
    if desligado {
        return Err(erro_com_detalhes(
            409,
            "provedor.desligado_no_no",
            "Este provedor está desligado neste nó.",
            false,
            json!({ "motivo": mot.unwrap_or_else(|| "isolamento_reprovado".to_owned()) }),
        ));
    }
    Ok(())
}

/// M5 (revisão R1) / C10-13.5: limites de taxa persistidos em SQLite (sobrevivem a reinício):
/// - `5` fluxos por pessoa em `15 min`;
/// - `20` fluxos por pessoa em `24 h`;
/// - `3` reautenticações por conta em `15 min`.
async fn checar_taxa_login_persistida(
    pool: &SqlitePool,
    pessoa: &str,
    conta_reauth: Option<&str>,
) -> Result<(), u64> {
    let agora = util::agora_unix();
    let corte_15m = agora.saturating_sub(900);
    let corte_24h = agora.saturating_sub(86_400);

    let (qtd_15m, min_15m): (i64, Option<i64>) = sqlx::query_as(
        "SELECT COUNT(*), MIN(criado_em) FROM agentes_contas_logins \
          WHERE iniciado_por = ?1 AND criado_em >= ?2",
    )
    .bind(pessoa)
    .bind(corte_15m)
    .fetch_one(pool)
    .await
    .unwrap_or((0, None));
    if qtd_15m as usize >= MAX_LOGINS_EM_15_MIN {
        let espera = min_15m
            .map(|m| (m + 900 - agora).max(1) as u64)
            .unwrap_or(60);
        return Err(espera);
    }

    let (qtd_24h, min_24h): (i64, Option<i64>) = sqlx::query_as(
        "SELECT COUNT(*), MIN(criado_em) FROM agentes_contas_logins \
          WHERE iniciado_por = ?1 AND criado_em >= ?2",
    )
    .bind(pessoa)
    .bind(corte_24h)
    .fetch_one(pool)
    .await
    .unwrap_or((0, None));
    if qtd_24h >= MAX_LOGINS_EM_24_H {
        let espera = min_24h
            .map(|m| (m + 86_400 - agora).max(1) as u64)
            .unwrap_or(300);
        return Err(espera);
    }

    if let Some(cid) = conta_reauth {
        let (qtd_reauth, min_reauth): (i64, Option<i64>) = sqlx::query_as(
            "SELECT COUNT(*), MIN(criado_em) FROM agentes_contas_logins \
              WHERE conta_id = ?1 AND finalidade = 'reautenticar' AND criado_em >= ?2",
        )
        .bind(cid)
        .bind(corte_15m)
        .fetch_one(pool)
        .await
        .unwrap_or((0, None));
        if qtd_reauth >= MAX_REAUTH_EM_15_MIN {
            let espera = min_reauth
                .map(|m| (m + 900 - agora).max(1) as u64)
                .unwrap_or(60);
            return Err(espera);
        }
    }
    Ok(())
}

/// Mapeamento canônico de erro do nó em `perfil.criar` / `perfil.login_iniciar` para o vocabulário
/// `motivo_fim` de `C10-12.5` (`R2-3`).
fn motivo_fim_erro_comando_login(cod: &str) -> &'static str {
    if cod.starts_with("politica.") {
        "politica_local"
    } else if cod == "cli.integridade_violada" {
        "cli_integridade"
    } else if cod == "perfil.em_uso" {
        "perfil_em_uso"
    } else if cod == "no.desconectado" {
        "no_desconectado"
    } else if cod == "no.tempo_esgotado" {
        "preparo_expirou"
    } else {
        "cli_saiu_com_erro"
    }
}

/// M5 (revisão R1) / C10-12.8: efeitos obrigatórios quando um fluxo de login não conclui
/// (cancelado, expirado, URL recusada ou erro de `perfil.login_iniciar`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn aplicar_limpeza_login_nao_concluido(
    srv: &Arc<Srv>,
    login_id: &str,
    conta_id: Option<&str>,
    no_id: &str,
    finalidade: &str,
    perfil_antes: &str,
    cancelar_no: bool,
) {
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    srv.agentes.limpar_codigo_login(login_id);

    if cancelar_no && srv.conectado(no_id) {
        let _ = encaminhar_no(
            srv,
            no_id,
            "perfil.login_cancelar",
            json!({ "login": login_id }),
            Duration::from_secs(10),
        )
        .await;
    }

    let Some(cid) = conta_id else {
        return;
    };
    let pnome = nome_perfil_para_conta(cid);
    match finalidade {
        "conectar" => {
            // S2: jamais remove conta ou perfil que já concluiu (`ciclo != 'conectando'`).
            let ciclo_atual: Option<String> =
                sqlx::query_scalar("SELECT ciclo FROM agentes_contas WHERE conta_id = ?1")
                    .bind(cid)
                    .fetch_optional(pool)
                    .await
                    .ok()
                    .flatten();
            if ciclo_atual.as_deref() != Some("conectando") {
                return;
            }
            let removido_no = if srv.conectado(no_id) {
                matches!(
                    encaminhar_no(
                        srv,
                        no_id,
                        "perfil.remover",
                        json!({ "perfil": pnome }),
                        Duration::from_secs(10),
                    )
                    .await,
                    Ok(comandos::Resultado::Resposta(ref v)) if v["ok"] == true
                )
            } else {
                false
            };
            // H10: garante `pausada = 0` ao transicionar `conectando -> removendo` (CHECK 050:626).
            let upd_rem = sqlx::query(
                "UPDATE agentes_contas SET ciclo = 'removendo', pausada = 0, \
                    estado_tecnico = 'indisponivel', estado_conta = 'indisponivel', \
                    motivo_estado = 'em_remocao', atualizada_em = ?1 \
                  WHERE conta_id = ?2 AND ciclo = 'conectando'",
            )
            .bind(agora)
            .bind(cid)
            .execute(pool)
            .await;
            if !matches!(upd_rem, Ok(r) if r.rows_affected() == 1) {
                return;
            }
            if removido_no || srv.conectado(no_id) {
                let _ = sqlx::query("DELETE FROM agentes_contas_perfis WHERE conta_id = ?1")
                    .bind(cid)
                    .execute(pool)
                    .await;
                let _ = sqlx::query(
                    "DELETE FROM agentes_contas WHERE conta_id = ?1 AND ciclo = 'removendo'",
                )
                .bind(cid)
                .execute(pool)
                .await;
            } else {
                let _ = sqlx::query(
                    "UPDATE agentes_contas_perfis SET estado_local = 'removendo', atualizado_em = ?1 \
                      WHERE conta_id = ?2 AND no_id = ?3",
                )
                .bind(agora)
                .bind(cid)
                .bind(no_id)
                .execute(pool)
                .await;
            }
        }
        "materializar" => {
            // S2: só limpa no nó e no banco se o perfil neste nó ainda estiver em `conectando`.
            let est_local: Option<String> = sqlx::query_scalar(
                "SELECT estado_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = ?2",
            )
            .bind(cid)
            .bind(no_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
            if est_local.as_deref() != Some("conectando") {
                return;
            }
            if srv.conectado(no_id) {
                let _ = encaminhar_no(
                    srv,
                    no_id,
                    "perfil.remover",
                    json!({ "perfil": pnome }),
                    Duration::from_secs(10),
                )
                .await;
            }
            let _ = sqlx::query(
                "DELETE FROM agentes_contas_perfis \
                  WHERE conta_id = ?1 AND no_id = ?2 AND estado_local = 'conectando'",
            )
            .bind(cid)
            .bind(no_id)
            .execute(pool)
            .await;
            let _ = recomputar_estado_conta(srv, cid).await;
        }
        "reautenticar" => {
            let restaurar = if perfil_antes.is_empty() {
                "sem_login"
            } else {
                perfil_antes
            };
            let _ = sqlx::query(
                "UPDATE agentes_contas_perfis \
                    SET estado_local = ?1, atualizado_em = ?2 \
                  WHERE conta_id = ?3 AND no_id = ?4 AND estado_local = 'em_manutencao'",
            )
            .bind(restaurar)
            .bind(agora)
            .bind(cid)
            .bind(no_id)
            .execute(pool)
            .await;
            let _ = recomputar_estado_conta(srv, cid).await;
        }
        _ => {}
    }
}

pub(crate) fn ler_corpo_json(b: &Bytes) -> Result<Value, ErroApi> {
    if b.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice::<Value>(b)
        .map_err(|_| erro_campo_invalido("/"))
        .and_then(|v| {
            if v.is_object() {
                Ok(v)
            } else {
                Err(erro_campo_invalido("/"))
            }
        })
}

pub(crate) fn param_query<'a>(uri: &'a Uri, nome: &str) -> Option<&'a str> {
    uri.query()?.split('&').find_map(|p| {
        let (k, v) = p.split_once('=')?;
        (k == nome).then_some(v)
    })
}

pub(crate) fn checar_idempotencia(
    srv: &Srv,
    pessoa: &str,
    metodo: &str,
    rota: &str,
    headers: &HeaderMap,
    corpo_hash: &str,
) -> Result<(Option<String>, Option<Response>), ErroApi> {
    let Some(chave_cli) = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok((None, None));
    };
    if chave_cli.len() > 128 || chave_cli.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(erro_campo_invalido("/Idempotency-Key"));
    }
    if let Some((status, resp_json)) =
        comandos::verificar_idempotencia_http(srv, pessoa, metodo, rota, chave_cli, corpo_hash)?
        && let Ok(mut v) = serde_json::from_str::<Value>(&resp_json)
    {
        v["repetida"] = json!(true);
        let st = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
        return Ok((Some(chave_cli.to_owned()), Some(json_resp(st, v))));
    }
    Ok((Some(chave_cli.to_owned()), None))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn salvar_idempotencia(
    srv: &Srv,
    pessoa: &str,
    metodo: &str,
    rota: &str,
    chave: Option<&str>,
    corpo_hash: &str,
    status: StatusCode,
    corpo: &Value,
) {
    if let Some(k) = chave {
        comandos::salvar_idempotencia_http(
            srv,
            pessoa,
            metodo,
            rota,
            k,
            corpo_hash,
            status.as_u16(),
            &corpo.to_string(),
        );
    }
}

/// Carrega a projeção JSON canônica de uma conta (`C10-30.1`), aplicando estritamente
/// a visibilidade de `C10-09.3` e `C10-34`.
pub(crate) async fn montar_conta_json(
    pool: &SqlitePool,
    conta_id: &str,
    viewer: &str,
    viewer_admin: bool,
    escopo_instalacao: bool,
) -> Result<Option<Value>, ErroApi> {
    let row = sqlx::query(
        "SELECT c.conta_id, c.escopo_conta, c.dono_pessoa, c.provedor, c.tipo, c.variante, \
                c.apelido, c.quem_usa, c.estado_conta, c.motivo_estado, c.pausada, c.ciclo, \
                c.identificacao_mascarada, c.identificacao, c.impressao_identidade, c.plano_rotulo, \
                c.prioridade, c.sessoes_acordadas_max, c.risco_aceito_em, c.etag, \
                k.sufixo_mascarado, k.rotacionado_em \
           FROM agentes_contas c \
           LEFT JOIN chaves_cofre k ON k.id = c.chave_cofre_id \
          WHERE c.conta_id = ?1",
    )
    .bind(conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some(r) = row else {
        return Ok(None);
    };

    let escopo_conta: String = r
        .try_get("escopo_conta")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let dono_pessoa: Option<String> = r
        .try_get("dono_pessoa")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let provedor: String = r
        .try_get("provedor")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let tipo: String = r
        .try_get("tipo")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let variante: String = r
        .try_get("variante")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let apelido: String = r
        .try_get("apelido")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let quem_usa: String = r
        .try_get("quem_usa")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let estado_conta: String = r
        .try_get("estado_conta")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let motivo_estado: String = r
        .try_get("motivo_estado")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let pausada: i64 = r
        .try_get("pausada")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let ciclo: String = r
        .try_get("ciclo")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let id_masc_db: String = r
        .try_get("identificacao_mascarada")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let id_inteira_db: Option<String> = r
        .try_get("identificacao")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let imp_id: Option<String> = r
        .try_get("impressao_identidade")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let plano_rotulo: String = r
        .try_get("plano_rotulo")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let prioridade: i64 = r
        .try_get("prioridade")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let sessoes_max: Option<i64> = r
        .try_get("sessoes_acordadas_max")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let risco_aceito_em: Option<i64> = r
        .try_get("risco_aceito_em")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let etag: String = r
        .try_get("etag")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let sufixo_chave: Option<String> = r
        .try_get("sufixo_mascarado")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let rotacionada_em: Option<i64> = r
        .try_get("rotacionado_em")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let eh_dono_pessoal = escopo_conta == "pessoal" && dono_pessoa.as_deref() == Some(viewer);
    let pode_usar: bool = sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM agentes_contas_alcance WHERE pessoa = ?1 AND conta_id = ?2",
    )
    .bind(viewer)
    .bind(conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?
    .is_some();

    let pode_manter: bool = sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM agentes_contas_mantenedores WHERE pessoa = ?1 AND conta_id = ?2",
    )
    .bind(viewer)
    .bind(conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?
    .is_some();

    let eh_padrao: bool = sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM agentes_contas_padrao WHERE pessoa = ?1 AND provedor = ?2 AND conta_id = ?3",
    )
    .bind(viewer)
    .bind(&provedor)
    .bind(conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?
    .is_some();

    // Privacidade estrita (`C10-09.3` e `C10-34`):
    // - Membro em conta do time: `identificacao_mascarada = ""`, sem lista de acessos e só nós dele.
    // - Admin em `?escopo=instalacao` vendo pessoal de outrem: `identificacao_mascarada = ""`.
    // - Leo #104672: o e-mail inteiro (`identificacao`) segue a mesma regra; vazio enquanto a
    //   conferência da conta não trouxe o rótulo.
    let (identificacao_visivel, identificacao_inteira) =
        if eh_dono_pessoal || (escopo_conta == "time" && viewer_admin) {
            (id_masc_db, id_inteira_db.unwrap_or_default())
        } else {
            (String::new(), String::new())
        };

    let perfis_rows = sqlx::query(
        "SELECT f.no_id, f.estado_local, f.motivo_local, f.conferido_em, n.dono_pessoa \
           FROM agentes_contas_perfis f \
           JOIN nos_usuarios_so n ON n.no_id = f.no_id \
          WHERE f.conta_id = ?1 \
          ORDER BY f.no_id ASC",
    )
    .bind(conta_id)
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let mut perfis = Vec::new();
    for pr in perfis_rows {
        let nid: String = pr
            .try_get("no_id")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let est_l: String = pr
            .try_get("estado_local")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let mot_l: String = pr
            .try_get("motivo_local")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let conf_em: Option<i64> = pr
            .try_get("conferido_em")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let dono_no: String = pr
            .try_get("dono_pessoa")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;

        // Membro em conta do time só vê os próprios nós (TC10-06).
        if escopo_conta == "time" && !viewer_admin && dono_no != viewer {
            continue;
        }
        let mut p_obj = json!({
            "no_id": nid,
            "estado_local": est_l,
            "motivo_local": mot_l,
            "conferido_em": conf_em,
        });
        if escopo_conta == "time" && viewer_admin {
            p_obj["dono"] = json!(dono_no);
        }
        perfis.push(p_obj);
    }

    let chave_json = if tipo == "chave_api" {
        sufixo_chave.map(|suf| {
            json!({
                "sufixo_mascarado": suf,
                "rotacionada_em": rotacionada_em,
            })
        })
    } else {
        None
    };

    let pode_gerir = (eh_dono_pessoal || (escopo_conta == "time" && viewer_admin))
        && tipo != "sem_conta"
        && ciclo != "removendo";

    let mut obj = json!({
        "conta_id": conta_id,
        "escopo_conta": escopo_conta,
        "provedor": provedor,
        "tipo": tipo,
        "variante": variante,
        "apelido": apelido,
        "identificacao_mascarada": identificacao_visivel,
        "identificacao": identificacao_inteira,
        "plano_rotulo": plano_rotulo,
        "estado_conta": estado_conta,
        "motivo_estado": motivo_estado,
        "pausada": pausada == 1,
        "ciclo": ciclo,
        "padrao": eh_padrao,
        "prioridade": prioridade,
        "sessoes_acordadas_max": sessoes_max,
        "chave": chave_json,
        "identidade_conhecida": imp_id.is_some(),
        "perfis": perfis,
        "pode": {
            "usar": pode_usar,
            "manter": pode_manter,
            "renomear": pode_gerir,
            "pausar": pode_gerir,
            "reautenticar": (pode_gerir || (escopo_conta == "time" && pode_usar)) && tipo == "login_assinatura",
            "remover": pode_gerir,
            "tornar_padrao": pode_usar && tipo != "chave_api",
        },
        "etag": etag,
    });

    if escopo_instalacao && escopo_conta == "pessoal" && viewer_admin {
        obj["dono_pessoa"] = json!(dono_pessoa);
    }

    if escopo_conta == "time" && viewer_admin {
        let acessos: Vec<String> = sqlx::query_scalar(
            "SELECT pessoa FROM agentes_contas_acessos WHERE conta_id = ?1 ORDER BY pessoa ASC",
        )
        .bind(conta_id)
        .fetch_all(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        obj["quem_usa"] = json!(quem_usa);
        obj["acessos"] = json!(acessos);
        obj["risco_aceito_em"] = json!(risco_aceito_em);
    }

    Ok(Some(obj))
}

pub(crate) async fn montar_fila_json(pool: &SqlitePool, pessoa: &str) -> Result<Value, ErroApi> {
    type FilaCfgRow = (i64, i64, i64, String, String, String, String);
    let cfg: Option<FilaCfgRow> = sqlx::query_as(
        "SELECT troca_automatica, retornar_a_primaria, esperar_no_limite, estrategia, etag, \
                redefinicao_modo, redefinicao_chrome_sessao \
           FROM agentes_fila_config WHERE pessoa = ?1",
    )
    .bind(pessoa)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let (troca, retornar, esperar, estrategia, etag, redef_modo, redef_sessao) = cfg
        .unwrap_or_else(|| {
            (
                0,
                0,
                0,
                crate::agentes_limites::ESTRATEGIA_FILA_PADRAO.to_owned(),
                "fila-inicial".to_owned(),
                crate::agentes_redefinicao::REDEFINICAO_MODO_PADRAO.to_owned(),
                String::new(),
            )
        });
    let redef_modo_norm = crate::agentes_redefinicao::ModoRedefinicao::parse(&redef_modo)
        .unwrap_or_else(crate::agentes_redefinicao::ModoRedefinicao::padrao)
        .as_str();
    let itens_rows = sqlx::query(
        "SELECT conta_id, posicao, entra, cobranca_confirmada_em \
           FROM agentes_fila_itens WHERE pessoa = ?1 ORDER BY posicao ASC",
    )
    .bind(pessoa)
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let mut itens = Vec::with_capacity(itens_rows.len());
    for r in itens_rows {
        let cid: String = r
            .try_get("conta_id")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let pos: i64 = r
            .try_get("posicao")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let entra: i64 = r
            .try_get("entra")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let cob: Option<i64> = r
            .try_get("cobranca_confirmada_em")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        itens.push(json!({
            "conta_id": cid,
            "posicao": pos,
            "entra": entra == 1,
            "cobranca_confirmada": cob.is_some(),
        }));
    }

    Ok(json!({
        "troca_automatica": troca == 1,
        "retornar_a_primaria": retornar == 1,
        "esperar_no_limite": esperar == 1,
        "estrategia": estrategia,
        "redefinicao_modo": redef_modo_norm,
        "redefinicao_chrome_sessao": redef_sessao,
        "itens": itens,
        "etag": etag,
    }))
}

// =========================================================================
// 1. GET /api/v1/config/agentes/contas
// =========================================================================

pub async fn listar_contas(
    State(srv): State<Arc<Srv>>,
    _h: HeaderMap,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> R {
    let a = ident.ator()?;
    let escopo_q = param_query(&uri, "escopo");
    let escopo_inst = escopo_q == Some("instalacao");
    if let Some(eq) = escopo_q
        && eq != "instalacao"
        && eq != "minhas"
    {
        return Err(erro_campo_invalido("/escopo"));
    }
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, false, escopo_inst, false).await?;
    let pool = srv.banco.pool_nucleo();
    let cat = CatalogoAgentes::global();

    // Contas visíveis ao ator (ou todas na instalação para admin com `?escopo=instalacao`).
    let contas_ids: Vec<String> = if escopo_inst {
        sqlx::query_scalar(
            "SELECT conta_id FROM agentes_contas ORDER BY provedor ASC, escopo_conta ASC, prioridade ASC, conta_id ASC",
        )
        .fetch_all(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?
    } else if ctx.admin {
        sqlx::query_scalar(
            "SELECT conta_id FROM agentes_contas \
              WHERE (escopo_conta = 'pessoal' AND dono_pessoa = ?1) \
                 OR escopo_conta = 'time' \
              ORDER BY provedor ASC, escopo_conta ASC, prioridade ASC, conta_id ASC",
        )
        .bind(&ctx.pessoa)
        .fetch_all(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?
    } else {
        sqlx::query_scalar(
            "SELECT DISTINCT c.conta_id \
               FROM agentes_contas c \
               LEFT JOIN agentes_contas_alcance v ON v.conta_id = c.conta_id AND v.pessoa = ?1 \
              WHERE (c.escopo_conta = 'pessoal' AND c.dono_pessoa = ?1) \
                 OR (v.conta_id IS NOT NULL AND c.escopo_conta != 'pessoal') \
              ORDER BY c.provedor ASC, c.escopo_conta ASC, c.prioridade ASC, c.conta_id ASC",
        )
        .bind(&ctx.pessoa)
        .fetch_all(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?
    };

    let mut contas_json = Vec::with_capacity(contas_ids.len());
    for cid in &contas_ids {
        if let Some(c) = montar_conta_json(pool, cid, &ctx.pessoa, ctx.admin, escopo_inst).await? {
            contas_json.push(c);
        }
    }

    // Resumo por provedor (6 estados de agente de `C10-22.4` / `TC10-24`).
    let mut agentes_json = Vec::new();
    for &prov in cat.todos_provedores() {
        let regra: String = sqlx::query_scalar(
            "SELECT regra FROM agentes_contas_regras WHERE pessoa = ?1 AND provedor = ?2",
        )
        .bind(&ctx.pessoa)
        .bind(prov)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?
        .unwrap_or_else(|| "so_propria".to_owned());

        let padrao_id: Option<String> = sqlx::query_scalar(
            "SELECT conta_id FROM agentes_contas_padrao WHERE pessoa = ?1 AND provedor = ?2",
        )
        .bind(&ctx.pessoa)
        .bind(prov)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

        let pessoais_qtd: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM agentes_contas \
              WHERE escopo_conta = 'pessoal' AND dono_pessoa = ?1 AND provedor = ?2 AND ciclo != 'removendo'",
        )
        .bind(&ctx.pessoa)
        .bind(prov)
        .fetch_one(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

        let (ligado, motivo_desligado, tipos_aceitos, forma_login) =
            if let Some(e) = cat.entrada(prov) {
                if e.desligada.is_some() {
                    (
                        false,
                        Some("entrada_desligada"),
                        e.tipos_c10(),
                        e.forma_login(),
                    )
                } else {
                    (true, None, e.tipos_c10(), e.forma_login())
                }
            } else {
                (false, Some("sem_entrada"), vec![], None)
            };

        // M9 (revisão R1) / C10-22.4: exatamente os 6 valores fechados:
        // `nao_instalado`, `conectado_propria`, `conectado_time`, `login_vencido`,
        // `nao_conectado`, `nao_conferido`.
        let estado_agente = if !ligado {
            "nao_instalado"
        } else {
            let mut tem_propria_ativa = false;
            let mut tem_time_ativa = false;
            let mut tem_vencida = false;
            let mut tem_nao_conferida = false;
            for c in &contas_json {
                if c["provedor"].as_str() != Some(prov) || c["pode"]["usar"] != true {
                    continue;
                }
                let esc = c["escopo_conta"].as_str().unwrap_or("");
                let est = c["estado_conta"].as_str().unwrap_or("");
                if est == "ativa" {
                    if esc == "pessoal" {
                        tem_propria_ativa = true;
                    } else {
                        tem_time_ativa = true;
                    }
                } else if matches!(est, "login_vencido" | "verificacao_pendente") {
                    tem_vencida = true;
                } else if est == "indisponivel" {
                    tem_nao_conferida = true;
                }
            }
            if tem_propria_ativa {
                "conectado_propria"
            } else if tem_time_ativa {
                "conectado_time"
            } else if tem_vencida {
                "login_vencido"
            } else if tem_nao_conferida {
                "nao_conferido"
            } else {
                "nao_conectado"
            }
        };

        agentes_json.push(json!({
            "provedor": prov,
            "ligado": ligado,
            "motivo_desligado": motivo_desligado,
            "estado_agente": estado_agente,
            "tipos_aceitos": tipos_aceitos,
            "forma_login": forma_login,
            "teto_pessoais": cat.teto_pessoais(prov, srv.cfg.limites.contas_pessoais_por_provedor),
            "pessoais_qtd": pessoais_qtd,
            "padrao_conta_id": padrao_id,
            "regra": regra,
        }));
    }

    // Perfis locais não registrados reportados pelos nós do usuário.
    let registrados: HashSet<(String, String)> = sqlx::query_as::<_, (String, String)>(
        "SELECT no_id, perfil_nome FROM agentes_contas_perfis",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?
    .into_iter()
    .collect();

    let mut nao_registrados = Vec::new();
    let nos_srv: Vec<(String, No)> = srv.banco.listar(NOS).map_err(|e| ErroApi::interno(&e))?;
    for (_, n) in nos_srv {
        if n.estado != "ativo" {
            continue;
        }
        if !escopo_inst && n.dono != ctx.pessoa {
            continue;
        }
        if let Some(arr) = n
            .ultimo_no_estado
            .as_ref()
            .and_then(|u| u["perfis"].as_array())
        {
            for item in arr {
                let pnome = item["perfil"]
                    .as_str()
                    .or_else(|| item["nome"].as_str())
                    .unwrap_or("");
                let ag = item["agente"].as_str().unwrap_or("");
                if !pnome.is_empty()
                    && !ag.is_empty()
                    && !registrados.contains(&(n.no.clone(), pnome.to_owned()))
                {
                    nao_registrados.push(json!({
                        "no_id": n.no,
                        "perfil": pnome,
                        "agente": ag,
                    }));
                }
            }
        }
    }

    // Provedores desligados nos nós.
    let desl_rows = if escopo_inst {
        sqlx::query(
            "SELECT no_id, provedor, motivo, desligado_em, prova_ok_em \
               FROM agentes_provedores_nos WHERE estado = 'desligado' ORDER BY no_id, provedor",
        )
        .fetch_all(pool)
        .await
    } else {
        sqlx::query(
            "SELECT d.no_id, d.provedor, d.motivo, d.desligado_em, d.prova_ok_em \
               FROM agentes_provedores_nos d \
               JOIN nos_usuarios_so n ON n.no_id = d.no_id \
              WHERE d.estado = 'desligado' AND n.dono_pessoa = ?1 \
              ORDER BY d.no_id, d.provedor",
        )
        .bind(&ctx.pessoa)
        .fetch_all(pool)
        .await
    }
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let mut prov_desligados = Vec::with_capacity(desl_rows.len());
    for r in desl_rows {
        prov_desligados.push(json!({
            "no_id": r.try_get::<String, _>("no_id").map_err(|e| ErroApi::interno(&e.to_string()))?,
            "provedor": r.try_get::<String, _>("provedor").map_err(|e| ErroApi::interno(&e.to_string()))?,
            "motivo": r.try_get::<String, _>("motivo").map_err(|e| ErroApi::interno(&e.to_string()))?,
            "desligado_em": r.try_get::<Option<i64>, _>("desligado_em").map_err(|e| ErroApi::interno(&e.to_string()))?,
            "prova_ok_em": r.try_get::<Option<i64>, _>("prova_ok_em").map_err(|e| ErroApi::interno(&e.to_string()))?,
        }));
    }

    // O portal preserva o campo `provedores_sem_prova_no_no` no contrato como lista vazia: não
    // exigimos mais prova de isolamento prévia antes de conectar por assinatura (provas reprovadas
    // continuam bloqueando via `provedores_desligados_no_no`).
    let sem_prova: Vec<Value> = Vec::new();

    // Resíduos (`estado_local IN ('removendo', 'ausente')`).
    let res_rows = if ctx.admin {
        sqlx::query(
            "SELECT f.conta_id, f.no_id, f.motivo_local, f.atualizado_em \
               FROM agentes_contas_perfis f \
               JOIN agentes_contas c ON c.conta_id = f.conta_id \
              WHERE f.estado_local IN ('removendo', 'ausente') \
                AND (c.escopo_conta = 'time' OR c.dono_pessoa = ?1) \
              ORDER BY f.atualizado_em DESC",
        )
        .bind(&ctx.pessoa)
        .fetch_all(pool)
        .await
    } else {
        sqlx::query(
            "SELECT f.conta_id, f.no_id, f.motivo_local, f.atualizado_em \
               FROM agentes_contas_perfis f \
               JOIN agentes_contas c ON c.conta_id = f.conta_id \
              WHERE f.estado_local IN ('removendo', 'ausente') \
                AND c.escopo_conta = 'pessoal' AND c.dono_pessoa = ?1 \
              ORDER BY f.atualizado_em DESC",
        )
        .bind(&ctx.pessoa)
        .fetch_all(pool)
        .await
    }
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let mut residuos = Vec::with_capacity(res_rows.len());
    for r in res_rows {
        residuos.push(json!({
            "conta_id": r.try_get::<String, _>("conta_id").map_err(|e| ErroApi::interno(&e.to_string()))?,
            "no_id": r.try_get::<String, _>("no_id").map_err(|e| ErroApi::interno(&e.to_string()))?,
            "motivo_local": r.try_get::<String, _>("motivo_local").map_err(|e| ErroApi::interno(&e.to_string()))?,
            "desde": r.try_get::<i64, _>("atualizado_em").map_err(|e| ErroApi::interno(&e.to_string()))?,
        }));
    }

    let fila = montar_fila_json(pool, &ctx.pessoa).await?;

    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "atualizado_em": util::agora_unix(),
            "agentes": agentes_json,
            "contas": contas_json,
            "perfis_locais_nao_registrados": nao_registrados,
            "provedores_desligados_no_no": prov_desligados,
            "provedores_sem_prova_no_no": sem_prova,
            "residuos": residuos,
            "fila": fila,
            "avisos_vigentes": {
                "cobranca": AVISO_COBRANCA_VERSAO,
                "risco_time": AVISO_RISCO_TIME_VERSAO,
                "troca_automatica": AVISO_TROCA_AUTO_VERSAO,
            }
        }),
    ))
}

fn motivo_conferencia_eh_prazo(res: &Value) -> bool {
    matches!(
        res["motivo"].as_str(),
        Some("initialize_prazo_esgotado" | "sessao_prazo_esgotado" | "prazo_estado")
    )
}

async fn limpar_criacao_chave_api_pendente(
    srv: &Arc<Srv>,
    conta_id: &str,
    chave_id: &str,
    no_id: &str,
    perfil_nome: &str,
    remover_no: bool,
) {
    if remover_no && srv.conectado(no_id) {
        let _ = encaminhar_no(
            srv,
            no_id,
            "perfil.remover",
            json!({ "perfil": perfil_nome }),
            Duration::from_secs(10),
        )
        .await;
    }
    let pool = srv.banco.pool_nucleo();
    if let Ok(mut tx) = pool.begin_with("BEGIN IMMEDIATE").await {
        let _ = sqlx::query(
            "DELETE FROM agentes_contas_perfis \
              WHERE conta_id = ?1 \
                AND EXISTS (SELECT 1 FROM agentes_contas WHERE conta_id = ?1 AND ciclo = 'conectando')",
        )
        .bind(conta_id)
        .execute(&mut *tx)
        .await;
        let _ =
            sqlx::query("DELETE FROM agentes_contas WHERE conta_id = ?1 AND ciclo = 'conectando'")
                .bind(conta_id)
                .execute(&mut *tx)
                .await;
        let _ = sqlx::query(
            "DELETE FROM chaves_cofre \
              WHERE id = ?1 \
                AND NOT EXISTS (SELECT 1 FROM agentes_contas WHERE chave_cofre_id = ?1)",
        )
        .bind(chave_id)
        .execute(&mut *tx)
        .await;
        let _ = tx.commit().await;
    }
}

/// Guarda RAII para garantir que o cancelamento do pedido HTTP durante `perfil.criar` /
/// `perfil.conferir` não deixe conta `chave_api` órfã em `ciclo = 'conectando'` nem chave no cofre.
struct GuardaCriacaoChaveApi {
    srv: Arc<Srv>,
    conta_id: String,
    chave_id: String,
    no_id: String,
    perfil_nome: String,
    remover_no: bool,
    armada: bool,
}

impl GuardaCriacaoChaveApi {
    fn nova(
        srv: Arc<Srv>,
        conta_id: String,
        chave_id: String,
        no_id: String,
        perfil_nome: String,
    ) -> Self {
        Self {
            srv,
            conta_id,
            chave_id,
            no_id,
            perfil_nome,
            remover_no: false,
            armada: true,
        }
    }

    fn marcar_perfil_no_no(&mut self) {
        self.remover_no = true;
    }

    fn desarmar(&mut self) {
        self.armada = false;
    }
}

impl Drop for GuardaCriacaoChaveApi {
    fn drop(&mut self) {
        if !self.armada {
            return;
        }
        let srv = self.srv.clone();
        let conta_id = std::mem::take(&mut self.conta_id);
        let chave_id = std::mem::take(&mut self.chave_id);
        let no_id = std::mem::take(&mut self.no_id);
        let perfil_nome = std::mem::take(&mut self.perfil_nome);
        let remover_no = self.remover_no;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                limpar_criacao_chave_api_pendente(
                    &srv,
                    &conta_id,
                    &chave_id,
                    &no_id,
                    &perfil_nome,
                    remover_no,
                )
                .await;
            });
        }
    }
}

// =========================================================================
// 2. POST /api/v1/config/agentes/contas
// =========================================================================

pub async fn criar_conta(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    body: Bytes,
) -> R {
    let a = ident.ator()?;
    let d = ler_corpo_json(&body)?;
    validar_campos_permitidos(
        &d,
        &[
            "provedor",
            "tipo",
            "variante",
            "escopo_conta",
            "apelido",
            "no_id",
            "quem_usa",
            "acessos",
            "chave",
            "cobranca",
            "risco",
            "desafio_id",
        ],
    )?;

    let escopo_conta = d["escopo_conta"]
        .as_str()
        .filter(|s| matches!(*s, "pessoal" | "time"))
        .ok_or_else(|| erro_campo_invalido("/escopo_conta"))?;
    let eh_time = escopo_conta == "time";
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, eh_time, eh_time).await?;

    // Idempotência com HMAC sobre corpo mascarando qualquer chave de API (`C10-05.6`).
    let corpo_hash = srv.agentes.resumo_corpo_idempotencia(&d.to_string());
    let (chave_idem, replay) = checar_idempotencia(
        &srv,
        &ctx.pessoa,
        "POST",
        "/api/v1/config/agentes/contas",
        &headers,
        &corpo_hash,
    )?;
    if let Some(resp) = replay {
        return Ok(resp);
    }

    let provedor = d["provedor"]
        .as_str()
        .filter(|s| util::id_valido(s) && *s == s.to_ascii_lowercase())
        .ok_or_else(|| erro_campo_invalido("/provedor"))?;
    let tipo = d["tipo"]
        .as_str()
        .filter(|s| matches!(*s, "login_assinatura" | "chave_api" | "token_longo"))
        .ok_or_else(|| erro_campo_invalido("/tipo"))?;
    let variante = d
        .get("variante")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    if variante.len() > 32 || variante.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(erro_campo_invalido("/variante"));
    }
    if provedor == "opencode"
        && tipo == "chave_api"
        && !matches!(
            variante.as_str(),
            "" | "opencode" | "gemini" | "google" | "assinatura" | "credito_avulso" | "agregador"
        )
    {
        return Err(erro_campo_invalido("/variante"));
    }
    // DeepSeek Harness: `deepseek` (DEEPSEEK_API_KEY) ou `lyber` (LYBER_API_KEY). Variante fora da
    // lista cairia na chave da DeepSeek e o turno falharia só na hora de usar.
    if provedor == "deepseek"
        && tipo == "chave_api"
        && !matches!(variante.as_str(), "" | "deepseek" | "lyber")
    {
        return Err(erro_campo_invalido("/variante"));
    }
    if let Some(ap_v) = d.get("apelido")
        && !ap_v.is_null()
        && !ap_v.is_string()
    {
        return Err(erro_campo_invalido("/apelido"));
    }
    let no_id = d["no_id"]
        .as_str()
        .filter(|s| util::id_valido(s))
        .ok_or_else(|| erro_campo_invalido("/no_id"))?;

    // Confere tipo/provedor antes de tocar em nó ou banco (`TC10-10`).
    let pool = srv.banco.pool_nucleo();
    let apelido = match d.get("apelido").and_then(Value::as_str).map(str::trim) {
        Some(s) if !s.is_empty() => {
            if !apelido_valido(s) {
                return Err(erro_campo_invalido("/apelido"));
            }
            s.to_owned()
        }
        _ => gerar_apelido_automatico(pool, escopo_conta, &ctx.pessoa, provedor).await,
    };
    let (prov_desl, prova_ok_no, _) = estado_provedor_no_no(pool, no_id, provedor).await?;
    let entrada =
        match CatalogoAgentes::global().conferir_provedor_e_tipo(provedor, tipo, prova_ok_no) {
            Ok(e) => e,
            Err((cod, mot, msg)) => {
                return Err(erro_com_detalhes(
                    422,
                    cod,
                    msg,
                    false,
                    json!({ "motivo": mot }),
                ));
            }
        };
    if prov_desl {
        return Err(erro_com_detalhes(
            422,
            "conta.provedor_desligado",
            "Este provedor está desligado neste nó até nova prova de isolamento.",
            false,
            json!({ "motivo": "isolamento_nao_provado" }),
        ));
    }

    // Confere nó próprio (`S-22`, `A7`) e revogação.
    let no_reg = garantir_no_em_nos_usuarios_so(&srv, no_id).await?;
    if no_reg.dono != ctx.pessoa {
        return Err(ErroApi::novo(
            403,
            "no.isolamento_usuario_so",
            "Só é possível criar conta no próprio nó.",
            false,
        ));
    }
    if no_reg.estado != "ativo" {
        return Err(ErroApi::novo(
            409,
            "no.revogado",
            "O nó informado está revogado.",
            false,
        ));
    }
    // Se o último estado do nó reportou CLI ausente/corrompida para este agente, recusa.
    if let Some(u) = &no_reg.ultimo_no_estado
        && let Some(ag_info) = u["agentes"].as_array().and_then(|arr| {
            arr.iter().find(|x| {
                x["agente"].as_str() == Some(provedor) || x["id"].as_str() == Some(provedor)
            })
        })
    {
        if ag_info["corrompida"] == true || ag_info["estado"].as_str() == Some("cli_corrompida") {
            return Err(erro_com_detalhes(
                422,
                "conta.provedor_desligado",
                "CLI do provedor marcada como corrompida neste nó.",
                false,
                json!({ "motivo": "cli_corrompida" }),
            ));
        }
        if ag_info["instalado"] == false || ag_info["estado"].as_str() == Some("cli_ausente") {
            return Err(erro_com_detalhes(
                422,
                "conta.provedor_desligado",
                "CLI do provedor não está instalada neste nó.",
                false,
                json!({ "motivo": "cli_ausente" }),
            ));
        }
    }

    // Confere tetos configurados (`TC10-19`).
    if escopo_conta == "pessoal" {
        let atual_qtd: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM agentes_contas \
              WHERE escopo_conta = 'pessoal' AND dono_pessoa = ?1 AND provedor = ?2 AND ciclo != 'removendo'",
        )
        .bind(&ctx.pessoa)
        .bind(provedor)
        .fetch_one(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        if atual_qtd as usize >= entrada.teto_pessoais(srv.cfg.limites.contas_pessoais_por_provedor)
        {
            return Err(ErroApi::novo(
                422,
                "conta.teto_pessoal",
                "Limite de contas pessoais deste provedor atingido.",
                false,
            ));
        }
    } else {
        let atual_qtd: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM agentes_contas \
              WHERE escopo_conta = 'time' AND tipo != 'sem_conta' AND provedor = ?1 AND ciclo != 'removendo'",
        )
        .bind(provedor)
        .fetch_one(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        if atual_qtd as usize >= srv.cfg.limites.contas_time_por_provedor {
            return Err(ErroApi::novo(
                422,
                "conta.teto_time",
                "Limite de contas do time deste provedor atingido.",
                false,
            ));
        }
    }

    let quem_usa = if escopo_conta == "pessoal" {
        if d.get("quem_usa").is_some_and(|v| !v.is_null()) {
            return Err(erro_campo_invalido("/quem_usa"));
        }
        "dono"
    } else {
        match d.get("quem_usa").and_then(Value::as_str).unwrap_or("lista") {
            "lista" => "lista",
            "todos" => "todos",
            _ => return Err(erro_campo_invalido("/quem_usa")),
        }
    };

    let acessos_lista: Vec<String> = match d.get("acessos").filter(|v| !v.is_null()) {
        Some(v) => {
            if escopo_conta != "time" {
                return Err(erro_campo_invalido("/acessos"));
            }
            let Some(arr) = v.as_array() else {
                return Err(erro_campo_invalido("/acessos"));
            };
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(p) = item.as_str().filter(|s| util::pessoa_valida(s)) else {
                    return Err(erro_campo_invalido("/acessos"));
                };
                out.push(p.to_owned());
            }
            out
        }
        None => Vec::new(),
    };

    // H10: valida TODOS os membros em `acessos` (`estado = 'ativa'` e `escopo_acesso = 'completo'`)
    // ANTES de consumir desafio, gravar `chaves_cofre` ou acionar o nó (evita criação parcial sem rollback).
    if eh_time && quem_usa == "lista" {
        for p_ac in &acessos_lista {
            let ok_p: Option<i64> = sqlx::query_scalar(
                "SELECT 1 FROM auth_contas \
                  WHERE pessoa = ?1 AND estado = 'ativa' AND escopo_acesso = 'completo' LIMIT 1",
            )
            .bind(p_ac)
            .fetch_optional(pool)
            .await
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
            if ok_p.is_none() {
                return Err(ErroApi::novo(
                    422,
                    "conta.acesso_invalido",
                    "Pessoa informada em acessos não existe ou não tem acesso completo ativo.",
                    false,
                ));
            }
        }
    }

    let tipo_desafio = if eh_time {
        "admin_nivel3"
    } else {
        "titular_reauth"
    };

    if tipo == "chave_api" {
        if eh_time && quem_usa == "todos" {
            return Err(ErroApi::novo(
                422,
                "conta.api_exige_lista",
                "Conta do time por chave de API exige quem_usa = \"lista\".",
                false,
            ));
        }
        let cob = d.get("cobranca").and_then(Value::as_object);
        let cob_ciente = cob
            .and_then(|o| o.get("ciente"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let cob_versao = cob
            .and_then(|o| o.get("aviso_versao"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if !cob_ciente || cob_versao.is_empty() {
            return Err(ErroApi::novo(
                422,
                "conta.cobranca_nao_confirmada",
                "Conta por chave de API exige confirmação expressa de cobrança por uso.",
                false,
            ));
        }

        let chave_obj = d
            .get("chave")
            .and_then(Value::as_object)
            .ok_or_else(|| erro_campo_invalido("/chave"))?;
        let chave_valor = chave_obj
            .get("valor")
            .and_then(Value::as_str)
            .ok_or_else(|| erro_campo_invalido("/chave/valor"))?;
        if validar_formato_chave_api(provedor, &variante, chave_valor).is_err() {
            return Err(ErroApi::novo(
                422,
                "conta.chave_formato_invalido",
                "A chave de API não tem o formato esperado para este provedor/variante.",
                false,
            ));
        }

        // H11: valida `cofre_id` informado ANTES de consumir desafio ou inserir em `chaves_cofre`
        // (evita HTTP 500 de `trg_chaves_coerencia_ins` e suporta cofre `restrito` com HKDF canônico).
        let (cofre_id, escopo_chave, dono_chave) =
            match chave_obj.get("cofre_id").and_then(Value::as_str) {
                Some(cid) if !cid.is_empty() => {
                    let row_cf: Option<(String, Option<String>, String)> = sqlx::query_as(
                        "SELECT escopo, dono_pessoa, provedor FROM cofres_externos WHERE id = ?1",
                    )
                    .bind(cid)
                    .fetch_optional(pool)
                    .await
                    .map_err(|e| ErroApi::interno(&e.to_string()))?;
                    let Some((cf_esc, cf_dono, cf_prov)) = row_cf else {
                        return Err(ErroApi::novo(
                            422,
                            "conta.cofre_invalido",
                            "Cofre informado não existe.",
                            false,
                        ));
                    };
                    if cf_prov != "local_hkdf" {
                        return Err(ErroApi::novo(
                            422,
                            "conta.cofre_invalido",
                            "Apenas cofres locais (local_hkdf) aceitam chaves de API de agentes.",
                            false,
                        ));
                    }
                    if eh_time {
                        if cf_esc == "time" {
                            (cid.to_owned(), "time".to_owned(), "_".to_owned())
                        } else if cf_esc == "restrito" {
                            (cid.to_owned(), "restrito".to_owned(), cid.to_owned())
                        } else {
                            return Err(ErroApi::novo(
                                422,
                                "conta.cofre_invalido",
                                "Conta do time exige cofre de escopo time ou restrito.",
                                false,
                            ));
                        }
                    } else if cf_esc == "pessoal" && cf_dono.as_deref() == Some(ctx.pessoa.as_str())
                    {
                        (cid.to_owned(), "pessoal".to_owned(), ctx.pessoa.clone())
                    } else {
                        return Err(ErroApi::novo(
                            422,
                            "conta.cofre_invalido",
                            "Conta pessoal exige cofre pessoal do próprio titular.",
                            false,
                        ));
                    }
                }
                _ => {
                    let cid = garantir_cofre_local(
                        pool,
                        escopo_conta,
                        if eh_time {
                            None
                        } else {
                            Some(ctx.pessoa.as_str())
                        },
                        &ctx.pessoa,
                    )
                    .await?;
                    let dono_c = if eh_time {
                        "_".to_owned()
                    } else {
                        ctx.pessoa.clone()
                    };
                    (cid, escopo_conta.to_owned(), dono_c)
                }
            };

        if cob_versao != AVISO_COBRANCA_VERSAO {
            return Err(ErroApi::novo(
                422,
                "conta.cobranca_nao_confirmada",
                "Versão do aviso de cobrança desatualizada.",
                false,
            ));
        }

        // Z14: nó desconectado é recusa barata: vem antes da prova (não a queima). A conferência
        // depois das inserções fica (o nó pode cair entre uma e outra).
        if !srv.conectado(no_id) {
            return Err(comandos::desconectado());
        }

        // Resumo canônico (`TC10-07`); `desafio_id` é opcional na criação de conta.
        let resumo_acao = json!({
            "provedor": provedor,
            "tipo": tipo,
            "escopo_conta": escopo_conta,
            "no_id": no_id,
            "cobranca_aviso_versao": cob_versao,
        });
        let (desafio_id_usado, desafio_hash) = prova_opcional_criacao_conta(
            &srv,
            &a,
            &cred,
            tipo_desafio,
            "agente_conta.criar",
            &resumo_acao,
            d.get("desafio_id").and_then(Value::as_str),
        )
        .await?;

        let esc_cofre = escopo_cofre_chave(&escopo_chave, &dono_chave);
        let valor_enc = srv
            .agentes
            .cofre
            .cifrar_no_escopo(&esc_cofre, chave_valor)
            .map_err(|e| ErroApi::interno(&format!("cifrar chave: {}", e.mensagem)))?;
        let sufixo = mascarar_chave_api(chave_valor);

        let conta_id = novo_id_c10("ct")?;
        let chave_id = novo_id_c10("chv")?;
        let etag_chv = novo_etag()?;
        let etag_ct = novo_etag()?;
        let agora = util::agora_unix();
        let nome_chave = format!(
            "AGENTE_{}_{}",
            provedor.to_ascii_uppercase(),
            chave_id
                .chars()
                .skip(4)
                .take(12)
                .collect::<String>()
                .to_ascii_uppercase()
        );

        sqlx::query(
            "INSERT INTO chaves_cofre \
             (id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, valor_enc, sufixo_mascarado, \
              servico, finalidade, criado_por, criado_em, rotacionado_em, etag) \
             VALUES (?1, ?2, ?3, ?4, ?5, 'secreto_local', ?6, ?7, ?8, 'conta_agente', ?9, ?10, ?10, ?11)",
        )
        .bind(&chave_id)
        .bind(&nome_chave)
        .bind(&escopo_chave)
        .bind(&dono_chave)
        .bind(&cofre_id)
        .bind(&valor_enc)
        .bind(&sufixo)
        .bind(provedor)
        .bind(&ctx.pessoa)
        .bind(agora)
        .bind(&etag_chv)
        .execute(pool)
        .await
        .map_err(|e| traduzir_erro_sql(&e))?;

        let ins_ct = sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, variante, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, ciclo, chave_cofre_id, \
              cobranca_confirmada_por, cobranca_confirmada_em, cobranca_aviso_versao, \
              criada_por, desafio_tipo, desafio_hash, desafio_id, etag, criada_em, atualizada_em) \
             VALUES (?1, ?2, ?3, ?4, 'chave_api', ?5, ?6, ?7, \
                     'indisponivel', 0, 'indisponivel', 'conectando', ?8, \
                     ?9, ?10, ?11, \
                     ?9, ?12, ?13, ?14, ?15, ?10, ?10)",
        )
        .bind(&conta_id)
        .bind(escopo_conta)
        .bind(if eh_time {
            None
        } else {
            Some(ctx.pessoa.as_str())
        })
        .bind(provedor)
        .bind(&variante)
        .bind(&apelido)
        .bind(quem_usa)
        .bind(&chave_id)
        .bind(&ctx.pessoa)
        .bind(agora)
        .bind(cob_versao)
        .bind(tipo_desafio)
        .bind(&desafio_hash)
        .bind(desafio_id_usado.as_deref())
        .bind(&etag_ct)
        .execute(pool)
        .await;

        if let Err(e) = ins_ct {
            let _ = sqlx::query("DELETE FROM chaves_cofre WHERE id = ?1")
                .bind(&chave_id)
                .execute(pool)
                .await;
            return Err(traduzir_erro_sql(&e));
        }

        let perfil_nome = nome_perfil_para_conta(&conta_id);
        let ins_perf = sqlx::query(
            "INSERT INTO agentes_contas_perfis \
             (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, 'chave_do_cofre', 'conectando', ?4, ?5, ?5)",
        )
        .bind(&conta_id)
        .bind(no_id)
        .bind(&perfil_nome)
        .bind(&ctx.pessoa)
        .bind(agora)
        .execute(pool)
        .await;
        if let Err(e) = ins_perf {
            let _ = sqlx::query("DELETE FROM agentes_contas WHERE conta_id = ?1")
                .bind(&conta_id)
                .execute(pool)
                .await;
            let _ = sqlx::query("DELETE FROM chaves_cofre WHERE id = ?1")
                .bind(&chave_id)
                .execute(pool)
                .await;
            return Err(traduzir_erro_sql(&e));
        }

        let mut guarda_criacao = GuardaCriacaoChaveApi::nova(
            srv.clone(),
            conta_id.clone(),
            chave_id.clone(),
            no_id.to_owned(),
            perfil_nome.clone(),
        );

        // A7 (revisão R1): exige nó conectado e propaga erros reais do nó na criação e conferência
        // da chave de API (nunca efetiva sem conferir em nó desconectado).
        if !srv.conectado(no_id) {
            guarda_criacao.desarmar();
            limpar_criacao_chave_api_pendente(
                &srv,
                &conta_id,
                &chave_id,
                no_id,
                &perfil_nome,
                false,
            )
            .await;
            return Err(comandos::desconectado());
        }

        let r_criar = encaminhar_no(
            &srv,
            no_id,
            "perfil.criar",
            json!({ "perfil": perfil_nome, "agente": provedor, "tipo": "chave_api" }),
            Duration::from_secs(srv.cfg.prazo_comando_s.min(20)),
        )
        .await;
        let erro_no_criar: Option<ErroApi> = match r_criar {
            Ok(comandos::Resultado::Resposta(ref v))
                if v["ok"] == true || v["erro"]["codigo"].as_str() == Some("perfil.ja_existe") =>
            {
                None
            }
            Ok(comandos::Resultado::Resposta(ref v)) => Some(ErroApi::do_no_pub(&v["erro"])),
            Ok(comandos::Resultado::EmAndamento { .. }) => Some(ErroApi::novo(
                503,
                "no.tempo_esgotado",
                "Tempo esgotado criando perfil chave_api no nó.",
                true,
            )),
            Err(e) => Some(e),
        };
        if let Some(err) = erro_no_criar {
            guarda_criacao.desarmar();
            limpar_criacao_chave_api_pendente(
                &srv,
                &conta_id,
                &chave_id,
                no_id,
                &perfil_nome,
                false,
            )
            .await;
            return Err(err);
        }
        guarda_criacao.marcar_perfil_no_no();

        let trava_p = srv.agentes.trava_perfil(no_id, &perfil_nome);
        let _guarda_perfil = trava_p.lock().await;
        let _guarda_conf = GuardaConferenciaEmVoo::entrar(srv.agentes.clone(), no_id, &perfil_nome);
        let r_conf = encaminhar_no(
            &srv,
            no_id,
            "perfil.conferir",
            json!({ "perfil": perfil_nome, "prazo_s": prazo_conferencia_no_comando_s(&srv) }),
            prazo_conferencia_no(&srv),
        )
        .await;
        drop(_guarda_conf);
        drop(_guarda_perfil);
        let mut res_conf_ok: Option<Value> = None;
        let erro_conf: Option<ErroApi> = match r_conf {
            Ok(comandos::Resultado::Resposta(ref v)) if v["ok"] == true => {
                // M4-R2: isolamento reprovado desliga o provedor no nó; `autenticado` deve ser `true`
                // (`false` -> 422 `conta.chave_recusada`, `null`/ausente -> 503 `no.conferencia_indeterminada`,
                // ou 503 `no.tempo_esgotado` quando o motivo indicar estouro de prazo na partida do agente).
                if avaliar_isolamento_conferencia(&v["resultado"]) == ResultadoIsolamento::Reprovado
                {
                    marcar_provedor_desligado_no_no(
                        &srv,
                        no_id,
                        provedor,
                        "isolamento_reprovado",
                        util::agora_unix(),
                    )
                    .await;
                    Some(ErroApi::novo(
                        422,
                        "conta.isolamento_reprovado",
                        "A conferência acusou isolamento reprovado; provedor desligado neste nó.",
                        false,
                    ))
                } else {
                    match v["resultado"]["autenticado"].as_bool() {
                        Some(true) => {
                            res_conf_ok = Some(v["resultado"].clone());
                            None
                        }
                        Some(false) => Some(ErroApi::novo(
                            422,
                            "conta.chave_recusada",
                            "A conferência da chave de API falhou; nada foi salvo no cofre.",
                            false,
                        )),
                        None if motivo_conferencia_eh_prazo(&v["resultado"]) => {
                            Some(ErroApi::novo(
                                503,
                                "no.tempo_esgotado",
                                "Tempo esgotado conferindo a chave de API no nó; o agente demorou além do prazo para iniciar.",
                                true,
                            ))
                        }
                        None => Some(ErroApi::novo(
                            503,
                            "no.conferencia_indeterminada",
                            "Não foi possível confirmar a validade da chave de API no nó; tente novamente.",
                            true,
                        )),
                    }
                }
            }
            Ok(comandos::Resultado::Resposta(ref v)) => Some(ErroApi::do_no_pub(&v["erro"])),
            Ok(comandos::Resultado::EmAndamento { .. }) => Some(ErroApi::novo(
                503,
                "no.tempo_esgotado",
                "Tempo esgotado conferindo a chave de API no nó.",
                true,
            )),
            Err(e) => Some(e),
        };
        if let Some(err) = erro_conf {
            guarda_criacao.desarmar();
            limpar_criacao_chave_api_pendente(
                &srv,
                &conta_id,
                &chave_id,
                no_id,
                &perfil_nome,
                true,
            )
            .await;
            return Err(err);
        }

        // Efetiva conta como vigente + ativa e perfil pronto.
        sqlx::query(
            "UPDATE agentes_contas \
                SET ciclo = 'vigente', estado_tecnico = 'ativa', estado_conta = 'ativa', \
                    conectada_em = ?1, atualizada_em = ?1 \
              WHERE conta_id = ?2",
        )
        .bind(agora)
        .bind(&conta_id)
        .execute(pool)
        .await
        .map_err(|e| traduzir_erro_sql(&e))?;
        guarda_criacao.desarmar();

        let opcoes_str = res_conf_ok
            .as_ref()
            .and_then(|r| r.get("opcoes"))
            .filter(|v| v.is_object())
            .map(|v| v.to_string())
            .filter(|s| s.len() <= 65_536);
        let versao_cli = res_conf_ok
            .as_ref()
            .and_then(|r| r["versao_agente"].as_str())
            .unwrap_or("")
            .chars()
            .take(64)
            .collect::<String>();
        sqlx::query(
            "UPDATE agentes_contas_perfis \
                SET estado_local = 'pronto', conferido_em = ?1, atualizado_em = ?1, \
                    opcoes_json = COALESCE(?4, opcoes_json), \
                    opcoes_medidas_em = CASE WHEN ?4 IS NOT NULL THEN ?1 ELSE opcoes_medidas_em END, \
                    opcoes_versao_cli = CASE WHEN ?5 != '' THEN ?5 ELSE opcoes_versao_cli END \
              WHERE conta_id = ?2 AND no_id = ?3",
        )
        .bind(agora)
        .bind(&conta_id)
        .bind(no_id)
        .bind(opcoes_str.as_deref())
        .bind(&versao_cli)
        .execute(pool)
        .await
        .map_err(|e| traduzir_erro_sql(&e))?;

        if eh_time && quem_usa == "lista" {
            for p_ac in &acessos_lista {
                sqlx::query(
                    "INSERT INTO agentes_contas_acessos \
                     (conta_id, pessoa, adicionado_por, desafio_n3_hash, desafio_n3_id, adicionado_em) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT DO NOTHING",
                )
                .bind(&conta_id)
                .bind(p_ac)
                .bind(&ctx.pessoa)
                .bind(&desafio_hash)
                .bind(desafio_id_usado.as_deref())
                .bind(agora)
                .execute(pool)
                .await
                .map_err(|e| traduzir_erro_sql(&e))?;
            }
        }

        let _ = garantir_linhas_cota_da_conta(pool, &conta_id).await;
        auditar_agentes(
            &srv,
            &ctx.pessoa,
            "pessoa",
            "conta_criada",
            &conta_id,
            provedor,
            no_id,
            "",
            "ok",
            "",
            &format!("escopo={escopo_conta} tipo=chave_api"),
        )
        .await;
        auditar_agentes(
            &srv,
            &ctx.pessoa,
            "pessoa",
            "cobranca_confirmada",
            &conta_id,
            provedor,
            no_id,
            "",
            "ok",
            "",
            &format!("aviso={cob_versao}"),
        )
        .await;
        emitir_evento_conta_alterada(
            &srv,
            &conta_id,
            provedor,
            escopo_conta,
            if eh_time {
                None
            } else {
                Some(ctx.pessoa.as_str())
            },
            "ativa",
            "",
            "vigente",
            "criada",
        )
        .await;

        let conta_json = montar_conta_json(pool, &conta_id, &ctx.pessoa, ctx.admin, false)
            .await?
            .unwrap_or_else(|| json!({ "conta_id": conta_id }));
        let resp = json!({ "ok": true, "conta": conta_json });
        salvar_idempotencia(
            &srv,
            &ctx.pessoa,
            "POST",
            "/api/v1/config/agentes/contas",
            chave_idem.as_deref(),
            &corpo_hash,
            StatusCode::CREATED,
            &resp,
        );
        return Ok(json_resp(StatusCode::CREATED, resp));
    }

    // --- Fluxo `login_assinatura` (`202`) ---
    // H12: falha fechado se o provedor não declarar `login_forma` na tabela de agentes.
    if entrada.forma_login().is_none() {
        return Err(erro_com_detalhes(
            422,
            "conta.provedor_desligado",
            "Este provedor não declara forma de login conduzido na tabela de agentes.",
            false,
            json!({ "motivo": "forma_ausente" }),
        ));
    }
    // H9: limpa logins vencidos antes de checar taxa/vaga de instalação ou nó.
    let _ = expirar_logins_vencidos(&srv).await;

    if let Err(retry_s) = checar_taxa_login_persistida(pool, &ctx.pessoa, None).await {
        return Ok(erro_429_retry(
            "login.muitas_tentativas",
            "Muitos fluxos de login no período permitido; aguarde para tentar novamente.",
            retry_s,
        ));
    }

    let (risco_por, risco_em, risco_versao) = if eh_time {
        let r_obj = d.get("risco").and_then(Value::as_object);
        let aceito = r_obj
            .and_then(|o| o.get("aceito"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let r_ver = r_obj
            .and_then(|o| o.get("aviso_versao"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if !aceito || r_ver != AVISO_RISCO_TIME_VERSAO {
            return Err(ErroApi::novo(
                422,
                "conta.risco_nao_aceito",
                "Conta compartilhada do time exige aceite expresso do aviso de risco.",
                false,
            ));
        }
        (Some(ctx.pessoa.as_str()), Some(util::agora_unix()), r_ver)
    } else {
        (None, None, "")
    };

    // A2-R2 / R2-2: exige nó conectado ANTES de inserir em `agentes_contas` / `agentes_contas_perfis` /
    // `agentes_contas_logins`, evitando `DELETE` proibido por `trg_ag_logins_del_so_terminal` e conta/login zumbi.
    // Z14: e antes da prova (recusa barata não queima a confirmação).
    if !srv.conectado(no_id) {
        return Err(comandos::desconectado());
    }

    let resumo_acao = json!({
        "provedor": provedor,
        "tipo": tipo,
        "escopo_conta": escopo_conta,
        "no_id": no_id,
        "risco_aviso_versao": risco_versao,
    });
    let (desafio_id_usado, desafio_hash) = prova_opcional_criacao_conta(
        &srv,
        &a,
        &cred,
        tipo_desafio,
        "agente_conta.criar",
        &resumo_acao,
        d.get("desafio_id").and_then(Value::as_str),
    )
    .await?;

    let conta_id = novo_id_c10("ct")?;
    let login_id = novo_id_c10("lg")?;
    let etag_ct = novo_etag()?;
    let agora = util::agora_unix();
    let expira_em = agora + PRAZO_LOGIN_EXECUCAO_S;
    let forma_inicial = entrada.forma_login().unwrap_or("");
    let origem_perfil = if forma_inicial == "terminal_da_pessoa" {
        "login_terminal"
    } else {
        "login_conduzido"
    };
    let perfil_nome = nome_perfil_para_conta(&conta_id);

    sqlx::query(
        "INSERT INTO agentes_contas \
         (conta_id, escopo_conta, dono_pessoa, provedor, tipo, variante, apelido, quem_usa, \
          estado_tecnico, pausada, estado_conta, ciclo, \
          risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
          criada_por, desafio_tipo, desafio_hash, desafio_id, etag, criada_em, atualizada_em) \
         VALUES (?1, ?2, ?3, ?4, 'login_assinatura', ?5, ?6, ?7, \
                 'indisponivel', 0, 'indisponivel', 'conectando', \
                 ?8, ?9, ?10, \
                 ?11, ?12, ?13, ?14, ?15, ?16, ?16)",
    )
    .bind(&conta_id)
    .bind(escopo_conta)
    .bind(if eh_time {
        None
    } else {
        Some(ctx.pessoa.as_str())
    })
    .bind(provedor)
    .bind(&variante)
    .bind(apelido)
    .bind(quem_usa)
    .bind(risco_por)
    .bind(risco_em)
    .bind(risco_versao)
    .bind(&ctx.pessoa)
    .bind(tipo_desafio)
    .bind(&desafio_hash)
    .bind(desafio_id_usado.as_deref())
    .bind(&etag_ct)
    .bind(agora)
    .execute(pool)
    .await
    .map_err(|e| traduzir_erro_sql(&e))?;

    if let Err(e) = sqlx::query(
        "INSERT INTO agentes_contas_perfis \
         (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, 'conectando', ?5, ?6, ?6)",
    )
    .bind(&conta_id)
    .bind(no_id)
    .bind(&perfil_nome)
    .bind(origem_perfil)
    .bind(&ctx.pessoa)
    .bind(agora)
    .execute(pool)
    .await
    {
        let _ = sqlx::query("DELETE FROM agentes_contas WHERE conta_id = ?1")
            .bind(&conta_id)
            .execute(pool)
            .await;
        return Err(traduzir_erro_sql(&e));
    }

    if let Err(e) = sqlx::query(
        "INSERT INTO agentes_contas_logins \
         (login_id, conta_id, provedor, no_id, finalidade, forma, iniciado_por, conduzido_por, \
          estado, desafio_tipo, desafio_hash, desafio_id, criado_em, expira_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, 'conectar', ?5, ?6, ?6, \
                 'criado', ?7, ?8, ?9, ?10, ?11, ?10)",
    )
    .bind(&login_id)
    .bind(&conta_id)
    .bind(provedor)
    .bind(no_id)
    .bind(forma_inicial)
    .bind(&ctx.pessoa)
    .bind(tipo_desafio)
    .bind(&desafio_hash)
    .bind(desafio_id_usado.as_deref())
    .bind(agora)
    .bind(expira_em)
    .execute(pool)
    .await
    {
        let _ = sqlx::query("DELETE FROM agentes_contas_perfis WHERE conta_id = ?1")
            .bind(&conta_id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM agentes_contas WHERE conta_id = ?1")
            .bind(&conta_id)
            .execute(pool)
            .await;
        return Err(traduzir_erro_sql(&e));
    }
    srv.agentes.acordar_esperas.notify_one();

    if eh_time && quem_usa == "lista" {
        for p_ac in &acessos_lista {
            let _ = sqlx::query(
                "INSERT INTO agentes_contas_acessos \
                 (conta_id, pessoa, adicionado_por, desafio_n3_hash, desafio_n3_id, adicionado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT DO NOTHING",
            )
            .bind(&conta_id)
            .bind(p_ac)
            .bind(&ctx.pessoa)
            .bind(&desafio_hash)
            .bind(desafio_id_usado.as_deref())
            .bind(agora)
            .execute(pool)
            .await;
        }
    }

    // A7 (revisão R1) + A2-R2 / R2-2: nó desconectado ou erro em `perfil.criar` / `perfil.login_iniciar`
    // transita o login para terminal (`'falhou'`) antes da limpeza e propaga o erro do nó (nunca finge `202`
    // nem executa `DELETE` em login não-terminal).
    let r_criar = encaminhar_no(
        &srv,
        no_id,
        "perfil.criar",
        json!({ "perfil": perfil_nome, "agente": provedor, "tipo": "login_no_agente" }),
        Duration::from_secs(15),
    )
    .await;
    let erro_criar: Option<(&'static str, ErroApi)> = match r_criar {
        Ok(comandos::Resultado::Resposta(ref v))
            if v["ok"] == true || v["erro"]["codigo"].as_str() == Some("perfil.ja_existe") =>
        {
            None
        }
        Ok(comandos::Resultado::Resposta(ref v)) => {
            let cod = v["erro"]["codigo"].as_str().unwrap_or("");
            Some((
                motivo_fim_erro_comando_login(cod),
                ErroApi::do_no_pub(&v["erro"]),
            ))
        }
        Ok(comandos::Resultado::EmAndamento { .. }) => Some((
            "preparo_expirou",
            ErroApi::novo(
                503,
                "no.tempo_esgotado",
                "Tempo esgotado criando perfil no nó.",
                true,
            ),
        )),
        Err(e) => Some(("no_desconectado", e)),
    };
    if let Some((mot_criar, err)) = erro_criar {
        let _ = sqlx::query(
            "UPDATE agentes_contas_logins SET estado = 'falhou', motivo_fim = ?1, concluido_em = ?2, atualizado_em = ?2 WHERE login_id = ?3",
        )
        .bind(mot_criar)
        .bind(util::agora_unix())
        .bind(&login_id)
        .execute(pool)
        .await;
        aplicar_limpeza_login_nao_concluido(
            &srv,
            &login_id,
            Some(&conta_id),
            no_id,
            "conectar",
            "",
            false,
        )
        .await;
        return Err(err);
    }

    let r_ini = encaminhar_no(
        &srv,
        no_id,
        "perfil.login_iniciar",
        json!({ "perfil": perfil_nome, "login": login_id, "prazo_s": PRAZO_LOGIN_EXECUCAO_S }),
        Duration::from_secs(15),
    )
    .await;
    let estado_resp = match r_ini {
        Ok(comandos::Resultado::Resposta(v)) if v["ok"] == true => {
            let forma_ret = v["resultado"]["forma"].as_str().unwrap_or(forma_inicial);
            let _ = sqlx::query(
                "UPDATE agentes_contas_logins \
                    SET estado = 'preparando', forma = CASE WHEN forma = '' THEN ?1 ELSE forma END, atualizado_em = ?2 \
                  WHERE login_id = ?3 AND estado = 'criado'",
            )
            .bind(forma_ret)
            .bind(util::agora_unix())
            .bind(&login_id)
            .execute(pool)
            .await;
            "preparando".to_owned()
        }
        Ok(comandos::Resultado::Resposta(v)) => {
            let cod = v["erro"]["codigo"].as_str().unwrap_or("");
            let mot_f = motivo_fim_erro_comando_login(cod);
            let _ = sqlx::query(
                "UPDATE agentes_contas_logins SET estado = 'falhou', motivo_fim = ?1, concluido_em = ?2, atualizado_em = ?2 WHERE login_id = ?3",
            )
            .bind(mot_f)
            .bind(util::agora_unix())
            .bind(&login_id)
            .execute(pool)
            .await;
            aplicar_limpeza_login_nao_concluido(
                &srv,
                &login_id,
                Some(&conta_id),
                no_id,
                "conectar",
                "",
                false,
            )
            .await;
            return Err(ErroApi::do_no_pub(&v["erro"]));
        }
        Ok(comandos::Resultado::EmAndamento { .. }) => {
            let _ = sqlx::query(
                "UPDATE agentes_contas_logins SET estado = 'falhou', motivo_fim = 'preparo_expirou', concluido_em = ?1, atualizado_em = ?1 WHERE login_id = ?2",
            )
            .bind(util::agora_unix())
            .bind(&login_id)
            .execute(pool)
            .await;
            aplicar_limpeza_login_nao_concluido(
                &srv,
                &login_id,
                Some(&conta_id),
                no_id,
                "conectar",
                "",
                true,
            )
            .await;
            return Err(ErroApi::novo(
                503,
                "no.tempo_esgotado",
                "Tempo esgotado iniciando o login no nó.",
                true,
            ));
        }
        Err(e) => {
            let _ = sqlx::query(
                "UPDATE agentes_contas_logins SET estado = 'falhou', motivo_fim = 'no_desconectado', concluido_em = ?1, atualizado_em = ?1 WHERE login_id = ?2",
            )
            .bind(util::agora_unix())
            .bind(&login_id)
            .execute(pool)
            .await;
            aplicar_limpeza_login_nao_concluido(
                &srv,
                &login_id,
                Some(&conta_id),
                no_id,
                "conectar",
                "",
                false,
            )
            .await;
            return Err(e);
        }
    };

    auditar_agentes(
        &srv,
        &ctx.pessoa,
        "pessoa",
        "conta_criada",
        &conta_id,
        provedor,
        no_id,
        &login_id,
        "ok",
        "",
        &format!("escopo={escopo_conta} tipo=login_assinatura"),
    )
    .await;
    auditar_agentes(
        &srv,
        &ctx.pessoa,
        "pessoa",
        "login_iniciado",
        &conta_id,
        provedor,
        no_id,
        &login_id,
        "ok",
        "",
        "finalidade=conectar",
    )
    .await;
    emitir_evento_login(
        &srv,
        &login_id,
        Some(&conta_id),
        provedor,
        no_id,
        "conectar",
        forma_inicial,
        &estado_resp,
        "",
        &ctx.pessoa,
        Some(&ctx.pessoa),
        eh_time,
    )
    .await;

    let resp = json!({
        "ok": true,
        "conta_id": conta_id,
        "login": {
            "login_id": login_id,
            "finalidade": "conectar",
            "estado": estado_resp,
            "expira_em": expira_em,
        }
    });
    salvar_idempotencia(
        &srv,
        &ctx.pessoa,
        "POST",
        "/api/v1/config/agentes/contas",
        chave_idem.as_deref(),
        &corpo_hash,
        StatusCode::ACCEPTED,
        &resp,
    );
    Ok(json_resp(StatusCode::ACCEPTED, resp))
}

// =========================================================================
// 3. PATCH /api/v1/config/agentes/contas/{conta_id}
// =========================================================================

pub async fn editar_conta(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(conta_id): Path<String>,
    body: Bytes,
) -> R {
    let a = ident.ator()?;
    let d = ler_corpo_json(&body)?;
    validar_campos_permitidos(
        &d,
        &[
            "apelido",
            "pausada",
            "padrao",
            "prioridade",
            "sessoes_acordadas_max",
            "etag_base",
            "desafio_id",
        ],
    )?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, false, false).await?;

    let etag_base = d["etag_base"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| erro_campo_invalido("/etag_base"))?;

    let pool = srv.banco.pool_nucleo();
    let row = sqlx::query(
        "SELECT escopo_conta, dono_pessoa, provedor, tipo, apelido, estado_tecnico, pausada, \
                ciclo, prioridade, sessoes_acordadas_max, etag \
           FROM agentes_contas WHERE conta_id = ?1",
    )
    .bind(&conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some(r) = row else {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta de agente não encontrada.",
            false,
        ));
    };
    let escopo: String = r
        .try_get("escopo_conta")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let dono: Option<String> = r
        .try_get("dono_pessoa")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let provedor: String = r
        .try_get("provedor")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let tipo: String = r
        .try_get("tipo")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let mut apelido: String = r
        .try_get("apelido")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let estado_tecnico: String = r
        .try_get("estado_tecnico")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let mut pausada: i64 = r
        .try_get("pausada")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let ciclo: String = r
        .try_get("ciclo")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let mut prioridade: i64 = r
        .try_get("prioridade")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let mut sessoes_max: Option<i64> = r
        .try_get("sessoes_acordadas_max")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let etag_atual: String = r
        .try_get("etag")
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let eh_dono = escopo == "pessoal" && dono.as_deref() == Some(ctx.pessoa.as_str());
    let altera_atributos = d.get("apelido").is_some()
        || d.get("pausada").is_some()
        || d.get("prioridade").is_some()
        || d.get("sessoes_acordadas_max").is_some();
    let altera_padrao = d.get("padrao").is_some();

    if escopo == "pessoal" && !eh_dono {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta de agente não encontrada.",
            false,
        ));
    }
    // M4 (revisão R1) / C10-15.6: oculta com `404` conta do time fora da visibilidade ANTES de ETag/403/idempotência.
    if escopo == "time" && !pessoa_ve_conta_time(pool, &ctx.pessoa, &conta_id, ctx.admin).await? {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta de agente não encontrada.",
            false,
        ));
    }
    // H10: a conta embutida `sem_conta` (ex.: `ct_sem_conta_opencode`) só aceita alterar `padrao`
    // por usuário — jamais pode ser pausada, renomeada ou ter prioridade/limites editados.
    if tipo == "sem_conta" && altera_atributos {
        return Err(ErroApi::novo(
            422,
            "conta.sistema_protegida",
            "A conta embutida de uso sem conta não pode ser pausada nem ter atributos editados.",
            false,
        ));
    }
    if escopo == "time" && altera_atributos && !ctx.admin {
        return Err(ErroApi::novo(
            403,
            "conta.requer_administrador",
            "Somente administrador altera atributos de conta do time.",
            false,
        ));
    }
    let precisa_n3 = escopo == "time"
        && (d.get("apelido").is_some()
            || d.get("prioridade").is_some()
            || d.get("sessoes_acordadas_max").is_some());
    if precisa_n3 && ctx.escopo_aparelho.as_deref().is_some_and(|e| e != "admin") {
        return Err(ErroApi::proibido("Operação Nível 3 exige aparelho admin."));
    }

    // X6: idempotência só roda DEPOIS de autenticação, papel, escopo do aparelho e visibilidade do recurso.
    let rota_idem = format!("/api/v1/config/agentes/contas/{conta_id}");
    let corpo_hash = util::sha256_hex(d.to_string().as_bytes());
    let (chave_idem, replay) = checar_idempotencia(
        &srv,
        &ctx.pessoa,
        "PATCH",
        &rota_idem,
        &headers,
        &corpo_hash,
    )?;
    if let Some(resp) = replay {
        return Ok(resp);
    }

    if etag_base != etag_atual {
        return Err(ErroApi::novo(
            409,
            "conta.etag_divergente",
            "A conta foi alterada por outra operação; recarregue e tente novamente.",
            true,
        ));
    }
    if ciclo == "removendo" {
        return Err(ErroApi::novo(
            409,
            "conta.em_remocao",
            "Esta conta já está em remoção.",
            false,
        ));
    }

    // : só pausar/ativar segue pelo miolo comum à rota e ao operador local.
    let so_pausa = d.get("pausada").is_some() && !altera_padrao && {
        let outros = ["apelido", "prioridade", "sessoes_acordadas_max"];
        outros.iter().all(|c| d.get(*c).is_none())
    };
    if so_pausa {
        let Some(pausar) = d["pausada"].as_bool() else {
            return Err(erro_campo_invalido("/pausada"));
        };
        let conta_json = efetivar_pausa_conta(
            &srv,
            &ctx.pessoa,
            ctx.admin,
            &ContaParaPausa {
                conta_id: &conta_id,
                provedor: &provedor,
                escopo: &escopo,
                dono: dono.as_deref(),
                ciclo: &ciclo,
                estado_tecnico: &estado_tecnico,
                etag_base,
            },
            pausar,
            crate::agentes_rotas_extra::OrigemImportacao::Rota,
        )
        .await?;
        let resp = json!({ "ok": true, "conta": conta_json });
        salvar_idempotencia(
            &srv,
            &ctx.pessoa,
            "PATCH",
            &rota_idem,
            chave_idem.as_deref(),
            &corpo_hash,
            StatusCode::OK,
            &resp,
        );
        return Ok(json_resp(StatusCode::OK, resp));
    }

    let agora = util::agora_unix();
    let mut acao_ev = "renomeada";

    if let Some(ap_v) = d.get("apelido") {
        let Some(ap) = ap_v.as_str().map(str::trim).filter(|s| apelido_valido(s)) else {
            return Err(erro_campo_invalido("/apelido"));
        };
        apelido = ap.to_owned();
    }
    if let Some(p_v) = d.get("pausada") {
        let Some(b) = p_v.as_bool() else {
            return Err(erro_campo_invalido("/pausada"));
        };
        // H10: bloquear `pausada = true` enquanto `ciclo = 'conectando'` (evita violação de CHECK 050:626).
        if b && ciclo == "conectando" {
            return Err(ErroApi::novo(
                409,
                "conta.conectando",
                "Não é possível pausar uma conta enquanto o login inicial está em andamento.",
                false,
            ));
        }
        pausada = i64::from(b);
        acao_ev = if b { "pausada" } else { "ativada" };
    }
    if let Some(pr_v) = d.get("prioridade") {
        let Some(n) = pr_v.as_i64().filter(|n| (0..=9999).contains(n)) else {
            return Err(erro_campo_invalido("/prioridade"));
        };
        prioridade = n;
    }
    if let Some(sm_v) = d.get("sessoes_acordadas_max") {
        if sm_v.is_null() {
            sessoes_max = None;
        } else {
            let Some(n) = sm_v.as_i64().filter(|n| (1..=200).contains(n)) else {
                return Err(erro_campo_invalido("/sessoes_acordadas_max"));
            };
            sessoes_max = Some(n);
        }
    }

    // Z14: `padrao` é validado antes da prova (um 400/422 aqui não queima a confirmação).
    // B4-R2: valida `padrao` ANTES de qualquer escrita e aplica atributos + `padrao` atomicamente
    // em transação única (`BEGIN IMMEDIATE`), evitando mutação parcial de `apelido`/`etag`.
    let padrao_novo: Option<bool> = if altera_padrao {
        let Some(ligar) = d["padrao"].as_bool() else {
            return Err(erro_campo_invalido("/padrao"));
        };
        if ligar && tipo == "chave_api" {
            return Err(ErroApi::novo(
                422,
                "conta.api_nunca_padrao",
                "Conta por chave de API nunca pode ser definida como padrão.",
                false,
            ));
        }
        Some(ligar)
    } else {
        None
    };

    // X3: amarra os campos efetivamente editados ao hash canônico do desafio Nível 3
    // e só consome o desafio após validar ETag, ciclo e campos.
    if precisa_n3 {
        let mut resumo_ed = json!({ "conta_id": conta_id });
        if d.get("apelido").is_some() {
            resumo_ed["apelido"] = json!(apelido);
        }
        if d.get("pausada").is_some() {
            resumo_ed["pausada"] = json!(pausada == 1);
        }
        if d.get("prioridade").is_some() {
            resumo_ed["prioridade"] = json!(prioridade);
        }
        if d.get("sessoes_acordadas_max").is_some() {
            resumo_ed["sessoes_acordadas_max"] = json!(sessoes_max);
        }
        let _ = exigir_prova_agentes(
            &srv,
            &a,
            &cred,
            "admin_nivel3",
            "agente_conta.editar",
            &resumo_ed,
            d.get("desafio_id").and_then(Value::as_str),
        )
        .await?;
    }

    let estado_conta_pos = if pausada == 1 {
        "pausada"
    } else {
        estado_tecnico.as_str()
    };

    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

    if altera_atributos {
        let novo_et = novo_etag()?;
        let upd = sqlx::query(
            "UPDATE agentes_contas \
                SET apelido = ?1, pausada = ?2, estado_conta = ?3, prioridade = ?4, \
                    sessoes_acordadas_max = ?5, etag = ?6, atualizada_em = ?7 \
              WHERE conta_id = ?8 AND etag = ?9",
        )
        .bind(&apelido)
        .bind(pausada)
        .bind(estado_conta_pos)
        .bind(prioridade)
        .bind(sessoes_max)
        .bind(&novo_et)
        .bind(agora)
        .bind(&conta_id)
        .bind(etag_base)
        .execute(&mut *tx)
        .await
        .map_err(|e| traduzir_erro_sql(&e))?;
        if upd.rows_affected() == 0 {
            let _ = tx.rollback().await;
            return Err(ErroApi::novo(
                409,
                "conta.etag_divergente",
                "A conta foi alterada por outra operação; recarregue e tente novamente.",
                true,
            ));
        }
    }

    if let Some(ligar) = padrao_novo {
        if ligar {
            sqlx::query(
                "INSERT INTO agentes_contas_padrao (pessoa, provedor, conta_id, definida_em) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(pessoa, provedor) DO UPDATE SET \
                     conta_id = excluded.conta_id, definida_em = excluded.definida_em",
            )
            .bind(&ctx.pessoa)
            .bind(&provedor)
            .bind(&conta_id)
            .bind(agora)
            .execute(&mut *tx)
            .await
            .map_err(|e| traduzir_erro_sql(&e))?;
        } else {
            sqlx::query(
                "DELETE FROM agentes_contas_padrao WHERE pessoa = ?1 AND provedor = ?2 AND conta_id = ?3",
            )
            .bind(&ctx.pessoa)
            .bind(&provedor)
            .bind(&conta_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| traduzir_erro_sql(&e))?;
        }
    }

    tx.commit()
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

    if altera_atributos {
        let acao_aud = match acao_ev {
            "pausada" => "conta_pausada",
            "ativada" => "conta_ativada",
            _ => "conta_renomeada",
        };
        auditar_agentes(
            &srv,
            &ctx.pessoa,
            "pessoa",
            acao_aud,
            &conta_id,
            &provedor,
            "",
            "",
            "ok",
            "",
            acao_ev,
        )
        .await;
        emitir_evento_conta_alterada(
            &srv,
            &conta_id,
            &provedor,
            &escopo,
            dono.as_deref(),
            estado_conta_pos,
            "",
            &ciclo,
            acao_ev,
        )
        .await;
    }

    if let Some(ligar) = padrao_novo {
        auditar_agentes(
            &srv,
            &ctx.pessoa,
            "pessoa",
            "padrao_definido",
            &conta_id,
            &provedor,
            "",
            "",
            "ok",
            "",
            if ligar { "padrao=true" } else { "padrao=false" },
        )
        .await;
    }

    let conta_json = montar_conta_json(pool, &conta_id, &ctx.pessoa, ctx.admin, false)
        .await?
        .unwrap_or_else(|| json!({ "conta_id": conta_id }));
    let resp = json!({ "ok": true, "conta": conta_json });
    salvar_idempotencia(
        &srv,
        &ctx.pessoa,
        "PATCH",
        &rota_idem,
        chave_idem.as_deref(),
        &corpo_hash,
        StatusCode::OK,
        &resp,
    );
    Ok(json_resp(StatusCode::OK, resp))
}

/// A conta que `efetivar_pausa_conta` muda, como a rota e o operador já leram.
pub(crate) struct ContaParaPausa<'a> {
    pub conta_id: &'a str,
    pub provedor: &'a str,
    pub escopo: &'a str,
    pub dono: Option<&'a str>,
    pub ciclo: &'a str,
    pub estado_tecnico: &'a str,
    pub etag_base: &'a str,
}

/// Miolo de `PATCH /api/v1/config/agentes/contas/{conta_id}` com só `{pausada}`, comum à
/// rota e ao operador local, depois das conferências de quem pede: etag, ciclo (`removendo`,
/// `conectando`), CAS de `pausada`/`estado_conta`/`etag`, auditoria `conta_pausada`/`conta_ativada`
/// (origem no detalhe) e evento `conta.alterada`. Devolve a conta como a rota mostra.
pub(crate) async fn efetivar_pausa_conta(
    srv: &Arc<Srv>,
    pessoa: &str,
    admin: bool,
    c: &ContaParaPausa<'_>,
    pausar: bool,
    origem: crate::agentes_rotas_extra::OrigemImportacao,
) -> Result<Value, ErroApi> {
    let pool = srv.banco.pool_nucleo();
    if c.ciclo == "removendo" {
        return Err(ErroApi::novo(
            409,
            "conta.em_remocao",
            "Esta conta já está em remoção.",
            false,
        ));
    }
    // H10: bloquear `pausada = true` enquanto `ciclo = 'conectando'` (evita violação de CHECK 050:626).
    if pausar && c.ciclo == "conectando" {
        return Err(ErroApi::novo(
            409,
            "conta.conectando",
            "Não é possível pausar uma conta enquanto o login inicial está em andamento.",
            false,
        ));
    }
    let estado_conta_pos = if pausar { "pausada" } else { c.estado_tecnico };
    let novo_et = novo_etag()?;
    let upd = sqlx::query(
        "UPDATE agentes_contas \
            SET pausada = ?1, estado_conta = ?2, etag = ?3, atualizada_em = ?4 \
          WHERE conta_id = ?5 AND etag = ?6",
    )
    .bind(i64::from(pausar))
    .bind(estado_conta_pos)
    .bind(&novo_et)
    .bind(util::agora_unix())
    .bind(c.conta_id)
    .bind(c.etag_base)
    .execute(pool)
    .await
    .map_err(|e| traduzir_erro_sql(&e))?;
    if upd.rows_affected() == 0 {
        return Err(ErroApi::novo(
            409,
            "conta.etag_divergente",
            "A conta foi alterada por outra operação; recarregue e tente novamente.",
            true,
        ));
    }
    let acao_ev = if pausar { "pausada" } else { "ativada" };
    auditar_agentes(
        srv,
        pessoa,
        "pessoa",
        if pausar {
            "conta_pausada"
        } else {
            "conta_ativada"
        },
        c.conta_id,
        c.provedor,
        "",
        "",
        "ok",
        "",
        &origem.detalhe(acao_ev),
    )
    .await;
    emitir_evento_conta_alterada(
        srv,
        c.conta_id,
        c.provedor,
        c.escopo,
        c.dono,
        estado_conta_pos,
        "",
        c.ciclo,
        acao_ev,
    )
    .await;
    Ok(montar_conta_json(pool, c.conta_id, pessoa, admin, false)
        .await?
        .unwrap_or_else(|| json!({ "conta_id": c.conta_id })))
}

// =========================================================================
// 4. DELETE /api/v1/config/agentes/contas/{conta_id}
// =========================================================================

pub async fn remover_conta(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(conta_id): Path<String>,
    body: Bytes,
) -> R {
    let a = ident.ator()?;
    let d = ler_corpo_json(&body)?;
    validar_campos_permitidos(&d, &["desafio_id", "etag_base"])?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, false, false).await?;

    let rota_idem = format!("/api/v1/config/agentes/contas/{conta_id}");
    let corpo_hash = util::sha256_hex(d.to_string().as_bytes());

    let etag_base = d["etag_base"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| erro_campo_invalido("/etag_base"))?;

    let pool = srv.banco.pool_nucleo();
    let row: Option<(String, Option<String>, String, String, String, String)> = sqlx::query_as(
        "SELECT escopo_conta, dono_pessoa, provedor, tipo, ciclo, etag \
           FROM agentes_contas WHERE conta_id = ?1",
    )
    .bind(&conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some((escopo, dono, provedor, tipo, ciclo, etag_atual)) = row else {
        // X6: se a conta já foi apagada pela própria pessoa na tentativa anterior (fase 2 imediata),
        // devolve o replay idempotente dela; qualquer outro chamador recebe 404.
        let (_, replay) = checar_idempotencia(
            &srv,
            &ctx.pessoa,
            "DELETE",
            &rota_idem,
            &headers,
            &corpo_hash,
        )?;
        if let Some(resp) = replay {
            return Ok(resp);
        }
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta de agente não encontrada.",
            false,
        ));
    };
    let eh_time = escopo == "time";
    if !eh_time && dono.as_deref() != Some(ctx.pessoa.as_str()) {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta de agente não encontrada.",
            false,
        ));
    }
    if eh_time {
        if !pessoa_ve_conta_time(pool, &ctx.pessoa, &conta_id, ctx.admin).await? {
            return Err(ErroApi::novo(
                404,
                "conta.nao_encontrada",
                "Conta de agente não encontrada.",
                false,
            ));
        }
        if !ctx.admin {
            return Err(ErroApi::novo(
                403,
                "conta.requer_administrador",
                "Somente administrador remove conta do time.",
                false,
            ));
        }
        if ctx.escopo_aparelho.as_deref().is_some_and(|e| e != "admin") {
            return Err(ErroApi::proibido("Operação Nível 3 exige aparelho admin."));
        }
    }
    // X6: idempotência só após conferir titularidade, papel e escopo do aparelho.
    let (chave_idem, replay) = checar_idempotencia(
        &srv,
        &ctx.pessoa,
        "DELETE",
        &rota_idem,
        &headers,
        &corpo_hash,
    )?;
    if let Some(resp) = replay {
        return Ok(resp);
    }
    if tipo == "sem_conta" {
        return Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "A conta embutida de uso sem conta não pode ser removida.",
            false,
        ));
    }

    if etag_base != etag_atual {
        return Err(ErroApi::novo(
            409,
            "conta.etag_divergente",
            "etag_base divergente.",
            true,
        ));
    }

    let tipo_des = if eh_time {
        "admin_nivel3"
    } else {
        "titular_reauth"
    };
    let _ = exigir_prova_agentes(
        &srv,
        &a,
        &cred,
        tipo_des,
        "agente_conta.remover",
        &json!({ "conta_id": conta_id }),
        d.get("desafio_id").and_then(Value::as_str),
    )
    .await?;

    let resp = efetivar_remocao_conta(
        &srv,
        &ctx.pessoa,
        &conta_id,
        &provedor,
        &escopo,
        dono.as_deref(),
        &ciclo,
        etag_base,
    )
    .await?;
    salvar_idempotencia(
        &srv,
        &ctx.pessoa,
        "DELETE",
        &rota_idem,
        chave_idem.as_deref(),
        &corpo_hash,
        StatusCode::ACCEPTED,
        &resp,
    );
    Ok(json_resp(StatusCode::ACCEPTED, resp))
}

/// Miolo de `DELETE /api/v1/config/agentes/contas/{conta_id}` depois das conferências de quem
/// pede, do etag e da prova: marca `ciclo = 'removendo'` (CAS por `etag_base`) e tenta concluir a
/// remoção (perfis nos nós, vínculos, linha). Comum à rota e ao operador local.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn efetivar_remocao_conta(
    srv: &Arc<Srv>,
    pessoa: &str,
    conta_id: &str,
    provedor: &str,
    escopo: &str,
    dono: Option<&str>,
    ciclo: &str,
    etag_base: &str,
) -> Result<Value, ErroApi> {
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    if ciclo != "removendo" {
        let novo_et = novo_etag()?;
        let upd = sqlx::query(
            "UPDATE agentes_contas \
                SET ciclo = 'removendo', estado_tecnico = 'indisponivel', pausada = 0, \
                    estado_conta = 'indisponivel', motivo_estado = 'em_remocao', \
                    etag = ?1, atualizada_em = ?2 \
              WHERE conta_id = ?3 AND etag = ?4",
        )
        .bind(&novo_et)
        .bind(agora)
        .bind(conta_id)
        .bind(etag_base)
        .execute(pool)
        .await
        .map_err(|e| traduzir_erro_sql(&e))?;
        if upd.rows_affected() == 0 {
            return Err(ErroApi::novo(
                409,
                "conta.etag_divergente",
                "etag_base divergente.",
                true,
            ));
        }

        emitir_evento_conta_alterada(
            srv,
            conta_id,
            provedor,
            escopo,
            dono,
            "indisponivel",
            "",
            "removendo",
            "em_remocao",
        )
        .await;
    }

    let turnos = contar_turnos_ativos_da_conta(srv, conta_id).await?;
    let (fase, revogacao) = tentar_concluir_remocao_conta(srv, conta_id, pessoa).await?;

    Ok(json!({
        "ok": true,
        "conta_id": conta_id,
        "fase": fase,
        "turnos_em_andamento": turnos,
        "revogacao_no_fornecedor": revogacao,
    }))
}

// =========================================================================
// 5. PUT /api/v1/config/agentes/contas/{conta_id}/chave
// =========================================================================

pub async fn trocar_chave(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(conta_id): Path<String>,
    body: Bytes,
) -> R {
    let a = ident.ator()?;
    let d = ler_corpo_json(&body)?;
    validar_campos_permitidos(&d, &["chave", "cobranca", "desafio_id", "etag_base"])?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, false, false).await?;

    let etag_base = d["etag_base"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| erro_campo_invalido("/etag_base"))?;

    let pool = srv.banco.pool_nucleo();
    type ContaEdicaoRow = (
        String,
        Option<String>,
        String,
        String,
        String,
        Option<String>,
        String,
    );
    let row: Option<ContaEdicaoRow> = sqlx::query_as(
        "SELECT escopo_conta, dono_pessoa, provedor, tipo, variante, chave_cofre_id, etag \
               FROM agentes_contas WHERE conta_id = ?1 AND ciclo != 'removendo'",
    )
    .bind(&conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some((escopo, dono, provedor, tipo, variante, chave_cofre_id, etag_atual)) = row else {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta de agente não encontrada.",
            false,
        ));
    };
    let eh_time = escopo == "time";
    if !eh_time && dono.as_deref() != Some(ctx.pessoa.as_str()) {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta de agente não encontrada.",
            false,
        ));
    }
    if eh_time {
        if !pessoa_ve_conta_time(pool, &ctx.pessoa, &conta_id, ctx.admin).await? {
            return Err(ErroApi::novo(
                404,
                "conta.nao_encontrada",
                "Conta de agente não encontrada.",
                false,
            ));
        }
        if !ctx.admin {
            return Err(ErroApi::novo(
                403,
                "conta.requer_administrador",
                "Somente administrador rotaciona chave de conta do time.",
                false,
            ));
        }
        if ctx.escopo_aparelho.as_deref().is_some_and(|e| e != "admin") {
            return Err(ErroApi::proibido("Operação Nível 3 exige aparelho admin."));
        }
    }

    // X6: idempotência só após validação de titularidade, papel e escopo do aparelho.
    let rota_idem = format!("/api/v1/config/agentes/contas/{conta_id}/chave");
    let corpo_hash = srv.agentes.resumo_corpo_idempotencia(&d.to_string());
    let (chave_idem, replay) =
        checar_idempotencia(&srv, &ctx.pessoa, "PUT", &rota_idem, &headers, &corpo_hash)?;
    if let Some(resp) = replay {
        return Ok(resp);
    }
    if tipo != "chave_api" {
        return Err(ErroApi::novo(
            422,
            "conta.chave_formato_invalido",
            "Esta conta não usa chave de API.",
            false,
        ));
    }
    let Some(kid) = chave_cofre_id else {
        return Err(ErroApi::novo(
            409,
            "cofre.ausente",
            "Chave ausente no cofre.",
            false,
        ));
    };
    if etag_base != etag_atual {
        return Err(ErroApi::novo(
            409,
            "conta.etag_divergente",
            "etag_base divergente.",
            true,
        ));
    }

    let cob = d.get("cobranca").and_then(Value::as_object);
    let ciente = cob
        .and_then(|o| o.get("ciente"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let cob_ver = cob
        .and_then(|o| o.get("aviso_versao"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if !ciente || cob_ver != AVISO_COBRANCA_VERSAO {
        return Err(ErroApi::novo(
            422,
            "conta.cobranca_nao_confirmada",
            "Confirmação de cobrança obrigatória para trocar chave de API.",
            false,
        ));
    }

    let novo_valor = d
        .get("chave")
        .and_then(|v| v.get("valor"))
        .and_then(Value::as_str)
        .ok_or_else(|| erro_campo_invalido("/chave/valor"))?;
    if validar_formato_chave_api(&provedor, &variante, novo_valor).is_err() {
        return Err(ErroApi::novo(
            422,
            "conta.chave_formato_invalido",
            "Formato de chave inválido para o provedor/variante.",
            false,
        ));
    }

    // A7 (revisão R1) + M4-R2: confere a chave CANDIDATA em RAM (`GuardaChaveCandidataEmVoo`) ANTES
    // de sobrescrever `chaves_cofre` no SQLite — zero janela de substituição destrutiva;
    // filtra nós revogados e provedores desligados, exige `autenticado == true` (503 em null,
    // 422 em false) e reage fail-closed a `isolamento == "reprovado"`.
    let total_perfis_ativos: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_perfis \
          WHERE conta_id = ?1 AND estado_local != 'removendo'",
    )
    .bind(&conta_id)
    .fetch_one(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let perfis_conta: Vec<(String, String)> = sqlx::query_as(
        "SELECT f.no_id, f.perfil_nome \
           FROM agentes_contas_perfis f \
           JOIN nos_usuarios_so n ON n.no_id = f.no_id AND n.revogado_em IS NULL \
          WHERE f.conta_id = ?1 \
            AND f.estado_local != 'removendo' \
            AND NOT EXISTS ( \
                SELECT 1 FROM agentes_provedores_nos pn \
                 WHERE pn.no_id = f.no_id AND pn.provedor = ?2 AND pn.estado = 'desligado' \
            ) \
          ORDER BY f.atualizado_em DESC, f.no_id ASC",
    )
    .bind(&conta_id)
    .bind(&provedor)
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    // S7: serializa rotação de chave candidata + `perfil.conferir` + gravação em `chaves_cofre`
    // por `(no_id, perfil_nome)` para eliminar corrida entre dois `PUT /chave` simultâneos ou
    // entre `PUT /chave` e `POST /conferir`.
    let mut _guarda_perfil_rot: Option<tokio::sync::OwnedMutexGuard<()>> = None;
    let mut no_conferido_ok: Option<String> = None;

    // Z14: nó elegível e conectado são recusas baratas: vêm antes da prova (não a queimam).
    let no_conferencia: Option<(String, String)> = if total_perfis_ativos > 0 {
        if perfis_conta.is_empty() {
            return Err(erro_com_detalhes(
                422,
                "conta.provedor_desligado",
                "Nenhum nó ativo com o provedor ligado disponível para conferir a nova chave de API.",
                false,
                json!({ "motivo": "sem_no_elegivel" }),
            ));
        }
        let Some(par) = perfis_conta.into_iter().find(|(nid, _)| srv.conectado(nid)) else {
            return Err(comandos::desconectado());
        };
        Some(par)
    } else {
        None
    };

    let tipo_des = if eh_time {
        "admin_nivel3"
    } else {
        "titular_reauth"
    };
    let _ = exigir_prova_agentes(
        &srv,
        &a,
        &cred,
        tipo_des,
        "agente_conta.chave",
        &json!({ "conta_id": conta_id, "cobranca_aviso_versao": cob_ver }),
        d.get("desafio_id").and_then(Value::as_str),
    )
    .await?;

    if let Some((nid, pnome)) = no_conferencia {
        _guarda_perfil_rot = Some(srv.agentes.trava_perfil(&nid, &pnome).lock_owned().await);
        let _guarda_cand = GuardaChaveCandidataEmVoo::entrar(
            srv.agentes.clone(),
            &nid,
            &pnome,
            SegredoVolatil::novo(novo_valor.to_owned()),
        )?;
        let _guarda_conf = GuardaConferenciaEmVoo::entrar(srv.agentes.clone(), &nid, &pnome);
        let r_conf = encaminhar_no(
            &srv,
            &nid,
            "perfil.conferir",
            json!({ "perfil": pnome, "prazo_s": prazo_conferencia_no_comando_s(&srv) }),
            prazo_conferencia_no(&srv),
        )
        .await?;
        drop(_guarda_conf);
        drop(_guarda_cand);
        match r_conf {
            comandos::Resultado::Resposta(ref v) if v["ok"] == true => {
                if avaliar_isolamento_conferencia(&v["resultado"]) == ResultadoIsolamento::Reprovado
                {
                    marcar_provedor_desligado_no_no(
                        &srv,
                        &nid,
                        &provedor,
                        "isolamento_reprovado",
                        util::agora_unix(),
                    )
                    .await;
                    return Err(ErroApi::novo(
                        422,
                        "conta.isolamento_reprovado",
                        "A conferência acusou isolamento reprovado; provedor desligado neste nó e chave anterior mantida.",
                        false,
                    ));
                }
                match v["resultado"]["autenticado"].as_bool() {
                    Some(true) => {
                        no_conferido_ok = Some(nid);
                    }
                    Some(false) => {
                        return Err(ErroApi::novo(
                            422,
                            "conta.chave_recusada",
                            "A nova chave de API foi recusada na conferência; a chave anterior foi mantida.",
                            false,
                        ));
                    }
                    None if motivo_conferencia_eh_prazo(&v["resultado"]) => {
                        return Err(ErroApi::novo(
                            503,
                            "no.tempo_esgotado",
                            "Tempo esgotado conferindo a nova chave de API no nó; o agente demorou além do prazo para iniciar e a chave anterior foi mantida.",
                            true,
                        ));
                    }
                    None => {
                        return Err(ErroApi::novo(
                            503,
                            "no.conferencia_indeterminada",
                            "Não foi possível confirmar a validade da nova chave de API no nó; a chave anterior foi mantida.",
                            true,
                        ));
                    }
                }
            }
            comandos::Resultado::Resposta(ref v) => {
                return Err(ErroApi::do_no_pub(&v["erro"]));
            }
            comandos::Resultado::EmAndamento { .. } => {
                return Err(ErroApi::novo(
                    503,
                    "no.tempo_esgotado",
                    "Tempo esgotado conferindo a nova chave de API.",
                    true,
                ));
            }
        }
    }

    // H11: preserva o escopo HKDF real da chave no cofre (`pessoal`, `time` ou `restrito`).
    let chave_meta: Option<(String, String)> =
        sqlx::query_as("SELECT escopo, dono_ou_app_id FROM chaves_cofre WHERE id = ?1")
            .bind(&kid)
            .fetch_optional(pool)
            .await
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let esc_cofre = match chave_meta {
        Some((ch_esc, ch_dono)) => escopo_cofre_chave(&ch_esc, &ch_dono),
        None => {
            let dono_padrao = if eh_time {
                "_"
            } else {
                dono.as_deref().unwrap_or("_")
            };
            escopo_cofre_chave(&escopo, dono_padrao)
        }
    };
    let novo_enc = srv
        .agentes
        .cofre
        .cifrar_no_escopo(&esc_cofre, novo_valor)
        .map_err(|e| ErroApi::interno(&format!("cifrar chave: {}", e.mensagem)))?;
    let novo_suf = mascarar_chave_api(novo_valor);
    let agora = util::agora_unix();
    let novo_et_chv = novo_etag()?;
    let novo_et_ct = novo_etag()?;

    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let upd_ct = sqlx::query(
        "UPDATE agentes_contas SET etag = ?1, atualizada_em = ?2 WHERE conta_id = ?3 AND etag = ?4",
    )
    .bind(&novo_et_ct)
    .bind(agora)
    .bind(&conta_id)
    .bind(etag_base)
    .execute(&mut *tx)
    .await
    .map_err(|e| traduzir_erro_sql(&e))?;
    if upd_ct.rows_affected() == 0 {
        let _ = tx.rollback().await;
        return Err(ErroApi::novo(
            409,
            "conta.etag_divergente",
            "etag_base divergente.",
            true,
        ));
    }
    sqlx::query(
        "UPDATE chaves_cofre SET valor_enc = ?1, sufixo_mascarado = ?2, rotacionado_em = ?3, etag = ?4 WHERE id = ?5",
    )
    .bind(&novo_enc)
    .bind(&novo_suf)
    .bind(agora)
    .bind(&novo_et_chv)
    .bind(&kid)
    .execute(&mut *tx)
    .await
    .map_err(|e| traduzir_erro_sql(&e))?;
    // X2: após rotação conferida com sucesso, tira os perfis `chave_api` de `sem_login`/`erro`
    // (`login_vencido`) de volta para `'pronto'`; `recomputar_estado_conta` abaixo preserva
    // `pausada = 1` se a conta estava pausada e restaura `ativa` caso contrário.
    if no_conferido_ok.is_some() {
        sqlx::query(
            "UPDATE agentes_contas_perfis \
                SET estado_local = 'pronto', motivo_local = '', conferido_em = ?1, atualizado_em = ?1 \
              WHERE conta_id = ?2 \
                AND estado_local IN ('sem_login', 'verificacao_pendente', 'erro', 'pronto')",
        )
        .bind(agora)
        .bind(&conta_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| traduzir_erro_sql(&e))?;
    }
    tx.commit()
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    drop(_guarda_perfil_rot);

    let _ = recomputar_estado_conta(&srv, &conta_id).await;

    auditar_agentes(
        &srv,
        &ctx.pessoa,
        "pessoa",
        "chave_trocada",
        &conta_id,
        &provedor,
        "",
        "",
        "ok",
        "",
        "chave rotacionada no cofre",
    )
    .await;

    let conta_json = montar_conta_json(pool, &conta_id, &ctx.pessoa, ctx.admin, false)
        .await?
        .unwrap_or_else(|| json!({ "conta_id": conta_id }));
    let resp = json!({ "ok": true, "conta": conta_json });
    salvar_idempotencia(
        &srv,
        &ctx.pessoa,
        "PUT",
        &rota_idem,
        chave_idem.as_deref(),
        &corpo_hash,
        StatusCode::OK,
        &resp,
    );
    Ok(json_resp(StatusCode::OK, resp))
}

// =========================================================================
// 6. PUT /api/v1/config/agentes/contas/{conta_id}/acessos
// =========================================================================

pub async fn definir_acessos(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(conta_id): Path<String>,
    body: Bytes,
) -> R {
    let a = ident.ator()?;
    let d = ler_corpo_json(&body)?;
    validar_campos_permitidos(&d, &["quem_usa", "acessos", "desafio_id", "etag_base"])?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, true, true).await?;

    let rota_idem = format!("/api/v1/config/agentes/contas/{conta_id}/acessos");
    let corpo_hash = util::sha256_hex(d.to_string().as_bytes());
    let (chave_idem, replay) =
        checar_idempotencia(&srv, &ctx.pessoa, "PUT", &rota_idem, &headers, &corpo_hash)?;
    if let Some(resp) = replay {
        return Ok(resp);
    }

    let quem_usa = d["quem_usa"]
        .as_str()
        .filter(|s| matches!(*s, "lista" | "todos"))
        .ok_or_else(|| erro_campo_invalido("/quem_usa"))?;
    let etag_base = d["etag_base"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| erro_campo_invalido("/etag_base"))?;
    let Some(ac_arr) = d["acessos"].as_array() else {
        return Err(erro_campo_invalido("/acessos"));
    };
    let mut novos_acessos: Vec<String> = Vec::with_capacity(ac_arr.len());
    for item in ac_arr {
        let Some(p) = item.as_str().filter(|s| util::pessoa_valida(s)) else {
            return Err(erro_campo_invalido("/acessos"));
        };
        if !novos_acessos.iter().any(|x| x == p) {
            novos_acessos.push(p.to_owned());
        }
    }

    let pool = srv.banco.pool_nucleo();
    type AcessoContaRow = (String, String, String, String, String, String);
    let row: Option<AcessoContaRow> = sqlx::query_as(
        "SELECT escopo_conta, provedor, tipo, ciclo, etag, quem_usa FROM agentes_contas WHERE conta_id = ?1",
    )
    .bind(&conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some((escopo, provedor, tipo, ciclo, etag_atual, quem_usa_atual)) = row else {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta de agente não encontrada.",
            false,
        ));
    };
    if escopo != "time" || tipo == "sem_conta" {
        return Err(ErroApi::novo(
            422,
            "conta.acesso_invalido",
            "Lista de acessos só se aplica a contas do time.",
            false,
        ));
    }
    if tipo == "chave_api" && quem_usa == "todos" {
        return Err(ErroApi::novo(
            422,
            "conta.api_exige_lista",
            "Conta do time por chave de API não aceita quem_usa = \"todos\".",
            false,
        ));
    }
    if ciclo == "removendo" {
        return Err(ErroApi::novo(
            409,
            "conta.em_remocao",
            "Conta em remoção.",
            false,
        ));
    }
    if etag_base != etag_atual {
        return Err(ErroApi::novo(
            409,
            "conta.etag_divergente",
            "etag_base divergente.",
            true,
        ));
    }

    // A4 (revisão R1): valida TODOS os destinatários em `auth_contas` ANTES de qualquer escrita.
    if quem_usa == "lista" {
        for p in &novos_acessos {
            let valido: Option<i64> = sqlx::query_scalar(
                "SELECT 1 FROM auth_contas \
                  WHERE pessoa = ?1 AND estado = 'ativa' AND escopo_acesso = 'completo' LIMIT 1",
            )
            .bind(p)
            .fetch_optional(pool)
            .await
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
            if valido.is_none() {
                return Err(ErroApi::novo(
                    422,
                    "conta.acesso_invalido",
                    "Pessoa informada na lista de acessos não existe ou não tem acesso completo ativo.",
                    false,
                ));
            }
        }
    }

    let desafio = exigir_prova_agentes(
        &srv,
        &a,
        &cred,
        "admin_nivel3",
        "agente_conta.acessos",
        &json!({ "conta_id": conta_id, "quem_usa": quem_usa, "acessos": novos_acessos }),
        d.get("desafio_id").and_then(Value::as_str),
    )
    .await?;

    let agora = util::agora_unix();
    let novo_et = novo_etag()?;
    let alvo_set: HashSet<String> = if quem_usa == "lista" {
        novos_acessos.iter().cloned().collect()
    } else {
        HashSet::new()
    };

    // A4 (revisão R1): transação atômica `BEGIN IMMEDIATE` preservando integralmente os gatilhos
    // normativos do CADERNO-10 (`trg_ag_acessos_validos` exige `quem_usa = 'lista'` ao inserir em
    // `agentes_contas_acessos`, e `trg_ag_contas_quem_usa_restringe` dispara limpeza imediata ao
    // transitar `'todos' -> 'lista'`). Por isso, na transição `'todos' -> 'lista'`, fotografamos
    // dentro da mesma transação exclusiva os registros dos membros que PERMANECEM em `alvo_set`,
    // aplicamos o `UPDATE` CAS + diff em `agentes_contas_acessos`, e restauramos atomicamente
    // padrão/fila/conversas/perfis apenas para quem manteve alcance/manutenção, antes do `COMMIT`.
    struct PerfilPreservar {
        no_id: String,
        dono_pessoa: String,
        perfil_nome: String,
        origem: String,
        estado_local: String,
        motivo_local: String,
        opcoes_json: String,
        opcoes_medidas_em: Option<i64>,
        opcoes_versao_cli: String,
        conferido_em: Option<i64>,
        suspeitas_renovacao: i64,
        impressao_local: Option<String>,
        conduzido_por: String,
        criado_em: i64,
        atualizado_em: i64,
    }

    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let mut adicionados: Vec<String> = Vec::new();
    let mut removidos: Vec<String> = Vec::new();

    let alcance_antes: HashSet<String> = sqlx::query_scalar::<_, String>(
        "SELECT pessoa FROM agentes_contas_alcance WHERE conta_id = ?1",
    )
    .bind(&conta_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?
    .into_iter()
    .collect();

    let existentes: HashSet<String> = sqlx::query_scalar::<_, String>(
        "SELECT pessoa FROM agentes_contas_acessos WHERE conta_id = ?1",
    )
    .bind(&conta_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?
    .into_iter()
    .collect();

    let restringindo_todos_para_lista = quem_usa_atual == "todos" && quem_usa == "lista";
    // B1-R2 / R2-4: captura logins ativos e perfis não-`removendo` ANTES do `UPDATE quem_usa` / `DELETE acessos`
    // para que qualquer login cancelado por `trg_ag_alcance_limpa` envie `perfil.login_cancelar` ao nó e
    // qualquer perfil recém-marcado `'removendo'` (inclusive em nó com provedor desligado) envie `perfil.remover`.
    type LoginAtivoSnap = (String, String, String, String, String, Option<String>);
    let logins_ativos_antes: Vec<LoginAtivoSnap> = sqlx::query_as(
        "SELECT login_id, no_id, finalidade, forma, iniciado_por, conduzido_por \
           FROM agentes_contas_logins \
          WHERE conta_id = ?1 \
            AND estado IN ('criado', 'aguardando_administrador', 'preparando', \
                           'aguardando_pessoa', 'verificando', 'conferindo')",
    )
    .bind(&conta_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let perfis_ativos_antes: HashSet<String> = sqlx::query_scalar::<_, String>(
        "SELECT no_id FROM agentes_contas_perfis \
          WHERE conta_id = ?1 AND estado_local != 'removendo'",
    )
    .bind(&conta_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?
    .into_iter()
    .collect();

    struct LoginPreservar {
        login_id: String,
        provedor: String,
        no_id: String,
        finalidade: String,
        forma: String,
        iniciado_por: String,
        conduzido_por: Option<String>,
        estado: String,
        tentativas_codigo: i64,
        conferencias: i64,
        perfil_estado_antes: String,
        host_endereco: String,
        desafio_tipo: String,
        desafio_hash: String,
        desafio_id: Option<String>,
        assumido_em: Option<i64>,
        conducao_desafio_hash: Option<String>,
        conducao_desafio_id: Option<String>,
        criado_em: i64,
        expira_em: i64,
        atualizado_em: i64,
    }

    let mut padroes_manter: Vec<(String, String, i64)> = Vec::new();
    let mut filas_manter: Vec<(String, i64, i64, Option<i64>)> = Vec::new();
    let mut conversas_manter: Vec<(String, String, Option<String>)> = Vec::new();
    let mut perfis_manter: Vec<PerfilPreservar> = Vec::new();
    let mut logins_manter: Vec<LoginPreservar> = Vec::new();

    if restringindo_todos_para_lista && !alvo_set.is_empty() {
        let rows_lg = sqlx::query(
            "SELECT l.login_id, l.provedor, l.no_id, l.finalidade, l.forma, l.iniciado_por, \
                    l.conduzido_por, l.estado, l.tentativas_codigo, l.conferencias, \
                    l.perfil_estado_antes, l.host_endereco, l.desafio_tipo, l.desafio_hash, \
                    l.desafio_id, l.assumido_em, l.conducao_desafio_hash, l.conducao_desafio_id, \
                    l.criado_em, l.expira_em, l.atualizado_em \
               FROM agentes_contas_logins l \
               JOIN auth_contas p ON p.pessoa = l.iniciado_por \
              WHERE l.conta_id = ?1 \
                AND p.papel != 'administrador' \
                AND l.estado IN ('aguardando_administrador', 'preparando', \
                                 'aguardando_pessoa', 'verificando', 'conferindo')",
        )
        .bind(&conta_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        for r in rows_lg {
            let inic: String = r
                .try_get("iniciado_por")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            if !alvo_set.contains(&inic) {
                continue;
            }
            logins_manter.push(LoginPreservar {
                login_id: r
                    .try_get("login_id")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                provedor: r
                    .try_get("provedor")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                no_id: r
                    .try_get("no_id")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                finalidade: r
                    .try_get("finalidade")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                forma: r
                    .try_get("forma")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                iniciado_por: inic,
                conduzido_por: r
                    .try_get("conduzido_por")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                estado: r
                    .try_get("estado")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                tentativas_codigo: r
                    .try_get("tentativas_codigo")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                conferencias: r
                    .try_get("conferencias")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                perfil_estado_antes: r
                    .try_get("perfil_estado_antes")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                host_endereco: r
                    .try_get("host_endereco")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                desafio_tipo: r
                    .try_get("desafio_tipo")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                desafio_hash: r
                    .try_get("desafio_hash")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                desafio_id: r
                    .try_get("desafio_id")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                assumido_em: r
                    .try_get("assumido_em")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                conducao_desafio_hash: r
                    .try_get("conducao_desafio_hash")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                conducao_desafio_id: r
                    .try_get("conducao_desafio_id")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                criado_em: r
                    .try_get("criado_em")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                expira_em: r
                    .try_get("expira_em")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                atualizado_em: r
                    .try_get("atualizado_em")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
            });
        }
        let pads: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT pessoa, provedor, definida_em FROM agentes_contas_padrao WHERE conta_id = ?1",
        )
        .bind(&conta_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        padroes_manter = pads
            .into_iter()
            .filter(|(p, _, _)| alvo_set.contains(p))
            .collect();

        let fils: Vec<(String, i64, i64, Option<i64>)> = sqlx::query_as(
            "SELECT pessoa, posicao, entra, cobranca_confirmada_em \
               FROM agentes_fila_itens WHERE conta_id = ?1",
        )
        .bind(&conta_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        filas_manter = fils
            .into_iter()
            .filter(|(p, _, _, _)| alvo_set.contains(p))
            .collect();

        let convs: Vec<(String, String, Option<String>)> = sqlx::query_as(
            "SELECT sessao_id, pessoa, conta_anterior \
               FROM agentes_contas_conversas WHERE conta_id = ?1",
        )
        .bind(&conta_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        conversas_manter = convs
            .into_iter()
            .filter(|(_, p, _)| alvo_set.contains(p))
            .collect();

        let rows_pf = sqlx::query(
            "SELECT f.no_id, n.dono_pessoa, f.perfil_nome, f.origem, f.estado_local, f.motivo_local, \
                    f.opcoes_json, f.opcoes_medidas_em, f.opcoes_versao_cli, f.conferido_em, \
                    f.suspeitas_renovacao, f.impressao_local, f.conduzido_por, f.criado_em, f.atualizado_em \
               FROM agentes_contas_perfis f \
               JOIN nos_usuarios_so n ON n.no_id = f.no_id \
              WHERE f.conta_id = ?1 AND f.estado_local != 'removendo' AND n.revogado_em IS NULL \
                AND NOT EXISTS (SELECT 1 FROM agentes_provedores_nos d \
                                 WHERE d.no_id = f.no_id AND d.provedor = ?2 AND d.estado = 'desligado')",
        )
        .bind(&conta_id)
        .bind(&provedor)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        for r in rows_pf {
            let dono_p: String = r
                .try_get("dono_pessoa")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            if !alvo_set.contains(&dono_p) {
                continue;
            }
            perfis_manter.push(PerfilPreservar {
                no_id: r
                    .try_get("no_id")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                dono_pessoa: dono_p,
                perfil_nome: r
                    .try_get("perfil_nome")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                origem: r
                    .try_get("origem")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                estado_local: r
                    .try_get("estado_local")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                motivo_local: r
                    .try_get("motivo_local")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                opcoes_json: r
                    .try_get("opcoes_json")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                opcoes_medidas_em: r
                    .try_get("opcoes_medidas_em")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                opcoes_versao_cli: r
                    .try_get("opcoes_versao_cli")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                conferido_em: r
                    .try_get("conferido_em")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                suspeitas_renovacao: r
                    .try_get("suspeitas_renovacao")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                impressao_local: r
                    .try_get("impressao_local")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                conduzido_por: r
                    .try_get("conduzido_por")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                criado_em: r
                    .try_get("criado_em")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
                atualizado_em: r
                    .try_get("atualizado_em")
                    .map_err(|e| ErroApi::interno(&e.to_string()))?,
            });
        }
    }

    let upd = sqlx::query(
        "UPDATE agentes_contas \
            SET quem_usa = ?1, etag = ?2, atualizada_em = ?3 \
          WHERE conta_id = ?4 AND etag = ?5",
    )
    .bind(quem_usa)
    .bind(&novo_et)
    .bind(agora)
    .bind(&conta_id)
    .bind(etag_base)
    .execute(&mut *tx)
    .await
    .map_err(|e| traduzir_erro_sql(&e))?;
    if upd.rows_affected() == 0 {
        let _ = tx.rollback().await;
        return Err(ErroApi::novo(
            409,
            "conta.etag_divergente",
            "etag_base divergente.",
            true,
        ));
    }

    for p_add in alvo_set.difference(&existentes) {
        sqlx::query(
            "INSERT INTO agentes_contas_acessos \
             (conta_id, pessoa, adicionado_por, desafio_n3_hash, desafio_n3_id, adicionado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(&conta_id)
        .bind(p_add)
        .bind(&ctx.pessoa)
        .bind(&desafio.acao_hash)
        .bind(&desafio.desafio_id)
        .bind(agora)
        .execute(&mut *tx)
        .await
        .map_err(|e| traduzir_erro_sql(&e))?;
        adicionados.push(p_add.clone());
    }

    for p_rem in existentes.difference(&alvo_set) {
        sqlx::query("DELETE FROM agentes_contas_acessos WHERE conta_id = ?1 AND pessoa = ?2")
            .bind(&conta_id)
            .bind(p_rem)
            .execute(&mut *tx)
            .await
            .map_err(|e| traduzir_erro_sql(&e))?;
        removidos.push(p_rem.clone());
    }

    let alcance_depois: HashSet<String> = sqlx::query_scalar::<_, String>(
        "SELECT pessoa FROM agentes_contas_alcance WHERE conta_id = ?1",
    )
    .bind(&conta_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?
    .into_iter()
    .collect();

    if restringindo_todos_para_lista && !alvo_set.is_empty() {
        let mantenedores_depois: HashSet<String> = sqlx::query_scalar::<_, String>(
            "SELECT pessoa FROM agentes_contas_mantenedores WHERE conta_id = ?1",
        )
        .bind(&conta_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?
        .into_iter()
        .collect();

        // H1: restaura `perfis_manter` PRIMEIRO para tirar os perfis mantidos de `'removendo'`
        // ANTES de restaurar `conversas_manter` (caso contrário `trg_ag_conversas_valida_upd`
        // `050:1475` aborta com 422!). Também restaura logins ativos de membros mantidos para
        // não cancelá-los indevidamente ao restringir `'todos' -> 'lista'`.
        for pf in perfis_manter {
            if mantenedores_depois.contains(&pf.dono_pessoa) {
                let est_agora: Option<String> = sqlx::query_scalar(
                    "SELECT estado_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = ?2",
                )
                .bind(&conta_id)
                .bind(&pf.no_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
                if est_agora.as_deref() == Some("removendo") {
                    sqlx::query(
                        "DELETE FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = ?2",
                    )
                    .bind(&conta_id)
                    .bind(&pf.no_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| traduzir_erro_sql(&e))?;
                    sqlx::query(
                        "INSERT INTO agentes_contas_perfis \
                         (conta_id, no_id, perfil_nome, origem, estado_local, motivo_local, \
                          opcoes_json, opcoes_medidas_em, opcoes_versao_cli, conferido_em, \
                          suspeitas_renovacao, impressao_local, conduzido_por, criado_em, atualizado_em) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                    )
                    .bind(&conta_id)
                    .bind(&pf.no_id)
                    .bind(&pf.perfil_nome)
                    .bind(&pf.origem)
                    .bind(&pf.estado_local)
                    .bind(&pf.motivo_local)
                    .bind(&pf.opcoes_json)
                    .bind(pf.opcoes_medidas_em)
                    .bind(&pf.opcoes_versao_cli)
                    .bind(pf.conferido_em)
                    .bind(pf.suspeitas_renovacao)
                    .bind(pf.impressao_local)
                    .bind(&pf.conduzido_por)
                    .bind(pf.criado_em)
                    .bind(pf.atualizado_em)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| traduzir_erro_sql(&e))?;
                }
            }
        }
        for lg in logins_manter {
            if !alcance_depois.contains(&lg.iniciado_por) {
                continue;
            }
            let est_lg_agora: Option<String> =
                sqlx::query_scalar("SELECT estado FROM agentes_contas_logins WHERE login_id = ?1")
                    .bind(&lg.login_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| ErroApi::interno(&e.to_string()))?;
            if est_lg_agora.as_deref() != Some("cancelado") {
                continue;
            }
            sqlx::query("DELETE FROM agentes_contas_logins WHERE login_id = ?1")
                .bind(&lg.login_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| traduzir_erro_sql(&e))?;
            // Re-insere em `aguardando_administrador` (estado inicial legal de membro em conta do time)
            // e reproduz as transições legais até o estado original dentro da mesma transação.
            let exp_ini = lg.criado_em.saturating_add(PRAZO_LOGIN_AGUARDANDO_ADMIN_S);
            // Nota: em `materializar` já assumido, o perfil em `conectando` existe em
            // `agentes_contas_perfis`; remove-o temporariamente apenas se necessário para
            // `trg_ag_logins_abertura` (que exige ausência de perfil em `materializar`),
            // mas perfis `conectando` foram restaurados acima — então preservamos o perfil
            // via guarda temporária quando `finalidade == 'materializar'`.
            let pf_mat_temp = if lg.finalidade == "materializar" {
                let row_p = sqlx::query(
                    "SELECT perfil_nome, origem, estado_local, motivo_local, opcoes_json, \
                            opcoes_medidas_em, opcoes_versao_cli, conferido_em, \
                            suspeitas_renovacao, impressao_local, conduzido_por, criado_em, atualizado_em \
                       FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = ?2",
                )
                .bind(&conta_id)
                .bind(&lg.no_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
                if let Some(rp) = row_p {
                    sqlx::query(
                        "DELETE FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = ?2",
                    )
                    .bind(&conta_id)
                    .bind(&lg.no_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| traduzir_erro_sql(&e))?;
                    Some((
                        rp.try_get::<String, _>("perfil_nome")
                            .map_err(|e| ErroApi::interno(&e.to_string()))?,
                        rp.try_get::<String, _>("origem")
                            .map_err(|e| ErroApi::interno(&e.to_string()))?,
                        rp.try_get::<String, _>("estado_local")
                            .map_err(|e| ErroApi::interno(&e.to_string()))?,
                        rp.try_get::<String, _>("motivo_local")
                            .map_err(|e| ErroApi::interno(&e.to_string()))?,
                        rp.try_get::<String, _>("opcoes_json")
                            .map_err(|e| ErroApi::interno(&e.to_string()))?,
                        rp.try_get::<Option<i64>, _>("opcoes_medidas_em")
                            .map_err(|e| ErroApi::interno(&e.to_string()))?,
                        rp.try_get::<String, _>("opcoes_versao_cli")
                            .map_err(|e| ErroApi::interno(&e.to_string()))?,
                        rp.try_get::<Option<i64>, _>("conferido_em")
                            .map_err(|e| ErroApi::interno(&e.to_string()))?,
                        rp.try_get::<i64, _>("suspeitas_renovacao")
                            .map_err(|e| ErroApi::interno(&e.to_string()))?,
                        rp.try_get::<Option<String>, _>("impressao_local")
                            .map_err(|e| ErroApi::interno(&e.to_string()))?,
                        rp.try_get::<String, _>("conduzido_por")
                            .map_err(|e| ErroApi::interno(&e.to_string()))?,
                        rp.try_get::<i64, _>("criado_em")
                            .map_err(|e| ErroApi::interno(&e.to_string()))?,
                        rp.try_get::<i64, _>("atualizado_em")
                            .map_err(|e| ErroApi::interno(&e.to_string()))?,
                    ))
                } else {
                    None
                }
            } else {
                None
            };
            sqlx::query(
                "INSERT INTO agentes_contas_logins \
                 (login_id, conta_id, provedor, no_id, finalidade, forma, iniciado_por, \
                  conduzido_por, estado, tentativas_codigo, conferencias, perfil_estado_antes, \
                  host_endereco, desafio_tipo, desafio_hash, desafio_id, criado_em, expira_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, '', ?6, NULL, 'aguardando_administrador', 0, 0, ?7, \
                         '', ?8, ?9, ?10, ?11, ?12, ?13)",
            )
            .bind(&lg.login_id)
            .bind(&conta_id)
            .bind(&lg.provedor)
            .bind(&lg.no_id)
            .bind(&lg.finalidade)
            .bind(&lg.iniciado_por)
            .bind(&lg.perfil_estado_antes)
            .bind(&lg.desafio_tipo)
            .bind(&lg.desafio_hash)
            .bind(&lg.desafio_id)
            .bind(lg.criado_em)
            .bind(exp_ini)
            .bind(lg.atualizado_em)
            .execute(&mut *tx)
            .await
            .map_err(|e| traduzir_erro_sql(&e))?;
            if let Some((
                pnome,
                orig,
                est_l,
                mot_l,
                op_j,
                op_m,
                op_v,
                conf_e,
                susp,
                imp_l,
                cond_p,
                cr_e,
                at_e,
            )) = pf_mat_temp
            {
                sqlx::query(
                    "INSERT INTO agentes_contas_perfis \
                     (conta_id, no_id, perfil_nome, origem, estado_local, motivo_local, \
                      opcoes_json, opcoes_medidas_em, opcoes_versao_cli, conferido_em, \
                      suspeitas_renovacao, impressao_local, conduzido_por, criado_em, atualizado_em) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                )
                .bind(&conta_id)
                .bind(&lg.no_id)
                .bind(pnome)
                .bind(orig)
                .bind(est_l)
                .bind(mot_l)
                .bind(op_j)
                .bind(op_m)
                .bind(op_v)
                .bind(conf_e)
                .bind(susp)
                .bind(imp_l)
                .bind(cond_p)
                .bind(cr_e)
                .bind(at_e)
                .execute(&mut *tx)
                .await
                .map_err(|e| traduzir_erro_sql(&e))?;
            }
            if lg.estado != "aguardando_administrador"
                && let (Some(cond), Some(ass_em), Some(chash)) = (
                    lg.conduzido_por.as_deref(),
                    lg.assumido_em,
                    lg.conducao_desafio_hash.as_deref(),
                )
            {
                sqlx::query(
                    "UPDATE agentes_contas_logins \
                        SET estado = 'preparando', conduzido_por = ?1, assumido_em = ?2, \
                            expira_em = ?3, conducao_desafio_hash = ?4, conducao_desafio_id = ?5, \
                            forma = ?6, atualizado_em = ?7 \
                      WHERE login_id = ?8",
                )
                .bind(cond)
                .bind(ass_em)
                .bind(lg.expira_em)
                .bind(chash)
                .bind(&lg.conducao_desafio_id)
                .bind(&lg.forma)
                .bind(lg.atualizado_em)
                .bind(&lg.login_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| traduzir_erro_sql(&e))?;

                let mut passos_rest: Vec<&'static str> = Vec::new();
                match lg.estado.as_str() {
                    "preparando" => {}
                    "aguardando_pessoa" => passos_rest.push("aguardando_pessoa"),
                    "verificando" => {
                        passos_rest.push("aguardando_pessoa");
                        passos_rest.push("verificando");
                    }
                    "conferindo" => {
                        passos_rest.push("aguardando_pessoa");
                        if lg.forma == "link_codigo_colado" {
                            passos_rest.push("verificando");
                        }
                        passos_rest.push("conferindo");
                    }
                    _ => {}
                }
                for st_p in passos_rest {
                    sqlx::query(
                        "UPDATE agentes_contas_logins \
                            SET estado = ?1, host_endereco = ?2, tentativas_codigo = ?3, \
                                conferencias = ?4, atualizado_em = ?5 \
                          WHERE login_id = ?6",
                    )
                    .bind(st_p)
                    .bind(&lg.host_endereco)
                    .bind(lg.tentativas_codigo)
                    .bind(lg.conferencias)
                    .bind(lg.atualizado_em)
                    .bind(&lg.login_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| traduzir_erro_sql(&e))?;
                }
            }
        }
        for (p, prov, def_em) in padroes_manter {
            if alcance_depois.contains(&p) {
                sqlx::query(
                    "INSERT INTO agentes_contas_padrao (pessoa, provedor, conta_id, definida_em) \
                     VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
                )
                .bind(&p)
                .bind(&prov)
                .bind(&conta_id)
                .bind(def_em)
                .execute(&mut *tx)
                .await
                .map_err(|e| traduzir_erro_sql(&e))?;
            }
        }
        for (p, pos, entra, cob_em) in filas_manter {
            if alcance_depois.contains(&p) {
                sqlx::query(
                    "INSERT INTO agentes_fila_itens (pessoa, conta_id, posicao, entra, cobranca_confirmada_em) \
                     VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT DO NOTHING",
                )
                .bind(&p)
                .bind(&conta_id)
                .bind(pos)
                .bind(entra)
                .bind(cob_em)
                .execute(&mut *tx)
                .await
                .map_err(|e| traduzir_erro_sql(&e))?;
            }
        }
        for (sid, p, ca_ant) in conversas_manter {
            if alcance_depois.contains(&p) {
                sqlx::query(
                    "UPDATE agentes_contas_conversas \
                        SET conta_id = ?1, conta_anterior = ?2, atualizado_em = ?3 \
                      WHERE sessao_id = ?4 AND conta_id IS NULL",
                )
                .bind(&conta_id)
                .bind(ca_ant)
                .bind(agora)
                .bind(&sid)
                .execute(&mut *tx)
                .await
                .map_err(|e| traduzir_erro_sql(&e))?;
            }
        }
    }

    let perderam_alcance: HashSet<String> =
        alcance_antes.difference(&alcance_depois).cloned().collect();

    // B1-R2 / R2-4: identifica logins que passaram a `'cancelado'` durante a transação (`trg_ag_alcance_limpa`).
    let mut logins_cancelados: Vec<LoginAtivoSnap> = Vec::new();
    for snap in logins_ativos_antes {
        let est_dep: Option<String> =
            sqlx::query_scalar("SELECT estado FROM agentes_contas_logins WHERE login_id = ?1")
                .bind(&snap.0)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
        if est_dep.as_deref() == Some("cancelado") {
            logins_cancelados.push(snap);
        }
    }

    // Seleciona perfis em `'removendo'` de nós cujos donos perderam alcance OU que transitaram para
    // `'removendo'` nesta operação (ex.: nó com provedor temporariamente desligado em `'todos' -> 'lista'`).
    let candidatos_rem: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT f.no_id, f.perfil_nome, n.dono_pessoa \
           FROM agentes_contas_perfis f \
           LEFT JOIN nos_usuarios_so n ON n.no_id = f.no_id \
          WHERE f.conta_id = ?1 AND f.estado_local = 'removendo'",
    )
    .bind(&conta_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let em_remocao: Vec<(String, String)> = candidatos_rem
        .into_iter()
        .filter(|(nid, _, dono_no)| {
            perfis_ativos_antes.contains(nid)
                || dono_no
                    .as_deref()
                    .is_none_or(|d| perderam_alcance.contains(d) || !alcance_depois.contains(d))
        })
        .map(|(nid, pn, _)| (nid, pn))
        .collect();

    let lista_final: Vec<String> = sqlx::query_scalar(
        "SELECT pessoa FROM agentes_contas_acessos WHERE conta_id = ?1 ORDER BY pessoa ASC",
    )
    .bind(&conta_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    tx.commit()
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

    for (lid, nid, fin, fm, ini, cond) in logins_cancelados {
        srv.agentes.limpar_codigo_login(&lid);
        if srv.conectado(&nid) {
            let srv_c = srv.clone();
            let lid_c = lid.clone();
            let nid_c = nid.clone();
            tokio::spawn(async move {
                let _ = encaminhar_no(
                    &srv_c,
                    &nid_c,
                    "perfil.login_cancelar",
                    json!({ "login": lid_c }),
                    Duration::from_secs(10),
                )
                .await;
            });
        }
        emitir_evento_login(
            &srv,
            &lid,
            Some(&conta_id),
            &provedor,
            &nid,
            &fin,
            &fm,
            "cancelado",
            "perda_de_alcance",
            &ini,
            cond.as_deref(),
            true,
        )
        .await;
    }

    for _ in &adicionados {
        auditar_agentes(
            &srv,
            &ctx.pessoa,
            "pessoa",
            "acesso_concedido",
            &conta_id,
            &provedor,
            "",
            "",
            "ok",
            "",
            "acesso concedido",
        )
        .await;
    }
    for _ in &removidos {
        auditar_agentes(
            &srv,
            &ctx.pessoa,
            "pessoa",
            "acesso_retirado",
            &conta_id,
            &provedor,
            "",
            "",
            "ok",
            "",
            "acesso retirado",
        )
        .await;
    }

    let perfis_em_remocao = em_remocao.len();
    for (nid, pnome) in em_remocao {
        if srv.conectado(&nid) {
            let srv_c = srv.clone();
            let cid_c = conta_id.clone();
            tokio::spawn(async move {
                if let Ok(comandos::Resultado::Resposta(v)) = encaminhar_no(
                    &srv_c,
                    &nid,
                    "perfil.remover",
                    json!({ "perfil": pnome }),
                    Duration::from_secs(15),
                )
                .await
                    && v["ok"] == true
                {
                    let _ = sqlx::query(
                        "DELETE FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = ?2 AND estado_local = 'removendo'",
                    )
                    .bind(&cid_c)
                    .bind(&nid)
                    .execute(srv_c.banco.pool_nucleo())
                    .await;
                }
            });
        }
    }

    emitir_evento_conta_alterada(
        &srv, &conta_id, &provedor, "time", None, "ativa", "", &ciclo, "alcance",
    )
    .await;

    let resp = json!({
        "ok": true,
        "conta_id": conta_id,
        "quem_usa": quem_usa,
        "acessos": lista_final,
        "perfis_em_remocao": perfis_em_remocao,
    });
    salvar_idempotencia(
        &srv,
        &ctx.pessoa,
        "PUT",
        &rota_idem,
        chave_idem.as_deref(),
        &corpo_hash,
        StatusCode::OK,
        &resp,
    );
    Ok(json_resp(StatusCode::OK, resp))
}

// =========================================================================
// 7 & 8. POST .../reautenticar e POST .../materializar
// =========================================================================

pub async fn reautenticar_conta(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(conta_id): Path<String>,
    body: Bytes,
) -> R {
    iniciar_fluxo_conta_existente(
        &srv,
        &headers,
        &ident,
        &cred,
        &conta_id,
        "reautenticar",
        &body,
    )
    .await
}

pub async fn materializar_conta(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(conta_id): Path<String>,
    body: Bytes,
) -> R {
    iniciar_fluxo_conta_existente(
        &srv,
        &headers,
        &ident,
        &cred,
        &conta_id,
        "materializar",
        &body,
    )
    .await
}

async fn iniciar_fluxo_conta_existente(
    srv: &Arc<Srv>,
    headers: &HeaderMap,
    ident: &Identidade,
    cred: &Credencial,
    conta_id: &str,
    finalidade: &'static str,
    body: &Bytes,
) -> R {
    let a = ident.ator()?;
    let d = ler_corpo_json(body)?;
    validar_campos_permitidos(&d, &["no_id", "desafio_id"])?;
    let ctx = exigir_pessoa_completa(srv, &a, cred, true, false, false).await?;

    let rota_idem = format!("/api/v1/config/agentes/contas/{conta_id}/{finalidade}");
    let corpo_hash = util::sha256_hex(d.to_string().as_bytes());

    let no_id = d["no_id"]
        .as_str()
        .filter(|s| util::id_valido(s))
        .ok_or_else(|| erro_campo_invalido("/no_id"))?;

    let pool = srv.banco.pool_nucleo();
    let row: Option<(String, Option<String>, String, String, String)> = sqlx::query_as(
        "SELECT escopo_conta, dono_pessoa, provedor, tipo, ciclo FROM agentes_contas WHERE conta_id = ?1",
    )
    .bind(conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some((escopo, dono, provedor, tipo, ciclo)) = row else {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta de agente não encontrada.",
            false,
        ));
    };

    // M3-R2 / C10-15.6: valida titularidade/visibilidade ANTES de qualquer `409`/`422`/`403`
    // (impede oráculo de existência ou tipo de contas alheias).
    let eh_time = escopo == "time";
    let pedido_membro_time = eh_time && !ctx.admin;
    if !eh_time && dono.as_deref() != Some(ctx.pessoa.as_str()) {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta de agente não encontrada.",
            false,
        ));
    }
    if pedido_membro_time && !pessoa_ve_conta_time(pool, &ctx.pessoa, conta_id, false).await? {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta de agente não encontrada.",
            false,
        ));
    }

    // X6: idempotência só roda APÓS autorização no recurso.
    let (chave_idem, replay) =
        checar_idempotencia(srv, &ctx.pessoa, "POST", &rota_idem, headers, &corpo_hash)?;
    if let Some(resp) = replay {
        return Ok(resp);
    }

    if ciclo == "removendo" {
        return Err(ErroApi::novo(
            409,
            "conta.em_remocao",
            "Conta em remoção.",
            false,
        ));
    }
    if tipo != "login_assinatura" {
        return Err(ErroApi::novo(
            422,
            "conta.provedor_desligado",
            "Somente contas de login por assinatura usam este fluxo.",
            false,
        ));
    }

    let no_reg = garantir_no_em_nos_usuarios_so(srv, no_id).await?;
    if no_reg.dono != ctx.pessoa {
        return Err(ErroApi::novo(
            403,
            "no.isolamento_usuario_so",
            "Este fluxo deve ser pedido no próprio nó.",
            false,
        ));
    }

    let (prov_desl, prova_ok_no, _) = estado_provedor_no_no(pool, no_id, &provedor).await?;
    if prov_desl {
        return Err(erro_com_detalhes(
            422,
            "conta.provedor_desligado",
            "Provedor desligado neste nó.",
            false,
            json!({ "motivo": "isolamento_nao_provado" }),
        ));
    }
    let entrada = match CatalogoAgentes::global().conferir_provedor_e_tipo(
        &provedor,
        "login_assinatura",
        prova_ok_no,
    ) {
        Ok(e) => e,
        Err((cod, mot, msg)) => {
            return Err(erro_com_detalhes(
                422,
                cod,
                msg,
                false,
                json!({ "motivo": mot }),
            ));
        }
    };

    // H12: falha fechado — só libera condução remota de conta do time por membro quando a
    // tabela declara explicitamente forma remota (`link_codigo_colado` ou `codigo_dispositivo`).
    if entrada.forma_login().is_none() {
        return Err(erro_com_detalhes(
            422,
            "conta.provedor_desligado",
            "Este provedor não declara forma de login conduzido na tabela de agentes.",
            false,
            json!({ "motivo": "forma_ausente" }),
        ));
    }
    if pedido_membro_time
        && !matches!(
            entrada.forma_login(),
            Some("link_codigo_colado" | "codigo_dispositivo")
        )
    {
        return Err(ErroApi::novo(
            422,
            "conta.forma_exige_terminal",
            "Este provedor exige login no terminal da máquina; conta do time não pode ser conduzida remotamente em nó de membro.",
            false,
        ));
    }
    // H9: limpa logins vencidos antes de validar vaga/taxa.
    let _ = expirar_logins_vencidos(srv).await;

    let (tipo_des, requer_aparelho_admin) = if eh_time && ctx.admin {
        ("admin_nivel3", true)
    } else {
        ("titular_reauth", false)
    };
    if requer_aparelho_admin && ctx.escopo_aparelho.as_deref().is_some_and(|e| e != "admin") {
        return Err(ErroApi::proibido("Operação Nível 3 exige aparelho admin."));
    }

    let conta_reauth_opt = if finalidade == "reautenticar" {
        Some(conta_id)
    } else {
        None
    };
    if !pedido_membro_time
        && let Err(retry_s) =
            checar_taxa_login_persistida(pool, &ctx.pessoa, conta_reauth_opt).await
    {
        return Ok(erro_429_retry(
            "login.muitas_tentativas",
            "Muitos fluxos de login no período permitido.",
            retry_s,
        ));
    }

    let perfil_antes: String = if finalidade == "reautenticar" {
        let cur: Option<String> = sqlx::query_scalar(
            "SELECT estado_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = ?2",
        )
        .bind(conta_id)
        .bind(no_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let Some(st) = cur else {
            return Err(ErroApi::novo(
                422,
                "conta.sem_perfil_no_no",
                "Esta conta não possui perfil neste nó para reautenticar.",
                false,
            ));
        };
        st
    } else {
        String::new()
    };

    // A2-R2 / R2-2: quando conduzido diretamente pela pessoa (`!pedido_membro_time`),
    // exige nó conectado ANTES de inserir em `agentes_contas_logins` (evita zumbi em `'criado'`).
    if !pedido_membro_time && !srv.conectado(no_id) {
        return Err(comandos::desconectado());
    }

    // Z14: taxa, perfil no nó e nó conectado (recusas baratas) vêm antes da prova.
    let acao_cod = format!("agente_conta.{finalidade}");
    let desafio = exigir_prova_agentes(
        srv,
        &a,
        cred,
        tipo_des,
        &acao_cod,
        &json!({ "conta_id": conta_id, "no_id": no_id }),
        d.get("desafio_id").and_then(Value::as_str),
    )
    .await?;

    let login_id = novo_id_c10("lg")?;
    let agora = util::agora_unix();
    let (estado_init, condutor_opt, expira_em) = if pedido_membro_time {
        (
            "aguardando_administrador",
            None,
            agora + PRAZO_LOGIN_AGUARDANDO_ADMIN_S,
        )
    } else {
        (
            "criado",
            Some(ctx.pessoa.as_str()),
            agora + PRAZO_LOGIN_EXECUCAO_S,
        )
    };
    let forma_init = entrada.forma_login().unwrap_or("");

    sqlx::query(
        "INSERT INTO agentes_contas_logins \
         (login_id, conta_id, provedor, no_id, finalidade, forma, iniciado_por, conduzido_por, \
          estado, perfil_estado_antes, desafio_tipo, desafio_hash, desafio_id, \
          criado_em, expira_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, \
                 ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?14)",
    )
    .bind(&login_id)
    .bind(conta_id)
    .bind(&provedor)
    .bind(no_id)
    .bind(finalidade)
    .bind(forma_init)
    .bind(&ctx.pessoa)
    .bind(condutor_opt)
    .bind(estado_init)
    .bind(&perfil_antes)
    .bind(tipo_des)
    .bind(&desafio.acao_hash)
    .bind(&desafio.desafio_id)
    .bind(agora)
    .bind(expira_em)
    .execute(pool)
    .await
    .map_err(|e| traduzir_erro_sql(&e))?;
    srv.agentes.acordar_esperas.notify_one();

    let perfil_nome = nome_perfil_para_conta(conta_id);
    if !pedido_membro_time {
        if finalidade == "materializar" {
            let orig = if forma_init == "terminal_da_pessoa" {
                "login_terminal"
            } else {
                "login_conduzido"
            };
            let _ = sqlx::query(
                "INSERT INTO agentes_contas_perfis \
                 (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, criado_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, 'conectando', ?5, ?6, ?6) ON CONFLICT DO NOTHING",
            )
            .bind(conta_id)
            .bind(no_id)
            .bind(&perfil_nome)
            .bind(orig)
            .bind(&ctx.pessoa)
            .bind(agora)
            .execute(pool)
            .await;
        } else if finalidade == "reautenticar" {
            // M5 (revisão R1) / C10-12.6: põe o perfil em `em_manutencao` ao entrar em `preparando`.
            let _ = sqlx::query(
                "UPDATE agentes_contas_perfis \
                    SET estado_local = 'em_manutencao', atualizado_em = ?1 \
                  WHERE conta_id = ?2 AND no_id = ?3 AND estado_local != 'removendo'",
            )
            .bind(agora)
            .bind(conta_id)
            .bind(no_id)
            .execute(pool)
            .await;
        }
    }

    let mut estado_resp = estado_init.to_owned();
    if pedido_membro_time {
        for adm in listar_admins_ativos(pool).await {
            emitir_aviso_dedup(
                srv,
                &adm,
                "sistema",
                &login_id,
                &format!("login_admin:{login_id}"),
                "info",
                "Pedido de login de conta do time aguardando administrador",
                &format!("Fluxo {finalidade} do provedor {provedor} aguarda condução."),
                "/config/agentes",
                3600,
            )
            .await;
        }
    } else {
        // A7 (revisão R1): propaga erro real do nó e executa limpeza C10-12.8 em falha.
        if finalidade == "materializar" {
            let r_criar = encaminhar_no(
                srv,
                no_id,
                "perfil.criar",
                json!({ "perfil": perfil_nome, "agente": provedor, "tipo": "login_no_agente" }),
                Duration::from_secs(15),
            )
            .await;
            let err_c: Option<(&'static str, ErroApi)> = match r_criar {
                Ok(comandos::Resultado::Resposta(ref v))
                    if v["ok"] == true
                        || v["erro"]["codigo"].as_str() == Some("perfil.ja_existe") =>
                {
                    None
                }
                Ok(comandos::Resultado::Resposta(ref v)) => {
                    let cod = v["erro"]["codigo"].as_str().unwrap_or("");
                    Some((
                        motivo_fim_erro_comando_login(cod),
                        ErroApi::do_no_pub(&v["erro"]),
                    ))
                }
                Ok(comandos::Resultado::EmAndamento { .. }) => Some((
                    "preparo_expirou",
                    ErroApi::novo(
                        503,
                        "no.tempo_esgotado",
                        "Tempo esgotado criando perfil para materialização.",
                        true,
                    ),
                )),
                Err(e) => Some(("no_desconectado", e)),
            };
            if let Some((mot_c, err)) = err_c {
                let _ = sqlx::query(
                    "UPDATE agentes_contas_logins SET estado = 'falhou', motivo_fim = ?1, concluido_em = ?2, atualizado_em = ?2 WHERE login_id = ?3",
                )
                .bind(mot_c)
                .bind(util::agora_unix())
                .bind(&login_id)
                .execute(pool)
                .await;
                aplicar_limpeza_login_nao_concluido(
                    srv,
                    &login_id,
                    Some(conta_id),
                    no_id,
                    finalidade,
                    &perfil_antes,
                    false,
                )
                .await;
                return Err(err);
            }
        }
        let r_ini = encaminhar_no(
            srv,
            no_id,
            "perfil.login_iniciar",
            json!({ "perfil": perfil_nome, "login": login_id, "prazo_s": PRAZO_LOGIN_EXECUCAO_S }),
            Duration::from_secs(15),
        )
        .await;
        match r_ini {
            Ok(comandos::Resultado::Resposta(v)) if v["ok"] == true => {
                let forma_ret = v["resultado"]["forma"]
                    .as_str()
                    .filter(|f| {
                        matches!(
                            *f,
                            "link_codigo_colado" | "codigo_dispositivo" | "terminal_da_pessoa"
                        )
                    })
                    .unwrap_or(forma_init);
                let _ = sqlx::query(
                    "UPDATE agentes_contas_logins \
                        SET estado = 'preparando', forma = CASE WHEN forma = '' THEN ?1 ELSE forma END, atualizado_em = ?2 \
                      WHERE login_id = ?3 AND estado = 'criado'",
                )
                .bind(forma_ret)
                .bind(util::agora_unix())
                .bind(&login_id)
                .execute(pool)
                .await;
                estado_resp = "preparando".to_owned();
            }
            Ok(comandos::Resultado::Resposta(v)) => {
                let cod = v["erro"]["codigo"].as_str().unwrap_or("");
                let mot_f = motivo_fim_erro_comando_login(cod);
                let _ = sqlx::query(
                    "UPDATE agentes_contas_logins SET estado = 'falhou', motivo_fim = ?1, concluido_em = ?2, atualizado_em = ?2 WHERE login_id = ?3",
                )
                .bind(mot_f)
                .bind(util::agora_unix())
                .bind(&login_id)
                .execute(pool)
                .await;
                aplicar_limpeza_login_nao_concluido(
                    srv,
                    &login_id,
                    Some(conta_id),
                    no_id,
                    finalidade,
                    &perfil_antes,
                    false,
                )
                .await;
                return Err(ErroApi::do_no_pub(&v["erro"]));
            }
            Ok(comandos::Resultado::EmAndamento { .. }) => {
                let _ = sqlx::query(
                    "UPDATE agentes_contas_logins SET estado = 'falhou', motivo_fim = 'preparo_expirou', concluido_em = ?1, atualizado_em = ?1 WHERE login_id = ?2",
                )
                .bind(util::agora_unix())
                .bind(&login_id)
                .execute(pool)
                .await;
                aplicar_limpeza_login_nao_concluido(
                    srv,
                    &login_id,
                    Some(conta_id),
                    no_id,
                    finalidade,
                    &perfil_antes,
                    true,
                )
                .await;
                return Err(ErroApi::novo(
                    503,
                    "no.tempo_esgotado",
                    "Tempo esgotado iniciando login no nó.",
                    true,
                ));
            }
            Err(e) => {
                let _ = sqlx::query(
                    "UPDATE agentes_contas_logins SET estado = 'falhou', motivo_fim = 'no_desconectado', concluido_em = ?1, atualizado_em = ?1 WHERE login_id = ?2",
                )
                .bind(util::agora_unix())
                .bind(&login_id)
                .execute(pool)
                .await;
                aplicar_limpeza_login_nao_concluido(
                    srv,
                    &login_id,
                    Some(conta_id),
                    no_id,
                    finalidade,
                    &perfil_antes,
                    false,
                )
                .await;
                return Err(e);
            }
        }
    }

    auditar_agentes(
        srv,
        &ctx.pessoa,
        "pessoa",
        "login_iniciado",
        conta_id,
        &provedor,
        no_id,
        &login_id,
        "ok",
        "",
        &format!("finalidade={finalidade} estado={estado_resp}"),
    )
    .await;
    emitir_evento_login(
        srv,
        &login_id,
        Some(conta_id),
        &provedor,
        no_id,
        finalidade,
        forma_init,
        &estado_resp,
        "",
        &ctx.pessoa,
        condutor_opt,
        eh_time,
    )
    .await;

    let resp = json!({
        "ok": true,
        "conta_id": conta_id,
        "login": {
            "login_id": login_id,
            "finalidade": finalidade,
            "estado": estado_resp,
            "expira_em": expira_em,
        }
    });
    salvar_idempotencia(
        srv,
        &ctx.pessoa,
        "POST",
        &rota_idem,
        chave_idem.as_deref(),
        &corpo_hash,
        StatusCode::ACCEPTED,
        &resp,
    );
    Ok(json_resp(StatusCode::ACCEPTED, resp))
}

// =========================================================================
// 9..13. Rotas de fluxo de login (`/logins/{login_id}[/assumir|/codigo|/conferir|/cancelar]`)
// =========================================================================

pub async fn ver_login(
    State(srv): State<Arc<Srv>>,
    _h: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(login_id): Path<String>,
) -> R {
    let a = ident.ator()?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, false, false, false).await?;
    let pool = srv.banco.pool_nucleo();

    let row = sqlx::query(
        "SELECT l.login_id, l.conta_id, l.provedor, l.no_id, l.finalidade, l.forma, \
                l.iniciado_por, l.conduzido_por, l.estado, l.motivo_fim, l.perfil_estado_antes, \
                l.tentativas_codigo, l.host_endereco, l.expira_em, c.escopo_conta \
           FROM agentes_contas_logins l \
           LEFT JOIN agentes_contas c ON c.conta_id = l.conta_id \
          WHERE l.login_id = ?1",
    )
    .bind(&login_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some(r) = row else {
        return Err(ErroApi::novo(
            404,
            "login.nao_encontrado",
            "Fluxo de login não encontrado.",
            false,
        ));
    };

    let conta_id: Option<String> = r.try_get("conta_id").ok().flatten();
    let provedor: String = r.try_get("provedor").unwrap_or_default();
    let no_id: String = r.try_get("no_id").unwrap_or_default();
    let finalidade: String = r.try_get("finalidade").unwrap_or_default();
    let forma: String = r.try_get("forma").unwrap_or_default();
    let iniciado_por: String = r.try_get("iniciado_por").unwrap_or_default();
    let conduzido_por: Option<String> = r.try_get("conduzido_por").ok().flatten();
    let mut estado: String = r.try_get("estado").unwrap_or_default();
    let mut motivo_fim: String = r.try_get("motivo_fim").unwrap_or_default();
    let perfil_antes: String = r.try_get("perfil_estado_antes").unwrap_or_default();
    let tentativas: i64 = r.try_get("tentativas_codigo").unwrap_or(0);
    let mut host_endereco: String = r.try_get("host_endereco").unwrap_or_default();
    let expira_em: i64 = r.try_get("expira_em").unwrap_or(0);
    let escopo_conta: Option<String> = r.try_get("escopo_conta").ok().flatten();

    let eh_time = escopo_conta.as_deref() == Some("time");
    let conduz = conduzido_por.as_deref() == Some(ctx.pessoa.as_str());
    let pode_ver = iniciado_por == ctx.pessoa || conduz || (eh_time && ctx.admin);
    if !pode_ver {
        return Err(ErroApi::novo(
            404,
            "login.nao_encontrado",
            "Fluxo de login não encontrado.",
            false,
        ));
    }

    // Expira preguiçosamente se o prazo venceu (`TC10-04`, `M5` revisão R1: cancela no nó e limpa C10-12.8).
    let agora = util::agora_unix();
    if expira_em <= agora
        && !matches!(
            estado.as_str(),
            "concluido" | "falhou" | "cancelado" | "expirado"
        )
    {
        let _ = sqlx::query(
            "UPDATE agentes_contas_logins \
                SET estado = 'expirado', motivo_fim = 'prazo', concluido_em = ?1, atualizado_em = ?1 \
              WHERE login_id = ?2",
        )
        .bind(agora)
        .bind(&login_id)
        .execute(pool)
        .await;
        aplicar_limpeza_login_nao_concluido(
            &srv,
            &login_id,
            conta_id.as_deref(),
            &no_id,
            &finalidade,
            &perfil_antes,
            true,
        )
        .await;
        estado = "expirado".to_owned();
        motivo_fim = "prazo".to_owned();
    }

    let mut out = json!({
        "login_id": login_id,
        "conta_id": conta_id,
        "provedor": provedor,
        "no_id": no_id,
        "finalidade": finalidade,
        "estado": estado,
        "forma": forma,
        "conduz": conduz,
        "host_endereco": host_endereco,
        "tentativas_codigo": tentativas,
        "tentativas_max": 3,
        "expira_em": expira_em,
        "motivo_fim": motivo_fim,
    });

    let vivo = !matches!(
        estado.as_str(),
        "concluido" | "falhou" | "cancelado" | "expirado"
    );
    // Apenas quem conduz recebe endereço / código de dispositivo / pede_codigo / comando_terminal (`TC10-06`).
    if conduz && vivo {
        if forma == "terminal_da_pessoa" {
            let pnome = conta_id
                .as_deref()
                .map(nome_perfil_para_conta)
                .unwrap_or_else(|| "perfil".to_owned());
            out["comando_terminal"] = json!(format!("motor perfil login {pnome}"));
            out["pede_codigo"] = json!(false);
        } else if srv.conectado(&no_id)
            && let Ok(comandos::Resultado::Resposta(v)) = encaminhar_no(
                &srv,
                &no_id,
                "perfil.login_ver",
                json!({ "login": login_id }),
                Duration::from_secs(10),
            )
            .await
            && v["ok"] == true
        {
            let res = &v["resultado"];
            if let Some(end_cru) = res["endereco"].as_str().filter(|s| !s.is_empty()) {
                let (doms, rets) = CatalogoAgentes::global().dominios_login(&provedor);
                match validar_url_login(end_cru, doms, rets) {
                    Ok(val) => {
                        host_endereco = val.host.clone();
                        out["endereco"] = json!(val.url.como_str());
                        out["host_endereco"] = json!(host_endereco);
                    }
                    Err(err) => {
                        let host_d = err.host.unwrap_or_default();
                        let _ = sqlx::query(
                            "UPDATE agentes_contas_logins \
                                SET estado = 'falhou', motivo_fim = 'endereco_fora_da_lista', \
                                    concluido_em = ?1, atualizado_em = ?1 \
                              WHERE login_id = ?2",
                        )
                        .bind(agora)
                        .bind(&login_id)
                        .execute(pool)
                        .await;
                        aplicar_limpeza_login_nao_concluido(
                            &srv,
                            &login_id,
                            conta_id.as_deref(),
                            &no_id,
                            &finalidade,
                            &perfil_antes,
                            true,
                        )
                        .await;
                        auditar_agentes(
                            &srv,
                            &ctx.pessoa,
                            "pessoa",
                            "login_endereco_recusado",
                            conta_id.as_deref().unwrap_or(""),
                            &provedor,
                            &no_id,
                            &login_id,
                            "negado",
                            err.motivo,
                            &format!("host={host_d}"),
                        )
                        .await;
                        out["estado"] = json!("falhou");
                        out["motivo_fim"] = json!("endereco_fora_da_lista");
                    }
                }
            }
            if out["estado"].as_str() != Some("falhou") {
                if let Some(cd) = res["codigo_dispositivo"].as_str() {
                    out["codigo_dispositivo"] = json!(cd);
                } else {
                    out["codigo_dispositivo"] = Value::Null;
                }
                out["pede_codigo"] = json!(res["pede_codigo"].as_bool().unwrap_or(false));
            }
        }
    }

    Ok(json_resp(
        StatusCode::OK,
        json!({ "ok": true, "login": out }),
    ))
}

pub async fn assumir_login(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(login_id): Path<String>,
    body: Bytes,
) -> R {
    let a = ident.ator()?;
    let d = ler_corpo_json(&body)?;
    validar_campos_permitidos(&d, &["desafio_id"])?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, true, true).await?;

    let pool = srv.banco.pool_nucleo();
    // S2: filtra estritamente contas do time (`escopo_conta = 'time'`), nunca expondo nem
    // tocando logins de contas pessoais de terceiros.
    let row = sqlx::query(
        "SELECT l.conta_id, l.provedor, l.no_id, l.finalidade, l.forma, l.estado, l.iniciado_por, \
                l.expira_em, l.perfil_estado_antes \
           FROM agentes_contas_logins l \
           JOIN agentes_contas c ON c.conta_id = l.conta_id \
          WHERE l.login_id = ?1 AND c.escopo_conta = 'time'",
    )
    .bind(&login_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some(r) = row else {
        return Err(ErroApi::novo(
            404,
            "login.nao_encontrado",
            "Fluxo de login não encontrado.",
            false,
        ));
    };

    // X6: idempotência só depois de conferir que o login pertence a uma conta do time e ator é admin N3.
    let rota_idem = format!("/api/v1/config/agentes/contas/logins/{login_id}/assumir");
    let corpo_hash = util::sha256_hex(d.to_string().as_bytes());
    let (chave_idem, replay) =
        checar_idempotencia(&srv, &ctx.pessoa, "POST", &rota_idem, &headers, &corpo_hash)?;
    if let Some(resp) = replay {
        return Ok(resp);
    }
    let conta_id: Option<String> = r.try_get("conta_id").ok().flatten();
    let provedor: String = r.try_get("provedor").unwrap_or_default();
    let no_id: String = r.try_get("no_id").unwrap_or_default();
    let finalidade: String = r.try_get("finalidade").unwrap_or_default();
    let forma: String = r.try_get("forma").unwrap_or_default();
    let estado: String = r.try_get("estado").unwrap_or_default();
    let iniciado_por: String = r.try_get("iniciado_por").unwrap_or_default();
    let expira_ant: i64 = r.try_get("expira_em").unwrap_or(0);
    let perfil_antes: String = r.try_get("perfil_estado_antes").unwrap_or_default();

    // S2: valida estado ANTES de qualquer checagem de expiração ou mutação no banco.
    if estado == "expirado" {
        return Err(ErroApi::novo(
            410,
            "login.expirado",
            "O pedido de login venceu antes de ser assumido.",
            false,
        ));
    }
    if estado != "aguardando_administrador" {
        return Err(ErroApi::novo(
            409,
            "login.estado_invalido",
            "Este fluxo não está aguardando administrador.",
            false,
        ));
    }

    // Z14: nó ativo, provedor ligado e nó conectado são leituras baratas: vêm antes da prova (um
    // 409/503 aqui não queima a confirmação). Vencimento e perda de alcance mudam estado, então
    // ficam depois da prova (S2).
    verificar_no_ativo_e_provedor_ligado(pool, &no_id, &provedor).await?;
    if !srv.conectado(&no_id) {
        return Err(comandos::desconectado());
    }

    // S2: valida e consome desafio `admin_nivel3` ANTES de qualquer mutação de estado/limpeza.
    let desafio = exigir_prova_agentes(
        &srv,
        &a,
        &cred,
        "admin_nivel3",
        "agente_login.assumir",
        &json!({ "login_id": login_id }),
        d.get("desafio_id").and_then(Value::as_str),
    )
    .await?;

    let agora = util::agora_unix();
    if expira_ant <= agora {
        let upd_exp = sqlx::query(
            "UPDATE agentes_contas_logins \
                SET estado = 'expirado', motivo_fim = 'prazo', concluido_em = ?1, atualizado_em = ?1 \
              WHERE login_id = ?2 AND estado = 'aguardando_administrador'",
        )
        .bind(agora)
        .bind(&login_id)
        .execute(pool)
        .await;
        if matches!(upd_exp, Ok(res) if res.rows_affected() == 1) {
            aplicar_limpeza_login_nao_concluido(
                &srv,
                &login_id,
                conta_id.as_deref(),
                &no_id,
                &finalidade,
                &perfil_antes,
                false,
            )
            .await;
        }
        return Err(ErroApi::novo(
            410,
            "login.expirado",
            "O pedido de login venceu antes de ser assumido.",
            false,
        ));
    }

    // M5 / A8 (revisão R1) / C10-15.4: revalida alcance do iniciador (nó e provedor: antes da prova).
    if let Some(ref cid) = conta_id {
        let alc_ok: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM agentes_contas_alcance a \
               JOIN agentes_contas c ON c.conta_id = a.conta_id \
              WHERE a.pessoa = ?1 AND a.conta_id = ?2 AND c.ciclo != 'removendo' LIMIT 1",
        )
        .bind(&iniciado_por)
        .bind(cid)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        if alc_ok.is_none() {
            let upd_canc = sqlx::query(
                "UPDATE agentes_contas_logins \
                    SET estado = 'cancelado', motivo_fim = 'perda_de_alcance', concluido_em = ?1, atualizado_em = ?1 \
                  WHERE login_id = ?2 AND estado = 'aguardando_administrador'",
            )
            .bind(agora)
            .bind(&login_id)
            .execute(pool)
            .await;
            if matches!(upd_canc, Ok(res) if res.rows_affected() == 1) {
                aplicar_limpeza_login_nao_concluido(
                    &srv,
                    &login_id,
                    Some(cid.as_str()),
                    &no_id,
                    &finalidade,
                    &perfil_antes,
                    false,
                )
                .await;
            }
            return Err(ErroApi::novo(
                409,
                "login.alcance_perdido",
                "Quem solicitou a materialização/reautenticação perdeu o alcance à conta.",
                false,
            ));
        }
    }
    if !srv.conectado(&no_id) {
        return Err(comandos::desconectado());
    }

    // H9: libera eventuais logins expirados em outros nós/perfis antes de disputar a vaga de instalação.
    let _ = expirar_logins_vencidos(&srv).await;

    let novo_expira = agora + PRAZO_LOGIN_EXECUCAO_S;
    let upd_prep = sqlx::query(
        "UPDATE agentes_contas_logins \
            SET estado = 'preparando', conduzido_por = ?1, assumido_em = ?2, \
                expira_em = ?3, conducao_desafio_hash = ?4, conducao_desafio_id = ?5, \
                atualizado_em = ?2 \
          WHERE login_id = ?6 AND estado = 'aguardando_administrador'",
    )
    .bind(&ctx.pessoa)
    .bind(agora)
    .bind(novo_expira)
    .bind(&desafio.acao_hash)
    .bind(&desafio.desafio_id)
    .bind(&login_id)
    .execute(pool)
    .await
    .map_err(|e| traduzir_erro_sql(&e))?;
    if upd_prep.rows_affected() == 0 {
        return Err(ErroApi::novo(
            409,
            "login.estado_invalido",
            "Este fluxo não está mais aguardando administrador.",
            false,
        ));
    }

    if let Some(ref cid) = conta_id {
        let perfil_nome = nome_perfil_para_conta(cid);
        if finalidade == "materializar" {
            let _ = sqlx::query(
                "INSERT INTO agentes_contas_perfis \
                 (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, criado_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, 'login_conduzido', 'conectando', ?4, ?5, ?5) ON CONFLICT DO NOTHING",
            )
            .bind(cid)
            .bind(&no_id)
            .bind(&perfil_nome)
            .bind(&ctx.pessoa)
            .bind(agora)
            .execute(pool)
            .await;
            let r_criar = encaminhar_no(
                &srv,
                &no_id,
                "perfil.criar",
                json!({ "perfil": perfil_nome, "agente": provedor, "tipo": "login_no_agente" }),
                Duration::from_secs(15),
            )
            .await;
            let err_criar: Option<(&'static str, ErroApi)> = match r_criar {
                Ok(comandos::Resultado::Resposta(v))
                    if v["ok"] == true
                        || v["erro"]["codigo"].as_str() == Some("perfil.ja_existe") =>
                {
                    None
                }
                Ok(comandos::Resultado::Resposta(v)) => {
                    let cod = v["erro"]["codigo"].as_str().unwrap_or("");
                    Some((
                        motivo_fim_erro_comando_login(cod),
                        ErroApi::do_no_pub(&v["erro"]),
                    ))
                }
                Ok(comandos::Resultado::EmAndamento { .. }) => Some((
                    "preparo_expirou",
                    ErroApi::novo(
                        503,
                        "no.tempo_esgotado",
                        "Tempo esgotado criando o perfil no nó ao assumir o login.",
                        true,
                    ),
                )),
                Err(e) => Some(("no_desconectado", e)),
            };
            if let Some((mot_c, err)) = err_criar {
                let _ = sqlx::query(
                    "UPDATE agentes_contas_logins \
                        SET estado = 'falhou', motivo_fim = ?1, concluido_em = ?2, atualizado_em = ?2 \
                      WHERE login_id = ?3",
                )
                .bind(mot_c)
                .bind(agora)
                .bind(&login_id)
                .execute(pool)
                .await;
                aplicar_limpeza_login_nao_concluido(
                    &srv,
                    &login_id,
                    Some(cid.as_str()),
                    &no_id,
                    &finalidade,
                    &perfil_antes,
                    false,
                )
                .await;
                return Err(err);
            }
        } else if finalidade == "reautenticar" {
            let _ = sqlx::query(
                "UPDATE agentes_contas_perfis SET estado_local = 'em_manutencao', atualizado_em = ?1 \
                  WHERE conta_id = ?2 AND no_id = ?3 AND estado_local != 'removendo'",
            )
            .bind(agora)
            .bind(cid)
            .bind(&no_id)
            .execute(pool)
            .await;
            let _ = recomputar_estado_conta(&srv, cid).await;
        }
        // A7 (revisão R1) + R2-3: propaga erro real do nó em `perfil.login_iniciar`, registra
        // `motivo_fim` canônico (`C10-12.5`) e limpa estado.
        let r_ini = encaminhar_no(
            &srv,
            &no_id,
            "perfil.login_iniciar",
            json!({ "perfil": perfil_nome, "login": login_id, "prazo_s": PRAZO_LOGIN_EXECUCAO_S }),
            Duration::from_secs(15),
        )
        .await;
        let err_ini: Option<(&'static str, ErroApi)> = match r_ini {
            Ok(comandos::Resultado::Resposta(v)) if v["ok"] == true => {
                if let Some(forma_ret) = v["resultado"]["forma"].as_str().filter(|f| {
                    matches!(
                        *f,
                        "link_codigo_colado" | "codigo_dispositivo" | "terminal_da_pessoa"
                    )
                }) {
                    let _ = sqlx::query(
                        "UPDATE agentes_contas_logins \
                            SET forma = CASE WHEN forma = '' THEN ?1 ELSE forma END, atualizado_em = ?2 \
                          WHERE login_id = ?3",
                    )
                    .bind(forma_ret)
                    .bind(util::agora_unix())
                    .bind(&login_id)
                    .execute(pool)
                    .await;
                }
                None
            }
            Ok(comandos::Resultado::Resposta(v)) => {
                let cod = v["erro"]["codigo"].as_str().unwrap_or("");
                Some((
                    motivo_fim_erro_comando_login(cod),
                    ErroApi::do_no_pub(&v["erro"]),
                ))
            }
            Ok(comandos::Resultado::EmAndamento { .. }) => Some((
                "preparo_expirou",
                ErroApi::novo(
                    503,
                    "no.tempo_esgotado",
                    "Tempo esgotado iniciando o login conduzido no nó.",
                    true,
                ),
            )),
            Err(e) => Some(("no_desconectado", e)),
        };
        if let Some((mot_i, err)) = err_ini {
            let _ = sqlx::query(
                "UPDATE agentes_contas_logins \
                    SET estado = 'falhou', motivo_fim = ?1, concluido_em = ?2, atualizado_em = ?2 \
                  WHERE login_id = ?3",
            )
            .bind(mot_i)
            .bind(agora)
            .bind(&login_id)
            .execute(pool)
            .await;
            aplicar_limpeza_login_nao_concluido(
                &srv,
                &login_id,
                Some(cid.as_str()),
                &no_id,
                &finalidade,
                &perfil_antes,
                false,
            )
            .await;
            return Err(err);
        }
    }

    auditar_agentes(
        &srv,
        &ctx.pessoa,
        "pessoa",
        "login_assumido",
        conta_id.as_deref().unwrap_or(""),
        &provedor,
        &no_id,
        &login_id,
        "ok",
        "",
        "administrador assumiu conducao",
    )
    .await;
    emitir_evento_login(
        &srv,
        &login_id,
        conta_id.as_deref(),
        &provedor,
        &no_id,
        &finalidade,
        &forma,
        "preparando",
        "",
        &iniciado_por,
        Some(&ctx.pessoa),
        true,
    )
    .await;

    let resp = json!({
        "ok": true,
        "login": {
            "login_id": login_id,
            "conta_id": conta_id,
            "provedor": provedor,
            "no_id": no_id,
            "finalidade": finalidade,
            "estado": "preparando",
            "conduz": true,
            "expira_em": novo_expira,
        }
    });
    salvar_idempotencia(
        &srv,
        &ctx.pessoa,
        "POST",
        &rota_idem,
        chave_idem.as_deref(),
        &corpo_hash,
        StatusCode::OK,
        &resp,
    );
    Ok(json_resp(StatusCode::OK, resp))
}

pub async fn enviar_codigo_login(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(login_id): Path<String>,
    body: Bytes,
) -> R {
    let a = ident.ator()?;
    let d = ler_corpo_json(&body)?;
    validar_campos_permitidos(&d, &["codigo"])?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, false, false).await?;

    let codigo_str = d["codigo"]
        .as_str()
        .ok_or_else(|| erro_campo_invalido("/codigo"))?;
    if validar_codigo_colado(codigo_str).is_err() {
        return Err(erro_campo_invalido("/codigo"));
    }

    let pool = srv.banco.pool_nucleo();
    let row = sqlx::query(
        "SELECT conta_id, provedor, no_id, finalidade, forma, iniciado_por, conduzido_por, estado, \
                tentativas_codigo, expira_em, perfil_estado_antes \
           FROM agentes_contas_logins WHERE login_id = ?1",
    )
    .bind(&login_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some(r) = row else {
        return Err(ErroApi::novo(
            404,
            "login.nao_encontrado",
            "Fluxo de login não encontrado.",
            false,
        ));
    };
    let conta_id: Option<String> = r.try_get("conta_id").ok().flatten();
    let provedor: String = r.try_get("provedor").unwrap_or_default();
    let no_id: String = r.try_get("no_id").unwrap_or_default();
    let finalidade: String = r.try_get("finalidade").unwrap_or_default();
    let forma: String = r.try_get("forma").unwrap_or_default();
    let iniciado_por: String = r.try_get("iniciado_por").unwrap_or_default();
    let conduzido_por: Option<String> = r.try_get("conduzido_por").ok().flatten();
    let estado: String = r.try_get("estado").unwrap_or_default();
    let tentativas: i64 = r.try_get("tentativas_codigo").unwrap_or(0);
    let expira_em: i64 = r.try_get("expira_em").unwrap_or(0);
    let perfil_antes: String = r.try_get("perfil_estado_antes").unwrap_or_default();

    if conduzido_por.as_deref() != Some(ctx.pessoa.as_str()) {
        if iniciado_por == ctx.pessoa {
            return Err(ErroApi::proibido(
                "Somente quem conduz o login envia o código.",
            ));
        }
        return Err(ErroApi::novo(
            404,
            "login.nao_encontrado",
            "Fluxo de login não encontrado.",
            false,
        ));
    }

    // X6: idempotência só depois de confirmar que o chamador é quem conduz este login.
    let rota_idem = format!("/api/v1/config/agentes/contas/logins/{login_id}/codigo");
    let corpo_hash = srv.agentes.resumo_corpo_idempotencia(&d.to_string());
    let (chave_idem, replay) =
        checar_idempotencia(&srv, &ctx.pessoa, "POST", &rota_idem, &headers, &corpo_hash)?;
    if let Some(resp) = replay {
        return Ok(resp);
    }

    let agora = util::agora_unix();
    if expira_em <= agora || estado == "expirado" {
        if estado != "expirado" {
            let upd_exp = sqlx::query(
                "UPDATE agentes_contas_logins \
                    SET estado = 'expirado', motivo_fim = 'prazo', concluido_em = ?1, atualizado_em = ?1 \
                  WHERE login_id = ?2 \
                    AND estado IN ('criado', 'aguardando_administrador', 'preparando', 'aguardando_pessoa', 'verificando', 'conferindo')",
            )
            .bind(agora)
            .bind(&login_id)
            .execute(pool)
            .await;
            // H9: limpa conta/perfil associado quando esta chamada venceu a transição para expirado.
            if matches!(upd_exp, Ok(res) if res.rows_affected() == 1) {
                aplicar_limpeza_login_nao_concluido(
                    &srv,
                    &login_id,
                    conta_id.as_deref(),
                    &no_id,
                    &finalidade,
                    &perfil_antes,
                    true,
                )
                .await;
            }
        }
        return Err(ErroApi::novo(
            410,
            "login.expirado",
            "O prazo do login venceu.",
            false,
        ));
    }
    if estado != "aguardando_pessoa" || forma != "link_codigo_colado" || tentativas >= 3 {
        return Err(ErroApi::novo(
            409,
            "login.estado_invalido",
            "O fluxo não está aguardando envio de código colado.",
            false,
        ));
    }

    let proxima_tentativa = (tentativas + 1) as u32;
    srv.agentes.guardar_codigo_login(
        &login_id,
        proxima_tentativa,
        SegredoVolatil::novo(codigo_str.to_owned()),
    );

    // H9: CAS explícito em `estado = 'aguardando_pessoa' AND expira_em > ?3` contra corrida concorrente.
    let upd_ver = sqlx::query(
        "UPDATE agentes_contas_logins SET estado = 'verificando', atualizado_em = ?1 \
          WHERE login_id = ?2 AND estado = 'aguardando_pessoa' AND expira_em > ?1",
    )
    .bind(agora)
    .bind(&login_id)
    .execute(pool)
    .await
    .map_err(|e| {
        srv.agentes.limpar_codigo_login(&login_id);
        traduzir_erro_sql(&e)
    })?;
    if upd_ver.rows_affected() == 0 {
        srv.agentes.limpar_codigo_login(&login_id);
        return Err(ErroApi::novo(
            409,
            "login.estado_invalido",
            "O fluxo não está mais aguardando envio de código colado.",
            false,
        ));
    }

    if srv.conectado(&no_id) {
        let srv_c = srv.clone();
        let nid_c = no_id.clone();
        let lid_c = login_id.clone();
        tokio::spawn(async move {
            let _ = encaminhar_no(
                &srv_c,
                &nid_c,
                "perfil.login_entrada",
                json!({ "login": lid_c, "tentativa": proxima_tentativa }),
                Duration::from_secs(20),
            )
            .await;
        });
    }

    // TTL de 30 s: se o nó não buscar o código, volta para `aguardando_pessoa` SEM contar tentativa (`TC10-04`).
    let srv_ttl = srv.clone();
    let lid_ttl = login_id.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(TTL_CODIGO_RAM_S)).await;
        let ainda_em_ram = {
            let mut map = crate::travar(&srv_ttl.agentes.codigos_login);
            if map
                .get(&lid_ttl)
                .is_some_and(|c| c.tentativa == proxima_tentativa)
            {
                map.remove(&lid_ttl);
                true
            } else {
                false
            }
        };
        if ainda_em_ram {
            let _ = sqlx::query(
                "UPDATE agentes_contas_logins \
                    SET estado = 'aguardando_pessoa', atualizado_em = ?1 \
                  WHERE login_id = ?2 AND estado = 'verificando' AND tentativas_codigo < ?3",
            )
            .bind(util::agora_unix())
            .bind(&lid_ttl)
            .bind(i64::from(proxima_tentativa))
            .execute(srv_ttl.banco.pool_nucleo())
            .await;
        }
    });

    auditar_agentes(
        &srv,
        &ctx.pessoa,
        "pessoa",
        "login_codigo_enviado",
        conta_id.as_deref().unwrap_or(""),
        &provedor,
        &no_id,
        &login_id,
        "ok",
        "",
        &format!("tentativa={proxima_tentativa}"),
    )
    .await;

    let resp = json!({
        "ok": true,
        "login": {
            "login_id": login_id,
            "estado": "verificando",
            "tentativas_codigo": tentativas,
        }
    });
    salvar_idempotencia(
        &srv,
        &ctx.pessoa,
        "POST",
        &rota_idem,
        chave_idem.as_deref(),
        &corpo_hash,
        StatusCode::ACCEPTED,
        &resp,
    );
    Ok(json_resp(StatusCode::ACCEPTED, resp))
}

pub async fn conferir_login(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(login_id): Path<String>,
    body: Bytes,
) -> R {
    let a = ident.ator()?;
    let d = ler_corpo_json(&body)?;
    validar_campos_permitidos(&d, &[])?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, false, false).await?;

    let pool = srv.banco.pool_nucleo();
    let row = sqlx::query(
        "SELECT conta_id, provedor, no_id, forma, conduzido_por, estado, conferencias, expira_em \
           FROM agentes_contas_logins WHERE login_id = ?1",
    )
    .bind(&login_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some(r) = row else {
        return Err(ErroApi::novo(
            404,
            "login.nao_encontrado",
            "Fluxo não encontrado.",
            false,
        ));
    };
    let conta_id: Option<String> = r.try_get("conta_id").ok().flatten();
    let provedor: String = r.try_get("provedor").unwrap_or_default();
    let no_id: String = r.try_get("no_id").unwrap_or_default();
    let forma: String = r.try_get("forma").unwrap_or_default();
    let conduzido_por: Option<String> = r.try_get("conduzido_por").ok().flatten();
    let estado: String = r.try_get("estado").unwrap_or_default();
    let conferencias: i64 = r.try_get("conferencias").unwrap_or(0);
    let expira_em: i64 = r.try_get("expira_em").unwrap_or(0);

    if conduzido_por.as_deref() != Some(ctx.pessoa.as_str()) {
        return Err(ErroApi::novo(
            404,
            "login.nao_encontrado",
            "Fluxo não encontrado.",
            false,
        ));
    }

    // X6: idempotência só depois de confirmar que o chamador conduz este login.
    let rota_idem = format!("/api/v1/config/agentes/contas/logins/{login_id}/conferir");
    let corpo_hash = util::sha256_hex(b"{}");
    let (chave_idem, replay) =
        checar_idempotencia(&srv, &ctx.pessoa, "POST", &rota_idem, &headers, &corpo_hash)?;
    if let Some(resp) = replay {
        return Ok(resp);
    }
    let agora = util::agora_unix();
    if expira_em <= agora || estado == "expirado" {
        return Err(ErroApi::novo(
            410,
            "login.expirado",
            "Prazo do login vencido.",
            false,
        ));
    }
    if forma != "terminal_da_pessoa" || estado != "aguardando_pessoa" || conferencias >= 5 {
        return Err(ErroApi::novo(
            409,
            "login.estado_invalido",
            "Conferência manual só vale em terminal_da_pessoa aguardando pessoa (máx. 5).",
            false,
        ));
    }

    sqlx::query(
        "UPDATE agentes_contas_logins \
            SET estado = 'conferindo', conferencias = conferencias + 1, atualizado_em = ?1 \
          WHERE login_id = ?2",
    )
    .bind(agora)
    .bind(&login_id)
    .execute(pool)
    .await
    .map_err(|e| traduzir_erro_sql(&e))?;

    if srv.conectado(&no_id) {
        let srv_c = srv.clone();
        let nid_c = no_id.clone();
        let lid_c = login_id.clone();
        tokio::spawn(async move {
            let _ = encaminhar_no(
                &srv_c,
                &nid_c,
                "perfil.login_conferir",
                json!({ "login": lid_c }),
                Duration::from_secs(20),
            )
            .await;
        });
    }

    auditar_agentes(
        &srv,
        &ctx.pessoa,
        "pessoa",
        "login_conferido",
        conta_id.as_deref().unwrap_or(""),
        &provedor,
        &no_id,
        &login_id,
        "ok",
        "",
        &format!("conferencia={}", conferencias + 1),
    )
    .await;

    let resp = json!({
        "ok": true,
        "login": { "login_id": login_id, "estado": "conferindo" }
    });
    salvar_idempotencia(
        &srv,
        &ctx.pessoa,
        "POST",
        &rota_idem,
        chave_idem.as_deref(),
        &corpo_hash,
        StatusCode::ACCEPTED,
        &resp,
    );
    Ok(json_resp(StatusCode::ACCEPTED, resp))
}

pub async fn cancelar_login(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(login_id): Path<String>,
    body: Bytes,
) -> R {
    let a = ident.ator()?;
    let d = ler_corpo_json(&body)?;
    validar_campos_permitidos(&d, &[])?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, false, false).await?;

    let pool = srv.banco.pool_nucleo();
    let row = sqlx::query(
        "SELECT l.conta_id, l.provedor, l.no_id, l.finalidade, l.forma, l.iniciado_por, \
                l.conduzido_por, l.estado, l.perfil_estado_antes, c.escopo_conta \
           FROM agentes_contas_logins l \
           LEFT JOIN agentes_contas c ON c.conta_id = l.conta_id \
          WHERE l.login_id = ?1",
    )
    .bind(&login_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some(r) = row else {
        return Err(ErroApi::novo(
            404,
            "login.nao_encontrado",
            "Fluxo não encontrado.",
            false,
        ));
    };
    let conta_id: Option<String> = r.try_get("conta_id").ok().flatten();
    let provedor: String = r.try_get("provedor").unwrap_or_default();
    let no_id: String = r.try_get("no_id").unwrap_or_default();
    let finalidade: String = r.try_get("finalidade").unwrap_or_default();
    let forma: String = r.try_get("forma").unwrap_or_default();
    let iniciado_por: String = r.try_get("iniciado_por").unwrap_or_default();
    let conduzido_por: Option<String> = r.try_get("conduzido_por").ok().flatten();
    let estado: String = r.try_get("estado").unwrap_or_default();
    let perfil_antes: String = r.try_get("perfil_estado_antes").unwrap_or_default();
    let escopo_conta: Option<String> = r.try_get("escopo_conta").ok().flatten();

    let eh_time = escopo_conta.as_deref() == Some("time");
    let permitido = iniciado_por == ctx.pessoa
        || conduzido_por.as_deref() == Some(ctx.pessoa.as_str())
        || (eh_time && ctx.admin);
    if !permitido {
        return Err(ErroApi::novo(
            404,
            "login.nao_encontrado",
            "Fluxo não encontrado.",
            false,
        ));
    }

    // X6: idempotência só depois de confirmar autorização sobre este login.
    let rota_idem = format!("/api/v1/config/agentes/contas/logins/{login_id}/cancelar");
    let corpo_hash = util::sha256_hex(b"{}");
    let (chave_idem, replay) =
        checar_idempotencia(&srv, &ctx.pessoa, "POST", &rota_idem, &headers, &corpo_hash)?;
    if let Some(resp) = replay {
        return Ok(resp);
    }
    if matches!(
        estado.as_str(),
        "concluido" | "falhou" | "cancelado" | "expirado"
    ) {
        return Err(ErroApi::novo(
            409,
            "login.estado_invalido",
            "Este fluxo de login já foi encerrado.",
            false,
        ));
    }

    let agora = util::agora_unix();
    // M5 (revisão R1) / C10-12.5: vocabulário fechado de `motivo_fim` (`pela_pessoa` / `pelo_administrador`).
    let motivo_fim = if eh_time && ctx.admin && iniciado_por != ctx.pessoa {
        "pelo_administrador"
    } else {
        "pela_pessoa"
    };
    sqlx::query(
        "UPDATE agentes_contas_logins \
            SET estado = 'cancelado', motivo_fim = ?1, \
                concluido_em = ?2, atualizado_em = ?2 \
          WHERE login_id = ?3",
    )
    .bind(motivo_fim)
    .bind(agora)
    .bind(&login_id)
    .execute(pool)
    .await
    .map_err(|e| traduzir_erro_sql(&e))?;

    aplicar_limpeza_login_nao_concluido(
        &srv,
        &login_id,
        conta_id.as_deref(),
        &no_id,
        &finalidade,
        &perfil_antes,
        true,
    )
    .await;

    auditar_agentes(
        &srv,
        &ctx.pessoa,
        "pessoa",
        "login_cancelado",
        conta_id.as_deref().unwrap_or(""),
        &provedor,
        &no_id,
        &login_id,
        "cancelado",
        motivo_fim,
        &format!("finalidade={finalidade}"),
    )
    .await;
    emitir_evento_login(
        &srv,
        &login_id,
        conta_id.as_deref(),
        &provedor,
        &no_id,
        &finalidade,
        &forma,
        "cancelado",
        motivo_fim,
        &iniciado_por,
        conduzido_por.as_deref(),
        eh_time,
    )
    .await;

    let resp = json!({ "ok": true, "login": { "login_id": login_id, "estado": "cancelado" } });
    salvar_idempotencia(
        &srv,
        &ctx.pessoa,
        "POST",
        &rota_idem,
        chave_idem.as_deref(),
        &corpo_hash,
        StatusCode::OK,
        &resp,
    );
    Ok(json_resp(StatusCode::OK, resp))
}

// =========================================================================
// 14..17. Conferir, Verificação sob demanda (EP12-04), Verificação concluída e Modelos (EP12-03)
// =========================================================================

pub async fn conferir_conta(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(conta_id): Path<String>,
    body: Bytes,
) -> R {
    let a = ident.ator()?;
    let d = ler_corpo_json(&body)?;
    validar_campos_permitidos(&d, &["no_id"])?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, false, false).await?;

    let pool = srv.banco.pool_nucleo();
    let row: Option<(String, Option<String>, String)> = sqlx::query_as(
        "SELECT escopo_conta, dono_pessoa, provedor FROM agentes_contas WHERE conta_id = ?1",
    )
    .bind(&conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some((escopo, dono, provedor)) = row else {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta não encontrada.",
            false,
        ));
    };
    if escopo == "pessoal" && dono.as_deref() != Some(ctx.pessoa.as_str()) {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta não encontrada.",
            false,
        ));
    }
    if escopo == "time" && !ctx.admin {
        if !pessoa_ve_conta_time(pool, &ctx.pessoa, &conta_id, false).await? {
            return Err(ErroApi::novo(
                404,
                "conta.nao_encontrada",
                "Conta não encontrada.",
                false,
            ));
        }
        return Err(ErroApi::novo(
            403,
            "conta.requer_administrador",
            "Somente administrador confere conta do time.",
            false,
        ));
    }
    if escopo == "time" && ctx.escopo_aparelho.as_deref().is_some_and(|e| e != "admin") {
        return Err(ErroApi::proibido(
            "Operação administrativa exige aparelho admin.",
        ));
    }

    // X6: idempotência só após validação de titularidade, papel e escopo do aparelho.
    let rota_idem = format!("/api/v1/config/agentes/contas/{conta_id}/conferir");
    let corpo_hash = util::sha256_hex(d.to_string().as_bytes());
    let (chave_idem, replay) =
        checar_idempotencia(&srv, &ctx.pessoa, "POST", &rota_idem, &headers, &corpo_hash)?;
    if let Some(resp) = replay {
        return Ok(resp);
    }

    let no_alvo = match d.get("no_id").and_then(Value::as_str) {
        Some(nid) if util::id_valido(nid) => nid.to_owned(),
        Some(_) => return Err(erro_campo_invalido("/no_id")),
        None => sqlx::query_scalar::<_, String>(
            "SELECT no_id FROM agentes_contas_perfis WHERE conta_id = ?1 AND estado_local != 'removendo' ORDER BY atualizado_em DESC LIMIT 1",
        )
        .bind(&conta_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?
        .ok_or_else(|| ErroApi::novo(404, "perfil.nao_encontrado", "Conta sem perfil em nenhum nó.", false))?,
    };

    // A8 (revisão R1): bloqueia nó revogado e provedor desligado no nó antes de conferir.
    verificar_no_ativo_e_provedor_ligado(pool, &no_alvo, &provedor).await?;

    if let Err(retry_s) = srv.agentes.contar_taxa_conferencia(&conta_id, &no_alvo) {
        return Ok(erro_429_retry(
            "conta.conferencia_frequente",
            "Limite de 6 conferências a cada 10 minutos atingido.",
            retry_s,
        ));
    }

    let perfil_nome: String = sqlx::query_scalar(
        "SELECT perfil_nome FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = ?2",
    )
    .bind(&conta_id)
    .bind(&no_alvo)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?
    .ok_or_else(|| {
        ErroApi::novo(
            404,
            "perfil.nao_encontrado",
            "Perfil não encontrado neste nó.",
            false,
        )
    })?;

    if !srv.conectado(&no_alvo) {
        return Err(comandos::desconectado());
    }

    let trava_p = srv.agentes.trava_perfil(&no_alvo, &perfil_nome);
    let _guarda_perfil = trava_p.lock().await;
    let _guarda = GuardaConferenciaEmVoo::entrar(srv.agentes.clone(), &no_alvo, &perfil_nome);
    let r = encaminhar_no(
        &srv,
        &no_alvo,
        "perfil.conferir",
        json!({
            "perfil": perfil_nome,
            "ler_opcoes": true,
            "prazo_s": prazo_conferencia_no_comando_s(&srv),
        }),
        prazo_conferencia_no(&srv),
    )
    .await?;
    drop(_guarda);
    drop(_guarda_perfil);

    // Lyber 1214 #13 (irmão do em `verificacao_concluida`): o nó confirmou o recebimento
    // e não respondeu no prazo. A conferência não chegou ao banco: auditoria `falhou`, 503 que
    // pode repetir e nada de 202 na idempotência.
    let comandos::Resultado::Resposta(v) = r else {
        auditar_agentes(
            &srv,
            &ctx.pessoa,
            "pessoa",
            "perfil_conferido",
            &conta_id,
            &provedor,
            &no_alvo,
            "",
            "falhou",
            "no.indisponivel",
            "sem_resposta_no_prazo (conferencia manual)",
        )
        .await;
        return Err(ErroApi::novo(
            503,
            "no.indisponivel",
            "A conferência da conta não concluiu a tempo; tente de novo.",
            true,
        ));
    };
    if v["ok"] != true {
        return Err(crate::api::ErroApi::do_no_pub(&v["erro"]));
    }
    let res_banco = aplicar_resultado_conferencia_no_banco(
        &srv,
        &conta_id,
        &no_alvo,
        &provedor,
        &v["resultado"],
    )
    .await?;
    // R5 (B1 / H4) + R6 (BAIXO / C10-07.9) + Follow-up (BAIXO 2):
    // isolamento reprovado ou identidade divergente (nova ou já bloqueada pós-religamento)
    // devolvem 422 com auditoria não-`ok` e sem gravar `202` na idempotência.
    match res_banco {
        ResultadoConferenciaBanco::IsolamentoReprovado => {
            auditar_agentes(
                &srv,
                &ctx.pessoa,
                "pessoa",
                "perfil_conferido",
                &conta_id,
                &provedor,
                &no_alvo,
                "",
                "falhou",
                "conta.isolamento_reprovado",
                "isolamento_reprovado (conferencia manual)",
            )
            .await;
            return Err(ErroApi::novo(
                422,
                "conta.isolamento_reprovado",
                "A conferência acusou isolamento reprovado; provedor desligado neste nó.",
                false,
            ));
        }
        ResultadoConferenciaBanco::IsolamentoReprovadoJaBloqueado => {
            let (prov_desl, _, _) = estado_provedor_no_no(pool, &no_alvo, &provedor).await?;
            auditar_agentes(
                &srv,
                &ctx.pessoa,
                "pessoa",
                "perfil_conferido",
                &conta_id,
                &provedor,
                &no_alvo,
                "",
                "falhou",
                "conta.isolamento_reprovado",
                "bloqueio_existente_requer_reautenticar",
            )
            .await;
            let msg = if prov_desl {
                "Este perfil segue bloqueado por isolamento reprovado; prove e religue o provedor neste nó e reautentique a conta para reativar."
            } else {
                "Este perfil segue bloqueado por isolamento reprovado; reautentique a conta para reativar."
            };
            return Err(ErroApi::novo(422, "conta.isolamento_reprovado", msg, false));
        }
        ResultadoConferenciaBanco::IdentidadeDivergente => {
            auditar_agentes(
                &srv,
                &ctx.pessoa,
                "pessoa",
                "perfil_conferido",
                &conta_id,
                &provedor,
                &no_alvo,
                "",
                "negado",
                "conta.identidade_divergente",
                "identidade_divergente (conferencia manual)",
            )
            .await;
            return Err(ErroApi::novo(
                422,
                "conta.identidade_divergente",
                "A conferência acusou identidade divergente; perfil bloqueado e provedor desligado neste nó.",
                false,
            ));
        }
        ResultadoConferenciaBanco::IdentidadeDivergenteJaBloqueada => {
            let (prov_desl, _, _) = estado_provedor_no_no(pool, &no_alvo, &provedor).await?;
            auditar_agentes(
                &srv,
                &ctx.pessoa,
                "pessoa",
                "perfil_conferido",
                &conta_id,
                &provedor,
                &no_alvo,
                "",
                "negado",
                "conta.identidade_divergente",
                "bloqueio_existente_requer_reautenticar",
            )
            .await;
            let msg = if prov_desl {
                "Este perfil segue bloqueado por identidade divergente; religue o provedor neste nó e reautentique a conta com a identidade correta para reativar."
            } else {
                "Este perfil segue bloqueado por identidade divergente; reautentique a conta com a identidade correta para reativar."
            };
            return Err(ErroApi::novo(
                422,
                "conta.identidade_divergente",
                msg,
                false,
            ));
        }
        ResultadoConferenciaBanco::Ok => {}
    }

    auditar_agentes(
        &srv,
        &ctx.pessoa,
        "pessoa",
        "perfil_conferido",
        &conta_id,
        &provedor,
        &no_alvo,
        "",
        "ok",
        "",
        "conferencia manual",
    )
    .await;

    let resp = json!({ "ok": true, "conta_id": conta_id, "no_id": no_alvo, "estado": "conferido" });
    salvar_idempotencia(
        &srv,
        &ctx.pessoa,
        "POST",
        &rota_idem,
        chave_idem.as_deref(),
        &corpo_hash,
        StatusCode::ACCEPTED,
        &resp,
    );
    Ok(json_resp(StatusCode::ACCEPTED, resp))
}

/// **`POST /api/v1/config/agentes/contas/{conta_id}/verificacao`** (`EP12-04`, `TC10-02`, `TC10-24`, `TC12-03`).
/// - Conta pessoal: apenas o titular (Nível 2; admin alheio → `404`).
/// - Conta do time: apenas administrador + `admin_nivel3` + aparelho `admin` (membro → `403`/`404`).
/// - `so_apps` e `tipo_ator == servico` → `403`.
/// - `url_verificacao` NUNCA é gravada em SQLite, `idempotencia_http`, disco, log, evento ou SSE (`Zeroizing`).
pub async fn consultar_verificacao(
    State(srv): State<Arc<Srv>>,
    _headers: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(conta_id): Path<String>,
    body: Bytes,
) -> R {
    let a = ident.ator()?;
    let d = ler_corpo_json(&body)?;
    validar_campos_permitidos(&d, &["no_id", "desafio_id"])?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, false, false).await?;

    let pool = srv.banco.pool_nucleo();
    let row: Option<(String, Option<String>, String, String)> = sqlx::query_as(
        "SELECT escopo_conta, dono_pessoa, provedor, ciclo FROM agentes_contas WHERE conta_id = ?1",
    )
    .bind(&conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some((escopo, dono, provedor, ciclo)) = row else {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta não encontrada.",
            false,
        ));
    };

    let eh_time = escopo == "time";
    if !eh_time {
        // Conta pessoal: somente titular (admin alheio recebe 404 sem oráculo, TC10-02).
        if dono.as_deref() != Some(ctx.pessoa.as_str()) {
            auditar_agentes(
                &srv,
                &ctx.pessoa,
                "pessoa",
                "recusa_autorizacao",
                &conta_id,
                &provedor,
                "",
                "",
                "negado",
                "conta.nao_encontrada",
                "verificacao pessoal alheia",
            )
            .await;
            return Err(ErroApi::novo(
                404,
                "conta.nao_encontrada",
                "Conta não encontrada.",
                false,
            ));
        }
    } else {
        // Conta do time: somente administrador + Nível 3 + aparelho `admin` (EP12-04, C10-15.6).
        // A8 / M4 (revisão R1): quem não enxerga a conta do time recebe `404` sem oráculo;
        // membro que a enxerga recebe `403 conta.sem_alcance`.
        if !ctx.admin {
            if !pessoa_ve_conta_time(pool, &ctx.pessoa, &conta_id, false).await? {
                auditar_agentes(
                    &srv,
                    &ctx.pessoa,
                    "pessoa",
                    "recusa_autorizacao",
                    &conta_id,
                    &provedor,
                    "",
                    "",
                    "negado",
                    "conta.nao_encontrada",
                    "verificacao time fora da visibilidade",
                )
                .await;
                return Err(ErroApi::novo(
                    404,
                    "conta.nao_encontrada",
                    "Conta não encontrada.",
                    false,
                ));
            }
            auditar_agentes(
                &srv,
                &ctx.pessoa,
                "pessoa",
                "recusa_autorizacao",
                &conta_id,
                &provedor,
                "",
                "",
                "negado",
                "conta.sem_alcance",
                "membro em verificacao de conta do time",
            )
            .await;
            return Err(ErroApi::novo(
                403,
                "conta.sem_alcance",
                "Consultar endereço de verificação de conta do time exige administrador.",
                false,
            ));
        }
        if ctx.escopo_aparelho.as_deref().is_some_and(|e| e != "admin") {
            auditar_agentes(
                &srv,
                &ctx.pessoa,
                "pessoa",
                "recusa_autorizacao",
                &conta_id,
                &provedor,
                "",
                "",
                "negado",
                "acesso.proibido",
                "verificacao time exige aparelho admin",
            )
            .await;
            return Err(ErroApi::proibido("Operação Nível 3 exige aparelho admin."));
        }
    }

    if ciclo == "removendo" {
        return Err(ErroApi::novo(
            409,
            "conta.em_remocao",
            "Conta em remoção.",
            false,
        ));
    }

    // Seleção determinística de `no_id` em conta multi-nó (`C10-30.19` / `EP12-04`).
    let no_informado = match d.get("no_id").filter(|v| !v.is_null()) {
        Some(v) => {
            let Some(nid) = v.as_str().filter(|s| util::id_valido(s)) else {
                return Err(erro_campo_invalido("/no_id"));
            };
            Some(nid.to_owned())
        }
        None => None,
    };

    // Z14: `alvo` da prova usa o `no_id` pedido (não o escolhido): montado antes da seleção.
    let alvo_verificacao = {
        let mut resumo = json!({ "conta_id": conta_id });
        if let Some(ref nid) = no_informado {
            resumo["no_id"] = json!(nid);
        }
        resumo
    };

    let candidatos_conectados: Vec<(String, String)> = if let Some(nid) = no_informado {
        let perf: Option<(String, String)> = sqlx::query_as(
            "SELECT perfil_nome, estado_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = ?2",
        )
        .bind(&conta_id)
        .bind(&nid)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let Some((pnome, est_l)) = perf else {
            return Err(ErroApi::novo(
                404,
                "perfil.nao_encontrado",
                "Perfil não encontrado neste nó.",
                false,
            ));
        };
        if est_l != "verificacao_pendente" {
            return Err(ErroApi::novo(
                409,
                "login.estado_invalido",
                "Este perfil não está aguardando verificação.",
                false,
            ));
        }
        if !srv.conectado(&nid) {
            return Err(comandos::desconectado());
        }
        vec![(nid, pnome)]
    } else {
        let candidatos: Vec<(String, String)> = sqlx::query_as(
            "SELECT no_id, perfil_nome FROM agentes_contas_perfis \
              WHERE conta_id = ?1 AND estado_local = 'verificacao_pendente' \
              ORDER BY atualizado_em DESC, no_id ASC",
        )
        .bind(&conta_id)
        .fetch_all(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        if candidatos.is_empty() {
            return Err(ErroApi::novo(
                409,
                "login.estado_invalido",
                "Nenhum perfil desta conta está aguardando verificação.",
                false,
            ));
        }
        let conectados: Vec<(String, String)> = candidatos
            .into_iter()
            .filter(|(nid, _)| srv.conectado(nid))
            .collect();
        if conectados.is_empty() {
            return Err(comandos::desconectado());
        }
        conectados
    };

    // A8 (revisão R1): bloqueia nó revogado ou provedor desligado no nó antes de consultar verificação.
    // Em conta multi-nó sem `no_id` fixado, preserva os nós elegíveis para fallback caso o mais recente
    // (ex.: binário mais antigo) não devolva `url_verificacao`.
    let mut elegiveis: Vec<(String, String)> = Vec::with_capacity(candidatos_conectados.len());
    let mut primeiro_erro_eleg: Option<ErroApi> = None;
    for (nid, pnome) in candidatos_conectados {
        match verificar_no_ativo_e_provedor_ligado(pool, &nid, &provedor).await {
            Ok(()) => elegiveis.push((nid, pnome)),
            Err(e) => {
                if primeiro_erro_eleg.is_none() {
                    primeiro_erro_eleg = Some(e);
                }
            }
        }
    }
    if elegiveis.is_empty() {
        return Err(primeiro_erro_eleg.unwrap_or_else(comandos::desconectado));
    }

    // Z14: perfil, nó conectado, nó ativo e provedor ligado (recusas baratas) vêm antes da prova;
    // a taxa fica depois (contar antes gastaria a vaga no pedido sem prova que só descobre o 403).
    if eh_time {
        let _ = exigir_prova_agentes(
            &srv,
            &a,
            &cred,
            "admin_nivel3",
            "agente_conta.verificacao",
            &alvo_verificacao,
            d.get("desafio_id").and_then(Value::as_str),
        )
        .await?;
    }

    let mut primeiro_sem_url: Option<(String, Option<String>)> = None;
    let mut primeiro_erro_exec: Option<ErroApi> = None;
    let mut primeiro_retry_s: Option<u64> = None;
    let mut vencedor: Option<(
        String,
        Option<String>,
        Option<crate::agentes_url::UrlVolatil>,
    )> = None;

    for (no_alvo, perfil_nome) in elegiveis {
        if let Err(retry_s) = srv.agentes.contar_taxa_verificacao(&conta_id, &no_alvo) {
            if primeiro_retry_s.is_none() {
                primeiro_retry_s = Some(retry_s);
            }
            if primeiro_sem_url.is_some() {
                break;
            }
            continue;
        }

        let trava_p = srv.agentes.trava_perfil(&no_alvo, &perfil_nome);
        let _guarda_perfil = trava_p.lock().await;
        let _guarda_conf =
            GuardaConferenciaEmVoo::entrar(srv.agentes.clone(), &no_alvo, &perfil_nome);
        let r = match encaminhar_no(
            &srv,
            &no_alvo,
            "perfil.conferir",
            json!({ "perfil": perfil_nome, "ler_url_verificacao": true }),
            Duration::from_secs(20),
        )
        .await
        {
            Ok(res) => res,
            Err(e) => {
                drop(_guarda_conf);
                drop(_guarda_perfil);
                if primeiro_erro_exec.is_none() {
                    primeiro_erro_exec = Some(e);
                }
                continue;
            }
        };
        drop(_guarda_conf);
        drop(_guarda_perfil);

        let comandos::Resultado::Resposta(v) = r else {
            if primeiro_erro_exec.is_none() {
                primeiro_erro_exec = Some(ErroApi::novo(
                    503,
                    "no.indisponivel",
                    "Consulta de verificação não concluiu a tempo.",
                    true,
                ));
            }
            continue;
        };
        if v["ok"] != true {
            if primeiro_erro_exec.is_none() {
                primeiro_erro_exec = Some(crate::api::ErroApi::do_no_pub(&v["erro"]));
            }
            continue;
        }

        let res = &v["resultado"];
        // H4: se `perfil.conferir` reportar `isolamento == "reprovado"`, desliga o provedor no nó,
        // marca perfil `'erro'`, recomputa a conta e recusa SEM entregar `url_verificacao`.
        if avaliar_isolamento_conferencia(res) == ResultadoIsolamento::Reprovado {
            let agora = util::agora_unix();
            marcar_provedor_desligado_no_no(
                &srv,
                &no_alvo,
                &provedor,
                "isolamento_reprovado",
                agora,
            )
            .await;
            let _ = sqlx::query(
                "UPDATE agentes_contas_perfis \
                    SET estado_local = 'erro', motivo_local = 'isolamento_reprovado', \
                        conferido_em = ?1, atualizado_em = ?1 \
                  WHERE conta_id = ?2 AND no_id = ?3 AND estado_local != 'removendo'",
            )
            .bind(agora)
            .bind(&conta_id)
            .bind(&no_alvo)
            .execute(pool)
            .await;
            let _ = recomputar_estado_conta(&srv, &conta_id).await;
            agendar_dreno_filas_perfil_bloqueado(
                &srv,
                &no_alvo,
                &conta_id,
                &provedor,
                "isolamento_reprovado",
            );
            return Err(ErroApi::novo(
                422,
                "conta.isolamento_reprovado",
                "A conferência acusou isolamento reprovado; provedor desligado neste nó.",
                false,
            ));
        }
        match aplicar_identidade_conferencia(&srv, &conta_id, &no_alvo, &provedor, res).await? {
            ResultadoConferenciaBanco::Ok => {}
            ResultadoConferenciaBanco::IdentidadeDivergente
            | ResultadoConferenciaBanco::IdentidadeDivergenteJaBloqueada => {
                return Err(ErroApi::novo(
                    422,
                    "conta.identidade_divergente",
                    "A conferência acusou identidade diferente da conta registrada.",
                    false,
                ));
            }
            ResultadoConferenciaBanco::IsolamentoReprovado
            | ResultadoConferenciaBanco::IsolamentoReprovadoJaBloqueado => {
                return Err(ErroApi::novo(
                    422,
                    "conta.isolamento_reprovado",
                    "A conferência acusou isolamento reprovado; provedor desligado neste nó.",
                    false,
                ));
            }
        }
        let (host_verif, url_validada) =
            match res["url_verificacao"].as_str().filter(|s| !s.is_empty()) {
                Some(url_crua) => {
                    let (host, url_vol) = validar_url_verificacao_servidor(
                        &srv,
                        &ctx.pessoa,
                        &conta_id,
                        &provedor,
                        &no_alvo,
                        url_crua,
                    )
                    .await?;
                    (Some(host), Some(url_vol))
                }
                None => {
                    let h = res["host_verificacao"]
                        .as_str()
                        .and_then(extrair_host_seguro);
                    (h, None)
                }
            };

        if url_validada.is_some() {
            vencedor = Some((no_alvo, host_verif, url_validada));
            break;
        }
        if primeiro_sem_url.is_none() {
            primeiro_sem_url = Some((no_alvo, host_verif));
        }
    }

    let (no_alvo, host_verif, url_validada) = if let Some(v) = vencedor {
        v
    } else if let Some((no_fallback, host_fallback)) = primeiro_sem_url {
        (no_fallback, host_fallback, None)
    } else if let Some(e) = primeiro_erro_exec {
        return Err(e);
    } else if let Some(retry_s) = primeiro_retry_s {
        return Ok(erro_429_retry(
            "perfil.sonda_frequente",
            "Aguarde alguns segundos antes de consultar o endereço de verificação novamente.",
            retry_s,
        ));
    } else {
        return Err(comandos::desconectado());
    };

    // Auditoria leva APENAS o hostname (NUNCA a URL com `://`, `TC10-01` / `TC12-03`).
    auditar_agentes(
        &srv,
        &ctx.pessoa,
        "pessoa",
        "perfil_conferido",
        &conta_id,
        &provedor,
        &no_alvo,
        "",
        "ok",
        "",
        &format!("verificacao host={}", host_verif.as_deref().unwrap_or("")),
    )
    .await;

    // Resposta estritamente volátil: NÃO grava em `idempotencia_http`, nem banco, nem log, nem SSE.
    let url_json: Option<Zeroizing<String>> =
        url_validada.map(|u| Zeroizing::new(u.como_str().to_owned()));
    let resp = json!({
        "ok": true,
        "conta_id": conta_id,
        "no_id": no_alvo,
        "host_verificacao": host_verif,
        "url_verificacao": url_json.as_deref(),
    });
    Ok(json_resp(StatusCode::OK, resp))
}

pub async fn verificacao_concluida(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(conta_id): Path<String>,
    body: Bytes,
) -> R {
    let a = ident.ator()?;
    let d = ler_corpo_json(&body)?;
    validar_campos_permitidos(&d, &["no_id"])?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, false, false).await?;

    let pool = srv.banco.pool_nucleo();
    let row: Option<(String, Option<String>, String)> = sqlx::query_as(
        "SELECT escopo_conta, dono_pessoa, provedor FROM agentes_contas WHERE conta_id = ?1",
    )
    .bind(&conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some((escopo, dono, provedor)) = row else {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta não encontrada.",
            false,
        ));
    };
    if escopo == "pessoal" && dono.as_deref() != Some(ctx.pessoa.as_str()) {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta não encontrada.",
            false,
        ));
    }
    if escopo == "time" && !ctx.admin {
        if !pessoa_ve_conta_time(pool, &ctx.pessoa, &conta_id, false).await? {
            return Err(ErroApi::novo(
                404,
                "conta.nao_encontrada",
                "Conta não encontrada.",
                false,
            ));
        }
        return Err(ErroApi::novo(
            403,
            "conta.requer_administrador",
            "Somente administrador declara verificação de conta do time.",
            false,
        ));
    }
    if escopo == "time" && ctx.escopo_aparelho.as_deref().is_some_and(|e| e != "admin") {
        return Err(ErroApi::proibido(
            "Operação administrativa exige aparelho admin.",
        ));
    }

    // X6: idempotência só após validação de titularidade, papel e escopo do aparelho.
    let rota_idem = format!("/api/v1/config/agentes/contas/{conta_id}/verificacao-concluida");
    let corpo_hash = util::sha256_hex(d.to_string().as_bytes());
    let (chave_idem, replay) =
        checar_idempotencia(&srv, &ctx.pessoa, "POST", &rota_idem, &headers, &corpo_hash)?;
    if let Some(resp) = replay {
        return Ok(resp);
    }

    let (no_alvo, perfil_nome) = match d.get("no_id").filter(|v| !v.is_null()) {
        Some(v) => {
            let Some(nid) = v.as_str().filter(|s| util::id_valido(s)) else {
                return Err(erro_campo_invalido("/no_id"));
            };
            let pn: Option<String> = sqlx::query_scalar(
                "SELECT perfil_nome FROM agentes_contas_perfis \
                  WHERE conta_id = ?1 AND no_id = ?2 AND estado_local = 'verificacao_pendente'",
            )
            .bind(&conta_id)
            .bind(nid)
            .fetch_optional(pool)
            .await
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let Some(p) = pn else {
                return Err(ErroApi::novo(
                    409,
                    "login.estado_invalido",
                    "Perfil não está em verificacao_pendente neste nó.",
                    false,
                ));
            };
            (nid.to_owned(), p)
        }
        None => {
            let candidatos: Vec<(String, String)> = sqlx::query_as(
                "SELECT no_id, perfil_nome FROM agentes_contas_perfis \
                  WHERE conta_id = ?1 AND estado_local = 'verificacao_pendente' \
                  ORDER BY atualizado_em DESC, no_id ASC",
            )
            .bind(&conta_id)
            .fetch_all(pool)
            .await
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
            if candidatos.is_empty() {
                return Err(ErroApi::novo(
                    409,
                    "login.estado_invalido",
                    "Conta não está aguardando verificação.",
                    false,
                ));
            }
            let Some(par) = candidatos.into_iter().find(|(nid, _)| srv.conectado(nid)) else {
                return Err(comandos::desconectado());
            };
            par
        }
    };

    // A8 / M6 (revisão R1): valida nó conectado, não revogado e provedor ligado ANTES da cota e da gravação.
    verificar_no_ativo_e_provedor_ligado(pool, &no_alvo, &provedor).await?;
    if !srv.conectado(&no_alvo) {
        return Err(comandos::desconectado());
    }

    if let Err(retry_s) = srv
        .agentes
        .contar_taxa_verificacao_concluida(&conta_id, &no_alvo)
    {
        return Ok(erro_429_retry(
            "conta.conferencia_frequente",
            "Limite de 3 declarações de verificação a cada 10 minutos atingido.",
            retry_s,
        ));
    }

    let agora = util::agora_unix();
    let _ = sqlx::query(
        "UPDATE agentes_contas SET verificacao_declarada_em = ?1, atualizada_em = ?1 WHERE conta_id = ?2",
    )
    .bind(agora)
    .bind(&conta_id)
    .execute(pool)
    .await;

    let exige_sonda = CatalogoAgentes::global().verificacao_exige_sonda_turno(&provedor);
    let trava_p = srv.agentes.trava_perfil(&no_alvo, &perfil_nome);
    let _guarda_perfil = trava_p.lock().await;
    let _guarda = GuardaConferenciaEmVoo::entrar(srv.agentes.clone(), &no_alvo, &perfil_nome);
    let mut cmd = json!({
        "perfil": perfil_nome,
        "prazo_s": prazo_conferencia_no_comando_s(&srv),
    });
    if exige_sonda {
        cmd["confirmar_desbloqueio"] = json!(true);
    }
    let r = encaminhar_no(
        &srv,
        &no_alvo,
        "perfil.conferir",
        cmd,
        prazo_conferencia_no(&srv),
    )
    .await?;
    drop(_guarda);
    drop(_guarda_perfil);
    //  (caça DeepSeek 1214, achado 1): o nó confirmou o recebimento e não respondeu no prazo.
    // A conferência não chegou ao banco: auditoria `falhou`, 503 que pode repetir e nada de 202
    // na idempotência (a sondagem do endereço de verificação faz o mesmo).
    let comandos::Resultado::Resposta(v) = r else {
        auditar_agentes(
            &srv,
            &ctx.pessoa,
            "pessoa",
            "verificacao_declarada",
            &conta_id,
            &provedor,
            &no_alvo,
            "",
            "falhou",
            "no.indisponivel",
            &format!("sem_resposta_no_prazo (confirmar_desbloqueio={exige_sonda})"),
        )
        .await;
        return Err(ErroApi::novo(
            503,
            "no.indisponivel",
            "A conferência da conta não concluiu a tempo; tente de novo.",
            true,
        ));
    };
    if v["ok"] != true {
        return Err(crate::api::ErroApi::do_no_pub(&v["erro"]));
    }
    let res_banco = aplicar_resultado_conferencia_no_banco(
        &srv,
        &conta_id,
        &no_alvo,
        &provedor,
        &v["resultado"],
    )
    .await?;
    // R5 (B1 / H4) + R6 (BAIXO / C10-07.9) + Follow-up (BAIXO 2):
    // isolamento reprovado ou identidade divergente (nova ou já bloqueada pós-religamento)
    // devolvem 422 com auditoria não-`ok` e sem gravar `202` na idempotência.
    match res_banco {
        ResultadoConferenciaBanco::IsolamentoReprovado => {
            auditar_agentes(
                &srv,
                &ctx.pessoa,
                "pessoa",
                "verificacao_declarada",
                &conta_id,
                &provedor,
                &no_alvo,
                "",
                "falhou",
                "conta.isolamento_reprovado",
                &format!("isolamento_reprovado (confirmar_desbloqueio={exige_sonda})"),
            )
            .await;
            return Err(ErroApi::novo(
                422,
                "conta.isolamento_reprovado",
                "A conferência acusou isolamento reprovado; provedor desligado neste nó.",
                false,
            ));
        }
        ResultadoConferenciaBanco::IsolamentoReprovadoJaBloqueado => {
            let (prov_desl, _, _) = estado_provedor_no_no(pool, &no_alvo, &provedor).await?;
            auditar_agentes(
                &srv,
                &ctx.pessoa,
                "pessoa",
                "verificacao_declarada",
                &conta_id,
                &provedor,
                &no_alvo,
                "",
                "falhou",
                "conta.isolamento_reprovado",
                "bloqueio_existente_requer_reautenticar",
            )
            .await;
            let msg = if prov_desl {
                "Este perfil segue bloqueado por isolamento reprovado; prove e religue o provedor neste nó e reautentique a conta para reativar."
            } else {
                "Este perfil segue bloqueado por isolamento reprovado; reautentique a conta para reativar."
            };
            return Err(ErroApi::novo(422, "conta.isolamento_reprovado", msg, false));
        }
        ResultadoConferenciaBanco::IdentidadeDivergente => {
            auditar_agentes(
                &srv,
                &ctx.pessoa,
                "pessoa",
                "verificacao_declarada",
                &conta_id,
                &provedor,
                &no_alvo,
                "",
                "negado",
                "conta.identidade_divergente",
                &format!("identidade_divergente (confirmar_desbloqueio={exige_sonda})"),
            )
            .await;
            return Err(ErroApi::novo(
                422,
                "conta.identidade_divergente",
                "A conferência acusou identidade divergente; perfil bloqueado e provedor desligado neste nó.",
                false,
            ));
        }
        ResultadoConferenciaBanco::IdentidadeDivergenteJaBloqueada => {
            let (prov_desl, _, _) = estado_provedor_no_no(pool, &no_alvo, &provedor).await?;
            auditar_agentes(
                &srv,
                &ctx.pessoa,
                "pessoa",
                "verificacao_declarada",
                &conta_id,
                &provedor,
                &no_alvo,
                "",
                "negado",
                "conta.identidade_divergente",
                "bloqueio_existente_requer_reautenticar",
            )
            .await;
            let msg = if prov_desl {
                "Este perfil segue bloqueado por identidade divergente; religue o provedor neste nó e reautentique a conta com a identidade correta para reativar."
            } else {
                "Este perfil segue bloqueado por identidade divergente; reautentique a conta com a identidade correta para reativar."
            };
            return Err(ErroApi::novo(
                422,
                "conta.identidade_divergente",
                msg,
                false,
            ));
        }
        ResultadoConferenciaBanco::Ok => {}
    }

    auditar_agentes(
        &srv,
        &ctx.pessoa,
        "pessoa",
        "verificacao_declarada",
        &conta_id,
        &provedor,
        &no_alvo,
        "",
        "ok",
        "",
        &format!("confirmar_desbloqueio={exige_sonda}"),
    )
    .await;

    let resp = json!({
        "ok": true,
        "conta_id": conta_id,
        "no_id": no_alvo,
        "confirmar_desbloqueio": exige_sonda,
    });
    salvar_idempotencia(
        &srv,
        &ctx.pessoa,
        "POST",
        &rota_idem,
        chave_idem.as_deref(),
        &corpo_hash,
        StatusCode::ACCEPTED,
        &resp,
    );
    Ok(json_resp(StatusCode::ACCEPTED, resp))
}

pub async fn listar_modelos_conta(
    State(srv): State<Arc<Srv>>,
    _h: HeaderMap,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(conta_id): Path<String>,
) -> R {
    let a = ident.ator()?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, false, false, false).await?;
    let pool = srv.banco.pool_nucleo();

    // M8 (revisão R1) / C10-23.2: filtro opcional `?no_id=`.
    let q = crate::api::consulta(&uri);
    let filtro_no_id = match crate::api::param(&q, "no_id")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(nid) if util::id_valido(nid) => Some(nid.to_owned()),
        Some(_) => return Err(erro_campo_invalido("/no_id")),
        None => None,
    };

    let row: Option<(String, Option<String>, String, String)> = sqlx::query_as(
        "SELECT escopo_conta, dono_pessoa, provedor, tipo FROM agentes_contas WHERE conta_id = ?1",
    )
    .bind(&conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some((escopo, dono, provedor, tipo)) = row else {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta não encontrada.",
            false,
        ));
    };

    let alcanca: bool = sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM agentes_contas_alcance WHERE pessoa = ?1 AND conta_id = ?2",
    )
    .bind(&ctx.pessoa)
    .bind(&conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?
    .is_some();

    if !alcanca
        && !(escopo == "time" && ctx.admin)
        && !(escopo == "pessoal" && dono.as_deref() == Some(ctx.pessoa.as_str()))
    {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta não encontrada.",
            false,
        ));
    }

    let agora = util::agora_unix();
    // M8 (revisão R1) / EP12-05: aplica TTL de 7 dias em `credito_aparte` também em `/modelos`.
    let corte_credito = agora.saturating_sub(crate::agentes_limites::TTL_CREDITO_APARTE_S);
    let restr_rows = sqlx::query(
        "SELECT modelo, motivo, volta_em FROM agentes_modelos_restricoes \
          WHERE conta_id = ?1 \
            AND ((motivo = 'credito_aparte' AND medido_em > ?2) \
              OR (motivo = 'limitado_modelo' AND volta_em > ?3))",
    )
    .bind(&conta_id)
    .bind(corte_credito)
    .bind(agora)
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let mut restr_map: std::collections::HashMap<String, (String, Option<i64>)> =
        std::collections::HashMap::new();
    for rr in restr_rows {
        let m: String = rr
            .try_get("modelo")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let mot: String = rr
            .try_get("motivo")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let vem: Option<i64> = rr
            .try_get("volta_em")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        restr_map.insert(m, (mot, vem));
    }

    let perfis_rows = sqlx::query(
        "SELECT f.no_id, f.opcoes_json, f.opcoes_medidas_em, f.opcoes_versao_cli, n.dono_pessoa \
           FROM agentes_contas_perfis f \
           JOIN nos_usuarios_so n ON n.no_id = f.no_id \
          WHERE f.conta_id = ?1 AND (?2 IS NULL OR f.no_id = ?2) ORDER BY f.no_id ASC",
    )
    .bind(&conta_id)
    .bind(filtro_no_id.as_deref())
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let cat = CatalogoAgentes::global();
    // C10-23.2: validade da lista de modelos (6 h para `chave_api`, 24 h para assinatura/sem_conta).
    let validade_opcoes_s: i64 = if tipo == "chave_api" { 21_600 } else { 86_400 };
    let mut nos_out = Vec::new();
    for pr in perfis_rows {
        let nid: String = pr
            .try_get("no_id")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let dono_no: String = pr
            .try_get("dono_pessoa")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        if escopo == "time" && !ctx.admin && dono_no != ctx.pessoa {
            continue;
        }
        let op_str: String = pr
            .try_get("opcoes_json")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let medidas_em: Option<i64> = pr
            .try_get("opcoes_medidas_em")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let ver_cli: String = pr
            .try_get("opcoes_versao_cli")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let op_val: Value = serde_json::from_str(&op_str).unwrap_or_else(|_| json!({}));

        // X4: no contrato rev 7 (`no.estado`), `agentes` é array de `{ agente, versao, ... }`;
        // aceita também mapa objeto legado como fallback.
        let versao_no_atual: Option<String> = srv
            .banco
            .ler::<crate::canal::No>(NOS, &nid)
            .ok()
            .flatten()
            .and_then(|n| n.ultimo_no_estado)
            .and_then(|st| {
                if let Some(arr) = st["agentes"].as_array() {
                    arr.iter()
                        .find(|item| {
                            item["agente"].as_str().or_else(|| item["id"].as_str())
                                == Some(provedor.as_str())
                        })
                        .and_then(|item| {
                            item["versao"]
                                .as_str()
                                .or_else(|| item["versao_agente"].as_str())
                                .map(str::to_owned)
                        })
                } else {
                    st["agentes"][&provedor]["versao"]
                        .as_str()
                        .or_else(|| st["agentes"][&provedor]["versao_agente"].as_str())
                        .map(str::to_owned)
                }
            });
        let versao_mudou = match versao_no_atual.as_deref() {
            Some(v_atual) if !v_atual.is_empty() && !ver_cli.is_empty() => v_atual != ver_cli,
            _ => false,
        };
        let vencida =
            medidas_em.is_none_or(|m| agora.saturating_sub(m) >= validade_opcoes_s) || versao_mudou;

        let mut modelos = Vec::new();
        if let Some(arr) = op_val["modelos"].as_array() {
            for item in arr {
                let id_m = item["id"].as_str().or_else(|| item.as_str()).unwrap_or("");
                if id_m.is_empty() {
                    continue;
                }
                let nome_m = item["nome"].as_str().unwrap_or(id_m);
                let grupo = item["grupo_cota"]
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| cat.resolver_grupo_cota(&provedor, Some(id_m)));
                let mut m_obj = json!({
                    "id": id_m,
                    "nome": nome_m,
                    "grupo_cota": grupo,
                });
                if let Some((mot, vem)) = restr_map.get(id_m) {
                    m_obj["restricao"] = json!({ "motivo": mot, "volta_em": vem });
                }
                modelos.push(m_obj);
            }
        }
        let esforcos = op_val.get("esforcos").cloned().unwrap_or_else(|| json!([]));

        nos_out.push(json!({
            "no_id": nid,
            "modelos": modelos,
            "esforcos": esforcos,
            "medidas_em": medidas_em,
            "versao_cli": ver_cli,
            "vencida": vencida,
        }));
    }

    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "conta_id": conta_id,
            "provedor": provedor,
            "nos": nos_out,
        }),
    ))
}

async fn gerar_apelido_automatico(
    pool: &SqlitePool,
    escopo_conta: &str,
    pessoa: &str,
    provedor: &str,
) -> String {
    let existentes: Vec<String> = sqlx::query_scalar(
        "SELECT apelido FROM agentes_contas \
          WHERE provedor = ?1 \
            AND escopo_conta = ?2 \
            AND (escopo_conta = 'time' OR dono_pessoa = ?3) \
            AND ciclo != 'removida'",
    )
    .bind(provedor)
    .bind(escopo_conta)
    .bind(pessoa)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let usados: std::collections::HashSet<String> = existentes
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    let mut n = existentes.len() + 1;
    loop {
        let cand = format!("{provedor} {n}");
        if !usados.contains(&cand.to_ascii_lowercase()) && apelido_valido(&cand) {
            return cand;
        }
        n += 1;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod testes_apelido {
    use super::*;

    #[tokio::test]
    async fn gera_apelido_numerado_automatico_sem_colisao() {
        let dir = tempfile::tempdir().unwrap();
        let bancos = nucleo_fundacao::esquema::abrir_conjunto_bancos(dir.path())
            .await
            .unwrap();
        let pool = &bancos.nucleo.pool;
        let a1 = gerar_apelido_automatico(pool, "pessoal", "ana@exemplo.com", "claude").await;
        assert_eq!(a1, "claude 1");
    }
}
