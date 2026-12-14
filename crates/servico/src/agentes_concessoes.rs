#![forbid(unsafe_code)]
//! Compartilhar o uso de uma conta de IA pessoal com outra pessoa da mesma instalação (pedido do
//! Leo; desenho em `docs/contas-compartilhadas.md`, 2 e 3; esquema na migração 075).
//!
//! - `GET  /api/v1/config/agentes/contas/{conta_id}/concessoes`: o dono (ou um administrador)
//!   vê a quem a conta está liberada, inclusive o histórico de revogações.
//! - `POST /api/v1/config/agentes/contas/{conta_id}/concessoes`: o dono libera o uso a uma pessoa,
//!   opcionalmente só numa área e com prazo, com reautenticação do titular. Conta de assinatura
//!   exige aceitar o aviso de termos do fornecedor ([`AVISO_TERMOS_VERSAO`]).
//! - `GET  /api/v1/config/agentes/concessoes`: o que foi liberado para mim e o que eu liberei.
//! - `DELETE /api/v1/config/agentes/concessoes/{id}`: revoga, na hora. Pode o dono, quem recebeu
//!   ("largar") ou um administrador; nunca outra pessoa.
//!
//! Quem recebe só USA pelo servidor: nunca vê nem exporta a credencial, e o perfil da conta nunca
//! nasce no nó (usuário do SO) de quem recebe (`trg_ag_perfis_isolamento` + a guarda em
//! [`crate::agentes_contas::assegurar_perfil_chave_api_no_no`]). Enquanto o servidor não fizer de
//! intermediário (F8), nenhum tipo de conta é compartilhável: a criação valida tudo e para em
//! `422 conta.compartilhamento_indisponivel` ([`TIPOS_COMPARTILHAVEIS`] vazio).

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};

use crate::agentes_contas::{
    auditar_agentes, erro_campo_invalido, erro_com_detalhes, exigir_pessoa_completa,
    exigir_prova_agentes, novo_id_c10, traduzir_erro_sql, validar_campos_permitidos,
};
use crate::agentes_rotas::{checar_idempotencia, json_resp, ler_corpo_json, salvar_idempotencia};
use crate::api::{ErroApi, R};
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, util};

/// Versão do aviso mostrado ao dono ao compartilhar conta de assinatura: planos pessoais dos
/// fornecedores em geral são de uso de uma pessoa; chave de API de organização e planos de time
/// são feitos para isso. A decisão é de quem usa; o aviso não bloqueia (desenho 2.8).
pub const AVISO_TERMOS_VERSAO: &str = "termos-1";

/// Tipos de conta pessoal cujo uso pode ser compartilhado hoje. F8 libera `chave_api` pelo
/// intermediário do servidor (`agentes_repasse.rs`); assinatura depende de usuário do SO dedicado (F9).
pub const TIPOS_COMPARTILHAVEIS: &[&str] = &["chave_api"];

/// Quantas linhas de histórico a listagem do dono devolve.
const TETO_LISTAGEM: i64 = 200;

pub fn tipo_compartilhavel(tipo: &str) -> bool {
    TIPOS_COMPARTILHAVEIS.contains(&tipo)
}

/// Confere se uma conta pessoal do par `(tipo, provedor)` pode de fato ser compartilhada hoje:
/// além de o tipo estar em [`TIPOS_COMPARTILHAVEIS`], `chave_api` exige destino de repasse no
/// catálogo (mantendo `GET .../concessoes` e `POST .../concessoes` consistentes).
pub fn conta_compartilhavel(tipo: &str, provedor: &str) -> bool {
    tipo_compartilhavel(tipo)
        && (tipo != "chave_api"
            || crate::agentes_catalogo::CatalogoAgentes::global()
                .destino_repasse(provedor)
                .is_some())
}

/// `422 conta.compartilhamento_indisponivel`: a conta não pode ser usada por quem não é dono neste
/// servidor ainda. Falha fechada; o `motivo` diz o que falta.
pub fn erro_compartilhamento_indisponivel(tipo: &str) -> ErroApi {
    let motivo = if tipo == "login_assinatura" {
        "assinatura_sem_isolamento"
    } else {
        "intermediario_pendente"
    };
    erro_com_detalhes(
        422,
        "conta.compartilhamento_indisponivel",
        "Usar esta conta de outra pessoa ainda não está disponível neste servidor.",
        false,
        json!({ "tipo": tipo, "motivo": motivo }),
    )
}

fn nao_encontrada() -> ErroApi {
    ErroApi::novo(
        404,
        "conta.nao_encontrada",
        "Conta de agente não encontrada.",
        false,
    )
}

fn concessao_nao_encontrada() -> ErroApi {
    ErroApi::novo(
        404,
        "concessao.nao_encontrada",
        "Compartilhamento não encontrado.",
        false,
    )
}

struct ContaBase {
    escopo: String,
    dono: String,
    provedor: String,
    tipo: String,
    ciclo: String,
}

async fn carregar_conta(pool: &SqlitePool, conta_id: &str) -> Result<Option<ContaBase>, ErroApi> {
    let row: Option<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT escopo_conta, COALESCE(dono_pessoa, ''), provedor, tipo, ciclo \
           FROM agentes_contas WHERE conta_id = ?1",
    )
    .bind(conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;
    Ok(row.map(|(escopo, dono, provedor, tipo, ciclo)| ContaBase {
        escopo,
        dono,
        provedor,
        tipo,
        ciclo,
    }))
}

fn concessao_json(r: &sqlx::sqlite::SqliteRow) -> Result<Value, ErroApi> {
    let f = |e: sqlx::Error| ErroApi::interno(&e.to_string());
    Ok(json!({
        "concessao_id": r.try_get::<String, _>("concessao_id").map_err(f)?,
        "conta_id": r.try_get::<String, _>("conta_id").map_err(f)?,
        "pessoa": r.try_get::<String, _>("pessoa").map_err(f)?,
        "area_id": r.try_get::<Option<String>, _>("area_id").map_err(f)?,
        "expira_em": r.try_get::<Option<i64>, _>("expira_em").map_err(f)?,
        "criada_em": r.try_get::<i64, _>("criada_em").map_err(f)?,
        "revogada_em": r.try_get::<Option<i64>, _>("revogada_em").map_err(f)?,
        "motivo_revogacao": r.try_get::<String, _>("motivo_revogacao").map_err(f)?,
    }))
}

const COLUNAS_CONCESSAO: &str = "concessao_id, conta_id, pessoa, area_id, expira_em, criada_em, \
                                 revogada_em, motivo_revogacao";

// =========================================================================
// GET /api/v1/config/agentes/contas/{conta_id}/concessoes
// =========================================================================

pub async fn listar_concessoes_da_conta(
    State(srv): State<Arc<Srv>>,
    _h: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(conta_id): Path<String>,
) -> R {
    let a = ident.ator()?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, false, false, false).await?;
    let pool = srv.banco.pool_nucleo();
    let Some(conta) = carregar_conta(pool, &conta_id).await? else {
        return Err(nao_encontrada());
    };
    // Só a conta pessoal se compartilha; quem vê é o dono ou um administrador (para revogar).
    if conta.escopo != "pessoal" || (conta.dono != ctx.pessoa && !ctx.admin) {
        return Err(nao_encontrada());
    }
    let linhas = sqlx::query(&format!(
        "SELECT {COLUNAS_CONCESSAO} FROM agentes_contas_concessoes \
          WHERE conta_id = ?1 ORDER BY criada_em DESC, concessao_id ASC LIMIT ?2"
    ))
    .bind(&conta_id)
    .bind(TETO_LISTAGEM)
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let concessoes = linhas
        .iter()
        .map(concessao_json)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "conta_id": conta_id,
            "compartilhavel": conta_compartilhavel(&conta.tipo, &conta.provedor),
            "aviso_termos_versao": if conta.tipo == "login_assinatura" { AVISO_TERMOS_VERSAO } else { "" },
            "concessoes": concessoes,
        }),
    ))
}

// =========================================================================
// POST /api/v1/config/agentes/contas/{conta_id}/concessoes
// =========================================================================

pub async fn conceder(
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
            "pessoa",
            "area_id",
            "expira_em",
            "aviso_termos_versao",
            "desafio_id",
        ],
    )?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, false, false).await?;
    let pool = srv.banco.pool_nucleo();

    let Some(conta) = carregar_conta(pool, &conta_id).await? else {
        return Err(nao_encontrada());
    };
    // Só o dono concede (nem administrador concede conta pessoal de outra pessoa).
    if conta.escopo != "pessoal" || conta.dono != ctx.pessoa {
        return Err(nao_encontrada());
    }
    if conta.ciclo != "vigente" {
        return Err(ErroApi::novo(
            409,
            "conta.em_remocao",
            "Esta conta não está disponível para compartilhar.",
            false,
        ));
    }

    let pessoa = d["pessoa"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .ok_or_else(|| erro_campo_invalido("/pessoa"))?;
    if pessoa == ctx.pessoa {
        return Err(ErroApi::novo(
            422,
            "concessao.a_si_mesmo",
            "A conta já é sua.",
            false,
        ));
    }
    let pessoa_ok: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM auth_contas WHERE pessoa = ?1 AND estado = 'ativa' AND escopo_acesso = 'completo'",
    )
    .bind(pessoa)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;
    if pessoa_ok.is_none() {
        return Err(ErroApi::novo(
            422,
            "concessao.pessoa_invalida",
            "Só dá para compartilhar com pessoa ativa desta instalação, com acesso completo.",
            false,
        ));
    }

    let area_id = match d.get("area_id") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 63)
                .ok_or_else(|| erro_campo_invalido("/area_id"))?;
            let existe: Option<i64> = sqlx::query_scalar("SELECT 1 FROM areas WHERE id = ?1")
                .bind(s)
                .fetch_optional(pool)
                .await
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            if existe.is_none() {
                return Err(erro_campo_invalido("/area_id"));
            }
            Some(s.to_owned())
        }
    };

    let agora = util::agora_unix();
    let expira_em = match d.get("expira_em") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let t = v
                .as_i64()
                .filter(|t| *t > agora + 60)
                .ok_or_else(|| erro_campo_invalido("/expira_em"))?;
            Some(t)
        }
    };

    // Assinatura: o dono confirma o aviso de termos do fornecedor (não bloqueia; registra).
    let aviso = d["aviso_termos_versao"].as_str().unwrap_or("");
    if conta.tipo == "login_assinatura" && aviso != AVISO_TERMOS_VERSAO {
        return Err(erro_com_detalhes(
            422,
            "conta.termos_nao_aceitos",
            "Confirme o aviso sobre os termos do fornecedor antes de compartilhar uma assinatura.",
            false,
            json!({ "versao": AVISO_TERMOS_VERSAO }),
        ));
    }
    if conta.tipo != "login_assinatura" && !aviso.is_empty() {
        return Err(erro_campo_invalido("/aviso_termos_versao"));
    }

    // Falha fechada: sem intermediário do servidor, quem recebe não teria como usar sem levar a
    // credencial para o próprio nó.
    if !tipo_compartilhavel(&conta.tipo) {
        auditar_agentes(
            &srv,
            &ctx.pessoa,
            "pessoa",
            "concessao_criada",
            &conta_id,
            &conta.provedor,
            "",
            "",
            "negado",
            "conta.compartilhamento_indisponivel",
            "tipo de conta ainda sem uso compartilhado",
        )
        .await;
        return Err(erro_compartilhamento_indisponivel(&conta.tipo));
    }
    if conta.tipo == "chave_api"
        && crate::agentes_catalogo::CatalogoAgentes::global()
            .destino_repasse(&conta.provedor)
            .is_none()
    {
        auditar_agentes(
            &srv,
            &ctx.pessoa,
            "pessoa",
            "concessao_criada",
            &conta_id,
            &conta.provedor,
            "",
            "",
            "negado",
            "conta.compartilhamento_indisponivel",
            "provedor sem destinos de repasse no catalogo",
        )
        .await;
        return Err(erro_com_detalhes(
            422,
            "conta.compartilhamento_indisponivel",
            "Este provedor não tem destinos de repasse liberados no catálogo.",
            false,
            json!({ "tipo": "chave_api", "motivo": "provedor_sem_repasse" }),
        ));
    }

    let rota_idem = format!("/api/v1/config/agentes/contas/{conta_id}/concessoes");
    let corpo_hash = util::sha256_hex(d.to_string().as_bytes());
    let (chave_idem, replay) =
        checar_idempotencia(&srv, &ctx.pessoa, "POST", &rota_idem, &headers, &corpo_hash)?;
    if let Some(resp) = replay {
        return Ok(resp);
    }

    let prova = exigir_prova_agentes(
        &srv,
        &a,
        &cred,
        "titular_reauth",
        "agente_conta.compartilhar",
        &json!({ "conta_id": conta_id, "pessoa": pessoa }),
        d.get("desafio_id").and_then(Value::as_str),
    )
    .await?;

    let concessao_id = novo_id_c10("cc")?;
    let ins = sqlx::query(
        "INSERT INTO agentes_contas_concessoes \
         (concessao_id, conta_id, pessoa, concedida_por, area_id, expira_em, aviso_termos_versao, \
          desafio_hash, desafio_id, criada_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )
    .bind(&concessao_id)
    .bind(&conta_id)
    .bind(pessoa)
    .bind(&ctx.pessoa)
    .bind(&area_id)
    .bind(expira_em)
    .bind(aviso)
    .bind(&prova.acao_hash)
    .bind(&prova.desafio_id)
    .bind(agora)
    .execute(pool)
    .await;
    if let Err(e) = ins {
        let msg = e.to_string();
        if msg.contains("uq_ag_concessoes_viva") || msg.contains("UNIQUE") {
            return Err(ErroApi::novo(
                409,
                "concessao.ja_existe",
                "Esta conta já está compartilhada com esta pessoa.",
                false,
            ));
        }
        if msg.contains("concessao.invalida") {
            return Err(ErroApi::novo(
                422,
                "concessao.invalida",
                "Compartilhamento recusado.",
                false,
            ));
        }
        return Err(traduzir_erro_sql(&e));
    }
    auditar_agentes(
        &srv,
        &ctx.pessoa,
        "pessoa",
        "concessao_criada",
        &conta_id,
        &conta.provedor,
        "",
        "",
        "ok",
        "",
        "uso da conta liberado pelo dono",
    )
    .await;
    let resp = json!({
        "ok": true,
        "concessao": {
            "concessao_id": concessao_id,
            "conta_id": conta_id,
            "pessoa": pessoa,
            "area_id": area_id,
            "expira_em": expira_em,
            "criada_em": agora,
            "revogada_em": Value::Null,
            "motivo_revogacao": "",
        },
    });
    salvar_idempotencia(
        &srv,
        &ctx.pessoa,
        "POST",
        &rota_idem,
        chave_idem.as_deref(),
        &corpo_hash,
        StatusCode::CREATED,
        &resp,
    );
    Ok(json_resp(StatusCode::CREATED, resp))
}

// =========================================================================
// GET /api/v1/config/agentes/concessoes
// =========================================================================

pub async fn listar_minhas_concessoes(
    State(srv): State<Arc<Srv>>,
    _h: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> R {
    let a = ident.ator()?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, false, false, false).await?;
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    // Recebidas: só o que serve agora. Do dono vai o nome, nunca a identificação da conta dele.
    let recebidas = sqlx::query(
        "SELECT k.concessao_id, k.conta_id, k.area_id, k.expira_em, k.criada_em, \
                c.provedor, c.tipo, c.apelido, c.estado_conta, d.nome AS dono_nome \
           FROM agentes_contas_concessoes k \
           JOIN agentes_contas c ON c.conta_id = k.conta_id \
           JOIN auth_contas d ON d.pessoa = c.dono_pessoa \
          WHERE k.pessoa = ?1 AND k.revogada_em IS NULL \
            AND (k.expira_em IS NULL OR k.expira_em > ?2) \
            AND c.ciclo = 'vigente' \
          ORDER BY c.provedor ASC, k.criada_em ASC, k.concessao_id ASC",
    )
    .bind(&ctx.pessoa)
    .bind(agora)
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let mut lista_recebidas = Vec::with_capacity(recebidas.len());
    for r in &recebidas {
        let f = |e: sqlx::Error| ErroApi::interno(&e.to_string());
        let tipo: String = r.try_get("tipo").map_err(f)?;
        let provedor: String = r.try_get("provedor").map_err(f)?;
        lista_recebidas.push(json!({
            "concessao_id": r.try_get::<String, _>("concessao_id").map_err(f)?,
            "conta_id": r.try_get::<String, _>("conta_id").map_err(f)?,
            "provedor": provedor,
            "apelido": r.try_get::<String, _>("apelido").map_err(f)?,
            "estado_conta": r.try_get::<String, _>("estado_conta").map_err(f)?,
            "dono_nome": r.try_get::<String, _>("dono_nome").map_err(f)?,
            "area_id": r.try_get::<Option<String>, _>("area_id").map_err(f)?,
            "expira_em": r.try_get::<Option<i64>, _>("expira_em").map_err(f)?,
            "criada_em": r.try_get::<i64, _>("criada_em").map_err(f)?,
            "utilizavel": conta_compartilhavel(&tipo, &provedor),
        }));
    }
    let dadas = sqlx::query(
        "SELECT k.concessao_id, k.conta_id, k.pessoa, k.area_id, k.expira_em, k.criada_em, \
                k.revogada_em, k.motivo_revogacao \
           FROM agentes_contas_concessoes k \
           JOIN agentes_contas c ON c.conta_id = k.conta_id \
          WHERE c.dono_pessoa = ?1 AND k.revogada_em IS NULL \
          ORDER BY k.conta_id ASC, k.criada_em ASC, k.concessao_id ASC",
    )
    .bind(&ctx.pessoa)
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let lista_dadas = dadas
        .iter()
        .map(concessao_json)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json_resp(
        StatusCode::OK,
        json!({ "ok": true, "recebidas": lista_recebidas, "dadas": lista_dadas }),
    ))
}

// =========================================================================
// DELETE /api/v1/config/agentes/concessoes/{id}
// =========================================================================

pub async fn revogar(
    State(srv): State<Arc<Srv>>,
    _h: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(concessao_id): Path<String>,
    body: Bytes,
) -> R {
    let a = ident.ator()?;
    // Corpo vazio ou `{}`: revogar não pede prova (só tira acesso) e fica auditado.
    let d = if body.is_empty() {
        json!({})
    } else {
        ler_corpo_json(&body)?
    };
    validar_campos_permitidos(&d, &[])?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, false, false).await?;
    let pool = srv.banco.pool_nucleo();

    let row: Option<(String, String, String, Option<i64>, String)> = sqlx::query_as(
        "SELECT k.conta_id, k.pessoa, COALESCE(c.dono_pessoa, ''), k.revogada_em, c.provedor \
           FROM agentes_contas_concessoes k \
           JOIN agentes_contas c ON c.conta_id = k.conta_id \
          WHERE k.concessao_id = ?1",
    )
    .bind(&concessao_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let Some((conta_id, beneficiario, dono, revogada_em, provedor)) = row else {
        return Err(concessao_nao_encontrada());
    };
    let motivo = if ctx.pessoa == dono {
        "dono"
    } else if ctx.pessoa == beneficiario {
        "beneficiario"
    } else if ctx.admin {
        if ctx.escopo_aparelho.as_deref().is_some_and(|e| e != "admin") {
            return Err(ErroApi::proibido(
                "Revogar compartilhamento de outra pessoa exige aparelho admin.",
            ));
        }
        "administrador"
    } else {
        return Err(concessao_nao_encontrada());
    };
    if revogada_em.is_some() {
        return Ok(json_resp(
            StatusCode::OK,
            json!({ "ok": true, "concessao_id": concessao_id, "ja_revogada": true, "sessoes_encerradas": 0 }),
        ));
    }
    let agora = util::agora_unix();
    let upd = sqlx::query(
        "UPDATE agentes_contas_concessoes \
            SET revogada_em = ?1, revogada_por = ?2, motivo_revogacao = ?3 \
          WHERE concessao_id = ?4 AND revogada_em IS NULL",
    )
    .bind(agora)
    .bind(&ctx.pessoa)
    .bind(motivo)
    .bind(&concessao_id)
    .execute(pool)
    .await
    .map_err(|e| traduzir_erro_sql(&e))?;
    let revogou = upd.rows_affected() == 1;
    if revogou {
        auditar_agentes(
            &srv,
            &ctx.pessoa,
            "pessoa",
            "concessao_revogada",
            &conta_id,
            &provedor,
            "",
            "",
            "ok",
            "",
            motivo,
        )
        .await;
    }
    // F6 + F8: cancela imediatamente qualquer repasse em fluxo da concessão e encerra as sessões.
    srv.repasse.cancelar_da_concessao(&concessao_id);
    let encerradas = encerrar_sessoes_sem_alcance(&srv, &beneficiario, &conta_id).await;
    marcar_tratada(&concessao_id);
    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "concessao_id": concessao_id,
            "ja_revogada": !revogou,
            "sessoes_encerradas": encerradas,
        }),
    ))
}

/// Prazo de cada comando ao nó ao encerrar uma sessão que perdeu o alcance: a revogação tem que
/// derrubar o turno em poucos segundos com o nó conectado (desenho 2.5).
const PRAZO_ENCERRAR_S: u64 = 5;

/// Janela em que a varredura ainda procura sessões de concessões revogadas (depois de um
/// reinício, por exemplo). Repetir `sessao.fechar` numa sessão já fechada não faz mal.
const JANELA_VARREDURA_S: i64 = 86_400;

/// Concessões revogadas cujas sessões este processo já encerrou (a varredura não repete). Um
/// processo serve um banco só; a varredura poda o que não está mais na janela.
fn tratadas() -> &'static std::sync::Mutex<std::collections::HashSet<String>> {
    static T: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    T.get_or_init(Default::default)
}

fn marcar_tratada(concessao_id: &str) {
    crate::travar(tratadas()).insert(concessao_id.to_owned());
}

/// Encerra as sessões de `pessoa` que rodavam em `conta_id` e perderam o alcance (F6): o turno
/// em curso é parado, a sessão fechada no nó, as esperas por limite canceladas e as credenciais
/// de ferramenta da sessão revogadas. A limpeza do banco (`trg_ag_alcance_limpa`) já tirou a conta
/// da conversa (`conta_id` nulo, `conta_anterior` com a conta); sem filtro de horário de propósito:
/// conversa que perdeu esta conta não tem por que seguir aberta, e repetir `sessao.fechar` numa
/// sessão já fechada não faz mal. Devolve quantas sessões o nó confirmou fechadas.
pub async fn encerrar_sessoes_sem_alcance(srv: &Arc<Srv>, pessoa: &str, conta_id: &str) -> u64 {
    let sessoes: Vec<(String, String)> = match sqlx::query_as(
        "SELECT sessao_id, no_id FROM agentes_contas_conversas \
          WHERE pessoa = ?1 \
            AND ((conta_id IS NULL AND conta_anterior = ?2) \
              OR (conta_id = ?2 AND NOT EXISTS (SELECT 1 FROM agentes_contas_alcance v \
                                                 WHERE v.pessoa = ?1 AND v.conta_id = ?2)))",
    )
    .bind(pessoa)
    .bind(conta_id)
    .fetch_all(srv.banco.pool_nucleo())
    .await
    {
        Ok(v) => v,
        Err(e) => {
            util::registrar(&format!(
                "concessões: falha ao achar sessões a encerrar: {e}"
            ));
            return 0;
        }
    };
    let mut fechadas = 0;
    for (sessao_id, no_id) in sessoes {
        if encerrar_sessao_no_no(srv, &sessao_id, &no_id).await {
            fechadas += 1;
        }
    }
    fechadas
}

fn resposta_ok(r: &Result<crate::comandos::Resultado, ErroApi>) -> bool {
    matches!(r, Ok(crate::comandos::Resultado::Resposta(v)) if v["ok"] == true)
}

async fn encerrar_sessao_no_no(srv: &Arc<Srv>, sessao_id: &str, no_id: &str) -> bool {
    // F8: cancela imediatamente qualquer chamada de repasse em andamento desta sessão.
    srv.repasse.cancelar_da_sessao(sessao_id);
    // Mesma trava de `sessao.enviar`/`sessao.fechar`/troca de conta: nenhum turno novo entra
    // entre o parar e o fechar.
    let _trava = srv.agentes.trava_sessao(sessao_id).lock_owned().await;
    let _ = crate::agentes_limites::cancelar_esperas_da_sessao(srv, sessao_id).await;
    let prazo = std::time::Duration::from_secs(srv.cfg.prazo_comando_s.clamp(1, PRAZO_ENCERRAR_S));
    let mut fechou = false;
    if srv.conectado(no_id) {
        let r_parar = crate::agentes_contas::encaminhar_no(
            srv,
            no_id,
            "sessao.parar",
            json!({ "sessao": sessao_id }),
            prazo,
        )
        .await;
        let r_fechar = crate::agentes_contas::encaminhar_no(
            srv,
            no_id,
            "sessao.fechar",
            json!({ "sessao": sessao_id }),
            prazo,
        )
        .await;
        fechou = resposta_ok(&r_fechar);
        if !fechou {
            util::registrar(&format!(
                "concessões: sessão {sessao_id} no nó {no_id} não confirmou o fechamento (parar: {}, fechar: {})",
                resposta_ok(&r_parar),
                fechou
            ));
        }
    }
    // Credenciais de ferramenta da sessão caem mesmo com o nó desconectado (S-28).
    let (no_rev, s_rev) = (no_id.to_owned(), sessao_id.to_owned());
    crate::ferramentas::revogar(srv, "concessao.revogada", move |c| {
        c.no == no_rev && c.sessao == s_rev
    });
    fechou
}

/// Varredura das concessões (chamada pelo agendador de esperas): vence as de prazo passado
/// (`motivo_revogacao = 'prazo'`, auditada como `concessao_expirada`) e encerra as sessões de toda
/// concessão revogada que este processo ainda não tratou, inclusive as revogadas pelo próprio
/// banco (pessoa suspensa ou rebaixada, conta em remoção). Devolve quantas venceram.
pub async fn varrer_concessoes(srv: &Arc<Srv>) -> u64 {
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    let vencidas: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT k.concessao_id, k.conta_id, k.pessoa, c.provedor \
           FROM agentes_contas_concessoes k JOIN agentes_contas c ON c.conta_id = k.conta_id \
          WHERE k.revogada_em IS NULL AND k.expira_em IS NOT NULL AND k.expira_em <= ?1",
    )
    .bind(agora)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let mut venceram = 0;
    for (concessao_id, conta_id, _pessoa, provedor) in vencidas {
        let r = sqlx::query(
            "UPDATE agentes_contas_concessoes \
                SET revogada_em = ?1, revogada_por = 'sistema', motivo_revogacao = 'prazo' \
              WHERE concessao_id = ?2 AND revogada_em IS NULL",
        )
        .bind(agora)
        .bind(&concessao_id)
        .execute(pool)
        .await;
        if matches!(r, Ok(ref x) if x.rows_affected() == 1) {
            venceram += 1;
            auditar_agentes(
                srv,
                "sistema",
                "sistema",
                "concessao_expirada",
                &conta_id,
                &provedor,
                "",
                "",
                "ok",
                "",
                "prazo",
            )
            .await;
        }
    }

    let revogadas: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT concessao_id, conta_id, pessoa FROM agentes_contas_concessoes \
          WHERE revogada_em IS NOT NULL AND revogada_em >= ?1",
    )
    .bind(agora - JANELA_VARREDURA_S)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    {
        let vivas: std::collections::HashSet<&str> =
            revogadas.iter().map(|r| r.0.as_str()).collect();
        crate::travar(tratadas()).retain(|id| vivas.contains(id.as_str()));
    }
    for (concessao_id, conta_id, pessoa) in revogadas {
        if crate::travar(tratadas()).contains(&concessao_id) {
            continue;
        }
        srv.repasse.cancelar_da_concessao(&concessao_id);
        encerrar_sessoes_sem_alcance(srv, &pessoa, &conta_id).await;
        marcar_tratada(&concessao_id);
    }
    venceram
}

/// Em quantos segundos a varredura volta a ter trabalho: já, se há revogação ainda não tratada
/// (feita pelo banco); até 30 s (ou o prazo mais próximo) se há concessão viva, porque a pessoa
/// pode ser suspensa a qualquer momento; 300 s se não há nenhuma.
pub async fn segundos_ate_a_proxima_varredura(pool: &SqlitePool, agora: i64) -> u64 {
    let revogadas: Vec<String> = sqlx::query_scalar(
        "SELECT concessao_id FROM agentes_contas_concessoes \
          WHERE revogada_em IS NOT NULL AND revogada_em >= ?1",
    )
    .bind(agora - JANELA_VARREDURA_S)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    {
        let t = crate::travar(tratadas());
        if revogadas.iter().any(|id| !t.contains(id)) {
            return 1;
        }
    }
    let viva: Option<(i64, Option<i64>)> = sqlx::query_as(
        "SELECT COUNT(*), MIN(expira_em) FROM agentes_contas_concessoes WHERE revogada_em IS NULL",
    )
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    match viva {
        Some((n, prazo)) if n > 0 => prazo
            .map(|ts| ts.saturating_sub(agora).clamp(1, 30) as u64)
            .unwrap_or(30),
        _ => 300,
    }
}

// =========================================================================
// Teto diário por pessoa e consumo por pessoa (F7)
// =========================================================================

/// Maior teto de turnos por dia aceito (o mesmo CHECK de `agentes_contas_tetos_pessoa`).
const TETO_TURNOS_MAX: i64 = 1_000_000;

/// Quem pode definir teto e ver consumo por pessoa: o dono, na conta pessoal; um administrador
/// (com aparelho admin, para definir), na conta do time. Outra pessoa recebe 404 (sem oráculo).
fn pode_gerir_conta(
    conta: &ContaBase,
    ctx: &crate::agentes_contas::ContextoPessoa,
    mutacao: bool,
) -> Result<(), ErroApi> {
    match conta.escopo.as_str() {
        "pessoal" if conta.dono == ctx.pessoa => Ok(()),
        "pessoal" if ctx.admin && !mutacao => Ok(()),
        "time" if ctx.admin => {
            if mutacao && ctx.escopo_aparelho.as_deref().is_some_and(|e| e != "admin") {
                return Err(ErroApi::proibido(
                    "Definir teto numa conta do time exige aparelho admin.",
                ));
            }
            Ok(())
        }
        _ => Err(nao_encontrada()),
    }
}

fn teto_opcional(d: &Value, campo: &str, min: i64, max: i64) -> Result<Option<i64>, ErroApi> {
    match d.get(campo) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .filter(|n| (min..=max).contains(n))
            .map(Some)
            .ok_or_else(|| erro_campo_invalido(&format!("/{campo}"))),
    }
}

/// `PUT /api/v1/config/agentes/contas/{conta_id}/tetos-pessoa`: define (ou, com os dois tetos
/// nulos, tira) o teto diário de uma pessoa nesta conta. Corpo: `pessoa`, `teto_turnos_dia`,
/// `teto_custo_micros_dia`. O dono não se limita a si mesmo (conta pessoal).
pub async fn definir_teto_pessoa(
    State(srv): State<Arc<Srv>>,
    _h: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(conta_id): Path<String>,
    body: Bytes,
) -> R {
    let a = ident.ator()?;
    let d = ler_corpo_json(&body)?;
    validar_campos_permitidos(&d, &["pessoa", "teto_turnos_dia", "teto_custo_micros_dia"])?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, false, false).await?;
    let pool = srv.banco.pool_nucleo();
    let Some(conta) = carregar_conta(pool, &conta_id).await? else {
        return Err(nao_encontrada());
    };
    pode_gerir_conta(&conta, &ctx, true)?;
    let pessoa = d["pessoa"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .ok_or_else(|| erro_campo_invalido("/pessoa"))?;
    if conta.escopo == "pessoal" && pessoa == conta.dono {
        return Err(ErroApi::novo(
            422,
            "teto_pessoa.a_si_mesmo",
            "O dono da conta não tem teto nela.",
            false,
        ));
    }
    let existe: Option<i64> = sqlx::query_scalar("SELECT 1 FROM auth_contas WHERE pessoa = ?1")
        .bind(pessoa)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    if existe.is_none() {
        return Err(erro_campo_invalido("/pessoa"));
    }
    let turnos = teto_opcional(&d, "teto_turnos_dia", 1, TETO_TURNOS_MAX)?;
    let custo = teto_opcional(&d, "teto_custo_micros_dia", 1, i64::MAX)?;
    let agora = util::agora_unix();
    let r = if turnos.is_none() && custo.is_none() {
        sqlx::query("DELETE FROM agentes_contas_tetos_pessoa WHERE conta_id = ?1 AND pessoa = ?2")
            .bind(&conta_id)
            .bind(pessoa)
            .execute(pool)
            .await
    } else {
        sqlx::query(
            "INSERT INTO agentes_contas_tetos_pessoa \
             (conta_id, pessoa, teto_turnos_dia, teto_custo_micros_dia, definido_por, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
             ON CONFLICT(conta_id, pessoa) DO UPDATE SET \
                teto_turnos_dia = excluded.teto_turnos_dia, \
                teto_custo_micros_dia = excluded.teto_custo_micros_dia, \
                definido_por = excluded.definido_por, \
                atualizado_em = excluded.atualizado_em",
        )
        .bind(&conta_id)
        .bind(pessoa)
        .bind(turnos)
        .bind(custo)
        .bind(&ctx.pessoa)
        .bind(agora)
        .execute(pool)
        .await
    };
    r.map_err(|e| traduzir_erro_sql(&e))?;
    auditar_agentes(
        &srv,
        &ctx.pessoa,
        "pessoa",
        "teto_pessoa_definido",
        &conta_id,
        &conta.provedor,
        "",
        "",
        "ok",
        "",
        &format!(
            "pessoa={pessoa} turnos={} custo_micros={}",
            turnos.map_or("-".to_owned(), |n| n.to_string()),
            custo.map_or("-".to_owned(), |n| n.to_string()),
        ),
    )
    .await;
    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "conta_id": conta_id,
            "pessoa": pessoa,
            "teto_turnos_dia": turnos,
            "teto_custo_micros_dia": custo,
        }),
    ))
}

fn dia_valido(s: &str) -> bool {
    s.len() == 10
        && s.bytes().enumerate().all(|(i, b)| {
            if i == 4 || i == 7 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
}

/// `GET /api/v1/config/agentes/contas/{conta_id}/consumo-pessoas?dia=AAAA-MM-DD`: consumo do dia
/// (UTC; hoje se omitido) por pessoa nesta conta, com o teto de cada uma. Dono ou administrador.
pub async fn consumo_por_pessoa(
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
    let Some(conta) = carregar_conta(pool, &conta_id).await? else {
        return Err(nao_encontrada());
    };
    pode_gerir_conta(&conta, &ctx, false)?;
    let mut dia = crate::agentes_contas::dia_utc_de_unix(util::agora_unix());
    for par in uri
        .query()
        .unwrap_or("")
        .split('&')
        .filter(|p| !p.is_empty())
    {
        match par.split_once('=') {
            Some(("dia", v)) if dia_valido(v) => dia = v.to_owned(),
            _ => return Err(erro_campo_invalido("?dia")),
        }
    }
    let consumo: Vec<(String, String, i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT d.pessoa, COALESCE(p.nome, ''), SUM(d.turnos), SUM(d.custo_micros), \
                SUM(d.tokens_entrada), SUM(d.tokens_saida) \
           FROM agentes_consumo_diario d LEFT JOIN auth_contas p ON p.pessoa = d.pessoa \
          WHERE d.conta_id = ?1 AND d.dia = ?2 \
          GROUP BY d.pessoa ORDER BY d.pessoa",
    )
    .bind(&conta_id)
    .bind(&dia)
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let tetos: Vec<(String, String, Option<i64>, Option<i64>)> = sqlx::query_as(
        "SELECT t.pessoa, COALESCE(p.nome, ''), t.teto_turnos_dia, t.teto_custo_micros_dia \
           FROM agentes_contas_tetos_pessoa t LEFT JOIN auth_contas p ON p.pessoa = t.pessoa \
          WHERE t.conta_id = ?1 ORDER BY t.pessoa",
    )
    .bind(&conta_id)
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let mut pessoas: std::collections::BTreeMap<String, Value> = Default::default();
    for (pessoa, nome, turnos, custo, ent, sai) in consumo {
        pessoas.insert(
            pessoa.clone(),
            json!({
                "pessoa": pessoa, "nome": nome, "turnos": turnos, "custo_micros": custo,
                "tokens_entrada": ent, "tokens_saida": sai,
                "teto_turnos_dia": null, "teto_custo_micros_dia": null,
            }),
        );
    }
    for (pessoa, nome, t_turnos, t_custo) in tetos {
        let e = pessoas.entry(pessoa.clone()).or_insert_with(|| {
            json!({
                "pessoa": pessoa, "nome": nome, "turnos": 0, "custo_micros": 0,
                "tokens_entrada": 0, "tokens_saida": 0,
            })
        });
        e["teto_turnos_dia"] = json!(t_turnos);
        e["teto_custo_micros_dia"] = json!(t_custo);
    }
    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "conta_id": conta_id,
            "dia": dia,
            "pessoas": pessoas.into_values().collect::<Vec<_>>(),
        }),
    ))
}

/// Confere se uma conta compartilhada com `pessoa` possui restrição de área (`area_id`) e se a
/// sessão em abertura ou troca pertence a essa área (F8, §2.9).
pub async fn verificar_area_concessao(
    srv: &Srv,
    pessoa: &str,
    conta_id: &str,
    area_sessao: &str,
) -> Result<(), ErroApi> {
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    let conc_area: Option<Option<String>> = sqlx::query_scalar(
        "SELECT k.area_id \
           FROM agentes_contas_concessoes k \
           JOIN agentes_contas c ON c.conta_id = k.conta_id \
          WHERE k.conta_id = ?1 AND k.pessoa = ?2 \
            AND c.escopo_conta = 'pessoal' AND COALESCE(c.dono_pessoa, '') != ?2 \
            AND k.revogada_em IS NULL \
            AND (k.expira_em IS NULL OR k.expira_em > ?3)",
    )
    .bind(conta_id)
    .bind(pessoa)
    .bind(agora)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    if let Some(Some(area_exigida)) = conc_area
        && area_exigida != area_sessao
    {
        return Err(ErroApi::novo(
            403,
            "conta.sem_alcance",
            "Este compartilhamento de conta vale apenas para outra área.",
            false,
        ));
    }
    Ok(())
}

/// Recusa o turno (ou a abertura) de `pessoa` em `conta_id` quando o teto diário dela nesta conta
/// já foi atingido: `429 conta.teto_pessoa_atingido`, auditado. As outras pessoas da conta seguem.
pub async fn verificar_teto_pessoa(srv: &Srv, pessoa: &str, conta_id: &str) -> Result<(), ErroApi> {
    let pool = srv.banco.pool_nucleo();
    let teto: Option<(Option<i64>, Option<i64>, String)> = sqlx::query_as(
        "SELECT t.teto_turnos_dia, t.teto_custo_micros_dia, c.provedor \
           FROM agentes_contas_tetos_pessoa t JOIN agentes_contas c ON c.conta_id = t.conta_id \
          WHERE t.conta_id = ?1 AND t.pessoa = ?2",
    )
    .bind(conta_id)
    .bind(pessoa)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let Some((teto_turnos, teto_custo, provedor)) = teto else {
        return Ok(());
    };
    let dia = crate::agentes_contas::dia_utc_de_unix(util::agora_unix());
    let (turnos, custo): (i64, i64) = sqlx::query_as(
        "SELECT COALESCE(SUM(turnos), 0), COALESCE(SUM(custo_micros), 0) \
           FROM agentes_consumo_diario WHERE dia = ?1 AND pessoa = ?2 AND conta_id = ?3",
    )
    .bind(&dia)
    .bind(pessoa)
    .bind(conta_id)
    .fetch_one(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let atingiu =
        teto_turnos.is_some_and(|t| turnos >= t) || teto_custo.is_some_and(|t| custo >= t);
    if !atingiu {
        return Ok(());
    }
    auditar_agentes(
        srv,
        pessoa,
        "pessoa",
        "teto_pessoa_atingido",
        conta_id,
        &provedor,
        "",
        "",
        "negado",
        "conta.teto_pessoa_atingido",
        &format!("dia={dia} turnos={turnos} custo_micros={custo}"),
    )
    .await;
    Err(erro_com_detalhes(
        429,
        "conta.teto_pessoa_atingido",
        "Você atingiu o limite diário de uso desta conta. Ele volta amanhã (UTC) ou quando quem gere a conta mudar o limite.",
        false,
        json!({
            "conta_id": conta_id,
            "dia": dia,
            "turnos": turnos,
            "teto_turnos_dia": teto_turnos,
            "custo_micros": custo,
            "teto_custo_micros_dia": teto_custo,
        }),
    ))
}

/// [`verificar_teto_pessoa`] para a sessão: a conta é a que a conversa usa agora.
pub async fn verificar_teto_pessoa_da_sessao(srv: &Srv, sessao_id: &str) -> Result<(), ErroApi> {
    let conversa: Option<(String, String)> = sqlx::query_as(
        "SELECT pessoa, conta_id FROM agentes_contas_conversas \
          WHERE sessao_id = ?1 AND conta_id IS NOT NULL",
    )
    .bind(sessao_id)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;
    match conversa {
        Some((pessoa, conta_id)) => verificar_teto_pessoa(srv, &pessoa, &conta_id).await,
        None => Ok(()),
    }
}
