//! N3B Subir (W-61): "Sem entrega declarada" (`/api/v1/subir/sem-declaracao`) e política
//! "Como sobe" (`/api/v1/subir/politica`).
//!
//! Sem armazenamento novo:
//! - "Sem entrega declarada" usa a regra S07 (`nucleo_regras::fluxo::calcular_sem_declarar`)
//!   lida via `ServicoRegras::estado` (`aba = "subir"`), `ServicoSubida::pedir_declaracao` +
//!   `api::enviar_na_sessao` e `marcar_conversas_vistas`.
//! - "Como sobe" (`/api/v1/subir/politica`) lê e atualiza os campos da regra R09 na tabela
//!   `pessoas` via `ServicoRegras::tocar_pessoa` e `ServicoRegras::configurar`:
//!   `subida_auto` (`""` | `"sem-migracao"` | `"todas"`), `subida_auto_em`, `subida_auto_fora`,
//!   `revisao_auto` (`""` | `"migracao"` | `"risco"`) e `subida_release`.
//!
//! - `GET /api/v1/subir/sem-declaracao[?area=]`: `200 { ok, area, itens: [{ conversa_id,
//!   titulo, pedido, fase, ramos, em, pedida_em }] }`, só conversas da própria pessoa.
//! - `POST /api/v1/subir/sem-declaracao/{conversa}/pedir`: manda o pedido de declaração à
//!   conversa e não sobe nada. `200 { ok, conversa_id, entrega: "aceita" | "pendente" }`.
//!   Se a entrega à sessão falhar, a marca deste pedido volta (`declaracao_voltou_da_marca`,
//!   só se `declarar_em` ainda for a dela) e o erro do envio
//!   sai como veio; sessão que não é da casca dá `409 subir.conversa_sem_sessao`. Repetir em
//!   menos de 60 s dá `409` do caderno. Com `Idempotency-Key`, a repetição devolve a resposta
//!   guardada; a entrega à sessão leva a sua própria chave (`pedir-declaracao-<id>-<em>`).
//!   `entrega = "pendente"` quando o nó recebeu e ainda não respondeu (`202` do envio).
//! - `DELETE /api/v1/subir/sem-declaracao/{conversa}`: `200 { ok, conversa_id }`; conversa
//!   que não é da pessoa dá `404 subir.conversa_nao_encontrada`. Dispensar marca a conversa
//!   vista (`visto_em = agora`): por isso ela sai também do "Por ti" e do "conferir" até haver
//!   atividade nova, e não há desfazer dedicado.
//! - `GET /api/v1/subir/politica`: `200 { ok, modo_automatico, subida_auto_em, sem_janela,
//!   revisao_cruzada, agente_release, fiscal, agente_release_editavel, fiscal_editavel,
//!   pode_editar, etag }`.
//! - `PUT /api/v1/subir/politica`: exige `X-Nucleo-Acao: 1`, pessoa administradora com tela com
//!   login (`pode_editar`), valida `etag_base` (`409 conflito.versao` em divergência), grava via
//!   `ServicoRegras::configurar` preservando `subida_auto_em` entre modos ligados (R09) e emite
//!   aviso de área (`orq.atualizado`).
//!
//! Mutações: `X-Nucleo-Acao: 1`, pessoa com tela com login (aparelho `leitura` não muda) e
//! escrita/permissão adequada (C-B2). Cada mutação avisa a área (`orq.atualizado`).

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use nucleo_regras::regras::{EntradaConfig, LinhaPessoa, OpcoesEstado};
use serde::Deserialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;

use crate::Srv;
use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::banco::CONTAS;
use crate::i2_comum::{
    agora_ms, chave_idempotencia, com_idempotencia, exigir_acao, exigir_humano, json_corpo,
};
use crate::nucleo::rotas_api::{ObjetoOrq, area_do_objeto, resolver_area_orq};
use crate::nucleo::{ChamadorOrq, EstadoOrq, recusa_para_erro};
use crate::seguranca::{Credencial, Identidade};

const TETO_CORPO_POLITICA: usize = 8 * 1024;
const MAX_ETAG_BASE: usize = 128;
/// O motor de diagnóstico do Fiscal de subidas (`ServicoFiscalSubidas`) roda acoplado ao núcleo
/// do servidor e não tem chave editável por pessoa em `pessoas`.
const FISCAL_ATIVO_SERVIDOR: bool = true;

/// Rotas `/api/v1` desta fatia (método, caminho), na mesma ordem do bloco de `api_v1::ROTAS`.
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/subir/sem-declaracao"),
    ("POST", "/api/v1/subir/sem-declaracao/{conversa}/pedir"),
    ("DELETE", "/api/v1/subir/sem-declaracao/{conversa}"),
    ("GET", "/api/v1/subir/politica"),
    ("PUT", "/api/v1/subir/politica"),
];

/// Nenhuma rota desta fatia dispensa login.
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[];

/// Sub-roteador da fatia, juntado em `api_v1::rotas()`.
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/subir/sem-declaracao", get(listar))
        .route("/api/v1/subir/sem-declaracao/{conversa}/pedir", post(pedir))
        .route("/api/v1/subir/sem-declaracao/{conversa}", delete(dispensar))
        .route(
            "/api/v1/subir/politica",
            get(obter_politica).put(atualizar_politica),
        )
}

type Res = Result<Response, ErroApi>;

/// Pessoa autenticada, reconciliada com a identidade do domínio N2 (C-B1), no formato que o
/// caderno de subidas espera; o mesmo critério de `c6_agenda::quem_humano` para o escopo de
/// aparelho (`C3-08`): aparelho `leitura` não conta como tela com login.
struct Quem {
    ator: Ator,
    ch: ChamadorOrq,
    st: EstadoOrq,
}

fn quem_humano(srv: &Arc<Srv>, ident: &Identidade, cred: &Credencial) -> Result<Quem, ErroApi> {
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    let idt = nucleo
        .areas_srv
        .resolver_identidade_sync(&ator.pessoa)
        .map_err(recusa_para_erro)?;
    let aparelho = cred.escopo_aparelho.as_deref();
    let ch = ChamadorOrq {
        pessoa_casca: ator.pessoa.clone(),
        email: idt.email,
        nome: ator.nome.clone(),
        usuario: idt.usuario,
        papel: ator.papel,
        eh_admin: ator.admin() && matches!(aparelho, None | Some("admin")),
        eh_ponte: false,
        tela_com_login: matches!(aparelho, None | Some("operacao" | "admin")),
        via: "tela".to_owned(),
    };
    let st = EstadoOrq {
        srv: Arc::clone(srv),
        nucleo: Arc::clone(nucleo),
    };
    Ok(Quem { ator, ch, st })
}

/// `{conversa}`: id numérico positivo (`conversas.id`), conferido antes do banco.
fn id_conversa(bruto: &str) -> Result<i64, ErroApi> {
    let t = bruto.trim();
    let ok = !t.is_empty() && t.len() <= 18 && t.bytes().all(|b| b.is_ascii_digit());
    match t.parse::<i64>() {
        Ok(n) if ok && n > 0 => Ok(n),
        _ => Err(ErroApi::invalido("Identificador de conversa inválido.")),
    }
}

fn conversa_nao_encontrada() -> ErroApi {
    ErroApi::novo(
        404,
        "subir.conversa_nao_encontrada",
        "Essa conversa não está mais ao alcance.",
        false,
    )
}

/// Área da conversa, com escrita autorizada nela (C-B2). Conversa que não é da pessoa: `404`,
/// sem dizer se existe.
async fn area_com_escrita(quem: &Quem, id: i64) -> Result<String, ErroApi> {
    let area = area_do_objeto(&quem.st, &quem.ch, ObjetoOrq::Conversa, id)
        .await?
        .ok_or_else(conversa_nao_encontrada)?;
    resolver_area_orq(&quem.st, &quem.ch, Some(&area), true).await?;
    Ok(area)
}

fn resposta(status: StatusCode, corpo: Value) -> Response {
    (status, axum::Json(corpo)).into_response()
}

// ------------------------------------------------------------ GET

async fn listar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Query(q): Query<HashMap<String, String>>,
) -> Res {
    let quem = quem_humano(&srv, &ident, &cred)?;
    let pedida = q.get("area").map(|s| s.trim()).filter(|s| !s.is_empty());
    let area = resolver_area_orq(&quem.st, &quem.ch, pedida, false).await?;
    let op = OpcoesEstado {
        area_pedida: Some(area.id.clone()),
        aba: "subir".to_owned(),
        busca: None,
        envios_subida: HashMap::new(),
        area_autorizada: true,
        ..Default::default()
    };
    let regras = quem
        .st
        .nucleo
        .regras_vivas()
        .await
        .map_err(recusa_para_erro)?;
    let est = regras
        .estado(&quem.ch.como_pessoa_agenda(), &op, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    let itens: Vec<Value> = est
        .conversas
        .iter()
        .filter(|c| c.minha)
        .filter_map(|c| {
            let sd = c.sem_declarar.as_ref()?;
            let titulo = if c.titulo.trim().is_empty() {
                format!("Conversa #{}", c.id)
            } else {
                c.titulo.clone()
            };
            Some(json!({
                "conversa_id": c.id,
                "titulo": titulo,
                "pedido": sd.texto,
                "fase": sd.fase,
                "ramos": sd.ramos,
                "em": sd.em,
                "pedida_em": sd.pedida_em,
            }))
        })
        .collect();
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "area": est.area, "itens": itens }),
    ))
}

// ------------------------------------------------------------ POST pedir

async fn pedir(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(conversa): Path<String>,
    headers: HeaderMap,
) -> Res {
    exigir_acao(&headers)?;
    let chave = chave_idempotencia(&headers)?;
    let quem = quem_humano(&srv, &ident, &cred)?;
    let id = id_conversa(&conversa)?;
    match chave {
        Some(k) => {
            let rota = format!("/api/v1/subir/sem-declaracao/{id}/pedir");
            let resumo = crate::util::sha256_hex(format!("pedir-declaracao\0{id}").as_bytes());
            let (srv_r, quem_r) = (&srv, &quem);
            com_idempotencia(
                &srv,
                &quem.ator.pessoa,
                "POST",
                &rota,
                &k,
                &resumo,
                || async move { pedir_agora(srv_r, quem_r, id).await },
            )
            .await
        }
        None => pedir_agora(&srv, &quem, id).await,
    }
}

async fn pedir_agora(srv: &Arc<Srv>, quem: &Quem, id: i64) -> Res {
    if !quem.ch.tela_com_login {
        return Err(ErroApi::proibido(
            "Pedir a declaração exige a tela com login da pessoa.",
        ));
    }
    let area = area_com_escrita(quem, id).await?;
    let n = &quem.st.nucleo;
    let p = quem.ch.como_pessoa_agenda();
    let t = agora_ms();
    // CAS de `declarar_em = t` (cooldown de 60 s), trilha e registro do envio, no caderno.
    // Limitação: se o processo cair entre este CAS e o envio abaixo, a marca fica sem texto
    // entregue; novo pedido só passa depois do cooldown (até 60 s), sem reparo automático.
    let ordem = n
        .subida
        .pedir_declaracao(&p, id, t)
        .await
        .map_err(recusa_para_erro)?;
    if !crate::util::id_valido(&ordem.sessao) {
        let _ = n
            .subida
            .declaracao_voltou_da_marca(&p, id, t, agora_ms())
            .await;
        return Err(sem_sessao());
    }
    let mut cab = HeaderMap::new();
    // Chave da entrega: a mesma marcação (`declarar_em = t`) nunca chega duas vezes à conversa.
    if let Ok(v) = HeaderValue::from_str(&format!("pedir-declaracao-{id}-{t}")) {
        cab.insert("idempotency-key", v);
    }
    let corpo = json!({ "texto": ordem.texto });
    let entrega =
        match crate::api::enviar_na_sessao(srv, &quem.ator, &ordem.sessao, &corpo, &cab).await {
            Ok(_) => "aceita",
            // O nó recebeu e ainda não respondeu: o pedido segue marcado e chega quando ele responder.
            Err(r) if r.status() == StatusCode::ACCEPTED => "pendente",
            Err(r) => {
                let _ = n
                    .subida
                    .declaracao_voltou_da_marca(&p, id, t, agora_ms())
                    .await;
                if r.status() == StatusCode::NOT_FOUND {
                    return Err(sem_sessao());
                }
                return Ok(*r);
            }
        };
    n.emitir_aviso_orq(
        "subir.declaracao_pedida",
        &area,
        Some(quem.ch.email.clone()),
        json!({ "conversa_id": id }),
    );
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "conversa_id": id, "entrega": entrega }),
    ))
}

fn sem_sessao() -> ErroApi {
    ErroApi::novo(
        409,
        "subir.conversa_sem_sessao",
        "Essa conversa não tem sessão aberta neste servidor; o pedido não foi mandado.",
        false,
    )
}

// ------------------------------------------------------------ DELETE

/// Dispensa a conversa da lista marcando-a vista (`marcar_conversas_vistas`, `visto_em =
/// agora`). Efeito além da Subir: a conversa sai também do "Por ti" e do "conferir" até haver
/// atividade nova; não há desfazer dedicado.
async fn dispensar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(conversa): Path<String>,
    headers: HeaderMap,
) -> Res {
    exigir_acao(&headers)?;
    chave_idempotencia(&headers)?;
    let quem = quem_humano(&srv, &ident, &cred)?;
    let id = id_conversa(&conversa)?;
    if !quem.ch.tela_com_login {
        return Err(ErroApi::proibido(
            "Dispensar exige a tela com login da pessoa.",
        ));
    }
    let area = area_com_escrita(&quem, id).await?;
    let regras = quem
        .st
        .nucleo
        .regras_vivas()
        .await
        .map_err(recusa_para_erro)?;
    let feitas = regras
        .marcar_conversas_vistas(&quem.ch.como_pessoa_agenda(), &[id], agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    if feitas == 0 {
        return Err(conversa_nao_encontrada());
    }
    quem.st.nucleo.emitir_aviso_orq(
        "subir.sem_declaracao_dispensada",
        &area,
        Some(quem.ch.email.clone()),
        json!({ "conversa_id": id }),
    );
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "conversa_id": id }),
    ))
}

// ------------------------------------------------------------ Política ("Como sobe")

fn trava_politica() -> &'static tokio::sync::Mutex<()> {
    static TRAVA: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    TRAVA.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn exigir_nao_so_apps(srv: &Srv, ator: &Ator) -> Result<(), ErroApi> {
    if ator.tem_escopo("so_apps") {
        return Err(ErroApi::proibido(
            "Contas com escopo somente apps não acessam a política de subida.",
        ));
    }
    if let Ok(Some(c)) = srv.banco.ler::<Value>(CONTAS, &ator.pessoa)
        && c.get("escopo_acesso").and_then(Value::as_str) == Some("so_apps")
    {
        return Err(ErroApi::proibido(
            "Contas com escopo somente apps não acessam a política de subida.",
        ));
    }
    Ok(())
}

fn modo_auto_para_api(dom: &str) -> &'static str {
    match dom.trim() {
        "sem-migracao" => "sem_migracao",
        "todas" => "com_migracao",
        _ => "desligada",
    }
}

fn modo_auto_para_dominio(raw: &str) -> Result<String, ErroApi> {
    match raw.trim() {
        "" | "desligada" => Ok(String::new()),
        "sem_migracao" | "sem-migracao" => Ok("sem-migracao".to_owned()),
        "com_migracao" | "com-migracao" | "todas" => Ok("todas".to_owned()),
        _ => Err(ErroApi::novo(
            400,
            "contrato.campo_invalido",
            "Valor inválido para modo_automatico (use desligada, sem_migracao ou com_migracao).",
            false,
        )),
    }
}

fn revisao_para_api(dom: &str) -> &'static str {
    match dom.trim() {
        "" => "nunca",
        "risco" => "risco_medio_alto",
        _ => "com_migracao",
    }
}

fn revisao_para_dominio(raw: &str) -> Result<String, ErroApi> {
    match raw.trim() {
        "" | "nunca" => Ok(String::new()),
        "com_migracao" | "com-migracao" | "migracao" => Ok("migracao".to_owned()),
        "risco_medio_alto" | "risco" => Ok("risco".to_owned()),
        _ => Err(ErroApi::novo(
            400,
            "contrato.campo_invalido",
            "Valor inválido para revisao_cruzada (use nunca, com_migracao ou risco_medio_alto).",
            false,
        )),
    }
}

fn etag_politica(pes: &LinhaPessoa, fiscal: bool) -> String {
    let base = format!(
        "v1|{}|{}|{}|{}|{}|{}",
        pes.subida_auto,
        pes.subida_auto_em
            .map_or_else(|| "none".to_owned(), |v| v.to_string()),
        if pes.subida_auto_fora { 1 } else { 0 },
        pes.revisao_auto,
        if pes.subida_release { 1 } else { 0 },
        if fiscal { 1 } else { 0 },
    );
    let h = crate::util::sha256_hex(base.as_bytes());
    format!("sp_{}", &h[..20])
}

fn etag_igual(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn pode_editar_politica(ch: &ChamadorOrq) -> bool {
    ch.tela_com_login && ch.eh_admin
}

fn json_politica(pes: &LinhaPessoa, pode_editar: bool) -> Value {
    let fiscal = FISCAL_ATIVO_SERVIDOR;
    json!({
        "ok": true,
        "modo_automatico": modo_auto_para_api(&pes.subida_auto),
        "subida_auto_em": pes.subida_auto_em,
        "sem_janela": pes.subida_auto_fora,
        "revisao_cruzada": revisao_para_api(&pes.revisao_auto),
        "agente_release": pes.subida_release,
        "fiscal": fiscal,
        "agente_release_editavel": true,
        "fiscal_editavel": false,
        "pode_editar": pode_editar,
        "etag": etag_politica(pes, fiscal),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPutPolitica {
    #[serde(default)]
    modo_automatico: Option<String>,
    #[serde(default)]
    sem_janela: Option<bool>,
    #[serde(default)]
    revisao_cruzada: Option<String>,
    #[serde(default)]
    agente_release: Option<bool>,
    #[serde(default)]
    fiscal: Option<bool>,
    #[serde(default)]
    etag_base: Option<String>,
}

async fn obter_politica(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Res {
    let quem = quem_humano(&srv, &ident, &cred)?;
    exigir_nao_so_apps(&srv, &quem.ator)?;
    let regras = quem
        .st
        .nucleo
        .regras_vivas()
        .await
        .map_err(recusa_para_erro)?;
    let pes = regras
        .tocar_pessoa(&quem.ch.como_pessoa_agenda(), agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    Ok(resposta(
        StatusCode::OK,
        json_politica(&pes, pode_editar_politica(&quem.ch)),
    ))
}

async fn atualizar_politica(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Res {
    exigir_acao(&headers)?;
    let chave = chave_idempotencia(&headers)?;
    let quem = quem_humano(&srv, &ident, &cred)?;
    exigir_nao_so_apps(&srv, &quem.ator)?;
    if corpo.len() > TETO_CORPO_POLITICA {
        return Err(ErroApi::novo(
            413,
            "contrato.corpo_grande",
            "Corpo acima do limite permitido.",
            false,
        ));
    }
    if !quem.ch.tela_com_login {
        return Err(ErroApi::proibido(
            "Alterar a política de subida exige a tela com login da pessoa.",
        ));
    }
    if !quem.ch.eh_admin {
        return Err(ErroApi::proibido(
            "Alterar a política de subida exige papel de administrador.",
        ));
    }
    let req: CorpoPutPolitica = json_corpo(&corpo)?;
    match chave {
        Some(k) => {
            let resumo = crate::util::sha256_hex(&corpo);
            let quem_r = &quem;
            com_idempotencia(
                &srv,
                &quem.ator.pessoa,
                "PUT",
                "/api/v1/subir/politica",
                &k,
                &resumo,
                || async move { aplicar_politica(quem_r, req).await },
            )
            .await
        }
        None => aplicar_politica(&quem, req).await,
    }
}

async fn aplicar_politica(quem: &Quem, req: CorpoPutPolitica) -> Res {
    let subida_auto_dom = req
        .modo_automatico
        .as_deref()
        .map(modo_auto_para_dominio)
        .transpose()?;
    let revisao_dom = req
        .revisao_cruzada
        .as_deref()
        .map(revisao_para_dominio)
        .transpose()?;
    if let Some(f) = req.fiscal
        && f != FISCAL_ATIVO_SERVIDOR
    {
        return Err(ErroApi::novo(
            400,
            "contrato.campo_somente_leitura",
            "O fiscal de subidas é mantido pelo servidor e não pode ser alterado por esta rota.",
            false,
        ));
    }
    let etag_base = match req.etag_base.as_deref() {
        Some(raw) => {
            let t = raw.trim();
            if t.len() > MAX_ETAG_BASE {
                return Err(ErroApi::novo(
                    400,
                    "contrato.campo_invalido",
                    "etag_base inválido.",
                    false,
                ));
            }
            Some(t.to_owned())
        }
        None => None,
    };

    let regras = quem
        .st
        .nucleo
        .regras_vivas()
        .await
        .map_err(recusa_para_erro)?;
    let pessoa = quem.ch.como_pessoa_agenda();
    let agora = agora_ms();

    let salvo = {
        let _guarda = trava_politica().lock().await;
        let atual = regras
            .tocar_pessoa(&pessoa, agora)
            .await
            .map_err(recusa_para_erro)?;
        let etag_atual = etag_politica(&atual, FISCAL_ATIVO_SERVIDOR);
        if let Some(ref base) = etag_base
            && !etag_igual(base, &etag_atual)
        {
            return Err(ErroApi::novo(
                409,
                "conflito.versao",
                "A política de subida foi alterada antes desta gravação. Recarregue e tente de novo.",
                false,
            )
            .com_detalhes(json!({ "etag_atual": etag_atual })));
        }
        let ent = EntradaConfig {
            subida_auto: subida_auto_dom,
            subida_auto_fora: req.sem_janela,
            subida_release: req.agente_release,
            revisao_auto: revisao_dom,
            ..EntradaConfig::default()
        };
        regras
            .configurar(&pessoa, &ent, agora)
            .await
            .map_err(recusa_para_erro)?
    };

    let area_aviso = resolver_area_orq(&quem.st, &quem.ch, None, false)
        .await
        .map(|a| a.id)
        .unwrap_or_else(|_| quem.st.nucleo.area_casa.clone());
    quem.st.nucleo.emitir_aviso_orq(
        "subir.politica_atualizada",
        &area_aviso,
        Some(quem.ch.email.clone()),
        json!({
            "modo_automatico": modo_auto_para_api(&salvo.subida_auto),
            "subida_auto_em": salvo.subida_auto_em,
            "sem_janela": salvo.subida_auto_fora,
            "revisao_cruzada": revisao_para_api(&salvo.revisao_auto),
            "agente_release": salvo.subida_release,
        }),
    );

    Ok(resposta(
        StatusCode::OK,
        json_politica(&salvo, pode_editar_politica(&quem.ch)),
    ))
}

#[cfg(test)]
mod testes {
    use super::{
        id_conversa, modo_auto_para_api, modo_auto_para_dominio, revisao_para_api,
        revisao_para_dominio,
    };

    #[test]
    fn id_de_conversa_so_numerico_positivo() {
        assert_eq!(id_conversa("42").ok(), Some(42));
        for ruim in [
            "",
            "0",
            "-1",
            "abc",
            "1e3",
            " 7x",
            "+5",
            "9999999999999999999",
        ] {
            assert!(id_conversa(ruim).is_err(), "{ruim:?} devia ser recusado");
        }
    }

    #[test]
    fn mapeamento_politica_1_para_1_e_aliases() {
        assert_eq!(modo_auto_para_api(""), "desligada");
        assert_eq!(modo_auto_para_api("sem-migracao"), "sem_migracao");
        assert_eq!(modo_auto_para_api("todas"), "com_migracao");

        assert_eq!(
            modo_auto_para_dominio("desligada").ok(),
            Some(String::new())
        );
        assert_eq!(modo_auto_para_dominio("").ok(), Some(String::new()));
        assert_eq!(
            modo_auto_para_dominio("sem_migracao").ok(),
            Some("sem-migracao".to_owned())
        );
        assert_eq!(
            modo_auto_para_dominio("sem-migracao").ok(),
            Some("sem-migracao".to_owned())
        );
        assert_eq!(
            modo_auto_para_dominio("com_migracao").ok(),
            Some("todas".to_owned())
        );
        assert_eq!(
            modo_auto_para_dominio("todas").ok(),
            Some("todas".to_owned())
        );
        assert!(modo_auto_para_dominio("risco_baixo").is_err());

        assert_eq!(revisao_para_api(""), "nunca");
        assert_eq!(revisao_para_api("migracao"), "com_migracao");
        assert_eq!(revisao_para_api("risco"), "risco_medio_alto");

        assert_eq!(revisao_para_dominio("nunca").ok(), Some(String::new()));
        assert_eq!(revisao_para_dominio("").ok(), Some(String::new()));
        assert_eq!(
            revisao_para_dominio("com_migracao").ok(),
            Some("migracao".to_owned())
        );
        assert_eq!(
            revisao_para_dominio("migracao").ok(),
            Some("migracao".to_owned())
        );
        assert_eq!(
            revisao_para_dominio("risco_medio_alto").ok(),
            Some("risco".to_owned())
        );
        assert_eq!(revisao_para_dominio("risco").ok(), Some("risco".to_owned()));
        assert!(revisao_para_dominio("sempre").is_err());
    }
}
