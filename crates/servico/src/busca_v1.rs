//! N3B Busca geral (`GET /api/v1/busca`): busca unificada em conversas, tarefas, Drive,
//! Wiki, memórias e arquivos da área, respeitando isolamento por pessoa, nó e área.
//!
//! - Somente pessoa autenticada (`tipo_ator = pessoa`) fora do escopo `so_apps`.
//! - `?area=` opcional: quando informada, autoriza leitura da área (`403`/`404` sem oráculo)
//!   e restringe todas as fontes a essa área. Sem `?area=`, devolve apenas o que a pessoa já
//!   pode abrir nas áreas visíveis.
//! - `?q=` com menos de 2 caracteres devolve `200 { ok: true, resultados: [] }` (sem 400 na
//!   digitação da interface); acima de 200 caracteres devolve `400`.
//! - `?limite=` opcional (`1..=100`, padrão `40`).

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::Router;
use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use nucleo_arquivos_eventos::tarefas::AreaTarefa;
use nucleo_arquivos_eventos::texto::{cortar_chars, sem_acento_minusculo};
use nucleo_equipe::memorias::FiltroBuscaMemoria;
use nucleo_wiki::wiki::EntradaBuscarWiki;
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::Row;
use time::format_description::well_known::Rfc3339;

use crate::Srv;
use crate::api::{self, ErroApi};
use crate::areas::AreaRegistro;
use crate::autenticacao::Ator;
use crate::banco::{CONTAS, SESSOES};
use crate::i2_comum::agora_ms;
use crate::nucleo::rotas_api::resolver_area_orq;
use crate::nucleo::{ChamadorOrq, EstadoOrq, recusa_para_erro};
use crate::seguranca::{Credencial, Identidade};

const MIN_Q_CHARS: usize = 2;
const MAX_Q_CHARS: usize = 200;
const LIMITE_PADRAO: usize = 40;
const MAX_LIMITE: usize = 100;
const MAX_PROJETOS_WIKI: usize = 5;
const MAX_TITULO_CHARS: usize = 160;
const MAX_TRECHO_CHARS: usize = 220;
const BLOCO_IN_SQL: usize = 400;

/// Rotas `/api/v1` desta fatia (método, caminho), na mesma ordem do bloco de `api_v1::ROTAS`.
pub const ROTAS: &[(&str, &str)] = &[("GET", "/api/v1/busca")];

/// Nenhuma rota desta fatia dispensa login.
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[];

/// Sub-roteador da fatia, juntado em `api_v1::rotas()`.
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new().route("/api/v1/busca", get(buscar))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ItemBusca {
    pub tipo: &'static str,
    pub id: String,
    pub titulo: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trecho: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caminho: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quando: Option<i64>,
}

type Res = Result<Response, ErroApi>;

async fn exigir_nao_so_apps(srv: &Srv, ator: &Ator) -> Result<(), ErroApi> {
    if ator.tem_escopo("so_apps") {
        return Err(ErroApi::proibido(
            "Contas com escopo somente apps não acessam a busca geral.",
        ));
    }
    if let Ok(Some(c)) = srv.banco.ler::<Value>(CONTAS, &ator.pessoa)
        && c.get("escopo_acesso").and_then(Value::as_str) == Some("so_apps")
    {
        return Err(ErroApi::proibido(
            "Contas com escopo somente apps não acessam a busca geral.",
        ));
    }
    let pessoa_norm = ator.pessoa.trim().to_ascii_lowercase();
    if let Ok(Some(Some(escopo))) = sqlx::query_scalar::<_, Option<String>>(
        "SELECT escopo_acesso FROM auth_contas WHERE lower(pessoa) = ?1 OR lower(email) = ?1 LIMIT 1",
    )
    .bind(&pessoa_norm)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
        && escopo == "so_apps"
    {
        return Err(ErroApi::proibido(
            "Contas com escopo somente apps não acessam a busca geral.",
        ));
    }
    Ok(())
}

fn construir_chamador(
    srv: &Arc<Srv>,
    ator: &Ator,
    cred: Option<&Credencial>,
) -> Result<Option<(ChamadorOrq, EstadoOrq)>, ErroApi> {
    let Some(nucleo) = srv.nucleo() else {
        return Ok(None);
    };
    let idt = nucleo
        .areas_srv
        .resolver_identidade_sync(&ator.pessoa)
        .map_err(recusa_para_erro)?;
    let aparelho = cred.and_then(|c| c.escopo_aparelho.as_deref());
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
    Ok(Some((ch, st)))
}

fn normalizar_texto_curto(s: &str, max_chars: usize) -> String {
    let compacto = s.split_whitespace().collect::<Vec<_>>().join(" ");
    cortar_chars(compacto.trim(), max_chars, true)
}

fn trecho_opcional(s: &str) -> Option<String> {
    let t = normalizar_texto_curto(s, MAX_TRECHO_CHARS);
    if t.is_empty() { None } else { Some(t) }
}

fn termos_consulta(q: &str) -> (String, Vec<String>) {
    let norm = sem_acento_minusculo(q);
    let termos = norm
        .split_whitespace()
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect();
    (norm, termos)
}

fn parse_epoch_ms(v: Option<&Value>) -> Option<i64> {
    let v = v?;
    if let Some(n) = v.as_i64() {
        return (n > 0).then_some(n);
    }
    if let Some(s) = v.as_str() {
        return parse_rfc3339_ms(s);
    }
    None
}

fn parse_rfc3339_ms(s: &str) -> Option<i64> {
    let dt = time::OffsetDateTime::parse(s.trim(), &Rfc3339).ok()?;
    let ms = dt.unix_timestamp().checked_mul(1000)?;
    (ms > 0).then_some(ms)
}

fn sessao_substituida_por_failover(s: &Value) -> bool {
    s.get("estado").and_then(Value::as_str) == Some("fechada")
        && s.get("substituida_por")
            .and_then(Value::as_str)
            .is_some_and(|x| !x.trim().is_empty())
}

struct MetaConversa {
    id: i64,
    titulo: String,
    resumo: String,
    inicio: String,
    area: String,
    agente: String,
    quando: Option<i64>,
}

async fn carregar_meta_conversas(
    pool: &sqlx::SqlitePool,
    email: &str,
    sessoes_ids: &[String],
) -> HashMap<String, MetaConversa> {
    let mut mapa = HashMap::new();
    if sessoes_ids.is_empty() {
        return mapa;
    }
    for bloco in sessoes_ids.chunks(BLOCO_IN_SQL) {
        let mut qb = sqlx::QueryBuilder::new(
            "SELECT id, sessao, titulo, resumo, inicio, area, agente, \
             ultima_atividade, atualizado_em, criado_em \
             FROM conversas WHERE email = ",
        );
        qb.push_bind(email);
        qb.push(" AND sessao IN (");
        let mut sep = qb.separated(", ");
        for sid in bloco {
            sep.push_bind(sid);
        }
        qb.push(")");
        let Ok(rows) = qb.build().fetch_all(pool).await else {
            continue;
        };
        for r in rows {
            let Ok(sid) = r.try_get::<String, _>("sessao") else {
                continue;
            };
            if sid.is_empty() {
                continue;
            }
            let id = r.try_get::<i64, _>("id").unwrap_or(0);
            let titulo = r.try_get::<String, _>("titulo").unwrap_or_default();
            let resumo = r.try_get::<String, _>("resumo").unwrap_or_default();
            let inicio = r.try_get::<String, _>("inicio").unwrap_or_default();
            let area = r.try_get::<String, _>("area").unwrap_or_default();
            let agente = r.try_get::<String, _>("agente").unwrap_or_default();
            let ult = r
                .try_get::<Option<i64>, _>("ultima_atividade")
                .ok()
                .flatten();
            let atu = r.try_get::<Option<i64>, _>("atualizado_em").ok().flatten();
            let cri = r.try_get::<Option<i64>, _>("criado_em").ok().flatten();
            let quando = ult.or(atu).or(cri).filter(|&v| v > 0);
            mapa.insert(
                sid,
                MetaConversa {
                    id,
                    titulo,
                    resumo,
                    inicio,
                    area,
                    agente,
                    quando,
                },
            );
        }
    }
    mapa
}

async fn buscar_conversas(
    srv: &Srv,
    orq: Option<(&EstadoOrq, &ChamadorOrq)>,
    ator: &Ator,
    area_filtro: Option<&str>,
    q_norm: &str,
    termos: &[String],
    limite: usize,
) -> Vec<ItemBusca> {
    let Ok(todas) = srv.banco.listar::<Value>(SESSOES) else {
        return Vec::new();
    };
    let hibernadas_set =
        crate::troca_agente::sessoes_hibernadas_da_pessoa(srv.banco.pool_nucleo(), &ator.pessoa)
            .await;
    let mut nos_ok: HashMap<String, bool> = HashMap::new();
    let mut visiveis: Vec<(String, Value)> = Vec::new();
    for (chave, s) in todas {
        if s.get("dono_sessao").and_then(Value::as_str) != Some(ator.pessoa.as_str()) {
            continue;
        }
        if sessao_substituida_por_failover(&s) {
            continue;
        }
        let sid_check = s
            .get("sessao")
            .and_then(Value::as_str)
            .filter(|x| !x.is_empty())
            .unwrap_or(&chave);
        if hibernadas_set.contains(sid_check)
            || s.get("hibernada_em_thread")
                .and_then(Value::as_str)
                .is_some_and(|x| !x.trim().is_empty())
        {
            continue;
        }
        let no_id = s.get("no").and_then(Value::as_str).unwrap_or_default();
        let pode_no = *nos_ok
            .entry(no_id.to_owned())
            .or_insert_with(|| api::ler_no(srv, no_id).is_ok_and(|n| api::pode_usar_no(ator, &n)));
        if !pode_no {
            continue;
        }
        let na_area = match area_filtro {
            Some(aid) => api::sessao_na_area(srv, &s, aid),
            None => api::sessao_visivel(srv, ator, &s),
        };
        if !na_area {
            continue;
        }
        let sid = s
            .get("sessao")
            .and_then(Value::as_str)
            .filter(|x| !x.is_empty())
            .unwrap_or(&chave)
            .to_owned();
        visiveis.push((sid, s));
    }

    let metas = match orq {
        Some((st, ch)) => {
            let ids: Vec<String> = visiveis.iter().map(|(sid, _)| sid.clone()).collect();
            carregar_meta_conversas(st.nucleo.pool_nucleo(), &ch.email, &ids).await
        }
        None => HashMap::new(),
    };

    let mut achados: Vec<(u32, i64, ItemBusca)> = Vec::new();
    for (sid, s) in visiveis {
        let meta = metas.get(&sid);
        let sess_titulo = s
            .get("titulo")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim();
        let sess_agente = s
            .get("agente")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim();
        let sess_pasta = s
            .get("pasta")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim();

        let titulo_bruto = meta
            .map(|m| m.titulo.trim())
            .filter(|t| !t.is_empty())
            .or_else(|| (!sess_titulo.is_empty()).then_some(sess_titulo))
            .or_else(|| (!sess_pasta.is_empty()).then_some(sess_pasta))
            .unwrap_or(sid.as_str());
        let resumo = meta.map(|m| m.resumo.trim()).unwrap_or_default();
        let inicio = meta.map(|m| m.inicio.trim()).unwrap_or_default();
        let area_conv = meta.map(|m| m.area.trim()).unwrap_or_default();
        let agente = meta
            .map(|m| m.agente.trim())
            .filter(|a| !a.is_empty())
            .unwrap_or(sess_agente);
        let conv_id = meta.map(|m| m.id).filter(|&id| id > 0);

        let titulo_norm = sem_acento_minusculo(titulo_bruto);
        let agente_norm = sem_acento_minusculo(agente);
        let corpo_norm = sem_acento_minusculo(&format!(
            "{resumo} {inicio} {area_conv} {agente} {sess_pasta} {sid} {}",
            conv_id.map(|id| format!("#{id}")).unwrap_or_default()
        ));

        let mut bateu_id_exato = false;
        let mut todos_no_titulo = true;
        let mut casa = true;
        for t in termos {
            if let Some(num_str) = t.strip_prefix('#')
                && !num_str.is_empty()
                && num_str.bytes().all(|b| b.is_ascii_digit())
            {
                if conv_id.is_some_and(|id| id.to_string() == num_str) {
                    bateu_id_exato = true;
                    continue;
                }
                if titulo_norm.contains(t.as_str()) {
                    continue;
                }
                if corpo_norm.contains(t.as_str()) {
                    todos_no_titulo = false;
                    continue;
                }
                casa = false;
                break;
            }
            if let Some(slug) = t.strip_prefix('@')
                && !slug.is_empty()
            {
                if titulo_norm.contains(t.as_str()) {
                    continue;
                }
                if agente_norm.contains(slug) || corpo_norm.contains(t.as_str()) {
                    todos_no_titulo = false;
                    continue;
                }
                casa = false;
                break;
            }
            if titulo_norm.contains(t.as_str()) {
                continue;
            }
            if corpo_norm.contains(t.as_str()) {
                todos_no_titulo = false;
                continue;
            }
            casa = false;
            break;
        }
        if !casa {
            continue;
        }

        let peso = if bateu_id_exato {
            300
        } else if titulo_norm.contains(q_norm) {
            220
        } else if todos_no_titulo {
            160
        } else {
            100
        };
        let quando = meta
            .and_then(|m| m.quando)
            .or_else(|| parse_epoch_ms(s.get("ultima_atividade_em")))
            .or_else(|| parse_epoch_ms(s.get("atualizada_em")))
            .or_else(|| parse_epoch_ms(s.get("criada_em")));
        let trecho_fonte = if !resumo.is_empty() {
            resumo
        } else if !inicio.is_empty() {
            inicio
        } else if !area_conv.is_empty() {
            area_conv
        } else {
            sess_pasta
        };

        let titulo = normalizar_texto_curto(titulo_bruto, MAX_TITULO_CHARS);
        let trecho = trecho_opcional(trecho_fonte);

        achados.push((
            peso,
            quando.unwrap_or(0),
            ItemBusca {
                tipo: "conversa",
                id: sid,
                titulo,
                trecho,
                caminho: None,
                quando,
            },
        ));
    }

    achados.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.id.cmp(&b.2.id))
    });
    achados
        .into_iter()
        .take(limite)
        .map(|(_, _, it)| it)
        .collect()
}

async fn buscar_tarefas(
    st: &EstadoOrq,
    ch: &ChamadorOrq,
    area_reg: Option<&AreaRegistro>,
    q_norm: &str,
    termos: &[String],
    limite: usize,
) -> Vec<ItemBusca> {
    let Some(reg) = area_reg else {
        return Vec::new();
    };
    let area = AreaTarefa {
        id: reg.id.clone(),
        caminho: reg.caminho.clone(),
    };
    let Ok(lista) = st
        .nucleo
        .tarefas
        .lista(&ch.como_pessoa_tarefa(), &area, agora_ms())
        .await
    else {
        return Vec::new();
    };

    let mut achados: Vec<(u32, i64, ItemBusca)> = Vec::new();
    let grupos = [(&lista.tarefas, 50u32), (&lista.concluidas, 0u32)];
    for (itens, bonus_ativa) in grupos {
        for t in itens {
            let titulo_norm = sem_acento_minusculo(&t.titulo);
            let corpo_norm = sem_acento_minusculo(&format!(
                "{} {} {} {} {} {} {} {}",
                t.id,
                t.objetivo.as_deref().unwrap_or_default(),
                t.escopo.as_deref().unwrap_or_default(),
                t.nota.as_deref().unwrap_or_default(),
                t.pede.as_deref().unwrap_or_default(),
                t.owner.as_deref().unwrap_or_default(),
                t.agente.as_deref().unwrap_or_default(),
                t.status.as_str(),
            ));
            let mut todos_no_titulo = true;
            let mut casa = true;
            for tk in termos {
                if titulo_norm.contains(tk.as_str()) {
                    continue;
                }
                if corpo_norm.contains(tk.as_str()) {
                    todos_no_titulo = false;
                    continue;
                }
                casa = false;
                break;
            }
            if !casa {
                continue;
            }
            let peso = bonus_ativa
                + if titulo_norm.contains(q_norm) {
                    200
                } else if todos_no_titulo {
                    150
                } else {
                    100
                };
            let quando = t.atualizada.or(t.concluida).or(t.criada).filter(|&v| v > 0);
            let trecho_raw = t
                .objetivo
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| t.pede.as_deref().filter(|s| !s.trim().is_empty()))
                .or_else(|| t.nota.as_deref().filter(|s| !s.trim().is_empty()))
                .unwrap_or_else(|| t.status.as_str());
            achados.push((
                peso,
                quando.unwrap_or(0),
                ItemBusca {
                    tipo: "tarefa",
                    id: t.id.clone(),
                    titulo: normalizar_texto_curto(&t.titulo, MAX_TITULO_CHARS),
                    trecho: trecho_opcional(trecho_raw),
                    caminho: None,
                    quando,
                },
            ));
        }
    }

    achados.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.id.cmp(&b.2.id))
    });
    achados
        .into_iter()
        .take(limite)
        .map(|(_, _, it)| it)
        .collect()
}

async fn filtrar_ids_por_area(
    pool: &sqlx::SqlitePool,
    tabela: &str,
    ids: &[i64],
    area_id: &str,
    area_padrao: &str,
) -> HashSet<i64> {
    let mut permitidos = HashSet::new();
    if ids.is_empty() {
        return permitidos;
    }
    for bloco in ids.chunks(BLOCO_IN_SQL) {
        let mut qb = sqlx::QueryBuilder::new("SELECT id, area_id FROM ");
        qb.push(tabela);
        qb.push(" WHERE id IN (");
        let mut sep = qb.separated(", ");
        for id in bloco {
            sep.push_bind(id);
        }
        qb.push(")");
        let Ok(rows) = qb.build().fetch_all(pool).await else {
            continue;
        };
        for r in rows {
            let Ok(id) = r.try_get::<i64, _>("id") else {
                continue;
            };
            let area_arq: Option<String> = r.try_get("area_id").ok().flatten();
            let efetiva = area_arq
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(area_padrao);
            if efetiva == area_id {
                permitidos.insert(id);
            }
        }
    }
    permitidos
}

async fn buscar_drive(
    st: &EstadoOrq,
    ch: &ChamadorOrq,
    area_filtro: Option<&str>,
    q_cru: &str,
    limite: usize,
) -> Vec<ItemBusca> {
    let Ok(ac) = ch.chamador_area(st).await else {
        return Vec::new();
    };
    let Ok(lista) = st.nucleo.drive.listar_na_area(&ac, "", q_cru, false).await else {
        return Vec::new();
    };
    let permitidos = if let Some(aid) = area_filtro {
        let ids: Vec<i64> = lista.arquivos.iter().map(|a| a.id).collect();
        Some(
            filtrar_ids_por_area(
                st.nucleo.pool_nucleo(),
                "drive_arquivos",
                &ids,
                aid,
                st.nucleo.areas_srv.area_padrao(),
            )
            .await,
        )
    } else {
        None
    };

    lista
        .arquivos
        .into_iter()
        .filter(|a| permitidos.as_ref().is_none_or(|p| p.contains(&a.id)))
        .take(limite)
        .map(|a| {
            let trecho = if a.caminho != a.nome {
                trecho_opcional(&a.caminho)
            } else {
                trecho_opcional(&a.tipo)
            };
            ItemBusca {
                tipo: "drive",
                id: a.id.to_string(),
                titulo: normalizar_texto_curto(&a.nome, MAX_TITULO_CHARS),
                trecho,
                caminho: Some(a.caminho),
                quando: (a.atualizado_em > 0).then_some(a.atualizado_em),
            }
        })
        .collect()
}

async fn buscar_wiki(
    st: &EstadoOrq,
    ch: &ChamadorOrq,
    area_filtro: Option<&str>,
    q_cru: &str,
    limite: usize,
) -> Vec<ItemBusca> {
    let Ok(ac) = ch.chamador_area(st).await else {
        return Vec::new();
    };
    let pessoa = ch.como_pessoa_wiki();
    let agora = agora_ms();
    let Ok(mut projetos) = st
        .nucleo
        .wiki
        .listar_projetos_na_area(&ac, &pessoa, agora)
        .await
    else {
        return Vec::new();
    };
    if let Some(aid) = area_filtro {
        let ids: Vec<i64> = projetos.iter().map(|p| p.id).collect();
        let permitidos = filtrar_ids_por_area(
            st.nucleo.pool_nucleo(),
            "wiki_projetos",
            &ids,
            aid,
            st.nucleo.areas_srv.area_padrao(),
        )
        .await;
        projetos.retain(|p| permitidos.contains(&p.id));
    }

    let mut vistos: HashSet<(String, String)> = HashSet::new();
    let mut achados: Vec<(f64, ItemBusca)> = Vec::new();
    for proj in projetos.into_iter().take(MAX_PROJETOS_WIKI) {
        let entrada = EntradaBuscarWiki {
            q: q_cru.to_owned(),
            limite: limite.clamp(1, 40),
            expandir_grafo: false,
            orcamento_tokens: 4_000,
            incluir_fontes: false,
        };
        let Ok(res) = st
            .nucleo
            .wiki
            .buscar_na_area(&ac, &pessoa, Some(&proj.slug), entrada, agora)
            .await
        else {
            continue;
        };
        for hit in res.resultados {
            if !vistos.insert((proj.slug.clone(), hit.caminho.clone())) {
                continue;
            }
            let trecho_raw = hit
                .trecho
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| (!hit.resumo.trim().is_empty()).then_some(hit.resumo.as_str()))
                .unwrap_or(hit.caminho.as_str());
            achados.push((
                hit.score,
                ItemBusca {
                    tipo: "wiki",
                    id: format!("{}:{}", proj.slug, hit.caminho),
                    titulo: normalizar_texto_curto(&hit.titulo, MAX_TITULO_CHARS),
                    trecho: trecho_opcional(trecho_raw),
                    caminho: Some(hit.caminho),
                    quando: None,
                },
            ));
        }
    }

    achados.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
    achados.into_iter().take(limite).map(|(_, it)| it).collect()
}

async fn buscar_memorias(
    st: &EstadoOrq,
    ch: &ChamadorOrq,
    area_filtro: Option<&str>,
    q_cru: &str,
    limite: usize,
) -> Vec<ItemBusca> {
    let Ok(ac) = ch.chamador_area(st).await else {
        return Vec::new();
    };
    let filtro = FiltroBuscaMemoria {
        consulta: q_cru.to_owned(),
        escopo: String::new(),
        escopo_id: String::new(),
        incluir_disputas: false,
        limite: limite.clamp(1, 100),
    };
    let Ok(lista) = st
        .nucleo
        .memorias
        .buscar_na_area(&ac, area_filtro, &filtro)
        .await
    else {
        return Vec::new();
    };
    lista
        .into_iter()
        .take(limite)
        .map(|m| ItemBusca {
            tipo: "memoria",
            id: m.id.to_string(),
            titulo: normalizar_texto_curto(&m.titulo, MAX_TITULO_CHARS),
            trecho: trecho_opcional(&m.conteudo),
            caminho: None,
            quando: (m.atualizado_em > 0).then_some(m.atualizado_em),
        })
        .collect()
}

async fn buscar_arquivos(
    srv: &Srv,
    ident: &Identidade,
    area_reg: Option<&AreaRegistro>,
    q_cru: &str,
    limite: usize,
) -> Vec<ItemBusca> {
    let Some(reg) = area_reg else {
        return Vec::new();
    };
    let itens = crate::arquivos::buscar_para_busca_global(srv, ident, &reg.id, q_cru, limite).await;
    itens
        .into_iter()
        .take(limite)
        .map(|f| {
            let quando = f
                .mtime_ms
                .filter(|&ms| ms > 0)
                .or_else(|| f.modificado_em.as_deref().and_then(parse_rfc3339_ms));
            let trecho = if f.caminho != f.nome {
                trecho_opcional(&f.caminho)
            } else {
                None
            };
            ItemBusca {
                tipo: "arquivo",
                id: f.caminho.clone(),
                titulo: normalizar_texto_curto(&f.nome, MAX_TITULO_CHARS),
                trecho,
                caminho: Some(f.caminho),
                quando,
            }
        })
        .collect()
}

/// Mescla resultados de várias fontes com cota justa por tipo, respeitando `limite` e a ordem
/// fixa de grupos da tela (`conversa`, `tarefa`, `drive`, `wiki`, `memoria`, `arquivo`).
fn mesclar_equilibrado(grupos: [Vec<ItemBusca>; 6], limite: usize) -> Vec<ItemBusca> {
    if limite == 0 {
        return Vec::new();
    }
    let ativos = grupos.iter().filter(|g| !g.is_empty()).count();
    if ativos == 0 {
        return Vec::new();
    }
    let cota = (limite / ativos).max(1);
    let mut por_grupo: [Vec<ItemBusca>; 6] = Default::default();
    let mut restos: [std::collections::VecDeque<ItemBusca>; 6] = grupos.map(Into::into);
    let mut total = 0usize;

    // 1ª passada: garante cota equilibrada para cada grupo que encontrou itens.
    for i in 0..6 {
        while por_grupo[i].len() < cota && total < limite {
            let Some(it) = restos[i].pop_front() else {
                break;
            };
            por_grupo[i].push(it);
            total += 1;
        }
    }

    // 2ª passada: preenche as vagas restantes em rodízio entre os grupos que ainda têm sobras.
    loop {
        if total >= limite {
            break;
        }
        let mut mexeu = false;
        for i in 0..6 {
            if total >= limite {
                break;
            }
            if let Some(it) = restos[i].pop_front() {
                por_grupo[i].push(it);
                total += 1;
                mexeu = true;
            }
        }
        if !mexeu {
            break;
        }
    }

    let mut saida = Vec::with_capacity(total);
    for g in por_grupo {
        saida.extend(g);
    }
    saida
}

/// `GET /api/v1/busca?q=&limite=40&area=`
async fn buscar(
    State(srv): State<Arc<Srv>>,
    Query(qs): Query<HashMap<String, String>>,
    Extension(ident): Extension<Identidade>,
    cred: Option<Extension<Credencial>>,
) -> Res {
    let ator = ident.ator()?;
    if !ator.humano() {
        return Err(ErroApi::proibido("A busca geral exige sessão de pessoa."));
    }
    exigir_nao_so_apps(&srv, &ator).await?;

    let q_cru = qs.get("q").map(String::as_str).unwrap_or("").trim();
    if q_cru.chars().count() > MAX_Q_CHARS {
        return Err(ErroApi::invalido(
            "Parâmetro q excede o limite de 200 caracteres.",
        ));
    }

    let limite = match qs
        .get("limite")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => LIMITE_PADRAO,
        Some(s) => match s.parse::<usize>() {
            Ok(n) if (1..=MAX_LIMITE).contains(&n) => n,
            _ => {
                return Err(ErroApi::invalido(
                    "Parâmetro limite deve ser um inteiro entre 1 e 100.",
                ));
            }
        },
    };

    let area_pedida = qs
        .get("area")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let cred_ref = cred.as_ref().map(|Extension(c)| c);
    let orq = construir_chamador(&srv, &ator, cred_ref)?;

    let area_explicita: Option<AreaRegistro> = match (&orq, area_pedida) {
        (Some((ch, st)), Some(aid)) => Some(resolver_area_orq(st, ch, Some(aid), false).await?),
        _ => None,
    };

    if q_cru.chars().count() < MIN_Q_CHARS {
        return Ok((
            StatusCode::OK,
            axum::Json(json!({ "ok": true, "resultados": [] })),
        )
            .into_response());
    }

    let (q_norm, termos) = termos_consulta(q_cru);
    if termos.is_empty() {
        return Ok((
            StatusCode::OK,
            axum::Json(json!({ "ok": true, "resultados": [] })),
        )
            .into_response());
    }

    let por_fonte = limite.min(40);
    let resultados = if let Some((ch, st)) = orq {
        let area_alvo_local: Option<AreaRegistro> = match &area_explicita {
            Some(reg) => Some(reg.clone()),
            None => resolver_area_orq(&st, &ch, None, false).await.ok(),
        };
        let area_filtro = area_explicita.as_ref().map(|a| a.id.as_str());
        let (convs, tfs, drv, wki, mems, arqs) = tokio::join!(
            buscar_conversas(
                &srv,
                Some((&st, &ch)),
                &ator,
                area_filtro,
                &q_norm,
                &termos,
                por_fonte,
            ),
            buscar_tarefas(
                &st,
                &ch,
                area_alvo_local.as_ref(),
                &q_norm,
                &termos,
                por_fonte,
            ),
            buscar_drive(&st, &ch, area_filtro, q_cru, por_fonte),
            buscar_wiki(&st, &ch, area_filtro, q_cru, por_fonte),
            buscar_memorias(&st, &ch, area_filtro, q_cru, por_fonte),
            buscar_arquivos(&srv, &ident, area_alvo_local.as_ref(), q_cru, por_fonte),
        );
        mesclar_equilibrado([convs, tfs, drv, wki, mems, arqs], limite)
    } else {
        buscar_conversas(&srv, None, &ator, area_pedida, &q_norm, &termos, limite).await
    };

    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "resultados": resultados,
        })),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(tipo: &'static str, id: &str) -> ItemBusca {
        ItemBusca {
            tipo,
            id: id.to_owned(),
            titulo: id.to_owned(),
            trecho: None,
            caminho: None,
            quando: None,
        }
    }

    #[test]
    fn mesclar_equilibrado_distribui_sem_fome_e_respeita_limite() {
        let grupos = [
            (0..10)
                .map(|i| item("conversa", &format!("c{i}")))
                .collect(),
            vec![item("tarefa", "t1")],
            vec![item("drive", "d1"), item("drive", "d2")],
            vec![item("wiki", "w1"), item("wiki", "w2")],
            vec![item("memoria", "m1")],
            (0..10).map(|i| item("arquivo", &format!("a{i}"))).collect(),
        ];
        let out = mesclar_equilibrado(grupos, 12);
        assert_eq!(out.len(), 12);
        let cont = |t: &str| out.iter().filter(|x| x.tipo == t).count();
        assert!(cont("conversa") >= 2);
        assert_eq!(cont("tarefa"), 1);
        assert_eq!(cont("drive"), 2);
        assert_eq!(cont("wiki"), 2);
        assert_eq!(cont("memoria"), 1);
        assert!(cont("arquivo") >= 2);
        // Ordem dos grupos preservada
        let ord: Vec<&str> = out.iter().map(|x| x.tipo).collect();
        let esperado = ["conversa", "tarefa", "drive", "wiki", "memoria", "arquivo"];
        let mut pos_ant = 0usize;
        for t in ord {
            let p = esperado.iter().position(|&e| e == t).unwrap();
            assert!(p >= pos_ant, "ordem de grupos quebrada: {t}");
            pos_ant = p;
        }
    }

    #[test]
    fn mesclar_equilibrado_com_um_unico_grupo_preenche_ate_limite() {
        let grupos = [
            (0..15)
                .map(|i| item("conversa", &format!("c{i}")))
                .collect(),
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
        ];
        let out = mesclar_equilibrado(grupos, 10);
        assert_eq!(out.len(), 10);
        assert_eq!(out[0].id, "c0");
        assert_eq!(out[9].id, "c9");
    }

    #[test]
    fn normalizar_texto_curto_compacta_espacos_e_corta_utf8() {
        assert_eq!(
            normalizar_texto_curto("  linha 1\n\tlinha   2  ", 50),
            "linha 1 linha 2"
        );
        let longo = "ação ".repeat(20);
        let cortado = normalizar_texto_curto(&longo, 12);
        assert!(cortado.chars().count() <= 13);
    }

    #[test]
    fn parse_rfc3339_ms_converte_iso_valido() {
        assert_eq!(
            parse_rfc3339_ms("2026-12-24T02:00:00Z"),
            Some(1_798_077_600_000)
        );
        assert_eq!(parse_rfc3339_ms("invalido"), None);
    }
}
