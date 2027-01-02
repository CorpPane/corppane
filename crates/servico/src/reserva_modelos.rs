//! M1 (reservas de modelo): a reserva da conversa de funcionário na sessão do servidor.
//!
//! O failover por limite (`agentes_limites`, passo 2) segue a lista `reserva` gravada na
//! sessão. Aqui ela é montada pela equipe (`ServicoEquipe::reserva_para_abertura` e
//! `reserva_da_sessao`: o ranking da especialidade no perfil ligado, ou o fixado e o fallback;
//! revisor como no Orquestrador de hoje, sem trava de família a mais; vazia com a troca no
//! limite desligada) e filtrada pelo que a conta da pessoa tem no nó da conversa
//! ([`conta_da_pessoa`]):
//! - na abertura pelo despachante da equipe (`nucleo_despachante::abrir`), gravada na sessão
//!   logo depois de aberta;
//! - a cada `sessao.enviar` (rota da tela, despachante, agendado, retomada), a lista de agora
//!   substitui a da sessão, para valer o que a pessoa mudou depois (perfil, fixado, ligar e
//!   desligar a troca). Sessão que não é de conversa de funcionário fica como está.
//!
//! A reserva nunca segura a entrega: falha aqui só vai para o log.
//!
//! M2: quando o failover aplica a troca (`limite.troca_aplicada`), [`ao_aplicar_troca`] grava
//! na conversa do Orquestrador dona da sessão o modelo em que ela seguiu (limite limpo), anota
//! `troca-modelo` no registro da equipe e manda à sessão a mensagem automática (com o nome do
//! produto por `NOME_DO_PRODUTO`), que também é o "continue de onde parou" do turno cortado.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use nucleo_equipe::benchmarks::{
    ContaDaPessoa, EntradaRanking, FuncionarioModeloRef, OpcaoDaConta, OpcoesAgente,
    benchmark_padrao, normalizar_id_modelo,
};
use nucleo_equipe::empresa::TrocaAplicada;
use nucleo_fundacao::Recusa;
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};

use crate::banco::SESSOES;
use crate::{Srv, util};

/// Uma opção da medição da conta (`agentes_contas_perfis.opcoes_json`): texto puro ou
/// objeto com `id`/`valor` e `nome`.
fn opcao(item: &Value) -> Option<OpcaoDaConta> {
    let valor = item
        .as_str()
        .or_else(|| item["id"].as_str())
        .or_else(|| item["valor"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();
    let nome = item["nome"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| valor.clone());
    Some(OpcaoDaConta { valor, nome })
}

fn juntar(lista: &mut Vec<OpcaoDaConta>, novas: Option<&Vec<Value>>) {
    for o in novas.into_iter().flatten().filter_map(opcao) {
        if !lista.iter().any(|x| x.valor == o.valor) {
            lista.push(o);
        }
    }
}

fn extrair_esforcos_de_opcoes_json(v: &Value) -> Vec<OpcaoDaConta> {
    let mut out = Vec::new();
    let mut push = |valor: &str, nome: Option<&str>| {
        let val = valor.trim();
        if val.is_empty() || out.iter().any(|x: &OpcaoDaConta| x.valor == val) {
            return;
        }
        let nom = nome
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(val);
        out.push(OpcaoDaConta {
            valor: val.to_owned(),
            nome: nom.to_owned(),
        });
    };
    if let Some(arr) = v.get("opcoes").and_then(Value::as_array) {
        for item in arr {
            let eh_esf = item
                .get("categoria")
                .and_then(Value::as_str)
                .is_some_and(|c| {
                    c.eq_ignore_ascii_case("thought_level")
                        || c.eq_ignore_ascii_case("effort")
                        || c.eq_ignore_ascii_case("reasoning_effort")
                })
                || item
                    .get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| {
                        id.eq_ignore_ascii_case("thought_level")
                            || id.eq_ignore_ascii_case("effort")
                            || id.eq_ignore_ascii_case("reasoning_effort")
                    });
            if !eh_esf {
                continue;
            }
            if let Some(valores) = item.get("valores").and_then(Value::as_array) {
                for val in valores {
                    if let Some(s) = val
                        .as_str()
                        .or_else(|| val.get("valor").and_then(Value::as_str))
                        .or_else(|| val.get("value").and_then(Value::as_str))
                        .or_else(|| val.get("id").and_then(Value::as_str))
                    {
                        push(s, val.get("nome").and_then(Value::as_str));
                    }
                }
            }
        }
    }
    if let Some(arr) = v.get("config").and_then(Value::as_array) {
        for item in arr {
            let eh_esf = item
                .get("category")
                .and_then(Value::as_str)
                .is_some_and(|c| {
                    c.eq_ignore_ascii_case("thought_level")
                        || c.eq_ignore_ascii_case("effort")
                        || c.eq_ignore_ascii_case("reasoning_effort")
                })
                || item
                    .get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| {
                        id.eq_ignore_ascii_case("thought_level")
                            || id.eq_ignore_ascii_case("effort")
                            || id.eq_ignore_ascii_case("reasoning_effort")
                    });
            if !eh_esf {
                continue;
            }
            if let Some(opts) = item.get("options").and_then(Value::as_array) {
                for opt in opts {
                    if let Some(s) = opt
                        .as_str()
                        .or_else(|| opt.get("value").and_then(Value::as_str))
                        .or_else(|| opt.get("valor").and_then(Value::as_str))
                        .or_else(|| opt.get("id").and_then(Value::as_str))
                    {
                        push(
                            s,
                            opt.get("name")
                                .and_then(Value::as_str)
                                .or_else(|| opt.get("nome").and_then(Value::as_str)),
                        );
                    }
                }
            }
        }
    }
    juntar(&mut out, v["esforcos"].as_array());
    out
}

/// O que a pessoa tem ao alcance no nó: os provedores das contas dela (fora as que estão
/// saindo) e, por provedor, a união dos modelos e esforços medidos nesse nó. Provedor com
/// conta e sem medição entra sem lista (o modelo não é conferido).
/// Conta pessoal só conta para quem é dono dela (ponto de junção combinado com a frente das
/// contas: o alcance sozinho não basta).
pub async fn conta_da_pessoa(
    pool: &SqlitePool,
    pessoa: &str,
    no_id: Option<&str>,
) -> Result<ContaDaPessoa, Recusa> {
    let linhas = sqlx::query(
        "SELECT a.provedor AS provedor, f.opcoes_json AS opcoes_json \
           FROM agentes_contas_alcance a \
           JOIN agentes_contas c ON c.conta_id = a.conta_id \
           LEFT JOIN agentes_contas_perfis f ON f.conta_id = a.conta_id \
                                       AND (?2 IS NULL OR f.no_id = ?2) \
          WHERE a.pessoa = ?1 AND c.ciclo != 'removendo' \
            AND (c.escopo_conta != 'pessoal' OR c.dono_pessoa = ?1)",
    )
    .bind(pessoa)
    .bind(no_id)
    .fetch_all(pool)
    .await
    .map_err(|e| Recusa::erro_interno(format!("ler as contas da pessoa: {e}")))?;
    let mut provedores = HashSet::new();
    let mut por_provedor: HashMap<String, OpcoesAgente> = HashMap::new();
    for l in linhas {
        let provedor: String = l
            .try_get("provedor")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let cru: Option<String> = l
            .try_get("opcoes_json")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        provedores.insert(provedor.clone());
        let Some(v) = cru.and_then(|s| serde_json::from_str::<Value>(&s).ok()) else {
            continue;
        };
        let ids_modelos = crate::modelos_descoberta::extrair_modelos_de_opcoes_json(&v);
        if ids_modelos.is_empty() {
            continue;
        }
        let ag = por_provedor.entry(provedor).or_default();
        for id in ids_modelos {
            if !ag.modelos.iter().any(|x| x.valor == id) {
                ag.modelos.push(OpcaoDaConta {
                    valor: id.clone(),
                    nome: id,
                });
            }
        }
        for esf in extrair_esforcos_de_opcoes_json(&v) {
            if !ag.esforcos.iter().any(|x| x.valor == esf.valor) {
                ag.esforcos.push(esf);
            }
        }
    }
    Ok(ContaDaPessoa {
        opcoes: por_provedor,
        provedores,
    })
}

/// Versão de [`conta_da_pessoa`] restrita às contas ativas e perfis prontos para abertura
/// naquele nó (ou em qualquer nó quando `no_id` é `None`). Contas pausadas, inativas ou perfis em
/// erro não entram e não anunciam modelos fantasmas; se houver ao menos uma conta elegível sem
/// medição de modelos (`opcoes_json` vazio/ausente), o provedor segue sem restrição de lista.
pub async fn conta_da_pessoa_para_abertura(
    pool: &SqlitePool,
    pessoa: &str,
    no_id: Option<&str>,
) -> Result<ContaDaPessoa, Recusa> {
    let linhas = sqlx::query(
        "SELECT a.provedor AS provedor, f.opcoes_json AS opcoes_json \
           FROM agentes_contas_alcance a \
           JOIN agentes_contas c ON c.conta_id = a.conta_id \
           LEFT JOIN agentes_contas_perfis f ON f.conta_id = a.conta_id \
                                       AND f.estado_local = 'pronto' \
                                       AND (?2 IS NULL OR f.no_id = ?2) \
          WHERE a.pessoa = ?1 \
            AND c.ciclo != 'removendo' \
            AND c.pausada = 0 \
            AND c.estado_conta = 'ativa' \
            AND (c.escopo_conta != 'pessoal' OR c.dono_pessoa = ?1) \
            AND (c.tipo IN ('sem_conta', 'chave_api') OR f.conta_id IS NOT NULL)",
    )
    .bind(pessoa)
    .bind(no_id)
    .fetch_all(pool)
    .await
    .map_err(|e| Recusa::erro_interno(format!("ler as contas ativas da pessoa: {e}")))?;
    let mut provedores = HashSet::new();
    let mut por_provedor: HashMap<String, OpcoesAgente> = HashMap::new();
    let mut sem_medicao: HashSet<String> = HashSet::new();
    for l in linhas {
        let provedor: String = l
            .try_get("provedor")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let cru: Option<String> = l
            .try_get("opcoes_json")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        provedores.insert(provedor.clone());
        let ids_modelos = cru
            .as_deref()
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .map(|v| {
                let ids = crate::modelos_descoberta::extrair_modelos_de_opcoes_json(&v);
                let esfs = extrair_esforcos_de_opcoes_json(&v);
                (ids, esfs)
            });
        let Some((ids_modelos, esforcos)) = ids_modelos.filter(|(ids, _)| !ids.is_empty()) else {
            sem_medicao.insert(provedor);
            continue;
        };
        let ag = por_provedor.entry(provedor).or_default();
        for id in ids_modelos {
            if !ag.modelos.iter().any(|x| x.valor == id) {
                ag.modelos.push(OpcaoDaConta {
                    valor: id.clone(),
                    nome: id,
                });
            }
        }
        for esf in esforcos {
            if !ag.esforcos.iter().any(|x| x.valor == esf.valor) {
                ag.esforcos.push(esf);
            }
        }
    }
    for prov in sem_medicao {
        por_provedor.remove(&prov);
    }
    Ok(ContaDaPessoa {
        opcoes: por_provedor,
        provedores,
    })
}

/// Verdadeiro apenas quando existem contas ativas/prontas com `opcoes_json` medido (lista não
/// vazia de modelos) e nenhuma delas oferece `modelo` via [`crate::modelos_descoberta::perfil_oferece_modelo`].
/// Quando não há contas ou alguma conta elegível não tem lista medida, devolve `false` (sem falso
/// positivo).
fn modelo_ausente_nos_perfis(perfis: &[Option<String>], provedor: &str, modelo: &str) -> bool {
    if perfis.is_empty() || modelo.trim().is_empty() {
        return false;
    }
    let mut tem_medicao = false;
    for opcoes in perfis {
        let tem_lista_medida = opcoes
            .as_deref()
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .is_some_and(|v| {
                !crate::modelos_descoberta::extrair_modelos_de_opcoes_json(&v).is_empty()
            });
        if tem_lista_medida {
            tem_medicao = true;
        }
        if crate::modelos_descoberta::perfil_oferece_modelo(opcoes.as_deref(), provedor, modelo) {
            return false;
        }
    }
    tem_medicao
}

/// Carrega os `opcoes_json` das contas ativas e perfis prontos da pessoa, agrupados por provedor.
async fn perfis_ativos_por_provedor(
    pool: &SqlitePool,
    pessoa: &str,
    no_id: Option<&str>,
    provedor_opt: Option<&str>,
) -> HashMap<String, Vec<Option<String>>> {
    let Ok(linhas) = sqlx::query(
        "SELECT a.provedor AS provedor, f.opcoes_json AS opcoes_json \
           FROM agentes_contas_alcance a \
           JOIN agentes_contas c ON c.conta_id = a.conta_id \
           LEFT JOIN agentes_contas_perfis f ON f.conta_id = a.conta_id \
                                       AND f.estado_local = 'pronto' \
                                       AND (?2 IS NULL OR f.no_id = ?2) \
          WHERE a.pessoa = ?1 \
            AND (?3 IS NULL OR a.provedor = ?3) \
            AND c.ciclo != 'removendo' \
            AND c.pausada = 0 \
            AND c.estado_conta = 'ativa' \
            AND (c.escopo_conta != 'pessoal' OR c.dono_pessoa = ?1) \
            AND (c.tipo IN ('sem_conta', 'chave_api') OR f.conta_id IS NOT NULL)",
    )
    .bind(pessoa)
    .bind(no_id)
    .bind(provedor_opt)
    .fetch_all(pool)
    .await
    else {
        return HashMap::new();
    };
    let mut mapa: HashMap<String, Vec<Option<String>>> = HashMap::new();
    for l in linhas {
        let Ok(provedor) = l.try_get::<String, _>("provedor") else {
            continue;
        };
        let opcoes: Option<String> = l.try_get("opcoes_json").ok().flatten();
        mapa.entry(provedor).or_default().push(opcoes);
    }
    mapa
}

/// Confere se `provedor/modelo` está comprovadamente ausente das medições `opcoes_json` de todas
/// as contas ativas e perfis prontos da pessoa no nó `no_id` (ou em todos os nós se `None`).
pub async fn modelo_ausente_em_opcoes_medidas(
    pool: &SqlitePool,
    pessoa: &str,
    no_id: Option<&str>,
    provedor: &str,
    modelo: &str,
) -> bool {
    let prov = provedor.trim();
    let mod_id = modelo.trim();
    if prov.is_empty() || mod_id.is_empty() || !crate::agentes_catalogo::provedor_valido(prov) {
        return false;
    }
    let mapa = perfis_ativos_por_provedor(pool, pessoa, no_id, Some(prov)).await;
    mapa.get(prov)
        .is_some_and(|perfis| modelo_ausente_nos_perfis(perfis, prov, mod_id))
}

/// Chaves `<provedor>:<modelo>` do ranking da especialidade (e padrão/fallback do funcionário)
/// comprovadamente ausentes de `opcoes_json` nas contas ativas/prontas da pessoa, para entrar em
/// `limitados` antes da escolha inicial (`resolver_modelo`).
pub async fn modelos_ausentes_no_ranking(
    pool: &SqlitePool,
    pessoa: &str,
    no_id: Option<&str>,
    func: &FuncionarioModeloRef,
    rankings: &HashMap<String, Vec<EntradaRanking>>,
) -> HashSet<String> {
    let padrao;
    let base: &[EntradaRanking] = match rankings.get(&func.especialidade) {
        Some(v) => v.as_slice(),
        None => {
            padrao = benchmark_padrao(&func.especialidade).1;
            padrao.as_slice()
        }
    };
    let mapa = perfis_ativos_por_provedor(pool, pessoa, no_id, None).await;
    let mut saida = HashSet::new();
    let candidatos = base
        .iter()
        .map(|e| (e.harness.as_str(), e.modelo.as_str()))
        .chain([
            (func.harness.as_str(), func.modelo.as_str()),
            (
                func.fallback_harness.as_str(),
                func.fallback_modelo.as_str(),
            ),
        ]);
    for (h, m) in candidatos {
        let prov = h.trim();
        let mod_id = m.trim();
        if prov.is_empty() || mod_id.is_empty() {
            continue;
        }
        if let Some(perfis) = mapa.get(prov)
            && modelo_ausente_nos_perfis(perfis, prov, mod_id)
        {
            let m_norm = normalizar_id_modelo(Some(mod_id));
            if !m_norm.is_empty() {
                saida.insert(format!("{prov}:{m_norm}"));
            }
            saida.insert(format!("{prov}:{mod_id}"));
        }
    }
    saida
}

/// Calcula a lista ordenada de reservas `(agente, modelo, esforco)` antes mesmo de a sessão
/// nascer, usada como fallback de abertura quando o agente/modelo primário está sem conta livre.
#[allow(clippy::too_many_arguments)]
pub async fn opcoes_reserva_para_abertura(
    srv: &Srv,
    pessoa: &str,
    no_opt: Option<&str>,
    func_id: i64,
    atual: (&str, &str),
    mae_id: Option<i64>,
    agora_ms: i64,
) -> Vec<(String, String, String)> {
    let Some(n) = srv.nucleo() else {
        return Vec::new();
    };
    let Ok(conta) = conta_da_pessoa_para_abertura(n.pool_nucleo(), pessoa, no_opt).await else {
        return Vec::new();
    };
    let Ok(lista) = n
        .equipe
        .reserva_para_abertura(func_id, atual, mae_id, &conta, agora_ms)
        .await
    else {
        return Vec::new();
    };
    lista
        .into_iter()
        .filter_map(|item| {
            let v = serde_json::to_value(item).ok()?;
            let ag = v["agente"].as_str()?.trim().to_owned();
            if ag.is_empty() {
                return None;
            }
            let md = v["modelo"].as_str().unwrap_or("").trim().to_owned();
            let ef = v["esforco"].as_str().unwrap_or("").trim().to_owned();
            Some((ag, md, ef))
        })
        .collect()
}

/// Verdadeiro quando a abertura falhou exclusivamente por falta de conta elegível ou opção de
/// modelo indisponível — habilitando avançar para o próximo degrau da escada de reserva sem
/// mascarar falhas reais de nó fora do ar, sem pasta, sem agente instalado ou teto da área cheio.
pub(crate) fn eh_falha_sem_conta_ou_opcao(cod: &str, detalhes: Option<&Value>, msg: &str) -> bool {
    if matches!(
        cod,
        "conta.nenhuma_elegivel" | "agentes.sem_conta_elegivel" | "agente.opcao_indisponivel"
    ) {
        return true;
    }
    if cod == "distribuicao.sem_no"
        && detalhes.and_then(|d| d["causa"].as_str()) == Some("sem_conta_elegivel")
    {
        return true;
    }
    msg.contains("Nenhuma conta elegível disponível agora")
        || msg.contains("Nenhuma conta elegível disponível para este agente")
        || msg.contains("Sem conta disponível para o agente")
}

/// Descobre o nó fixado da abertura (quando explícito, fixado em "Onde roda" ou `no_casa` de
/// rotina) para consultar apenas os perfis prontos e `opcoes_json` desse nó.
pub(crate) async fn no_alvo_para_contas_abertura(
    pool: &SqlitePool,
    pessoa: &str,
    area: &str,
    no_escolhido: Option<&str>,
    fixar_casa: bool,
) -> Option<String> {
    if let Some(no) = no_escolhido.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(no.to_owned());
    }
    let pref: Option<(String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT modo, no_fixo, no_casa FROM distribuicao_preferencias \
          WHERE pessoa = ?1 AND area_id = ?2",
    )
    .bind(pessoa)
    .bind(area)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    let (modo, no_fixo, no_casa) = pref?;
    if matches!(modo.as_str(), "fixo" | "so_este") {
        return no_fixo
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
    }
    if fixar_casa {
        return no_casa
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
    }
    None
}

pub(crate) struct EntradaFallbackAbertura<'a> {
    pub srv: &'a Arc<Srv>,
    pub pool: &'a SqlitePool,
    pub pessoa_casca: &'a str,
    pub no_alvo_contas: Option<&'a str>,
    pub mae_id: Option<i64>,
    pub funcionario_id: Option<i64>,
    pub agente_ef: &'a str,
    pub modelo_orig: &'a str,
    pub eh_rotina: bool,
    pub agora: i64,
}

/// Monta a escada ordenada de candidatos reserva `(agente, modelo, esforco, eh_fallback)` para
/// abertura automática (Caixa/Rotinas e despachante da equipe `orq_falar`/`orq_abrir`/`bastao`),
/// combinando a reserva da especialidade do funcionário com fallbacks gerais seguros — nunca
/// promovendo automaticamente `opencode`/`deepseek` fora da reserva explícita e filtrando modelos
/// comprovadamente ausentes de `opcoes_json` e provedores sem conta ativa quando o módulo de
/// contas está em uso.
pub(crate) async fn montar_candidatos_fallback_abertura(
    ent: &EntradaFallbackAbertura<'_>,
    existentes: &[(String, String, String, bool)],
) -> Vec<(String, String, String, bool)> {
    let mut brutos: Vec<(String, String, String, bool)> = Vec::new();
    if let Some(func_id) = ent.funcionario_id {
        for (ag, md, ef) in opcoes_reserva_para_abertura(
            ent.srv,
            ent.pessoa_casca,
            ent.no_alvo_contas,
            func_id,
            (ent.agente_ef, ent.modelo_orig),
            ent.mae_id,
            ent.agora,
        )
        .await
        {
            brutos.push((ag, md, ef, false));
        }
    }
    // Fallbacks gerais seguros (mesma política de `agentes_limites` Passo 2c/2d:
    // nunca cai automaticamente em `opencode` ou `deepseek` sem reserva explícita).
    if ent.agente_ef == "claude" && !ent.modelo_orig.is_empty() {
        brutos.push((
            "claude".to_owned(),
            "sonnet".to_owned(),
            String::new(),
            true,
        ));
        brutos.push(("claude".to_owned(), "opus".to_owned(), String::new(), true));
    }
    if ent.agente_ef == "antigravity" {
        brutos.push((
            "antigravity".to_owned(),
            "gemini-4-neon".to_owned(),
            String::new(),
            true,
        ));
        brutos.push((
            "antigravity".to_owned(),
            "gemini-helium".to_owned(),
            String::new(),
            true,
        ));
        brutos.push((
            "antigravity".to_owned(),
            "gemini-4-hydrogen".to_owned(),
            String::new(),
            true,
        ));
        brutos.push(("claude".to_owned(), String::new(), String::new(), true));
    } else {
        brutos.push((
            "antigravity".to_owned(),
            "gemini-4-neon".to_owned(),
            String::new(),
            true,
        ));
        brutos.push((
            "antigravity".to_owned(),
            "gemini-helium".to_owned(),
            String::new(),
            true,
        ));
        brutos.push((
            "antigravity".to_owned(),
            "gemini-4-hydrogen".to_owned(),
            String::new(),
            true,
        ));
        if ent.agente_ef != "claude" {
            brutos.push(("claude".to_owned(), String::new(), String::new(), true));
        }
    }

    let tem_contas_no_banco: bool = sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM agentes_contas WHERE ciclo != 'removendo' LIMIT 1",
    )
    .fetch_optional(ent.pool)
    .await
    .ok()
    .flatten()
    .is_some();
    let perfis_por_provedor = if tem_contas_no_banco {
        Some(perfis_ativos_por_provedor(ent.pool, ent.pessoa_casca, ent.no_alvo_contas, None).await)
    } else {
        None
    };

    let mut saida: Vec<(String, String, String, bool)> = Vec::new();
    for (ag, md, ef, eh_geral) in brutos {
        let ag_l = ag.trim().to_owned();
        let md_l = md.trim().to_owned();
        let ef_l = ef.trim().to_owned();
        if ag_l.is_empty() {
            continue;
        }
        if ent.eh_rotina
            && !crate::agentes_catalogo::CatalogoAgentes::global().rotinas_suportadas(&ag_l)
        {
            continue;
        }
        if existentes
            .iter()
            .any(|(a, m, _, _)| a == &ag_l && m == &md_l)
            || saida.iter().any(|(a, m, _, _)| a == &ag_l && m == &md_l)
        {
            continue;
        }
        if let Some(ref mapa) = perfis_por_provedor {
            if eh_geral && !mapa.contains_key(&ag_l) {
                continue;
            }
            if !md_l.is_empty()
                && mapa
                    .get(&ag_l)
                    .is_some_and(|perfis| modelo_ausente_nos_perfis(perfis, &ag_l, &md_l))
            {
                continue;
            }
        }
        saida.push((ag_l, md_l, ef_l, true));
    }
    saida
}

/// Grava na sessão `s`, recém-aberta no nó `no` pelo despachante da equipe, a reserva com
/// que nasce a conversa do funcionário `func_id`. Falha só vai para o log (a sessão segue sem
/// lista, como antes).
#[allow(clippy::too_many_arguments)]
pub async fn gravar_reserva_da_abertura(
    srv: &Srv,
    pessoa: &str,
    no: &str,
    s: &str,
    func_id: i64,
    atual: (&str, &str),
    mae_id: Option<i64>,
    agora_ms: i64,
) -> Option<Value> {
    let n = srv.nucleo()?;
    let r = async {
        let conta = conta_da_pessoa(n.pool_nucleo(), pessoa, Some(no)).await?;
        n.equipe
            .reserva_para_abertura(func_id, atual, mae_id, &conta, agora_ms)
            .await
    }
    .await;
    match r {
        Ok(l) => gravar(srv, s, json!(l)),
        Err(e) => {
            util::registrar(&format!(
                "reserva de modelos na abertura (funcionário {func_id}): {}",
                e.mensagem
            ));
            None
        }
    }
}

/// Troca a `reserva` da sessão `s` (se ela existe e a lista mudou). Devolve a lista gravada.
fn gravar(srv: &Srv, s: &str, lista: Value) -> Option<Value> {
    let gravar = lista.clone();
    let sid = s.to_owned();
    let res = srv.banco.transacao(move |tx| {
        if let Some(mut sess) = crate::banco::ler::<Value>(tx, SESSOES, &sid)?
            && sess["reserva"] != gravar
        {
            sess["reserva"] = gravar;
            crate::banco::gravar(tx, SESSOES, &sid, &sess)?;
        }
        Ok(())
    });
    if let Err(e) = res {
        util::registrar(&format!("gravar a reserva de modelos ({s}): {e}"));
        return None;
    }
    Some(lista)
}

/// Refaz a reserva da sessão `s` (do nó `no`, dona `pessoa`) antes de um `sessao.enviar`,
/// quando ela é de conversa de funcionário. Chamar sob a `trava_sessao` de `s`. Devolve a
/// lista de agora (`None`: não é de funcionário, ou falhou e a sessão ficou como estava).
pub async fn atualizar_reserva_da_sessao(
    srv: &Srv,
    pessoa: &str,
    s: &str,
    no: &str,
    modelo_sessao: Option<&str>,
    agora_ms: i64,
) -> Option<Value> {
    let n = srv.nucleo()?;
    let r = async {
        let email = n.areas_srv.resolver_identidade_sync(pessoa)?.email;
        let conta = conta_da_pessoa(n.pool_nucleo(), pessoa, Some(no)).await?;
        n.equipe
            .reserva_da_sessao(&email, s, modelo_sessao, &conta, agora_ms)
            .await
    }
    .await;
    match r {
        Ok(Some(l)) => gravar(srv, s, json!(l)),
        Ok(None) => None,
        Err(e) => {
            util::registrar(&format!(
                "reserva de modelos no envio ({s}): {}",
                e.mensagem
            ));
            None
        }
    }
}

/// M2: chamada junto do `limite.troca_aplicada` do failover. Roda à parte: o failover ainda
/// segura a `trava_sessao`, e o aviso à sessão espera por ela. A volta à conta primária antes
/// de um envio (`retorno_primaria`) não é troca no limite: nada aqui.
pub fn ao_aplicar_troca(srv: &Arc<Srv>, ev: &Value, no_id: &str) {
    if ev["motivo"].as_str() == Some("retorno_primaria") || srv.nucleo().is_none() {
        return;
    }
    let srv = Arc::clone(srv);
    let ev = ev.clone();
    let no = no_id.to_owned();
    tokio::spawn(async move {
        registrar_e_avisar_troca(&srv, &ev, &no, util::agora_unix().saturating_mul(1000)).await;
    });
}

async fn apelido_da_conta(pool: &SqlitePool, conta_id: &str) -> String {
    if conta_id.is_empty() {
        return String::new();
    }
    sqlx::query_scalar::<_, String>("SELECT apelido FROM agentes_contas WHERE conta_id = ?1")
        .bind(conta_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// M2: registro da troca e aviso na conversa (ver [`ao_aplicar_troca`]). Devolve o texto
/// mandado à sessão (`None`: não é conversa do Orquestrador, a sessão fechou ou mudou de nó,
/// a fila da sessão já seguiu sozinha, ou o nó recusou).
pub async fn registrar_e_avisar_troca(
    srv: &Arc<Srv>,
    ev: &Value,
    no_id: &str,
    agora_ms: i64,
) -> Option<String> {
    let n = srv.nucleo()?;
    let texto = |k: &str| ev[k].as_str().unwrap_or_default().trim().to_owned();
    let sessao = texto("sessao_id");
    if !util::id_valido(&sessao) {
        return None;
    }
    let pool = srv.banco.pool_nucleo();
    let (de, para) = (texto("de_conta_id"), texto("para_conta_id"));
    let troca = TrocaAplicada {
        agente: texto("provedor"),
        sessao: sessao.clone(),
        antes_agente: None,
        antes_sessao: None,
        para_modelo: Some(texto("modelo")).filter(|m| !m.is_empty()),
        de_conta: apelido_da_conta(pool, &de).await,
        para_conta: if para == de {
            String::new()
        } else {
            apelido_da_conta(pool, &para).await
        },
        motivo: texto("motivo"),
    };
    let aviso = match n.equipe.registrar_troca_aplicada(&troca, agora_ms).await {
        Ok(Some(a)) => a,
        Ok(None) => return None,
        Err(e) => {
            util::registrar(&format!(
                "registrar a troca de modelo ({sessao}): {}",
                e.mensagem
            ));
            return None;
        }
    };

    let _trava = srv.agentes.trava_sessao(&sessao).lock_owned().await;
    let sess = srv.banco.ler::<Value>(SESSOES, &sessao).ok().flatten()?;
    if matches!(sess["estado"].as_str(), Some("fechada" | "encerrada"))
        || sess["no"].as_str() != Some(no_id)
    {
        return None;
    }
    // Como a retomada da espera (`agentes_limites`): `fila.soltar` primeiro; se a fila da
    // sessão tinha mensagens e seguiu com elas, o aviso fica só no registro.
    let prazo = Duration::from_secs(srv.cfg.prazo_comando_s.min(10));
    // P-2: soltura automática (`automatico`): a parada de propósito fica, e com ela o aviso
    // não entra na fila da conversa que a pessoa parou.
    let soltar = crate::agentes_contas::encaminhar_no(
        srv,
        no_id,
        "fila.soltar",
        json!({"sessao": sessao, "automatico": true}),
        prazo,
    )
    .await;
    let Ok(crate::comandos::Resultado::Resposta(v)) = soltar else {
        return None;
    };
    if v["ok"] != true {
        return None;
    }
    let r = &v["resultado"];
    if crate::agentes_limites::fila_seguiu_parada(r) {
        return None;
    }
    let seguiu = r["retomou"].as_bool() == Some(true)
        || ["liberados", "soltos", "itens", "quantidade"]
            .iter()
            .any(|k| r[*k].as_u64().unwrap_or(0) > 0);
    if seguiu {
        return None;
    }
    // O nó não reenvia o turno cortado pelo limite, mas depois de `trocar_perfil`/`definir` ele
    // já anda a fila (`tentar_andar`, src/sessao.rs:3816 do nó): se o único item dela começou,
    // `fila.soltar` responde `itens: 0` com turno em curso, e o aviso viraria turno a mais.
    let agora = srv
        .banco
        .ler::<Value>(SESSOES, &sessao)
        .ok()
        .flatten()
        .unwrap_or(sess);
    if agora["estado"].as_str() == Some("rodando") || !agora["turno"].is_null() {
        return None;
    }
    let env = crate::agentes_contas::encaminhar_no(
        srv,
        no_id,
        "sessao.enviar",
        json!({"sessao": sessao, "origem": "aplicativo", "texto": aviso.texto}),
        Duration::from_secs(srv.cfg.prazo_comando_s.min(20)),
    )
    .await;
    match env {
        Ok(crate::comandos::Resultado::Resposta(v)) if v["ok"] == true => Some(aviso.texto),
        _ => {
            util::registrar(&format!("aviso da troca de modelo não entrou ({sessao})"));
            None
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;
    use nucleo_equipe::benchmarks::{OpcoesResolverModelo, PerfilBenchmark, resolver_modelo};

    async fn pool_contas_teste() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query(
            "CREATE TABLE agentes_contas (\
                conta_id TEXT PRIMARY KEY, \
                escopo_conta TEXT NOT NULL, \
                dono_pessoa TEXT, \
                provedor TEXT NOT NULL, \
                tipo TEXT NOT NULL, \
                pausada INTEGER NOT NULL DEFAULT 0, \
                estado_conta TEXT NOT NULL DEFAULT 'ativa', \
                ciclo TEXT NOT NULL DEFAULT 'vigente'\
            )",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TABLE agentes_contas_alcance (\
                conta_id TEXT NOT NULL, \
                pessoa TEXT NOT NULL, \
                provedor TEXT NOT NULL\
            )",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TABLE agentes_contas_perfis (\
                conta_id TEXT NOT NULL, \
                no_id TEXT NOT NULL, \
                estado_local TEXT NOT NULL, \
                opcoes_json TEXT\
            )",
        )
        .execute(&pool)
        .await
        .unwrap();
        pool
    }

    #[tokio::test]
    async fn modelo_ausente_em_opcoes_medidas_e_ranking_ignoram_gemini_helium_e_contas_em_erro() {
        let pool = pool_contas_teste().await;

        let opcoes_pronto = json!({
            "config": [{
                "id": "model",
                "category": "model",
                "options": [
                    {"value": "gemini-4-neon", "name": "Gemini 4 Neon"},
                    {"value": "gemini-4-hydrogen", "name": "Gemini 4 Hydrogen"}
                ]
            }]
        })
        .to_string();
        let opcoes_erro_velho = json!({
            "modelos": ["gemini-helium", "gemini-4-neon"]
        })
        .to_string();

        // Conta ativa e pronta no nó Casa: só tem neon e hydrogen.
        sqlx::query(
            "INSERT INTO agentes_contas (conta_id, escopo_conta, dono_pessoa, provedor, tipo, pausada, estado_conta, ciclo) \
             VALUES ('ct_ag_pronta', 'pessoal', 'leo', 'antigravity', 'login_assinatura', 0, 'ativa', 'vigente')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO agentes_contas_alcance (conta_id, pessoa, provedor) \
             VALUES ('ct_ag_pronta', 'leo', 'antigravity')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO agentes_contas_perfis (conta_id, no_id, estado_local, opcoes_json) \
             VALUES ('ct_ag_pronta', 'no-casa', 'pronto', ?1)",
        )
        .bind(&opcoes_pronto)
        .execute(&pool)
        .await
        .unwrap();

        // Conta em erro com `opcoes_json` antigo citando `gemini-helium`: não pode mascarar a ausência.
        sqlx::query(
            "INSERT INTO agentes_contas (conta_id, escopo_conta, dono_pessoa, provedor, tipo, pausada, estado_conta, ciclo) \
             VALUES ('ct_ag_quebrada', 'pessoal', 'leo', 'antigravity', 'login_assinatura', 0, 'indisponivel', 'vigente')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO agentes_contas_alcance (conta_id, pessoa, provedor) \
             VALUES ('ct_ag_quebrada', 'leo', 'antigravity')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO agentes_contas_perfis (conta_id, no_id, estado_local, opcoes_json) \
             VALUES ('ct_ag_quebrada', 'no-casa', 'erro', ?1)",
        )
        .bind(&opcoes_erro_velho)
        .execute(&pool)
        .await
        .unwrap();

        assert!(
            modelo_ausente_em_opcoes_medidas(
                &pool,
                "leo",
                Some("no-casa"),
                "antigravity",
                "gemini-helium"
            )
            .await
        );
        assert!(
            !modelo_ausente_em_opcoes_medidas(
                &pool,
                "leo",
                Some("no-casa"),
                "antigravity",
                "gemini-4-neon"
            )
            .await
        );
        assert!(
            !modelo_ausente_em_opcoes_medidas(
                &pool,
                "leo",
                Some("no-casa"),
                "antigravity",
                "gemini-4-hydrogen"
            )
            .await
        );

        let conta = conta_da_pessoa_para_abertura(&pool, "leo", Some("no-casa"))
            .await
            .unwrap();
        let mods_ag: Vec<&str> = conta
            .opcoes
            .get("antigravity")
            .unwrap()
            .modelos
            .iter()
            .map(|m| m.valor.as_str())
            .collect();
        assert!(!mods_ag.contains(&"gemini-helium"), "{mods_ag:?}");
        assert!(mods_ag.contains(&"gemini-4-neon"), "{mods_ag:?}");
        assert!(mods_ag.contains(&"gemini-4-hydrogen"), "{mods_ag:?}");

        let func = FuncionarioModeloRef {
            papel: "especialista".to_owned(),
            especialidade: "copy_conteudo".to_owned(),
            modo_modelo: "benchmark".to_owned(),
            harness: "claude".to_owned(),
            modelo: "sonnet".to_owned(),
            esforco: "high".to_owned(),
            conta: String::new(),
            fallback_harness: String::new(),
            fallback_modelo: String::new(),
        };
        let mut rankings = HashMap::new();
        rankings.insert(
            "copy_conteudo".to_owned(),
            vec![
                EntradaRanking {
                    harness: "antigravity".to_owned(),
                    modelo: "gemini-helium".to_owned(),
                    esforco: "xhigh".to_owned(),
                    esforco_economico: Some("medium".to_owned()),
                    nome: "Gemini Helium".to_owned(),
                    score: 65.3,
                    elo: None,
                    preco_in: None,
                    preco_out: None,
                    motivo: "top1".to_owned(),
                    fixado: None,
                },
                EntradaRanking {
                    harness: "antigravity".to_owned(),
                    modelo: "gemini-4-neon".to_owned(),
                    esforco: "high".to_owned(),
                    esforco_economico: Some("medium".to_owned()),
                    nome: "Gemini 4 Neon".to_owned(),
                    score: 63.8,
                    elo: None,
                    preco_in: None,
                    preco_out: None,
                    motivo: "top2".to_owned(),
                    fixado: None,
                },
            ],
        );
        let ausentes =
            modelos_ausentes_no_ranking(&pool, "leo", Some("no-casa"), &func, &rankings).await;
        assert!(
            ausentes.contains("antigravity:gemini-helium"),
            "{ausentes:?}"
        );
        assert!(
            !ausentes.contains("antigravity:gemini-4-neon"),
            "{ausentes:?}"
        );

        let res = resolver_modelo(
            &func,
            &rankings,
            &OpcoesResolverModelo {
                perfil: PerfilBenchmark::Desempenho,
                limitados: Some(&ausentes),
                ..Default::default()
            },
        );
        assert_eq!(res.harness, "antigravity");
        assert_eq!(res.modelo, "gemini-4-neon");

        // Se existir uma conta ativa e pronta sem medição (`{}`), não gera falso positivo.
        sqlx::query(
            "INSERT INTO agentes_contas (conta_id, escopo_conta, dono_pessoa, provedor, tipo, pausada, estado_conta, ciclo) \
             VALUES ('ct_ag_sem_med', 'pessoal', 'leo', 'antigravity', 'login_assinatura', 0, 'ativa', 'vigente')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO agentes_contas_alcance (conta_id, pessoa, provedor) \
             VALUES ('ct_ag_sem_med', 'leo', 'antigravity')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO agentes_contas_perfis (conta_id, no_id, estado_local, opcoes_json) \
             VALUES ('ct_ag_sem_med', 'no-casa', 'pronto', '{}')",
        )
        .execute(&pool)
        .await
        .unwrap();

        assert!(
            !modelo_ausente_em_opcoes_medidas(
                &pool,
                "leo",
                Some("no-casa"),
                "antigravity",
                "gemini-helium"
            )
            .await
        );
    }
}
