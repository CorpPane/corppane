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

use nucleo_equipe::benchmarks::{ContaDaPessoa, OpcaoDaConta, OpcoesAgente};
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
    let Ok(conta) = conta_da_pessoa(n.pool_nucleo(), pessoa, no_opt).await else {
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
