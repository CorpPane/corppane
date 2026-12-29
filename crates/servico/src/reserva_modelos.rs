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

/// Canoniza valor de opção de modelo no mesmo molde do motor (`["rota","modelo"]` → `"rota:modelo"`).
pub fn canonizar_valor_modelo(valor: &str) -> String {
    let limpo = valor.trim();
    if limpo.starts_with('[')
        && let Ok(partes) = serde_json::from_str::<Vec<String>>(limpo)
        && let [rota, modelo] = partes.as_slice()
        && !rota.trim().is_empty()
        && !modelo.trim().is_empty()
    {
        return format!("{}:{}", rota.trim(), modelo.trim());
    }
    limpo.to_owned()
}

/// Uma opção da medição da conta (`agentes_contas_perfis.opcoes_json`): texto puro ou
/// objeto com `id`/`valor`/`value` e `nome`/`name`.
fn opcao(item: &Value) -> Option<OpcaoDaConta> {
    let bruto = item
        .as_str()
        .or_else(|| item["id"].as_str())
        .or_else(|| item["valor"].as_str())
        .or_else(|| item["value"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let valor = canonizar_valor_modelo(bruto);
    if valor.is_empty() {
        return None;
    }
    let nome = item["nome"]
        .as_str()
        .or_else(|| item["name"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| valor.clone());
    Some(OpcaoDaConta { valor, nome })
}

fn juntar(lista: &mut Vec<OpcaoDaConta>, novas: Option<&Vec<Value>>) {
    for o in novas.into_iter().flatten().filter_map(opcao) {
        if !lista.iter().any(|x| x.valor.eq_ignore_ascii_case(&o.valor)) {
            lista.push(o);
        }
    }
}

fn categoria_corresponde(item: &Value, campo_cat: &str, cat_alvo: &str, ids_alvo: &[&str]) -> bool {
    if let Some(cat) = item[campo_cat]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return cat.eq_ignore_ascii_case(cat_alvo);
    }
    item["id"]
        .as_str()
        .map(str::trim)
        .is_some_and(|id| ids_alvo.iter().any(|alvo| id.eq_ignore_ascii_case(alvo)))
}

fn coletar_de_opcoes_contrato(
    v: &Value,
    cat_alvo: &str,
    ids_alvo: &[&str],
    destino: &mut Vec<OpcaoDaConta>,
) {
    let Some(arr) = v["opcoes"].as_array() else {
        return;
    };
    for item in arr {
        if !categoria_corresponde(item, "categoria", cat_alvo, ids_alvo) {
            continue;
        }
        juntar(destino, item["valores"].as_array());
    }
}

fn coletar_de_config_acp(
    v: &Value,
    cat_alvo: &str,
    ids_alvo: &[&str],
    destino: &mut Vec<OpcaoDaConta>,
) {
    let Some(arr) = v["config"].as_array() else {
        return;
    };
    for item in arr {
        if let Some(tipo) = item["type"].as_str()
            && !tipo.eq_ignore_ascii_case("select")
        {
            continue;
        }
        if !categoria_corresponde(item, "category", cat_alvo, ids_alvo) {
            continue;
        }
        let Some(opts) = item["options"].as_array() else {
            continue;
        };
        for x in opts {
            if x.get("group").is_some() {
                juntar(destino, x["options"].as_array());
            } else if let Some(o) = opcao(x)
                && !destino
                    .iter()
                    .any(|e| e.valor.eq_ignore_ascii_case(&o.valor))
            {
                destino.push(o);
            }
        }
    }
}

/// Extrai `(modelos, esforcos)` de `agentes_contas_perfis.opcoes_json`, suportando:
/// 1) formato direto (`{"modelos": [...], "esforcos": [...]}`),
/// 2) formato canônico gravado pelo motor (`{"opcoes": [{"categoria":"model","valores":[...]}]}`),
/// 3) formato cru ACP (`{"config": [{"category":"model","type":"select","options":[...]}]}`).
pub(crate) fn extrair_opcoes_de_valor(v: &Value) -> (Vec<OpcaoDaConta>, Vec<OpcaoDaConta>) {
    let mut modelos = Vec::new();
    juntar(&mut modelos, v["modelos"].as_array());
    if modelos.is_empty() {
        coletar_de_opcoes_contrato(v, "model", &["model"], &mut modelos);
    }
    if modelos.is_empty() {
        coletar_de_config_acp(v, "model", &["model"], &mut modelos);
    }

    let mut esforcos = Vec::new();
    juntar(&mut esforcos, v["esforcos"].as_array());
    if esforcos.is_empty() {
        coletar_de_opcoes_contrato(
            v,
            "thought_level",
            &["thought_level", "reasoning_effort"],
            &mut esforcos,
        );
    }
    if esforcos.is_empty() {
        coletar_de_config_acp(
            v,
            "thought_level",
            &["thought_level", "reasoning_effort"],
            &mut esforcos,
        );
    }
    (modelos, esforcos)
}

/// Lista os IDs canônicos de modelos medidos em `agentes_contas_perfis.opcoes_json`.
/// Devolve lista vazia quando o perfil ainda não teve medição de modelos.
pub fn modelos_medidos_em_opcoes_json(opcoes_json: Option<&str>) -> Vec<String> {
    let Some(raw) = opcoes_json.map(str::trim).filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    extrair_opcoes_de_valor(&v)
        .0
        .into_iter()
        .map(|o| o.valor)
        .collect()
}

/// Confere se um perfil com `opcoes_json` oferece `modelo`.
/// Mantém fallback seguro (`true`) quando `opcoes_json` ainda não foi medido, está vazio ou não
/// possui lista de modelos; quando há modelos medidos, exige correspondência explícita.
pub fn perfil_oferece_modelo(opcoes_json: Option<&str>, modelo: &str) -> bool {
    let alvo = canonizar_valor_modelo(modelo);
    if alvo.is_empty() {
        return true;
    }
    let medidos = modelos_medidos_em_opcoes_json(opcoes_json);
    if medidos.is_empty() {
        return true;
    }
    medidos.iter().any(|m| m.eq_ignore_ascii_case(&alvo))
}

/// Atualiza a lista de modelos oferecidos dentro de `opcoes_json` a partir dos `oferecidos`
/// anunciados em runtime (`agente.opcao_indisponivel`), preservando `modos`, esforços e metadados
/// (`nome`, `descricao`, `grupo_cota`) dos modelos que continuam presentes.
pub fn atualizar_modelos_em_opcoes_json(
    opcoes_atual: Option<&str>,
    oferecidos: &[String],
) -> String {
    let mut lista: Vec<String> = Vec::new();
    for raw in oferecidos {
        let canon = canonizar_valor_modelo(raw);
        if !canon.is_empty() && !lista.iter().any(|x| x.eq_ignore_ascii_case(&canon)) {
            lista.push(canon);
        }
    }
    let mut root = opcoes_atual
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    if lista.is_empty() {
        return root.to_string();
    }

    // Preserva nome, descricao e grupo_cota conhecidos antes de substituir a lista.
    let mut meta: HashMap<String, (String, Value, Option<String>)> = HashMap::new();
    if let Some(arr) = root["opcoes"].as_array() {
        for item in arr {
            if !categoria_corresponde(item, "categoria", "model", &["model"]) {
                continue;
            }
            for v in item["valores"].as_array().into_iter().flatten() {
                if let Some(op) = opcao(v) {
                    let desc = v.get("descricao").cloned().unwrap_or(Value::Null);
                    let grupo = v["grupo_cota"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    meta.insert(op.valor.to_ascii_lowercase(), (op.nome, desc, grupo));
                }
            }
        }
    }
    for op in extrair_opcoes_de_valor(&root).0 {
        meta.entry(op.valor.to_ascii_lowercase())
            .or_insert_with(|| (op.nome, Value::Null, None));
    }

    let montar_valores_contrato = || -> Vec<Value> {
        lista
            .iter()
            .map(|val| {
                let (nome, desc, grupo) = meta
                    .get(&val.to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_else(|| (val.clone(), Value::Null, None));
                let mut item = json!({
                    "valor": val,
                    "nome": nome,
                    "descricao": desc,
                });
                if let Some(g) = grupo {
                    item["grupo_cota"] = json!(g);
                }
                item
            })
            .collect()
    };

    let montar_modelos_legado = || -> Vec<Value> {
        lista
            .iter()
            .map(|val| {
                let nome = meta
                    .get(&val.to_ascii_lowercase())
                    .map(|(n, _, _)| n.clone())
                    .unwrap_or_else(|| val.clone());
                json!({ "id": val, "nome": nome })
            })
            .collect()
    };

    let montar_options_config = || -> Vec<Value> {
        lista
            .iter()
            .map(|val| {
                let nome = meta
                    .get(&val.to_ascii_lowercase())
                    .map(|(n, _, _)| n.clone())
                    .unwrap_or_else(|| val.clone());
                json!({ "value": val, "name": nome })
            })
            .collect()
    };

    let mut atualizou_algum = false;
    if let Some(obj) = root.as_object_mut() {
        if obj.get("modelos").is_some_and(Value::is_array) {
            obj.insert("modelos".to_owned(), Value::Array(montar_modelos_legado()));
            atualizou_algum = true;
        }
        if let Some(arr) = obj.get_mut("opcoes").and_then(Value::as_array_mut) {
            let valores = montar_valores_contrato();
            if let Some(item) = arr
                .iter_mut()
                .find(|it| categoria_corresponde(it, "categoria", "model", &["model"]))
            {
                item["valores"] = Value::Array(valores);
                let atual_ok = item["atual"]
                    .as_str()
                    .map(canonizar_valor_modelo)
                    .is_some_and(|a| lista.iter().any(|x| x.eq_ignore_ascii_case(&a)));
                if !atual_ok {
                    item["atual"] = json!(lista[0]);
                }
            } else {
                arr.push(json!({
                    "id": "model",
                    "categoria": "model",
                    "atual": lista[0],
                    "valores": valores,
                }));
            }
            atualizou_algum = true;
        }
        if let Some(arr) = obj.get_mut("config").and_then(Value::as_array_mut) {
            let options = montar_options_config();
            if let Some(item) = arr.iter_mut().find(|it| {
                it["type"]
                    .as_str()
                    .is_none_or(|t| t.eq_ignore_ascii_case("select"))
                    && categoria_corresponde(it, "category", "model", &["model"])
            }) {
                item["options"] = Value::Array(options);
                let atual_ok = item["currentValue"]
                    .as_str()
                    .map(canonizar_valor_modelo)
                    .is_some_and(|a| lista.iter().any(|x| x.eq_ignore_ascii_case(&a)));
                if !atual_ok {
                    item["currentValue"] = json!(lista[0]);
                }
                atualizou_algum = true;
            }
        }
        if !atualizou_algum {
            obj.insert(
                "opcoes".to_owned(),
                json!([{
                    "id": "model",
                    "categoria": "model",
                    "atual": lista[0],
                    "valores": montar_valores_contrato(),
                }]),
            );
        }
    }
    root.to_string()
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
        let (modelos, esforcos) = extrair_opcoes_de_valor(&v);
        if modelos.is_empty() {
            continue;
        }
        let ag = por_provedor.entry(provedor).or_default();
        for o in modelos {
            if !ag
                .modelos
                .iter()
                .any(|x| x.valor.eq_ignore_ascii_case(&o.valor))
            {
                ag.modelos.push(o);
            }
        }
        for o in esforcos {
            if !ag
                .esforcos
                .iter()
                .any(|x| x.valor.eq_ignore_ascii_case(&o.valor))
            {
                ag.esforcos.push(o);
            }
        }
    }
    Ok(ContaDaPessoa {
        opcoes: por_provedor,
        provedores,
    })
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
mod testes_opcoes_perfil {
    use super::*;

    #[test]
    fn le_opcoes_reais_antigravity_deepseek_e_legado_com_fallback_seguro() {
        // Formato real de produção (agy-1dd4: só gemini-4-hydrogen, sem claude-opus-5-5 nem neon)
        let agy_so_hydrogen = json!({
            "modos": [{"id": "default", "nome": "Default"}],
            "config": [{
                "id": "model",
                "category": "model",
                "type": "select",
                "currentValue": "gemini-4-hydrogen",
                "options": [{"value": "gemini-4-hydrogen", "name": "Gemini 4 Hydrogen"}]
            }],
            "opcoes": [{
                "id": "model",
                "categoria": "model",
                "atual": "gemini-4-hydrogen",
                "valores": [{"valor": "gemini-4-hydrogen", "nome": "Gemini 4 Hydrogen", "grupo_cota": "gemini"}]
            }, {
                "id": "thought_level",
                "categoria": "thought_level",
                "atual": "high",
                "valores": [{"valor": "low", "nome": "Low"}, {"valor": "high", "nome": "High"}]
            }]
        })
        .to_string();

        assert_eq!(
            modelos_medidos_em_opcoes_json(Some(&agy_so_hydrogen)),
            vec!["gemini-4-hydrogen".to_owned()]
        );
        assert!(perfil_oferece_modelo(
            Some(&agy_so_hydrogen),
            "gemini-4-hydrogen"
        ));
        assert!(!perfil_oferece_modelo(
            Some(&agy_so_hydrogen),
            "claude-opus-5-5"
        ));
        assert!(!perfil_oferece_modelo(
            Some(&agy_so_hydrogen),
            "gemini-4-neon"
        ));

        // Formato real DeepSeek só em `config` agrupado (canoniza ["lyber","cyberseek-1214"])
        let deepseek_config = json!({
            "config": [{
                "id": "model",
                "category": "model",
                "type": "select",
                "options": [{
                    "group": "lyber",
                    "name": "Lyber AI",
                    "options": [
                        {"value": "[\"lyber\",\"cyberseek-1214\"]", "name": "CyberSeek 1214"}
                    ]
                }]
            }]
        })
        .to_string();
        assert!(perfil_oferece_modelo(
            Some(&deepseek_config),
            "lyber:cyberseek-1214"
        ));
        assert!(!perfil_oferece_modelo(
            Some(&deepseek_config),
            "deepseek-official:deepseek-v4-flash"
        ));

        // Formato legado `modelos`
        let legado = json!({
            "modelos": [{"id": "claude-opus-5-5", "nome": "Claude Opus 5.5"}],
            "esforcos": ["low", "high"]
        })
        .to_string();
        assert!(perfil_oferece_modelo(Some(&legado), "claude-opus-5-5"));
        assert!(!perfil_oferece_modelo(Some(&legado), "gemini-4-hydrogen"));

        // Fallback seguro: não medido / vazio / inválido / sem lista de modelos -> aceita
        assert!(perfil_oferece_modelo(None, "claude-opus-5-5"));
        assert!(perfil_oferece_modelo(Some(""), "claude-opus-5-5"));
        assert!(perfil_oferece_modelo(Some("{}"), "claude-opus-5-5"));
        assert!(perfil_oferece_modelo(Some("invalido"), "claude-opus-5-5"));
        assert!(perfil_oferece_modelo(
            Some(r#"{"modos":[{"id":"default"}]}"#),
            "claude-opus-5-5"
        ));
    }

    #[test]
    fn atualiza_opcoes_json_com_oferecidos_preservando_modos_e_esforco() {
        let antes = json!({
            "modos": [{"id": "default", "nome": "Default"}],
            "config": [
                {
                    "id": "model",
                    "category": "model",
                    "type": "select",
                    "currentValue": "claude-opus-5-5",
                    "options": [
                        {"value": "claude-opus-5-5", "name": "Claude Opus 5.5"},
                        {"value": "gemini-4-hydrogen", "name": "Gemini 4 Hydrogen"}
                    ]
                },
                {
                    "id": "thought_level",
                    "category": "thought_level",
                    "type": "select",
                    "currentValue": "high",
                    "options": [{"value": "high", "name": "High"}]
                }
            ],
            "opcoes": [
                {
                    "id": "model",
                    "categoria": "model",
                    "atual": "claude-opus-5-5",
                    "valores": [
                        {"valor": "claude-opus-5-5", "nome": "Claude Opus 5.5", "grupo_cota": "claude_gpt"},
                        {"valor": "gemini-4-hydrogen", "nome": "Gemini 4 Hydrogen", "grupo_cota": "gemini"}
                    ]
                },
                {
                    "id": "thought_level",
                    "categoria": "thought_level",
                    "atual": "high",
                    "valores": [{"valor": "high", "nome": "High"}]
                }
            ]
        })
        .to_string();

        let oferecidos = vec!["gemini-helium".to_owned(), "gemini-4-hydrogen".to_owned()];
        let depois = atualizar_modelos_em_opcoes_json(Some(&antes), &oferecidos);

        assert!(!perfil_oferece_modelo(Some(&depois), "claude-opus-5-5"));
        assert!(perfil_oferece_modelo(Some(&depois), "gemini-helium"));
        assert!(perfil_oferece_modelo(Some(&depois), "gemini-4-hydrogen"));

        let v: Value = serde_json::from_str(&depois).unwrap();
        assert_eq!(v["modos"][0]["id"], "default");
        let (_, esforcos) = extrair_opcoes_de_valor(&v);
        assert_eq!(esforcos.len(), 1);
        assert_eq!(esforcos[0].valor, "high");
        // Metadados conhecidos de gemini-4-hydrogen preservados
        assert_eq!(v["opcoes"][0]["valores"][1]["nome"], "Gemini 4 Hydrogen");
        assert_eq!(v["opcoes"][0]["valores"][1]["grupo_cota"], "gemini");

        // Também funciona quando `opcoes_json` era vazio
        let de_vazio = atualizar_modelos_em_opcoes_json(None, &oferecidos);
        assert!(!perfil_oferece_modelo(Some(&de_vazio), "claude-opus-5-5"));
        assert!(perfil_oferece_modelo(Some(&de_vazio), "gemini-helium"));
        assert!(perfil_oferece_modelo(Some(&de_vazio), "gemini-4-hydrogen"));
    }
}
