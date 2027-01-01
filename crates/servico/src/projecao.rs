//! Projeção (S-34, S-35, S-36): estado atual de nós, sessões, filas e
//! permissões pendentes, atualizado na mesma transação que avança o
//! `ultimo_seq` do nó. Evento de nome desconhecido é gravado e confirmado,
//! e aqui só é ignorado. `sinais_texto` e `mascarado` do envelope vão
//! intactos para a permissão pendente.

use serde_json::{Value, json};

use crate::banco::{self, PERMISSOES, Res, SESSOES, Tx};
use crate::canal::No;

pub fn chave_permissao(sessao: &str, pedido: &str) -> String {
    format!("{sessao}\u{1f}{pedido}")
}

/// Cria o registro da sessão quando ainda não existe.
pub fn sessao_nova(sessao: &str, no: &str, dono: Option<&str>, dados: &Value) -> Value {
    json!({
        "sessao": sessao, "no": no, "dono_sessao": dono, "estado": "livre",
        "agente": dados["agente"], "perfil": dados["perfil"], "pasta": dados["pasta"], "modo": dados["modo"],
        "modelo": dados.get("modelo"), "esforco": dados.get("esforco"),
        "turno": null, "fila": null, "criada_em": crate::util::agora(), "ultima_atividade": crate::util::agora(),
    })
}

/// Junta um retrato `no.estado` novo ao último guardado do nó.
///
/// O motor manda no sinal de vida (30 s) só os campos obrigatórios; `politica`, `agentes`,
/// `perfis` e os demais do retrato completo só vêm no comando `no.estado` (contrato, 4.6).
/// Trocar o retrato inteiro a cada batida apagava o completo: quem lê
/// `ultimo_no_estado["perfis"]` ou `["politica"]` ficava sem nada 30 s depois.
///
/// - retrato com `politica` (só o completo traz, sempre) substitui o guardado por inteiro;
/// - retrato reduzido sobrepõe as suas chaves ao guardado e mantém as demais;
/// - retrato que não é objeto (defeito do nó) não apaga o guardado.
pub fn mesclar_retrato_no(anterior: Option<&Value>, novo: &Value) -> Value {
    let Some(novo_obj) = novo.as_object() else {
        return anterior.cloned().unwrap_or_else(|| novo.clone());
    };
    if novo_obj.contains_key("politica") {
        return novo.clone();
    }
    match anterior.and_then(Value::as_object) {
        Some(ant) => {
            let mut junto = ant.clone();
            for (k, v) in novo_obj {
                junto.insert(k.clone(), v.clone());
            }
            Value::Object(junto)
        }
        None => novo.clone(),
    }
}

fn atualizar_interrompida_por_estado(s: &mut Value, estado: Option<&str>, valor_evento: Option<&Value>) {
    if let Some(i) = valor_evento {
        s["interrompida"] = i.clone();
    } else if matches!(
        estado,
        Some("livre" | "rodando" | "fechada" | "dormindo" | "aguardando_permissao" | "esperando_permissao")
    ) {
        // Motores anteriores omitiam `"interrompida": false` ao sair de `erro`.
        s["interrompida"] = json!(false);
    }
}

fn limpar_turno_por_estado(s: &mut Value, estado: Option<&str>) {
    // P-19: o motor não emite `turno.fim` sintético ao reiniciar; ao transitar para qualquer
    // estado fora de execução, o `turno` projetado precisa ser limpo para que `reconciliar_rodando`
    // e a retomada automática não fiquem presos indefinidamente em `rodando = 1`.
    if matches!(
        estado,
        Some("erro" | "dormindo" | "livre" | "fechada" | "parada_no_limite")
    ) {
        s["turno"] = Value::Null;
    }
}

/// Aplica um evento na projeção. Retorna `true` somente quando uma `sessao.aberta`
/// inédita consumiu a `AberturaEmVoo` corrente do nó.
pub fn aplicar(
    tx: &mut Tx<'_>,
    no: &mut No,
    e: &Value,
    evento_id: Option<u64>,
    em_voo: Option<&crate::AberturaEmVoo>,
) -> Res<bool> {
    let nome = e["nome"].as_str().unwrap_or_default();
    let d = &e["dados"];
    if nome == "no.estado" {
        // S-34: último retrato e hora do sinal de vida; não vai a eventos.db.
        // Sem apagar o retrato completo a cada sinal de vida reduzido.
        no.ultimo_no_estado = Some(mesclar_retrato_no(no.ultimo_no_estado.as_ref(), d));
        no.sinal_de_vida = e["hora"].as_str().map(str::to_owned);
        return Ok(false);
    }
    let Some(sessao) = e["sessao"].as_str() else {
        return Ok(false);
    };
    let existente: Option<Value> = banco::ler(tx, SESSOES, sessao)?;
    let nova_sessao = existente.is_none();
    let mut s = match existente {
        // Sessão com o mesmo identificador vinda de outro nó: não mistura.
        Some(s) if s["no"] != no.no.as_str() => return Ok(false),
        Some(s) => s,
        None if nome == "sessao.aberta" => {
            sessao_nova(sessao, &no.no, em_voo.map(|v| v.pessoa.as_str()), d)
        }
        None => return Ok(false),
    };
    // Só aplica (e consome) `em_voo` quando a `sessao.aberta` cria um registro novo.
    // Quando a `resposta` de uma abertura anterior chegou antes da `sessao.aberta`
    // (contrato §5.2), `SESSOES[sessao]` já existe com dono/mãe/delegação corretos:
    // não podemos aplicar nem consumir o `em_voo` de uma abertura posterior.
    let mut consumiu_em_voo = false;
    if nome == "sessao.aberta"
        && nova_sessao
        && let Some(v) = em_voo
    {
        consumiu_em_voo = true;
        if s["dono_sessao"].is_null() {
            s["dono_sessao"] = json!(v.pessoa);
        }
        // Também cobre abertura que voltou 202 (`em_andamento`) antes da `sessao.aberta`.
        if s["dono_sessao"] == v.pessoa.as_str() {
            if s.get("area").is_none_or(Value::is_null)
                && let Some(ar) = &v.area
            {
                s["area"] = json!(ar);
            }
            if s.get("sessao_mae").is_none()
                && let Some(m) = &v.sessao_mae
                && m != sessao
            {
                s["sessao_mae"] = json!(m);
                banco::registrar_vinculo_tx(tx, m, sessao)?;
            }
            if s.get("delegacao").is_none()
                && let Some(del) = &v.delegacao
            {
                s["delegacao"] = del.clone();
            }
            if s.get("tarefa_id").is_none_or(Value::is_null)
                && let Some(tid) = &v.tarefa_id
            {
                s["tarefa_id"] = json!(tid);
            }
            if s.get("item_id").is_none_or(Value::is_null)
                && let Some(iid) = v.item_id
            {
                s["item_id"] = json!(iid);
            }
            // S6: em abertura tardia (`202 Accepted`) onde `sessao.aberta` chega antes de
            // `resposta`, preserva `reserva` e grava `agentes_contas_conversas` na MESMA
            // transação antes de `canal.rs` remover `srv.em_voo[no]`.
            if s.get("reserva").is_none()
                && let Some(resv) = v.dados.get("reserva").filter(|x| x.is_array())
            {
                s["reserva"] = resv.clone();
            }
        }
    }
    match nome {
        "sessao.aberta" => {
            for k in [
                "agente",
                "perfil",
                "pasta",
                "modo",
                "modelo",
                "esforco",
                "servidores_ferramentas",
                "config_imposta",
            ] {
                if let Some(v) = d.get(k) {
                    s[k] = v.clone();
                }
            }
        }
        "sessao.estado" => {
            s["estado"] = d["estado"].clone();
            // S-28: sessão `fechada` ou em `erro` derruba as credenciais dela.
            if matches!(d["estado"].as_str(), Some("fechada" | "erro")) {
                crate::ferramentas::revogar_sessao_tx(
                    tx,
                    &no.no,
                    sessao,
                    "sessao.estado",
                    |_| true,
                )?;
            }
            s["motivo"] = d.get("motivo").cloned().unwrap_or(Value::Null);
            atualizar_interrompida_por_estado(&mut s, d["estado"].as_str(), d.get("interrompida"));
            limpar_turno_por_estado(&mut s, d["estado"].as_str());
            if d["estado"].as_str() == Some("fechada") {
                s["segundo_plano_interno"] = Value::Null;
                s["segundo_plano"] = Value::Null;
                s["segundo_plano_comandos"] = Value::Null;
            }
        }
        "sessao.segundo_plano" => {
            let ativo = d["ativo"].as_bool().unwrap_or(false);
            let origem = d["origem"].as_str().unwrap_or_default();
            let motivo = d["motivo"].as_str().unwrap_or_default();
            if origem == "motor" {
                s["segundo_plano_interno"] = d.clone();
                if !ativo {
                    s["segundo_plano_comandos"] = Value::Null;
                }
            } else {
                s["segundo_plano"] = d.clone();
                if !ativo && motivo == "parada_usuario" {
                    if let Some(sp_int) = s
                        .get_mut("segundo_plano_interno")
                        .and_then(Value::as_object_mut)
                    {
                        sp_int.insert("ativo".to_owned(), json!(false));
                        sp_int.insert("motivo".to_owned(), json!("parada_usuario"));
                    }
                    s["segundo_plano_comandos"] = Value::Null;
                }
            }
        }
        "sessao.info" => {
            for k in ["titulo", "comandos", "modo", "modelo", "esforco"] {
                if let Some(v) = d.get(k) {
                    aplicar_campo_sessao_info(&mut s, k, v);
                }
            }
        }
        "turno.inicio" => {
            s["turno"] = d["turno"].clone();
            s["interrompida"] = json!(false);
            if let Some(orig) = d
                .get("origem")
                .and_then(Value::as_str)
                .filter(|o| !o.is_empty())
            {
                s["ultima_origem_turno"] = json!(orig);
            }
        }
        "turno.fim" => {
            s["turno"] = Value::Null;
            s["interrompida"] = json!(false);
            s["ultimo_turno_fim"] = d.clone();
        }
        "fila.mudou" => s["fila"] = d.clone(),
        "uso" => s["contexto"] = json!({"usado": d["contexto_usado"], "janela": d["janela"]}),
        "permissao.pedida" => {
            let pedido = d["pedido"].as_str().unwrap_or_default();
            let mut p = json!({"sessao": sessao, "no": no.no, "pendente": true, "evento_id": evento_id,
                "sinais_texto": e.get("sinais_texto").cloned().unwrap_or(json!([])), "mascarado": e.get("mascarado").cloned().unwrap_or(json!(false))});
            for k in [
                "pedido",
                "turno",
                "chamada",
                "tipo_ferramenta",
                "titulo",
                "conteudo_cru",
                "resumo",
                "caminhos",
                "fora_da_pasta",
                "opcoes",
                "vence_em",
            ] {
                p[k] = d.get(k).cloned().unwrap_or(Value::Null);
            }
            if p["turno"].is_null() {
                p["turno"] = e["turno"].clone();
            }
            banco::gravar(tx, PERMISSOES, &chave_permissao(sessao, pedido), &p)?;
        }
        "permissao.encerrada" => {
            let pedido = d["pedido"].as_str().unwrap_or_default();
            let k = chave_permissao(sessao, pedido);
            if let Some(mut p) = banco::ler::<Value>(tx, PERMISSOES, &k)? {
                p["pendente"] = json!(false);
                p["motivo_encerramento"] = d["motivo"].clone();
                banco::gravar(tx, PERMISSOES, &k, &p)?;
            }
        }
        "limite" | "conta.estado" | "troca" | "aviso" | "lacuna" | "erro" => {
            if nome == "aviso"
                && d["detalhes"]["evento"].as_str() == Some("comando_promovido_segundo_plano")
            {
                let mut lista = s
                    .get("segundo_plano_comandos")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let chamada = d["detalhes"]["chamada"].as_str().unwrap_or_default();
                if !chamada.is_empty()
                    && !lista
                        .iter()
                        .any(|item| item["chamada"].as_str() == Some(chamada))
                {
                    lista.push(json!({
                        "chamada": chamada,
                        "decorrido_s": d["detalhes"]["decorrido_s"],
                        "mensagem": d["mensagem"],
                    }));
                    if lista.len() > 16 {
                        lista.drain(..lista.len() - 16);
                    }
                    s["segundo_plano_comandos"] = Value::Array(lista);
                }
            }
            s[format!("ultimo_{}", nome.replace('.', "_"))] = d.clone();
        }
        // Evento desconhecido (revisão futura): fica só gravado (S-36).
        _ => {}
    }
    let _ = crate::gasto::aplicar_evento_sessao(&mut s, nome, d, e["turno"].as_str());
    if let Some(h) = e["hora"].as_str() {
        s["ultima_atividade"] = json!(h);
    }
    if let Some(id) = evento_id {
        s["ultimo_evento_id"] = json!(id);
    }
    banco::gravar(tx, SESSOES, sessao, &s)?;
    // S6 + R5 (ALTO): em abertura tardia (`202 Accepted`) onde `sessao.aberta` chega antes de
    // `resposta`, tenta persistir `agentes_contas_conversas` sob `SAVEPOINT` na mesma transação
    // de `servico_sessoes` sem derrubar o lote nem desconectar o WS se a conta ficou inelegível.
    if consumiu_em_voo
        && let Some(v) = em_voo
        && s["dono_sessao"] == v.pessoa.as_str()
        && let Some((ref prov, ref cr)) = v.conta_resolvida
    {
        let _ = crate::agentes_contas::tentar_registrar_conta_da_conversa_tx(
            tx,
            sessao,
            &v.pessoa,
            &no.no,
            prov,
            &cr.conta_id,
            cr.escolha,
            "sessao.aberta",
        )?;
    }
    Ok(consumiu_em_voo)
}

pub(crate) fn eh_titulo_generico_sessao(t: &str) -> bool {
    let low = t.trim().to_ascii_lowercase();
    low.is_empty()
        || low.starts_with("continuação")
        || low.starts_with("continuacao")
        || low.starts_with("automatic model")
        || low.starts_with("model limit auto-switch")
        || low.starts_with("session continuation")
}

fn aplicar_campo_sessao_info(s: &mut Value, k: &str, v: &Value) {
    if k == "titulo" {
        let atual = s["titulo"].as_str().map(str::trim).unwrap_or("");
        if s["titulo_fixo"].as_bool() == Some(true) && !atual.is_empty() {
            return;
        }
        if let Some(novo) = v.as_str()
            && eh_titulo_generico_sessao(novo)
            && ((!atual.is_empty() && !eh_titulo_generico_sessao(atual))
                || s.get("continuacao_de")
                    .and_then(Value::as_str)
                    .is_some_and(|x| !x.trim().is_empty()))
        {
            return;
        }
    }
    s[k] = v.clone();
}

#[cfg(test)]
mod tests {
    use super::mesclar_retrato_no;
    use serde_json::json;

    fn reduzido(mem: u64) -> serde_json::Value {
        json!({"motor": "1", "contrato": [1], "sessoes_abertas": 0, "sessoes_rodando": 0,
               "sessoes_acordadas": 0, "memoria_bytes": mem})
    }

    #[test]
    fn sinal_de_vida_reduzido_nao_apaga_o_retrato_completo() {
        let completo = json!({"motor": "1", "contrato": [1], "sessoes_abertas": 2, "sessoes_rodando": 1,
            "sessoes_acordadas": 1, "memoria_bytes": 10,
            "politica": {"valida": true, "teto_sessoes_acordadas": 4},
            "perfis": [{"nome": "p1", "tipo": "chave_api", "estado": "pronto"}],
            "agentes": [{"agente": "claude", "instalado": true}]});
        let j = mesclar_retrato_no(Some(&completo), &reduzido(99));
        assert_eq!(j["memoria_bytes"], 99, "o reduzido atualiza o que traz");
        assert_eq!(j["sessoes_abertas"], 0);
        assert_eq!(j["politica"]["teto_sessoes_acordadas"], 4, "{j}");
        assert_eq!(j["perfis"][0]["nome"], "p1");
        assert_eq!(j["agentes"][0]["agente"], "claude");
    }

    #[test]
    fn retrato_completo_novo_substitui_por_inteiro() {
        let velho =
            json!({"politica": {"valida": true}, "perfis": [{"nome": "sumiu"}], "rede": {"x": 1}});
        let novo = json!({"motor": "2", "politica": {"valida": false}, "perfis": []});
        let j = mesclar_retrato_no(Some(&velho), &novo);
        assert_eq!(j, novo, "o completo não herda perfil nem bloco antigo");
    }

    #[test]
    fn sem_anterior_ou_retrato_invalido() {
        assert_eq!(mesclar_retrato_no(None, &reduzido(1)), reduzido(1));
        let ant = reduzido(5);
        assert_eq!(
            mesclar_retrato_no(Some(&ant), &json!(null)),
            ant,
            "lixo não apaga"
        );
        assert_eq!(mesclar_retrato_no(None, &json!("x")), json!("x"));
    }

    #[test]
    fn sessao_info_respeita_titulo_fixo_de_failover() {
        let mut s = json!({
            "titulo": "Janelas de atribuição Mercado Livre",
            "titulo_fixo": true,
            "modelo": "gemini-4-neon"
        });
        super::aplicar_campo_sessao_info(
            &mut s,
            "titulo",
            &json!("Continuação Da Conversa Anterior"),
        );
        assert_eq!(s["titulo"], "Janelas de atribuição Mercado Livre");
        super::aplicar_campo_sessao_info(&mut s, "modelo", &json!("gemini-4-neon-v2"));
        assert_eq!(s["modelo"], "gemini-4-neon-v2");

        let mut s_livre = json!({ "titulo": "Antigo" });
        super::aplicar_campo_sessao_info(&mut s_livre, "titulo", &json!("Novo título"));
        assert_eq!(s_livre["titulo"], "Novo título");

        // Título genérico de troca automática nunca sobrescreve título real (mesmo sem titulo_fixo).
        super::aplicar_campo_sessao_info(
            &mut s_livre,
            "titulo",
            &json!("Automatic Model Switch Continuation"),
        );
        assert_eq!(s_livre["titulo"], "Novo título");

        // Sessão de continuação sem título ainda também ignora título genérico do adaptador.
        let mut s_cont = json!({ "continuacao_de": "sess-anterior" });
        super::aplicar_campo_sessao_info(
            &mut s_cont,
            "titulo",
            &json!("Automatic Model Switch Continuation"),
        );
        assert!(s_cont.get("titulo").is_none());

        // Mas um título real posterior substitui um título genérico legado.
        let mut s_legado = json!({ "titulo": "Automatic Model Switch Continuation" });
        super::aplicar_campo_sessao_info(
            &mut s_legado,
            "titulo",
            &json!("Auditoria quedas HP"),
        );
        assert_eq!(s_legado["titulo"], "Auditoria quedas HP");
    }

    #[test]
    fn sessao_estado_limpa_interrompida_ao_sair_de_erro_mesmo_sem_campo_explicito() {
        let mut s = json!({ "estado": "erro", "interrompida": true });
        super::atualizar_interrompida_por_estado(&mut s, Some("livre"), None);
        assert_eq!(s["interrompida"], json!(false));

        s["interrompida"] = json!(true);
        super::atualizar_interrompida_por_estado(&mut s, Some("rodando"), Some(&json!(false)));
        assert_eq!(s["interrompida"], json!(false));

        s["interrompida"] = json!(false);
        super::atualizar_interrompida_por_estado(&mut s, Some("erro"), Some(&json!(true)));
        assert_eq!(s["interrompida"], json!(true));

        // Novo evento `erro` sem campo explícito preserva a flag atual.
        super::atualizar_interrompida_por_estado(&mut s, Some("erro"), None);
        assert_eq!(s["interrompida"], json!(true));
    }

    #[test]
    fn sessao_estado_limpa_turno_ao_sair_de_rodando() {
        for estado in ["erro", "dormindo", "livre", "fechada", "parada_no_limite"] {
            let mut s = json!({ "estado": "rodando", "turno": "turno-123" });
            super::limpar_turno_por_estado(&mut s, Some(estado));
            assert!(
                s["turno"].is_null(),
                "estado '{estado}' deveria limpar turno na projeção"
            );
        }
        for estado in ["rodando", "esperando_permissao", "aguardando_permissao"] {
            let mut s = json!({ "estado": "rodando", "turno": "turno-123" });
            super::limpar_turno_por_estado(&mut s, Some(estado));
            assert_eq!(
                s["turno"],
                json!("turno-123"),
                "estado '{estado}' deve preservar turno aberto"
            );
        }
    }
}
