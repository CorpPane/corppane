//! N3-B Agenda (`c6_agenda.rs`): `POST /api/v1/agenda/tarefas/{id}/acao` (#107188).
//!
//! Cobre:
//! - contrato (`c6_agenda::ROTAS`, `api_v1::ROTAS`, `docs/api-v1.schema.json`);
//! - autenticação e autorização (401 sem login, 403 serviço S-8/S-24, 403 `so_apps`,
//!   403 sem `X-Nucleo-Acao: 1`, 403 área sem escrita);
//! - validação de entrada (400 id inválido, ação desconhecida, campo extra, `bloquear` sem motivo,
//!   `dono` inválido, `mover` com coluna inválida);
//! - 404 com código próprio `tarefa.ausente` (sem `recurso.nao_encontrado`, não aciona Auto-correção);
//! - todas as 7 ações (`aprovar`, `negar`, `concluir`, `reabrir`, `bloquear`, `dono`, `mover`)
//!   incluindo o caso reportado `vps-disco-100gb-e-cache-de-pacotes-20261223`, com reflexo imediato
//!   em `GET /api/orq/tarefas`, auditoria em `eventos.db` (`registro`) e `Idempotency-Key`.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::fs;
use std::path::Path;

use i2_comum::*;
use serde_json::{Value, json};

fn mutacao(tok: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok), origem(), acao()]
}

fn mutacao_idem(tok: &str, chave: &str) -> Vec<(&'static str, String)> {
    vec![
        bearer(tok),
        origem(),
        acao(),
        ("Idempotency-Key", chave.to_owned()),
    ]
}

fn preparar_fila(raiz_area: &Path) {
    for st in ["prontas", "em-andamento", "retomar", "bloqueadas", "concluidas"] {
        fs::create_dir_all(raiz_area.join("operacao/tarefas").join(st)).unwrap();
    }
}

fn escrever_task(raiz_area: &Path, status: &str, id: &str, extra: Value) {
    preparar_fila(raiz_area);
    let dir = raiz_area.join("operacao/tarefas").join(status).join(id);
    fs::create_dir_all(&dir).unwrap();
    let mut t = json!({
        "id": id,
        "titulo": format!("Tarefa {id}"),
        "objetivo": "Objetivo de teste",
        "status": status,
        "prioridade": 1,
        "onde": "vps",
        "created_at": "2026-12-23T14:55:00.062Z",
        "updated_at": "2026-12-28T18:45:07.220Z",
        "completed_at": null,
        "owner": null,
        "agente": null,
        "checkpoint": { "quando": null, "nota": null, "proxima_acao": null },
        "bloqueio": null,
        "tentativas": [],
        "historico": [
            { "quando": "2026-12-23T14:55:00.062Z", "evento": "criada", "por": "teste", "nota": null }
        ],
        "evidencias": []
    });
    if let (Some(o), Some(e)) = (t.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            o.insert(k.clone(), v.clone());
        }
    }
    fs::write(dir.join("task.json"), serde_json::to_vec_pretty(&t).unwrap()).unwrap();
}

#[test]
fn contrato_rota_presente_em_c6_api_v1_e_esquema() {
    let rota = ("POST", "/api/v1/agenda/tarefas/{id}/acao");
    assert!(servico::c6_agenda::ROTAS.contains(&rota));
    assert!(servico::api_v1::ROTAS.contains(&rota));
    let schema_raw = include_str!("../../../docs/api-v1.schema.json");
    let schema: Value = serde_json::from_str(schema_raw).unwrap();
    assert!(
        schema["paths"]["/api/v1/agenda/tarefas/{id}/acao"]["post"].is_object(),
        "POST /api/v1/agenda/tarefas/{{id}}/acao ausente em docs/api-v1.schema.json"
    );
}

#[tokio::test]
async fn permissoes_validacao_e_404_proprio() {
    let amb = subir().await;
    let id = "vps-disco-100gb-e-cache-de-pacotes-20261223";
    escrever_task(
        &amb.raiz_trabalho,
        "bloqueadas",
        id,
        json!({
            "bloqueio": { "motivo": "Faltam du -x", "condicao": "espera-leo: sim — rodar du" },
            "historico": [{
                "quando": "2026-12-25T18:44:04.666Z",
                "evento": "bloqueada",
                "por": "chefe-104724",
                "nota": "Faltam du -x",
                "condicao": "espera-leo: sim — rodar du"
            }]
        }),
    );
    let url = format!("/api/v1/agenda/tarefas/{id}/acao");
    let aprovar = json!({ "acao": "aprovar", "area": "trabalho" }).to_string();

    // 1) Sem login -> 401
    let r = pedir(amb.porta, "POST", &url, &[origem(), acao()], Some(&aprovar)).await;
    assert_eq!(r.status, 401);

    // 2) Sem X-Nucleo-Acao: 1 -> 403
    let r = pedir(amb.porta, "POST", &url, &[bearer(TOK_ADM), origem()], Some(&aprovar)).await;
    assert_eq!(r.status, 403);

    // 3) Conta de serviço (S-8/S-24) -> 403 em aprovar, negar e concluir
    for ac in ["aprovar", "negar", "concluir"] {
        let body = json!({ "acao": ac, "area": "trabalho" }).to_string();
        let r = pedir(amb.porta, "POST", &url, &mutacao(TOK_SVC), Some(&body)).await;
        assert_eq!(r.status, 403, "serviço barrado em {ac}: {:?}", r.json());
    }

    // 4) Conta so_apps -> 403
    let r = pedir(amb.porta, "POST", &url, &mutacao(TOK_SO_APPS), Some(&aprovar)).await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "acesso.somente_apps");

    // 5) Entradas inválidas -> 400
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/tarefas/INVALIDO_ID/acao",
        &mutacao(TOK_ADM),
        Some(&aprovar),
    )
    .await;
    assert_eq!(r.status, 400);

    for ruim in [
        json!({ "acao": "inexistente", "area": "trabalho" }),
        json!({ "acao": "bloquear", "area": "trabalho" }),
        json!({ "acao": "dono", "dono": "../etc", "area": "trabalho" }),
        json!({ "acao": "mover", "para": "em-andamento", "area": "trabalho" }),
        json!({ "acao": "concluir", "campo_desconhecido": 1 }),
    ] {
        let r = pedir(amb.porta, "POST", &url, &mutacao(TOK_ADM), Some(&ruim.to_string())).await;
        assert_eq!(r.status, 400, "esperava 400 para {ruim}: {:?}", r.json());
    }

    // 6) Tarefa inexistente -> 404 com código próprio `tarefa.ausente` (nunca `recurso.nao_encontrado`)
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/tarefas/tarefa-que-nao-existe-20270102/acao",
        &mutacao(TOK_ADM),
        Some(&json!({ "acao": "concluir", "area": "trabalho" }).to_string()),
    )
    .await;
    assert_eq!(r.status, 404, "{:?}", r.json());
    assert_eq!(r.codigo(), "tarefa.ausente");
}

#[tokio::test]
async fn fluxo_completo_7_acoes_idempotencia_e_reflexo_na_lista() {
    let amb = subir().await;
    let id = "vps-disco-100gb-e-cache-de-pacotes-20261223";
    escrever_task(
        &amb.raiz_trabalho,
        "bloqueadas",
        id,
        json!({
            "bloqueio": { "motivo": "Faltam du -x", "condicao": "espera-leo: sim — rodar du" },
            "tentativas": [{ "n": 1, "owner": "chefe-104724", "started_at": "2026-12-23T17:11:23.235Z", "ended_at": "2026-12-25T18:44:04.666Z", "resultado": "bloqueada" }],
            "historico": [{
                "quando": "2026-12-25T18:44:04.666Z",
                "evento": "bloqueada",
                "por": "chefe-104724",
                "nota": "Faltam du -x",
                "condicao": "espera-leo: sim — rodar du"
            }]
        }),
    );
    let url = format!("/api/v1/agenda/tarefas/{id}/acao");

    // 1) Aprovar com Idempotency-Key (replay devolve a mesma resposta; corpo diferente dá 409)
    let corpo_ap = json!({ "acao": "aprovar", "area": "trabalho" }).to_string();
    let chave_ap = "w-agenda-tarefa-aprovar-00000001";
    let r1 = pedir(amb.porta, "POST", &url, &mutacao_idem(TOK_ADM, chave_ap), Some(&corpo_ap)).await;
    assert_eq!(r1.status, 200, "aprovar: {:?}", r1.json());
    let j1 = r1.json();
    assert_eq!(j1["ok"], true);
    assert_eq!(j1["acao"], "aprovar");
    assert_eq!(j1["status_anterior"], "bloqueadas");
    assert_eq!(j1["status"], "retomar");
    let pid1 = j1["pedido_id"].as_str().unwrap().to_owned();

    // Replay idempotente com a mesma chave + mesmo corpo devolve o mesmo pedido_id sem 409
    let r1_rep = pedir(amb.porta, "POST", &url, &mutacao_idem(TOK_ADM, chave_ap), Some(&corpo_ap)).await;
    assert_eq!(r1_rep.status, 200, "replay idempotente: {:?}", r1_rep.json());
    assert_eq!(r1_rep.json()["pedido_id"].as_str(), Some(pid1.as_str()));

    // Mesma chave com corpo diferente -> 409
    let r1_div = pedir(
        amb.porta,
        "POST",
        &url,
        &mutacao_idem(TOK_ADM, chave_ap),
        Some(&json!({ "acao": "concluir", "area": "trabalho" }).to_string()),
    )
    .await;
    assert_eq!(r1_div.status, 409);

    // 2) Mudar dono
    let r_dono = pedir(
        amb.porta,
        "POST",
        &url,
        &mutacao(TOK_ADM),
        Some(&json!({ "acao": "dono", "dono": "@dev-infra", "area": "trabalho" }).to_string()),
    )
    .await;
    assert_eq!(r_dono.status, 200, "dono: {:?}", r_dono.json());
    assert_eq!(r_dono.json()["owner"], "dev-infra");

    // 3) Bloquear
    let r_bloq = pedir(
        amb.porta,
        "POST",
        &url,
        &mutacao(TOK_ADM),
        Some(&json!({ "acao": "bloquear", "motivo": "Aguardando janela", "area": "trabalho" }).to_string()),
    )
    .await;
    assert_eq!(r_bloq.status, 200, "bloquear: {:?}", r_bloq.json());
    assert_eq!(r_bloq.json()["status"], "bloqueadas");

    // 4) Concluir (direto de bloqueadas) e conferir em GET /api/orq/tarefas
    let r_conc = pedir(
        amb.porta,
        "POST",
        &url,
        &mutacao(TOK_ADM),
        Some(&json!({ "acao": "concluir", "area": "trabalho" }).to_string()),
    )
    .await;
    assert_eq!(r_conc.status, 200, "concluir: {:?}", r_conc.json());
    assert_eq!(r_conc.json()["status"], "concluidas");

    let r_lista = pedir(
        amb.porta,
        "GET",
        "/api/orq/tarefas?area=trabalho",
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(r_lista.status, 200, "{:?}", r_lista.json());
    let concluidas = r_lista.json()["concluidas"].as_array().unwrap().clone();
    assert!(
        concluidas.iter().any(|t| t["id"].as_str() == Some(id)),
        "GET /api/orq/tarefas precisa refletir tarefa concluída imediatamente"
    );

    // 5) Reabrir
    let r_reab = pedir(
        amb.porta,
        "POST",
        &url,
        &mutacao(TOK_ADM),
        Some(&json!({ "acao": "reabrir", "area": "trabalho" }).to_string()),
    )
    .await;
    assert_eq!(r_reab.status, 200, "reabrir: {:?}", r_reab.json());
    assert_eq!(r_reab.json()["status"], "prontas");

    // 6) Mover prontas -> bloqueadas -> prontas -> concluidas
    for para in ["bloqueadas", "prontas", "concluidas"] {
        let r_mv = pedir(
            amb.porta,
            "POST",
            &url,
            &mutacao(TOK_ADM),
            Some(&json!({ "acao": "mover", "para": para, "area": "trabalho" }).to_string()),
        )
        .await;
        assert_eq!(r_mv.status, 200, "mover->{para}: {:?}", r_mv.json());
        assert_eq!(r_mv.json()["status"], para);
    }

    // 7) Negar tarefa em espera
    let id_esp = "decisao-extra-20270102";
    escrever_task(
        &amb.raiz_trabalho,
        "prontas",
        id_esp,
        json!({
            "historico": [{
                "quando": "2027-01-02T01:00:00.000Z",
                "evento": "nota",
                "por": "ads",
                "nota": "espera-leo: sim — aprovar gasto"
            }]
        }),
    );
    let r_neg = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/agenda/tarefas/{id_esp}/acao"),
        &mutacao(TOK_ADM),
        Some(&json!({ "acao": "negar", "motivo": "manter orçamento", "area": "trabalho" }).to_string()),
    )
    .await;
    assert_eq!(r_neg.status, 200, "negar: {:?}", r_neg.json());
    assert_eq!(r_neg.json()["status"], "bloqueadas");

    // Auditoria registrada em eventos.db (`registro`)
    let audit_qtd: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM registro WHERE acao LIKE 'tarefa-%' AND alvo IN (?1, ?2)",
    )
    .bind(id)
    .bind(id_esp)
    .fetch_one(amb.nucleo.pool_eventos())
    .await
    .unwrap();
    assert!(audit_qtd >= 9, "esperava >= 9 registros de auditoria, veio {audit_qtd}");
}

#[tokio::test]
async fn idempotencia_separa_area_na_query_e_espera_leo_nao_ressuscita() {
    let slot_outra = std::sync::Arc::new(std::sync::Mutex::new(std::path::PathBuf::new()));
    let slot_cl = std::sync::Arc::clone(&slot_outra);
    let amb = subir_com(move |cfg| {
        let base = cfg.raiz_areas.clone().unwrap();
        let raiz_outra = base.join("outra");
        fs::create_dir_all(&raiz_outra).unwrap();
        let raiz_outra = fs::canonicalize(&raiz_outra).unwrap();
        *slot_cl.lock().unwrap() = raiz_outra.clone();
        cfg.area.push(servico::config::AreaConfig {
            id: "outra".to_owned(),
            nome: "Outra".to_owned(),
            descricao: String::new(),
            caminho: raiz_outra,
            cor: "verde".to_owned(),
            arquivada: false,
            membros: vec!["adm".to_owned()],
        });
    })
    .await;
    let raiz_outra = slot_outra.lock().unwrap().clone();

    let id = "mesmo-id-duas-areas-20270102";
    let hist_espera = || {
        json!({
            "historico": [{
                "quando": "2027-01-02T01:00:00.000Z",
                "evento": "nota",
                "por": "chefe",
                "nota": "espera-leo: sim — precisa aval"
            }]
        })
    };
    escrever_task(&amb.raiz_trabalho, "prontas", id, hist_espera());
    escrever_task(&raiz_outra, "prontas", id, json!({}));

    let corpo = json!({ "acao": "concluir" }).to_string();
    let chave = "chave-area-query-20270102";

    // 1) ?area=trabalho com Idempotency-Key -> 200 na área trabalho
    let r1 = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/agenda/tarefas/{id}/acao?area=trabalho"),
        &mutacao_idem(TOK_ADM, chave),
        Some(&corpo),
    )
    .await;
    assert_eq!(r1.status, 200, "trabalho: {:?}", r1.json());
    assert_eq!(r1.json()["area"], "trabalho");
    let pid1 = r1.json()["pedido_id"].as_str().unwrap().to_owned();

    // 2) Replay exato em ?area=trabalho -> 200 com mesmo pedido_id
    let r2 = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/agenda/tarefas/{id}/acao?area=trabalho"),
        &mutacao_idem(TOK_ADM, chave),
        Some(&corpo),
    )
    .await;
    assert_eq!(r2.status, 200, "replay trabalho: {:?}", r2.json());
    assert_eq!(r2.json()["pedido_id"].as_str(), Some(pid1.as_str()));

    // 3) Mesma Idempotency-Key e mesmo corpo, mas ?area=outra -> 409 (não devolve replay de trabalho)
    let r3 = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/agenda/tarefas/{id}/acao?area=outra"),
        &mutacao_idem(TOK_ADM, chave),
        Some(&corpo),
    )
    .await;
    assert_eq!(r3.status, 409, "esperava 409 em ?area=outra: {:?}", r3.json());
    assert!(
        raiz_outra
            .join("operacao/tarefas/prontas")
            .join(id)
            .join("task.json")
            .exists(),
        "tarefa em outra não pode ter sido alterada no 409"
    );

    // 4) Nova chave em ?area=outra -> 200 na área outra
    let r4 = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/agenda/tarefas/{id}/acao?area=outra"),
        &mutacao_idem(TOK_ADM, "chave-area-outra-20270102"),
        Some(&corpo),
    )
    .await;
    assert_eq!(r4.status, 200, "outra nova chave: {:?}", r4.json());
    assert_eq!(r4.json()["area"], "outra");

    // 5) Reabrir a tarefa de trabalho (que tinha espera-leo: sim antes de concluir) não ressuscita espera
    let r_reab = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/agenda/tarefas/{id}/acao?area=trabalho"),
        &mutacao(TOK_ADM),
        Some(&json!({ "acao": "reabrir" }).to_string()),
    )
    .await;
    assert_eq!(r_reab.status, 200, "reabrir: {:?}", r_reab.json());
    let r_lista = pedir(
        amb.porta,
        "GET",
        "/api/orq/tarefas?area=trabalho",
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(r_lista.status, 200);
    let tarefa_reab = r_lista.json()["tarefas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"].as_str() == Some(id))
        .cloned()
        .expect("tarefa reaberta precisa aparecer em GET /api/orq/tarefas");
    assert_eq!(
        tarefa_reab["espera"],
        json!(false),
        "reabrir não pode ressuscitar espera-leo: {tarefa_reab}"
    );
}
