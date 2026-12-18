//! N3B Subir W-61 (`subir_v1.rs`): política "Como sobe" (`/api/v1/subir/politica`) e
//! conferência do disparo automático em `nucleo_passo.rs` (`sem_migracao` vs `com_migracao`,
//! `sem_janela`, revisão cruzada, `agente_release`, `etag_base` 409 e permissões).

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::collections::BTreeSet;

use i2_comum::*;
use serde_json::{Value, json};
use servico::nucleo::passo::executar_passo_unico;

const POLITICA: &str = "/api/v1/subir/politica";

fn leitura(tok: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok), origem()]
}

fn mutacao(tok: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok), origem(), acao()]
}

fn email_de(amb: &Ambiente, pessoa: &str) -> String {
    amb.nucleo
        .areas_srv
        .resolver_identidade_sync(pessoa)
        .unwrap()
        .email
}

async fn criar_conversa_com_sessao(amb: &Ambiente, email: &str, sessao: &str, t: i64) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, situacao, cwd, criado_em, atualizado_em) \
         VALUES (?1, 'claude', ?2, 'Teste auto', 'trabalho', 'trabalho', 'ativa', 1, \
         'esperando', '/tmp', ?3, ?3) RETURNING id",
    )
    .bind(email)
    .bind(sessao)
    .bind(t)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
}

struct EntregaTeste<'a> {
    email: &'a str,
    conversa_id: i64,
    produto: &'a str,
    branch: &'a str,
    sha: &'a str,
    migracao: &'a str,
    sobe: &'a str,
    t: i64,
}

async fn inserir_entrega(amb: &Ambiente, e: EntregaTeste<'_>) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, muda, alvo, \
         migracao, sobe, estado, estado_de, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?3, ?4, ?5, 'mudanca teste', 'prod', ?6, ?7, 'pronta', 'agente', \
         ?8, ?8) RETURNING id",
    )
    .bind(e.email)
    .bind(e.conversa_id)
    .bind(e.produto)
    .bind(e.branch)
    .bind(e.sha)
    .bind(e.migracao)
    .bind(e.sobe)
    .bind(e.t)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
}

async fn estado_entrega(amb: &Ambiente, id: i64) -> (String, String, String, Option<i64>) {
    sqlx::query_as("SELECT estado, estado_de, aprovada_via, lote FROM entregas WHERE id = ?1")
        .bind(id)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap()
}

#[test]
fn contrato_rotas_politica_em_api_v1_e_esquema() {
    let todas: BTreeSet<(&str, &str)> = servico::api_v1::ROTAS.iter().copied().collect();
    for rota in servico::subir_v1::ROTAS {
        assert!(todas.contains(rota), "{rota:?} fora de api_v1::ROTAS");
    }
    assert!(todas.contains(&("GET", POLITICA)));
    assert!(todas.contains(&("PUT", POLITICA)));

    let schema_raw = include_str!("../../../docs/api-v1.schema.json");
    let schema: Value = serde_json::from_str(schema_raw).unwrap();
    let paths = schema["paths"].as_object().unwrap();
    let item = paths
        .get(POLITICA)
        .and_then(Value::as_object)
        .expect("/api/v1/subir/politica ausente em docs/api-v1.schema.json");
    assert!(item.contains_key("get"));
    assert!(item.contains_key("put"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn politica_permissoes_e_validacoes() {
    let amb = subir().await;

    // Sem credencial -> 401
    let r = pedir(amb.porta, "GET", POLITICA, &[origem()], None).await;
    assert_eq!(r.status, 401, "{:?}", r.json());
    let r = pedir(amb.porta, "PUT", POLITICA, &[origem(), acao()], Some("{}")).await;
    assert_eq!(r.status, 401, "{:?}", r.json());

    // Serviço -> 403
    let r = pedir(amb.porta, "GET", POLITICA, &leitura(TOK_SVC), None).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    let r = pedir(amb.porta, "PUT", POLITICA, &mutacao(TOK_SVC), Some("{}")).await;
    assert_eq!(r.status, 403, "{:?}", r.json());

    // so_apps -> 403
    let r = pedir(amb.porta, "GET", POLITICA, &leitura(TOK_SO_APPS), None).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    let r = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_SO_APPS),
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());

    // Membro comum (Ana): lê com pode_editar=false e não pode alterar (403)
    let r = pedir(amb.porta, "GET", POLITICA, &leitura(TOK_ANA), None).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let p_ana = r.json();
    assert_eq!(p_ana["ok"], Value::Bool(true));
    assert_eq!(p_ana["modo_automatico"], "desligada");
    assert_eq!(p_ana["subida_auto_em"], Value::Null);
    assert_eq!(p_ana["sem_janela"], Value::Bool(false));
    assert_eq!(p_ana["revisao_cruzada"], "com_migracao");
    assert_eq!(p_ana["agente_release"], Value::Bool(true));
    assert_eq!(p_ana["agente_release_editavel"], Value::Bool(true));
    assert_eq!(p_ana["fiscal"], Value::Bool(true));
    assert_eq!(p_ana["fiscal_editavel"], Value::Bool(false));
    assert_eq!(p_ana["pode_editar"], Value::Bool(false));
    assert!(p_ana["etag"].as_str().is_some_and(|e| e.starts_with("sp_")));

    let r = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ANA),
        Some(r#"{"modo_automatico":"sem_migracao"}"#),
    )
    .await;
    assert_eq!(r.status, 403, "membro não pode editar: {:?}", r.json());

    // Admin sem X-Nucleo-Acao -> 403
    let r = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &leitura(TOK_ADM),
        Some(r#"{"modo_automatico":"sem_migracao"}"#),
    )
    .await;
    assert_eq!(r.status, 403, "sem X-Nucleo-Acao: {:?}", r.json());

    // Validações de entrada (400): valores inválidos, campo desconhecido e fiscal somente leitura
    for (caso, corpo, codigo_esp) in [
        (
            "modo invalido",
            r#"{"modo_automatico":"risco_baixo"}"#,
            "contrato.campo_invalido",
        ),
        (
            "revisao invalida",
            r#"{"revisao_cruzada":"sempre"}"#,
            "contrato.campo_invalido",
        ),
        (
            "fiscal false nao silenciado",
            r#"{"fiscal":false}"#,
            "contrato.campo_somente_leitura",
        ),
    ] {
        let r = pedir(amb.porta, "PUT", POLITICA, &mutacao(TOK_ADM), Some(corpo)).await;
        assert_eq!(r.status, 400, "{caso}: {:?}", r.json());
        assert_eq!(r.codigo(), codigo_esp, "{caso}: {:?}", r.json());
    }

    let r = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(r#"{"campo_estranho":true}"#),
    )
    .await;
    assert_eq!(r.status, 400, "campo desconhecido: {:?}", r.json());

    // Enviar fiscal=true (igual ao estado atual) não quebra snapshot completo
    let r = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(r#"{"fiscal":true}"#),
    )
    .await;
    assert_eq!(r.status, 200, "fiscal=true idempotente: {:?}", r.json());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn politica_transicoes_r09_aliases_etag_409_aviso_e_idempotencia() {
    let amb = subir().await;
    let adm_email = email_de(&amb, "adm");
    let mut rx_avisos = amb.srv.avisos.subscribe();

    // GET inicial do admin
    let r0 = pedir(amb.porta, "GET", POLITICA, &leitura(TOK_ADM), None).await;
    assert_eq!(r0.status, 200, "{:?}", r0.json());
    let j0 = r0.json();
    assert_eq!(j0["pode_editar"], Value::Bool(true));
    assert_eq!(j0["modo_automatico"], "desligada");
    assert_eq!(j0["subida_auto_em"], Value::Null);
    let etag0 = j0["etag"].as_str().unwrap().to_owned();

    // 1) desligada -> sem_migracao (define subida_auto_em e emite orq.atualizado)
    let corpo1 = json!({
        "modo_automatico": "sem_migracao",
        "etag_base": etag0,
    })
    .to_string();
    let r1 = pedir(amb.porta, "PUT", POLITICA, &mutacao(TOK_ADM), Some(&corpo1)).await;
    assert_eq!(r1.status, 200, "{:?}", r1.json());
    let j1 = r1.json();
    assert_eq!(j1["modo_automatico"], "sem_migracao");
    let auto_em_1 = j1["subida_auto_em"]
        .as_i64()
        .expect("subida_auto_em preenchido ao ligar");
    let etag1 = j1["etag"].as_str().unwrap().to_owned();
    assert_ne!(etag1, etag0, "etag deve mudar após mutação");

    // Confirma aviso SSE `orq.atualizado` com tipo `subir.politica_atualizada`
    let mut recebeu_aviso = false;
    while let Ok(av) = rx_avisos.try_recv() {
        if av.nome == "orq.atualizado"
            && av.dados.get("tipo").and_then(Value::as_str) == Some("subir.politica_atualizada")
        {
            assert_eq!(av.dados["detalhe"]["modo_automatico"], "sem_migracao");
            recebeu_aviso = true;
            break;
        }
    }
    assert!(
        recebeu_aviso,
        "PUT /subir/politica deve emitir orq.atualizado"
    );

    // 2) etag_base velho -> 409 conflito.versao com etag_atual
    let corpo_velho = json!({
        "modo_automatico": "com_migracao",
        "etag_base": etag0,
    })
    .to_string();
    let r_409 = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(&corpo_velho),
    )
    .await;
    assert_eq!(r_409.status, 409, "{:?}", r_409.json());
    assert_eq!(r_409.codigo(), "conflito.versao");
    assert_eq!(r_409.json()["erro"]["detalhes"]["etag_atual"], etag1);

    // 3) sem_migracao -> com_migracao preserva subida_auto_em (regra R09)
    let corpo2 = json!({
        "modo_automatico": "com_migracao",
        "sem_janela": true,
        "revisao_cruzada": "risco_medio_alto",
        "agente_release": false,
        "etag_base": etag1,
    })
    .to_string();
    let mut cab_idem = mutacao(TOK_ADM);
    cab_idem.push(("Idempotency-Key", "politica-idem-1".to_owned()));
    let r2 = pedir(amb.porta, "PUT", POLITICA, &cab_idem, Some(&corpo2)).await;
    assert_eq!(r2.status, 200, "{:?}", r2.json());
    let j2 = r2.json();
    assert_eq!(j2["modo_automatico"], "com_migracao");
    assert_eq!(
        j2["subida_auto_em"].as_i64(),
        Some(auto_em_1),
        "R09 deve preservar subida_auto_em entre sem_migracao e com_migracao"
    );
    assert_eq!(j2["sem_janela"], Value::Bool(true));
    assert_eq!(j2["revisao_cruzada"], "risco_medio_alto");
    assert_eq!(j2["agente_release"], Value::Bool(false));
    let etag2 = j2["etag"].as_str().unwrap().to_owned();
    assert_ne!(etag2, etag1);

    // Repetição com a mesma Idempotency-Key devolve 200 em vez de 409
    let r2_rep = pedir(amb.porta, "PUT", POLITICA, &cab_idem, Some(&corpo2)).await;
    assert_eq!(
        r2_rep.status,
        200,
        "replay idempotente: {:?}",
        r2_rep.json()
    );
    assert_eq!(r2_rep.json()["etag"], etag2);

    // Confirma persistência real em `pessoas`
    let (sa, sa_em, fora, rev, rel): (String, Option<i64>, i64, String, i64) = sqlx::query_as(
        "SELECT subida_auto, subida_auto_em, subida_auto_fora, revisao_auto, subida_release \
         FROM pessoas WHERE email = ?1",
    )
    .bind(&adm_email)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(sa, "todas");
    assert_eq!(sa_em, Some(auto_em_1));
    assert_eq!(fora, 1);
    assert_eq!(rev, "risco");
    assert_eq!(rel, 0);

    // 4) Aliases de domínio aceitos no PUT (`sem-migracao`, `migracao`, `todas`, `risco`, `nunca`)
    let r_alias1 = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(
            &json!({
                "modo_automatico": "sem-migracao",
                "revisao_cruzada": "migracao",
                "agente_release": true,
                "etag_base": etag2,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r_alias1.status, 200, "{:?}", r_alias1.json());
    assert_eq!(r_alias1.json()["modo_automatico"], "sem_migracao");
    assert_eq!(r_alias1.json()["revisao_cruzada"], "com_migracao");
    assert_eq!(r_alias1.json()["subida_auto_em"].as_i64(), Some(auto_em_1));

    let etag3 = r_alias1.json()["etag"].as_str().unwrap().to_owned();
    let r_alias2 = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(
            &json!({
                "modo_automatico": "todas",
                "revisao_cruzada": "nunca",
                "etag_base": etag3,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r_alias2.status, 200, "{:?}", r_alias2.json());
    assert_eq!(r_alias2.json()["modo_automatico"], "com_migracao");
    assert_eq!(r_alias2.json()["revisao_cruzada"], "nunca");
    assert_eq!(r_alias2.json()["subida_auto_em"].as_i64(), Some(auto_em_1));

    // 5) Desligar zera subida_auto_em (R09)
    let etag4 = r_alias2.json()["etag"].as_str().unwrap().to_owned();
    let r_off = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(
            &json!({
                "modo_automatico": "desligada",
                "etag_base": etag4,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r_off.status, 200, "{:?}", r_off.json());
    assert_eq!(r_off.json()["modo_automatico"], "desligada");
    assert_eq!(r_off.json()["subida_auto_em"], Value::Null);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disparo_automatico_respeita_sem_migracao_com_migracao_e_sem_janela() {
    let amb = subir().await;
    let adm_email = email_de(&amb, "adm");

    // 1) Liga subida automática em `sem_migracao` com `sem_janela = false` e `agente_release = false`
    let r = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(r#"{"modo_automatico":"sem_migracao","sem_janela":false,"agente_release":false}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let auto_em = r.json()["subida_auto_em"].as_i64().unwrap();
    let t_entrega = auto_em + 1_000;
    let t_madura = t_entrega + 3 * 60_000; // > ESPERA_AUTO_MS (2 min)

    let conv_id = criar_conversa_com_sessao(&amb, &adm_email, "s-adm-auto-1", t_entrega).await;
    let e_sem_mig = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_id,
            produto: "prod-sem-mig",
            branch: "feat/sem-mig",
            sha: &"a".repeat(40),
            migracao: "",
            sobe: "dona",
            t: t_entrega,
        },
    )
    .await;
    let e_com_mig = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_id,
            produto: "prod-com-mig",
            branch: "feat/com-mig",
            sha: &"b".repeat(40),
            migracao: "0099_nova_coluna.sql",
            sobe: "dona",
            t: t_entrega,
        },
    )
    .await;

    // 2) Sem janela aberta e `sem_janela = false`: nada sobe automaticamente
    let rel_sem_janela = executar_passo_unico(&amb.nucleo, t_madura).await;
    assert_eq!(rel_sem_janela.subidas_auto_aprovadas, 0);
    assert_eq!(estado_entrega(&amb, e_sem_mig).await.0, "pronta");
    assert_eq!(estado_entrega(&amb, e_com_mig).await.0, "pronta");

    // 3) Com janela do portal aberta (SSE em `derrubar_area`), modo `sem_migracao` aprova só a sem migration
    let rx_janela = amb.srv.assinar_derrubada_area("adm", "trabalho");
    let rel_com_janela = executar_passo_unico(&amb.nucleo, t_madura).await;
    assert_eq!(rel_com_janela.subidas_auto_aprovadas, 1);
    let st_sem = estado_entrega(&amb, e_sem_mig).await;
    assert_eq!(
        st_sem.0, "aprovada",
        "entrega sem migration deve ser aprovada"
    );
    assert_eq!(st_sem.1, "auto");
    assert_eq!(st_sem.2, "auto");
    let st_com = estado_entrega(&amb, e_com_mig).await;
    assert_eq!(
        st_com.0, "pronta",
        "entrega COM migration deve ficar bloqueada em sem_migracao"
    );
    assert_eq!(st_com.1, "agente");
    drop(rx_janela);

    // 4) Troca para `com_migracao` (`todas`) + `sem_janela = true`: preserva `subida_auto_em` (R09)
    //    e aprova a entrega COM migration mesmo sem janela aberta
    let r2 = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(r#"{"modo_automatico":"com_migracao","sem_janela":true}"#),
    )
    .await;
    assert_eq!(r2.status, 200, "{:?}", r2.json());
    assert_eq!(r2.json()["subida_auto_em"].as_i64(), Some(auto_em));

    let rel_todas = executar_passo_unico(&amb.nucleo, t_madura + 5_000).await;
    assert_eq!(rel_todas.subidas_auto_aprovadas, 1);
    let st_com_pos = estado_entrega(&amb, e_com_mig).await;
    assert_eq!(
        st_com_pos.0, "aprovada",
        "em com_migracao (todas), entrega COM migration deve ser aprovada automaticamente"
    );
    assert_eq!(st_com_pos.1, "auto");
    assert_eq!(st_com_pos.2, "auto");
    assert!(
        st_com_pos.3.is_none(),
        "entrega com migration sobe sempre pela conversa dona, fora de lote @release"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disparo_automatico_lote_release_respeita_sem_migracao() {
    let amb = subir().await;
    let adm_email = email_de(&amb, "adm");

    let r = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(r#"{"modo_automatico":"sem_migracao","sem_janela":true,"agente_release":true}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let auto_em = r.json()["subida_auto_em"].as_i64().unwrap();
    let t_entrega = auto_em + 1_000;
    let t_madura = t_entrega + 3 * 60_000;

    let conv_id = criar_conversa_com_sessao(&amb, &adm_email, "s-adm-lote-1", t_entrega).await;
    let e_rel = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_id,
            produto: "prod-rel",
            branch: "feat/lote-ok",
            sha: &"c".repeat(40),
            migracao: "",
            sobe: "release",
            t: t_entrega,
        },
    )
    .await;
    let e_mig = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_id,
            produto: "prod-rel-mig",
            branch: "feat/lote-mig",
            sha: &"d".repeat(40),
            migracao: "0100_migration.sql",
            sobe: "release",
            t: t_entrega,
        },
    )
    .await;

    let rel = executar_passo_unico(&amb.nucleo, t_madura).await;
    assert_eq!(rel.subidas_auto_lotes_aprovados, 1);
    assert_eq!(rel.subidas_auto_aprovadas, 0);

    let st_rel = estado_entrega(&amb, e_rel).await;
    assert_eq!(st_rel.0, "aprovada");
    assert_eq!(st_rel.1, "auto");
    assert_eq!(st_rel.2, "auto");
    assert!(
        st_rel.3.is_some(),
        "entrega sem migration via release vai em lote"
    );

    let st_mig = estado_entrega(&amb, e_mig).await;
    assert_eq!(
        st_mig.0, "pronta",
        "entrega com migration bloqueada em sem_migracao"
    );
    assert!(st_mig.3.is_none());
}
