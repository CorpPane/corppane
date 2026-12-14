//! I-2k: C6 agenda (`c6_agenda.rs`) no servidor de pé (PLANO-I2 §4 I-2k).
//!
//! - gatilhos do `047` por `/api/v1/agenda/gatilhos/*`: permissão (membro 403, sem login 401),
//!   `X-Nucleo-Acao` obrigatório, entrada inválida 400, segredo exibido uma vez sem cache;
//! - webhook público `POST /api/v1/webhooks/{slug}`: assinatura ou Bearer errados dão 401 e não
//!   gravam entrega; a assinatura certa entra;
//! - Nível 3: `POST /agenda/scripts` segue em `501 servidor.nao_ligado` (P2); as rotas de N3
//!   ligadas na Z9/Z13a (editar/remover script, `dono-lote`, aprovar, token, regra
//!   `webhook_saida`) pedem a prova (`403 auth.nivel3_obrigatorio`; caminho feliz em `z9_c6.rs`);
//! - P2: `rodar` em 501 e nenhum lease A6 criado (sem disparo pelo C6); `agendador_ligado = true`
//!   recusado na configuração;
//! - P1: `agendados` grava no legado (`agendados`), nada em `agenda_itens`; o "mandar agora" não
//!   retoma agendado em `mandando` (sem disparo em dobro com o passo);
//! - esperas por nó e leituras do C6: `so_apps` 403, corpo inválido 400, item alheio 404.
//!
//! Testes escritos e não rodados (regra): a I-2·Z roda.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::*;
use serde_json::{Value, json};

fn mutacao(tok: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok), origem(), acao()]
}

fn leitura(tok: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok), origem()]
}

async fn contar(pool: &sqlx::SqlitePool, sql: &str) -> i64 {
    sqlx::query_scalar::<_, i64>(sql)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Cria uma fonte `hmac_github` com segredo conhecido e devolve o slug.
async fn criar_fonte_hmac(amb: &Ambiente, slug: &str, segredo: &str) {
    let corpo = json!({
        "slug": slug,
        "nome": "Loja de teste",
        "modo_auth": "hmac_github",
        "segredo_inicial": segredo,
    })
    .to_string();
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/gatilhos/fontes",
        &mutacao(TOK_ADM),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 201, "criar fonte: {:?}", r.json());
}

// ------------------------------------------------------------ gatilhos: permissão e entrada

#[tokio::test]
async fn fontes_permissao_acao_e_entrada() {
    let amb = subir().await;
    let corpo = json!({ "slug": "loja", "nome": "Loja", "modo_auth": "bearer" }).to_string();

    // Sem login: 401.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/gatilhos/fontes",
        &[origem(), acao()],
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 401);
    assert_eq!(r.codigo(), "acesso.nao_autenticado");

    // Membro: 403 (fonte de webhook é de administrador).
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/gatilhos/fontes",
        &mutacao(TOK_ANA),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());

    // Administrador sem `X-Nucleo-Acao`: 403.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/gatilhos/fontes",
        &leitura(TOK_ADM),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "acesso.cabecalho_acao_obrigatorio");

    // Slug inválido: 400.
    let ruim = json!({ "slug": "Não Vale!", "nome": "x", "modo_auth": "bearer" }).to_string();
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/gatilhos/fontes",
        &mutacao(TOK_ADM),
        Some(&ruim),
    )
    .await;
    assert_eq!(r.status, 400, "{:?}", r.json());

    // JSON inválido: 400.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/gatilhos/fontes",
        &mutacao(TOK_ADM),
        Some("{ não é json"),
    )
    .await;
    assert_eq!(r.status, 400);

    // Caminho feliz: 201, segredo uma vez e sem cache.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/gatilhos/fontes",
        &mutacao(TOK_ADM),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    assert!(
        r.h("cache-control")
            .unwrap_or_default()
            .contains("no-store")
    );
    let j = r.json();
    assert!(j["segredo"].as_str().is_some_and(|s| s.len() >= 16));
    assert_eq!(j["fonte"]["url_relativa_v1"], "/api/v1/webhooks/loja");
    let id = j["fonte"]["id"].as_i64().unwrap();

    // A lista não traz o segredo.
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/agenda/gatilhos/fontes",
        &leitura(TOK_ADM),
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    let texto = String::from_utf8_lossy(&r.corpo).into_owned();
    assert!(!texto.contains(j["segredo"].as_str().unwrap()));

    // Id não numérico: 400; apagar: 200.
    let r = pedir(
        amb.porta,
        "DELETE",
        "/api/v1/agenda/gatilhos/fontes/abc",
        &mutacao(TOK_ADM),
        None,
    )
    .await;
    assert_eq!(r.status, 400);
    let r = pedir(
        amb.porta,
        "DELETE",
        &format!("/api/v1/agenda/gatilhos/fontes/{id}"),
        &mutacao(TOK_ADM),
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
}

#[tokio::test]
async fn regra_webhook_saida_pede_nivel_3() {
    let amb = subir().await;
    let corpo = json!({
        "nome": "Avisar fora",
        "gatilho_evento": "externo.loja.pedido",
        "acao_tipo": "webhook_saida",
        "acao_config": { "url": "https://exemplo.invalid/gancho" },
    })
    .to_string();
    // Z13a: sem Idempotency-Key, 400; com ela e sem desafio, o Nível 3 diz qual prova.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/gatilhos/regras",
        &mutacao(TOK_ADM),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 400, "{:?}", r.json());
    let mut cab = mutacao(TOK_ADM);
    cab.push(("Idempotency-Key", "i2k-regra-saida-0001".to_owned()));
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/gatilhos/regras",
        &cab,
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    assert_eq!(
        contar(
            amb.nucleo.pool_nucleo(),
            "SELECT COUNT(*) FROM gatilho_regras WHERE acao_tipo = 'webhook_saida'"
        )
        .await,
        0
    );
}

// ------------------------------------------------------------ webhook público

#[tokio::test]
async fn webhook_com_assinatura_errada_da_401_e_nao_grava() {
    let amb = subir().await;
    let segredo = "segredo-de-teste-i2k-0123456789";
    criar_fonte_hmac(&amb, "loja-hmac", segredo).await;
    let eventos = amb.nucleo.pool_eventos();
    let antes = contar(eventos, "SELECT COUNT(*) FROM webhook_entregas").await;

    let corpo = r#"{"pedido":42}"#;
    // Assinatura errada (sem login, sem Origin, como um provedor de fora).
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/webhooks/loja-hmac",
        &[("X-Hub-Signature-256", format!("sha256={}", "0".repeat(64)))],
        Some(corpo),
    )
    .await;
    assert_eq!(r.status, 401, "{:?}", r.json());
    assert_eq!(r.codigo(), "acesso.nao_autenticado");
    assert_eq!(
        contar(eventos, "SELECT COUNT(*) FROM webhook_entregas").await,
        antes,
        "401 não grava entrega"
    );

    // Sem assinatura: 401 também.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/webhooks/loja-hmac",
        &[],
        Some(corpo),
    )
    .await;
    assert_eq!(r.status, 401);

    // Slug que não existe: a mesma resposta que assinatura errada (sem oráculo).
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/webhooks/nao-existe",
        &[("X-Hub-Signature-256", format!("sha256={}", "0".repeat(64)))],
        Some(corpo),
    )
    .await;
    assert_eq!(r.status, 401);

    // Assinatura certa: entra.
    let sig = nucleo_agenda::gatilhos::hmac_sha256_hex(segredo.as_bytes(), corpo.as_bytes())
        .expect("hmac");
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/webhooks/loja-hmac",
        &[("X-Hub-Signature-256", format!("sha256={sig}"))],
        Some(corpo),
    )
    .await;
    assert!(
        r.status < 400,
        "assinatura certa: {} {:?}",
        r.status,
        r.json()
    );
    assert!(contar(eventos, "SELECT COUNT(*) FROM webhook_entregas").await > antes);
}

#[tokio::test]
async fn webhook_corpo_acima_de_64_kib_da_413_sem_gravar() {
    let amb = subir().await;
    criar_fonte_hmac(&amb, "loja-grande", "segredo-de-teste-i2k-0123456789").await;
    let eventos = amb.nucleo.pool_eventos();
    let antes = contar(eventos, "SELECT COUNT(*) FROM webhook_entregas").await;
    // Acima do teto do domínio (64 KiB) e abaixo do teto do filtro (2 MiB): quem responde é o
    // `receber_webhook_fonte`, mapeado para S-44.
    let corpo = format!("{{\"x\":\"{}\"}}", "a".repeat(64 * 1024));
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/webhooks/loja-grande",
        &[("X-Hub-Signature-256", format!("sha256={}", "0".repeat(64)))],
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 413, "{:?}", r.json());
    assert_eq!(r.codigo(), "pedido.grande_demais");
    assert_eq!(
        contar(eventos, "SELECT COUNT(*) FROM webhook_entregas").await,
        antes
    );
}

#[tokio::test]
async fn webhook_bearer_errado_da_401() {
    let amb = subir().await;
    let corpo = json!({
        "slug": "loja-bearer",
        "nome": "Loja",
        "modo_auth": "bearer",
        "segredo_inicial": "TokenDeTesteI2k0123456789abcdefghij",
    })
    .to_string();
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/gatilhos/fontes",
        &mutacao(TOK_ADM),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());

    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/webhooks/loja-bearer",
        &[bearer("TokenErradoI2k0123456789abcdefghijkl")],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 401);

    // Token na URL nunca vale.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/webhooks/loja-bearer?token=TokenDeTesteI2k0123456789abcdefghij",
        &[],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 401);

    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/webhooks/loja-bearer",
        &[bearer("TokenDeTesteI2k0123456789abcdefghij")],
        Some("{}"),
    )
    .await;
    assert!(r.status < 400, "{} {:?}", r.status, r.json());
}

// ------------------------------------------------------------ Nível 3 e P2 (falha fechada)

#[tokio::test]
async fn criar_script_e_disparo_a6_ficam_em_501() {
    let amb = subir().await;
    // Z9 ligou `PATCH|DELETE scripts/{id}` e `dono-lote`; a Z13a, `aprovar` e `token`.
    for (m, c, corpo) in [
        (
            "POST",
            "/api/v1/agenda/scripts",
            Some(r#"{"modo_exec":"argv"}"#),
        ),
        ("POST", "/api/v1/agenda/scripts/x1/rodar", Some("{}")),
        ("POST", "/api/v1/agenda/rotinas/x1/rodar", Some("{}")),
    ] {
        let r = pedir(amb.porta, m, c, &mutacao(TOK_ADM), corpo).await;
        assert_eq!(r.status, 501, "{m} {c}");
        assert_eq!(r.codigo(), "servidor.nao_ligado", "{m} {c}");
    }
    // O que falha se `rodar` ganhar efeito é o `assert_eq!(r.status, 501)` acima e abaixo.
    // As contagens de lease e execução são só guarda de regressão: passariam sem a fatia,
    // mas pegam um `rodar` que um dia responda 501 depois de já ter adquirido a cerca A6.
    for _ in 0..2 {
        let r = pedir(
            amb.porta,
            "POST",
            "/api/v1/agenda/scripts/x1/rodar",
            &mutacao(TOK_ADM),
            Some("{}"),
        )
        .await;
        assert_eq!(r.status, 501);
    }
    let n = amb.nucleo.pool_nucleo();
    assert_eq!(contar(n, "SELECT COUNT(*) FROM agenda_leases").await, 0);
    assert_eq!(
        contar(n, "SELECT COUNT(*) FROM agenda_execucoes_hist").await,
        0
    );
}

#[test]
fn agendador_c6_ligado_e_aceito_na_configuracao_e_limites_sao_validados() {
    let padrao = servico::c6_agenda::ConfigC6Agenda::default();
    assert!(!padrao.agendador_ligado);
    assert!(padrao.conferir().is_ok());
    let ligado = servico::c6_agenda::ConfigC6Agenda {
        agendador_ligado: true,
        ..Default::default()
    };
    assert!(ligado.conferir().is_ok());

    let intervalo_zero = servico::c6_agenda::ConfigC6Agenda {
        intervalo_s: 0,
        ..Default::default()
    };
    assert!(intervalo_zero.conferir().is_err());

    let token_relativo = servico::c6_agenda::ConfigC6Agenda {
        token_arquivo: Some(std::path::PathBuf::from("relativo/token")),
        ..Default::default()
    };
    assert!(token_relativo.conferir().is_err());
}

// ------------------------------------------------------------ agendados (P1)

#[tokio::test]
async fn agendados_gravam_no_legado_e_mandar_agora_nao_retoma_mandando() {
    let amb = subir().await;
    let quando = servico::util::agora_unix() * 1000 + 3_600_000;
    let corpo = json!({ "texto": "Lembrar da reunião", "quando": quando }).to_string();

    // Sem `X-Nucleo-Acao`: 403.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/agendados",
        &leitura(TOK_ANA),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 403);

    // Entrada inválida (sem `texto`): 400.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/agendados",
        &mutacao(TOK_ANA),
        Some(r#"{"quando":1}"#),
    )
    .await;
    assert_eq!(r.status, 400);

    // Caminho feliz: grava no legado, nada em `agenda_itens`.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/agendados",
        &mutacao(TOK_ANA),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let id = r.json()["id"].as_i64().unwrap();
    let n = amb.nucleo.pool_nucleo();
    assert_eq!(
        contar(
            n,
            &format!("SELECT COUNT(*) FROM agendados WHERE id = {id}")
        )
        .await,
        1
    );
    assert_eq!(
        contar(
            n,
            "SELECT COUNT(*) FROM agenda_itens WHERE tipo = 'agendado'"
        )
        .await,
        0
    );

    // A lista dela traz o agendado.
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/agenda/agendados",
        &leitura(TOK_ANA),
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    let ids: Vec<i64> = r.json()["agendados"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|a| a["id"].as_i64())
        .collect();
    assert!(ids.contains(&id));

    // Bob não mexe no agendado de Ana.
    let r = pedir(
        amb.porta,
        "PATCH",
        &format!("/api/v1/agenda/agendados/{id}"),
        &mutacao(TOK_BOB),
        Some(r#"{"quando":1}"#),
    )
    .await;
    assert!(matches!(r.status, 403 | 404), "{} {:?}", r.status, r.json());
    let r = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/agenda/agendados/{id}/mandar-agora"),
        &mutacao(TOK_BOB),
        None,
    )
    .await;
    assert!(matches!(r.status, 403 | 404), "{} {:?}", r.status, r.json());

    // Agendado já em `mandando` é do passo: "mandar agora" responde 409 e não muda nada.
    sqlx::query("UPDATE agendados SET estado = 'mandando' WHERE id = ?1")
        .bind(id)
        .execute(n)
        .await
        .unwrap();
    let r = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/agenda/agendados/{id}/mandar-agora"),
        &mutacao(TOK_ANA),
        None,
    )
    .await;
    assert_eq!(r.status, 409, "{:?}", r.json());
    let estado: String = sqlx::query_scalar("SELECT estado FROM agendados WHERE id = ?1")
        .bind(id)
        .fetch_one(n)
        .await
        .unwrap();
    assert_eq!(estado, "mandando");

    // Apagar (de volta a `agendado` para o legado aceitar).
    sqlx::query("UPDATE agendados SET estado = 'agendado' WHERE id = ?1")
        .bind(id)
        .execute(n)
        .await
        .unwrap();
    let r = pedir(
        amb.porta,
        "DELETE",
        &format!("/api/v1/agenda/agendados/{id}"),
        &mutacao(TOK_ANA),
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
}

// ------------------------------------------------------------ leituras do C6 e esperas por nó

#[tokio::test]
async fn leituras_do_c6_respeitam_dono_e_so_apps() {
    let amb = subir().await;

    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/agenda/rotinas",
        &leitura(TOK_ANA),
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert!(r.json()["rotinas"].is_array());

    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/agenda/rotinas?todas=1",
        &leitura(TOK_ANA),
        None,
    )
    .await;
    assert_eq!(r.status, 403);

    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/agenda/scripts",
        &leitura(TOK_SO_APPS),
        None,
    )
    .await;
    assert_eq!(r.status, 403);

    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/agenda/rotinas/nao-existe/execucoes",
        &leitura(TOK_ANA),
        None,
    )
    .await;
    assert_eq!(r.status, 404);

    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/agenda/scripts/id%20ruim/logs",
        &leitura(TOK_ANA),
        None,
    )
    .await;
    assert_eq!(r.status, 400);

    // Tarefas de app: só administrador; slug validado.
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/apps/loja/tarefas",
        &leitura(TOK_ANA),
        None,
    )
    .await;
    assert_eq!(r.status, 403);
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/apps/Ruim_Demais/tarefas",
        &leitura(TOK_ADM),
        None,
    )
    .await;
    assert_eq!(r.status, 400);
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/apps/loja/tarefas",
        &leitura(TOK_ADM),
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.json()["tarefas"], Value::Array(Vec::new()));

    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/agenda/eventos",
        &leitura(TOK_ANA),
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert!(r.json()["catalogo"].is_array() || r.json()["catalogo"].is_object());
}

#[tokio::test]
async fn esperas_por_no_validam_entrada_e_dono() {
    let amb = subir().await;
    let corpo = json!({ "no_id": "no-inexistente", "item_id": "x1", "motivo": "preciso do PC" })
        .to_string();

    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/esperas/no",
        &mutacao(TOK_SO_APPS),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 403);

    // Campo desconhecido: 400 (`deny_unknown_fields`).
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/esperas/no",
        &mutacao(TOK_ANA),
        Some(r#"{"no_id":"n1","motivo":"x","inventado":1}"#),
    )
    .await;
    assert_eq!(r.status, 400);

    // Conversa de outra pessoa (ou inexistente): 404.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/esperas/no",
        &mutacao(TOK_ANA),
        Some(r#"{"no_id":"n1","conversa_id":"sessao-alheia","motivo":"x"}"#),
    )
    .await;
    assert_eq!(r.status, 404, "{:?}", r.json());

    // Nó que não é dela: recusa do A7 (403), nunca 2xx.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/esperas/no",
        &mutacao(TOK_ANA),
        Some(&corpo),
    )
    .await;
    assert!(r.status >= 400, "{} {:?}", r.status, r.json());

    // Encerrar espera que não existe: 404; sem `X-Nucleo-Acao`: 403.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/esperas/no/nao-existe/cancelar",
        &mutacao(TOK_ANA),
        None,
    )
    .await;
    assert_eq!(r.status, 404, "{:?}", r.json());
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/esperas/no/nao-existe/seguir-sem-no",
        &leitura(TOK_ANA),
        None,
    )
    .await;
    assert_eq!(r.status, 403);
}
