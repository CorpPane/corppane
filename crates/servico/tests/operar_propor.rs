//! Integração ponta a ponta de `orq_operar_propor` (`admin_chat` domínio `"operar"`):
//! - conversa iniciada por rotina (`eh_rotina = true`) propõe lote multi-operação e recebe `ac_*`
//!   pendente (nunca executa direto);
//! - token MCP externo é recusado (`403`);
//! - pré-validação recusa rotina inexistente antes de gravar cartão;
//! - `GET /api/v1/por-ti/duvidas` anexa o cartão `ac_*` inline com `destino = "operar"`;
//! - confirmação do administrador em `POST /api/v1/por-ti/envios/{id}/responder` executa todas as
//!   operações pelos miolos reais de `operador_local` e `operador_agenda` e devolve o recibo;
//! - `operador_local::parsear_args` aceita dígitos em flags como `--impressao-digital-sha256`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::{TOK_ADM, acao, bearer, pedir, subir};
use nucleo_mcp::mcp::{ContextoChamadaMcp, ContextoExternoMcp, EscopoMcpExterno};
use serde_json::{Value, json};
use servico::operador_local::parsear_args;
use servico::util;
use sqlx::Row;

#[tokio::test]
async fn operar_propor_fluxo_completo_rotina_s24_e_confirmacao_em_lote() {
    let amb = subir().await;
    let pool = amb.nucleo.pool_nucleo();
    let agora_s = util::agora_unix();
    let agora_ms = agora_s * 1000;
    let email_adm = "adm@exemplo.com".to_owned();
    amb.nucleo
        .areas_srv
        .registrar_identidade("adm", &email_adm, Some("adm"), agora_s)
        .await
        .unwrap();

    // 1. Criar rotina de agente com modelo="sonnet" fixado e conversa vinculada (eh_rotina = true).
    let conv_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, titulo, estado, area_trabalho, aberta, criado_em, atualizado_em) \
         VALUES (?1, 'dev-infra', 'Vigia cota Claude', 'ativa', 'trabalho', 1, ?2, ?2) \
         RETURNING id",
    )
    .bind(&email_adm)
    .bind(agora_ms)
    .fetch_one(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO rotinas_so \
         (email, slug, nome, cron, fuso, modo, modelo, prompt, ligada, conversa_id, area_trabalho, criado_em, atualizado_em) \
         VALUES (?1, 'muse-teste-failover', 'Muse Teste Failover', '*/30 * * * *', 'America/Sao_Paulo', \
                 'agente', 'sonnet', 'Checar fila.', 1, ?2, 'trabalho', ?3, ?3)",
    )
    .bind(&email_adm)
    .bind(conv_id)
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();

    // 2. Criar uma dúvida aberta na mesma conversa para validar vinculação inline em /api/v1/por-ti/duvidas.
    let duv_id: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, estado, criado_em) \
         VALUES (?1, ?2, 'Limpar modelo=sonnet na rotina muse-teste-failover?', '[\"Aprovar\"]', 'aberta', ?3) \
         RETURNING id",
    )
    .bind(&email_adm)
    .bind(conv_id)
    .bind(agora_ms)
    .fetch_one(pool)
    .await
    .unwrap();

    let ctx_local = ContextoChamadaMcp {
        email: email_adm.clone(),
        nome: "Adm".to_owned(),
        usuario: "adm".to_owned(),
        conversa_id: conv_id,
        funcionario_id: 8,
        externo: None,
        ferramentas_permitidas: None,
    };

    // 3. Token MCP externo deve ser recusado.
    let ctx_ext = ContextoChamadaMcp {
        externo: Some(ContextoExternoMcp {
            token_id: "mcptok_1".to_owned(),
            nome_token: "Ext".to_owned(),
            area_id: "trabalho".to_owned(),
            escopos: vec![EscopoMcpExterno::Execucao, EscopoMcpExterno::Conversas],
        }),
        ..ctx_local.clone()
    };
    let res_ext = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ext,
            "operar_propor",
            json!({
                "titulo": "Tentativa externa",
                "operacoes": [{ "acao": "rotina_pausar", "slug": "muse-teste-failover" }]
            }),
        )
        .await;
    let err_ext = res_ext.expect_err("MCP externo nunca pode chamar orq_operar_propor");
    assert!(
        matches!(err_ext.status, 403 | 404)
            && err_ext.mensagem.contains("não está disponível para este token"),
        "erro externo={err_ext:?}"
    );

    // 4. Pré-validação recusa rotina inexistente antes de gravar pedido.
    let res_inex = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_local,
            "operar_propor",
            json!({
                "titulo": "Rotina inexistente",
                "operacoes": [{ "acao": "rotina_pausar", "slug": "nao-existe-123" }]
            }),
        )
        .await;
    let err_inex = res_inex.expect_err("pré-validação deve rejeitar slug inexistente");
    assert_eq!(err_inex.status, 404, "erro inexistente={err_inex:?}");
    assert!(
        err_inex.mensagem.contains("rotina.nao_encontrada"),
        "esperava rotina.nao_encontrada, veio: {}",
        err_inex.mensagem
    );

    // 5. Conversa de rotina propõe lote válido: limpar modelo="" + pausar + religar.
    let txt_ok = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_local,
            "operar_propor",
            json!({
                "titulo": "Liberar failover Antigravity em muse-teste-failover",
                "motivo": "Cota Claude esgotada",
                "operacoes": [
                    { "acao": "rotina_editar", "slug": "muse-teste-failover", "modelo": "" },
                    { "acao": "rotina_pausar", "slug": "muse-teste-failover" },
                    { "acao": "rotina_ligar", "slug": "muse-teste-failover" }
                ]
            }),
        )
        .await
        .expect("proposta válida de rotina deve criar card ac_*");
    let v_ok: Value = serde_json::from_str(&txt_ok).unwrap();
    assert_eq!(v_ok["ok"], true);
    assert_eq!(v_ok["pendente"], true);
    assert_eq!(v_ok["modo"], "por_ti_s24");
    assert_eq!(v_ok["dominio"], "operar");
    let pedido_id = v_ok["pedido_id"].as_str().unwrap().to_owned();
    assert!(pedido_id.starts_with("ac_"));

    // Nada foi aplicado antes da aprovação humana.
    let modelo_antes: String =
        sqlx::query_scalar("SELECT modelo FROM rotinas_so WHERE slug = 'muse-teste-failover'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(modelo_antes, "sonnet");

    // 6. GET /api/v1/por-ti/duvidas anexa o card `ac_*` inline em `permissoes_vinculadas`.
    let resp_duv = pedir(
        amb.porta,
        "GET",
        "/api/v1/por-ti/duvidas",
        &[bearer(TOK_ADM)],
        None,
    )
    .await;
    assert_eq!(resp_duv.status, 200);
    let body_duv = resp_duv.json();
    let duv_id_str = duv_id.to_string();
    let duv_item = body_duv["duvidas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"].as_str() == Some(duv_id_str.as_str()) || d["id"].as_i64() == Some(duv_id))
        .expect("dúvida deve aparecer em /api/v1/por-ti/duvidas");
    let perm = duv_item["permissoes_vinculadas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"].as_str() == Some(pedido_id.as_str()))
        .expect("pedido ac_* deve vir vinculado na dúvida");
    assert_eq!(perm["tipo"], "admin_chat");
    assert_eq!(perm["destino"], "operar");
    assert_eq!(perm["pode_aprovar"], true);
    let resumo = perm["resumo"].as_str().unwrap().to_owned();
    assert!(
        perm["conteudo_cru"]
            .as_str()
            .unwrap()
            .contains("rotina editar --slug muse-teste-failover --modelo \"\"")
    );

    // 7. Aprovar em 1 clique via POST /api/v1/por-ti/envios/{id}/responder.
    let corpo_resp = json!({
        "decisao": "confirmar",
        "resumo": resumo,
        "origem_entrada": "app"
    })
    .to_string();
    let resp_ok = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/por-ti/envios/{pedido_id}/responder"),
        &[
            bearer(TOK_ADM),
            acao(),
            ("Idempotency-Key", "idem-operar-propor-1".to_owned()),
        ],
        Some(&corpo_resp),
    )
    .await;
    assert_eq!(resp_ok.status, 200, "resposta={}", resp_ok.json());
    let body_ok = resp_ok.json();
    assert_eq!(body_ok["ok"], true);
    assert_eq!(body_ok["envio"]["estado"], "executado");
    assert_eq!(body_ok["envio"]["resultado"]["total"], 3);
    assert_eq!(body_ok["envio"]["resultado"]["executadas"], 3);
    assert!(
        body_ok["envio"]["resultado"]["resumo"]
            .as_str()
            .unwrap()
            .contains("3/3 operação(ões) executada(s)")
    );

    // 8. Conferir efeito real no banco: modelo="" e ligada=1; pedido aprovado.
    let row = sqlx::query("SELECT modelo, ligada FROM rotinas_so WHERE slug = 'muse-teste-failover'")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(row.try_get::<String, _>("modelo").unwrap(), "");
    assert_eq!(row.try_get::<i64, _>("ligada").unwrap(), 1);
    let estado_ped: String =
        sqlx::query_scalar("SELECT estado FROM admin_chat_pedidos WHERE id = ?1")
            .bind(&pedido_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(estado_ped, "aprovado");
}

#[test]
fn parsear_args_aceita_digitos_em_flags_como_sha256() {
    let args: Vec<String> = [
        "servidor",
        "confirmar-chave",
        "--soquete",
        "/tmp/op.sock",
        "--pessoa",
        "leo",
        "--servidor",
        "corppane-vps",
        "--impressao-digital-sha256",
        "SHA256:abc",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let op = parsear_args(&args).expect("--impressao-digital-sha256 deve ser aceito");
    assert_eq!(op.grupo, "servidor");
    assert_eq!(op.acao, "confirmar-chave");
    assert_eq!(op.dados["impressao_digital_sha256"], "SHA256:abc");
}
