//! Testes de integração ponta a ponta de Ideias, Rotinas Prontas e Brainstorming
//! (`/api/v1/ideias/*`, `/api/v1/prompts?incluir_ideias=1`, SSE `ideia.*`, SPA `/ideias` e
//! ferramenta MCP `orq_ideias`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::{
    TOK_ADM, TOK_ANA, TOK_BOB, TOK_SO_APPS, TOK_SVC, acao, bearer, origem, pedir, subir,
};
use nucleo_mcp::mcp::ContextoChamadaMcp;
use serde_json::{Value, json};

fn mutar(tok: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok), origem(), acao()]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listar_ideias_auth_isolamento_e_catalogo_40_fabrica() {
    let amb = subir().await;
    let p = amb.porta;

    // 401 sem credencial
    let r = pedir(p, "GET", "/api/v1/ideias", &[origem()], None).await;
    assert_eq!(r.status, 401);

    // 403 para so_apps e servico
    let r = pedir(
        p,
        "GET",
        "/api/v1/ideias",
        &[bearer(TOK_SO_APPS), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    let r = pedir(
        p,
        "GET",
        "/api/v1/ideias",
        &[bearer(TOK_SVC), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());

    // 200 para bob: catálogo completo de fábrica (39 empresa + 14 pessoal = 53)
    let r = pedir(
        p,
        "GET",
        "/api/v1/ideias",
        &[bearer(TOK_BOB), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let v = r.json();
    assert_eq!(v["ok"], true);
    assert_eq!(v["versao_catalogo"], "2026.12.27");
    assert_eq!(v["area"], "trabalho");
    assert_eq!(v["categorias"].as_array().unwrap().len(), 10);
    assert_eq!(v["contadores"]["empresa"], 39);
    assert_eq!(v["contadores"]["pessoal"], 14);
    assert_eq!(v["contadores"]["para_voce"], 0);
    assert_eq!(v["contadores"]["instaladas"], 0);
    assert_eq!(v["itens"].as_array().unwrap().len(), 53);

    // Filtro por esfera=pessoal e tipo=pedido
    let r = pedir(
        p,
        "GET",
        "/api/v1/ideias?esfera=pessoal&tipo=pedido",
        &[bearer(TOK_BOB), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    let itens = r.json()["itens"].as_array().unwrap().clone();
    assert!(!itens.is_empty());
    assert!(
        itens
            .iter()
            .all(|i| i["esfera"] == "pessoal" && i["tipo"] == "pedido")
    );

    // Rota SPA /ideias serve index.html para navegador (Accept: text/html) e 404 JSON sem Accept HTML
    let r_api = pedir(p, "GET", "/ideias", &[bearer(TOK_BOB)], None).await;
    assert_eq!(r_api.status, 404);
    let r = pedir(
        p,
        "GET",
        "/ideias",
        &[bearer(TOK_BOB), ("Accept", "text/html".to_owned())],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(
        r.h("content-type")
            .unwrap_or_default()
            .starts_with("text/html")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crud_ideia_404_sem_oraculo_fabrica_imutavel_m73_e_idempotencia() {
    let amb = subir().await;
    let p = amb.porta;

    // 1. Bob cria ideia pessoal com Idempotency-Key (sem `incluido` -> sintetizado)
    let corpo = json!({
        "esfera": "pessoal",
        "categoria": "rotina-produtividade",
        "tipo": "pedido",
        "titulo": "Planejar minha semana em 3 blocos",
        "descricao": "Organiza entregas e foco diário.",
        "corpo_prompt": "Monte um plano semanal para {{objetivo}}.",
        "variaveis": ["objetivo"],
        "slug_paleta": "plano-semanal-bob"
    })
    .to_string();
    let mut c_idem = mutar(TOK_BOB);
    c_idem.push(("Idempotency-Key", "idem-criar-ideia-bob-1".to_owned()));

    let r1 = pedir(p, "POST", "/api/v1/ideias", &c_idem, Some(&corpo)).await;
    assert_eq!(r1.status, 201, "{:?}", r1.json());
    let v1 = r1.json();
    let id = v1["ideia"]["id"].as_str().unwrap().to_owned();
    let etag = v1["ideia"]["etag"].as_str().unwrap().to_owned();
    assert!(id.starts_with("ide_"));
    assert_eq!(v1["ideia"]["incluido"].as_array().unwrap().len(), 1);

    // Replay idempotente devolve exatamente o mesmo ID
    let r2 = pedir(p, "POST", "/api/v1/ideias", &c_idem, Some(&corpo)).await;
    assert_eq!(r2.status, 201);
    assert_eq!(r2.json()["ideia"]["id"], id);

    // 2. Admin (ADM) tenta ler ideia pessoal de Bob -> 404 sem oráculo!
    let r_adm = pedir(
        p,
        "GET",
        &format!("/api/v1/ideias/{id}"),
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(r_adm.status, 404);
    assert_eq!(r_adm.codigo(), "ideias.nao_encontrada");

    // 3. Fábrica imutável em PATCH e DELETE -> 403 ideias.fabrica_imutavel
    let fab = "fab_ideia_briefing-executivo-diario";
    let r_patch_fab = pedir(
        p,
        "PATCH",
        &format!("/api/v1/ideias/{fab}"),
        &mutar(TOK_ADM),
        Some(&json!({ "etag_base": "x", "titulo": "Alterar fábrica" }).to_string()),
    )
    .await;
    assert_eq!(r_patch_fab.status, 403);
    assert_eq!(r_patch_fab.codigo(), "ideias.fabrica_imutavel");

    let r_del_fab = pedir(
        p,
        "DELETE",
        &format!("/api/v1/ideias/{fab}"),
        &mutar(TOK_ADM),
        None,
    )
    .await;
    assert_eq!(r_del_fab.status, 403);
    assert_eq!(r_del_fab.codigo(), "ideias.fabrica_imutavel");

    // 4. PATCH com etag errado -> 409; com etag certo -> 200
    let r_409 = pedir(
        p,
        "PATCH",
        &format!("/api/v1/ideias/{id}"),
        &mutar(TOK_BOB),
        Some(&json!({ "etag_base": "etag-velho", "titulo": "Novo" }).to_string()),
    )
    .await;
    assert_eq!(r_409.status, 409);

    let r_ok = pedir(
        p,
        "PATCH",
        &format!("/api/v1/ideias/{id}"),
        &mutar(TOK_BOB),
        Some(&json!({ "etag_base": etag, "titulo": "Planejar minha semana revisado" }).to_string()),
    )
    .await;
    assert_eq!(r_ok.status, 200, "{:?}", r_ok.json());
    assert_eq!(
        r_ok.json()["item"]["titulo"],
        "Planejar minha semana revisado"
    );
    let novo_etag = r_ok.json()["item"]["etag"].as_str().unwrap().to_owned();

    // 5. M-73: bloqueia caractere bidi
    let r_m73 = pedir(
        p,
        "POST",
        "/api/v1/ideias",
        &mutar(TOK_BOB),
        Some(
            &json!({
                "esfera": "pessoal",
                "categoria": "rotina-produtividade",
                "tipo": "pedido",
                "titulo": "Ataque \u{202E}bidi",
                "corpo_prompt": "Texto"
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r_m73.status, 400);
    assert_eq!(r_m73.codigo(), "ideias.titulo_invalido");

    // 6. DELETE remove ideia
    let r_del = pedir(
        p,
        "DELETE",
        &format!("/api/v1/ideias/{id}?etag_base={novo_etag}"),
        &mutar(TOK_BOB),
        None,
    )
    .await;
    assert_eq!(r_del.status, 200);
    let r_pos = pedir(
        p,
        "GET",
        &format!("/api/v1/ideias/{id}"),
        &[bearer(TOK_BOB), origem()],
        None,
    )
    .await;
    assert_eq!(r_pos.status, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn instalar_reconciliar_dispensar_e_prompts_incluir_ideias() {
    let amb = subir().await;
    let p = amb.porta;

    // 1. Busca uma ideia `pedido` pessoal e uma `agendamento` pessoal de fábrica
    let r = pedir(
        p,
        "GET",
        "/api/v1/ideias?esfera=pessoal",
        &[bearer(TOK_BOB), origem()],
        None,
    )
    .await;
    let itens = r.json()["itens"].as_array().unwrap().clone();
    let fab_pedido = itens.iter().find(|i| i["tipo"] == "pedido").unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let fab_ag = itens.iter().find(|i| i["tipo"] == "agendamento").unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. Instalar pedido com salvar_na_paleta: true -> cria prompt real vinculado
    let r_inst = pedir(
        p,
        "POST",
        &format!("/api/v1/ideias/{fab_pedido}/instalar"),
        &mutar(TOK_BOB),
        Some(&json!({ "salvar_na_paleta": true }).to_string()),
    )
    .await;
    assert_eq!(r_inst.status, 200, "{:?}", r_inst.json());
    assert_eq!(r_inst.json()["item"]["instalada"], true);
    assert_eq!(r_inst.json()["item"]["vinculos"][0]["tipo"], "prompt");

    // 3. GET /api/v1/prompts?incluir_ideias=1 mantém `itens` só de prompts_prontos,
    //    e expande `prompts` (paleta `/`) com ideias `pedido` sem duplicar a já vinculada
    let r_prm = pedir(
        p,
        "GET",
        "/api/v1/prompts?area=trabalho&incluir_ideias=1",
        &[bearer(TOK_BOB), origem()],
        None,
    )
    .await;
    assert_eq!(r_prm.status, 200, "{:?}", r_prm.json());
    let vp = r_prm.json();
    let itens_prm = vp["itens"].as_array().unwrap();
    assert_eq!(
        itens_prm.len(),
        1,
        "itens deve conter apenas prompts_prontos"
    );
    let paleta = vp["prompts"].as_array().unwrap();
    assert!(
        paleta.len() > 1,
        "paleta deve incluir ideias de tipo pedido"
    );
    assert!(
        paleta.iter().any(|x| x["origem"] == "ideia"),
        "paleta deve marcar entradas vindas de ideias"
    );
    assert!(
        !paleta.iter().any(|x| x["id"] == fab_pedido),
        "ideia já vinculada a prompt não deve duplicar na paleta"
    );

    // 4. Instalar agendamento sem destino_id falha com 400 (trava A4/S-24)
    let r_sem = pedir(
        p,
        "POST",
        &format!("/api/v1/ideias/{fab_ag}/instalar"),
        &mutar(TOK_BOB),
        Some("{}"),
    )
    .await;
    assert_eq!(r_sem.status, 400);

    // 5. Vincula agendado real do Bob e confere reconciliação ao cancelar no SQLite
    let agora = servico::util::agora_unix();
    let ag_id: i64 = sqlx::query_scalar(
        "INSERT INTO agendados (email, texto, quando, estado, criado_em, atualizado_em) \
         VALUES ('bob@exemplo.invalid', 'Lembrete teste', ?1, 'agendado', ?2, ?2) RETURNING id",
    )
    .bind(agora + 3600)
    .bind(agora)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();

    let r_vinc = pedir(
        p,
        "POST",
        &format!("/api/v1/ideias/{fab_ag}/vincular"),
        &mutar(TOK_BOB),
        Some(&json!({ "destino_tipo": "agendado", "destino_id": ag_id.to_string() }).to_string()),
    )
    .await;
    assert_eq!(r_vinc.status, 200, "{:?}", r_vinc.json());
    assert_eq!(r_vinc.json()["item"]["instalada"], true);

    // Desinstala -> limpa vínculos na ideia sem apagar o agendado
    let r_des = pedir(
        p,
        "POST",
        &format!("/api/v1/ideias/{fab_ag}/desinstalar"),
        &mutar(TOK_BOB),
        Some("{}"),
    )
    .await;
    assert_eq!(r_des.status, 200, "{:?}", r_des.json());
    assert_eq!(r_des.json()["item"]["instalada"], false);
    assert_eq!(
        r_des.json()["vinculos_removidos"].as_array().unwrap().len(),
        1
    );

    // Dispensar e restaurar
    let r_disp = pedir(
        p,
        "POST",
        &format!("/api/v1/ideias/{fab_ag}/dispensar"),
        &mutar(TOK_BOB),
        Some("{}"),
    )
    .await;
    assert_eq!(r_disp.status, 200);
    assert_eq!(r_disp.json()["item"]["estado_efetivo"], "dispensada");

    let r_rest = pedir(
        p,
        "POST",
        &format!("/api/v1/ideias/{fab_ag}/restaurar"),
        &mutar(TOK_BOB),
        Some("{}"),
    )
    .await;
    assert_eq!(r_rest.status, 200);
    assert_eq!(r_rest.json()["item"]["estado_efetivo"], "disponivel");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn brainstorming_rate_limit_rodadas_e_mcp_orq_ideias_isolado() {
    let amb = subir().await;
    let p = amb.porta;

    // 1. so_apps e servico recusados no brainstorming
    let r = pedir(
        p,
        "POST",
        "/api/v1/ideias/brainstorming",
        &mutar(TOK_SO_APPS),
        Some(&json!({ "esfera": "pessoal" }).to_string()),
    )
    .await;
    assert_eq!(r.status, 403);
    let r = pedir(
        p,
        "POST",
        "/api/v1/ideias/brainstorming",
        &mutar(TOK_SVC),
        Some(&json!({ "esfera": "pessoal" }).to_string()),
    )
    .await;
    assert_eq!(r.status, 403);

    // 2. Tentativas sem nó conectado retornam 503 com estado='falhou' e NÃO queimam a cota 5/h;
    //    5 rodadas ativas na última hora disparam 429 (5/h) na próxima tentativa.
    let pool = amb.nucleo.pool_nucleo();
    let agora_s = servico::util::agora_unix();
    let agora_ms = agora_s * 1000;
    for i in 0..2 {
        let r = pedir(
            p,
            "POST",
            "/api/v1/ideias/brainstorming",
            &mutar(TOK_ANA),
            Some(&json!({ "esfera": "pessoal", "foco": format!("Sem no {i}") }).to_string()),
        )
        .await;
        assert_eq!(r.status, 503, "rodada sem no {i}: {:?}", r.json());
    }
    let qtd_falhou: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM ideias_rodadas WHERE pessoa = 'ana' AND estado = 'falhou'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(qtd_falhou, 2);

    for i in 0..5 {
        sqlx::query(
            "INSERT INTO ideias_rodadas \
             (id, esfera, area_id, pessoa, foco, conversa_id, sessao_id, estado, total_propostas, criado_em, atualizado_em) \
             VALUES (?1, 'pessoal', NULL, 'ana', ?2, NULL, 'sess_ok', 'aberta', 0, ?3, ?3)",
        )
        .bind(format!("brd_{:032x}", i + 1))
        .bind(format!("Ativa {i}"))
        .bind(agora_s)
        .execute(pool)
        .await
        .unwrap();
    }
    let r6 = pedir(
        p,
        "POST",
        "/api/v1/ideias/brainstorming",
        &mutar(TOK_ANA),
        Some(&json!({ "esfera": "pessoal", "foco": "Sexta" }).to_string()),
    )
    .await;
    assert_eq!(r6.status, 429, "{:?}", r6.json());
    assert_eq!(r6.codigo(), "ideias.brainstorming_limite_hora");

    // GET /rodadas devolve só as da Ana (Bob não vê as da Ana)
    let r_ana = pedir(
        p,
        "GET",
        "/api/v1/ideias/brainstorming/rodadas",
        &[bearer(TOK_ANA), origem()],
        None,
    )
    .await;
    assert_eq!(r_ana.status, 200);
    assert_eq!(r_ana.json()["rodadas"].as_array().unwrap().len(), 7);

    let r_bob = pedir(
        p,
        "GET",
        "/api/v1/ideias/brainstorming/rodadas",
        &[bearer(TOK_BOB), origem()],
        None,
    )
    .await;
    assert_eq!(r_bob.status, 200);
    assert_eq!(r_bob.json()["rodadas"].as_array().unwrap().len(), 0);

    // 3. MCP `orq_ideias` ponta a ponta via ServidorMcp do NucleoDominio
    let conv_bob: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, situacao, criado_em, atualizado_em) \
         VALUES ('bob@exemplo.invalid', 'Conversa do Bob', 'trabalho', 'ativa', 'trabalhando', ?1, ?1) RETURNING id",
    )
    .bind(agora_ms)
    .fetch_one(pool)
    .await
    .unwrap();

    // Conversa privada do Adm + conector com segredo (nunca podem vazar para o Bob)
    sqlx::query(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, situacao, criado_em, atualizado_em) \
         VALUES ('adm@exemplo.invalid', 'CONFIDENCIAL_ADM_ONLY', 'trabalho', 'ativa', 'trabalhando', ?1, ?1)",
    )
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO conectores (slug, nome, descricao, url, cabecalhos, segredos, estado, ferramentas, criado_em, atualizado_em) \
         VALUES ('stripe-prod', 'Stripe', 'Pagamentos', 'https://secreta.interna/mcp', '{\"Authorization\":\"Bearer SEGREDO_HEADER_12345\"}', 'sk-ant-api03-SEGREDO_CONECTOR_9999', 'ativo', '[{\"name\":\"listar_cobrancas\"}]', ?1, ?1)",
    )
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();

    let conv_soapps: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, situacao, criado_em, atualizado_em) \
         VALUES ('soapps@exemplo.invalid', 'SoApps', 'trabalho', 'ativa', 'trabalhando', ?1, ?1) RETURNING id",
    )
    .bind(agora_ms)
    .fetch_one(pool)
    .await
    .unwrap();

    let ctx_bob = ContextoChamadaMcp {
        email: "bob@exemplo.invalid".to_owned(),
        nome: "Bob".to_owned(),
        usuario: "bob".to_owned(),
        conversa_id: conv_bob,
        funcionario_id: 0,
        externo: None,
        ferramentas_permitidas: None,
    };
    let ctx_soapps = ContextoChamadaMcp {
        email: "soapps@exemplo.invalid".to_owned(),
        nome: "SoApps".to_owned(),
        usuario: "soapps".to_owned(),
        conversa_id: conv_soapps,
        funcionario_id: 0,
        externo: None,
        ferramentas_permitidas: None,
    };

    // tools/list expõe `orq_ideias`
    assert!(
        amb.nucleo
            .mcp
            .ferramentas()
            .iter()
            .any(|f| f.name == "orq_ideias")
    );

    // so_apps é bloqueado em `orq_ideias`
    let r_sa = amb
        .nucleo
        .mcp
        .atender(
            &ctx_soapps,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "orq_ideias", "arguments": { "acao": "contexto" } }
            }),
        )
        .await
        .corpo
        .unwrap();
    assert_eq!(r_sa["result"]["isError"], true);

    // Bob lê `contexto`: vê sua conversa e slug do conector, NUNCA segredo nem conversa do Adm
    let r_ctx = amb
        .nucleo
        .mcp
        .atender(
            &ctx_bob,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "orq_ideias", "arguments": { "acao": "contexto", "esfera": "ambas" } }
            }),
        )
        .await
        .corpo
        .unwrap();
    assert_ne!(r_ctx["result"]["isError"], true, "{r_ctx}");
    let txt_ctx = r_ctx["result"]["content"][0]["text"].as_str().unwrap();
    assert!(txt_ctx.contains("<contexto-brainstorming>"));
    assert!(txt_ctx.contains("Conversa do Bob"));
    assert!(txt_ctx.contains("stripe-prod"));
    assert!(!txt_ctx.contains("CONFIDENCIAL_ADM_ONLY"));
    assert!(!txt_ctx.contains("SEGREDO_HEADER_12345"));
    assert!(!txt_ctx.contains("SEGREDO_CONECTOR_9999"));
    assert!(!txt_ctx.contains("secreta.interna"));

    // Bob propõe 1 ideia via MCP -> gravada em `disponivel`, visível via HTTP `origem=brainstorming`
    let r_prop = amb
        .nucleo
        .mcp
        .atender(
            &ctx_bob,
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "orq_ideias",
                    "arguments": {
                        "acao": "propor",
                        "ideias": [{
                            "esfera": "empresa",
                            "categoria": "financeiro-custos",
                            "tipo": "rotina",
                            "icone": "cifrao",
                            "titulo": "Conferir falhas de cobrança no Stripe",
                            "descricao": "Lista pagamentos recusados nas últimas 24h.",
                            "incluido": [
                                {
                                    "tipo": "analise",
                                    "titulo": "Analisar",
                                    "descricao": "Consulta cobranças recusadas no conector Stripe.",
                                    "pede_aprovacao": false
                                },
                                {
                                    "tipo": "tarefa_recorrente",
                                    "titulo": "Tarefa recorrente",
                                    "descricao": "Gera resumo diário sem disparar cobrança sozinho.",
                                    "pede_aprovacao": true
                                }
                            ],
                            "como_funciona": "Roda toda manhã, agrupa recusas por motivo e aguarda revisão humana antes de qualquer contato.",
                            "corpo_prompt": "Liste cobranças recusadas no Stripe nas últimas {{horas}} horas.",
                            "variaveis": ["horas"],
                            "frequencia_sugerida": {
                                "rotulo": "Todo dia útil às 9h",
                                "cron": "0 9 * * 1-5",
                                "intervalo_minutos": 1440
                            },
                            "requisitos": ["financeiro"],
                            "motivo_personalizacao": "O conector stripe-prod está ativo nesta área."
                        }]
                    }
                }
            }),
        )
        .await
        .corpo
        .unwrap();
    assert_ne!(r_prop["result"]["isError"], true, "{r_prop}");
    let txt_prop: Value =
        serde_json::from_str(r_prop["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(txt_prop["criadas_qtd"], 1);
    let ideia_id = txt_prop["criadas"][0]["id"].as_str().unwrap().to_owned();

    // Confere via HTTP GET /api/v1/ideias?origem=brainstorming
    let r_http = pedir(
        p,
        "GET",
        "/api/v1/ideias?origem=brainstorming",
        &[bearer(TOK_BOB), origem()],
        None,
    )
    .await;
    assert_eq!(r_http.status, 200);
    let vh = r_http.json();
    assert_eq!(vh["contadores"]["para_voce"], 1);
    assert_eq!(vh["itens"].as_array().unwrap().len(), 1);
    assert_eq!(vh["itens"][0]["id"], ideia_id);
    assert_eq!(vh["itens"][0]["instalada"], false);
    assert_eq!(vh["itens"][0]["estado_efetivo"], "disponivel");

    // MCP `atualizar` refina título da própria rodada
    let r_upd = amb
        .nucleo
        .mcp
        .atender(
            &ctx_bob,
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "orq_ideias",
                    "arguments": {
                        "acao": "atualizar",
                        "id": ideia_id,
                        "titulo": "Conferir falhas de cobrança no Stripe (diário)"
                    }
                }
            }),
        )
        .await
        .corpo
        .unwrap();
    assert_ne!(r_upd["result"]["isError"], true, "{r_upd}");
    let txt_upd: Value =
        serde_json::from_str(r_upd["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        txt_upd["item"]["titulo"],
        "Conferir falhas de cobrança no Stripe (diário)"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn regressoes_r1_http_sse_e_mcp() {
    let amb = subir().await;
    let p = amb.porta;
    let pool = amb.nucleo.pool_nucleo();
    let agora_ms = servico::util::agora_unix() * 1000;

    // ---- M2: GET /api/v1/prompts?incluir_ideias=1 SEM ?area= inclui ideias `empresa` na paleta `/` ----
    let r_prm = pedir(
        p,
        "GET",
        "/api/v1/prompts?incluir_ideias=1",
        &[bearer(TOK_BOB), origem()],
        None,
    )
    .await;
    assert_eq!(r_prm.status, 200, "{:?}", r_prm.json());
    let prompts = r_prm.json()["prompts"].as_array().unwrap().clone();
    assert!(
        prompts
            .iter()
            .any(|x| x["origem"] == "ideia" && x["esfera"] == "empresa"),
        "esperava ideias empresa na paleta sem ?area=, veio: {}",
        prompts.len()
    );
    assert!(
        prompts
            .iter()
            .any(|x| x["origem"] == "ideia" && x["esfera"] == "pessoal")
    );

    // ---- M1 (HTTP): PATCH com null explícito limpa slug_paleta e frequencia_sugerida ----
    let r_cr = pedir(
        p,
        "POST",
        "/api/v1/ideias",
        &mutar(TOK_BOB),
        Some(
            &json!({
                "esfera": "pessoal",
                "categoria": "rotina-produtividade",
                "tipo": "agendamento",
                "titulo": "Checar agenda matinal",
                "corpo_prompt": "Liste os compromissos de hoje.",
                "slug_paleta": "agenda-matinal-m1",
                "frequencia_sugerida": {
                    "rotulo": "Diário às 8h",
                    "cron": "0 8 * * *",
                    "intervalo_minutos": 1440
                }
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r_cr.status, 201, "{:?}", r_cr.json());
    let id_m1 = r_cr.json()["ideia"]["id"].as_str().unwrap().to_owned();
    let etag_m1 = r_cr.json()["ideia"]["etag"].as_str().unwrap().to_owned();

    let r_patch = pedir(
        p,
        "PATCH",
        &format!("/api/v1/ideias/{id_m1}"),
        &mutar(TOK_BOB),
        Some(
            &json!({
                "etag_base": etag_m1,
                "slug_paleta": null,
                "frequencia_sugerida": null
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r_patch.status, 200, "{:?}", r_patch.json());
    assert!(r_patch.json()["item"]["slug_paleta"].is_null());
    assert!(r_patch.json()["item"]["frequencia_sugerida"].is_null());

    // ---- A1 (MCP contexto): areas_acessiveis e apps_hospedados respeitam politica_acesso, estado='no_ar' e ACL ----
    sqlx::query(
        "INSERT INTO areas (id, nome, raiz_rel, arquivada, politica_acesso, criado_em, atualizado_em) \
         VALUES ('area-admin-r1', 'Só Admins', 'area-admin-r1', 0, 'somente_admins', ?1, ?1), \
                ('area-aberta-r1', 'Aberta Todos', 'area-aberta-r1', 0, 'todos_membros', ?1, ?1)",
    )
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();
    // Vínculo residual de Bob na área somente_admins não pode vazar em areas_acessiveis
    sqlx::query(
        "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_por, adicionado_em) \
         VALUES ('area-admin-r1', 'bob', 'operador', 'adm', ?1)",
    )
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();
    for (slug, titulo, area_id, acesso, estado, porta) in [
        (
            "app-vis-r1",
            "App Visivel",
            "trabalho",
            "area",
            "no_ar",
            32101i64,
        ),
        (
            "app-adm-r1",
            "App So Admin",
            "trabalho",
            "somente_admins",
            "no_ar",
            32102,
        ),
        (
            "app-rasc-r1",
            "App Rascunho",
            "trabalho",
            "area",
            "rascunho",
            32103,
        ),
        (
            "app-neg-r1",
            "App Negado",
            "trabalho",
            "area",
            "no_ar",
            32104,
        ),
    ] {
        sqlx::query(
            "INSERT INTO apps_hospedados \
             (slug, titulo, descricao, area_id, pasta_rel, visibilidade_areas, acesso_padrao, \
              porta_local, segredo_hmac_enc, estado, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?2, ?3, ?1, 'area_origem', ?4, ?5, 'v2:seg', ?6, ?7, ?7)",
        )
        .bind(slug)
        .bind(titulo)
        .bind(area_id)
        .bind(acesso)
        .bind(porta)
        .bind(estado)
        .bind(agora_ms)
        .execute(pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO pessoas_apps_acesso (pessoa, app_slug, papel_app, concedido_por, concedido_em, atualizado_em) \
         VALUES ('bob', 'app-neg-r1', 'sem_acesso', 'adm', ?1, ?1)",
    )
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();

    let conv_bob: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, situacao, criado_em, atualizado_em) \
         VALUES ('bob@exemplo.invalid', 'Contexto R1', 'trabalho', 'ativa', 'trabalhando', ?1, ?1) RETURNING id",
    )
    .bind(agora_ms)
    .fetch_one(pool)
    .await
    .unwrap();
    let ctx_bob = ContextoChamadaMcp {
        email: "bob@exemplo.invalid".to_owned(),
        nome: "Bob".to_owned(),
        usuario: "bob".to_owned(),
        conversa_id: conv_bob,
        funcionario_id: 0,
        externo: None,
        ferramentas_permitidas: None,
    };

    let r_ctx = amb
        .nucleo
        .mcp
        .atender(
            &ctx_bob,
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "orq_ideias",
                    "arguments": { "acao": "contexto", "esfera": "ambas" }
                }
            }),
        )
        .await
        .corpo
        .unwrap();
    assert_ne!(r_ctx["result"]["isError"], true, "{r_ctx}");
    let texto_ctx = r_ctx["result"]["content"][0]["text"].as_str().unwrap();
    assert!(texto_ctx.contains("area-aberta-r1"), "{texto_ctx}");
    assert!(!texto_ctx.contains("area-admin-r1"), "{texto_ctx}");
    assert!(texto_ctx.contains("app-vis-r1"), "{texto_ctx}");
    assert!(!texto_ctx.contains("app-adm-r1"), "{texto_ctx}");
    assert!(!texto_ctx.contains("app-rasc-r1"), "{texto_ctx}");
    assert!(!texto_ctx.contains("app-neg-r1"), "{texto_ctx}");

    // ---- A2 (SSE): propor lote misto emite ideia.brainstorming só para Pessoa e ideia.alterada sanitizado na Área ----
    let mut rx_sse = amb.srv.avisos.subscribe();
    let r_prop = amb
        .nucleo
        .mcp
        .atender(
            &ctx_bob,
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "orq_ideias",
                    "arguments": {
                        "acao": "propor",
                        "ideias": [
                            {
                                "esfera": "empresa",
                                "categoria": "briefing-gestao",
                                "tipo": "pedido",
                                "icone": "grafico",
                                "titulo": "Ideia empresa A2 SSE",
                                "descricao": "Resumo diário da área.",
                                "incluido": [{ "tipo": "analise", "titulo": "Analisar", "descricao": "Lê pendências da área." }],
                                "como_funciona": "Entrega resumo curto.",
                                "corpo_prompt": "Resuma as pendências da área.",
                                "motivo_personalizacao": "Área ativa com entregas abertas."
                            },
                            {
                                "esfera": "pessoal",
                                "categoria": "rotina-produtividade",
                                "tipo": "pedido",
                                "icone": "alvo",
                                "titulo": "Ideia pessoal A2 SSE",
                                "descricao": "Organiza agenda individual.",
                                "incluido": [{ "tipo": "tarefa", "titulo": "Tarefa", "descricao": "Propõe lista pessoal." }],
                                "como_funciona": "Entrega checklist pessoal.",
                                "corpo_prompt": "Liste minhas prioridades pessoais.",
                                "motivo_personalizacao": "Foco em rotina pessoal."
                            }
                        ]
                    }
                }
            }),
        )
        .await
        .corpo
        .unwrap();
    assert_ne!(r_prop["result"]["isError"], true, "{r_prop}");

    let mut viu_brainstorming_pessoa = false;
    let mut viu_alterada_area = false;
    while let Ok(av) = rx_sse.try_recv() {
        if av.nome == "ideia.brainstorming" {
            match av.publico {
                servico::Publico::Pessoa(ref quem_ev) => {
                    assert_eq!(quem_ev, "bob");
                    viu_brainstorming_pessoa = true;
                }
                other => {
                    panic!("ideia.brainstorming não pode ir fora de Publico::Pessoa: {other:?}")
                }
            }
        }
        if av.nome == "ideia.alterada" && av.dados["acao"] == "propostas" {
            match av.publico {
                servico::Publico::Area {
                    ref area,
                    pessoa: None,
                } => {
                    assert_eq!(area, "trabalho");
                    assert_eq!(av.dados["esfera"], "empresa");
                    assert_eq!(av.dados["qtd_empresa"], 1);
                    assert!(av.dados.get("rodada_id").is_none());
                    assert!(av.dados.get("conversa_id").is_none());
                    assert!(av.dados.get("sessao_id").is_none());
                    assert!(av.dados.get("criadas_qtd").is_none());
                    viu_alterada_area = true;
                }
                other => panic!("ideia.alterada propostas deve ir para Publico::Area: {other:?}"),
            }
        }
    }
    assert!(viu_brainstorming_pessoa);
    assert!(viu_alterada_area);

    // ---- M4: mutação de ideia pessoal e brainstorming pessoal ignoram área somente_leitura ----
    sqlx::query(
        "INSERT INTO areas (id, nome, raiz_rel, arquivada, politica_acesso, criado_em, atualizado_em) \
         VALUES ('area-leitura-r1', 'Leitura', 'area-leitura-r1', 0, 'lista', ?1, ?1)",
    )
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_por, adicionado_em) \
         VALUES ('area-leitura-r1', 'bob', 'somente_leitura', 'adm', ?1)",
    )
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();

    // Instalar ideia pessoal de fábrica passando area somente_leitura no corpo -> 200 OK
    let r_inst_p = pedir(
        p,
        "POST",
        "/api/v1/ideias/fab_ideia_migrar-contexto-outra-ia/instalar",
        &mutar(TOK_BOB),
        Some(&json!({ "area": "area-leitura-r1", "salvar_na_paleta": true }).to_string()),
    )
    .await;
    assert_eq!(r_inst_p.status, 200, "{:?}", r_inst_p.json());
    assert_eq!(r_inst_p.json()["item"]["instalada"], true);

    // Brainstorming pessoal passando area somente_leitura não retorna 403 (chega ao 503 sem nó) e grava area_id=null
    let r_br_p = pedir(
        p,
        "POST",
        "/api/v1/ideias/brainstorming",
        &mutar(TOK_BOB),
        Some(
            &json!({ "esfera": "pessoal", "area": "area-leitura-r1", "foco": "foco pessoal" })
                .to_string(),
        ),
    )
    .await;
    assert_eq!(r_br_p.status, 503, "{:?}", r_br_p.json());
    let r_rods = pedir(
        p,
        "GET",
        "/api/v1/ideias/brainstorming/rodadas?esfera=pessoal",
        &[bearer(TOK_BOB), origem()],
        None,
    )
    .await;
    assert_eq!(r_rods.status, 200);
    let rods = r_rods.json()["rodadas"].as_array().unwrap().clone();
    assert!(!rods.is_empty());
    assert!(rods[0]["area_id"].is_null());

    // ---- B4 (HTTP): GET /api/v1/ideias/{id} sem ?area= em área arquivada devolve editavel=false ----
    let r_emp = pedir(
        p,
        "POST",
        "/api/v1/ideias",
        &mutar(TOK_BOB),
        Some(
            &json!({
                "esfera": "empresa",
                "area": "trabalho",
                "categoria": "briefing-gestao",
                "tipo": "pedido",
                "titulo": "Ideia B4 area arquivada",
                "corpo_prompt": "Resuma a operação."
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r_emp.status, 201, "{:?}", r_emp.json());
    let id_emp = r_emp.json()["ideia"]["id"].as_str().unwrap().to_owned();
    sqlx::query("UPDATE areas SET arquivada = 1 WHERE id = 'trabalho'")
        .execute(pool)
        .await
        .unwrap();
    let r_get_arq = pedir(
        p,
        "GET",
        &format!("/api/v1/ideias/{id_emp}"),
        &[bearer(TOK_BOB), origem()],
        None,
    )
    .await;
    assert_eq!(r_get_arq.status, 200, "{:?}", r_get_arq.json());
    assert_eq!(r_get_arq.json()["item"]["editavel"], false);
    assert_eq!(
        r_get_arq.json()["item"]["acoes_permitidas"]["instalar"],
        false
    );

    // M4 em área arquivada: dispensar ideia pessoal passando area arquivada continua 200 OK
    let r_disp_p = pedir(
        p,
        "POST",
        "/api/v1/ideias/fab_ideia_migrar-contexto-outra-ia/dispensar",
        &mutar(TOK_BOB),
        Some(&json!({ "area": "trabalho" }).to_string()),
    )
    .await;
    assert_eq!(r_disp_p.status, 200, "{:?}", r_disp_p.json());
    assert_eq!(r_disp_p.json()["item"]["estado_efetivo"], "dispensada");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn achados_revisao_1784_rotinas_cb3_cota_e_slug_mcp() {
    let amb = subir().await;
    let p = amb.porta;
    let pool = amb.nucleo.pool_nucleo();
    let agora_ms = servico::util::agora_unix() * 1000;

    // ---- Achado #2: rotinas_so em orq_ideias(acao="contexto") NÃO vaza rotinas cross-user nem de outra área ----
    for (email, slug, nome, area_trab) in [
        (
            "bob@exemplo.invalid",
            "rot-bob-trab",
            "Rotina do Bob na Trabalho",
            "trabalho",
        ),
        (
            "bob@exemplo.invalid",
            "rot-bob-global",
            "Rotina Global do Bob",
            "",
        ),
        (
            "adm@exemplo.invalid",
            "rot-adm-privada",
            "Rotina Secreta do Adm",
            "trabalho",
        ),
        (
            "bob@exemplo.invalid",
            "rot-bob-outra",
            "Rotina do Bob Outra Area",
            "area-outra-1784",
        ),
    ] {
        sqlx::query(
            "INSERT INTO rotinas_so (email, slug, nome, descricao, cron, area_trabalho, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, ?3, '0 9 * * *', ?4, ?5, ?5)",
        )
        .bind(email)
        .bind(slug)
        .bind(nome)
        .bind(area_trab)
        .bind(agora_ms)
        .execute(pool)
        .await
        .unwrap();
    }

    let conv_bob: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, situacao, criado_em, atualizado_em) \
         VALUES ('bob@exemplo.invalid', 'Contexto 1784', 'trabalho', 'ativa', 'trabalhando', ?1, ?1) RETURNING id",
    )
    .bind(agora_ms)
    .fetch_one(pool)
    .await
    .unwrap();
    let ctx_bob = ContextoChamadaMcp {
        email: "bob@exemplo.invalid".to_owned(),
        nome: "Bob".to_owned(),
        usuario: "bob".to_owned(),
        conversa_id: conv_bob,
        funcionario_id: 0,
        externo: None,
        ferramentas_permitidas: None,
    };

    let r_ctx = amb
        .nucleo
        .mcp
        .atender(
            &ctx_bob,
            json!({
                "jsonrpc": "2.0",
                "id": 100,
                "method": "tools/call",
                "params": { "name": "orq_ideias", "arguments": { "acao": "contexto", "esfera": "ambas" } }
            }),
        )
        .await
        .corpo
        .unwrap();
    assert_ne!(r_ctx["result"]["isError"], true, "{r_ctx}");
    let txt_ctx = r_ctx["result"]["content"][0]["text"].as_str().unwrap();
    assert!(txt_ctx.contains("rot-bob-trab"), "{txt_ctx}");
    assert!(txt_ctx.contains("rot-bob-global"), "{txt_ctx}");
    assert!(
        !txt_ctx.contains("rot-adm-privada"),
        "vazou rotina privada do adm: {txt_ctx}"
    );
    assert!(!txt_ctx.contains("Rotina Secreta do Adm"), "{txt_ctx}");
    assert!(
        !txt_ctx.contains("rot-bob-outra"),
        "vazou rotina de outra área: {txt_ctx}"
    );

    // ---- Achado #5 (via MCP JSON-RPC): atualizar slug_paleta, rejeitar inválido/M-73 e limpar ----
    let r_prop = amb
        .nucleo
        .mcp
        .atender(
            &ctx_bob,
            json!({
                "jsonrpc": "2.0",
                "id": 101,
                "method": "tools/call",
                "params": {
                    "name": "orq_ideias",
                    "arguments": {
                        "acao": "propor",
                        "ideias": [{
                            "esfera": "pessoal",
                            "categoria": "rotina-produtividade",
                            "tipo": "pedido",
                            "icone": "alvo",
                            "titulo": "Ideia MCP slug_paleta 1784",
                            "descricao": "Teste de atualização de slug_paleta.",
                            "incluido": [{ "tipo": "tarefa", "titulo": "Tarefa", "descricao": "Gera plano." }],
                            "como_funciona": "Entrega checklist.",
                            "corpo_prompt": "Monte meu checklist.",
                            "motivo_personalizacao": "Rotina pessoal.",
                            "slug_paleta": "slug-ini-1784"
                        }]
                    }
                }
            }),
        )
        .await
        .corpo
        .unwrap();
    assert_ne!(r_prop["result"]["isError"], true, "{r_prop}");
    let v_prop: Value =
        serde_json::from_str(r_prop["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let ideia_id = v_prop["criadas"][0]["id"].as_str().unwrap().to_owned();

    let r_upd_ok = amb
        .nucleo
        .mcp
        .atender(
            &ctx_bob,
            json!({
                "jsonrpc": "2.0",
                "id": 102,
                "method": "tools/call",
                "params": {
                    "name": "orq_ideias",
                    "arguments": {
                        "acao": "atualizar",
                        "id": ideia_id,
                        "slug_paleta": "atalho-mcp-ok"
                    }
                }
            }),
        )
        .await
        .corpo
        .unwrap();
    assert_ne!(r_upd_ok["result"]["isError"], true, "{r_upd_ok}");
    let v_upd_ok: Value =
        serde_json::from_str(r_upd_ok["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(v_upd_ok["item"]["slug_paleta"], "atalho-mcp-ok");

    let r_get = pedir(
        p,
        "GET",
        &format!("/api/v1/ideias/{ideia_id}"),
        &[bearer(TOK_BOB), origem()],
        None,
    )
    .await;
    assert_eq!(r_get.status, 200);
    assert_eq!(r_get.json()["item"]["slug_paleta"], "atalho-mcp-ok");

    // Rejeita inválido / M-73
    let r_upd_bad = amb
        .nucleo
        .mcp
        .atender(
            &ctx_bob,
            json!({
                "jsonrpc": "2.0",
                "id": 103,
                "method": "tools/call",
                "params": {
                    "name": "orq_ideias",
                    "arguments": {
                        "acao": "atualizar",
                        "id": ideia_id,
                        "slug_paleta": "INVALIDO\u{202E}!"
                    }
                }
            }),
        )
        .await
        .corpo
        .unwrap();
    assert_eq!(r_upd_bad["result"]["isError"], true, "{r_upd_bad}");
    let r_get_apos_bad = pedir(
        p,
        "GET",
        &format!("/api/v1/ideias/{ideia_id}"),
        &[bearer(TOK_BOB), origem()],
        None,
    )
    .await;
    assert_eq!(r_get_apos_bad.status, 200);
    assert_eq!(
        r_get_apos_bad.json()["item"]["slug_paleta"],
        "atalho-mcp-ok"
    );

    // Limpa com null explícito
    let r_upd_null = amb
        .nucleo
        .mcp
        .atender(
            &ctx_bob,
            json!({
                "jsonrpc": "2.0",
                "id": 104,
                "method": "tools/call",
                "params": {
                    "name": "orq_ideias",
                    "arguments": {
                        "acao": "atualizar",
                        "id": ideia_id,
                        "slug_paleta": null
                    }
                }
            }),
        )
        .await
        .corpo
        .unwrap();
    assert_ne!(r_upd_null["result"]["isError"], true, "{r_upd_null}");
    let v_upd_null: Value =
        serde_json::from_str(r_upd_null["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(v_upd_null["item"]["slug_paleta"].is_null());

    // ---- Achado #4 (C-B3 + cota 5/h): brainstorming pessoal em área ativa somente_leitura ----
    sqlx::query(
        "INSERT INTO areas (id, nome, raiz_rel, arquivada, politica_acesso, criado_em, atualizado_em) \
         VALUES ('area-leitura-1784', 'Leitura 1784', 'area-leitura-1784', 0, 'lista', ?1, ?1), \
                ('area-edit-1784', 'Editavel 1784', 'area-edit-1784', 0, 'lista', ?1, ?1)",
    )
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_por, adicionado_em) \
         VALUES ('area-leitura-1784', 'bob', 'somente_leitura', 'adm', ?1)",
    )
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();
    // Rebaixa Bob para `somente_leitura` em `trabalho` também -> Bob não tem NENHUMA área editável
    sqlx::query(
        "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_por, adicionado_em) \
         VALUES ('trabalho', 'bob', 'somente_leitura', 'adm', ?1) \
         ON CONFLICT(area_id, pessoa) DO UPDATE SET papel_area = 'somente_leitura'",
    )
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();
    amb.nucleo.areas_srv.recarregar_cache().await.unwrap();
    // Define área ativa de Bob como `area-leitura-1784`
    let r_ativa = pedir(
        p,
        "PUT",
        "/api/v1/sessao-web/area-ativa",
        &mutar(TOK_BOB),
        Some(&json!({ "area": "area-leitura-1784" }).to_string()),
    )
    .await;
    assert_eq!(r_ativa.status, 200, "{:?}", r_ativa.json());

    // (a) Sem nenhuma área editável: recebe 403 ANTES de gravar `ideias_rodadas` nem queimar cota 5/h
    let rodadas_bob_antes: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM ideias_rodadas WHERE pessoa = 'bob'")
            .fetch_one(pool)
            .await
            .unwrap();
    let cota_bob_antes: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM ideias_rodadas WHERE pessoa = 'bob' AND estado != 'falhou'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let r_sem_area = pedir(
        p,
        "POST",
        "/api/v1/ideias/brainstorming",
        &mutar(TOK_BOB),
        Some(&json!({ "esfera": "pessoal", "foco": "Sem area editavel" }).to_string()),
    )
    .await;
    assert_eq!(r_sem_area.status, 403, "{:?}", r_sem_area.json());
    let rodadas_bob_a: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM ideias_rodadas WHERE pessoa = 'bob'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        rodadas_bob_a, rodadas_bob_antes,
        "recusa 403 pré-abertura não deve criar rodada fantasma nem queimar cota"
    );

    // (b) Concede escrita em uma 2ª área (`area-edit-1784`) mantendo área ativa em `area-leitura-1784`:
    //     brainstorming pessoal passa a checagem C-B3 (chega ao 503 por ausência de nó),
    //     mantém `rodada.area_id = NULL` e não queima cota 5/h (`estado = 'falhou'`).
    sqlx::query(
        "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_por, adicionado_em) \
         VALUES ('area-edit-1784', 'bob', 'operador', 'adm', ?1)",
    )
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();
    amb.nucleo.areas_srv.recarregar_cache().await.unwrap();

    for payload in [
        json!({ "esfera": "pessoal", "foco": "Fallback automatico C-B3" }),
        json!({ "esfera": "pessoal", "area": "area-leitura-1784", "foco": "Fallback de area leitura" }),
        json!({ "esfera": "pessoal", "area": "area-edit-1784", "foco": "Area editavel sugerida pela UI" }),
    ] {
        let r_ok = pedir(
            p,
            "POST",
            "/api/v1/ideias/brainstorming",
            &mutar(TOK_BOB),
            Some(&payload.to_string()),
        )
        .await;
        assert_eq!(
            r_ok.status,
            503,
            "deveria passar C-B3 e só falhar por ausência de nó (503) em {payload}: {:?}",
            r_ok.json()
        );
    }

    let r_rods = pedir(
        p,
        "GET",
        "/api/v1/ideias/brainstorming/rodadas?esfera=pessoal",
        &[bearer(TOK_BOB), origem()],
        None,
    )
    .await;
    assert_eq!(r_rods.status, 200);
    let rods = r_rods.json()["rodadas"].as_array().unwrap().clone();
    let falhadas: Vec<&Value> = rods.iter().filter(|r| r["estado"] == "falhou").collect();
    assert_eq!(
        falhadas.len(),
        3,
        "esperava 3 rodadas falhadas 503: {rods:?}"
    );
    for rod in &falhadas {
        assert!(
            rod["area_id"].is_null(),
            "rodada pessoal deve manter area_id=null: {rod}"
        );
    }
    let cota_usada_bob: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM ideias_rodadas WHERE pessoa = 'bob' AND estado != 'falhou'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        cota_usada_bob, cota_bob_antes,
        "falhas 503 não devem consumir cota 5/h"
    );
}

async fn ligar_no_falso_ideias(
    srv: &std::sync::Arc<servico::Srv>,
    no_id: &str,
    dono: &str,
    ultimo_no_estado: Option<Value>,
    handler: impl Fn(&str, &Value) -> Value + Send + Sync + 'static,
) -> std::sync::Arc<std::sync::Mutex<Vec<Value>>> {
    let reg = json!({
        "no": no_id,
        "chave_publica": "kpub-ideias-teste",
        "impressao_digital": servico::util::sha256_hex(no_id.as_bytes()),
        "dono": dono,
        "autorizados": [],
        "estado": "ativo",
        "maquina": format!("maq-{no_id}"),
        "usuario": dono,
        "criado_em": servico::util::agora(),
        "ultimo_no_estado": ultimo_no_estado,
    });
    srv.banco.gravar(servico::banco::NOS, no_id, &reg).unwrap();
    servico::agentes_contas::garantir_no_em_nos_usuarios_so(srv, no_id)
        .await
        .unwrap();

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let (ftx, frx) = tokio::sync::watch::channel(false);
    let con = std::sync::Arc::new(servico::Conexao {
        no: no_id.to_owned(),
        geracao: 1,
        saida: tx,
        pendentes: Default::default(),
        fechada: frx,
        compativel: true,
    });
    servico::travar(&srv.conexoes).insert(no_id.to_owned(), con.clone());
    let pedidos = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let ped_c = pedidos.clone();
    tokio::spawn(async move {
        let _manter = ftx;
        while let Some(msg) = rx.recv().await {
            let servico::Saida::Texto(txt) = msg else {
                continue;
            };
            let Ok(v) = serde_json::from_str::<Value>(&txt) else {
                continue;
            };
            ped_c.lock().unwrap().push(v.clone());
            let id = v["id"].as_str().unwrap_or_default().to_owned();
            let nome = v["nome"].as_str().unwrap_or_default();
            let mut env = handler(nome, &v);
            env["id"] = json!(id);
            if let Some(p) = servico::travar(&con.pendentes).remove(&id) {
                let _ = p.resposta.send(env);
            }
        }
    });
    pedidos
}

async fn inserir_conta_teste(
    pool: &sqlx::SqlitePool,
    conta_id: &str,
    dono: &str,
    provedor: &str,
    estado_tecnico: &str,
    no_id: Option<&str>,
    perfil_nome: Option<&str>,
    agora: i64,
) {
    let dhash = servico::util::sha256_hex(format!("des-{conta_id}").as_bytes());
    sqlx::query(
        "INSERT INTO agentes_contas \
         (conta_id, escopo_conta, dono_pessoa, provedor, tipo, variante, apelido, quem_usa, \
          estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
          identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
          criada_em, conectada_em, atualizada_em) \
         VALUES (?1, 'pessoal', ?2, ?3, 'login_assinatura', '', ?4, 'dono', \
                 ?5, 0, ?5, '', 'vigente', 'a•••@exemplo.com', ?2, \
                 'titular_reauth', ?6, ?7, ?8, ?8, ?8)",
    )
    .bind(conta_id)
    .bind(dono)
    .bind(provedor)
    .bind(format!("Conta {conta_id}"))
    .bind(estado_tecnico)
    .bind(&dhash)
    .bind(format!("etag-{conta_id}"))
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    if let (Some(no), Some(perf)) = (no_id, perfil_nome) {
        sqlx::query(
            "INSERT INTO agentes_contas_perfis \
             (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, 'importado_pasta', 'pronto', ?4, ?5, ?5)",
        )
        .bind(conta_id)
        .bind(no)
        .bind(perf)
        .bind(dono)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn brainstorming_escolhe_no_e_agente_com_conta_elegivel_sem_falhar_nenhuma_elegivel() {
    // 1) Mesmo nó: `claude` limitado (5h) e outro `claude` com `login_vencido`, enquanto
    //    `antigravity` está ativo e pronto -> brainstorming pula `claude` e abre com `antigravity`.
    {
        let amb = subir().await;
        let pool = amb.nucleo.pool_nucleo();
        let agora = servico::util::agora_unix();
        let estado_no = json!({
            "agentes": [
                { "agente": "claude", "instalado": true },
                { "agente": "antigravity", "instalado": true }
            ]
        });
        let peds = ligar_no_falso_ideias(
            &amb.srv,
            "no-ideias-1",
            "ana",
            Some(estado_no),
            |nome, v| match nome {
                "sessao.abrir" => json!({
                    "v": 1, "tipo": "resposta", "ok": true,
                    "resultado": {
                        "sessao": "sess-brain-ag-1",
                        "agente": v["dados"]["agente"],
                        "perfil": v["dados"]["perfil"]
                    }
                }),
                "sessao.enviar" => json!({
                    "v": 1, "tipo": "resposta", "ok": true,
                    "resultado": { "situacao": "entregue_agora", "item": "it-1" }
                }),
                _ => json!({ "v": 1, "tipo": "resposta", "ok": true, "resultado": {} }),
            },
        )
        .await;

        inserir_conta_teste(
            pool,
            "ct_cl_lim_1",
            "ana",
            "claude",
            "ativa",
            Some("no-ideias-1"),
            Some("p-cl-lim"),
            agora,
        )
        .await;
        inserir_conta_teste(
            pool,
            "ct_cl_venc_1",
            "ana",
            "claude",
            "login_vencido",
            Some("no-ideias-1"),
            Some("p-cl-venc"),
            agora,
        )
        .await;
        let grupo_claude = servico::agentes_catalogo::CatalogoAgentes::global()
            .resolver_grupo_cota("claude", None);
        sqlx::query(
            "INSERT INTO agentes_cotas_estado \
             (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, estado_conta, estado_grupo, \
              uso_5h_pct, volta_5h_em, volta_efetiva_em, medido_em, atualizado_em) \
             VALUES ('pessoal', 'ana', 'claude', 'ct_cl_lim_1', ?1, 'ativa', 'limitado_5h', \
                     100.0, ?2, ?2, ?3, ?3)",
        )
        .bind(&grupo_claude)
        .bind(agora + 3600)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();

        inserir_conta_teste(
            pool,
            "ct_ag_ok_1",
            "ana",
            "antigravity",
            "ativa",
            Some("no-ideias-1"),
            Some("p-ag-ok"),
            agora,
        )
        .await;

        let r = pedir(
            amb.porta,
            "POST",
            "/api/v1/ideias/brainstorming",
            &mutar(TOK_ANA),
            Some(&json!({ "esfera": "empresa", "area": "trabalho", "foco": "Testar failover agente" }).to_string()),
        )
        .await;
        assert_eq!(
            r.status,
            201,
            "esperava 201 com antigravity: {:?}",
            r.json()
        );
        assert_eq!(r.json()["sessao_id"], "sess-brain-ag-1");

        let aberturas: Vec<Value> = peds
            .lock()
            .unwrap()
            .iter()
            .filter(|v| v["nome"] == "sessao.abrir")
            .cloned()
            .collect();
        assert_eq!(aberturas.len(), 1);
        assert_eq!(aberturas[0]["dados"]["agente"], "antigravity");
        assert_eq!(aberturas[0]["dados"]["perfil"], "p-ag-ok");
    }

    // 2) Dois nós: `no-a-sem-conta` vem antes alfabeticamente mas não tem conta real elegível;
    //    `no-z-pronto` está ligado à área e tem conta real de `codex` -> escolhe `no-z-pronto` + `codex`.
    {
        let amb = subir().await;
        let pool = amb.nucleo.pool_nucleo();
        let agora = servico::util::agora_unix();
        let peds_a = ligar_no_falso_ideias(&amb.srv, "no-a-sem-conta", "ana", None, |_, _| {
            json!({
                "v": 1, "tipo": "resposta", "ok": false,
                "erro": { "codigo": "contrato.campo_invalido", "mensagem": "falta /perfil", "detalhes": { "campo": "/perfil" } }
            })
        })
        .await;
        let peds_z =
            ligar_no_falso_ideias(&amb.srv, "no-z-pronto", "ana", None, |nome, v| match nome {
                "sessao.abrir" => json!({
                    "v": 1, "tipo": "resposta", "ok": true,
                    "resultado": {
                        "sessao": "sess-brain-no-z",
                        "agente": v["dados"]["agente"],
                        "perfil": v["dados"]["perfil"]
                    }
                }),
                "sessao.enviar" => json!({
                    "v": 1, "tipo": "resposta", "ok": true,
                    "resultado": { "situacao": "entregue_agora", "item": "it-z" }
                }),
                _ => json!({ "v": 1, "tipo": "resposta", "ok": true, "resultado": {} }),
            })
            .await;

        sqlx::query(
            "INSERT INTO nos_areas (no_id, area_id, raiz_no, teto_sessoes, ligado_por, ligado_em, atualizado_em) \
             VALUES ('no-z-pronto', 'trabalho', ?1, NULL, 'ana', ?2, ?2)",
        )
        .bind(amb.raiz_trabalho.to_string_lossy().as_ref())
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();

        // `claude` cadastrado mas sem perfil em nenhum nó (módulo ativo -> 422 se escolhido)
        inserir_conta_teste(
            pool,
            "ct_cl_sem_perf",
            "ana",
            "claude",
            "ativa",
            None,
            None,
            agora,
        )
        .await;
        // `codex` com conta real pronta em `no-z-pronto`
        inserir_conta_teste(
            pool,
            "ct_codex_z",
            "ana",
            "codex",
            "ativa",
            Some("no-z-pronto"),
            Some("p-codex-z"),
            agora,
        )
        .await;

        let r = pedir(
            amb.porta,
            "POST",
            "/api/v1/ideias/brainstorming",
            &mutar(TOK_ANA),
            Some(&json!({ "esfera": "empresa", "area": "trabalho" }).to_string()),
        )
        .await;
        assert_eq!(r.status, 201, "esperava 201 em no-z-pronto: {:?}", r.json());
        assert_eq!(r.json()["sessao_id"], "sess-brain-no-z");
        assert!(
            peds_a.lock().unwrap().is_empty(),
            "no-a-sem-conta não deve nem ser chamado quando no-z-pronto tem conta real"
        );
        let aberturas_z: Vec<Value> = peds_z
            .lock()
            .unwrap()
            .iter()
            .filter(|v| v["nome"] == "sessao.abrir")
            .cloned()
            .collect();
        assert_eq!(aberturas_z.len(), 1);
        assert_eq!(aberturas_z[0]["dados"]["agente"], "codex");
        assert_eq!(aberturas_z[0]["dados"]["perfil"], "p-codex-z");
    }

    // 3) Fallback em tempo de abertura: sem módulo de contas ativo, o motor recusa `claude` por
    //    `/perfil` ausente (422 conta.nenhuma_elegivel) e aceita `antigravity` -> avança e abre 201.
    {
        let amb = subir().await;
        let estado_no = json!({
            "agentes": [
                { "agente": "claude", "instalado": true },
                { "agente": "antigravity", "instalado": true }
            ]
        });
        let peds = ligar_no_falso_ideias(&amb.srv, "no-fallback-rt", "ana", Some(estado_no), |nome, v| {
            match nome {
                "sessao.abrir" if v["dados"]["agente"] == "claude" => json!({
                    "v": 1, "tipo": "resposta", "ok": false,
                    "erro": { "codigo": "contrato.campo_invalido", "mensagem": "falta /perfil", "detalhes": { "campo": "/perfil" } }
                }),
                "sessao.abrir" => json!({
                    "v": 1, "tipo": "resposta", "ok": true,
                    "resultado": {
                        "sessao": "sess-brain-fb-rt",
                        "agente": v["dados"]["agente"]
                    }
                }),
                "sessao.enviar" => json!({
                    "v": 1, "tipo": "resposta", "ok": true,
                    "resultado": { "situacao": "entregue_agora", "item": "it-rt" }
                }),
                _ => json!({ "v": 1, "tipo": "resposta", "ok": true, "resultado": {} }),
            }
        })
        .await;

        let r = pedir(
            amb.porta,
            "POST",
            "/api/v1/ideias/brainstorming",
            &mutar(TOK_ANA),
            Some(&json!({ "esfera": "empresa", "area": "trabalho" }).to_string()),
        )
        .await;
        assert_eq!(
            r.status,
            201,
            "esperava fallback runtime 201: {:?}",
            r.json()
        );
        assert_eq!(r.json()["sessao_id"], "sess-brain-fb-rt");
        let agentes_tentados: Vec<String> = peds
            .lock()
            .unwrap()
            .iter()
            .filter(|v| v["nome"] == "sessao.abrir")
            .filter_map(|v| v["dados"]["agente"].as_str().map(str::to_owned))
            .collect();
        assert_eq!(agentes_tentados, vec!["claude", "antigravity"]);
    }
}
