#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::{Extension, Query, State};
use axum::http::HeaderMap;
use i2_comum::{TOK_ADM, pedir, subir};
use nucleo_fundacao::cofre::EscopoCofre;
use serde_json::{Value, json};
use servico::agentes_contas::resolver_conta_automatica;
use servico::agentes_rotas_extra::listar_modelos_equipe;
use servico::autenticacao::Ator;
use servico::config::{Papel, TipoAtor};
use servico::modelos_descoberta::{
    AlvoVersaoAdaptador, CHAVE_MODELOS_CONHECIDOS, CHAVE_MODELOS_LYBER, CHAVE_VERSOES_ADAPTADORES,
    extrair_modelos_de_agentes_estado, listar_versoes_disponiveis_cache,
    registrar_modelos_novos_benchmarks, registrar_modelos_provedor,
    sincronizar_modelos_das_contas_medidas, sincronizar_modelos_lyber_com_fetcher,
    verificar_versoes_adaptadores_com_fetcher,
};
use servico::seguranca::{Credencial, Identidade};
use servico::util;

async fn com_token(porta: u16, tok: &str, metodo: &str, caminho: &str) -> i2_comum::Resp {
    let cab = vec![("Authorization", format!("Bearer {tok}"))];
    pedir(porta, metodo, caminho, &cab, None).await
}

async fn inserir_chave_lyber_no_cofre(srv: &servico::Srv, segredo: &str) {
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    let cofre_id: String = match sqlx::query_scalar::<_, String>(
        "SELECT id FROM cofres_externos WHERE escopo = 'time' AND provedor = 'local_hkdf' LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .unwrap()
    {
        Some(id) => id,
        None => {
            let cid = "cfr_time_lyber_01".to_owned();
            sqlx::query(
                "INSERT INTO cofres_externos \
                 (id, nome, provedor, escopo, dono_pessoa, prioridade, credencial_enc, estado, \
                  cofres_visiveis_json, ultimo_teste_em, ultimo_erro_sanitizado, criado_por, \
                  criado_em, atualizado_em, etag) \
                 VALUES (?1, 'Cofre Time Lyber', 'local_hkdf', 'time', NULL, 10, NULL, 'ativo', \
                         '[]', ?2, NULL, 'adm', ?2, ?2, '\"cfr-lyb-01\"')",
            )
            .bind(&cid)
            .bind(agora)
            .execute(pool)
            .await
            .unwrap();
            cid
        }
    };

    let enc = srv
        .agentes
        .cofre
        .cifrar_no_escopo(&EscopoCofre::Time(cofre_id.clone()), segredo)
        .expect("cifrar LYBER_API_KEY");

    sqlx::query(
        "INSERT INTO chaves_cofre \
         (id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, valor_enc, \
          sufixo_mascarado, servico, finalidade, expira_em, criado_por, \
          criado_em, rotacionado_em, etag) \
         VALUES ('chv_lyber_test_01', 'LYBER_API_KEY', 'time', '_', ?1, 'secreto_local', ?2, \
                 '••••ste1', 'lyber', 'api', NULL, 'adm', ?3, ?3, '\"chv-lyb-01\"')",
    )
    .bind(&cofre_id)
    .bind(&enc)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn baseline_sem_aviso_depois_aviso_dedup_para_modelo_novo() {
    let amb = subir().await;
    let pool = amb.srv.banco.pool_nucleo();

    // (a) Primeira chamada grava linha de base e cria 0 avisos em `avisos_central`.
    let iniciais = vec![
        "lyber/deepseek-v4.1-flash-1214-abliterated".to_owned(),
        "lyber/deepseek-chat".to_owned(),
    ];
    let novos_1 = registrar_modelos_provedor(&amb.srv, "lyber", &iniciais)
        .await
        .expect("baseline");
    assert!(novos_1.is_empty(), "baseline não deve retornar novos");

    let qtd_avisos_1: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM avisos_central")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(qtd_avisos_1, 0, "baseline não deve gerar avisos");

    let raw_conhecidos: String =
        sqlx::query_scalar("SELECT valor FROM empresa_config WHERE chave = ?1")
            .bind(CHAVE_MODELOS_CONHECIDOS)
            .fetch_one(pool)
            .await
            .unwrap();
    let mapa: HashMap<String, Vec<String>> = serde_json::from_str(&raw_conhecidos).unwrap();
    assert_eq!(mapa.get("lyber"), Some(&iniciais));

    // (b) Segunda chamada com modelo novo (`deepseek-v5-preview`) cria 1 aviso por humano ativo
    // em `avisos_central` + `avisos_contadores`.
    let com_novo = vec![
        "lyber/deepseek-v4.1-flash-1214-abliterated".to_owned(),
        "deepseek-v5-preview".to_owned(),
    ];
    let novos_2 = registrar_modelos_provedor(&amb.srv, "lyber", &com_novo)
        .await
        .expect("segundo registro");
    assert_eq!(novos_2, vec!["deepseek-v5-preview".to_owned()]);

    let qtd_humanos_completos: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM auth_contas WHERE estado = 'ativa' AND escopo_acesso = 'completo'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(qtd_humanos_completos >= 2, "esperados adm e bob ativos");

    let avisos_adm: Vec<(String, String, String, String, i64)> = sqlx::query_as(
        "SELECT origem_tipo, origem_id, chave_dedupe, rota_destino, ocorrencias \
           FROM avisos_central WHERE destinatario = 'adm'",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(avisos_adm.len(), 1);
    assert_eq!(avisos_adm[0].0, "sistema");
    assert_eq!(avisos_adm[0].1, "lyber");
    assert_eq!(avisos_adm[0].2, "modelo_novo:lyber:deepseek-v5-preview");
    assert_eq!(avisos_adm[0].3, "/equipe/modelos");
    assert_eq!(avisos_adm[0].4, 1);

    let cont_adm: i64 =
        sqlx::query_scalar("SELECT nao_lidos_total FROM avisos_contadores WHERE pessoa = 'adm'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(cont_adm, 1);

    // Re-chamada idêntica não cria outro aviso nem incrementa contador (já registrado na base).
    let novos_3 = registrar_modelos_provedor(&amb.srv, "lyber", &com_novo)
        .await
        .expect("terceiro registro idempotente");
    assert!(novos_3.is_empty());

    let qtd_avisos_adm: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM avisos_central WHERE destinatario = 'adm'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(qtd_avisos_adm, 1);

    // Também testa `emitir_aviso_dedup` diretamente com a mesma chave (dedupe incrementa ocorrencias).
    servico::agentes_contas::emitir_aviso_dedup(
        &amb.srv,
        "adm",
        "sistema",
        "lyber",
        "modelo_novo:lyber:deepseek-v5-preview",
        "info",
        "Novo modelo detectado em lyber: deepseek-v5-preview",
        "Repetição",
        "/equipe/modelos",
        86_400,
    )
    .await;
    let oc_adm: i64 = sqlx::query_scalar(
        "SELECT ocorrencias FROM avisos_central \
          WHERE destinatario = 'adm' AND chave_dedupe = 'modelo_novo:lyber:deepseek-v5-preview'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(oc_adm, 2);

    // Verifica extração de `no.estado` com `dados.agentes[].modelos`.
    let pares = extrair_modelos_de_agentes_estado(&[json!({
        "agente": "opencode",
        "modelos": ["opencode/auto", { "id": "lyber/deepseek-v4.1-flash-1214-abliterated" }]
    })]);
    assert_eq!(
        pares,
        vec![(
            "opencode".to_owned(),
            vec![
                "opencode/auto".to_owned(),
                "lyber/deepseek-v4.1-flash-1214-abliterated".to_owned()
            ]
        )]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_lyber_com_cofre_popula_roteador_equipe_e_avisa_novo_modelo() {
    let amb = subir().await;
    let pool = amb.srv.banco.pool_nucleo();

    let segredo_real = "lyb-teste-segredo-9999";
    inserir_chave_lyber_no_cofre(&amb.srv, segredo_real).await;

    let chamadas = Arc::new(AtomicUsize::new(0));
    let c1 = Arc::clone(&chamadas);
    let modelos_1 = sincronizar_modelos_lyber_com_fetcher(&amb.srv, false, move |chave| {
        c1.fetch_add(1, Ordering::SeqCst);
        assert_eq!(chave.as_str(), segredo_real);
        async move {
            Ok(json!({
                "data": [
                    {
                        "id": "deepseek-v4.1-flash-1214-abliterated",
                        "name": "DeepSeek V4.1 Flash 1214",
                        "context_length": 1048576
                    },
                    {
                        "id": "deepseek-r2-reasoning",
                        "context_window": 131072
                    }
                ]
            }))
        }
    })
    .await
    .expect("primeira sync mockada");

    assert_eq!(chamadas.load(Ordering::SeqCst), 1);
    assert_eq!(modelos_1.len(), 2);
    assert_eq!(
        modelos_1[0].id,
        "lyber/deepseek-v4.1-flash-1214-abliterated"
    );
    assert_eq!(modelos_1[1].id, "lyber/deepseek-r2-reasoning");
    assert_eq!(modelos_1[1].contexto, Some(131_072));

    // Persistência em `modelos_lyber_v1_json`.
    let raw_lyber: String = sqlx::query_scalar("SELECT valor FROM empresa_config WHERE chave = ?1")
        .bind(CHAVE_MODELOS_LYBER)
        .fetch_one(pool)
        .await
        .unwrap();
    let persistidos: Vec<Value> = serde_json::from_str(&raw_lyber).unwrap();
    assert_eq!(persistidos.len(), 2);

    // Primeira sync cria baseline sem gerar avisos.
    let avisos_0: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM avisos_central")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(avisos_0, 0);

    // Cache em memória (TTL 15 min) evita nova chamada quando `!forcar`.
    let c_cache = Arc::clone(&chamadas);
    let modelos_cache = sincronizar_modelos_lyber_com_fetcher(&amb.srv, false, move |_| {
        c_cache.fetch_add(1, Ordering::SeqCst);
        async move { Ok(json!({ "data": [] })) }
    })
    .await
    .expect("cache hit");
    assert_eq!(
        chamadas.load(Ordering::SeqCst),
        1,
        "cache deveria evitar fetch"
    );
    assert_eq!(modelos_cache.len(), 2);

    // Modelos descobertos aparecem em `GET /api/v1/config/roteador` (`modelos_disponiveis`).
    let r_rot = com_token(amb.porta, TOK_ADM, "GET", "/api/v1/config/roteador").await;
    assert_eq!(
        r_rot.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_rot.corpo)
    );
    let disponiveis: Vec<String> = r_rot.json()["roteador"]["modelos_disponiveis"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert!(
        disponiveis
            .iter()
            .any(|m| m == "lyber/deepseek-v4.1-flash-1214-abliterated"),
        "lista={disponiveis:?}"
    );
    assert!(
        disponiveis
            .iter()
            .any(|m| m == "lyber/deepseek-r2-reasoning"),
        "lista={disponiveis:?}"
    );

    // Handler `agentes_rotas_extra::listar_modelos_equipe` (futuro GET /api/v1/equipe/modelos)
    // devolve os modelos descobertos da Lyber com badge/provedor e harness `opencode`.
    let resp_eq = listar_modelos_equipe(
        State(Arc::clone(&amb.srv)),
        HeaderMap::new(),
        Query(HashMap::new()),
        Extension(Identidade(Ok(Ator {
            pessoa: "adm".to_owned(),
            nome: "Adm".to_owned(),
            papel: Papel::Administrador,
            tipo_ator: TipoAtor::Pessoa,
            escopos: Vec::new(),
        }))),
        Extension(Credencial {
            modo: "token",
            sessao_web: None,
            escopo_aparelho: None,
        }),
    )
    .await
    .expect("listar_modelos_equipe");
    assert_eq!(resp_eq.status(), 200);
    let bytes_eq = axum::body::to_bytes(resp_eq.into_body(), usize::MAX)
        .await
        .unwrap();
    let json_eq: Value = serde_json::from_slice(&bytes_eq).unwrap();
    assert_eq!(json_eq["ok"], true);
    let ly_itens = json_eq["modelos"].as_array().unwrap();
    assert_eq!(ly_itens.len(), 2);
    assert_eq!(ly_itens[0]["provedor"], "lyber");
    assert_eq!(ly_itens[0]["harness"], "opencode");
    assert_eq!(ly_itens[0]["dinamico"], true);

    // Segunda sync com `forcar = true` descobrindo um modelo novo (`deepseek-v5-preview`)
    // dispara aviso em `avisos_central`.
    let c2 = Arc::clone(&chamadas);
    let modelos_2 = sincronizar_modelos_lyber_com_fetcher(&amb.srv, true, move |_| {
        c2.fetch_add(1, Ordering::SeqCst);
        async move {
            Ok(json!({
                "data": [
                    { "id": "deepseek-v4.1-flash-1214-abliterated" },
                    { "id": "deepseek-r2-reasoning" },
                    { "id": "deepseek-v5-preview", "name": "DeepSeek V5 Preview" }
                ]
            }))
        }
    })
    .await
    .expect("segunda sync forçada");
    assert_eq!(chamadas.load(Ordering::SeqCst), 2);
    assert_eq!(modelos_2.len(), 3);

    let avisos_novo: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM avisos_central \
          WHERE destinatario = 'adm' \
            AND chave_dedupe = 'modelo_novo:lyber:lyber/deepseek-v5-preview'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(avisos_novo, 1);

    // Resolução automática de conta para qualquer modelo `lyber/<id>` descoberto dinamicamente
    // seleciona a conta `chave_api` da variante `lyber` do `opencode`.
    let agora = util::agora_unix();
    let chv_id: String =
        sqlx::query_scalar("SELECT id FROM chaves_cofre WHERE nome = 'LYBER_API_KEY' LIMIT 1")
            .fetch_one(pool)
            .await
            .unwrap();
    let hash64 = "0".repeat(64);
    sqlx::query(
        "INSERT INTO agentes_contas \
         (conta_id, escopo_conta, dono_pessoa, provedor, tipo, variante, apelido, quem_usa, \
          estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, chave_cofre_id, \
          cobranca_confirmada_por, cobranca_confirmada_em, cobranca_aviso_versao, \
          criada_por, desafio_tipo, desafio_hash, etag, criada_em, conectada_em, atualizada_em) \
         VALUES ('ct_lyber_01', 'time', NULL, 'opencode', 'chave_api', 'lyber', 'Lyber Time', \
                 'lista', 'ativa', 0, 'ativa', '', 'vigente', ?1, 'adm', ?3, 'cob-1', \
                 'adm', 'admin_nivel3', ?2, 'etag-lyb-01', ?3, ?3, ?3)",
    )
    .bind(&chv_id)
    .bind(&hash64)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO agentes_contas_regras \
         (pessoa, provedor, regra, definida_por, desafio_n3_hash, atualizado_em) \
         VALUES ('adm', 'opencode', 'propria_senao_time', 'adm', ?1, ?2)",
    )
    .bind(&hash64)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    let conta_resolvida = resolver_conta_automatica(
        pool,
        "adm",
        "no-teste-1",
        "opencode",
        Some("lyber/deepseek-v5-preview"),
    )
    .await
    .expect("deve resolver conta lyber para modelo dinâmico");
    assert_eq!(conta_resolvida.conta_id, "ct_lyber_01");
    assert_eq!(conta_resolvida.tipo, "chave_api");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn radar_versoes_emite_aviso_dedup_e_respeita_baseline_e_cache() {
    let amb = subir().await;
    let pool = amb.srv.banco.pool_nucleo();

    let alvos = vec![
        AlvoVersaoAdaptador {
            componente: "claude-agent-acp".to_owned(),
            provedor: "claude".to_owned(),
            rotulo: "Adaptador Claude (claude-agent-acp)".to_owned(),
            fonte: "npm:@agentclientprotocol/claude-agent-acp".to_owned(),
            url_consulta: "https://registry.npmjs.org/@agentclientprotocol/claude-agent-acp/latest"
                .to_owned(),
            versao_referencia: Some("0.120.1".to_owned()),
            versao_maxima_exclusiva: Some("0.121.0".to_owned()),
            sempre_requer_tabela: false,
        },
        AlvoVersaoAdaptador {
            componente: "opencode".to_owned(),
            provedor: "opencode".to_owned(),
            rotulo: "OpenCode".to_owned(),
            fonte: "github:anomalyco/opencode".to_owned(),
            url_consulta: "https://api.github.com/repos/anomalyco/opencode/releases/latest"
                .to_owned(),
            versao_referencia: Some("2.5.1".to_owned()),
            versao_maxima_exclusiva: Some("2.6.0".to_owned()),
            sempre_requer_tabela: false,
        },
        AlvoVersaoAdaptador {
            componente: "dsh".to_owned(),
            provedor: "deepseek".to_owned(),
            rotulo: "DeepSeek Harness (dsh)".to_owned(),
            fonte: "npm:@deepseek-ai/dsh".to_owned(),
            url_consulta: "https://registry.npmjs.org/@deepseek-ai/dsh/latest".to_owned(),
            versao_referencia: None,
            versao_maxima_exclusiva: None,
            sempre_requer_tabela: false,
        },
    ];

    let chamadas = Arc::new(AtomicUsize::new(0));
    let c1 = Arc::clone(&chamadas);
    let r1 = verificar_versoes_adaptadores_com_fetcher(&amb.srv, true, Some(alvos.clone()), move |u| {
        let c = Arc::clone(&c1);
        async move {
            c.fetch_add(1, Ordering::SeqCst);
            if u.contains("claude-agent-acp") {
                Ok(json!({"version": "0.999.0"}))
            } else if u.contains("opencode") {
                Ok(json!({"tag_name": "v2.5.1", "draft": false, "prerelease": false}))
            } else {
                Ok(json!({"version": "0.3.0-rc.4"}))
            }
        }
    })
    .await
    .expect("primeira checagem de versões");

    assert_eq!(r1.consultados, 3);
    assert_eq!(r1.com_sucesso, 3);
    // Só `claude-agent-acp` é mais nova (`opencode` está em dia, `dsh` faz baseline silencioso).
    assert_eq!(r1.novas_avisadas.len(), 1);
    assert_eq!(r1.novas_avisadas[0].componente, "claude-agent-acp");
    assert_eq!(r1.novas_avisadas[0].versao_disponivel, "0.999.0");
    assert!(r1.novas_avisadas[0].requer_tabela);

    let avisos_adm: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT chave_dedupe, titulo, rota_destino FROM avisos_central \
          WHERE destinatario = 'adm' AND chave_dedupe LIKE 'versao_nova:%'",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(avisos_adm.len(), 1);
    assert_eq!(avisos_adm[0].0, "versao_nova:claude-agent-acp:0.999.0");
    assert!(avisos_adm[0].1.contains("0.999.0"));
    assert!(avisos_adm[0].1.contains("0.120.1"));
    assert_eq!(avisos_adm[0].2, "/equipe/modelos");

    // Cache no banco gravado corretamente e leitura sem rede (`listar_versoes_disponiveis_cache`) funciona.
    let raw_cfg: String =
        sqlx::query_scalar("SELECT valor FROM empresa_config WHERE chave = ?1")
            .bind(CHAVE_VERSOES_ADAPTADORES)
            .fetch_one(pool)
            .await
            .unwrap();
    assert!(raw_cfg.contains("0.999.0"));

    // Segunda chamada com `!forcar` dentro da janela de 6h não chama rede.
    let c2 = Arc::clone(&chamadas);
    let r2 = verificar_versoes_adaptadores_com_fetcher(&amb.srv, false, Some(alvos.clone()), move |_| {
        let c = Arc::clone(&c2);
        async move {
            c.fetch_add(1, Ordering::SeqCst);
            Ok(json!({"version": "9.9.9"}))
        }
    })
    .await
    .expect("cache");
    assert_eq!(chamadas.load(Ordering::SeqCst), 3, "cache deve evitar rede");
    assert!(r2.novas_avisadas.is_empty());
    assert_eq!(r2.disponiveis.len(), 1);

    // Chamada forçada com a MESMA versão 0.999.0 não reemite aviso duplicado.
    let c3 = Arc::clone(&chamadas);
    let r3 = verificar_versoes_adaptadores_com_fetcher(&amb.srv, true, Some(alvos), move |u| {
        let c = Arc::clone(&c3);
        async move {
            c.fetch_add(1, Ordering::SeqCst);
            if u.contains("claude-agent-acp") {
                Ok(json!({"version": "0.999.0"}))
            } else if u.contains("opencode") {
                Ok(json!({"tag_name": "v2.5.1", "draft": false, "prerelease": false}))
            } else {
                Ok(json!({"version": "0.3.0-rc.4"}))
            }
        }
    })
    .await
    .expect("forçada idempotente");
    assert!(r3.novas_avisadas.is_empty(), "não deve reavisar mesma versão");

    let qtd_avisos: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM avisos_central \
          WHERE destinatario = 'adm' AND chave_dedupe LIKE 'versao_nova:%'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(qtd_avisos, 1);

    // `listar_versoes_disponiveis_cache` devolve `claude-agent-acp`: 0.999.0 fica acima de qualquer versão
    // medida em dados/agentes.toml (a comparação aqui é com a tabela viva, não com `alvos`).
    let disp_cache = listar_versoes_disponiveis_cache(&amb.srv).await;
    assert!(
        disp_cache
            .iter()
            .any(|v| v.componente == "claude-agent-acp" && v.versao_disponivel == "0.999.0"),
        "cache vivo deveria conter claude-agent-acp 0.999.0: {disp_cache:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn radar_modelos_kaggle_e_contas_medidas_fazem_baseline_e_alertam_novos() {
    let amb = subir().await;
    let pool = amb.srv.banco.pool_nucleo();

    // 1) Kaggle Benchmarks: 1ª rodada absorve legados sem avisar; 2ª com modelo novo gera 1 aviso.
    let mut boards_1 = HashMap::new();
    boards_1.insert(
        "livebench".to_owned(),
        json!({
            "rows": [
                {"modelVersionSlug": "claude-3.5-sonnet", "modelVersionName": "Claude 3.5 Sonnet", "modelVersionConfigName": ""},
                {"modelVersionSlug": "claude-opus-5.5", "modelVersionName": "Claude Opus 5.5", "modelVersionConfigName": "max"}
            ]
        }),
    );
    let novos_bm_1 = registrar_modelos_novos_benchmarks(&amb.srv, &boards_1)
        .await
        .expect("baseline kaggle");
    assert!(novos_bm_1.is_empty());

    let mut boards_2 = HashMap::new();
    boards_2.insert(
        "livebench".to_owned(),
        json!({
            "rows": [
                {"modelVersionSlug": "claude-3.5-sonnet", "modelVersionName": "Claude 3.5 Sonnet", "modelVersionConfigName": ""},
                {"modelVersionSlug": "claude-opus-5.7", "modelVersionName": "Claude Opus 5.7", "modelVersionConfigName": "high"},
                {"modelVersionSlug": "claude-opus-5.7", "modelVersionName": "Claude Opus 5.7", "modelVersionConfigName": "max"}
            ]
        }),
    );
    let novos_bm_2 = registrar_modelos_novos_benchmarks(&amb.srv, &boards_2)
        .await
        .expect("novo modelo kaggle");
    assert_eq!(novos_bm_2, vec!["claude-opus-5.7".to_owned()]);

    let tit_bm: String = sqlx::query_scalar(
        "SELECT titulo FROM avisos_central \
          WHERE destinatario = 'adm' AND chave_dedupe = 'modelo_novo:benchmarks_kaggle:claude-opus-5.7'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(tit_bm.contains("claude-opus-5.7"));

    // 2) Contas ACP (`opcoes_json`): 1ª varredura grava baseline; 2ª com novo modelo alerta.
    let agora = util::agora_unix();
    sqlx::query(
        "INSERT OR IGNORE INTO nos_usuarios_so \
         (no_id, dono_pessoa, usuario_so_fixado, sistema_op, impressao_chave_no, pareado_em) \
         VALUES ('no-radar-1', 'adm', 'adm', 'linux', 'fp-radar-1', ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    let hash64 = "1".repeat(64);
    sqlx::query(
        "INSERT INTO agentes_contas \
         (conta_id, escopo_conta, dono_pessoa, provedor, tipo, variante, apelido, quem_usa, \
          estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, chave_cofre_id, \
          cobranca_confirmada_por, cobranca_confirmada_em, cobranca_aviso_versao, \
          risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
          criada_por, desafio_tipo, desafio_hash, etag, criada_em, conectada_em, atualizada_em) \
         VALUES ('ct_cl_radar_01', 'time', NULL, 'claude', 'login_assinatura', '', 'Claude Radar', \
                 'todos', 'ativa', 0, 'ativa', '', 'vigente', NULL, 'adm', ?2, 'cob-1', \
                 'adm', ?2, 'risco-1', \
                 'adm', 'admin_nivel3', ?1, 'etag-cl-r1', ?2, ?2, ?2)",
    )
    .bind(&hash64)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO agentes_contas_perfis \
         (conta_id, no_id, perfil_nome, origem, estado_local, motivo_local, conduzido_por, \
          opcoes_json, opcoes_medidas_em, opcoes_versao_cli, conferido_em, criado_em, atualizado_em) \
         VALUES ('ct_cl_radar_01', 'no-radar-1', 'p-radar-1', 'login_conduzido', 'pronto', '', 'adm', \
                 ?1, ?2, '0.112.0', ?2, ?2, ?2)",
    )
    .bind(r#"{"modelos":[{"id":"claude-opus-5-5"}]}"#)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    let n1 = sincronizar_modelos_das_contas_medidas(&amb.srv)
        .await
        .expect("baseline acp");
    assert_eq!(n1, 0);

    sqlx::query(
        "UPDATE agentes_contas_perfis SET opcoes_json = ?1 WHERE conta_id = 'ct_cl_radar_01'",
    )
    .bind(r#"{"modelos":[{"id":"claude-opus-5-5"},{"id":"claude-opus-5-6"}]}"#)
    .execute(pool)
    .await
    .unwrap();

    let n2 = sincronizar_modelos_das_contas_medidas(&amb.srv)
        .await
        .expect("novo modelo acp");
    assert_eq!(n2, 1);

    let avisos_acp: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM avisos_central \
          WHERE destinatario = 'adm' AND chave_dedupe = 'modelo_novo:claude:claude-opus-5-6'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(avisos_acp, 1);
}
