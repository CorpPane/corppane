#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use i2_comum::{TOK_ADM, TOK_ANA, TOK_SO_APPS, TOK_SVC, pedir, subir};
use serde_json::{Value, json};

async fn com_token(
    porta: u16,
    tok: &str,
    metodo: &str,
    caminho: &str,
    corpo: Option<&Value>,
) -> i2_comum::Resp {
    let mut cab = vec![("Authorization", format!("Bearer {tok}"))];
    if metodo != "GET" {
        cab.push(("X-Nucleo-Acao", "1".to_owned()));
    }
    let body_str = corpo.map(Value::to_string);
    pedir(porta, metodo, caminho, &cab, body_str.as_deref()).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn roteador_leitura_gravacao_cas_permissao_validacao_e_sincronizacao() {
    let amb = subir().await;

    let r = com_token(amb.porta, TOK_ANA, "GET", "/api/v1/config/roteador", None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let j = r.json();
    assert_eq!(j["ok"], true);
    assert_eq!(j["classe_modo"], "pergunta_sempre");
    assert_eq!(j["etag"], "ro1");
    assert!(j["roteador"]["modelos_disponiveis"].is_array());

    let r_so = com_token(
        amb.porta,
        TOK_SO_APPS,
        "GET",
        "/api/v1/config/roteador",
        None,
    )
    .await;
    assert_eq!(r_so.status, 403);

    let salvar = json!({
        "roteador": {
            "modelo": "sonnet",
            "incluir_fora_caixa": true,
            "segundo_plano": false
        },
        "classe_modo": "aceita_edicoes",
        "recuperacao": {
            "retomar_apos_min": 45,
            "lembrete_fechamento": false,
            "contingencia_cota": false
        },
        "limites_maquina": [{ "no_id": "no-pc-1", "max_sessoes": 8 }],
        "etag_base": "ro1"
    });

    let r_nao_adm = com_token(
        amb.porta,
        TOK_ANA,
        "PUT",
        "/api/v1/config/roteador",
        Some(&salvar),
    )
    .await;
    assert_eq!(r_nao_adm.status, 403);

    let mut invalido = salvar.clone();
    invalido["classe_modo"] = json!("modo_inexistente");
    let r_bad = com_token(
        amb.porta,
        TOK_ADM,
        "PUT",
        "/api/v1/config/roteador",
        Some(&invalido),
    )
    .await;
    assert_eq!(r_bad.status, 400);

    let r_ok = com_token(
        amb.porta,
        TOK_ADM,
        "PUT",
        "/api/v1/config/roteador",
        Some(&salvar),
    )
    .await;
    assert_eq!(r_ok.status, 200, "{}", String::from_utf8_lossy(&r_ok.corpo));
    assert_eq!(r_ok.json()["etag"], "ro2");
    assert_eq!(r_ok.json()["classe_modo"], "aceita_edicoes");
    assert_eq!(r_ok.json()["roteador"]["modelo"], "sonnet");
    assert_eq!(r_ok.json()["recuperacao"]["contingencia_cota"], false);

    let troca: String =
        sqlx::query_scalar("SELECT valor FROM empresa_config WHERE chave = 'troca_no_limite'")
            .fetch_one(amb.srv.banco.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(troca, "0");

    let r_cas = com_token(
        amb.porta,
        TOK_ADM,
        "PUT",
        "/api/v1/config/roteador",
        Some(&salvar),
    )
    .await;
    assert_eq!(r_cas.status, 409);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empresa_leitura_gravacao_cas_simbolo_e_fuso() {
    let amb = subir().await;

    let r = com_token(amb.porta, TOK_ANA, "GET", "/api/v1/config/empresa", None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let j = r.json();
    assert_eq!(j["ok"], true);
    assert_eq!(j["etag"], "em1");
    assert!(j["projetos"].as_array().is_some_and(|a| !a.is_empty()));

    let r_so = com_token(
        amb.porta,
        TOK_SO_APPS,
        "GET",
        "/api/v1/config/empresa",
        None,
    )
    .await;
    assert_eq!(r_so.status, 403);

    let svg_ruim = STANDARD.encode(b"<svg><script>alert(1)</script></svg>");
    let r_svg = com_token(
        amb.porta,
        TOK_ADM,
        "PUT",
        "/api/v1/config/empresa",
        Some(&json!({
            "nome": "Nerd Ofertas",
            "fuso": "America/Sao_Paulo",
            "idioma": "pt-BR",
            "primeiro_dia": "segunda",
            "simbolo": { "tipo": "svg", "conteudo_b64": svg_ruim },
            "etag_base": "em1"
        })),
    )
    .await;
    assert_eq!(r_svg.status, 400);

    let mut png_bytes = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    png_bytes.extend_from_slice(b"IHDR-demo");
    let png_ok = STANDARD.encode(png_bytes);
    let salvar = json!({
        "nome": "Nerd Ofertas",
        "fuso": "America/Manaus",
        "idioma": "pt-BR",
        "primeiro_dia": "segunda",
        "simbolo": { "tipo": "png", "conteudo_b64": png_ok },
        "etag_base": "em1"
    });
    let r_ok = com_token(
        amb.porta,
        TOK_ADM,
        "PUT",
        "/api/v1/config/empresa",
        Some(&salvar),
    )
    .await;
    assert_eq!(r_ok.status, 200, "{}", String::from_utf8_lossy(&r_ok.corpo));
    let j2 = r_ok.json();
    assert_eq!(j2["etag"], "em2");
    assert_eq!(j2["nome"], "Nerd Ofertas");
    assert_eq!(j2["fuso"], "America/Manaus");
    assert!(
        j2["simbolo_url"]
            .as_str()
            .is_some_and(|s| s.starts_with("data:image/png;base64,"))
    );

    let fuso: String = sqlx::query_scalar("SELECT valor FROM empresa_config WHERE chave = 'fuso'")
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(fuso, "America/Manaus");

    let r_cas = com_token(
        amb.porta,
        TOK_ADM,
        "PUT",
        "/api/v1/config/empresa",
        Some(&salvar),
    )
    .await;
    assert_eq!(r_cas.status, 409);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ajuda_sugestoes_votos_e_relatos() {
    let amb = subir().await;

    let r0 = com_token(amb.porta, TOK_ANA, "GET", "/api/v1/ajuda/sugestoes", None).await;
    assert_eq!(r0.status, 200);
    assert_eq!(r0.json()["sugestoes"].as_array().unwrap().len(), 0);

    let r_svc = com_token(
        amb.porta,
        TOK_SVC,
        "POST",
        "/api/v1/ajuda/sugestoes",
        Some(&json!({ "texto": "Teste serviço" })),
    )
    .await;
    assert_eq!(r_svc.status, 403);

    let r_criar = com_token(
        amb.porta,
        TOK_ANA,
        "POST",
        "/api/v1/ajuda/sugestoes",
        Some(&json!({ "texto": "Atalho rápido de busca" })),
    )
    .await;
    assert_eq!(r_criar.status, 201);
    let sid = r_criar.json()["sugestao"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(r_criar.json()["sugestao"]["votos"], 1);
    assert_eq!(r_criar.json()["sugestao"]["votei"], true);

    let r_adm_vota = com_token(
        amb.porta,
        TOK_ADM,
        "POST",
        "/api/v1/ajuda/sugestoes",
        Some(&json!({ "voto": sid, "votar": true })),
    )
    .await;
    assert_eq!(r_adm_vota.status, 200);
    assert_eq!(r_adm_vota.json()["sugestao"]["votos"], 2);

    let r_ana_tira = com_token(
        amb.porta,
        TOK_ANA,
        "POST",
        "/api/v1/ajuda/sugestoes",
        Some(&json!({ "voto": sid, "votar": false })),
    )
    .await;
    assert_eq!(r_ana_tira.status, 200);
    assert_eq!(r_ana_tira.json()["sugestao"]["votos"], 1);
    assert_eq!(r_ana_tira.json()["sugestao"]["votei"], false);

    let r_miss = com_token(
        amb.porta,
        TOK_ANA,
        "POST",
        "/api/v1/ajuda/sugestoes",
        Some(&json!({ "voto": "sg999", "votar": true })),
    )
    .await;
    assert_eq!(r_miss.status, 404);

    let r_rel = com_token(
        amb.porta,
        TOK_ANA,
        "POST",
        "/api/v1/ajuda/relatos",
        Some(&json!({
            "texto_revisado": "Tela de roteador abria 404 antes da correção.",
            "anexar_captura": true,
            "anexar_logs": false
        })),
    )
    .await;
    assert_eq!(r_rel.status, 201);
    assert!(r_rel.json()["id"].as_str().is_some());
}
