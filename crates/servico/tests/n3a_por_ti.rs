//! S1 (rotas do núcleo para a N3-A): Por ti › Dúvidas e Envios em `/api/v1` (`n3a_por_ti.rs`).
//!
//! **Escritos e não rodados** (regra das fatias: nenhum `cargo`); a rodada de quem integra roda.
//!
//! Cobre: as rotas do módulo em `api_v1::ROTAS`; as listas (só os itens da própria pessoa, nas
//! áreas que ela vê, `?area=` restringe; `resumo` do servidor; `so_apps` → lista vazia; serviço e
//! sem login recusados; o administrador não vê item alheio); responder dúvida (texto e opção
//! gravam `respondida` pelo domínio; replay guardado; chave nova → `409 duvida.ja_respondida`;
//! `resumo` divergente → `409`; opção fora da lista → `400`; `quem` → `422`; alheio, de área
//! alheia e inexistente → o mesmo `404`; `somente_leitura` → `403`; sem `X-Nucleo-Acao` → `403`;
//! sem `Idempotency-Key` → `400`); responder envio (cancelar grava `negado`; replay guardado;
//! chave nova → `409 envio.ja_decidido`; `decisao` fora do vocabulário → `400`; alheio → `404`;
//! `fila_offline` → `422 envio.fila_offline_recusada`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

use i2_comum::{
    Ambiente, Resp, TOK_ADM, TOK_ANA, TOK_BOB, TOK_SO_APPS, TOK_SVC, acao, bearer, origem, pedir,
    subir_com,
};
use serde_json::{Value, json};
use servico::config::AreaConfig;

const DUVIDAS: &str = "/api/v1/por-ti/duvidas";
const ENVIOS: &str = "/api/v1/por-ti/envios";

// ------------------------------------------------------------ apoio

/// Ambiente comum com uma segunda área, `cofre`, só de `bob`, e `ana` em `auth_contas`.
async fn subir_s1() -> Ambiente {
    let amb = subir_com(|cfg| {
        let raiz = cfg.raiz_areas.clone().expect("raiz_areas");
        let caminho = raiz.join("cofre");
        std::fs::create_dir_all(&caminho).unwrap();
        cfg.area.push(AreaConfig {
            id: "cofre".to_owned(),
            nome: "Cofre".to_owned(),
            descricao: String::new(),
            caminho,
            cor: "azul".to_owned(),
            arquivada: false,
            membros: vec!["bob".to_owned()],
        });
    })
    .await;
    let hash = servico::sessao_web::derivar(i2_comum::SENHA).expect("derivar senha");
    let agora = servico::util::agora_unix();
    sqlx::query(
        "INSERT OR IGNORE INTO auth_contas \
         (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, criado_em, atualizado_em) \
         VALUES ('ana', 'ana@exemplo.invalid', 'Ana', 'usuario', 'completo', 'ativa', 'local', ?1, ?2, ?2)",
    )
    .bind(&hash)
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .expect("semear ana em auth_contas");
    amb
}

fn idem() -> (&'static str, String) {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    (
        "Idempotency-Key",
        format!("s1p-idem-{n:08}-{}", servico::i2_comum::agora_ms()),
    )
}

/// A chave de `duvidas.email` / `conector_chamadas.email` da conta (a identidade resolvida).
fn email_de(amb: &Ambiente, conta: &str) -> String {
    amb.nucleo
        .areas_srv
        .resolver_identidade_sync(conta)
        .expect("resolver identidade")
        .email
}

/// Conversa com sessão (o domínio só responde dúvida de conversa ao alcance).
async fn semear_conversa(amb: &Ambiente, email: &str, area: &str, sessao: &str) -> i64 {
    let t = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO conversas (email, titulo, estado, criado_em, atualizado_em, area_trabalho, sessao) \
         VALUES (?1, 'c', 'ativa', ?2, ?2, ?3, ?4)",
    )
    .bind(email)
    .bind(t)
    .bind(area)
    .bind(sessao)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
    .last_insert_rowid()
}

/// Dúvida como o domínio grava quando o agente pergunta (`orq_perguntar`).
async fn semear_duvida(amb: &Ambiente, email: &str, conversa_id: i64, opcoes: &str) -> i64 {
    let t = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, titulo, criado_em) \
         VALUES (?1, ?2, 'Sobe hoje?', ?3, 'Subida', ?4)",
    )
    .bind(email)
    .bind(conversa_id)
    .bind(opcoes)
    .bind(t)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
    .last_insert_rowid()
}

async fn estado_da_duvida(amb: &Ambiente, id: i64) -> (String, String) {
    sqlx::query_as("SELECT estado, resposta FROM duvidas WHERE id = ?1")
        .bind(id)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap()
}

async fn semear_conector(amb: &Ambiente) -> i64 {
    let t = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO conectores (slug, nome, url, estado, criado_em, atualizado_em) \
         VALUES ('gmail', 'Gmail', 'https://mcp.exemplo.invalid/', 'ligado', ?1, ?1)",
    )
    .bind(t)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
    .last_insert_rowid()
}

async fn semear_envio(amb: &Ambiente, email: &str, conector_id: i64, conversa_id: i64) -> i64 {
    let t = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO conector_chamadas \
         (email, conector_id, funcionario_id, conversa_id, ferramenta, argumentos, leitura, estado, criado_em, atualizado_em) \
         VALUES (?1, ?2, 0, ?3, 'enviar_email', '{\"para\":\"cliente@exemplo.invalid\"}', 0, 'pendente', ?4, ?4)",
    )
    .bind(email)
    .bind(conector_id)
    .bind(conversa_id)
    .bind(t)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
    .last_insert_rowid()
}

async fn estado_do_envio(amb: &Ambiente, id: i64) -> String {
    sqlx::query_scalar("SELECT estado FROM conector_chamadas WHERE id = ?1")
        .bind(id)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap()
}

async fn listar(amb: &Ambiente, caminho: &str, tok: &str) -> Resp {
    pedir(amb.porta, "GET", caminho, &[bearer(tok), origem()], None).await
}

fn itens(r: &Resp, chave: &str) -> Vec<Value> {
    r.json()[chave].as_array().cloned().unwrap_or_default()
}

fn ids(r: &Resp, chave: &str) -> BTreeSet<String> {
    itens(r, chave)
        .iter()
        .map(|p| p["id"].as_str().unwrap_or_default().to_owned())
        .collect()
}

fn item(r: &Resp, chave: &str, id: i64) -> Value {
    itens(r, chave)
        .into_iter()
        .find(|p| p["id"] == json!(id.to_string()))
        .unwrap_or_else(|| panic!("{id} fora da lista: {}", r.json()))
}

async fn responder_com(
    amb: &Ambiente,
    tok: &str,
    base: &str,
    id: impl std::fmt::Display,
    corpo: &Value,
    chave: (&'static str, String),
) -> Resp {
    pedir(
        amb.porta,
        "POST",
        &format!("{base}/{id}/responder"),
        &[bearer(tok), origem(), acao(), chave],
        Some(&corpo.to_string()),
    )
    .await
}

async fn responder(
    amb: &Ambiente,
    tok: &str,
    base: &str,
    id: impl std::fmt::Display,
    corpo: &Value,
) -> Resp {
    responder_com(amb, tok, base, id, corpo, idem()).await
}

// ------------------------------------------------------------ rotas

#[test]
fn rotas_do_modulo_estao_em_api_v1() {
    let todas: BTreeSet<(&str, &str)> = servico::api_v1::ROTAS.iter().copied().collect();
    for r in servico::n3a_por_ti::ROTAS {
        assert!(todas.contains(r), "{r:?} fora de api_v1::ROTAS");
    }
    assert!(servico::n3a_por_ti::ROTAS_PUBLICAS.is_empty());
}

// ------------------------------------------------------------ Dúvidas: GET

#[tokio::test]
async fn duvidas_lista_so_as_da_pessoa_nas_areas_que_ela_ve() {
    let amb = subir_s1().await;
    let (ana, bob) = (email_de(&amb, "ana"), email_de(&amb, "bob"));
    let conv = semear_conversa(&amb, &ana, "trabalho", "s-ana-1").await;
    let conv_casa = semear_conversa(&amb, &ana, "", "s-ana-2").await;
    let conv_cofre = semear_conversa(&amb, &ana, "cofre", "s-ana-3").await;
    let conv_bob = semear_conversa(&amb, &bob, "trabalho", "s-bob-1").await;
    let d1 = semear_duvida(&amb, &ana, conv, r#"["sim","não"]"#).await;
    let d_casa = semear_duvida(&amb, &ana, conv_casa, "[]").await;
    let d_cofre = semear_duvida(&amb, &ana, conv_cofre, "[]").await;
    let d_bob = semear_duvida(&amb, &bob, conv_bob, "[]").await;
    let d_desc = semear_duvida(&amb, &ana, conv, "[]").await;
    sqlx::query("UPDATE duvidas SET estado = 'descartada' WHERE id = ?1")
        .bind(d_desc)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();

    let r = listar(&amb, DUVIDAS, TOK_ANA).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(r.h("cache-control"), Some("no-store"));
    let vistos = ids(&r, "duvidas");
    assert!(vistos.contains(&d1.to_string()));
    assert!(vistos.contains(&d_casa.to_string()), "vazio = área da casa");
    for fora in [d_cofre, d_bob, d_desc] {
        assert!(
            !vistos.contains(&fora.to_string()),
            "{fora} não é da Ana aqui"
        );
    }
    let d = item(&r, "duvidas", d1);
    assert_eq!(d["pergunta"], "Sobe hoje?");
    assert_eq!(d["titulo"], "Subida");
    assert_eq!(d["opcoes"], json!(["sim", "não"]));
    assert_eq!(d["sessao"], "s-ana-1");
    assert_eq!(d["area"], "trabalho");
    assert_eq!(d["respondida"], false);
    assert_eq!(d["pode_responder"], true);
    assert!(d["criada_em"].is_i64() && d["criado_em"] == d["criada_em"]);
    let resumo = d["resumo"].as_str().unwrap();
    assert!(resumo.starts_with(&format!("duvida {d1} · ")), "{resumo}");
    assert!(d.get("email").is_none() && d.get("resposta").is_none());

    // `?area=` restringe; área que ela não vê dá lista vazia (sem oráculo).
    let r = listar(&amb, &format!("{DUVIDAS}?area=trabalho"), TOK_ANA).await;
    assert!(ids(&r, "duvidas").contains(&d1.to_string()));
    let r = listar(&amb, &format!("{DUVIDAS}?area=cofre"), TOK_ANA).await;
    assert_eq!(r.status, 200);
    assert!(ids(&r, "duvidas").is_empty(), "{}", r.json());
    let r = listar(&amb, &format!("{DUVIDAS}?area=a%20b"), TOK_ANA).await;
    assert_eq!(r.status, 400, "{}", r.json());

    // O administrador não vê dúvida de outra pessoa; Bob só a dele.
    assert!(ids(&listar(&amb, DUVIDAS, TOK_ADM).await, "duvidas").is_empty());
    assert_eq!(
        ids(&listar(&amb, DUVIDAS, TOK_BOB).await, "duvidas"),
        BTreeSet::from([d_bob.to_string()])
    );
}

#[tokio::test]
async fn listas_so_apps_vazias_servico_e_sem_login_recusados() {
    let amb = subir_s1().await;
    for (caminho, chave) in [(DUVIDAS, "duvidas"), (ENVIOS, "envios")] {
        let r = listar(&amb, caminho, TOK_SO_APPS).await;
        assert_eq!(r.status, 200, "{}", r.json());
        assert_eq!(r.json()[chave], json!([]));
        let r = listar(&amb, caminho, TOK_SVC).await;
        assert_eq!(r.status, 403, "{}", r.json());
        let r = pedir(amb.porta, "GET", caminho, &[origem()], None).await;
        assert_eq!(r.status, 401);
    }
}

// ------------------------------------------------------------ Dúvidas: POST

#[tokio::test]
async fn responder_duvida_por_texto_grava_e_o_replay_devolve_a_mesma_resposta() {
    let amb = subir_s1().await;
    let ana = email_de(&amb, "ana");
    let conv = semear_conversa(&amb, &ana, "trabalho", "s-ana-1").await;
    let id = semear_duvida(&amb, &ana, conv, "[]").await;
    let resumo = item(&listar(&amb, DUVIDAS, TOK_ANA).await, "duvidas", id)["resumo"]
        .as_str()
        .unwrap()
        .to_owned();

    let corpo = json!({ "texto": "  Sobe sim.  ", "resumo": resumo, "origem_entrada": "app" });
    let chave = idem();
    let r = responder_com(&amb, TOK_ANA, DUVIDAS, id, &corpo, chave.clone()).await;
    assert_eq!(r.status, 200, "{}", r.json());
    let v = r.json();
    assert_eq!(v["duvida"]["id"], json!(id.to_string()));
    assert_eq!(v["duvida"]["respondida"], true);
    assert_eq!(
        estado_da_duvida(&amb, id).await,
        ("respondida".to_owned(), "Sobe sim.".to_owned())
    );

    // Replay: mesma chave e mesmo corpo → a resposta guardada.
    let r2 = responder_com(&amb, TOK_ANA, DUVIDAS, id, &corpo, chave).await;
    assert_eq!((r2.status, r2.json()), (200, v));
    // Chave nova: já respondida.
    let r3 = responder(&amb, TOK_ANA, DUVIDAS, id, &corpo).await;
    assert_eq!(
        (r3.status, r3.codigo().as_str()),
        (409, "duvida.ja_respondida")
    );
    // Na lista ela aparece como respondida (ainda não entregue ao agente).
    let d = item(&listar(&amb, DUVIDAS, TOK_ANA).await, "duvidas", id);
    assert_eq!(
        (d["respondida"].clone(), d["pode_responder"].clone()),
        (json!(true), json!(false))
    );
}

#[tokio::test]
async fn responder_duvida_por_opcao_e_validacao_do_corpo() {
    let amb = subir_s1().await;
    let ana = email_de(&amb, "ana");
    let conv = semear_conversa(&amb, &ana, "trabalho", "s-ana-1").await;
    let id = semear_duvida(&amb, &ana, conv, r#"["sim","não"]"#).await;
    let resumo = item(&listar(&amb, DUVIDAS, TOK_ANA).await, "duvidas", id)["resumo"]
        .as_str()
        .unwrap()
        .to_owned();
    let com = |extra: Value| {
        let mut m = json!({ "resumo": resumo, "origem_entrada": "app" });
        if let (Value::Object(a), Value::Object(b)) = (&mut m, extra) {
            a.extend(b);
        }
        m
    };

    for (ruim, status) in [
        (json!({}), 400),
        (json!({ "texto": "a", "opcoes": ["sim"] }), 400),
        (json!({ "opcoes": ["talvez"] }), 400),
        (json!({ "opcao": 7 }), 400),
        (json!({ "texto": "a", "jeito": "executar" }), 400),
        (json!({ "texto": "a", "quem": "bob" }), 422),
    ] {
        let r = responder(&amb, TOK_ANA, DUVIDAS, id, &com(ruim.clone())).await;
        assert_eq!(r.status, status, "{ruim}: {}", r.json());
    }
    let r = responder(
        &amb,
        TOK_ANA,
        DUVIDAS,
        id,
        &json!({ "texto": "a", "resumo": resumo, "origem_entrada": "teclado" }),
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.json());
    let r = responder(
        &amb,
        TOK_ANA,
        DUVIDAS,
        id,
        &com(json!({ "texto": "a", "visto_ate_evento_id": "123" })),
    )
    .await;
    assert_eq!(r.status, 409, "cursor sem versão: {}", r.json());
    let r = responder(
        &amb,
        TOK_ANA,
        DUVIDAS,
        id,
        &json!({ "texto": "a", "resumo": format!("{resumo}x"), "origem_entrada": "app" }),
    )
    .await;
    assert_eq!(
        (r.status, r.codigo().as_str()),
        (409, "duvida.resumo_divergente")
    );
    assert_eq!(estado_da_duvida(&amb, id).await.0, "aberta");

    // A forma que a tela manda no botão de opção.
    let r = responder(
        &amb,
        TOK_ANA,
        DUVIDAS,
        id,
        &com(json!({ "opcoes": ["não"] })),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(
        estado_da_duvida(&amb, id).await,
        ("respondida".to_owned(), "não".to_owned())
    );
}

#[tokio::test]
async fn duvida_alheia_de_area_alheia_e_inexistente_dao_o_mesmo_404() {
    let amb = subir_s1().await;
    let ana = email_de(&amb, "ana");
    let conv = semear_conversa(&amb, &ana, "trabalho", "s-ana-1").await;
    let conv_cofre = semear_conversa(&amb, &ana, "cofre", "s-ana-2").await;
    let id = semear_duvida(&amb, &ana, conv, "[]").await;
    let id_cofre = semear_duvida(&amb, &ana, conv_cofre, "[]").await;
    let resumo = item(&listar(&amb, DUVIDAS, TOK_ANA).await, "duvidas", id)["resumo"]
        .as_str()
        .unwrap()
        .to_owned();
    let corpo = json!({ "texto": "a", "resumo": resumo, "origem_entrada": "app" });

    let alheio = responder(&amb, TOK_BOB, DUVIDAS, id, &corpo).await;
    let admin = responder(&amb, TOK_ADM, DUVIDAS, id, &corpo).await;
    let inexistente = responder(&amb, TOK_ANA, DUVIDAS, 999_999, &corpo).await;
    let area_alheia = responder(&amb, TOK_ANA, DUVIDAS, id_cofre, &corpo).await;
    let lixo = responder(&amb, TOK_ANA, DUVIDAS, "abc", &corpo).await;
    for r in [&alheio, &admin, &inexistente, &area_alheia, &lixo] {
        assert_eq!(
            (r.status, r.codigo().as_str()),
            (404, "duvida.nao_encontrada"),
            "{}",
            r.json()
        );
    }
    assert_eq!(estado_da_duvida(&amb, id).await.0, "aberta");
    assert_eq!(estado_da_duvida(&amb, id_cofre).await.0, "aberta");
}

#[tokio::test]
async fn duvida_cabecalhos_so_apps_e_somente_leitura() {
    let amb = subir_s1().await;
    let bob = email_de(&amb, "bob");
    let conv = semear_conversa(&amb, &bob, "trabalho", "s-bob-1").await;
    let id = semear_duvida(&amb, &bob, conv, "[]").await;
    let resumo = item(&listar(&amb, DUVIDAS, TOK_BOB).await, "duvidas", id)["resumo"]
        .as_str()
        .unwrap()
        .to_owned();
    let corpo = json!({ "texto": "a", "resumo": resumo, "origem_entrada": "app" }).to_string();
    let caminho = format!("{DUVIDAS}/{id}/responder");

    let r = pedir(
        amb.porta,
        "POST",
        &caminho,
        &[bearer(TOK_BOB), origem(), idem()],
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 403, "sem X-Nucleo-Acao: {}", r.json());
    let r = pedir(
        amb.porta,
        "POST",
        &caminho,
        &[bearer(TOK_BOB), origem(), acao()],
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 400, "sem Idempotency-Key: {}", r.json());
    let r = pedir(
        amb.porta,
        "POST",
        &caminho,
        &[bearer(TOK_SVC), origem(), acao(), idem()],
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.json());
    let r = pedir(
        amb.porta,
        "POST",
        &caminho,
        &[bearer(TOK_SO_APPS), origem(), acao(), idem()],
        Some(&corpo),
    )
    .await;
    assert_eq!(
        (r.status, r.codigo().as_str()),
        (403, "acesso.somente_apps")
    );

    let mudou = sqlx::query(
        "UPDATE areas_membros SET papel_area = 'somente_leitura' \
         WHERE area_id = 'trabalho' AND pessoa IN ('bob', ?1)",
    )
    .bind(&bob)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
    .rows_affected();
    assert!(mudou >= 1, "bob em areas_membros de trabalho");
    let d = item(&listar(&amb, DUVIDAS, TOK_BOB).await, "duvidas", id);
    assert_eq!(d["pode_responder"], false);
    let r = pedir(
        amb.porta,
        "POST",
        &caminho,
        &[bearer(TOK_BOB), origem(), acao(), idem()],
        Some(&corpo),
    )
    .await;
    assert_eq!(
        (r.status, r.codigo().as_str()),
        (403, "acesso.somente_leitura")
    );
    assert_eq!(estado_da_duvida(&amb, id).await.0, "aberta");
}

// ------------------------------------------------------------ Envios

#[tokio::test]
async fn envios_lista_os_pedidos_pendentes_da_pessoa() {
    let amb = subir_s1().await;
    let (ana, bob) = (email_de(&amb, "ana"), email_de(&amb, "bob"));
    let gm = semear_conector(&amb).await;
    let conv = semear_conversa(&amb, &ana, "trabalho", "s-ana-1").await;
    let conv_cofre = semear_conversa(&amb, &ana, "cofre", "s-ana-2").await;
    let conv_bob = semear_conversa(&amb, &bob, "trabalho", "s-bob-1").await;
    let e1 = semear_envio(&amb, &ana, gm, conv).await;
    let e_cofre = semear_envio(&amb, &ana, gm, conv_cofre).await;
    let e_bob = semear_envio(&amb, &bob, gm, conv_bob).await;

    let r = listar(&amb, ENVIOS, TOK_ANA).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(r.h("cache-control"), Some("no-store"));
    assert_eq!(ids(&r, "envios"), BTreeSet::from([e1.to_string()]));
    let e = item(&r, "envios", e1);
    assert_eq!(e["titulo"], "enviar_email em Gmail");
    assert_eq!(e["canal"], "conector");
    assert_eq!(e["destino"], "Gmail");
    assert_eq!(e["acao"], "enviar_email");
    assert_eq!(e["situacao"], "pendente");
    assert_eq!(
        e["parametros"],
        json!({ "para": "cliente@exemplo.invalid" })
    );
    assert!(
        e["previa"]
            .as_str()
            .unwrap()
            .contains("cliente@exemplo.invalid")
    );
    // O resumo é o mesmo da tela de Conexões (a mesma trava S-24).
    let c7 = pedir(
        amb.porta,
        "GET",
        "/api/v1/conexoes/conectores/pedidos",
        &[bearer(TOK_ANA), origem()],
        None,
    )
    .await;
    let p = c7.json()["pedidos"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["pedido_id"] == json!(e1.to_string()))
        .cloned()
        .unwrap();
    assert_eq!(e["resumo"], p["resumo"]);
    let _ = (e_cofre, e_bob);
}

#[tokio::test]
async fn cancelar_envio_grava_negado_e_o_replay_devolve_a_mesma_resposta() {
    let amb = subir_s1().await;
    let ana = email_de(&amb, "ana");
    let gm = semear_conector(&amb).await;
    let conv = semear_conversa(&amb, &ana, "trabalho", "s-ana-1").await;
    let id = semear_envio(&amb, &ana, gm, conv).await;
    let resumo = item(&listar(&amb, ENVIOS, TOK_ANA).await, "envios", id)["resumo"]
        .as_str()
        .unwrap()
        .to_owned();

    let r = responder(
        &amb,
        TOK_ANA,
        ENVIOS,
        id,
        &json!({ "decisao": "negar", "resumo": resumo, "origem_entrada": "app" }),
    )
    .await;
    assert_eq!(
        r.status,
        400,
        "vocabulário do c7 não vale aqui: {}",
        r.json()
    );
    let alheio = responder(
        &amb,
        TOK_BOB,
        ENVIOS,
        id,
        &json!({ "decisao": "cancelar", "resumo": resumo, "origem_entrada": "app" }),
    )
    .await;
    assert_eq!(
        (alheio.status, alheio.codigo().as_str()),
        (404, "envio.nao_encontrado")
    );

    // Fila offline não decide envio (confirmar roda ação externa): 422 tipado, pedido intacto.
    let r = responder(
        &amb,
        TOK_ANA,
        ENVIOS,
        id,
        &json!({ "decisao": "confirmar", "resumo": resumo, "origem_entrada": "fila_offline" }),
    )
    .await;
    assert_eq!(
        (r.status, r.codigo().as_str()),
        (422, "envio.fila_offline_recusada")
    );
    assert_eq!(estado_do_envio(&amb, id).await, "pendente");

    let corpo = json!({ "decisao": "cancelar", "resumo": resumo, "origem_entrada": "app", "motivo": "agora não" });
    let chave = idem();
    let r = responder_com(&amb, TOK_ANA, ENVIOS, id, &corpo, chave.clone()).await;
    assert_eq!(r.status, 200, "{}", r.json());
    let v = r.json();
    assert_eq!(v["envio"]["id"], json!(id.to_string()));
    assert_eq!(v["envio"]["situacao"], "cancelado");
    assert_eq!(estado_do_envio(&amb, id).await, "negado");

    let r2 = responder_com(&amb, TOK_ANA, ENVIOS, id, &corpo, chave).await;
    assert_eq!((r2.status, r2.json()), (200, v));
    let r3 = responder(&amb, TOK_ANA, ENVIOS, id, &corpo).await;
    assert_eq!(
        (r3.status, r3.codigo().as_str()),
        (409, "envio.ja_decidido")
    );
    assert!(!ids(&listar(&amb, ENVIOS, TOK_ANA).await, "envios").contains(&id.to_string()));
}

#[tokio::test]
async fn descartar_duvida_pela_rota_v1_e_concluir_conversa_e_sessao() {
    let amb = subir_s1().await;
    let ana = email_de(&amb, "ana");
    let bob = email_de(&amb, "bob");
    let conv1 = semear_conversa(&amb, &ana, "trabalho", "s-ana-conc-1").await;
    let conv2 = semear_conversa(&amb, &ana, "trabalho", "s-ana-conc-2").await;
    let _conv_bob = semear_conversa(&amb, &bob, "trabalho", "s-bob-conc-1").await;

    sqlx::query(
        "UPDATE conversas SET situacao = 'esperando', situacao_de = 'app', pede_subir = 'pendente', aberta = 1 WHERE id IN (?1, ?2)",
    )
    .bind(conv1)
    .bind(conv2)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();

    let d1 = semear_duvida(&amb, &ana, conv1, "[]").await;
    let lista = listar(&amb, DUVIDAS, TOK_ANA).await;
    let it = item(&lista, "duvidas", d1);
    assert_eq!(it["pode_descartar"], true);
    let resumo = it["resumo"].as_str().unwrap().to_owned();

    // Descartar pela rota /api/v1/por-ti/duvidas/{id}/descartar (com replay idempotente).
    let corpo = json!({ "resumo": resumo, "origem_entrada": "app" }).to_string();
    let chave = idem();
    let r = pedir(
        amb.porta,
        "POST",
        &format!("{DUVIDAS}/{d1}/descartar"),
        &[bearer(TOK_ANA), origem(), acao(), chave.clone()],
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(r.json()["duvida"]["descartada"], true);
    assert_eq!(estado_da_duvida(&amb, d1).await.0, "descartada");

    let r_rep = pedir(
        amb.porta,
        "POST",
        &format!("{DUVIDAS}/{d1}/descartar"),
        &[bearer(TOK_ANA), origem(), acao(), chave],
        Some(&corpo),
    )
    .await;
    assert_eq!((r_rep.status, r_rep.json()), (200, r.json()));

    // Dúvida respondida recente em modo='executar' continua protegida (409).
    let d_exec = semear_duvida(&amb, &ana, conv1, "[]").await;
    let resumo_exec = item(&listar(&amb, DUVIDAS, TOK_ANA).await, "duvidas", d_exec)["resumo"]
        .as_str()
        .unwrap()
        .to_owned();
    sqlx::query(
        "UPDATE duvidas SET estado = 'respondida', modo = 'executar', respondida_em = ?1 WHERE id = ?2",
    )
    .bind(servico::nucleo::agora_ms())
    .bind(d_exec)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    let r_409 = pedir(
        amb.porta,
        "POST",
        &format!("{DUVIDAS}/{d_exec}/descartar"),
        &[bearer(TOK_ANA), origem(), acao(), idem()],
        Some(&json!({ "resumo": resumo_exec, "origem_entrada": "app" }).to_string()),
    )
    .await;
    assert_eq!(r_409.status, 409, "{}", r_409.json());

    // Concluir via /api/v1/sessoes/{sessao}/concluir: exige X-Nucleo-Acao, isola dono e limpa pede_subir.
    let r_sem_acao = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-ana-conc-1/concluir",
        &[bearer(TOK_ANA), origem()],
        None,
    )
    .await;
    assert_eq!(r_sem_acao.status, 403);

    let r_alheio = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-bob-conc-1/concluir",
        &[bearer(TOK_ANA), origem(), acao()],
        None,
    )
    .await;
    assert_eq!(r_alheio.status, 404);

    let r_conc1 = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-ana-conc-1/concluir",
        &[bearer(TOK_ANA), origem(), acao()],
        None,
    )
    .await;
    assert_eq!(r_conc1.status, 200, "{}", r_conc1.json());
    let (sit1, ps1): (String, String) =
        sqlx::query_as("SELECT situacao, pede_subir FROM conversas WHERE id = ?1")
            .bind(conv1)
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!((sit1.as_str(), ps1.as_str()), ("concluida", ""));

    // Concluir via /api/orq/conversas/{id}/concluir também conclui e limpa pede_subir.
    let r_conc2 = pedir(
        amb.porta,
        "POST",
        &format!("/api/orq/conversas/{conv2}/concluir"),
        &[bearer(TOK_ANA), origem()],
        None,
    )
    .await;
    assert_eq!(r_conc2.status, 200, "{}", r_conc2.json());
    let (sit2, ps2): (String, String) =
        sqlx::query_as("SELECT situacao, pede_subir FROM conversas WHERE id = ?1")
            .bind(conv2)
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!((sit2.as_str(), ps2.as_str()), ("concluida", ""));
}
