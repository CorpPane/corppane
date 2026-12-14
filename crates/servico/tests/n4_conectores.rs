//! A1 (onda das ações N4): pedidos de conector em `/api/v1` (`c7_conectores.rs`).
//!
//! **Escritos e não rodados** (regra das fatias: nenhum `cargo`); a rodada de quem integra roda.
//!
//! Cobre: as rotas do módulo em `api_v1::ROTAS`; a lista (só os pendentes da própria pessoa, nas
//! áreas que ela vê; `resumo` do servidor; `so_apps`, serviço e sem login recusados; o
//! administrador não vê pedido alheio); o `responder` (S-24: `quem` → `422`, campo desconhecido
//! → `400`, `resumo` divergente → `409`; alheio, de área alheia e inexistente → o mesmo `404`;
//! `somente_leitura` → `403`; serviço → `403`; sem `X-Nucleo-Acao` → `403`; sem
//! `Idempotency-Key` → `400`; negar grava `negado` com quem decidiu; o replay devolve a resposta
//! guardada e uma chave nova dá `409 conector.pedido_ja_decidido`; permitir com o conector apagado
//! → `409 conector.pedido_conflito`, sem mudar o pedido).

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

const LISTA: &str = "/api/v1/conexoes/conectores/pedidos";

// ------------------------------------------------------------ apoio

/// Ambiente comum com uma segunda área, `cofre`, só de `bob`, e `ana` em `auth_contas`.
async fn subir_n4() -> Ambiente {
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
        format!("n4c-idem-{n:08}-{}", servico::i2_comum::agora_ms()),
    )
}

/// A chave de `conector_chamadas.email` da conta (a identidade resolvida, como o legado grava).
fn email_de(amb: &Ambiente, conta: &str) -> String {
    amb.nucleo
        .areas_srv
        .resolver_identidade_sync(conta)
        .expect("resolver identidade")
        .email
}

async fn semear_conector(amb: &Ambiente, slug: &str, nome: &str) -> i64 {
    let t = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO conectores (slug, nome, url, estado, criado_em, atualizado_em) \
         VALUES (?1, ?2, 'https://mcp.exemplo.invalid/', 'ligado', ?3, ?3)",
    )
    .bind(slug)
    .bind(nome)
    .bind(t)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
    .last_insert_rowid()
}

async fn semear_conversa(amb: &Ambiente, email: &str, area: &str, titulo: &str) -> i64 {
    let t = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO conversas (email, titulo, estado, criado_em, atualizado_em, area_trabalho) \
         VALUES (?1, ?2, 'ativa', ?3, ?3, ?4)",
    )
    .bind(email)
    .bind(titulo)
    .bind(t)
    .bind(area)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
    .last_insert_rowid()
}

/// Pedido como o domínio grava quando o agente pede uma ferramenta que muda coisa.
async fn semear_pedido(
    amb: &Ambiente,
    email: &str,
    conector_id: i64,
    conversa_id: i64,
    estado: &str,
) -> i64 {
    let t = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO conector_chamadas \
         (email, conector_id, funcionario_id, conversa_id, ferramenta, argumentos, leitura, estado, criado_em, atualizado_em) \
         VALUES (?1, ?2, 0, ?3, 'criar_issue', '{\"repo\":\"nucleo\",\"titulo\":\"bug\"}', 0, ?4, ?5, ?5)",
    )
    .bind(email)
    .bind(conector_id)
    .bind(conversa_id)
    .bind(estado)
    .bind(t)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
    .last_insert_rowid()
}

async fn estado_do_pedido(amb: &Ambiente, id: i64) -> (String, String) {
    sqlx::query_as("SELECT estado, decidido_por FROM conector_chamadas WHERE id = ?1")
        .bind(id)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap()
}

async fn listar(amb: &Ambiente, tok: &str) -> Resp {
    pedir(amb.porta, "GET", LISTA, &[bearer(tok), origem()], None).await
}

fn pedidos(r: &Resp) -> Vec<Value> {
    r.json()["pedidos"].as_array().cloned().unwrap_or_default()
}

fn ids(r: &Resp) -> BTreeSet<String> {
    pedidos(r)
        .iter()
        .map(|p| p["pedido_id"].as_str().unwrap_or_default().to_owned())
        .collect()
}

fn resumo_de(r: &Resp, id: i64) -> String {
    pedidos(r)
        .into_iter()
        .find(|p| p["pedido_id"] == json!(id.to_string()))
        .and_then(|p| p["resumo"].as_str().map(str::to_owned))
        .unwrap_or_else(|| panic!("pedido {id} fora da lista: {}", r.json()))
}

fn caminho_responder(id: impl std::fmt::Display) -> String {
    format!("/api/v1/conexoes/conectores/pedidos/{id}/responder")
}

async fn responder_com(
    amb: &Ambiente,
    tok: &str,
    id: impl std::fmt::Display,
    corpo: &Value,
    chave: (&'static str, String),
) -> Resp {
    pedir(
        amb.porta,
        "POST",
        &caminho_responder(id),
        &[bearer(tok), origem(), acao(), chave],
        Some(&corpo.to_string()),
    )
    .await
}

async fn responder(amb: &Ambiente, tok: &str, id: impl std::fmt::Display, corpo: &Value) -> Resp {
    responder_com(amb, tok, id, corpo, idem()).await
}

// ------------------------------------------------------------ rotas

#[test]
fn rotas_do_modulo_estao_em_api_v1() {
    let todas: BTreeSet<(&str, &str)> = servico::api_v1::ROTAS.iter().copied().collect();
    for r in servico::c7_conectores::ROTAS {
        assert!(todas.contains(r), "{r:?} fora de api_v1::ROTAS");
    }
    assert!(servico::c7_conectores::ROTAS_PUBLICAS.is_empty());
}

// ------------------------------------------------------------ GET

#[tokio::test]
async fn lista_so_os_pendentes_da_pessoa_nas_areas_que_ela_ve() {
    let amb = subir_n4().await;
    let (ana, bob) = (email_de(&amb, "ana"), email_de(&amb, "bob"));
    let gh = semear_conector(&amb, "github", "GitHub").await;
    let conv_ana = semear_conversa(&amb, &ana, "trabalho", "Conversa da Ana").await;
    let conv_ana_casa = semear_conversa(&amb, &ana, "", "Sem área").await;
    let conv_ana_cofre = semear_conversa(&amb, &ana, "cofre", "Área alheia").await;
    let conv_bob = semear_conversa(&amb, &bob, "trabalho", "Conversa do Bob").await;
    let p1 = semear_pedido(&amb, &ana, gh, conv_ana, "pendente").await;
    let p_casa = semear_pedido(&amb, &ana, gh, conv_ana_casa, "pendente").await;
    let p_cofre = semear_pedido(&amb, &ana, gh, conv_ana_cofre, "pendente").await;
    let p_feito = semear_pedido(&amb, &ana, gh, conv_ana, "feito").await;
    let p_bob = semear_pedido(&amb, &bob, gh, conv_bob, "pendente").await;

    let r = listar(&amb, TOK_ANA).await;
    assert_eq!(r.status, 200, "{}", r.json());
    let vistos = ids(&r);
    assert!(vistos.contains(&p1.to_string()));
    assert!(vistos.contains(&p_casa.to_string()), "vazio = área da casa");
    for fora in [p_cofre, p_feito, p_bob] {
        assert!(
            !vistos.contains(&fora.to_string()),
            "{fora} não é da Ana aqui"
        );
    }
    let p = pedidos(&r)
        .into_iter()
        .find(|p| p["pedido_id"] == json!(p1.to_string()))
        .unwrap();
    assert_eq!(p["acao"], "criar_issue");
    assert_eq!(p["conector"], "GitHub");
    assert_eq!(p["conector_slug"], "github");
    assert_eq!(p["agente"], "claude");
    assert_eq!(p["parametros"], json!({"repo": "nucleo", "titulo": "bug"}));
    assert_eq!(p["conversa_titulo"], "Conversa da Ana");
    assert_eq!(p["pode_responder"], true);
    let resumo = p["resumo"].as_str().unwrap();
    assert!(resumo.starts_with("criar_issue em github · "), "{resumo}");
    assert!(p.get("quem").is_none() && p.get("email").is_none());

    // O administrador não vê pedido de outra pessoa (o caderno não dá acesso extra).
    let r = listar(&amb, TOK_ADM).await;
    assert_eq!(r.status, 200);
    assert!(ids(&r).is_empty(), "{}", r.json());

    // Bob vê o dele (área `trabalho`), não os da Ana.
    let r = listar(&amb, TOK_BOB).await;
    assert_eq!(ids(&r), BTreeSet::from([p_bob.to_string()]));
}

#[tokio::test]
async fn lista_recusa_so_apps_servico_e_sem_login() {
    let amb = subir_n4().await;
    let r = listar(&amb, TOK_SO_APPS).await;
    assert_eq!(
        (r.status, r.codigo().as_str()),
        (403, "acesso.somente_apps")
    );
    let r = listar(&amb, TOK_SVC).await;
    assert_eq!(r.status, 403, "{}", r.json());
    let r = pedir(amb.porta, "GET", LISTA, &[origem()], None).await;
    assert_eq!(r.status, 401);
}

// ------------------------------------------------------------ POST responder

#[tokio::test]
async fn negar_grava_e_o_replay_devolve_a_mesma_resposta() {
    let amb = subir_n4().await;
    let ana = email_de(&amb, "ana");
    let gh = semear_conector(&amb, "github", "GitHub").await;
    let conv = semear_conversa(&amb, &ana, "trabalho", "c").await;
    let id = semear_pedido(&amb, &ana, gh, conv, "pendente").await;
    let resumo = resumo_de(&listar(&amb, TOK_ANA).await, id);

    let corpo = json!({ "decisao": "negar", "resumo": resumo, "pedido_id": id.to_string(), "motivo": "agora não" });
    let chave = idem();
    let r = responder_com(&amb, TOK_ANA, id, &corpo, chave.clone()).await;
    assert_eq!(r.status, 200, "{}", r.json());
    let v = r.json();
    assert_eq!(v["pedido"]["pedido_id"], json!(id.to_string()));
    assert_eq!(v["pedido"]["decisao"], "negar");
    assert_eq!(v["pedido"]["estado"], "negado");
    assert_eq!(
        estado_do_pedido(&amb, id).await,
        ("negado".to_owned(), ana.clone())
    );

    // Replay: mesma chave e mesmo corpo → a resposta guardada.
    let r2 = responder_com(&amb, TOK_ANA, id, &corpo, chave.clone()).await;
    assert_eq!(r2.status, 200);
    assert_eq!(r2.json(), v);
    // Mesma chave, outro corpo → conflito de idempotência.
    let outro = json!({ "decisao": "negar", "resumo": resumo });
    let r3 = responder_com(&amb, TOK_ANA, id, &outro, chave).await;
    assert_eq!(r3.status, 409, "{}", r3.json());
    // Chave nova: já decidido.
    let r4 = responder(&amb, TOK_ANA, id, &outro).await;
    assert_eq!(
        (r4.status, r4.codigo().as_str()),
        (409, "conector.pedido_ja_decidido")
    );
    // E some da lista.
    assert!(!ids(&listar(&amb, TOK_ANA).await).contains(&id.to_string()));
}

#[tokio::test]
async fn alheio_area_alheia_e_inexistente_dao_o_mesmo_404() {
    let amb = subir_n4().await;
    let ana = email_de(&amb, "ana");
    let gh = semear_conector(&amb, "github", "GitHub").await;
    let conv = semear_conversa(&amb, &ana, "trabalho", "c").await;
    let conv_cofre = semear_conversa(&amb, &ana, "cofre", "c").await;
    let id = semear_pedido(&amb, &ana, gh, conv, "pendente").await;
    let id_cofre = semear_pedido(&amb, &ana, gh, conv_cofre, "pendente").await;
    let resumo = resumo_de(&listar(&amb, TOK_ANA).await, id);
    let corpo = json!({ "decisao": "negar", "resumo": resumo });

    let alheio = responder(&amb, TOK_BOB, id, &corpo).await;
    let admin = responder(&amb, TOK_ADM, id, &corpo).await;
    let inexistente = responder(&amb, TOK_ANA, 999_999, &corpo).await;
    let area_alheia = responder(&amb, TOK_ANA, id_cofre, &corpo).await;
    let lixo = responder(&amb, TOK_ANA, "abc", &corpo).await;
    for r in [&alheio, &admin, &inexistente, &area_alheia, &lixo] {
        assert_eq!(
            (r.status, r.codigo().as_str()),
            (404, "conector.pedido_nao_encontrado"),
            "{}",
            r.json()
        );
        assert_eq!(
            r.json()["erro"]["mensagem"],
            inexistente.json()["erro"]["mensagem"]
        );
    }
    assert_eq!(estado_do_pedido(&amb, id).await.0, "pendente");
    assert_eq!(estado_do_pedido(&amb, id_cofre).await.0, "pendente");
}

#[tokio::test]
async fn s24_quem_campo_desconhecido_e_resumo_divergente() {
    let amb = subir_n4().await;
    let ana = email_de(&amb, "ana");
    let gh = semear_conector(&amb, "github", "GitHub").await;
    let conv = semear_conversa(&amb, &ana, "trabalho", "c").await;
    let id = semear_pedido(&amb, &ana, gh, conv, "pendente").await;
    let resumo = resumo_de(&listar(&amb, TOK_ANA).await, id);

    let r = responder(
        &amb,
        TOK_ANA,
        id,
        &json!({ "decisao": "permitir", "resumo": resumo, "quem": "ana" }),
    )
    .await;
    assert_eq!(
        (r.status, r.codigo().as_str()),
        (422, "contrato.campo_proibido")
    );
    let r = responder(
        &amb,
        TOK_ANA,
        id,
        &json!({ "decisao": "permitir", "resumo": resumo, "desafio_id": "x" }),
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.json());
    let r = responder(
        &amb,
        TOK_ANA,
        id,
        &json!({ "decisao": "aprovar", "resumo": resumo }),
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.json());
    let r = responder(
        &amb,
        TOK_ANA,
        id,
        &json!({ "decisao": "permitir", "resumo": format!("{resumo}x") }),
    )
    .await;
    assert_eq!(
        (r.status, r.codigo().as_str()),
        (409, "conector.resumo_divergente")
    );
    // Argumentos mudados por baixo: o resumo antigo não vale mais.
    sqlx::query("UPDATE conector_chamadas SET argumentos = '{\"repo\":\"outro\"}' WHERE id = ?1")
        .bind(id)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    let r = responder(
        &amb,
        TOK_ANA,
        id,
        &json!({ "decisao": "negar", "resumo": resumo }),
    )
    .await;
    assert_eq!(
        (r.status, r.codigo().as_str()),
        (409, "conector.resumo_divergente")
    );
    assert_eq!(estado_do_pedido(&amb, id).await.0, "pendente");
}

#[tokio::test]
async fn cabecalhos_servico_e_somente_leitura() {
    let amb = subir_n4().await;
    let bob = email_de(&amb, "bob");
    let gh = semear_conector(&amb, "github", "GitHub").await;
    let conv = semear_conversa(&amb, &bob, "trabalho", "c").await;
    let id = semear_pedido(&amb, &bob, gh, conv, "pendente").await;
    let resumo = resumo_de(&listar(&amb, TOK_BOB).await, id);
    let corpo = json!({ "decisao": "negar", "resumo": resumo }).to_string();
    let caminho = caminho_responder(id);

    // Sem X-Nucleo-Acao.
    let r = pedir(
        amb.porta,
        "POST",
        &caminho,
        &[bearer(TOK_BOB), origem(), idem()],
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.json());
    // Sem Idempotency-Key.
    let r = pedir(
        amb.porta,
        "POST",
        &caminho,
        &[bearer(TOK_BOB), origem(), acao()],
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.json());
    // Serviço e so_apps.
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

    // Bob rebaixado a somente_leitura em `trabalho`: vê o pedido, mas não responde.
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
    let l = listar(&amb, TOK_BOB).await;
    let p = pedidos(&l)
        .into_iter()
        .find(|p| p["pedido_id"] == json!(id.to_string()))
        .expect("somente_leitura ainda vê o pedido");
    assert_eq!(p["pode_responder"], false);
    let r = responder(
        &amb,
        TOK_BOB,
        id,
        &json!({ "decisao": "negar", "resumo": resumo }),
    )
    .await;
    assert_eq!(
        (r.status, r.codigo().as_str()),
        (403, "acesso.somente_leitura")
    );
    assert_eq!(estado_do_pedido(&amb, id).await.0, "pendente");
}

#[tokio::test]
async fn permitir_com_conector_apagado_da_conflito_sem_mexer_no_pedido() {
    let amb = subir_n4().await;
    let ana = email_de(&amb, "ana");
    let conv = semear_conversa(&amb, &ana, "trabalho", "c").await;
    // Conector inexistente: o domínio recusa aprovar (`409`) antes de rodar a ferramenta.
    let id = semear_pedido(&amb, &ana, 987_654, conv, "pendente").await;
    let resumo = resumo_de(&listar(&amb, TOK_ANA).await, id);
    assert!(
        resumo.starts_with("criar_issue em conector apagado · "),
        "{resumo}"
    );

    let r = responder(
        &amb,
        TOK_ANA,
        id,
        &json!({ "decisao": "permitir", "resumo": resumo }),
    )
    .await;
    assert_eq!(
        (r.status, r.codigo().as_str()),
        (409, "conector.pedido_conflito"),
        "{}",
        r.json()
    );
    assert_eq!(
        estado_do_pedido(&amb, id).await,
        ("pendente".to_owned(), String::new())
    );

    // Negar continua possível.
    let r = responder(
        &amb,
        TOK_ANA,
        id,
        &json!({ "decisao": "negar", "resumo": resumo }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(r.json()["pedido"]["estado"], "negado");
}
