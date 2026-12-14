//! F0a: a tela escolhe as ferramentas de cada vínculo conector × funcionário pelo
//! `PUT /api/v1/conexoes/conectores/{id}/permissoes` (`permitidas`), e o `GET` devolve as
//! `permitidas` e as ferramentas disponíveis.
//!
//! **Escritos e não rodados** (regra da frente: nenhum `cargo`); a rodada de quem integra roda.
//!
//! Cobre: vínculo novo sem `permitidas` nasce com `["*"]` e usa as ferramentas (: paridade
//! com o antigo "livre = todas"); vínculo novo com `[]` explícito nega tudo, e mudar só o nível
//! depois mantém o `[]`; escolher duas libera só as
//! duas; `["*"]` libera tudo; nome que o conector não declara → `400
//! conector.ferramenta_desconhecida` sem gravar nada; `"*"` junto de outro nome e padrão com `*`
//! → `400`; mudar só as `permitidas` (mesmo nível) grava; não administrador → `403`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::sync::atomic::{AtomicU64, Ordering};

use i2_comum::{Ambiente, Resp, TOK_ADM, TOK_ANA, acao, bearer, origem, pedir, subir};
use nucleo_conectores::conectores::ferramenta_permitida;
use serde_json::{Value, json};

const CONECTORES: &str = "/api/v1/conexoes/conectores";

fn idem() -> (&'static str, String) {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    (
        "Idempotency-Key",
        format!("f0a-idem-{n:08}-{}", servico::i2_comum::agora_ms()),
    )
}

/// Conector com três ferramentas declaradas.
async fn semear_conector(amb: &Ambiente) -> i64 {
    let t = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO conectores \
         (slug, nome, url, cabecalhos, segredos, segredos_resumo, estado, erro, ferramentas, \
          conferido_em, criado_em, atualizado_em) \
         VALUES ('github', 'GitHub', 'https://mcp.exemplo.invalid/sse', '{}', '', '[]', 'ok', '', \
          '[{\"nome\":\"criar_issue\",\"descricao\":\"Cria issue\",\"leitura\":false,\"destrutiva\":false,\"esquema\":{}},\
            {\"nome\":\"ler_issue\",\"descricao\":\"Lê issue\",\"leitura\":true,\"destrutiva\":false,\"esquema\":{}},\
            {\"nome\":\"apagar_repo\",\"descricao\":\"Apaga\",\"leitura\":false,\"destrutiva\":true,\"esquema\":{}}]', \
          ?1, ?1, ?1)",
    )
    .bind(t)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
    .last_insert_rowid()
}

async fn semear_funcionario(amb: &Ambiente, slug: &str) -> i64 {
    let t = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO funcionarios (slug, nome, criado_em, atualizado_em) VALUES (?1, ?1, ?2, ?2)",
    )
    .bind(slug)
    .bind(t)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
    .last_insert_rowid()
}

/// `permitidas` gravadas do vínculo (como o domínio lê: texto que não vira lista vale `[]`).
async fn permitidas(amb: &Ambiente, conector: i64, funcionario: i64) -> Option<Vec<String>> {
    let p: Option<String> = sqlx::query_scalar(
        "SELECT permitidas FROM conectores_funcionario \
         WHERE conector_id = ?1 AND funcionario_id = ?2",
    )
    .bind(conector)
    .bind(funcionario)
    .fetch_optional(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    p.map(|t| serde_json::from_str(&t).unwrap_or_default())
}

async fn put(amb: &Ambiente, tok: &str, id: i64, corpo: &Value) -> Resp {
    pedir(
        amb.porta,
        "PUT",
        &format!("{CONECTORES}/{id}/permissoes"),
        &[bearer(tok), origem(), acao(), idem()],
        Some(&corpo.to_string()),
    )
    .await
}

fn texto(r: &Resp) -> String {
    String::from_utf8_lossy(&r.corpo).into_owned()
}

fn libera(p: &[String]) -> Vec<&'static str> {
    ["criar_issue", "ler_issue", "apagar_repo"]
        .into_iter()
        .filter(|f| ferramenta_permitida(p, f))
        .collect()
}

#[tokio::test]
async fn f0a_vazio_nega_duas_liberam_so_as_duas_e_estrela_libera_tudo() {
    let amb = subir().await;
    let gh = semear_conector(&amb).await;
    let redator = semear_funcionario(&amb, "redator").await;
    let revisor = semear_funcionario(&amb, "revisor").await;

    // O GET dá à tela as ferramentas para escolher.
    let r = pedir(
        amb.porta,
        "GET",
        CONECTORES,
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let c = r.json()["conectores"][0].clone();
    let nomes: Vec<&str> = c["ferramentas_disponiveis"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["nome"].as_str().unwrap())
        .collect();
    assert_eq!(nomes, vec!["criar_issue", "ler_issue", "apagar_repo"]);
    assert_eq!(c["ferramentas"], 3);

    // Vínculo novo sem `permitidas` (o que a tela "Quem usa" manda): nasce `["*"]` e usa as
    // ferramentas.
    let r = put(
        &amb,
        TOK_ADM,
        gh,
        &json!({ "permissoes": { "redator": "leitura" } }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let p = permitidas(&amb, gh, redator).await.unwrap();
    assert_eq!(p, vec!["*"]);
    assert_eq!(libera(&p), vec!["criar_issue", "ler_issue", "apagar_repo"]);

    // Vínculo novo com `[]` explícito: nega tudo; mudar só o nível depois mantém o `[]`.
    let r = put(
        &amb,
        TOK_ADM,
        gh,
        &json!({ "permissoes": { "revisor": "leitura" }, "permitidas": [] }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let p = permitidas(&amb, gh, revisor).await.unwrap();
    assert!(p.is_empty());
    assert!(libera(&p).is_empty(), "vazio explícito nega");
    let r = put(
        &amb,
        TOK_ADM,
        gh,
        &json!({ "permissoes": { "revisor": "pede_aprovacao" } }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert!(permitidas(&amb, gh, revisor).await.unwrap().is_empty());

    // Escolher duas (mesmo nível): grava e libera só as duas.
    let r = put(
        &amb,
        TOK_ADM,
        gh,
        &json!({
            "permissoes": { "redator": "leitura" },
            "permitidas": ["ler_issue", "criar_issue", "ler_issue"]
        }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["mudados"], 1);
    let p = permitidas(&amb, gh, redator).await.unwrap();
    assert_eq!(p, vec!["criar_issue", "ler_issue"]);
    assert_eq!(libera(&p), vec!["criar_issue", "ler_issue"]);

    // O GET mostra a escolha.
    let r = pedir(
        amb.porta,
        "GET",
        CONECTORES,
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(
        r.json()["conectores"][0]["permitidas"]["redator"],
        json!(["criar_issue", "ler_issue"])
    );

    // `["*"]`: todas.
    let r = put(
        &amb,
        TOK_ADM,
        gh,
        &json!({ "permissoes": { "redator": "leitura_escrita" }, "permitidas": ["*"] }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let p = permitidas(&amb, gh, redator).await.unwrap();
    assert_eq!(p, vec!["*"]);
    assert_eq!(libera(&p), vec!["criar_issue", "ler_issue", "apagar_repo"]);

    // Mudar só o nível, sem `permitidas`: mantém `["*"]`.
    let r = put(
        &amb,
        TOK_ADM,
        gh,
        &json!({ "permissoes": { "redator": "leitura" } }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(permitidas(&amb, gh, redator).await.unwrap(), vec!["*"]);

    // `permitidas: null` vale como ausente: mantém.
    let r = put(
        &amb,
        TOK_ADM,
        gh,
        &json!({ "permissoes": { "redator": "pede_aprovacao" }, "permitidas": null }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(permitidas(&amb, gh, redator).await.unwrap(), vec!["*"]);

    // `[]` explícito: volta a negar tudo.
    let r = put(
        &amb,
        TOK_ADM,
        gh,
        &json!({ "permissoes": { "redator": "leitura" }, "permitidas": [] }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert!(permitidas(&amb, gh, redator).await.unwrap().is_empty());
}

#[tokio::test]
async fn f0a_nome_fora_do_conector_estrela_misturada_e_padrao_dao_400_sem_gravar() {
    let amb = subir().await;
    let gh = semear_conector(&amb).await;
    let redator = semear_funcionario(&amb, "redator").await;
    let r = put(
        &amb,
        TOK_ADM,
        gh,
        &json!({ "permissoes": { "redator": "leitura" }, "permitidas": ["ler_issue"] }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));

    let r = put(
        &amb,
        TOK_ADM,
        gh,
        &json!({ "permissoes": { "redator": "leitura" }, "permitidas": ["ler_issue", "fantasma"] }),
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));
    assert_eq!(r.codigo(), "conector.ferramenta_desconhecida");
    assert_eq!(r.json()["erro"]["detalhes"]["ferramenta"], "fantasma");

    for ruim in [json!(["*", "ler_issue"]), json!(["ler_*"]), json!([""])] {
        let r = put(
            &amb,
            TOK_ADM,
            gh,
            &json!({ "permissoes": { "redator": "leitura" }, "permitidas": ruim }),
        )
        .await;
        assert_eq!(r.status, 400, "{ruim}: {}", texto(&r));
        assert_eq!(r.codigo(), "pedido.invalido", "{ruim}");
    }
    // Nada mudou.
    assert_eq!(
        permitidas(&amb, gh, redator).await.unwrap(),
        vec!["ler_issue"]
    );

    // Quem não administra não escolhe ferramenta.
    let r = put(
        &amb,
        TOK_ANA,
        gh,
        &json!({ "permissoes": { "redator": "leitura" }, "permitidas": ["*"] }),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(
        permitidas(&amb, gh, redator).await.unwrap(),
        vec!["ler_issue"]
    );
}

///  item 2: a rota antiga `PUT /api/orq/conectores/{id}/permissoes` no formato
/// `{funcionarioId, nivel}` (sem `permitidas`) não revoga mais nada: o vínculo novo nasce com
/// `["*"]` e o existente mantém as dele; só `[]` explícito nega tudo.
#[tokio::test]
async fn f0a_rota_antiga_sem_permitidas_mantem_e_novo_nasce_com_estrela() {
    let amb = subir().await;
    let gh = semear_conector(&amb).await;
    let redator = semear_funcionario(&amb, "redator").await;
    let antiga = |corpo: Value| {
        let porta = amb.porta;
        async move {
            pedir(
                porta,
                "PUT",
                &format!("/api/orq/conectores/{gh}/permissoes"),
                &[bearer(TOK_ADM), origem(), acao(), idem()],
                Some(&corpo.to_string()),
            )
            .await
        }
    };

    // Vínculo novo no formato antigo: `["*"]`, usa as ferramentas.
    let r = antiga(json!({ "funcionarioId": redator, "nivel": "livre" })).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let p = permitidas(&amb, gh, redator).await.unwrap();
    assert_eq!(p, vec!["*"]);
    assert_eq!(libera(&p), vec!["criar_issue", "ler_issue", "apagar_repo"]);

    // A tela nova escolhe uma; o cliente antigo muda só o nível e a escolha fica.
    let r = put(
        &amb,
        TOK_ADM,
        gh,
        &json!({ "permissoes": { "redator": "leitura_escrita" }, "permitidas": ["ler_issue"] }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let r = antiga(json!({ "funcionarioId": redator, "nivel": "leitura" })).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(
        permitidas(&amb, gh, redator).await.unwrap(),
        vec!["ler_issue"]
    );
    let nivel: String = sqlx::query_scalar(
        "SELECT nivel FROM conectores_funcionario WHERE conector_id = ?1 AND funcionario_id = ?2",
    )
    .bind(gh)
    .bind(redator)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(nivel, "leitura");

    // `permitidas: null` na rota antiga vale como ausente: mantém.
    let r = antiga(json!({ "funcionarioId": redator, "nivel": "livre", "permitidas": null })).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(
        permitidas(&amb, gh, redator).await.unwrap(),
        vec!["ler_issue"]
    );

    // `[]` explícito na rota antiga: nega tudo.
    let r = antiga(json!({ "funcionarioId": redator, "nivel": "leitura", "permitidas": [] })).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let p = permitidas(&amb, gh, redator).await.unwrap();
    assert!(p.is_empty());
    assert!(libera(&p).is_empty());
}
