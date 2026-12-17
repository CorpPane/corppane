//! S3 (rotas N4T de Conexões): cadastro de conectores e integrações em `/api/v1`
//! (`c7_conectores.rs`).
//!
//! **Escritos e não rodados** (regra das fatias: nenhum `cargo`); a rodada de quem integra roda.
//!
//! Cobre: as rotas novas em `api_v1::ROTAS`; `GET /conexoes/conectores` (nível da tela por
//! funcionário, `etag`, nenhum segredo: cabeçalho, segredo cifrado, fim do valor, erro do serviço
//! nem caminho/consulta do endereço); `so_apps`, serviço e sem login recusados; `GET …/usos` (só
//! as chamadas da pessoa, fora as pendentes e as de área que ela não vê, sem argumentos nem
//! resultado); `GET /conexoes/integracoes` (o mesmo registro, `alvo` só a origem); o `PUT …/permissoes`
//! (não administrador → `403`, sem `X-Nucleo-Acao` → `403`, sem `Idempotency-Key` → `400`, slug
//! desconhecido → `422` sem gravar nada, `etag_base` velho → `409`, `permitidas` mantidas, `nao`
//! apaga o vínculo); o `DELETE` (não administrador → `403`, `desafio_id` → `400`, apaga conector e
//! vínculos, nega o pendente, segunda vez → `404`).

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

const CONECTORES: &str = "/api/v1/conexoes/conectores";
const USOS: &str = "/api/v1/conexoes/conectores/usos";
const INTEGRACOES: &str = "/api/v1/conexoes/integracoes";

/// Textos que nunca podem sair numa resposta (semeados nas colunas de segredo do conector).
const SEGREDOS: &[&str] = &[
    "cab-segredo-0001",
    "cifrado-segredo-0002",
    "fim-0003",
    "erro-do-servico-0004",
    "tok-no-caminho-0005",
    "tok-na-consulta-0006",
    "usuario-0007",
    "resultado-0008",
    "argumento-0009",
];

// ------------------------------------------------------------ apoio

/// Ambiente comum com uma segunda área, `cofre`, só de `bob`, e `ana` em `auth_contas`.
async fn subir_s3() -> Ambiente {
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
        format!("s3c-idem-{n:08}-{}", servico::i2_comum::agora_ms()),
    )
}

fn email_de(amb: &Ambiente, conta: &str) -> String {
    amb.nucleo
        .areas_srv
        .resolver_identidade_sync(conta)
        .expect("resolver identidade")
        .email
}

/// Conector com todas as colunas de segredo preenchidas e duas ferramentas.
async fn semear_conector(amb: &Ambiente, slug: &str, nome: &str) -> i64 {
    let t = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO conectores \
         (slug, nome, url, cabecalhos, segredos, segredos_resumo, estado, erro, ferramentas, \
          conferido_em, criado_em, atualizado_em) \
         VALUES (?1, ?2, \
          'https://usuario-0007@MCP.exemplo.invalid:8443/sse/tok-no-caminho-0005?k=tok-na-consulta-0006', \
          '{\"Authorization\":\"Bearer cab-segredo-0001\"}', 'cifrado-segredo-0002', \
          '[{\"onde\":\"cabecalho\",\"nome\":\"Authorization\",\"fim\":\"fim-0003\"}]', \
          'ok', 'erro-do-servico-0004', \
          '[{\"nome\":\"criar_issue\",\"descricao\":\"Cria issue\",\"leitura\":false,\"destrutiva\":false,\"esquema\":{}},\
            {\"nome\":\"ler_issue\",\"descricao\":\"Lê issue\",\"leitura\":true,\"destrutiva\":false,\"esquema\":{}}]', \
          ?3, ?3, ?3)",
    )
    .bind(slug)
    .bind(nome)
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

async fn semear_vinculo(amb: &Ambiente, conector: i64, funcionario: i64, nivel: &str) {
    let t = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO conectores_funcionario \
         (conector_id, funcionario_id, nivel, permitidas, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, '[\"criar_*\"]', ?4, ?4)",
    )
    .bind(conector)
    .bind(funcionario)
    .bind(nivel)
    .bind(t)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
}

async fn vinculo(amb: &Ambiente, conector: i64, funcionario: i64) -> Option<(String, String)> {
    sqlx::query_as(
        "SELECT nivel, permitidas FROM conectores_funcionario \
         WHERE conector_id = ?1 AND funcionario_id = ?2",
    )
    .bind(conector)
    .bind(funcionario)
    .fetch_optional(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
}

async fn semear_conversa(amb: &Ambiente, email: &str, area: &str) -> i64 {
    let t = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO conversas (email, titulo, estado, criado_em, atualizado_em, area_trabalho) \
         VALUES (?1, 'Conversa', 'ativa', ?2, ?2, ?3)",
    )
    .bind(email)
    .bind(t)
    .bind(area)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
    .last_insert_rowid()
}

async fn semear_chamada(
    amb: &Ambiente,
    email: &str,
    conector_id: i64,
    conversa_id: i64,
    estado: &str,
) -> i64 {
    let t = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO conector_chamadas \
         (email, conector_id, funcionario_id, conversa_id, ferramenta, argumentos, leitura, estado, \
          resultado, erro, criado_em, atualizado_em) \
         VALUES (?1, ?2, 0, ?3, 'criar_issue', '{\"t\":\"argumento-0009\"}', 0, ?4, \
          'resultado-0008', 'erro-do-servico-0004', ?5, ?5)",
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

async fn ler(amb: &Ambiente, tok: &str, caminho: &str) -> Resp {
    pedir(amb.porta, "GET", caminho, &[bearer(tok), origem()], None).await
}

fn sem_segredo(r: &Resp) {
    let texto = String::from_utf8_lossy(&r.corpo).into_owned();
    for s in SEGREDOS {
        assert!(!texto.contains(s), "{s} vazou: {texto}");
    }
}

fn conector_de(r: &Resp, id: i64) -> Value {
    r.json()["conectores"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .find(|c| c["id"] == json!(id.to_string()))
        .unwrap_or_else(|| panic!("conector {id} fora da lista: {}", r.json()))
}

async fn put_permissoes(
    amb: &Ambiente,
    tok: &str,
    id: impl std::fmt::Display,
    corpo: &Value,
) -> Resp {
    pedir(
        amb.porta,
        "PUT",
        &format!("{CONECTORES}/{id}/permissoes"),
        &[bearer(tok), origem(), acao(), idem()],
        Some(&corpo.to_string()),
    )
    .await
}

async fn apagar(amb: &Ambiente, tok: &str, id: impl std::fmt::Display, corpo: &str) -> Resp {
    pedir(
        amb.porta,
        "DELETE",
        &format!("{CONECTORES}/{id}"),
        &[bearer(tok), origem(), acao(), idem()],
        Some(corpo),
    )
    .await
}

// ------------------------------------------------------------ rotas

#[test]
fn rotas_novas_estao_em_api_v1() {
    let todas: BTreeSet<(&str, &str)> = servico::api_v1::ROTAS.iter().copied().collect();
    for r in [
        ("GET", CONECTORES),
        ("GET", USOS),
        ("PUT", "/api/v1/conexoes/conectores/{id}/permissoes"),
        ("DELETE", "/api/v1/conexoes/conectores/{id}"),
        ("GET", INTEGRACOES),
    ] {
        assert!(todas.contains(&r), "{r:?} fora de api_v1::ROTAS");
        assert!(
            servico::c7_conectores::ROTAS.contains(&r),
            "{r:?} fora de c7_conectores::ROTAS"
        );
    }
}

// ------------------------------------------------------------ GET /conexoes/conectores

#[tokio::test]
async fn conectores_com_nivel_da_tela_e_sem_segredo() {
    let amb = subir_s3().await;
    let gh = semear_conector(&amb, "github", "GitHub").await;
    let redator = semear_funcionario(&amb, "redator").await;
    let revisor = semear_funcionario(&amb, "revisor").await;
    semear_vinculo(&amb, gh, redator, "aprovar").await;
    semear_vinculo(&amb, gh, revisor, "livre").await;
    semear_vinculo(&amb, gh, 0, "leitura").await;

    let r = ler(&amb, TOK_ANA, CONECTORES).await;
    assert_eq!(r.status, 200, "{}", r.json());
    sem_segredo(&r);
    let c = conector_de(&r, gh);
    assert_eq!(c["slug"], "github");
    assert_eq!(c["nome"], "GitHub");
    assert_eq!(c["estado"], "ok");
    assert_eq!(c["escopo"], "equipe");
    assert_eq!(c["host"], "https://mcp.exemplo.invalid:8443");
    assert_eq!(
        c["permissoes"],
        json!({ "redator": "pede_aprovacao", "revisor": "leitura_escrita" })
    );
    assert_eq!(c["nivel_sem_funcionario"], "leitura");
    assert_eq!(c["ferramentas"], 2);
    assert!(c["chave_nome"].is_null());
    assert!(c["etag"].as_str().unwrap().starts_with("c7c-"));
    for campo in [
        "url",
        "cabecalhos",
        "segredos",
        "segredosResumo",
        "segredos_resumo",
        "erro",
    ] {
        assert!(c.get(campo).is_none(), "{campo} não sai");
    }
    let slugs: BTreeSet<String> = r.json()["funcionarios"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["slug"].as_str().unwrap().to_owned())
        .collect();
    assert!(slugs.contains("redator") && slugs.contains("revisor"));
}

#[tokio::test]
async fn leituras_recusam_so_apps_servico_e_sem_login() {
    let amb = subir_s3().await;
    for caminho in [CONECTORES, USOS, INTEGRACOES] {
        let r = ler(&amb, TOK_SO_APPS, caminho).await;
        assert_eq!(r.status, 403, "{caminho} so_apps: {}", r.json());
        let r = ler(&amb, TOK_SVC, caminho).await;
        assert_eq!(r.status, 403, "{caminho} serviço: {}", r.json());
        let r = pedir(amb.porta, "GET", caminho, &[origem()], None).await;
        assert_eq!(r.status, 401, "{caminho} sem login");
    }
}

// ------------------------------------------------------------ GET …/usos

#[tokio::test]
async fn usos_so_da_pessoa_fora_pendentes_e_areas_alheias() {
    let amb = subir_s3().await;
    let (ana, bob) = (email_de(&amb, "ana"), email_de(&amb, "bob"));
    let gh = semear_conector(&amb, "github", "GitHub").await;
    let conv_ana = semear_conversa(&amb, &ana, "trabalho").await;
    let conv_ana_cofre = semear_conversa(&amb, &ana, "cofre").await;
    let conv_bob = semear_conversa(&amb, &bob, "trabalho").await;
    let feito = semear_chamada(&amb, &ana, gh, conv_ana, "feito").await;
    let negado = semear_chamada(&amb, &ana, gh, conv_ana, "negado").await;
    let pendente = semear_chamada(&amb, &ana, gh, conv_ana, "pendente").await;
    let alheia = semear_chamada(&amb, &ana, gh, conv_ana_cofre, "feito").await;
    let do_bob = semear_chamada(&amb, &bob, gh, conv_bob, "feito").await;

    let r = ler(&amb, TOK_ANA, USOS).await;
    assert_eq!(r.status, 200, "{}", r.json());
    sem_segredo(&r);
    let usos = r.json()["usos"].as_array().cloned().unwrap();
    let ids: BTreeSet<String> = usos
        .iter()
        .map(|u| u["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ids, BTreeSet::from([feito.to_string(), negado.to_string()]));
    for fora in [pendente, alheia, do_bob] {
        assert!(!ids.contains(&fora.to_string()));
    }
    let u = usos
        .iter()
        .find(|u| u["id"] == json!(feito.to_string()))
        .unwrap();
    assert_eq!(u["conector"], "GitHub");
    assert_eq!(u["acao"], "criar_issue");
    assert_eq!(u["resultado"], "feito");
    assert_eq!(u["agente"], "claude");
    assert!(u["hora"].as_i64().unwrap() > 1_000_000_000_000, "ms Unix");
}

// ------------------------------------------------------------ GET /conexoes/integracoes

#[tokio::test]
async fn integracoes_sao_o_registro_de_conectores_sem_segredo() {
    let amb = subir_s3().await;
    let gh = semear_conector(&amb, "github", "GitHub").await;
    let redator = semear_funcionario(&amb, "redator").await;
    semear_vinculo(&amb, gh, redator, "leitura").await;

    let r = ler(&amb, TOK_ANA, INTEGRACOES).await;
    assert_eq!(r.status, 200, "{}", r.json());
    sem_segredo(&r);
    let i = r.json()["integracoes"]
        .as_array()
        .cloned()
        .unwrap()
        .into_iter()
        .find(|i| i["id"] == json!(gh.to_string()))
        .unwrap();
    assert_eq!(i["tipo"], "endereco");
    assert_eq!(i["alvo"], "https://mcp.exemplo.invalid:8443");
    assert_eq!(i["escopo"], "equipe");
    assert_eq!(i["ligada"], true);
    assert_eq!(i["somente_leitura"], true);
    assert_eq!(i["usada_por"], json!(["redator"]));
    assert_eq!(
        i["ferramentas"],
        json!([
            { "nome": "criar_issue", "descricao": "Cria issue", "ligada": true },
            { "nome": "ler_issue", "descricao": "Lê issue", "ligada": true },
        ])
    );
}

// ------------------------------------------------------------ PUT …/permissoes

#[tokio::test]
async fn permissoes_so_administrador_com_acao_e_chave() {
    let amb = subir_s3().await;
    let gh = semear_conector(&amb, "github", "GitHub").await;
    semear_funcionario(&amb, "redator").await;
    let corpo = json!({ "permissoes": { "redator": "leitura" } });

    let r = put_permissoes(&amb, TOK_ANA, gh, &corpo).await;
    assert_eq!(r.status, 403, "{}", r.json());
    assert_eq!(r.codigo(), "acesso.requer_administrador");
    let r = put_permissoes(&amb, TOK_BOB, gh, &corpo).await;
    assert_eq!(r.status, 403);

    let caminho = format!("{CONECTORES}/{gh}/permissoes");
    let r = pedir(
        amb.porta,
        "PUT",
        &caminho,
        &[bearer(TOK_ADM), origem(), idem()],
        Some(&corpo.to_string()),
    )
    .await;
    assert_eq!(r.status, 403, "sem X-Nucleo-Acao");
    let r = pedir(
        amb.porta,
        "PUT",
        &caminho,
        &[bearer(TOK_ADM), origem(), acao()],
        Some(&corpo.to_string()),
    )
    .await;
    assert_eq!(r.status, 400, "sem Idempotency-Key");

    let r = put_permissoes(&amb, TOK_ADM, 999_999, &corpo).await;
    assert_eq!(r.status, 404);
    assert_eq!(r.codigo(), "conector.nao_encontrado");
    let r = put_permissoes(&amb, TOK_ADM, "abc", &corpo).await;
    assert_eq!(r.status, 404);
}

#[tokio::test]
async fn permissoes_gravam_nivel_mantem_permitidas_e_conferem_etag() {
    let amb = subir_s3().await;
    let gh = semear_conector(&amb, "github", "GitHub").await;
    let redator = semear_funcionario(&amb, "redator").await;
    let revisor = semear_funcionario(&amb, "revisor").await;
    semear_vinculo(&amb, gh, redator, "leitura").await;
    semear_vinculo(&amb, gh, revisor, "livre").await;

    let etag = conector_de(&ler(&amb, TOK_ADM, CONECTORES).await, gh)["etag"]
        .as_str()
        .unwrap()
        .to_owned();

    // Slug desconhecido: 422 e nada muda (todos conferidos antes de gravar).
    let r = put_permissoes(
        &amb,
        TOK_ADM,
        gh,
        &json!({ "permissoes": { "redator": "pede_aprovacao", "fantasma": "leitura" } }),
    )
    .await;
    assert_eq!(r.status, 422, "{}", r.json());
    assert_eq!(r.codigo(), "conector.funcionario_desconhecido");
    assert_eq!(vinculo(&amb, gh, redator).await.unwrap().0, "leitura");

    // Nível inválido e campo desconhecido: 400.
    let r = put_permissoes(
        &amb,
        TOK_ADM,
        gh,
        &json!({ "permissoes": { "redator": "livre" } }),
    )
    .await;
    assert_eq!(r.status, 400);
    let r = put_permissoes(
        &amb,
        TOK_ADM,
        gh,
        &json!({ "permissoes": {}, "desafio_id": "d" }),
    )
    .await;
    assert_eq!(r.status, 400);

    // Certo: redator vira `aprovar` (permitidas mantidas) e revisor sai.
    let r = put_permissoes(
        &amb,
        TOK_ADM,
        gh,
        &json!({
            "permissoes": { "redator": "pede_aprovacao", "revisor": "nao" },
            "etag_base": etag,
        }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(r.json()["mudados"], 2);
    let nova = r.json()["conector"]["etag"].as_str().unwrap().to_owned();
    assert_ne!(nova, etag);
    assert_eq!(
        vinculo(&amb, gh, redator).await,
        Some(("aprovar".to_owned(), "[\"criar_*\"]".to_owned()))
    );
    assert_eq!(vinculo(&amb, gh, revisor).await, None);
    let c = conector_de(&ler(&amb, TOK_ANA, CONECTORES).await, gh);
    assert_eq!(c["permissoes"], json!({ "redator": "pede_aprovacao" }));
    assert_eq!(c["etag"], json!(nova));

    // Etag velho: 409 sem gravar.
    let r = put_permissoes(
        &amb,
        TOK_ADM,
        gh,
        &json!({ "permissoes": { "redator": "leitura" }, "etag_base": etag }),
    )
    .await;
    assert_eq!(r.status, 409, "{}", r.json());
    assert_eq!(r.codigo(), "conector.etag_divergente");
    assert_eq!(vinculo(&amb, gh, redator).await.unwrap().0, "aprovar");
}

// ------------------------------------------------------------ DELETE

#[tokio::test]
async fn apagar_so_administrador_nega_pendente_e_some() {
    let amb = subir_s3().await;
    let ana = email_de(&amb, "ana");
    let gh = semear_conector(&amb, "github", "GitHub").await;
    let redator = semear_funcionario(&amb, "redator").await;
    semear_vinculo(&amb, gh, redator, "aprovar").await;
    let conv = semear_conversa(&amb, &ana, "trabalho").await;
    let pendente = semear_chamada(&amb, &ana, gh, conv, "pendente").await;

    let r = apagar(&amb, TOK_ANA, gh, "{}").await;
    assert_eq!(r.status, 403, "{}", r.json());
    let r = apagar(&amb, TOK_ADM, gh, r#"{"desafio_id":"d"}"#).await;
    assert_eq!(r.status, 400, "{}", r.json());

    let r = apagar(&amb, TOK_ADM, gh, "{}").await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(r.json()["id"], json!(gh.to_string()));
    assert_eq!(r.json()["pedidos_negados"], 1);
    sem_segredo(&r);

    let resta: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM conectores WHERE id = ?1")
        .bind(gh)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(resta, 0);
    assert_eq!(vinculo(&amb, gh, redator).await, None);
    let estado: String = sqlx::query_scalar("SELECT estado FROM conector_chamadas WHERE id = ?1")
        .bind(pendente)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(estado, "negado");

    let r = apagar(&amb, TOK_ADM, gh, "").await;
    assert_eq!(r.status, 404, "{}", r.json());
    assert_eq!(r.codigo(), "conector.nao_encontrado");
}

// ------------------------------------------------------------ S3b (revisão do df398a6)

/// Dois `PUT` com o mesmo `etag_base`, em paralelo: a transação `BEGIN IMMEDIATE` enfileira; um
/// grava tudo, o outro relê o estado novo e leva `409`, sem gravar nada (nenhuma mistura).
#[tokio::test]
async fn permissoes_concorrentes_com_o_mesmo_etag_uma_ganha_sem_mistura() {
    let amb = subir_s3().await;
    let gh = semear_conector(&amb, "github", "GitHub").await;
    let redator = semear_funcionario(&amb, "redator").await;
    let revisor = semear_funcionario(&amb, "revisor").await;
    semear_vinculo(&amb, gh, redator, "leitura").await;
    semear_vinculo(&amb, gh, revisor, "livre").await;
    let etag = conector_de(&ler(&amb, TOK_ADM, CONECTORES).await, gh)["etag"]
        .as_str()
        .unwrap()
        .to_owned();

    let a = json!({
        "permissoes": { "redator": "pede_aprovacao", "revisor": "nao" },
        "etag_base": etag,
    });
    let b = json!({
        "permissoes": { "redator": "leitura_escrita", "revisor": "leitura" },
        "etag_base": etag,
    });
    let (ra, rb) = tokio::join!(
        put_permissoes(&amb, TOK_ADM, gh, &a),
        put_permissoes(&amb, TOK_ADM, gh, &b)
    );
    let mut st = [ra.status, rb.status];
    st.sort_unstable();
    assert_eq!(st, [200, 409], "a: {} · b: {}", ra.json(), rb.json());
    let perdedor = if ra.status == 409 { &ra } else { &rb };
    assert_eq!(perdedor.codigo(), "conector.etag_divergente");

    let estado = (
        vinculo(&amb, gh, redator).await.map(|v| v.0),
        vinculo(&amb, gh, revisor).await.map(|v| v.0),
    );
    let esperado = if ra.status == 200 {
        (Some("aprovar".to_owned()), None)
    } else {
        (Some("livre".to_owned()), Some("leitura".to_owned()))
    };
    assert_eq!(estado, esperado, "estado misturado ou parcial");
    // O etag devolvido pelo vencedor é o do estado gravado.
    let vencedor = if ra.status == 200 { &ra } else { &rb };
    let c = conector_de(&ler(&amb, TOK_ADM, CONECTORES).await, gh);
    assert_eq!(c["etag"], vencedor.json()["conector"]["etag"]);
}

/// Funcionário desligado (`ativo = 0`) some da lista e o `PUT` o recusa com o mesmo `422`,
/// sem gravar o que veio junto no mapa.
#[tokio::test]
async fn permissoes_recusam_funcionario_desligado() {
    let amb = subir_s3().await;
    let gh = semear_conector(&amb, "github", "GitHub").await;
    let redator = semear_funcionario(&amb, "redator").await;
    let antigo = semear_funcionario(&amb, "antigo").await;
    sqlx::query("UPDATE funcionarios SET ativo = 0 WHERE id = ?1")
        .bind(antigo)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();

    let r = ler(&amb, TOK_ADM, CONECTORES).await;
    let slugs: Vec<String> = r.json()["funcionarios"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["slug"].as_str().unwrap().to_owned())
        .collect();
    assert!(!slugs.contains(&"antigo".to_owned()), "{slugs:?}");

    let r = put_permissoes(
        &amb,
        TOK_ADM,
        gh,
        &json!({ "permissoes": { "redator": "leitura", "antigo": "leitura" } }),
    )
    .await;
    assert_eq!(r.status, 422, "{}", r.json());
    assert_eq!(r.codigo(), "conector.funcionario_desconhecido");
    assert_eq!(vinculo(&amb, gh, antigo).await, None);
    assert_eq!(vinculo(&amb, gh, redator).await, None, "nada parcial");
}

/// O filtro de área vai na consulta: 120 chamadas mais novas em área alheia (direto e por subchat
/// cuja mãe é da área alheia) não escondem as 3 visíveis mais velhas.
#[tokio::test]
async fn usos_filtram_area_antes_do_teto() {
    let amb = subir_s3().await;
    let ana = email_de(&amb, "ana");
    let gh = semear_conector(&amb, "github", "GitHub").await;
    let conv = semear_conversa(&amb, &ana, "trabalho").await;
    let cofre = semear_conversa(&amb, &ana, "cofre").await;
    let t = servico::nucleo::agora_ms();
    let sub: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, estado, criado_em, atualizado_em, area_trabalho, mae_id) \
         VALUES (?1, 'sub', 'ativa', ?2, ?2, '', ?3) RETURNING id",
    )
    .bind(&ana)
    .bind(t)
    .bind(cofre)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    let mut visiveis = BTreeSet::new();
    for _ in 0..3 {
        visiveis.insert(
            semear_chamada(&amb, &ana, gh, conv, "feito")
                .await
                .to_string(),
        );
    }
    for i in 0..120 {
        let alvo = if i % 2 == 0 { cofre } else { sub };
        semear_chamada(&amb, &ana, gh, alvo, "erro").await;
    }
    let r = ler(&amb, TOK_ANA, USOS).await;
    assert_eq!(r.status, 200, "{}", r.json());
    let ids: BTreeSet<String> = r.json()["usos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ids, visiveis);
}

#[tokio::test]
async fn permissoes_sem_funcionario_grava_e_respeita_override_no_chat() {
    let amb = subir_s3().await;
    let gh = semear_conector(&amb, "github", "GitHub").await;
    let redator = semear_funcionario(&amb, "redator").await;

    let r = put_permissoes(
        &amb,
        TOK_ADM,
        gh,
        &json!({
            "nivel_sem_funcionario": "leitura",
            "permitidas_sem_funcionario": ["ler_issue"],
            "permissoes": { "redator": "nao" }
        }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(
        vinculo(&amb, gh, 0).await,
        Some(("leitura".to_owned(), r#"["ler_issue"]"#.to_owned()))
    );
    assert_eq!(
        vinculo(&amb, gh, redator).await,
        Some(("nao".to_owned(), "[]".to_owned()))
    );

    let lista = ler(&amb, TOK_ADM, CONECTORES).await;
    let c = conector_de(&lista, gh);
    assert_eq!(c["nivel_sem_funcionario"], "leitura");
    assert_eq!(c["permitidas_sem_funcionario"], json!(["ler_issue"]));
    assert_eq!(c["permissoes"]["redator"], "nao");

    // Limpar sem_funcionario com "nao" remove apenas o vínculo 0, mantendo o override do redator.
    let r = put_permissoes(
        &amb,
        TOK_ADM,
        gh,
        &json!({ "nivel_sem_funcionario": "nao" }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(vinculo(&amb, gh, 0).await, None);
    assert_eq!(
        vinculo(&amb, gh, redator).await,
        Some(("nao".to_owned(), "[]".to_owned()))
    );
}
