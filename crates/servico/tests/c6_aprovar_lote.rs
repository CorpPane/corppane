//! : `POST /api/v1/agenda/aprovar-lote`, uma prova de Nível 3 para N scripts e rotinas.
//!
//! **Escritos e não rodados na VPS** (regra: nenhum `cargo` fora da fila); a rodada no PC roda.
//!
//! Cobre: lote válido (scripts e rotina com o mesmo `desafio_n3_id`, selo em todos, desafio
//! queimado uma vez), hash divergente antes da prova (`409` com `detalhes.item_id`, nada gravado,
//! prova intacta) e dentro da transação (repositório: o 1º item não fica aprovado pela metade),
//! item inexistente (`404`), sem Nível 3 (`403 auth.nivel3_obrigatorio`), membro (`403`), prova
//! de aprovação individual não vale no lote (`403 auth.desafio_acao_divergente`), repetição
//! idempotente (mesma chave devolve a resposta guardada; outra chave com a mesma prova, `403`) e
//! teto (0, 101 e item repetido dão `400`; 100 itens passam) e o resumo do desafio: o lote no
//! teto (100 ids de 64) cabe pela rota real e `RESUMO_MAX + 1` volta `400 alvo grande demais.`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use i2_comum::{Ambiente, Resp, TOK_ADM, TOK_ANA, acao, bearer, origem, pedir, subir};
use nucleo_agenda::c6::execucao::ModoExecScript;
use nucleo_agenda::c6::redacao::RedatorSegredos;
use nucleo_agenda::c6::repositorio::{
    ACAO_APROVACAO_LOTE_N3, APROVACAO_LOTE_MAX_ITENS, ItemAprovacaoLoteC6, NovoScriptC6,
};
use nucleo_equipe::c3::autenticacao_2fa::PedidoConfirmarDesafio;
use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
use nucleo_equipe::c3::repositorio::NovoDesafioConfirmacaoDb;
use nucleo_equipe::c3::{
    EscopoAcesso, EstadoConta, PapelContaS4, TipoAtor as TipoAtorC3, TipoDesafioConfirmacao,
};
use serde_json::{Value, json};
use servico::i2_comum::guardar_confirmacao;

const ROTA: &str = "/api/v1/agenda/aprovar-lote";

// ------------------------------------------------------------ apoio

/// Como em `z9_c6.rs`: `ana` vai para `auth_contas` como membro completo (FK de `agenda_itens`).
async fn subir_lote() -> Ambiente {
    let amb = subir().await;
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

fn novo_id() -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    servico::util::sha256_hex(format!("lote-{n}-{}", servico::i2_comum::agora_ms()).as_bytes())
}

fn chave_nova() -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    format!("lote-idem-{n:08}-{}", servico::i2_comum::agora_ms())
}

/// Confirmação de Nível 3 de `adm` pelo caminho real do C3 (criar, consumir com Passkey `UV`,
/// guardar), igual a `z9_c6.rs`. Devolve o `desafio_id`.
async fn confirmar_n3(amb: &Ambiente, acao_codigo: &str, alvo: &Value) -> String {
    let id = novo_id();
    let resumo =
        servico::agentes_contas::json_canonico(&json!({ "acao": acao_codigo, "alvo": alvo }));
    let agora = servico::util::agora_unix();
    amb.nucleo
        .c3
        .criar_desafio_confirmacao(&NovoDesafioConfirmacaoDb {
            id_opaco: &id,
            tipo: TipoDesafioConfirmacao::AdminNivel3,
            pessoa_titular: "adm",
            acao_codigo,
            resumo_canonico_json: &resumo,
            ttl_s: 120,
            agora_s: agora,
        })
        .await
        .expect("criar desafio");
    let conta = EstadoContaAuth {
        pessoa: "adm".to_owned(),
        tipo_ator: TipoAtorC3::Pessoa,
        papel: PapelContaS4::Administrador,
        escopo_acesso: EscopoAcesso::Completo,
        estado: EstadoConta::Ativa,
        versao_seguranca: 1,
        epoca_seguranca_global: 0,
        epoca_aparelhos: 0,
        totp_ativo: false,
        tem_passkey: true,
    };
    let d = amb
        .nucleo
        .c3
        .confirmar_e_consumir_desafio_confirmacao(
            &id,
            &PedidoConfirmarDesafio {
                tipo_exigido: TipoDesafioConfirmacao::AdminNivel3,
                conta: &conta,
                eh_cookie_web: true,
                escopo_aparelho: None,
                acao_codigo_esperado: acao_codigo,
                resumo_canonico_esperado: &resumo,
                metodo: MetodoConfirmacao::Passkey { uv: true, up: true },
                em_primeiro_plano: true,
                agora_s: agora,
            },
        )
        .await
        .expect("confirmar desafio");
    guardar_confirmacao(&amb.nucleo, &d, agora).expect("guardar confirmação");
    id
}

async fn semear_item(amb: &Ambiente, id: &str, tipo: &str) {
    let agora = servico::util::agora_unix();
    sqlx::query(
        "INSERT INTO agenda_itens (id, tipo, pessoa, slug, nome, cron_expr, etag, criado_em, \
         atualizado_em) VALUES (?1, ?2, 'adm', ?3, 'Item lote', '0 8 * * *', 'e1', ?4, ?4)",
    )
    .bind(id)
    .bind(tipo)
    .bind(format!("slug-{id}"))
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .expect("semear agenda_itens");
}

/// Item + especificação `pendente_n3`; devolve o hash.
async fn semear_com_script(amb: &Ambiente, id: &str, tipo: &str) -> String {
    semear_item(amb, id, tipo).await;
    amb.nucleo
        .c6
        .salvar_proposta_script(
            &NovoScriptC6 {
                item_id: id.to_owned(),
                modo_exec: ModoExecScript::Argv,
                executavel: "/usr/bin/env".to_owned(),
                args: vec!["node".to_owned(), format!("scripts/{id}.mjs")],
                comando_shell: String::new(),
                cwd_rel: "scripts".to_owned(),
                env_nao_secreto: BTreeMap::new(),
                chaves_refs: Vec::new(),
                codigo_vazia: None,
            },
            servico::util::agora_unix(),
        )
        .await
        .expect("salvar_proposta_script")
        .hash_exec_sha256
}

async fn estado_script(amb: &Ambiente, item_id: &str) -> (String, Option<String>, Option<String>) {
    sqlx::query_as(
        "SELECT estado_aprovacao, aprov_selo_hmac, desafio_n3_id FROM agenda_scripts \
          WHERE item_id = ?1",
    )
    .bind(item_id)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("ler agenda_scripts")
}

async fn estado_desafio(amb: &Ambiente, id: &str) -> String {
    sqlx::query_scalar("SELECT estado FROM auth_desafios WHERE id = ?1")
        .bind(id)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .expect("ler auth_desafios")
}

async fn postar(amb: &Ambiente, tok: &str, corpo: &Value, chave: &str) -> Resp {
    pedir(
        amb.porta,
        "POST",
        ROTA,
        &[
            bearer(tok),
            origem(),
            acao(),
            ("Idempotency-Key", chave.to_owned()),
        ],
        Some(&corpo.to_string()),
    )
    .await
}

/// `(tipo da rota, id, hash)` → `alvo` do servidor: itens em ordem de `id`.
fn alvo(itens: &[(&str, &str, &str)]) -> Value {
    let mut v: Vec<(&str, &str, &str)> = itens.to_vec();
    v.sort_by(|a, b| a.1.cmp(b.1));
    json!({
        "itens": v
            .iter()
            .map(|(t, id, h)| json!({ "tipo": t, "id": id, "hash_exec_sha256": h }))
            .collect::<Vec<_>>()
    })
}

fn corpo(itens: &[(&str, &str, &str)], desafio: Option<&str>) -> Value {
    let lista: Vec<Value> = itens
        .iter()
        .map(|(t, id, h)| json!({ "tipo": t, "id": id, "hash_exec_sha256": h }))
        .collect();
    match desafio {
        Some(d) => json!({ "itens": lista, "desafio_id": d }),
        None => json!({ "itens": lista }),
    }
}

// ------------------------------------------------------------ testes

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lote_valido_aprova_todos_com_uma_prova() {
    let amb = subir_lote().await;
    let h1 = semear_com_script(&amb, "lote-script-0001", "script").await;
    let h2 = semear_com_script(&amb, "lote-script-0002", "script").await;
    let h3 = semear_com_script(&amb, "lote-rotina-0003", "rotina_agente").await;
    // Fora da ordem de propósito: o servidor ordena por id para montar o alvo.
    let itens = [
        ("script", "lote-script-0002", h2.as_str()),
        ("rotina", "lote-rotina-0003", h3.as_str()),
        ("script", "lote-script-0001", h1.as_str()),
    ];

    // Sem desafio: diz qual prova, com a ação de lote.
    let r = postar(&amb, TOK_ADM, &corpo(&itens, None), &chave_nova()).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    assert_eq!(
        r.json()["erro"]["detalhes"]["acao"],
        json!(ACAO_APROVACAO_LOTE_N3)
    );

    let id = confirmar_n3(&amb, ACAO_APROVACAO_LOTE_N3, &alvo(&itens)).await;
    let r = postar(&amb, TOK_ADM, &corpo(&itens, Some(&id)), &chave_nova()).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let j = r.json();
    assert_eq!(j["aprovados"], json!(3));
    let ids: Vec<&str> = j["itens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        ["lote-rotina-0003", "lote-script-0001", "lote-script-0002"]
    );
    for it in j["itens"].as_array().unwrap() {
        assert_eq!(it["script"]["estado_aprovacao"], json!("aprovado"));
        assert!(it["script"].get("aprov_selo_hmac").is_none());
    }
    for (_, item, _) in &itens {
        let (estado, selo, desafio) = estado_script(&amb, item).await;
        assert_eq!(estado, "aprovado", "{item}");
        assert!(selo.is_some_and(|s| s.len() == 64), "{item}");
        assert_eq!(desafio.as_deref(), Some(id.as_str()), "{item}");
    }
    assert_eq!(estado_desafio(&amb, &id).await, "queimado");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hash_divergente_recusa_o_lote_inteiro_sem_gravar() {
    let amb = subir_lote().await;
    let h1 = semear_com_script(&amb, "lote-div-0001", "script").await;
    let _h2 = semear_com_script(&amb, "lote-div-0002", "script").await;
    let errado = "ab".repeat(32);
    let itens = [
        ("script", "lote-div-0001", h1.as_str()),
        ("script", "lote-div-0002", errado.as_str()),
    ];
    // A pessoa confirmou exatamente o que viu (com o hash errado do 2º item).
    let id = confirmar_n3(&amb, ACAO_APROVACAO_LOTE_N3, &alvo(&itens)).await;
    let r = postar(&amb, TOK_ADM, &corpo(&itens, Some(&id)), &chave_nova()).await;
    assert_eq!(r.status, 409, "{:?}", r.json());
    assert_eq!(r.codigo(), "script.hash_divergente");
    assert_eq!(
        r.json()["erro"]["detalhes"]["item_id"],
        json!("lote-div-0002")
    );
    for item in ["lote-div-0001", "lote-div-0002"] {
        let (estado, selo, desafio) = estado_script(&amb, item).await;
        assert_eq!(estado, "pendente_n3", "{item}");
        assert!(selo.is_none() && desafio.is_none(), "{item}");
    }
    // Recusa antes da prova: o desafio segue `consumido` (não foi gasto).
    assert_eq!(estado_desafio(&amb, &id).await, "consumido");
}

/// Divergência dentro da transação (o script mudou entre a conferência e a gravação): o
/// repositório recusa o lote e desfaz o 1º item já gravado; o desafio não é queimado.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn divergencia_na_transacao_desfaz_itens_ja_gravados() {
    let amb = subir_lote().await;
    let h1 = semear_com_script(&amb, "lote-tx-0001", "script").await;
    let _h2 = semear_com_script(&amb, "lote-tx-0002", "script").await;
    let errado = "cd".repeat(32);
    let itens = [
        ("script", "lote-tx-0001", h1.as_str()),
        ("script", "lote-tx-0002", errado.as_str()),
    ];
    let id = confirmar_n3(&amb, ACAO_APROVACAO_LOTE_N3, &alvo(&itens)).await;
    let acao_hash: String =
        sqlx::query_scalar("SELECT acao_hash_sha256 FROM auth_desafios WHERE id = ?1")
            .bind(&id)
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .expect("acao_hash");
    let pedido = [
        ItemAprovacaoLoteC6 {
            item_id: "lote-tx-0001".to_owned(),
            hash_exec_esperado: h1.clone(),
        },
        ItemAprovacaoLoteC6 {
            item_id: "lote-tx-0002".to_owned(),
            hash_exec_esperado: errado.clone(),
        },
    ];
    let e = amb
        .nucleo
        .c6
        .aprovar_scripts_nivel3_lote_com_prova(
            &pedido,
            "adm",
            &id,
            &acao_hash,
            &amb.nucleo.chave_aprovacao,
            servico::util::agora_unix(),
            &RedatorSegredos::novo(),
        )
        .await
        .expect_err("hash divergente no 2º item");
    assert_eq!(e.codigo, "script.hash_divergente");
    for item in ["lote-tx-0001", "lote-tx-0002"] {
        let (estado, selo, desafio) = estado_script(&amb, item).await;
        assert_eq!(estado, "pendente_n3", "{item}");
        assert!(selo.is_none() && desafio.is_none(), "{item}");
    }
    assert_eq!(estado_desafio(&amb, &id).await, "consumido");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn item_inexistente_ou_de_outro_tipo_da_404_sem_gravar() {
    let amb = subir_lote().await;
    let h1 = semear_com_script(&amb, "lote-404-0001", "script").await;
    let fantasma = "f0".repeat(32);
    let itens = [
        ("script", "lote-404-0001", h1.as_str()),
        ("script", "lote-404-nao-existe", fantasma.as_str()),
    ];
    let id = confirmar_n3(&amb, ACAO_APROVACAO_LOTE_N3, &alvo(&itens)).await;
    let r = postar(&amb, TOK_ADM, &corpo(&itens, Some(&id)), &chave_nova()).await;
    assert_eq!(r.status, 404, "{:?}", r.json());
    assert_eq!(
        r.json()["erro"]["detalhes"]["item_id"],
        json!("lote-404-nao-existe")
    );
    assert_eq!(estado_script(&amb, "lote-404-0001").await.0, "pendente_n3");

    // Script pedido como rotina: o mesmo 404 sem oráculo.
    let itens = [("rotina", "lote-404-0001", h1.as_str())];
    let r = postar(&amb, TOK_ADM, &corpo(&itens, None), &chave_nova()).await;
    assert_eq!(r.status, 404, "{:?}", r.json());
    assert_eq!(estado_desafio(&amb, &id).await, "consumido");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sem_nivel3_membro_e_prova_individual_dao_403() {
    let amb = subir_lote().await;
    let h1 = semear_com_script(&amb, "lote-403-0001", "script").await;
    let itens = [("script", "lote-403-0001", h1.as_str())];

    // Membro: 403 antes de tudo.
    let r = postar(&amb, TOK_ANA, &corpo(&itens, None), &chave_nova()).await;
    assert_eq!(r.status, 403, "{:?}", r.json());

    // Sem Idempotency-Key: 400.
    let r = pedir(
        amb.porta,
        "POST",
        ROTA,
        &[bearer(TOK_ADM), origem(), acao()],
        Some(&corpo(&itens, None).to_string()),
    )
    .await;
    assert_eq!(r.status, 400, "{:?}", r.json());

    // Sem desafio: 403 auth.nivel3_obrigatorio.
    let r = postar(&amb, TOK_ADM, &corpo(&itens, None), &chave_nova()).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");

    // A prova da aprovação individual (outra ação, outro alvo) não vale para o lote.
    let ind = confirmar_n3(
        &amb,
        "agenda.script.aprovar",
        &json!({ "item_id": "lote-403-0001", "hash_exec_sha256": h1 }),
    )
    .await;
    let r = postar(&amb, TOK_ADM, &corpo(&itens, Some(&ind)), &chave_nova()).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "auth.desafio_acao_divergente");

    // Prova de lote para outra lista (sem um dos itens enviados): também divergente.
    let h2 = semear_com_script(&amb, "lote-403-0002", "script").await;
    let so_um = confirmar_n3(&amb, ACAO_APROVACAO_LOTE_N3, &alvo(&itens)).await;
    let dois = [
        ("script", "lote-403-0001", h1.as_str()),
        ("script", "lote-403-0002", h2.as_str()),
    ];
    let r = postar(&amb, TOK_ADM, &corpo(&dois, Some(&so_um)), &chave_nova()).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "auth.desafio_acao_divergente");
    for item in ["lote-403-0001", "lote-403-0002"] {
        assert_eq!(estado_script(&amb, item).await.0, "pendente_n3", "{item}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeticao_da_chave_devolve_a_mesma_resposta() {
    let amb = subir_lote().await;
    let h1 = semear_com_script(&amb, "lote-idem-0001", "script").await;
    let h2 = semear_com_script(&amb, "lote-idem-0002", "rotina_agente").await;
    let itens = [
        ("script", "lote-idem-0001", h1.as_str()),
        ("rotina", "lote-idem-0002", h2.as_str()),
    ];
    let id = confirmar_n3(&amb, ACAO_APROVACAO_LOTE_N3, &alvo(&itens)).await;
    let c = corpo(&itens, Some(&id));
    let chave = chave_nova();
    let r1 = postar(&amb, TOK_ADM, &c, &chave).await;
    assert_eq!(r1.status, 200, "{:?}", r1.json());
    let r2 = postar(&amb, TOK_ADM, &c, &chave).await;
    assert_eq!(r2.status, 200, "{:?}", r2.json());
    assert_eq!(r1.json(), r2.json());

    // Mesma chave com outro corpo: conflito de idempotência.
    let outro = corpo(&itens[..1], Some(&id));
    let r = postar(&amb, TOK_ADM, &outro, &chave).await;
    assert_eq!(r.status, 409, "{:?}", r.json());

    // A mesma prova com outra chave: já usada.
    let r = postar(&amb, TOK_ADM, &c, &chave_nova()).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "auth.desafio_expirado");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn teto_vazio_e_repetido_dao_400_e_cem_passam() {
    let amb = subir_lote().await;
    let hash = "ab".repeat(32);

    // Vazio.
    let r = postar(&amb, TOK_ADM, &json!({ "itens": [] }), &chave_nova()).await;
    assert_eq!(r.status, 400, "{:?}", r.json());

    // Acima do teto.
    let ids: Vec<String> = (0..=APROVACAO_LOTE_MAX_ITENS)
        .map(|n| format!("lote-teto-{n:04}"))
        .collect();
    let demais: Vec<(&str, &str, &str)> = ids
        .iter()
        .map(|id| ("script", id.as_str(), hash.as_str()))
        .collect();
    let r = postar(&amb, TOK_ADM, &corpo(&demais, None), &chave_nova()).await;
    assert_eq!(r.status, 400, "{:?}", r.json());

    // Repetido.
    let rep = [
        ("script", "lote-teto-0000", hash.as_str()),
        ("script", "lote-teto-0000", hash.as_str()),
    ];
    let r = postar(&amb, TOK_ADM, &corpo(&rep, None), &chave_nova()).await;
    assert_eq!(r.status, 400, "{:?}", r.json());

    // Campo desconhecido no item.
    let r = postar(
        &amb,
        TOK_ADM,
        &json!({ "itens": [{ "tipo": "script", "id": "x1234567", "hash_exec_sha256": hash, "extra": 1 }] }),
        &chave_nova(),
    )
    .await;
    assert_eq!(r.status, 400, "{:?}", r.json());

    // Exatamente no teto: aprova os 100.
    let mut hashes = Vec::with_capacity(APROVACAO_LOTE_MAX_ITENS);
    for id in ids.iter().take(APROVACAO_LOTE_MAX_ITENS) {
        hashes.push(semear_com_script(&amb, id, "script").await);
    }
    let cem: Vec<(&str, &str, &str)> = ids
        .iter()
        .zip(hashes.iter())
        .map(|(id, h)| ("script", id.as_str(), h.as_str()))
        .collect();
    let id = confirmar_n3(&amb, ACAO_APROVACAO_LOTE_N3, &alvo(&cem)).await;
    let r = postar(&amb, TOK_ADM, &corpo(&cem, Some(&id)), &chave_nova()).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.json()["aprovados"], json!(APROVACAO_LOTE_MAX_ITENS));
    let aprovados: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agenda_scripts WHERE desafio_n3_id = ?1 AND estado_aprovacao = 'aprovado'",
    )
    .bind(&id)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("contar aprovados");
    assert_eq!(aprovados, i64::try_from(APROVACAO_LOTE_MAX_ITENS).unwrap());
}

/// Teto do resumo canônico do desafio (`RESUMO_MAX` em `c3_pessoas.rs`, 32 KiB desde o).
const RESUMO_MAX: usize = 32 * 1024;

async fn criar_desafio_http(amb: &Ambiente, alvo: &Value) -> Resp {
    pedir(
        amb.porta,
        "POST",
        "/api/v1/auth/nivel3/desafios",
        &[bearer(TOK_ADM), origem(), acao()],
        Some(&json!({ "acao_codigo": ACAO_APROVACAO_LOTE_N3, "alvo": alvo }).to_string()),
    )
    .await
}

fn tamanho_resumo(alvo: &Value) -> usize {
    servico::agentes_contas::json_canonico(&json!({ "acao": ACAO_APROVACAO_LOTE_N3, "alvo": alvo }))
        .len()
}

/// O `alvo` do lote no teto, no pior caso (100 itens com id de 64), cabe no desafio criado pela
/// rota real; um resumo de exatamente `RESUMO_MAX` passa e um byte a mais volta
/// `400 alvo grande demais.`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn desafio_do_lote_no_teto_cabe_e_um_byte_a_mais_volta_400() {
    let amb = subir_lote().await;
    let hash = "ab".repeat(32);
    let ids: Vec<String> = (0..APROVACAO_LOTE_MAX_ITENS)
        .map(|n| format!("{}{n:04}", "i".repeat(60)))
        .collect();
    let itens: Vec<(&str, &str, &str)> = ids
        .iter()
        .map(|id| ("rotina", id.as_str(), hash.as_str()))
        .collect();
    let cheio = alvo(&itens);
    let tam = tamanho_resumo(&cheio);
    assert!(
        tam > 8 * 1024 && tam < RESUMO_MAX,
        "resumo do lote no teto: {tam} B"
    );
    let r = criar_desafio_http(&amb, &cheio).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert!(
        r.json()["desafio_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    // Preenche até exatamente `RESUMO_MAX` (texto ASCII: cada caractere é um byte do resumo).
    let base = tamanho_resumo(&json!({ "itens": cheio["itens"], "z": "" }));
    assert!(base < RESUMO_MAX);
    let no_teto = json!({ "itens": cheio["itens"], "z": "p".repeat(RESUMO_MAX - base) });
    assert_eq!(tamanho_resumo(&no_teto), RESUMO_MAX);
    let r = criar_desafio_http(&amb, &no_teto).await;
    assert_eq!(r.status, 200, "{:?}", r.json());

    let acima = json!({ "itens": cheio["itens"], "z": "p".repeat(RESUMO_MAX - base + 1) });
    assert_eq!(tamanho_resumo(&acima), RESUMO_MAX + 1);
    let r = criar_desafio_http(&amb, &acima).await;
    assert_eq!(r.status, 400, "{:?}", r.json());
    assert_eq!(r.json()["erro"]["mensagem"], json!("alvo grande demais."));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aprovar_lote_preserva_itens_pausados_manualmente() {
    let amb = subir_lote().await;
    let pool = amb.nucleo.pool_nucleo();
    let agora = servico::util::agora_unix();

    let h_ativo = semear_com_script(&amb, "lote-pausa-ativo", "script").await;
    let h_solo_pausado = semear_com_script(&amb, "lote-pausa-solo", "script").await;
    let h_rso_pausado = semear_com_script(&amb, "lote-pausa-rso", "rotina_agente").await;

    // Pausa manual do script autônomo.
    let it_solo = amb
        .nucleo
        .c6
        .obter_item("lote-pausa-solo")
        .await
        .unwrap()
        .unwrap();
    let _ = amb
        .nucleo
        .c6
        .pausar_ou_ligar_item(
            "lote-pausa-solo",
            &it_solo.etag,
            false,
            "adm",
            "agenda",
            "",
            agora + 1,
        )
        .await
        .unwrap();

    // Vincula `lote-pausa-rso` a uma `rotinas_so` pausada (`ligada = 0`) e pausa no C6.
    let rso_id: i64 = sqlx::query_scalar(
        "INSERT INTO rotinas_so (email, slug, nome, descricao, cron, ligada, area_trabalho, criado_em, atualizado_em) \
         VALUES ('adm@exemplo.invalid', 'lote-pausa-rso', 'Lote Pausa RSO', 'teste', '0 8 * * *', 0, 'trabalho', ?1, ?1) \
         RETURNING id",
    )
    .bind(agora * 1000)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE agenda_itens \
            SET rotina_so_id = ?1, ligada = 0, suspensa_por = 'manual', atualizado_em = ?2 \
          WHERE id = 'lote-pausa-rso'",
    )
    .bind(rso_id)
    .bind(agora + 1)
    .execute(pool)
    .await
    .unwrap();

    let itens = [
        ("script", "lote-pausa-ativo", h_ativo.as_str()),
        ("script", "lote-pausa-solo", h_solo_pausado.as_str()),
        ("rotina", "lote-pausa-rso", h_rso_pausado.as_str()),
    ];
    let id = confirmar_n3(&amb, ACAO_APROVACAO_LOTE_N3, &alvo(&itens)).await;
    let r = postar(&amb, TOK_ADM, &corpo(&itens, Some(&id)), &chave_nova()).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.json()["aprovados"], json!(3));

    for item_id in ["lote-pausa-ativo", "lote-pausa-solo", "lote-pausa-rso"] {
        assert_eq!(estado_script(&amb, item_id).await.0, "aprovado", "{item_id}");
    }

    let estado = |item_id: &'static str| async move {
        sqlx::query_as::<_, (i64, String)>(
            "SELECT ligada, suspensa_por FROM agenda_itens WHERE id = ?1",
        )
        .bind(item_id)
        .fetch_one(pool)
        .await
        .unwrap()
    };
    assert_eq!(estado("lote-pausa-ativo").await, (1, String::new()));
    assert_eq!(estado("lote-pausa-solo").await, (0, "manual".to_owned()));
    assert_eq!(estado("lote-pausa-rso").await, (0, "manual".to_owned()));
}
