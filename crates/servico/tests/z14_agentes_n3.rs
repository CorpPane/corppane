//! Z14: contas de agente com a prova de Nível 3/titular da casa (`i2_comum::exigir_nivel3` /
//! `exigir_titular`, via `agentes_contas::exigir_prova_agentes`).
//!
//! **Escritos e não rodados** (regra das fatias: nenhum `cargo`); a rodada final roda.
//!
//! O desafio sai da rota real do C3 (`POST /api/v1/auth/{nivel3|titular}/desafios` com
//! `{ acao_codigo, alvo }`, como a tela manda), é confirmado pelo CAS do C3
//! (`confirmar_e_consumir_desafio_confirmacao` com Passkey UV, o que `/confirmar` faz depois de
//! verificar a assinatura) com o `resumo_canonico` que a rota devolveu, e guardado por
//! `guardar_confirmacao`. Antes da Z14 nenhum desafio criado assim passava nas contas de agente.
//!
//! Cobre: feliz Nível 3 (`PUT /config/agentes/regras`) com `desafio_id`/`acao_hash` gravados na
//! regra; feliz titular (`DELETE /config/agentes/contas/{id}` de conta pessoal); prova de OUTRA
//! ação recusada; prova com OUTRO alvo recusada; reuso recusado; repetição com a mesma
//! `Idempotency-Key` devolve a resposta guardada sem pedir prova nova; sem desafio diz qual prova
//! pedir; recusa barata (`etag_base` velho, `409`) antes da prova não a queima; auditoria
//! `recusa_autorizacao` com o código da recusa.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::{Ambiente, Resp, TOK_ADM, TOK_BOB, acao, bearer, origem, pedir, subir};
use nucleo_equipe::c3::autenticacao_2fa::{DesafioConfirmacaoDom, PedidoConfirmarDesafio};
use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
use nucleo_equipe::c3::{
    EscopoAcesso, EstadoConta, PapelContaS4, TipoAtor as TipoAtorC3, TipoDesafioConfirmacao,
};
use serde_json::{Value, json};
use servico::util;

const REGRAS: &str = "/api/v1/config/agentes/regras";

fn txt(r: &Resp) -> String {
    String::from_utf8_lossy(&r.corpo).into_owned()
}

fn cab(tok: &str, chave: &str) -> Vec<(&'static str, String)> {
    vec![
        bearer(tok),
        origem(),
        acao(),
        ("Idempotency-Key", format!("z14-{chave}-0123456789")),
    ]
}

/// Prova pedida pela tela: cria pela rota do C3 e confirma pelo CAS do C3. Devolve o desafio
/// confirmado (`id` e `acao_hash_sha256`).
async fn provar(
    a: &Ambiente,
    tok: &str,
    pessoa: &str,
    tipo: TipoDesafioConfirmacao,
    acao_codigo: &str,
    alvo: &Value,
) -> DesafioConfirmacaoDom {
    let (rota, papel) = match tipo {
        TipoDesafioConfirmacao::AdminNivel3 => {
            ("/api/v1/auth/nivel3/desafios", PapelContaS4::Administrador)
        }
        TipoDesafioConfirmacao::TitularReauth => {
            ("/api/v1/auth/titular/desafios", PapelContaS4::Usuario)
        }
    };
    let corpo = json!({ "acao_codigo": acao_codigo, "alvo": alvo }).to_string();
    let r = pedir(
        a.porta,
        "POST",
        rota,
        &[bearer(tok), origem(), acao()],
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 200, "criar desafio: {}", txt(&r));
    let v = r.json();
    let id = v["desafio_id"].as_str().unwrap().to_owned();
    let resumo = v["resumo_canonico"].as_str().unwrap().to_owned();
    assert_eq!(v["acao_codigo"], acao_codigo);
    let conta = EstadoContaAuth {
        pessoa: pessoa.to_owned(),
        tipo_ator: TipoAtorC3::Pessoa,
        papel,
        escopo_acesso: EscopoAcesso::Completo,
        estado: EstadoConta::Ativa,
        versao_seguranca: 1,
        epoca_seguranca_global: 0,
        epoca_aparelhos: 0,
        totp_ativo: false,
        tem_passkey: true,
    };
    let t = util::agora_unix();
    let d = a
        .nucleo
        .c3
        .confirmar_e_consumir_desafio_confirmacao(
            &id,
            &PedidoConfirmarDesafio {
                tipo_exigido: tipo,
                conta: &conta,
                eh_cookie_web: true,
                escopo_aparelho: None,
                acao_codigo_esperado: acao_codigo,
                resumo_canonico_esperado: &resumo,
                metodo: MetodoConfirmacao::Passkey { uv: true, up: true },
                em_primeiro_plano: true,
                agora_s: t,
            },
        )
        .await
        .expect("confirmar desafio");
    servico::i2_comum::guardar_confirmacao(&a.nucleo, &d, t).expect("guardar confirmação");
    d
}

fn regras(regra: &str) -> Value {
    json!([{ "pessoa": "bob", "provedor": "claude", "regra": regra }])
}

async fn put_regras(a: &Ambiente, chave: &str, regra: &str, desafio: Option<&str>) -> Resp {
    let mut c = json!({ "regras": regras(regra) });
    if let Some(d) = desafio {
        c["desafio_id"] = json!(d);
    }
    pedir(
        a.porta,
        "PUT",
        REGRAS,
        &cab(TOK_ADM, chave),
        Some(&c.to_string()),
    )
    .await
}

async fn regra_gravada(a: &Ambiente) -> Option<(String, String, String)> {
    sqlx::query_as(
        "SELECT regra, desafio_n3_id, desafio_n3_hash FROM agentes_contas_regras \
          WHERE pessoa = 'bob' AND provedor = 'claude'",
    )
    .fetch_optional(a.srv.banco.pool_nucleo())
    .await
    .unwrap()
}

async fn recusas_auditadas(a: &Ambiente, pessoa: &str, codigo: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria \
          WHERE pessoa = ?1 AND acao = 'recusa_autorizacao' AND codigo_erro = ?2",
    )
    .bind(pessoa)
    .bind(codigo)
    .fetch_one(a.srv.banco.pool_eventos())
    .await
    .unwrap()
}

/// Conta pessoal de `bob`, sem perfil em nó (a remoção conclui na hora). Devolve `(conta_id, etag)`.
async fn conta_pessoal_bob(a: &Ambiente) -> (String, String) {
    let pool = a.srv.banco.pool_nucleo();
    let cid = format!(
        "ct_{}",
        &util::sha256_hex(util::novo_id("c").unwrap().as_bytes())[..20]
    );
    let etag = format!("et_{}", &cid[3..15]);
    let agora = util::agora_unix();
    sqlx::query(
        "INSERT INTO agentes_contas \
         (conta_id, escopo_conta, dono_pessoa, provedor, tipo, variante, apelido, quem_usa, \
          estado_tecnico, pausada, estado_conta, ciclo, \
          risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
          criada_por, desafio_tipo, desafio_hash, etag, criada_em, conectada_em, atualizada_em) \
         VALUES (?1, 'pessoal', 'bob', 'claude', 'login_assinatura', '', 'Bob Z14', 'dono', \
                 'ativa', 0, 'ativa', 'vigente', NULL, NULL, '', 'bob', 'titular_reauth', ?2, ?3, \
                 ?4, ?4, ?4)",
    )
    .bind(&cid)
    .bind(util::sha256_hex(cid.as_bytes()))
    .bind(&etag)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    servico::agentes_contas::garantir_linhas_cota_da_conta(pool, &cid)
        .await
        .unwrap();
    (cid, etag)
}

async fn delete_conta(a: &Ambiente, chave: &str, cid: &str, etag: &str, desafio: &str) -> Resp {
    let c = json!({ "etag_base": etag, "desafio_id": desafio });
    pedir(
        a.porta,
        "DELETE",
        &format!("/api/v1/config/agentes/contas/{cid}"),
        &cab(TOK_BOB, chave),
        Some(&c.to_string()),
    )
    .await
}

// ------------------------------------------------------------ Nível 3

#[tokio::test]
async fn nivel3_feliz_pela_rota_do_c3_grava_a_prova_na_regra() {
    let a = subir().await;
    let d = provar(
        &a,
        TOK_ADM,
        "adm",
        TipoDesafioConfirmacao::AdminNivel3,
        "agente_conta.regras",
        &json!({ "regras": regras("so_propria") }),
    )
    .await;
    let r = put_regras(&a, "n3-feliz", "so_propria", Some(&d.id)).await;
    assert_eq!(r.status, 200, "{}", txt(&r));
    let (regra, did, dhash) = regra_gravada(&a).await.expect("regra gravada");
    assert_eq!(regra, "so_propria");
    assert_eq!(did, d.id, "desafio_n3_id vem da ProvaUsada");
    assert_eq!(
        dhash, d.acao_hash_sha256,
        "desafio_n3_hash vem da ProvaUsada"
    );
}

#[tokio::test]
async fn nivel3_sem_desafio_diz_qual_prova_pedir() {
    let a = subir().await;
    let r = put_regras(&a, "n3-sem", "so_propria", None).await;
    assert_eq!(r.status, 403, "{}", txt(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    assert_eq!(r.json()["erro"]["detalhes"]["acao"], "agente_conta.regras");
    assert_eq!(r.json()["erro"]["detalhes"]["tipo"], "admin_nivel3");
    assert!(regra_gravada(&a).await.is_none());
    assert_eq!(
        recusas_auditadas(&a, "adm", "auth.nivel3_obrigatorio").await,
        1
    );
}

#[tokio::test]
async fn nivel3_prova_de_outra_acao_e_recusada() {
    let a = subir().await;
    // Mesmo `alvo`, outro código de ação.
    let d = provar(
        &a,
        TOK_ADM,
        "adm",
        TipoDesafioConfirmacao::AdminNivel3,
        "agente_conta.acessos",
        &json!({ "regras": regras("so_propria") }),
    )
    .await;
    let r = put_regras(&a, "n3-outra-acao", "so_propria", Some(&d.id)).await;
    assert_eq!(r.status, 403, "{}", txt(&r));
    assert_eq!(r.codigo(), "auth.desafio_acao_divergente");
    assert!(regra_gravada(&a).await.is_none());
    assert_eq!(
        recusas_auditadas(&a, "adm", "auth.desafio_acao_divergente").await,
        1
    );
}

#[tokio::test]
async fn nivel3_prova_com_outro_alvo_e_recusada() {
    let a = subir().await;
    // Confirmou `so_propria`; o pedido traz `sempre_time`.
    let d = provar(
        &a,
        TOK_ADM,
        "adm",
        TipoDesafioConfirmacao::AdminNivel3,
        "agente_conta.regras",
        &json!({ "regras": regras("so_propria") }),
    )
    .await;
    let r = put_regras(&a, "n3-outro-alvo", "sempre_time", Some(&d.id)).await;
    assert_eq!(r.status, 403, "{}", txt(&r));
    assert_eq!(r.codigo(), "auth.desafio_acao_divergente");
    assert!(regra_gravada(&a).await.is_none());
}

#[tokio::test]
async fn nivel3_prova_titular_nao_vale_por_nivel3() {
    let a = subir().await;
    let d = provar(
        &a,
        TOK_ADM,
        "adm",
        TipoDesafioConfirmacao::TitularReauth,
        "agente_conta.regras",
        &json!({ "regras": regras("so_propria") }),
    )
    .await;
    let r = put_regras(&a, "n3-tipo", "so_propria", Some(&d.id)).await;
    assert_eq!(r.status, 403, "{}", txt(&r));
    assert_eq!(r.codigo(), "auth.dominio_desafio_invalido");
}

#[tokio::test]
async fn nivel3_reuso_da_prova_e_recusado() {
    let a = subir().await;
    let alvo = json!({ "regras": regras("so_propria") });
    let d = provar(
        &a,
        TOK_ADM,
        "adm",
        TipoDesafioConfirmacao::AdminNivel3,
        "agente_conta.regras",
        &alvo,
    )
    .await;
    let r = put_regras(&a, "n3-reuso-1", "so_propria", Some(&d.id)).await;
    assert_eq!(r.status, 200, "{}", txt(&r));
    // Outra chave (pedido novo): a prova já foi queimada.
    let r = put_regras(&a, "n3-reuso-2", "so_propria", Some(&d.id)).await;
    assert_eq!(r.status, 403, "{}", txt(&r));
    assert_eq!(r.codigo(), "auth.desafio_expirado");
}

#[tokio::test]
async fn nivel3_repeticao_com_a_mesma_chave_devolve_a_guardada_sem_prova_nova() {
    let a = subir().await;
    let d = provar(
        &a,
        TOK_ADM,
        "adm",
        TipoDesafioConfirmacao::AdminNivel3,
        "agente_conta.regras",
        &json!({ "regras": regras("so_propria") }),
    )
    .await;
    let r1 = put_regras(&a, "n3-repete", "so_propria", Some(&d.id)).await;
    assert_eq!(r1.status, 200, "{}", txt(&r1));
    // Mesma chave e mesmo corpo: a prova (já queimada) não é conferida de novo.
    let r2 = put_regras(&a, "n3-repete", "so_propria", Some(&d.id)).await;
    assert_eq!(r2.status, 200, "{}", txt(&r2));
    assert_eq!(r2.json()["repetida"], true);
    assert_eq!(r2.json()["regras"], r1.json()["regras"]);
    // Nenhuma recusa de prova registrada no replay.
    assert_eq!(
        recusas_auditadas(&a, "adm", "auth.desafio_expirado").await,
        0
    );
}

// ------------------------------------------------------------ titular

#[tokio::test]
async fn titular_feliz_remove_conta_pessoal() {
    let a = subir().await;
    let (cid, etag) = conta_pessoal_bob(&a).await;
    let d = provar(
        &a,
        TOK_BOB,
        "bob",
        TipoDesafioConfirmacao::TitularReauth,
        "agente_conta.remover",
        &json!({ "conta_id": cid }),
    )
    .await;
    let r = delete_conta(&a, "tit-feliz", &cid, &etag, &d.id).await;
    assert_eq!(r.status, 202, "{}", txt(&r));
    assert_eq!(r.json()["conta_id"], cid.as_str());
}

#[tokio::test]
async fn titular_recusa_barata_antes_da_prova_nao_a_queima() {
    let a = subir().await;
    let (cid, etag) = conta_pessoal_bob(&a).await;
    let d = provar(
        &a,
        TOK_BOB,
        "bob",
        TipoDesafioConfirmacao::TitularReauth,
        "agente_conta.remover",
        &json!({ "conta_id": cid }),
    )
    .await;
    // `etag_base` velho: `409` antes da prova.
    let r = delete_conta(&a, "tit-etag-1", &cid, "et_velho", &d.id).await;
    assert_eq!(r.status, 409, "{}", txt(&r));
    assert_eq!(r.codigo(), "conta.etag_divergente");
    // A mesma prova segue valendo.
    let r = delete_conta(&a, "tit-etag-2", &cid, &etag, &d.id).await;
    assert_eq!(r.status, 202, "{}", txt(&r));
}

#[tokio::test]
async fn titular_prova_de_outra_conta_e_recusada() {
    let a = subir().await;
    let (cid, etag) = conta_pessoal_bob(&a).await;
    let (outra, _) = conta_pessoal_bob(&a).await;
    let d = provar(
        &a,
        TOK_BOB,
        "bob",
        TipoDesafioConfirmacao::TitularReauth,
        "agente_conta.remover",
        &json!({ "conta_id": outra }),
    )
    .await;
    let r = delete_conta(&a, "tit-outro-alvo", &cid, &etag, &d.id).await;
    assert_eq!(r.status, 403, "{}", txt(&r));
    assert_eq!(r.codigo(), "auth.desafio_acao_divergente");
    assert_eq!(
        recusas_auditadas(&a, "bob", "auth.desafio_acao_divergente").await,
        1
    );
}
