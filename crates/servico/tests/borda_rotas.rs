//! Interface de borda (`crates/servico/src/borda.rs`, migração `101`): leitura só de
//! administrador, gravação do tipo e do alvo com `versao_base`, e o registro do que um plano fez
//! na Cloudflare (sem chamar a Cloudflare: os passos entram direto em `registrar_feitos`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::{Resp, TOK_ADM, TOK_ANA, acao, bearer, origem, pedir, subir};
use serde_json::{Value, json};
use servico::borda::{listar_mudancas, marcar_desfazer, passo_de_desfazer, registrar_feitos};
use servico::borda_cloudflare::Feito;

async fn ler(porta: u16, tok: &str) -> Resp {
    pedir(
        porta,
        "GET",
        "/api/v1/rede/borda",
        &[origem(), bearer(tok)],
        None,
    )
    .await
}

async fn gravar(porta: u16, corpo: &Value) -> Resp {
    pedir(
        porta,
        "PUT",
        "/api/v1/config/rede/borda",
        &[
            origem(),
            bearer(TOK_ADM),
            acao(),
            ("Content-Type", "application/json".to_owned()),
        ],
        Some(&corpo.to_string()),
    )
    .await
}

fn codigos(v: &Value) -> Vec<String> {
    v["diagnostico"]["itens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["codigo"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn leitura_so_de_administrador_e_instalacao_nova_sem_borda() {
    let a = subir().await;
    let r = ler(a.porta, TOK_ANA).await;
    assert_eq!(r.status, 403, "{:?}", r.json());

    let r = ler(a.porta, TOK_ADM).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let v = r.json();
    assert_eq!(v["config"]["tipo"], "nenhuma");
    assert_eq!(v["config"]["versao"], 0);
    assert_eq!(v["tipos"].as_array().unwrap().len(), 5);
    assert_eq!(v["token_api"], false);
    assert_eq!(v["mudancas"], json!([]));
    assert!(!v["plano"].as_array().unwrap().is_empty());
    // O coletor não roda nos testes: ainda não houve auditoria.
    assert!(codigos(&v).contains(&"exposicao_nao_verificada".to_owned()));
}

#[tokio::test]
async fn gravar_tipo_e_alvo_com_versao_base() {
    let a = subir().await;

    // Sem o cabeçalho de ação, recusa antes de gravar.
    let r = pedir(
        a.porta,
        "PUT",
        "/api/v1/config/rede/borda",
        &[origem(), bearer(TOK_ADM)],
        Some(r#"{"tipo":"tailscale","versao_base":0}"#),
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());

    let corpo = json!({
        "tipo": "cloudflare_tunel",
        "host": "Portal.Exemplo.com",
        "nome_tunel": "portal",
        "origem": "unix:/run/orq/proxy.sock",
        "versao_base": 0,
    });
    let r = gravar(a.porta, &corpo).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let v = r.json();
    assert_eq!(v["config"]["tipo"], "cloudflare_tunel");
    assert_eq!(v["config"]["host"], "portal.exemplo.com");
    assert_eq!(v["config"]["versao"], 1);
    assert_eq!(v["config"]["atualizado_por"], "adm");
    assert_eq!(v["aplicacao"]["aplicado"], true);
    let cs = codigos(&v);
    assert!(cs.contains(&"modo_orientar".to_owned()), "{cs:?}");
    assert!(!cs.contains(&"alvo_incompleto".to_owned()), "{cs:?}");
    assert!(
        v["plano"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["pela_api"] == false)
    );

    // Mesma versao_base de novo: outra pessoa já gravou.
    let r = gravar(a.porta, &corpo).await;
    assert_eq!(r.status, 409, "{:?}", r.json());
    assert_eq!(r.codigo(), "borda.versao_divergente");
    assert_eq!(r.json()["erro"]["detalhes"]["versao_atual"], 1);

    // Fora do formato: nada gravado.
    let r = gravar(
        a.porta,
        &json!({ "tipo": "cloudflare_tunel", "conta": "123", "versao_base": 1 }),
    )
    .await;
    assert_eq!(r.status, 400, "{:?}", r.json());
    assert_eq!(r.codigo(), "borda.entrada_invalida");

    // Fora da Cloudflare, o alvo é apagado.
    let r = gravar(
        a.porta,
        &json!({ "tipo": "tailscale", "host": "portal.exemplo.com", "versao_base": 1 }),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.json()["config"]["host"], Value::Null);
    let r = ler(a.porta, TOK_ADM).await;
    assert_eq!(r.json()["config"]["tipo"], "tailscale");
    assert_eq!(r.json()["config"]["versao"], 2);
}

#[tokio::test]
async fn mudancas_de_um_plano_ficam_registradas_e_desfazem_uma_vez() {
    let a = subir().await;
    let pool = a.nucleo.c11.pool_nucleo();
    let conta = "0123456789abcdef0123456789abcdef";
    let feitos = vec![
        Feito {
            descricao: "Criar o túnel \"portal\".".to_owned(),
            desfazer: Some(("DELETE", format!("/accounts/{conta}/cfd_tunnel/t-1"))),
            criado: Some("t-1".to_owned()),
        },
        Feito {
            descricao: "Mandar portal.exemplo.com para o soquete pelo túnel.".to_owned(),
            desfazer: None,
            criado: None,
        },
    ];
    let ids = registrar_feitos(pool, "plano-teste-01", "adm", &feitos, 100)
        .await
        .unwrap();
    assert_eq!(ids.len(), 2);

    let r = ler(a.porta, TOK_ADM).await;
    let m = r.json()["mudancas"].as_array().unwrap().clone();
    assert_eq!(m.len(), 2);
    assert_eq!(m[0]["ordem"], 0);
    assert_eq!(m[0]["pode_desfazer"], true);
    assert_eq!(m[1]["pode_desfazer"], false);
    assert_eq!(m[0]["estado"], "aplicada");

    assert_eq!(
        passo_de_desfazer(pool, &ids[0]).await.unwrap(),
        Some(("DELETE", format!("/accounts/{conta}/cfd_tunnel/t-1")))
    );
    assert_eq!(passo_de_desfazer(pool, &ids[1]).await.unwrap(), None);

    // Falhou uma vez, deu certo depois; desfeita não volta.
    assert!(marcar_desfazer(pool, &ids[0], false, 150).await.unwrap());
    assert!(marcar_desfazer(pool, &ids[0], true, 200).await.unwrap());
    assert!(!marcar_desfazer(pool, &ids[0], true, 300).await.unwrap());
    assert_eq!(passo_de_desfazer(pool, &ids[0]).await.unwrap(), None);
    let l = listar_mudancas(pool, 10).await.unwrap();
    let primeira = l.iter().find(|x| x.id == ids[0]).unwrap();
    assert_eq!(
        (primeira.estado.as_str(), primeira.desfeita_em),
        ("desfeita", Some(200))
    );
}
