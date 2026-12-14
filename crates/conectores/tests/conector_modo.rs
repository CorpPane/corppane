//! Modo do conector (migração 086): gravar a regra, teto de 8 no modo direto e a lista de
//! ferramentas diretas da conversa pela precedência conversa > área > conector.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use nucleo_conectores::conectores::{
    ConversaConector, EntradaDefinirUso, EntradaModoConector, EntradaSalvarConector, ModoConector,
    NivelModo, PessoaConector, ServicoConectores,
};
use nucleo_conectores::mcp_cliente::{ClienteMcp, OpcoesClienteMcp};
use nucleo_fundacao::cofre::Cofre;
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use serde_json::{Map, json};

const T0: i64 = 1_800_000_000_000;

fn modo(nivel: &str, alvo: Option<&str>, modo: Option<&str>, f: &[&str]) -> EntradaModoConector {
    serde_json::from_value(json!({
        "nivel": nivel,
        "alvo": alvo,
        "modo": modo,
        "ferramentas": f,
    }))
    .unwrap()
}

#[tokio::test]
async fn modo_direto_por_nivel_e_teto_de_oito() {
    let tmp = tempfile::tempdir().unwrap();
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos"))
        .await
        .unwrap();
    let n = conj.nucleo.pool.clone();
    let svc = ServicoConectores::novo(
        n.clone(),
        conj.eventos.pool.clone(),
        None,
        Arc::new(Cofre::novo(
            "chave-mestra-de-teste-do-modo-do-conector-com-32-ou-mais",
        )),
        Arc::new(ClienteMcp::novo(OpcoesClienteMcp::default())),
        Vec::new(),
        None,
        None,
    );
    let adm = PessoaConector {
        email: "adm@exemplo.invalid".into(),
        nome: "Adm".into(),
        via: "tela".into(),
    };
    let salvo = svc
        .salvar(
            &adm,
            &EntradaSalvarConector {
                slug: "docs".into(),
                nome: "Docs".into(),
                url: "https://docs.exemplo.com/mcp".into(),
                ..EntradaSalvarConector::default()
            },
            T0,
        )
        .await
        .unwrap();
    // Dez ferramentas conhecidas e o conector ligado (como depois de um teste bem-sucedido).
    let ferramentas: Vec<_> = (1..=10)
        .map(|i| {
            json!({
                "nome": format!("f{i}"),
                "descricao": format!("Ferramenta {i}"),
                "leitura": i % 2 == 1,
                "destrutiva": false,
                "esquema": { "type": "object", "properties": { "q": { "type": "string" } } },
            })
        })
        .collect();
    sqlx::query("UPDATE conectores SET ferramentas = ?1, estado = 'ok' WHERE id = ?2")
        .bind(serde_json::to_string(&ferramentas).unwrap())
        .bind(salvo.id)
        .execute(&n)
        .await
        .unwrap();
    svc.definir_uso(
        &adm,
        salvo.id,
        &EntradaDefinirUso {
            funcionario_id: 0,
            nivel: "aprovar".into(),
            // Lista vazia não libera nada desde os Plugins (097); `*` libera todas.
            permitidas: vec!["*".into()],
        },
        T0,
    )
    .await
    .unwrap();
    let conv_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, estado, orquestrada, area_trabalho, \
         criado_em, atualizado_em) VALUES (?1, 'claude', 's-1', 'c', 'ativa', 0, 'trabalho', 1, 1) \
         RETURNING id",
    )
    .bind(&adm.email)
    .fetch_one(&n)
    .await
    .unwrap();
    let conv = ConversaConector {
        id: conv_id,
        email: adm.email.clone(),
        funcionario_id: Some(0),
        agente: "claude".into(),
        sessao: Some("s-1".into()),
        cwd: "/srv".into(),
    };
    let nomes = |v: Vec<nucleo_conectores::conectores::FerramentaDireta>| {
        v.into_iter().map(|f| f.nome).collect::<Vec<_>>()
    };

    // Padrão: modo código, nada direto.
    assert!(svc.ferramentas_diretas(&conv).await.unwrap().is_empty());

    // Nove é recusado; ferramenta que o conector não tem também.
    let nove: Vec<String> = (1..=9).map(|i| format!("f{i}")).collect();
    let nove_ref: Vec<&str> = nove.iter().map(String::as_str).collect();
    let e = svc
        .definir_modo(
            &adm,
            salvo.id,
            &modo("conector", None, Some("direto"), &nove_ref),
            T0,
        )
        .await
        .unwrap_err();
    assert_eq!(e.status, 422);
    let e = svc
        .definir_modo(
            &adm,
            salvo.id,
            &modo("conector", None, Some("direto"), &["nada"]),
            T0,
        )
        .await
        .unwrap_err();
    assert_eq!(e.status, 400);

    // Direto no conector: duas ferramentas no tools/list.
    let regras = svc
        .definir_modo(
            &adm,
            salvo.id,
            &modo("conector", None, Some("direto"), &["f1", "f2"]),
            T0,
        )
        .await
        .unwrap();
    assert_eq!(regras.len(), 1);
    assert_eq!(regras[0].nivel, NivelModo::Conector);
    assert_eq!(regras[0].modo, ModoConector::Direto);
    let diretas = svc.ferramentas_diretas(&conv).await.unwrap();
    assert_eq!(diretas[0].descricao, "[docs] Ferramenta 1");
    assert!(diretas[0].leitura && !diretas[1].leitura);
    assert_eq!(diretas[0].esquema["properties"]["q"]["type"], "string");
    assert_eq!(nomes(diretas), vec!["c_docs_f1", "c_docs_f2"]);

    // Área da conversa volta a código; a conversa liga direto com outra escolha.
    svc.definir_modo(
        &adm,
        salvo.id,
        &modo("area", Some("trabalho"), Some("codigo"), &[]),
        T0,
    )
    .await
    .unwrap();
    assert!(svc.ferramentas_diretas(&conv).await.unwrap().is_empty());
    let conv_txt = conv_id.to_string();
    svc.definir_modo(
        &adm,
        salvo.id,
        &modo("conversa", Some(&conv_txt), Some("direto"), &["f3"]),
        T0,
    )
    .await
    .unwrap();
    assert_eq!(
        nomes(svc.ferramentas_diretas(&conv).await.unwrap()),
        vec!["c_docs_f3"]
    );

    // Tirar a regra da conversa: vale a da área (código).
    let regras = svc
        .definir_modo(
            &adm,
            salvo.id,
            &modo("conversa", Some(&conv_txt), None, &[]),
            T0,
        )
        .await
        .unwrap();
    assert_eq!(regras.len(), 2);
    assert!(svc.ferramentas_diretas(&conv).await.unwrap().is_empty());

    // Vínculo que não permite a ferramenta tira ela do direto.
    svc.definir_modo(
        &adm,
        salvo.id,
        &modo("area", Some("trabalho"), None, &[]),
        T0,
    )
    .await
    .unwrap();
    svc.definir_uso(
        &adm,
        salvo.id,
        &EntradaDefinirUso {
            funcionario_id: 0,
            nivel: "aprovar".into(),
            permitidas: vec!["f2".into()],
        },
        T0,
    )
    .await
    .unwrap();
    assert_eq!(
        nomes(svc.ferramentas_diretas(&conv).await.unwrap()),
        vec!["c_docs_f2"]
    );

    // No nível leitura, ferramenta que muda coisa (f2) seria sempre barrada: some do direto.
    svc.definir_uso(
        &adm,
        salvo.id,
        &EntradaDefinirUso {
            funcionario_id: 0,
            nivel: "leitura".into(),
            permitidas: vec!["f2".into()],
        },
        T0,
    )
    .await
    .unwrap();
    assert!(svc.ferramentas_diretas(&conv).await.unwrap().is_empty());

    // Nome que a conversa não anuncia: 404, sem chamar nada.
    let e = svc
        .usar_direta(&adm, &conv, "c_docs_f1", Map::new(), T0)
        .await
        .unwrap_err();
    assert_eq!(e.status, 404);

    // Alvo errado para o nível.
    for (nivel, alvo) in [
        ("conector", Some("x")),
        ("area", None),
        ("conversa", Some("abc")),
    ] {
        let e = svc
            .definir_modo(&adm, salvo.id, &modo(nivel, alvo, Some("codigo"), &[]), T0)
            .await
            .unwrap_err();
        assert_eq!(e.status, 400, "{nivel} {alvo:?}");
    }
}
