//! Testes do catálogo, validação e bloqueio externo da ferramenta MCP `orq_publicados`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use nucleo_fundacao::Recusa;
use nucleo_mcp::mcp::{
    ACOES_PUBLICADOS_MCP, CatalogoMcp, ConfigMcp, ContextoChamadaMcp, ContextoExternoMcp,
    EscopoMcpExterno, FERRAMENTAS_PUBLICADOS, FutMcp, PortaFerramentaMcp, ServicosMcp, ServidorMcp,
    catalogo_ferramentas_publicados, escopo_exigido_externo, ferramenta_permitida_externo,
};
use serde_json::{Value, json};

#[derive(Default)]
struct PortaGravadora {
    chamadas: Mutex<Vec<(String, Value)>>,
}

impl PortaFerramentaMcp for PortaGravadora {
    fn chamar<'a>(
        &'a self,
        nome_canonico: &'a str,
        _ctx: &'a ContextoChamadaMcp,
        args: Value,
    ) -> FutMcp<'a, Result<String, Recusa>> {
        let nome = nome_canonico.to_owned();
        Box::pin(async move {
            self.chamadas.lock().unwrap().push((nome, args));
            Ok(json!({ "ok": true }).to_string())
        })
    }
}

fn ctx_interno() -> ContextoChamadaMcp {
    ContextoChamadaMcp {
        email: "leo@exemplo.invalid".to_owned(),
        nome: "Leo".to_owned(),
        usuario: "leo".to_owned(),
        conversa_id: 106334,
        funcionario_id: 1,
        externo: None,
        ferramentas_permitidas: None,
    }
}

fn ctx_externo_todos_escopos() -> ContextoExternoMcp {
    ContextoExternoMcp {
        token_id: "cp_mcp_teste".to_owned(),
        nome_token: "teste-ext".to_owned(),
        escopos: vec![
            EscopoMcpExterno::Leitura,
            EscopoMcpExterno::Conversas,
            EscopoMcpExterno::Conhecimento,
            EscopoMcpExterno::Entregas,
            EscopoMcpExterno::Agenda,
            EscopoMcpExterno::Execucao,
        ],
        area_id: "trabalho".to_owned(),
    }
}

#[test]
fn esquema_e_bloqueio_externo_de_orq_publicados() {
    assert_eq!(FERRAMENTAS_PUBLICADOS, ["publicados"]);
    assert_eq!(ACOES_PUBLICADOS_MCP, ["listar", "apagar"]);

    let cat = catalogo_ferramentas_publicados("orq_");
    assert_eq!(cat.len(), 1);
    assert_eq!(cat[0].name, "orq_publicados");
    assert_eq!(cat[0].input_schema["additionalProperties"], false);
    assert_eq!(cat[0].input_schema["required"], json!(["acao"]));
    assert_eq!(
        cat[0].input_schema["properties"]["acao"]["enum"],
        json!(["listar", "apagar"])
    );

    let ext = ctx_externo_todos_escopos();
    assert!(!ferramenta_permitida_externo("publicados", &ext));
    assert_eq!(
        escopo_exigido_externo("publicados", &json!({ "acao": "listar" })),
        None
    );
    assert_eq!(
        escopo_exigido_externo("publicados", &json!({ "acao": "apagar", "slug": "demo" })),
        None
    );
}

#[tokio::test]
async fn validacao_de_argumentos_e_despacho_de_orq_publicados() {
    let porta = Arc::new(PortaGravadora::default());
    let srv = ServidorMcp::novo(
        ConfigMcp {
            prefixo_ferramenta: "orq_".to_owned(),
            exigir_validador_conversa: false,
            catalogo: CatalogoMcp::Completo,
            ..ConfigMcp::default()
        },
        ServicosMcp {
            publicados: Some(porta.clone()),
            ..ServicosMcp::default()
        },
    );

    let c = ctx_interno();

    // Ação inválida -> erro 400 antes da porta.
    let err = srv
        .chamar_ferramenta(&c, "publicados", json!({ "acao": "criar" }))
        .await
        .unwrap_err();
    assert_eq!(err.status, 400);

    // Apagar sem slug -> erro 400 antes da porta.
    let err = srv
        .chamar_ferramenta(&c, "publicados", json!({ "acao": "apagar" }))
        .await
        .unwrap_err();
    assert_eq!(err.status, 400);

    // Campo desconhecido -> erro 400 antes da porta.
    let err = srv
        .chamar_ferramenta(
            &c,
            "publicados",
            json!({ "acao": "listar", "forcar": true }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.status, 400);

    // Slug vazio ou >32 chars e area >64 chars -> erro 400 antes da porta.
    let err = srv
        .chamar_ferramenta(&c, "publicados", json!({ "acao": "listar", "slug": "" }))
        .await
        .unwrap_err();
    assert_eq!(err.status, 400);
    let err = srv
        .chamar_ferramenta(
            &c,
            "publicados",
            json!({ "acao": "listar", "slug": "a".repeat(33) }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.status, 400);
    let err = srv
        .chamar_ferramenta(
            &c,
            "publicados",
            json!({ "acao": "listar", "area": "a".repeat(65) }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.status, 400);
    assert!(porta.chamadas.lock().unwrap().is_empty());

    // Listar e apagar válidos passam para a porta.
    srv.chamar_ferramenta(&c, "publicados", json!({ "acao": "listar", "area": "trabalho" }))
        .await
        .unwrap();
    srv.chamar_ferramenta(&c, "publicados", json!({ "acao": "apagar", "slug": "demo-antes-depois" }))
        .await
        .unwrap();
    let chamadas = porta.chamadas.lock().unwrap();
    assert_eq!(chamadas.len(), 2);
    assert_eq!(chamadas[0].0, "publicados");
    assert_eq!(chamadas[1].1["slug"], "demo-antes-depois");

    // Token externo não enxerga nem consegue chamar orq_publicados.
    let mut c_ext = c.clone();
    c_ext.externo = Some(ctx_externo_todos_escopos());
    let tools_ext = srv.ferramentas_da_conversa(&c_ext).await;
    assert!(!tools_ext.iter().any(|t| t.name == "orq_publicados"));
    let err_ext = srv
        .chamar_ferramenta(&c_ext, "publicados", json!({ "acao": "apagar", "slug": "demo" }))
        .await
        .unwrap_err();
    assert_eq!(err_ext.status, 404);
}
