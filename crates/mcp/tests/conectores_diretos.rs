//! Conector no modo direto (migração 086): o `tools/list` da conversa ganha as ferramentas
//! `c_<slug>_<ferramenta>` que a porta devolve, só para quem é dono da conversa, nos dois
//! catálogos; o `tools/call` desse nome vai à porta.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use nucleo_fundacao::Recusa;
use nucleo_mcp::mcp::{
    AnotacoesFerramenta, CatalogoMcp, ConfigMcp, ContextoChamadaMcp, DefinicaoFerramentaMcp,
    FutMcp, PortaConectoresDiretosMcp, ServicosMcp, ServidorMcp, ValidadorConversaMcp,
};
use serde_json::{Value, json};

struct PortaFalsa {
    chamadas: Mutex<Vec<(String, Value)>>,
}

impl PortaConectoresDiretosMcp for PortaFalsa {
    fn listar<'a>(
        &'a self,
        ctx: &'a ContextoChamadaMcp,
    ) -> FutMcp<'a, Result<Vec<DefinicaoFerramentaMcp>, Recusa>> {
        Box::pin(async move {
            if ctx.conversa_id != 10 {
                return Ok(Vec::new());
            }
            Ok(vec![
                DefinicaoFerramentaMcp {
                    name: "c_docs_buscar".to_owned(),
                    description: "[docs] Busca".to_owned(),
                    input_schema: json!({ "type": "object" }),
                    annotations: AnotacoesFerramenta {
                        read_only_hint: true,
                        destructive_hint: false,
                        idempotent_hint: true,
                    },
                },
                // Nome fora do prefixo nunca entra no catálogo.
                DefinicaoFerramentaMcp {
                    name: "orq_codigo".to_owned(),
                    description: "intrusa".to_owned(),
                    input_schema: json!({ "type": "object" }),
                    annotations: AnotacoesFerramenta {
                        read_only_hint: true,
                        destructive_hint: false,
                        idempotent_hint: true,
                    },
                },
            ])
        })
    }

    fn chamar<'a>(
        &'a self,
        _ctx: &'a ContextoChamadaMcp,
        nome: &'a str,
        args: Value,
    ) -> FutMcp<'a, Result<String, Recusa>> {
        Box::pin(async move {
            self.chamadas.lock().unwrap().push((nome.to_owned(), args));
            Ok("feito".to_owned())
        })
    }
}

/// Só a Ana é dona da conversa 10.
struct SoAna;
impl ValidadorConversaMcp for SoAna {
    fn validar_posse<'a>(
        &'a self,
        email: &'a str,
        conversa_id: i64,
    ) -> FutMcp<'a, Result<(), Recusa>> {
        Box::pin(async move {
            if email == "ana@exemplo.invalid" && conversa_id == 10 {
                Ok(())
            } else {
                Err(Recusa::nao_encontrado("Conversa não encontrada."))
            }
        })
    }
}

fn ctx(email: &str) -> ContextoChamadaMcp {
    ContextoChamadaMcp {
        email: email.to_owned(),
        nome: "X".to_owned(),
        usuario: "x".to_owned(),
        conversa_id: 10,
        funcionario_id: 2,
        externo: None,
        ferramentas_permitidas: None,
    }
}

fn servidor(catalogo: CatalogoMcp) -> (ServidorMcp, Arc<PortaFalsa>) {
    let porta = Arc::new(PortaFalsa {
        chamadas: Mutex::new(Vec::new()),
    });
    let srv = ServidorMcp::novo(
        ConfigMcp {
            prefixo_ferramenta: "orq_".to_owned(),
            exigir_validador_conversa: true,
            catalogo,
            ..ConfigMcp::default()
        },
        ServicosMcp {
            validador_conversa: Some(Arc::new(SoAna)),
            conectores_diretos: Some(Arc::clone(&porta) as Arc<dyn PortaConectoresDiretosMcp>),
            ..Default::default()
        },
    );
    (srv, porta)
}

async fn nomes(srv: &ServidorMcp, email: &str) -> Vec<String> {
    let r = srv
        .atender(
            &ctx(email),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
        )
        .await;
    r.corpo.unwrap()["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn direto_aparece_so_para_a_dona_nos_dois_catalogos() {
    for catalogo in [CatalogoMcp::Completo, CatalogoMcp::Indice] {
        let (srv, _) = servidor(catalogo);
        let base = srv.ferramentas().len();
        let ana = nomes(&srv, "ana@exemplo.invalid").await;
        assert!(ana.contains(&"c_docs_buscar".to_owned()), "{ana:?}");
        assert_eq!(ana.len(), base + 1, "só a direta com prefixo entra");
        assert_eq!(ana.iter().filter(|n| *n == "orq_codigo").count(), 1);

        let bia = nomes(&srv, "bia@exemplo.invalid").await;
        assert!(!bia.iter().any(|n| n.starts_with("c_")), "{bia:?}");
        assert_eq!(bia.len(), base);
    }
}

#[tokio::test]
async fn chamada_direta_vai_a_porta_com_posse_conferida() {
    let (srv, porta) = servidor(CatalogoMcp::Indice);
    let pedido = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                         "params": { "name": "c_docs_buscar", "arguments": { "q": "x" } } });
    let r = srv
        .atender(&ctx("ana@exemplo.invalid"), pedido.clone())
        .await;
    let res = r.corpo.unwrap()["result"].clone();
    assert_ne!(res["isError"], json!(true), "{res}");
    assert_eq!(res["content"][0]["text"], "feito");
    assert_eq!(
        porta.chamadas.lock().unwrap().clone(),
        vec![("c_docs_buscar".to_owned(), json!({ "q": "x" }))]
    );

    // Outra pessoa: barrada antes da porta.
    let r = srv.atender(&ctx("bia@exemplo.invalid"), pedido).await;
    let res = r.corpo.unwrap()["result"].clone();
    assert_eq!(res["isError"], json!(true));
    assert_eq!(porta.chamadas.lock().unwrap().len(), 1);
}
