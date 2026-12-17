//! Catálogo `Indice` (modo código): o `tools/list` encolhe por configuração, sem mudar
//! ferramenta nenhuma; o que sai dele segue vivo pelo script (`chamar_ferramenta`) e o
//! `tools/call` direto recusa dizendo como chamar.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use nucleo_fundacao::Recusa;
use nucleo_mcp::mcp::{
    CODIGO_SO_NO_CODIGO, CatalogoMcp, ConfigMcp, ContextoChamadaMcp, FERRAMENTAS_SO_NO_CODIGO,
    FutMcp, PortaFerramentaMcp, ServicosMcp, ServidorMcp, catalogo_26_ferramentas,
};
use serde_json::{Value, json};

struct PortaContadora(Arc<AtomicUsize>);

impl PortaFerramentaMcp for PortaContadora {
    fn chamar<'a>(
        &'a self,
        _nome_canonico: &'a str,
        _ctx: &'a ContextoChamadaMcp,
        _args: Value,
    ) -> FutMcp<'a, Result<String, Recusa>> {
        Box::pin(async move {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok("{\"membros\":[]}".to_owned())
        })
    }
}

fn ctx() -> ContextoChamadaMcp {
    ContextoChamadaMcp {
        email: "ana@exemplo.invalid".to_owned(),
        nome: "Ana".to_owned(),
        usuario: "ana".to_owned(),
        conversa_id: 10,
        funcionario_id: 2,
        externo: None,
        ferramentas_permitidas: None,
    }
}

fn servidor(catalogo: CatalogoMcp) -> (ServidorMcp, Arc<AtomicUsize>) {
    let n = Arc::new(AtomicUsize::new(0));
    let srv = ServidorMcp::novo(
        ConfigMcp {
            prefixo_ferramenta: "orq_".to_owned(),
            exigir_validador_conversa: false,
            catalogo,
            ..ConfigMcp::default()
        },
        ServicosMcp {
            porta_generica: Some(Arc::new(PortaContadora(Arc::clone(&n)))),
            ..Default::default()
        },
    );
    (srv, n)
}

async fn listar(srv: &ServidorMcp) -> (Vec<String>, usize) {
    let r = srv
        .atender(
            &ctx(),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
        )
        .await;
    let corpo = r.corpo.unwrap();
    let tools = corpo["result"]["tools"].as_array().unwrap().clone();
    let bytes = serde_json::to_string(&tools).unwrap().len();
    (
        tools
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_owned())
            .collect(),
        bytes,
    )
}

async fn chamar(srv: &ServidorMcp, nome: &str) -> (bool, String) {
    let r = srv
        .atender(
            &ctx(),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": { "name": nome, "arguments": {} } }),
        )
        .await;
    let res = r.corpo.unwrap()["result"].clone();
    (
        res["isError"] == json!(true),
        res["content"][0]["text"].as_str().unwrap_or("").to_owned(),
    )
}

#[test]
fn texto_da_configuracao() {
    assert_eq!(CatalogoMcp::default(), CatalogoMcp::Completo);
    assert_eq!(CatalogoMcp::do_texto("indice"), Some(CatalogoMcp::Indice));
    assert_eq!(CatalogoMcp::do_texto(" Índice "), Some(CatalogoMcp::Indice));
    assert_eq!(
        CatalogoMcp::do_texto("completo"),
        Some(CatalogoMcp::Completo)
    );
    assert_eq!(CatalogoMcp::do_texto("tudo"), None);
}

#[test]
fn so_no_codigo_so_tem_nomes_do_catalogo() {
    let base: Vec<String> = catalogo_26_ferramentas("")
        .into_iter()
        .map(|f| f.name)
        .collect();
    for n in FERRAMENTAS_SO_NO_CODIGO {
        assert!(base.iter().any(|b| b == n), "{n} não existe no catálogo");
    }
    for fica in ["atualizar", "perguntar", "conectores", "codigo"] {
        assert!(!FERRAMENTAS_SO_NO_CODIGO.contains(&fica), "{fica}");
    }
}

#[tokio::test]
async fn completo_e_o_padrao_e_anuncia_as_26() {
    let (srv, n) = servidor(CatalogoMcp::Completo);
    let (nomes, _) = listar(&srv).await;
    assert_eq!(nomes.len(), 26);
    let (erro, texto) = chamar(&srv, "orq_equipe").await;
    assert!(!erro, "{texto}");
    assert_eq!(n.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn indice_encolhe_o_tools_list_sem_ferramenta_de_conector() {
    let (completo, _) = servidor(CatalogoMcp::Completo);
    let (indice, _) = servidor(CatalogoMcp::Indice);
    let (nomes_c, bytes_c) = listar(&completo).await;
    let (nomes_i, bytes_i) = listar(&indice).await;
    assert_eq!(nomes_i.len(), 26 - FERRAMENTAS_SO_NO_CODIGO.len());
    for fica in [
        "orq_atualizar",
        "orq_perguntar",
        "orq_conectores",
        "orq_codigo",
    ] {
        assert!(nomes_i.iter().any(|n| n == fica), "{fica} sumiu");
    }
    for n in FERRAMENTAS_SO_NO_CODIGO {
        assert!(
            !nomes_i.contains(&format!("orq_{n}")),
            "{n} ainda anunciada"
        );
    }
    // Nenhuma ferramenta de conector entra no `tools/list`, em nenhum catálogo: o que existe é
    // o conjunto fixo do Orquestrador.
    let fixas: Vec<String> = catalogo_26_ferramentas("orq_")
        .into_iter()
        .map(|f| f.name)
        .collect();
    assert!(nomes_c.iter().all(|n| fixas.contains(n)));
    assert!(nomes_i.iter().all(|n| fixas.contains(n)));
    assert!(
        bytes_i < bytes_c,
        "índice ({bytes_i} B) não encolheu ({bytes_c} B)"
    );
}

#[tokio::test]
async fn indice_recusa_o_atalho_e_o_script_ainda_alcanca() {
    let (srv, n) = servidor(CatalogoMcp::Indice);
    let (erro, texto) = chamar(&srv, "orq_equipe").await;
    assert!(erro, "{texto}");
    assert!(texto.contains(CODIGO_SO_NO_CODIGO), "{texto}");
    assert!(texto.contains("orq.equipe("), "{texto}");
    assert!(texto.contains("Nada foi feito"), "{texto}");
    assert_eq!(n.load(Ordering::SeqCst), 0, "atalho chegou ao domínio");

    let (erro, texto) = chamar(&srv, "orq_usar").await;
    assert!(
        erro && texto.contains("conectores.<slug>.<ferramenta>"),
        "{texto}"
    );

    // O caminho do modo código passa: mesmo despacho, mesma porta.
    let r = srv.chamar_ferramenta(&ctx(), "equipe", json!({})).await;
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(n.load(Ordering::SeqCst), 1);
}
