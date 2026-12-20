//! CADERNO-13 · S2-WIRE (`C13-29`, TC13-25 parte MCP): as 6 ferramentas de servidores SSH só
//! aparecem e só despacham com a porta `servidores` ligada; campos de identidade forjados no
//! payload são recusados antes de chegar à porta.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use nucleo_fundacao::Recusa;
use nucleo_mcp::mcp::{
    ConfigMcp, ContextoChamadaMcp, FERRAMENTAS_SERVIDORES, FutMcp, PortaFerramentaMcp, ServicosMcp,
    ServidorMcp, catalogo_26_ferramentas, catalogo_ferramentas_servidores,
};
use serde_json::{Value, json};

struct PortaServidoresFalsa {
    chamadas: Arc<AtomicUsize>,
    ultima: Arc<Mutex<Option<(String, Value, String)>>>,
}

impl PortaFerramentaMcp for PortaServidoresFalsa {
    fn chamar<'a>(
        &'a self,
        nome_canonico: &'a str,
        ctx: &'a ContextoChamadaMcp,
        args: Value,
    ) -> FutMcp<'a, Result<String, Recusa>> {
        Box::pin(async move {
            self.chamadas.fetch_add(1, Ordering::SeqCst);
            *self.ultima.lock().unwrap() =
                Some((nome_canonico.to_owned(), args, ctx.email.clone()));
            Ok("{\"ok\":true}".to_owned())
        })
    }
}

fn ctx() -> ContextoChamadaMcp {
    ContextoChamadaMcp {
        email: "ana@exemplo.com".to_owned(),
        nome: "Ana".to_owned(),
        usuario: "ana".to_owned(),
        conversa_id: 10,
        funcionario_id: 2,
        externo: None,
        ferramentas_permitidas: None,
    }
}

fn cfg() -> ConfigMcp {
    ConfigMcp {
        prefixo_ferramenta: "orq_".to_owned(),
        exigir_validador_conversa: false,
        ..ConfigMcp::default()
    }
}

/// A última chamada que a porta falsa recebeu.
type UltimaChamada = Arc<Mutex<Option<(String, Value, String)>>>;

fn servidor(com_porta: bool) -> (ServidorMcp, Arc<AtomicUsize>, UltimaChamada) {
    let chamadas = Arc::new(AtomicUsize::new(0));
    let ultima = Arc::new(Mutex::new(None));
    let porta: Option<Arc<dyn PortaFerramentaMcp>> = com_porta.then(|| {
        Arc::new(PortaServidoresFalsa {
            chamadas: Arc::clone(&chamadas),
            ultima: Arc::clone(&ultima),
        }) as Arc<dyn PortaFerramentaMcp>
    });
    (
        ServidorMcp::novo(
            cfg(),
            ServicosMcp {
                servidores: porta,
                ..Default::default()
            },
        ),
        chamadas,
        ultima,
    )
}

async fn chamar(srv: &ServidorMcp, nome: &str, args: Value) -> Value {
    srv.atender(
        &ctx(),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": nome, "arguments": args }
        }),
    )
    .await
    .corpo
    .unwrap()["result"]
        .clone()
}

#[test]
fn catalogo_de_servidores_tem_6_nomes_unicos_fora_das_26() {
    let cat = catalogo_ferramentas_servidores("orq_");
    assert_eq!(cat.len(), 7);
    let nomes: Vec<&str> = cat.iter().map(|f| f.name.as_str()).collect();
    for n in FERRAMENTAS_SERVIDORES {
        assert!(nomes.contains(&format!("orq_{n}").as_str()), "{n}");
    }
    let base: Vec<String> = catalogo_26_ferramentas("orq_")
        .into_iter()
        .map(|f| f.name)
        .collect();
    for n in &nomes {
        assert!(!base.iter().any(|b| b == n), "{n} colide com as 26");
    }
    for f in &cat {
        assert_eq!(f.input_schema["type"], "object");
        assert_eq!(f.input_schema["additionalProperties"], false);
    }
    let ro: Vec<&str> = cat
        .iter()
        .filter(|f| f.annotations.read_only_hint)
        .map(|f| f.name.as_str())
        .collect();
    assert_eq!(ro, ["orq_servidores_listar", "orq_servidor_sondar"]);
    // Nits da R1: o esquema anuncia só o que o serviço aceita.
    let por_nome = |n: &str| {
        cat.iter()
            .find(|f| f.name == n)
            .unwrap()
            .input_schema
            .clone()
    };
    assert_eq!(
        por_nome("orq_servidor_arquivos")["properties"]["acao"]["enum"],
        json!(["listar", "stat", "ler", "escrever"])
    );
    let ttl = &por_nome("orq_servidor_tunel")["properties"]["ttl_s"];
    assert_eq!(
        (ttl["minimum"].clone(), ttl["maximum"].clone()),
        (json!(60), json!(3600))
    );
    let ger = cat
        .iter()
        .find(|f| f.name == "orq_servidor_gerenciar")
        .unwrap();
    assert!(!ger.annotations.read_only_hint);
    assert!(ger.annotations.destructive_hint);
}

#[tokio::test]
async fn sem_porta_nao_lista_nem_despacha() {
    let (srv, _, _) = servidor(false);
    assert_eq!(srv.ferramentas().len(), 26);
    let r = chamar(&srv, "orq_servidores_listar", json!({})).await;
    assert_eq!(r["isError"], true);
}

#[tokio::test]
async fn com_porta_lista_33_e_despacha_sem_prefixo() {
    let (srv, chamadas, ultima) = servidor(true);
    assert_eq!(srv.ferramentas().len(), 33);
    let r = chamar(
        &srv,
        "orq_servidor_executar",
        json!({ "servidor": "web-1", "comando": "uptime" }),
    )
    .await;
    assert_ne!(r["isError"], true, "{r}");
    assert_eq!(chamadas.load(Ordering::SeqCst), 1);
    let (nome, args, email) = ultima.lock().unwrap().clone().unwrap();
    assert_eq!(nome, "servidor_executar");
    assert_eq!(args["comando"], "uptime");
    assert_eq!(email, "ana@exemplo.com");
}

#[tokio::test]
async fn tc13_25_identidade_forjada_no_payload_e_recusada_sem_executar() {
    let (srv, chamadas, _) = servidor(true);
    for forjado in [
        json!({ "servidor": "web-1", "comando": "id", "como_pessoa": true }),
        json!({ "servidor": "web-1", "comando": "id", "email": "admin@exemplo.invalid" }),
        json!({ "servidor": "web-1", "comando": "id", "via": "tela" }),
        json!({ "servidor": "web-1", "comando": "id", "funcionario_id": 1 }),
        json!({ "servidor": "web-1", "comando": "id", "opcoes": { "tela_com_login": true } }),
    ] {
        let r = chamar(&srv, "orq_servidor_executar", forjado.clone()).await;
        assert_eq!(r["isError"], true, "{forjado} → {r}");
    }
    assert_eq!(chamadas.load(Ordering::SeqCst), 0, "nada chegou à porta");
}
