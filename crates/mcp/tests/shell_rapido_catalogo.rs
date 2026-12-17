//! Shell Rápido (F1+F2) — contrato MCP:
//! - Estritamente 3 ferramentas (`shell_executar`, `shell_lote`, `shell_sessao`) fora das 26 base.
//! - ZERO `anyOf` e ZERO `oneOf` em qualquer nível dos esquemas JSON.
//! - Só aparecem e só despacham quando `ServicosMcp::shell_rapido` está ligado.
//! - Mascaramento de segredos na saída e recusa de campos de identidade forjados.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use nucleo_fundacao::Recusa;
use nucleo_mcp::mcp::{
    ConfigMcp, ContextoChamadaMcp, FERRAMENTAS_SERVIDORES, FERRAMENTAS_SHELL_RAPIDO, FutMcp,
    PortaFerramentaMcp, ServicosMcp, ServidorMcp, catalogo_26_ferramentas,
    catalogo_ferramentas_shell_rapido,
};
use serde_json::{Value, json};

struct PortaShellFalsa {
    chamadas: Arc<AtomicUsize>,
    ultima: Arc<Mutex<Option<(String, Value, String)>>>,
    resposta: String,
}

impl PortaFerramentaMcp for PortaShellFalsa {
    fn chamar<'a>(
        &'a self,
        nome_canonico: &'a str,
        ctx: &'a ContextoChamadaMcp,
        args: Value,
    ) -> FutMcp<'a, Result<String, Recusa>> {
        let resp = self.resposta.clone();
        Box::pin(async move {
            self.chamadas.fetch_add(1, Ordering::SeqCst);
            *self.ultima.lock().unwrap() =
                Some((nome_canonico.to_owned(), args, ctx.email.clone()));
            Ok(resp)
        })
    }
}

fn ctx() -> ContextoChamadaMcp {
    ContextoChamadaMcp {
        email: "leo@exemplo.com".to_owned(),
        nome: "Leo".to_owned(),
        usuario: "leo".to_owned(),
        conversa_id: 42,
        funcionario_id: 1,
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

fn contem_chave_proibida(v: &Value, chave: &str) -> bool {
    match v {
        Value::Object(m) => {
            if m.contains_key(chave) {
                return true;
            }
            m.values().any(|sub| contem_chave_proibida(sub, chave))
        }
        Value::Array(a) => a.iter().any(|sub| contem_chave_proibida(sub, chave)),
        _ => false,
    }
}

#[test]
fn catalogo_shell_rapido_tem_3_ferramentas_zero_anyof_oneof_e_sem_colisao() {
    let cat = catalogo_ferramentas_shell_rapido("orq_");
    assert_eq!(cat.len(), 3);

    let nomes: Vec<&str> = cat.iter().map(|f| f.name.as_str()).collect();
    for n in FERRAMENTAS_SHELL_RAPIDO {
        assert!(nomes.contains(&format!("orq_{n}").as_str()), "faltou {n}");
    }

    let base: Vec<String> = catalogo_26_ferramentas("orq_")
        .into_iter()
        .map(|f| f.name)
        .collect();
    for n in &nomes {
        assert!(!base.iter().any(|b| b == n), "{n} colide com as 26");
        for s in FERRAMENTAS_SERVIDORES {
            assert_ne!(*n, format!("orq_{s}"));
        }
    }

    for f in &cat {
        assert_eq!(f.input_schema["type"], "object");
        assert_eq!(f.input_schema["additionalProperties"], false);
        assert!(
            !contem_chave_proibida(&f.input_schema, "anyOf"),
            "{} contém anyOf proibido",
            f.name
        );
        assert!(
            !contem_chave_proibida(&f.input_schema, "oneOf"),
            "{} contém oneOf proibido",
            f.name
        );
    }
}

#[tokio::test]
async fn shell_rapido_so_aparece_com_porta_ligada_e_mascara_segredos() {
    // Sem porta ligada: 26 ferramentas e recusa ao chamar
    let srv_sem = ServidorMcp::novo(cfg(), ServicosMcp::default());
    assert_eq!(srv_sem.ferramentas().len(), 26);
    let r_sem = srv_sem
        .atender(
            &ctx(),
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "orq_shell_executar", "arguments": { "cmd": "echo oi" } }
            }),
        )
        .await
        .corpo
        .unwrap();
    assert_eq!(r_sem["result"]["isError"], true);

    // Com porta ligada: 29 ferramentas, despacha e mascara segredos
    let chamadas = Arc::new(AtomicUsize::new(0));
    let ultima = Arc::new(Mutex::new(None));
    let srv_com = ServidorMcp::novo(
        cfg(),
        ServicosMcp {
            shell_rapido: Some(Arc::new(PortaShellFalsa {
                chamadas: Arc::clone(&chamadas),
                ultima: Arc::clone(&ultima),
                resposta: "token=sk-ant-api03-segredo_super_longo_1234567890 ok".to_owned(),
            })),
            ..Default::default()
        },
    );
    assert_eq!(srv_com.ferramentas().len(), 29);

    let r_com = srv_com
        .atender(
            &ctx(),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "orq_shell_executar", "arguments": { "cmd": "echo oi" } }
            }),
        )
        .await
        .corpo
        .unwrap();
    assert_ne!(r_com["result"]["isError"], true);
    let txt = r_com["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!txt.contains("segredo_super_longo_1234567890"));
    assert_eq!(chamadas.load(Ordering::SeqCst), 1);

    // Campo de identidade forjado bloqueado antes de chegar na porta
    let r_forjado = srv_com
        .atender(
            &ctx(),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "orq_shell_executar",
                    "arguments": { "cmd": "echo oi", "email": "vitima@exemplo.com" }
                }
            }),
        )
        .await
        .corpo
        .unwrap();
    assert_eq!(r_forjado["result"]["isError"], true);
    assert_eq!(chamadas.load(Ordering::SeqCst), 1);
}
