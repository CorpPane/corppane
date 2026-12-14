//! A marca de contaminação da conversa sobrevive a reinício (N17): um serviço novo sobre o mesmo
//! `eventos.db` acha no `registro` a leitura externa do script anterior e o `orq.servidor` recebe
//! `_contaminado_a4 = true`; outra conversa e leitura fora do prazo não.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use nucleo_codemode::codemode::TTL_CONTAMINACAO_CONVERSA_MS;
use nucleo_codemode::{
    ChamadaHostModulo, DespachanteCodeMode, EntradaCodigo, FuturoHost, ServicoCodeMode,
};
use nucleo_conectores::conectores::{ConversaConector, PessoaConector};
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use tempfile::TempDir;

struct HostTexto;
impl DespachanteCodeMode for HostTexto {
    fn chamar_modulo<'a>(
        &'a self,
        _p: &'a PessoaConector,
        _c: &'a ConversaConector,
        _chamada: ChamadaHostModulo,
    ) -> FuturoHost<'a> {
        Box::pin(async move { Ok(Value::String("texto de fora".to_owned())) })
    }
}

/// Guarda a marca que a ponte manda ao módulo de servidores.
struct Servidores(Arc<Mutex<Vec<bool>>>);
impl DespachanteCodeMode for Servidores {
    fn chamar_modulo<'a>(
        &'a self,
        _p: &'a PessoaConector,
        _c: &'a ConversaConector,
        chamada: ChamadaHostModulo,
    ) -> FuturoHost<'a> {
        Box::pin(async move {
            let m = chamada
                .args
                .get("_contaminado_a4")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            self.0.lock().unwrap().push(m);
            Ok(json!({ "servidores": [] }))
        })
    }
}

fn servico(pool: &SqlitePool, marcas: &Arc<Mutex<Vec<bool>>>) -> ServicoCodeMode {
    ServicoCodeMode::novo(None, Some(Arc::new(HostTexto)), Some(pool.clone()))
        .com_servidores(Arc::new(Servidores(Arc::clone(marcas))))
}

fn conversa(id: i64) -> ConversaConector {
    ConversaConector {
        id,
        email: "ana@exemplo.invalid".to_owned(),
        funcionario_id: None,
        agente: "claude".to_owned(),
        sessao: Some(format!("s-{id}")),
        cwd: "/srv".to_owned(),
    }
}

async fn rodar(s: &ServicoCodeMode, conv: i64, codigo: &str, agora: i64) {
    let ana = PessoaConector {
        email: "ana@exemplo.invalid".to_owned(),
        nome: "Ana".to_owned(),
        via: "chat".to_owned(),
    };
    s.executar_pelo_chat(
        &ana,
        &conversa(conv),
        &EntradaCodigo {
            codigo: codigo.to_owned(),
        },
        agora,
    )
    .await
    .expect("script roda");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn marca_sobrevive_a_um_servico_novo() {
    let dir = TempDir::new().unwrap();
    let conj = abrir_conjunto_bancos(dir.path()).await.unwrap();
    let pool = conj.eventos.pool.clone();
    let marcas = Arc::new(Mutex::new(Vec::new()));
    let t0 = 1_800_000_000_000i64;

    // Antes do reinício: a conversa 7 lê dado externo.
    let antes = servico(&pool, &marcas);
    rodar(&antes, 7, r#"return await orq.drive.ler("a.md");"#, t0).await;
    drop(antes);

    // Depois: serviço novo, mesmo banco.
    let depois = servico(&pool, &marcas);
    let listar = "return await orq.servidor.listar();";
    rodar(&depois, 7, listar, t0 + 1_000).await;
    rodar(&depois, 8, listar, t0 + 1_000).await;
    let outro = servico(&pool, &marcas);
    rodar(&outro, 7, listar, t0 + TTL_CONTAMINACAO_CONVERSA_MS + 1).await;
    assert_eq!(marcas.lock().unwrap().clone(), vec![true, false, false]);
}
