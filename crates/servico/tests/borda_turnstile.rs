//! Turnstile no login (`crates/servico/src/borda_turnstile.rs`).
//!
//! O `siteverify` é um servidor falso injetado no lugar do transporte (nunca a Cloudflare de
//! verdade) e a chave secreta vem de uma fonte fixa de teste.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use i2_comum::{Ambiente, Resp, SENHA, origem, pedir, subir_com};
use nucleo_navegadores::nuvem_provedores::{
    ClienteHttpNuvem, ErroProvedor, FutNuvem, RequisicaoHttpNuvem, RespostaHttpNuvem,
};
use serde_json::{Value, json};
use servico::borda_turnstile::{FonteSegredoTurnstile, ModoTurnstile, URL_SITEVERIFY};
use zeroize::Zeroizing;

const HOST: &str = "portal.exemplo.com";

struct Fonte;
impl FonteSegredoTurnstile for Fonte {
    fn segredo(&self) -> FutNuvem<'_, Result<Zeroizing<String>, String>> {
        Box::pin(async { Ok(Zeroizing::new("segredo-de-teste".to_owned())) })
    }
}

/// `siteverify` falso: `tok-bom` passa; o resto é recusado; `fora` responde 503.
struct SiteverifyFalso {
    fora: Mutex<bool>,
    pedidos: AtomicUsize,
}

impl ClienteHttpNuvem for SiteverifyFalso {
    fn enviar<'a>(
        &'a self,
        req: RequisicaoHttpNuvem,
    ) -> FutNuvem<'a, Result<RespostaHttpNuvem, ErroProvedor>> {
        Box::pin(async move {
            assert_eq!(req.url, URL_SITEVERIFY, "só o siteverify");
            self.pedidos.fetch_add(1, Ordering::SeqCst);
            if *self.fora.lock().unwrap() {
                return Ok(RespostaHttpNuvem {
                    status: 503,
                    corpo: String::new(),
                });
            }
            let corpo = req.corpo.unwrap_or_default();
            let v = if corpo.contains("response=tok-bom&") {
                json!({ "success": true, "hostname": HOST, "action": "entrar" })
            } else {
                json!({ "success": false, "error-codes": ["invalid-input-response"] })
            };
            Ok(RespostaHttpNuvem {
                status: 200,
                corpo: v.to_string(),
            })
        })
    }
}

async fn subir_turnstile(modo: ModoTurnstile) -> (Ambiente, Arc<SiteverifyFalso>) {
    let a = subir_com(|c| {
        c.cadernos.borda.turnstile.modo = modo;
        c.cadernos.borda.turnstile.chave_site = "0x4AAAAAAAteste".to_owned();
        c.cadernos.borda.turnstile.hostnames = vec![HOST.to_owned()];
    })
    .await;
    let f = Arc::new(SiteverifyFalso {
        fora: Mutex::new(false),
        pedidos: AtomicUsize::new(0),
    });
    assert!(a.srv.turnstile.injetar_transporte(f.clone()));
    a.srv.turnstile.injetar_fonte(Arc::new(Fonte));
    (a, f)
}

async fn entrar(a: &Ambiente, turnstile: Option<&str>) -> Resp {
    let mut corpo = json!({ "pessoa": "ana", "senha": SENHA });
    if let Some(t) = turnstile {
        corpo["turnstile"] = Value::from(t);
    }
    pedir(
        a.porta,
        "POST",
        "/api/v1/sessao-web/entrar",
        &[origem(), ("Content-Type", "application/json".to_owned())],
        Some(&corpo.to_string()),
    )
    .await
}

#[tokio::test]
async fn exigir_recusa_sem_desafio_ou_com_desafio_ruim_e_aceita_o_bom() {
    let (a, f) = subir_turnstile(ModoTurnstile::Exigir).await;
    let r = entrar(&a, None).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "borda.turnstile_recusado");
    assert_eq!(r.json()["erro"]["detalhes"]["motivo"], "ausente");
    assert_eq!(f.pedidos.load(Ordering::SeqCst), 0);

    let r = entrar(&a, Some("tok-ruim")).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.json()["erro"]["detalhes"]["motivo"], "invalido");

    let r = entrar(&a, Some("tok-bom")).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
}

#[tokio::test]
async fn cloudflare_fora_degrada_para_teto_por_ip_sem_trancar() {
    let (a, f) = subir_turnstile(ModoTurnstile::Exigir).await;
    *f.fora.lock().unwrap() = true;
    // Passa degradado até o teto apertado por IP (5 por minuto) e então 429.
    for _ in 0..servico::borda_turnstile::TETO_DEGRADADO_POR_IP_MIN {
        let r = entrar(&a, Some("tok-qualquer")).await;
        assert_eq!(r.status, 200, "{:?}", r.json());
    }
    let r = entrar(&a, Some("tok-qualquer")).await;
    assert_eq!(r.status, 429, "{:?}", r.json());
    assert!(r.h("retry-after").is_some());
    assert_eq!(
        a.srv
            .turnstile
            .contagem()
            .get("degradado:indisponivel")
            .copied(),
        Some(6)
    );
}

#[tokio::test]
async fn observar_deixa_entrar_e_desligado_nem_pergunta() {
    let (a, f) = subir_turnstile(ModoTurnstile::Observar).await;
    let r = entrar(&a, Some("tok-ruim")).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(
        a.srv.turnstile.contagem().get("recusa:invalido").copied(),
        Some(1)
    );

    let (a, f2) = subir_turnstile(ModoTurnstile::Desligado).await;
    let r = entrar(&a, None).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(f2.pedidos.load(Ordering::SeqCst), 0);
    drop(f);
}
