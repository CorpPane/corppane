//! Portão do Cloudflare Access na entrada do portal (`crates/servico/src/borda_access.rs`).
//!
//! As chaves vêm de um servidor falso injetado no lugar do transporte (nunca a Cloudflare de
//! verdade). Os JWT são amostras já assinadas (`tests/amostras/access_jwt.rs`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use i2_comum::{Ambiente, Resp, TOK_ANA, bearer, origem, pedir, subir_com};
use nucleo_navegadores::nuvem_provedores::{
    ClienteHttpNuvem, ErroProvedor, FutNuvem, RequisicaoHttpNuvem, RespostaHttpNuvem,
};
use servico::borda_access::ModoAccess;

mod amostras {
    #![allow(dead_code)]
    include!("amostras/access_jwt.rs");
}
use amostras::*;

const EQUIPE: &str = "equipe-teste.cloudflareaccess.com";

/// Servidor de chaves falso: responde o JWKS do momento e conta os pedidos.
struct ChavesFalsas {
    jwks: Mutex<(u16, String)>,
    pedidos: AtomicUsize,
}

impl ChavesFalsas {
    fn novo(jwks: &str) -> Arc<Self> {
        Arc::new(Self {
            jwks: Mutex::new((200, jwks.to_owned())),
            pedidos: AtomicUsize::new(0),
        })
    }

    fn trocar(&self, status: u16, jwks: &str) {
        *self.jwks.lock().unwrap() = (status, jwks.to_owned());
    }
}

impl ClienteHttpNuvem for ChavesFalsas {
    fn enviar<'a>(
        &'a self,
        req: RequisicaoHttpNuvem,
    ) -> FutNuvem<'a, Result<RespostaHttpNuvem, ErroProvedor>> {
        Box::pin(async move {
            assert_eq!(req.metodo, "GET");
            assert_eq!(
                req.url,
                format!("https://{EQUIPE}/cdn-cgi/access/certs"),
                "só o endpoint de chaves da equipe"
            );
            self.pedidos.fetch_add(1, Ordering::SeqCst);
            let (status, corpo) = self.jwks.lock().unwrap().clone();
            Ok(RespostaHttpNuvem { status, corpo })
        })
    }
}

async fn subir_access(modo: ModoAccess, jwks: &str) -> (Ambiente, Arc<ChavesFalsas>) {
    let a = subir_com(|c| {
        c.cadernos.borda.access.modo = modo;
        c.cadernos.borda.access.equipe = EQUIPE.to_owned();
        c.cadernos.borda.access.aud = vec!["aud-teste-1".to_owned()];
    })
    .await;
    let f = ChavesFalsas::novo(jwks);
    assert!(a.srv.borda_access.injetar_transporte(f.clone()));
    (a, f)
}

async fn atual(a: &Ambiente, jwt: Option<&str>, tok: Option<&str>) -> Resp {
    let mut cab = vec![origem()];
    if let Some(j) = jwt {
        cab.push(("Cf-Access-Jwt-Assertion", j.to_owned()));
    }
    if let Some(t) = tok {
        cab.push(bearer(t));
    }
    pedir(a.porta, "GET", "/api/v1/sessao-web/atual", &cab, None).await
}

fn motivo(r: &Resp) -> String {
    r.json()["erro"]["detalhes"]["motivo"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

#[tokio::test]
async fn exigir_barra_sem_jwt_e_nao_faz_login_com_ele() {
    let (a, chaves) = subir_access(ModoAccess::Exigir, JWKS_A).await;

    let r = atual(&a, None, Some(TOK_ANA)).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "borda.acesso_negado");
    assert_eq!(motivo(&r), "ausente");

    // JWT válido sem credencial do portal: passa do portão e cai no login (nada automático).
    let r = atual(&a, Some(TOK_A), None).await;
    assert_eq!(r.status, 401, "{:?}", r.json());

    // JWT válido e credencial: entra.
    let r = atual(&a, Some(TOK_A), Some(TOK_ANA)).await;
    assert_eq!(r.status, 200, "{:?}", r.json());

    for (jwt, esperado) in [
        (TOK_AUD_ERRADA, "audiencia_errada"),
        (TOK_ISS_ERRADO, "emissor_errado"),
        (TOK_VENCIDO, "vencido"),
        (TOK_ADULTERADO, "assinatura_invalida"),
        (TOK_HS256, "algoritmo_recusado"),
    ] {
        let r = atual(&a, Some(jwt), Some(TOK_ANA)).await;
        assert_eq!(r.status, 403, "{esperado}: {:?}", r.json());
        assert_eq!(motivo(&r), esperado);
    }
    // As chaves foram buscadas uma vez só (cache).
    assert_eq!(chaves.pedidos.load(Ordering::SeqCst), 1);

    // `/saude` fica de fora do portão.
    let r = pedir(a.porta, "GET", "/saude", &[], None).await;
    assert_ne!(r.status, 403);
    assert_ne!(r.codigo(), "borda.acesso_negado");
}

#[tokio::test]
async fn troca_de_chave_sem_queda_e_kid_estranho_nao_martela_a_busca() {
    let (a, chaves) = subir_access(ModoAccess::Exigir, JWKS_A).await;
    assert_eq!(atual(&a, Some(TOK_A), Some(TOK_ANA)).await.status, 200);
    assert_eq!(chaves.pedidos.load(Ordering::SeqCst), 1);

    // A Cloudflare publica a chave nova: o primeiro `kid` desconhecido busca de novo e passa.
    chaves.trocar(200, JWKS_AB);
    let r = atual(&a, Some(TOK_B), Some(TOK_ANA)).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(chaves.pedidos.load(Ordering::SeqCst), 2);

    // Outro `kid` estranho logo em seguida não busca de novo (no máximo uma a cada 30 s).
    let r = atual(&a, Some(TOK_KID_DESCONHECIDO), Some(TOK_ANA)).await;
    assert_eq!(r.status, 403);
    assert_eq!(motivo(&r), "chave_desconhecida");
    assert_eq!(chaves.pedidos.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn chaves_fora_do_ar_barram_em_exigir() {
    let (a, chaves) = subir_access(ModoAccess::Exigir, JWKS_A).await;
    chaves.trocar(503, "indisponível");
    let r = atual(&a, Some(TOK_A), Some(TOK_ANA)).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(motivo(&r), "sem_chaves");
    // A falha espera antes de buscar de novo.
    let r = atual(&a, Some(TOK_A), Some(TOK_ANA)).await;
    assert_eq!(r.status, 403);
    assert_eq!(chaves.pedidos.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn observar_deixa_passar_e_conta_o_motivo() {
    let (a, _chaves) = subir_access(ModoAccess::Observar, JWKS_A).await;
    let r = atual(&a, None, Some(TOK_ANA)).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let r = atual(&a, Some(TOK_AUD_ERRADA), Some(TOK_ANA)).await;
    assert_eq!(r.status, 200);
    let r = atual(&a, Some(TOK_A), Some(TOK_ANA)).await;
    assert_eq!(r.status, 200);
    let c = a.srv.borda_access.contagem();
    assert_eq!(c.get("ausente"), Some(&1));
    assert_eq!(c.get("audiencia_errada"), Some(&1));
    assert_eq!(c.get("aceito"), Some(&1));
}

#[tokio::test]
async fn desligado_nao_olha_nem_busca() {
    let (a, chaves) = subir_access(ModoAccess::Desligado, JWKS_A).await;
    let r = atual(&a, Some("lixo"), Some(TOK_ANA)).await;
    assert_eq!(r.status, 200);
    assert_eq!(chaves.pedidos.load(Ordering::SeqCst), 0);
}
