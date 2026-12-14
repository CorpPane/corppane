//! Turnstile da Cloudflare no login (`POST /api/v1/sessao-web/entrar`) e na senha de publicado
//! (`POST /_nucleo/pub-senha`), opcional (`docs/rede-e-borda.md` §4.1, fatia R9).
//!
//! - **Configuração** em `[cadernos.borda.turnstile]`: `modo` (`desligado`, `observar`, `exigir`),
//!   `chave_site` (pública, vai para a tela) e `hostnames` (os nomes em que o desafio é aceito).
//!   A chave secreta não fica na configuração: vem de uma fonte injetada (o cofre, migração `076`).
//! - **Verificação** no servidor: `POST https://challenges.cloudflare.com/turnstile/v0/siteverify`
//!   com `secret`, `response` e `remoteip` (formulário), conferindo `success`, `hostname` e `action`.
//!   O transporte de produção é a guarda SSRF com só esse host.
//! - **Nunca tranca o administrador**: se a Cloudflare não responde, responde fora do formato ou
//!   não há chave secreta, o pedido passa **degradado** e cai num teto por IP mais apertado
//!   ([`TETO_DEGRADADO_POR_IP_MIN`]); o teto por IP de cada rota continua valendo antes.
//! - `observar` conta e deixa passar; `exigir` recusa com `403 borda.turnstile_recusado` só quando
//!   a Cloudflare diz que o desafio não vale (ou ele falta). `exigir` é recusado na configuração
//!   enquanto a tela não mostra o desafio ([`DESAFIO_NA_TELA`]): sem isso, ninguém entraria com
//!   senha.
//!
//! Sem chamada real nesta fatia: os testes usam um `siteverify` falso no lugar do transporte.

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use nucleo_navegadores::nuvem_provedores::{ClienteHttpNuvem, FutNuvem, RequisicaoHttpNuvem};
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::api::ErroApi;

/// A única URL deste verificador.
pub const URL_SITEVERIFY: &str = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
const HOST_SITEVERIFY: &str = "challenges.cloudflare.com";
/// Tamanho máximo do token do desafio (documentação do `siteverify`).
pub const TOKEN_MAX: usize = 2048;
/// Pedidos degradados (Cloudflare fora ou sem chave secreta) por IP, por minuto.
pub const TETO_DEGRADADO_POR_IP_MIN: usize = 5;
/// A tela já mostra o desafio. Enquanto `false`, `exigir` é recusado na configuração.
pub const DESAFIO_NA_TELA: bool = false;
/// Prazo de uma verificação.
const PRAZO_MS: u64 = 5_000;

pub const ERRO_RECUSADO: &str = "borda.turnstile_recusado";

/// `desligado`, `observar` ou `exigir`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoTurnstile {
    #[default]
    Desligado,
    Observar,
    Exigir,
}

/// `[cadernos.borda.turnstile]`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigTurnstile {
    pub modo: ModoTurnstile,
    /// Chave do site (pública).
    pub chave_site: String,
    /// Nomes em que o desafio vale (`portal.exemplo.com`).
    pub hostnames: Vec<String>,
}

impl ConfigTurnstile {
    pub fn conferir(&self) -> Result<(), String> {
        if self.modo == ModoTurnstile::Desligado {
            return Ok(());
        }
        if self.modo == ModoTurnstile::Exigir && !DESAFIO_NA_TELA {
            return Err(
                "modo = \"exigir\" ainda não: a tela não mostra o desafio, e ninguém entraria com \
                 senha. Use \"observar\"."
                    .to_owned(),
            );
        }
        if self.chave_site.is_empty()
            || self.chave_site.len() > 100
            || !self
                .chave_site
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err("chave_site: a chave pública do site, até 100 caracteres.".to_owned());
        }
        if self.hostnames.is_empty()
            || self
                .hostnames
                .iter()
                .any(|h| !crate::borda_cloudflare::host_valido(h))
        {
            return Err("hostnames: um ou mais nomes em minúsculas, com domínio.".to_owned());
        }
        Ok(())
    }
}

/// Onde o desafio foi feito (`action` do widget).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcaoTurnstile {
    Entrar,
    PubSenha,
}

impl AcaoTurnstile {
    pub const fn nome(self) -> &'static str {
        match self {
            Self::Entrar => "entrar",
            Self::PubSenha => "pub_senha",
        }
    }
}

/// O que a verificação decidiu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decisao {
    Passa,
    /// A Cloudflare não pôde dizer: passa, com o teto por IP apertado.
    Degradado(&'static str),
    Recusa(&'static str),
}

/// De onde vem a chave secreta (produção: o cofre). O valor volta em [`Zeroizing`].
pub trait FonteSegredoTurnstile: Send + Sync {
    fn segredo(&self) -> FutNuvem<'_, Result<Zeroizing<String>, String>>;
}

/// O verificador de uma instância (um por `Srv`).
#[derive(Default)]
pub struct VerificadorTurnstile {
    transporte: OnceLock<Arc<dyn ClienteHttpNuvem>>,
    fonte: RwLock<Option<Arc<dyn FonteSegredoTurnstile>>>,
    contagem: Mutex<BTreeMap<&'static str, u64>>,
}

impl std::fmt::Debug for VerificadorTurnstile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerificadorTurnstile")
            .field("segredo", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

fn travar<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Formulário `application/x-www-form-urlencoded`.
fn form(pares: &[(&str, &str)]) -> Zeroizing<String> {
    let cod = |v: &str| -> String {
        v.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    };
    Zeroizing::new(
        pares
            .iter()
            .map(|(k, v)| format!("{}={}", cod(k), cod(v)))
            .collect::<Vec<_>>()
            .join("&"),
    )
}

/// Token que vale a pena mandar: não vazio, até [`TOKEN_MAX`], sem espaço nem controle.
fn token_no_formato(t: &str) -> bool {
    !t.is_empty() && t.len() <= TOKEN_MAX && t.bytes().all(|b| b.is_ascii_graphic())
}

/// O que a resposta do `siteverify` diz.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeituraSiteverify {
    Passa,
    /// Desafio recusado, com o motivo que vai nos detalhes do `403`.
    Recusa(&'static str),
    /// Fora do formato ou erro do nosso lado (chave secreta, pedido): degrada.
    ForaDoFormato,
}

/// Lê a resposta do `siteverify`.
pub fn ler_resposta(corpo: &str, hostnames: &[String], acao: AcaoTurnstile) -> LeituraSiteverify {
    let Ok(v) = serde_json::from_str::<Value>(corpo) else {
        return LeituraSiteverify::ForaDoFormato;
    };
    let Some(sucesso) = v.get("success").and_then(Value::as_bool) else {
        return LeituraSiteverify::ForaDoFormato;
    };
    if !sucesso {
        let codigos: Vec<&str> = v
            .get("error-codes")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        // Erro do nosso lado (chave secreta errada, pedido mal formado) não é culpa de quem
        // acessa: degrada em vez de recusar.
        if codigos.iter().any(|c| {
            matches!(
                *c,
                "missing-input-secret" | "invalid-input-secret" | "bad-request" | "internal-error"
            )
        }) {
            return LeituraSiteverify::ForaDoFormato;
        }
        if codigos.contains(&"timeout-or-duplicate") {
            return LeituraSiteverify::Recusa("vencido_ou_repetido");
        }
        return LeituraSiteverify::Recusa("invalido");
    }
    let host = v
        .get("hostname")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !hostnames.iter().any(|h| h == host) {
        return LeituraSiteverify::Recusa("host_errado");
    }
    let a = v.get("action").and_then(Value::as_str).unwrap_or_default();
    if a != acao.nome() {
        return LeituraSiteverify::Recusa("acao_errada");
    }
    LeituraSiteverify::Passa
}

impl VerificadorTurnstile {
    /// Troca o transporte (testes: `siteverify` falso; nunca a Cloudflare de verdade).
    pub fn injetar_transporte(&self, t: Arc<dyn ClienteHttpNuvem>) -> bool {
        self.transporte.set(t).is_ok()
    }

    /// Liga a fonte da chave secreta (o cofre; nos testes, uma fonte fixa).
    pub fn injetar_fonte(&self, f: Arc<dyn FonteSegredoTurnstile>) {
        *self.fonte.write().unwrap_or_else(|e| e.into_inner()) = Some(f);
    }

    fn transporte(&self) -> Arc<dyn ClienteHttpNuvem> {
        Arc::clone(self.transporte.get_or_init(|| {
            Arc::new(
                nucleo_navegadores::nuvem_provedores::ClienteHttpSsrf::com_dns_sistema(Arc::new(
                    crate::nucleo::estado::ConectorTlsPinado::sistema(),
                ))
                .com_hosts_permitidos(vec![HOST_SITEVERIFY.to_owned()])
                .com_limite_resposta(16 * 1024),
            )
        }))
    }

    /// Contagem por resultado desde a subida (`aceito`, `degradado:<motivo>`, `recusa:<motivo>`).
    pub fn contagem(&self) -> BTreeMap<&'static str, u64> {
        travar(&self.contagem).clone()
    }

    fn contar(&self, chave: &'static str) {
        *travar(&self.contagem).entry(chave).or_default() += 1;
    }

    /// Verifica um token. Não registra o token nem a chave secreta em lugar nenhum.
    pub async fn verificar(
        &self,
        cfg: &ConfigTurnstile,
        token: Option<&str>,
        ip: IpAddr,
        acao: AcaoTurnstile,
    ) -> Decisao {
        if cfg.modo == ModoTurnstile::Desligado {
            return Decisao::Passa;
        }
        let d = self.verificar_cru(cfg, token, ip, acao).await;
        self.contar(match d {
            Decisao::Passa => "aceito",
            Decisao::Degradado("sem_segredo") => "degradado:sem_segredo",
            Decisao::Degradado("resposta_invalida") => "degradado:resposta_invalida",
            Decisao::Degradado(_) => "degradado:indisponivel",
            Decisao::Recusa("ausente") => "recusa:ausente",
            Decisao::Recusa("vencido_ou_repetido") => "recusa:vencido_ou_repetido",
            Decisao::Recusa("host_errado") => "recusa:host_errado",
            Decisao::Recusa("acao_errada") => "recusa:acao_errada",
            Decisao::Recusa(_) => "recusa:invalido",
        });
        match (cfg.modo, d) {
            // Em observar, a recusa só conta.
            (ModoTurnstile::Observar, Decisao::Recusa(_)) => Decisao::Passa,
            (_, d) => d,
        }
    }

    async fn verificar_cru(
        &self,
        cfg: &ConfigTurnstile,
        token: Option<&str>,
        ip: IpAddr,
        acao: AcaoTurnstile,
    ) -> Decisao {
        let Some(token) = token.filter(|t| !t.is_empty()) else {
            return Decisao::Recusa("ausente");
        };
        if !token_no_formato(token) {
            return Decisao::Recusa("invalido");
        }
        let fonte = self.fonte.read().unwrap_or_else(|e| e.into_inner()).clone();
        let Some(fonte) = fonte else {
            return Decisao::Degradado("sem_segredo");
        };
        let Ok(segredo) = fonte.segredo().await else {
            return Decisao::Degradado("sem_segredo");
        };
        let ip_txt = ip.to_string();
        let corpo = form(&[
            ("secret", segredo.as_str()),
            ("response", token),
            ("remoteip", ip_txt.as_str()),
        ]);
        let req = RequisicaoHttpNuvem {
            metodo: "POST".to_owned(),
            url: URL_SITEVERIFY.to_owned(),
            cabecalhos: vec![(
                "Content-Type".to_owned(),
                Zeroizing::new("application/x-www-form-urlencoded".to_owned()),
            )],
            corpo: Some(corpo.as_str().to_owned()),
            timeout_ms: PRAZO_MS,
        };
        let enviar = self.transporte();
        let r = tokio::time::timeout(
            std::time::Duration::from_millis(PRAZO_MS + 500),
            enviar.enviar(req),
        )
        .await;
        let resp = match r {
            Ok(Ok(resp)) if resp.status == 200 => resp,
            _ => return Decisao::Degradado("indisponivel"),
        };
        match ler_resposta(&resp.corpo, &cfg.hostnames, acao) {
            LeituraSiteverify::Passa => Decisao::Passa,
            LeituraSiteverify::Recusa(m) => Decisao::Recusa(m),
            LeituraSiteverify::ForaDoFormato => Decisao::Degradado("resposta_invalida"),
        }
    }
}

/// O portão das rotas: `Ok` passa; `Err` é a resposta pronta (`403` ou `429`).
pub async fn portao(
    srv: &crate::Srv,
    token: Option<&str>,
    ip: IpAddr,
    acao: AcaoTurnstile,
) -> Result<(), Response> {
    let cfg = &srv.cfg.cadernos.borda.turnstile;
    match srv.turnstile.verificar(cfg, token, ip, acao).await {
        Decisao::Passa => Ok(()),
        Decisao::Degradado(_) => {
            match srv.taxa.contar_anonimo(
                &crate::seguranca::chave_ip(ip),
                "turnstile.degradado",
                TETO_DEGRADADO_POR_IP_MIN,
            ) {
                Ok(()) => Ok(()),
                Err(espera) => {
                    let mut r = ErroApi::novo(
                        429,
                        "acesso.limite_excedido",
                        "Pedidos demais deste endereço enquanto a verificação de robôs está fora \
                         do ar; espere antes de tentar de novo.",
                        true,
                    )
                    .into_response();
                    r.headers_mut()
                        .insert(header::RETRY_AFTER, HeaderValue::from(espera.max(1)));
                    Err(r)
                }
            }
        }
        Decisao::Recusa(motivo) => Err(ErroApi::novo(
            403,
            ERRO_RECUSADO,
            "A verificação de robôs não passou. Recarregue a página e tente de novo.",
            false,
        )
        .com_detalhes(json!({ "motivo": motivo }))
        .into_response()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;
    use nucleo_navegadores::nuvem_provedores::{ErroProvedor, RespostaHttpNuvem, TipoErroProvedor};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const SEGREDO: &str = "segredo-falso-turnstile-0123456789";

    struct Fonte;
    impl FonteSegredoTurnstile for Fonte {
        fn segredo(&self) -> FutNuvem<'_, Result<Zeroizing<String>, String>> {
            Box::pin(async { Ok(Zeroizing::new(SEGREDO.to_owned())) })
        }
    }

    /// `siteverify` falso: responde o corpo do momento e guarda o último pedido.
    struct Falso {
        resposta: Mutex<Result<(u16, String), ()>>,
        ultimo: Mutex<Option<(String, String)>>,
        pedidos: AtomicUsize,
    }

    impl Falso {
        fn novo(status: u16, corpo: Value) -> Arc<Self> {
            Arc::new(Self {
                resposta: Mutex::new(Ok((status, corpo.to_string()))),
                ultimo: Mutex::new(None),
                pedidos: AtomicUsize::new(0),
            })
        }
    }

    impl ClienteHttpNuvem for Falso {
        fn enviar<'a>(
            &'a self,
            req: RequisicaoHttpNuvem,
        ) -> FutNuvem<'a, Result<RespostaHttpNuvem, ErroProvedor>> {
            Box::pin(async move {
                self.pedidos.fetch_add(1, Ordering::SeqCst);
                *travar(&self.ultimo) = Some((req.url.clone(), req.corpo.unwrap_or_default()));
                match travar(&self.resposta).clone() {
                    Ok((status, corpo)) => Ok(RespostaHttpNuvem { status, corpo }),
                    Err(()) => Err(ErroProvedor::novo(TipoErroProvedor::Rede, 0, "fora do ar")),
                }
            })
        }
    }

    fn cfg(modo: ModoTurnstile) -> ConfigTurnstile {
        ConfigTurnstile {
            modo,
            chave_site: "0x4AAAAAAAteste".to_owned(),
            hostnames: vec!["portal.exemplo.com".to_owned()],
        }
    }

    fn ok_de(acao: &str) -> Value {
        json!({ "success": true, "hostname": "portal.exemplo.com", "action": acao,
                "challenge_ts": "2026-12-08T00:00:00Z", "error-codes": [] })
    }

    fn verificador(f: &Arc<Falso>) -> VerificadorTurnstile {
        let v = VerificadorTurnstile::default();
        assert!(v.injetar_transporte(f.clone()));
        v.injetar_fonte(Arc::new(Fonte));
        v
    }

    const IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 9));

    #[tokio::test]
    async fn aceita_token_bom_e_manda_o_formulario_so_para_o_siteverify() {
        let f = Falso::novo(200, ok_de("entrar"));
        let v = verificador(&f);
        let d = v
            .verificar(
                &cfg(ModoTurnstile::Exigir),
                Some("tok.bom-1"),
                IP,
                AcaoTurnstile::Entrar,
            )
            .await;
        assert_eq!(d, Decisao::Passa);
        let (url, corpo) = travar(&f.ultimo).clone().unwrap();
        assert_eq!(url, URL_SITEVERIFY);
        assert_eq!(
            corpo,
            format!("secret={SEGREDO}&response=tok.bom-1&remoteip=203.0.113.9")
        );
        assert_eq!(v.contagem().get("aceito"), Some(&1));
        // O Debug nunca mostra a chave secreta.
        assert!(!format!("{v:?}").contains(SEGREDO));
    }

    #[tokio::test]
    async fn exigir_recusa_token_invalido_host_ou_acao_errados_e_ausente() {
        let casos = [
            (
                json!({ "success": false, "error-codes": ["invalid-input-response"] }),
                "invalido",
            ),
            (
                json!({ "success": false, "error-codes": ["timeout-or-duplicate"] }),
                "vencido_ou_repetido",
            ),
            (
                json!({ "success": true, "hostname": "outro.exemplo.com", "action": "entrar" }),
                "host_errado",
            ),
            (ok_de("pub_senha"), "acao_errada"),
        ];
        for (resp, motivo) in casos {
            let f = Falso::novo(200, resp);
            let v = verificador(&f);
            let d = v
                .verificar(
                    &cfg(ModoTurnstile::Exigir),
                    Some("tok"),
                    IP,
                    AcaoTurnstile::Entrar,
                )
                .await;
            assert_eq!(d, Decisao::Recusa(motivo));
        }
        let f = Falso::novo(200, ok_de("entrar"));
        let v = verificador(&f);
        for t in [None, Some(""), Some("com espaço")] {
            let d = v
                .verificar(&cfg(ModoTurnstile::Exigir), t, IP, AcaoTurnstile::Entrar)
                .await;
            assert!(matches!(d, Decisao::Recusa(_)), "{t:?}: {d:?}");
        }
        assert_eq!(
            f.pedidos.load(Ordering::SeqCst),
            0,
            "sem token, nem pergunta"
        );
    }

    #[tokio::test]
    async fn cloudflare_fora_ou_sem_segredo_degrada_e_nunca_recusa() {
        // Fora do ar.
        let f = Falso::novo(200, ok_de("entrar"));
        *travar(&f.resposta) = Err(());
        let v = verificador(&f);
        let c = cfg(ModoTurnstile::Exigir);
        assert_eq!(
            v.verificar(&c, Some("tok"), IP, AcaoTurnstile::Entrar)
                .await,
            Decisao::Degradado("indisponivel")
        );
        // 5xx, corpo fora do formato e chave secreta recusada pela Cloudflare.
        for (status, corpo) in [
            (503, json!({})),
            (200, json!("nada")),
            (
                200,
                json!({ "success": false, "error-codes": ["invalid-input-secret"] }),
            ),
        ] {
            let f = Falso::novo(status, corpo);
            let v = verificador(&f);
            assert!(matches!(
                v.verificar(&c, Some("tok"), IP, AcaoTurnstile::Entrar)
                    .await,
                Decisao::Degradado(_)
            ));
        }
        // Sem fonte da chave secreta: nem chama.
        let f = Falso::novo(200, ok_de("entrar"));
        let v = VerificadorTurnstile::default();
        assert!(v.injetar_transporte(f.clone()));
        assert_eq!(
            v.verificar(&c, Some("tok"), IP, AcaoTurnstile::Entrar)
                .await,
            Decisao::Degradado("sem_segredo")
        );
        assert_eq!(f.pedidos.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn observar_conta_e_deixa_passar_e_desligado_nao_chama() {
        let f = Falso::novo(
            200,
            json!({ "success": false, "error-codes": ["invalid-input-response"] }),
        );
        let v = verificador(&f);
        let d = v
            .verificar(
                &cfg(ModoTurnstile::Observar),
                Some("tok"),
                IP,
                AcaoTurnstile::PubSenha,
            )
            .await;
        assert_eq!(d, Decisao::Passa);
        assert_eq!(v.contagem().get("recusa:invalido"), Some(&1));
        let d = v
            .verificar(
                &cfg(ModoTurnstile::Desligado),
                None,
                IP,
                AcaoTurnstile::Entrar,
            )
            .await;
        assert_eq!(d, Decisao::Passa);
        assert_eq!(f.pedidos.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn configuracao_recusa_exigir_sem_desafio_na_tela_e_campos_fora() {
        assert!(cfg(ModoTurnstile::Observar).conferir().is_ok());
        assert!(ConfigTurnstile::default().conferir().is_ok());
        let e = cfg(ModoTurnstile::Exigir).conferir().unwrap_err();
        assert!(e.contains("observar"), "{e}");
        let mut c = cfg(ModoTurnstile::Observar);
        c.hostnames.clear();
        assert!(c.conferir().is_err());
        let mut c = cfg(ModoTurnstile::Observar);
        c.chave_site = "com espaço".to_owned();
        assert!(c.conferir().is_err());
    }
}
