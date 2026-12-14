//! Portão do Cloudflare Access na entrada do portal (`[cadernos.borda.access]`).
//!
//! Quem publica o portal atrás do Access recebe em cada pedido o cabeçalho
//! `Cf-Access-Jwt-Assertion`, um JWT RS256 assinado pela equipe. Este módulo confere esse JWT:
//!
//! - **Assinatura RS256** com a chave pública da equipe, achada pelo `kid` no JWKS de
//!   `https://<equipe>/cdn-cgi/access/certs` (documentação oficial do Access, lida em
//!   2026-12-08). Outro `alg` (inclusive `none` e `HS256`) é recusado antes de olhar a chave.
//! - **`iss`** igual a `https://<equipe>`; **`aud`** (texto ou lista) com um dos AUD configurados;
//!   **`exp`** obrigatório e **`nbf`**, se houver, com folga de relógio de `folga_s`.
//! - **Chaves**: buscadas pela guarda SSRF (HTTPS, DNS fixado, só o host da equipe, sem
//!   redirecionamento, resposta com teto), guardadas por 1 h; `kid` desconhecido força uma busca
//!   nova (no máximo uma a cada 30 s), o que cobre a troca de chave da Cloudflare sem queda. Busca
//!   que falha mantém as chaves que já havia.
//!
//! Modos: `desligado` (padrão), `observar` (confere, registra o motivo da recusa e deixa passar) e
//! `exigir` (recusa com `403 borda.acesso_negado`). **Portão extra, nunca login**: o e-mail do
//! JWT não autentica ninguém; a pessoa entra no portal como sempre. Ficam de fora o host de apps e
//! publicados (tem regra própria) e os caminhos de [`caminho_isento`].

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, RwLock};

use axum::http::HeaderMap;
use nucleo_navegadores::nuvem_provedores::{ClienteHttpNuvem, RequisicaoHttpNuvem};
use rustls_pki_types::SignatureVerificationAlgorithm;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::ErroApi;
use crate::util;

/// Cabeçalho que o Access põe em cada pedido que deixou passar.
pub const CABECALHO_JWT: &str = "cf-access-jwt-assertion";
/// Chaves guardadas por este tempo antes de buscar de novo.
const CHAVES_VALEM_S: i64 = 3_600;
/// `kid` desconhecido força busca nova, no máximo uma vez neste intervalo.
const BUSCA_POR_KID_MIN_S: i64 = 30;
/// Teto do JWT (o do Access tem ~1 KiB).
const MAX_JWT: usize = 16 * 1024;
/// Teto de chaves aceitas de um JWKS.
const MAX_CHAVES: usize = 16;

// ------------------------------------------------------------ configuração

/// `desligado`, `observar` ou `exigir`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoAccess {
    #[default]
    Desligado,
    Observar,
    Exigir,
}

/// `[cadernos.borda]`: o portão do Access, o Turnstile e os hosts só de webhook.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigBorda {
    pub access: ConfigAccess,
    pub turnstile: crate::borda_turnstile::ConfigTurnstile,
    /// : hosts que só atendem as rotas públicas de webhook (ver
    /// [`rota_publica_de_webhook`]); qualquer outra rota neles dá `404`, sem nada do portal.
    /// Comparados como o `Host` (sem porta, em minúsculas, sem ponto final). Vazio por padrão.
    pub hosts_webhook: Vec<String>,
}

/// Teto de [`ConfigBorda::hosts_webhook`].
pub const MAX_HOSTS_WEBHOOK: usize = 32;

/// : um host da config na forma em que o `Host` é comparado (sem ponto final, minúsculas).
pub fn host_webhook_normalizado(h: &str) -> String {
    h.trim().trim_end_matches('.').to_ascii_lowercase()
}

impl ConfigBorda {
    pub fn conferir(&self) -> Result<(), String> {
        self.access.conferir().map_err(|e| format!("access: {e}"))?;
        self.turnstile
            .conferir()
            .map_err(|e| format!("turnstile: {e}"))?;
        if self.hosts_webhook.len() > MAX_HOSTS_WEBHOOK {
            return Err(format!(
                "hosts_webhook: no máximo {MAX_HOSTS_WEBHOOK} hosts"
            ));
        }
        let mut vistos = std::collections::BTreeSet::new();
        for bruto in &self.hosts_webhook {
            let h = host_webhook_normalizado(bruto);
            if !host_valido(&h) {
                return Err(format!("hosts_webhook: host inválido {bruto:?}"));
            }
            if !vistos.insert(h) {
                return Err(format!("hosts_webhook: host repetido {bruto:?}"));
            }
        }
        Ok(())
    }

    /// : os hosts de webhook normalizados.
    pub fn hosts_webhook_normalizados(&self) -> Vec<String> {
        self.hosts_webhook
            .iter()
            .map(|h| host_webhook_normalizado(h))
            .collect()
    }
}

/// : `true` se `host` é `dominio` ou está sob ele.
pub fn host_igual_ou_sob(host: &str, dominio: &str) -> bool {
    host == dominio
        || host
            .strip_suffix(dominio)
            .is_some_and(|r| r.ends_with('.') && r.len() > 1)
}

/// : as rotas públicas de webhook (sem login, com token ou assinatura próprios), as únicas
/// que respondem num host de [`ConfigBorda::hosts_webhook`]. Só `POST`, e o caminho inteiro casa
/// com o que o túnel leva ao `nucleo-hooks`:
/// `^/api/(orq/(webhooks/fontes/[a-z0-9][a-z0-9_-]*|webhooks/gatilho/[A-Za-z0-9_-]+|`
/// `webhooks/rotinas/[A-Za-z0-9_-]+|eventos/externo)|v1/webhooks/[a-z0-9][a-z0-9_-]*)$`:
/// - `/api/v1/webhooks/{slug}` (C6, gatilho de item da agenda);
/// - `/api/orq/webhooks/fontes/{id}` (fonte de webhook, entrada pública);
/// - `/api/orq/webhooks/gatilho/{token}` (gatilho por token);
/// - `/api/orq/webhooks/rotinas/{id}` (rotina do SO com token);
/// - `/api/orq/eventos/externo` (evento externo).
pub fn rota_publica_de_webhook(metodo: &axum::http::Method, caminho: &str) -> bool {
    if metodo != axum::http::Method::POST {
        return false;
    }
    // `[a-z0-9][a-z0-9_-]*`
    let slug_minusculo = |r: &str| {
        let b = r.as_bytes();
        b.first()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
    };
    // `[A-Za-z0-9_-]+`
    let token = |r: &str| {
        !r.is_empty()
            && r.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    };
    if caminho == "/api/orq/eventos/externo" {
        return true;
    }
    if let Some(r) = caminho.strip_prefix("/api/v1/webhooks/") {
        return slug_minusculo(r);
    }
    if let Some(r) = caminho.strip_prefix("/api/orq/webhooks/fontes/") {
        return slug_minusculo(r);
    }
    if let Some(r) = caminho
        .strip_prefix("/api/orq/webhooks/gatilho/")
        .or_else(|| caminho.strip_prefix("/api/orq/webhooks/rotinas/"))
    {
        return token(r);
    }
    false
}

/// `[cadernos.borda.access]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigAccess {
    pub modo: ModoAccess,
    /// Domínio da equipe, só o host: `minhaequipe.cloudflareaccess.com`.
    pub equipe: String,
    /// AUD da(s) aplicação(ões) do Access que protegem o portal.
    pub aud: Vec<String>,
    /// Folga de relógio para `exp`/`nbf`, em segundos (0..=300).
    pub folga_s: u64,
}

impl Default for ConfigAccess {
    fn default() -> Self {
        Self {
            modo: ModoAccess::Desligado,
            equipe: String::new(),
            aud: Vec::new(),
            folga_s: 60,
        }
    }
}

fn host_valido(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.contains('.')
        && h.split('.').all(|r| {
            !r.is_empty()
                && r.len() <= 63
                && !r.starts_with('-')
                && !r.ends_with('-')
                && r.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

impl ConfigAccess {
    pub fn conferir(&self) -> Result<(), String> {
        if self.folga_s > 300 {
            return Err("folga_s vai de 0 a 300.".to_owned());
        }
        if self.modo == ModoAccess::Desligado {
            return Ok(());
        }
        if !host_valido(&self.equipe) {
            return Err(
                "equipe deve ser só o host, em minúsculas (ex.: minhaequipe.cloudflareaccess.com)."
                    .to_owned(),
            );
        }
        if self.aud.is_empty() || self.aud.len() > 8 {
            return Err("aud deve ter de 1 a 8 valores.".to_owned());
        }
        if self.aud.iter().any(|a| {
            a.is_empty()
                || a.len() > 256
                || !a
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        }) {
            return Err("aud: cada valor com 1 a 256 caracteres [A-Za-z0-9._-].".to_owned());
        }
        Ok(())
    }

    pub fn emissor(&self) -> String {
        format!("https://{}", self.equipe)
    }

    pub fn url_chaves(&self) -> String {
        format!("https://{}/cdn-cgi/access/certs", self.equipe)
    }
}

// ------------------------------------------------------------ conferência pura

/// Por que um JWT foi recusado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MotivoAccess {
    Ausente,
    Malformado,
    AlgoritmoRecusado,
    SemChaves,
    ChaveDesconhecida,
    AssinaturaInvalida,
    EmissorErrado,
    AudienciaErrada,
    Vencido,
    AindaNaoValido,
}

impl MotivoAccess {
    pub const fn codigo(self) -> &'static str {
        match self {
            Self::Ausente => "ausente",
            Self::Malformado => "malformado",
            Self::AlgoritmoRecusado => "algoritmo_recusado",
            Self::SemChaves => "sem_chaves",
            Self::ChaveDesconhecida => "chave_desconhecida",
            Self::AssinaturaInvalida => "assinatura_invalida",
            Self::EmissorErrado => "emissor_errado",
            Self::AudienciaErrada => "audiencia_errada",
            Self::Vencido => "vencido",
            Self::AindaNaoValido => "ainda_nao_valido",
        }
    }
}

/// Chaves públicas RSA da equipe: `kid` → `RSAPublicKey` em DER.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChavesAccess {
    pub por_kid: BTreeMap<String, Vec<u8>>,
}

#[derive(Deserialize)]
struct Jwk {
    kid: Option<String>,
    kty: Option<String>,
    alg: Option<String>,
    #[serde(rename = "use")]
    uso: Option<String>,
    n: Option<String>,
    e: Option<String>,
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

/// Comprimento DER.
fn der_tamanho(n: usize, saida: &mut Vec<u8>) {
    if n < 0x80 {
        saida.push(n as u8);
    } else {
        let bytes: Vec<u8> = n
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        saida.push(0x80 | bytes.len() as u8);
        saida.extend_from_slice(&bytes);
    }
}

/// `INTEGER` DER sem sinal.
fn der_inteiro(v: &[u8], saida: &mut Vec<u8>) {
    let v: &[u8] = {
        let i = v
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(v.len().saturating_sub(1));
        v.get(i..).unwrap_or(&[0])
    };
    let precisa_zero = v.first().is_some_and(|b| b & 0x80 != 0);
    saida.push(0x02);
    der_tamanho(v.len() + usize::from(precisa_zero), saida);
    if precisa_zero {
        saida.push(0);
    }
    saida.extend_from_slice(v);
}

/// `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }` (RFC 8017).
pub fn rsa_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    let mut corpo = Vec::with_capacity(n.len() + e.len() + 16);
    der_inteiro(n, &mut corpo);
    der_inteiro(e, &mut corpo);
    let mut saida = vec![0x30];
    der_tamanho(corpo.len(), &mut saida);
    saida.extend_from_slice(&corpo);
    saida
}

/// Lê o JWKS do Access: só chaves `RSA` com `kid`, de uso `sig` (ou sem uso) e `alg` `RS256`
/// (ou sem `alg`), módulo de 2048 a 8192 bits.
pub fn ler_jwks(texto: &str) -> Result<ChavesAccess, String> {
    let j: Jwks = serde_json::from_str(texto).map_err(|e| format!("JWKS ilegível: {e}"))?;
    let mut por_kid = BTreeMap::new();
    for k in j.keys {
        let (Some(kid), Some(n), Some(e)) = (k.kid, k.n, k.e) else {
            continue;
        };
        if k.kty.as_deref() != Some("RSA")
            || k.alg.as_deref().is_some_and(|a| a != "RS256")
            || k.uso.as_deref().is_some_and(|u| u != "sig")
            || kid.is_empty()
            || kid.len() > 256
        {
            continue;
        }
        let (Some(n), Some(e)) = (util::de_b64(&n), util::de_b64(&e)) else {
            continue;
        };
        let bits = n.iter().skip_while(|b| **b == 0).count() * 8;
        if !(2_000..=8_192).contains(&bits) || e.is_empty() || e.len() > 8 {
            continue;
        }
        por_kid.insert(kid, rsa_der(&n, &e));
        if por_kid.len() >= MAX_CHAVES {
            break;
        }
    }
    if por_kid.is_empty() {
        return Err("JWKS sem chave RSA utilizável.".to_owned());
    }
    Ok(ChavesAccess { por_kid })
}

/// O verificador RSA PKCS#1 v1.5 com SHA-256 do provedor `ring` do `rustls` (o mesmo que
/// confere certificados TLS); `None` só se o provedor deixar de oferecê-lo.
static RS256: LazyLock<Option<&'static dyn SignatureVerificationAlgorithm>> = LazyLock::new(|| {
    use rustls_pki_types::alg_id;
    rustls::crypto::ring::default_provider()
        .signature_verification_algorithms
        .all
        .iter()
        .copied()
        .find(|a| {
            a.public_key_alg_id() == alg_id::RSA_ENCRYPTION
                && a.signature_alg_id() == alg_id::RSA_PKCS1_SHA256
        })
});

/// O que o JWT aceito diz (só para registro; não autentica ninguém).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtAceito {
    pub kid: String,
    pub email: Option<String>,
}

/// O `kid` do cabeçalho do JWT, se o cabeçalho for legível e `alg` for `RS256`.
pub fn kid_do_jwt(token: &str) -> Result<String, MotivoAccess> {
    let cab = token.split('.').next().ok_or(MotivoAccess::Malformado)?;
    let cab: Value = util::de_b64(cab)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(MotivoAccess::Malformado)?;
    if cab.get("alg").and_then(Value::as_str) != Some("RS256") {
        return Err(MotivoAccess::AlgoritmoRecusado);
    }
    cab.get("kid")
        .and_then(Value::as_str)
        .filter(|k| !k.is_empty() && k.len() <= 256)
        .map(str::to_owned)
        .ok_or(MotivoAccess::Malformado)
}

/// Confere o JWT contra as chaves e a configuração, no instante `agora` (Unix, segundos).
pub fn conferir_jwt(
    token: &str,
    chaves: &ChavesAccess,
    cfg: &ConfigAccess,
    agora: i64,
) -> Result<JwtAceito, MotivoAccess> {
    if token.is_empty() {
        return Err(MotivoAccess::Ausente);
    }
    if token.len() > MAX_JWT {
        return Err(MotivoAccess::Malformado);
    }
    let partes: Vec<&str> = token.split('.').collect();
    let [cab_b64, carga_b64, assinatura_b64] = partes.as_slice() else {
        return Err(MotivoAccess::Malformado);
    };
    let kid = kid_do_jwt(token)?;
    if chaves.por_kid.is_empty() {
        return Err(MotivoAccess::SemChaves);
    }
    let chave = chaves
        .por_kid
        .get(&kid)
        .ok_or(MotivoAccess::ChaveDesconhecida)?;
    let assinatura = util::de_b64(assinatura_b64).ok_or(MotivoAccess::Malformado)?;
    let alg = (*RS256).ok_or(MotivoAccess::AlgoritmoRecusado)?;
    let assinado = format!("{cab_b64}.{carga_b64}");
    alg.verify_signature(chave, assinado.as_bytes(), &assinatura)
        .map_err(|_| MotivoAccess::AssinaturaInvalida)?;

    // Só depois da assinatura a carga é lida.
    let carga: Value = util::de_b64(carga_b64)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(MotivoAccess::Malformado)?;
    if carga.get("iss").and_then(Value::as_str) != Some(cfg.emissor().as_str()) {
        return Err(MotivoAccess::EmissorErrado);
    }
    let aud_ok = match carga.get("aud") {
        Some(Value::String(a)) => cfg.aud.iter().any(|x| x == a),
        Some(Value::Array(v)) => v
            .iter()
            .filter_map(Value::as_str)
            .any(|a| cfg.aud.iter().any(|x| x == a)),
        _ => false,
    };
    if !aud_ok {
        return Err(MotivoAccess::AudienciaErrada);
    }
    let folga = i64::try_from(cfg.folga_s).unwrap_or(300);
    let exp = carga
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or(MotivoAccess::Vencido)?;
    if agora > exp.saturating_add(folga) {
        return Err(MotivoAccess::Vencido);
    }
    if let Some(nbf) = carga.get("nbf") {
        let nbf = nbf.as_i64().ok_or(MotivoAccess::Malformado)?;
        if agora.saturating_add(folga) < nbf {
            return Err(MotivoAccess::AindaNaoValido);
        }
    }
    Ok(JwtAceito {
        kid,
        email: carga
            .get("email")
            .and_then(Value::as_str)
            .map(|e| e.chars().take(254).collect()),
    })
}

// ------------------------------------------------------------ estado e portão

/// O portão de uma instância (um por [`crate::Srv`]).
#[derive(Default)]
pub struct PortaoAccess {
    chaves: RwLock<Arc<ChavesAccess>>,
    buscadas_em: AtomicI64,
    busca_por_kid_em: AtomicI64,
    /// Última busca que falhou: outra só depois de [`BUSCA_POR_KID_MIN_S`].
    falhou_em: AtomicI64,
    buscando: tokio::sync::Mutex<()>,
    transporte: OnceLock<Arc<dyn ClienteHttpNuvem>>,
    /// Contagem por resultado (`aceito` ou o código do motivo), para o diagnóstico da borda.
    contagem: Mutex<BTreeMap<&'static str, u64>>,
    /// Último registro por motivo (o registro sai no máximo uma vez por minuto por motivo).
    registrado_em: Mutex<HashMap<&'static str, i64>>,
    buscas: AtomicU64,
}

impl std::fmt::Debug for PortaoAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortaoAccess")
            .field("buscadas_em", &self.buscadas_em.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

fn travar<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Caminhos que o portão nunca olha: saúde, laço interno, contrato dos nós, webhooks de fora
/// (assinados por quem manda, sem JWT do Access), `/.well-known/` (provas de domínio) e as rotas
/// da extensão do Chrome (credencial própria; o navegador da pessoa não passa pelo Access nelas).
pub fn caminho_isento(caminho: &str) -> bool {
    caminho == "/saude"
        || caminho.starts_with("/interno/")
        || caminho.starts_with("/v1/")
        || caminho.starts_with("/api/orq/webhooks/")
        || caminho.starts_with("/api/v1/webhooks/")
        || caminho.starts_with("/.well-known/")
        || caminho.starts_with("/api/v1/conexoes/navegadores/extensao/")
}

impl PortaoAccess {
    /// Troca o transporte das chaves (testes: servidor falso; nunca a Cloudflare de verdade).
    pub fn injetar_transporte(&self, t: Arc<dyn ClienteHttpNuvem>) -> bool {
        self.transporte.set(t).is_ok()
    }

    fn transporte(&self, cfg: &ConfigAccess) -> Arc<dyn ClienteHttpNuvem> {
        Arc::clone(self.transporte.get_or_init(|| {
            Arc::new(
                nucleo_navegadores::nuvem_provedores::ClienteHttpSsrf::com_dns_sistema(Arc::new(
                    crate::nucleo::estado::ConectorTlsPinado::sistema(),
                ))
                .com_hosts_permitidos(vec![cfg.equipe.clone()])
                .com_limite_resposta(256 * 1024),
            )
        }))
    }

    /// Quantas buscas de chave já fez (testes e diagnóstico).
    pub fn buscas(&self) -> u64 {
        self.buscas.load(Ordering::SeqCst)
    }

    /// Contagem por resultado desde a subida.
    pub fn contagem(&self) -> BTreeMap<&'static str, u64> {
        travar(&self.contagem).clone()
    }

    fn contar(&self, chave: &'static str) {
        *travar(&self.contagem).entry(chave).or_default() += 1;
    }

    fn registrar_recusa(&self, motivo: MotivoAccess, modo: ModoAccess, agora: i64) {
        let mut m = travar(&self.registrado_em);
        let ultimo = m.get(motivo.codigo()).copied().unwrap_or(i64::MIN);
        if agora.saturating_sub(ultimo) < 60 {
            return;
        }
        m.insert(motivo.codigo(), agora);
        drop(m);
        let acao = if modo == ModoAccess::Exigir {
            "recusado"
        } else {
            "deixado passar (observar)"
        };
        util::registrar(&format!(
            "borda: JWT do Access {} ({acao})",
            motivo.codigo()
        ));
    }

    /// Busca o JWKS da equipe e troca as chaves; falha mantém as que havia. `vistas_em` é o
    /// `buscadas_em` de quem decidiu buscar: se outro pedido buscou enquanto este esperava a vez,
    /// não busca de novo.
    async fn buscar(&self, cfg: &ConfigAccess, agora: i64, vistas_em: i64) -> Result<(), String> {
        let _vez = self.buscando.lock().await;
        if self.buscadas_em.load(Ordering::SeqCst) != vistas_em {
            return Ok(());
        }
        self.buscas.fetch_add(1, Ordering::SeqCst);
        let req = RequisicaoHttpNuvem {
            metodo: "GET".to_owned(),
            url: cfg.url_chaves(),
            cabecalhos: Vec::new(),
            corpo: None,
            timeout_ms: 5_000,
        };
        let r = self
            .transporte(cfg)
            .enviar(req)
            .await
            .map_err(|e| format!("busca das chaves: {}", e.mensagem))?;
        if r.status != 200 {
            return Err(format!("busca das chaves: HTTP {}", r.status));
        }
        let novas = ler_jwks(&r.corpo)?;
        *self.chaves.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(novas);
        self.buscadas_em.store(agora, Ordering::SeqCst);
        Ok(())
    }

    fn chaves(&self) -> Arc<ChavesAccess> {
        Arc::clone(&self.chaves.read().unwrap_or_else(|e| e.into_inner()))
    }

    /// Confere um JWT, buscando chaves quando faltam, vencem ou o `kid` é novo.
    pub async fn conferir(
        &self,
        cfg: &ConfigAccess,
        token: &str,
        agora: i64,
    ) -> Result<JwtAceito, MotivoAccess> {
        if token.is_empty() {
            return Err(MotivoAccess::Ausente);
        }
        let kid = kid_do_jwt(token)?;
        let buscadas = self.buscadas_em.load(Ordering::SeqCst);
        let vencidas = buscadas == 0 || agora.saturating_sub(buscadas) >= CHAVES_VALEM_S;
        let kid_novo = !self.chaves().por_kid.contains_key(&kid);
        let pode_por_kid = agora.saturating_sub(self.busca_por_kid_em.load(Ordering::SeqCst))
            >= BUSCA_POR_KID_MIN_S;
        let falhou_ha_pouco = {
            let f = self.falhou_em.load(Ordering::SeqCst);
            f != 0 && agora.saturating_sub(f) < BUSCA_POR_KID_MIN_S
        };
        if !falhou_ha_pouco && (vencidas || (kid_novo && pode_por_kid)) {
            if kid_novo && !vencidas {
                self.busca_por_kid_em.store(agora, Ordering::SeqCst);
            }
            if let Err(e) = self.buscar(cfg, agora, buscadas).await {
                self.falhou_em.store(agora, Ordering::SeqCst);
                util::registrar(&format!("borda: {e}"));
            }
        }
        conferir_jwt(token, &self.chaves(), cfg, agora)
    }

    /// O portão na entrada do portal: `None` deixa seguir; `Some(erro)` recusa (`exigir`).
    pub async fn portao(
        &self,
        cfg: &ConfigAccess,
        caminho: &str,
        cab: &HeaderMap,
        agora: i64,
    ) -> Option<ErroApi> {
        if cfg.modo == ModoAccess::Desligado || caminho_isento(caminho) {
            return None;
        }
        let mut valores = cab.get_all(CABECALHO_JWT).iter();
        let token = match (valores.next(), valores.next()) {
            (None, _) => Err(MotivoAccess::Ausente),
            (Some(_), Some(_)) => Err(MotivoAccess::Malformado),
            (Some(v), None) => v.to_str().map_err(|_| MotivoAccess::Malformado),
        };
        let r = match token {
            Ok(t) => self.conferir(cfg, t.trim(), agora).await,
            Err(m) => Err(m),
        };
        match r {
            Ok(_) => {
                self.contar("aceito");
                None
            }
            Err(m) => {
                self.contar(m.codigo());
                self.registrar_recusa(m, cfg.modo, agora);
                (cfg.modo == ModoAccess::Exigir).then(|| {
                    ErroApi::novo(
                        403,
                        "borda.acesso_negado",
                        "Este endereço só abre pela entrada protegida da organização.",
                        false,
                    )
                    .com_detalhes(json!({ "motivo": m.codigo() }))
                })
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;

    mod amostras {
        #![allow(dead_code)]
        include!("../tests/amostras/access_jwt.rs");
    }
    use amostras::*;

    const AGORA: i64 = 1_800_000_000;

    fn cfg() -> ConfigAccess {
        ConfigAccess {
            modo: ModoAccess::Exigir,
            equipe: "equipe-teste.cloudflareaccess.com".to_owned(),
            aud: vec!["aud-teste-1".to_owned()],
            folga_s: 60,
        }
    }

    fn chaves(jwks: &str) -> ChavesAccess {
        ler_jwks(jwks).unwrap()
    }

    #[test]
    fn rs256_valido_passa_com_aud_em_lista_ou_texto() {
        assert!(
            RS256.is_some(),
            "o provedor ring oferece RSA PKCS#1 SHA-256"
        );
        let k = chaves(JWKS_A);
        let ok = conferir_jwt(TOK_A, &k, &cfg(), AGORA).unwrap();
        assert_eq!(ok.kid, "ka");
        assert_eq!(ok.email.as_deref(), Some("ana@exemplo.invalid"));
        assert!(conferir_jwt(TOK_AUD_TEXTO, &k, &cfg(), AGORA).is_ok());
    }

    #[test]
    fn cada_defeito_tem_seu_motivo() {
        let k = chaves(JWKS_A);
        let c = cfg();
        let casos = [
            ("", MotivoAccess::Ausente),
            ("a.b", MotivoAccess::Malformado),
            (TOK_HS256, MotivoAccess::AlgoritmoRecusado),
            (TOK_KID_DESCONHECIDO, MotivoAccess::ChaveDesconhecida),
            (TOK_B, MotivoAccess::ChaveDesconhecida),
            (TOK_ADULTERADO, MotivoAccess::AssinaturaInvalida),
            (
                TOK_ASSINADO_POR_B_COM_KID_A,
                MotivoAccess::AssinaturaInvalida,
            ),
            (TOK_ISS_ERRADO, MotivoAccess::EmissorErrado),
            (TOK_AUD_ERRADA, MotivoAccess::AudienciaErrada),
            (TOK_VENCIDO, MotivoAccess::Vencido),
            (TOK_SEM_EXP, MotivoAccess::Vencido),
            (TOK_FUTURO, MotivoAccess::AindaNaoValido),
        ];
        for (t, m) in casos {
            assert_eq!(conferir_jwt(t, &k, &c, AGORA), Err(m), "{m:?}");
        }
        // `alg: none` montado à mão.
        let nada = format!(
            "{}.{}.",
            util::b64(br#"{"alg":"none","kid":"ka"}"#),
            TOK_A.split('.').nth(1).unwrap()
        );
        assert_eq!(
            conferir_jwt(&nada, &k, &c, AGORA),
            Err(MotivoAccess::AlgoritmoRecusado)
        );
        // Sem chave nenhuma.
        assert_eq!(
            conferir_jwt(TOK_A, &ChavesAccess::default(), &c, AGORA),
            Err(MotivoAccess::SemChaves)
        );
    }

    #[test]
    fn folga_de_relogio_vale_nos_dois_lados() {
        let k = chaves(JWKS_A);
        let c = cfg();
        // TOK_VENCIDO vence em 1700000600.
        assert!(conferir_jwt(TOK_VENCIDO, &k, &c, 1_700_000_600 + 60).is_ok());
        assert_eq!(
            conferir_jwt(TOK_VENCIDO, &k, &c, 1_700_000_600 + 61),
            Err(MotivoAccess::Vencido)
        );
        // TOK_A vale a partir de 1700000000.
        assert!(conferir_jwt(TOK_A, &k, &c, 1_700_000_000 - 60).is_ok());
        assert_eq!(
            conferir_jwt(TOK_A, &k, &c, 1_700_000_000 - 61),
            Err(MotivoAccess::AindaNaoValido)
        );
    }

    #[test]
    fn jwks_so_aceita_rsa_de_assinatura() {
        let k = chaves(JWKS_AB);
        assert_eq!(k.por_kid.len(), 2);
        assert!(ler_jwks(r#"{"keys":[]}"#).is_err());
        assert!(
            ler_jwks(r#"{"keys":[{"kid":"x","kty":"EC","crv":"P-256","x":"AA","y":"AA"}]}"#)
                .is_err()
        );
        // Módulo curto demais.
        assert!(ler_jwks(r#"{"keys":[{"kid":"x","kty":"RSA","n":"AQAB","e":"AQAB"}]}"#).is_err());
        assert!(ler_jwks("lixo").is_err());
    }

    #[test]
    fn der_de_chave_rsa() {
        // n = 0x80 0x01 (bit alto ligado: ganha zero à frente), e = 65537.
        assert_eq!(
            rsa_der(&[0x80, 0x01], &[0x01, 0x00, 0x01]),
            vec![
                0x30, 0x0a, 0x02, 0x03, 0x00, 0x80, 0x01, 0x02, 0x03, 0x01, 0x00, 0x01
            ]
        );
        // Zeros à esquerda saem.
        assert_eq!(
            rsa_der(&[0, 0, 5], &[3]),
            vec![0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x03]
        );
        let mut t = Vec::new();
        der_tamanho(300, &mut t);
        assert_eq!(t, vec![0x82, 0x01, 0x2c]);
    }

    #[test]
    fn configuracao_confere() {
        assert!(ConfigAccess::default().conferir().is_ok());
        assert!(cfg().conferir().is_ok());
        let mut c = cfg();
        c.equipe = "https://x.cloudflareaccess.com".to_owned();
        assert!(c.conferir().is_err());
        let mut c = cfg();
        c.aud.clear();
        assert!(c.conferir().is_err());
        let mut c = cfg();
        c.folga_s = 301;
        assert!(c.conferir().is_err());
        let r: Result<ConfigBorda, _> = toml::from_str(
            "[access]\nmodo = \"observar\"\nequipe = \"eq.cloudflareaccess.com\"\naud = [\"abc\"]\n",
        );
        assert!(r.unwrap().conferir().is_ok());
        let r: Result<ConfigBorda, _> = toml::from_str("[access]\nmodo = \"talvez\"\n");
        assert!(r.is_err());
    }

    #[test]
    fn caminhos_isentos() {
        assert!(caminho_isento("/saude"));
        assert!(caminho_isento("/interno/x"));
        assert!(caminho_isento("/v1/contrato"));
        assert!(caminho_isento("/api/orq/webhooks/fontes/github"));
        assert!(caminho_isento("/api/v1/webhooks/x"));
        assert!(caminho_isento("/.well-known/orquestrador-ensaio/x"));
        assert!(caminho_isento("/api/v1/conexoes/navegadores/extensao/poll"));
        assert!(!caminho_isento("/api/v1/conexoes/navegadores"));
        assert!(!caminho_isento("/api/v1/sessoes"));
        assert!(!caminho_isento("/"));
    }

    #[test]
    fn hosts_webhook_normalizados_e_conferidos() {
        let c: ConfigBorda =
            toml::from_str("hosts_webhook = [\"Nucleo-Hooks.Exemplo.com.\"]\n").unwrap();
        assert!(c.conferir().is_ok());
        assert_eq!(
            c.hosts_webhook_normalizados(),
            vec!["nucleo-hooks.exemplo.com"]
        );
        assert!(ConfigBorda::default().conferir().is_ok());
        assert!(ConfigBorda::default().hosts_webhook.is_empty());
        for ruim in [
            vec!["sem-ponto"],
            vec!["localhost"],
            vec!["com porta.exemplo.com"],
            vec!["x.exemplo.com:443"],
            vec!["https://x.exemplo.com"],
            vec!["a.exemplo.com", "A.exemplo.com."],
        ] {
            let c = ConfigBorda {
                hosts_webhook: ruim.iter().map(|s| (*s).to_owned()).collect(),
                ..ConfigBorda::default()
            };
            assert!(c.conferir().is_err(), "{ruim:?}");
        }
        assert!(host_igual_ou_sob("a.b.com", "b.com"));
        assert!(host_igual_ou_sob("b.com", "b.com"));
        assert!(!host_igual_ou_sob("ab.com", "b.com"));
        assert!(!host_igual_ou_sob("b.com", "a.b.com"));
    }

    #[test]
    fn so_as_rotas_publicas_de_webhook() {
        use axum::http::Method;
        for c in [
            "/api/v1/webhooks/loja",
            "/api/v1/webhooks/0loja_x-1",
            "/api/orq/webhooks/rotinas/so-vigia-saude",
            "/api/orq/webhooks/rotinas/Abc_9-z",
            "/api/orq/webhooks/fontes/github",
            "/api/orq/webhooks/gatilho/Tok_En-9",
            "/api/orq/eventos/externo",
        ] {
            assert!(rota_publica_de_webhook(&Method::POST, c), "{c}");
            assert!(!rota_publica_de_webhook(&Method::GET, c), "{c}");
        }
        for c in [
            "/",
            "/saude",
            "/api/v1/webhooks/",
            "/api/v1/webhooks/a/b",
            "/api/orq/webhooks/fontes",
            "/api/orq/webhooks/entregas",
            "/api/orq/webhooks/entregas/1/reenviar",
            "/api/orq/webhooks/fontes/1/rotacionar",
            "/api/v1/apps",
            "/v1/fluxo",
            "/api/v1/webhooks/Loja",
            "/api/v1/webhooks/-loja",
            "/api/v1/webhooks/_loja",
            "/api/v1/webhooks/lo.ja",
            "/api/orq/webhooks/fontes/GitHub",
            "/api/orq/webhooks/gatilho/",
            "/api/orq/webhooks/gatilho/tok.en",
            "/api/orq/webhooks/gatilho/a/b",
            "/api/orq/webhooks/rotinas/",
            "/api/orq/webhooks/rotinas/a%2Fb",
            "/api/orq/eventos/externo/",
            "/api/orq/eventos/simular",
            "/api/orq/eventos",
        ] {
            assert!(!rota_publica_de_webhook(&Method::POST, c), "{c}");
        }
    }
}
