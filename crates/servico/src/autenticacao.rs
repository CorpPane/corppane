//! Pessoa e autenticação mínima da interface de consumo (S-4, S-5).
//!
//! Uma abstração só (`Autenticador`) devolve `{pessoa, nome, papel,
//! tipo_ator}`. Provedor desta parte: tokens configurados, guardados só
//! por resumo SHA-256 e comparados em tempo constante. O token só vale em
//! `Authorization: Bearer` ou no cookie `motor_sessao` (o servidor o
//! emitiria com `HttpOnly; Secure; SameSite=Strict`), nunca na URL. O
//! proxy confiável (S-5, item 2) fica para a parte 2 e está desligado.
//!
//! A identidade de um nó nunca passa por aqui (S-2): o canal dos nós é
//! outro ouvinte, e nada do contrato vira token de consumo.

use std::net::SocketAddr;

use axum::http::HeaderMap;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::config::{Papel, TipoAtor, Token};
use crate::util;

pub const COOKIE: &str = "motor_sessao";

#[derive(Debug, Clone, Serialize)]
pub struct Ator {
    pub pessoa: String,
    pub nome: String,
    pub papel: Papel,
    pub tipo_ator: TipoAtor,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub escopos: Vec<String>,
}

impl Ator {
    pub fn admin(&self) -> bool {
        self.papel == Papel::Administrador
    }
    pub fn humano(&self) -> bool {
        self.tipo_ator == TipoAtor::Pessoa
    }
    pub fn tem_escopo(&self, escopo: &str) -> bool {
        self.escopos.iter().any(|e| e == escopo)
    }
}

/// A abstração única (S-5): trocar o provedor não mexe nas rotas nem nas
/// regras de autorização.
pub trait Autenticador: Send + Sync {
    fn autenticar(
        &self,
        cabecalhos: &HeaderMap,
        consulta: Option<&str>,
        par: SocketAddr,
    ) -> Result<Ator, &'static str>;
}

pub struct Tokens {
    lista: Vec<([u8; 32], Ator)>,
}

impl Tokens {
    pub fn da_config(t: &[Token]) -> Tokens {
        let mut lista = Vec::new();
        for x in t {
            let hex = x.resumo.trim_start_matches("sha256:");
            let mut r = [0u8; 32];
            let ok = hex.len() == 64
                && (0..32).all(|i| match u8::from_str_radix(&hex[2 * i..2 * i + 2], 16) {
                    Ok(b) => {
                        r[i] = b;
                        true
                    }
                    Err(_) => false,
                });
            if ok {
                lista.push((
                    r,
                    Ator {
                        pessoa: x.pessoa.clone(),
                        nome: x.nome.clone(),
                        papel: x.papel,
                        tipo_ator: x.tipo_ator,
                        escopos: x.escopos.clone(),
                    },
                ));
            }
        }
        Tokens { lista }
    }
}

/// Parâmetros de URL que pareceriam token: recusados, para ninguém achar
/// que funcionam (S-5).
pub const TOKEN_NA_URL: &str = "token não vale em parâmetro de URL";

/// Inclui os dois nomes do cookie de navegador e parâmetros sensíveis (C-11, CM-18).
pub const PARAMETROS_PROIBIDOS: &[&str] = &[
    "token",
    "access_token",
    "bearer",
    "auth",
    "authorization",
    "key",
    "secret",
    "senha",
    "password",
    "ticket",
    "bilhete",
    "refresh_token",
    "id_token",
    "jwt",
    "api_key",
    "apikey",
    "codigo_pareamento",
    "device_token",
    "orq_at",
    "orq_rt",
    "session",
    COOKIE,
    "motor_web",
    "__host-motor_web",
];

/// A consulta traz parâmetro que pareceria credencial? O nome é comparado
/// sem caixa e depois de desfazer `%XX` e `+`.
pub fn parametro_proibido(consulta: Option<&str>) -> bool {
    let Some(q) = consulta else { return false };
    q.split('&').any(|par| {
        let k = par.split('=').next().unwrap_or_default();
        let k = desfazer_porcento(k).to_ascii_lowercase();
        PARAMETROS_PROIBIDOS.contains(&k.trim())
    })
}

pub(crate) fn desfazer_porcento(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                if let (Some(a), Some(c)) = (hex(b[i + 1]), hex(b[i + 2])) {
                    out.push(a << 4 | c);
                    i += 3;
                    continue;
                }
                out.push(b'%');
            }
            b'+' => out.push(b' '),
            x => out.push(x),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Extrai token de `Authorization: Bearer <token>`.
/// O cookie legado `motor_sessao` foi desativado em CM-3.2 (só sessão web `__Host-motor_web` / `motor_web`).
pub fn token_do_pedido(c: &HeaderMap) -> Option<String> {
    if let Some(v) = c.get(axum::http::header::AUTHORIZATION) {
        let v = v.to_str().ok()?;
        return v.strip_prefix("Bearer ").map(|t| t.trim().to_owned());
    }
    None
}

impl Autenticador for Tokens {
    fn autenticar(
        &self,
        c: &HeaderMap,
        consulta: Option<&str>,
        _par: SocketAddr,
    ) -> Result<Ator, &'static str> {
        // O filtro (`seguranca::autenticar`) já recusa antes de qualquer
        // provedor; aqui fica a mesma regra para quem chamar direto.
        if parametro_proibido(consulta) {
            return Err(TOKEN_NA_URL);
        }
        let Some(t) = token_do_pedido(c) else {
            return Err("sem credencial");
        };
        if t.is_empty() || t.len() > 512 {
            return Err("credencial inválida");
        }
        let r: [u8; 32] = Sha256::digest(t.as_bytes()).into();
        // Confere contra todos, sem sair cedo (tempo constante na lista).
        let mut achado: Option<&Ator> = None;
        for (h, a) in &self.lista {
            if util::iguais(h, &r) {
                achado = Some(a);
            }
        }
        achado.cloned().ok_or("credencial inválida")
    }
}

/// Gera um token novo de 256 bits e o resumo para a configuração.
pub fn gerar_token() -> Result<(String, String), String> {
    let t = format!("mst_{}", util::b64(&util::aleatorio::<32>()?));
    let r = format!("sha256:{}", util::sha256_hex(t.as_bytes()));
    Ok((t, r))
}

// ------------------------------------------------------------ proxy confiável

/// Cabeçalho de identidade do proxy confiável (S-5, item 2).
pub const CABECALHO_PROXY: &str = "x-motor-identidade";

/// Validade máxima de uma identidade assinada pelo proxy (S-5).
pub const VALIDADE_PROXY_S: i64 = 60;

type HmacSha256 = hmac::Hmac<sha2::Sha256>;

/// Proxy confiável em endereço local (S-5, item 2). O cabeçalho é
/// `X-Motor-Identidade: <carga>.<assinatura>`, com `carga` o JSON
/// `{pessoa, nome, papel, tipo_ator, expira_em}` em base64url sem
/// preenchimento e `assinatura` o HMAC-SHA256 (RFC 2104) de `carga` com a
/// chave dedicada, também em base64url.
pub struct Proxy {
    chave: Vec<u8>,
}

impl Proxy {
    pub fn novo(chave: Vec<u8>) -> Proxy {
        Proxy { chave }
    }

    /// Assina uma carga (o proxy e os testes usam a mesma regra).
    pub fn assinar(chave: &[u8], carga: &str) -> String {
        use hmac::{KeyInit, Mac};
        let Ok(mut m) = <HmacSha256 as KeyInit>::new_from_slice(chave) else {
            return String::new();
        };
        m.update(carga.as_bytes());
        util::b64(&m.finalize().into_bytes())
    }

    fn conferir(&self, valor: &str, par: SocketAddr) -> Result<Ator, &'static str> {
        use hmac::{KeyInit, Mac};
        // Fora de endereço local: 401, mesmo com assinatura válida.
        if !par.ip().is_loopback() {
            return Err("proxy confiável só em endereço local");
        }
        let (carga, assinatura) = valor
            .split_once('.')
            .ok_or("identidade do proxy inválida")?;
        let assinatura = util::de_b64(assinatura).ok_or("identidade do proxy inválida")?;
        let mut m = <HmacSha256 as KeyInit>::new_from_slice(&self.chave)
            .map_err(|_| "identidade do proxy inválida")?;
        m.update(carga.as_bytes());
        // `verify_slice` compara em tempo constante.
        m.verify_slice(&assinatura)
            .map_err(|_| "assinatura do proxy inválida")?;
        let j: serde_json::Value = util::de_b64(carga)
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or("identidade do proxy inválida")?;
        let expira = j["expira_em"]
            .as_str()
            .and_then(|t| {
                time::OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339).ok()
            })
            .ok_or("identidade do proxy sem expira_em")?
            .unix_timestamp();
        let agora = util::agora_unix();
        if expira <= agora {
            return Err("identidade do proxy vencida");
        }
        if expira - agora > VALIDADE_PROXY_S {
            return Err("identidade do proxy com validade acima de 60 s");
        }
        let pessoa = j["pessoa"].as_str().filter(|p| util::pessoa_valida(p));
        let nome = j["nome"]
            .as_str()
            .filter(|n| !n.is_empty() && n.chars().count() <= 120);
        let papel = serde_json::from_value::<Papel>(j["papel"].clone()).ok();
        let tipo = serde_json::from_value::<TipoAtor>(j["tipo_ator"].clone()).ok();
        match (pessoa, nome, papel, tipo) {
            (Some(p), Some(n), Some(papel), Some(tipo_ator)) => Ok(Ator {
                pessoa: p.into(),
                nome: n.into(),
                papel,
                tipo_ator,
                escopos: Vec::new(),
            }),
            _ => Err("identidade do proxy incompleta"),
        }
    }
}

/// Como o pedido chegou autenticado (S-6 trata cookie e proxy como
/// credencial de ambiente, que o navegador manda sozinho).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    Bearer,
    Cookie,
    Proxy,
    Nenhuma,
}

pub fn via(c: &HeaderMap) -> Via {
    if c.contains_key(CABECALHO_PROXY) {
        Via::Proxy
    } else if c.contains_key(axum::http::header::AUTHORIZATION) {
        Via::Bearer
    } else if crate::sessao_web::tem_cookie_web(c) {
        Via::Cookie
    } else {
        Via::Nenhuma
    }
}

/// Os provedores configurados atrás da abstração única (S-5).
pub struct Provedores {
    pub tokens: Tokens,
    pub proxy: Option<Proxy>,
}

impl Autenticador for Provedores {
    fn autenticar(
        &self,
        c: &HeaderMap,
        consulta: Option<&str>,
        par: SocketAddr,
    ) -> Result<Ator, &'static str> {
        if let Some(v) = c.get(CABECALHO_PROXY) {
            // Cabeçalho do proxy sem proxy ligado: recusa, não ignora.
            let Some(p) = &self.proxy else {
                return Err("proxy confiável desligado");
            };
            if c.contains_key(axum::http::header::AUTHORIZATION) {
                return Err("credenciais misturadas");
            }
            let v = v.to_str().map_err(|_| "identidade do proxy inválida")?;
            return p.conferir(v, par);
        }
        self.tokens.autenticar(c, consulta, par)
    }
}
