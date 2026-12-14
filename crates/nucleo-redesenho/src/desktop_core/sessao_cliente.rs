#![forbid(unsafe_code)]

//! Gerenciador de sessão do cliente Desktop com DPoP (RFC 9449 + `ath`), rotação coalescida
//! de `refresh_token` em `401` com janela de graça `30 s` e limpeza total do cofre/cache
//! exclusivamente em `401 aparelho_revogado` (`CM-11..14`, `CM-18`, `CM-37`, `D-19`, `D-20`).

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use nucleo_subir::c4::dominios_e_proxy::PARAMETROS_PROIBIDOS;
use nucleo_subir::c4::{
    SegredoTexto, codificar_base64url_sem_padding, decodificar_base64url_sem_padding,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock};
use url::form_urlencoded;

use crate::desktop_core::guarda_partida::PermissaoPartida;
use crate::desktop_core::midia_proxy::validar_caminho_query_relativo;
use crate::desktop_core::{ErroDesktop, gerar_id_opaco_128bits, tem_controle_c0_c1};

/// Janela de graça idempotente do servidor na rotação de `refresh_token` (`30 s`, `CM-12.3`).
pub const JANELA_GRACA_REFRESH_S: i64 = 30;

const PARAMETROS_PROIBIDOS_EXTRA: &[&str] = &["motor_sessao", "token_confirmacao"];

/// Futuro boxed padrão usado pelas traits assíncronas injetáveis de `desktop_core`.
pub type FutDesktopCore<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Algoritmo da chave de hardware do aparelho (`CM-8`, `CM-11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlgoritmoChave {
    Ed25519,
    P256,
}

impl AlgoritmoChave {
    pub const fn alg_jwt(&self) -> &'static str {
        match self {
            Self::Ed25519 => "EdDSA",
            Self::P256 => "ES256",
        }
    }

    pub const fn kty_jwk(&self) -> &'static str {
        match self {
            Self::Ed25519 => "OKP",
            Self::P256 => "EC",
        }
    }

    pub const fn crv_jwk(&self) -> &'static str {
        match self {
            Self::Ed25519 => "Ed25519",
            Self::P256 => "P-256",
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::P256 => "p256",
        }
    }
}

/// Escopo do aparelho imposto no servidor e refletido na sessão local (`CM-13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoAparelho {
    Leitura,
    Operacao,
    Admin,
}

impl EscopoAparelho {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Leitura => "leitura",
            Self::Operacao => "operacao",
            Self::Admin => "admin",
        }
    }

    pub const fn permite_nivel3(&self) -> bool {
        matches!(self, Self::Admin)
    }
}

/// Credenciais mantidas exclusivamente na camada Rust/cofre do SO (`D-19`, `CM-37`, `CM-39.2`).
/// `Debug` é integralmente redigido para impedir vazamento de tokens em logs.
#[derive(Clone)]
pub struct CredenciaisSessao {
    pub aparelho_id: String,
    pub host_base: String,
    pub escopo: EscopoAparelho,
    pub access_token: SegredoTexto,
    pub access_expira_em_s: i64,
    pub refresh_token: SegredoTexto,
    pub refresh_expira_em_s: i64,
    pub avisos_ler_token: Option<SegredoTexto>,
}

impl fmt::Debug for CredenciaisSessao {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredenciaisSessao")
            .field("aparelho_id", &self.aparelho_id)
            .field("host_base", &self.host_base)
            .field("escopo", &self.escopo)
            .field("access_token", &"[REDACTED]")
            .field("access_expira_em_s", &self.access_expira_em_s)
            .field("refresh_token", &"[REDACTED]")
            .field("refresh_expira_em_s", &self.refresh_expira_em_s)
            .field(
                "avisos_ler_token",
                &self.avisos_ler_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Metadados não secretos devolvidos ao JavaScript por `auth.estadoSessao()` (`CM-42.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoSessaoJs {
    pub autenticado: bool,
    pub aparelho_id: Option<String>,
    pub escopo: Option<EscopoAparelho>,
    pub host_base: Option<String>,
}

/// Requisição HTTP bruta enviada ao `ClienteHttpDesktop`.
#[derive(Clone, PartialEq, Eq)]
pub struct RequisicaoHttpDesktop {
    pub metodo: String,
    pub url_completa: String,
    pub rota: String,
    pub cabecalhos: BTreeMap<String, String>,
    pub corpo: Option<Vec<u8>>,
}

impl fmt::Debug for RequisicaoHttpDesktop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cabecalhos_seguros: BTreeMap<&str, &str> = self
            .cabecalhos
            .iter()
            .map(|(k, v)| {
                let redigir = k.eq_ignore_ascii_case("authorization")
                    || k.eq_ignore_ascii_case("dpop")
                    || k.eq_ignore_ascii_case("cookie");
                (k.as_str(), if redigir { "[REDACTED]" } else { v.as_str() })
            })
            .collect();
        f.debug_struct("RequisicaoHttpDesktop")
            .field("metodo", &self.metodo)
            .field("url_completa", &self.url_completa)
            .field("rota", &self.rota)
            .field("cabecalhos", &cabecalhos_seguros)
            .field("corpo_len", &self.corpo.as_ref().map(Vec::len))
            .finish()
    }
}

/// Resposta HTTP devolvida pelo `ClienteHttpDesktop`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RespostaHttpDesktop {
    pub status: u16,
    pub cabecalhos: BTreeMap<String, String>,
    pub corpo: Vec<u8>,
}

impl RespostaHttpDesktop {
    pub fn json_valor(&self) -> Result<Value, ErroDesktop> {
        serde_json::from_slice(&self.corpo).map_err(|e| {
            ErroDesktop::erro_interno(
                "http.json_invalido",
                format!("Resposta JSON inválida do servidor: {e}"),
            )
        })
    }
}

/// Requisição autenticada de alto nível pela ponte `api.chamar`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequisicaoApiDesktop {
    pub metodo: String,
    pub rota: String,
    pub cabecalhos_extras: BTreeMap<String, String>,
    pub corpo: Option<Vec<u8>>,
}

impl RequisicaoApiDesktop {
    pub fn get(rota: impl Into<String>) -> Self {
        Self {
            metodo: "GET".to_string(),
            rota: rota.into(),
            cabecalhos_extras: BTreeMap::new(),
            corpo: None,
        }
    }

    pub fn post_json(rota: impl Into<String>, corpo: &Value) -> Result<Self, ErroDesktop> {
        let bytes = serde_json::to_vec(corpo).map_err(|e| {
            ErroDesktop::erro_interno(
                "api.serializacao_falhou",
                format!("Falha ao serializar JSON da requisição: {e}"),
            )
        })?;
        let mut cabecalhos_extras = BTreeMap::new();
        cabecalhos_extras.insert("Content-Type".to_string(), "application/json".to_string());
        Ok(Self {
            metodo: "POST".to_string(),
            rota: rota.into(),
            cabecalhos_extras,
            corpo: Some(bytes),
        })
    }
}

/// Porta injetável de transporte HTTP (sem dependência de rede real nos testes).
pub trait ClienteHttpDesktop: Send + Sync {
    fn enviar<'a>(
        &'a self,
        req: RequisicaoHttpDesktop,
    ) -> FutDesktopCore<'a, Result<RespostaHttpDesktop, ErroDesktop>>;
}

/// Porta injetável do cofre de credenciais (DPAPI / Credential Manager / Keychain).
pub trait CofreCredenciaisDesktop: Send + Sync {
    fn carregar(&self) -> Result<Option<CredenciaisSessao>, ErroDesktop>;
    fn salvar(&self, cred: &CredenciaisSessao) -> Result<(), ErroDesktop>;
    fn limpar_tudo(&self) -> Result<(), ErroDesktop>;
}

/// Porta injetável da chave de hardware do aparelho (TPM / Windows Hello).
pub trait AssinadorChaveAparelho: Send + Sync {
    fn algoritmo(&self) -> AlgoritmoChave;
    fn chave_publica_bytes(&self) -> Vec<u8>;
    /// Assina `mensagem`. Em `P256` devolve `r||s` (64 bytes, IEEE P1363, como o
    /// `NCryptSignHash`), nunca DER; quem chama normaliza `s` ([`assinar_para_servidor`]).
    fn assinar(&self, mensagem: &[u8]) -> Result<Vec<u8>, ErroDesktop>;
    /// Mostra `resumo_servidor_exibido` no prompt de presença (Windows Hello) e assina
    /// `mensagem_canonica`, que é a de [`montar_mensagem_nivel3_aparelho`] e não o texto do prompt
    /// (R2-2). Formato da saída igual ao de [`Self::assinar`].
    fn assinar_nivel3_com_presenca(
        &self,
        resumo_servidor_exibido: &str,
        mensagem_canonica: &[u8],
    ) -> Result<Vec<u8>, ErroDesktop>;
    /// `true` só quando a chave tem atestação registrada no servidor (exigida pelo `/confirmar`
    /// com `metodo: "aparelho"`). O desktop ainda não tem atestação de TPM: o padrão é `false`, e
    /// [`confirmar_nivel3`](crate::desktop_core::confirmar_nivel3) segue para a Passkey sem abrir
    /// o Windows Hello (R1-3).
    fn tem_atestacao_aparelho(&self) -> bool {
        false
    }
}

/// Ordem `n` da curva P-256 (big-endian).
pub const ORDEM_P256: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// `n >> 1` da P-256 (big-endian): o maior `s` que o servidor aceita.
pub const METADE_ORDEM_P256: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

/// R2-1: põe `s` na metade baixa (`s <= n/2`, senão `n - s`) numa assinatura P-256 `r||s`
/// de 64 bytes. O servidor (`verificar_com_chave` em `crates/clientes-nativos`) recusa `s` alto
/// nos três pontos: DPoP, prova de posse e Nível 3. É o mesmo algoritmo do `AssinaturaP256.sBaixo`
/// do Swift (comparação big-endian e subtração byte a byte com empréstimo). `r` não muda; entrada
/// com outro tamanho volta como está (quem chama recusa antes, ver [`assinar_para_servidor`]).
pub fn s_baixo_p256(rs: &[u8]) -> Vec<u8> {
    if rs.len() != 64 {
        return rs.to_vec();
    }
    let s = &rs[32..];
    // Fatias de mesmo tamanho: a ordem lexicográfica é a numérica big-endian.
    if s <= &METADE_ORDEM_P256[..] {
        return rs.to_vec();
    }
    // n - s, do byte menos significativo ao mais, com empréstimo (s > n/2 garante n - s > 0).
    let mut novo = [0u8; 32];
    let mut emprestimo = false;
    for ((destino, &o), &b) in novo.iter_mut().zip(ORDEM_P256.iter()).zip(s.iter()).rev() {
        let (d1, e1) = o.overflowing_sub(b);
        let (d2, e2) = d1.overflowing_sub(u8::from(emprestimo));
        *destino = d2;
        emprestimo = e1 || e2;
    }
    let mut saida = Vec::with_capacity(64);
    saida.extend_from_slice(&rs[..32]);
    saida.extend_from_slice(&novo);
    saida
}

/// Prepara para o servidor a assinatura que a porta devolveu: em `P256` exige `r||s` de 64 bytes
/// (o DPoP é JWS e o servidor não aceita DER ali) e normaliza `s`; em `Ed25519` não muda nada.
pub fn assinatura_aparelho_para_servidor(
    algoritmo: AlgoritmoChave,
    assinatura: Vec<u8>,
) -> Result<Vec<u8>, ErroDesktop> {
    match algoritmo {
        AlgoritmoChave::Ed25519 => Ok(assinatura),
        AlgoritmoChave::P256 => {
            if assinatura.len() != 64 {
                return Err(ErroDesktop::erro_interno(
                    "assinatura.p256_formato_invalido",
                    "A chave do aparelho devolveu assinatura P-256 fora do formato r||s de 64 bytes.",
                )
                .com_regra("CM-11"));
            }
            Ok(s_baixo_p256(&assinatura))
        }
    }
}

/// Ponto único de assinatura que vai ao servidor (DPoP e prova de posse do pareamento).
pub fn assinar_para_servidor<A: AssinadorChaveAparelho + ?Sized>(
    assinador: &A,
    mensagem: &[u8],
) -> Result<Vec<u8>, ErroDesktop> {
    let assinatura = assinador.assinar(mensagem)?;
    assinatura_aparelho_para_servidor(assinador.algoritmo(), assinatura)
}

/// Ponto único da assinatura do Nível 3 com presença do usuário (mesma normalização).
pub fn assinar_nivel3_para_servidor<A: AssinadorChaveAparelho + ?Sized>(
    assinador: &A,
    resumo_servidor_exibido: &str,
    mensagem_canonica: &[u8],
) -> Result<Vec<u8>, ErroDesktop> {
    let assinatura =
        assinador.assinar_nivel3_com_presenca(resumo_servidor_exibido, mensagem_canonica)?;
    assinatura_aparelho_para_servidor(assinador.algoritmo(), assinatura)
}

/// Mensagem que o aparelho `admin` assina para confirmar um desafio Nível 3 com o método
/// `aparelho`: os mesmos bytes de `montar_mensagem_nivel3_aparelho` do servidor
/// (`crates/clientes-nativos/src/verificadores.rs`) e do `Nivel3Contrato` das cascas móveis:
/// `"nivel3/biometria-aparelho/v1\0"`, depois `desafio_id` e `acao_hash_sha256`, cada um com o
/// comprimento em u32 big-endian na frente (`anexar_campo_canonico`).
pub fn montar_mensagem_nivel3_aparelho(desafio_id: &str, acao_hash_sha256: &str) -> Vec<u8> {
    fn anexar_campo(buf: &mut Vec<u8>, dados: &[u8]) {
        let tam = u32::try_from(dados.len()).unwrap_or(u32::MAX);
        buf.extend_from_slice(&tam.to_be_bytes());
        buf.extend_from_slice(dados);
    }
    let mut buf = Vec::with_capacity(160);
    buf.extend_from_slice(b"nivel3/biometria-aparelho/v1\0");
    anexar_campo(&mut buf, desafio_id.as_bytes());
    anexar_campo(&mut buf, acao_hash_sha256.as_bytes());
    buf
}

/// Porta injetável de relógio Unix em segundos (determinística nos testes).
pub trait RelogioDesktop: Send + Sync {
    fn agora_unix_s(&self) -> i64;
}

/// Porta injetável para limpeza do cache/fila offline em logout ou `401 aparelho_revogado`.
pub trait LimpadorCacheDesktop: Send + Sync {
    fn limpar_cache_offline<'a>(&'a self) -> FutDesktopCore<'a, Result<(), ErroDesktop>>;
}

/// Valida método HTTP contra a lista fechada da ponte `api.chamar` (`D-20`, `CM-42.2`):
/// aceita exclusivamente `GET`, `HEAD`, `POST`, `PUT`, `PATCH` e `DELETE` (recusa `TRACE`,
/// `CONNECT`, `OPTIONS` e métodos arbitrários).
pub fn validar_metodo_api_desktop(metodo: &str) -> Result<&'static str, ErroDesktop> {
    match metodo.trim().to_ascii_uppercase().as_str() {
        "GET" => Ok("GET"),
        "HEAD" => Ok("HEAD"),
        "POST" => Ok("POST"),
        "PUT" => Ok("PUT"),
        "PATCH" => Ok("PATCH"),
        "DELETE" => Ok("DELETE"),
        outro => Err(ErroDesktop::metodo_nao_permitido(
            "api.metodo_nao_permitido",
            format!("Método HTTP '{outro}' fora da lista fechada da ponte api.chamar."),
        )
        .com_regra("D-20/CM-42.2")),
    }
}

/// Verifica se um nome de cabeçalho está na allowlist fechada da ponte `api.chamar` (`D-20`,
/// `CM-42.2`): apenas `Content-Type`, `Accept`, `If-*` padronizados, `Idempotency-Key` e `Range`.
/// Impede que o JS forje `Sec-Fetch-Site`, `Origin`, `Host`, `X-Nucleo-*`, `Transfer-Encoding`,
/// `Authorization`, `DPoP` ou `Cookie`.
pub fn eh_cabecalho_extra_permitido_api(nome: &str) -> bool {
    let lower = nome.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "content-type"
            | "accept"
            | "idempotency-key"
            | "range"
            | "if-match"
            | "if-none-match"
            | "if-modified-since"
            | "if-unmodified-since"
            | "if-range"
    )
}

/// Valida os cabeçalhos extras vindos do JS contra a lista fechada da ponte `api.chamar`.
pub fn validar_cabecalhos_extras_api(
    cabecalhos: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, ErroDesktop> {
    let mut limpos = BTreeMap::new();
    for (k, v) in cabecalhos {
        if k.trim().is_empty()
            || tem_controle_c0_c1(k)
            || tem_controle_c0_c1(v)
            || !eh_cabecalho_extra_permitido_api(k)
        {
            return Err(ErroDesktop::proibido(
                "api.cabecalho_nao_permitido",
                format!("Cabeçalho '{k}' fora da lista fechada da ponte api.chamar."),
            )
            .com_regra("D-20/CM-42.2"));
        }
        limpos.insert(k.trim().to_string(), v.clone());
    }
    Ok(limpos)
}

/// Valida rota da ponte `api.chamar` (`D-20`, `CM-42.2`, `CM-18`):
/// aceita exclusivamente `/api/v1/*` e `/api/orq/*`, aplicando o bloqueio de `%2e`, `%2f`, `%5c`,
/// `%00` e `@` apenas ao caminho (antes de `?`) e validando o parâmetro `caminho` decodificado na
/// query (permitindo subpastas como `caminho=midia%2Flogo.png` e nomes com `@`).
pub fn validar_rota_api_desktop(rota: &str) -> Result<(), ErroDesktop> {
    if rota.is_empty()
        || rota.len() > 4096
        || tem_controle_c0_c1(rota)
        || rota.chars().any(char::is_whitespace)
        || rota.contains('\\')
        || rota.contains("://")
        || rota.contains('#')
    {
        return Err(ErroDesktop::proibido(
            "api.rota_invalida",
            "Rota contém caracteres ou sequência proibida.",
        )
        .com_regra("D-20/CM-42.2"));
    }

    let (caminho, query_opt) = match rota.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (rota, None),
    };

    if caminho.contains('@') {
        return Err(ErroDesktop::proibido(
            "api.rota_invalida",
            "Caminho da rota não pode conter '@'.",
        )
        .com_regra("D-20/CM-42.2"));
    }

    let caminho_lower = caminho.to_ascii_lowercase();
    if caminho_lower.contains("%2e")
        || caminho_lower.contains("%2f")
        || caminho_lower.contains("%5c")
        || caminho_lower.contains("%00")
    {
        return Err(ErroDesktop::proibido(
            "api.rota_encoding_proibido",
            "Caminho da rota contém codificação proibida (%2e/%2f/%5c/%00).",
        )
        .com_regra("D-20/CM-42.2"));
    }

    if !(caminho.starts_with("/api/v1/") || caminho.starts_with("/api/orq/")) {
        return Err(ErroDesktop::proibido(
            "api.rota_fora_allowlist",
            "A ponte aceita exclusivamente rotas sob /api/v1/* ou /api/orq/*.",
        )
        .com_regra("D-20/CM-42.2"));
    }

    if caminho.split('/').any(|seg| seg == "." || seg == "..") {
        return Err(ErroDesktop::proibido(
            "api.rota_traversal",
            "Segmentos '.' e '..' são proibidos na rota da API.",
        )
        .com_regra("D-20/CM-42.2"));
    }

    if let Some(q) = query_opt {
        if q.to_ascii_lowercase().contains("%00") {
            return Err(ErroDesktop::proibido(
                "api.query_nulo_proibido",
                "Byte nulo codificado (%00) é proibido na query string.",
            )
            .com_regra("D-20/CM-42.2"));
        }
        for (k, v) in form_urlencoded::parse(q.as_bytes()) {
            let kl = k.trim().to_ascii_lowercase();
            if PARAMETROS_PROIBIDOS.contains(&kl.as_str())
                || PARAMETROS_PROIBIDOS_EXTRA.contains(&kl.as_str())
            {
                return Err(ErroDesktop::nao_autenticado(
                    "contrato.parametro_proibido",
                    "Parâmetro sensível proibido em query string (CM-18).",
                )
                .com_regra("CM-18/D-20"));
            }
            if kl == "caminho" {
                validar_caminho_query_relativo(&v)?;
            }
        }
    }

    Ok(())
}

/// Calcula o claim `ath` (`base64url_no_pad(SHA-256(token))`, RFC 9449 / `CM-11.2`).
pub fn calcular_ath(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    codificar_base64url_sem_padding(&digest)
}

/// JWK pública do cabeçalho DPoP como o servidor confere (`jwk_igual_a_registrada`): `OKP`/`x` em
/// Ed25519; `EC` com `x` e `y` de 32 bytes em P-256, a partir da chave SEC1 não comprimida
/// (65 bytes, `0x04 || x || y`). Chave P-256 em outro formato falha fechado.
fn jwk_publica_dpop(alg: AlgoritmoChave, chave_publica: &[u8]) -> Result<Value, ErroDesktop> {
    match alg {
        AlgoritmoChave::Ed25519 => Ok(json!({
            "kty": alg.kty_jwk(),
            "crv": alg.crv_jwk(),
            "x": codificar_base64url_sem_padding(chave_publica),
        })),
        AlgoritmoChave::P256 => {
            if chave_publica.len() != 65 || chave_publica[0] != 0x04 {
                return Err(ErroDesktop::erro_interno(
                    "dpop.chave_p256_formato_invalido",
                    "Chave P-256 do aparelho fora do formato SEC1 não comprimido (65 bytes).",
                )
                .com_regra("CM-11"));
            }
            Ok(json!({
                "kty": alg.kty_jwk(),
                "crv": alg.crv_jwk(),
                "x": codificar_base64url_sem_padding(&chave_publica[1..33]),
                "y": codificar_base64url_sem_padding(&chave_publica[33..65]),
            }))
        }
    }
}

/// Constrói uma prova DPoP assinada pela chave do aparelho (`CM-11`, `CM-12.2`):
/// `htm`, `htu` (sem fragmento/query), `iat`, `jti` (CSPRNG >= 128 bits) e `ath` opcional.
pub fn construir_prova_dpop<A: AssinadorChaveAparelho + ?Sized>(
    assinador: &A,
    metodo_http: &str,
    htu_sem_fragmento: &str,
    iat_unix_s: i64,
    token_vinculado: Option<&str>,
) -> Result<String, ErroDesktop> {
    let htm = metodo_http.trim().to_ascii_uppercase();
    if htm.is_empty() || !htm.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(ErroDesktop::entrada_invalida(
            "dpop.metodo_invalido",
            "Método HTTP inválido para prova DPoP.",
        )
        .com_regra("CM-11"));
    }

    let htu_limpo = htu_sem_fragmento
        .split('#')
        .next()
        .unwrap_or(htu_sem_fragmento)
        .split('?')
        .next()
        .unwrap_or(htu_sem_fragmento);

    let alg = assinador.algoritmo();
    let jwk = jwk_publica_dpop(alg, &assinador.chave_publica_bytes())?;
    let header_json = json!({
        "typ": "dpop+jwt",
        "alg": alg.alg_jwt(),
        "jwk": jwk,
    });

    let jti = gerar_id_opaco_128bits()?;
    let mut payload_obj = serde_json::Map::new();
    payload_obj.insert("htm".to_string(), Value::String(htm));
    payload_obj.insert("htu".to_string(), Value::String(htu_limpo.to_string()));
    payload_obj.insert("iat".to_string(), Value::Number(iat_unix_s.into()));
    payload_obj.insert("jti".to_string(), Value::String(jti));
    if let Some(tok) = token_vinculado {
        payload_obj.insert("ath".to_string(), Value::String(calcular_ath(tok)));
    }

    let header_bytes = serde_json::to_vec(&header_json).map_err(|e| {
        ErroDesktop::erro_interno(
            "dpop.header_falhou",
            format!("Falha ao serializar header DPoP: {e}"),
        )
    })?;
    let payload_bytes = serde_json::to_vec(&Value::Object(payload_obj)).map_err(|e| {
        ErroDesktop::erro_interno(
            "dpop.payload_falhou",
            format!("Falha ao serializar payload DPoP: {e}"),
        )
    })?;

    let parte_h = codificar_base64url_sem_padding(&header_bytes);
    let parte_p = codificar_base64url_sem_padding(&payload_bytes);
    let signing_input = format!("{parte_h}.{parte_p}");
    let assinatura = assinar_para_servidor(assinador, signing_input.as_bytes())?;
    let parte_s = codificar_base64url_sem_padding(&assinatura);

    Ok(format!("{signing_input}.{parte_s}"))
}

/// Payload decodificado de uma prova DPoP para inspeção e auditoria.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadDpopInspecionado {
    pub htm: String,
    pub htu: String,
    pub iat: i64,
    pub jti: String,
    pub ath: Option<String>,
}

/// Decodifica o payload de um JWT DPoP gerado (sem confiar em assinatura externa).
pub fn inspecionar_payload_dpop(jwt: &str) -> Result<PayloadDpopInspecionado, ErroDesktop> {
    let mut partes = jwt.split('.');
    let Some(_h) = partes.next() else {
        return Err(ErroDesktop::entrada_invalida(
            "dpop.jwt_invalido",
            "JWT DPoP vazio.",
        ));
    };
    let Some(p) = partes.next() else {
        return Err(ErroDesktop::entrada_invalida(
            "dpop.jwt_invalido",
            "JWT DPoP sem payload.",
        ));
    };
    let Some(_s) = partes.next() else {
        return Err(ErroDesktop::entrada_invalida(
            "dpop.jwt_invalido",
            "JWT DPoP sem assinatura.",
        ));
    };
    if partes.next().is_some() {
        return Err(ErroDesktop::entrada_invalida(
            "dpop.jwt_invalido",
            "JWT DPoP com segmentos extras.",
        ));
    }
    let bytes = decodificar_base64url_sem_padding(p).ok_or_else(|| {
        ErroDesktop::entrada_invalida(
            "dpop.payload_base64_invalido",
            "Base64URL inválido no DPoP.",
        )
    })?;
    serde_json::from_slice(&bytes).map_err(|e| {
        ErroDesktop::entrada_invalida(
            "dpop.payload_json_invalido",
            format!("Payload DPoP inválido: {e}"),
        )
    })
}

/// Retorna `true` se e somente se a resposta HTTP representa exatamente `401 aparelho_revogado`
/// (`CM-14.3`, `CM-36.2`, `CM-37.3`).
pub fn eh_erro_aparelho_revogado(resp: &RespostaHttpDesktop) -> bool {
    if resp.status != 401 {
        return false;
    }
    if let Ok(v) = serde_json::from_slice::<Value>(&resp.corpo) {
        if v.get("codigo").and_then(Value::as_str) == Some("aparelho_revogado") {
            return true;
        }
        if v.get("erro")
            .and_then(|e| e.get("codigo"))
            .and_then(Value::as_str)
            == Some("aparelho_revogado")
        {
            return true;
        }
    }
    std::str::from_utf8(&resp.corpo).is_ok_and(|s| s.contains("aparelho_revogado"))
}

#[derive(Debug, Deserialize)]
struct RespostaRenovarToken {
    access_token: String,
    expira_em: i64,
    refresh_token: String,
    refresh_expira_em: i64,
    #[serde(default)]
    escopo: Option<EscopoAparelho>,
    #[serde(default)]
    avisos_ler_token: Option<String>,
}

/// Gerenciador de sessão autenticado do App Desktop (`CM-11..14`, `D-19`, `D-20`):
/// - Retém 100% dos tokens no cofre (`CofreCredenciaisDesktop`) e em memória redigida.
/// - Anexa `Authorization: Bearer` + `DPoP` (com `ath`) automaticamente.
/// - Coalesce renovações simultâneas de `refresh_token` em `401` (1 único `POST /api/v1/aparelhos/renovar`
///   por geração, respeitando janela de graça de `30 s` em perda de resposta).
/// - Executa limpeza total do cofre + cache offline **somente** em `401 aparelho_revogado` ou `sair()`.
pub struct GerenciadorSessaoDesktop {
    cliente: Arc<dyn ClienteHttpDesktop>,
    cofre: Arc<dyn CofreCredenciaisDesktop>,
    assinador: Arc<dyn AssinadorChaveAparelho>,
    relogio: Arc<dyn RelogioDesktop>,
    limpador_cache: Arc<dyn LimpadorCacheDesktop>,
    estado: RwLock<Option<CredenciaisSessao>>,
    geracao: AtomicU64,
    trava_renovacao: Mutex<()>,
}

impl fmt::Debug for GerenciadorSessaoDesktop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GerenciadorSessaoDesktop")
            .field("geracao", &self.geracao.load(Ordering::Acquire))
            .finish()
    }
}

impl GerenciadorSessaoDesktop {
    /// Inicializa o gerenciador de sessão exigindo explicitamente o testemunho `PermissaoPartida`
    /// emitido pela guarda de partida (`CM-44`, `D-24.2`, `R1-DSK-04`), impedindo carregar o cofre
    /// quando qualquer flag de depuração remota foi detectada.
    pub fn novo(
        permissao_partida: &PermissaoPartida,
        cliente: Arc<dyn ClienteHttpDesktop>,
        cofre: Arc<dyn CofreCredenciaisDesktop>,
        assinador: Arc<dyn AssinadorChaveAparelho>,
        relogio: Arc<dyn RelogioDesktop>,
        limpador_cache: Arc<dyn LimpadorCacheDesktop>,
    ) -> Result<Self, ErroDesktop> {
        if !permissao_partida.pode_carregar_cofre() {
            return Err(ErroDesktop::proibido(
                "partida.cofre_bloqueado",
                "Permissão de partida não autoriza carregar credenciais do cofre.",
            )
            .com_regra("CM-44/D-24.2/R1-DSK-04"));
        }
        let inicial = cofre.carregar()?;
        Ok(Self {
            cliente,
            cofre,
            assinador,
            relogio,
            limpador_cache,
            estado: RwLock::new(inicial),
            geracao: AtomicU64::new(1),
            trava_renovacao: Mutex::new(()),
        })
    }

    pub fn cliente(&self) -> &Arc<dyn ClienteHttpDesktop> {
        &self.cliente
    }

    pub fn assinador(&self) -> &Arc<dyn AssinadorChaveAparelho> {
        &self.assinador
    }

    pub fn relogio(&self) -> &Arc<dyn RelogioDesktop> {
        &self.relogio
    }

    /// Salva uma sessão recém-pareada no cofre e na memória residente.
    pub async fn gravar_sessao(&self, cred: CredenciaisSessao) -> Result<(), ErroDesktop> {
        self.cofre.salvar(&cred)?;
        let mut guarda = self.estado.write().await;
        *guarda = Some(cred);
        self.geracao.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    /// Devolve exclusivamente metadados não secretos para `auth.estadoSessao()` (`CM-42.2`).
    pub async fn estado_sessao_js(&self) -> EstadoSessaoJs {
        let guarda = self.estado.read().await;
        match guarda.as_ref() {
            Some(c) => EstadoSessaoJs {
                autenticado: true,
                aparelho_id: Some(c.aparelho_id.clone()),
                escopo: Some(c.escopo),
                host_base: Some(c.host_base.clone()),
            },
            None => EstadoSessaoJs {
                autenticado: false,
                aparelho_id: None,
                escopo: None,
                host_base: None,
            },
        }
    }

    pub async fn escopo_atual(&self) -> Option<EscopoAparelho> {
        self.estado.read().await.as_ref().map(|c| c.escopo)
    }

    /// Executa uma requisição autenticada na allowlist `/api/v1/*` ou `/api/orq/*`:
    /// - Valida método e cabeçalhos extras contra listas fechadas (`D-20`, `CM-42.2`).
    /// - Anexa `Authorization: Bearer` + `DPoP` (com `ath`).
    /// - Em `401` comum (token expirado), executa rotação coalescida de `refresh_token` e repete 1×.
    /// - Em `401 aparelho_revogado`, limpa integralmente cofre e cache offline e retorna erro.
    pub async fn chamar_api(
        &self,
        req: RequisicaoApiDesktop,
    ) -> Result<RespostaHttpDesktop, ErroDesktop> {
        self.chamar_api_interno(req, None).await
    }

    /// Canal interno exclusivo do módulo `pareamento_nivel3` para anexar `X-Nivel3-Desafio-Id`
    /// após validação da allowlist da requisição, sem jamais expor esse cabeçalho ao JS.
    pub(crate) async fn chamar_api_com_desafio_nivel3(
        &self,
        req: RequisicaoApiDesktop,
        desafio_id: &str,
    ) -> Result<RespostaHttpDesktop, ErroDesktop> {
        self.chamar_api_interno(req, Some(desafio_id)).await
    }

    async fn chamar_api_interno(
        &self,
        req: RequisicaoApiDesktop,
        desafio_nivel3_interno: Option<&str>,
    ) -> Result<RespostaHttpDesktop, ErroDesktop> {
        let metodo_canonico = validar_metodo_api_desktop(&req.metodo)?;
        validar_rota_api_desktop(&req.rota)?;
        let cabecalhos_validados = validar_cabecalhos_extras_api(&req.cabecalhos_extras)?;

        let (geracao_inicial, cred_inicial) = self.snapshot_credenciais().await?;
        let primeira_resp = self
            .enviar_com_credencial(
                &cred_inicial,
                metodo_canonico,
                &req.rota,
                &cabecalhos_validados,
                req.corpo.as_deref(),
                desafio_nivel3_interno,
            )
            .await?;

        if eh_erro_aparelho_revogado(&primeira_resp) {
            self.executar_limpeza_revogacao().await?;
            return Err(ErroDesktop::nao_autenticado(
                "aparelho_revogado",
                "Aparelho revogado pelo servidor; cofre e cache local limpos.",
            )
            .com_regra("CM-14.3/CM-37.3"));
        }

        if primeira_resp.status != 401 {
            return Ok(primeira_resp);
        }

        // 401 de access_token expirado -> rotação coalescida (singleflight por geração).
        let cred_renovada = self.renovar_coalescido(geracao_inicial).await?;
        let segunda_resp = self
            .enviar_com_credencial(
                &cred_renovada,
                metodo_canonico,
                &req.rota,
                &cabecalhos_validados,
                req.corpo.as_deref(),
                desafio_nivel3_interno,
            )
            .await?;

        if eh_erro_aparelho_revogado(&segunda_resp) {
            self.executar_limpeza_revogacao().await?;
            return Err(ErroDesktop::nao_autenticado(
                "aparelho_revogado",
                "Aparelho revogado após renovação; cofre e cache local limpos.",
            )
            .com_regra("CM-14.3/CM-37.3"));
        }

        Ok(segunda_resp)
    }

    /// Encerra a sessão explicitamente (`POST /api/v1/aparelhos/sair`) e limpa cofre + cache local.
    pub async fn sair(&self) -> Result<(), ErroDesktop> {
        if let Ok((_, cred)) = self.snapshot_credenciais().await {
            let vazios = BTreeMap::new();
            let _ = self
                .enviar_com_credencial(&cred, "POST", "/api/v1/aparelhos/sair", &vazios, None, None)
                .await;
        }
        self.executar_limpeza_revogacao().await
    }

    async fn snapshot_credenciais(&self) -> Result<(u64, CredenciaisSessao), ErroDesktop> {
        let geracao = self.geracao.load(Ordering::Acquire);
        let guarda = self.estado.read().await;
        let cred = guarda.clone().ok_or_else(|| {
            ErroDesktop::nao_autenticado(
                "sessao.nao_autenticado",
                "Nenhuma sessão de aparelho carregada no cofre.",
            )
            .com_regra("CM-11")
        })?;
        Ok((geracao, cred))
    }

    async fn enviar_com_credencial(
        &self,
        cred: &CredenciaisSessao,
        metodo_canonico: &str,
        rota: &str,
        cabecalhos_validados: &BTreeMap<String, String>,
        corpo: Option<&[u8]>,
        desafio_nivel3_interno: Option<&str>,
    ) -> Result<RespostaHttpDesktop, ErroDesktop> {
        let url_completa = format!("https://{}{rota}", cred.host_base);
        let iat = self.relogio.agora_unix_s();
        let dpop = construir_prova_dpop(
            self.assinador.as_ref(),
            metodo_canonico,
            &url_completa,
            iat,
            Some(cred.access_token.expor()),
        )?;

        let mut cabecalhos = BTreeMap::new();
        for (k, v) in cabecalhos_validados {
            if eh_cabecalho_extra_permitido_api(k) {
                cabecalhos.insert(k.clone(), v.clone());
            }
        }
        if let Some(desafio_id) = desafio_nivel3_interno {
            cabecalhos.insert("X-Nivel3-Desafio-Id".to_string(), desafio_id.to_string());
        }
        cabecalhos.insert(
            "Authorization".to_string(),
            format!("Bearer {}", cred.access_token.expor()),
        );
        cabecalhos.insert("DPoP".to_string(), dpop);

        self.cliente
            .enviar(RequisicaoHttpDesktop {
                metodo: metodo_canonico.to_string(),
                url_completa,
                rota: rota.to_string(),
                cabecalhos,
                corpo: corpo.map(<[u8]>::to_vec),
            })
            .await
    }

    /// Executa rotação coalescida de `refresh_token`:
    /// - Se outra task concorrente já avançou `geracao`, reutiliza a credencial renovada.
    /// - Se a chamada HTTP de `renovar` falhar por erro de transporte, reapresenta o mesmo
    ///   `refresh_token` dentro da janela de graça de `30 s` (`CM-12.3`) sem disparar reuso.
    /// - Limpa cofre + cache **somente** se o servidor responder `401 aparelho_revogado`.
    async fn renovar_coalescido(
        &self,
        geracao_observada: u64,
    ) -> Result<CredenciaisSessao, ErroDesktop> {
        let _trava = self.trava_renovacao.lock().await;

        let geracao_atual = self.geracao.load(Ordering::Acquire);
        if geracao_atual > geracao_observada {
            let guarda = self.estado.read().await;
            return guarda.clone().ok_or_else(|| {
                ErroDesktop::nao_autenticado(
                    "aparelho_revogado",
                    "Sessão removida por revogação durante renovação concorrente.",
                )
                .com_regra("CM-14.3")
            });
        }

        let atual = {
            let guarda = self.estado.read().await;
            guarda.clone().ok_or_else(|| {
                ErroDesktop::nao_autenticado(
                    "sessao.nao_autenticado",
                    "Sem credenciais no cofre para renovar.",
                )
            })?
        };

        let inicio_s = self.relogio.agora_unix_s();
        let rota = "/api/v1/aparelhos/renovar";
        let url_completa = format!("https://{}{rota}", atual.host_base);

        // Até 2 tentativas dentro da janela de graça de 30 s caso a 1ª resposta HTTP se perca na rede.
        for tentativa in 0..2 {
            let agora = self.relogio.agora_unix_s();
            if tentativa > 0 && agora.saturating_sub(inicio_s) > JANELA_GRACA_REFRESH_S {
                return Err(ErroDesktop::indisponivel(
                    "sessao.graca_refresh_expirada",
                    "Janela de graça de 30 s da renovação expirou sem resposta confirmada.",
                )
                .com_regra("CM-12.3"));
            }

            let dpop = construir_prova_dpop(
                self.assinador.as_ref(),
                "POST",
                &url_completa,
                agora,
                Some(atual.refresh_token.expor()),
            )?;

            let corpo = serde_json::to_vec(&json!({
                "refresh_token": atual.refresh_token.expor(),
            }))
            .map_err(|e| {
                ErroDesktop::erro_interno(
                    "sessao.serializacao_renovar_falhou",
                    format!("Falha ao montar corpo de renovação: {e}"),
                )
            })?;

            let mut cabecalhos = BTreeMap::new();
            cabecalhos.insert("Content-Type".to_string(), "application/json".to_string());
            cabecalhos.insert("DPoP".to_string(), dpop);

            match self
                .cliente
                .enviar(RequisicaoHttpDesktop {
                    metodo: "POST".to_string(),
                    url_completa: url_completa.clone(),
                    rota: rota.to_string(),
                    cabecalhos,
                    corpo: Some(corpo),
                })
                .await
            {
                Ok(resp) if resp.status == 200 => {
                    let novo: RespostaRenovarToken =
                        serde_json::from_slice(&resp.corpo).map_err(|e| {
                            ErroDesktop::erro_interno(
                                "sessao.resposta_renovar_invalida",
                                format!("Resposta inválida de /api/v1/aparelhos/renovar: {e}"),
                            )
                        })?;

                    let renovada = CredenciaisSessao {
                        aparelho_id: atual.aparelho_id.clone(),
                        host_base: atual.host_base.clone(),
                        escopo: novo.escopo.unwrap_or(atual.escopo),
                        access_token: SegredoTexto::novo(novo.access_token),
                        access_expira_em_s: novo.expira_em,
                        refresh_token: SegredoTexto::novo(novo.refresh_token),
                        refresh_expira_em_s: novo.refresh_expira_em,
                        avisos_ler_token: novo
                            .avisos_ler_token
                            .map(SegredoTexto::novo)
                            .or_else(|| atual.avisos_ler_token.clone()),
                    };

                    self.cofre.salvar(&renovada)?;
                    let mut guarda = self.estado.write().await;
                    *guarda = Some(renovada.clone());
                    self.geracao.fetch_add(1, Ordering::AcqRel);
                    return Ok(renovada);
                }
                Ok(resp) if eh_erro_aparelho_revogado(&resp) => {
                    self.executar_limpeza_revogacao().await?;
                    return Err(ErroDesktop::nao_autenticado(
                        "aparelho_revogado",
                        "Aparelho revogado na renovação; cofre e cache local limpos.",
                    )
                    .com_regra("CM-12.4/CM-14.3"));
                }
                Ok(resp) => {
                    return Err(ErroDesktop::nova(
                        resp.status,
                        "sessao.renovar_recusado",
                        format!("Falha ao renovar sessão (HTTP {}).", resp.status),
                        Some("CM-12"),
                    ));
                }
                Err(erro_rede) => {
                    let decorrido = self.relogio.agora_unix_s().saturating_sub(inicio_s);
                    if tentativa == 0 && decorrido <= JANELA_GRACA_REFRESH_S {
                        continue;
                    }
                    return Err(erro_rede);
                }
            }
        }

        Err(ErroDesktop::indisponivel(
            "sessao.renovar_falhou",
            "Não foi possível concluir a renovação dentro da janela de graça de 30 s.",
        )
        .com_regra("CM-12.3"))
    }

    async fn executar_limpeza_revogacao(&self) -> Result<(), ErroDesktop> {
        {
            let mut guarda = self.estado.write().await;
            *guarda = None;
            self.geracao.fetch_add(1, Ordering::AcqRel);
        }
        // Tenta sempre ambas as limpezas (cofre + cache offline) mesmo se a primeira falhar,
        // devolvendo o primeiro erro ocorrido (`CM-14.3`, `CM-37.3`).
        let res_cofre = self.cofre.limpar_tudo();
        let res_cache = self.limpador_cache.limpar_cache_offline().await;
        res_cofre.and(res_cache)
    }
}
