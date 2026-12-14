//! Transporte real APNs HTTP/2 (`R$ 0`, ES256 `.p8` JWT, `CM-24.1`).
//!
//! Implementa o protocolo oficial Apple Push Notification service sobre TLS + HTTP/2 (`h2`):
//! - Assinatura real **ES256 (P-256 + SHA-256, IEEE P1363 64 B)** com chave privada `.p8` PKCS#8
//!   mantida em `Zeroizing<String>` e cache do token JWT por no máximo `50 min` (`3000 s`,
//!   abaixo do limite Apple de `60 min`).
//! - Conexão HTTP/2 real (`tokio-rustls` ALPN `h2` + `hyper::client::conn::http2::handshake`) com
//!   pinning de host e guarda SSRF (`nucleo_fundacao::ssrf`) em produção.
//! - Serialização fechada exclusivamente via [`EnvelopePushProvedor::serializar_json_verificado`]
//!   : jamais permite `title`/`body`/`alert` livre no corpo enviado à Apple.
//! - Mapeamento determinístico de status APNs para [`ResultadoEnvioPush`]:
//!   `200` -> `Enviado`, `410` ou `400` (`BadDeviceToken`/`Unregistered`) -> `InscricaoInvalida410`,
//!   `429`/`5xx` -> `FalhaTemporaria` com `Retry-After`.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::{TokioExecutor, TokioIo};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::DecodePrivateKey;
use rustls::ClientConfig;
use rustls::pki_types::{CertificateDer, ServerName};
use serde::Deserialize;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use super::push::{
    CanalPush, EnvelopePushProvedor, EnviadorPush, ResultadoEnvioPush, validar_collapse_id_opaco,
};
use super::{ErroClienteNativo, codificar_b64url, decodificar_b64url, tem_controle_c0_c1};

/// TTL máximo de cache do token JWT APNs (`50 min`, limite Apple é `60 min`).
pub const APNS_JWT_CACHE_TTL_S: i64 = 3_000;

/// Timeout padrão por requisição APNs (`10 s`).
pub const APNS_TIMEOUT_PADRAO_MS: u64 = 10_000;

/// Limite defensivo de leitura do corpo de resposta APNs (`16 KiB`).
const MAX_CORPO_RESPOSTA_APNS: usize = 16 * 1024;

/// Ambiente oficial APNs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmbienteApns {
    Producao,
    Sandbox,
}

impl AmbienteApns {
    pub const fn host(self) -> &'static str {
        match self {
            Self::Producao => "api.push.apple.com",
            Self::Sandbox => "api.sandbox.push.apple.com",
        }
    }

    pub const fn porta(self) -> u16 {
        443
    }
}

/// Endpoint TLS exclusivamente em loopback (`127.0.0.1` / `::1`) para testes de integração reais
/// sem acesso à rede externa.
#[derive(Clone)]
pub struct EndpointLoopbackTls {
    pub endereco: SocketAddr,
    pub sni: String,
    pub certificado_raiz_der: Vec<u8>,
}

impl fmt::Debug for EndpointLoopbackTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointLoopbackTls")
            .field("endereco", &self.endereco)
            .field("sni", &self.sni)
            .field("certificado_raiz_len", &self.certificado_raiz_der.len())
            .finish()
    }
}

impl EndpointLoopbackTls {
    pub fn validar(&self) -> Result<(), ErroClienteNativo> {
        if !self.endereco.ip().is_loopback() {
            return Err(ErroClienteNativo::proibido(
                "ssrf_loopback_invalido",
                "endpoint de teste TLS deve ser estritamente loopback",
            ));
        }
        if self.sni.trim().is_empty()
            || self.sni.len() > 253
            || tem_controle_c0_c1(&self.sni)
            || self.certificado_raiz_der.is_empty()
        {
            return Err(ErroClienteNativo::entrada_invalida(
                "apns_loopback_invalido",
                "SNI ou certificado raiz DER inválido para endpoint de teste",
            ));
        }
        Ok(())
    }
}

/// Configuração do cliente APNs HTTP/2.
#[derive(Clone)]
pub struct ConfigApns {
    pub team_id: String,
    pub key_id: String,
    pub topico_bundle_id: String,
    pub chave_p8_pem: Zeroizing<String>,
    pub ambiente: AmbienteApns,
    pub timeout_ms: u64,
    /// Expiração opcional (`apns-expiration` em epoch s; `0` = entrega imediata sem retenção).
    pub expiracao_segundos_relativa: Option<i64>,
    /// Apenas para testes de integração com servidor HTTP/2 TLS local em loopback.
    pub endpoint_loopback_teste: Option<EndpointLoopbackTls>,
}

impl fmt::Debug for ConfigApns {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigApns")
            .field("team_id", &self.team_id)
            .field("key_id", &self.key_id)
            .field("topico_bundle_id", &self.topico_bundle_id)
            .field("chave_p8_pem", &"[REDACTED]")
            .field("ambiente", &self.ambiente)
            .field("timeout_ms", &self.timeout_ms)
            .field(
                "endpoint_loopback_teste",
                &self.endpoint_loopback_teste.is_some(),
            )
            .finish()
    }
}

struct TokenJwtCache {
    jwt: Zeroizing<String>,
    emitido_em_s: i64,
}

/// Cliente APNs HTTP/2 real com cache thread-safe de JWT ES256.
pub struct ClienteApns {
    config: ConfigApns,
    signing_key: SigningKey,
    tls_config: Arc<ClientConfig>,
    cache_jwt: Mutex<Option<TokenJwtCache>>,
}

impl fmt::Debug for ClienteApns {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClienteApns")
            .field("config", &self.config)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct RespostaErroApns {
    reason: Option<String>,
}

impl ClienteApns {
    /// Constrói e valida o cliente APNs, fazendo parse imediato da chave `.p8` P-256 PKCS#8
    /// e montando a configuração TLS (`rustls` + `ring`, ALPN `h2`).
    pub fn novo(config: ConfigApns) -> Result<Self, ErroClienteNativo> {
        validar_id_apple("team_id", &config.team_id)?;
        validar_id_apple("key_id", &config.key_id)?;
        validar_topico_apns(&config.topico_bundle_id)?;
        if let Some(loopback) = &config.endpoint_loopback_teste {
            loopback.validar()?;
        }

        let signing_key =
            SigningKey::from_pkcs8_pem(config.chave_p8_pem.as_str()).map_err(|_| {
                ErroClienteNativo::entrada_invalida(
                    "apns_chave_invalida",
                    "chave .p8 APNs PKCS#8 PEM inválida (esperado P-256)",
                )
            })?;

        let tls_config = construir_tls_config(
            config
                .endpoint_loopback_teste
                .as_ref()
                .map(|l| l.certificado_raiz_der.as_slice()),
            vec![b"h2".to_vec()],
        )?;

        Ok(Self {
            config,
            signing_key,
            tls_config: Arc::new(tls_config),
            cache_jwt: Mutex::new(None),
        })
    }

    /// Retorna a chave pública P-256 correspondente à chave `.p8` (útil em auditoria e testes).
    pub fn chave_verificacao(&self) -> VerifyingKey {
        *self.signing_key.verifying_key()
    }

    /// Gera ou reutiliza o token JWT ES256 APNs válido por até `50 min` (`3000 s`).
    pub async fn obter_jwt_valido(
        &self,
        agora_s: i64,
    ) -> Result<Zeroizing<String>, ErroClienteNativo> {
        let mut guarda = self.cache_jwt.lock().await;
        if let Some(cache) = guarda.as_ref()
            && agora_s >= cache.emitido_em_s
            && agora_s.saturating_sub(cache.emitido_em_s) < APNS_JWT_CACHE_TTL_S
        {
            return Ok(cache.jwt.clone());
        }

        let jwt = assinar_jwt_es256_apns(
            &self.signing_key,
            &self.config.team_id,
            &self.config.key_id,
            agora_s,
        )?;
        *guarda = Some(TokenJwtCache {
            jwt: jwt.clone(),
            emitido_em_s: agora_s,
        });
        Ok(jwt)
    }

    /// Envia uma notificação APNs HTTP/2 real com payload estritamente neutro.
    pub async fn enviar_notificacao(
        &self,
        device_token: &str,
        envelope: &EnvelopePushProvedor,
        collapse_id: Option<&str>,
        agora_s: i64,
    ) -> Result<ResultadoEnvioPush, ErroClienteNativo> {
        validar_device_token_apns(device_token)?;
        if let Some(cid) = collapse_id {
            validar_collapse_id_opaco(cid)?;
        }

        let EnvelopePushProvedor::Apns(env_apns) = envelope else {
            return Err(ErroClienteNativo::entrada_invalida(
                "apns_envelope_invalido",
                "ClienteApns aceita exclusivamente EnvelopePushProvedor::Apns",
            ));
        };

        // : valida e serializa o envelope fechado antes de qualquer I/O de rede.
        let corpo_json = envelope.serializar_json_verificado()?;
        let eh_silenciosa = env_apns_eh_silenciosa(&corpo_json);
        let jwt = self.obter_jwt_valido(agora_s).await?;

        let timeout_ms = if self.config.timeout_ms == 0 {
            APNS_TIMEOUT_PADRAO_MS
        } else {
            self.config.timeout_ms
        };
        let timeout = Duration::from_millis(timeout_ms);

        let (tcp, host_autoridade, sni) = self.conectar_tcp(timeout).await?;
        let server_name = ServerName::try_from(sni).map_err(|_| {
            ErroClienteNativo::entrada_invalida("apns_sni_invalido", "nome TLS SNI inválido")
        })?;
        let conector = TlsConnector::from(Arc::clone(&self.tls_config));
        let tls_stream = tokio::time::timeout(timeout, conector.connect(server_name, tcp))
            .await
            .map_err(|_| {
                ErroClienteNativo::novo(
                    504,
                    "apns_timeout_tls",
                    "timeout no handshake TLS HTTP/2 com APNs",
                    true,
                )
            })?
            .map_err(|e| {
                ErroClienteNativo::novo(
                    502,
                    "apns_erro_tls",
                    format!("falha TLS ao conectar no APNs: {e}"),
                    true,
                )
            })?;

        let io = TokioIo::new(tls_stream);
        let (mut sender, conn) = tokio::time::timeout(
            timeout,
            hyper::client::conn::http2::handshake(TokioExecutor::new(), io),
        )
        .await
        .map_err(|_| {
            ErroClienteNativo::novo(
                504,
                "apns_timeout_h2",
                "timeout no handshake HTTP/2 com APNs",
                true,
            )
        })?
        .map_err(|e| {
            ErroClienteNativo::novo(
                502,
                "apns_erro_h2",
                format!("falha HTTP/2 ao conectar no APNs: {e}"),
                true,
            )
        })?;

        let tarefa_conn = tokio::spawn(async move {
            let _ = conn.await;
        });

        let uri = format!("https://{host_autoridade}/3/device/{device_token}");
        let auth_header = Zeroizing::new(format!("bearer {}", jwt.as_str()));
        let mut req_builder = Request::builder()
            .method(Method::POST)
            .uri(&uri)
            .header("authorization", auth_header.as_str())
            .header("apns-topic", self.config.topico_bundle_id.as_str())
            .header(
                "apns-push-type",
                if eh_silenciosa { "background" } else { "alert" },
            )
            .header("apns-priority", if eh_silenciosa { "5" } else { "10" })
            .header("content-type", "application/json");

        if let Some(cid) = collapse_id {
            req_builder = req_builder.header("apns-collapse-id", cid);
        }
        if let Some(rel) = self.config.expiracao_segundos_relativa {
            let exp = if rel <= 0 {
                0
            } else {
                agora_s.saturating_add(rel)
            };
            req_builder = req_builder.header("apns-expiration", exp.to_string());
        }

        let req = req_builder
            .body(Full::new(Bytes::from(corpo_json.into_bytes())))
            .map_err(|e| {
                ErroClienteNativo::erro_interno(
                    "apns_requisicao_invalida",
                    format!("falha ao montar requisição APNs: {e}"),
                )
            })?;

        let resp = tokio::time::timeout(timeout, sender.send_request(req))
            .await
            .map_err(|_| {
                ErroClienteNativo::novo(
                    504,
                    "apns_timeout_envio",
                    "timeout aguardando resposta HTTP/2 do APNs",
                    true,
                )
            })?
            .map_err(|e| {
                ErroClienteNativo::novo(
                    502,
                    "apns_erro_envio",
                    format!("falha no envio HTTP/2 ao APNs: {e}"),
                    true,
                )
            })?;

        let status = resp.status();
        let retry_after_s = extrair_retry_after_segundos(resp.headers().get("retry-after"));
        let corpo_bytes = tokio::time::timeout(
            timeout,
            Limited::new(resp.into_body(), MAX_CORPO_RESPOSTA_APNS).collect(),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .map(|c| c.to_bytes())
        .unwrap_or_default();

        drop(sender);
        tarefa_conn.abort();

        let _ = env_apns;
        let resultado = mapear_resposta_apns(status, &corpo_bytes, retry_after_s);
        if matches!(resultado, ResultadoEnvioPush::ErroCredencialProvedor { .. }) {
            let mut guarda = self.cache_jwt.lock().await;
            *guarda = None;
        }
        Ok(resultado)
    }

    async fn conectar_tcp(
        &self,
        timeout: Duration,
    ) -> Result<(TcpStream, String, String), ErroClienteNativo> {
        if let Some(loopback) = &self.config.endpoint_loopback_teste {
            loopback.validar()?;
            let tcp = tokio::time::timeout(timeout, TcpStream::connect(loopback.endereco))
                .await
                .map_err(|_| {
                    ErroClienteNativo::novo(
                        504,
                        "apns_timeout_tcp",
                        "timeout conectando ao servidor APNs de teste",
                        true,
                    )
                })?
                .map_err(|e| {
                    ErroClienteNativo::novo(
                        502,
                        "apns_erro_tcp",
                        format!("falha TCP no servidor APNs de teste: {e}"),
                        true,
                    )
                })?;
            let autoridade = format!("{}:{}", loopback.sni, loopback.endereco.port());
            return Ok((tcp, autoridade, loopback.sni.clone()));
        }

        let host = self.config.ambiente.host();
        let url_base = format!("https://{host}:{}/", self.config.ambiente.porta());
        let destino = nucleo_fundacao::ssrf::resolver_e_validar_url(&url_base)
            .await
            .map_err(|e| {
                ErroClienteNativo::proibido(
                    "apns_ssrf_bloqueado",
                    format!("guarda SSRF bloqueou destino APNs: {e}"),
                )
            })?;
        let tcp = nucleo_fundacao::ssrf::conectar_tcp_pinado(&destino, timeout)
            .await
            .map_err(|e| {
                ErroClienteNativo::novo(
                    502,
                    "apns_erro_tcp",
                    format!("falha TCP ao conectar no APNs: {e}"),
                    true,
                )
            })?;
        Ok((tcp, host.to_owned(), host.to_owned()))
    }
}

impl EnviadorPush for ClienteApns {
    fn enviar(
        &self,
        canal: CanalPush,
        destino: &str,
        envelope: &EnvelopePushProvedor,
        collapse_id: Option<&str>,
    ) -> Result<ResultadoEnvioPush, ErroClienteNativo> {
        if canal != CanalPush::Apns {
            return Err(ErroClienteNativo::entrada_invalida(
                "apns_canal_invalido",
                "ClienteApns aceita somente CanalPush::Apns",
            ));
        }
        let agora_s = agora_epoch_s();
        executar_futuro_em_runtime(self.enviar_notificacao(destino, envelope, collapse_id, agora_s))
    }
}

/// Assina JWT ES256 APNs conforme documentação Apple:
/// `header = {"alg":"ES256","kid":"<KEY_ID>"}`, `claims = {"iss":"<TEAM_ID>","iat":<EPOCH_S>}`.
pub fn assinar_jwt_es256_apns(
    signing_key: &SigningKey,
    team_id: &str,
    key_id: &str,
    agora_s: i64,
) -> Result<Zeroizing<String>, ErroClienteNativo> {
    validar_id_apple("team_id", team_id)?;
    validar_id_apple("key_id", key_id)?;

    let header_json = serde_json::json!({
        "alg": "ES256",
        "kid": key_id,
    });
    let claims_json = serde_json::json!({
        "iss": team_id,
        "iat": agora_s,
    });
    let header_b64 = codificar_b64url(
        serde_json::to_vec(&header_json)
            .map_err(|e| ErroClienteNativo::erro_interno("apns_jwt_header", e.to_string()))?
            .as_slice(),
    );
    let claims_b64 = codificar_b64url(
        serde_json::to_vec(&claims_json)
            .map_err(|e| ErroClienteNativo::erro_interno("apns_jwt_claims", e.to_string()))?
            .as_slice(),
    );

    let entrada = format!("{header_b64}.{claims_b64}");
    let assinatura: Signature = signing_key.sign(entrada.as_bytes());
    let sig_b64 = codificar_b64url(assinatura.to_bytes().as_slice());

    Ok(Zeroizing::new(format!("{entrada}.{sig_b64}")))
}

/// Verifica um JWT ES256 APNs (assinatura P-256 IEEE P1363 64 B, `alg`, `kid`, `iss`, `iat`).
pub fn verificar_jwt_es256_apns(
    jwt: &str,
    verifying_key: &VerifyingKey,
    team_id_esperado: &str,
    key_id_esperado: &str,
) -> Result<i64, ErroClienteNativo> {
    let partes: Vec<&str> = jwt.split('.').collect();
    if partes.len() != 3 {
        return Err(ErroClienteNativo::nao_autenticado(
            "apns_jwt_malformado",
            "JWT APNs deve possuir 3 segmentos",
        ));
    }
    let header_bytes = decodificar_b64url(partes[0])?;
    let claims_bytes = decodificar_b64url(partes[1])?;
    let sig_bytes = decodificar_b64url(partes[2])?;

    let header: serde_json::Value = serde_json::from_slice(&header_bytes).map_err(|_| {
        ErroClienteNativo::nao_autenticado("apns_jwt_malformado", "header JWT APNs inválido")
    })?;
    let claims: serde_json::Value = serde_json::from_slice(&claims_bytes).map_err(|_| {
        ErroClienteNativo::nao_autenticado("apns_jwt_malformado", "claims JWT APNs inválidos")
    })?;

    if header.get("alg").and_then(serde_json::Value::as_str) != Some("ES256")
        || header.get("kid").and_then(serde_json::Value::as_str) != Some(key_id_esperado)
        || claims.get("iss").and_then(serde_json::Value::as_str) != Some(team_id_esperado)
    {
        return Err(ErroClienteNativo::nao_autenticado(
            "apns_jwt_invalido",
            "alg, kid ou iss do JWT APNs divergentes",
        ));
    }
    let Some(iat) = claims.get("iat").and_then(serde_json::Value::as_i64) else {
        return Err(ErroClienteNativo::nao_autenticado(
            "apns_jwt_invalido",
            "claim iat ausente no JWT APNs",
        ));
    };

    let assinatura = Signature::from_slice(&sig_bytes).map_err(|_| {
        ErroClienteNativo::nao_autenticado(
            "apns_jwt_assinatura_invalida",
            "assinatura ES256 APNs não tem 64 bytes válidos",
        )
    })?;
    let entrada = format!("{}.{}", partes[0], partes[1]);
    verifying_key
        .verify(entrada.as_bytes(), &assinatura)
        .map_err(|_| {
            ErroClienteNativo::nao_autenticado(
                "apns_jwt_assinatura_invalida",
                "assinatura ES256 APNs inválida",
            )
        })?;

    Ok(iat)
}

fn env_apns_eh_silenciosa(corpo_json: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(corpo_json)
        .ok()
        .and_then(|v| {
            v.get("aps")
                .and_then(|a| a.get("content-available"))
                .cloned()
        })
        .is_some()
}

pub(crate) fn mapear_resposta_apns(
    status: StatusCode,
    corpo: &[u8],
    retry_after_s: Option<u64>,
) -> ResultadoEnvioPush {
    let codigo = status.as_u16();
    if status == StatusCode::OK {
        return ResultadoEnvioPush::Enviado { codigo_http: 200 };
    }
    let motivo = serde_json::from_slice::<RespostaErroApns>(corpo)
        .ok()
        .and_then(|r| r.reason)
        .unwrap_or_else(|| format!("http_{codigo}"));

    if status == StatusCode::FORBIDDEN
        || matches!(
            motivo.as_str(),
            "InvalidProviderToken" | "ExpiredProviderToken" | "MissingProviderToken"
        )
    {
        return ResultadoEnvioPush::ErroCredencialProvedor {
            codigo_http: codigo,
            motivo,
        };
    }

    if status == StatusCode::GONE
        || (status == StatusCode::BAD_REQUEST
            && matches!(
                motivo.as_str(),
                "BadDeviceToken" | "Unregistered" | "DeviceTokenNotForTopic"
            ))
    {
        return ResultadoEnvioPush::InscricaoInvalida410 {
            codigo_http: codigo,
            motivo,
        };
    }

    ResultadoEnvioPush::FalhaTemporaria {
        codigo_http: codigo,
        retry_after_s,
    }
}

pub(crate) fn validar_device_token_apns(token: &str) -> Result<(), ErroClienteNativo> {
    if !(32..=256).contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ErroClienteNativo::entrada_invalida(
            "apns_token_invalido",
            "device token APNs deve ser hexadecimal ASCII entre 32 e 256 caracteres",
        ));
    }
    Ok(())
}

fn validar_id_apple(campo: &str, valor: &str) -> Result<(), ErroClienteNativo> {
    if !(4..=32).contains(&valor.len()) || !valor.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(ErroClienteNativo::entrada_invalida(
            "apns_config_invalida",
            format!("{campo} APNs deve ser alfanumérico ASCII (4..=32)"),
        ));
    }
    Ok(())
}

fn validar_topico_apns(topico: &str) -> Result<(), ErroClienteNativo> {
    let t = topico.trim();
    if t.is_empty()
        || t.len() > 255
        || tem_controle_c0_c1(t)
        || !t
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(ErroClienteNativo::entrada_invalida(
            "apns_topico_invalido",
            "apns-topic (bundle id) inválido",
        ));
    }
    Ok(())
}

pub(crate) fn extrair_retry_after_segundos(valor: Option<&HeaderValue>) -> Option<u64> {
    let texto = valor?.to_str().ok()?.trim();
    texto.parse::<u64>().ok()
}

pub fn construir_tls_config(
    certificado_raiz_teste_der: Option<&[u8]>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<ClientConfig, ErroClienteNativo> {
    let mut roots = rustls::RootCertStore::empty();
    if let Some(der) = certificado_raiz_teste_der {
        roots.add(CertificateDer::from(der.to_vec())).map_err(|_| {
            ErroClienteNativo::entrada_invalida(
                "tls_certificado_invalido",
                "certificado raiz DER de teste inválido",
            )
        })?;
    } else {
        let nativos = rustls_native_certs::load_native_certs();
        for cert in nativos.certs {
            let _ = roots.add(cert);
        }
        if roots.is_empty() {
            return Err(ErroClienteNativo::erro_interno(
                "tls_raizes_ausentes",
                "nenhum certificado raiz nativo disponível no sistema",
            ));
        }
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ErroClienteNativo::erro_interno("tls_versoes", format!("falha TLS: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn_protocols;
    Ok(cfg)
}

pub(crate) fn agora_epoch_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

pub(crate) fn executar_futuro_em_runtime<F, T>(futuro: F) -> Result<T, ErroClienteNativo>
where
    F: std::future::Future<Output = Result<T, ErroClienteNativo>>,
{
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => {
            if matches!(
                handle.runtime_flavor(),
                tokio::runtime::RuntimeFlavor::MultiThread
            ) {
                tokio::task::block_in_place(|| handle.block_on(futuro))
            } else {
                Err(ErroClienteNativo::erro_interno(
                    "push_runtime_single_thread",
                    "use enviar_notificacao().await em runtime Tokio single-thread",
                ))
            }
        }
        Err(_) => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| {
                    ErroClienteNativo::erro_interno(
                        "push_runtime_criar",
                        format!("falha ao criar runtime Tokio: {e}"),
                    )
                })?;
            rt.block_on(futuro)
        }
    }
}
