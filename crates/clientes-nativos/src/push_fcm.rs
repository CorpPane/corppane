//! Transporte real FCM HTTP v1 (`R$ 0`, OAuth2 Service Account RS256, `CM-24.2`,, `M-16`).
//!
//! Implementa o protocolo oficial Firebase Cloud Messaging HTTP v1:
//! - Geração de JWT OAuth2 **RS256** (`ring::signature::RsaKeyPair` + `RSA_PKCS1_SHA256`) a partir
//!   da chave privada PKCS#8 PEM da Service Account mantida em `Zeroizing<String>`.
//! - Troca `POST /token` (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`) com cache
//!   thread-safe de `access_token` em `Zeroizing<String>` por até `50 min` (`3000 s`).
//! - Envio `POST /v1/projects/{project_id}/messages:send` estritamente **`data`-only**, validado
//!   via [`EnvelopePushProvedor::serializar_json_verificado`]: **ZERO bloco `notification`**,
//!   apenas `data: {"ref","cat","n"}` e `android.collapse_key` opaco quando informado.
//! - Guarda SSRF + host pinning (`oauth2.googleapis.com` e `fcm.googleapis.com`) em produção,
//!   e endpoints TLS loopback explícitos para testes de integração sem rede externa.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use ring::rand::SystemRandom;
use ring::signature::{
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256, RsaKeyPair, UnparsedPublicKey,
};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use serde::Deserialize;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use super::push::{
    CanalPush, EnvelopePushProvedor, EnviadorPush, ResultadoEnvioPush, validar_collapse_id_opaco,
};
use super::push_apns::{
    EndpointLoopbackTls, agora_epoch_s, construir_tls_config, executar_futuro_em_runtime,
    extrair_retry_after_segundos,
};
use super::{ErroClienteNativo, codificar_b64url, decodificar_b64url, tem_controle_c0_c1};

/// Escopo oficial OAuth2 do FCM HTTP v1.
pub const FCM_OAUTH_SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";

/// URI oficial de troca de token OAuth2 do Google.
pub const FCM_TOKEN_URI_PADRAO: &str = "https://oauth2.googleapis.com/token";

/// Host oficial da API FCM HTTP v1.
pub const FCM_HOST_PADRAO: &str = "fcm.googleapis.com";

/// TTL máximo de cache do `access_token` OAuth2 (`50 min`, margem de `10 min` antes de `3600 s`).
pub const FCM_TOKEN_CACHE_MAX_S: i64 = 3_000;

/// Timeout padrão por requisição HTTP (`10 s`).
pub const FCM_TIMEOUT_PADRAO_MS: u64 = 10_000;

/// Limite defensivo de leitura de resposta OAuth2/FCM (`32 KiB`).
const MAX_CORPO_RESPOSTA_FCM: usize = 32 * 1024;

/// Configuração do cliente FCM HTTP v1.
#[derive(Clone)]
pub struct ConfigFcm {
    pub project_id: String,
    pub client_email: String,
    pub chave_privada_pkcs8_pem: Zeroizing<String>,
    pub timeout_ms: u64,
    /// Endpoint TLS loopback opcional para testes de integração do servidor OAuth2 (`/token`).
    pub endpoint_oauth_loopback_teste: Option<EndpointLoopbackTls>,
    /// Endpoint TLS loopback opcional para testes de integração da API FCM (`/v1/projects/...`).
    pub endpoint_fcm_loopback_teste: Option<EndpointLoopbackTls>,
}

impl fmt::Debug for ConfigFcm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigFcm")
            .field("project_id", &self.project_id)
            .field("client_email", &self.client_email)
            .field("chave_privada_pkcs8_pem", &"[REDACTED]")
            .field("timeout_ms", &self.timeout_ms)
            .field(
                "endpoint_oauth_loopback_teste",
                &self.endpoint_oauth_loopback_teste.is_some(),
            )
            .field(
                "endpoint_fcm_loopback_teste",
                &self.endpoint_fcm_loopback_teste.is_some(),
            )
            .finish()
    }
}

struct AccessTokenCache {
    token: Zeroizing<String>,
    expira_em_s: i64,
}

/// Cliente FCM HTTP v1 real com cache de token OAuth2 RS256.
pub struct ClienteFcm {
    config: ConfigFcm,
    chave_rsa: Arc<RsaKeyPair>,
    tls_oauth: Arc<ClientConfig>,
    tls_fcm: Arc<ClientConfig>,
    cache_token: Mutex<Option<AccessTokenCache>>,
}

impl fmt::Debug for ClienteFcm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClienteFcm")
            .field("config", &self.config)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct RespostaOAuth2 {
    access_token: String,
    #[serde(default)]
    expires_in: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct RespostaErroFcmEnvelope {
    error: Option<ErroFcmInterno>,
}

#[derive(Debug, Deserialize)]
struct ErroFcmInterno {
    message: Option<String>,
    status: Option<String>,
    #[serde(default)]
    details: Vec<DetalheErroFcm>,
}

#[derive(Debug, Deserialize)]
struct DetalheErroFcm {
    #[serde(rename = "errorCode")]
    error_code: Option<String>,
}

impl ClienteFcm {
    /// Constrói e valida o cliente FCM, fazendo parse da chave privada RSA PKCS#8 PEM via `ring`.
    pub fn novo(config: ConfigFcm) -> Result<Self, ErroClienteNativo> {
        validar_project_id_fcm(&config.project_id)?;
        validar_client_email_fcm(&config.client_email)?;
        if let Some(ep) = &config.endpoint_oauth_loopback_teste {
            ep.validar()?;
        }
        if let Some(ep) = &config.endpoint_fcm_loopback_teste {
            ep.validar()?;
        }

        let der = decodificar_pem_pkcs8_privada(config.chave_privada_pkcs8_pem.as_str())?;
        let chave_rsa = RsaKeyPair::from_pkcs8(der.as_slice()).map_err(|_| {
            ErroClienteNativo::entrada_invalida(
                "fcm_chave_invalida",
                "chave privada RSA PKCS#8 PEM da Service Account inválida (mínimo 2048 bits)",
            )
        })?;

        let tls_oauth = construir_tls_config(
            config
                .endpoint_oauth_loopback_teste
                .as_ref()
                .map(|e| e.certificado_raiz_der.as_slice()),
            vec![b"http/1.1".to_vec()],
        )?;
        let tls_fcm = construir_tls_config(
            config
                .endpoint_fcm_loopback_teste
                .as_ref()
                .map(|e| e.certificado_raiz_der.as_slice()),
            vec![b"http/1.1".to_vec()],
        )?;

        Ok(Self {
            config,
            chave_rsa: Arc::new(chave_rsa),
            tls_oauth: Arc::new(tls_oauth),
            tls_fcm: Arc::new(tls_fcm),
            cache_token: Mutex::new(None),
        })
    }

    /// Retorna os bytes DER PKCS#1/SPKI da chave pública RSA associada (para auditoria/testes).
    pub fn chave_publica_der(&self) -> Vec<u8> {
        ring::signature::KeyPair::public_key(self.chave_rsa.as_ref())
            .as_ref()
            .to_vec()
    }

    /// Obtém ou renova o `access_token` OAuth2 via assertion RS256, respeitando cache de até `50 min`.
    pub async fn obter_access_token(
        &self,
        agora_s: i64,
    ) -> Result<Zeroizing<String>, ErroClienteNativo> {
        {
            let guarda = self.cache_token.lock().await;
            if let Some(cache) = guarda.as_ref()
                && agora_s < cache.expira_em_s
            {
                return Ok(cache.token.clone());
            }
        }

        let aud = self.token_uri_aud();
        let assertion =
            assinar_jwt_oauth2_rs256(&self.chave_rsa, &self.config.client_email, &aud, agora_s)?;
        let corpo_form = Zeroizing::new(format!(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={}",
            assertion.as_str()
        ));

        let timeout = Duration::from_millis(self.timeout_ms());
        let (status, _retry, corpo_resp) = enviar_http1_tls(
            &self.tls_oauth,
            self.config.endpoint_oauth_loopback_teste.as_ref(),
            "oauth2.googleapis.com",
            443,
            "/token",
            "application/x-www-form-urlencoded",
            None,
            Bytes::copy_from_slice(corpo_form.as_bytes()),
            timeout,
        )
        .await?;

        if status != StatusCode::OK {
            if matches!(
                status,
                StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            ) {
                let mut guarda = self.cache_token.lock().await;
                *guarda = None;
                return Err(ErroClienteNativo::novo(
                    status.as_u16(),
                    "fcm_oauth_credencial_invalida",
                    format!(
                        "credencial OAuth2 FCM recusada com HTTP {}",
                        status.as_u16()
                    ),
                    false,
                ));
            }
            return Err(ErroClienteNativo::novo(
                502,
                "fcm_oauth_recusado",
                format!("servidor OAuth2 FCM respondeu HTTP {}", status.as_u16()),
                true,
            ));
        }

        let resp: RespostaOAuth2 = serde_json::from_slice(&corpo_resp).map_err(|_| {
            ErroClienteNativo::novo(
                502,
                "fcm_oauth_resposta_invalida",
                "JSON inválido na resposta de token OAuth2 do FCM",
                true,
            )
        })?;
        if resp.access_token.trim().is_empty() || tem_controle_c0_c1(&resp.access_token) {
            return Err(ErroClienteNativo::novo(
                502,
                "fcm_oauth_token_invalido",
                "access_token OAuth2 vazio ou inválido",
                true,
            ));
        }

        let expires_in = resp.expires_in.unwrap_or(3_600);
        let ttl_seguro = expires_in
            .saturating_sub(600)
            .clamp(30, FCM_TOKEN_CACHE_MAX_S);
        let token = Zeroizing::new(resp.access_token);

        let mut guarda = self.cache_token.lock().await;
        *guarda = Some(AccessTokenCache {
            token: token.clone(),
            expira_em_s: agora_s.saturating_add(ttl_seguro),
        });
        Ok(token)
    }

    /// Envia uma mensagem FCM HTTP v1 estritamente **`data`-only** (/ `M-16`).
    pub async fn enviar_notificacao(
        &self,
        fcm_token: &str,
        envelope: &EnvelopePushProvedor,
        collapse_id: Option<&str>,
        agora_s: i64,
    ) -> Result<ResultadoEnvioPush, ErroClienteNativo> {
        validar_token_dispositivo_fcm(fcm_token)?;
        if let Some(cid) = collapse_id {
            validar_collapse_id_opaco(cid)?;
        }

        let EnvelopePushProvedor::Fcm(_) = envelope else {
            return Err(ErroClienteNativo::entrada_invalida(
                "fcm_envelope_invalido",
                "ClienteFcm aceita exclusivamente EnvelopePushProvedor::Fcm",
            ));
        };

        // : valida estritamente o JSON neutro antes de montar a requisição FCM HTTP v1.
        let json_verificado = envelope.serializar_json_verificado()?;
        let valor_data: serde_json::Value = serde_json::from_str(&json_verificado)
            .map_err(|e| ErroClienteNativo::erro_interno("fcm_parse_envelope", e.to_string()))?;
        let Some(data_obj) = valor_data.get("data").cloned() else {
            return Err(ErroClienteNativo::entrada_invalida(
                "push_payload_proibido",
                "bloco data ausente no envelope FCM",
            )
            .com_regra("#897"));
        };

        let mut android = serde_json::Map::new();
        android.insert(
            "priority".to_owned(),
            serde_json::Value::String("high".to_owned()),
        );
        if let Some(cid) = collapse_id {
            android.insert(
                "collapse_key".to_owned(),
                serde_json::Value::String(cid.to_owned()),
            );
        }

        // Estritamente data-only: ZERO campo `notification`, `title` ou `body` (/ M-16).
        let corpo_fcm = serde_json::json!({
            "message": {
                "token": fcm_token,
                "data": data_obj,
                "android": serde_json::Value::Object(android),
            }
        });
        let corpo_bytes = serde_json::to_vec(&corpo_fcm)
            .map_err(|e| ErroClienteNativo::erro_interno("fcm_serializar", e.to_string()))?;

        let token = self.obter_access_token(agora_s).await?;
        let auth_header = Zeroizing::new(format!("Bearer {}", token.as_str()));
        let caminho = format!("/v1/projects/{}/messages:send", self.config.project_id);
        let timeout = Duration::from_millis(self.timeout_ms());

        let (status, retry_after_s, resp_bytes) = enviar_http1_tls(
            &self.tls_fcm,
            self.config.endpoint_fcm_loopback_teste.as_ref(),
            FCM_HOST_PADRAO,
            443,
            &caminho,
            "application/json",
            Some(auth_header.as_str()),
            Bytes::from(corpo_bytes),
            timeout,
        )
        .await?;

        let resultado = mapear_resposta_fcm(status, &resp_bytes, retry_after_s);
        if matches!(resultado, ResultadoEnvioPush::ErroCredencialProvedor { .. }) {
            let mut guarda = self.cache_token.lock().await;
            *guarda = None;
        }
        Ok(resultado)
    }

    fn timeout_ms(&self) -> u64 {
        if self.config.timeout_ms == 0 {
            FCM_TIMEOUT_PADRAO_MS
        } else {
            self.config.timeout_ms
        }
    }

    fn token_uri_aud(&self) -> String {
        if let Some(ep) = &self.config.endpoint_oauth_loopback_teste {
            format!("https://{}:{}/token", ep.sni, ep.endereco.port())
        } else {
            FCM_TOKEN_URI_PADRAO.to_owned()
        }
    }
}

impl EnviadorPush for ClienteFcm {
    fn enviar(
        &self,
        canal: CanalPush,
        destino: &str,
        envelope: &EnvelopePushProvedor,
        collapse_id: Option<&str>,
    ) -> Result<ResultadoEnvioPush, ErroClienteNativo> {
        if canal != CanalPush::Fcm {
            return Err(ErroClienteNativo::entrada_invalida(
                "fcm_canal_invalido",
                "ClienteFcm aceita somente CanalPush::Fcm",
            ));
        }
        let agora_s = agora_epoch_s();
        executar_futuro_em_runtime(self.enviar_notificacao(destino, envelope, collapse_id, agora_s))
    }
}

/// Assina JWT OAuth2 RS256 para troca de token FCM (`grant_type=jwt-bearer`).
pub fn assinar_jwt_oauth2_rs256(
    chave_rsa: &RsaKeyPair,
    client_email: &str,
    aud: &str,
    agora_s: i64,
) -> Result<Zeroizing<String>, ErroClienteNativo> {
    let header_json = serde_json::json!({
        "alg": "RS256",
        "typ": "JWT",
    });
    let claims_json = serde_json::json!({
        "iss": client_email,
        "scope": FCM_OAUTH_SCOPE,
        "aud": aud,
        "iat": agora_s,
        "exp": agora_s.saturating_add(3_600),
    });

    let header_b64 = codificar_b64url(
        serde_json::to_vec(&header_json)
            .map_err(|e| ErroClienteNativo::erro_interno("fcm_jwt_header", e.to_string()))?
            .as_slice(),
    );
    let claims_b64 = codificar_b64url(
        serde_json::to_vec(&claims_json)
            .map_err(|e| ErroClienteNativo::erro_interno("fcm_jwt_claims", e.to_string()))?
            .as_slice(),
    );
    let entrada = format!("{header_b64}.{claims_b64}");

    let rng = SystemRandom::new();
    let mut assinatura = vec![0u8; chave_rsa.public().modulus_len()];
    chave_rsa
        .sign(&RSA_PKCS1_SHA256, &rng, entrada.as_bytes(), &mut assinatura)
        .map_err(|_| {
            ErroClienteNativo::erro_interno("fcm_jwt_assinar", "falha ao assinar JWT OAuth2 RS256")
        })?;
    let sig_b64 = codificar_b64url(&assinatura);
    Ok(Zeroizing::new(format!("{entrada}.{sig_b64}")))
}

/// Verifica um JWT OAuth2 RS256 usando a chave pública RSA PKCS#1 DER (`ring`).
pub fn verificar_jwt_oauth2_rs256(
    jwt: &str,
    chave_publica_pkcs1_der: &[u8],
    client_email_esperado: &str,
    aud_esperado: &str,
) -> Result<(i64, i64), ErroClienteNativo> {
    let partes: Vec<&str> = jwt.split('.').collect();
    if partes.len() != 3 {
        return Err(ErroClienteNativo::nao_autenticado(
            "fcm_jwt_malformado",
            "JWT OAuth2 deve possuir 3 segmentos",
        ));
    }
    let header_bytes = decodificar_b64url(partes[0])?;
    let claims_bytes = decodificar_b64url(partes[1])?;
    let sig_bytes = decodificar_b64url(partes[2])?;

    let header: serde_json::Value = serde_json::from_slice(&header_bytes).map_err(|_| {
        ErroClienteNativo::nao_autenticado("fcm_jwt_malformado", "header JWT OAuth2 inválido")
    })?;
    let claims: serde_json::Value = serde_json::from_slice(&claims_bytes).map_err(|_| {
        ErroClienteNativo::nao_autenticado("fcm_jwt_malformado", "claims JWT OAuth2 inválidos")
    })?;

    if header.get("alg").and_then(serde_json::Value::as_str) != Some("RS256")
        || claims.get("iss").and_then(serde_json::Value::as_str) != Some(client_email_esperado)
        || claims.get("scope").and_then(serde_json::Value::as_str) != Some(FCM_OAUTH_SCOPE)
        || claims.get("aud").and_then(serde_json::Value::as_str) != Some(aud_esperado)
    {
        return Err(ErroClienteNativo::nao_autenticado(
            "fcm_jwt_invalido",
            "header ou claims do JWT OAuth2 FCM divergentes",
        ));
    }
    let Some(iat) = claims.get("iat").and_then(serde_json::Value::as_i64) else {
        return Err(ErroClienteNativo::nao_autenticado(
            "fcm_jwt_invalido",
            "claim iat ausente no JWT OAuth2",
        ));
    };
    let Some(exp) = claims.get("exp").and_then(serde_json::Value::as_i64) else {
        return Err(ErroClienteNativo::nao_autenticado(
            "fcm_jwt_invalido",
            "claim exp ausente no JWT OAuth2",
        ));
    };

    let entrada = format!("{}.{}", partes[0], partes[1]);
    let pub_key = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, chave_publica_pkcs1_der);
    pub_key
        .verify(entrada.as_bytes(), &sig_bytes)
        .map_err(|_| {
            ErroClienteNativo::nao_autenticado(
                "fcm_jwt_assinatura_invalida",
                "assinatura RS256 do JWT OAuth2 inválida",
            )
        })?;
    Ok((iat, exp))
}

pub(crate) fn decodificar_pem_pkcs8_privada(
    pem: &str,
) -> Result<Zeroizing<Vec<u8>>, ErroClienteNativo> {
    const INI: &str = "-----BEGIN PRIVATE KEY-----";
    const FIM: &str = "-----END PRIVATE KEY-----";
    let Some(pos_ini) = pem.find(INI) else {
        return Err(ErroClienteNativo::entrada_invalida(
            "fcm_pem_invalido",
            "cabeçalho BEGIN PRIVATE KEY ausente no PEM PKCS#8",
        ));
    };
    let restante = &pem[pos_ini + INI.len()..];
    let Some(pos_fim) = restante.find(FIM) else {
        return Err(ErroClienteNativo::entrada_invalida(
            "fcm_pem_invalido",
            "rodapé END PRIVATE KEY ausente no PEM PKCS#8",
        ));
    };
    let corpo_b64: String = restante[..pos_fim]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let der = BASE64_STD.decode(corpo_b64.as_bytes()).map_err(|_| {
        ErroClienteNativo::entrada_invalida("fcm_pem_invalido", "base64 PEM PKCS#8 inválido")
    })?;
    Ok(Zeroizing::new(der))
}

pub(crate) fn mapear_resposta_fcm(
    status: StatusCode,
    corpo: &[u8],
    retry_after_s: Option<u64>,
) -> ResultadoEnvioPush {
    let codigo = status.as_u16();
    if status == StatusCode::OK {
        return ResultadoEnvioPush::Enviado { codigo_http: 200 };
    }

    let erro_env = serde_json::from_slice::<RespostaErroFcmEnvelope>(corpo).ok();
    let error_code = erro_env
        .as_ref()
        .and_then(|e| e.error.as_ref())
        .and_then(|err| err.details.iter().find_map(|d| d.error_code.clone()));
    let status_str = erro_env
        .as_ref()
        .and_then(|e| e.error.as_ref())
        .and_then(|err| err.status.clone());
    let msg_lower = erro_env
        .as_ref()
        .and_then(|e| e.error.as_ref())
        .and_then(|err| err.message.as_ref())
        .map(|m| m.to_ascii_lowercase())
        .unwrap_or_default();

    if error_code.as_deref() == Some("SENDER_ID_MISMATCH") {
        return ResultadoEnvioPush::FalhaTemporaria {
            codigo_http: codigo,
            retry_after_s,
        };
    }

    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
        || error_code.as_deref() == Some("THIRD_PARTY_AUTH_ERROR")
    {
        let motivo = error_code
            .or(status_str)
            .unwrap_or_else(|| format!("http_{codigo}"));
        return ResultadoEnvioPush::ErroCredencialProvedor {
            codigo_http: codigo,
            motivo,
        };
    }

    let eh_token_invalido = status == StatusCode::NOT_FOUND
        || error_code.as_deref() == Some("UNREGISTERED")
        || status_str.as_deref() == Some("NOT_FOUND")
        || (status == StatusCode::BAD_REQUEST
            && (error_code.as_deref() == Some("INVALID_ARGUMENT")
                || status_str.as_deref() == Some("INVALID_ARGUMENT"))
            && (msg_lower.contains("registration token") || msg_lower.contains("not a valid fcm")));

    if eh_token_invalido {
        let motivo = error_code
            .or(status_str)
            .unwrap_or_else(|| format!("http_{codigo}"));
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

#[allow(clippy::too_many_arguments)]
async fn enviar_http1_tls(
    tls_config: &Arc<ClientConfig>,
    loopback: Option<&EndpointLoopbackTls>,
    host_prod: &str,
    porta_prod: u16,
    caminho: &str,
    content_type: &str,
    authorization: Option<&str>,
    corpo: Bytes,
    timeout: Duration,
) -> Result<(StatusCode, Option<u64>, Bytes), ErroClienteNativo> {
    let (tcp, host_header, sni) = if let Some(ep) = loopback {
        ep.validar()?;
        let tcp = tokio::time::timeout(timeout, TcpStream::connect(ep.endereco))
            .await
            .map_err(|_| {
                ErroClienteNativo::novo(
                    504,
                    "fcm_timeout_tcp",
                    "timeout conectando ao servidor FCM/OAuth de teste",
                    true,
                )
            })?
            .map_err(|e| {
                ErroClienteNativo::novo(
                    502,
                    "fcm_erro_tcp",
                    format!("falha TCP no servidor de teste: {e}"),
                    true,
                )
            })?;
        (
            tcp,
            format!("{}:{}", ep.sni, ep.endereco.port()),
            ep.sni.clone(),
        )
    } else {
        let url_base = format!("https://{host_prod}:{porta_prod}/");
        let destino = nucleo_fundacao::ssrf::resolver_e_validar_url(&url_base)
            .await
            .map_err(|e| {
                ErroClienteNativo::proibido(
                    "fcm_ssrf_bloqueado",
                    format!("guarda SSRF bloqueou destino FCM/OAuth: {e}"),
                )
            })?;
        let tcp = nucleo_fundacao::ssrf::conectar_tcp_pinado(&destino, timeout)
            .await
            .map_err(|e| {
                ErroClienteNativo::novo(
                    502,
                    "fcm_erro_tcp",
                    format!("falha TCP conectando a {host_prod}: {e}"),
                    true,
                )
            })?;
        (tcp, host_prod.to_owned(), host_prod.to_owned())
    };

    let server_name = ServerName::try_from(sni).map_err(|_| {
        ErroClienteNativo::entrada_invalida("fcm_sni_invalido", "SNI inválido para FCM/OAuth")
    })?;
    let conector = TlsConnector::from(Arc::clone(tls_config));
    let tls_stream = tokio::time::timeout(timeout, conector.connect(server_name, tcp))
        .await
        .map_err(|_| {
            ErroClienteNativo::novo(
                504,
                "fcm_timeout_tls",
                "timeout no handshake TLS com FCM/OAuth",
                true,
            )
        })?
        .map_err(|e| {
            ErroClienteNativo::novo(
                502,
                "fcm_erro_tls",
                format!("falha TLS com FCM/OAuth: {e}"),
                true,
            )
        })?;

    let io = TokioIo::new(tls_stream);
    let (mut sender, conn) =
        tokio::time::timeout(timeout, hyper::client::conn::http1::handshake(io))
            .await
            .map_err(|_| {
                ErroClienteNativo::novo(504, "fcm_timeout_http", "timeout HTTP/1.1 FCM", true)
            })?
            .map_err(|e| {
                ErroClienteNativo::novo(
                    502,
                    "fcm_erro_http",
                    format!("falha HTTP/1.1 FCM: {e}"),
                    true,
                )
            })?;

    let tarefa_conn = tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut req_builder = Request::builder()
        .method(Method::POST)
        .uri(caminho)
        .header("host", host_header.as_str())
        .header("content-type", content_type)
        .header("connection", "close");

    if let Some(auth) = authorization {
        req_builder = req_builder.header("authorization", auth);
    }

    let req = req_builder.body(Full::new(corpo)).map_err(|e| {
        ErroClienteNativo::erro_interno(
            "fcm_requisicao_invalida",
            format!("falha ao montar requisição FCM: {e}"),
        )
    })?;

    let resp = tokio::time::timeout(timeout, sender.send_request(req))
        .await
        .map_err(|_| {
            ErroClienteNativo::novo(504, "fcm_timeout_envio", "timeout aguardando FCM", true)
        })?
        .map_err(|e| {
            ErroClienteNativo::novo(502, "fcm_erro_envio", format!("erro envio FCM: {e}"), true)
        })?;

    let status = resp.status();
    let retry_after_s = extrair_retry_after_segundos(resp.headers().get("retry-after"));
    let corpo_bytes = tokio::time::timeout(
        timeout,
        Limited::new(resp.into_body(), MAX_CORPO_RESPOSTA_FCM).collect(),
    )
    .await
    .ok()
    .and_then(|r| r.ok())
    .map(|c| c.to_bytes())
    .unwrap_or_default();

    drop(sender);
    tarefa_conn.abort();
    Ok((status, retry_after_s, corpo_bytes))
}

fn validar_project_id_fcm(project_id: &str) -> Result<(), ErroClienteNativo> {
    if !(4..=64).contains(&project_id.len())
        || !project_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(ErroClienteNativo::entrada_invalida(
            "fcm_project_id_invalido",
            "project_id FCM deve conter apenas [a-z0-9-] (4..=64)",
        ));
    }
    Ok(())
}

fn validar_client_email_fcm(email: &str) -> Result<(), ErroClienteNativo> {
    let e = email.trim();
    if e.len() < 5 || e.len() > 254 || !e.contains('@') || tem_controle_c0_c1(e) {
        return Err(ErroClienteNativo::entrada_invalida(
            "fcm_client_email_invalido",
            "client_email da Service Account FCM inválido",
        ));
    }
    Ok(())
}

pub(crate) fn validar_token_dispositivo_fcm(token: &str) -> Result<(), ErroClienteNativo> {
    if token.len() < 16
        || token.len() > 4096
        || tem_controle_c0_c1(token)
        || token.chars().any(char::is_whitespace)
    {
        return Err(ErroClienteNativo::entrada_invalida(
            "fcm_token_invalido",
            "registration token FCM inválido",
        ));
    }
    Ok(())
}
