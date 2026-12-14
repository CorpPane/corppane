//! Transporte real Web Push (`R$ 0`, VAPID ES256 RFC 8292 + cifragem RFC 8291 `aes128gcm`).
//!
//! Implementa sem crates externos adicionais de Web Push:
//! - Assinatura **VAPID ES256 (RFC 8292)** com chave P-256 PKCS#8 mantida em `Zeroizing<String>`,
//!   `aud` estritamente limitado à origem do endpoint (`https://host[:port]`) e `exp <= 12 h`.
//! - **Cifragem e decifragem 100% RFC 8291 (`aes128gcm`) / RFC 8188** usando `p256` ECDH +
//!   `hkdf` (HKDF-SHA256) + `aes-gcm` (`Aes128Gcm`), garantindo confidencialidade ponta a ponta
//!   do payload neutro `{"ref","cat","n"}`.
//! - **Guarda SSRF fail-closed obrigatória em produção** via [`nucleo_fundacao::ssrf`]: exige
//!   `https://`, bloqueia `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
//!   `169.254.169.254`, `::1`, `fc00::/7`, `fe80::/10`, `localhost`, `*.local`, `*.internal` e
//!   usa **DNS pinning** (`conectar_tcp_pinado`) para imunidade contra DNS rebinding.
//! - Mapeamento determinístico de status Web Push (`200`/`201`/`202` -> `Enviado`, `404`/`410` ->
//!   `InscricaoInvalida410`, `429`/`5xx` -> `FalhaTemporaria` com `Retry-After`).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use bytes::Bytes;
use hkdf::Hkdf;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use nucleo_fundacao::ssrf::{
    DestinoPinado, EsquemaHttp, conectar_tcp_pinado, resolver_e_validar_url, validar_url_sintaxe,
};
use p256::ecdh::diffie_hellman;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::DecodePrivateKey;
use p256::{PublicKey, SecretKey};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;
use zeroize::Zeroizing;

use super::push::{
    CanalPush, EnvelopePushProvedor, EnviadorPush, ResultadoEnvioPush, validar_collapse_id_opaco,
};
use super::push_apns::{
    EndpointLoopbackTls, agora_epoch_s, construir_tls_config, executar_futuro_em_runtime,
    extrair_retry_after_segundos,
};
use super::{ErroClienteNativo, codificar_b64url, decodificar_b64url, tem_controle_c0_c1};

/// Record size padrão RFC 8188 / RFC 8291 (`4096` bytes).
pub const WEB_PUSH_RECORD_SIZE: u32 = 4096;

/// Tamanho máximo de texto claro suportado num único registro RFC 8291 (`4096 - 1 - 16 - 86`).
pub const WEB_PUSH_MAX_PLAINTEXT_BYTES: usize = 3_993;

/// TTL máximo permitido para JWT VAPID (`12 h` conforme RFC 8292).
pub const VAPID_JWT_MAX_TTL_S: i64 = 12 * 3_600;

/// TTL padrão da mensagem Web Push (`24 h`).
pub const WEB_PUSH_TTL_PADRAO_S: u32 = 86_400;

/// Timeout padrão por requisição Web Push (`10 s`).
pub const WEB_PUSH_TIMEOUT_PADRAO_MS: u64 = 10_000;

/// Limite defensivo de resposta HTTP do servidor Web Push (`16 KiB`).
const MAX_CORPO_RESPOSTA_WEB_PUSH: usize = 16 * 1024;

/// Chaves de cifragem do navegador na inscrição Web Push (`PushSubscription.keys`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChavesInscricaoWebPush {
    /// Chave pública P-256 não-comprimida do navegador (65 bytes em base64url sem padding).
    pub p256dh: String,
    /// Segredo de autenticação do navegador (16 bytes em base64url sem padding).
    pub auth: String,
}

impl fmt::Debug for ChavesInscricaoWebPush {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChavesInscricaoWebPush")
            .field("p256dh_len", &self.p256dh.len())
            .field("auth", &"[REDACTED]")
            .finish()
    }
}

/// Inscrição Web Push padrão W3C (`PushSubscriptionJSON`), serializada no campo `destino`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InscricaoWebPush {
    pub endpoint: String,
    pub keys: ChavesInscricaoWebPush,
}

impl fmt::Debug for InscricaoWebPush {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InscricaoWebPush")
            .field("endpoint", &"[REDACTED]")
            .field("keys", &self.keys)
            .finish()
    }
}

/// Valida sintaticamente e estruturalmente (sem I/O DNS) uma inscrição Web Push antes de persistir
/// no banco: JSON `PushSubscription`, chaves `p256dh`/`auth` válidas, esquema `https://` obrigatório
/// e bloqueio SSRF fail-closed para literais privados/loopback/link-local/internos/userinfo.
pub fn validar_inscricao_web_push_sintaxe(
    destino_json: &str,
) -> Result<InscricaoWebPush, ErroClienteNativo> {
    let inscricao: InscricaoWebPush = serde_json::from_str(destino_json).map_err(|_| {
        ErroClienteNativo::entrada_invalida(
            "web_push_destino_invalido",
            "destino Web Push deve ser JSON PushSubscription {endpoint, keys:{p256dh,auth}}",
        )
    })?;
    let _ = inscricao.decodificar_chaves()?;
    let url_val = validar_url_sintaxe(&inscricao.endpoint).map_err(|e| {
        ErroClienteNativo::proibido(
            "web_push_ssrf_bloqueado",
            format!("endpoint Web Push bloqueado pela guarda SSRF: {e}"),
        )
    })?;
    if url_val.esquema != EsquemaHttp::Https {
        return Err(ErroClienteNativo::proibido(
            "web_push_https_obrigatorio",
            "endpoint Web Push exige estritamente esquema https://",
        ));
    }
    Ok(inscricao)
}

impl InscricaoWebPush {
    pub fn decodificar_chaves(&self) -> Result<(Vec<u8>, [u8; 16]), ErroClienteNativo> {
        let p256dh = decodificar_b64url(&self.keys.p256dh)?;
        if p256dh.len() != 65 || p256dh[0] != 0x04 {
            return Err(ErroClienteNativo::entrada_invalida(
                "web_push_p256dh_invalido",
                "chave p256dh deve ser ponto P-256 não-comprimido de 65 bytes",
            ));
        }
        let _ = PublicKey::from_sec1_bytes(&p256dh).map_err(|_| {
            ErroClienteNativo::entrada_invalida(
                "web_push_p256dh_invalido",
                "chave p256dh não é ponto válido na curva P-256",
            )
        })?;

        let auth_vec = decodificar_b64url(&self.keys.auth)?;
        let auth: [u8; 16] = auth_vec.try_into().map_err(|_| {
            ErroClienteNativo::entrada_invalida(
                "web_push_auth_invalido",
                "segredo auth Web Push deve ter exatamente 16 bytes",
            )
        })?;
        Ok((p256dh, auth))
    }
}

/// Configuração do cliente Web Push VAPID + RFC 8291.
#[derive(Clone)]
pub struct ConfigWebPush {
    /// Identificador de contato VAPID (`mailto:ops@exemplo.com` ou `https://...`).
    pub subject: String,
    /// Chave privada VAPID P-256 PKCS#8 PEM em `Zeroizing`.
    pub chave_vapid_pkcs8_pem: Zeroizing<String>,
    /// TTL do JWT VAPID (`<= 12 h`, padrão `1 h`).
    pub vapid_jwt_ttl_s: i64,
    /// Cabeçalho `TTL` da entrega Web Push em segundos.
    pub ttl_mensagem_s: u32,
    pub timeout_ms: u64,
    /// Apenas para testes de integração com servidor TLS loopback local (em produção deve ser `None`).
    pub endpoint_loopback_teste: Option<EndpointLoopbackTls>,
}

impl fmt::Debug for ConfigWebPush {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigWebPush")
            .field("subject", &self.subject)
            .field("chave_vapid_pkcs8_pem", &"[REDACTED]")
            .field("vapid_jwt_ttl_s", &self.vapid_jwt_ttl_s)
            .field("ttl_mensagem_s", &self.ttl_mensagem_s)
            .field("timeout_ms", &self.timeout_ms)
            .field(
                "endpoint_loopback_teste",
                &self.endpoint_loopback_teste.is_some(),
            )
            .finish()
    }
}

/// Cliente Web Push real (VAPID ES256 + RFC 8291 `aes128gcm` + SSRF fail-closed).
pub struct ClienteWebPush {
    config: ConfigWebPush,
    signing_key: SigningKey,
    chave_publica_vapid_b64url: String,
    tls_config: Arc<ClientConfig>,
}

impl fmt::Debug for ClienteWebPush {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClienteWebPush")
            .field("config", &self.config)
            .field(
                "chave_publica_vapid_b64url",
                &self.chave_publica_vapid_b64url,
            )
            .finish()
    }
}

impl ClienteWebPush {
    /// Constrói e valida o cliente Web Push com chave VAPID P-256 PKCS#8 PEM.
    pub fn novo(config: ConfigWebPush) -> Result<Self, ErroClienteNativo> {
        validar_subject_vapid(&config.subject)?;
        if let Some(ep) = &config.endpoint_loopback_teste {
            ep.validar()?;
        }

        let signing_key = SigningKey::from_pkcs8_pem(config.chave_vapid_pkcs8_pem.as_str())
            .map_err(|_| {
                ErroClienteNativo::entrada_invalida(
                    "web_push_vapid_chave_invalida",
                    "chave privada VAPID PKCS#8 PEM inválida (esperado P-256)",
                )
            })?;
        let verifying_key = *signing_key.verifying_key();
        let pub_uncompressed = verifying_key.to_encoded_point(false);
        let chave_publica_vapid_b64url = codificar_b64url(pub_uncompressed.as_bytes());

        let tls_config = construir_tls_config(
            config
                .endpoint_loopback_teste
                .as_ref()
                .map(|e| e.certificado_raiz_der.as_slice()),
            vec![b"http/1.1".to_vec()],
        )?;

        Ok(Self {
            config,
            signing_key,
            chave_publica_vapid_b64url,
            tls_config: Arc::new(tls_config),
        })
    }

    /// Chave pública VAPID não-comprimida (65 B) em base64url (usada no `applicationServerKey`).
    pub fn chave_publica_vapid_b64url(&self) -> &str {
        &self.chave_publica_vapid_b64url
    }

    /// Chave de verificação P-256 correspondente à chave VAPID.
    pub fn chave_verificacao(&self) -> VerifyingKey {
        *self.signing_key.verifying_key()
    }

    /// Envia uma notificação Web Push cifrada em `aes128gcm` (RFC 8291) com VAPID ES256 e guarda SSRF.
    pub async fn enviar_notificacao(
        &self,
        inscricao: &InscricaoWebPush,
        envelope: &EnvelopePushProvedor,
        collapse_id: Option<&str>,
        agora_s: i64,
    ) -> Result<ResultadoEnvioPush, ErroClienteNativo> {
        if let Some(cid) = collapse_id {
            validar_collapse_id_opaco(cid)?;
        }

        let EnvelopePushProvedor::WebPush(payload) = envelope else {
            return Err(ErroClienteNativo::entrada_invalida(
                "web_push_envelope_invalido",
                "ClienteWebPush aceita exclusivamente EnvelopePushProvedor::WebPush",
            ));
        };

        // : valida e serializa payload estritamente neutro {"ref","cat","n"} antes de cifrar.
        let json_neutro = envelope.serializar_json_verificado()?;
        let (ua_public, auth_secret) = inscricao.decodificar_chaves()?;
        let corpo_cifrado =
            cifrar_rfc8291_aes128gcm(&ua_public, &auth_secret, json_neutro.as_bytes())?;

        let timeout = Duration::from_millis(if self.config.timeout_ms == 0 {
            WEB_PUSH_TIMEOUT_PADRAO_MS
        } else {
            self.config.timeout_ms
        });

        // Guarda SSRF obrigatória em produção; loopback explícito só quando configurado para teste.
        let (tcp, host_header, sni, caminho_e_query, aud_origem) =
            if let Some(ep) = &self.config.endpoint_loopback_teste {
                ep.validar()?;
                let url = Url::parse(inscricao.endpoint.trim()).map_err(|_| {
                    ErroClienteNativo::entrada_invalida(
                        "web_push_endpoint_invalido",
                        "endpoint Web Push inválido",
                    )
                })?;
                if url.scheme() != "https" {
                    return Err(ErroClienteNativo::proibido(
                        "web_push_https_obrigatorio",
                        "endpoint Web Push deve usar estritamente https://",
                    ));
                }
                let aud = extrair_origem_url(&url)?;
                let caminho = montar_caminho_e_query(&url);
                let tcp = tokio::time::timeout(timeout, TcpStream::connect(ep.endereco))
                    .await
                    .map_err(|_| {
                        ErroClienteNativo::novo(
                            504,
                            "web_push_timeout_tcp",
                            "timeout conectando ao servidor Web Push de teste",
                            true,
                        )
                    })?
                    .map_err(|e| {
                        ErroClienteNativo::novo(
                            502,
                            "web_push_erro_tcp",
                            format!("falha TCP no servidor Web Push de teste: {e}"),
                            true,
                        )
                    })?;
                (
                    tcp,
                    format!("{}:{}", ep.sni, ep.endereco.port()),
                    ep.sni.clone(),
                    caminho,
                    aud,
                )
            } else {
                let destino = validar_endpoint_web_push_producao(&inscricao.endpoint).await?;
                let aud = extrair_origem_url(&destino.url)?;
                let caminho = montar_caminho_e_query(&destino.url);
                let host_hdr = if destino.porta == 443 {
                    destino.host.clone()
                } else {
                    format!("{}:{}", destino.host, destino.porta)
                };
                let tcp = conectar_tcp_pinado(&destino, timeout).await.map_err(|e| {
                    ErroClienteNativo::novo(
                        502,
                        "web_push_erro_tcp",
                        format!("falha TCP ao conectar no serviço Web Push: {e}"),
                        true,
                    )
                })?;
                (tcp, host_hdr, destino.host, caminho, aud)
            };

        let ttl_jwt = if self.config.vapid_jwt_ttl_s <= 0 {
            3_600
        } else {
            self.config.vapid_jwt_ttl_s.min(VAPID_JWT_MAX_TTL_S)
        };
        let jwt = assinar_vapid_es256(
            &self.signing_key,
            &aud_origem,
            &self.config.subject,
            agora_s,
            ttl_jwt,
        )?;
        let auth_header = Zeroizing::new(format!(
            "vapid t={}, k={}",
            jwt.as_str(),
            self.chave_publica_vapid_b64url
        ));

        let server_name = ServerName::try_from(sni).map_err(|_| {
            ErroClienteNativo::entrada_invalida(
                "web_push_sni_invalido",
                "SNI inválido para endpoint Web Push",
            )
        })?;
        let conector = TlsConnector::from(Arc::clone(&self.tls_config));
        let tls_stream = tokio::time::timeout(timeout, conector.connect(server_name, tcp))
            .await
            .map_err(|_| {
                ErroClienteNativo::novo(
                    504,
                    "web_push_timeout_tls",
                    "timeout TLS ao conectar no serviço Web Push",
                    true,
                )
            })?
            .map_err(|e| {
                ErroClienteNativo::novo(
                    502,
                    "web_push_erro_tls",
                    format!("falha TLS no serviço Web Push: {e}"),
                    true,
                )
            })?;

        let io = TokioIo::new(tls_stream);
        let (mut sender, conn) =
            tokio::time::timeout(timeout, hyper::client::conn::http1::handshake(io))
                .await
                .map_err(|_| {
                    ErroClienteNativo::novo(
                        504,
                        "web_push_timeout_http",
                        "timeout HTTP/1.1 Web Push",
                        true,
                    )
                })?
                .map_err(|e| {
                    ErroClienteNativo::novo(
                        502,
                        "web_push_erro_http",
                        format!("falha HTTP/1.1 Web Push: {e}"),
                        true,
                    )
                })?;

        let tarefa_conn = tokio::spawn(async move {
            let _ = conn.await;
        });

        let ttl_msg = if self.config.ttl_mensagem_s == 0 {
            WEB_PUSH_TTL_PADRAO_S
        } else {
            self.config.ttl_mensagem_s
        };
        let urgencia = if payload.categoria().eh_silenciosa() {
            "low"
        } else {
            "high"
        };

        let mut req_builder = Request::builder()
            .method(Method::POST)
            .uri(caminho_e_query.as_str())
            .header("host", host_header.as_str())
            .header("authorization", auth_header.as_str())
            .header("content-encoding", "aes128gcm")
            .header("content-type", "application/octet-stream")
            .header("ttl", ttl_msg.to_string())
            .header("urgency", urgencia)
            .header("connection", "close");

        if let Some(cid) = collapse_id {
            req_builder = req_builder.header("topic", cid);
        }

        let req = req_builder
            .body(Full::new(Bytes::from(corpo_cifrado)))
            .map_err(|e| {
                ErroClienteNativo::erro_interno(
                    "web_push_requisicao_invalida",
                    format!("falha ao montar requisição Web Push: {e}"),
                )
            })?;

        let resp = tokio::time::timeout(timeout, sender.send_request(req))
            .await
            .map_err(|_| {
                ErroClienteNativo::novo(
                    504,
                    "web_push_timeout_envio",
                    "timeout aguardando resposta Web Push",
                    true,
                )
            })?
            .map_err(|e| {
                ErroClienteNativo::novo(
                    502,
                    "web_push_erro_envio",
                    format!("falha no envio Web Push: {e}"),
                    true,
                )
            })?;

        let status = resp.status();
        let retry_after_s = extrair_retry_after_segundos(resp.headers().get("retry-after"));
        let _ = tokio::time::timeout(
            timeout,
            Limited::new(resp.into_body(), MAX_CORPO_RESPOSTA_WEB_PUSH).collect(),
        )
        .await;

        drop(sender);
        tarefa_conn.abort();

        Ok(mapear_resposta_web_push(status, retry_after_s))
    }
}

impl EnviadorPush for ClienteWebPush {
    fn enviar(
        &self,
        canal: CanalPush,
        destino: &str,
        envelope: &EnvelopePushProvedor,
        collapse_id: Option<&str>,
    ) -> Result<ResultadoEnvioPush, ErroClienteNativo> {
        if canal != CanalPush::WebPush {
            return Err(ErroClienteNativo::entrada_invalida(
                "web_push_canal_invalido",
                "ClienteWebPush aceita somente CanalPush::WebPush",
            ));
        }
        let inscricao: InscricaoWebPush = serde_json::from_str(destino).map_err(|_| {
            ErroClienteNativo::entrada_invalida(
                "web_push_destino_invalido",
                "destino Web Push deve ser JSON PushSubscription {endpoint, keys:{p256dh,auth}}",
            )
        })?;
        let agora_s = agora_epoch_s();
        executar_futuro_em_runtime(self.enviar_notificacao(
            &inscricao,
            envelope,
            collapse_id,
            agora_s,
        ))
    }
}

/// Valida fail-closed um endpoint Web Push em produção via guarda SSRF (`nucleo_fundacao::ssrf`).
/// Exige estritamente `https://`, bloqueia IPs privados/loopback/link-local/metadados/internos e
/// devolve o [`DestinoPinado`] pronto para conexão TCP com DNS pinning.
pub async fn validar_endpoint_web_push_producao(
    endpoint: &str,
) -> Result<DestinoPinado, ErroClienteNativo> {
    let destino = resolver_e_validar_url(endpoint).await.map_err(|e| {
        ErroClienteNativo::proibido(
            "web_push_ssrf_bloqueado",
            format!("endpoint Web Push bloqueado pela guarda SSRF: {e}"),
        )
    })?;
    if destino.esquema != EsquemaHttp::Https {
        return Err(ErroClienteNativo::proibido(
            "web_push_https_obrigatorio",
            "endpoint Web Push em produção exige estritamente esquema https://",
        ));
    }
    Ok(destino)
}

/// Cifra um payload Web Push exatamente segundo **RFC 8291 (`aes128gcm`)** e **RFC 8188**.
///
/// Layout de saída:
/// `salt (16 B) || rs (4 B BE = 4096) || idlen (1 B = 65) || as_public (65 B) || ciphertext+tag`.
pub fn cifrar_rfc8291_aes128gcm(
    ua_public_65: &[u8],
    auth_secret_16: &[u8; 16],
    plaintext: &[u8],
) -> Result<Vec<u8>, ErroClienteNativo> {
    if plaintext.len() > WEB_PUSH_MAX_PLAINTEXT_BYTES {
        return Err(ErroClienteNativo::grande_demais(
            "web_push_payload_grande",
            "payload Web Push excede limite de um registro RFC 8291 (3993 bytes)",
        ));
    }
    let ua_pub = PublicKey::from_sec1_bytes(ua_public_65).map_err(|_| {
        ErroClienteNativo::entrada_invalida(
            "web_push_p256dh_invalido",
            "chave pública p256dh inválida para ECDH P-256",
        )
    })?;
    let ua_pub_uncompressed = ua_pub.to_encoded_point(false);
    if ua_pub_uncompressed.as_bytes().len() != 65 {
        return Err(ErroClienteNativo::entrada_invalida(
            "web_push_p256dh_invalido",
            "chave p256dh deve codificar ponto não-comprimido de 65 bytes",
        ));
    }

    let as_secret = gerar_chave_secreta_p256_aleatoria()?;
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|e| {
        ErroClienteNativo::erro_interno(
            "web_push_csprng",
            format!("falha ao gerar salt RFC 8291: {e}"),
        )
    })?;

    cifrar_rfc8291_com_parametros(&as_secret, &salt, &ua_pub, auth_secret_16, plaintext)
}

/// Versão determinística da cifragem RFC 8291 (útil para vetores de teste e validação criptográfica).
pub fn cifrar_rfc8291_com_parametros(
    as_secret: &SecretKey,
    salt: &[u8; 16],
    ua_pub: &PublicKey,
    auth_secret_16: &[u8; 16],
    plaintext: &[u8],
) -> Result<Vec<u8>, ErroClienteNativo> {
    if plaintext.len() > WEB_PUSH_MAX_PLAINTEXT_BYTES {
        return Err(ErroClienteNativo::grande_demais(
            "web_push_payload_grande",
            "payload Web Push excede limite de um registro RFC 8291",
        ));
    }

    let as_pub_encoded = as_secret.public_key().to_encoded_point(false);
    let ua_pub_encoded = ua_pub.to_encoded_point(false);
    let as_pub_bytes = as_pub_encoded.as_bytes();
    let ua_pub_bytes = ua_pub_encoded.as_bytes();
    if as_pub_bytes.len() != 65 || ua_pub_bytes.len() != 65 {
        return Err(ErroClienteNativo::erro_interno(
            "web_push_ponto_invalido",
            "ponto P-256 não-comprimido inválido",
        ));
    }

    let shared = diffie_hellman(as_secret.to_nonzero_scalar(), ua_pub.as_affine());
    let chaves = derivar_cek_e_nonce_rfc8291(
        shared.raw_secret_bytes().as_slice(),
        auth_secret_16,
        salt,
        ua_pub_bytes,
        as_pub_bytes,
    )?;

    // Registro final RFC 8188 §2: plaintext || 0x02 (sem padding extra).
    let mut registro_plano = Zeroizing::new(Vec::with_capacity(plaintext.len() + 1));
    registro_plano.extend_from_slice(plaintext);
    registro_plano.push(0x02);

    let cifra = Aes128Gcm::new_from_slice(chaves.cek.as_slice()).map_err(|_| {
        ErroClienteNativo::erro_interno("web_push_aes_init", "falha ao inicializar Aes128Gcm")
    })?;
    let nonce = Nonce::from_slice(chaves.nonce.as_slice());
    let ciphertext = cifra
        .encrypt(nonce, registro_plano.as_slice())
        .map_err(|_| {
            ErroClienteNativo::erro_interno(
                "web_push_aes_cifrar",
                "falha ao cifrar payload RFC 8291 aes128gcm",
            )
        })?;

    // Cabeçalho RFC 8188: salt(16) || rs(4) || idlen(1) || keyid(65) || ciphertext
    let mut saida = Vec::with_capacity(16 + 4 + 1 + 65 + ciphertext.len());
    saida.extend_from_slice(salt);
    saida.extend_from_slice(&WEB_PUSH_RECORD_SIZE.to_be_bytes());
    saida.push(65u8);
    saida.extend_from_slice(as_pub_bytes);
    saida.extend_from_slice(&ciphertext);
    Ok(saida)
}

/// Decifra um corpo `aes128gcm` (RFC 8291 / RFC 8188) usando a chave privada do cliente (`ua_secret`)
/// e o `auth_secret` de 16 bytes — verifica integridade GCM e delimitador `0x02`.
pub fn decifrar_rfc8291_aes128gcm(
    ua_secret: &SecretKey,
    auth_secret_16: &[u8; 16],
    corpo_cifrado: &[u8],
) -> Result<Vec<u8>, ErroClienteNativo> {
    if corpo_cifrado.len() < 16 + 4 + 1 + 65 + 17 {
        return Err(ErroClienteNativo::entrada_invalida(
            "web_push_corpo_curto",
            "corpo RFC 8291 aes128gcm truncado",
        ));
    }

    let salt: [u8; 16] = corpo_cifrado[0..16].try_into().map_err(|_| {
        ErroClienteNativo::entrada_invalida("web_push_salt_invalido", "salt inválido")
    })?;
    let rs = u32::from_be_bytes([
        corpo_cifrado[16],
        corpo_cifrado[17],
        corpo_cifrado[18],
        corpo_cifrado[19],
    ]);
    let idlen = usize::from(corpo_cifrado[20]);
    if rs < 18 || idlen != 65 {
        return Err(ErroClienteNativo::entrada_invalida(
            "web_push_cabecalho_invalido",
            "cabeçalho RFC 8188 com rs ou idlen inválido",
        ));
    }

    let as_pub_bytes = &corpo_cifrado[21..86];
    let ciphertext = &corpo_cifrado[86..];
    let as_pub = PublicKey::from_sec1_bytes(as_pub_bytes).map_err(|_| {
        ErroClienteNativo::entrada_invalida(
            "web_push_chave_efemera_invalida",
            "chave efêmera P-256 inválida no cabeçalho RFC 8291",
        )
    })?;
    let ua_pub_encoded = ua_secret.public_key().to_encoded_point(false);

    let shared = diffie_hellman(ua_secret.to_nonzero_scalar(), as_pub.as_affine());
    let chaves = derivar_cek_e_nonce_rfc8291(
        shared.raw_secret_bytes().as_slice(),
        auth_secret_16,
        &salt,
        ua_pub_encoded.as_bytes(),
        as_pub_bytes,
    )?;

    let cifra = Aes128Gcm::new_from_slice(chaves.cek.as_slice()).map_err(|_| {
        ErroClienteNativo::erro_interno("web_push_aes_init", "falha ao inicializar Aes128Gcm")
    })?;
    let nonce = Nonce::from_slice(chaves.nonce.as_slice());
    let mut plano = cifra.decrypt(nonce, ciphertext).map_err(|_| {
        ErroClienteNativo::nao_autenticado(
            "web_push_decifragem_falhou",
            "tag GCM inválida ao decifrar corpo RFC 8291",
        )
    })?;

    // Remove padding 0x00 ao final e valida delimitador 0x02 do registro final (RFC 8188 §2).
    while plano.last() == Some(&0x00) {
        plano.pop();
    }
    if plano.pop() != Some(0x02) {
        return Err(ErroClienteNativo::entrada_invalida(
            "web_push_delimitador_invalido",
            "delimitador de registro final 0x02 ausente no payload RFC 8188",
        ));
    }
    Ok(plano)
}

struct ChavesRegistroRfc8291 {
    cek: Zeroizing<[u8; 16]>,
    nonce: Zeroizing<[u8; 12]>,
}

fn derivar_cek_e_nonce_rfc8291(
    ecdh_secret: &[u8],
    auth_secret_16: &[u8; 16],
    salt_16: &[u8; 16],
    ua_public_65: &[u8],
    as_public_65: &[u8],
) -> Result<ChavesRegistroRfc8291, ErroClienteNativo> {
    // Etapa 1 (RFC 8291 §3.3): PRK_key = HKDF-Extract(salt=auth_secret, IKM=ecdh_secret)
    let hk_key = Hkdf::<Sha256>::new(Some(auth_secret_16), ecdh_secret);
    let mut key_info = Vec::with_capacity(14 + 65 + 65);
    key_info.extend_from_slice(b"WebPush: info\0");
    key_info.extend_from_slice(ua_public_65);
    key_info.extend_from_slice(as_public_65);

    let mut ikm = Zeroizing::new([0u8; 32]);
    hk_key.expand(&key_info, ikm.as_mut()).map_err(|_| {
        ErroClienteNativo::erro_interno("web_push_hkdf_ikm", "falha HKDF-Expand IKM RFC 8291")
    })?;

    // Etapa 2 (RFC 8291 §3.4): PRK = HKDF-Extract(salt=salt, IKM=ikm)
    let hk_prk = Hkdf::<Sha256>::new(Some(salt_16), ikm.as_slice());
    let mut cek = Zeroizing::new([0u8; 16]);
    hk_prk
        .expand(b"Content-Encoding: aes128gcm\0", cek.as_mut())
        .map_err(|_| {
            ErroClienteNativo::erro_interno("web_push_hkdf_cek", "falha HKDF-Expand CEK RFC 8291")
        })?;

    let mut nonce = Zeroizing::new([0u8; 12]);
    hk_prk
        .expand(b"Content-Encoding: nonce\0", nonce.as_mut())
        .map_err(|_| {
            ErroClienteNativo::erro_interno(
                "web_push_hkdf_nonce",
                "falha HKDF-Expand Nonce RFC 8291",
            )
        })?;

    Ok(ChavesRegistroRfc8291 { cek, nonce })
}

/// Gera uma chave privada P-256 efêmera via CSPRNG (`getrandom`), sem dependências extras.
pub fn gerar_chave_secreta_p256_aleatoria() -> Result<SecretKey, ErroClienteNativo> {
    for _ in 0..16 {
        let mut escalar = Zeroizing::new([0u8; 32]);
        getrandom::fill(escalar.as_mut()).map_err(|e| {
            ErroClienteNativo::erro_interno(
                "web_push_csprng",
                format!("falha CSPRNG ao gerar chave P-256: {e}"),
            )
        })?;
        if let Ok(sk) = SecretKey::from_slice(escalar.as_slice()) {
            return Ok(sk);
        }
    }
    Err(ErroClienteNativo::erro_interno(
        "web_push_p256_gen",
        "falha inesperada ao gerar escalar P-256 válido",
    ))
}

/// Assina um JWT VAPID ES256 conforme RFC 8292 (`{"typ":"JWT","alg":"ES256"}` + `aud`/`exp`/`sub`).
pub fn assinar_vapid_es256(
    signing_key: &SigningKey,
    aud_origem: &str,
    subject: &str,
    agora_s: i64,
    ttl_s: i64,
) -> Result<Zeroizing<String>, ErroClienteNativo> {
    validar_subject_vapid(subject)?;
    let ttl_limitado = ttl_s.clamp(60, VAPID_JWT_MAX_TTL_S);
    let header_json = serde_json::json!({
        "typ": "JWT",
        "alg": "ES256",
    });
    let claims_json = serde_json::json!({
        "aud": aud_origem,
        "exp": agora_s.saturating_add(ttl_limitado),
        "sub": subject,
    });

    let header_b64 = codificar_b64url(
        serde_json::to_vec(&header_json)
            .map_err(|e| ErroClienteNativo::erro_interno("vapid_jwt_header", e.to_string()))?
            .as_slice(),
    );
    let claims_b64 = codificar_b64url(
        serde_json::to_vec(&claims_json)
            .map_err(|e| ErroClienteNativo::erro_interno("vapid_jwt_claims", e.to_string()))?
            .as_slice(),
    );
    let entrada = format!("{header_b64}.{claims_b64}");
    let assinatura: Signature = signing_key.sign(entrada.as_bytes());
    let sig_b64 = codificar_b64url(assinatura.to_bytes().as_slice());

    Ok(Zeroizing::new(format!("{entrada}.{sig_b64}")))
}

/// Verifica um cabeçalho `Authorization: vapid t=<jwt>, k=<pub>` (assinatura ES256 + `aud` + `sub` + `exp`).
pub fn verificar_cabecalho_vapid(
    cabecalho_authorization: &str,
    verifying_key_esperada: &VerifyingKey,
    aud_esperada: &str,
    subject_esperado: &str,
    agora_s: i64,
) -> Result<i64, ErroClienteNativo> {
    let resto = cabecalho_authorization
        .strip_prefix("vapid ")
        .ok_or_else(|| {
            ErroClienteNativo::nao_autenticado(
                "vapid_cabecalho_invalido",
                "cabeçalho Authorization não usa esquema vapid",
            )
        })?;
    let mut jwt_opt: Option<&str> = None;
    let mut key_opt: Option<&str> = None;
    for parte in resto.split(',') {
        let p = parte.trim();
        if let Some(t) = p.strip_prefix("t=") {
            jwt_opt = Some(t.trim());
        } else if let Some(k) = p.strip_prefix("k=") {
            key_opt = Some(k.trim());
        }
    }
    let (Some(jwt), Some(k_b64)) = (jwt_opt, key_opt) else {
        return Err(ErroClienteNativo::nao_autenticado(
            "vapid_cabecalho_invalido",
            "parâmetros t= e k= obrigatórios no cabeçalho vapid",
        ));
    };

    let k_bytes = decodificar_b64url(k_b64)?;
    let esperada_encoded = verifying_key_esperada.to_encoded_point(false);
    if k_bytes.as_slice() != esperada_encoded.as_bytes() {
        return Err(ErroClienteNativo::nao_autenticado(
            "vapid_chave_divergente",
            "chave pública k= no cabeçalho VAPID diverge da esperada",
        ));
    }

    let partes: Vec<&str> = jwt.split('.').collect();
    if partes.len() != 3 {
        return Err(ErroClienteNativo::nao_autenticado(
            "vapid_jwt_malformado",
            "JWT VAPID deve possuir 3 segmentos",
        ));
    }
    let header: serde_json::Value = serde_json::from_slice(&decodificar_b64url(partes[0])?)
        .map_err(|_| {
            ErroClienteNativo::nao_autenticado("vapid_jwt_malformado", "header VAPID inválido")
        })?;
    let claims: serde_json::Value = serde_json::from_slice(&decodificar_b64url(partes[1])?)
        .map_err(|_| {
            ErroClienteNativo::nao_autenticado("vapid_jwt_malformado", "claims VAPID inválidos")
        })?;

    if header.get("alg").and_then(serde_json::Value::as_str) != Some("ES256")
        || header.get("typ").and_then(serde_json::Value::as_str) != Some("JWT")
        || claims.get("aud").and_then(serde_json::Value::as_str) != Some(aud_esperada)
        || claims.get("sub").and_then(serde_json::Value::as_str) != Some(subject_esperado)
    {
        return Err(ErroClienteNativo::nao_autenticado(
            "vapid_jwt_invalido",
            "alg, typ, aud ou sub do JWT VAPID divergentes",
        ));
    }
    let Some(exp) = claims.get("exp").and_then(serde_json::Value::as_i64) else {
        return Err(ErroClienteNativo::nao_autenticado(
            "vapid_jwt_invalido",
            "claim exp ausente no JWT VAPID",
        ));
    };
    if exp <= agora_s || exp.saturating_sub(agora_s) > VAPID_JWT_MAX_TTL_S {
        return Err(ErroClienteNativo::nao_autenticado(
            "vapid_jwt_expirado",
            "exp do JWT VAPID expirado ou acima de 12 h",
        ));
    }

    let sig_bytes = decodificar_b64url(partes[2])?;
    let assinatura = Signature::from_slice(&sig_bytes).map_err(|_| {
        ErroClienteNativo::nao_autenticado(
            "vapid_assinatura_invalida",
            "assinatura ES256 VAPID inválida",
        )
    })?;
    let entrada = format!("{}.{}", partes[0], partes[1]);
    verifying_key_esperada
        .verify(entrada.as_bytes(), &assinatura)
        .map_err(|_| {
            ErroClienteNativo::nao_autenticado(
                "vapid_assinatura_invalida",
                "verificação criptográfica ES256 do JWT VAPID falhou",
            )
        })?;
    Ok(exp)
}

pub(crate) fn mapear_resposta_web_push(
    status: StatusCode,
    retry_after_s: Option<u64>,
) -> ResultadoEnvioPush {
    let codigo = status.as_u16();
    if matches!(
        status,
        StatusCode::OK | StatusCode::CREATED | StatusCode::ACCEPTED
    ) {
        return ResultadoEnvioPush::Enviado {
            codigo_http: codigo,
        };
    }
    if matches!(status, StatusCode::NOT_FOUND | StatusCode::GONE) {
        return ResultadoEnvioPush::InscricaoInvalida410 {
            codigo_http: codigo,
            motivo: format!("web_push_http_{codigo}"),
        };
    }
    ResultadoEnvioPush::FalhaTemporaria {
        codigo_http: codigo,
        retry_after_s,
    }
}

fn validar_subject_vapid(subject: &str) -> Result<(), ErroClienteNativo> {
    let s = subject.trim();
    if s.len() < 8
        || s.len() > 256
        || tem_controle_c0_c1(s)
        || !(s.starts_with("mailto:") || s.starts_with("https://"))
    {
        return Err(ErroClienteNativo::entrada_invalida(
            "vapid_subject_invalido",
            "subject VAPID deve iniciar com mailto: ou https://",
        ));
    }
    Ok(())
}

fn extrair_origem_url(url: &Url) -> Result<String, ErroClienteNativo> {
    let host = url.host_str().ok_or_else(|| {
        ErroClienteNativo::entrada_invalida("web_push_endpoint_invalido", "endpoint sem host")
    })?;
    let origem = match url.port() {
        Some(porta) if porta != 443 => format!("{}://{host}:{porta}", url.scheme()),
        _ => format!("{}://{host}", url.scheme()),
    };
    Ok(origem)
}

fn montar_caminho_e_query(url: &Url) -> String {
    let path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    match url.query() {
        Some(q) if !q.is_empty() => format!("{path}?{q}"),
        _ => path.to_owned(),
    }
}
