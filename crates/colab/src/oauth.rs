//! Cliente OAuth `LinkCodigoColado` (`C10-14`) para Google Colab com PKCE S256 sobre a guarda
//! SSRF única R12 (`nucleo_fundacao::ssrf` + TLS pinado `rustls`/`ring`, zero redirects).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use nucleo_fundacao::Recusa;
use nucleo_fundacao::ssrf::{
    ConectorTransporte, DestinoPinado, EsquemaHttp, FluxoHttp, FutConectar, ResolvedorDns,
    ResolvedorSistema, conectar_tcp_pinado, resolver_e_validar_url_com,
};
use nucleo_segredo::Segredo;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use url::{Url, form_urlencoded};

use crate::erro::{CodigoErroColab, ErroColab};

pub const GOOGLE_AUTH_URI: &str = "https://accounts.google.com/o/oauth2/auth";
pub const GOOGLE_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";
pub const GOOGLE_TOKENINFO_URI: &str = "https://oauth2.googleapis.com/tokeninfo";
pub const GOOGLE_USERINFO_URI: &str = "https://openidconnect.googleapis.com/v1/userinfo";

/// Redirect remoto oficial do `google-colab-cli` (`colab_cli/auth.py:264`).
pub const REMOTE_REDIRECT_URI: &str =
    "https://sdk.cloud.google.com/applicationdefaultauthcode.html";

/// Escopos públicos exatos do `google-colab-cli 0.8.1` (`colab_cli/auth.py:50-57`).
pub const PUBLIC_SCOPES_COLAB: &[&str] = &[
    "openid",
    "https://www.googleapis.com/auth/userinfo.profile",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/cloud-platform",
    "https://www.googleapis.com/auth/colaboratory",
    "https://www.googleapis.com/auth/drive.file",
];

const HOSTS_OAUTH_GOOGLE_PERMITIDOS: &[&str] = &[
    "oauth2.googleapis.com",
    "accounts.google.com",
    "openidconnect.googleapis.com",
];
const MAX_CORPO_OAUTH_BYTES: usize = 64 * 1024;
const MAX_CABECALHOS_OAUTH_BYTES: usize = 16 * 1024;
const TIMEOUT_OAUTH_PADRAO: Duration = Duration::from_secs(15);

/// Credencial `authorized_user` compatível 1:1 com `colab --auth=adc` (`GOOGLE_APPLICATION_CREDENTIALS`).
///
/// `Debug` nunca expõe `client_secret` nem `refresh_token`.
#[derive(Clone)]
pub struct AuthorizedUserColab {
    pub client_id: String,
    pub client_secret: Segredo,
    pub refresh_token: Segredo,
}

impl AuthorizedUserColab {
    /// Serializa o JSON `authorized_user` dentro de `Segredo` (`Zeroizing<String>`) para cifra
    /// direta no Cofre v2 ou gravação efêmera `0600`.
    pub fn em_json_segredo(&self) -> Result<Segredo, ErroColab> {
        let payload = serde_json::json!({
            "type": "authorized_user",
            "client_id": self.client_id,
            "client_secret": self.client_secret.expor(),
            "refresh_token": self.refresh_token.expor(),
        });
        let texto = serde_json::to_string_pretty(&payload).map_err(|e| {
            ErroColab::novo(
                CodigoErroColab::Interno,
                format!("Falha ao serializar authorized_user: {e}"),
            )
        })?;
        Ok(Segredo::novo(texto))
    }

    pub fn de_json_str(texto: &str) -> Result<Self, ErroColab> {
        #[derive(Deserialize)]
        struct RawAdc {
            #[serde(rename = "type")]
            tipo: String,
            client_id: String,
            client_secret: String,
            refresh_token: String,
        }
        let raw: RawAdc = serde_json::from_str(texto).map_err(|_| {
            ErroColab::novo(
                CodigoErroColab::EntradaInvalida,
                "JSON authorized_user inválido no cofre.",
            )
        })?;
        if raw.tipo != "authorized_user"
            || raw.client_id.trim().is_empty()
            || raw.client_secret.trim().is_empty()
            || raw.refresh_token.trim().is_empty()
        {
            return Err(ErroColab::novo(
                CodigoErroColab::EntradaInvalida,
                "Credencial authorized_user incompleta.",
            ));
        }
        Ok(Self {
            client_id: raw.client_id,
            client_secret: Segredo::novo(raw.client_secret),
            refresh_token: Segredo::novo(raw.refresh_token),
        })
    }
}

impl fmt::Debug for AuthorizedUserColab {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizedUserColab")
            .field("client_id", &self.client_id)
            .field("client_secret", &"***")
            .field("refresh_token", &"***")
            .finish()
    }
}

/// Estado gerado no passo 1 do fluxo `LinkCodigoColado` (antes de exibir a URL à pessoa).
#[derive(Clone)]
pub struct DesafioOAuthColab {
    pub auth_url: String,
    pub redirect_uri: String,
    pub code_verifier: Segredo,
    pub code_challenge: String,
    pub state: Segredo,
    pub state_sha256: String,
}

impl fmt::Debug for DesafioOAuthColab {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesafioOAuthColab")
            .field("auth_url", &self.auth_url)
            .field("redirect_uri", &self.redirect_uri)
            .field("code_verifier", &"***")
            .field("state", &"***")
            .field("state_sha256", &self.state_sha256)
            .finish()
    }
}

#[derive(Clone)]
pub struct ConfigOAuthColab {
    pub client_id: String,
    pub client_secret: Segredo,
    pub auth_uri: String,
    pub token_uri: String,
    pub tokeninfo_uri: String,
    pub redirect_uri: String,
    pub timeout: Duration,
    /// Permite sobrescrever a lista de hosts permitidos apenas para testes controlados.
    pub hosts_permitidos: Vec<String>,
    /// Em produção é sempre `true` (HTTPS obrigatório + guarda SSRF R12).
    pub exigir_https: bool,
}

impl ConfigOAuthColab {
    pub fn padrao_google(client_id: impl Into<String>, client_secret: Segredo) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret,
            auth_uri: GOOGLE_AUTH_URI.to_owned(),
            token_uri: GOOGLE_TOKEN_URI.to_owned(),
            tokeninfo_uri: GOOGLE_USERINFO_URI.to_owned(),
            redirect_uri: REMOTE_REDIRECT_URI.to_owned(),
            timeout: TIMEOUT_OAUTH_PADRAO,
            hosts_permitidos: HOSTS_OAUTH_GOOGLE_PERMITIDOS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            exigir_https: true,
        }
    }
}

impl fmt::Debug for ConfigOAuthColab {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigOAuthColab")
            .field("client_id", &self.client_id)
            .field("client_secret", &"***")
            .field("auth_uri", &self.auth_uri)
            .field("token_uri", &self.token_uri)
            .field("redirect_uri", &self.redirect_uri)
            .finish()
    }
}

/// Gera PKCE S256 (RFC 7636) + `state` CSPRNG + URL oficial de consentimento Google.
pub fn gerar_desafio_oauth(cfg: &ConfigOAuthColab) -> Result<DesafioOAuthColab, ErroColab> {
    if cfg.client_id.trim().is_empty() || cfg.client_secret.is_empty() {
        return Err(ErroColab::novo(
            CodigoErroColab::EntradaInvalida,
            "Configuração OAuth Colab sem client_id ou client_secret.",
        ));
    }

    let mut bytes_verifier = [0u8; 48];
    let mut bytes_state = [0u8; 32];
    getrandom::fill(&mut bytes_verifier).map_err(|_| {
        ErroColab::novo(
            CodigoErroColab::Interno,
            "Falha ao obter entropia CSPRNG para PKCE.",
        )
    })?;
    getrandom::fill(&mut bytes_state).map_err(|_| {
        ErroColab::novo(
            CodigoErroColab::Interno,
            "Falha ao obter entropia CSPRNG para state OAuth.",
        )
    })?;

    let code_verifier = URL_SAFE_NO_PAD.encode(bytes_verifier);
    let challenge_hash = Sha256::digest(code_verifier.as_bytes());
    let code_challenge = URL_SAFE_NO_PAD.encode(challenge_hash);

    let state = URL_SAFE_NO_PAD.encode(bytes_state);
    let state_sha256 = sha256_hex(state.as_bytes());

    let mut url = Url::parse(&cfg.auth_uri).map_err(|_| {
        ErroColab::novo(
            CodigoErroColab::OAuthHostProibido,
            "URL auth_uri do OAuth inválida.",
        )
    })?;
    validar_host_oauth_permitido(&url, &cfg.hosts_permitidos, cfg.exigir_https)?;

    let escopo_unido = PUBLIC_SCOPES_COLAB.join(" ");
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", cfg.client_id.trim())
        .append_pair("redirect_uri", cfg.redirect_uri.trim())
        .append_pair("scope", &escopo_unido)
        .append_pair("state", &state)
        .append_pair("code_challenge", &code_challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("access_type", "offline")
        .append_pair("prompt", "consent")
        .append_pair("token_usage", "remote");

    Ok(DesafioOAuthColab {
        auth_url: url.into(),
        redirect_uri: cfg.redirect_uri.clone(),
        code_verifier: Segredo::novo(code_verifier),
        code_challenge,
        state: Segredo::novo(state),
        state_sha256,
    })
}

/// Garante allowlist fechada de hosts OAuth e HTTPS obrigatório (defesa além da R12).
pub fn validar_host_oauth_permitido(
    url: &Url,
    hosts_permitidos: &[String],
    exigir_https: bool,
) -> Result<(), ErroColab> {
    if exigir_https && url.scheme() != "https" {
        return Err(ErroColab::novo(
            CodigoErroColab::OAuthHostProibido,
            "OAuth Google exige estritamente HTTPS.",
        ));
    }
    let Some(host) = url.host_str() else {
        return Err(ErroColab::novo(
            CodigoErroColab::OAuthHostProibido,
            "URL OAuth sem host.",
        ));
    };
    let host_low = host.to_ascii_lowercase();
    if !hosts_permitidos
        .iter()
        .any(|h| h.eq_ignore_ascii_case(&host_low))
    {
        return Err(ErroColab::novo(
            CodigoErroColab::OAuthHostProibido,
            format!("Host '{host_low}' fora da allowlist OAuth Google."),
        ));
    }
    Ok(())
}

/// Conector TLS pinado sobre `nucleo_fundacao::ssrf::conectar_tcp_pinado` usando `rustls` (`ring`).
#[derive(Clone)]
pub struct ConectorTlsPinado {
    tls: TlsConnector,
}

impl ConectorTlsPinado {
    pub fn com_raizes_sistema() -> Result<Self, ErroColab> {
        let mut roots = RootCertStore::empty();
        let nativos = rustls_native_certs::load_native_certs();
        for cert in nativos.certs {
            let _ = roots.add(cert);
        }
        if roots.is_empty() {
            return Err(ErroColab::novo(
                CodigoErroColab::OAuthFalhaRede,
                "Nenhum certificado raiz TLS do sistema disponível.",
            ));
        }
        let cfg =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| {
                    ErroColab::novo(
                        CodigoErroColab::Interno,
                        format!("Falha ao configurar TLS rustls: {e}"),
                    )
                })?
                .with_root_certificates(roots)
                .with_no_client_auth();
        Ok(Self {
            tls: TlsConnector::from(Arc::new(cfg)),
        })
    }
}

impl ConectorTransporte for ConectorTlsPinado {
    fn conectar<'a>(&'a self, destino: &'a DestinoPinado, timeout: Duration) -> FutConectar<'a> {
        Box::pin(async move {
            let tcp = conectar_tcp_pinado(destino, timeout).await?;
            match destino.esquema {
                EsquemaHttp::Http => Ok(Box::new(tcp) as Box<dyn FluxoHttp>),
                EsquemaHttp::Https => {
                    let sni = ServerName::try_from(destino.host.clone())
                        .map_err(|_| Recusa::entrada_invalida("Host TLS inválido para SNI."))?;
                    let tls_stream = tokio::time::timeout(timeout, self.tls.connect(sni, tcp))
                        .await
                        .map_err(|_| Recusa::nova(504, "Tempo esgotado no handshake TLS."))?
                        .map_err(|e| Recusa::nova(502, format!("Falha no handshake TLS: {e}")))?;
                    Ok(Box::new(tls_stream) as Box<dyn FluxoHttp>)
                }
            }
        })
    }
}

#[derive(Clone)]
pub struct RespostaTokenGoogle {
    pub access_token: Segredo,
    pub refresh_token: Segredo,
    pub expires_in: Option<u64>,
    pub scope: String,
    pub authorized_user: AuthorizedUserColab,
}

impl fmt::Debug for RespostaTokenGoogle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RespostaTokenGoogle")
            .field("access_token", &"***")
            .field("refresh_token", &"***")
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentidadeTokenGoogle {
    pub email: String,
    pub email_verified: bool,
    pub scope: String,
}

/// Cliente OAuth Google sobre SSRF R12 (DNS pinning + zero redirect + resposta limitada).
pub struct ClienteOAuthColab {
    cfg: ConfigOAuthColab,
    dns: Arc<dyn ResolvedorDns>,
    transporte: Arc<dyn ConectorTransporte>,
}

impl ClienteOAuthColab {
    pub fn sistema(cfg: ConfigOAuthColab) -> Result<Self, ErroColab> {
        let tls = ConectorTlsPinado::com_raizes_sistema()?;
        Ok(Self {
            cfg,
            dns: Arc::new(ResolvedorSistema),
            transporte: Arc::new(tls),
        })
    }

    pub fn com_dependencias(
        cfg: ConfigOAuthColab,
        dns: Arc<dyn ResolvedorDns>,
        transporte: Arc<dyn ConectorTransporte>,
    ) -> Self {
        Self {
            cfg,
            dns,
            transporte,
        }
    }

    /// Troca o código colado pela pessoa (`FormaLogin::LinkCodigoColado`) + PKCE `code_verifier`
    /// no endpoint `https://oauth2.googleapis.com/token`.
    pub async fn trocar_codigo(
        &self,
        codigo: &str,
        code_verifier: &Segredo,
    ) -> Result<RespostaTokenGoogle, ErroColab> {
        let codigo_limpo = codigo.trim();
        if codigo_limpo.is_empty()
            || codigo_limpo.len() > 2048
            || codigo_limpo.chars().any(char::is_control)
        {
            return Err(ErroColab::novo(
                CodigoErroColab::CodigoOAuthInvalido,
                "Código de autorização OAuth inválido.",
            ));
        }

        let corpo = form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", codigo_limpo)
            .append_pair("client_id", self.cfg.client_id.trim())
            .append_pair("client_secret", self.cfg.client_secret.expor())
            .append_pair("redirect_uri", self.cfg.redirect_uri.trim())
            .append_pair("code_verifier", code_verifier.expor())
            .finish();

        let (status, bytes) = self
            .requisicao_pinada(
                "POST",
                &self.cfg.token_uri,
                Some("application/x-www-form-urlencoded"),
                corpo.as_bytes(),
                None,
            )
            .await?;

        if !(200..300).contains(&status) {
            let texto = String::from_utf8_lossy(&bytes);
            if texto.contains("invalid_grant") || status == 400 || status == 401 {
                return Err(ErroColab::novo(
                    CodigoErroColab::CodigoOAuthInvalido,
                    "Código OAuth recusado ou expirado pelo Google. Gere um novo link e tente novamente.",
                ));
            }
            return Err(ErroColab::novo(
                CodigoErroColab::OAuthFalhaRede,
                format!("Endpoint OAuth Google retornou HTTP {status}."),
            ));
        }

        #[derive(Deserialize)]
        struct TokenResp {
            access_token: Option<String>,
            refresh_token: Option<String>,
            expires_in: Option<u64>,
            #[serde(default)]
            scope: String,
        }
        let parsed: TokenResp = serde_json::from_slice(&bytes).map_err(|_| {
            ErroColab::novo(
                CodigoErroColab::OAuthFalhaRede,
                "Resposta JSON inesperada do endpoint OAuth Google.",
            )
        })?;
        let access_token = parsed
            .access_token
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                ErroColab::novo(
                    CodigoErroColab::CodigoOAuthInvalido,
                    "Google não retornou access_token.",
                )
            })?;
        let refresh_token = parsed
            .refresh_token
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                ErroColab::novo(
                    CodigoErroColab::CodigoOAuthInvalido,
                    "Google não retornou refresh_token. Refaça confirmando a tela de consentimento.",
                )
            })?;

        let authorized_user = AuthorizedUserColab {
            client_id: self.cfg.client_id.clone(),
            client_secret: self.cfg.client_secret.clone(),
            refresh_token: Segredo::novo(refresh_token.clone()),
        };

        Ok(RespostaTokenGoogle {
            access_token: Segredo::novo(access_token),
            refresh_token: Segredo::novo(refresh_token),
            expires_in: parsed.expires_in,
            scope: parsed.scope,
            authorized_user,
        })
    }

    /// Consulta o e-mail verificado da conta conectada:
    /// - Em `openidconnect.googleapis.com/v1/userinfo` (padrão), usa `GET` com `Authorization: Bearer`.
    /// - Em `oauth2.googleapis.com/tokeninfo`, usa `POST` `application/x-www-form-urlencoded` com
    ///   `access_token=...` no corpo (o endpoint `tokeninfo` do Google recusa `GET` só com Bearer
    ///   com HTTP 400, e nunca colocamos `access_token` na query string da URL).
    pub async fn consultar_identidade(
        &self,
        access_token: &Segredo,
    ) -> Result<IdentidadeTokenGoogle, ErroColab> {
        let eh_tokeninfo = self
            .cfg
            .tokeninfo_uri
            .to_ascii_lowercase()
            .contains("tokeninfo");
        let (status, bytes) = if eh_tokeninfo {
            let corpo = form_urlencoded::Serializer::new(String::new())
                .append_pair("access_token", access_token.expor())
                .finish();
            self.requisicao_pinada(
                "POST",
                &self.cfg.tokeninfo_uri,
                Some("application/x-www-form-urlencoded"),
                corpo.as_bytes(),
                None,
            )
            .await?
        } else {
            self.requisicao_pinada(
                "GET",
                &self.cfg.tokeninfo_uri,
                None,
                &[],
                Some(access_token),
            )
            .await?
        };

        if status == 401 {
            return Err(ErroColab::novo(
                CodigoErroColab::LoginVencido,
                "Token Google recusado em tokeninfo (401).",
            ));
        }
        if !(200..300).contains(&status) {
            return Err(ErroColab::novo(
                CodigoErroColab::OAuthFalhaRede,
                format!("tokeninfo Google retornou HTTP {status}."),
            ));
        }

        #[derive(Deserialize)]
        struct TokenInfoRaw {
            email: Option<String>,
            #[serde(default)]
            email_verified: serde_json::Value,
            #[serde(default)]
            scope: String,
        }
        let raw: TokenInfoRaw = serde_json::from_slice(&bytes).map_err(|_| {
            ErroColab::novo(
                CodigoErroColab::OAuthFalhaRede,
                "Resposta JSON inesperada em tokeninfo.",
            )
        })?;
        let email = raw
            .email
            .map(|e| e.trim().to_ascii_lowercase())
            .filter(|e| e.contains('@'))
            .ok_or_else(|| {
                ErroColab::novo(
                    CodigoErroColab::CodigoOAuthInvalido,
                    "O token concedido não incluiu o escopo de e-mail (userinfo.email).",
                )
            })?;
        let email_verified = match raw.email_verified {
            serde_json::Value::Bool(b) => b,
            serde_json::Value::String(s) => s.eq_ignore_ascii_case("true"),
            _ => false,
        };
        Ok(IdentidadeTokenGoogle {
            email,
            email_verified,
            scope: raw.scope,
        })
    }

    async fn requisicao_pinada(
        &self,
        metodo: &str,
        url_str: &str,
        content_type: Option<&str>,
        corpo: &[u8],
        bearer: Option<&Segredo>,
    ) -> Result<(u16, Vec<u8>), ErroColab> {
        let parsed = Url::parse(url_str).map_err(|_| {
            ErroColab::novo(CodigoErroColab::OAuthHostProibido, "URL OAuth inválida.")
        })?;
        validar_host_oauth_permitido(&parsed, &self.cfg.hosts_permitidos, self.cfg.exigir_https)?;

        // Guarda SSRF R12: resolve DNS uma vez, bloqueia IPs privados/reservados e fixa SocketAddr.
        let destino = resolver_e_validar_url_com(url_str, self.dns.as_ref())
            .await
            .map_err(|r| {
                ErroColab::novo(
                    CodigoErroColab::OAuthHostProibido,
                    format!("Guarda SSRF R12 bloqueou endpoint OAuth: {}", r.mensagem),
                )
            })?;

        let mut fluxo = self
            .transporte
            .conectar(&destino, self.cfg.timeout)
            .await
            .map_err(|r| {
                ErroColab::novo(
                    CodigoErroColab::OAuthFalhaRede,
                    format!("Falha ao conectar no endpoint OAuth: {}", r.mensagem),
                )
            })?;

        let caminho_http = match destino.url.query() {
            Some(q) => format!("{}?{q}", destino.url.path()),
            None => destino.url.path().to_owned(),
        };
        let host_hdr = if destino.porta == destino.esquema.porta_padrao() {
            destino.host.clone()
        } else {
            format!("{}:{}", destino.host, destino.porta)
        };

        let mut req = format!(
            "{metodo} {caminho_http} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: CorpPane-Colab/1.0\r\nAccept: application/json\r\nConnection: close\r\n"
        );
        if let Some(ct) = content_type {
            req.push_str(&format!("Content-Type: {ct}\r\n"));
        }
        if let Some(tok) = bearer {
            req.push_str(&format!("Authorization: Bearer {}\r\n", tok.expor()));
        }
        if !corpo.is_empty() || metodo == "POST" {
            req.push_str(&format!("Content-Length: {}\r\n", corpo.len()));
        }
        req.push_str("\r\n");

        tokio::time::timeout(self.cfg.timeout, async {
            fluxo.write_all(req.as_bytes()).await?;
            if !corpo.is_empty() {
                fluxo.write_all(corpo).await?;
            }
            fluxo.flush().await
        })
        .await
        .map_err(|_| {
            ErroColab::novo(
                CodigoErroColab::OAuthFalhaRede,
                "Tempo esgotado ao enviar requisição OAuth.",
            )
        })?
        .map_err(|e| {
            ErroColab::novo(
                CodigoErroColab::OAuthFalhaRede,
                format!("Falha de escrita na conexão OAuth: {e}"),
            )
        })?;

        let resposta = tokio::time::timeout(
            self.cfg.timeout,
            ler_resposta_http_limitada(&mut *fluxo, MAX_CORPO_OAUTH_BYTES),
        )
        .await
        .map_err(|_| {
            ErroColab::novo(
                CodigoErroColab::OAuthFalhaRede,
                "Tempo esgotado aguardando resposta OAuth.",
            )
        })??;

        // Zero redirects no fluxo OAuth (fail-closed contra vazamento de código/secret).
        if (300..400).contains(&resposta.0) {
            return Err(ErroColab::novo(
                CodigoErroColab::OAuthRedirectBloqueado,
                format!(
                    "Redirecionamento HTTP {} bloqueado no endpoint OAuth (zero redirects).",
                    resposta.0
                ),
            ));
        }

        Ok(resposta)
    }
}

async fn ler_resposta_http_limitada(
    fluxo: &mut dyn FluxoHttp,
    max_corpo: usize,
) -> Result<(u16, Vec<u8>), ErroColab> {
    let mut bruto = Vec::new();
    let limite_total = MAX_CABECALHOS_OAUTH_BYTES + max_corpo + 1024;
    let mut limitado = fluxo.take(limite_total as u64);
    // oauth2.googleapis.com manda o corpo e fecha o TCP sem TLS close_notify.
    // O rustls devolve UnexpectedEof com os bytes já no buffer; tratar todo
    // erro como falha descartava uma resposta HTTP completa e virava 502
    // (colab.oauth_falha_rede) na troca do código. As leituras que deram
    // certo ficam no `Vec` — o tokio só devolve o erro na leitura seguinte.
    if let Err(erro_leitura) = limitado.read_to_end(&mut bruto).await
        && !eof_tls_com_http_completo(&erro_leitura, &bruto, max_corpo)
    {
        return Err(ErroColab::novo(
            CodigoErroColab::OAuthFalhaRede,
            format!("Falha ao ler resposta HTTP OAuth: {erro_leitura}"),
        ));
    }

    let Some(sep) = bruto.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(ErroColab::novo(
            CodigoErroColab::OAuthFalhaRede,
            "Resposta HTTP OAuth malformada (sem fim de cabeçalhos).",
        ));
    };
    if sep > MAX_CABECALHOS_OAUTH_BYTES {
        return Err(ErroColab::novo(
            CodigoErroColab::OAuthFalhaRede,
            "Cabeçalhos HTTP OAuth acima do limite permitido.",
        ));
    }
    let cab_txt = std::str::from_utf8(&bruto[..sep]).map_err(|_| {
        ErroColab::novo(
            CodigoErroColab::OAuthFalhaRede,
            "Cabeçalhos HTTP OAuth não-UTF-8.",
        )
    })?;
    let mut linhas = cab_txt.split("\r\n");
    let linha_status = linhas.next().unwrap_or("");
    let status = linha_status
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            ErroColab::novo(
                CodigoErroColab::OAuthFalhaRede,
                "Status HTTP OAuth inválido.",
            )
        })?;

    let mut chunked = false;
    for l in linhas {
        if let Some((k, v)) = l.split_once(':')
            && k.trim().eq_ignore_ascii_case("transfer-encoding")
            && v.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        }
    }

    let resto = &bruto[sep + 4..];
    let corpo = if chunked {
        decodificar_chunked(resto, max_corpo)?
    } else {
        if resto.len() > max_corpo {
            return Err(ErroColab::novo(
                CodigoErroColab::OAuthFalhaRede,
                "Corpo OAuth excedeu o teto de 64 KiB.",
            ));
        }
        resto.to_vec()
    };
    Ok((status, corpo))
}

/// `UnexpectedEof` do rustls só vale como fim de corpo quando a mensagem HTTP
/// já está completa. Chunk truncado ou `Content-Length` pela metade continua
/// falha de rede: o corte no meio não pode virar token.
fn eof_tls_com_http_completo(erro: &std::io::Error, bruto: &[u8], max_corpo: usize) -> bool {
    erro.kind() == std::io::ErrorKind::UnexpectedEof && http_oauth_completo(bruto, max_corpo)
}

fn http_oauth_completo(bruto: &[u8], max_corpo: usize) -> bool {
    let Some(sep) = bruto.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    if sep > MAX_CABECALHOS_OAUTH_BYTES {
        return false;
    }
    let Ok(cab_txt) = std::str::from_utf8(&bruto[..sep]) else {
        return false;
    };
    let mut linhas = cab_txt.split("\r\n");
    let _ = linhas.next();
    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    for linha in linhas {
        let Some((chave, valor)) = linha.split_once(':') else {
            continue;
        };
        if chave.trim().eq_ignore_ascii_case("transfer-encoding")
            && valor.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        } else if chave.trim().eq_ignore_ascii_case("content-length") {
            content_length = valor.trim().parse::<usize>().ok();
        }
    }
    let resto = &bruto[sep + 4..];
    if chunked {
        return decodificar_chunked(resto, max_corpo).is_ok();
    }
    match content_length {
        Some(n) if n <= max_corpo => resto.len() >= n,
        _ => false,
    }
}

fn decodificar_chunked(mut entrada: &[u8], max_corpo: usize) -> Result<Vec<u8>, ErroColab> {
    let mut saida = Vec::new();
    loop {
        let Some(pos) = entrada.windows(2).position(|w| w == b"\r\n") else {
            return Err(ErroColab::novo(
                CodigoErroColab::OAuthFalhaRede,
                "Chunk HTTP OAuth truncado.",
            ));
        };
        let linha = std::str::from_utf8(&entrada[..pos]).map_err(|_| {
            ErroColab::novo(
                CodigoErroColab::OAuthFalhaRede,
                "Cabeçalho de chunk HTTP inválido.",
            )
        })?;
        let hex = linha.split(';').next().unwrap_or("").trim();
        let tam = usize::from_str_radix(hex, 16).map_err(|_| {
            ErroColab::novo(
                CodigoErroColab::OAuthFalhaRede,
                "Tamanho de chunk HTTP inválido.",
            )
        })?;
        entrada = &entrada[pos + 2..];
        if tam == 0 {
            break;
        }
        if saida.len().saturating_add(tam) > max_corpo || entrada.len() < tam + 2 {
            return Err(ErroColab::novo(
                CodigoErroColab::OAuthFalhaRede,
                "Corpo chunked OAuth excedeu limite ou está incompleto.",
            ));
        }
        saida.extend_from_slice(&entrada[..tam]);
        entrada = &entrada[tam + 2..];
    }
    Ok(saida)
}

fn sha256_hex(dados: &[u8]) -> String {
    let digest = Sha256::digest(dados);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}
