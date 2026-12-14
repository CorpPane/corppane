//! Adaptador nativo Google Drive API v3 em Rust puro (sem `rclone`, sem SDK externo).
//!
//! Suporta os dois modos de autenticação (decisão D3):
//! - **OAuth 2.0 (`client_id`, `client_secret`, `refresh_token`)** via `oauth2.googleapis.com/token`
//!   — funciona em Meu Drive pessoal e em Drives Compartilhados;
//! - **Service Account JSON (`client_email`, `private_key` PKCS#8 PEM)** assinando JWT RS256 com
//!   `ring::signature::RsaKeyPair` — ideal para Drives Compartilhados sem login de navegador.
//!
//! Operações: teste de conexão, listagem recursiva/paginada (`files.list` com `md5Checksum` e
//! `sha256Checksum`), criação de pastas hierárquicas, upload resumível em blocos (`uploadType=resumable`),
//! leitura de faixa `Range` (`files/{id}?alt=media`) e remoção/lixeira explícita.

use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use nucleo_fundacao::Recusa;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::io::AsyncReadExt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::dominio::{ConfigDestinoGoogleDrive, TETO_FAIXA_NUVEM_BYTES, sanitizar_erro};
use crate::http_ssrf::{RequisicaoNuvem, TransporteNuvem};
use crate::r2::{parsear_iso8601_ms, parsear_total_content_range};

pub const HOSTS_GOOGLE_DRIVE: &[&str] = &["www.googleapis.com", "oauth2.googleapis.com"];
pub const TAMANHO_BLOCO_RESUMIVEL: usize = 8 * 1024 * 1024; // múltiplo de 256 KiB

/// Credenciais do Google Drive guardadas no Cofre (JSON serializado no segredo).
#[derive(Clone, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "tipo", rename_all = "snake_case")]
pub enum CredenciaisGoogleDrive {
    Oauth2Refresh {
        client_id: String,
        client_secret: String,
        refresh_token: String,
    },
    ServiceAccount {
        client_email: String,
        private_key: String,
        #[serde(default)]
        token_uri: Option<String>,
    },
}

impl std::fmt::Debug for CredenciaisGoogleDrive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CredenciaisGoogleDrive([REDACTED])")
    }
}

/// Metadados de um arquivo no Google Drive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArquivoRemotoDrive {
    pub id_remoto: String,
    pub caminho_rel: String,
    pub nome: String,
    pub mime: String,
    pub tamanho: u64,
    pub md5: Option<String>,
    pub sha256: Option<String>,
    pub mtime_ms: i64,
}

/// Resposta de faixa `Range` vinda do Google Drive.
#[derive(Debug, Clone)]
pub struct FaixaRemotaDrive {
    pub status: u16,
    pub bytes: Vec<u8>,
    pub content_range: Option<String>,
    pub tamanho_total: Option<u64>,
}

/// Assina um JWT RS256 para Google Service Account a partir da chave PKCS#8 PEM usando `ring`.
pub fn assinar_jwt_service_account(
    client_email: &str,
    private_key_pem: &str,
    token_uri: &str,
    escopo: &str,
    agora_s: i64,
) -> Result<Zeroizing<String>, Recusa> {
    let der = extrair_der_pkcs8(private_key_pem)?;
    let key_pair = RsaKeyPair::from_pkcs8(&der).map_err(|_| {
        Recusa::entrada_invalida("Chave privada PKCS#8 da Service Account inválida.")
    })?;

    let cab = B64_URL.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims = json!({
        "iss": client_email,
        "scope": escopo,
        "aud": token_uri,
        "iat": agora_s,
        "exp": agora_s + 3600,
    });
    let claims_bytes = serde_json::to_vec(&claims)
        .map_err(|e| Recusa::erro_interno(format!("serializar JWT: {e}")))?;
    let payload = B64_URL.encode(claims_bytes);
    let entrada = format!("{cab}.{payload}");

    let rng = SystemRandom::new();
    let mut assinatura = vec![0u8; key_pair.public().modulus_len()];
    key_pair
        .sign(&RSA_PKCS1_SHA256, &rng, entrada.as_bytes(), &mut assinatura)
        .map_err(|_| Recusa::erro_interno("Falha ao assinar JWT RS256 da Service Account."))?;
    let sig_b64 = B64_URL.encode(&assinatura);
    Ok(Zeroizing::new(format!("{entrada}.{sig_b64}")))
}

fn extrair_der_pkcs8(pem: &str) -> Result<Zeroizing<Vec<u8>>, Recusa> {
    let mut b64 = Zeroizing::new(String::new());
    let mut dentro = false;
    for linha in pem.lines() {
        let l = linha.trim();
        if l == "-----BEGIN PRIVATE KEY-----" {
            dentro = true;
            continue;
        }
        if l == "-----END PRIVATE KEY-----" {
            break;
        }
        if dentro && !l.is_empty() {
            b64.push_str(l);
        }
    }
    if b64.is_empty() {
        return Err(Recusa::entrada_invalida(
            "private_key PEM deve estar no formato PKCS#8 (BEGIN PRIVATE KEY).",
        ));
    }
    let der = B64_STD
        .decode(b64.as_bytes())
        .map_err(|_| Recusa::entrada_invalida("Base64 da chave privada PKCS#8 inválido."))?;
    Ok(Zeroizing::new(der))
}

fn form_encode(valor: &str) -> String {
    utf8_percent_encode(valor, NON_ALPHANUMERIC).to_string()
}

/// Adaptador Google Drive v3 conectado a um [`TransporteNuvem`].
pub struct ClienteGoogleDrive<'a> {
    cfg: &'a ConfigDestinoGoogleDrive,
    cred: &'a CredenciaisGoogleDrive,
    transporte: &'a dyn TransporteNuvem,
}

impl<'a> ClienteGoogleDrive<'a> {
    pub fn novo(
        cfg: &'a ConfigDestinoGoogleDrive,
        cred: &'a CredenciaisGoogleDrive,
        transporte: &'a dyn TransporteNuvem,
    ) -> Self {
        Self {
            cfg,
            cred,
            transporte,
        }
    }

    fn segredos_mascara(&self) -> Vec<&str> {
        match self.cred {
            CredenciaisGoogleDrive::Oauth2Refresh {
                client_secret,
                refresh_token,
                ..
            } => vec![client_secret.as_str(), refresh_token.as_str()],
            CredenciaisGoogleDrive::ServiceAccount { private_key, .. } => {
                vec![private_key.as_str()]
            }
        }
    }

    /// Obtém um access_token efêmero de curta duração via OAuth2 refresh ou JWT Service Account.
    pub async fn obter_access_token(&self) -> Result<Zeroizing<String>, Recusa> {
        let corpo_form = match self.cred {
            CredenciaisGoogleDrive::Oauth2Refresh {
                client_id,
                client_secret,
                refresh_token,
            } => Zeroizing::new(format!(
                "grant_type=refresh_token&client_id={}&client_secret={}&refresh_token={}",
                form_encode(client_id),
                form_encode(client_secret),
                form_encode(refresh_token),
            )),
            CredenciaisGoogleDrive::ServiceAccount {
                client_email,
                private_key,
                token_uri,
            } => {
                let uri = token_uri
                    .as_deref()
                    .filter(|u| !u.trim().is_empty())
                    .unwrap_or("https://oauth2.googleapis.com/token");
                let agora_s = OffsetDateTime::now_utc().unix_timestamp();
                let jwt = assinar_jwt_service_account(
                    client_email,
                    private_key,
                    uri,
                    "https://www.googleapis.com/auth/drive",
                    agora_s,
                )?;
                Zeroizing::new(format!(
                    "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={}",
                    form_encode(&jwt)
                ))
            }
        };

        let req = RequisicaoNuvem::nova("POST", "https://oauth2.googleapis.com/token")
            .com_cabecalho("content-type", "application/x-www-form-urlencoded")
            .com_corpo(corpo_form.as_bytes().to_vec())
            .com_max_resposta(256 * 1024);

        let resp = self
            .transporte
            .enviar(req, HOSTS_GOOGLE_DRIVE)
            .await
            .map_err(|e| {
                Recusa::indisponivel(sanitizar_erro(&e.mensagem, &self.segredos_mascara()))
            })?;

        if !(200..300).contains(&resp.status) {
            return Err(Recusa::indisponivel(format!(
                "Google OAuth recusou renovação de token (HTTP {}).",
                resp.status
            )));
        }
        let v: Value = serde_json::from_slice(&resp.corpo)
            .map_err(|_| Recusa::indisponivel("Resposta OAuth do Google inválida."))?;
        let tok = v
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Recusa::indisponivel("Google OAuth não retornou access_token."))?;
        Ok(Zeroizing::new(tok.to_owned()))
    }

    /// Testa autenticação e acesso à pasta raiz configurada.
    pub async fn testar_conexao(&self) -> Result<(), Recusa> {
        let tok = self.obter_access_token().await?;
        let raiz = self.cfg.pasta_raiz_id.trim();
        let url = format!(
            "https://www.googleapis.com/drive/v3/files/{}?fields=id,name,mimeType&supportsAllDrives=true",
            form_encode(raiz)
        );
        let req = RequisicaoNuvem::nova("GET", url)
            .com_cabecalho("authorization", format!("Bearer {}", tok.as_str()))
            .com_max_resposta(128 * 1024);
        let resp = self.transporte.enviar(req, HOSTS_GOOGLE_DRIVE).await?;
        if (200..300).contains(&resp.status) {
            Ok(())
        } else {
            Err(Recusa::indisponivel(format!(
                "Google Drive recusou acesso à pasta raiz (HTTP {}).",
                resp.status
            )))
        }
    }

    /// Consulta metadados de um arquivo pelo `fileId`.
    pub async fn obter_metadados(
        &self,
        id_remoto: &str,
    ) -> Result<Option<ArquivoRemotoDrive>, Recusa> {
        let tok = self.obter_access_token().await?;
        let url = format!(
            "https://www.googleapis.com/drive/v3/files/{}?fields=id,name,mimeType,size,md5Checksum,sha256Checksum,modifiedTime,trashed&supportsAllDrives=true",
            form_encode(id_remoto)
        );
        let req = RequisicaoNuvem::nova("GET", url)
            .com_cabecalho("authorization", format!("Bearer {}", tok.as_str()))
            .com_max_resposta(128 * 1024);
        let resp = self.transporte.enviar(req, HOSTS_GOOGLE_DRIVE).await?;
        if resp.status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&resp.status) {
            return Err(Recusa::indisponivel(format!(
                "Google Drive files.get falhou (HTTP {}).",
                resp.status
            )));
        }
        let v: Value = serde_json::from_slice(&resp.corpo)
            .map_err(|_| Recusa::indisponivel("JSON inválido em files.get do Google Drive."))?;
        if v.get("trashed").and_then(Value::as_bool) == Some(true) {
            return Ok(None);
        }
        Ok(Some(json_para_arquivo_drive(&v, "")?))
    }

    /// Garante a existência da hierarquia de pastas `a/b/c` sob `pasta_raiz_id` e retorna o `folderId`.
    pub async fn garantir_pasta(
        &self,
        caminho_pasta: &str,
        tok: &str,
        cache: &mut HashMap<String, String>,
    ) -> Result<String, Recusa> {
        let mut pai_atual = self.cfg.pasta_raiz_id.trim().to_owned();
        let mut acumulado = String::new();
        for seg in caminho_pasta.split('/').filter(|s| !s.is_empty()) {
            if !acumulado.is_empty() {
                acumulado.push('/');
            }
            acumulado.push_str(seg);
            if let Some(id) = cache.get(&acumulado) {
                pai_atual = id.clone();
                continue;
            }
            if let Some(achado) = self.buscar_subpasta(&pai_atual, seg, tok).await? {
                cache.insert(acumulado.clone(), achado.clone());
                pai_atual = achado;
                continue;
            }
            let criado = self.criar_subpasta(&pai_atual, seg, tok).await?;
            cache.insert(acumulado.clone(), criado.clone());
            pai_atual = criado;
        }
        Ok(pai_atual)
    }

    async fn buscar_subpasta(
        &self,
        pai_id: &str,
        nome: &str,
        tok: &str,
    ) -> Result<Option<String>, Recusa> {
        let nome_esc = nome.replace('\\', "\\\\").replace('\'', "\\'");
        let q = format!(
            "'{pai_id}' in parents and name = '{nome_esc}' and mimeType = 'application/vnd.google-apps.folder' and trashed = false"
        );
        let url = format!(
            "https://www.googleapis.com/drive/v3/files?q={}&fields=files(id)&pageSize=1&supportsAllDrives=true&includeItemsFromAllDrives=true",
            form_encode(&q)
        );
        let req = RequisicaoNuvem::nova("GET", url)
            .com_cabecalho("authorization", format!("Bearer {tok}"))
            .com_max_resposta(128 * 1024);
        let resp = self.transporte.enviar(req, HOSTS_GOOGLE_DRIVE).await?;
        if !(200..300).contains(&resp.status) {
            return Err(Recusa::indisponivel(format!(
                "Google Drive buscar pasta falhou (HTTP {}).",
                resp.status
            )));
        }
        let v: Value = serde_json::from_slice(&resp.corpo)
            .map_err(|_| Recusa::indisponivel("JSON inválido ao buscar pasta no Google Drive."))?;
        Ok(v.get("files")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|f| f.get("id"))
            .and_then(Value::as_str)
            .map(str::to_owned))
    }

    async fn criar_subpasta(&self, pai_id: &str, nome: &str, tok: &str) -> Result<String, Recusa> {
        let meta = json!({
            "name": nome,
            "mimeType": "application/vnd.google-apps.folder",
            "parents": [pai_id],
        });
        let corpo = serde_json::to_vec(&meta)
            .map_err(|e| Recusa::erro_interno(format!("serializar pasta Drive: {e}")))?;
        let req = RequisicaoNuvem::nova(
            "POST",
            "https://www.googleapis.com/drive/v3/files?supportsAllDrives=true&fields=id",
        )
        .com_cabecalho("authorization", format!("Bearer {tok}"))
        .com_cabecalho("content-type", "application/json; charset=UTF-8")
        .com_corpo(corpo)
        .com_max_resposta(128 * 1024);
        let resp = self.transporte.enviar(req, HOSTS_GOOGLE_DRIVE).await?;
        if !(200..300).contains(&resp.status) {
            return Err(Recusa::indisponivel(format!(
                "Google Drive criar pasta falhou (HTTP {}).",
                resp.status
            )));
        }
        let v: Value = serde_json::from_slice(&resp.corpo)
            .map_err(|_| Recusa::indisponivel("JSON inválido ao criar pasta no Google Drive."))?;
        v.get("id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| Recusa::indisponivel("Google Drive não retornou id da pasta criada."))
    }

    /// Envia um arquivo via upload resumível (`uploadType=resumable` em blocos de 8 MiB).
    pub async fn enviar_bytes(
        &self,
        caminho_remoto: &str,
        dados: &[u8],
        content_type: &str,
        id_existente: Option<&str>,
    ) -> Result<ArquivoRemotoDrive, Recusa> {
        let tok = self.obter_access_token().await?;
        let (pasta, nome) = match caminho_remoto.rsplit_once('/') {
            Some((p, n)) => (p, n),
            None => ("", caminho_remoto),
        };
        let mut cache_pastas = HashMap::new();
        let (metodo_ini, url_ini, meta_json) = if let Some(fid) = id_existente {
            (
                "PATCH",
                format!(
                    "https://www.googleapis.com/upload/drive/v3/files/{}?uploadType=resumable&supportsAllDrives=true&fields=id,name,mimeType,size,md5Checksum,sha256Checksum,modifiedTime",
                    form_encode(fid)
                ),
                json!({ "name": nome }),
            )
        } else {
            let pai_id = self.garantir_pasta(pasta, &tok, &mut cache_pastas).await?;
            (
                "POST",
                "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&supportsAllDrives=true&fields=id,name,mimeType,size,md5Checksum,sha256Checksum,modifiedTime".to_owned(),
                json!({ "name": nome, "parents": [pai_id] }),
            )
        };
        let meta_bytes = serde_json::to_vec(&meta_json)
            .map_err(|e| Recusa::erro_interno(format!("serializar meta Drive: {e}")))?;

        let req_ini = RequisicaoNuvem::nova(metodo_ini, url_ini)
            .com_cabecalho("authorization", format!("Bearer {}", tok.as_str()))
            .com_cabecalho("content-type", "application/json; charset=UTF-8")
            .com_cabecalho("x-upload-content-type", content_type)
            .com_cabecalho("x-upload-content-length", dados.len().to_string())
            .com_corpo(meta_bytes)
            .com_max_resposta(128 * 1024);
        let resp_ini = self.transporte.enviar(req_ini, HOSTS_GOOGLE_DRIVE).await?;
        if !(200..300).contains(&resp_ini.status) {
            return Err(Recusa::indisponivel(format!(
                "Google Drive iniciar upload resumível falhou (HTTP {}).",
                resp_ini.status
            )));
        }
        let upload_uri = resp_ini
            .cabecalho("location")
            .ok_or_else(|| Recusa::indisponivel("Google Drive não retornou Location de upload."))?
            .to_owned();

        let total = dados.len();
        if total == 0 {
            let req_vazio = RequisicaoNuvem::nova("PUT", upload_uri)
                .com_cabecalho("content-type", content_type)
                .com_max_resposta(256 * 1024);
            let resp = self
                .transporte
                .enviar(req_vazio, HOSTS_GOOGLE_DRIVE)
                .await?;
            if !(200..300).contains(&resp.status) {
                return Err(Recusa::indisponivel(format!(
                    "Google Drive upload vazio falhou (HTTP {}).",
                    resp.status
                )));
            }
            let v: Value = serde_json::from_slice(&resp.corpo)
                .map_err(|_| Recusa::indisponivel("JSON inválido na conclusão do upload."))?;
            return json_para_arquivo_drive(&v, caminho_remoto);
        }

        let mut offset = 0usize;
        let mut corpo_final = Vec::new();
        while offset < total {
            let fim_exc = (offset + TAMANHO_BLOCO_RESUMIVEL).min(total);
            let bloco = &dados[offset..fim_exc];
            let cr = format!("bytes {offset}-{}/{total}", fim_exc - 1);
            let req_parte = RequisicaoNuvem::nova("PUT", upload_uri.clone())
                .com_cabecalho("content-type", content_type)
                .com_cabecalho("content-range", cr)
                .com_corpo(bloco.to_vec())
                .com_max_resposta(256 * 1024);
            let resp = self
                .transporte
                .enviar(req_parte, HOSTS_GOOGLE_DRIVE)
                .await?;
            if resp.status == 308 {
                offset = fim_exc;
                continue;
            }
            if (200..300).contains(&resp.status) {
                corpo_final = resp.corpo;
                break;
            }
            return Err(Recusa::indisponivel(format!(
                "Google Drive bloco de upload falhou (HTTP {}).",
                resp.status
            )));
        }
        let v: Value = serde_json::from_slice(&corpo_final).map_err(|_| {
            Recusa::indisponivel("Google Drive não retornou metadados no fim do upload.")
        })?;
        json_para_arquivo_drive(&v, caminho_remoto)
    }

    /// Envia um arquivo em fluxo a partir de um `tokio::fs::File` (já posicionado no byte 0) via
    /// upload resumível em blocos de 8 MiB, sem carregar o arquivo inteiro na memória.
    pub async fn enviar_arquivo(
        &self,
        caminho_remoto: &str,
        arq: &mut tokio::fs::File,
        tamanho: u64,
        content_type: &str,
        id_existente: Option<&str>,
    ) -> Result<ArquivoRemotoDrive, Recusa> {
        let tok = self.obter_access_token().await?;
        let (pasta, nome) = match caminho_remoto.rsplit_once('/') {
            Some((p, n)) => (p, n),
            None => ("", caminho_remoto),
        };
        let mut cache_pastas = HashMap::new();
        let (metodo_ini, url_ini, meta_json) = if let Some(fid) = id_existente {
            (
                "PATCH",
                format!(
                    "https://www.googleapis.com/upload/drive/v3/files/{}?uploadType=resumable&supportsAllDrives=true&fields=id,name,mimeType,size,md5Checksum,sha256Checksum,modifiedTime",
                    form_encode(fid)
                ),
                json!({ "name": nome }),
            )
        } else {
            let pai_id = self.garantir_pasta(pasta, &tok, &mut cache_pastas).await?;
            (
                "POST",
                "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&supportsAllDrives=true&fields=id,name,mimeType,size,md5Checksum,sha256Checksum,modifiedTime".to_owned(),
                json!({ "name": nome, "parents": [pai_id] }),
            )
        };
        let meta_bytes = serde_json::to_vec(&meta_json)
            .map_err(|e| Recusa::erro_interno(format!("serializar meta Drive: {e}")))?;

        let req_ini = RequisicaoNuvem::nova(metodo_ini, url_ini)
            .com_cabecalho("authorization", format!("Bearer {}", tok.as_str()))
            .com_cabecalho("content-type", "application/json; charset=UTF-8")
            .com_cabecalho("x-upload-content-type", content_type)
            .com_cabecalho("x-upload-content-length", tamanho.to_string())
            .com_corpo(meta_bytes)
            .com_max_resposta(128 * 1024);
        let resp_ini = self.transporte.enviar(req_ini, HOSTS_GOOGLE_DRIVE).await?;
        if !(200..300).contains(&resp_ini.status) {
            return Err(Recusa::indisponivel(format!(
                "Google Drive iniciar upload resumível falhou (HTTP {}).",
                resp_ini.status
            )));
        }
        let upload_uri = resp_ini
            .cabecalho("location")
            .ok_or_else(|| Recusa::indisponivel("Google Drive não retornou Location de upload."))?
            .to_owned();

        if tamanho == 0 {
            let req_vazio = RequisicaoNuvem::nova("PUT", upload_uri)
                .com_cabecalho("content-type", content_type)
                .com_max_resposta(256 * 1024);
            let resp = self
                .transporte
                .enviar(req_vazio, HOSTS_GOOGLE_DRIVE)
                .await?;
            if !(200..300).contains(&resp.status) {
                return Err(Recusa::indisponivel(format!(
                    "Google Drive upload vazio falhou (HTTP {}).",
                    resp.status
                )));
            }
            let v: Value = serde_json::from_slice(&resp.corpo)
                .map_err(|_| Recusa::indisponivel("JSON inválido na conclusão do upload."))?;
            return json_para_arquivo_drive(&v, caminho_remoto);
        }

        let mut offset = 0u64;
        let mut corpo_final = Vec::new();
        let mut tmp = [0u8; 64 * 1024];
        while offset < tamanho {
            let restante = tamanho.saturating_sub(offset);
            let pedir = usize::try_from(restante.min(TAMANHO_BLOCO_RESUMIVEL as u64))
                .unwrap_or(TAMANHO_BLOCO_RESUMIVEL);
            let mut bloco = Vec::with_capacity(pedir.min(64 * 1024));
            while bloco.len() < pedir {
                let p = (pedir - bloco.len()).min(tmp.len());
                let n = arq
                    .read(&mut tmp[..p])
                    .await
                    .map_err(|e| Recusa::erro_interno(format!("ler bloco Drive: {e}")))?;
                if n == 0 {
                    break;
                }
                bloco.extend_from_slice(&tmp[..n]);
            }
            if bloco.is_empty() {
                return Err(Recusa::conflito(
                    "Arquivo local encurtou durante o upload resumível para o Google Drive.",
                ));
            }
            let fim_exc = offset.saturating_add(bloco.len() as u64);
            let cr = format!("bytes {offset}-{}/{tamanho}", fim_exc - 1);
            let req_parte = RequisicaoNuvem::nova("PUT", upload_uri.clone())
                .com_cabecalho("content-type", content_type)
                .com_cabecalho("content-range", cr)
                .com_corpo(bloco)
                .com_max_resposta(256 * 1024);
            let resp = self
                .transporte
                .enviar(req_parte, HOSTS_GOOGLE_DRIVE)
                .await?;
            if resp.status == 308 {
                offset = fim_exc;
                continue;
            }
            if (200..300).contains(&resp.status) {
                corpo_final = resp.corpo;
                break;
            }
            return Err(Recusa::indisponivel(format!(
                "Google Drive bloco de upload falhou (HTTP {}).",
                resp.status
            )));
        }
        let v: Value = serde_json::from_slice(&corpo_final).map_err(|_| {
            Recusa::indisponivel("Google Drive não retornou metadados no fim do upload.")
        })?;
        json_para_arquivo_drive(&v, caminho_remoto)
    }

    /// Lê uma faixa de bytes de um arquivo do Google Drive (`files/{id}?alt=media` + `Range`).
    pub async fn ler_faixa(
        &self,
        id_remoto: &str,
        inicio: u64,
        fim_inclusivo: u64,
    ) -> Result<FaixaRemotaDrive, Recusa> {
        if fim_inclusivo < inicio {
            return Err(Recusa::entrada_invalida("Faixa Range inválida."));
        }
        let tok = self.obter_access_token().await?;
        let fim_cap = fim_inclusivo.min(inicio.saturating_add(TETO_FAIXA_NUVEM_BYTES - 1));
        let url = format!(
            "https://www.googleapis.com/drive/v3/files/{}?alt=media&supportsAllDrives=true",
            form_encode(id_remoto)
        );
        let req = RequisicaoNuvem::nova("GET", url)
            .com_cabecalho("authorization", format!("Bearer {}", tok.as_str()))
            .com_cabecalho("range", format!("bytes={inicio}-{fim_cap}"))
            .com_max_resposta(
                usize::try_from(TETO_FAIXA_NUVEM_BYTES + 4096).unwrap_or(16 * 1024 * 1024),
            );
        let resp = self.transporte.enviar(req, HOSTS_GOOGLE_DRIVE).await?;
        if resp.status == 404 {
            return Err(Recusa::nao_encontrado(
                "Arquivo não encontrado no Google Drive.",
            ));
        }
        if resp.status == 416 {
            return Ok(FaixaRemotaDrive {
                status: 416,
                bytes: Vec::new(),
                content_range: resp.cabecalho("content-range").map(str::to_owned),
                tamanho_total: parsear_total_content_range(resp.cabecalho("content-range")),
            });
        }
        if resp.status != 200 && resp.status != 206 {
            return Err(Recusa::indisponivel(format!(
                "Google Drive download Range falhou (HTTP {}).",
                resp.status
            )));
        }
        let content_range = resp.cabecalho("content-range").map(str::to_owned);
        let tamanho_total =
            parsear_total_content_range(content_range.as_deref()).or(if resp.status == 200 {
                Some(resp.corpo.len() as u64)
            } else {
                None
            });
        Ok(FaixaRemotaDrive {
            status: resp.status,
            bytes: resp.corpo,
            content_range,
            tamanho_total,
        })
    }

    /// Lista recursivamente arquivos sob `pasta_raiz_id` (para indexar pasta existente no Drive).
    pub async fn listar_arquivos_recursivo(
        &self,
        limite_total: usize,
    ) -> Result<Vec<ArquivoRemotoDrive>, Recusa> {
        self.listar_arquivos_recursivo_com_prefixo("", limite_total)
            .await
    }

    /// Lista recursivamente arquivos sob `pasta_raiz_id`, podando subpastas fora de `prefixo`
    /// para evitar chamadas desnecessárias e não gastar `limite_total` com pastas irmãs.
    pub async fn listar_arquivos_recursivo_com_prefixo(
        &self,
        prefixo: &str,
        limite_total: usize,
    ) -> Result<Vec<ArquivoRemotoDrive>, Recusa> {
        let tok = self.obter_access_token().await?;
        let teto = limite_total.clamp(1, 20_000);
        let pref = prefixo.trim().trim_matches('/');
        let pref_barra = if pref.is_empty() {
            String::new()
        } else {
            format!("{pref}/")
        };
        let mut fila = vec![(self.cfg.pasta_raiz_id.trim().to_owned(), String::new())];
        let mut out = Vec::new();

        while let Some((pasta_id, prefixo_rel)) = fila.pop() {
            let mut page_token: Option<String> = None;
            loop {
                let q = format!("'{pasta_id}' in parents and trashed = false");
                let mut url = format!(
                    "https://www.googleapis.com/drive/v3/files?q={}&fields=nextPageToken,files(id,name,mimeType,size,md5Checksum,sha256Checksum,modifiedTime)&pageSize=500&supportsAllDrives=true&includeItemsFromAllDrives=true",
                    form_encode(&q)
                );
                if let Some(ref pt) = page_token {
                    url.push_str("&pageToken=");
                    url.push_str(&form_encode(pt));
                }
                let req = RequisicaoNuvem::nova("GET", url)
                    .com_cabecalho("authorization", format!("Bearer {}", tok.as_str()))
                    .com_max_resposta(4 * 1024 * 1024);
                let resp = self.transporte.enviar(req, HOSTS_GOOGLE_DRIVE).await?;
                if !(200..300).contains(&resp.status) {
                    return Err(Recusa::indisponivel(format!(
                        "Google Drive files.list falhou (HTTP {}).",
                        resp.status
                    )));
                }
                let v: Value = serde_json::from_slice(&resp.corpo).map_err(|_| {
                    Recusa::indisponivel("JSON inválido em files.list do Google Drive.")
                })?;
                if let Some(arr) = v.get("files").and_then(Value::as_array) {
                    for item in arr {
                        let nome = item.get("name").and_then(Value::as_str).unwrap_or("");
                        let mime = item.get("mimeType").and_then(Value::as_str).unwrap_or("");
                        let id = item.get("id").and_then(Value::as_str).unwrap_or("");
                        if id.is_empty() || nome.is_empty() || nome.contains('/') {
                            continue;
                        }
                        let cam = if prefixo_rel.is_empty() {
                            nome.to_owned()
                        } else {
                            format!("{prefixo_rel}/{nome}")
                        };
                        if mime == "application/vnd.google-apps.folder" {
                            let pasta_relevante = pref.is_empty()
                                || cam == pref
                                || cam.starts_with(&pref_barra)
                                || pref.starts_with(&format!("{cam}/"));
                            if pasta_relevante {
                                fila.push((id.to_owned(), cam));
                            }
                        } else if !mime.starts_with("application/vnd.google-apps.") {
                            let arq_relevante = pref.is_empty()
                                || cam == pref
                                || cam.starts_with(&pref_barra);
                            if !arq_relevante {
                                continue;
                            }
                            out.push(json_para_arquivo_drive(item, &cam)?);
                            if out.len() >= teto {
                                return Ok(out);
                            }
                        }
                    }
                }
                page_token = v
                    .get("nextPageToken")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                if page_token.is_none() {
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Move para a lixeira do Google Drive (`trashed = true`, mais seguro que DELETE definitivo).
    pub async fn enviar_para_lixeira(&self, id_remoto: &str) -> Result<(), Recusa> {
        let tok = self.obter_access_token().await?;
        let url = format!(
            "https://www.googleapis.com/drive/v3/files/{}?supportsAllDrives=true",
            form_encode(id_remoto)
        );
        let req = RequisicaoNuvem::nova("PATCH", url)
            .com_cabecalho("authorization", format!("Bearer {}", tok.as_str()))
            .com_cabecalho("content-type", "application/json; charset=UTF-8")
            .com_corpo(br#"{"trashed":true}"#.to_vec())
            .com_max_resposta(64 * 1024);
        let resp = self.transporte.enviar(req, HOSTS_GOOGLE_DRIVE).await?;
        if resp.status == 404 || (200..300).contains(&resp.status) {
            Ok(())
        } else {
            Err(Recusa::indisponivel(format!(
                "Google Drive mover para lixeira falhou (HTTP {}).",
                resp.status
            )))
        }
    }
}

fn json_para_arquivo_drive(v: &Value, caminho_rel: &str) -> Result<ArquivoRemotoDrive, Recusa> {
    let id_remoto = v
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| Recusa::indisponivel("Resposta do Google Drive sem campo id."))?
        .to_owned();
    let nome = v
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("arquivo")
        .to_owned();
    let mime = v
        .get("mimeType")
        .and_then(Value::as_str)
        .unwrap_or("application/octet-stream")
        .to_owned();
    let tamanho = v
        .get("size")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .or_else(|| v.get("size").and_then(Value::as_u64))
        .unwrap_or(0);
    let md5 = v
        .get("md5Checksum")
        .and_then(Value::as_str)
        .map(|s| s.to_ascii_lowercase());
    let sha256 = v
        .get("sha256Checksum")
        .and_then(Value::as_str)
        .map(|s| s.to_ascii_lowercase());
    let mtime_ms = v
        .get("modifiedTime")
        .and_then(Value::as_str)
        .and_then(parsear_iso8601_ms)
        .unwrap_or(0);
    Ok(ArquivoRemotoDrive {
        id_remoto,
        caminho_rel: if caminho_rel.is_empty() {
            nome.clone()
        } else {
            caminho_rel.to_owned()
        },
        nome,
        mime,
        tamanho,
        md5,
        sha256,
        mtime_ms,
    })
}
