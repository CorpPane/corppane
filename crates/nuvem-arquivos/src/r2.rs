//! Adaptador nativo Cloudflare R2 / S3 compatível com AWS Signature V4 em Rust puro.
//!
//! - Zero SDK externo, zero `rclone`, zero `unsafe`.
//! - Usa `hmac` + `sha2` + `hex` + `time` já presentes no `Cargo.lock`.
//! - Suporta `HeadBucket`, `ListObjectsV2`, `PutObject`, Multipart Upload (`CreateMultipartUpload` /
//!   `UploadPart` / `CompleteMultipartUpload` / `AbortMultipartUpload`), `HeadObject`,
//!   `GetObject` com `Range` (para proxy de vídeo/áudio/texto sem gravar no disco) e `DeleteObject`.

use std::collections::BTreeMap;

use hmac::{Hmac, KeyInit, Mac};
use nucleo_fundacao::Recusa;
use percent_encoding::{
    AsciiSet, NON_ALPHANUMERIC, percent_decode_str, percent_encode, utf8_percent_encode,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::io::AsyncReadExt;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::dominio::{ConfigDestinoR2, TETO_FAIXA_NUVEM_BYTES, sanitizar_erro};
use crate::http_ssrf::{RequisicaoNuvem, RespostaNuvem, TransporteNuvem};

type HmacSha256 = Hmac<Sha256>;

/// Tamanho mínimo de parte S3/R2 (5 MiB); usamos 8 MiB por parte em multipart.
pub const TAMANHO_PARTE_MULTIPART: usize = 8 * 1024 * 1024;
/// Arquivos acima de 8 MiB sobem via Multipart Upload.
pub const LIMIAR_MULTIPART: usize = 8 * 1024 * 1024;

/// Conjunto de caracteres NÃO codificados no SigV4 URI-encode (RFC 3986 unreserved: A-Z a-z 0-9 - _ . ~).
const SIGV4_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Credenciais S3 do destino R2 (lidas do Cofre, nunca persistidas fora dele).
#[derive(Clone, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CredenciaisR2 {
    pub access_key_id: String,
    pub secret_access_key: String,
}

impl std::fmt::Debug for CredenciaisR2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredenciaisR2")
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .finish()
    }
}

/// Metadados de um objeto remoto retornado pelo R2 (`HeadObject` / `ListObjectsV2` / `PutObject`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjetoRemotoR2 {
    pub chave: String,
    pub tamanho: u64,
    pub etag: Option<String>,
    pub sha256_remoto: Option<String>,
    pub mtime_ms: i64,
}

/// Resultado de leitura de faixa (`GetObject` com ou sem `Range`).
#[derive(Debug, Clone)]
pub struct FaixaRemotaR2 {
    pub status: u16,
    pub bytes: Vec<u8>,
    pub content_range: Option<String>,
    pub tamanho_total: Option<u64>,
    pub etag: Option<String>,
}

/// Codifica segmento de caminho ou valor de query conforme AWS SigV4 (`UriEncode`).
pub fn sigv4_uri_encode(valor: &str) -> String {
    utf8_percent_encode(valor, SIGV4_ENCODE_SET).to_string()
}

/// Codifica caminho preservando `/`, sem codificar duas vezes segmentos já percent-encoded
/// vindos de `Url::path()` (evita `%20` → `%2520` no CanonicalURI do SigV4).
pub fn sigv4_canonical_uri(caminho: &str) -> String {
    if caminho.is_empty() || caminho == "/" {
        return "/".to_owned();
    }
    caminho
        .split('/')
        .map(|seg| {
            let decodificado = percent_decode_str(seg).collect::<Vec<u8>>();
            percent_encode(&decodificado, SIGV4_ENCODE_SET).to_string()
        })
        .collect::<Vec<_>>()
        .join("/")
}

async fn ler_bloco_arquivo(arq: &mut tokio::fs::File, limite: usize) -> Result<Vec<u8>, Recusa> {
    let mut buf = Vec::with_capacity(limite.min(64 * 1024));
    let mut tmp = [0u8; 64 * 1024];
    while buf.len() < limite {
        let pedir = (limite - buf.len()).min(tmp.len());
        let n = arq
            .read(&mut tmp[..pedir])
            .await
            .map_err(|e| Recusa::erro_interno(format!("ler bloco do arquivo local: {e}")))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(buf)
}

fn sha256_hex(dados: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(dados);
    hex::encode(h.finalize())
}

fn hmac_sha256(chave: &[u8], msg: &[u8]) -> Result<[u8; 32], Recusa> {
    let mut mac = HmacSha256::new_from_slice(chave)
        .map_err(|_| Recusa::erro_interno("falha ao inicializar HMAC-SHA256"))?;
    mac.update(msg);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    Ok(arr)
}

/// Assina uma requisição HTTP com AWS Signature V4 (serviço `s3`).
pub fn assinar_sigv4(
    metodo: &str,
    url_str: &str,
    regiao: &str,
    cred: &CredenciaisR2,
    cabecalhos_extras: &[(String, String)],
    payload_sha256_hex: &str,
    agora: OffsetDateTime,
) -> Result<Vec<(String, Zeroizing<String>)>, Recusa> {
    let parsed = Url::parse(url_str).map_err(|_| Recusa::entrada_invalida("URL R2 inválida."))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| Recusa::entrada_invalida("URL R2 sem host."))?;
    let host_cab = match parsed.port() {
        Some(p) if p != 443 => format!("{host}:{p}"),
        _ => host.to_owned(),
    };

    let amz_date = format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        agora.year(),
        u8::from(agora.month()),
        agora.day(),
        agora.hour(),
        agora.minute(),
        agora.second()
    );
    let date_stamp = &amz_date[..8];

    // Cabeçalhos canônicos (ordenados por nome minúsculo).
    let mut canon_map: BTreeMap<String, String> = BTreeMap::new();
    canon_map.insert("host".to_owned(), host_cab.clone());
    canon_map.insert(
        "x-amz-content-sha256".to_owned(),
        payload_sha256_hex.to_owned(),
    );
    canon_map.insert("x-amz-date".to_owned(), amz_date.clone());
    for (k, v) in cabecalhos_extras {
        canon_map.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
    }

    let mut canonical_headers = String::new();
    let mut signed_headers_vec = Vec::with_capacity(canon_map.len());
    for (k, v) in &canon_map {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_headers_vec.push(k.as_str());
    }
    let signed_headers = signed_headers_vec.join(";");

    // Query canônica ordenada por chave e valor codificados.
    let mut q_pares: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (sigv4_uri_encode(&k), sigv4_uri_encode(&v)))
        .collect();
    q_pares.sort();
    let canonical_query = q_pares
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_uri = sigv4_canonical_uri(parsed.path());
    let canonical_request = format!(
        "{metodo}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256_hex}"
    );
    let canonical_hash = sha256_hex(canonical_request.as_bytes());
    let scope = format!("{date_stamp}/{regiao}/s3/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_hash}");

    let mut secret_prefixed = Zeroizing::new(format!("AWS4{}", cred.secret_access_key));
    let k_date = hmac_sha256(secret_prefixed.as_bytes(), date_stamp.as_bytes())?;
    secret_prefixed.zeroize();
    let k_region = hmac_sha256(&k_date, regiao.as_bytes())?;
    let k_service = hmac_sha256(&k_region, b"s3")?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let sig = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={sig}",
        cred.access_key_id
    );

    let mut out = Vec::with_capacity(canon_map.len() + 1);
    for (k, v) in canon_map {
        out.push((k, Zeroizing::new(v)));
    }
    out.push(("authorization".to_owned(), Zeroizing::new(auth)));
    Ok(out)
}

/// Adaptador R2 conectado a um [`TransporteNuvem`].
pub struct ClienteR2<'a> {
    cfg: &'a ConfigDestinoR2,
    cred: &'a CredenciaisR2,
    transporte: &'a dyn TransporteNuvem,
}

impl<'a> ClienteR2<'a> {
    pub fn novo(
        cfg: &'a ConfigDestinoR2,
        cred: &'a CredenciaisR2,
        transporte: &'a dyn TransporteNuvem,
    ) -> Self {
        Self {
            cfg,
            cred,
            transporte,
        }
    }

    fn host_permitido_str(&self) -> Result<String, Recusa> {
        let ep = self.cfg.endpoint_efetivo();
        let u = Url::parse(&ep).map_err(|_| Recusa::entrada_invalida("Endpoint R2 inválido."))?;
        u.host_str()
            .map(str::to_owned)
            .ok_or_else(|| Recusa::entrada_invalida("Endpoint R2 sem host."))
    }

    fn url_objeto(&self, chave: &str, query: Option<&str>) -> String {
        let ep = self.cfg.endpoint_efetivo();
        let bkt = self.cfg.bucket.trim();
        let cam_cod = chave
            .trim_start_matches('/')
            .split('/')
            .map(sigv4_uri_encode)
            .collect::<Vec<_>>()
            .join("/");
        match query {
            Some(q) if !q.is_empty() => format!("{ep}/{bkt}/{cam_cod}?{q}"),
            _ => format!("{ep}/{bkt}/{cam_cod}"),
        }
    }

    fn url_bucket(&self, query: Option<&str>) -> String {
        let ep = self.cfg.endpoint_efetivo();
        let bkt = self.cfg.bucket.trim();
        match query {
            Some(q) if !q.is_empty() => format!("{ep}/{bkt}?{q}"),
            _ => format!("{ep}/{bkt}"),
        }
    }

    async fn executar(
        &self,
        metodo: &str,
        url: String,
        cabecalhos_extras: &[(String, String)],
        corpo: Vec<u8>,
        max_resposta: usize,
    ) -> Result<RespostaNuvem, Recusa> {
        let host = self.host_permitido_str()?;
        let allow = [host.as_str()];
        let payload_hash = sha256_hex(&corpo);
        let agora = OffsetDateTime::now_utc();
        let cabecalhos = assinar_sigv4(
            metodo,
            &url,
            &self.cfg.regiao,
            self.cred,
            cabecalhos_extras,
            &payload_hash,
            agora,
        )?;
        let mut req = RequisicaoNuvem::nova(metodo, url)
            .com_corpo(corpo)
            .com_max_resposta(max_resposta);
        req.cabecalhos = cabecalhos;
        self.transporte.enviar(req, &allow).await.map_err(|e| {
            let msg = sanitizar_erro(
                &e.mensagem,
                &[&self.cred.access_key_id, &self.cred.secret_access_key],
            );
            Recusa::indisponivel(msg)
        })
    }

    /// Testa conectividade e credenciais do bucket (`HeadBucket`).
    pub async fn testar_conexao(&self) -> Result<(), Recusa> {
        let resp = self
            .executar("HEAD", self.url_bucket(None), &[], Vec::new(), 64 * 1024)
            .await?;
        if (200..300).contains(&resp.status) {
            Ok(())
        } else {
            Err(Recusa::indisponivel(format!(
                "R2 recusou conexão com o bucket (HTTP {}).",
                resp.status
            )))
        }
    }

    /// `HeadObject`: confere existência, tamanho e ETag/checksum de um objeto remoto.
    pub async fn head_objeto(&self, chave: &str) -> Result<Option<ObjetoRemotoR2>, Recusa> {
        let resp = self
            .executar(
                "HEAD",
                self.url_objeto(chave, None),
                &[],
                Vec::new(),
                64 * 1024,
            )
            .await?;
        if resp.status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&resp.status) {
            return Err(Recusa::indisponivel(format!(
                "R2 HeadObject falhou (HTTP {}).",
                resp.status
            )));
        }
        let tamanho = resp
            .cabecalho("content-length")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let etag = resp
            .cabecalho("etag")
            .map(|s| s.trim_matches('"').to_owned());
        let sha256_remoto = resp
            .cabecalho("x-amz-meta-sha256")
            .map(|s| s.trim().to_ascii_lowercase());
        Ok(Some(ObjetoRemotoR2 {
            chave: chave.to_owned(),
            tamanho,
            etag,
            sha256_remoto,
            mtime_ms: 0,
        }))
    }

    /// Envia um objeto (`PutObject` direto até `LIMIAR_MULTIPART`, ou Multipart Upload acima disso).
    pub async fn enviar_bytes(
        &self,
        chave: &str,
        dados: &[u8],
        content_type: &str,
        sha256_local: &str,
    ) -> Result<ObjetoRemotoR2, Recusa> {
        if dados.len() <= LIMIAR_MULTIPART {
            let extras = vec![
                ("content-type".to_owned(), content_type.to_owned()),
                ("x-amz-meta-sha256".to_owned(), sha256_local.to_owned()),
            ];
            let resp = self
                .executar(
                    "PUT",
                    self.url_objeto(chave, None),
                    &extras,
                    dados.to_vec(),
                    64 * 1024,
                )
                .await?;
            if !(200..300).contains(&resp.status) {
                return Err(Recusa::indisponivel(format!(
                    "R2 PutObject falhou (HTTP {}).",
                    resp.status
                )));
            }
            let etag = resp
                .cabecalho("etag")
                .map(|s| s.trim_matches('"').to_owned());
            return Ok(ObjetoRemotoR2 {
                chave: chave.to_owned(),
                tamanho: dados.len() as u64,
                etag,
                sha256_remoto: Some(sha256_local.to_owned()),
                mtime_ms: 0,
            });
        }

        self.enviar_multipart(chave, dados, content_type, sha256_local)
            .await
    }

    /// Envia um arquivo em fluxo a partir de um `tokio::fs::File` já posicionado no byte 0, sem
    /// carregar o arquivo inteiro em RAM (pico ≤ `TAMANHO_PARTE_MULTIPART` = 8 MiB por envio).
    pub async fn enviar_arquivo(
        &self,
        chave: &str,
        arq: &mut tokio::fs::File,
        tamanho: u64,
        content_type: &str,
        sha256_local: &str,
    ) -> Result<ObjetoRemotoR2, Recusa> {
        if tamanho <= LIMIAR_MULTIPART as u64 {
            let cap = usize::try_from(tamanho).unwrap_or(0);
            let bloco = ler_bloco_arquivo(arq, cap.max(1)).await?;
            if bloco.len() as u64 != tamanho {
                return Err(Recusa::conflito(
                    "Arquivo local mudou durante a leitura; envio abortado sem alterar nada.",
                ));
            }
            return self
                .enviar_bytes(chave, &bloco, content_type, sha256_local)
                .await;
        }

        let extras = vec![
            ("content-type".to_owned(), content_type.to_owned()),
            ("x-amz-meta-sha256".to_owned(), sha256_local.to_owned()),
        ];
        let ini = self
            .executar(
                "POST",
                self.url_objeto(chave, Some("uploads=")),
                &extras,
                Vec::new(),
                128 * 1024,
            )
            .await?;
        if !(200..300).contains(&ini.status) {
            return Err(Recusa::indisponivel(format!(
                "R2 CreateMultipartUpload falhou (HTTP {}).",
                ini.status
            )));
        }
        let xml_ini = String::from_utf8_lossy(&ini.corpo);
        let upload_id = extrair_tag_xml(&xml_ini, "UploadId")
            .ok_or_else(|| Recusa::indisponivel("R2 não devolveu UploadId no multipart."))?;

        let mut partes: Vec<(usize, String)> = Vec::new();
        let mut total_enviado = 0u64;
        let mut num = 0usize;
        while total_enviado < tamanho {
            let restante = tamanho.saturating_sub(total_enviado);
            let pedir = usize::try_from(restante.min(TAMANHO_PARTE_MULTIPART as u64))
                .unwrap_or(TAMANHO_PARTE_MULTIPART);
            let bloco = match ler_bloco_arquivo(arq, pedir).await {
                Ok(b) if !b.is_empty() => b,
                Ok(_) => {
                    let _ = self.abortar_multipart(chave, &upload_id).await;
                    return Err(Recusa::conflito(
                        "Arquivo local encurtou durante o envio; multipart abortado.",
                    ));
                }
                Err(e) => {
                    let _ = self.abortar_multipart(chave, &upload_id).await;
                    return Err(e);
                }
            };
            num += 1;
            total_enviado = total_enviado.saturating_add(bloco.len() as u64);
            let q = format!("partNumber={num}&uploadId={}", sigv4_uri_encode(&upload_id));
            let res_parte = self
                .executar(
                    "PUT",
                    self.url_objeto(chave, Some(&q)),
                    &[],
                    bloco,
                    64 * 1024,
                )
                .await;
            let resp = match res_parte {
                Ok(r) if (200..300).contains(&r.status) => r,
                Ok(r) => {
                    let _ = self.abortar_multipart(chave, &upload_id).await;
                    return Err(Recusa::indisponivel(format!(
                        "R2 UploadPart {num} falhou (HTTP {}).",
                        r.status
                    )));
                }
                Err(e) => {
                    let _ = self.abortar_multipart(chave, &upload_id).await;
                    return Err(e);
                }
            };
            let Some(etag) = resp.cabecalho("etag").map(str::to_owned) else {
                let _ = self.abortar_multipart(chave, &upload_id).await;
                return Err(Recusa::indisponivel("R2 UploadPart sem ETag."));
            };
            partes.push((num, etag));
        }

        let mut body_xml = String::from("<CompleteMultipartUpload>");
        for (n_p, etag) in &partes {
            body_xml.push_str(&format!(
                "<Part><PartNumber>{n_p}</PartNumber><ETag>{etag}</ETag></Part>"
            ));
        }
        body_xml.push_str("</CompleteMultipartUpload>");
        let q_fim = format!("uploadId={}", sigv4_uri_encode(&upload_id));
        let fim = match self
            .executar(
                "POST",
                self.url_objeto(chave, Some(&q_fim)),
                &[("content-type".to_owned(), "application/xml".to_owned())],
                body_xml.into_bytes(),
                128 * 1024,
            )
            .await
        {
            Ok(r) => r,
            Err(e) => {
                let _ = self.abortar_multipart(chave, &upload_id).await;
                return Err(e);
            }
        };
        if !(200..300).contains(&fim.status) {
            let _ = self.abortar_multipart(chave, &upload_id).await;
            return Err(Recusa::indisponivel(format!(
                "R2 CompleteMultipartUpload falhou (HTTP {}).",
                fim.status
            )));
        }
        let xml_fim = String::from_utf8_lossy(&fim.corpo);
        let etag = extrair_tag_xml(&xml_fim, "ETag").map(|s| s.trim_matches('"').to_owned());
        Ok(ObjetoRemotoR2 {
            chave: chave.to_owned(),
            tamanho: total_enviado,
            etag,
            sha256_remoto: Some(sha256_local.to_owned()),
            mtime_ms: 0,
        })
    }

    async fn enviar_multipart(
        &self,
        chave: &str,
        dados: &[u8],
        content_type: &str,
        sha256_local: &str,
    ) -> Result<ObjetoRemotoR2, Recusa> {
        let extras = vec![
            ("content-type".to_owned(), content_type.to_owned()),
            ("x-amz-meta-sha256".to_owned(), sha256_local.to_owned()),
        ];
        let ini = self
            .executar(
                "POST",
                self.url_objeto(chave, Some("uploads=")),
                &extras,
                Vec::new(),
                128 * 1024,
            )
            .await?;
        if !(200..300).contains(&ini.status) {
            return Err(Recusa::indisponivel(format!(
                "R2 CreateMultipartUpload falhou (HTTP {}).",
                ini.status
            )));
        }
        let xml_ini = String::from_utf8_lossy(&ini.corpo);
        let upload_id = extrair_tag_xml(&xml_ini, "UploadId")
            .ok_or_else(|| Recusa::indisponivel("R2 não devolveu UploadId no multipart."))?;

        let mut partes: Vec<(usize, String)> = Vec::new();
        for (idx, bloco) in dados.chunks(TAMANHO_PARTE_MULTIPART).enumerate() {
            let num = idx + 1;
            let q = format!("partNumber={num}&uploadId={}", sigv4_uri_encode(&upload_id));
            let res_parte = self
                .executar(
                    "PUT",
                    self.url_objeto(chave, Some(&q)),
                    &[],
                    bloco.to_vec(),
                    64 * 1024,
                )
                .await;
            let resp = match res_parte {
                Ok(r) if (200..300).contains(&r.status) => r,
                Ok(r) => {
                    let _ = self.abortar_multipart(chave, &upload_id).await;
                    return Err(Recusa::indisponivel(format!(
                        "R2 UploadPart {num} falhou (HTTP {}).",
                        r.status
                    )));
                }
                Err(e) => {
                    let _ = self.abortar_multipart(chave, &upload_id).await;
                    return Err(e);
                }
            };
            // Toda saída com erro depois do CreateMultipartUpload aborta o upload: sem isso as
            // partes já enviadas ficam guardadas (e cobradas) no R2.
            let Some(etag) = resp.cabecalho("etag").map(str::to_owned) else {
                let _ = self.abortar_multipart(chave, &upload_id).await;
                return Err(Recusa::indisponivel("R2 UploadPart sem ETag."));
            };
            partes.push((num, etag));
        }

        let mut body_xml = String::from("<CompleteMultipartUpload>");
        for (num, etag) in &partes {
            body_xml.push_str(&format!(
                "<Part><PartNumber>{num}</PartNumber><ETag>{etag}</ETag></Part>"
            ));
        }
        body_xml.push_str("</CompleteMultipartUpload>");
        let q_fim = format!("uploadId={}", sigv4_uri_encode(&upload_id));
        let fim = match self
            .executar(
                "POST",
                self.url_objeto(chave, Some(&q_fim)),
                &[("content-type".to_owned(), "application/xml".to_owned())],
                body_xml.into_bytes(),
                128 * 1024,
            )
            .await
        {
            Ok(f) => f,
            Err(e) => {
                let _ = self.abortar_multipart(chave, &upload_id).await;
                return Err(e);
            }
        };
        if !(200..300).contains(&fim.status) {
            let _ = self.abortar_multipart(chave, &upload_id).await;
            return Err(Recusa::indisponivel(format!(
                "R2 CompleteMultipartUpload falhou (HTTP {}).",
                fim.status
            )));
        }
        let xml_fim = String::from_utf8_lossy(&fim.corpo);
        let etag = extrair_tag_xml(&xml_fim, "ETag").map(|s| s.trim_matches('"').to_owned());
        Ok(ObjetoRemotoR2 {
            chave: chave.to_owned(),
            tamanho: dados.len() as u64,
            etag,
            sha256_remoto: Some(sha256_local.to_owned()),
            mtime_ms: 0,
        })
    }

    async fn abortar_multipart(&self, chave: &str, upload_id: &str) -> Result<(), Recusa> {
        let q = format!("uploadId={}", sigv4_uri_encode(upload_id));
        let _ = self
            .executar(
                "DELETE",
                self.url_objeto(chave, Some(&q)),
                &[],
                Vec::new(),
                64 * 1024,
            )
            .await;
        Ok(())
    }

    /// `GetObject` com faixa opcional (`Range: bytes=ini-fim`), respeitando `TETO_FAIXA_NUVEM_BYTES`.
    pub async fn ler_faixa(
        &self,
        chave: &str,
        inicio: u64,
        fim_inclusivo: u64,
    ) -> Result<FaixaRemotaR2, Recusa> {
        if fim_inclusivo < inicio {
            return Err(Recusa::entrada_invalida("Faixa Range inválida."));
        }
        let fim_cap = fim_inclusivo.min(inicio.saturating_add(TETO_FAIXA_NUVEM_BYTES - 1));
        let range_val = format!("bytes={inicio}-{fim_cap}");
        let resp = self
            .executar(
                "GET",
                self.url_objeto(chave, None),
                &[("range".to_owned(), range_val)],
                Vec::new(),
                usize::try_from(TETO_FAIXA_NUVEM_BYTES + 4096).unwrap_or(16 * 1024 * 1024),
            )
            .await?;
        if resp.status == 404 {
            return Err(Recusa::nao_encontrado("Objeto não encontrado no R2."));
        }
        if resp.status == 416 {
            return Ok(FaixaRemotaR2 {
                status: 416,
                bytes: Vec::new(),
                content_range: resp.cabecalho("content-range").map(str::to_owned),
                tamanho_total: parsear_total_content_range(resp.cabecalho("content-range")),
                etag: resp
                    .cabecalho("etag")
                    .map(|s| s.trim_matches('"').to_owned()),
            });
        }
        if resp.status != 200 && resp.status != 206 {
            return Err(Recusa::indisponivel(format!(
                "R2 GetObject falhou (HTTP {}).",
                resp.status
            )));
        }
        let content_range = resp.cabecalho("content-range").map(str::to_owned);
        let etag = resp
            .cabecalho("etag")
            .map(|s| s.trim_matches('"').to_owned());
        let tamanho_total =
            parsear_total_content_range(content_range.as_deref()).or(if resp.status == 200 {
                Some(resp.corpo.len() as u64)
            } else {
                None
            });
        Ok(FaixaRemotaR2 {
            status: resp.status,
            bytes: resp.corpo,
            content_range,
            tamanho_total,
            etag,
        })
    }

    /// `ListObjectsV2` paginado para indexar objetos já existentes no bucket.
    pub async fn listar_objetos(
        &self,
        prefixo: &str,
        limite_total: usize,
    ) -> Result<Vec<ObjetoRemotoR2>, Recusa> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        let teto = limite_total.clamp(1, 50_000);
        let pref_limpo = prefixo.trim().trim_start_matches('/');

        loop {
            let mut params = vec!["list-type=2".to_owned(), "max-keys=1000".to_owned()];
            if !pref_limpo.is_empty() {
                params.push(format!("prefix={}", sigv4_uri_encode(pref_limpo)));
            }
            if let Some(ref tk) = token {
                params.push(format!("continuation-token={}", sigv4_uri_encode(tk)));
            }
            let query = params.join("&");
            let resp = self
                .executar(
                    "GET",
                    self.url_bucket(Some(&query)),
                    &[],
                    Vec::new(),
                    4 * 1024 * 1024,
                )
                .await?;
            if !(200..300).contains(&resp.status) {
                return Err(Recusa::indisponivel(format!(
                    "R2 ListObjectsV2 falhou (HTTP {}).",
                    resp.status
                )));
            }
            let xml = String::from_utf8_lossy(&resp.corpo);
            for bloco in extrair_blocos_xml(&xml, "Contents") {
                let Some(chave_raw) = extrair_tag_xml(bloco, "Key") else {
                    continue;
                };
                let chave = decodificar_entidades_xml(&chave_raw);
                if chave.ends_with('/') {
                    continue;
                }
                let tamanho = extrair_tag_xml(bloco, "Size")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let etag = extrair_tag_xml(bloco, "ETag")
                    .map(|s| decodificar_entidades_xml(&s).trim_matches('"').to_owned());
                let mtime_ms = extrair_tag_xml(bloco, "LastModified")
                    .and_then(|s| parsear_iso8601_ms(&s))
                    .unwrap_or(0);
                out.push(ObjetoRemotoR2 {
                    chave,
                    tamanho,
                    etag,
                    sha256_remoto: None,
                    mtime_ms,
                });
                if out.len() >= teto {
                    return Ok(out);
                }
            }
            let truncado = extrair_tag_xml(&xml, "IsTruncated")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            if !truncado {
                break;
            }
            token = extrair_tag_xml(&xml, "NextContinuationToken")
                .map(|s| decodificar_entidades_xml(&s));
            if token.is_none() {
                break;
            }
        }
        Ok(out)
    }

    /// `DeleteObject` (somente sob confirmação explícita de remoção remota).
    pub async fn apagar_objeto(&self, chave: &str) -> Result<(), Recusa> {
        let resp = self
            .executar(
                "DELETE",
                self.url_objeto(chave, None),
                &[],
                Vec::new(),
                64 * 1024,
            )
            .await?;
        if resp.status == 404 || (200..300).contains(&resp.status) {
            Ok(())
        } else {
            Err(Recusa::indisponivel(format!(
                "R2 DeleteObject falhou (HTTP {}).",
                resp.status
            )))
        }
    }
}

// ------------------------------------------------------------ utilitários XML / cabeçalhos

pub fn parsear_total_content_range(cr: Option<&str>) -> Option<u64> {
    let (_, total) = cr?.rsplit_once('/')?;
    total.trim().parse::<u64>().ok()
}

pub fn extrair_tag_xml(xml: &str, tag: &str) -> Option<String> {
    let abre = format!("<{tag}>");
    let fecha = format!("</{tag}>");
    let ini = xml.find(&abre)? + abre.len();
    let resto = &xml[ini..];
    let fim = resto.find(&fecha)?;
    Some(resto[..fim].to_owned())
}

pub fn extrair_blocos_xml<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let abre = format!("<{tag}>");
    let fecha = format!("</{tag}>");
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(i) = xml[pos..].find(&abre) {
        let ini = pos + i + abre.len();
        let Some(j) = xml[ini..].find(&fecha) else {
            break;
        };
        out.push(&xml[ini..ini + j]);
        pos = ini + j + fecha.len();
    }
    out
}

pub fn decodificar_entidades_xml(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

pub fn parsear_iso8601_ms(s: &str) -> Option<i64> {
    let dt =
        OffsetDateTime::parse(s.trim(), &time::format_description::well_known::Rfc3339).ok()?;
    i64::try_from(dt.unix_timestamp_nanos() / 1_000_000).ok()
}
