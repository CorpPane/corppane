//! Cliente S3 mínimo do backup R2 (`CADERNO-3` `C3-36.1`): assinatura AWS Signature Version 4
//! (`AWS4-HMAC-SHA256`, região `auto` do R2, URL no estilo caminho `https://<conta>/<bucket>/<chave>`)
//! sobre a saída HTTP única da fundação (`nucleo_fundacao::ssrf::requisitar_http_seguro_com`, guarda
//! `R12`: DNS resolvido e conferido antes de conectar, socket pinado no IP conferido, sem
//! redirecionamento).
//!
//! Só o que o executor usa: `PUT` de objeto, `GET` de objeto, `DELETE` de objeto e `ListObjectsV2`
//! (paginado). `HeadBucket`/`HeadObject` viram `ListObjectsV2` (a saída da fundação não tem `HEAD`):
//! a listagem traz o tamanho de cada objeto, que o executor confere depois do envio.
//!
//! O corpo de cada `PUT` vai com `x-amz-content-sha256` igual ao SHA-256 real dele, assinado: o
//! R2 recusa o objeto se o corpo chegar diferente. Credenciais nunca entram em erro, log nem
//! `Debug`; erro de resposta leva só o status HTTP, nunca o corpo do outro lado.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::fmt;
use std::sync::Arc;

use hmac::{Hmac, KeyInit, Mac};
use nucleo_fundacao::ssrf::{OpcoesPostHttp, requisitar_http_seguro_com};
use nucleo_fundacao::{ConectorTransporte, ResolvedorDns, ResolvedorSistema};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Região SigV4 do R2.
pub const REGIAO_R2: &str = "auto";
/// Teto da resposta de uma listagem (`ListObjectsV2` com até 1000 chaves).
const MAX_RESPOSTA_LISTAGEM: usize = 4 * 1024 * 1024;
/// Teto da resposta de `PUT`/`DELETE` (o R2 devolve corpo vazio ou um XML curto de erro).
const MAX_RESPOSTA_CURTA: usize = 64 * 1024;
/// Tempo por pedido (conexão, envio e resposta).
const TIMEOUT_PEDIDO_MS: u64 = 120_000;
/// Teto de páginas numa listagem (1000 chaves cada).
const MAX_PAGINAS_LISTAGEM: usize = 200;

/// Credenciais R2 (S3). `Debug` redigido; zeradas ao cair.
#[derive(Clone)]
pub struct CredenciaisR2 {
    pub access_key_id: Zeroizing<String>,
    pub secret_access_key: Zeroizing<String>,
}

impl fmt::Debug for CredenciaisR2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CredenciaisR2 { [REDACTED] }")
    }
}

/// Transporte da saída HTTP: DNS e conector (TLS sobre o socket pinado em produção; os testes
/// injetam um servidor S3 falso local sem sair para a rede).
#[derive(Clone)]
pub struct TransporteR2 {
    pub dns: Arc<dyn ResolvedorDns>,
    pub conector: Arc<dyn ConectorTransporte>,
}

impl TransporteR2 {
    /// DNS do sistema e TLS com as raízes do sistema (o mesmo conector dos webhooks de saída).
    pub fn sistema() -> Self {
        Self {
            dns: Arc::new(ResolvedorSistema),
            conector: Arc::new(crate::nucleo::estado::ConectorTlsPinado::sistema()),
        }
    }
}

impl fmt::Debug for TransporteR2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TransporteR2")
    }
}

/// Objeto de uma listagem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjetoListado {
    pub chave: String,
    pub tamanho: u64,
}

/// Cliente de um bucket: endpoint `https://` já validado pela guarda `R12`
/// (`validar_endpoint_r2_ssrf`), sem barra no fim.
#[derive(Clone)]
pub struct ClienteS3 {
    endpoint: String,
    bucket: String,
    credenciais: CredenciaisR2,
    transporte: TransporteR2,
}

impl fmt::Debug for ClienteS3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClienteS3")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("credenciais", &"[REDACTED]")
            .finish()
    }
}

/// Resposta crua de um pedido (status e corpo).
struct Resposta {
    status: u16,
    corpo: Vec<u8>,
}

impl ClienteS3 {
    pub fn novo(
        endpoint: &str,
        bucket: &str,
        credenciais: CredenciaisR2,
        transporte: TransporteR2,
    ) -> Self {
        Self {
            endpoint: endpoint.trim().trim_end_matches('/').to_owned(),
            bucket: bucket.trim().to_owned(),
            credenciais,
            transporte,
        }
    }

    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// Grava um objeto (`200`).
    pub async fn put(&self, chave: &str, corpo: &[u8]) -> Result<(), String> {
        let r = self
            .pedir("PUT", Some(chave), &[], corpo, MAX_RESPOSTA_CURTA)
            .await?;
        if (200..300).contains(&r.status) {
            Ok(())
        } else {
            Err(format!("R2 recusou o envio de objeto (HTTP {})", r.status))
        }
    }

    /// Lê um objeto inteiro (até `max_bytes`). `404` → `None`.
    pub async fn get(&self, chave: &str, max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
        let r = self.pedir("GET", Some(chave), &[], &[], max_bytes).await?;
        match r.status {
            200..=299 => Ok(Some(r.corpo)),
            404 => Ok(None),
            s => Err(format!("R2 recusou a leitura de objeto (HTTP {s})")),
        }
    }

    /// Apaga um objeto (`204`; `404` também vale: já não existe).
    pub async fn delete(&self, chave: &str) -> Result<(), String> {
        let r = self
            .pedir("DELETE", Some(chave), &[], &[], MAX_RESPOSTA_CURTA)
            .await?;
        if (200..300).contains(&r.status) || r.status == 404 {
            Ok(())
        } else {
            Err(format!("R2 recusou apagar objeto (HTTP {})", r.status))
        }
    }

    /// `ListObjectsV2` de tudo sob `prefixo` (todas as páginas). Com `max_chaves`, só a primeira
    /// página com esse tamanho (a sonda usa 1).
    pub async fn listar(
        &self,
        prefixo: &str,
        max_chaves: Option<u32>,
    ) -> Result<Vec<ObjetoListado>, String> {
        let mut todos = Vec::new();
        let mut token: Option<String> = None;
        for _ in 0..MAX_PAGINAS_LISTAGEM {
            let max_txt = max_chaves.map_or_else(|| "1000".to_owned(), |m| m.to_string());
            let mut consulta: Vec<(&str, &str)> = vec![
                ("list-type", "2"),
                ("max-keys", max_txt.as_str()),
                ("prefix", prefixo),
            ];
            if let Some(t) = token.as_deref() {
                consulta.push(("continuation-token", t));
            }
            let r = self
                .pedir("GET", None, &consulta, &[], MAX_RESPOSTA_LISTAGEM)
                .await?;
            if !(200..300).contains(&r.status) {
                return Err(format!(
                    "R2 recusou a listagem do bucket (HTTP {})",
                    r.status
                ));
            }
            let xml = String::from_utf8(r.corpo)
                .map_err(|_| "R2 devolveu listagem que não é UTF-8".to_owned())?;
            let pagina = ler_listagem_xml(&xml)?;
            todos.extend(pagina.objetos);
            if max_chaves.is_some() || !pagina.truncada {
                return Ok(todos);
            }
            match pagina.proximo_token {
                Some(t) if !t.is_empty() => token = Some(t),
                _ => return Err("R2 devolveu listagem truncada sem continuação".to_owned()),
            }
        }
        Err("listagem do bucket longa demais".to_owned())
    }

    async fn pedir(
        &self,
        metodo: &str,
        chave: Option<&str>,
        consulta: &[(&str, &str)],
        corpo: &[u8],
        max_resposta: usize,
    ) -> Result<Resposta, String> {
        let agora = time::OffsetDateTime::now_utc();
        let assinado = assinar_pedido(&PedidoParaAssinar {
            metodo,
            endpoint: &self.endpoint,
            bucket: &self.bucket,
            chave,
            consulta,
            corpo,
            credenciais: &self.credenciais,
            regiao: REGIAO_R2,
            quando: agora,
        })?;
        let opc = OpcoesPostHttp {
            max_bytes_resposta: max_resposta,
            timeout_ms: TIMEOUT_PEDIDO_MS,
            content_type: "application/octet-stream".to_owned(),
            user_agent: "Nucleo-Backup/1.0".to_owned(),
            cabecalhos_extras: assinado.cabecalhos,
            exigir_porta_padrao: true,
        };
        let r = requisitar_http_seguro_com(
            metodo,
            &assinado.url,
            corpo,
            &opc,
            self.transporte.dns.as_ref(),
            self.transporte.conector.as_ref(),
        )
        .await
        .map_err(|e| format!("falha de rede com o R2 ({}): {}", e.status, e.mensagem))?;
        Ok(Resposta {
            status: r.status,
            corpo: r.corpo,
        })
    }
}

// ------------------------------------------------------------ SigV4

/// Entrada da assinatura (pura, testável com o vetor publicado da AWS).
pub struct PedidoParaAssinar<'a> {
    pub metodo: &'a str,
    pub endpoint: &'a str,
    pub bucket: &'a str,
    pub chave: Option<&'a str>,
    pub consulta: &'a [(&'a str, &'a str)],
    pub corpo: &'a [u8],
    pub credenciais: &'a CredenciaisR2,
    pub regiao: &'a str,
    pub quando: time::OffsetDateTime,
}

/// URL final e cabeçalhos assinados (`Authorization`, `x-amz-date`, `x-amz-content-sha256`).
#[derive(Debug)]
pub struct PedidoAssinado {
    pub url: String,
    pub cabecalhos: Vec<(String, String)>,
    /// Só para teste: o texto que foi assinado.
    pub texto_assinado: String,
}

/// Codificação URI do SigV4: tudo fora de `A-Za-z0-9-._~` vira `%XX` maiúsculo; `/` fica quando
/// `manter_barra` (caminho).
pub fn codificar_uri(s: &str, manter_barra: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let livre = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        if livre || (manter_barra && b == b'/') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hmac(chave: &[u8], dado: &[u8]) -> Result<Vec<u8>, String> {
    let mut m = <HmacSha256 as KeyInit>::new_from_slice(chave)
        .map_err(|_| "chave HMAC inválida".to_owned())?;
    m.update(dado);
    Ok(m.finalize().into_bytes().to_vec())
}

fn data_amz(t: time::OffsetDateTime) -> (String, String) {
    let t = t.to_offset(time::UtcOffset::UTC);
    let dia = format!("{:04}{:02}{:02}", t.year(), u8::from(t.month()), t.day());
    let completa = format!("{dia}T{:02}{:02}{:02}Z", t.hour(), t.minute(), t.second());
    (dia, completa)
}

/// Assina o pedido (`AWS4-HMAC-SHA256`, cabeçalhos assinados `host;x-amz-content-sha256;x-amz-date`
/// e, se vierem em `extras_assinados` no teste, outros).
pub fn assinar_pedido(p: &PedidoParaAssinar<'_>) -> Result<PedidoAssinado, String> {
    assinar_pedido_com_extras(p, &[])
}

/// Igual a [`assinar_pedido`], com cabeçalhos extras assinados (nome em minúsculas). Usado no
/// teste do vetor oficial da AWS, que assina `range`.
pub fn assinar_pedido_com_extras(
    p: &PedidoParaAssinar<'_>,
    extras_assinados: &[(&str, &str)],
) -> Result<PedidoAssinado, String> {
    let validada = nucleo_fundacao::ssrf::validar_url_sintaxe(p.endpoint)
        .map_err(|_| "endpoint R2 inválido".to_owned())?;
    let base = &validada.url;
    let host = validada.host.as_str();
    let host_cab = match base.port() {
        Some(porta) => format!("{host}:{porta}"),
        None => host.to_owned(),
    };
    let mut caminho = base.path().trim_end_matches('/').to_owned();
    if !p.bucket.is_empty() {
        caminho.push('/');
        caminho.push_str(&codificar_uri(p.bucket, false));
    }
    if let Some(ch) = p.chave {
        caminho.push('/');
        caminho.push_str(&codificar_uri(ch, true));
    }
    if caminho.is_empty() {
        caminho.push('/');
    }

    let mut pares: Vec<(String, String)> = p
        .consulta
        .iter()
        .map(|(k, v)| (codificar_uri(k, false), codificar_uri(v, false)))
        .collect();
    pares.sort();
    let consulta_canonica = pares
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let hash_corpo = hex(&Sha256::digest(p.corpo));
    let (dia, data_completa) = data_amz(p.quando);

    let mut cab: Vec<(String, String)> = vec![
        ("host".to_owned(), host_cab.clone()),
        ("x-amz-content-sha256".to_owned(), hash_corpo.clone()),
        ("x-amz-date".to_owned(), data_completa.clone()),
    ];
    for (n, v) in extras_assinados {
        cab.push((n.to_ascii_lowercase(), v.trim().to_owned()));
    }
    cab.sort();
    let cab_canonicos: String = cab.iter().map(|(n, v)| format!("{n}:{v}\n")).collect();
    let assinados = cab
        .iter()
        .map(|(n, _)| n.as_str())
        .collect::<Vec<_>>()
        .join(";");

    let canonico = format!(
        "{}\n{caminho}\n{consulta_canonica}\n{cab_canonicos}\n{assinados}\n{hash_corpo}",
        p.metodo
    );
    let escopo = format!("{dia}/{}/s3/aws4_request", p.regiao);
    let texto = format!(
        "AWS4-HMAC-SHA256\n{data_completa}\n{escopo}\n{}",
        hex(&Sha256::digest(canonico.as_bytes()))
    );

    let segredo = Zeroizing::new(format!("AWS4{}", p.credenciais.secret_access_key.as_str()));
    let k_data = Zeroizing::new(hmac(segredo.as_bytes(), dia.as_bytes())?);
    let k_regiao = Zeroizing::new(hmac(&k_data, p.regiao.as_bytes())?);
    let k_servico = Zeroizing::new(hmac(&k_regiao, b"s3")?);
    let k_assinatura = Zeroizing::new(hmac(&k_servico, b"aws4_request")?);
    let assinatura = hex(&hmac(&k_assinatura, texto.as_bytes())?);

    let autorizacao = format!(
        "AWS4-HMAC-SHA256 Credential={}/{escopo}, SignedHeaders={assinados}, Signature={assinatura}",
        p.credenciais.access_key_id.as_str()
    );
    let mut url = format!("{}://{host_cab}{caminho}", base.scheme());
    if !consulta_canonica.is_empty() {
        url.push('?');
        url.push_str(&consulta_canonica);
    }
    let mut cabecalhos = vec![
        ("Authorization".to_owned(), autorizacao),
        ("x-amz-date".to_owned(), data_completa),
        ("x-amz-content-sha256".to_owned(), hash_corpo),
    ];
    for (n, v) in extras_assinados {
        cabecalhos.push(((*n).to_owned(), (*v).to_owned()));
    }
    Ok(PedidoAssinado {
        url,
        cabecalhos,
        texto_assinado: texto,
    })
}

// ------------------------------------------------------------ XML do ListObjectsV2

/// Uma página de `ListObjectsV2`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PaginaListagem {
    pub objetos: Vec<ObjetoListado>,
    pub truncada: bool,
    pub proximo_token: Option<String>,
}

fn desescapar_xml(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn primeiro_elemento<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let abre = format!("<{tag}>");
    let fecha = format!("</{tag}>");
    let i = xml.find(&abre)? + abre.len();
    let j = xml[i..].find(&fecha)? + i;
    Some(&xml[i..j])
}

/// Lê o XML de `ListObjectsV2` (só `Contents/Key`, `Contents/Size`, `IsTruncated` e
/// `NextContinuationToken`).
pub fn ler_listagem_xml(xml: &str) -> Result<PaginaListagem, String> {
    let mut pagina = PaginaListagem::default();
    let mut resto = xml;
    while let Some(i) = resto.find("<Contents>") {
        let depois = &resto[i + "<Contents>".len()..];
        let Some(j) = depois.find("</Contents>") else {
            return Err("listagem do R2 malformada".to_owned());
        };
        let bloco = &depois[..j];
        let chave =
            primeiro_elemento(bloco, "Key").ok_or_else(|| "listagem do R2 sem Key".to_owned())?;
        let tamanho = primeiro_elemento(bloco, "Size")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .ok_or_else(|| "listagem do R2 sem Size".to_owned())?;
        pagina.objetos.push(ObjetoListado {
            chave: desescapar_xml(chave),
            tamanho,
        });
        resto = &depois[j + "</Contents>".len()..];
    }
    pagina.truncada = primeiro_elemento(xml, "IsTruncated").is_some_and(|v| v.trim() == "true");
    pagina.proximo_token = primeiro_elemento(xml, "NextContinuationToken").map(desescapar_xml);
    Ok(pagina)
}

#[cfg(test)]
mod testes {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn cred_aws() -> CredenciaisR2 {
        CredenciaisR2 {
            access_key_id: Zeroizing::new("AK\x49AIOSFODNN7EXAMPLE".to_owned()),
            secret_access_key: Zeroizing::new(
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
            ),
        }
    }

    /// Vetor oficial da AWS ("Example: GET Object", Signature Version 4 do S3): `GET /test.txt`
    /// em `examplebucket.s3.amazonaws.com` com `Range: bytes=0-9`, 24/05/2013 00:00:00 UTC.
    #[test]
    fn sigv4_vetor_oficial_aws_get_object() {
        let cred = cred_aws();
        let quando = time::OffsetDateTime::from_unix_timestamp(1_369_353_600).unwrap();
        let p = PedidoParaAssinar {
            metodo: "GET",
            endpoint: "https://examplebucket.s3.amazonaws.com",
            bucket: "",
            chave: Some("test.txt"),
            consulta: &[],
            corpo: &[],
            credenciais: &cred,
            regiao: "us-east-1",
            quando,
        };
        let a = assinar_pedido_com_extras(&p, &[("range", "bytes=0-9")]).unwrap();
        let auth = &a
            .cabecalhos
            .iter()
            .find(|(n, _)| n == "Authorization")
            .unwrap()
            .1;
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AK\x49AIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
        assert_eq!(a.url, "https://examplebucket.s3.amazonaws.com/test.txt");
        assert!(!format!("{a:?}").contains("wJalrXUtnFEMI"));
        assert!(!format!("{cred:?}").contains("AKIA"));
    }

    #[test]
    fn caminho_e_consulta_canonicos() {
        let cred = cred_aws();
        let quando = time::OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let p = PedidoParaAssinar {
            metodo: "GET",
            endpoint: "https://conta.r2.cloudflarestorage.com/",
            bucket: "meu-bucket",
            chave: None,
            consulta: &[("prefix", "nucleo/bk 1/"), ("list-type", "2")],
            corpo: &[],
            credenciais: &cred,
            regiao: REGIAO_R2,
            quando,
        };
        let a = assinar_pedido(&p).unwrap();
        assert_eq!(
            a.url,
            "https://conta.r2.cloudflarestorage.com/meu-bucket?list-type=2&prefix=nucleo%2Fbk%201%2F"
        );
        assert!(
            a.texto_assinado
                .starts_with("AWS4-HMAC-SHA256\n20231114T221320Z\n20231114/auto/s3/aws4_request\n")
        );
    }

    #[test]
    fn listagem_xml() {
        let xml = "<?xml version=\"1.0\"?><ListBucketResult><IsTruncated>true</IsTruncated>\
            <Contents><Key>nucleo/a&amp;b/manifesto.json</Key><Size>12</Size></Contents>\
            <Contents><Key>nucleo/x/0</Key><ETag>\"e\"</ETag><Size>8388608</Size></Contents>\
            <NextContinuationToken>tok/1=</NextContinuationToken></ListBucketResult>";
        let p = ler_listagem_xml(xml).unwrap();
        assert_eq!(p.objetos.len(), 2);
        assert_eq!(p.objetos[0].chave, "nucleo/a&b/manifesto.json");
        assert_eq!(p.objetos[1].tamanho, 8_388_608);
        assert!(p.truncada);
        assert_eq!(p.proximo_token.as_deref(), Some("tok/1="));
        assert!(ler_listagem_xml("<Contents><Key>a</Key></Contents>").is_err());
    }
}
