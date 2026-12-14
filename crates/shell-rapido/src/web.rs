//! Busca web segura (`fetch`) com guarda SSRF R12 (`nucleo_fundacao::ssrf`),
//! DNS pinning, TLS `rustls` nativo, cache de 2 níveis (RAM + disco privado 1 h)
//! e destilação `smart_digest`.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nucleo_fundacao::Recusa;
use nucleo_fundacao::ssrf::{
    ConectorTransporte, DestinoPinado, EsquemaHttp, FluxoHttp, FutConectar, OpcoesBuscaHttp,
    ResolvedorSistema, buscar_http_seguro_com, conectar_tcp_pinado,
};
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio_rustls::TlsConnector;

use crate::cerca::gravar_arquivo_privado;
use crate::digest::{
    FiltroDigest, TETO_DIGEST_INLINE_BYTES, TipoDocumento, destilar_documento,
    preparar_documento_canonico,
};

const TTL_CACHE_WEB_SEGS: u64 = 3_600;
const MAX_ENTRADAS_RAM: usize = 64;
const MAX_CORPO_FETCH_BYTES: usize = 2 * 1024 * 1024;
const TIMEOUT_FETCH_MS: u64 = 12_000;
const USER_AGENT_SHELL: &str = "CorpPane-ShellRapido/1.0";

/// Conector TLS `rustls` sobre o socket TCP já pinado pela guarda SSRF (`nucleo_fundacao::ssrf`).
pub struct ConectorTlsPinado {
    tls_cfg: Arc<ClientConfig>,
}

impl ConectorTlsPinado {
    pub fn novo() -> Result<Self, String> {
        let mut raizes = rustls::RootCertStore::empty();
        let carregados = rustls_native_certs::load_native_certs();
        for cert in carregados.certs {
            let _ = raizes.add(cert);
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("Falha ao configurar versões TLS: {e}"))?
            .with_root_certificates(raizes)
            .with_no_client_auth();
        Ok(Self {
            tls_cfg: Arc::new(cfg),
        })
    }
}

impl ConectorTransporte for ConectorTlsPinado {
    fn conectar<'a>(&'a self, destino: &'a DestinoPinado, timeout: Duration) -> FutConectar<'a> {
        let tls_cfg = Arc::clone(&self.tls_cfg);
        Box::pin(async move {
            let tcp = conectar_tcp_pinado(destino, timeout).await?;
            match destino.esquema {
                EsquemaHttp::Http => Ok(Box::new(tcp) as Box<dyn FluxoHttp>),
                EsquemaHttp::Https => {
                    let sni = ServerName::try_from(destino.host.clone()).map_err(|_| {
                        Recusa::entrada_invalida(format!(
                            "Host inválido para TLS SNI: '{}'.",
                            destino.host
                        ))
                    })?;
                    let conector = TlsConnector::from(tls_cfg);
                    let fluxo = tokio::time::timeout(timeout, conector.connect(sni, tcp))
                        .await
                        .map_err(|_| Recusa::nova(504, "Tempo esgotado no aperto de mão TLS."))?
                        .map_err(|e| Recusa::nova(502, format!("Falha TLS com destino: {e}")))?;
                    Ok(Box::new(fluxo) as Box<dyn FluxoHttp>)
                }
            }
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EntradaCacheWeb {
    url_final: String,
    tipo: String,
    bytes_originais: usize,
    salvo_em_s: u64,
    canonico: String,
}

/// Cache de 2 níveis (RAM LRU + disco privado 0700/0600, TTL 1 hora).
pub struct CacheWeb {
    pasta_disco: PathBuf,
    ram: Mutex<EstadoRam>,
}

#[derive(Default)]
struct EstadoRam {
    mapa: HashMap<String, EntradaCacheWeb>,
    ordem: VecDeque<String>,
}

impl CacheWeb {
    pub fn novo(pasta_disco: PathBuf) -> Self {
        Self {
            pasta_disco,
            ram: Mutex::new(EstadoRam::default()),
        }
    }

    fn agora_s() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn chave_url(url: &str) -> String {
        let mut h = Sha256::new();
        h.update(url.trim().as_bytes());
        let bytes = h.finalize();
        let mut hex = String::with_capacity(64);
        for b in bytes {
            hex.push_str(&format!("{b:02x}"));
        }
        hex
    }

    fn caminho_disco(&self, chave: &str) -> PathBuf {
        self.pasta_disco.join(format!("{chave}.json"))
    }

    fn obter(&self, url: &str) -> Option<EntradaCacheWeb> {
        let chave = Self::chave_url(url);
        let agora = Self::agora_s();

        if let Ok(mut g) = self.ram.lock()
            && let Some(e) = g.mapa.get(&chave).cloned()
        {
            if agora.saturating_sub(e.salvo_em_s) <= TTL_CACHE_WEB_SEGS {
                return Some(e);
            }
            g.mapa.remove(&chave);
        }

        let arq = self.caminho_disco(&chave);
        let bruto = fs::read_to_string(&arq).ok()?;
        let ent: EntradaCacheWeb = serde_json::from_str(&bruto).ok()?;
        if agora.saturating_sub(ent.salvo_em_s) > TTL_CACHE_WEB_SEGS {
            let _ = fs::remove_file(&arq);
            return None;
        }
        self.inserir_ram(&chave, ent.clone());
        Some(ent)
    }

    fn salvar(&self, url: &str, ent: EntradaCacheWeb) {
        let chave = Self::chave_url(url);
        self.inserir_ram(&chave, ent.clone());
        if let Ok(json) = serde_json::to_vec(&ent) {
            let _ = gravar_arquivo_privado(&self.caminho_disco(&chave), &json);
        }
    }

    fn inserir_ram(&self, chave: &str, ent: EntradaCacheWeb) {
        if let Ok(mut g) = self.ram.lock() {
            if !g.mapa.contains_key(chave) {
                g.ordem.push_back(chave.to_owned());
            }
            g.mapa.insert(chave.to_owned(), ent);
            while g.ordem.len() > MAX_ENTRADAS_RAM {
                if let Some(velho) = g.ordem.pop_front() {
                    g.mapa.remove(&velho);
                }
            }
        }
    }
}

/// Opções parseadas do comando `fetch`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpcoesFetch {
    pub url: String,
    pub fresh: bool,
    pub filtro: FiltroDigest,
    pub max_bytes: usize,
}

/// Resultado de `executar_fetch`.
#[derive(Debug, Clone)]
pub struct ResultadoFetch {
    pub saida: String,
    pub do_cache: bool,
    pub bytes_originais: usize,
}

/// Interpreta argumentos do built-in `fetch`:
/// `fetch [--fresh] [--raw] [--query Q] [--section S] [--find P] [--lines A-B] [--max-bytes N] <url>`
pub fn parsear_args_fetch(args: &[String]) -> Result<OpcoesFetch, String> {
    let mut opc = OpcoesFetch {
        max_bytes: TETO_DIGEST_INLINE_BYTES,
        ..OpcoesFetch::default()
    };
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--fresh" => {
                opc.fresh = true;
                i += 1;
            }
            "--raw" => {
                opc.filtro.raw = true;
                i += 1;
            }
            "--query" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "fetch: --query exige argumento.".to_owned())?;
                opc.filtro.query = Some(v.clone());
                i += 2;
            }
            "--section" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "fetch: --section exige argumento.".to_owned())?;
                opc.filtro.section = Some(v.clone());
                i += 2;
            }
            "--find" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "fetch: --find exige argumento.".to_owned())?;
                opc.filtro.find = Some(v.clone());
                i += 2;
            }
            "--lines" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "fetch: --lines exige faixa A-B ou N.".to_owned())?;
                let faixa = parsear_faixa_linhas(v)?;
                opc.filtro.lines = Some(faixa);
                i += 2;
            }
            "--max-bytes" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "fetch: --max-bytes exige número.".to_owned())?;
                let n: usize = v
                    .parse()
                    .map_err(|_| format!("fetch: --max-bytes inválido: '{v}'"))?;
                opc.max_bytes = n.clamp(512, 32_768);
                i += 2;
            }
            outro if outro.starts_with("--") => {
                return Err(format!("fetch: flag desconhecida '{outro}'."));
            }
            url_arg => {
                if opc.url.is_empty() {
                    opc.url = url_arg.to_owned();
                } else {
                    return Err("fetch: informe apenas uma URL por chamada.".to_owned());
                }
                i += 1;
            }
        }
    }
    if opc.url.is_empty() {
        return Err("fetch: URL obrigatória.".to_owned());
    }
    Ok(opc)
}

fn parsear_faixa_linhas(v: &str) -> Result<(usize, usize), String> {
    if let Some((a, b)) = v.split_once('-') {
        let ini: usize = a
            .trim()
            .parse()
            .map_err(|_| format!("fetch: faixa --lines inválida '{v}'"))?;
        let fim: usize = b
            .trim()
            .parse()
            .map_err(|_| format!("fetch: faixa --lines inválida '{v}'"))?;
        return Ok((ini.max(1), fim.max(ini.max(1))));
    }
    let n: usize = v
        .trim()
        .parse()
        .map_err(|_| format!("fetch: valor --lines inválido '{v}'"))?;
    Ok((1, n.max(1)))
}

fn tipo_de_rotulo(rotulo: &str) -> TipoDocumento {
    match rotulo {
        "html" => TipoDocumento::Html,
        "markdown" => TipoDocumento::Markdown,
        "json" => TipoDocumento::Json,
        _ => TipoDocumento::Texto,
    }
}

/// Executa `fetch` com guarda SSRF fail-closed (`nucleo_fundacao::ssrf`), cache 1 h e `smart_digest`.
pub async fn executar_fetch(
    opc: &OpcoesFetch,
    cache: &CacheWeb,
    permitir_rede: bool,
) -> Result<ResultadoFetch, String> {
    if !permitir_rede {
        return Err("fetch bloqueado pela política de rede desta sessão.".to_owned());
    }

    // Validação SSRF prévia mesmo antes de consultar cache (evita oráculo ou bypass).
    nucleo_fundacao::ssrf::validar_url_sintaxe(&opc.url).map_err(|r| r.mensagem)?;

    if !opc.fresh
        && let Some(ent) = cache.obter(&opc.url)
    {
        let tipo = tipo_de_rotulo(&ent.tipo);
        let saida = destilar_documento(
            &ent.url_final,
            tipo,
            &ent.canonico,
            ent.bytes_originais,
            true,
            &opc.filtro,
            opc.max_bytes,
        );
        return Ok(ResultadoFetch {
            saida,
            do_cache: true,
            bytes_originais: ent.bytes_originais,
        });
    }

    let conector = ConectorTlsPinado::novo()?;
    let busca_opc = OpcoesBuscaHttp {
        max_redirects: 5,
        max_bytes: MAX_CORPO_FETCH_BYTES,
        timeout_ms: TIMEOUT_FETCH_MS,
        accept: "text/markdown, text/html;q=0.9, application/json;q=0.8, text/plain;q=0.7"
            .to_owned(),
        user_agent: USER_AGENT_SHELL.to_owned(),
    };
    let resp = buscar_http_seguro_com(&opc.url, &busca_opc, &ResolvedorSistema, &conector)
        .await
        .map_err(|r| r.mensagem)?;

    if resp.status >= 400 {
        return Err(format!("fetch: HTTP {} em {}", resp.status, resp.url_final));
    }

    // Rejeita binário (NUL nos primeiros 8 KB)
    let amostra = &resp.corpo[..resp.corpo.len().min(8_192)];
    if memchr::memchr(0, amostra).is_some() {
        return Err(format!(
            "fetch: resposta binária ({} B, {}) não suportada para destilação textual.",
            resp.corpo.len(),
            resp.content_type
        ));
    }

    let texto = String::from_utf8_lossy(&resp.corpo);
    let (tipo, canonico) = preparar_documento_canonico(&resp.content_type, &texto);
    let bytes_originais = resp.corpo.len();

    let ent = EntradaCacheWeb {
        url_final: resp.url_final.clone(),
        tipo: tipo.rotulo().to_owned(),
        bytes_originais,
        salvo_em_s: CacheWeb::agora_s(),
        canonico: canonico.clone(),
    };
    cache.salvar(&opc.url, ent);

    let saida = destilar_documento(
        &resp.url_final,
        tipo,
        &canonico,
        bytes_originais,
        false,
        &opc.filtro,
        opc.max_bytes,
    );
    Ok(ResultadoFetch {
        saida,
        do_cache: false,
        bytes_originais,
    })
}

/// Helper para popular o cache diretamente em testes offline determinísticos.
pub fn semear_cache_para_teste(
    cache: &CacheWeb,
    url: &str,
    content_type: &str,
    corpo_bruto: &str,
) {
    let (tipo, canonico) = preparar_documento_canonico(content_type, corpo_bruto);
    cache.salvar(
        url,
        EntradaCacheWeb {
            url_final: url.to_owned(),
            tipo: tipo.rotulo().to_owned(),
            bytes_originais: corpo_bruto.len(),
            salvo_em_s: CacheWeb::agora_s(),
            canonico,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fetch_bloqueia_ssrf_loopback_e_metadados_fail_closed() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        let Some(dir) = dir else { return };
        let cache = CacheWeb::novo(dir.path().join("web"));

        for alvo in [
            "http://127.0.0.1:8080/health",
            "http://169.254.169.254/latest/meta-data/",
            "http://localhost:3000/",
            "http://[::1]/",
            "file:///etc/passwd",
        ] {
            let opc = OpcoesFetch {
                url: alvo.to_owned(),
                max_bytes: TETO_DIGEST_INLINE_BYTES,
                ..OpcoesFetch::default()
            };
            let r = executar_fetch(&opc, &cache, true).await;
            assert!(r.is_err(), "SSRF deveria bloquear {alvo}");
        }
    }

    #[tokio::test]
    async fn fetch_usa_cache_local_para_drilldown_rapido() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        let Some(dir) = dir else { return };
        let cache = CacheWeb::novo(dir.path().join("web"));
        let url = "https://docs.example.com/guia";
        let html = "<h1>Manual</h1><h2>Auth</h2><p>Use Bearer token.</p><h2>Limites</h2><p>Teto de 8800 bytes.</p>";
        semear_cache_para_teste(&cache, url, "text/html", html);

        let opc = parsear_args_fetch(&[
            "--section".to_owned(),
            "Limites".to_owned(),
            url.to_owned(),
        ]);
        assert!(opc.is_ok());
        let Ok(opc) = opc else { return };

        let res = executar_fetch(&opc, &cache, true).await;
        assert!(res.is_ok());
        let Ok(res) = res else { return };
        assert!(res.do_cache);
        assert!(res.saida.contains("8800 bytes"));
        assert!(!res.saida.contains("Bearer token"));
    }

    #[test]
    fn conector_tls_pinado_inicializa_rustls_ring() {
        let c = ConectorTlsPinado::novo();
        assert!(c.is_ok());
    }
}
