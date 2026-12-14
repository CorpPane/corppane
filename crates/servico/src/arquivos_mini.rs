//! Miniatura de imagem em subprocesso descartável e confinado (visualizador de mídia).
//!
//! - O `servico` **nunca decodifica imagem no processo principal**: abre o arquivo já autorizado,
//!   confere a assinatura (lista fechada: PNG, JPEG, WebP) e o teto de [`MAX_ENTRADA_MINI`], e
//!   manda os bytes pelo `stdin` de `servico img-mini-worker <lado>`.
//! - O subprocesso aplica o mesmo confinamento do `pdf-raster-worker`
//!   ([`crate::arquivos_pdf::aplicar_confinamento_worker`]): Landlock ABI v4 sem escrita, sem
//!   `execve`, sem rede e sem leitura de arquivo nenhum, `nice 10`, `RLIMIT_AS`
//!   [`RLIMIT_AS_MINI`], `RLIMIT_CPU` [`RLIMIT_CPU_MINI`], `RLIMIT_NOFILE = 16`,
//!   `RLIMIT_FSIZE = 0`; só então lê o `stdin`.
//! - Antes de decodificar um pixel, confere as dimensões do cabeçalho: lado até
//!   [`MAX_LADO_ENTRADA_MINI`] e até [`MAX_PIXELS_MINI`] pixels (bomba de descompressão sai aqui).
//! - A saída é **recodificada do zero a partir dos pixels** (JPEG sem transparência, PNG com):
//!   EXIF, GPS, perfil de cor, comentários e qualquer outro metadado do original não passam. A
//!   orientação do EXIF é aplicada nos pixels antes.
//! - O cache em disco ([`crate::Srv::cache_mini`], `<pasta_dados>/cache-mini`, `0700`, LRU com
//!   teto de [`MAX_CACHE_MINI_BYTES`]) só é consultado **depois** da autorização, e a chave leva a
//!   origem e o dono/área: uma pessoa nunca lê a miniatura guardada para outra.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{Read, Write};
use std::process::ExitCode;
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::api::ErroApi;
use crate::{Srv, util};

/// Lados aceitos (`lado=`): grade/selo e visualização. Qualquer outro valor é recusado.
pub const LADOS_MINI: [u32; 2] = [256, 1024];
/// Lado usado quando o pedido não diz.
pub const LADO_MINI_PADRAO: u32 = 256;
/// Teto de bytes do original que entra no decodificador.
pub const MAX_ENTRADA_MINI: u64 = 20 * 1024 * 1024;
/// Teto de pixels do original (largura × altura), conferido no cabeçalho antes de decodificar.
pub const MAX_PIXELS_MINI: u64 = 40_000_000;
/// Teto de lado do original.
pub const MAX_LADO_ENTRADA_MINI: u32 = 16_384;
/// Teto de alocação que o decodificador pode pedir.
pub const MAX_ALLOC_MINI: u64 = 384 * 1024 * 1024;
/// Memória virtual do subprocesso (a mesma do `pdf-raster-worker`: o próprio binário mapeado
/// já ocupa parte dela; o que limita a imagem é [`MAX_ALLOC_MINI`] e [`MAX_PIXELS_MINI`]).
pub const RLIMIT_AS_MINI: u64 = 768 * 1024 * 1024;
/// Segundos de CPU do subprocesso.
pub const RLIMIT_CPU_MINI: u64 = 5;
/// Prazo de parede do subprocesso.
pub const TIMEOUT_WORKER_MINI: Duration = Duration::from_secs(8);
/// Teto de bytes da miniatura pronta.
pub const MAX_SAIDA_MINI: usize = 4 * 1024 * 1024;
/// Teto total do cache de miniaturas em disco (LRU).
pub const MAX_CACHE_MINI_BYTES: u64 = 256 * 1024 * 1024;
/// Bytes do começo do arquivo que bastam para conferir a assinatura.
pub const PREFIXO_ASSINATURA_MINI: usize = 16;

/// Mensagem única para "não deu para fazer a miniatura" (o detalhe vai só para o registro).
pub const ERRO_GENERICO_MINI: &str = "Não deu pra fazer a miniatura desta imagem.";

const SUBCOMANDO: &str = "img-mini-worker";

/// Formatos de entrada aceitos, pela assinatura do conteúdo (nunca pela extensão ou pelo `mime`
/// declarado). SVG, GIF, AVIF, BMP, ICO, TIFF e o resto: `None`, sem miniatura.
pub fn formato_por_assinatura(prefixo: &[u8]) -> Option<&'static str> {
    if prefixo.len() >= 8 && &prefixo[..8] == b"\x89PNG\r\n\x1a\n" {
        Some("png")
    } else if prefixo.len() >= 3 && &prefixo[..3] == b"\xFF\xD8\xFF" {
        Some("jpeg")
    } else if prefixo.len() >= 12 && &prefixo[..4] == b"RIFF" && &prefixo[8..12] == b"WEBP" {
        Some("webp")
    } else {
        None
    }
}

/// `lado` da query: ausente vale [`LADO_MINI_PADRAO`]; fora de [`LADOS_MINI`] é `None`.
pub fn lado_da_query(valor: Option<&str>) -> Option<u32> {
    match valor {
        None => Some(LADO_MINI_PADRAO),
        Some(v) => LADOS_MINI.iter().copied().find(|l| l.to_string() == v),
    }
}

/// Chave do cache: origem (`area`, `anexo`, `drive`), dono (a área, a pessoa ou a área do
/// arquivo do Drive), o recurso, a `ETag` forte do original e o lado. Trocar qualquer um deles
/// dá outra chave; o original que muda (outra `ETag`) nunca reaproveita miniatura velha.
pub fn chave_cache_mini(origem: &str, dono: &str, recurso: &str, etag: &str, lado: u32) -> String {
    let mut h = String::new();
    for parte in [origem, dono, recurso, etag] {
        // Comprimento antes de cada parte: `a|bc` e `ab|c` nunca dão a mesma chave.
        h.push_str(&parte.len().to_string());
        h.push(':');
        h.push_str(parte);
        h.push('|');
    }
    h.push_str(&lado.to_string());
    let resumo = util::sha256_hex(h.as_bytes());
    format!("mi-{}.bin", &resumo[..48])
}

/// `ETag` forte da miniatura, derivada da `ETag` do original e do lado.
pub fn etag_da_miniatura(etag_original: &str, lado: u32) -> String {
    let resumo = util::sha256_hex(format!("mini|{lado}|{etag_original}").as_bytes());
    format!("\"mini-{lado}-{}\"", &resumo[..32])
}

/// Tipo da miniatura pronta, pela assinatura do que o subprocesso devolveu.
fn tipo_da_saida(bytes: &[u8]) -> Option<&'static str> {
    match formato_por_assinatura(bytes) {
        Some("png") => Some("image/png"),
        Some("jpeg") => Some("image/jpeg"),
        _ => None,
    }
}

/// Roda o subprocesso confinado e devolve a miniatura (JPEG ou PNG).
pub async fn gerar_miniatura(arquivo: File, tamanho: u64, lado: u32) -> Result<Vec<u8>, String> {
    if !LADOS_MINI.contains(&lado) {
        return Err("lado inválido".to_owned());
    }
    let lado_s = lado.to_string();
    let saida = crate::arquivos_pdf::executar_worker_confinado(
        SUBCOMANDO,
        &[&lado_s],
        arquivo,
        tamanho,
        MAX_ENTRADA_MINI,
        MAX_SAIDA_MINI,
        TIMEOUT_WORKER_MINI,
    )
    .await?;
    if tipo_da_saida(&saida).is_none() {
        return Err("saída do worker não é JPEG nem PNG".to_owned());
    }
    Ok(saida)
}

fn cabecalhos_miniatura(h: &mut HeaderMap, etag: &str) {
    if let Ok(v) = HeaderValue::from_str(etag) {
        h.insert(header::ETAG, v);
    }
    // S-7 (`docs/servico.md`): resposta da API não fica em cache nenhum, nem no disco do
    // navegador. O filtro de `/api/v1` já reescreve para `no-store`; aqui vale o mesmo também
    // na ponte do Drive (`/api/orq`), cujo filtro só preenche quando falta. A `ETag` fica para o
    // `If-None-Match` de quem guardou a miniatura em memória (`304` sem redesenhar).
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"miniatura\""),
    );
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
}

fn resposta_miniatura(bytes: Vec<u8>, etag: &str) -> Response {
    let tipo = tipo_da_saida(&bytes).unwrap_or("application/octet-stream");
    let n = bytes.len();
    let mut resp = Response::new(Body::from(bytes));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(tipo));
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(n));
    cabecalhos_miniatura(h, etag);
    resp
}

/// O original já autorizado e aberto, pronto para virar miniatura.
pub struct OriginalMini<'a> {
    /// `area`, `anexo` ou `drive`.
    pub origem: &'a str,
    /// Dono do cache: id da área, pessoa dona do anexo, ou área do arquivo do Drive.
    pub dono: &'a str,
    /// O recurso dentro da origem (caminho relativo, id da mídia, id do arquivo).
    pub recurso: &'a str,
    /// Pessoa que pede (fila de um desenho por pessoa).
    pub pessoa: &'a str,
    pub etag_original: &'a str,
    pub arquivo: File,
    pub tamanho: u64,
    /// Começo do arquivo (pelo menos [`PREFIXO_ASSINATURA_MINI`] bytes, se houver).
    pub prefixo: &'a [u8],
}

/// Consulta `If-None-Match` (304) e o cache em disco (`srv.cache_mini`) **antes** de baixar
/// bytes remotos (ex.: arquivos `somente_nuvem`). Só deve ser chamada após autorização.
pub fn tentar_miniatura_em_cache(
    srv: &Srv,
    cabecalhos: &HeaderMap,
    lado: u32,
    origem: &str,
    dono: &str,
    recurso: &str,
    etag_original: &str,
) -> Option<Response> {
    let etag = etag_da_miniatura(etag_original, lado);
    if crate::arquivos::casa_if_none_match(cabecalhos, &etag) {
        let mut r = StatusCode::NOT_MODIFIED.into_response();
        cabecalhos_miniatura(r.headers_mut(), &etag);
        return Some(r);
    }
    let chave = chave_cache_mini(origem, dono, recurso, etag_original, lado);
    srv.cache_mini
        .obter(&chave)
        .map(|b| resposta_miniatura(b, &etag))
}

/// Miniatura de um original **já autorizado** (toda rota chama isto só depois da autorização,
/// e é aqui que os cabeçalhos condicionais passam a valer): recusa formato fora da lista
/// (`415`) e original acima do teto de bytes (`413`), atende `If-None-Match`, consulta o cache,
/// entra na fila (um desenho por pessoa, dois no servidor; excesso `429`) e roda o subprocesso.
pub async fn responder_miniatura(
    srv: &Srv,
    cabecalhos: &HeaderMap,
    lado: u32,
    o: OriginalMini<'_>,
) -> Response {
    if formato_por_assinatura(o.prefixo).is_none() {
        return ErroApi::novo(
            415,
            "imagem.sem_miniatura",
            "Este tipo de imagem não tem miniatura.",
            false,
        )
        .into_response();
    }
    if o.tamanho > MAX_ENTRADA_MINI {
        return ErroApi::novo(
            413,
            "imagem.grande_demais",
            "Imagem acima de 20 MiB não tem miniatura.",
            false,
        )
        .into_response();
    }
    let etag = etag_da_miniatura(o.etag_original, lado);
    if crate::arquivos::casa_if_none_match(cabecalhos, &etag) {
        let mut r = StatusCode::NOT_MODIFIED.into_response();
        cabecalhos_miniatura(r.headers_mut(), &etag);
        return r;
    }
    let chave = chave_cache_mini(o.origem, o.dono, o.recurso, o.etag_original, lado);
    if let Some(b) = srv.cache_mini.obter(&chave) {
        return resposta_miniatura(b, &etag);
    }
    let _vaga = match srv.renders_mini.adquirir(o.pessoa).await {
        Ok(v) => v,
        Err(_) => {
            return crate::arquivos::erro_429("Muitas miniaturas em fila; tente de novo.", 3);
        }
    };
    // Outro pedido igual pode ter gravado enquanto este esperava a vez.
    if let Some(b) = srv.cache_mini.obter(&chave) {
        return resposta_miniatura(b, &etag);
    }
    match gerar_miniatura(o.arquivo, o.tamanho, lado).await {
        Ok(b) => {
            srv.cache_mini.gravar(&chave, &b);
            resposta_miniatura(b, &etag)
        }
        Err(detalhe) => {
            util::registrar(&format!(
                "miniatura falhou (origem={} lado={lado}): {detalhe}",
                o.origem
            ));
            ErroApi::novo(422, "imagem.erro_miniatura", ERRO_GENERICO_MINI, false).into_response()
        }
    }
}

/// Erro de `lado` fora da lista.
pub fn erro_lado_invalido() -> ErroApi {
    ErroApi::novo(
        400,
        "imagem.lado_invalido",
        "Parâmetro `lado` inválido (permitidos: 256 e 1024).",
        false,
    )
}

// ------------------------------------------------------------ subprocesso worker (lado filho)

fn ler_stdin_limitado(limite: u64) -> Result<Vec<u8>, String> {
    let mut stdin = std::io::stdin().lock();
    let mut dados = Vec::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = stdin
            .read(&mut buf)
            .map_err(|e| format!("ler stdin: {e}"))?;
        if n == 0 {
            break;
        }
        if (dados.len() as u64).saturating_add(n as u64) > limite {
            return Err("imagem excede o teto de bytes".to_owned());
        }
        dados.extend_from_slice(&buf[..n]);
    }
    if dados.is_empty() {
        return Err("imagem vazia".to_owned());
    }
    Ok(dados)
}

/// Decodifica, reduz e recodifica. Roda **só** dentro do subprocesso confinado.
fn desenhar_miniatura(dados: &[u8], lado: u32) -> Result<Vec<u8>, String> {
    use image::metadata::Orientation;
    use image::{DynamicImage, ImageDecoder, ImageFormat, ImageReader, Limits};

    let formato = match formato_por_assinatura(dados) {
        Some("png") => ImageFormat::Png,
        Some("jpeg") => ImageFormat::Jpeg,
        Some("webp") => ImageFormat::WebP,
        _ => return Err("formato fora da lista fechada".to_owned()),
    };
    let mut limites = Limits::default();
    limites.max_image_width = Some(MAX_LADO_ENTRADA_MINI);
    limites.max_image_height = Some(MAX_LADO_ENTRADA_MINI);
    limites.max_alloc = Some(MAX_ALLOC_MINI);
    let mut leitor = ImageReader::with_format(std::io::Cursor::new(dados), formato);
    leitor.limits(limites);
    // Só o cabeçalho é lido aqui: dimensão fora do teto sai antes de qualquer pixel.
    let mut decodificador = leitor
        .into_decoder()
        .map_err(|_| "cabeçalho de imagem inválido ou acima do teto".to_owned())?;
    let (larg, alt) = decodificador.dimensions();
    if larg == 0
        || alt == 0
        || larg > MAX_LADO_ENTRADA_MINI
        || alt > MAX_LADO_ENTRADA_MINI
        || u64::from(larg) * u64::from(alt) > MAX_PIXELS_MINI
    {
        return Err(format!("dimensões fora do teto: {larg}x{alt}"));
    }
    let orientacao = decodificador
        .orientation()
        .unwrap_or(Orientation::NoTransforms);
    let mut img = DynamicImage::from_decoder(decodificador)
        .map_err(|_| "imagem corrompida ou truncada".to_owned())?;
    img.apply_orientation(orientacao);
    // Imagem menor que o lado pedido não é ampliada, mas é recodificada (sem metadados).
    let mini = if img.width() <= lado && img.height() <= lado {
        img
    } else {
        img.thumbnail(lado, lado)
    };
    let mut saida = Vec::new();
    if mini.color().has_alpha() {
        DynamicImage::ImageRgba8(mini.to_rgba8())
            .write_to(&mut std::io::Cursor::new(&mut saida), ImageFormat::Png)
            .map_err(|_| "falha ao codificar PNG".to_owned())?;
    } else {
        let codificador = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut saida, 80);
        DynamicImage::ImageRgb8(mini.to_rgb8())
            .write_with_encoder(codificador)
            .map_err(|_| "falha ao codificar JPEG".to_owned())?;
    }
    if saida.len() > MAX_SAIDA_MINI {
        return Err("miniatura acima do teto de saída".to_owned());
    }
    Ok(saida)
}

/// Ponto de entrada do subcomando `servico img-mini-worker`.
///
/// Modos:
/// - `<lado>` (`256` ou `1024`): lê a imagem no `stdin` e devolve a miniatura no `stdout`.
/// - `provar-confinamento [porta_tcp]`: aplica o mesmo confinamento e devolve JSON provando que
///   ler `/etc/hostname`, escrever em `/tmp` e abrir TCP estão bloqueados.
pub fn mini_worker_main(args: &[String]) -> ExitCode {
    match executar_worker_cli(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{SUBCOMANDO}: {e}");
            ExitCode::FAILURE
        }
    }
}

fn executar_worker_cli(args: &[String]) -> Result<(), String> {
    let modo = args
        .first()
        .map(String::as_str)
        .ok_or_else(|| "modo ausente".to_owned())?;

    // Confinamento ANTES de tocar o stdin ou interpretar qualquer byte de terceiro.
    let landlock_ok =
        crate::arquivos_pdf::aplicar_confinamento_worker(RLIMIT_AS_MINI, RLIMIT_CPU_MINI, false)?;

    if modo == "provar-confinamento" {
        let porta: u16 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(1);
        let leu_hostname = std::fs::read("/etc/hostname").is_ok();
        let leu_fontes = std::fs::read_dir("/usr/share/fonts").is_ok();
        let escreveu_tmp = std::fs::write("/tmp/nucleo-landlock-probe-mini", b"x").is_ok();
        let conectou_tcp = std::net::TcpStream::connect_timeout(
            &([127, 0, 0, 1], porta).into(),
            Duration::from_secs(2),
        )
        .is_ok();
        let abriu_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).is_ok();
        println!(
            "{}",
            serde_json::json!({
                "landlock_ativo": landlock_ok,
                "leu_hostname": leu_hostname,
                "leu_fontes": leu_fontes,
                "escreveu_tmp": escreveu_tmp,
                "conectou_tcp": conectou_tcp,
                "abriu_listener": abriu_listener,
            })
        );
        return Ok(());
    }

    let lado = lado_da_query(Some(modo)).ok_or_else(|| "lado inválido".to_owned())?;
    let dados = ler_stdin_limitado(MAX_ENTRADA_MINI)?;
    let saida = std::panic::catch_unwind(move || desenhar_miniatura(&dados, lado))
        .map_err(|_| "decodificador interrompido".to_owned())??;
    let mut out = std::io::stdout().lock();
    out.write_all(&saida)
        .and_then(|()| out.flush())
        .map_err(|e| format!("escrever stdout: {e}"))
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn assinatura_lado_e_chave() {
        assert_eq!(
            formato_por_assinatura(b"\x89PNG\r\n\x1a\n...."),
            Some("png")
        );
        assert_eq!(formato_por_assinatura(b"\xFF\xD8\xFF\xE0"), Some("jpeg"));
        assert_eq!(
            formato_por_assinatura(b"RIFF\x10\0\0\0WEBPVP8 "),
            Some("webp")
        );
        // Fora da lista fechada: SVG, GIF, BMP, HTML, vazio e RIFF que não é WebP.
        for fora in [
            &b"<svg xmlns=\"http://www.w3.org/2000/svg\">"[..],
            b"GIF89a......",
            b"BM..........",
            b"<html><script>",
            b"",
            b"RIFF\x10\0\0\0WAVEfmt ",
        ] {
            assert_eq!(formato_por_assinatura(fora), None);
        }
        assert_eq!(lado_da_query(None), Some(256));
        assert_eq!(lado_da_query(Some("256")), Some(256));
        assert_eq!(lado_da_query(Some("1024")), Some(1024));
        for ruim in ["", "0", "512", "2048", "1024px", "-1", " 256", "0256"] {
            assert_eq!(lado_da_query(Some(ruim)), None, "{ruim:?}");
        }
        // A chave separa dono, origem, recurso, etag e lado; e as partes não se misturam.
        let base = chave_cache_mini("area", "trabalho", "a/b.png", "\"e1\"", 256);
        assert!(base.starts_with("mi-") && base.ends_with(".bin") && base.len() <= 96);
        for outra in [
            chave_cache_mini("drive", "trabalho", "a/b.png", "\"e1\"", 256),
            chave_cache_mini("area", "financeiro", "a/b.png", "\"e1\"", 256),
            chave_cache_mini("area", "trabalho", "a/c.png", "\"e1\"", 256),
            chave_cache_mini("area", "trabalho", "a/b.png", "\"e2\"", 256),
            chave_cache_mini("area", "trabalho", "a/b.png", "\"e1\"", 1024),
            chave_cache_mini("area", "trabalhoa", "/b.png", "\"e1\"", 256),
        ] {
            assert_ne!(base, outra);
        }
        assert_ne!(
            etag_da_miniatura("\"e1\"", 256),
            etag_da_miniatura("\"e1\"", 1024)
        );
        assert!(etag_da_miniatura("\"e1\"", 256).starts_with("\"mini-256-"));
    }
}
