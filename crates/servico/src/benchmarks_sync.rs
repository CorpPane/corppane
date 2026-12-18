//! Sincronização ao vivo de benchmarks da equipe via Kaggle Benchmarks (`kaggle.com/benchmarks`)
//! e Artificial Analysis (opcional, se `ARTIFICIAL_ANALYSIS_API_KEY` estiver no ambiente).
//!
//! Todas as requisições externas passam pela guarda SSRF (`nucleo_fundacao::ssrf`) com DNS pinning
//! e `ConectorTlsPinado::sistema()` (TLS 1.2/1.3 com CAs do sistema).

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::HashMap;

use futures_util::future::join_all;
use nucleo_equipe::benchmarks::{
    EntradaRanking, ModeloLyberCatalogo, ResultadoSincronizacaoCompleta,
    URL_BASE_KAGGLE_BENCHMARKS, URL_CATALOGO_LYBER, parsear_artificial_analysis,
    parsear_catalogo_lyber, slugs_kaggle_unicos,
};
use nucleo_equipe::empresa::PessoaEquipe;
use nucleo_fundacao::ssrf::{
    OpcoesBuscaHttp, OpcoesPostHttp, ResolvedorSistema, buscar_http_seguro_com,
    requisitar_http_seguro_com,
};

use crate::api::ErroApi;
use crate::nucleo::{NucleoDominio, estado::ConectorTlsPinado, recusa_para_erro};

const TAMANHO_LOTE_KAGGLE: usize = 6;
const TIMEOUT_BENCHMARK_MS: u64 = 12_000;
const MAX_CORPO_BENCHMARK_BYTES: usize = 2 * 1024 * 1024;
const USER_AGENT_BENCHMARK: &str = "CorpPane-Benchmarks/1.0";

async fn buscar_board_kaggle(
    conector: &ConectorTlsPinado,
    slug: &'static str,
) -> Option<(String, serde_json::Value)> {
    let url = format!("{URL_BASE_KAGGLE_BENCHMARKS}/{slug}/leaderboard");
    let opc = OpcoesBuscaHttp {
        max_redirects: 3,
        max_bytes: MAX_CORPO_BENCHMARK_BYTES,
        timeout_ms: TIMEOUT_BENCHMARK_MS,
        accept: "application/json".to_owned(),
        user_agent: USER_AGENT_BENCHMARK.to_owned(),
    };
    let resp = buscar_http_seguro_com(&url, &opc, &ResolvedorSistema, conector)
        .await
        .ok()?;
    let json: serde_json::Value = serde_json::from_slice(&resp.corpo).ok()?;
    Some((slug.to_owned(), json))
}

async fn buscar_aa_opcional(
    conector: &ConectorTlsPinado,
    api_key: &str,
) -> (usize, Vec<EntradaRanking>) {
    let chave = api_key.trim();
    if chave.is_empty() {
        return (0, Vec::new());
    }
    let opc = OpcoesPostHttp {
        timeout_ms: TIMEOUT_BENCHMARK_MS,
        max_bytes_resposta: MAX_CORPO_BENCHMARK_BYTES,
        user_agent: USER_AGENT_BENCHMARK.to_owned(),
        cabecalhos_extras: vec![("x-api-key".to_owned(), chave.to_owned())],
        ..OpcoesPostHttp::default()
    };
    let Ok(resp) = requisitar_http_seguro_com(
        "GET",
        "https://artificialanalysis.ai/api/v2/language/models/free",
        &[],
        &opc,
        &ResolvedorSistema,
        conector,
    )
    .await
    else {
        return (0, Vec::new());
    };
    if !(200..300).contains(&resp.status) {
        return (0, Vec::new());
    }
    let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&resp.corpo) else {
        return (0, Vec::new());
    };
    parsear_artificial_analysis(&payload)
}

async fn buscar_catalogo_lyber_opcional(
    conector: &ConectorTlsPinado,
) -> (usize, Vec<ModeloLyberCatalogo>) {
    let opc = OpcoesBuscaHttp {
        max_redirects: 3,
        max_bytes: MAX_CORPO_BENCHMARK_BYTES,
        timeout_ms: TIMEOUT_BENCHMARK_MS,
        accept: "application/json".to_owned(),
        user_agent: USER_AGENT_BENCHMARK.to_owned(),
    };
    let Ok(resp) =
        buscar_http_seguro_com(URL_CATALOGO_LYBER, &opc, &ResolvedorSistema, conector).await
    else {
        return (0, Vec::new());
    };
    let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&resp.corpo) else {
        return (0, Vec::new());
    };
    parsear_catalogo_lyber(&payload)
}

pub(crate) async fn buscar_e_sincronizar_benchmarks(
    nucleo: &NucleoDominio,
    p: &PessoaEquipe,
    agora_ms: i64,
) -> Result<ResultadoSincronizacaoCompleta, ErroApi> {
    let conector = ConectorTlsPinado::sistema();
    let slugs = slugs_kaggle_unicos();
    let mut boards_kaggle: HashMap<String, serde_json::Value> = HashMap::new();

    for lote in slugs.chunks(TAMANHO_LOTE_KAGGLE) {
        let futs = lote
            .iter()
            .map(|&slug| buscar_board_kaggle(&conector, slug));
        for res in join_all(futs).await.into_iter().flatten() {
            boards_kaggle.insert(res.0, res.1);
        }
    }

    let aa_key = std::env::var("ARTIFICIAL_ANALYSIS_API_KEY").unwrap_or_default();
    let ((total_aa_lidos, aa_mapeados), (total_lyber_lidos, lyber_modelos)) = tokio::join!(
        buscar_aa_opcional(&conector, &aa_key),
        buscar_catalogo_lyber_opcional(&conector),
    );

    if boards_kaggle.is_empty() && aa_mapeados.is_empty() && lyber_modelos.is_empty() {
        return Err(ErroApi::novo(
            502,
            "benchmarks.indisponivel",
            "Não foi possível consultar os placares do Kaggle Benchmarks nem o catálogo da Lyber agora.",
            true,
        ));
    }

    let mut res = if !boards_kaggle.is_empty() || !aa_mapeados.is_empty() {
        nucleo
            .equipe
            .sincronizar_benchmarks_kaggle(
                p,
                &boards_kaggle,
                total_aa_lidos,
                &aa_mapeados,
                agora_ms,
            )
            .await
            .map_err(recusa_para_erro)?
    } else {
        ResultadoSincronizacaoCompleta {
            boards_consultados: slugs.len(),
            boards_com_sucesso: 0,
            linhas_lidas_kaggle: 0,
            modelos_aa_lidos: total_aa_lidos,
            modelos_lyber_lidos: 0,
            mapeados: 0,
            propostas: 0,
        }
    };

    if !lyber_modelos.is_empty() {
        let ly = nucleo
            .equipe
            .sincronizar_catalogo_lyber(p, total_lyber_lidos, &lyber_modelos, agora_ms)
            .await
            .map_err(recusa_para_erro)?;
        res.modelos_lyber_lidos = ly.lidos;
        res.mapeados = res.mapeados.saturating_add(ly.ativos);
    }

    Ok(res)
}
