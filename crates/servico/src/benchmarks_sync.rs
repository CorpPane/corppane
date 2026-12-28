//! Sincronização ao vivo de benchmarks da equipe via Kaggle Benchmarks (`kaggle.com/benchmarks`)
//! e Artificial Analysis (opcional, se `ARTIFICIAL_ANALYSIS_API_KEY` estiver no ambiente),
//! tanto sob demanda (rotas admin) quanto no laço periódico automático do servidor.
//!
//! Todas as requisições externas passam pela guarda SSRF (`nucleo_fundacao::ssrf`) com DNS pinning
//! e `ConectorTlsPinado::sistema()` (TLS 1.2/1.3 com CAs do sistema).
//!
//! Configuração por ambiente do laço periódico:
//! - `ORQ_BENCHMARKS_SYNC`: `0`, `nao` ou `desligado` desliga (padrão: ligado);
//! - `ORQ_BENCHMARKS_SYNC_INTERVALO_S` (padrão `21600` = 6 h, mínimo `1800` = 30 min);
//! - `ORQ_BENCHMARKS_SYNC_JITTER_S` (padrão `900` = 15 min, no máximo o intervalo);
//! - `ORQ_BENCHMARKS_SYNC_ATRASO_INICIAL_S` (padrão `120` = 2 min após o boot).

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
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::future::join_all;
use nucleo_equipe::benchmarks::{
    DadosModeloAA, ModeloLyberCatalogo, ResultadoSincronizacaoCompleta,
    URL_BASE_KAGGLE_BENCHMARKS, URL_BASE_LMARENA_HF, URL_CATALOGO_LYBER, configs_lmarena_unicos,
    parsear_artificial_analysis_detalhado, parsear_catalogo_lyber, slugs_kaggle_unicos,
};
use nucleo_equipe::empresa::PessoaEquipe;
use nucleo_fundacao::ssrf::{
    OpcoesBuscaHttp, OpcoesPostHttp, ResolvedorSistema, buscar_http_seguro_com,
    requisitar_http_seguro_com,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::api::ErroApi;
use crate::i2_comum::agora_ms;
use crate::modelos_descoberta::ResumoRadarVersoes;
use crate::nucleo::{NucleoDominio, estado::ConectorTlsPinado, recusa_para_erro};
use crate::{Srv, util};

const TAMANHO_LOTE_KAGGLE: usize = 6;
const TAMANHO_LOTE_LMARENA: usize = 4;
const TIMEOUT_BENCHMARK_MS: u64 = 18_000;
const TENTATIVAS_BENCHMARK: usize = 2;
const MAX_CORPO_BENCHMARK_BYTES: usize = 2 * 1024 * 1024;
const USER_AGENT_BENCHMARK: &str = "CorpPane-Benchmarks/1.0";
const RECUO_ERRO_MAX_S: u64 = 1_800;

/// Configuração do laço periódico de sincronização de benchmarks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigSyncBenchmarks {
    pub ligado: bool,
    pub intervalo_s: u64,
    pub jitter_s: u64,
    pub atraso_inicial_s: u64,
}

impl Default for ConfigSyncBenchmarks {
    fn default() -> Self {
        Self {
            ligado: true,
            intervalo_s: 21_600,
            jitter_s: 900,
            atraso_inicial_s: 120,
        }
    }
}

impl ConfigSyncBenchmarks {
    /// Lê `ORQ_BENCHMARKS_SYNC*` do ambiente do processo.
    pub fn do_ambiente() -> Self {
        Self::de_variaveis(|k| std::env::var(k).ok())
    }

    /// Monta a configuração a partir de um leitor de variáveis (testável sem mutar env).
    pub fn de_variaveis(ler: impl Fn(&str) -> Option<String>) -> Self {
        let padrao = Self::default();
        let num = |k: &str| ler(k).and_then(|v| v.trim().parse::<u64>().ok());
        let ligado = ler("ORQ_BENCHMARKS_SYNC").is_none_or(|v| {
            !matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "nao" | "não" | "desligado" | "false" | "off"
            )
        });
        let intervalo_s = num("ORQ_BENCHMARKS_SYNC_INTERVALO_S")
            .unwrap_or(padrao.intervalo_s)
            .max(1_800);
        let jitter_s = num("ORQ_BENCHMARKS_SYNC_JITTER_S")
            .unwrap_or(padrao.jitter_s)
            .min(intervalo_s);
        let atraso_inicial_s = num("ORQ_BENCHMARKS_SYNC_ATRASO_INICIAL_S")
            .unwrap_or(padrao.atraso_inicial_s)
            .min(intervalo_s);
        Self {
            ligado,
            intervalo_s,
            jitter_s,
            atraso_inicial_s,
        }
    }
}

fn sorteio() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64 ^ d.as_secs())
        .unwrap_or(0)
}

/// Se o último sync Kaggle ainda está dentro da janela `intervalo_s`, devolve quanto falta esperar.
/// `None` significa que já está vencido (ou nunca rodou) e pode sincronizar agora.
pub fn espera_ate_proximo_sync(
    ultimo_sync_ms: Option<i64>,
    agora_ms_val: i64,
    intervalo_s: u64,
    jitter_sorteado_s: u64,
) -> Option<Duration> {
    let ts = ultimo_sync_ms?;
    if agora_ms_val < ts {
        return None;
    }
    let idade_s = ((agora_ms_val - ts) / 1_000) as u64;
    if idade_s >= intervalo_s {
        return None;
    }
    let restante_s = intervalo_s - idade_s;
    Some(Duration::from_secs(
        restante_s.saturating_add(jitter_sorteado_s),
    ))
}

pub fn formatar_resumo_sync(res: &ResultadoSincronizacaoCompleta) -> String {
    let muds = if res.mudancas.is_empty() {
        String::new()
    } else {
        let lista: Vec<String> = res
            .mudancas
            .iter()
            .map(|m| format!("{}: {} -> {}", m.especialidade, m.de, m.para))
            .collect();
        format!(" ({})", lista.join("; "))
    };
    let extra_lm = if res.lmarena_boards_com_sucesso > 0 {
        format!(
            " · {}/{} LMArena",
            res.lmarena_boards_com_sucesso, res.lmarena_boards_consultados
        )
    } else {
        String::new()
    };
    let extra_int = if res.modelos_telemetria_interna > 0 {
        format!(" · {} interno 30d", res.modelos_telemetria_interna)
    } else {
        String::new()
    };
    format!(
        "benchmarks auto-sync: {}/{} placares Kaggle{extra_lm}{extra_int} · {} modelos · {} troca(s) automática(s) · {} proposta(s){muds}",
        res.boards_com_sucesso, res.boards_consultados, res.mapeados, res.aplicadas, res.propostas
    )
}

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
    for tentativa in 0..TENTATIVAS_BENCHMARK {
        if let Ok(resp) = buscar_http_seguro_com(&url, &opc, &ResolvedorSistema, conector).await
            && let Ok(json) = serde_json::from_slice::<serde_json::Value>(&resp.corpo)
        {
            return Some((slug.to_owned(), json));
        }
        if tentativa + 1 < TENTATIVAS_BENCHMARK {
            tokio::time::sleep(Duration::from_millis(600)).await;
        }
    }
    None
}

async fn buscar_board_lmarena(
    conector: &ConectorTlsPinado,
    config: &'static str,
) -> Option<(String, serde_json::Value)> {
    let url = format!(
        "{URL_BASE_LMARENA_HF}?dataset=lmarena-ai%2Fleaderboard-dataset&config={config}&split=latest&where=%22category%22%3D%27overall%27&offset=0&length=100"
    );
    let opc = OpcoesBuscaHttp {
        max_redirects: 3,
        max_bytes: MAX_CORPO_BENCHMARK_BYTES,
        timeout_ms: TIMEOUT_BENCHMARK_MS,
        accept: "application/json".to_owned(),
        user_agent: USER_AGENT_BENCHMARK.to_owned(),
    };
    for tentativa in 0..TENTATIVAS_BENCHMARK {
        if let Ok(resp) = buscar_http_seguro_com(&url, &opc, &ResolvedorSistema, conector).await
            && let Ok(json) = serde_json::from_slice::<serde_json::Value>(&resp.corpo)
        {
            return Some((config.to_owned(), json));
        }
        if tentativa + 1 < TENTATIVAS_BENCHMARK {
            tokio::time::sleep(Duration::from_millis(600)).await;
        }
    }
    None
}

async fn buscar_aa_opcional(
    conector: &ConectorTlsPinado,
    api_key: &str,
) -> (usize, Vec<DadosModeloAA>) {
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
    parsear_artificial_analysis_detalhado(&payload)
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

async fn sincronizar_benchmarks_interno(
    nucleo: &NucleoDominio,
    p: &PessoaEquipe,
    agora_ms: i64,
) -> Result<(ResultadoSincronizacaoCompleta, HashMap<String, serde_json::Value>), ErroApi> {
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

    let lm_configs = configs_lmarena_unicos();
    let mut boards_lmarena: HashMap<String, serde_json::Value> = HashMap::new();
    for lote in lm_configs.chunks(TAMANHO_LOTE_LMARENA) {
        let futs = lote
            .iter()
            .map(|&cfg| buscar_board_lmarena(&conector, cfg));
        for res in join_all(futs).await.into_iter().flatten() {
            boards_lmarena.insert(res.0, res.1);
        }
    }

    let aa_key = std::env::var("ARTIFICIAL_ANALYSIS_API_KEY").unwrap_or_default();
    let ((total_aa_lidos, aa_mapeados), (total_lyber_lidos, lyber_modelos)) = tokio::join!(
        buscar_aa_opcional(&conector, &aa_key),
        buscar_catalogo_lyber_opcional(&conector),
    );

    if boards_kaggle.is_empty()
        && boards_lmarena.is_empty()
        && aa_mapeados.is_empty()
        && lyber_modelos.is_empty()
    {
        return Err(ErroApi::novo(
            502,
            "benchmarks.indisponivel",
            "Não foi possível consultar os placares (Kaggle / LMArena) nem o catálogo da Lyber agora.",
            true,
        ));
    }

    let mut res = if !boards_kaggle.is_empty()
        || !boards_lmarena.is_empty()
        || !aa_mapeados.is_empty()
    {
        nucleo
            .equipe
            .sincronizar_benchmarks_completo(
                p,
                &boards_kaggle,
                &boards_lmarena,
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
            lmarena_boards_consultados: lm_configs.len(),
            lmarena_boards_com_sucesso: 0,
            linhas_lidas_lmarena: 0,
            modelos_aa_lidos: total_aa_lidos,
            modelos_lyber_lidos: 0,
            modelos_telemetria_interna: 0,
            mapeados: 0,
            propostas: 0,
            aplicadas: 0,
            mudancas: Vec::new(),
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

    Ok((res, boards_kaggle))
}

#[allow(dead_code)]
pub(crate) async fn buscar_e_sincronizar_benchmarks(
    nucleo: &NucleoDominio,
    p: &PessoaEquipe,
    agora_ms: i64,
) -> Result<ResultadoSincronizacaoCompleta, ErroApi> {
    let (res, _) = sincronizar_benchmarks_interno(nucleo, p, agora_ms).await?;
    Ok(res)
}

/// Sincroniza benchmarks (Kaggle + AA + Lyber) e executa o radar de novas versões de
/// adaptadores/CLIs e de modelos novos (contas ACP + não mapeados nos placares Kaggle).
pub(crate) async fn buscar_e_sincronizar_benchmarks_com_radar(
    srv: &Srv,
    nucleo: &NucleoDominio,
    p: &PessoaEquipe,
    agora_ms: i64,
    forcar_versoes: bool,
) -> Result<(ResultadoSincronizacaoCompleta, ResumoRadarVersoes, Vec<String>), ErroApi> {
    let (res, boards_kaggle) = sincronizar_benchmarks_interno(nucleo, p, agora_ms).await?;

    let novos_benchmarks = if !boards_kaggle.is_empty() {
        crate::modelos_descoberta::registrar_modelos_novos_benchmarks(srv, &boards_kaggle)
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let _ = crate::modelos_descoberta::sincronizar_modelos_das_contas_medidas(srv).await;

    let radar = crate::modelos_descoberta::verificar_versoes_adaptadores(srv, forcar_versoes)
        .await
        .unwrap_or_default();

    Ok((res, radar, novos_benchmarks))
}

/// Liga o laço periódico de sincronização de benchmarks Kaggle + AA (nada, se desligado ou sem núcleo).
/// Na subida, consulta `MAX(atualizado_em)` para não repetir chamadas em restarts seguidos.
pub fn iniciar(
    srv: Arc<Srv>,
    cfg: ConfigSyncBenchmarks,
    mut parar: watch::Receiver<bool>,
) -> Option<JoinHandle<()>> {
    if !cfg.ligado {
        util::registrar("benchmarks auto-sync: desligado");
        return None;
    }
    let nucleo = srv.nucleo().cloned()?;
    Some(tokio::spawn(async move {
        let inicial = Duration::from_secs(cfg.atraso_inicial_s);
        tokio::select! {
            _ = tokio::time::sleep(inicial) => {}
            _ = parar.changed() => return,
        }
        let ator = PessoaEquipe {
            email: "sistema".to_owned(),
            nome: "Sistema".to_owned(),
            via: "auto".to_owned(),
        };
        loop {
            if *parar.borrow() || srv.desligando.load(Ordering::SeqCst) {
                break;
            }
            let jitter = if cfg.jitter_s > 0 {
                sorteio() % cfg.jitter_s.saturating_add(1)
            } else {
                0
            };
            let ultimo = nucleo
                .equipe
                .ultimo_sync_benchmarks_kaggle_ms()
                .await
                .ok()
                .flatten();
            if let Some(espera) =
                espera_ate_proximo_sync(ultimo, agora_ms(), cfg.intervalo_s, jitter)
            {
                if crate::modelos_descoberta::precisa_verificar_versoes(&srv).await {
                    let _ =
                        crate::modelos_descoberta::sincronizar_modelos_das_contas_medidas(&srv)
                            .await;
                    if let Ok(radar) =
                        crate::modelos_descoberta::verificar_versoes_adaptadores(&srv, false).await
                        && !radar.disponiveis.is_empty()
                    {
                        util::registrar(&format!(
                            "radar-versoes: {} atualização(ões) disponível(is) ({} nova(s) avisada(s))",
                            radar.disponiveis.len(),
                            radar.novas_avisadas.len()
                        ));
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(espera) => {}
                    _ = parar.changed() => break,
                }
                continue;
            }
            let _ = crate::modelos_descoberta::sincronizar_modelos_lyber(&srv, false).await;
            let espera = match buscar_e_sincronizar_benchmarks_com_radar(
                &srv,
                &nucleo,
                &ator,
                agora_ms(),
                true,
            )
            .await
            {
                Ok((res, radar, novos_bm)) => {
                    util::registrar(&formatar_resumo_sync(&res));
                    if !radar.disponiveis.is_empty() || !novos_bm.is_empty() {
                        util::registrar(&format!(
                            "radar-modelos: {} versão(ões) disponível(is) ({} avisada(s)) · {} modelo(s) novo(s) nos benchmarks",
                            radar.disponiveis.len(),
                            radar.novas_avisadas.len(),
                            novos_bm.len()
                        ));
                    }
                    Duration::from_secs(cfg.intervalo_s.saturating_add(jitter))
                }
                Err(e) => {
                    util::registrar(&format!("benchmarks auto-sync falhou: {}", e.mensagem));
                    let _ = crate::modelos_descoberta::verificar_versoes_adaptadores(&srv, false)
                        .await;
                    Duration::from_secs(
                        cfg.intervalo_s.min(RECUO_ERRO_MAX_S).saturating_add(jitter),
                    )
                }
            };
            tokio::select! {
                _ = tokio::time::sleep(espera) => {}
                _ = parar.changed() => break,
            }
        }
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;
    use nucleo_equipe::benchmarks::MudancaBenchmarkAuto;

    fn cfg_de(pares: &[(&str, &str)]) -> ConfigSyncBenchmarks {
        let m: HashMap<String, String> = pares
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        ConfigSyncBenchmarks::de_variaveis(|k| m.get(k).cloned())
    }

    #[test]
    fn config_env_respeita_padrao_desligar_e_pisos() {
        assert_eq!(cfg_de(&[]), ConfigSyncBenchmarks::default());
        assert!(!cfg_de(&[("ORQ_BENCHMARKS_SYNC", "0")]).ligado);
        assert!(!cfg_de(&[("ORQ_BENCHMARKS_SYNC", "desligado")]).ligado);
        assert!(cfg_de(&[("ORQ_BENCHMARKS_SYNC", "1")]).ligado);
        let c = cfg_de(&[
            ("ORQ_BENCHMARKS_SYNC_INTERVALO_S", "60"),
            ("ORQ_BENCHMARKS_SYNC_JITTER_S", "99999"),
            ("ORQ_BENCHMARKS_SYNC_ATRASO_INICIAL_S", "99999"),
        ]);
        assert_eq!(c.intervalo_s, 1_800, "piso de 30 min");
        assert_eq!(c.jitter_s, 1_800, "jitter limitado ao intervalo");
        assert_eq!(c.atraso_inicial_s, 1_800, "atraso limitado ao intervalo");
    }

    #[test]
    fn espera_ate_proximo_sync_pula_quando_recente_e_dispara_quando_vencido() {
        let agora = 1_800_000_000_000i64;
        assert_eq!(espera_ate_proximo_sync(None, agora, 21_600, 30), None);
        // 1 h atrás dentro de janela de 6 h -> espera 5 h + jitter
        let uma_hora_atras = agora - 3_600 * 1_000;
        assert_eq!(
            espera_ate_proximo_sync(Some(uma_hora_atras), agora, 21_600, 45),
            Some(Duration::from_secs(18_045))
        );
        // 7 h atrás -> venceu, roda já
        let sete_horas_atras = agora - 7 * 3_600 * 1_000;
        assert_eq!(
            espera_ate_proximo_sync(Some(sete_horas_atras), agora, 21_600, 45),
            None
        );
    }

    #[test]
    fn resumo_sync_mostra_trocas_automaticas() {
        let r = ResultadoSincronizacaoCompleta {
            boards_consultados: 17,
            boards_com_sucesso: 17,
            linhas_lidas_kaggle: 320,
            lmarena_boards_consultados: 8,
            lmarena_boards_com_sucesso: 8,
            linhas_lidas_lmarena: 600,
            modelos_aa_lidos: 0,
            modelos_lyber_lidos: 0,
            modelos_telemetria_interna: 4,
            mapeados: 12,
            propostas: 0,
            aplicadas: 1,
            mudancas: vec![MudancaBenchmarkAuto {
                especialidade: "backend_sql".to_owned(),
                de: "claude/opus".to_owned(),
                para: "claude/fable".to_owned(),
                motivo: "Claude Fable 5.2 passou Claude Opus 5.5.".to_owned(),
            }],
        };
        let txt = formatar_resumo_sync(&r);
        assert!(txt.contains("1 troca(s) automática(s)"));
        assert!(txt.contains("backend_sql: claude/opus -> claude/fable"));
    }
}
