//! Executor portátil (Linux + Windows):
//! - Parser leve de linhas POSIX (aspas, `$VAR`/`$OUT_<id>`/`$FILE_<id>`, pipes `|`, cadeias
//!   `&&`/`||`/`;`, redirecionamentos `>`/`>>`/`2>&1`).
//! - Caminho rápido **zero-spawn** quando todo o pipeline é composto por built-ins em memória.
//! - Runner de comandos externos com **fechamento de pipe órfão em 150 ms** (evita travas de
//!   25–60 s quando um neto em segundo plano herda stdout/stderr). O comando externo nunca roda
//!   no processo que chama: vai para o executor confinado (`crate::confinado`), com o ambiente
//!   zerado, só a raiz da área da sessão e a árvore encerrada pelo grupo ao terminar.
//! - `$OUT_<id>`/`$FILE_<id>` chegam ao comando externo como variáveis de ambiente (o próprio
//!   `sh` expande), nunca colados no texto do comando; nos built-ins são expandidos palavra a
//!   palavra depois da análise, então a saída de um job não vira operador (`|`, `>`, `;`).
//! - `executar_lote`: paralelo (`cmds`) e DAG topológico (`jobs` com `after`/`after_any`,
//!   detecção de ciclo, `$OUT_<id>` e `$FILE_<id>`).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::sync::Semaphore;

use crate::builtins::{eh_builtin, executar_builtin};
use crate::cerca::{
    ModoAcesso, PoliticaShell, garantir_pasta_privada, gravar, gravar_arquivo_privado,
    resolver_caminho,
};
use crate::confinado::{PedidoConfinado, matar_arvore, montar_comando};
use crate::metricas::MetricasShell;
use crate::saida::{aplicar_orcamento_saida, compactar_log, cortar_utf8_cerca_segura};
use crate::web::CacheWeb;

const MAX_SAIDA_INTERNA_EXTERNOS: usize = 2 * 1024 * 1024;

static PROX_EXECUCAO: AtomicU64 = AtomicU64::new(1);

/// Apaga uma pasta quando sai de escopo (fim normal ou erro no meio).
pub(crate) struct ApagarPastaAoSair(pub(crate) PathBuf);

impl Drop for ApagarPastaAoSair {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Nome único (no processo) para pasta privada de uma execução ou de um lote.
pub(crate) fn nome_unico(prefixo: &str) -> String {
    let n = PROX_EXECUCAO.fetch_add(1, Ordering::Relaxed);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{prefixo}-{}-{t:x}-{n}", std::process::id())
}

/// Pasta temporária privada de uma execução externa, só quando a escrita está liberada
/// (sem escrita, o comando não tem onde gravar, nem em `/tmp`).
pub(crate) fn criar_tmp_execucao(politica: &PoliticaShell) -> Result<Option<PathBuf>, String> {
    if !politica.permitir_escrita {
        return Ok(None);
    }
    let base = politica.pasta_spill.with_file_name("tmp");
    let p = base.join(nome_unico("x"));
    garantir_pasta_privada(&base)?;
    garantir_pasta_privada(&p)?;
    Ok(Some(p))
}

/// Mensagem única para comando externo fechado.
pub(crate) const MSG_EXTERNO_FECHADO: &str = "Comando externo bloqueado pela política desta sessão (apenas os comandos internos estão liberados).";
/// Pedido de execução simples (`run`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PedidoExecutar {
    pub cmd: String,
    pub cwd: Option<String>,
    pub timeout_ms: Option<u64>,
    pub compact: Option<bool>,
    pub max_output_bytes: Option<usize>,
}

/// Definição de um nó no DAG de `run_batch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobLote {
    pub id: String,
    pub cmd: String,
    pub cwd: Option<String>,
    #[serde(default)]
    pub after: Vec<String>,
    #[serde(default)]
    pub after_any: Vec<String>,
    pub compact: Option<bool>,
}

/// Pedido de execução em lote (`run_batch`: paralelo via `cmds` ou DAG via `jobs`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PedidoLote {
    pub cwd: Option<String>,
    #[serde(default)]
    pub cmds: Vec<String>,
    #[serde(default)]
    pub jobs: Vec<JobLote>,
    pub timeout_ms: Option<u64>,
    pub compact: Option<bool>,
    pub max_output_bytes: Option<usize>,
}

/// Resultado bruto interno de um comando antes do orçamento final.
#[derive(Debug, Clone)]
pub struct ResultadoInterno {
    pub stdout: String,
    pub stderr: String,
    pub codigo: i32,
    pub pipe_orfao_cortado: bool,
    pub duracao_ms: u64,
}

/// Resultado final orçado devolvido ao chamador/MCP.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResultadoExecucao {
    pub saida: String,
    pub codigo: i32,
    pub duracao_ms: u64,
    pub bytes_brutos: usize,
    pub bytes_entregues: usize,
    pub truncada: bool,
    pub pipe_orfao_cortado: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OperadorCadeia {
    Sempre,
    E,
    Ou,
}

#[derive(Debug, Clone)]
struct ComandoSimples {
    argv: Vec<String>,
    redir_saida: Option<(String, bool)>,
    mesclar_stderr: bool,
}

#[derive(Debug, Clone)]
struct Pipeline {
    estagios: Vec<ComandoSimples>,
}

#[derive(Debug, Clone)]
struct PassoCadeia {
    op_anterior: OperadorCadeia,
    pipeline: Pipeline,
}

/// Executa um único comando (`run`) respeitando `PoliticaShell`, built-ins sem spawn,
/// fechamento de pipe órfão em 150 ms e orçamento UTF-8 fence-safe.
pub async fn executar_comando(
    politica: &PoliticaShell,
    cache_web: &CacheWeb,
    metricas: &MetricasShell,
    pedido: &PedidoExecutar,
    vars_extras: &HashMap<String, String>,
) -> Result<ResultadoExecucao, String> {
    let inicio = Instant::now();
    let cwd = resolver_cwd(politica, pedido.cwd.as_deref())?;
    let timeout = Duration::from_millis(
        pedido
            .timeout_ms
            .unwrap_or(politica.timeout_padrao_ms)
            .clamp(200, 120_000),
    );

    let interno = executar_linha_interna(
        &pedido.cmd,
        &cwd,
        politica,
        cache_web,
        metricas,
        timeout,
        vars_extras,
    )
    .await?;

    let mut combinado = String::new();
    combinado.push_str(&interno.stdout);
    if !interno.stderr.is_empty() {
        if !combinado.is_empty() && !combinado.ends_with('\n') {
            combinado.push('\n');
        }
        combinado.push_str("[stderr]\n");
        combinado.push_str(&interno.stderr);
    }
    if interno.pipe_orfao_cortado {
        combinado.push_str("\n[aviso: processo filho em segundo plano manteve pipe aberto; fechado após dreno de 150 ms]");
    }
    if pedido.compact.unwrap_or(false) {
        combinado = compactar_log(&combinado);
    }

    let max_bytes = pedido
        .max_output_bytes
        .unwrap_or(politica.max_saida_run)
        .clamp(512, 65_536);
    let orcada = aplicar_orcamento_saida(&combinado, max_bytes, &politica.pasta_saidas);
    let duracao_ms = inicio.elapsed().as_millis() as u64;
    metricas.registrar_run(duracao_ms, orcada.bytes_brutos, orcada.bytes_entregues);

    Ok(ResultadoExecucao {
        saida: orcada.texto,
        codigo: interno.codigo,
        duracao_ms,
        bytes_brutos: orcada.bytes_brutos,
        bytes_entregues: orcada.bytes_entregues,
        truncada: orcada.truncada,
        pipe_orfao_cortado: interno.pipe_orfao_cortado,
    })
}

/// Executa múltiplos comandos em paralelo (`cmds`) ou em grafo DAG (`jobs`) em uma única chamada.
pub async fn executar_lote(
    politica: Arc<PoliticaShell>,
    cache_web: Arc<CacheWeb>,
    metricas: Arc<MetricasShell>,
    pedido: &PedidoLote,
) -> Result<ResultadoExecucao, String> {
    let inicio = Instant::now();
    if pedido.cmds.is_empty() && pedido.jobs.is_empty() {
        return Err("run_batch exige 'cmds' (paralelo) ou 'jobs' (DAG).".to_owned());
    }
    if !pedido.cmds.is_empty() && !pedido.jobs.is_empty() {
        return Err("run_batch: informe 'cmds' OU 'jobs', não ambos juntos.".to_owned());
    }

    let max_bytes = pedido
        .max_output_bytes
        .unwrap_or(politica.max_saida_batch)
        .clamp(512, 32_768);
    let timeout = Duration::from_millis(
        pedido
            .timeout_ms
            .unwrap_or(politica.timeout_padrao_ms)
            .clamp(200, 120_000),
    );
    let compact_padrao = pedido.compact.unwrap_or(false);

    // Converte `cmds` para lista uniforme de `JobLote` independentes.
    let jobs: Vec<JobLote> = if !pedido.cmds.is_empty() {
        if pedido.cmds.len() > 24 {
            return Err("run_batch: máximo de 24 comandos por lote.".to_owned());
        }
        pedido
            .cmds
            .iter()
            .enumerate()
            .map(|(i, cmd)| JobLote {
                id: format!("c{}", i + 1),
                cmd: cmd.clone(),
                cwd: pedido.cwd.clone(),
                after: Vec::new(),
                after_any: Vec::new(),
                compact: Some(compact_padrao),
            })
            .collect()
    } else {
        if pedido.jobs.len() > 24 {
            return Err("run_batch: máximo de 24 jobs por DAG.".to_owned());
        }
        pedido.jobs.clone()
    };

    validar_dag(&jobs)?;

    // `$FILE_<id>` de cada lote numa pasta própria: dois lotes (de áreas diferentes, inclusive)
    // nunca leem nem sobrescrevem o arquivo um do outro.
    let pasta_lote = politica.pasta_spill.join(nome_unico("lote"));
    garantir_pasta_privada(&politica.pasta_spill)?;
    garantir_pasta_privada(&pasta_lote)?;
    // Apaga a pasta do lote em qualquer saída da função, inclusive nos `return Err` abaixo.
    let _apagar_lote = ApagarPastaAoSair(pasta_lote.clone());

    let qtd_jobs = jobs.len();
    let sem = Arc::new(Semaphore::new(politica.max_paralelismo_lote.clamp(1, 16)));
    let mut concluido: HashMap<String, (ResultadoInterno, Option<PathBuf>)> = HashMap::new();
    let mut pulados: HashMap<String, String> = HashMap::new();
    let mut vars_dag: HashMap<String, String> = HashMap::new();
    let mut pipe_orfao_algum = false;

    while concluido.len() + pulados.len() < qtd_jobs {
        let mut prontos: Vec<JobLote> = Vec::new();
        for job in &jobs {
            if concluido.contains_key(&job.id) || pulados.contains_key(&job.id) {
                continue;
            }
            let todas_deps_resolvidas = job
                .after
                .iter()
                .chain(job.after_any.iter())
                .all(|d| concluido.contains_key(d) || pulados.contains_key(d));
            if !todas_deps_resolvidas {
                continue;
            }
            // Se alguma dependência em `after` falhou ou foi pulada, pula este job.
            let dep_falhou = job.after.iter().find(|d| {
                pulados.contains_key(*d) || concluido.get(*d).is_some_and(|(r, _)| r.codigo != 0)
            });
            if let Some(d) = dep_falhou {
                pulados.insert(
                    job.id.clone(),
                    format!("[pulado: dependência '{d}' falhou]"),
                );
                continue;
            }
            prontos.push(job.clone());
        }

        if prontos.is_empty() {
            if concluido.len() + pulados.len() < qtd_jobs {
                return Err("run_batch: ciclo ou dependência irrealizável no DAG.".to_owned());
            }
            break;
        }

        let mut handles = Vec::with_capacity(prontos.len());
        for job in prontos {
            let pol = Arc::clone(&politica);
            let cache = Arc::clone(&cache_web);
            let met = Arc::clone(&metricas);
            let sem_cl = Arc::clone(&sem);
            let vars_snap = vars_dag.clone();
            let cwd_padrao = pedido.cwd.clone();
            let comp_flag = job.compact.unwrap_or(compact_padrao);
            let pasta_lote_job = pasta_lote.clone();
            handles.push(tokio::spawn(async move {
                let _perm = sem_cl.acquire().await;
                let cwd_alvo = job.cwd.as_deref().or(cwd_padrao.as_deref());
                let cwd = match resolver_cwd(&pol, cwd_alvo) {
                    Ok(c) => c,
                    Err(e) => {
                        return (
                            job.id,
                            ResultadoInterno {
                                stdout: String::new(),
                                stderr: e,
                                codigo: 2,
                                pipe_orfao_cortado: false,
                                duracao_ms: 0,
                            },
                            None,
                        );
                    }
                };
                let mut res = match executar_linha_interna(
                    &job.cmd, &cwd, &pol, &cache, &met, timeout, &vars_snap,
                )
                .await
                {
                    Ok(r) => r,
                    Err(e) => ResultadoInterno {
                        stdout: String::new(),
                        stderr: e,
                        codigo: 2,
                        pipe_orfao_cortado: false,
                        duracao_ms: 0,
                    },
                };
                if comp_flag {
                    res.stdout = compactar_log(&res.stdout);
                }
                // Salva `$FILE_<id>` na pasta privada de spill para encadeamento DAG seguro.
                let arq_job = pasta_lote_job.join(format!("dag-{}.txt", job.id));
                let salvo = if gravar_arquivo_privado(&arq_job, res.stdout.as_bytes()).is_ok() {
                    Some(arq_job)
                } else {
                    None
                };
                (job.id, res, salvo)
            }));
        }

        for h in handles {
            match h.await {
                Ok((id, res, arq)) => {
                    if res.pipe_orfao_cortado {
                        pipe_orfao_algum = true;
                    }
                    let out_var = cortar_utf8_cerca_segura(res.stdout.trim(), 4_096);
                    vars_dag.insert(format!("OUT_{id}"), out_var);
                    if let Some(ref p) = arq {
                        vars_dag.insert(format!("FILE_{id}"), p.to_string_lossy().into_owned());
                    }
                    concluido.insert(id, (res, arq));
                }
                Err(e) => {
                    return Err(format!("Falha interna na tarefa do lote: {e}"));
                }
            }
        }
    }

    // Monta saída consolidada na ordem original dos jobs, dividindo o orçamento de forma justa.
    let mut consolidado = String::new();
    let mut codigo_final = 0i32;
    let cota_por_job = (max_bytes / qtd_jobs.max(1)).max(384);

    for job in &jobs {
        if let Some(motivo) = pulados.get(&job.id) {
            consolidado.push_str(&format!("=== [{}] PULADO ===\n{motivo}\n\n", job.id));
            if codigo_final == 0 {
                codigo_final = 1;
            }
            continue;
        }
        if let Some((res, _)) = concluido.get(&job.id) {
            if res.codigo != 0 && codigo_final == 0 {
                codigo_final = res.codigo;
            }
            let mut corpo = res.stdout.clone();
            if !res.stderr.is_empty() {
                if !corpo.is_empty() && !corpo.ends_with('\n') {
                    corpo.push('\n');
                }
                corpo.push_str("[stderr] ");
                corpo.push_str(&res.stderr);
            }
            let trecho = cortar_utf8_cerca_segura(corpo.trim_end(), cota_por_job);
            consolidado.push_str(&format!(
                "=== [{}] exit={} ({} ms) ===\n{}\n\n",
                job.id, res.codigo, res.duracao_ms, trecho
            ));
        }
    }

    let orcada = aplicar_orcamento_saida(&consolidado, max_bytes, &politica.pasta_saidas);
    let duracao_ms = inicio.elapsed().as_millis() as u64;
    metricas.registrar_lote(
        qtd_jobs,
        duracao_ms,
        orcada.bytes_brutos,
        orcada.bytes_entregues,
    );

    Ok(ResultadoExecucao {
        saida: orcada.texto,
        codigo: codigo_final,
        duracao_ms,
        bytes_brutos: orcada.bytes_brutos,
        bytes_entregues: orcada.bytes_entregues,
        truncada: orcada.truncada,
        pipe_orfao_cortado: pipe_orfao_algum,
    })
}

fn validar_dag(jobs: &[JobLote]) -> Result<(), String> {
    let mut ids = HashSet::new();
    for j in jobs {
        if j.id.is_empty()
            || j.id.len() > 32
            || !j
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(format!("run_batch: id de job inválido '{}'.", j.id));
        }
        if !ids.insert(j.id.as_str()) {
            return Err(format!("run_batch: id de job duplicado '{}'.", j.id));
        }
    }
    for j in jobs {
        for dep in j.after.iter().chain(j.after_any.iter()) {
            if dep == &j.id {
                return Err(format!("run_batch: job '{}' depende de si mesmo.", j.id));
            }
            if !ids.contains(dep.as_str()) {
                return Err(format!(
                    "run_batch: job '{}' referencia dependência inexistente '{}'.",
                    j.id, dep
                ));
            }
        }
    }
    // Detecção de ciclo por DFS de 3 cores (0=branco, 1=cinza, 2=preto).
    let mapa: HashMap<&str, &JobLote> = jobs.iter().map(|j| (j.id.as_str(), j)).collect();
    let mut cor: HashMap<&str, u8> = HashMap::new();
    for j in jobs {
        if cor.get(j.id.as_str()).copied().unwrap_or(0) == 0 {
            dfs_ciclo(j.id.as_str(), &mapa, &mut cor)?;
        }
    }
    Ok(())
}

fn dfs_ciclo<'a>(
    no: &'a str,
    mapa: &HashMap<&'a str, &'a JobLote>,
    cor: &mut HashMap<&'a str, u8>,
) -> Result<(), String> {
    cor.insert(no, 1);
    if let Some(job) = mapa.get(no) {
        for dep in job.after.iter().chain(job.after_any.iter()) {
            match cor.get(dep.as_str()).copied().unwrap_or(0) {
                1 => {
                    return Err(format!(
                        "run_batch: ciclo detectado no DAG envolvendo '{no}' -> '{dep}'."
                    ));
                }
                0 => dfs_ciclo(dep.as_str(), mapa, cor)?,
                _ => {}
            }
        }
    }
    cor.insert(no, 2);
    Ok(())
}

fn resolver_cwd(politica: &PoliticaShell, cwd_opt: Option<&str>) -> Result<PathBuf, String> {
    let raiz = politica
        .raiz_padrao()
        .ok_or_else(|| "Nenhuma pasta permitida configurada na política.".to_owned())?;
    match cwd_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(c) => resolver_caminho(politica, raiz, c, ModoAcesso::Leitura),
        None => Ok(raiz.to_path_buf()),
    }
}

async fn executar_linha_interna(
    cmd_bruto: &str,
    cwd: &Path,
    politica: &PoliticaShell,
    cache_web: &CacheWeb,
    metricas: &MetricasShell,
    timeout: Duration,
    vars_extras: &HashMap<String, String>,
) -> Result<ResultadoInterno, String> {
    let inicio = Instant::now();
    let trim = cmd_bruto.trim();
    if trim.is_empty() {
        return Ok(ResultadoInterno {
            stdout: String::new(),
            stderr: String::new(),
            codigo: 0,
            pipe_orfao_cortado: false,
            duracao_ms: 0,
        });
    }

    // Tenta parsear para o caminho rápido zero-spawn (built-ins em memória). As variáveis do
    // lote entram depois da análise, palavra a palavra.
    if let Some(mut passos) = parsear_cadeia_simples(trim)
        && todos_builtins(&passos)
    {
        expandir_passos(&mut passos, vars_extras);
        return executar_cadeia_builtins(&passos, cwd, politica, cache_web, metricas, inicio).await;
    }

    // Caso contrário, executa no executor confinado com fechamento de pipe órfão em 150 ms.
    if !politica.externos_liberados() {
        return Err(MSG_EXTERNO_FECHADO.to_owned());
    }

    executar_externo_com_dreno(trim, cwd, politica, timeout, vars_extras, metricas).await
}

/// Expande `$OUT_<id>`/`$FILE_<id>` em cada palavra e destino de redirecionamento já analisados.
fn expandir_passos(passos: &mut [PassoCadeia], vars: &HashMap<String, String>) {
    if vars.is_empty() {
        return;
    }
    for passo in passos {
        for estagio in &mut passo.pipeline.estagios {
            for a in &mut estagio.argv {
                *a = expandir_variaveis(a, vars);
            }
            if let Some((ref mut destino, _)) = estagio.redir_saida {
                *destino = expandir_variaveis(destino, vars);
            }
        }
    }
}

fn todos_builtins(passos: &[PassoCadeia]) -> bool {
    !passos.is_empty()
        && passos.iter().all(|p| {
            !p.pipeline.estagios.is_empty()
                && p.pipeline
                    .estagios
                    .iter()
                    .all(|e| e.argv.first().is_some_and(|nome| eh_builtin(nome.as_str())))
        })
}

async fn executar_cadeia_builtins(
    passos: &[PassoCadeia],
    cwd: &Path,
    politica: &PoliticaShell,
    cache_web: &CacheWeb,
    metricas: &MetricasShell,
    inicio: Instant,
) -> Result<ResultadoInterno, String> {
    let mut stdout_total = String::new();
    let mut stderr_total = String::new();
    let mut ultimo_codigo = 0i32;

    for passo in passos {
        match passo.op_anterior {
            OperadorCadeia::E if ultimo_codigo != 0 => continue,
            OperadorCadeia::Ou if ultimo_codigo == 0 => continue,
            _ => {}
        }

        let mut pipe_in = String::new();
        let mut cod_pipe = 0i32;
        for estagio in &passo.pipeline.estagios {
            let Some(nome) = estagio.argv.first() else {
                continue;
            };
            let args = &estagio.argv[1..];
            let res =
                executar_builtin(nome, args, &pipe_in, cwd, politica, cache_web, metricas).await;
            cod_pipe = res.codigo;
            if estagio.mesclar_stderr && !res.stderr.is_empty() {
                pipe_in = format!("{}{}", res.stdout, res.stderr);
            } else {
                if !res.stderr.is_empty() {
                    stderr_total.push_str(&res.stderr);
                }
                pipe_in = res.stdout;
            }
            if let Some((ref arq, append)) = estagio.redir_saida {
                let destino = resolver_caminho(politica, cwd, arq, ModoAcesso::Escrita)?;
                gravar(politica, &destino, pipe_in.as_bytes(), append)?;
                pipe_in.clear();
            }
        }
        stdout_total.push_str(&pipe_in);
        ultimo_codigo = cod_pipe;
    }

    Ok(ResultadoInterno {
        stdout: stdout_total,
        stderr: stderr_total,
        codigo: ultimo_codigo,
        pipe_orfao_cortado: false,
        duracao_ms: inicio.elapsed().as_millis() as u64,
    })
}

/// Executa o comando no executor confinado com **fechamento de pipe órfão após o dreno
/// (150 ms)** assim que o processo principal termina, e encerra a árvore do comando pelo grupo
/// (no tempo esgotado e no fim), para nenhum neto ficar rodando solto.
async fn executar_externo_com_dreno(
    cmd: &str,
    cwd: &Path,
    politica: &PoliticaShell,
    timeout: Duration,
    vars_extras: &HashMap<String, String>,
    metricas: &MetricasShell,
) -> Result<ResultadoInterno, String> {
    let inicio = Instant::now();
    let dreno_orfao = Duration::from_millis(politica.dreno_pipe_orfao_ms);
    let lancador = politica
        .lancador
        .as_ref()
        .ok_or_else(|| MSG_EXTERNO_FECHADO.to_owned())?;
    let raiz = politica
        .raiz_padrao()
        .ok_or_else(|| "Nenhuma pasta permitida configurada na política.".to_owned())?
        .to_path_buf();
    // `$FILE_<id>` do lote: o comando só pode ler esses arquivos (na pasta privada do lote).
    let leituras_extra: Vec<PathBuf> = vars_extras
        .iter()
        .filter(|(k, _)| k.starts_with("FILE_"))
        .map(|(_, v)| PathBuf::from(v))
        .filter(|p| p.starts_with(&politica.pasta_spill))
        .collect();
    let tmp = criar_tmp_execucao(politica)?;
    let pedido = PedidoConfinado {
        raiz,
        cwd: cwd.to_path_buf(),
        escrita: politica.permitir_escrita,
        leituras_extra,
        tmp: tmp.clone(),
        cpu_s: Some(timeout.as_secs().saturating_add(1)),
        cmd: cmd.to_owned(),
    };
    let mut comando = montar_comando(lancador, &pedido, vars_extras);
    comando
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let res = rodar_filho(comando, timeout, dreno_orfao, metricas, inicio).await;
    if let Some(t) = tmp {
        let _ = std::fs::remove_dir_all(t);
    }
    res
}

async fn rodar_filho(
    mut comando: tokio::process::Command,
    timeout: Duration,
    dreno_orfao: Duration,
    metricas: &MetricasShell,
    inicio: Instant,
) -> Result<ResultadoInterno, String> {
    let mut filho = comando
        .spawn()
        .map_err(|e| format!("Falha ao iniciar comando externo: {e}"))?;
    let pid = filho.id();

    let stdout_pipe = filho.stdout.take();
    let stderr_pipe = filho.stderr.take();

    // O leitor guarda o que leu num acumulador compartilhado: se o dreno estourar (neto
    // segurando o pipe), o que o comando já escreveu não se perde junto com o leitor.
    let acum_out = Acumulado::default();
    let acum_err = Acumulado::default();
    let mut h_out = tokio::spawn(ler_stream_limitado(stdout_pipe, Arc::clone(&acum_out)));
    let mut h_err = tokio::spawn(ler_stream_limitado(stderr_pipe, Arc::clone(&acum_err)));

    let status = match tokio::time::timeout(timeout, filho.wait()).await {
        Ok(Ok(st)) => st,
        Ok(Err(e)) => {
            matar_arvore(pid);
            h_out.abort();
            h_err.abort();
            return Err(format!("Erro aguardando processo: {e}"));
        }
        Err(_) => {
            matar_arvore(pid);
            let _ = filho.kill().await;
            let _ = filho.wait().await;
            h_out.abort();
            h_err.abort();
            metricas.registrar_externo(false);
            return Err(format!(
                "Tempo esgotado após {} ms ao executar comando.",
                timeout.as_millis()
            ));
        }
    };

    // Processo principal já terminou! Dá apenas `dreno_orfao` (150 ms) para os leitores
    // de stdout/stderr receberem EOF; se um neto órfão segurou o pipe, abortamos o leitor.
    // Em qualquer caso fica o que o leitor já tinha lido até ali.
    let mut pipe_orfao_cortado = false;
    if tokio::time::timeout(dreno_orfao, &mut h_out).await.is_err() {
        pipe_orfao_cortado = true;
        h_out.abort();
    }
    if tokio::time::timeout(dreno_orfao, &mut h_err).await.is_err() {
        pipe_orfao_cortado = true;
        h_err.abort();
    }
    let out_bytes = tomar_acumulado(&acum_out);
    let err_bytes = tomar_acumulado(&acum_err);
    // Neto que ficou em segundo plano não sobrevive ao comando.
    matar_arvore(pid);

    metricas.registrar_externo(pipe_orfao_cortado);

    Ok(ResultadoInterno {
        stdout: String::from_utf8_lossy(&out_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&err_bytes).into_owned(),
        codigo: status.code().unwrap_or(-1),
        pipe_orfao_cortado,
        duracao_ms: inicio.elapsed().as_millis() as u64,
    })
}

/// Bytes já lidos de um pipe do comando, visíveis mesmo se o leitor for abortado no dreno.
type Acumulado = Arc<std::sync::Mutex<Vec<u8>>>;

/// Tira os bytes do acumulador (um mutex envenenado não apaga o que já foi lido).
fn tomar_acumulado(acum: &Acumulado) -> Vec<u8> {
    let mut guarda = acum
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    std::mem::take(&mut *guarda)
}

async fn ler_stream_limitado<R: tokio::io::AsyncRead + Unpin>(opt: Option<R>, acum: Acumulado) {
    let Some(mut stream) = opt else {
        return;
    };
    let mut buf = [0u8; 8192];
    while let Ok(n) = stream.read(&mut buf).await {
        if n == 0 {
            break;
        }
        let mut out = acum
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let restante = MAX_SAIDA_INTERNA_EXTERNOS.saturating_sub(out.len());
        if restante == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n.min(restante)]);
    }
}

/// Expande `$VAR` e `${VAR}` exclusivamente a partir de `vars_extras` (ex.: `$OUT_a`, `$FILE_a`).
fn expandir_variaveis(entrada: &str, vars: &HashMap<String, String>) -> String {
    if vars.is_empty() || !entrada.contains('$') {
        return entrada.to_owned();
    }
    let mut out = String::with_capacity(entrada.len());
    let bytes = entrada.as_bytes();
    let mut i = 0usize;
    let mut em_aspas_simples = false;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            em_aspas_simples = !em_aspas_simples;
            out.push('\'');
            i += 1;
            continue;
        }
        if !em_aspas_simples && bytes[i] == b'$' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                if let Some(rel_fim) = entrada[i + 2..].find('}') {
                    let nome = &entrada[i + 2..i + 2 + rel_fim];
                    if let Some(val) = vars.get(nome) {
                        out.push_str(val);
                        i += 2 + rel_fim + 1;
                        continue;
                    }
                }
            } else {
                let mut fim = i + 1;
                while fim < bytes.len()
                    && (bytes[fim].is_ascii_alphanumeric() || bytes[fim] == b'_')
                {
                    fim += 1;
                }
                if fim > i + 1 {
                    let nome = &entrada[i + 1..fim];
                    if let Some(val) = vars.get(nome) {
                        out.push_str(val);
                        i = fim;
                        continue;
                    }
                }
            }
        }
        let Some(ch) = entrada[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Palavra(String),
    Pipe,
    And,
    Or,
    Semi,
    RedirOut,
    RedirAppend,
}

fn tokenizar(s: &str) -> Option<Vec<Token>> {
    let mut tokens = Vec::new();
    let mut atual = String::new();
    let mut tem_palavra = false;
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;

    let descarregar = |tokens: &mut Vec<Token>, atual: &mut String, tem: &mut bool| {
        if *tem {
            tokens.push(Token::Palavra(std::mem::take(atual)));
            *tem = false;
        }
    };

    while i < chars.len() {
        let c = chars[i];
        match c {
            // Sintaxe complexa de shell cai pro executor externo
            '`' | '(' | ')' => return None,
            '$' if chars.get(i + 1) == Some(&'(') => return None,
            ' ' | '\t' | '\n' => {
                descarregar(&mut tokens, &mut atual, &mut tem_palavra);
                i += 1;
            }
            '\'' => {
                tem_palavra = true;
                i += 1;
                while i < chars.len() && chars[i] != '\'' {
                    atual.push(chars[i]);
                    i += 1;
                }
                if i >= chars.len() {
                    return None;
                }
                i += 1;
            }
            '"' => {
                tem_palavra = true;
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        atual.push(chars[i + 1]);
                        i += 2;
                    } else {
                        atual.push(chars[i]);
                        i += 1;
                    }
                }
                if i >= chars.len() {
                    return None;
                }
                i += 1;
            }
            '\\' if i + 1 < chars.len() => {
                tem_palavra = true;
                atual.push(chars[i + 1]);
                i += 2;
            }
            '|' => {
                descarregar(&mut tokens, &mut atual, &mut tem_palavra);
                if chars.get(i + 1) == Some(&'|') {
                    tokens.push(Token::Or);
                    i += 2;
                } else {
                    tokens.push(Token::Pipe);
                    i += 1;
                }
            }
            '&' => {
                if chars.get(i + 1) == Some(&'&') {
                    descarregar(&mut tokens, &mut atual, &mut tem_palavra);
                    tokens.push(Token::And);
                    i += 2;
                } else {
                    // `&` de background cai pro executor externo (testa pipe órfão!)
                    return None;
                }
            }
            ';' => {
                descarregar(&mut tokens, &mut atual, &mut tem_palavra);
                tokens.push(Token::Semi);
                i += 1;
            }
            '>' => {
                // `2>&1`
                if atual == "2" && chars.get(i + 1) == Some(&'&') && chars.get(i + 2) == Some(&'1')
                {
                    atual.clear();
                    tem_palavra = false;
                    tokens.push(Token::Palavra("2>&1".to_owned()));
                    i += 3;
                } else {
                    descarregar(&mut tokens, &mut atual, &mut tem_palavra);
                    if chars.get(i + 1) == Some(&'>') {
                        tokens.push(Token::RedirAppend);
                        i += 2;
                    } else {
                        tokens.push(Token::RedirOut);
                        i += 1;
                    }
                }
            }
            '<' => return None,
            _ => {
                tem_palavra = true;
                atual.push(c);
                i += 1;
            }
        }
    }
    descarregar(&mut tokens, &mut atual, &mut tem_palavra);
    Some(tokens)
}

fn parsear_cadeia_simples(s: &str) -> Option<Vec<PassoCadeia>> {
    let tokens = tokenizar(s)?;
    if tokens.is_empty() {
        return None;
    }
    let mut passos = Vec::new();
    let mut op_atual = OperadorCadeia::Sempre;
    let mut estagios = Vec::new();
    let mut cmd = ComandoSimples {
        argv: Vec::new(),
        redir_saida: None,
        mesclar_stderr: false,
    };

    let mut i = 0usize;
    while i < tokens.len() {
        match &tokens[i] {
            Token::Palavra(w) if w == "2>&1" => {
                cmd.mesclar_stderr = true;
                i += 1;
            }
            Token::Palavra(w) => {
                cmd.argv.push(w.clone());
                i += 1;
            }
            Token::RedirOut | Token::RedirAppend => {
                let append = matches!(tokens[i], Token::RedirAppend);
                let Some(Token::Palavra(dest)) = tokens.get(i + 1) else {
                    return None;
                };
                cmd.redir_saida = Some((dest.clone(), append));
                i += 2;
            }
            Token::Pipe => {
                if cmd.argv.is_empty() {
                    return None;
                }
                estagios.push(cmd);
                cmd = ComandoSimples {
                    argv: Vec::new(),
                    redir_saida: None,
                    mesclar_stderr: false,
                };
                i += 1;
            }
            Token::And | Token::Or | Token::Semi => {
                if cmd.argv.is_empty() {
                    return None;
                }
                estagios.push(cmd);
                passos.push(PassoCadeia {
                    op_anterior: op_atual,
                    pipeline: Pipeline { estagios },
                });
                op_atual = match tokens[i] {
                    Token::And => OperadorCadeia::E,
                    Token::Or => OperadorCadeia::Ou,
                    _ => OperadorCadeia::Sempre,
                };
                estagios = Vec::new();
                cmd = ComandoSimples {
                    argv: Vec::new(),
                    redir_saida: None,
                    mesclar_stderr: false,
                };
                i += 1;
            }
        }
    }
    if !cmd.argv.is_empty() {
        estagios.push(cmd);
    }
    if !estagios.is_empty() {
        passos.push(PassoCadeia {
            op_anterior: op_atual,
            pipeline: Pipeline { estagios },
        });
    }
    Some(passos)
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Ajuste do parecer: a pasta do lote sai em qualquer caminho, inclusive no `return Err`
    /// no meio (a guarda é solta pelo `?`/`return` como no fim normal).
    #[test]
    fn pasta_do_lote_sai_mesmo_com_erro_no_meio() {
        fn com_erro(p: &std::path::Path) -> Result<(), String> {
            garantir_pasta_privada(p)?;
            let _g = ApagarPastaAoSair(p.to_path_buf());
            std::fs::write(p.join("dag-a.txt"), "x").map_err(|e| e.to_string())?;
            Err("falha no meio do lote".to_owned())
        }
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("lote-x");
        assert!(com_erro(&p).is_err());
        assert!(!p.exists(), "a pasta do lote ficou para trás");
    }

    #[tokio::test]
    async fn pipeline_builtins_roda_zero_spawn_em_memoria() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        let Some(dir) = dir else { return };
        let pol = PoliticaShell::para_raiz(dir.path().to_path_buf(), dir.path().join("estado"));
        let cache = CacheWeb::novo(dir.path().join("cache"));
        let met = MetricasShell::novo();

        let res = executar_comando(
            &pol,
            &cache,
            &met,
            &PedidoExecutar {
                cmd: "printf 'b\\na\\na\\nc\\n' | sort -u | wc -l".to_owned(),
                cwd: None,
                timeout_ms: None,
                compact: None,
                max_output_bytes: None,
            },
            &HashMap::new(),
        )
        .await;
        assert!(res.is_ok(), "{res:?}");
        let Ok(r) = res else { return };
        assert_eq!(r.codigo, 0);
        assert_eq!(r.saida.trim(), "3");
        let snap = met.snapshot();
        assert_eq!(snap.comandos_externos, 0);
        assert!(snap.builtins_sem_spawn >= 3);
    }

    fn pedido(cmd: &str) -> PedidoExecutar {
        PedidoExecutar {
            cmd: cmd.to_owned(),
            cwd: None,
            timeout_ms: Some(5_000),
            compact: None,
            max_output_bytes: None,
        }
    }

    /// Item 4: comando externo fechado por padrão; e mesmo liberado na política, sem executor
    /// confinado não roda (nunca há `/bin/sh` no processo que chama).
    #[tokio::test]
    async fn externo_fechado_por_padrao_e_sem_executor_confinado() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir")
        };
        let marca = dir.path().join("nao-deveria-existir");
        let mut pol = PoliticaShell::para_raiz(dir.path().to_path_buf(), dir.path().join("estado"));
        assert!(!pol.permitir_comandos_externos && !pol.permitir_rede && !pol.permitir_escrita);
        let cache = CacheWeb::novo(dir.path().join("cache"));
        let met = MetricasShell::novo();
        let cmd = format!("touch {}", marca.display());

        let r = executar_comando(&pol, &cache, &met, &pedido(&cmd), &HashMap::new()).await;
        assert!(r.as_ref().is_err_and(|e| e.contains("bloqueado")), "{r:?}");

        pol.permitir_comandos_externos = true;
        pol.permitir_escrita = true;
        assert!(pol.lancador.is_none());
        let r = executar_comando(&pol, &cache, &met, &pedido(&cmd), &HashMap::new()).await;
        assert!(r.as_ref().is_err_and(|e| e.contains("bloqueado")), "{r:?}");
        assert!(!marca.exists());
        assert_eq!(met.snapshot().comandos_externos, 0);
    }

    /// Item 5 (parte dos built-ins): `>` com a escrita fechada não grava nada.
    #[tokio::test]
    async fn redirecionamento_respeita_escrita_fechada() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir")
        };
        let pol = PoliticaShell::para_raiz(dir.path().to_path_buf(), dir.path().join("estado"));
        let cache = CacheWeb::novo(dir.path().join("cache"));
        let met = MetricasShell::novo();
        let r = executar_comando(
            &pol,
            &cache,
            &met,
            &pedido("echo x > novo.txt"),
            &HashMap::new(),
        )
        .await;
        assert!(r.is_err(), "{r:?}");
        assert!(!dir.path().join("novo.txt").exists());
    }

    /// A saída de um job (`$OUT_<id>`) entra como palavra, nunca como operador: `>`, `|` e
    /// `;` vindos dela não redirecionam nem encadeiam.
    #[tokio::test]
    async fn out_do_lote_nao_vira_operador() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir")
        };
        let mut pol = PoliticaShell::para_raiz(dir.path().to_path_buf(), dir.path().join("estado"));
        pol.permitir_escrita = true;
        let cache = CacheWeb::novo(dir.path().join("cache"));
        let met = MetricasShell::novo();
        let mut vars = HashMap::new();
        vars.insert("OUT_a".to_owned(), "oi > pego.txt ; false".to_owned());
        let r = executar_comando(&pol, &cache, &met, &pedido("echo $OUT_a"), &vars).await;
        let Ok(r) = r else { panic!("{r:?}") };
        assert_eq!(r.codigo, 0);
        assert!(r.saida.contains("oi > pego.txt ; false"), "{}", r.saida);
        assert!(!dir.path().join("pego.txt").exists());
    }

    #[tokio::test]
    async fn run_batch_dag_propaga_out_e_bloqueia_ciclo() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        let Some(dir) = dir else { return };
        let pol = Arc::new(PoliticaShell::para_raiz(
            dir.path().to_path_buf(),
            dir.path().join("estado"),
        ));
        let cache = Arc::new(CacheWeb::novo(dir.path().join("cache")));
        let met = Arc::new(MetricasShell::novo());

        // DAG válido com $OUT_passo1
        let res = executar_lote(
            Arc::clone(&pol),
            Arc::clone(&cache),
            Arc::clone(&met),
            &PedidoLote {
                cwd: None,
                cmds: Vec::new(),
                jobs: vec![
                    JobLote {
                        id: "passo1".to_owned(),
                        cmd: "echo 42".to_owned(),
                        cwd: None,
                        after: Vec::new(),
                        after_any: Vec::new(),
                        compact: None,
                    },
                    JobLote {
                        id: "passo2".to_owned(),
                        cmd: "echo resposta=$OUT_passo1".to_owned(),
                        cwd: None,
                        after: vec!["passo1".to_owned()],
                        after_any: Vec::new(),
                        compact: None,
                    },
                ],
                timeout_ms: None,
                compact: None,
                max_output_bytes: None,
            },
        )
        .await;
        assert!(res.is_ok(), "{res:?}");
        let Ok(r) = res else { return };
        assert_eq!(r.codigo, 0);
        assert!(r.saida.contains("resposta=42"));

        // Ciclo deve ser recusado fail-closed
        let ciclo = executar_lote(
            Arc::clone(&pol),
            Arc::clone(&cache),
            Arc::clone(&met),
            &PedidoLote {
                cwd: None,
                cmds: Vec::new(),
                jobs: vec![
                    JobLote {
                        id: "a".to_owned(),
                        cmd: "echo a".to_owned(),
                        cwd: None,
                        after: vec!["b".to_owned()],
                        after_any: Vec::new(),
                        compact: None,
                    },
                    JobLote {
                        id: "b".to_owned(),
                        cmd: "echo b".to_owned(),
                        cwd: None,
                        after: vec!["a".to_owned()],
                        after_any: Vec::new(),
                        compact: None,
                    },
                ],
                timeout_ms: None,
                compact: None,
                max_output_bytes: None,
            },
        )
        .await;
        assert!(ciclo.is_err());
    }
}
