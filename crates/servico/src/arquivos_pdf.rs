//! Rasterização confinada de PDF em subprocesso descartável e cache LRU efêmero (`PS-A12`, `PS-G4`).
//!
//! - O `servico` nunca interpreta bytes de PDF dentro do processo principal: abre o arquivo via
//!   `openat2` (`PS-A3`), valida `%PDF-` nos primeiros 1024 bytes e o teto de 200 MiB, e envia os
//!   bytes pelo `stdin` de um subprocesso descartável (`servico pdf-raster-worker`).
//! - O subprocesso aplica Landlock (ABI v4: sem escrita, sem `execve`, sem TCP bind/connect,
//!   leitura somente em `/usr/share/fonts` se existir), `nice 10`, `RLIMIT_AS <= 768 MiB`,
//!   `RLIMIT_CPU <= 20 s`, `RLIMIT_NOFILE = 16`, `RLIMIT_FSIZE = 0`, e só então lê o `stdin` e
//!   invoca `hayro` (100% Rust puro, `Apache-2.0 OR MIT`, zero `unsafe`).
//! - O cache LRU (`<= 256 MiB`) vive fora de qualquer área (`<pasta_dados>/cache-pdf`, modo `0700`)
//!   e só é consultado **após** autorização da pessoa na área (`PS-C1`).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::seguranca::{Vaga, Vagas};
use crate::{travar, util};

/// Teto de renders PDF simultâneos ativos por pessoa (`PS-A12`).
pub const TETO_RENDERS_PDF_PESSOA: usize = 1;
/// Teto de renders PDF simultâneos ativos no servidor (`PS-A12`).
pub const TETO_RENDERS_PDF_GLOBAL: usize = 2;
/// Fila máxima de espera (incluindo o render ativo) por pessoa antes de recusar com `429`.
const TETO_FILA_PDF_PESSOA: usize = 8;
/// Fila máxima global de espera (incluindo os ativos) antes de recusar com `429`.
const TETO_FILA_PDF_GLOBAL: usize = 24;
/// Tempo máximo aguardando vez na fila de rasterização antes de devolver `429`.
const TIMEOUT_FILA_PDF: Duration = Duration::from_secs(15);

/// Controlador de concorrência de rasterização PDF (`PS-A12`):
/// garante estritamente no máximo `1` processo `pdf-raster-worker` ativo por pessoa e `<= 2`
/// globais, serializando pedidos paralelos de múltiplas páginas do navegador numa fila limitada
/// (`<= 8`/pessoa, `<= 24` global, espera `<= 15 s`; excesso devolve `429`).
pub struct FilaRendersPdf {
    espera: Arc<Vagas>,
    global: Arc<Semaphore>,
    por_pessoa: Mutex<HashMap<String, Arc<Semaphore>>>,
}

impl Default for FilaRendersPdf {
    fn default() -> Self {
        Self {
            espera: Arc::default(),
            global: Arc::new(Semaphore::new(TETO_RENDERS_PDF_GLOBAL)),
            por_pessoa: Mutex::new(HashMap::new()),
        }
    }
}

/// Permissão ativa de execução de um subprocesso `pdf-raster-worker`.
pub struct VagaRenderPdf {
    _fila_p: Vaga,
    _fila_g: Vaga,
    _exec_p: OwnedSemaphorePermit,
    _exec_g: OwnedSemaphorePermit,
}

impl FilaRendersPdf {
    pub async fn adquirir(&self, pessoa: &str) -> Result<VagaRenderPdf, &'static str> {
        let chave_p = format!("p:{pessoa}");
        let fila_p = self
            .espera
            .pegar(&chave_p, TETO_FILA_PDF_PESSOA)
            .ok_or("Muitas páginas de PDF em fila para esta conta.")?;
        let fila_g = self
            .espera
            .pegar("__global__", TETO_FILA_PDF_GLOBAL)
            .ok_or("Fila global de rasterização de PDF lotada.")?;

        let sem_p = {
            let mut mapa = travar(&self.por_pessoa);
            if mapa.len() > 256 {
                mapa.retain(|_, s| {
                    Arc::strong_count(s) > 1 || s.available_permits() < TETO_RENDERS_PDF_PESSOA
                });
            }
            mapa.entry(pessoa.to_owned())
                .or_insert_with(|| Arc::new(Semaphore::new(TETO_RENDERS_PDF_PESSOA)))
                .clone()
        };

        let prazo = tokio::time::Instant::now() + TIMEOUT_FILA_PDF;
        let exec_p = tokio::time::timeout_at(prazo, sem_p.acquire_owned())
            .await
            .map_err(|_| "Tempo de espera para rasterizar PDF esgotado.")?
            .map_err(|_| "Fila de rasterização de PDF indisponível.")?;
        let exec_g = tokio::time::timeout_at(prazo, self.global.clone().acquire_owned())
            .await
            .map_err(|_| "Limite simultâneo de rasterização de PDF atingido.")?
            .map_err(|_| "Fila global de rasterização de PDF indisponível.")?;

        Ok(VagaRenderPdf {
            _fila_p: fila_p,
            _fila_g: fila_g,
            _exec_p: exec_p,
            _exec_g: exec_g,
        })
    }
}

/// Teto de tamanho do PDF de entrada (200 MiB, `PS-A12`).
pub const MAX_PDF_BYTES: u64 = 200 * 1024 * 1024;
/// Teto de páginas aceitas por PDF (`PS-A12`).
pub const MAX_PDF_PAGINAS: usize = 2_000;
/// Teto de megapixels por página rasterizada (`<= 16 MP`, `PS-A12`).
pub const MAX_PDF_PIXELS: f64 = 16_000_000.0;
/// Teto de dimensão linear (u16 de `hayro` + proteção contra páginas degeneradas).
pub const MAX_PDF_LADO_PX: f64 = 16_384.0;
/// Timeout de parede por chamada ao subprocesso (`20 s`, `PS-A12`).
pub const TIMEOUT_WORKER_PDF: Duration = Duration::from_secs(20);
/// Teto de memória virtual do subprocesso (`768 MiB`, `PS-A12`).
pub const RLIMIT_AS_PDF: u64 = 768 * 1024 * 1024;
/// Teto de CPU do subprocesso (`20 s`, `PS-A12`).
pub const RLIMIT_CPU_PDF: u64 = 20;
/// Teto de descritores de arquivo do subprocesso (`16`, `PS-A12`).
pub const RLIMIT_NOFILE_PDF: u64 = 16;
/// Teto de saída PNG do subprocesso (`32 MiB`).
pub const MAX_SAIDA_PNG_BYTES: usize = 32 * 1024 * 1024;
/// Teto do cache LRU em disco (`256 MiB`, `PS-A12`).
pub const MAX_CACHE_PDF_BYTES: u64 = 256 * 1024 * 1024;
/// Mensagem genérica obrigatória ao cliente (`PS-A12`): nunca vazar detalhe do parser.
pub const ERRO_GENERICO_PDF: &str = "Não deu pra mostrar. Baixar?";

// ------------------------------------------------------------ cache LRU 0700

#[derive(Debug, Clone)]
struct EntradaCache {
    tamanho: u64,
    ordem: u64,
}

#[derive(Default)]
struct IndiceCache {
    inicializado: bool,
    total_bytes: u64,
    seq: u64,
    entradas: HashMap<String, EntradaCache>,
}

/// Cache LRU efêmero em `<pasta_dados>/cache-pdf` (`0700`, fora de qualquer área, `<= 256 MiB`).
pub struct CachePdf {
    pasta: PathBuf,
    teto_bytes: u64,
    indice: Mutex<IndiceCache>,
}

impl CachePdf {
    pub fn novo(pasta: PathBuf) -> Self {
        Self::com_teto(pasta, MAX_CACHE_PDF_BYTES)
    }

    pub fn com_teto(pasta: PathBuf, teto_bytes: u64) -> Self {
        Self {
            pasta,
            teto_bytes,
            indice: Mutex::new(IndiceCache::default()),
        }
    }

    fn garantir_pasta_privada(&self) -> Result<(), String> {
        crate::banco::pasta_privada(&self.pasta)
    }

    fn garantir_indice(&self, idx: &mut IndiceCache) {
        if idx.inicializado {
            return;
        }
        idx.inicializado = true;
        let Ok(leitura) = fs::read_dir(&self.pasta) else {
            return;
        };
        for ent in leitura.flatten() {
            let nome = ent.file_name().to_string_lossy().into_owned();
            if !chave_cache_valida(&nome) {
                let _ = fs::remove_file(ent.path());
                continue;
            }
            if let Ok(meta) = ent.metadata()
                && meta.is_file()
            {
                let tam = meta.len();
                idx.seq = idx.seq.saturating_add(1);
                idx.total_bytes = idx.total_bytes.saturating_add(tam);
                idx.entradas.insert(
                    nome,
                    EntradaCache {
                        tamanho: tam,
                        ordem: idx.seq,
                    },
                );
            }
        }
        self.evictar_locked(idx);
    }

    fn evictar_locked(&self, idx: &mut IndiceCache) {
        while idx.total_bytes > self.teto_bytes && !idx.entradas.is_empty() {
            let Some(mais_antiga) = idx
                .entradas
                .iter()
                .min_by_key(|(_, e)| e.ordem)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(rem) = idx.entradas.remove(&mais_antiga) {
                idx.total_bytes = idx.total_bytes.saturating_sub(rem.tamanho);
                let _ = fs::remove_file(self.pasta.join(&mais_antiga));
            }
        }
    }

    pub fn obter(&self, chave: &str) -> Option<Vec<u8>> {
        if !chave_cache_valida(chave) {
            return None;
        }
        let caminho = self.pasta.join(chave);
        let dados = fs::read(&caminho).ok()?;
        let mut idx = travar(&self.indice);
        self.garantir_indice(&mut idx);
        idx.seq = idx.seq.saturating_add(1);
        let ordem = idx.seq;
        let tam = dados.len() as u64;
        if let Some(ent) = idx.entradas.get_mut(chave) {
            ent.ordem = ordem;
        } else {
            idx.total_bytes = idx.total_bytes.saturating_add(tam);
            idx.entradas.insert(
                chave.to_owned(),
                EntradaCache {
                    tamanho: tam,
                    ordem,
                },
            );
            self.evictar_locked(&mut idx);
        }
        Some(dados)
    }

    pub fn gravar(&self, chave: &str, dados: &[u8]) {
        if !chave_cache_valida(chave) || dados.len() as u64 > self.teto_bytes {
            return;
        }
        if self.garantir_pasta_privada().is_err() {
            return;
        }
        let tmp_nome = match util::aleatorio::<8>() {
            Ok(b) => format!(".tmp-{}", util::b64(&b)),
            Err(_) => return,
        };
        let tmp_path = self.pasta.join(&tmp_nome);
        let final_path = self.pasta.join(chave);
        if gravar_arquivo_0600(&tmp_path, dados).is_err() {
            let _ = fs::remove_file(&tmp_path);
            return;
        }
        if fs::rename(&tmp_path, &final_path).is_err() {
            let _ = fs::remove_file(&tmp_path);
            return;
        }
        let mut idx = travar(&self.indice);
        self.garantir_indice(&mut idx);
        if let Some(antiga) = idx.entradas.remove(chave) {
            idx.total_bytes = idx.total_bytes.saturating_sub(antiga.tamanho);
        }
        let tam = dados.len() as u64;
        idx.seq = idx.seq.saturating_add(1);
        let ordem = idx.seq;
        idx.total_bytes = idx.total_bytes.saturating_add(tam);
        idx.entradas.insert(
            chave.to_owned(),
            EntradaCache {
                tamanho: tam,
                ordem,
            },
        );
        self.evictar_locked(&mut idx);
    }

    pub fn pasta(&self) -> &Path {
        &self.pasta
    }
}

fn chave_cache_valida(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 96
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
        && !k.starts_with('.')
}

fn gravar_arquivo_0600(caminho: &Path, dados: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(caminho)?;
        f.write_all(dados)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(caminho, dados)
    }
}

pub fn chave_cache_meta(etag: &str) -> String {
    let h = util::sha256_hex(format!("meta|{etag}").as_bytes());
    format!("m-{}.json", &h[..40])
}

pub fn chave_cache_pagina(etag: &str, pagina: usize, escala_str: &str) -> String {
    let h = util::sha256_hex(format!("pag|{etag}|{pagina}|{escala_str}").as_bytes());
    format!("p-{}.png", &h[..40])
}

// ------------------------------------------------------------ spawn do worker (lado servidor)

/// Localiza o binário `servico` que implementa o subcomando `pdf-raster-worker`.
/// Em produção usa `current_exe()`; dentro de `cargo test` (`.../deps/<teste>`), resolve `../servico`.
pub fn localizar_binario_worker() -> Result<PathBuf, String> {
    let atual = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let em_deps = atual
        .parent()
        .and_then(|p| p.file_name())
        .is_some_and(|n| n == "deps");
    if em_deps && let Some(alvo_dir) = atual.parent().and_then(|p| p.parent()) {
        let candidato = alvo_dir.join("servico");
        if candidato.is_file() {
            return Ok(candidato);
        }
    }
    Ok(atual)
}

async fn executar_worker_com_arquivo(
    args: &[&str],
    arquivo: File,
    tamanho_esperado: u64,
    limite_saida: usize,
) -> Result<Vec<u8>, String> {
    executar_worker_confinado(
        "pdf-raster-worker",
        args,
        arquivo,
        tamanho_esperado,
        MAX_PDF_BYTES,
        limite_saida,
        TIMEOUT_WORKER_PDF,
    )
    .await
}

/// Roda um subcomando-worker do próprio binário (`pdf-raster-worker`, `img-mini-worker`) como
/// subprocesso descartável: ambiente limpo, o arquivo entra pelo `stdin` em blocos de 64 KiB
/// (`pread` no `fd` já aberto), a saída vem pelo `stdout` com teto, e o processo morre no prazo.
pub(crate) async fn executar_worker_confinado(
    sub: &'static str,
    args: &[&str],
    arquivo: File,
    tamanho_esperado: u64,
    teto_entrada: u64,
    limite_saida: usize,
    prazo: Duration,
) -> Result<Vec<u8>, String> {
    if tamanho_esperado > teto_entrada {
        return Err(format!(
            "entrada do {sub} excede o teto de {teto_entrada} bytes"
        ));
    }
    let bin = localizar_binario_worker()?;
    let mut cmd = Command::new(bin);
    cmd.arg(sub)
        .args(args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut filho = cmd
        .spawn()
        .map_err(|e| format!("falha ao iniciar {sub}: {e}"))?;

    let mut stdin_filho = filho
        .stdin
        .take()
        .ok_or_else(|| format!("{sub} sem stdin"))?;
    let mut stdout_filho = filho
        .stdout
        .take()
        .ok_or_else(|| format!("{sub} sem stdout"))?;
    let mut stderr_filho = filho
        .stderr
        .take()
        .ok_or_else(|| format!("{sub} sem stderr"))?;

    let fluxo = async move {
        // Alimenta o stdin do filho em blocos de 64 KiB via pread no mesmo fd aberto (PS-A3/PS-A12).
        let envio = async move {
            let arq = std::sync::Arc::new(arquivo);
            let mut off: u64 = 0;
            while off < tamanho_esperado {
                let falta = (tamanho_esperado - off).min(65_536) as usize;
                let arq_c = arq.clone();
                let chunk = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<u8>> {
                    let mut buf = vec![0u8; falta];
                    #[cfg(unix)]
                    let n =
                        rustix::io::pread(&*arq_c, &mut buf, off).map_err(std::io::Error::from)?;
                    #[cfg(not(unix))]
                    let n = {
                        let _ = &arq_c;
                        0usize
                    };
                    buf.truncate(n);
                    Ok(buf)
                })
                .await
                .map_err(|e| format!("tarefa de leitura pdf: {e}"))?
                .map_err(|e| format!("leitura pdf: {e}"))?;
                if chunk.is_empty() {
                    break;
                }
                off = off.saturating_add(chunk.len() as u64);
                if stdin_filho.write_all(&chunk).await.is_err() {
                    // Filho encerrou cedo (ex.: PDF inválido ou limite de páginas).
                    break;
                }
            }
            let _ = stdin_filho.shutdown().await;
            Ok::<(), String>(())
        };

        let leitura_out = async move {
            let mut out = Vec::new();
            let mut buf = [0u8; 16_384];
            loop {
                let n = stdout_filho
                    .read(&mut buf)
                    .await
                    .map_err(|e| format!("ler stdout worker: {e}"))?;
                if n == 0 {
                    break;
                }
                if out.len().saturating_add(n) > limite_saida {
                    return Err(format!("saída do {sub} excedeu limite"));
                }
                out.extend_from_slice(&buf[..n]);
            }
            Ok::<Vec<u8>, String>(out)
        };

        let leitura_err = async move {
            let mut err_buf = Vec::new();
            let mut buf = [0u8; 2048];
            loop {
                match stderr_filho.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let espaco = 4096usize.saturating_sub(err_buf.len());
                        if espaco == 0 {
                            break;
                        }
                        err_buf.extend_from_slice(&buf[..n.min(espaco)]);
                    }
                }
            }
            String::from_utf8_lossy(&err_buf).into_owned()
        };

        let (r_env, r_out, err_txt) = tokio::join!(envio, leitura_out, leitura_err);
        let status = filho
            .wait()
            .await
            .map_err(|e| format!("aguardar {sub}: {e}"))?;
        r_env?;
        let out = r_out?;
        if !status.success() {
            return Err(format!("{sub} saiu com {status}: {}", err_txt.trim()));
        }
        Ok(out)
    };

    match tokio::time::timeout(prazo, fluxo).await {
        Ok(r) => r,
        Err(_) => Err(format!("{sub} excedeu o prazo de {} s", prazo.as_secs())),
    }
}

pub async fn obter_meta_pdf(arquivo: File, tamanho: u64) -> Result<usize, String> {
    let out = executar_worker_com_arquivo(&["meta"], arquivo, tamanho, 64 * 1024).await?;
    let v: serde_json::Value =
        serde_json::from_slice(&out).map_err(|e| format!("meta pdf inválido: {e}"))?;
    let paginas = v["paginas"]
        .as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| "meta pdf sem paginas".to_owned())?;
    if paginas == 0 || paginas > MAX_PDF_PAGINAS {
        return Err(format!("pdf com {paginas} páginas fora do limite"));
    }
    Ok(paginas)
}

pub async fn rasterizar_pagina_pdf(
    arquivo: File,
    tamanho: u64,
    pagina: usize,
    escala_str: &str,
) -> Result<Vec<u8>, String> {
    let pag_str = pagina.to_string();
    let png = executar_worker_com_arquivo(
        &["pagina", &pag_str, escala_str],
        arquivo,
        tamanho,
        MAX_SAIDA_PNG_BYTES,
    )
    .await?;
    if png.len() < 8 || &png[..8] != b"\x89PNG\r\n\x1a\n" {
        return Err("saída do worker não é PNG válido".to_owned());
    }
    Ok(png)
}

// ------------------------------------------------------------ subprocesso worker (lado filho)

/// Aplica confinamento do kernel no subprocesso rasterizador (`PS-A12`):
/// - `nice 10`
/// - Landlock ABI v4 (sem escrita, sem `execve`, sem TCP bind/connect; leitura só `/usr/share/fonts` se existir)
/// - `RLIMIT_AS <= 768 MiB`, `RLIMIT_CPU <= 20 s`, `RLIMIT_NOFILE = 16`, `RLIMIT_FSIZE = 0`.
pub fn aplicar_confinamento_pdf() -> Result<bool, String> {
    aplicar_confinamento_worker(RLIMIT_AS_PDF, RLIMIT_CPU_PDF, true)
}

/// O mesmo confinamento do kernel para qualquer worker que interpreta bytes de terceiro
/// (`pdf-raster-worker`, `img-mini-worker`), com os tetos de memória e CPU de cada um:
/// `nice 10`, Landlock ABI v4 (sem escrita, sem `execve`, sem TCP bind/connect; leitura só de
/// `/usr/share/fonts` quando `com_fontes`), `RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_NOFILE = 16` e
/// `RLIMIT_FSIZE = 0`. Falha se o Landlock não ficar totalmente aplicado.
pub(crate) fn aplicar_confinamento_worker(
    rlimit_as: u64,
    rlimit_cpu: u64,
    com_fontes: bool,
) -> Result<bool, String> {
    #[cfg(target_os = "linux")]
    {
        use landlock::{
            ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, Ruleset, RulesetAttr,
            RulesetCreatedAttr, RulesetStatus, path_beneath_rules,
        };
        use rustix::process::{Resource, Rlimit, setpriority_process, setrlimit};

        // Prioridade reduzida (`nice 10`).
        let _ = setpriority_process(None, 10);

        // Landlock ABI v4: bloqueia todo acesso de escrita/execução/leitura (exceto fontes RO sem exec)
        // e todo TCP bind/connect.
        let abi = ABI::V4;
        let acesso_fs_todos = AccessFs::from_all(abi);
        let acesso_net_todos = AccessNet::from_all(abi);
        let acesso_fontes_ro = AccessFs::ReadFile | AccessFs::ReadDir;

        let mut ruleset = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(acesso_fs_todos)
            .map_err(|e| format!("landlock handle_access fs: {e}"))?
            .handle_access(acesso_net_todos)
            .map_err(|e| format!("landlock handle_access net: {e}"))?
            .create()
            .map_err(|e| format!("landlock create: {e}"))?;

        if com_fontes && Path::new("/usr/share/fonts").is_dir() {
            ruleset = ruleset
                .add_rules(path_beneath_rules(&["/usr/share/fonts"], acesso_fontes_ro))
                .map_err(|e| format!("landlock add_rules fonts: {e}"))?;
        }

        let status = ruleset
            .restrict_self()
            .map_err(|e| format!("landlock restrict_self: {e}"))?;

        let totalmente_aplicado =
            status.ruleset == RulesetStatus::FullyEnforced && status.no_new_privs;
        if !totalmente_aplicado {
            return Err(format!(
                "landlock não totalmente aplicado: {:?} (no_new_privs={})",
                status.ruleset, status.no_new_privs
            ));
        }

        // Limites de recursos do kernel (`PS-A12`) aplicados antes de ler o PDF.
        setrlimit(
            Resource::Fsize,
            Rlimit {
                current: Some(0),
                maximum: Some(0),
            },
        )
        .map_err(|e| format!("RLIMIT_FSIZE: {e}"))?;
        setrlimit(
            Resource::Cpu,
            Rlimit {
                current: Some(rlimit_cpu),
                maximum: Some(rlimit_cpu),
            },
        )
        .map_err(|e| format!("RLIMIT_CPU: {e}"))?;
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(RLIMIT_NOFILE_PDF),
                maximum: Some(RLIMIT_NOFILE_PDF),
            },
        )
        .map_err(|e| format!("RLIMIT_NOFILE: {e}"))?;
        setrlimit(
            Resource::As,
            Rlimit {
                current: Some(rlimit_as),
                maximum: Some(rlimit_as),
            },
        )
        .map_err(|e| format!("RLIMIT_AS: {e}"))?;

        Ok(true)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (rlimit_as, rlimit_cpu, com_fontes);
        Err("confinamento Landlock requer Linux".to_owned())
    }
}

fn ler_stdin_limitado(limite: usize) -> Result<Vec<u8>, String> {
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
        if dados.len().saturating_add(n) > limite {
            return Err("PDF excede limite de tamanho".to_owned());
        }
        dados.extend_from_slice(&buf[..n]);
    }
    if dados.is_empty() {
        return Err("PDF vazio".to_owned());
    }
    Ok(dados)
}

fn validar_escala(s: &str) -> Result<f32, String> {
    match s {
        "1" | "1.0" => Ok(1.0),
        "1.5" => Ok(1.5),
        "2" | "2.0" => Ok(2.0),
        _ => Err("escala inválida (permitidas: 1, 1.5, 2)".to_owned()),
    }
}

/// Ponto de entrada do subcomando `servico pdf-raster-worker`.
///
/// Modos:
/// - `meta`: lê PDF no stdin e devolve `{"paginas": N}` no stdout.
/// - `pagina <n> <escala>`: lê PDF no stdin e devolve PNG no stdout.
/// - `provar-confinamento [porta_tcp]`: aplica exatamente o mesmo confinamento Landlock+rlimits
///   e devolve JSON comprovando bloqueio de `/etc/hostname` e conexão TCP (`PS-G4`).
pub fn pdf_worker_main(args: &[String]) -> ExitCode {
    match executar_worker_cli(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pdf-raster-worker: {e}");
            ExitCode::FAILURE
        }
    }
}

fn executar_worker_cli(args: &[String]) -> Result<(), String> {
    let modo = args
        .first()
        .map(String::as_str)
        .ok_or_else(|| "modo ausente".to_owned())?;

    // Aplica o confinamento ANTES de tocar stdin ou parsear qualquer dado não confiável.
    let landlock_ok = aplicar_confinamento_pdf()?;

    match modo {
        "provar-confinamento" => {
            let porta: u16 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(1);
            let leu_hostname = fs::read("/etc/hostname").is_ok();
            let escreveu_tmp = fs::write("/tmp/nucleo-landlock-probe", b"x").is_ok();
            let conectou_tcp = std::net::TcpStream::connect_timeout(
                &([127, 0, 0, 1], porta).into(),
                Duration::from_secs(2),
            )
            .is_ok();
            let abriu_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).is_ok();
            let resp = serde_json::json!({
                "landlock_ativo": landlock_ok,
                "leu_hostname": leu_hostname,
                "escreveu_tmp": escreveu_tmp,
                "conectou_tcp": conectou_tcp,
                "abriu_listener": abriu_listener,
            });
            println!("{resp}");
            Ok(())
        }
        "meta" => {
            let dados = ler_stdin_limitado(MAX_PDF_BYTES as usize)?;
            if !dados[..dados.len().min(1024)]
                .windows(5)
                .any(|w| w == b"%PDF-")
            {
                return Err("assinatura %PDF- ausente".to_owned());
            }
            let resultado = std::panic::catch_unwind(move || {
                let pdf = hayro::hayro_syntax::Pdf::new(dados)
                    .map_err(|_| "falha ao interpretar PDF".to_owned())?;
                let paginas = pdf.pages().len();
                if paginas == 0 || paginas > MAX_PDF_PAGINAS {
                    return Err(format!("contagem de páginas fora da faixa: {paginas}"));
                }
                Ok::<usize, String>(paginas)
            })
            .map_err(|_| "parser PDF interrompido".to_owned())??;

            println!("{}", serde_json::json!({ "paginas": resultado }));
            Ok(())
        }
        "pagina" => {
            let n: usize = args
                .get(1)
                .and_then(|s| s.parse().ok())
                .filter(|n| (1..=MAX_PDF_PAGINAS).contains(n))
                .ok_or_else(|| "número de página inválido".to_owned())?;
            let escala = args
                .get(2)
                .ok_or_else(|| "escala ausente".to_owned())
                .and_then(|s| validar_escala(s))?;

            let dados = ler_stdin_limitado(MAX_PDF_BYTES as usize)?;
            if !dados[..dados.len().min(1024)]
                .windows(5)
                .any(|w| w == b"%PDF-")
            {
                return Err("assinatura %PDF- ausente".to_owned());
            }

            let png = std::panic::catch_unwind(move || -> Result<Vec<u8>, String> {
                let pdf = hayro::hayro_syntax::Pdf::new(dados)
                    .map_err(|_| "falha ao interpretar PDF".to_owned())?;
                let paginas = pdf.pages();
                if paginas.is_empty() || paginas.len() > MAX_PDF_PAGINAS {
                    return Err(format!(
                        "contagem de páginas fora da faixa: {}",
                        paginas.len()
                    ));
                }
                let page = paginas
                    .get(n - 1)
                    .ok_or_else(|| "página fora da faixa".to_owned())?;

                let (w_pt, h_pt) = page.render_dimensions();
                let w_px = (w_pt as f64) * (escala as f64);
                let h_px = (h_pt as f64) * (escala as f64);
                if !w_px.is_finite()
                    || !h_px.is_finite()
                    || w_px < 1.0
                    || h_px < 1.0
                    || w_px > MAX_PDF_LADO_PX
                    || h_px > MAX_PDF_LADO_PX
                    || (w_px * h_px) > MAX_PDF_PIXELS
                {
                    return Err(format!("dimensões da página excedem 16 MP: {w_px}x{h_px}"));
                }

                let cache = hayro::RenderCache::new();
                let interpreter_settings = hayro::hayro_interpret::InterpreterSettings::default();
                let render_settings = hayro::RenderSettings::default();
                let pixmap_settings = hayro::PixmapSettings {
                    x_scale: escala,
                    y_scale: escala,
                    bg_color: hayro::vello_cpu::color::palette::css::WHITE,
                };
                let pixmap = hayro::render(
                    page,
                    &cache,
                    &interpreter_settings,
                    &render_settings,
                    &pixmap_settings,
                );
                pixmap.into_png().map_err(|e| format!("codificar PNG: {e}"))
            })
            .map_err(|_| "renderizador PDF interrompido".to_owned())??;

            if png.len() > MAX_SAIDA_PNG_BYTES {
                return Err("PNG gerado excede teto".to_owned());
            }
            let mut out = std::io::stdout().lock();
            out.write_all(&png)
                .map_err(|e| format!("escrever stdout: {e}"))?;
            out.flush().map_err(|e| format!("flush stdout: {e}"))?;
            Ok(())
        }
        _ => Err(format!("modo desconhecido: {modo}")),
    }
}
