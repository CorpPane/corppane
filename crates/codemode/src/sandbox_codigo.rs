//! Executor isolado de scripts TypeScript/JavaScript para o Code Mode.
//!
//! Roda o motor QuickJS embutido (`rquickjs`, licença MIT) dentro de uma thread dedicada
//! (`spawn_blocking`) com:
//! - Memória travada via `Runtime::set_memory_limit` (padrão 32 MiB);
//! - Pilha travada via `Runtime::set_max_stack_size` (padrão 512 KiB);
//! - Interrupção determinística via `Runtime::set_interrupt_handler` (CPU JS pura ≤ 500 ms,
//!   descontando tempo parado em await de I/O no host, + prazo de relógio de parede ≤ 45 s
//!   + cancelamento imediato no drop do `Future`);
//! - Isolamento total: zero `fs`, zero `process`/`env`, zero `require`/`import`, zero `fetch`;
//! - Transpilação TypeScript → JavaScript via `oxc_parser` + `oxc_transformer` + `oxc_codegen` (MIT);
//! - Semáforo global de concorrência (`MAX_SIMULTANEOS = 3`, espera ≤ 10 s → `429`),
//!   teto de chamadas RPC (`25`), teto de paralelismo (`4`) e captura de `console.*` limitada.

use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::time::{Duration, Instant};

use nucleo_fundacao::Recusa;
use oxc_allocator::Allocator;
use oxc_codegen::Codegen;
use oxc_parser::Parser;
use oxc_semantic::SemanticBuilder;
use oxc_span::SourceType;
use oxc_transformer::{TransformOptions, Transformer};
use rquickjs::prelude::Func;
use rquickjs::promise::PromiseState;
use rquickjs::{
    CaughtError, Context, Ctx, Exception, Function, Persistent, Promise, Runtime, Value as JsValue,
};
use serde_json::{Map, Value};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;

pub const MAX_CODIGO_CHARS: usize = 24_000;
pub const MAX_PROFUNDIDADE_DELIMITADORES: usize = 128;
pub const MAX_ARGS_RPC_BYTES: usize = 128 * 1024;
pub const MAX_MEMORIA_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_PILHA_BYTES: usize = 512 * 1024;
pub const MAX_CPU_MS: u64 = 500;
pub const MAX_PRAZO_MS: u64 = 45_000;
pub const MAX_CHAMADAS_RPC: usize = 25;
pub const MAX_RPC_PARALELO: usize = 4;
pub const MAX_SIMULTANEOS: usize = 3;
pub const MAX_ESPERA_FILA_MS: u64 = 10_000;
pub const MAX_LOGS: usize = 80;
pub const MAX_LOGS_CHARS: usize = 12_000;
pub const MAX_RETORNO_BYTES: usize = 24_000;

const SEM_PASSO_ATIVO: u64 = u64::MAX;

/// Futuro assíncrono devolvido pelo despachante do host para cada chamada `__rpc`.
pub type FuturoHost<'a> = Pin<Box<dyn Future<Output = Result<Value, Recusa>> + Send + 'a>>;

/// Interface de despacho assíncrono do host para chamadas RPC disparadas pelo script JS/TS.
pub trait ChamadorHost: Send + Sync {
    /// Gancho síncrono executado na thread do sandbox antes do `spawn` da task RPC.
    /// Permite registrar contaminação externa e checar travas de taint antes de `Promise.all`
    /// escalonar múltiplas tasks concorrentes no runtime assíncrono.
    fn preparar_chamada(
        &self,
        _alvo: &str,
        _metodo: &str,
        _args: &Map<String, Value>,
    ) -> Result<(), Recusa> {
        Ok(())
    }

    fn chamar<'a>(
        &'a self,
        alvo: String,
        metodo: String,
        args: Map<String, Value>,
    ) -> FuturoHost<'a>;
}

/// Opções configuráveis do sandbox (todos os limites têm padrões seguros).
#[derive(Debug, Clone, Default)]
pub struct OpcoesSandbox {
    pub cpu_ms: Option<u64>,
    pub prazo_ms: Option<u64>,
    pub memoria_bytes: Option<usize>,
    pub pilha_bytes: Option<usize>,
    pub max_chamadas: Option<usize>,
    pub max_paralelo: Option<usize>,
    pub espera_fila_ms: Option<u64>,
    pub preludio: Option<String>,
}

/// Resultado de uma execução bem-sucedida no sandbox.
#[derive(Debug, Clone)]
pub struct ResultadoSandbox {
    pub valor: Value,
    pub logs: Vec<String>,
    pub chamadas: usize,
    pub cpu_ms: u64,
    pub duracao_ms: u64,
}

static SEMAFORO_SANDBOX: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn semaforo_global() -> &'static Arc<Semaphore> {
    SEMAFORO_SANDBOX.get_or_init(|| Arc::new(Semaphore::new(MAX_SIMULTANEOS)))
}

struct CancelarAoSoltar {
    cancelado: Arc<AtomicBool>,
    tx: mpsc::Sender<RespostaRpc>,
}

impl Drop for CancelarAoSoltar {
    fn drop(&mut self) {
        self.cancelado.store(true, Ordering::Relaxed);
        let _ = self.tx.send(RespostaRpc::Cancelado);
    }
}

/// Guarda linear O(N) pré-parse contra estouro de pilha recursiva no parser JS/TS (`oxc_parser`).
/// Conta a profundidade máxima de delimitadores `(`, `[`, `{` ignorando strings, template literals
/// (mantendo contagem dentro de interpolações `${ ... }`) e comentários `//` e `/* ... */`.
fn verificar_profundidade_delimitadores(codigo: &str, max_prof: usize) -> Result<(), Recusa> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum EstadoLex {
        Codigo,
        LinhaComentario,
        BlocoComentario,
        AspaSimples,
        AspaDupla,
        TemplateTexto,
    }

    let b = codigo.as_bytes();
    let len = b.len();
    let mut i = 0usize;
    let mut estado = EstadoLex::Codigo;
    let mut prof = 0usize;
    let mut pilha_template_chaves: Vec<usize> = Vec::new();

    while i < len {
        match estado {
            EstadoLex::LinhaComentario => {
                if b[i] == b'\n' {
                    estado = EstadoLex::Codigo;
                }
                i += 1;
            }
            EstadoLex::BlocoComentario => {
                if b[i] == b'*' && i + 1 < len && b[i + 1] == b'/' {
                    estado = EstadoLex::Codigo;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            EstadoLex::AspaSimples => {
                if b[i] == b'\\' {
                    i = (i + 2).min(len);
                } else if b[i] == b'\'' {
                    estado = EstadoLex::Codigo;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            EstadoLex::AspaDupla => {
                if b[i] == b'\\' {
                    i = (i + 2).min(len);
                } else if b[i] == b'"' {
                    estado = EstadoLex::Codigo;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            EstadoLex::TemplateTexto => {
                if b[i] == b'\\' {
                    i = (i + 2).min(len);
                } else if b[i] == b'`' {
                    estado = EstadoLex::Codigo;
                    i += 1;
                } else if b[i] == b'$' && i + 1 < len && b[i + 1] == b'{' {
                    prof += 1;
                    if prof > max_prof {
                        return Err(Recusa::entrada_invalida(format!(
                            "Erro de sintaxe TypeScript/JavaScript no script: aninhamento excessivo de delimitadores (máximo {max_prof} níveis)."
                        )));
                    }
                    pilha_template_chaves.push(prof);
                    estado = EstadoLex::Codigo;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            EstadoLex::Codigo => match b[i] {
                b'/' if i + 1 < len && b[i + 1] == b'/' => {
                    estado = EstadoLex::LinhaComentario;
                    i += 2;
                }
                b'/' if i + 1 < len && b[i + 1] == b'*' => {
                    estado = EstadoLex::BlocoComentario;
                    i += 2;
                }
                b'\'' => {
                    estado = EstadoLex::AspaSimples;
                    i += 1;
                }
                b'"' => {
                    estado = EstadoLex::AspaDupla;
                    i += 1;
                }
                b'`' => {
                    estado = EstadoLex::TemplateTexto;
                    i += 1;
                }
                b'(' | b'[' | b'{' => {
                    prof += 1;
                    if prof > max_prof {
                        return Err(Recusa::entrada_invalida(format!(
                            "Erro de sintaxe TypeScript/JavaScript no script: aninhamento excessivo de delimitadores (máximo {max_prof} níveis)."
                        )));
                    }
                    i += 1;
                }
                b'}' => {
                    if pilha_template_chaves.last().copied() == Some(prof) {
                        pilha_template_chaves.pop();
                        estado = EstadoLex::TemplateTexto;
                    }
                    prof = prof.saturating_sub(1);
                    i += 1;
                }
                b')' | b']' => {
                    prof = prof.saturating_sub(1);
                    i += 1;
                }
                _ => {
                    i += 1;
                }
            },
        }
    }
    Ok(())
}

fn cortar_chars(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in s.chars().take(max_chars) {
        out.push(ch);
    }
    out
}

/// Remove cercas markdown ```` ```ts ... ``` ```` quando o bloco inteiro está cercado.
fn retirar_cerca_markdown(cru: &str) -> &str {
    let limpo = cru.trim();
    if !limpo.starts_with("```") || !limpo.ends_with("```") || limpo.len() < 7 {
        return limpo;
    }
    let Some(pos_nl) = limpo.find('\n') else {
        return limpo;
    };
    let lang = limpo[3..pos_nl].trim();
    let lang_ok = lang.is_empty()
        || lang.eq_ignore_ascii_case("ts")
        || lang.eq_ignore_ascii_case("typescript")
        || lang.eq_ignore_ascii_case("js")
        || lang.eq_ignore_ascii_case("javascript");
    if !lang_ok {
        return limpo;
    }
    let sem_fecha = &limpo[..limpo.len() - 3];
    if !sem_fecha.ends_with('\n') {
        return limpo;
    }
    let corpo_inicio = pos_nl + 1;
    let corpo_fim = sem_fecha.len() - 1;
    if corpo_inicio > corpo_fim {
        return "";
    }
    limpo[corpo_inicio..corpo_fim].trim()
}

/// Remove tipos/interfaces/generics TypeScript usando `oxc_parser` + `oxc_semantic` + `oxc_transformer` + `oxc_codegen`.
fn transpilar_ts_para_js(envolucro_ts: &str) -> Result<String, Recusa> {
    let allocator = Allocator::default();
    let source_type = SourceType::ts();
    let parsed = Parser::new(&allocator, envolucro_ts, source_type).parse();
    if parsed.panicked || !parsed.errors.is_empty() {
        let msg = parsed
            .errors
            .first()
            .map(ToString::to_string)
            .unwrap_or_else(|| "sintaxe inválida".to_owned());
        return Err(Recusa::entrada_invalida(format!(
            "Erro de sintaxe TypeScript/JavaScript no script: {}",
            cortar_chars(&msg, 400)
        )));
    }
    let mut program = parsed.program;
    if program.body.len() != 1 {
        return Err(Recusa::entrada_invalida(
            "Erro de sintaxe TypeScript/JavaScript no script: fechamento de bloco desbalanceado.",
        ));
    }
    let semantic = SemanticBuilder::new().build(&program);
    if !semantic.errors.is_empty() {
        let msg = semantic
            .errors
            .first()
            .map(ToString::to_string)
            .unwrap_or_else(|| "erro semântico no script".to_owned());
        return Err(Recusa::entrada_invalida(format!(
            "Erro de sintaxe TypeScript/JavaScript no script: {}",
            cortar_chars(&msg, 400)
        )));
    }
    let scoping = semantic.semantic.into_scoping();
    let opts = TransformOptions::default();
    let ret = Transformer::new(&allocator, Path::new("codemode.ts"), &opts)
        .build_with_scoping(scoping, &mut program);
    if !ret.errors.is_empty() {
        let msg = ret
            .errors
            .first()
            .map(ToString::to_string)
            .unwrap_or_else(|| "erro na remoção de tipos TypeScript".to_owned());
        return Err(Recusa::entrada_invalida(format!(
            "Erro de sintaxe TypeScript/JavaScript no script: {}",
            cortar_chars(&msg, 400)
        )));
    }
    Ok(Codegen::new().build(&program).code)
}

fn eh_expressao_unica_js(js: &str) -> bool {
    if js.trim().is_empty() {
        return false;
    }
    let candidato = format!("const __candidato__ = (\n{js}\n);");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &candidato, SourceType::mjs()).parse();
    !parsed.panicked && parsed.errors.is_empty()
}

/// Remove cercas markdown, valida tamanho, transpila TypeScript para JavaScript e embrulha
/// em uma IIFE assíncrona que devolve `JSON.stringify(saida ?? null)`.
pub fn preparar_codigo_js(cru: &str) -> Result<String, Recusa> {
    let limpo = retirar_cerca_markdown(cru);
    if limpo.is_empty() {
        return Err(Recusa::entrada_invalida(
            "Passe em \"codigo\" o script JS/TS a executar.",
        ));
    }
    let chars = limpo.chars().count();
    if chars > MAX_CODIGO_CHARS {
        return Err(Recusa::nova(
            413,
            format!(
                "O script passa de {MAX_CODIGO_CHARS} caracteres ({chars}). Escreva um script mais enxuto."
            ),
        ));
    }
    verificar_profundidade_delimitadores(limpo, MAX_PROFUNDIDADE_DELIMITADORES)?;

    let envolucro = format!("async function __ts__() {{\n{limpo}\n}}");
    let transformado = transpilar_ts_para_js(&envolucro)?;
    let (Some(abre), Some(fecha)) = (transformado.find('{'), transformado.rfind('}')) else {
        return Err(Recusa::entrada_invalida(
            "Erro de sintaxe TypeScript/JavaScript no script: estrutura inválida após transpilação.",
        ));
    };
    if abre >= fecha {
        return Err(Recusa::entrada_invalida(
            "Erro de sintaxe TypeScript/JavaScript no script: corpo inválido após transpilação.",
        ));
    }
    let sem_tipos = transformado[abre + 1..fecha].trim();
    let cand_expr = sem_tipos.strip_suffix(';').unwrap_or(sem_tipos).trim();

    if eh_expressao_unica_js(cand_expr) {
        Ok(format!(
            "(async () => {{\nconst __candidato__ = (\n{cand_expr}\n);\nconst __saida__ = typeof __candidato__ === 'function' ? await __candidato__() : await __candidato__;\nreturn JSON.stringify(__saida__ === undefined ? null : __saida__);\n}})()"
        ))
    } else {
        Ok(format!(
            "(async () => {{\nasync function __corpo__() {{\n{sem_tipos}\n}}\nconst __saida__ = await __corpo__();\nreturn JSON.stringify(__saida__ === undefined ? null : __saida__);\n}})()"
        ))
    }
}

const PRELUDIO_CONSOLE: &str = r#"
const __formatarItem = (v) => {
  if (typeof v === 'string') return v;
  try { return JSON.stringify(v); } catch { return String(v); }
};
globalThis.console = Object.freeze({
  log: (...a) => __log('log', a.map(__formatarItem).join(' ')),
  info: (...a) => __log('info', a.map(__formatarItem).join(' ')),
  warn: (...a) => __log('warn', a.map(__formatarItem).join(' ')),
  error: (...a) => __log('error', a.map(__formatarItem).join(' ')),
});
"#;

struct EstadoLogs {
    linhas: Vec<String>,
    chars: usize,
}

enum RespostaRpc {
    Ok {
        id: u64,
        texto: String,
        descontar_voo: bool,
    },
    Err {
        id: u64,
        status: Option<u16>,
        mensagem: String,
        descontar_voo: bool,
    },
    Cancelado,
}

/// Guarda RAII dentro de cada task RPC spawned no Tokio: garante resposta e decremento
/// de `em_voo` mesmo se o futuro do host entrar em panic antes de responder.
struct GuardaRespostaRpc {
    id: u64,
    tx: mpsc::Sender<RespostaRpc>,
    enviada: bool,
}

impl GuardaRespostaRpc {
    fn enviar(mut self, resp: RespostaRpc) {
        self.enviada = true;
        let _ = self.tx.send(resp);
    }
}

impl Drop for GuardaRespostaRpc {
    fn drop(&mut self) {
        if !self.enviada {
            let _ = self.tx.send(RespostaRpc::Err {
                id: self.id,
                status: Some(500),
                mensagem: "Falha interna inesperada durante chamada RPC do host.".to_owned(),
                descontar_voo: true,
            });
        }
    }
}

/// Guarda RAII na thread do sandbox que aborta todas as tasks RPC ainda em voo ao sair.
struct AbortarTarefasRpc(Rc<RefCell<Vec<JoinHandle<()>>>>);

impl Drop for AbortarTarefasRpc {
    fn drop(&mut self) {
        for handle in self.0.borrow_mut().drain(..) {
            handle.abort();
        }
    }
}

struct CronometroCpu {
    inicio_wall: Instant,
    cpu_gasta_us: Arc<AtomicU64>,
    passo_inicio_us: Arc<AtomicU64>,
}

impl CronometroCpu {
    fn iniciar_passo(&self) -> Instant {
        let agora_us = self
            .inicio_wall
            .elapsed()
            .as_micros()
            .min(u64::MAX as u128 - 1) as u64;
        self.passo_inicio_us.store(agora_us, Ordering::Relaxed);
        Instant::now()
    }

    fn encerrar_passo(&self, inicio_passo: Instant) {
        self.passo_inicio_us
            .store(SEM_PASSO_ATIVO, Ordering::Relaxed);
        let delta_us = inicio_passo.elapsed().as_micros().min(u64::MAX as u128) as u64;
        self.cpu_gasta_us.fetch_add(delta_us, Ordering::Relaxed);
    }

    fn cpu_ms(&self) -> u64 {
        self.cpu_gasta_us.load(Ordering::Relaxed) / 1000
    }
}

fn extrair_erro_quickjs<'js>(
    ctx: &Ctx<'js>,
    erro: rquickjs::Error,
    interrompido_cpu: bool,
    interrompido_prazo: bool,
    prazo_ms: u64,
) -> Recusa {
    if interrompido_prazo {
        return Recusa::nova(
            408,
            format!(
                "O script passou do tempo máximo de execução ({} s).",
                (prazo_ms as f64 / 1000.0).round() as u64
            ),
        );
    }
    if interrompido_cpu {
        return Recusa::nova(
            408,
            "O script foi interrompido por atingir o limite de CPU JS ou de memória (32 MB): evite laços infinitos e filtre os dados em lotes menores.",
        );
    }
    let caught = CaughtError::from_error(ctx, erro);
    extrair_caught_error(ctx, caught)
}

fn extrair_caught_error<'js>(ctx: &Ctx<'js>, caught: CaughtError<'js>) -> Recusa {
    match caught {
        CaughtError::Exception(ex) => {
            let obj = ex.as_object();
            let status_opt: Option<u16> = obj.get::<_, f64>("status").ok().and_then(|n| {
                if n.is_finite() && (100.0..=599.0).contains(&n) {
                    Some(n as u16)
                } else {
                    None
                }
            });
            let msg = ex
                .message()
                .filter(|m| !m.is_empty())
                .unwrap_or_else(|| "erro desconhecido".to_owned());
            if eh_interrupcao_ou_oom(&msg) {
                return Recusa::nova(
                    408,
                    "O script foi interrompido por atingir o limite de CPU JS ou de memória (32 MB): evite laços infinitos e alocações gigantes.",
                );
            }
            if let Some(status) = status_opt {
                return Recusa::nova(status, msg);
            }
            let linha = ex
                .stack()
                .and_then(|s| {
                    s.lines()
                        .find(|l| l.contains("codemode.js") || l.contains("eval_script"))
                        .map(|l| l.trim().to_owned())
                })
                .unwrap_or_default();
            if linha.is_empty() {
                Recusa::entrada_invalida(format!("Erro na execução do script: {msg}"))
            } else {
                Recusa::entrada_invalida(format!("Erro na execução do script: {msg} ({linha})"))
            }
        }
        CaughtError::Value(val) => {
            if let Some(obj) = val.as_object() {
                let status_opt: Option<u16> = obj.get::<_, f64>("status").ok().and_then(|n| {
                    if n.is_finite() && (100.0..=599.0).contains(&n) {
                        Some(n as u16)
                    } else {
                        None
                    }
                });
                let msg_opt: Option<String> = obj.get("message").ok();
                if let Some(msg) = msg_opt {
                    if eh_interrupcao_ou_oom(&msg) {
                        return Recusa::nova(
                            408,
                            "O script foi interrompido por atingir o limite de CPU JS ou de memória (32 MB): evite laços infinitos e alocações gigantes.",
                        );
                    }
                    if let Some(status) = status_opt {
                        return Recusa::nova(status, msg);
                    }
                    return Recusa::entrada_invalida(format!("Erro na execução do script: {msg}"));
                }
            }
            let msg = valor_js_para_texto(ctx, val);
            if eh_interrupcao_ou_oom(&msg) {
                return Recusa::nova(
                    408,
                    "O script foi interrompido por atingir o limite de CPU JS ou de memória (32 MB).",
                );
            }
            Recusa::entrada_invalida(format!("Erro na execução do script: {msg}"))
        }
        CaughtError::Error(e) => {
            let msg = e.to_string();
            if eh_interrupcao_ou_oom(&msg) {
                return Recusa::nova(
                    408,
                    "O script foi interrompido por atingir o limite de CPU JS ou de memória (32 MB): evite laços infinitos e alocações gigantes.",
                );
            }
            Recusa::entrada_invalida(format!("Erro na execução do script: {msg}"))
        }
    }
}

fn eh_interrupcao_ou_oom(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low == "interrupted"
        || low.contains("interrupted")
        || low.contains("out of memory")
        || low.contains("allocation failed")
}

fn valor_js_para_texto<'js>(ctx: &Ctx<'js>, val: JsValue<'js>) -> String {
    if let Some(s) = val.as_string().and_then(|s| s.to_string().ok()) {
        return s;
    }
    if let Ok(Some(json_s)) = ctx.json_stringify(val.clone())
        && let Ok(s) = json_s.to_string()
    {
        return s;
    }
    format!("{val:?}")
}

fn drenar_microtasks<'js>(
    ctx: &Ctx<'js>,
    cron: &CronometroCpu,
    interrompido_cpu: &AtomicBool,
    interrompido_prazo: &AtomicBool,
    prazo_ms: u64,
) -> Result<(), Recusa> {
    let passo = cron.iniciar_passo();
    let res = ctx.drain_jobs();
    cron.encerrar_passo(passo);
    if let Err(job_err) = res {
        if interrompido_prazo.load(Ordering::Relaxed) {
            return Err(Recusa::nova(
                408,
                format!(
                    "O script passou do tempo máximo de execução ({} s).",
                    (prazo_ms as f64 / 1000.0).round() as u64
                ),
            ));
        }
        if interrompido_cpu.load(Ordering::Relaxed) {
            return Err(Recusa::nova(
                408,
                "O script foi interrompido por atingir o limite de CPU JS ou de memória (32 MB): evite laços infinitos e filtre os dados em lotes menores.",
            ));
        }
        let caught = match job_err.into_value(ctx) {
            Ok(val) => {
                if let Some(ex) = val
                    .as_object()
                    .and_then(|o| Exception::from_object(o.clone()))
                {
                    CaughtError::Exception(ex)
                } else {
                    CaughtError::Value(val)
                }
            }
            Err(e) => CaughtError::Error(e),
        };
        return Err(extrair_caught_error(ctx, caught));
    }
    Ok(())
}

/// Executa um script JS/TS isolado no sandbox QuickJS com limites duros de memória, pilha,
/// CPU pura, relógio de parede, concorrência global e teto de chamadas RPC.
pub async fn executar_no_sandbox(
    codigo: &str,
    chamar_host: Arc<dyn ChamadorHost>,
    opcoes: OpcoesSandbox,
) -> Result<ResultadoSandbox, Recusa> {
    let cpu_limite_ms = opcoes.cpu_ms.unwrap_or(MAX_CPU_MS).max(1);
    let prazo_ms = opcoes.prazo_ms.unwrap_or(MAX_PRAZO_MS).max(1);
    // QuickJS trata 0 em set_memory_limit / set_max_stack_size como ilimitado: impor piso seguro.
    let memoria_bytes = opcoes
        .memoria_bytes
        .unwrap_or(MAX_MEMORIA_BYTES)
        .max(256 * 1024);
    let pilha_bytes = opcoes.pilha_bytes.unwrap_or(MAX_PILHA_BYTES).max(32 * 1024);
    let max_chamadas = opcoes.max_chamadas.unwrap_or(MAX_CHAMADAS_RPC);
    let max_paralelo = opcoes.max_paralelo.unwrap_or(MAX_RPC_PARALELO);
    let espera_fila_ms = opcoes.espera_fila_ms.unwrap_or(MAX_ESPERA_FILA_MS);
    let preludio_extra = opcoes.preludio.unwrap_or_default();

    // Pré-validação leve (O(N), sem parser recursivo) antes de consumir vaga do semáforo.
    let limpo_pre = retirar_cerca_markdown(codigo);
    if limpo_pre.is_empty() {
        return Err(Recusa::entrada_invalida(
            "Passe em \"codigo\" o script JS/TS a executar.",
        ));
    }
    let chars_pre = limpo_pre.chars().count();
    if chars_pre > MAX_CODIGO_CHARS {
        return Err(Recusa::nova(
            413,
            format!(
                "O script passa de {MAX_CODIGO_CHARS} caracteres ({chars_pre}). Escreva um script mais enxuto."
            ),
        ));
    }
    verificar_profundidade_delimitadores(limpo_pre, MAX_PROFUNDIDADE_DELIMITADORES)?;

    let vaga = tokio::time::timeout(
        Duration::from_millis(espera_fila_ms),
        Arc::clone(semaforo_global()).acquire_owned(),
    )
    .await
    .map_err(|_| {
        Recusa::nova(
            429,
            "Há execuções demais do Code Mode ao mesmo tempo neste momento. Tente de novo em alguns segundos.",
        )
    })?
    .map_err(|_| Recusa::erro_interno("Semáforo interno do sandbox indisponível."))?;

    let tokio_handle = tokio::runtime::Handle::current();
    let cancelado = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel::<RespostaRpc>();
    let _guarda_cancelamento = CancelarAoSoltar {
        cancelado: Arc::clone(&cancelado),
        tx: tx.clone(),
    };
    let codigo_owned = codigo.to_owned();

    let tarefa = tokio::task::spawn_blocking(move || {
        executar_bloqueante(
            vaga,
            codigo_owned,
            preludio_extra,
            chamar_host,
            tokio_handle,
            cancelado,
            tx,
            rx,
            cpu_limite_ms,
            prazo_ms,
            memoria_bytes,
            pilha_bytes,
            max_chamadas,
            max_paralelo,
        )
    });

    tarefa
        .await
        .map_err(|e| Recusa::erro_interno(format!("Falha no sandbox do Code Mode: {e}")))?
}

type MapaPendentes =
    Rc<RefCell<HashMap<u64, (Persistent<Function<'static>>, Persistent<Function<'static>>)>>>;

#[allow(clippy::too_many_arguments)]
fn criar_funcao_rpc<'js>(
    ctx: &Ctx<'js>,
    pendentes_c: MapaPendentes,
    tarefas_c: Rc<RefCell<Vec<JoinHandle<()>>>>,
    prox_id_c: Rc<RefCell<u64>>,
    chamadas_c: Rc<RefCell<usize>>,
    em_voo_c: Rc<RefCell<usize>>,
    tx_c: mpsc::Sender<RespostaRpc>,
    host_c: Arc<dyn ChamadorHost>,
    handle_c: tokio::runtime::Handle,
    max_chamadas: usize,
    max_paralelo: usize,
) -> rquickjs::Result<Function<'js>> {
    Function::new(
        ctx.clone(),
        move |ctx_inner: Ctx<'js>,
              alvo: String,
              metodo: String,
              args_cru: String|
              -> rquickjs::Result<Promise<'js>> {
            let (promessa, resolve, reject) = ctx_inner.promise()?;
            let id = {
                let mut p = prox_id_c.borrow_mut();
                let atual = *p;
                *p = atual.saturating_add(1);
                atual
            };
            let res_p = Persistent::save(&ctx_inner, resolve);
            let rej_p = Persistent::save(&ctx_inner, reject);
            pendentes_c.borrow_mut().insert(id, (res_p, rej_p));

            if args_cru.len() > MAX_ARGS_RPC_BYTES {
                let _ = tx_c.send(RespostaRpc::Err {
                    id,
                    status: Some(413),
                    mensagem: format!(
                        "Os argumentos pra {alvo}.{metodo} passam de {} KB ({} bytes).",
                        MAX_ARGS_RPC_BYTES / 1024,
                        args_cru.len()
                    ),
                    descontar_voo: false,
                });
                return Ok(promessa);
            }

            let args_obj: Result<Map<String, Value>, String> = if args_cru.trim().is_empty() {
                Ok(Map::new())
            } else {
                match serde_json::from_str::<Value>(&args_cru) {
                    Ok(Value::Object(m)) => Ok(m),
                    Ok(_) => Err("os argumentos precisam ser um objeto".to_owned()),
                    Err(e) => Err(e.to_string()),
                }
            };
            let args_map = match args_obj {
                Ok(m) => m,
                Err(msg) => {
                    let _ = tx_c.send(RespostaRpc::Err {
                        id,
                        status: Some(400),
                        mensagem: format!("Argumentos inválidos pra {alvo}.{metodo}: {msg}"),
                        descontar_voo: false,
                    });
                    return Ok(promessa);
                }
            };

            if *chamadas_c.borrow() >= max_chamadas {
                let _ = tx_c.send(RespostaRpc::Err {
                    id,
                    status: Some(429),
                    mensagem: format!(
                        "O script atingiu o teto de {max_chamadas} chamadas por execução do Code Mode. Filtre antes ou divida em duas etapas."
                    ),
                    descontar_voo: false,
                });
                return Ok(promessa);
            }
            if *em_voo_c.borrow() >= max_paralelo {
                let _ = tx_c.send(RespostaRpc::Err {
                    id,
                    status: Some(429),
                    mensagem: format!(
                        "No máximo {max_paralelo} chamadas simultâneas (Promise.all) por vez dentro do Code Mode. Processe em pequenos lotes."
                    ),
                    descontar_voo: false,
                });
                return Ok(promessa);
            }

            if let Err(recusa) = host_c.preparar_chamada(&alvo, &metodo, &args_map) {
                let _ = tx_c.send(RespostaRpc::Err {
                    id,
                    status: Some(recusa.status),
                    mensagem: recusa.mensagem,
                    descontar_voo: false,
                });
                return Ok(promessa);
            }

            *chamadas_c.borrow_mut() += 1;
            *em_voo_c.borrow_mut() += 1;

            let guarda = GuardaRespostaRpc {
                id,
                tx: tx_c.clone(),
                enviada: false,
            };
            let host_spawn = Arc::clone(&host_c);
            let jh = handle_c.spawn(async move {
                let resposta = match host_spawn.chamar(alvo, metodo, args_map).await {
                    Ok(val) => match serde_json::to_string(&val) {
                        Ok(texto) => RespostaRpc::Ok {
                            id,
                            texto,
                            descontar_voo: true,
                        },
                        Err(e) => RespostaRpc::Err {
                            id,
                            status: Some(500),
                            mensagem: format!("Falha ao serializar resposta do host: {e}"),
                            descontar_voo: true,
                        },
                    },
                    Err(recusa) => RespostaRpc::Err {
                        id,
                        status: Some(recusa.status),
                        mensagem: recusa.mensagem,
                        descontar_voo: true,
                    },
                };
                guarda.enviar(resposta);
            });
            tarefas_c.borrow_mut().push(jh);

            Ok(promessa)
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn executar_bloqueante(
    _vaga: OwnedSemaphorePermit,
    codigo_cru: String,
    preludio_extra: String,
    chamar_host: Arc<dyn ChamadorHost>,
    tokio_handle: tokio::runtime::Handle,
    cancelado: Arc<AtomicBool>,
    tx: mpsc::Sender<RespostaRpc>,
    rx: mpsc::Receiver<RespostaRpc>,
    cpu_limite_ms: u64,
    prazo_ms: u64,
    memoria_bytes: usize,
    pilha_bytes: usize,
    max_chamadas: usize,
    max_paralelo: usize,
) -> Result<ResultadoSandbox, Recusa> {
    if cancelado.load(Ordering::Relaxed) {
        return Err(Recusa::nova(408, "A execução do script foi cancelada."));
    }
    let js_pronto = preparar_codigo_js(&codigo_cru)?;
    let inicio_wall = Instant::now();
    let prazo_dur = Duration::from_millis(prazo_ms);
    let prazo_final = inicio_wall + prazo_dur;
    let cpu_limite_us = cpu_limite_ms.saturating_mul(1000);

    let rt = Runtime::new()
        .map_err(|e| Recusa::erro_interno(format!("Falha ao inicializar QuickJS: {e}")))?;
    rt.set_memory_limit(memoria_bytes);
    rt.set_max_stack_size(pilha_bytes);

    let cpu_gasta_us = Arc::new(AtomicU64::new(0));
    let passo_inicio_us = Arc::new(AtomicU64::new(SEM_PASSO_ATIVO));
    let interrompido_cpu = Arc::new(AtomicBool::new(false));
    let interrompido_prazo = Arc::new(AtomicBool::new(false));

    {
        let cancelado_c = Arc::clone(&cancelado);
        let cpu_gasta_c = Arc::clone(&cpu_gasta_us);
        let passo_ini_c = Arc::clone(&passo_inicio_us);
        let int_cpu_c = Arc::clone(&interrompido_cpu);
        let int_prazo_c = Arc::clone(&interrompido_prazo);
        rt.set_interrupt_handler(Some(Box::new(move || {
            if cancelado_c.load(Ordering::Relaxed) {
                return true;
            }
            if inicio_wall.elapsed() >= prazo_dur {
                int_prazo_c.store(true, Ordering::Relaxed);
                return true;
            }
            let p_ini = passo_ini_c.load(Ordering::Relaxed);
            if p_ini != SEM_PASSO_ATIVO {
                let agora_us = inicio_wall.elapsed().as_micros().min(u64::MAX as u128 - 1) as u64;
                let total_us = cpu_gasta_c
                    .load(Ordering::Relaxed)
                    .saturating_add(agora_us.saturating_sub(p_ini));
                if total_us > cpu_limite_us {
                    int_cpu_c.store(true, Ordering::Relaxed);
                    return true;
                }
            }
            false
        })));
    }

    let cron = CronometroCpu {
        inicio_wall,
        cpu_gasta_us: Arc::clone(&cpu_gasta_us),
        passo_inicio_us: Arc::clone(&passo_inicio_us),
    };

    let ctx = Context::full(&rt)
        .map_err(|e| Recusa::erro_interno(format!("Falha ao criar contexto QuickJS: {e}")))?;

    ctx.with(|ctx| {
        let estado_logs = Rc::new(RefCell::new(EstadoLogs {
            linhas: Vec::new(),
            chars: 0,
        }));
        let pendentes_js: MapaPendentes = Rc::new(RefCell::new(HashMap::new()));
        let tarefas_rpc: Rc<RefCell<Vec<JoinHandle<()>>>> = Rc::new(RefCell::new(Vec::new()));
        let _abortar_tarefas = AbortarTarefasRpc(Rc::clone(&tarefas_rpc));
        struct LimparPendentes(MapaPendentes);
        impl Drop for LimparPendentes {
            fn drop(&mut self) {
                self.0.borrow_mut().clear();
            }
        }
        let _limpar_pendentes = LimparPendentes(Rc::clone(&pendentes_js));
        let proximo_id = Rc::new(RefCell::new(1u64));
        let chamadas = Rc::new(RefCell::new(0usize));
        let em_voo = Rc::new(RefCell::new(0usize));

        // Registra `__log`
        {
            let logs_c = Rc::clone(&estado_logs);
            let fn_log = Func::from(move |nivel: String, texto: String| {
                let mut st = logs_c.borrow_mut();
                if st.linhas.len() >= MAX_LOGS || st.chars >= MAX_LOGS_CHARS {
                    return;
                }
                let restante = MAX_LOGS_CHARS.saturating_sub(st.chars);
                let fatia = cortar_chars(&texto, restante);
                st.chars += fatia.chars().count();
                let linha = if nivel == "log" || nivel == "info" {
                    fatia
                } else {
                    format!("[{nivel}] {fatia}")
                };
                st.linhas.push(linha);
            });
            ctx.globals()
                .set("__log", fn_log)
                .map_err(|e| Recusa::erro_interno(format!("Falha ao registrar __log: {e}")))?;
        }

        // Registra `__rpc`
        {
            let fn_rpc = criar_funcao_rpc(
                &ctx,
                Rc::clone(&pendentes_js),
                Rc::clone(&tarefas_rpc),
                Rc::clone(&proximo_id),
                Rc::clone(&chamadas),
                Rc::clone(&em_voo),
                tx.clone(),
                Arc::clone(&chamar_host),
                tokio_handle.clone(),
                max_chamadas,
                max_paralelo,
            )
            .map_err(|e| Recusa::erro_interno(format!("Falha ao criar __rpc: {e}")))?;
            ctx.globals()
                .set("__rpc", fn_rpc)
                .map_err(|e| Recusa::erro_interno(format!("Falha ao registrar __rpc: {e}")))?;
        }

        // Avalia prelúdio (console + SDK)
        let preludio_total = if preludio_extra.is_empty() {
            PRELUDIO_CONSOLE.to_owned()
        } else {
            format!("{PRELUDIO_CONSOLE}\n{preludio_extra}")
        };
        {
            let passo = cron.iniciar_passo();
            let res: rquickjs::Result<()> = ctx.eval(preludio_total);
            cron.encerrar_passo(passo);
            if let Err(e) = res {
                return Err(extrair_erro_quickjs(
                    &ctx,
                    e,
                    interrompido_cpu.load(Ordering::Relaxed),
                    interrompido_prazo.load(Ordering::Relaxed),
                    prazo_ms,
                ));
            }
        }

        // Avalia script principal (retorna Promise<string>)
        let promessa_principal: Promise<'_> = {
            let passo = cron.iniciar_passo();
            let res: rquickjs::Result<Promise<'_>> = ctx.eval(js_pronto);
            cron.encerrar_passo(passo);
            match res {
                Ok(p) => p,
                Err(e) => {
                    return Err(extrair_erro_quickjs(
                        &ctx,
                        e,
                        interrompido_cpu.load(Ordering::Relaxed),
                        interrompido_prazo.load(Ordering::Relaxed),
                        prazo_ms,
                    ));
                }
            }
        };

        drenar_microtasks(&ctx, &cron, &interrompido_cpu, &interrompido_prazo, prazo_ms)?;

        // Loop determinístico: espera conclusões RPC assíncronas sem gastar CPU JS
        while promessa_principal.state() == PromiseState::Pending {
            if cancelado.load(Ordering::Relaxed) {
                return Err(Recusa::nova(408, "A execução do script foi cancelada."));
            }
            let agora = Instant::now();
            if agora >= prazo_final {
                return Err(Recusa::nova(
                    408,
                    format!(
                        "O script passou do tempo máximo de execução ({} s).",
                        (prazo_ms as f64 / 1000.0).round() as u64
                    ),
                ));
            }
            if pendentes_js.borrow().is_empty() {
                return Err(Recusa::entrada_invalida(
                    "O script terminou esperando uma Promise que nunca resolve (sem chamada pendente).",
                ));
            }

            let restante = prazo_final.saturating_duration_since(agora);
            let resp = match rx.recv_timeout(restante) {
                Ok(r) => r,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    return Err(Recusa::nova(
                        408,
                        format!(
                            "O script passou do tempo máximo de execução ({} s).",
                            (prazo_ms as f64 / 1000.0).round() as u64
                        ),
                    ));
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(Recusa::erro_interno(
                        "Canal interno de chamadas RPC encerrado inesperadamente.",
                    ));
                }
            };

            let (id, descontar_voo) = match &resp {
                RespostaRpc::Ok {
                    id, descontar_voo, ..
                }
                | RespostaRpc::Err {
                    id, descontar_voo, ..
                } => (*id, *descontar_voo),
                RespostaRpc::Cancelado => {
                    return Err(Recusa::nova(408, "A execução do script foi cancelada."));
                }
            };
            if descontar_voo {
                let mut v = em_voo.borrow_mut();
                *v = v.saturating_sub(1);
            }

            let Some((resolve_p, reject_p)) = pendentes_js.borrow_mut().remove(&id) else {
                continue;
            };

            let passo = cron.iniciar_passo();
            let call_res: rquickjs::Result<()> = match resp {
                RespostaRpc::Ok { texto, .. } => (|| -> rquickjs::Result<()> {
                    let resolve = resolve_p.restore(&ctx)?;
                    resolve.call((texto,))
                })(),
                RespostaRpc::Err {
                    status, mensagem, ..
                } => (|| -> rquickjs::Result<()> {
                    let reject = reject_p.restore(&ctx)?;
                    let ex = Exception::from_message(ctx.clone(), &mensagem)?;
                    if let Some(st) = status {
                        ex.as_object().set("status", f64::from(st))?;
                    }
                    reject.call((ex.into_object(),))
                })(),
                RespostaRpc::Cancelado => Ok(()),
            };
            cron.encerrar_passo(passo);
            if let Err(e) = call_res {
                return Err(extrair_erro_quickjs(
                    &ctx,
                    e,
                    interrompido_cpu.load(Ordering::Relaxed),
                    interrompido_prazo.load(Ordering::Relaxed),
                    prazo_ms,
                ));
            }

            drenar_microtasks(&ctx, &cron, &interrompido_cpu, &interrompido_prazo, prazo_ms)?;
        }

        match promessa_principal.state() {
            PromiseState::Rejected => {
                let err = match promessa_principal.result::<JsValue<'_>>() {
                    Some(Err(e)) => e,
                    _ => rquickjs::Error::Exception,
                };
                Err(extrair_erro_quickjs(
                    &ctx,
                    err,
                    interrompido_cpu.load(Ordering::Relaxed),
                    interrompido_prazo.load(Ordering::Relaxed),
                    prazo_ms,
                ))
            }
            PromiseState::Resolved => {
                let json_final = match promessa_principal.result::<Option<String>>() {
                    Some(Ok(opt)) => opt.unwrap_or_else(|| "null".to_owned()),
                    Some(Err(e)) => {
                        return Err(extrair_erro_quickjs(
                            &ctx,
                            e,
                            interrompido_cpu.load(Ordering::Relaxed),
                            interrompido_prazo.load(Ordering::Relaxed),
                            prazo_ms,
                        ));
                    }
                    None => "null".to_owned(),
                };
                let valor: Value = if json_final.is_empty() {
                    Value::Null
                } else {
                    serde_json::from_str(&json_final).map_err(|e| {
                        Recusa::erro_interno(format!("Retorno JSON inválido do sandbox: {e}"))
                    })?
                };
                let logs = estado_logs.borrow().linhas.clone();
                let total_chamadas = *chamadas.borrow();
                Ok(ResultadoSandbox {
                    valor,
                    logs,
                    chamadas: total_chamadas,
                    cpu_ms: cron.cpu_ms(),
                    duracao_ms: inicio_wall.elapsed().as_millis().min(u64::MAX as u128) as u64,
                })
            }
            PromiseState::Pending => Err(Recusa::erro_interno(
                "Estado inesperado: promessa principal ainda pendente após saída do loop.",
            )),
        }
    })
}
