// Conector de heartbeat e executor seguro do nó Windows (comandos + controle real de tela, mouse e teclado).
// Lê as credenciais e pastas permitidas em modo somente leitura do desktop.db local sem gravar ou logar segredos.
import { spawn } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const ID_MINIMO_SEGURO = 865;
export const PREFIXO_PC_TELA = "pc_tela:";
export const VERSAO_CONECTOR = "0.6.0-ponte-gui";
export const OPERACOES_TELA_PERMITIDAS = Object.freeze([
  "estado",
  "capturar",
  "print",
  "janelas",
  "focar",
  "abrir_app",
  "mover",
  "clicar",
  "arrastar",
  "rolar",
  "digitar",
  "tecla",
  "area_transferencia",
]);

const DIR_SCRIPT = path.dirname(fileURLToPath(import.meta.url));
const LOCAL = process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
const CONFIG_PATH_PADRAO = process.env.CORPPANE_NO_CONFIG || path.join(DIR_SCRIPT, "no-conector.json");
const DB_PATH_PADRAO = process.env.CORPPANE_DESKTOP_DB || path.join(LOCAL, "CorpPane", "desktop.db");
const LOG_PATH = path.join(LOCAL, "CorpPane", "no-conector.log");
const INTERVALO_PADRAO_MS = 5_000;
const INTERVALO_ATIVO_MS = 1_200;
const JANELA_MODO_ATIVO_MS = 60_000;
const MAX_LOG_BYTES = 512 * 1024;
const MAX_SAIDA_BYTES = 96 * 1024;
const TIMEOUT_PADRAO_MS = 120_000;
const TIMEOUT_MIN_MS = 10_000;
const TIMEOUT_MAX_MS = 300_000;
const TIMEOUT_TELA_MS = 25_000;
const PASTAS_FALLBACK = [path.join(os.homedir(), "Projetos")];
const CAMINHO_SCRIPT_TELA_PADRAO = path.join(DIR_SCRIPT, "controle-pc-win32.ps1");

const emExecucao = new Map(); // tarefa_id -> { child, categoria, cancelada, expirou }
const skipsRegistrados = new Set(); // "id:motivo" já logado
let ultimoPulsoAtivoEm = 0;

function registrar(linha) {
  try {
    fs.mkdirSync(path.dirname(LOG_PATH), { recursive: true });
    if (fs.existsSync(LOG_PATH) && fs.statSync(LOG_PATH).size > MAX_LOG_BYTES) {
      fs.renameSync(LOG_PATH, `${LOG_PATH}.1`);
    }
    fs.appendFileSync(LOG_PATH, `${new Date().toISOString()} ${linha}\n`, "utf8");
  } catch {}
}

function registrarSkip(id, motivo) {
  const chave = `${id}:${motivo}`;
  if (skipsRegistrados.has(chave)) return;
  skipsRegistrados.add(chave);
  registrar(`SKIP tarefa id=${id} motivo=${motivo}`);
}

function lerConfigArquivo() {
  if (!fs.existsSync(CONFIG_PATH_PADRAO)) return {};
  try {
    const bruto = fs.readFileSync(CONFIG_PATH_PADRAO, "utf8").replace(/^\uFEFF/, "");
    const obj = JSON.parse(bruto);
    return obj && typeof obj === "object" ? obj : {};
  } catch {
    return {};
  }
}

export function resolverUrlBaseNo({ configJson = {}, envUrl = "", remotoUrlBanco = "" } = {}) {
  const candidato = String(envUrl || configJson.url_base || "").trim().replace(/\/+$/, "");
  if (candidato) {
    return candidato.endsWith("/api/orq/no") ? candidato : `${candidato}/api/orq/no`;
  }
  const remoto = String(remotoUrlBanco || "").trim();
  if (remoto) {
    try {
      const u = new URL(remoto);
      return `${u.origin}/api/orq/no`;
    } catch {}
  }
  return "";
}

function carregarConfiguracaoNo() {
  const cfgArq = lerConfigArquivo();
  const dbPath = String(process.env.CORPPANE_DESKTOP_DB || cfgArq.db_path || DB_PATH_PADRAO).trim();
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const rows = db
      .prepare("SELECT chave, valor FROM config WHERE chave IN (?, ?, ?, ?)")
      .all("remoto_token", "cf_client_id", "cf_client_secret", "remoto_url");
    const cfg = Object.fromEntries(rows.map((r) => [r.chave, r.valor]));
    if (!cfg.remoto_token || !cfg.cf_client_id || !cfg.cf_client_secret) {
      throw new Error("Credenciais do nó ausentes em desktop.db");
    }
    const urlBase = resolverUrlBaseNo({
      configJson: cfgArq,
      envUrl: process.env.CORPPANE_NO_URL || "",
      remotoUrlBanco: cfg.remoto_url || "",
    });
    if (!urlBase) {
      throw new Error("Defina url_base em no-conector.json ou CORPPANE_NO_URL.");
    }

    let pastas = [];
    if (process.env.CORPPANE_PASTAS_PERMITIDAS) {
      pastas = process.env.CORPPANE_PASTAS_PERMITIDAS.split(";").map((s) => s.trim()).filter(Boolean);
    } else if (Array.isArray(cfgArq.pastas_permitidas) && cfgArq.pastas_permitidas.length > 0) {
      pastas = cfgArq.pastas_permitidas.map((s) => String(s || "").trim()).filter(Boolean);
    } else {
      try {
        const temTabela = db
          .prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='pastas_permitidas'")
          .get();
        if (temTabela) {
          pastas = db
            .prepare("SELECT caminho FROM pastas_permitidas ORDER BY id ASC")
            .all()
            .map((r) => String(r.caminho || "").trim())
            .filter(Boolean);
        }
      } catch {}
    }
    if (pastas.length === 0) pastas = [...PASTAS_FALLBACK];

    return { creds: cfg, urlBase, pastasPermitidas: pastas };
  } finally {
    db.close();
  }
}

function cabecalhosNo(creds) {
  return {
    "x-orq-desktop-token": creds.remoto_token,
    "CF-Access-Client-Id": creds.cf_client_id,
    "CF-Access-Client-Secret": creds.cf_client_secret,
    "Content-Type": "application/json",
  };
}

function normalizarWin(p) {
  return path.resolve(String(p || "")).replace(/[\\/]+$/, "").toLowerCase();
}

function contemCaminhoPai(bruto) {
  return String(bruto || "")
    .split(/[\\/]+/)
    .some((seg) => seg === "..");
}

function lerSpecContexto(tarefa) {
  try {
    const v = JSON.parse(String(tarefa?.contexto_json || "{}"));
    return v && typeof v === "object" ? v : {};
  } catch {
    return {};
  }
}

export function normalizarPayloadTela(bruto) {
  let obj = bruto;
  if (typeof bruto === "string") {
    const jsonCru = bruto.startsWith(PREFIXO_PC_TELA) ? bruto.slice(PREFIXO_PC_TELA.length).trim() : bruto.trim();
    if (!jsonCru) return { ok: false, erro: "Payload pc_tela vazio." };
    try {
      obj = JSON.parse(jsonCru);
    } catch {
      return { ok: false, erro: "JSON inválido em pc_tela." };
    }
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    return { ok: false, erro: "Payload pc_tela deve ser um objeto JSON." };
  }
  const op = String(obj.operacao || "estado").trim().toLowerCase();
  if (!OPERACOES_TELA_PERMITIDAS.includes(op)) {
    return { ok: false, erro: `Operação pc_tela não permitida: "${op}".` };
  }
  const limpo = { operacao: op };
  const camposNum = ["x", "y", "para_x", "para_y", "largura", "altura", "max_largura", "qualidade", "cliques", "dx", "dy", "hwnd", "limite", "passos"];
  for (const k of camposNum) {
    if (typeof obj[k] === "number" && Number.isFinite(obj[k])) limpo[k] = Math.round(obj[k]);
  }
  if (obj.monitor === "todos" || (typeof obj.monitor === "number" && Number.isFinite(obj.monitor))) {
    limpo.monitor = obj.monitor === "todos" ? "todos" : Math.round(obj.monitor);
  }
  const camposBool = ["janela_ativa", "duplo", "enviar", "sem_base64"];
  for (const k of camposBool) {
    if (typeof obj[k] === "boolean") limpo[k] = obj[k];
  }
  const camposStr = ["botao", "texto", "tecla", "titulo", "processo", "app", "argumentos", "cwd", "modo", "arquivo_saida"];
  for (const k of camposStr) {
    if (typeof obj[k] === "string" && obj[k].length <= 16_000) limpo[k] = obj[k];
  }
  if (op === "digitar" && (!limpo.texto || !limpo.texto.length)) {
    return { ok: false, erro: "Operação digitar requer texto não vazio." };
  }
  if (op === "tecla" && (!limpo.tecla || !limpo.tecla.trim())) {
    return { ok: false, erro: "Operação tecla requer tecla não vazia." };
  }
  if (op === "abrir_app" && (!limpo.app || !limpo.app.trim())) {
    return { ok: false, erro: "Operação abrir_app requer app não vazio." };
  }
  return { ok: true, payload: limpo };
}

export function validarTarefaLocal(tarefa, pastasPermitidas, deps = {}) {
  const existsSync = deps.existsSync || fs.existsSync;
  const statSync = deps.statSync || fs.statSync;
  const id = Number(tarefa?.id || 0);
  if (!Number.isFinite(id) || id < ID_MINIMO_SEGURO) {
    return { ok: false, motivo: `legado_protegido_id_${id}` };
  }

  const modelo = String(tarefa?.modelo_local || "");
  if (modelo !== "__pc_processamento__" && modelo !== "ponte_processamento") {
    return { ok: false, motivo: `modelo_nao_local_${modelo || "desconhecido"}` };
  }

  const spec = lerSpecContexto(tarefa);
  const comando = String(spec.comando || tarefa?.pedido || "").trim();
  if (!comando) {
    return { ok: false, motivo: "comando_vazio" };
  }

  const timeoutSeg = Number(spec.timeoutSeg ?? spec.timeout_seg ?? 0);
  const timeoutMs = Number.isFinite(timeoutSeg) && timeoutSeg > 0
    ? Math.min(Math.max(timeoutSeg * 1000, TIMEOUT_MIN_MS), TIMEOUT_MAX_MS)
    : TIMEOUT_PADRAO_MS;
  const categoria = String(spec.categoria || tarefa?.esforco || "leve") === "pesado" ? "pesado" : "leve";

  if (comando.startsWith(PREFIXO_PC_TELA)) {
    const telaCheck = normalizarPayloadTela(comando);
    if (!telaCheck.ok) {
      return { ok: false, motivo: `pc_tela_invalido:${telaCheck.erro}` };
    }
    return {
      ok: true,
      tipo: "tela",
      id,
      categoria,
      payloadTela: telaCheck.payload,
      timeoutMs: Math.min(timeoutMs, TIMEOUT_TELA_MS),
    };
  }

  let cwdBruto = String(tarefa?.cwd || spec.cwd || "").trim();
  if (!cwdBruto) {
    const fallback = (pastasPermitidas || []).find((p) => {
      try {
        return Boolean(p) && existsSync(p) && statSync(p).isDirectory();
      } catch {
        return false;
      }
    });
    if (!fallback) {
      return { ok: false, motivo: "cwd_vazio" };
    }
    cwdBruto = fallback;
  }

  if (contemCaminhoPai(cwdBruto) || !path.isAbsolute(cwdBruto) || cwdBruto.startsWith("\\\\")) {
    return { ok: false, motivo: "cwd_invalido" };
  }
  const cwdResolvido = path.resolve(cwdBruto);
  const cwdNorm = normalizarWin(cwdResolvido);
  const permitida = (pastasPermitidas || []).some((raiz) => {
    if (!raiz || !path.isAbsolute(raiz)) return false;
    const raizNorm = normalizarWin(raiz);
    const rel = path.relative(raizNorm, cwdNorm);
    return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
  });
  if (!permitida) {
    return { ok: false, motivo: "cwd_fora_pastas_permitidas" };
  }
  if (!existsSync(cwdResolvido) || !statSync(cwdResolvido).isDirectory()) {
    return { ok: false, motivo: "cwd_inexistente" };
  }

  return { ok: true, tipo: "comando", id, categoria, cwd: cwdResolvido, comando, timeoutMs };
}

export function montarCapacidadesHeartbeat(pastasPermitidas, ativos = []) {
  let rodandoPesadas = 0;
  let rodandoLeves = 0;
  for (const t of ativos) {
    if (t?.categoria === "pesado") rodandoPesadas++;
    else rodandoLeves++;
  }
  return {
    modelos: ["claude", "codex", "gemini"],
    clis: ["node", "python", "cargo", "git", "pwsh"],
    chrome: true,
    docker: true,
    pastas: Array.isArray(pastasPermitidas) ? pastasPermitidas.length : 0,
    cpusLogicos: os.cpus().length,
    ramTotalMb: Math.round(os.totalmem() / 1_048_576),
    ramLivreMb: Math.round(os.freemem() / 1_048_576),
    ferramentas: ["comando", "tela", "mouse", "teclado", "janelas", "capturar", "area_transferencia"],
    ponte: {
      ativa: true,
      maxPesadas: 1,
      maxLeves: 4,
      rodandoPesadas,
      rodandoLeves,
      naFila: 0,
      filaLocal: 0,
      prioridadeBaixa: false,
    },
  };
}

class WorkerTelaWin32 {
  constructor(caminhoScript) {
    this.caminhoScript = caminhoScript;
    this.proc = null;
    this.buffer = "";
    this.fila = Promise.resolve();
    this.emEspera = null;
  }

  iniciarSePreciso() {
    if (this.proc && !this.proc.killed && this.proc.exitCode === null) return;
    if (!fs.existsSync(this.caminhoScript)) {
      throw new Error(`Helper Win32 não encontrado em ${this.caminhoScript}`);
    }
    this.buffer = "";
    const proc = spawn(
      "powershell.exe",
      ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", this.caminhoScript],
      {
        windowsHide: true,
        stdio: ["pipe", "pipe", "pipe"],
      },
    );
    this.proc = proc;
    proc.stdout.on("data", (chunk) => {
      this.buffer += chunk.toString("utf8");
      while (true) {
        const idx = this.buffer.indexOf("\n");
        if (idx === -1) break;
        const linha = this.buffer.slice(0, idx).trim();
        this.buffer = this.buffer.slice(idx + 1);
        if (!linha) continue;
        if (this.emEspera) {
          const p = this.emEspera;
          this.emEspera = null;
          clearTimeout(p.timer);
          try {
            p.resolve(JSON.parse(linha));
          } catch {
            p.reject(new Error(`Resposta inválida do worker Win32: ${linha.slice(0, 200)}`));
          }
        }
      }
    });
    proc.stderr.on("data", (chunk) => {
      const txt = chunk.toString("utf8").trim();
      if (txt) registrar(`WARN worker-tela stderr: ${txt.slice(0, 300)}`);
    });
    proc.on("exit", (code) => {
      if (this.proc === proc) this.proc = null;
      if (this.emEspera) {
        const p = this.emEspera;
        this.emEspera = null;
        clearTimeout(p.timer);
        p.reject(new Error(`Worker Win32 encerrou (código ${code ?? "?"})`));
      }
    });
  }

  executar(payload, timeoutMs = TIMEOUT_TELA_MS) {
    const tarefa = this.fila.then(
      () =>
        new Promise((resolve, reject) => {
          try {
            this.iniciarSePreciso();
          } catch (err) {
            reject(err);
            return;
          }
          const proc = this.proc;
          const timer = setTimeout(() => {
            if (this.emEspera?.resolve === resolve) {
              this.emEspera = null;
            }
            try {
              proc?.kill();
            } catch {}
            this.proc = null;
            reject(new Error(`Tempo esgotado na ação pc_tela (${Math.round(timeoutMs / 1000)}s).`));
          }, timeoutMs);
          this.emEspera = { resolve, reject, timer };
          proc.stdin.write(`${JSON.stringify(payload)}\n`, "utf8", (err) => {
            if (err && this.emEspera?.resolve === resolve) {
              this.emEspera = null;
              clearTimeout(timer);
              reject(err);
            }
          });
        }),
    );
    this.fila = tarefa.catch(() => {});
    return tarefa;
  }
}

const scriptTela = process.env.CORPPANE_TELA_SCRIPT || CAMINHO_SCRIPT_TELA_PADRAO;
const workerTela = new WorkerTelaWin32(scriptTela);

async function reportarTarefa(cfg, id, corpo) {
  const res = await fetch(`${cfg.urlBase}/tarefas/${id}`, {
    method: "POST",
    headers: cabecalhosNo(cfg.creds),
    body: JSON.stringify(corpo),
    signal: AbortSignal.timeout(12_000),
  });
  if (!res.ok) {
    registrar(`WARN reportar tarefa id=${id} status=${res.status}`);
  }
}

async function executarTelaValidada(cfg, v, aoConcluir) {
  if (emExecucao.has(v.id)) return;
  const inicio = Date.now();
  const entrada = { child: null, categoria: v.categoria, cancelada: false, expirou: false };
  emExecucao.set(v.id, entrada);
  registrar(`TELA tarefa id=${v.id} op=${v.payloadTela.operacao}`);
  void reportarTarefa(cfg, v.id, {
    estado: "rodando",
    progresso: `Executando ${v.payloadTela.operacao} no PC Windows`,
    pct: 25,
  }).catch(() => {});

  try {
    const res = await workerTela.executar(v.payloadTela, v.timeoutMs);
    const duracaoMs = Date.now() - inicio;
    const ok = Boolean(res?.ok);
    const jsonTexto = JSON.stringify(res);
    const estado = entrada.cancelada ? "cancelada" : ok ? "concluida" : "falhou";
    const erro = entrada.cancelada
      ? "Execução cancelada pelo servidor."
      : ok
        ? undefined
        : String(res?.erro || "Falha ao executar ação na tela do PC.");
    registrar(`END TELA id=${v.id} estado=${estado} duracao_ms=${duracaoMs}`);
    await reportarTarefa(cfg, v.id, {
      estado,
      progresso: ok ? `Concluída (${v.payloadTela.operacao})` : undefined,
      pct: ok ? 100 : undefined,
      resultado: jsonTexto,
      erro,
      duracao_ms: duracaoMs,
      codigo_saida: ok ? 0 : 1,
    });
  } catch (err) {
    const duracaoMs = Date.now() - inicio;
    const msg = String(err?.message || err || "Erro no controle visual do PC.");
    registrar(`ERR TELA id=${v.id} ${msg}`);
    await reportarTarefa(cfg, v.id, {
      estado: "falhou",
      erro: msg,
      duracao_ms: duracaoMs,
      codigo_saida: 1,
    }).catch(() => {});
  } finally {
    emExecucao.delete(v.id);
    if (typeof aoConcluir === "function") aoConcluir();
  }
}

function executarTarefaValidada(cfg, v, aoConcluir) {
  if (v.tipo === "tela") {
    void executarTelaValidada(cfg, v, aoConcluir);
    return;
  }
  if (emExecucao.has(v.id)) return;
  const inicio = Date.now();
  const chunks = [];
  let totalBytes = 0;
  let truncado = false;
  let finalizada = false;

  const acumular = (buf) => {
    if (!buf || !buf.length || totalBytes >= MAX_SAIDA_BYTES) {
      if (buf && buf.length) truncado = true;
      return;
    }
    const restante = MAX_SAIDA_BYTES - totalBytes;
    const fatia = buf.length > restante ? buf.subarray(0, restante) : buf;
    if (buf.length > restante) truncado = true;
    chunks.push(fatia);
    totalBytes += fatia.length;
  };

  const child = spawn("cmd.exe", ["/d", "/s", "/c", v.comando], {
    cwd: v.cwd,
    windowsHide: true,
    stdio: ["ignore", "pipe", "pipe"],
  });

  const entrada = { child, categoria: v.categoria, cancelada: false, expirou: false };
  emExecucao.set(v.id, entrada);
  registrar(`RUN tarefa id=${v.id} cwd=${v.cwd}`);
  void reportarTarefa(cfg, v.id, { estado: "rodando", progresso: "Executando no nó Windows", pct: 10 }).catch(() => {});

  const timer = setTimeout(() => {
    entrada.expirou = true;
    try {
      child.kill();
    } catch {}
  }, v.timeoutMs);

  child.stdout?.on("data", acumular);
  child.stderr?.on("data", acumular);

  const concluir = async (codigo, erroTexto) => {
    if (finalizada) return;
    finalizada = true;
    clearTimeout(timer);
    emExecucao.delete(v.id);
    const duracaoMs = Date.now() - inicio;
    let saida = Buffer.concat(chunks).toString("utf8");
    if (truncado) saida += "\n[saida truncada em 96 KiB]";
    const estado = entrada.cancelada
      ? "cancelada"
      : codigo === 0 && !entrada.expirou && !erroTexto
        ? "concluida"
        : "falhou";
    const erro = entrada.cancelada
      ? "Execução cancelada pelo servidor."
      : entrada.expirou
        ? `Tempo limite excedido (${Math.round(v.timeoutMs / 1000)}s).`
        : erroTexto || (codigo && codigo !== 0 ? `Código de saída ${codigo}` : undefined);
    registrar(`END tarefa id=${v.id} estado=${estado} duracao_ms=${duracaoMs}`);
    await reportarTarefa(cfg, v.id, {
      estado,
      progresso: estado === "concluida" ? "Concluída no nó Windows" : undefined,
      pct: estado === "concluida" ? 100 : undefined,
      resultado: saida || undefined,
      erro,
      duracao_ms: duracaoMs,
      codigo_saida: typeof codigo === "number" ? codigo : undefined,
    }).catch((err) => {
      registrar(`ERR reportar fim id=${v.id} ${err?.message || "desconhecido"}`);
    });
    if (typeof aoConcluir === "function") aoConcluir();
  };

  child.on("error", (err) => {
    void concluir(1, `Falha ao iniciar processo: ${err.message}`);
  });
  child.on("close", (code) => {
    void concluir(code ?? 1, undefined);
  });
}

async function enviarHeartbeat(cfg, aoConcluirTarefa) {
  const payload = {
    versao: VERSAO_CONECTOR,
    so: "windows",
    arquitetura: os.arch() === "arm64" ? "arm64" : "x64",
    capacidades: montarCapacidadesHeartbeat(cfg.pastasPermitidas, Array.from(emExecucao.values())),
    em_execucao: Array.from(emExecucao.keys()),
  };

  const res = await fetch(`${cfg.urlBase}/heartbeat`, {
    method: "POST",
    headers: cabecalhosNo(cfg.creds),
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(12_000),
  });

  const text = await res.text();
  if (!res.ok) {
    registrar(`HTTP ${res.status} falha`);
    return { ok: false, status: res.status };
  }
  const data = JSON.parse(text);
  const listaPendentes = Array.isArray(data.pendentes) ? data.pendentes : [];
  const listaCancelar = Array.isArray(data.cancelar) ? data.cancelar : [];
  registrar(`HTTP ${res.status} ok=${Boolean(data.ok)} no_slug=${data.no_slug || "?"} pendentes=${listaPendentes.length}`);

  for (const idCancel of listaCancelar) {
    const ativo = emExecucao.get(Number(idCancel));
    if (ativo) {
      ativo.cancelada = true;
      try {
        ativo.child?.kill();
      } catch {}
    }
  }

  let aceitas = 0;
  for (const tarefa of listaPendentes) {
    const v = validarTarefaLocal(tarefa, cfg.pastasPermitidas);
    if (!v.ok) {
      registrarSkip(tarefa?.id ?? "?", v.motivo);
      continue;
    }
    aceitas++;
    executarTarefaValidada(cfg, v, aoConcluirTarefa);
  }
  if (aceitas > 0 || emExecucao.size > 0) {
    ultimoPulsoAtivoEm = Date.now();
  }

  return { ok: true, status: res.status, no_slug: data.no_slug, pendentes: listaPendentes.length };
}

async function iniciar() {
  const unico = process.argv.includes("--once");
  const cfg = carregarConfiguracaoNo();
  let timer = null;
  let rodandoHb = false;

  const agendar = (atrasoMs) => {
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => {
      void ciclo();
    }, atrasoMs);
  };

  const acordarRapido = () => {
    ultimoPulsoAtivoEm = Date.now();
    if (!rodandoHb && !unico) {
      agendar(250);
    }
  };

  const ciclo = async () => {
    if (rodandoHb) return;
    rodandoHb = true;
    try {
      await enviarHeartbeat(cfg, acordarRapido);
    } catch (err) {
      registrar(`ERRO ${err?.message || "desconhecido"}`);
    } finally {
      rodandoHb = false;
      const modoAtivo = emExecucao.size > 0 || Date.now() - ultimoPulsoAtivoEm < JANELA_MODO_ATIVO_MS;
      agendar(modoAtivo ? INTERVALO_ATIVO_MS : INTERVALO_PADRAO_MS);
    }
  };

  if (unico) {
    const r = await enviarHeartbeat(cfg).catch((err) => {
      registrar(`ERRO ${err?.message || "desconhecido"}`);
      return { ok: false, status: 0 };
    });
    console.log(JSON.stringify(r));
    process.exit(r.ok ? 0 : 1);
  }

  void ciclo();
}

const ehEntrypoint =
  Boolean(process.argv[1]) && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (ehEntrypoint) {
  void iniciar();
}
