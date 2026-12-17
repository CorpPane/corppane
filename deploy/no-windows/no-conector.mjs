// Conector de heartbeat e executor seguro do nó Windows (comandos + controle real de tela, mouse e teclado).
// Lê as credenciais e pastas permitidas em modo somente leitura do desktop.db local sem gravar ou logar segredos.
import { execFile, spawn } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const ID_MINIMO_SEGURO = 865;
export const PREFIXO_PC_TELA = "pc_tela:";
export const VERSAO_CONECTOR = "0.7.0-processador-ia";
export const CONTAINER_MOTOR_PC_PADRAO = "corppane-no-pc";
export const CLIS_IA_CONHECIDAS = Object.freeze(["claude", "codex", "gemini", "opencode", "antigravity"]);
const CLIS_BASE_CONHECIDAS = Object.freeze(["node", "python", "cargo", "git", "pwsh"]);
const TTL_DETECCAO_MS = 30_000;
const TIMEOUT_DETECCAO_MS = 2_000;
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

function validarUrlNo(cru) {
  const texto = String(cru || "").trim();
  if (!texto) return null;
  let u;
  try {
    u = new URL(texto);
  } catch {
    return null;
  }
  if (u.username || u.password || u.search || u.hash) return null;
  const permitirHttpLocal = process.env.CORPPANE_NO_PERMITIR_HTTP_LOCAL === "1";
  const host = u.hostname.toLowerCase();
  const ehLoopbackLocal = host === "127.0.0.1" || host === "[::1]";
  if (u.protocol === "https:") return u;
  if (u.protocol === "http:" && permitirHttpLocal && ehLoopbackLocal) return u;
  return null;
}

export function resolverUrlBaseNo({ configJson = {}, envUrl = "", remotoUrlBanco = "" } = {}) {
  const brutoEnv = String(envUrl || "").trim();
  const brutoCfg = String(configJson?.url_base || "").trim();
  const brutoDireto = brutoEnv || brutoCfg;
  if (brutoDireto) {
    const u = validarUrlNo(brutoDireto);
    if (!u) return "";
    const caminho = u.pathname.replace(/\/+$/, "");
    const base = `${u.origin}${caminho}`;
    return base.endsWith("/api/orq/no") ? base : `${base}/api/orq/no`;
  }
  const remoto = String(remotoUrlBanco || "").trim();
  if (remoto) {
    const u = validarUrlNo(remoto);
    if (!u) return "";
    return `${u.origin}/api/orq/no`;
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

const RE_PREFIXO_DRIVE_WIN = /^[a-zA-Z]:[\\/]/;
const RE_ESQUEMA_URL = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//;
const RE_ESQUEMA_URI = /^[a-zA-Z]{2,}:/;
const RE_NOME_SIMPLES_APP = /^[a-zA-Z0-9._-]+$/;
const SHELLS_LOLBINS_BLOQUEADOS = new Set([
  "cmd",
  "powershell",
  "pwsh",
  "mshta",
  "wscript",
  "cscript",
  "rundll32",
  "regsvr32",
]);

function normalizarWin(p) {
  return path.win32.resolve(String(p || "")).replace(/[\\/]+$/, "").toLowerCase();
}

function contemCaminhoPai(bruto) {
  return String(bruto || "")
    .split(/[\\/]+/)
    .some((seg) => seg === "..");
}

function ehCaminhoWindowsValido(bruto) {
  const s = String(bruto || "").trim();
  if (!s || s.includes("\0") || s.startsWith("\\\\") || s.startsWith("//") || contemCaminhoPai(s)) {
    return false;
  }
  return RE_PREFIXO_DRIVE_WIN.test(s);
}

function dentroDeRaizWin(candidato, raiz) {
  if (!ehCaminhoWindowsValido(candidato) || !ehCaminhoWindowsValido(raiz)) return false;
  const candNorm = normalizarWin(candidato);
  const raizNorm = normalizarWin(raiz);
  const rel = path.win32.relative(raizNorm, candNorm);
  return rel === "" || (!rel.startsWith("..") && !path.win32.isAbsolute(rel));
}

function dentroDeRaizesWin(candidato, raizes) {
  return (raizes || []).some((raiz) => dentroDeRaizWin(candidato, raiz));
}

function dentroDeDirPrintsTmp(caminhoBruto, tmpdir = os.tmpdir()) {
  const s = String(caminhoBruto || "").trim();
  if (!s || s.includes("\0") || s.startsWith("\\\\") || s.includes("//") || contemCaminhoPai(s)) {
    return false;
  }
  const dirPrints = path.resolve(tmpdir, "corppane-prints");
  if (RE_PREFIXO_DRIVE_WIN.test(dirPrints)) {
    return dentroDeRaizWin(s, dirPrints) && normalizarWin(s) !== normalizarWin(dirPrints);
  }
  if (!s.startsWith("/")) return false;
  const candPosix = path.posix.resolve(s);
  const raizPosix = path.posix.resolve(dirPrints);
  const rel = path.posix.relative(raizPosix, candPosix);
  return Boolean(rel) && !rel.startsWith("..") && !path.posix.isAbsolute(rel);
}

function validarArquivoSaidaTela(bruto, pastasPermitidas = null, tmpdir = os.tmpdir()) {
  const s = String(bruto || "").trim();
  if (!s || s.includes("\0") || s.startsWith("\\\\") || s.includes("//") || contemCaminhoPai(s)) {
    return { ok: false, erro: "arquivo_saida inválido (UNC, // ou .. bloqueado)." };
  }
  if (!/\.(?:jpe?g)$/i.test(s)) {
    return { ok: false, erro: "arquivo_saida deve terminar em .jpg ou .jpeg." };
  }
  const emTmpPrints = dentroDeDirPrintsTmp(s, tmpdir);
  if (!emTmpPrints && !ehCaminhoWindowsValido(s)) {
    return { ok: false, erro: "arquivo_saida deve ser um caminho absoluto válido." };
  }
  if (Array.isArray(pastasPermitidas) && !emTmpPrints && !dentroDeRaizesWin(s, pastasPermitidas)) {
    return { ok: false, erro: "arquivo_saida fora das pastas permitidas." };
  }
  return { ok: true, valor: s };
}

function extrairBaseExecutavel(appBruto) {
  const segs = String(appBruto || "").trim().split(/[\\/]+/);
  const ultimo = (segs[segs.length - 1] || "").trim().toLowerCase();
  const semExt = ultimo.replace(/\.(?:exe|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|lnk|pif|scr|msi)$/i, "");
  return { ultimo, semExt };
}

function validarAppAbrirApp(bruto, pastasPermitidas = null) {
  const app = String(bruto || "").trim();
  if (!app || app.length > 500 || app.includes("\0")) {
    return { ok: false, erro: "Operação abrir_app requer app válido (1..500 chars)." };
  }
  if (RE_ESQUEMA_URL.test(app) || RE_ESQUEMA_URI.test(app)) {
    return { ok: false, erro: "URLs e esquemas de URI são bloqueados em abrir_app." };
  }
  if (app.startsWith("\\\\") || app.startsWith("//") || app.includes("//") || contemCaminhoPai(app)) {
    return { ok: false, erro: "Caminhos UNC ou travessia '..' são bloqueados em abrir_app." };
  }
  const { ultimo, semExt } = extrairBaseExecutavel(app);
  if (!ultimo || SHELLS_LOLBINS_BLOQUEADOS.has(ultimo) || SHELLS_LOLBINS_BLOQUEADOS.has(semExt)) {
    return { ok: false, erro: `Shell ou utilitário bloqueado em abrir_app: ${semExt || ultimo}.` };
  }
  const temSeparadorOuDrive = app.includes("\\") || app.includes("/") || app.includes(":");
  if (!temSeparadorOuDrive) {
    if (!RE_NOME_SIMPLES_APP.test(app)) {
      return { ok: false, erro: "Nome simples inválido em abrir_app." };
    }
    return { ok: true, valor: app };
  }
  if (!ehCaminhoWindowsValido(app)) {
    return { ok: false, erro: "Caminho inválido em abrir_app." };
  }
  if (Array.isArray(pastasPermitidas) && !dentroDeRaizesWin(app, pastasPermitidas)) {
    return { ok: false, erro: "Caminho de app fora das pastas permitidas." };
  }
  return { ok: true, valor: app };
}

function lerSpecContexto(tarefa) {
  try {
    const v = JSON.parse(String(tarefa?.contexto_json || "{}"));
    return v && typeof v === "object" ? v : {};
  } catch {
    return {};
  }
}

export function normalizarPayloadTela(bruto, opts = {}) {
  const pastasPermitidas = Array.isArray(opts?.pastasPermitidas) ? opts.pastasPermitidas : null;
  const tmpdir = opts?.tmpdir || os.tmpdir();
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
  const limitesCampos = [
    ["largura", 1, 7680],
    ["altura", 1, 4320],
    ["max_largura", 160, 3840],
    ["qualidade", 30, 95],
    ["passos", 2, 60],
    ["cliques", 1, 3],
    ["limite", 1, 100],
  ];
  for (const [campo, min, max] of limitesCampos) {
    if (limpo[campo] !== undefined && (limpo[campo] < min || limpo[campo] > max)) {
      return { ok: false, erro: `Campo ${campo} fora do intervalo permitido (${min}..=${max}).` };
    }
  }
  if (limpo.largura !== undefined && limpo.altura !== undefined && limpo.largura * limpo.altura > 33_177_600) {
    return { ok: false, erro: "Área largura * altura excede o teto permitido (33177600)." };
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
  if (op === "abrir_app") {
    const appCheck = validarAppAbrirApp(limpo.app, pastasPermitidas);
    if (!appCheck.ok) return { ok: false, erro: appCheck.erro };
    limpo.app = appCheck.valor;
  }
  if (limpo.cwd !== undefined) {
    const cwdTrim = limpo.cwd.trim();
    if (!cwdTrim) {
      delete limpo.cwd;
    } else if (!ehCaminhoWindowsValido(cwdTrim)) {
      return { ok: false, erro: "cwd inválido em pc_tela." };
    } else if (pastasPermitidas && !dentroDeRaizesWin(cwdTrim, pastasPermitidas)) {
      return { ok: false, erro: "cwd fora das pastas permitidas em pc_tela." };
    } else {
      limpo.cwd = path.win32.resolve(cwdTrim);
    }
  }
  if (limpo.arquivo_saida !== undefined) {
    const saidaTrim = limpo.arquivo_saida.trim();
    if (!saidaTrim) {
      delete limpo.arquivo_saida;
    } else {
      const saidaCheck = validarArquivoSaidaTela(saidaTrim, pastasPermitidas, tmpdir);
      if (!saidaCheck.ok) return { ok: false, erro: saidaCheck.erro };
      limpo.arquivo_saida = saidaCheck.valor;
    }
  }
  return { ok: true, payload: limpo };
}

export function validarTarefaLocal(tarefa, pastasPermitidas, deps = {}) {
  const existsSync = deps.existsSync || fs.existsSync;
  const statSync = deps.statSync || fs.statSync;
  const tmpdir = deps.tmpdir || os.tmpdir();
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
    if (!Array.isArray(pastasPermitidas) || pastasPermitidas.length === 0) {
      return { ok: false, motivo: "pastas_permitidas_vazias" };
    }
    const telaCheck = normalizarPayloadTela(comando, { pastasPermitidas, tmpdir });
    if (!telaCheck.ok) {
      return { ok: false, motivo: `pc_tela_invalido:${telaCheck.erro}` };
    }
    for (const cwdCand of [tarefa?.cwd, spec.cwd, telaCheck.payload.cwd]) {
      const cwdStr = String(cwdCand || "").trim();
      if (!cwdStr) continue;
      if (!ehCaminhoWindowsValido(cwdStr)) {
        return { ok: false, motivo: "cwd_invalido" };
      }
      if (!dentroDeRaizesWin(cwdStr, pastasPermitidas)) {
        return { ok: false, motivo: "cwd_fora_pastas_permitidas" };
      }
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
        return Boolean(p) && ehCaminhoWindowsValido(p) && existsSync(p) && statSync(p).isDirectory();
      } catch {
        return false;
      }
    });
    if (!fallback) {
      return { ok: false, motivo: "cwd_vazio" };
    }
    cwdBruto = fallback;
  }

  if (!ehCaminhoWindowsValido(cwdBruto)) {
    return { ok: false, motivo: "cwd_invalido" };
  }
  const cwdResolvido = path.win32.resolve(cwdBruto);
  const permitida = dentroDeRaizesWin(cwdResolvido, pastasPermitidas);
  if (!permitida) {
    return { ok: false, motivo: "cwd_fora_pastas_permitidas" };
  }
  if (!existsSync(cwdResolvido) || !statSync(cwdResolvido).isDirectory()) {
    return { ok: false, motivo: "cwd_inexistente" };
  }

  return { ok: true, tipo: "comando", id, categoria, cwd: cwdResolvido, comando, timeoutMs };
}

let cacheDeteccao = null;

export function limparCacheDeteccao() {
  cacheDeteccao = null;
}

function executarProbe(execFileFn, cmd, args, timeoutMs = TIMEOUT_DETECCAO_MS) {
  return new Promise((resolve) => {
    try {
      execFileFn(cmd, args, { windowsHide: true, timeout: timeoutMs }, (err, stdout) => {
        if (err) {
          resolve({ ok: false, stdout: String(stdout || "") });
          return;
        }
        resolve({ ok: true, stdout: String(stdout || "") });
      });
    } catch {
      resolve({ ok: false, stdout: "" });
    }
  });
}

export function montarProcessadorIa({
  containerAtivo = false,
  containerNome = CONTAINER_MOTOR_PC_PADRAO,
  clisDisponiveis = [],
  cpusLogicos = os.cpus().length,
  ramLivreMb = Math.round(os.freemem() / 1_048_576),
  dockerDisponivel = null,
} = {}) {
  const nome = String(containerNome || CONTAINER_MOTOR_PC_PADRAO).trim() || CONTAINER_MOTOR_PC_PADRAO;
  const clis = Array.isArray(clisDisponiveis)
    ? [...new Set(clisDisponiveis.map((c) => String(c || "").trim()).filter(Boolean))]
    : [];
  const cpus = Number.isFinite(Number(cpusLogicos)) ? Math.max(1, Math.round(Number(cpusLogicos))) : 1;
  const ram = Number.isFinite(Number(ramLivreMb)) ? Math.max(0, Math.round(Number(ramLivreMb))) : 0;
  const ativo = Boolean(containerAtivo);
  const dockerOk = dockerDisponivel === null ? true : Boolean(dockerDisponivel);
  return {
    ativo,
    container_nome: nome,
    clis_disponiveis: clis,
    cpus_logicos: cpus,
    ram_livre_mb: ram,
    distribuicao_pronta: ativo && dockerOk,
  };
}

export function validarParametrosNoProcessador({
  urlServidor = "",
  codigoPareamento = "",
  nomeNo = "pc-principal-win",
  pastasPermitidas = ["E:\\Nerd-ofertas-SO", "C:\\wt"],
  maxSessoesAcordadas = 24,
  memoriaNoMb = 32768,
} = {}) {
  const nome = String(nomeNo || "").trim();
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$/.test(nome)) {
    return { ok: false, erro: "NomeNo inválido: use 1..63 caracteres alfanuméricos, '.', '_' ou '-'." };
  }
  const maxSessoes = Number(maxSessoesAcordadas);
  if (!Number.isInteger(maxSessoes) || maxSessoes < 0 || maxSessoes > 256) {
    return { ok: false, erro: "MaxSessoesAcordadas deve ser um inteiro entre 0 e 256." };
  }
  const memMb = Number(memoriaNoMb);
  if (!Number.isInteger(memMb) || memMb < 512 || memMb > 524_288) {
    return { ok: false, erro: "MemoriaNoMb deve ser um inteiro entre 512 e 524288." };
  }
  const listaBruta = Array.isArray(pastasPermitidas)
    ? pastasPermitidas
    : String(pastasPermitidas || "").split(/[,;]+/);
  const pastasHost = listaBruta.map((p) => String(p || "").trim()).filter(Boolean);
  if (pastasHost.length === 0) {
    return { ok: false, erro: "Informe ao menos uma pasta permitida." };
  }
  const usados = new Set();
  const montagens = [];
  for (const hostPath of pastasHost) {
    if (!ehCaminhoWindowsValido(hostPath)) {
      return { ok: false, erro: `Pasta permitida inválida: ${hostPath}` };
    }
    const baseNome = path.win32.basename(hostPath).replace(/[^a-zA-Z0-9._-]/g, "_") || "workspace";
    let destino = `/workspaces/${baseNome}`;
    let idx = 2;
    while (usados.has(destino.toLowerCase())) {
      destino = `/workspaces/${baseNome}-${idx++}`;
    }
    usados.add(destino.toLowerCase());
    montagens.push({ host: path.win32.resolve(hostPath), container: destino });
  }

  const codigo = String(codigoPareamento || "").trim();
  const ehConvite = codigo.startsWith("corppane-convite:");
  let urlWss = "";
  const urlBruta = String(urlServidor || "").trim();
  if (urlBruta) {
    let u;
    try {
      u = new URL(urlBruta);
    } catch {
      return { ok: false, erro: "UrlServidor inválida." };
    }
    if ((u.protocol !== "wss:" && u.protocol !== "https:") || u.username || u.password || u.search || u.hash) {
      return { ok: false, erro: "UrlServidor deve usar wss:// ou https:// sem credenciais, query ou hash." };
    }
    u.protocol = "wss:";
    urlWss = u.toString().replace(/\/+$/, "");
  } else if (codigo && !ehConvite) {
    return { ok: false, erro: "UrlServidor é obrigatória quando CodigoPareamento não é um convite." };
  }

  return {
    ok: true,
    config: {
      nomeNo: nome,
      urlWss,
      codigoPareamento: codigo,
      ehConvite,
      maxSessoesAcordadas: maxSessoes,
      memoriaNoMb: memMb,
      montagens,
      pastasContainer: montagens.map((m) => m.container),
    },
  };
}

export async function detectarAmbienteProcessador({
  execFileFn = null,
  containerNome = process.env.CORPPANE_CONTAINER_MOTOR_PC || CONTAINER_MOTOR_PC_PADRAO,
  platform = process.platform,
  ttlMs = TTL_DETECCAO_MS,
  agoraMs = Date.now(),
  forcar = false,
} = {}) {
  const nomeAlvo = String(containerNome || CONTAINER_MOTOR_PC_PADRAO).trim() || CONTAINER_MOTOR_PC_PADRAO;
  const usarCache = execFileFn === null && !forcar && cacheDeteccao && cacheDeteccao.containerNome === nomeAlvo && agoraMs < cacheDeteccao.expiraEm;
  if (usarCache) {
    return cacheDeteccao.dados;
  }

  const probe = execFileFn || execFile;
  const cmdWhich = platform === "win32" ? "where" : "which";
  const checksClis = await Promise.all(
    CLIS_IA_CONHECIDAS.map(async (cli) => {
      const r = await executarProbe(probe, cmdWhich, [cli]);
      return r.ok && r.stdout.trim().length > 0 ? cli : null;
    }),
  );
  const clisDisponiveis = checksClis.filter(Boolean);

  const [dockerInfo, wslRes] = await Promise.all([
    executarProbe(probe, "docker", ["info", "--format", "{{.ServerVersion}}"]),
    platform === "win32"
      ? executarProbe(probe, "wsl.exe", ["--status"])
      : Promise.resolve({ ok: false, stdout: "" }),
  ]);

  const dockerAtivo = dockerInfo.ok && dockerInfo.stdout.trim().length > 0;
  let dockerContainers = 0;
  let containerAtivo = false;
  if (dockerAtivo) {
    const psRes = await executarProbe(probe, "docker", ["ps", "--format", "{{.Names}}"]);
    if (psRes.ok) {
      const nomes = psRes.stdout
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      dockerContainers = nomes.length;
      containerAtivo = nomes.includes(nomeAlvo);
    }
  }

  const dados = {
    clisDisponiveis,
    dockerAtivo,
    dockerContainers,
    wslAtivo: platform === "win32" ? wslRes.ok : false,
    containerAtivo,
    containerNome: nomeAlvo,
    detectadoEm: agoraMs,
  };
  if (execFileFn === null) {
    cacheDeteccao = {
      containerNome: nomeAlvo,
      expiraEm: agoraMs + Math.max(1_000, Number(ttlMs) || TTL_DETECCAO_MS),
      dados,
    };
  }
  return dados;
}

export function montarCapacidadesHeartbeat(pastasPermitidas, ativos = [], deteccao = null) {
  let rodandoPesadas = 0;
  let rodandoLeves = 0;
  for (const t of ativos) {
    if (t?.categoria === "pesado") rodandoPesadas++;
    else rodandoLeves++;
  }
  const cpusLogicos = os.cpus().length;
  const ramTotalMb = Math.round(os.totalmem() / 1_048_576);
  const ramLivreMb = Math.round(os.freemem() / 1_048_576);
  const clisIa = Array.isArray(deteccao?.clisDisponiveis) ? deteccao.clisDisponiveis : [];
  const clis = [...new Set([...CLIS_BASE_CONHECIDAS, ...clisIa])];
  const docker = deteccao ? Boolean(deteccao.dockerAtivo) : true;
  const processadorIa = montarProcessadorIa({
    containerAtivo: Boolean(deteccao?.containerAtivo),
    containerNome: deteccao?.containerNome || CONTAINER_MOTOR_PC_PADRAO,
    clisDisponiveis: clisIa,
    cpusLogicos,
    ramLivreMb,
    dockerDisponivel: deteccao ? Boolean(deteccao.dockerAtivo) : null,
  });

  return {
    modelos: clisIa.length > 0 ? clisIa : ["claude", "codex", "gemini"],
    clis,
    chrome: true,
    docker,
    ...(deteccao && Number.isFinite(Number(deteccao.dockerContainers))
      ? { dockerContainers: Number(deteccao.dockerContainers) }
      : {}),
    ...(deteccao && typeof deteccao.wslAtivo === "boolean" ? { wsl: deteccao.wslAtivo } : {}),
    pastas: Array.isArray(pastasPermitidas) ? pastasPermitidas.length : 0,
    cpusLogicos,
    ramTotalMb,
    ramLivreMb,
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
    processador_ia: processadorIa,
  };
}

export function matarArvoreProcessos(proc) {
  if (!proc) return;
  const pid = Number(proc.pid);
  if (process.platform === "win32" && Number.isInteger(pid) && pid > 0) {
    try {
      const killer = spawn("taskkill", ["/PID", String(pid), "/T", "/F"], {
        windowsHide: true,
        stdio: "ignore",
      });
      killer.on("error", () => {
        try {
          proc.kill("SIGKILL");
        } catch {}
      });
      killer.on("exit", (code) => {
        if (code !== 0) {
          try {
            proc.kill("SIGKILL");
          } catch {}
        }
      });
      return;
    } catch {}
  }
  try {
    proc.kill("SIGKILL");
  } catch {}
}

export class WorkerTelaWin32 {
  constructor(caminhoScript, spawnFn = spawn) {
    this.caminhoScript = caminhoScript;
    this.spawnFn = spawnFn;
    this.proc = null;
    this.buffer = "";
    this.fila = Promise.resolve();
    this.emEspera = null;
    this.itensPorId = new Map();
  }

  iniciarSePreciso() {
    if (this.proc && !this.proc.killed && this.proc.exitCode === null) return;
    if (this.spawnFn === spawn && !fs.existsSync(this.caminhoScript)) {
      throw new Error(`Helper Win32 não encontrado em ${this.caminhoScript}`);
    }
    this.buffer = "";
    const proc = this.spawnFn(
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

  cancelar(id, motivo = "Execução cancelada pelo servidor.") {
    const ctrl = this.itensPorId.get(id);
    if (!ctrl) return false;
    ctrl.rejeitar?.(motivo);
    return true;
  }

  executar(payload, timeoutMs = TIMEOUT_TELA_MS, id = null) {
    const chave = id !== null && id !== undefined ? id : null;
    const ctrl = { cancelada: false, rejeitar: null };
    if (chave !== null) {
      this.itensPorId.set(chave, ctrl);
    }

    const tarefa = new Promise((resolve, reject) => {
      ctrl.rejeitar = (motivo) => {
        if (ctrl.cancelada) return;
        ctrl.cancelada = true;
        if (chave !== null && this.itensPorId.get(chave) === ctrl) {
          this.itensPorId.delete(chave);
        }
        reject(new Error(motivo || "Execução cancelada."));
      };

      this.fila = this.fila.then(
        () =>
          new Promise((resolveFila) => {
            if (ctrl.cancelada) {
              resolveFila();
              return;
            }
            try {
              this.iniciarSePreciso();
            } catch (err) {
              if (chave !== null && this.itensPorId.get(chave) === ctrl) {
                this.itensPorId.delete(chave);
              }
              reject(err);
              resolveFila();
              return;
            }
            const proc = this.proc;
            let finalizado = false;
            const terminar = (fn, arg) => {
              if (finalizado) return;
              finalizado = true;
              clearTimeout(timer);
              if (this.emEspera?.ctrl === ctrl) {
                this.emEspera = null;
              }
              if (chave !== null && this.itensPorId.get(chave) === ctrl) {
                this.itensPorId.delete(chave);
              }
              fn(arg);
              resolveFila();
            };

            const timer = setTimeout(() => {
              const estavaAtiva = this.emEspera?.ctrl === ctrl;
              if (this.proc === proc) this.proc = null;
              terminar(reject, new Error(`Tempo esgotado na ação pc_tela (${Math.round(timeoutMs / 1000)}s).`));
              if (estavaAtiva) matarArvoreProcessos(proc);
            }, timeoutMs);

            ctrl.rejeitar = (motivo) => {
              if (ctrl.cancelada) return;
              ctrl.cancelada = true;
              const estavaAtiva = this.emEspera?.ctrl === ctrl;
              if (estavaAtiva && this.proc === proc) this.proc = null;
              terminar(reject, new Error(motivo || "Execução cancelada."));
              if (estavaAtiva) matarArvoreProcessos(proc);
            };

            this.emEspera = {
              ctrl,
              resolve: (val) => terminar(resolve, val),
              reject: (err) => terminar(reject, err),
              timer,
            };
            proc.stdin.write(`${JSON.stringify(payload)}\n`, "utf8", (err) => {
              if (err) {
                terminar(reject, err);
              }
            });
          }),
      );
    });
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
    redirect: "error",
    signal: AbortSignal.timeout(12_000),
  });
  if (!res.ok) {
    registrar(`WARN reportar tarefa id=${id} status=${res.status}`);
  }
}

async function executarTelaValidada(cfg, v, aoConcluir) {
  if (emExecucao.has(v.id)) return;
  const inicio = Date.now();
  const entrada = {
    child: null,
    categoria: v.categoria,
    cancelada: false,
    expirou: false,
    cancelar: () => {
      entrada.cancelada = true;
      workerTela.cancelar(v.id, "Execução cancelada pelo servidor.");
    },
  };
  emExecucao.set(v.id, entrada);
  registrar(`TELA tarefa id=${v.id} op=${v.payloadTela.operacao}`);
  void reportarTarefa(cfg, v.id, {
    estado: "rodando",
    progresso: `Executando ${v.payloadTela.operacao} no PC Windows`,
    pct: 25,
  }).catch(() => {});

  try {
    const res = await workerTela.executar(v.payloadTela, v.timeoutMs, v.id);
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
    const estado = entrada.cancelada ? "cancelada" : "falhou";
    const msg = entrada.cancelada
      ? "Execução cancelada pelo servidor."
      : String(err?.message || err || "Erro no controle visual do PC.");
    registrar(`ERR TELA id=${v.id} estado=${estado} ${msg}`);
    await reportarTarefa(cfg, v.id, {
      estado,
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

  const entrada = {
    child,
    categoria: v.categoria,
    cancelada: false,
    expirou: false,
    cancelar: () => {
      entrada.cancelada = true;
      matarArvoreProcessos(child);
    },
  };
  emExecucao.set(v.id, entrada);
  registrar(`RUN tarefa id=${v.id} cwd=${v.cwd}`);
  void reportarTarefa(cfg, v.id, { estado: "rodando", progresso: "Executando no nó Windows", pct: 10 }).catch(() => {});

  const timer = setTimeout(() => {
    entrada.expirou = true;
    matarArvoreProcessos(child);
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
  const deteccao = await detectarAmbienteProcessador().catch(() => null);
  const payload = {
    versao: VERSAO_CONECTOR,
    so: "windows",
    arquitetura: os.arch() === "arm64" ? "arm64" : "x64",
    capacidades: montarCapacidadesHeartbeat(cfg.pastasPermitidas, Array.from(emExecucao.values()), deteccao),
    em_execucao: Array.from(emExecucao.keys()),
  };

  const res = await fetch(`${cfg.urlBase}/heartbeat`, {
    method: "POST",
    headers: cabecalhosNo(cfg.creds),
    body: JSON.stringify(payload),
    redirect: "error",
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
      if (typeof ativo.cancelar === "function") {
        try {
          ativo.cancelar();
        } catch {}
      } else {
        matarArvoreProcessos(ativo.child);
      }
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
