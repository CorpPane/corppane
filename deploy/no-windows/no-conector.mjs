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
export const VERSAO_CONECTOR = "0.7.1-docker-limites";
export const CONTAINER_MOTOR_PC_PADRAO = "corppane-no-pc";
export const MAX_PESADAS = 1;
export const MAX_LEVES = 4;
export const DOCKER_RUN_CPUS_TETO_PADRAO = 8;
export const DOCKER_RUN_MEMORIA_TETO_PADRAO_MIB = 9 * 1024;
export const DOCKER_RUN_CARGO_JOBS_TETO_PADRAO = 8;
export const DOCKER_RUN_MEMORIA_MIN_MIB = 512;
export const TRAVA_DOCKER_PADRAO = "C:\\wt\\_vez\\dono.txt";
const RESTART_POLICIES_FIXOS = new Set(["always", "unless-stopped"]);
const MAX_PROFUNDIDADE_RECURSAO_DOCKER = 4;
const RE_IMAGEM_DOCKER_SEGURA = /^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,180}$/;
const RE_ENV_NOME_SEGURO = /^[A-Z_][A-Z0-9_]{0,60}$/;
const TIMEOUT_PROBE_DOCKER_MS = 5_000;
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

const emExecucao = new Map(); // tarefa_id -> { child, categoria, usaDockerRun, cancelada, expirou }
const skipsRegistrados = new Set(); // "id:motivo" já logado
const falhasReportadas = new Set(); // tarefa_id cuja recusa local já foi reportada ao servidor
let iniciandoExclusiva = false;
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

function formatarCpusDocker(v) {
  const arred = Math.round(v * 100) / 100;
  if (Math.abs(arred - Math.trunc(arred)) < 1e-6) return String(Math.trunc(arred));
  return arred.toFixed(2).replace(/0+$/, "").replace(/\.$/, "");
}

export function resolverTetosDockerNo({ cpusLogicos = os.cpus().length, ramTotalMb = Math.round(os.totalmem() / 1_048_576) } = {}) {
  const cNum = Number(cpusLogicos);
  const maxCpus = Number.isFinite(cNum) && cNum > 0
    ? Math.max(1, Math.min(DOCKER_RUN_CPUS_TETO_PADRAO, cNum))
    : DOCKER_RUN_CPUS_TETO_PADRAO;
  const rNum = Number(ramTotalMb);
  const maxMemoriaMib = Number.isFinite(rNum) && rNum > 0
    ? Math.max(DOCKER_RUN_MEMORIA_MIN_MIB, Math.min(DOCKER_RUN_MEMORIA_TETO_PADRAO_MIB, Math.floor(rNum / 2)))
    : DOCKER_RUN_MEMORIA_TETO_PADRAO_MIB;
  const maxCargoJobs = Math.max(1, Math.min(DOCKER_RUN_CARGO_JOBS_TETO_PADRAO, Math.floor(maxCpus)));
  return {
    maxCpus,
    maxMemoriaMib,
    maxMemoriaBytes: maxMemoriaMib * 1024 * 1024,
    maxCargoJobs,
    cpusFormatado: formatarCpusDocker(maxCpus),
    memoriaFormatada: maxMemoriaMib % 1024 === 0 ? `${maxMemoriaMib / 1024}g` : `${maxMemoriaMib}m`,
  };
}

export function parsearCpusDocker(cru) {
  const s = String(cru ?? "").trim();
  if (!s || !/^\d+(?:\.\d+)?$/.test(s)) {
    return { ok: false, erro: `Valor de --cpus inválido ou dinâmico em docker run: ${cru}` };
  }
  const v = Number(s);
  if (!Number.isFinite(v) || v < 0) {
    return { ok: false, erro: `Valor de --cpus inválido em docker run: ${cru}` };
  }
  return { ok: true, valor: v };
}

export function parsearMemoriaDockerBytes(cru) {
  const s = String(cru ?? "").trim();
  if (!s) return { ok: false, erro: "Valor de --memory vazio em docker run não é permitido." };
  const m = /^(\d+(?:\.\d+)?)([a-zA-Z]*)$/.exec(s);
  if (!m) {
    return { ok: false, erro: `Valor de --memory inválido ou dinâmico em docker run: ${cru}` };
  }
  const num = Number(m[1]);
  const suf = m[2].toLowerCase();
  const multMapa = {
    "": 1,
    b: 1,
    k: 1024,
    kb: 1024,
    kib: 1024,
    m: 1024 * 1024,
    mb: 1024 * 1024,
    mib: 1024 * 1024,
    g: 1024 * 1024 * 1024,
    gb: 1024 * 1024 * 1024,
    gib: 1024 * 1024 * 1024,
    t: 1024 * 1024 * 1024 * 1024,
    tb: 1024 * 1024 * 1024 * 1024,
    tib: 1024 * 1024 * 1024 * 1024,
  };
  if (!(suf in multMapa) || !Number.isFinite(num) || num < 0) {
    return { ok: false, erro: `Unidade ou valor de --memory inválido em docker run: ${cru}` };
  }
  return { ok: true, bytes: Math.round(num * multMapa[suf]) };
}

function validarOuLimitarJobsDocker(cru, maxJobs) {
  const s = String(cru ?? "").trim();
  if (!/^\d+$/.test(s)) {
    return { ok: false, erro: `Valor de CARGO_BUILD_JOBS inválido ou dinâmico em docker run: ${cru}` };
  }
  const n = Number.parseInt(s, 10);
  const efetivo = !Number.isFinite(n) || n === 0 || n > maxJobs ? maxJobs : n;
  return { ok: true, valor: String(efetivo) };
}

function desofuscarEscapesShell(s) {
  return String(s || "").replace(/[\^`]/g, "");
}

function nomeExecutavelShell(tok) {
  const semAspas = String(tok || "").trim().replace(/^["']|["']$/g, "");
  const partes = semAspas.split(/[\\/]/);
  const folha = (partes[partes.length - 1] || semAspas).toLowerCase();
  return folha.replace(/\.(?:exe|cmd|bat)$/, "");
}

function comandoGerenciaTravaExterna(s) {
  const lower = String(s || "").toLowerCase();
  return lower.includes("_vez\\dono.txt") || lower.includes("_vez/dono.txt") || lower.includes("corppane-build-pc.mjs");
}

function comandoInvocaCorppaneBuildPc(s) {
  return String(s || "").toLowerCase().includes("corppane-build-pc.mjs");
}

function textoInvocaCargo(texto) {
  const lower = String(texto || "").toLowerCase();
  if (lower.includes("pc-cargo.sh")) return true;
  for (const parte of lower.split(/[^a-z0-9_.\-/\\]+/)) {
    if (!parte) continue;
    const segs = parte.split(/[\\/]/);
    const folha = segs[segs.length - 1];
    if (folha === "cargo" || folha === "cargo.exe") return true;
  }
  return false;
}

function tokenizarShellDocker(s) {
  const n = s.length;
  let i = 0;
  const out = [];
  while (i < n) {
    const ch = s[i];
    if (ch === " " || ch === "\t") {
      i++;
      continue;
    }
    if (ch === "\r" || ch === "\n") {
      const start = i++;
      if (ch === "\r" && i < n && s[i] === "\n") i++;
      out.push({ tipo: "sep", start, end: i });
      continue;
    }
    if (ch === "^" && i + 1 < n && (s[i + 1] === "|" || s[i + 1] === "&")) {
      out.push({ tipo: "sep", start: i, end: i + 2 });
      i += 2;
      continue;
    }
    if (ch === ";" || ch === "(" || ch === ")") {
      out.push({ tipo: "sep", start: i, end: i + 1 });
      i++;
      continue;
    }
    if (ch === "&" || ch === "|") {
      const start = i++;
      if (i < n && s[i] === ch) i++;
      out.push({ tipo: "sep", start, end: i });
      continue;
    }

    const start = i;
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i++;
      const innerStart = i;
      let texto = "";
      let innerEnd = n;
      while (i < n) {
        const c = s[i];
        if (quote === '"' && c === "\\" && i + 1 < n && (s[i + 1] === '"' || s[i + 1] === "\\")) {
          texto += s[i + 1];
          i += 2;
          continue;
        }
        if (c === quote) {
          if (quote === "'" && i + 1 < n && s[i + 1] === "'") {
            texto += "'";
            i += 2;
            continue;
          }
          innerEnd = i;
          i++;
          break;
        }
        texto += c;
        i++;
      }
      if (innerEnd === n) innerEnd = i;
      out.push({ tipo: "palavra", start, end: i, innerStart, innerEnd, texto, aspas: quote });
      continue;
    }

    let texto = "";
    let emAspas = null;
    while (i < n) {
      const c = s[i];
      if (emAspas) {
        if (emAspas === '"' && c === "\\" && i + 1 < n && (s[i + 1] === '"' || s[i + 1] === "\\")) {
          texto += s[i + 1];
          i += 2;
          continue;
        }
        if (c === emAspas) {
          if (emAspas === "'" && i + 1 < n && s[i + 1] === "'") {
            texto += "'";
            i += 2;
            continue;
          }
          emAspas = null;
          i++;
          continue;
        }
        texto += c;
        i++;
        continue;
      }
      if (c === " " || c === "\t" || c === "\r" || c === "\n" || c === ";" || c === "(" || c === ")" || c === "|") {
        break;
      }
      if (c === "&" && !(i > start && s[i - 1] === ">")) break;
      if (c === "^" && i + 1 < n && (s[i + 1] === "|" || s[i + 1] === "&")) break;
      if (c === '"' || c === "'") {
        emAspas = c;
        i++;
        continue;
      }
      texto += c;
      i++;
    }
    out.push({ tipo: "palavra", start, end: i, innerStart: start, innerEnd: i, texto, aspas: "" });
  }
  return out;
}

function aplicarEdicoesTexto(original, edicoes) {
  if (!edicoes.length) return original;
  const ordenadas = [...edicoes].sort((a, b) => a.start - b.start || a.end - b.end);
  let out = "";
  let cursor = 0;
  for (const ed of ordenadas) {
    if (ed.start < cursor || ed.end > original.length || ed.start > ed.end) continue;
    out += original.slice(cursor, ed.start) + ed.texto;
    cursor = ed.end;
  }
  return out + original.slice(cursor);
}

function ehFlagPsEncodedCommand(flagLower) {
  const limpo = flagLower.replace(/^[-/]+/, "");
  if (!limpo || limpo.startsWith("ex") || limpo.startsWith("ep")) return false;
  return "encodedcommand".startsWith(limpo) || limpo === "ec";
}

function ehFlagPsCommand(flagLower) {
  const limpo = flagLower.replace(/^[-/]+/, "");
  return Boolean(limpo) && "command".startsWith(limpo);
}

function ehFlagPsFile(flagLower) {
  const limpo = flagLower.replace(/^[-/]+/, "");
  return Boolean(limpo) && "file".startsWith(limpo);
}

function ehFlagPsComArg(flagLower) {
  const limpo = flagLower.replace(/^[-/]+/, "");
  return [
    "executionpolicy", "ep", "ex", "windowstyle", "w", "outputformat", "of",
    "inputformat", "if", "workingdirectory", "wd", "configurationname", "settingsfile", "custompipename",
  ].includes(limpo);
}

function decodificarPsEncodedCommand(b64) {
  const limpo = String(b64 || "").replace(/\s+/g, "");
  if (!limpo || limpo.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(limpo)) {
    return { ok: false, erro: "Parâmetro -EncodedCommand com Base64 inválido recusado pela política de docker run." };
  }
  const buf = Buffer.from(limpo, "base64");
  if (buf.length === 0 || buf.length % 2 !== 0) {
    return { ok: false, erro: "Parâmetro -EncodedCommand com UTF-16LE inválido recusado pela política de docker run." };
  }
  const texto = buf.toString("utf16le").replace(/^\uFEFF/, "");
  return { ok: true, texto };
}

function codificarPsEncodedCommand(script) {
  return Buffer.from(String(script || ""), "utf16le").toString("base64");
}

const FLAGS_DOCKER_GLOBAL_ARG = new Set([
  "-H", "--host", "-c", "--context", "--config", "-l", "--log-level", "--tlscacert", "--tlscert", "--tlskey",
]);
const FLAGS_DOCKER_RUN_BOOL = new Set([
  "--rm", "--init", "--detach", "--interactive", "--tty", "--privileged", "--read-only",
  "--publish-all", "--oom-kill-disable", "--sig-proxy", "--no-healthcheck", "--quiet",
  "--disable-content-trust", "--help", "--use-api-socket",
]);

function ehFlagDockerRunBool(flag) {
  if (FLAGS_DOCKER_RUN_BOOL.has(flag)) return true;
  if (flag.startsWith("-") && !flag.startsWith("--") && flag.length > 1) {
    return /^[ditPq]+$/.test(flag.slice(1));
  }
  return false;
}

function analisarDockerDiretoJs(seg, tetos, edicoes) {
  let i = 1;
  while (i < seg.length) {
    const arg = seg[i].texto;
    if (!arg.startsWith("-")) break;
    if (arg.includes("=")) i++;
    else if (FLAGS_DOCKER_GLOBAL_ARG.has(arg)) i += 2;
    else i++;
  }
  if (i >= seg.length) return { ok: true, usaDockerRun: false, gerenciaTravaExterna: false };
  const sub = seg[i].texto.toLowerCase();
  let runPosFim;
  let optIdx;
  if (sub === "run") {
    runPosFim = seg[i].end;
    optIdx = i + 1;
  } else if (sub === "container" && i + 1 < seg.length && seg[i + 1].texto.toLowerCase() === "run") {
    runPosFim = seg[i + 1].end;
    optIdx = i + 2;
  } else {
    return { ok: true, usaDockerRun: false, gerenciaTravaExterna: false };
  }

  let temCpus = false;
  let cpusEfetivo = tetos.maxCpus;
  let temMemory = false;
  const envsCargoJobs = [];

  while (optIdx < seg.length) {
    const tok = seg[optIdx];
    const arg = tok.texto;
    if (arg === "--") {
      optIdx++;
      break;
    }
    if (!arg.startsWith("-") || arg === "-") break;

    if (arg.startsWith("--cpus=")) {
      temCpus = true;
      const p = parsearCpusDocker(arg.slice(7));
      if (!p.ok) return p;
      if (p.valor <= 0 || p.valor > tetos.maxCpus) {
        edicoes.push({ start: tok.start, end: tok.end, texto: `--cpus=${tetos.cpusFormatado}` });
        cpusEfetivo = tetos.maxCpus;
      } else {
        cpusEfetivo = p.valor;
      }
      optIdx++;
      continue;
    }
    if (arg === "--cpus") {
      const prox = seg[optIdx + 1];
      if (!prox) return { ok: false, erro: "Flag --cpus sem valor em docker run." };
      temCpus = true;
      const p = parsearCpusDocker(prox.texto);
      if (!p.ok) return p;
      if (p.valor <= 0 || p.valor > tetos.maxCpus) {
        edicoes.push({ start: tok.start, end: prox.end, texto: `--cpus=${tetos.cpusFormatado}` });
        cpusEfetivo = tetos.maxCpus;
      } else {
        cpusEfetivo = p.valor;
      }
      optIdx += 2;
      continue;
    }

    const memInline = arg.startsWith("--memory=")
      ? arg.slice(9)
      : arg.startsWith("-m=")
        ? arg.slice(3)
        : arg.startsWith("-m") && !arg.startsWith("--") && arg.length > 2
          ? arg.slice(2)
          : null;
    if (memInline !== null) {
      temMemory = true;
      const p = parsearMemoriaDockerBytes(memInline);
      if (!p.ok) return p;
      if (p.bytes === 0 || p.bytes > tetos.maxMemoriaBytes) {
        edicoes.push({ start: tok.start, end: tok.end, texto: `--memory=${tetos.memoriaFormatada}` });
      }
      optIdx++;
      continue;
    }
    if (arg === "--memory" || arg === "-m") {
      const prox = seg[optIdx + 1];
      if (!prox) return { ok: false, erro: "Flag --memory/-m sem valor em docker run." };
      temMemory = true;
      const p = parsearMemoriaDockerBytes(prox.texto);
      if (!p.ok) return p;
      if (p.bytes === 0 || p.bytes > tetos.maxMemoriaBytes) {
        edicoes.push({ start: tok.start, end: prox.end, texto: `--memory=${tetos.memoriaFormatada}` });
      }
      optIdx += 2;
      continue;
    }

    if (arg.startsWith("--memory-swap=")) {
      const v = arg.slice(14).trim();
      let excede = v === "-1";
      if (!excede) {
        const p = parsearMemoriaDockerBytes(v);
        if (!p.ok) return p;
        excede = p.bytes === 0 || p.bytes > tetos.maxMemoriaBytes;
      }
      if (excede) {
        edicoes.push({ start: tok.start, end: tok.end, texto: `--memory-swap=${tetos.memoriaFormatada}` });
      }
      optIdx++;
      continue;
    }
    if (arg === "--memory-swap") {
      const prox = seg[optIdx + 1];
      if (!prox) return { ok: false, erro: "Flag --memory-swap sem valor em docker run." };
      const v = prox.texto.trim();
      let excede = v === "-1";
      if (!excede) {
        const p = parsearMemoriaDockerBytes(v);
        if (!p.ok) return p;
        excede = p.bytes === 0 || p.bytes > tetos.maxMemoriaBytes;
      }
      if (excede) {
        edicoes.push({ start: tok.start, end: prox.end, texto: `--memory-swap=${tetos.memoriaFormatada}` });
      }
      optIdx += 2;
      continue;
    }

    const envInline = arg.startsWith("--env=")
      ? arg.slice(6)
      : arg.startsWith("-e=")
        ? arg.slice(3)
        : arg.startsWith("-e") && !arg.startsWith("--") && arg.length > 2
          ? arg.slice(2)
          : null;
    if (envInline !== null) {
      if (envInline.startsWith("CARGO_BUILD_JOBS=")) {
        envsCargoJobs.push({ start: tok.start, end: tok.end, valor: envInline.slice(17) });
      } else if (envInline === "CARGO_BUILD_JOBS") {
        envsCargoJobs.push({ start: tok.start, end: tok.end, valor: null });
      }
      optIdx++;
      continue;
    }
    if (arg === "-e" || arg === "--env") {
      const prox = seg[optIdx + 1];
      if (prox) {
        if (prox.texto.startsWith("CARGO_BUILD_JOBS=")) {
          envsCargoJobs.push({ start: tok.start, end: prox.end, valor: prox.texto.slice(17) });
        } else if (prox.texto === "CARGO_BUILD_JOBS") {
          envsCargoJobs.push({ start: tok.start, end: prox.end, valor: null });
        }
        optIdx += 2;
      } else {
        optIdx++;
      }
      continue;
    }

    if (arg.includes("=") || ehFlagDockerRunBool(arg) || (arg.startsWith("-") && !arg.startsWith("--") && arg.length > 2)) {
      optIdx++;
    } else {
      optIdx += 2;
    }
  }

  const maxJobsEfetivo = Math.max(1, Math.min(tetos.maxCargoJobs, Math.floor(cpusEfetivo)));
  let temCargoJobs = false;
  for (const item of envsCargoJobs) {
    temCargoJobs = true;
    if (item.valor === null) {
      edicoes.push({ start: item.start, end: item.end, texto: `-e CARGO_BUILD_JOBS=${maxJobsEfetivo}` });
    } else {
      const lim = validarOuLimitarJobsDocker(item.valor, maxJobsEfetivo);
      if (!lim.ok) return lim;
      if (lim.valor !== item.valor.trim()) {
        edicoes.push({ start: item.start, end: item.end, texto: `-e CARGO_BUILD_JOBS=${lim.valor}` });
      }
    }
  }

  const containerInvocaCargo = optIdx + 1 < seg.length
    && seg.slice(optIdx + 1).some((t) => textoInvocaCargo(t.texto));

  const injecoes = [];
  if (!temCpus) injecoes.push(`--cpus=${tetos.cpusFormatado}`);
  if (!temMemory) injecoes.push(`--memory=${tetos.memoriaFormatada}`);
  if (!temCargoJobs && containerInvocaCargo) injecoes.push(`-e CARGO_BUILD_JOBS=${maxJobsEfetivo}`);
  if (injecoes.length > 0) {
    edicoes.push({ start: runPosFim, end: runPosFim, texto: ` ${injecoes.join(" ")}` });
  }
  return { ok: true, usaDockerRun: true, gerenciaTravaExterna: false };
}

function analisarEBlindarJs(s, tetos, profundidade = 0) {
  if (profundidade > MAX_PROFUNDIDADE_RECURSAO_DOCKER) {
    return { ok: false, erro: "Encadeamento excessivo de subshells ao validar política de docker run." };
  }
  const lowerTotal = s.toLowerCase();
  const mencionaDocker = lowerTotal.includes("docker") || desofuscarEscapesShell(lowerTotal).includes("docker");
  if (mencionaDocker && lowerTotal.includes("frombase64string")) {
    return { ok: false, erro: "Execução dinâmica de docker via FromBase64String é bloqueada no nó Desktop." };
  }

  const tokens = tokenizarShellDocker(s);
  const edicoes = [];
  let usaDockerRun = false;
  let gerenciaTravaExterna = comandoGerenciaTravaExterna(s);

  const analisarSubResto = (resto) => {
    if (!resto.length) return { ok: true, usaDockerRun: false, gerenciaTravaExterna: false };
    if (resto.length === 1 && resto[0].aspas) {
      const inner = analisarEBlindarJs(resto[0].texto, tetos, profundidade + 1);
      if (!inner.ok) return inner;
      if (inner.alterado) {
        edicoes.push({ start: resto[0].innerStart, end: resto[0].innerEnd, texto: inner.comando });
      }
      return inner;
    }
    const ini = resto[0].start;
    const fim = resto[resto.length - 1].end;
    const inner = analisarEBlindarJs(s.slice(ini, fim), tetos, profundidade + 1);
    if (!inner.ok) return inner;
    if (inner.alterado) edicoes.push({ start: ini, end: fim, texto: inner.comando });
    return inner;
  };

  let idx = 0;
  while (idx < tokens.length) {
    if (tokens[idx].tipo === "sep") {
      idx++;
      continue;
    }
    let fim = idx;
    while (fim < tokens.length && tokens[fim].tipo !== "sep") fim++;
    const seg = tokens.slice(idx, fim);
    idx = fim;

    let pos = 0;
    while (pos < seg.length) {
      const t = seg[pos];
      if (!t.aspas && (/^(?:[12]?>|<)/.test(t.texto) || /^[A-Za-z0-9_]+=/.test(t.texto))) {
        pos++;
        continue;
      }
      const tl = t.texto.toLowerCase();
      if (!t.aspas && (tl === "call" || tl === "else" || tl === "do")) {
        pos++;
        continue;
      }
      if (!t.aspas && tl === "env") {
        pos++;
        while (pos < seg.length) {
          const sub = seg[pos].texto;
          if (sub === "-u" || sub === "--unset") {
            pos += 2;
            continue;
          }
          if (sub.startsWith("-") || /^[A-Za-z0-9_]+=/.test(sub)) {
            pos++;
            continue;
          }
          break;
        }
        continue;
      }
      if (!t.aspas && tl === "if") {
        let j = pos + 1;
        if (seg[j] && seg[j].texto.toLowerCase() === "not") j++;
        if (seg[j] && (seg[j].texto.toLowerCase() === "exist" || seg[j].texto.toLowerCase() === "defined") && j + 2 <= seg.length) {
          pos = j + 2;
          continue;
        }
      }
      break;
    }
    if (pos >= seg.length) continue;

    const cmdRaw = seg[pos].texto;
    const exeCru = nomeExecutavelShell(cmdRaw);
    const exeDesof = nomeExecutavelShell(desofuscarEscapesShell(cmdRaw));
    if (exeCru !== "docker" && exeDesof === "docker") {
      return { ok: false, erro: "Invocação ofuscada de docker recusada no nó Desktop." };
    }

    let segRes = { ok: true, usaDockerRun: false, gerenciaTravaExterna: false };
    if (["start-process", "saps", "start", "iex", "invoke-expression"].includes(exeCru)) {
      const restoTxt = desofuscarEscapesShell(seg.slice(pos + 1).map((t) => t.texto).join(" ")).toLowerCase();
      if (restoTxt.includes("docker")) {
        return { ok: false, erro: "Invocação indireta ou dinâmica de docker (Start-Process/start/Invoke-Expression) é bloqueada no nó Desktop." };
      }
    } else if (exeCru === "cmd") {
      let j = pos + 1;
      while (j < seg.length) {
        const al = seg[j].texto.toLowerCase();
        if (al === "/c" || al === "/k") {
          segRes = analisarSubResto(seg.slice(j + 1));
          break;
        }
        if (al.startsWith("/")) j++;
        else break;
      }
    } else if (["sh", "bash", "zsh", "dash", "ash"].includes(exeCru)) {
      let j = pos + 1;
      while (j < seg.length) {
        const a = seg[j].texto;
        if (a === "-c" || (a.startsWith("-") && !a.startsWith("--") && a.endsWith("c"))) {
          if (seg[j + 1]) {
            const inner = analisarEBlindarJs(seg[j + 1].texto, tetos, profundidade + 1);
            if (!inner.ok) return inner;
            if (inner.alterado) {
              edicoes.push({ start: seg[j + 1].innerStart, end: seg[j + 1].innerEnd, texto: inner.comando });
            }
            segRes = inner;
          }
          break;
        }
        if (a === "-o" || a === "+o") j += 2;
        else if (a.startsWith("-")) j++;
        else break;
      }
    } else if (exeCru === "powershell" || exeCru === "pwsh") {
      let j = pos + 1;
      while (j < seg.length) {
        const al = seg[j].texto.toLowerCase();
        if (al.startsWith("-") || al.startsWith("/")) {
          if (ehFlagPsEncodedCommand(al)) {
            const prox = seg[j + 1];
            if (!prox) return { ok: false, erro: "Parâmetro -EncodedCommand sem valor recusado pela política de docker run." };
            const dec = decodificarPsEncodedCommand(prox.texto);
            if (!dec.ok) return dec;
            const inner = analisarEBlindarJs(dec.texto, tetos, profundidade + 1);
            if (!inner.ok) return inner;
            if (inner.usaDockerRun && inner.alterado) {
              edicoes.push({ start: prox.start, end: prox.end, texto: codificarPsEncodedCommand(inner.comando) });
            }
            segRes = inner;
            break;
          }
          if (ehFlagPsCommand(al)) {
            segRes = analisarSubResto(seg.slice(j + 1));
            break;
          }
          if (ehFlagPsFile(al)) break;
          if (ehFlagPsComArg(al)) j += 2;
          else j++;
          continue;
        }
        if (!al.endsWith(".ps1")) {
          segRes = analisarSubResto(seg.slice(j));
        }
        break;
      }
    } else if (exeCru === "docker") {
      segRes = analisarDockerDiretoJs(seg.slice(pos), tetos, edicoes);
    }

    if (!segRes.ok) return segRes;
    if (segRes.usaDockerRun) usaDockerRun = true;
    if (segRes.gerenciaTravaExterna) gerenciaTravaExterna = true;
  }

  const alterado = edicoes.length > 0;
  const comando = alterado ? aplicarEdicoesTexto(s, edicoes) : s;
  return { ok: true, comando, usaDockerRun, alterado, gerenciaTravaExterna };
}

export function blindarComandoDockerRun(comando, opts = {}) {
  const texto = String(comando || "");
  const tetos = opts.tetos || resolverTetosDockerNo(opts);
  const res = analisarEBlindarJs(texto, tetos, 0);
  if (!res.ok) return res;
  const usaScriptBuild = comandoInvocaCorppaneBuildPc(res.comando);
  return {
    ok: true,
    comando: res.comando,
    usaDockerRun: res.usaDockerRun || usaScriptBuild,
    alterado: res.alterado,
    gerenciaTravaExterna: res.gerenciaTravaExterna || comandoGerenciaTravaExterna(texto),
    tetos,
  };
}

export function montarArgsDockerImagem({ imagem, comando, cwd, env = null, tetos = resolverTetosDockerNo() } = {}) {
  const img = String(imagem || "").trim();
  if (!img || !RE_IMAGEM_DOCKER_SEGURA.test(img)) {
    return { ok: false, erro: `Imagem Docker inválida: ${imagem}` };
  }
  const envLimpo = {};
  if (env && typeof env === "object") {
    for (const [k, v] of Object.entries(env)) {
      if (!RE_ENV_NOME_SEGURO.test(k)) {
        return { ok: false, erro: `Variável de ambiente inválida em dockerImagem: ${k}` };
      }
      if (k === "CARGO_BUILD_JOBS") {
        const lim = validarOuLimitarJobsDocker(v, tetos.maxCargoJobs);
        if (!lim.ok) return lim;
        envLimpo[k] = lim.valor;
      } else {
        envLimpo[k] = String(v ?? "");
      }
    }
  }
  if (!("CARGO_BUILD_JOBS" in envLimpo) && textoInvocaCargo(comando)) {
    envLimpo.CARGO_BUILD_JOBS = String(tetos.maxCargoJobs);
  }
  const args = [
    "run",
    "--rm",
    `--cpus=${tetos.cpusFormatado}`,
    `--memory=${tetos.memoriaFormatada}`,
    "-w",
    "/work",
    "-v",
    `${cwd}:/work`,
  ];
  for (const [k, v] of Object.entries(envLimpo)) {
    args.push("-e", `${k}=${v}`);
  }
  args.push(img, "sh", "-c", String(comando || ""));
  return { ok: true, args, env: envLimpo, dockerCpus: tetos.cpusFormatado, dockerMemory: tetos.memoriaFormatada };
}

export async function verificarContainersEfemerosAtivos(execFileFn = execFile, timeoutMs = TIMEOUT_PROBE_DOCKER_MS) {
  const ps = await executarProbe(execFileFn, "docker", ["ps", "-q"], timeoutMs);
  if (!ps.ok) {
    return { ok: false, erro: "docker ps falhou ou expirou ao verificar containers ativos.", ativos: [] };
  }
  const ids = ps.stdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (ids.length === 0) {
    return { ok: true, ativos: [] };
  }
  const insp = await executarProbe(
    execFileFn,
    "docker",
    ["inspect", "--format", "{{.Id}}|{{.Name}}|{{.HostConfig.RestartPolicy.Name}}|{{.Config.Image}}", ...ids],
    timeoutMs,
  );
  if (!insp.ok) {
    return { ok: false, erro: "docker inspect falhou ou expirou ao conferir RestartPolicy.", ativos: [] };
  }
  const efemeros = [];
  for (const linha of insp.stdout.split(/\r?\n/)) {
    const t = linha.trim();
    if (!t) continue;
    const [cid = "", nome = "", restart = "", imagem = ""] = t.split("|");
    if (RESTART_POLICIES_FIXOS.has(restart.trim().toLowerCase())) {
      continue;
    }
    efemeros.push({ id: cid.slice(0, 12), nome, restart: restart || "no", imagem });
  }
  return { ok: true, ativos: efemeros };
}

export function adquirirTravaDockerArquivo(travaArquivo, assinatura, fsDeps = fs) {
  try {
    fsDeps.mkdirSync(path.dirname(travaArquivo), { recursive: true });
    fsDeps.writeFileSync(travaArquivo, `${assinatura}\n`, { encoding: "utf8", flag: "wx" });
    return { ok: true, ocupada: false, dono: assinatura };
  } catch (err) {
    if (err?.code === "EEXIST") {
      let dono = "(ocupada)";
      try {
        dono = String(fsDeps.readFileSync(travaArquivo, "utf8") || "").trim() || "(sem identificação)";
      } catch {}
      return { ok: false, ocupada: true, dono };
    }
    return { ok: false, ocupada: false, erro: err?.message || String(err) };
  }
}

export function liberarTravaDockerArquivo(travaArquivo, assinatura, fsDeps = fs) {
  try {
    const atual = String(fsDeps.readFileSync(travaArquivo, "utf8") || "").trim();
    if (atual !== String(assinatura || "").trim()) return false;
    fsDeps.rmSync(travaArquivo, { force: true });
    return true;
  } catch {
    return false;
  }
}

export function selecionarProximasTarefas(
  validadas,
  { ativos = [], maxPesadas = MAX_PESADAS, maxLeves = MAX_LEVES } = {},
) {
  let rodandoPesadas = 0;
  let rodandoLeves = 0;
  for (const t of ativos) {
    if (t?.categoria === "pesado" || t?.usaDockerRun) rodandoPesadas++;
    else rodandoLeves++;
  }
  const aceitas = [];
  const adiadas = [];
  for (const v of validadas) {
    const ehExclusiva = v.categoria === "pesado" || Boolean(v.usaDockerRun);
    if (ehExclusiva) {
      if (rodandoPesadas >= maxPesadas) {
        adiadas.push({ tarefa: v, motivo: "fila_pesado_ou_docker_ocupada" });
        continue;
      }
      rodandoPesadas++;
      aceitas.push(v);
    } else {
      if (rodandoLeves >= maxLeves) {
        adiadas.push({ tarefa: v, motivo: "fila_leve_ocupada" });
        continue;
      }
      rodandoLeves++;
      aceitas.push(v);
    }
  }
  return { aceitas, adiadas };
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
  const tetos = deps.tetos || resolverTetosDockerNo();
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

  const blind = blindarComandoDockerRun(comando, { tetos });
  if (!blind.ok) {
    return { ok: false, motivo: `docker_run_bloqueado:${blind.erro}`, reportarFalha: true, erro: blind.erro };
  }

  const dockerImagem = String(spec.dockerImagem || spec.docker_imagem || "").trim();
  if (dockerImagem) {
    const mont = montarArgsDockerImagem({
      imagem: dockerImagem,
      comando: blind.comando,
      cwd: cwdResolvido,
      env: spec.env || null,
      tetos,
    });
    if (!mont.ok) {
      return { ok: false, motivo: `docker_imagem_invalida:${mont.erro}`, reportarFalha: true, erro: mont.erro };
    }
    return {
      ok: true,
      tipo: "docker",
      id,
      categoria: "pesado",
      usaDockerRun: true,
      gerenciaTravaExterna: false,
      cwd: cwdResolvido,
      comando: blind.comando,
      dockerImagem,
      dockerArgs: mont.args,
      dockerCpus: mont.dockerCpus,
      dockerMemory: mont.dockerMemory,
      timeoutMs,
    };
  }

  const usaDockerRun = Boolean(blind.usaDockerRun || spec.dockerTravaExclusiva || spec.docker_trava_exclusiva);
  const categoriaFinal = usaDockerRun ? "pesado" : categoria;
  return {
    ok: true,
    tipo: "comando",
    id,
    categoria: categoriaFinal,
    usaDockerRun,
    gerenciaTravaExterna: Boolean(blind.gerenciaTravaExterna),
    cwd: cwdResolvido,
    comando: blind.comando,
    timeoutMs,
  };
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

function executarTarefaValidada(cfg, v, aoConcluir, travaReservada = null) {
  if (v.tipo === "tela") {
    void executarTelaValidada(cfg, v, aoConcluir);
    return;
  }
  if (emExecucao.has(v.id)) {
    if (travaReservada) liberarTravaDockerArquivo(travaReservada.arquivo, travaReservada.assinatura);
    return;
  }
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

  const child = v.tipo === "docker"
    ? spawn("docker", v.dockerArgs, {
        cwd: v.cwd,
        windowsHide: true,
        stdio: ["ignore", "pipe", "pipe"],
      })
    : spawn("cmd.exe", ["/d", "/s", "/c", v.comando], {
        cwd: v.cwd,
        windowsHide: true,
        stdio: ["ignore", "pipe", "pipe"],
      });

  const entrada = {
    child,
    categoria: v.categoria,
    usaDockerRun: Boolean(v.usaDockerRun),
    cancelada: false,
    expirou: false,
    cancelar: () => {
      entrada.cancelada = true;
      matarArvoreProcessos(child);
    },
  };
  emExecucao.set(v.id, entrada);
  registrar(`RUN tarefa id=${v.id} tipo=${v.tipo} cat=${v.categoria} docker=${Boolean(v.usaDockerRun)} cwd=${v.cwd}`);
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
    if (travaReservada) {
      liberarTravaDockerArquivo(travaReservada.arquivo, travaReservada.assinatura);
    }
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
  const validadas = [];
  for (const tarefa of listaPendentes) {
    const tid = Number(tarefa?.id || 0);
    if (emExecucao.has(tid)) continue;
    const v = validarTarefaLocal(tarefa, cfg.pastasPermitidas);
    if (!v.ok) {
      registrarSkip(tarefa?.id ?? "?", v.motivo);
      if (v.reportarFalha && tid > 0 && !falhasReportadas.has(tid)) {
        falhasReportadas.add(tid);
        void reportarTarefa(cfg, tid, {
          estado: "falhou",
          erro: v.erro || v.motivo,
          codigo_saida: 1,
        }).catch(() => {});
      }
      continue;
    }
    validadas.push(v);
  }

  const { aceitas: candidatas } = selecionarProximasTarefas(validadas, {
    ativos: Array.from(emExecucao.values()),
    maxPesadas: MAX_PESADAS,
    maxLeves: MAX_LEVES,
  });

  const travaArq = String(process.env.CORPPANE_DOCKER_TRAVA || TRAVA_DOCKER_PADRAO).trim();
  for (const v of candidatas) {
    const ehExclusiva = v.categoria === "pesado" || Boolean(v.usaDockerRun);
    if (ehExclusiva && iniciandoExclusiva) {
      continue;
    }
    if (v.usaDockerRun) {
      iniciandoExclusiva = true;
      let travaReservada = null;
      try {
        if (fs.existsSync(travaArq)) {
          registrar(`DEFER tarefa id=${v.id} motivo=trava_docker_ocupada:${travaArq}`);
          continue;
        }
        const chk = await verificarContainersEfemerosAtivos();
        if (!chk.ok) {
          registrar(`DEFER tarefa id=${v.id} motivo=${chk.erro}`);
          continue;
        }
        if (chk.ativos.length > 0) {
          const nomes = chk.ativos.map((c) => `${c.id}:${c.imagem}`).join(",");
          registrar(`DEFER tarefa id=${v.id} motivo=container_efemero_ativo:${nomes}`);
          continue;
        }
        if (!v.gerenciaTravaExterna) {
          const assinatura = `corppane-no:${v.id}:pid=${process.pid}`;
          const aq = adquirirTravaDockerArquivo(travaArq, assinatura);
          if (!aq.ok) {
            registrar(`DEFER tarefa id=${v.id} motivo=trava_docker_concorrente:${aq.dono || aq.erro}`);
            continue;
          }
          travaReservada = { arquivo: travaArq, assinatura };
        }
        aceitas++;
        executarTarefaValidada(cfg, v, aoConcluirTarefa, travaReservada);
      } finally {
        iniciandoExclusiva = false;
      }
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
