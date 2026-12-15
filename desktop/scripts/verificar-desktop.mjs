#!/usr/bin/env node
// Validador estatico da casca Desktop Tauri 2 (CADERNO-TELA-N5 D-1..D-26, CADERNO-9 CM-36..CM-46).
// Zero dependencias externas (apenas Node 22 stdlib).
//
// Uso:
//   node desktop/scripts/verificar-desktop.mjs --checar
//   node desktop/scripts/verificar-desktop.mjs --checar --json
//   node desktop/scripts/verificar-desktop.mjs --desktop <dir> --checar --json

import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import { dirname, extname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const ESTE_ARQUIVO = fileURLToPath(import.meta.url);
const DESKTOP_DIR_PADRAO = resolve(dirname(ESTE_ARQUIVO), "..");
export const LIMITE_GZIP_PONTE_BYTES = 3072;

const ORIGENS_TAURI_INTERNAS_CSP = new Set([
  "http://ipc.localhost",
  "http://orq-midia.localhost",
]);

// Só a tela: a janela principal abre a pagina local configurar.html e o endereco do
// portal vem do portal.json que a pessoa grava na 1a abertura. Nenhuma URL remota no conf; a
// excecao estreita da fatia 1 saiu junto com a URL embutida.

const PERMISSOES_PROIBIDAS = [
  /^fs:/i,
  /^shell:/i,
  /^http:/i,
  /^dialog:/i,
  /^opener:/i,
  /^process:/i,
  /^core:window:/i,
  /^core:webview:/i,
  /devtools/i,
  /\*/,
  /allow-(?:execute|spawn|open|fetch|read-file|write-file|remove|mkdir|rename)/i,
];

const PERMISSOES_CORE_PERMITIDAS = new Set([
  "core:event:allow-listen",
  "core:event:allow-unlisten",
]);

const EVENTOS_FECHADOS_CM42 = [
  "app:fechar_solicitado",
  "app:rede_mudou",
  "app:retomou",
  "app:segundo_plano",
  "app:sessao_revogada",
  "desktop:arquivos_soltos",
  "desktop:atalho",
  "push:abrir",
  "share:recebido",
];

const COMANDOS_EVENTO_FECHADOS = [
  "plugin:event|listen",
  "plugin:event|unlisten",
];

const CRATES_PROIBIDAS_CARGO = [
  "mupdf",
  "poppler",
  "ghostscript",
  "ece",
  "openssl-sys",
  "agpl",
  "gpl",
  "lgpl",
];

// Padroes construidos com classes de caractere para nao disparar falso-positivo em varredura literal.
const REGRAS_PROIBIDAS_CODIGO = [
  { id: "shell_cmd", re: /\b[c]md(?:\.exe)?\s+\/[c]\b|\b[c]md\.exe\b/i, descricao: "Invocacao proibida de interpretador de comandos Windows (R1-DSK-06)" },
  { id: "shell_ps", re: /\b[p]owershell(?:\.exe)?\b|\b[p]wsh(?:\.exe)?\b/i, descricao: "Invocacao proibida de shell de script Windows (R1-DSK-06/R1-DSK-07)" },
  { id: "dom_innerhtml", re: /\b(?:[i]nnerHTML|[o]uterHTML|[i]nsertAdjacentHTML|[d]ocument\.write)\b/, descricao: "Manipulacao insegura de HTML (R-7/PS-C3)" },
  { id: "dom_inline_style", re: /\.[s]tyle\.[a-zA-Z]|\belement\.[s]tyle\b/, descricao: "Uso proibido de estilo inline via DOM (R-7/PS-C3)" },
  { id: "js_eval", re: /\b[e]val\s*\(|\bnew\s+[F]unction\s*\(/, descricao: "Execucao dinamica de codigo proibida (CSP)" },
  { id: "pipe_shell", re: /\b(?:[c]url|[w]get)\b[^\n|]*\|\s*(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?(?:env\s+)?(?:ba|da|z|a|k)?sh\b|\b[i]rm\b[^\n|]*\|\s*[i]ex\b/i, descricao: "Auto-update ou execucao sem assinatura (P14)" },
];

const REGRAS_P10_P14 = [
  { id: "p14_caminho", re: /\/(?:opt|etc|srv|var\/lib)\/[r]atoeira\b/i },
  { id: "p14_porta_6768", re: /\b127\.0\.0\.1:67[6]8\b/i },
  { id: "p14_uid", re: /\b[a]pp-orquestrador\b/i },
  { id: "p14_artefato", re: /\b[r]atoeira-[a-z0-9._@-]+/i },
  { id: "p14_header", re: /\bx-[r]atoeira-[a-z0-9_-]*/i },
  { id: "p14_window", re: /\bwindow\.[r]atoeira\b/i },
  { id: "p14_rota", re: /\/_[r]atoeira\b/i },
  { id: "p10_terceiros", re: /\b(?:[d]obralabs|[a]gentes\.chat|[p]ixel[-_]?orbit|[c]sseocao)\b/i },
];

function normRel(base, caminho) {
  return relative(base, caminho).split(sep).join("/");
}

function listarArquivos(dir, opcoes = {}) {
  const { ignorar = new Set(["target", "node_modules", ".git"]) } = opcoes;
  const arquivos = [];
  const symlinks = [];
  if (!existsSync(dir)) return { arquivos, symlinks };
  const andar = (atual) => {
    for (const ent of readdirSync(atual, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const cheio = join(atual, ent.name);
      const st = lstatSync(cheio);
      if (st.isSymbolicLink()) {
        symlinks.push(cheio);
        continue;
      }
      if (ent.isDirectory()) {
        if (ignorar.has(ent.name)) continue;
        andar(cheio);
      } else if (ent.isFile()) {
        arquivos.push(cheio);
      }
    }
  };
  andar(dir);
  return { arquivos, symlinks };
}

function contemChaveRecursiva(valor, chaveAlvo, trilha = "$") {
  const achados = [];
  const visitar = (v, caminho) => {
    if (!v || typeof v !== "object") return;
    if (Array.isArray(v)) {
      v.forEach((item, idx) => visitar(item, `${caminho}[${idx}]`));
      return;
    }
    for (const k of Object.keys(v)) {
      const prox = `${caminho}.${k}`;
      if (k === chaveAlvo) achados.push(prox);
      visitar(v[k], prox);
    }
  };
  visitar(valor, trilha);
  return achados;
}

function contemUrlRemota(valor, caminhosCspPermitidos = new Set()) {
  const achados = [];
  const visitar = (v, caminho) => {
    if (typeof v === "string") {
      const matches = [...v.matchAll(/\b(?:https?|wss?):\/\/[^\s;'"]+/gi)];
      for (const m of matches) {
        const url = m[0];
        if (caminhosCspPermitidos.has(caminho) && ORIGENS_TAURI_INTERNAS_CSP.has(url)) {
          continue;
        }
        achados.push({ caminho, valor: url });
      }
      return;
    }
    if (!v || typeof v !== "object") return;
    if (Array.isArray(v)) {
      v.forEach((item, idx) => visitar(item, `${caminho}[${idx}]`));
      return;
    }
    for (const [k, x] of Object.entries(v)) visitar(x, `${caminho}.${k}`);
  };
  visitar(valor, "$");
  return achados;
}

function parseCsp(csp) {
  const mapa = new Map();
  if (typeof csp !== "string") return mapa;
  for (const parte of csp.split(";")) {
    const limpa = parte.trim();
    if (!limpa) continue;
    const [dir, ...vals] = limpa.split(/\s+/);
    mapa.set(dir.toLowerCase(), vals);
  }
  return mapa;
}

function validarDiretivasCsp(csp, campo, violacoes) {
  if (typeof csp !== "string" || !csp.trim()) {
    violacoes.push({ regra: "csp_ausente", arquivo: "tauri.conf.json", detalhe: `${campo} ausente ou vazio` });
    return;
  }
  const dirs = parseCsp(csp);
  const checarIgual = (nome, esperado) => {
    const atual = dirs.get(nome);
    if (!atual || atual.join(" ") !== esperado) {
      violacoes.push({
        regra: "csp_diretiva",
        arquivo: "tauri.conf.json",
        detalhe: `${campo}: diretiva "${nome}" deve ser "${esperado}" (atual: "${atual ? atual.join(" ") : "ausente"}")`,
      });
    }
  };

  checarIgual("default-src", "'self'");
  checarIgual("script-src", "'self'");
  checarIgual("style-src", "'self'");
  checarIgual("connect-src", "'self' ipc: http://ipc.localhost");
  checarIgual("img-src", "'self' data: blob: orq-midia: http://orq-midia.localhost");
  checarIgual("media-src", "'self' orq-midia: http://orq-midia.localhost");
  checarIgual("frame-src", "'self' orq-midia: http://orq-midia.localhost");
  checarIgual("worker-src", "'self'");
  checarIgual("object-src", "'none'");
  checarIgual("base-uri", "'none'");
  checarIgual("require-trusted-types-for", "'script'");
  checarIgual("trusted-types", "nucleo");

  for (const [dir, vals] of dirs.entries()) {
    for (const v of vals) {
      if (/'unsafe-(?:inline|eval)'/i.test(v)) {
        violacoes.push({
          regra: "csp_unsafe",
          arquivo: "tauri.conf.json",
          detalhe: `${campo}: valor proibido "${v}" em "${dir}"`,
        });
      }
      if ((/^(?:https?|wss?):/i.test(v) && !ORIGENS_TAURI_INTERNAS_CSP.has(v)) || v === "*") {
        violacoes.push({
          regra: "csp_origem_externa",
          arquivo: "tauri.conf.json",
          detalhe: `${campo}: origem externa ou curinga "${v}" em "${dir}"`,
        });
      }
    }
  }
}

export function auditarTauriConf(desktopDir) {
  const violacoes = [];
  const confPath = join(desktopDir, "tauri.conf.json");
  if (!existsSync(confPath)) {
    violacoes.push({ regra: "tauri_conf_ausente", arquivo: "tauri.conf.json", detalhe: "Arquivo tauri.conf.json ausente" });
    return { ok: false, violacoes };
  }

  let conf;
  try {
    conf = JSON.parse(readFileSync(confPath, "utf8"));
  } catch (err) {
    violacoes.push({ regra: "tauri_conf_json", arquivo: "tauri.conf.json", detalhe: `JSON invalido: ${err.message}` });
    return { ok: false, violacoes };
  }

  if (conf.build && "devUrl" in conf.build) {
    violacoes.push({ regra: "tauri_dev_url_proibida", arquivo: "tauri.conf.json", detalhe: "build.devUrl proibido na casca de producao" });
  }
  const camposCsp = new Set(["$.app.security.csp", "$.app.security.devCsp"]);
  for (const u of contemUrlRemota(conf, camposCsp)) {
    violacoes.push({ regra: "tauri_url_remota", arquivo: "tauri.conf.json", detalhe: `URL remota proibida em ${u.caminho}: ${u.valor}` });
  }

  const app = conf.app ?? {};
  if (app.withGlobalTauri !== false) {
    violacoes.push({ regra: "tauri_global_proibido", arquivo: "tauri.conf.json", detalhe: "app.withGlobalTauri deve ser estritamente false" });
  }

  const sec = app.security ?? {};
  if (sec.assetProtocol?.enable !== false) {
    violacoes.push({ regra: "asset_protocol_proibido", arquivo: "tauri.conf.json", detalhe: "app.security.assetProtocol.enable deve ser estritamente false (D-20, D-24)" });
  }
  if (sec.pattern?.use !== "isolation" || sec.pattern?.options?.dir !== "isolation-dist") {
    violacoes.push({
      regra: "isolation_pattern_ausente",
      arquivo: "tauri.conf.json",
      detalhe: 'app.security.pattern deve ser { "use": "isolation", "options": { "dir": "isolation-dist" } }',
    });
  }
  if (sec.dangerousDisableAssetCspModification !== false) {
    violacoes.push({
      regra: "csp_mod_desabilitada",
      arquivo: "tauri.conf.json",
      detalhe: "app.security.dangerousDisableAssetCspModification deve ser false",
    });
  }
  if (sec.freezePrototype !== true) {
    violacoes.push({
      regra: "freeze_prototype",
      arquivo: "tauri.conf.json",
      detalhe: "app.security.freezePrototype deve ser true",
    });
  }
  if (!Array.isArray(sec.capabilities) || sec.capabilities.length !== 1 || sec.capabilities[0] !== "principal") {
    violacoes.push({
      regra: "capabilities_lista",
      arquivo: "tauri.conf.json",
      detalhe: 'app.security.capabilities deve conter exclusivamente ["principal"]',
    });
  }

  validarDiretivasCsp(sec.csp, "app.security.csp", violacoes);
  if ("devCsp" in sec) {
    validarDiretivasCsp(sec.devCsp, "app.security.devCsp", violacoes);
  }

  const janelas = Array.isArray(app.windows) ? app.windows : [];
  if (janelas.length !== 1 || janelas[0]?.label !== "principal") {
    violacoes.push({
      regra: "janela_principal",
      arquivo: "tauri.conf.json",
      detalhe: 'app.windows deve declarar exatamente 1 janela inicial com label "principal"',
    });
  } else {
    const j = janelas[0];
    if (j.visible !== false) {
      violacoes.push({
        regra: "janela_visivel_inicial",
        arquivo: "tauri.conf.json",
        detalhe: "Janela principal deve iniciar com visible: false (criacao/hibernacao sob demanda na bandeja 24/7)",
      });
    }
    if (j.devtools === true) {
      violacoes.push({
        regra: "janela_devtools_proibido",
        arquivo: "tauri.conf.json",
        detalhe: "devtools deve ser false na configuracao de janela (D-24)",
      });
    }
    if (j.minHeight !== 600) {
      violacoes.push({
        regra: "janela_min_height",
        arquivo: "tauri.conf.json",
        detalhe: `minHeight deve ser 600 (alinhado a ALTURA_MINIMA_JANELA em D2-A; atual: ${j.minHeight})`,
      });
    }
  }

  const targets = conf.bundle?.targets;
  if (
    targets === "all" ||
    (Array.isArray(targets) && targets.some((t) => String(t).toLowerCase() === "msix")) ||
    String(targets ?? "").toLowerCase() === "msix"
  ) {
    violacoes.push({
      regra: "bundle_msix_proibido",
      arquivo: "tauri.conf.json",
      detalhe: "Empacotamento MSIX e proibido (D-4)",
    });
  }

  return { ok: violacoes.length === 0, violacoes };
}

function parsearPermissoesToml(texto) {
  const semComentarios = texto.replace(/#[^\n]*/g, "");
  const blocos = semComentarios.split(/^\s*\[\[permission\]\]\s*$/m).slice(1);
  const saida = [];
  for (const bloco of blocos) {
    const id = /^\s*identifier\s*=\s*"([^"]+)"/m.exec(bloco)?.[1] ?? null;
    const allowMatch = /commands\.allow\s*=\s*\[([\s\S]*?)\]/m.exec(bloco);
    const allow = allowMatch
      ? [...allowMatch[1].matchAll(/"([^"]+)"/g)].map((m) => m[1])
      : [];
    saida.push({ identifier: id, allow });
  }
  return saida;
}

export function auditarCapabilities(desktopDir) {
  const violacoes = [];
  const capDir = join(desktopDir, "capabilities");
  const permDir = join(desktopDir, "permissions");

  if (!existsSync(capDir)) {
    violacoes.push({ regra: "capabilities_dir_ausente", arquivo: "capabilities/", detalhe: "Diretorio capabilities/ ausente" });
    return { ok: false, comandos_permissao: [], violacoes };
  }

  const permissoesLocais = new Map();
  const comandosPermitidos = new Set();

  if (!existsSync(permDir)) {
    violacoes.push({ regra: "permissoes_dir_ausente", arquivo: "permissions/", detalhe: "Diretorio permissions/ ausente" });
  } else {
    const { arquivos: permArqs } = listarArquivos(permDir);
    for (const naoToml of permArqs.filter((a) => !a.endsWith(".toml"))) {
      violacoes.push({
        regra: "permissao_formato_toml_obrigatorio",
        arquivo: normRel(desktopDir, naoToml),
        detalhe: "No Tauri v2 (tauri-utils::acl), arquivos em permissions/ devem ser estritamente .toml com [[permission]] (D2C-01)",
      });
    }
    const permTomls = permArqs.filter((a) => a.endsWith(".toml"));
    if (permTomls.length === 0) {
      violacoes.push({ regra: "permissoes_vazio", arquivo: "permissions/", detalhe: "Nenhum arquivo .toml em permissions/" });
    }
    for (const p of permTomls) {
      const rel = normRel(desktopDir, p);
      const texto = readFileSync(p, "utf8");
      if (/\b(?:https?|wss?):\/\//i.test(texto)) {
        violacoes.push({ regra: "permissao_url_remota", arquivo: rel, detalhe: "URL remota proibida em arquivo de permissao" });
      }
      const blocos = parsearPermissoesToml(texto);
      if (blocos.length === 0) {
        violacoes.push({ regra: "permissao_toml_invalido", arquivo: rel, detalhe: "Arquivo TOML sem tabela [[permission]] valida" });
        continue;
      }
      for (const item of blocos) {
        if (!item.identifier) {
          violacoes.push({ regra: "permissao_sem_identifier", arquivo: rel, detalhe: "Bloco [[permission]] sem identifier" });
          continue;
        }
        permissoesLocais.set(item.identifier, item);
        if (item.allow.length === 0) {
          violacoes.push({ regra: "permissao_comandos_vazio", arquivo: rel, detalhe: `Permissao ${item.identifier} sem commands.allow` });
          continue;
        }
        for (const cmd of item.allow) {
          if (!/^nucleo_[a-z0-9_]+$/.test(cmd)) {
            violacoes.push({
              regra: "permissao_comando_invalido",
              arquivo: rel,
              detalhe: `Comando fora do prefixo fechado nucleo_*: "${cmd}"`,
            });
          } else {
            comandosPermitidos.add(cmd);
          }
        }
      }
    }
  }

  const { arquivos: capArqs } = listarArquivos(capDir);
  for (const naoJson of capArqs.filter((a) => !a.endsWith(".json"))) {
    violacoes.push({
      regra: "capability_formato_proibido",
      arquivo: normRel(desktopDir, naoJson),
      detalhe: "Capabilities devem usar exclusivamente JSON auditavel em capabilities/ (arquivos .toml ou outros formatos sao proibidos)",
    });
  }
  const capJsons = capArqs.filter((a) => a.endsWith(".json"));
  if (capJsons.length === 0) {
    violacoes.push({ regra: "capabilities_vazio", arquivo: "capabilities/", detalhe: "Nenhum arquivo JSON em capabilities/" });
  }

  let principalEncontrado = false;
  for (const arq of capJsons) {
    const rel = normRel(desktopDir, arq);
    if (rel === "capabilities/principal.json") principalEncontrado = true;
    let cap;
    try {
      cap = JSON.parse(readFileSync(arq, "utf8"));
    } catch (err) {
      violacoes.push({ regra: "capability_json", arquivo: rel, detalhe: `JSON invalido: ${err.message}` });
      continue;
    }

    const chavesWindows = contemChaveRecursiva(cap, "windows");
    if (chavesWindows.length > 0) {
      violacoes.push({
        regra: "capability_chave_windows_proibida",
        arquivo: rel,
        detalhe: `Chave "windows" PROIBIDA em capabilities (${chavesWindows.join(", ")}) — usar exclusivamente "webviews": ["principal"] (D-20, CM-39.3, R1-DSK-01)`,
      });
    }

    if ("remote" in cap) {
      violacoes.push({
        regra: "capability_remote_proibido",
        arquivo: rel,
        detalhe: 'Campo "remote" proibido em capabilities/',
      });
    }

    for (const u of contemUrlRemota(cap)) {
      violacoes.push({ regra: "capability_url_remota", arquivo: rel, detalhe: `URL remota em ${u.caminho}: ${u.valor}` });
    }

    if (!Array.isArray(cap.webviews) || cap.webviews.length !== 1 || cap.webviews[0] !== "principal") {
      violacoes.push({
        regra: "capability_webviews_principal",
        arquivo: rel,
        detalhe: 'Capability deve declarar exclusivamente "webviews": ["principal"]',
      });
    }

    const perms = Array.isArray(cap.permissions) ? cap.permissions : [];
    if (perms.length === 0) {
      violacoes.push({ regra: "capability_sem_permissoes", arquivo: rel, detalhe: "Lista permissions vazia" });
    }

    for (const perm of perms) {
      const id = typeof perm === "string" ? perm : perm?.identifier;
      if (typeof id !== "string" || !id.trim()) {
        violacoes.push({ regra: "capability_permissao_invalida", arquivo: rel, detalhe: `Entrada de permissao invalida: ${JSON.stringify(perm)}` });
        continue;
      }
      if (PERMISSOES_PROIBIDAS.some((re) => re.test(id))) {
        violacoes.push({
          regra: "capability_permissao_proibida",
          arquivo: rel,
          detalhe: `Permissao generica/perigosa proibida: "${id}"`,
        });
        continue;
      }
      if (!PERMISSOES_CORE_PERMITIDAS.has(id) && !permissoesLocais.has(id)) {
        violacoes.push({
          regra: "capability_permissao_desconhecida",
          arquivo: rel,
          detalhe: `Permissao nao reconhecida ou sem definicao .toml em desktop/permissions/: "${id}"`,
        });
      }
    }
  }

  if (!principalEncontrado) {
    violacoes.push({
      regra: "capability_principal_ausente",
      arquivo: "capabilities/principal.json",
      detalhe: "Arquivo capabilities/principal.json obrigatorio",
    });
  }

  return {
    ok: violacoes.length === 0,
    comandos_permissao: [...comandosPermitidos].sort(),
    violacoes,
  };
}

function extrairListaCongeladaJs(jsTexto, nomeConst) {
  const re = new RegExp(`const\\s+${nomeConst}\\s*=\\s*Object\\.freeze\\(\\s*\\[([\\s\\S]*?)\\]\\s*\\)`);
  const m = re.exec(jsTexto);
  if (!m) return null;
  return [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1]).sort();
}

export function auditarIsolamento(desktopDir, comandosPermissao = null) {
  const violacoes = [];
  const idxPath = join(desktopDir, "isolation-dist", "index.html");
  const jsPath = join(desktopDir, "isolation-dist", "isolation.js");

  if (!existsSync(idxPath)) {
    violacoes.push({ regra: "isolamento_html_ausente", arquivo: "isolation-dist/index.html", detalhe: "Arquivo index.html ausente" });
  } else {
    const html = readFileSync(idxPath, "utf8");
    if (!/<script\s+src="isolation\.js"\s*><\/script>/i.test(html)) {
      violacoes.push({ regra: "isolamento_script_tag", arquivo: "isolation-dist/index.html", detalhe: 'index.html deve carregar <script src="isolation.js"></script>' });
    }
    if (/<script(?![^>]*\bsrc="isolation\.js")[^>]*>/i.test(html)) {
      violacoes.push({ regra: "isolamento_script_inline", arquivo: "isolation-dist/index.html", detalhe: "Script inline ou externo proibido em isolation-dist/index.html" });
    }
    if (/\s[s]tyle\s*=|<[s]tyle\b/i.test(html)) {
      violacoes.push({ regra: "isolamento_style_inline", arquivo: "isolation-dist/index.html", detalhe: "Estilo inline proibido em isolation-dist/index.html" });
    }
    if (/\bhttps?:\/\//i.test(html)) {
      violacoes.push({ regra: "isolamento_url_remota", arquivo: "isolation-dist/index.html", detalhe: "URL remota proibida em isolation-dist/index.html" });
    }
  }

  let comandosIso = [];
  if (!existsSync(jsPath)) {
    violacoes.push({ regra: "isolamento_js_ausente", arquivo: "isolation-dist/isolation.js", detalhe: "Arquivo isolation.js ausente" });
  } else {
    const js = readFileSync(jsPath, "utf8");
    if (!js.includes("__TAURI_ISOLATION_HOOK__")) {
      violacoes.push({ regra: "isolamento_hook_ausente", arquivo: "isolation-dist/isolation.js", detalhe: "Hook __TAURI_ISOLATION_HOOK__ ausente" });
    }
    if (!js.includes("CHAVES_ENVELOPE_PERMITIDAS") || !js.includes("CABECALHOS_PERMITIDOS")) {
      violacoes.push({
        regra: "isolamento_guardas_envelope_cabecalhos",
        arquivo: "isolation-dist/isolation.js",
        detalhe: "isolation.js deve declarar CHAVES_ENVELOPE_PERMITIDAS e CABECALHOS_PERMITIDOS (D2C-04)",
      });
    }

    const extraidos = extrairListaCongeladaJs(js, "LISTA_COMANDOS_PERMITIDOS");
    if (!extraidos || extraidos.length === 0) {
      violacoes.push({ regra: "isolamento_allowlist_ausente", arquivo: "isolation-dist/isolation.js", detalhe: "Allowlist LISTA_COMANDOS_PERMITIDOS nao encontrada" });
    } else {
      comandosIso = extraidos;
      if (Array.isArray(comandosPermissao) && comandosPermissao.length > 0) {
        const setPerm = new Set(comandosPermissao);
        const setIso = new Set(comandosIso);
        const soNoIso = comandosIso.filter((c) => !setPerm.has(c));
        const soNaPerm = comandosPermissao.filter((c) => !setIso.has(c));
        if (soNoIso.length > 0 || soNaPerm.length > 0) {
          violacoes.push({
            regra: "isolamento_paridade_permissoes",
            arquivo: "isolation-dist/isolation.js",
            detalhe: `Divergencia entre LISTA_COMANDOS_PERMITIDOS e permissions/ (so isolation: [${soNoIso.join(", ")}]; so permissions: [${soNaPerm.join(", ")}])`,
          });
        }
      }
    }

    const cmdEvs = extrairListaCongeladaJs(js, "LISTA_COMANDOS_EVENTO_PERMITIDOS");
    if (!cmdEvs || cmdEvs.join(",") !== COMANDOS_EVENTO_FECHADOS.join(",")) {
      violacoes.push({
        regra: "isolamento_comandos_evento",
        arquivo: "isolation-dist/isolation.js",
        detalhe: `LISTA_COMANDOS_EVENTO_PERMITIDOS deve ser exatamente [${COMANDOS_EVENTO_FECHADOS.join(", ")}]`,
      });
    }

    const evs = extrairListaCongeladaJs(js, "LISTA_EVENTOS_PERMITIDOS");
    if (!evs || evs.join(",") !== EVENTOS_FECHADOS_CM42.join(",")) {
      violacoes.push({
        regra: "isolamento_eventos_fechados",
        arquivo: "isolation-dist/isolation.js",
        detalhe: `LISTA_EVENTOS_PERMITIDOS deve coincidir exatamente com os 9 eventos fechados de CM-42.2`,
      });
    }
  }

  return { ok: violacoes.length === 0, comandos_isolamento: comandosIso, violacoes };
}

export function auditarPonteDesktop(desktopDir) {
  const violacoes = [];
  const pontePath = join(desktopDir, "ponte", "nativo-desktop.mjs");
  if (!existsSync(pontePath)) {
    violacoes.push({ regra: "ponte_ausente", arquivo: "ponte/nativo-desktop.mjs", detalhe: "Arquivo ponte/nativo-desktop.mjs ausente" });
    return { ok: false, raw_bytes: 0, gzip_bytes: 0, violacoes };
  }

  const buf = readFileSync(pontePath);
  const src = buf.toString("utf8");
  const gzipBytes = gzipSync(buf, { level: 9 }).length;

  if (gzipBytes > LIMITE_GZIP_PONTE_BYTES) {
    violacoes.push({
      regra: "ponte_orcamento_gzip",
      arquivo: "ponte/nativo-desktop.mjs",
      detalhe: `Tamanho gzip -9 (${gzipBytes} B) excede o teto de ${LIMITE_GZIP_PONTE_BYTES} B`,
    });
  }

  for (const exp of ["registrarPoliticaTrustedTypes", "criarPonteNativa", "instalarPonteNativa"]) {
    if (!new RegExp(`export\\s+(?:const|function)\\s+${exp}\\b`).test(src)) {
      violacoes.push({ regra: "ponte_export_ausente", arquivo: "ponte/nativo-desktop.mjs", detalhe: `Export obrigatorio ausente: ${exp}` });
    }
  }

  if (!src.includes("http://orq-midia.localhost")) {
    violacoes.push({
      regra: "ponte_esquema_midia",
      arquivo: "ponte/nativo-desktop.mjs",
      detalhe: "urlMidiaLocal deve usar esquema dedicado http://orq-midia.localhost no Desktop (D2C-01)",
    });
  }

  for (const [id, re] of [
    ["ponte_localstorage", /\b(?:localStorage|sessionStorage|document\.cookie)\b/],
    ["ponte_fetch_direto", /\bfetch\s*\(/],
    ["ponte_clipboard_web", /\bnavigator\.clipboard\b/],
  ]) {
    if (re.test(src)) {
      violacoes.push({ regra: id, arquivo: "ponte/nativo-desktop.mjs", detalhe: `Acesso proibido fora do IPC fechado do Tauri (${id})` });
    }
  }

  return { ok: violacoes.length === 0, raw_bytes: buf.length, gzip_bytes: gzipBytes, violacoes };
}

function extrairSecaoToml(texto, nomeSecao) {
  const linhas = texto.split(/\r?\n/);
  const out = [];
  let ativa = false;
  for (const linha of linhas) {
    const t = linha.trim();
    if (t.startsWith("[")) {
      if (t === `[${nomeSecao}]`) {
        ativa = true;
        continue;
      }
      if (ativa) break;
      continue;
    }
    if (ativa) out.push(linha);
  }
  return out.join("\n");
}

export function auditarCargoDesktop(desktopDir) {
  const violacoes = [];
  const cargoPath = join(desktopDir, "Cargo.toml");
  if (!existsSync(cargoPath)) {
    violacoes.push({ regra: "cargo_ausente", arquivo: "Cargo.toml", detalhe: "desktop/Cargo.toml ausente" });
    return { ok: false, violacoes };
  }

  const bruto = readFileSync(cargoPath, "utf8");
  const semComentarios = bruto.replace(/#[^\n]*/g, "");

  if (/\bdevtools\b/i.test(semComentarios)) {
    violacoes.push({
      regra: "cargo_devtools_proibido",
      arquivo: "Cargo.toml",
      detalhe: "Feature ou referencia a devtools PROIBIDA em desktop/Cargo.toml (D-24, CM-44, R1-DSK-05)",
    });
  }
  if (/protocol-asset/i.test(semComentarios)) {
    violacoes.push({
      regra: "cargo_protocol_asset_proibido",
      arquivo: "Cargo.toml",
      detalhe: "Feature protocol-asset PROIBIDA em desktop/Cargo.toml (D-20, D-24)",
    });
  }

  const lintsRust = extrairSecaoToml(semComentarios, "lints.rust");
  if (!/^\s*unsafe_code\s*=\s*"forbid"/m.test(lintsRust)) {
    violacoes.push({
      regra: "cargo_unsafe_forbid",
      arquivo: "Cargo.toml",
      detalhe: '[lints.rust] deve declarar unsafe_code = "forbid"',
    });
  }

  const lintsClippy = extrairSecaoToml(semComentarios, "lints.clippy");
  if (!/^\s*all\s*=\s*(?:"deny"|\{[^}]*level\s*=\s*"deny"[^}]*\})/m.test(lintsClippy)) {
    violacoes.push({ regra: "cargo_clippy_all", arquivo: "Cargo.toml", detalhe: '[lints.clippy] deve declarar all = "deny"' });
  }
  for (const lint of ["unwrap_used", "expect_used", "panic", "todo", "unimplemented"]) {
    if (!new RegExp(`^\\s*${lint}\\s*=\\s*"deny"`, "m").test(lintsClippy)) {
      violacoes.push({
        regra: `cargo_clippy_${lint}`,
        arquivo: "Cargo.toml",
        detalhe: `[lints.clippy] deve declarar ${lint} = "deny"`,
      });
    }
  }

  const deps = extrairSecaoToml(semComentarios, "dependencies");
  for (const dep of ["tauri", "tray-icon", "muda", "keyring", "velopack"]) {
    if (!new RegExp(`^\\s*${dep}\\s*=`, "m").test(deps)) {
      violacoes.push({
        regra: "cargo_dep_normativa",
        arquivo: "Cargo.toml",
        detalhe: `Dependencia normativa ausente em [dependencies]: ${dep}`,
      });
    }
  }
  for (const feat of ["isolation", "compression", "common-controls-v6"]) {
    if (!new RegExp(`^\\s*tauri\\s*=.*"${feat}"`, "m").test(deps)) {
      violacoes.push({
        regra: `cargo_tauri_${feat.replace(/-/g, "_")}`,
        arquivo: "Cargo.toml",
        detalhe: `Dependencia tauri deve incluir feature "${feat}"`,
      });
    }
  }

  const velMatch = /^\s*velopack\s*=\s*"([^"]+)"/m.exec(deps);
  if (!velMatch || !/^\d+\.\d+\.\d+/.test(velMatch[1])) {
    violacoes.push({
      regra: "cargo_velopack_versao_fixa",
      arquivo: "Cargo.toml",
      detalhe: `velopack deve fixar versao x.y.z especifica (D2C-07; atual: "${velMatch?.[1] ?? "ausente"}")`,
    });
  }

  const buildDeps = extrairSecaoToml(semComentarios, "build-dependencies");
  if (!/^\s*tauri-build\s*=.*"isolation"/m.test(buildDeps)) {
    violacoes.push({
      regra: "cargo_tauri_build_isolation",
      arquivo: "Cargo.toml",
      detalhe: 'Dependencia tauri-build deve incluir feature "isolation"',
    });
  }

  for (const proibida of CRATES_PROIBIDAS_CARGO) {
    if (new RegExp(`^\\s*${proibida}\\s*=`, "mi").test(semComentarios)) {
      violacoes.push({
        regra: "cargo_dep_copyleft_proibida",
        arquivo: "Cargo.toml",
        detalhe: `Dependencia proibida/copyleft detectada: ${proibida}`,
      });
    }
  }

  if (!/^\s*\[workspace\]\s*$/m.test(semComentarios)) {
    violacoes.push({
      regra: "cargo_isolamento_workspace",
      arquivo: "Cargo.toml",
      detalhe: "desktop/Cargo.toml deve manter tabela [workspace] isolada fora do Cargo.toml raiz nesta etapa",
    });
  }

  return { ok: violacoes.length === 0, violacoes };
}

function extrairBlocosRunYaml(yml) {
  const linhas = yml.split(/\r?\n/);
  const blocos = [];
  for (let i = 0; i < linhas.length; i++) {
    const m = /^(\s*)run:\s*(.*)$/.exec(linhas[i]);
    if (!m) continue;
    const indentRun = m[1].length;
    const resto = m[2].trim();
    if (resto === "|" || resto === "|-" || resto === ">" || resto === ">-") {
      const corpo = [];
      let j = i + 1;
      while (j < linhas.length) {
        const l = linhas[j];
        if (!l.trim()) {
          corpo.push("");
          j++;
          continue;
        }
        const ind = /^(\s*)/.exec(l)[1].length;
        if (ind <= indentRun) break;
        corpo.push(l);
        j++;
      }
      blocos.push({ linhaInicio: i + 1, texto: corpo.join("\n") });
      i = j - 1;
    } else {
      blocos.push({ linhaInicio: i + 1, texto: resto });
    }
  }
  return blocos;
}

export function auditarCiWindows(desktopDir) {
  const violacoes = [];
  const ciPath = join(desktopDir, "ci", "windows-release.yml");
  const seqPath = join(desktopDir, "ci", "ultima-versao-seq.txt");

  if (!existsSync(seqPath)) {
    violacoes.push({
      regra: "ci_ultima_versao_seq_ausente",
      arquivo: "ci/ultima-versao-seq.txt",
      detalhe: "Arquivo versionado ci/ultima-versao-seq.txt obrigatorio para anti-downgrade (D2C-05)",
    });
  } else if (!/^\d+$/.test(readFileSync(seqPath, "utf8").trim())) {
    violacoes.push({
      regra: "ci_ultima_versao_seq_invalido",
      arquivo: "ci/ultima-versao-seq.txt",
      detalhe: "ci/ultima-versao-seq.txt deve conter inteiro nao-negativo",
    });
  }

  if (!existsSync(ciPath)) {
    violacoes.push({ regra: "ci_ausente", arquivo: "ci/windows-release.yml", detalhe: "Workflow ci/windows-release.yml ausente" });
    return { ok: false, violacoes };
  }

  const yml = readFileSync(ciPath, "utf8");
  const ymlSemComentarios = yml
    .split(/\r?\n/)
    .map((l) => (l.trim().startsWith("#") ? "" : l.replace(/\s+#.*$/, "")))
    .join("\n");

  const requisitos = [
    { id: "ci_windows_latest", re: /runs-on:\s*windows-latest/, desc: "Deve rodar em windows-latest" },
    { id: "ci_verificar_desktop", re: /verificar-desktop\.mjs\s+--checar/, desc: "Deve rodar desktop/scripts/verificar-desktop.mjs --checar" },
    { id: "ci_cargo_tree_devtools", re: /cargo\s+tree[\s\S]*?devtools/i, desc: "Deve verificar cargo tree sem feature devtools" },
    { id: "ci_cargo_deny", re: /cargo\s+deny\s+check\s+licenses/, desc: "Deve auditar licencas com cargo deny check licenses (CM-48, D2C-07)" },
    { id: "ci_teto_35mb", re: /36700160/, desc: "Deve validar teto binario <= 35 MB (36700160 bytes)" },
    { id: "ci_sac_check", re: /VerifiedAndReputablePolicyState/, desc: "Deve consultar Smart App Control (VerifiedAndReputablePolicyState)" },
    { id: "ci_signtool_sac", re: /signtool\.exe\s+verify\s+\/pa/, desc: "Deve exigir signtool.exe verify /pa quando SAC != 0 (D2C-05)" },
    { id: "ci_ca_eku_estrito", re: /X509v3 Extended Key Usage:[\s\S]*?1\.3\.6\.1\.5\.5\.7\.3\.3/, desc: "Deve extrair X509v3 Extended Key Usage exigindo exclusivamente Code Signing / 1.3.6.1.5.5.7.3.3 (D2C-05)" },
    { id: "ci_d2a_testes", re: /cargo\s+test\s+--locked\s+-p\s+nucleo-redesenho/, desc: "Deve rodar testes D2-A em -p nucleo-redesenho (D2C-07)" },
    { id: "ci_d2b_testes", re: /nucleo-desktop-win32/, desc: "Deve rodar testes D2-B (nucleo-desktop-win32)" },
    { id: "ci_tauri_build", re: /cargo\s+tauri\s+build/, desc: "Deve executar empacotamento/build Tauri 2 (D2C-07)" },
    { id: "ci_ultima_seq_leitura", re: /ultima-versao-seq\.txt/, desc: "Deve ler VERSAO_SEQ_ANTERIOR de desktop/ci/ultima-versao-seq.txt (D2C-05)" },
  ];

  for (const req of requisitos) {
    if (!req.re.test(ymlSemComentarios)) {
      violacoes.push({ regra: req.id, arquivo: "ci/windows-release.yml", detalhe: req.desc });
    }
  }

  // Todos os `uses:` devem ser fixados por SHA-1 completo de 40 hex (D2C-07)
  for (const m of ymlSemComentarios.matchAll(/^\s*-?\s*uses:\s*(\S+)/gm)) {
    const ref = m[1];
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)?@[0-9a-f]{40}$/.test(ref)) {
      violacoes.push({
        regra: "ci_action_sem_sha",
        arquivo: "ci/windows-release.yml",
        detalhe: `Action sem pin por SHA de 40 hex: "${ref}" (D2C-07)`,
      });
    }
  }

  // CWE-78: proibido interpolar ${{ inputs.* }} diretamente em blocos run: (D2C-05, D2C-09)
  const blocosRun = extrairBlocosRunYaml(yml);
  for (const bloco of blocosRun) {
    const semCom = bloco.texto
      .split(/\r?\n/)
      .filter((l) => !l.trim().startsWith("#"))
      .join("\n");
    if (/\$\{\{\s*inputs\./.test(semCom)) {
      violacoes.push({
        regra: "ci_cwe78_input_em_run",
        arquivo: "ci/windows-release.yml",
        linha: bloco.linhaInicio,
        detalhe: "Interpolacao direta de ${{ inputs.* }} em run: proibida (CWE-78) — passar via env: (D2C-05)",
      });
    }
    // Fail-open de MINISIGN_PUBKEY com main.rs presente (CM-44.2, D2C-05, D2C-09)
    if (/\[\s*!\s*-f\s+desktop\/src\/main\.rs\s*\]\s*\|\|\s*\[\s*-z\s+"?\$\{?MINISIGN_PUBKEY/.test(semCom)) {
      violacoes.push({
        regra: "ci_minisign_fail_open",
        arquivo: "ci/windows-release.yml",
        linha: bloco.linhaInicio,
        detalhe: "MINISIGN_PUBKEY ausente com main.rs presente nao pode fazer exit 0 (fail-open CM-44.2, D2C-05)",
      });
    }
  }

  // Ordem real (fora de comentarios) de minisign -Vm estritamente ANTES de vpk pack (D2C-09)
  const comandosExec = blocosRun
    .map((b) =>
      b.texto
        .split(/\r?\n/)
        .filter((l) => !l.trim().startsWith("#"))
        .join("\n"),
    )
    .join("\n");
  const idxMinisign = comandosExec.indexOf("minisign -Vm");
  const idxVpk = comandosExec.indexOf("vpk pack");
  if (idxMinisign === -1 || idxVpk === -1 || idxMinisign > idxVpk) {
    violacoes.push({
      regra: "ci_minisign_pre_velopack",
      arquivo: "ci/windows-release.yml",
      detalhe: "Verificacao minisign -Vm deve ocorrer estritamente ANTES de vpk pack (Velopack)",
    });
  }

  return { ok: violacoes.length === 0, violacoes };
}

export function auditarHigieneDesktop(desktopDir) {
  const violacoes = [];
  const { arquivos, symlinks } = listarArquivos(desktopDir);

  for (const sym of symlinks) {
    violacoes.push({ regra: "symlink_proibido", arquivo: normRel(desktopDir, sym), detalhe: "Link simbolico proibido em desktop/" });
  }

  for (const arq of arquivos) {
    const rel = normRel(desktopDir, arq);
    const ext = extname(arq).toLowerCase();
    if (![".json", ".js", ".mjs", ".html", ".toml", ".yml", ".yaml", ".md", ".rs", ".txt"].includes(ext)) continue;
    const texto = readFileSync(arq, "utf8");
    const linhas = texto.split("\n");

    for (let i = 0; i < linhas.length; i++) {
      const linha = linhas[i];
      for (const regra of REGRAS_P10_P14) {
        if (regra.re.test(linha)) {
          violacoes.push({
            regra: regra.id,
            arquivo: rel,
            linha: i + 1,
            detalhe: `Violacao P10/P14 em ${rel}:${i + 1}`,
          });
        }
      }
      if (ext !== ".md") {
        for (const regra of REGRAS_PROIBIDAS_CODIGO) {
          if (regra.re.test(linha)) {
            violacoes.push({
              regra: regra.id,
              arquivo: rel,
              linha: i + 1,
              detalhe: `${regra.descricao} em ${rel}:${i + 1}`,
            });
          }
        }
      }
    }
  }

  return { ok: violacoes.length === 0, arquivos_verificados: arquivos.length, violacoes };
}

export function auditarDesktop(desktopDir = DESKTOP_DIR_PADRAO) {
  const dirResolvido = resolve(desktopDir);
  const tauriConf = auditarTauriConf(dirResolvido);
  const capabilities = auditarCapabilities(dirResolvido);
  const isolamento = auditarIsolamento(dirResolvido, capabilities.comandos_permissao);
  const ponte = auditarPonteDesktop(dirResolvido);
  const cargo = auditarCargoDesktop(dirResolvido);
  const ci = auditarCiWindows(dirResolvido);
  const higiene = auditarHigieneDesktop(dirResolvido);

  const todasViolacoes = [
    ...tauriConf.violacoes,
    ...capabilities.violacoes,
    ...isolamento.violacoes,
    ...ponte.violacoes,
    ...cargo.violacoes,
    ...ci.violacoes,
    ...higiene.violacoes,
  ];

  return {
    ok: todasViolacoes.length === 0,
    desktop_dir: dirResolvido,
    metricas: {
      ponte_raw_bytes: ponte.raw_bytes,
      ponte_gzip_bytes: ponte.gzip_bytes,
      ponte_teto_gzip_bytes: LIMITE_GZIP_PONTE_BYTES,
      comandos_allowlist: isolamento.comandos_isolamento.length,
      arquivos_verificados: higiene.arquivos_verificados,
    },
    checagens: {
      tauri_conf: tauriConf.ok,
      capabilities: capabilities.ok,
      isolamento: isolamento.ok,
      ponte_desktop: ponte.ok,
      cargo_desktop: cargo.ok,
      ci_windows: ci.ok,
      higiene: higiene.ok,
    },
    violacoes: todasViolacoes,
  };
}

function parseArgs(argv) {
  const opts = { checar: true, json: false, desktopDir: DESKTOP_DIR_PADRAO };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--checar") opts.checar = true;
    else if (a === "--json") opts.json = true;
    else if (a === "--desktop" && i + 1 < argv.length) opts.desktopDir = resolve(argv[++i]);
    else if (a.startsWith("--desktop=")) opts.desktopDir = resolve(a.slice("--desktop=".length));
    else throw new Error(`Argumento desconhecido: ${a}`);
  }
  return opts;
}

if (process.argv[1] && resolve(process.argv[1]) === ESTE_ARQUIVO) {
  try {
    const opts = parseArgs(process.argv.slice(2));
    const relatorio = auditarDesktop(opts.desktopDir);
    if (opts.json) {
      process.stdout.write(JSON.stringify(relatorio, null, 2) + "\n");
    } else {
      console.log(
        `Desktop Tauri 2 (${relatorio.desktop_dir}) -> ${relatorio.ok ? "OK" : "FALHA"} | ponte=${relatorio.metricas.ponte_gzip_bytes}/${LIMITE_GZIP_PONTE_BYTES} B gzip | comandos=${relatorio.metricas.comandos_allowlist} | violacoes=${relatorio.violacoes.length}`,
      );
      for (const v of relatorio.violacoes) {
        console.log(`  - [${v.regra}] ${v.arquivo}${v.linha ? `:${v.linha}` : ""}: ${v.detalhe}`);
      }
    }
    process.exit(relatorio.ok ? 0 : 1);
  } catch (err) {
    console.error(`Erro: ${err.message}`);
    process.exit(1);
  }
}
