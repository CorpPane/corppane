#!/usr/bin/env node
// Empacotador local da UI para a casca Capacitor 8 (W-120 / Sec-W4 / CM-21 / CM-40.2).
// Copia ativos de crates/servico/web/ para mobile/www/ (gitignorado), espelha CSP_WEB +
// Trusted Types `nucleo`, falha fechado em qualquer sink proibido ou server.url e gera
// versao_ativos.json com SHA-256 determinístico e verificação de orçamento C-33.
//
// Zero dependências externas (Node.js 22 padrão).

import { createHash } from 'node:crypto';
import {
  cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, extname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

const ESTE_DIR = dirname(fileURLToPath(import.meta.url));
export const DIR_MOBILE = resolve(ESTE_DIR, '..');
export const RAIZ_REPO = resolve(DIR_MOBILE, '..');
export const ORIGEM_WEB_PADRAO = join(RAIZ_REPO, 'crates', 'servico', 'web');
export const DESTINO_WWW_PADRAO = join(DIR_MOBILE, 'www');
export const CONFIG_CAPACITOR_PADRAO = join(DIR_MOBILE, 'capacitor.config.json');
export const PONTE_NATIVO_PADRAO = join(DIR_MOBILE, 'ponte', 'nativo-contrato.mjs');
export const OFFLINE_HTML_PADRAO = join(DIR_MOBILE, 'ponte', 'offline.html');

export const ORCAMENTO_INICIAL_GZIP_BYTES = 150 * 1024; // 153.600 bytes (C-33 / W-120.4)
export const ORCAMENTO_LAZY_GZIP_BYTES = 60 * 1024;     // 61.440 bytes (C-33 / W-120.4)
export const ORCAMENTO_NATIVO_GZIP_BYTES = 3 * 1024;    // 3.072 bytes (W-122 / CM-47)

/** Política CSP_WEB canônica espelhada do servidor (CM-21 / W-120.3). */
export const CSP_WEB_CANONICA =
  "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data: blob:; media-src 'self'; connect-src 'self'; frame-src 'self'; worker-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types nucleo";

/** Versão para `<meta http-equiv="Content-Security-Policy">` (frame-ancestors vai no cabeçalho nativo). */
export const CSP_WEB_META =
  "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data: blob:; media-src 'self'; connect-src 'self'; frame-src 'self'; worker-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types nucleo";

const DIRETIVAS_CSP_OBRIGATORIAS = Object.freeze([
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "font-src 'self'",
  "media-src 'self'",
  "worker-src 'self'",
  "manifest-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "require-trusted-types-for 'script'",
  'trusted-types nucleo',
]);

function listarArquivosRecursivo(dir, base = dir, saida = []) {
  const entradas = readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const ent of entradas) {
    const cheio = join(dir, ent.name);
    const st = lstatSync(cheio);
    if (st.isSymbolicLink()) {
      throw new Error(`Symlink proibido nos ativos web: ${relative(base, cheio)}`);
    }
    if (st.isDirectory()) {
      listarArquivosRecursivo(cheio, base, saida);
    } else if (st.isFile()) {
      saida.push({ cheio, rel: relative(base, cheio).replaceAll('\\', '/') });
    }
  }
  return saida;
}

/** Remove comentários JS/CSS/HTML mantendo estrutura e quebras de linha para varredura estática. */
function removerComentarios(src, ext) {
  if (ext === '.html') return src.replace(/<!--[\s\S]*?-->/g, '');
  if (ext === '.css') return src.replace(/\/\*[\s\S]*?\*\//g, '');
  if (ext === '.js' || ext === '.mjs') {
    let out = '';
    let i = 0;
    let aspas = null;
    while (i < src.length) {
      const c = src[i];
      const d = src[i + 1];
      if (aspas) {
        out += c;
        if (c === '\\' && i + 1 < src.length) {
          out += src[i + 1];
          i += 2;
          continue;
        }
        if (c === aspas) aspas = null;
        i++;
        continue;
      }
      if (c === '"' || c === "'" || c === '`') {
        aspas = c;
        out += c;
        i++;
        continue;
      }
      if (c === '/' && d === '/') {
        while (i < src.length && src[i] !== '\n') i++;
        continue;
      }
      if (c === '/' && d === '*') {
        i += 2;
        while (i < src.length && !(src[i] === '*' && src[i + 1] === '/')) {
          if (src[i] === '\n') out += '\n';
          i++;
        }
        i += 2;
        continue;
      }
      out += c;
      i++;
    }
    return out;
  }
  return src;
}

/** Remove strings literais JS para evitar falso positivo em listas de bloqueio como `['innerhtml', 'style']`. */
function removerStringsJs(src) {
  let out = '';
  let i = 0;
  let aspas = null;
  while (i < src.length) {
    const c = src[i];
    if (aspas) {
      if (c === '\\' && i + 1 < src.length) {
        i += 2;
        continue;
      }
      if (c === aspas) aspas = null;
      else if (c === '\n') out += '\n';
      i++;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') {
      aspas = c;
      out += ' ';
      i++;
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

/** Valida `capacitor.config.json` contra Sec-W4, CM-40.2, CM-40.4 e Sec-W7. */
export function validarConfigCapacitor(config) {
  const erros = [];
  if (!config || typeof config !== 'object') {
    return ['capacitor.config.json inválido ou ausente.'];
  }
  if (config.webDir !== 'www') {
    erros.push(`webDir deve ser "www" (encontrado: ${JSON.stringify(config.webDir)}).`);
  }
  if (config.server && Object.prototype.hasOwnProperty.call(config.server, 'url')) {
    erros.push('Sec-W4: server.url é estritamente proibido na casca mobile.');
  }
  if (config.server && config.server.cleartext === true) {
    erros.push('Sec-W7: server.cleartext=true é proibido.');
  }
  if (config.server && Array.isArray(config.server.allowNavigation) && config.server.allowNavigation.length > 0) {
    erros.push('Sec-W1/Sec-W2: server.allowNavigation deve permanecer vazio.');
  }
  if (config.plugins?.CapacitorHttp?.enabled !== false) {
    erros.push('CM-40.4: plugins.CapacitorHttp.enabled deve ser false.');
  }
  if (config.plugins?.CapacitorCookies?.enabled !== false) {
    erros.push('CM-40.4: plugins.CapacitorCookies.enabled deve ser false.');
  }
  if (config.android?.webContentsDebuggingEnabled !== false) {
    erros.push('Sec-W7: android.webContentsDebuggingEnabled deve ser false.');
  }
  if (config.android?.allowMixedContent === true) {
    erros.push('Sec-W7: android.allowMixedContent deve ser false.');
  }
  return erros;
}

/** Valida conformidade de uma string CSP com CSP_WEB + Trusted Types `nucleo` (W-120.3 / CM-21). */
export function validarCspWeb(csp, { exigirFrameAncestors = false } = {}) {
  const erros = [];
  if (typeof csp !== 'string' || !csp.trim()) {
    return ['CSP ausente ou vazia.'];
  }
  if (/unsafe-inline/i.test(csp)) erros.push("CSP proíbe 'unsafe-inline'.");
  if (/unsafe-eval/i.test(csp)) erros.push("CSP proíbe 'unsafe-eval'.");
  if (/https?:\/\//i.test(csp)) erros.push('CSP da casca empacotada proíbe CDN/URL externa.');
  if (/\bmedia-src\b[^;]*blob:/i.test(csp)) erros.push("CSP proíbe blob: em media-src (exige media-src 'self').");

  const partes = new Set(csp.split(';').map((p) => p.trim()).filter(Boolean));
  for (const dir of DIRETIVAS_CSP_OBRIGATORIAS) {
    if (!partes.has(dir)) {
      erros.push(`CSP sem diretiva obrigatória: ${dir}`);
    }
  }
  if (exigirFrameAncestors && !partes.has("frame-ancestors 'none'")) {
    erros.push("CSP canônica sem diretiva obrigatória: frame-ancestors 'none'");
  }
  return erros;
}

const PADROES_PROIBIDOS_JS = Object.freeze([
  { nome: 'innerHTML', re: /\.\s*innerHTML\b/ },
  { nome: 'outerHTML', re: /\.\s*outerHTML\b/ },
  { nome: 'insertAdjacentHTML', re: /\.\s*insertAdjacentHTML\s*\(/ },
  { nome: 'document.write', re: /\bdocument\s*\.\s*write(?:ln)?\s*\(/ },
  { nome: 'eval()', re: /\beval\s*\(/ },
  { nome: 'new Function', re: /\bnew\s+Function\s*\(/ },
  { nome: 'element.style', re: /\.\s*style\s*(?:\.|\[|=)/ },
  { nome: 'setProperty()', re: /\.\s*setProperty\s*\(/ },
  { nome: 'srcdoc', re: /\.\s*srcdoc\s*=/ },
  { nome: 'adoptedStyleSheets', re: /\.\s*adoptedStyleSheets\b/ },
  { nome: 'CSSStyleSheet', re: /\bCSSStyleSheet\b/ },
  { nome: 'CSSStyleSheet.replaceSync', re: /\.\s*replaceSync\s*\(/ },
  { nome: 'CSSStyleSheet.insertRule', re: /\.\s*insertRule\s*\(/ },
  { nome: 'DOMParser', re: /\bDOMParser\b/ },
]);

const PADROES_PROIBIDOS_HTML = Object.freeze([
  { nome: 'atributo style=', re: /<[^>]+\sstyle\s*=/i },
  { nome: 'atributo srcdoc=', re: /<[^>]+\ssrcdoc\s*=/i },
  { nome: 'handler inline HTML', re: /<[^>]+\son[a-z]+\s*=/i },
  { nome: 'script inline', re: /<script(?![^>]*\bsrc\s*=)[^>]*>[\s\S]*?\S/i },
  { nome: 'tag style inline', re: /<style[\s>]/i },
  { nome: 'URL javascript: em HTML', re: /<[^>]+(?:href|src|action|formaction|xlink:href)\s*=\s*["']?\s*javascript\s*:/i },
]);

/** Audita todos os arquivos HTML/JS/CSS de um diretório contra W-120.3 e CM-49. */
export function auditarAtivosWeb(dir) {
  const erros = [];
  const arquivos = listarArquivosRecursivo(dir);

  for (const arq of arquivos) {
    const ext = extname(arq.rel).toLowerCase();
    if (ext !== '.html' && ext !== '.js' && ext !== '.mjs' && ext !== '.css') continue;

    const bruto = readFileSync(arq.cheio, 'utf8');
    const semCom = removerComentarios(bruto, ext);

    if (ext === '.html') {
      for (const p of PADROES_PROIBIDOS_HTML) {
        if (p.re.test(semCom)) {
          erros.push(`${arq.rel}: padrão proibido (${p.nome})`);
        }
      }
      const metaTags = semCom.match(/<meta\s+[^>]*>/gi) || [];
      for (const tag of metaTags) {
        if (!/http-equiv\s*=\s*(?:"Content-Security-Policy"|'Content-Security-Policy')/i.test(tag)) continue;
        const mContent = /\bcontent\s*=\s*(?:"([^"]+)"|'([^']+)')/i.exec(tag);
        const cspVal = mContent ? (mContent[1] ?? mContent[2] ?? '') : '';
        for (const eCsp of validarCspWeb(cspVal, { exigirFrameAncestors: false })) {
          erros.push(`${arq.rel}: ${eCsp}`);
        }
      }
    } else if (ext === '.js' || ext === '.mjs') {
      const codigo = removerStringsJs(semCom);
      for (const p of PADROES_PROIBIDOS_JS) {
        if (p.re.test(codigo)) {
          erros.push(`${arq.rel}: padrão proibido (${p.nome})`);
        }
      }
      // Trava C-33: pacote inicial não faz import estático de ./lazy/*
      if (!arq.rel.includes('/lazy/') && /^\s*import\s+[^;]*['"]\.\/lazy\//m.test(semCom)) {
        erros.push(`${arq.rel}: import estático proibido de ./lazy/* no pacote inicial (C-33)`);
      }
      // setTimeout/setInterval com string literal
      if (/\bset(?:Timeout|Interval)\s*\(\s*['"`]/.test(semCom)) {
        erros.push(`${arq.rel}: padrão proibido (setTimeout/setInterval com string)`);
      }
      // URL javascript: atribuída em código JS (ex.: href = 'javascript:...')
      if (/(?:href|src|action|location)\s*=\s*['"`]\s*javascript\s*:/i.test(semCom)) {
        erros.push(`${arq.rel}: padrão proibido (URL javascript: em JS)`);
      }
    }
  }
  return { erros, arquivos };
}

function injetarMetaCspNoIndex(html) {
  const jaTem = /<meta\s+[^>]*http-equiv\s*=\s*["']Content-Security-Policy["']/i.test(html);
  if (jaTem) return html;
  const tag = `<meta http-equiv="Content-Security-Policy" content="${CSP_WEB_META}">`;
  if (html.includes('</head>')) {
    return html.replace('</head>', `${tag}\n</head>`);
  }
  throw new Error('index.html sem </head> para injeção de CSP espelhada.');
}

// TM-2: a ponte chega sob demanda por ativos/js/lazy/nativo.js, que importa lazy/nativo-mobile.js
// (cópia byte a byte de ponte/nativo-contrato.mjs, conferida em portal-testes/nativo-tm2.test.mjs).
// Não se copia mais para ativos/js/nativo.js: aquele arquivo ficava sem uso e pesava no pacote inicial.
const NATIVO_LAZY = ['ativos/js/lazy/nativo.js', 'ativos/js/lazy/nativo-mobile.js'];

function medirOrcamentos(dirDestino, pontePath = null) {
  const arquivos = listarArquivosRecursivo(dirDestino);
  let inicialGzip = 0;
  let nativoGzip = 0;
  const lazyModulos = {};
  const erros = [];

  for (const arq of arquivos) {
    const ext = extname(arq.rel).toLowerCase();
    if (ext === '.woff2' || ext === '.txt' || arq.rel === 'versao_ativos.json') continue;
    const buf = readFileSync(arq.cheio);
    const gz = gzipSync(buf, { level: 9 }).length;

    if (NATIVO_LAZY.includes(arq.rel)) {
      if (arq.rel.endsWith('/nativo-mobile.js')) nativoGzip = gz;
      if (gz > ORCAMENTO_NATIVO_GZIP_BYTES) {
        erros.push(`${arq.rel} excede 3 KiB gzip (${gz} > ${ORCAMENTO_NATIVO_GZIP_BYTES}).`);
      }
    }
    if (arq.rel.includes('/lazy/')) {
      lazyModulos[arq.rel] = gz;
      if (gz > ORCAMENTO_LAZY_GZIP_BYTES) {
        erros.push(`Módulo lazy ${arq.rel} excede 60 KiB gzip (${gz} > ${ORCAMENTO_LAZY_GZIP_BYTES}).`);
      }
    } else if (arq.rel !== 'offline.html') {
      inicialGzip += gz;
    }
  }

  for (const rel of NATIVO_LAZY) {
    if (!existsSync(join(dirDestino, rel))) erros.push(`Ponte nativa ausente no pacote: ${rel}.`);
  }
  // o contrato de origem (mobile/ponte) segue sob o mesmo teto, mesmo sem ir copiado para o pacote
  if (pontePath && existsSync(pontePath)) {
    const gzPonte = gzipSync(readFileSync(pontePath), { level: 9 }).length;
    if (gzPonte > ORCAMENTO_NATIVO_GZIP_BYTES) {
      erros.push(`nativo-contrato excede 3 KiB gzip (${gzPonte} > ${ORCAMENTO_NATIVO_GZIP_BYTES}).`);
    }
  }
  if (inicialGzip > ORCAMENTO_INICIAL_GZIP_BYTES) {
    erros.push(`Pacote inicial excede 150 KiB gzip (${inicialGzip} > ${ORCAMENTO_INICIAL_GZIP_BYTES}).`);
  }
  return { inicialGzip, nativoGzip, lazyModulos, erros };
}

/** Executa o empacotamento local completo e retorna o manifesto `versao_ativos.json`. */
export function empacotarWeb({
  origem = ORIGEM_WEB_PADRAO,
  destino = DESTINO_WWW_PADRAO,
  configPath = CONFIG_CAPACITOR_PADRAO,
  pontePath = PONTE_NATIVO_PADRAO,
  offlinePath = OFFLINE_HTML_PADRAO,
  somenteChecar = false,
} = {}) {
  if (!existsSync(origem)) {
    throw new Error(`Diretório de origem web não encontrado: ${origem}`);
  }
  const configBruto = JSON.parse(readFileSync(configPath, 'utf8'));
  const errosConfig = validarConfigCapacitor(configBruto);
  if (errosConfig.length > 0) {
    throw new Error(`Configuração Capacitor reprovada:\n- ${errosConfig.join('\n- ')}`);
  }

  const errosCsp = [
    ...validarCspWeb(CSP_WEB_CANONICA, { exigirFrameAncestors: true }),
    ...validarCspWeb(CSP_WEB_META, { exigirFrameAncestors: false }),
  ];
  if (errosCsp.length > 0) {
    throw new Error(`CSP_WEB inválida:\n- ${errosCsp.join('\n- ')}`);
  }

  const audOrigem = auditarAtivosWeb(origem);
  if (audOrigem.erros.length > 0) {
    throw new Error(`Auditoria estática de ativos falhou:\n- ${audOrigem.erros.join('\n- ')}`);
  }

  if (somenteChecar) {
    // Achado #16: --checar valida também nativo-contrato.mjs, offline.html e todos os orçamentos C-33
    const tempDir = mkdtempSync(join(tmpdir(), 'orq-mobile-checar-'));
    try {
      const resTemp = empacotarWeb({
        origem,
        destino: tempDir,
        configPath,
        pontePath,
        offlinePath,
        somenteChecar: false,
      });
      return {
        ok: true,
        somente_checar: true,
        arquivos_verificados: Object.keys(resTemp.arquivos).length,
        versao_ativos: resTemp.versao_ativos,
        orcamento: resTemp.orcamento,
      };
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  }

  rmSync(destino, { recursive: true, force: true });
  mkdirSync(destino, { recursive: true });
  cpSync(origem, destino, { recursive: true });

  // Inclui tela offline própria (W-135)
  const destOffline = join(destino, 'offline.html');
  if (!existsSync(destOffline) && existsSync(offlinePath)) {
    cpSync(offlinePath, destOffline);
  }

  // Espelha CSP_WEB + Trusted Types no index.html empacotado
  const indexPath = join(destino, 'index.html');
  if (!existsSync(indexPath)) {
    throw new Error('index.html ausente no pacote web.');
  }
  const indexAtualizado = injetarMetaCspNoIndex(readFileSync(indexPath, 'utf8'));
  writeFileSync(indexPath, indexAtualizado, 'utf8');

  // Reaudita o destino empacotado completo
  const audDestino = auditarAtivosWeb(destino);
  if (audDestino.erros.length > 0) {
    throw new Error(`Auditoria do pacote destino falhou:\n- ${audDestino.erros.join('\n- ')}`);
  }

  const orc = medirOrcamentos(destino, pontePath);
  if (orc.erros.length > 0) {
    throw new Error(`Orçamento C-33 reprovado:\n- ${orc.erros.join('\n- ')}`);
  }

  // Calcula SHA-256 determinístico por arquivo e hash agregado versao_ativos
  const arquivosMap = {};
  const hashGlobal = createHash('sha256');
  for (const arq of audDestino.arquivos) {
    if (arq.rel === 'versao_ativos.json') continue;
    const buf = readFileSync(arq.cheio);
    const sha256 = createHash('sha256').update(buf).digest('hex');
    arquivosMap[arq.rel] = { sha256, bytes: buf.length };
    hashGlobal.update(`${arq.rel}:${sha256}\n`);
  }

  const manifesto = {
    versao_esquema: 1,
    versao_ativos: `sha256:${hashGlobal.digest('hex')}`,
    csp_web: CSP_WEB_CANONICA,
    csp_meta: CSP_WEB_META,
    trusted_types: 'nucleo',
    orcamento: {
      inicial_gzip_bytes: orc.inicialGzip,
      inicial_limite_bytes: ORCAMENTO_INICIAL_GZIP_BYTES,
      nativo_gzip_bytes: orc.nativoGzip,
      nativo_limite_bytes: ORCAMENTO_NATIVO_GZIP_BYTES,
      lazy_limite_bytes: ORCAMENTO_LAZY_GZIP_BYTES,
      lazy_modulos: orc.lazyModulos,
    },
    arquivos: arquivosMap,
  };

  writeFileSync(join(destino, 'versao_ativos.json'), `${JSON.stringify(manifesto, null, 2)}\n`, 'utf8');
  return manifesto;
}

function executarCli() {
  const args = process.argv.slice(2);
  let origem = ORIGEM_WEB_PADRAO;
  let destino = DESTINO_WWW_PADRAO;
  let configPath = CONFIG_CAPACITOR_PADRAO;
  let somenteChecar = false;

  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--origem' && args[i + 1]) origem = resolve(args[++i]);
    else if (args[i] === '--destino' && args[i + 1]) destino = resolve(args[++i]);
    else if (args[i] === '--config' && args[i + 1]) configPath = resolve(args[++i]);
    else if (args[i] === '--checar') somenteChecar = true;
    else {
      console.error(`Argumento desconhecido: ${args[i]}`);
      process.exit(2);
    }
  }

  const res = empacotarWeb({ origem, destino, configPath, somenteChecar });
  console.log(JSON.stringify(res, null, 2));
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    executarCli();
  } catch (e) {
    console.error(e instanceof Error ? e.message : String(e));
    process.exit(1);
  }
}
