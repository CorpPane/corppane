// Medição do pacote inicial em 2 camadas (C-33 / PS-C4 / PS-G10: inicial <= 150 KiB,
// cada módulo lazy <= 60 KiB) e auditoria estática (W-11, W-29, C-35, TW-16, PS-C4) sobre web/.
// Node 22 puro. Usado por portal-testes/unidade.test.mjs, tw-playwright.mjs e pela CLI:
//
//   node portal-testes/medir.mjs            → tabelas de tamanhos (inicial + lazy) + auditoria
//   node portal-testes/medir.mjs --json     → o mesmo em JSON

import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join, relative, extname, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync, constants } from 'node:zlib';
import { createHash } from 'node:crypto';

export const RAIZ = resolve(dirname(fileURLToPath(import.meta.url)), '..');
export const WEB = join(RAIZ, 'crates', 'servico', 'web');
export const ORCAMENTO_KIB = 150;
export const ALVO_KIB = 100;
export const ORCAMENTO_LAZY_KIB = 60;

/** Extensões textuais: o servidor as entrega em gzip (`web.rs` `textual`); o resto (PNG) sai cru. */
const INICIAIS = new Set(['.html', '.css', '.js', '.mjs', '.svg', '.webmanifest', '.json']);
// : a mesma régua do Rust (`servico::web::e_modulo_lazy`, casca.rs ct01/ps_g10): lazy é
// `ativos/<qualquer>/lazy/`, e a Faixa 1 conta TODO embutido fora dela, menos `.txt` e `.woff2`.
// Antes esta régua só olhava js/css e as extensões textuais, e os PNG do PWA passaram por fora.
const RE_LAZY = /^ativos\/[^/]+\/lazy\//;
const foraDaConta = (f) => f.endsWith('.woff2') || f.endsWith('.txt');
/** O servidor reescreve `"/ativos/` com a versão (16 hex) em index.html e no manifesto (`web.rs` `com_versao`). */
const comVersao = (f, b) => (/(^|[\\/])(index\.html|manifest\.webmanifest)$/.test(f) ? Buffer.from(b.toString('utf8').replaceAll('"/ativos/', '"/ativos/0123456789abcdef/')) : b);
/** Bytes como o servidor entrega: gzip nível 9 se textual, cru se binário. */
const servidos = (f, b) => (INICIAIS.has(extname(f)) ? gzipSync(comVersao(f, b), { level: constants.Z_BEST_COMPRESSION }).length : b.length);

export function ehModuloLazy(rel) {
  return RE_LAZY.test(String(rel || '').replace(/\\/g, '/'));
}

export function listar(dir) {
  const out = [];
  const andar = (d) => {
    for (const nome of readdirSync(d).sort()) {
      const c = join(d, nome);
      if (statSync(c).isDirectory()) andar(c);
      else out.push(c);
    }
  };
  andar(dir);
  return out;
}

/** Arquivos iniciais de web/: todo embutido fora de ativos/<x>/lazy/, sem .woff2 nem .txt (régua do Rust). */
export function arquivosIniciais(web = WEB) {
  return listar(web).filter((f) => {
    const rel = relative(web, f).replace(/\\/g, '/');
    return !foraDaConta(f) && !ehModuloLazy(rel);
  });
}

/** Sob demanda em web/ativos/<x>/lazy/ (módulos JS/CSS e os ícones do PWA). */
export function arquivosLazy(web = WEB) {
  return listar(web).filter((f) => {
    const rel = relative(web, f).replace(/\\/g, '/');
    return !foraDaConta(f) && ehModuloLazy(rel);
  });
}

/** Tamanho bruto e gzip (nível 9, como o servidor simulado) de cada arquivo inicial. */
export function medirPacote(web = WEB) {
  const arquivos = arquivosIniciais(web).map((f) => {
    const b = readFileSync(f);
    return { arquivo: relative(web, f).replace(/\\/g, '/'), bruto: b.length, gzip: servidos(f, b) };
  });
  const bruto = arquivos.reduce((a, x) => a + x.bruto, 0);
  const gzip = arquivos.reduce((a, x) => a + x.gzip, 0);
  return { arquivos, bruto, gzip, gzipKiB: gzip / 1024, orcamentoKiB: ORCAMENTO_KIB, alvoKiB: ALVO_KIB, dentro: gzip <= ORCAMENTO_KIB * 1024 };
}

/** Tamanho bruto e gzip de cada módulo lazy (teto individual <= 60 KiB gzip). */
export function medirModulosLazy(web = WEB) {
  const arquivos = arquivosLazy(web).map((f) => {
    const b = readFileSync(f);
    const gz = servidos(f, b);
    return {
      arquivo: relative(web, f).replace(/\\/g, '/'),
      bruto: b.length,
      gzip: gz,
      gzipKiB: gz / 1024,
      dentro: gz <= ORCAMENTO_LAZY_KIB * 1024,
    };
  });
  const bruto = arquivos.reduce((a, x) => a + x.bruto, 0);
  const gzip = arquivos.reduce((a, x) => a + x.gzip, 0);
  return {
    arquivos,
    bruto,
    gzip,
    gzipKiB: gzip / 1024,
    orcamentoKiB: ORCAMENTO_LAZY_KIB,
    dentro: arquivos.every((x) => x.dentro),
  };
}

/** Fontes OFL em web/ativos/fontes: versão (de PROVENANCE.md) não é lida aqui; só hash. */
export function fontes(web = WEB) {
  const dir = join(web, 'ativos', 'fontes');
  return readdirSync(dir).sort().map((pasta) => {
    const p = join(dir, pasta);
    const woff2 = readdirSync(p).filter((n) => n.endsWith('.woff2'));
    return {
      pasta,
      ofl: existsSync(join(p, 'OFL.txt')) ? readFileSync(join(p, 'OFL.txt'), 'utf8') : null,
      arquivos: woff2.map((n) => {
        const b = readFileSync(join(p, n));
        return { arquivo: `ativos/fontes/${pasta}/${n}`, bytes: b.length, sha256: createHash('sha256').update(b).digest('hex'), assinatura: b.subarray(0, 4).toString('latin1') };
      }),
    };
  });
}

// ---------- Auditoria estática TW-16 + PS-C4 ----------

/** Remove comentários de JS (// e /* *\/) preservando strings e regex simples. */
export function semComentariosJs(fonte) {
  let out = '';
  let i = 0;
  let aspas = null;
  while (i < fonte.length) {
    const c = fonte[i];
    const d = fonte[i + 1];
    if (aspas) {
      out += c;
      if (c === '\\') {
        out += d || '';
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
      while (i < fonte.length && fonte[i] !== '\n') i++;
      continue;
    }
    if (c === '/' && d === '*') {
      const fim = fonte.indexOf('*/', i + 2);
      i = fim < 0 ? fonte.length : fim + 2;
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

const semComentariosCss = (s) => s.replace(/\/\*[\s\S]*?\*\//g, '');
const semComentariosHtml = (s) => s.replace(/<!--[\s\S]*?-->/g, '');

/** Regras da auditoria (W-11, TW-16, PS-C4). Cada regra: { id, descricao, tipos, re }. */
export const REGRAS = [
  { id: 'innerHTML', tipos: ['.js'], re: /\binnerHTML\b/ },
  { id: 'outerHTML', tipos: ['.js'], re: /\bouterHTML\b/ },
  { id: 'insertAdjacentHTML', tipos: ['.js'], re: /\binsertAdjacentHTML\b/ },
  { id: 'document.write', tipos: ['.js'], re: /\bdocument\s*\.\s*write(ln)?\b/ },
  { id: 'DOMParser', tipos: ['.js'], re: /\bDOMParser\b/ },
  { id: 'srcdoc', tipos: ['.js', '.html'], re: /\.\s*srcdoc\b|setAttribute\s*\(\s*['"`]srcdoc['"`]|\ssrcdoc\s*=/i },
  { id: 'eval', tipos: ['.js'], re: /(^|[^.\w$])eval\s*\(/ },
  { id: 'new Function', tipos: ['.js'], re: /\bnew\s+Function\s*\(/ },
  { id: 'setTimeout/setInterval com string', tipos: ['.js'], re: /\bset(Timeout|Interval)\s*\(\s*['"`]/ },
  { id: 'javascript: URL', tipos: ['.js', '.html'], re: /javascript\s*:/i },
  { id: 'element.style', tipos: ['.js'], re: /\.\s*style\b(?!\s*Sheet)/ },
  { id: 'setProperty', tipos: ['.js'], re: /\.\s*setProperty\s*\(/ },
  { id: 'setAttribute("style")', tipos: ['.js'], re: /setAttribute\s*\(\s*['"`]style['"`]/ },
  { id: 'cssText', tipos: ['.js'], re: /\bcssText\b/ },
  { id: 'adoptedStyleSheets', tipos: ['.js'], re: /\badoptedStyleSheets\b/ },
  { id: 'CSSStyleSheet', tipos: ['.js'], re: /\bCSSStyleSheet\b/ },
  { id: 'replaceSync', tipos: ['.js'], re: /\breplaceSync\s*\(/ },
  { id: 'insertRule', tipos: ['.js'], re: /\binsertRule\s*\(/ },
  { id: 'atributo style="..."', tipos: ['.html', '.svg', '.js'], re: /\sstyle\s*=\s*["']/ },
  { id: '<style> inline', tipos: ['.html', '.svg'], re: /<style[\s>]/i },
  { id: '<script> inline', tipos: ['.html'], re: /<script(?![^>]*\bsrc=)[^>]*>/i },
  { id: 'manipulador on*', tipos: ['.html', '.svg'], re: /<[^>]+\son[a-z]+\s*=/i },
  { id: 'transition: all', tipos: ['.css'], re: /transition(-property)?\s*:\s*[^;]*\ball\b/ },
  { id: 'sessionStorage', tipos: ['.js'], re: /\bsessionStorage\b/ },
  { id: 'console.*', tipos: ['.js'], re: /\bconsole\s*\./ },
  { id: 'token em URL', tipos: ['.js', '.html'], re: /[?&](token|access_token|senha|password)=/i },
  { id: 'curl | sh / irm | iex', tipos: ['.js', '.html'], re: /curl[^\n]*\|\s*(ba)?sh|irm[^\n]*\|\s*iex/i },
  { id: '@import externo', tipos: ['.css'], re: /@import/i },
];

/** URLs absolutas permitidas no código (namespace XML, não é requisição). */
// orq-midia.localhost: protocolo local de mídia do Tauri (desktop/ponte/nativo-desktop.mjs, copiado em lazy/nativo-desktop.js)
const URL_PERMITIDAS = new Set(['http://www.w3.org/2000/svg', 'http://orq-midia.localhost']);

/** Varre web/ e devolve { violacoes: [{ regra, arquivo, linha, trecho }], arquivos }. */
export function auditar(web = WEB) {
  const violacoes = [];
  const arquivos = listar(web).filter((f) => ['.js', '.mjs', '.css', '.html', '.svg', '.webmanifest'].includes(extname(f)));
  for (const f of arquivos) {
    const rel = relative(web, f).replace(/\\/g, '/');
    const ext = extname(f) === '.mjs' ? '.js' : extname(f);
    const bruto = readFileSync(f, 'utf8');
    const limpo = ext === '.js' ? semComentariosJs(bruto) : ext === '.css' ? semComentariosCss(bruto) : ext === '.html' || ext === '.svg' ? semComentariosHtml(bruto) : bruto;
    const linhas = limpo.split('\n');
    for (const r of REGRAS) {
      if (!r.tipos.includes(ext)) continue;
      linhas.forEach((l, i) => {
        if (r.re.test(l)) violacoes.push({ regra: r.id, arquivo: rel, linha: i + 1, trecho: l.trim().slice(0, 160) });
      });
    }
    // Importação estática de módulo lazy a partir do pacote inicial é proibida (C-33 / PS-G10)
    if (ext === '.js' && !ehModuloLazy(rel)) {
      linhas.forEach((l, i) => {
        if (/^\s*import\s+(?!\()[^;]*['"]\.\/lazy\//.test(l) || /^\s*export\s+[^;]*from\s+['"]\.\/lazy\//.test(l)) {
          violacoes.push({ regra: 'import estático de módulo lazy no pacote inicial', arquivo: rel, linha: i + 1, trecho: l.trim().slice(0, 160) });
        }
      });
    }
    // localStorage: centralizado em tema.js (portal.tema) e estado.js (lista fechada auditada)
    if (ext === '.js') {
      linhas.forEach((l, i) => {
        if (!/\blocalStorage\b/.test(l)) return;
        if (rel === 'ativos/js/estado.js') return;
        const m = /\blocalStorage\s*\.\s*(\w+)\s*\(([^)]*)\)/.exec(l);
        if ((rel === 'ativos/js/tema.js' || rel === 'ativos/js/lazy/n3a-offline.js') && m && /^['"]portal\.(tema|aparencia)['"]/.test(m[2].trim())) return;
        violacoes.push({ regra: 'localStorage fora da preferência de tema', arquivo: rel, linha: i + 1, trecho: l.trim().slice(0, 160) });
      });
    }
    // nenhuma URL externa (CDN) em código ou marcação
    for (const m of limpo.matchAll(/\b(https?:)?\/\/[a-z0-9.-]+\.[a-z]{2,}[^\s"'`)<>]*/gi)) {
      const url = m[0];
      if (!/^https?:/i.test(url) && !/^\/\/[a-z0-9-]+\.[a-z0-9.-]+\//i.test(url)) continue;
      if (URL_PERMITIDAS.has(url)) continue;
      const linha = limpo.slice(0, m.index).split('\n').length;
      violacoes.push({ regra: 'URL externa', arquivo: rel, linha, trecho: url });
    }
  }
  return { violacoes, arquivos: arquivos.map((f) => relative(web, f).replace(/\\/g, '/')) };
}

/** Presença dos documentos e licenças exigidos (TW-16, W-29, C-35, C-36). */
export function documentosObrigatorios(raiz = RAIZ) {
  const ex = (p) => existsSync(join(raiz, p));
  const ler = (p) => (ex(p) ? readFileSync(join(raiz, p), 'utf8') : '');
  const pastasFonte = readdirSync(join(raiz, 'crates', 'servico', 'web', 'ativos', 'fontes')).sort();
  return {
    LICENSE: ex('LICENSE') && /Todos os direitos reservados|PolyForm [A-Za-z]+ License 1\.0\.0|Sustainable Use License/i.test(ler('LICENSE')),
    'PROVENANCE.md': ex('PROVENANCE.md'),
    'THIRD-PARTY-NOTICES.md': ex('THIRD-PARTY-NOTICES.md'),
    'README.md': ex('README.md'),
    ofl: Object.fromEntries(pastasFonte.map((p) => [p, /SIL OPEN FONT LICENSE Version 1\.1/i.test(ler(`crates/servico/web/ativos/fontes/${p}/OFL.txt`))])),
  };
}

// ---------- Linha de comando ----------
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const pacote = medirPacote();
  const lazy = medirModulosLazy();
  const aud = auditar();
  const docs = documentosObrigatorios();
  const fts = fontes();
  if (process.argv.includes('--json')) {
    process.stdout.write(JSON.stringify({ pacote, lazy, auditoria: aud, documentos: docs, fontes: fts.map((f) => ({ pasta: f.pasta, arquivos: f.arquivos })) }, null, 2) + '\n');
  } else {
    const kib = (n) => (n / 1024).toFixed(2);
    console.log('### Pacote inicial (teto <= 150 KiB gzip)');
    console.log('| Arquivo | Bruto (bytes) | gzip (bytes) | gzip (KiB) |');
    console.log('|---|---:|---:|---:|');
    for (const a of pacote.arquivos) console.log(`| \`${a.arquivo}\` | ${a.bruto} | ${a.gzip} | ${kib(a.gzip)} |`);
    console.log(`| **Total inicial (${pacote.arquivos.length} arquivos)** | **${pacote.bruto}** | **${pacote.gzip}** | **${kib(pacote.gzip)}** |`);
    console.log(`\nOrçamento inicial C-33: ${kib(pacote.gzip)} KiB de ${ORCAMENTO_KIB} KiB (alvo ${ALVO_KIB} KiB) → ${pacote.dentro ? 'DENTRO' : 'ESTOURADO'}`);

    console.log('\n### Módulos sob demanda / lazy (teto individual <= 60 KiB gzip)');
    console.log('| Módulo lazy | Bruto (bytes) | gzip (bytes) | gzip (KiB) | Estado |');
    console.log('|---|---:|---:|---:|---|');
    for (const a of lazy.arquivos) console.log(`| \`${a.arquivo}\` | ${a.bruto} | ${a.gzip} | ${kib(a.gzip)} | ${a.dentro ? 'OK' : 'ESTOURADO'} |`);
    console.log(`| **Total lazy (${lazy.arquivos.length} módulos)** | **${lazy.bruto}** | **${lazy.gzip}** | **${kib(lazy.gzip)}** | **${lazy.dentro ? 'TODOS OK' : 'ESTOURADO'}** |`);

    console.log(`\nAuditoria TW-16 + PS-C4: ${aud.arquivos.length} arquivos, ${aud.violacoes.length} violações`);
    for (const v of aud.violacoes) console.log(`  - ${v.regra}: ${v.arquivo}:${v.linha} ${v.trecho}`);
    console.log('\nDocumentos:', JSON.stringify(docs));
    for (const f of fts) for (const a of f.arquivos) console.log(`${a.arquivo}  ${a.bytes} bytes  sha256=${a.sha256}`);
  }
}
