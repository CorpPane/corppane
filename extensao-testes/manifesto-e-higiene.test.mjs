// Suíte estática da Extensão Chrome MV3 v0.3 (C7-20, C7-29.4, C03 de chrome.rs e WCAG AA).

import test from 'node:test';
import assert from 'node:assert/strict';
import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import { extname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { REGRAS_HIGIENE } from '../scripts/gate-p10.mjs';
import { contraste, extrairTokens, lerCor } from '../portal-testes/cor.mjs';
import { ACOES_CHROME, TITULO_GRUPO_ABAS } from '../extensao/lib/acoes.js';
import { PRODUTO } from '../extensao/lib/produto.js';

const DIR_TESTES = fileURLToPath(new URL('.', import.meta.url));
const RAIZ_REPO = resolve(DIR_TESTES, '..');
const DIR_EXTENSAO = join(RAIZ_REPO, 'extensao');

const MAX_ARQ_BYTES = 4 * 1024 * 1024;
const MAX_ARQS = 256;

const EXTENSOES_TEXTO = new Set(['.js', '.mjs', '.json', '.html', '.css', '.txt', '.md']);

function caminharExtensao(dir, saida = []) {
  const entradas = readdirSync(dir).sort();
  for (const nome of entradas) {
    const caminho = join(dir, nome);
    const st = lstatSync(caminho);
    saida.push({ nome, caminho, rel: relative(DIR_EXTENSAO, caminho).replaceAll('\\', '/'), st });
    if (st.isDirectory() && !st.isSymbolicLink()) {
      caminharExtensao(caminho, saida);
    }
  }
  return saida;
}

test('manifest.json MV3 v0.4.9: estrutura, permissões, content scripts muse.ai, ícones PNG e CSP estrita', () => {
  const bruto = readFileSync(join(DIR_EXTENSAO, 'manifest.json'), 'utf8');
  const m = JSON.parse(bruto);

  assert.equal(m.manifest_version, 3);
  assert.equal(m.version, '0.4.9');
  assert.equal(m.side_panel?.default_path, 'sidepanel.html');
  assert.equal(m.background?.service_worker, 'background.js');
  assert.equal(m.background?.type, 'module');

  assert.ok(Array.isArray(m.content_scripts) && m.content_scripts.length === 2, 'manifest.json deve registrar 2 content scripts do Muse AI');
  for (const cs of m.content_scripts) {
    assert.deepEqual(cs.matches, ['https://muse.ai/*'], 'content script deve rodar estritamente em https://muse.ai/*');
  }
  assert.deepEqual(m.content_scripts[0].js, ['content-muse-main.js']);
  assert.equal(m.content_scripts[0].world, 'MAIN');
  assert.equal(m.content_scripts[0].run_at, 'document_start');
  assert.deepEqual(m.content_scripts[1].js, ['content-muse.js']);
  assert.deepEqual(m.content_scripts[1].css, ['content-muse.css']);
  assert.equal(m.content_scripts[1].world, 'ISOLATED');
  assert.equal(m.content_scripts[1].run_at, 'document_idle');

  for (const perm of ['sidePanel', 'tabGroups', 'tabs', 'storage', 'scripting', 'debugger', 'cookies', 'downloads', 'alarms']) {
    assert.ok(m.permissions.includes(perm), `Permissão obrigatória ausente: ${perm}`);
  }

  const csp = m.content_security_policy?.extension_pages || '';
  assert.ok(csp.includes("default-src 'self'"), 'CSP deve exigir default-src self');
  assert.ok(csp.includes("script-src 'self'"), 'CSP deve exigir script-src self');
  assert.ok(csp.includes("style-src 'self'"), 'CSP deve exigir style-src self');
  assert.ok(csp.includes("object-src 'none'"), 'CSP deve exigir object-src none');
  assert.ok(csp.includes("frame-ancestors 'none'"), 'CSP deve exigir frame-ancestors none');
  assert.ok(!/unsafe-inline/i.test(csp), 'CSP não pode conter unsafe-inline');
  assert.ok(!/unsafe-eval/i.test(csp), 'CSP não pode conter unsafe-eval');

  for (const tam of ['16', '48', '128']) {
    const rel = m.icons?.[tam];
    assert.ok(rel, `Ícone ${tam} ausente no manifest.json`);
    const buf = readFileSync(join(DIR_EXTENSAO, rel));
    assert.deepEqual(
      [...buf.subarray(0, 8)],
      [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a],
      `Ícone ${rel} sem assinatura mágica PNG`,
    );
  }
});

test('pacote extensao/: limites de pacote_extensao() (<= 256 arqs, <= 4 MiB, 0 symlinks, 0 dotfiles)', () => {
  const entradas = caminharExtensao(DIR_EXTENSAO);
  const arquivos = entradas.filter((e) => e.st.isFile());

  assert.ok(arquivos.length > 0 && arquivos.length <= MAX_ARQS, `Quantidade de arquivos fora do teto: ${arquivos.length}`);

  for (const e of entradas) {
    assert.equal(e.st.isSymbolicLink(), false, `Symlink proibido em extensao/: ${e.rel}`);
    assert.ok(!e.nome.startsWith('.'), `Dotfile proibido em extensao/: ${e.rel}`);
    assert.ok(!e.nome.endsWith('~') && !e.nome.endsWith('.tmp'), `Temporário proibido em extensao/: ${e.rel}`);
    if (e.st.isFile()) {
      assert.ok(e.st.size <= MAX_ARQ_BYTES, `Arquivo excede 4 MiB: ${e.rel} (${e.st.size} bytes)`);
    }
  }
});

test('fontes SIL OFL-1.1 empacotadas localmente (Bricolage Grotesque, Geist, Geist Mono)', () => {
  const dirFontes = join(DIR_EXTENSAO, 'ativos', 'fontes');
  for (const [pasta, arquivo] of [
    ['bricolage-grotesque', 'bricolage-grotesque-latin-wght-normal.woff2'],
    ['geist', 'geist-latin-wght-normal.woff2'],
    ['geist-mono', 'geist-mono-latin-wght-normal.woff2'],
  ]) {
    const woff = readFileSync(join(dirFontes, pasta, arquivo));
    assert.equal(woff.subarray(0, 4).toString('latin1'), 'wOF2', `${arquivo} sem magic wOF2`);
    const ofl = readFileSync(join(dirFontes, pasta, 'OFL.txt'), 'utf8');
    assert.match(ofl, /SIL OPEN FONT LICENSE Version 1\.1/i, `OFL.txt inválido em ${pasta}`);
  }
});

test('varredura estática P10/P14 + C7-29.4: 0 sinks DOM, 0 eval, 0 .style, 0 URLs privadas, 0 hits REGRAS_HIGIENE', () => {
  const arquivosTexto = caminharExtensao(DIR_EXTENSAO)
    .filter((e) => e.st.isFile() && EXTENSOES_TEXTO.has(extname(e.nome).toLowerCase()) && e.nome !== 'OFL.txt');

  const padroesProibidosC7 = [
    { nome: 'innerHTML', re: /\binnerHTML\b/ },
    { nome: 'outerHTML', re: /\bouterHTML\b/ },
    { nome: 'insertAdjacentHTML', re: /\binsertAdjacentHTML\b/ },
    { nome: 'document.write', re: /\bdocument\.write\b/ },
    { nome: 'eval()', re: /\beval\s*\(/ },
    { nome: 'new Function', re: /\bnew\s+Function\b/ },
    { nome: 'acesso .style', re: /\.style\b/ },
    { nome: 'atributo style=', re: /\bstyle\s*=/i },
    { nome: 'setProperty()', re: /\bsetProperty\s*\(/ },
    { nome: 'domínio privado da casa', re: /\b(?:dominio-interno-removido)\b/i },
    { nome: 'token hardcoded', re: /orqchrome:[0-9a-f]{16,}/i },
    { nome: 'handler inline HTML', re: /\bon(?:click|submit|change|input|load|error)\s*=/i },
  ];

  for (const arq of arquivosTexto) {
    const conteudo = readFileSync(arq.caminho, 'utf8');

    for (const regra of REGRAS_HIGIENE) {
      assert.equal(
        regra.re.test(conteudo),
        false,
        `Violação ${regra.grupo}/${regra.id} em extensao/${arq.rel}`,
      );
    }

    for (const p of padroesProibidosC7) {
      assert.equal(
        p.re.test(conteudo),
        false,
        `Padrão proibido (${p.nome}) encontrado em extensao/${arq.rel}`,
      );
    }
  }
});

test('compatibilidade 1:1 com as 25 ações ACOES_CHROME de crates/navegadores/src/chrome.rs', () => {
  const chromeRs = readFileSync(join(RAIZ_REPO, 'crates', 'navegadores', 'src', 'chrome.rs'), 'utf8');
  const m = /pub const ACOES_CHROME:\s*&\[&str\]\s*=\s*&\[([\s\S]*?)\];/.exec(chromeRs);
  assert.ok(m, 'Constante ACOES_CHROME não encontrada em chrome.rs');
  const acoesRust = [...m[1].matchAll(/"([a-z_]+)"/g)].map((x) => x[1]);

  assert.equal(acoesRust.length, 25);
  assert.deepEqual([...ACOES_CHROME], acoesRust);
});

test('paleta claro/escuro em sidepanel.css atinge contraste WCAG AA (>= 4,5:1 texto, >= 3,0:1 gráfico)', () => {
  const css = readFileSync(join(DIR_EXTENSAO, 'sidepanel.css'), 'utf8');
  const blocos = extrairTokens(css);

  assert.equal(blocos.claro?.tokens['--fundo'], '#efece7');
  assert.equal(blocos.escuro?.tokens['--fundo'], '#100e0b');
  assert.equal(blocos.claro?.tokens['--vez'], '#f6d419');
  assert.equal(blocos.escuro?.tokens['--vez'], '#f6d419');

  const pares = [
    ...['--texto', '--texto-2', '--apagado'].flatMap((f) =>
      ['--fundo', '--painel', '--campo', '--realce'].map((bg) => ({ f, bg, min: 4.5 })),
    ),
    { f: '--marca-sobre', bg: '--marca', min: 4.5 },
    { f: '--marca-sobre', bg: '--marca-forte', min: 4.5 },
    { f: '--vez-sobre', bg: '--vez', min: 4.5 },
    { f: '--vez-texto', bg: '--vez-suave', min: 4.5 },
    { f: '--vez-texto', bg: '--painel', min: 4.5 },
    { f: '--ok-texto', bg: '--ok-suave', min: 4.5 },
    { f: '--erro-texto', bg: '--erro-suave', min: 4.5 },
    { f: '--erro-texto', bg: '--painel', min: 4.5 },
    { f: '--grupo', bg: '--grupo-suave', min: 4.5 },
    { f: '--texto', bg: '--grupo-suave', min: 4.5 },
    { f: '--texto', bg: '--vez-suave', min: 4.5 },
    { f: '--linha-campo', bg: '--campo', min: 3.0 },
    { f: '--linha-campo', bg: '--painel', min: 3.0 },
  ];

  for (const tema of ['claro', 'escuro']) {
    const toks = blocos[tema].tokens;
    for (const par of pares) {
      const razao = contraste(lerCor(toks[par.f]), lerCor(toks[par.bg]));
      assert.ok(
        razao >= par.min,
        `Contraste insuficiente (${tema}) ${par.f} (${toks[par.f]}) sobre ${par.bg} (${toks[par.bg]}): ${razao.toFixed(2)}:1 < ${par.min}:1`,
      );
    }
  }
});

test('#3613: nome visível CorpPane em lib/produto.js, no manifest, no painel e na cópia do overlay; ids intactos', () => {
  assert.equal(PRODUTO, 'CorpPane');
  const web = readFileSync(join(RAIZ_REPO, 'crates/servico/web/ativos/js/util.js'), 'utf8').match(/export const PRODUTO = '([^']+)';/);
  assert.equal(web && web[1], PRODUTO);
  assert.equal(TITULO_GRUPO_ABAS, PRODUTO);
  const m = JSON.parse(readFileSync(join(DIR_EXTENSAO, 'manifest.json'), 'utf8'));
  assert.equal(m.name, `${PRODUTO} Chrome`);
  assert.equal(m.short_name, PRODUTO);
  assert.equal(m.action?.default_title, `Abrir ${PRODUTO}`);
  assert.match(m.description, new RegExp(`ao ${PRODUTO} `));
  const html = readFileSync(join(DIR_EXTENSAO, 'sidepanel.html'), 'utf8');
  assert.match(html, new RegExp(`<title>${PRODUTO} Chrome</title>`));
  assert.match(html, new RegExp(`<h1 class="marca-nome">${PRODUTO}</h1>`));
  const overlay = readFileSync(join(DIR_EXTENSAO, 'content-overlay.js'), 'utf8');
  assert.match(overlay, new RegExp(`const PRODUTO = '${PRODUTO}';`));
  assert.match(overlay, /const ID_HOST = 'orquestrador-chrome-overlay-v3';/);
  for (const rel of ['content-overlay.js', 'background.js', 'sidepanel.js', 'sidepanel.html', 'manifest.json', 'lib/acoes.js', 'lib/dominios.js']) {
    const src = readFileSync(join(DIR_EXTENSAO, rel), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
    assert.doesNotMatch(src, /['"`][^'"`\n]*\bOrquestrador\b[^'"`\n]*['"`]|>[^<]*\bOrquestrador\b/, `texto com Orquestrador em ${rel}`);
  }
});
