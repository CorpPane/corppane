import test from 'node:test';
import assert from 'node:assert/strict';
import {
  cpSync, existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  CSP_WEB_CANONICA,
  ORIGEM_WEB_PADRAO,
  empacotarWeb,
  validarConfigCapacitor,
  validarCspWeb,
} from '../mobile/scripts/empacotar-web.mjs';

const RAIZ = resolve(fileURLToPath(new URL('..', import.meta.url)));

function criarDirTemp(prefixo) {
  return mkdtempSync(join(tmpdir(), `orq-mobile-${prefixo}-`));
}

test('W-120 / C-33: empacotarWeb empacota crates/servico/web com determinismo SHA-256, CSP espelhada e orçamentos verdes', () => {
  const d1 = criarDirTemp('ok1');
  const d2 = criarDirTemp('ok2');
  try {
    const m1 = empacotarWeb({ destino: d1 });
    const m2 = empacotarWeb({ destino: d2 });

    assert.equal(m1.versao_esquema, 1);
    assert.match(m1.versao_ativos, /^sha256:[0-9a-f]{64}$/);
    assert.equal(m1.versao_ativos, m2.versao_ativos, 'hash agregado deve ser determinístico');
    assert.equal(m1.trusted_types, 'nucleo');
    assert.equal(m1.csp_web, CSP_WEB_CANONICA);
    assert.ok(m1.orcamento.nativo_gzip_bytes > 0 && m1.orcamento.nativo_gzip_bytes <= 3072);
    assert.ok(m1.orcamento.inicial_gzip_bytes <= 150 * 1024);

    assert.equal(existsSync(join(d1, 'versao_ativos.json')), true);
    // TM-2: a ponte vem sob demanda por lazy/nativo.js; a cópia em ativos/js/nativo.js (inicial) saiu
    assert.equal(existsSync(join(d1, 'ativos/js/nativo.js')), false);
    assert.equal(existsSync(join(d1, 'ativos/js/lazy/nativo.js')), true);
    assert.equal(existsSync(join(d1, 'ativos/js/lazy/nativo-mobile.js')), true);
    assert.equal(existsSync(join(d1, 'offline.html')), true);

    const indexHtml = readFileSync(join(d1, 'index.html'), 'utf8');
    assert.match(indexHtml, /http-equiv="Content-Security-Policy"/i);
    assert.match(indexHtml, /require-trusted-types-for 'script'/);
    assert.match(indexHtml, /trusted-types nucleo/);
  } finally {
    rmSync(d1, { recursive: true, force: true });
    rmSync(d2, { recursive: true, force: true });
  }
});

test('C-33 / achado #16: empacotarWeb({ somenteChecar: true }) valida nativo-contrato.mjs, offline.html e orçamentos sem deixar mobile/www', () => {
  const checagem = empacotarWeb({ somenteChecar: true });
  assert.equal(checagem.ok, true);
  assert.ok(checagem.orcamento.nativo_gzip_bytes > 0 && checagem.orcamento.nativo_gzip_bytes <= 3072);
  assert.ok(checagem.orcamento.inicial_gzip_bytes <= 150 * 1024);
  assert.equal(existsSync(resolve(RAIZ, 'mobile/www')), false);

  // Deve falhar em somenteChecar: true se nativo-contrato exceder 3 KiB gzip
  const dirGrande = criarDirTemp('nativo-grande');
  try {
    const nativoInflado = join(dirGrande, 'nativo-grande.mjs');
    // Conteúdo pseudo-aleatório incompressível (> 4 KiB gzip) sem sinks proibidos
    const blocos = [];
    for (let i = 0; i < 400; i++) {
      blocos.push(`export const v${i} = '${((i * 2654435761) >>> 0).toString(36)}_${((i * 1597334677) >>> 0).toString(36)}';`);
    }
    writeFileSync(nativoInflado, blocos.join('\n'), 'utf8');
    assert.throws(
      () => empacotarWeb({ somenteChecar: true, pontePath: nativoInflado }),
      /Orçamento C-33 reprovado/
    );
  } finally {
    rmSync(dirGrande, { recursive: true, force: true });
  }
});

test('Sec-W4 / CM-40.4 / Sec-W7: empacotarWeb rejeita server.url, CapacitorHttp/Cookies ativos, cleartext e debug', () => {
  const baseCfg = JSON.parse(readFileSync(resolve(RAIZ, 'mobile/capacitor.config.json'), 'utf8'));
  assert.deepEqual(validarConfigCapacitor(baseCfg), []);

  const casos = [
    { nome: 'server.url', mut: (c) => { c.server.url = 'https://nucleo.exemplo'; } },
    { nome: 'server.cleartext', mut: (c) => { c.server.cleartext = true; } },
    { nome: 'server.allowNavigation', mut: (c) => { c.server.allowNavigation = ['nucleo.exemplo']; } },
    { nome: 'CapacitorHttp enabled', mut: (c) => { c.plugins.CapacitorHttp.enabled = true; } },
    { nome: 'CapacitorCookies enabled', mut: (c) => { c.plugins.CapacitorCookies.enabled = true; } },
    { nome: 'webContentsDebuggingEnabled', mut: (c) => { c.android.webContentsDebuggingEnabled = true; } },
    { nome: 'allowMixedContent', mut: (c) => { c.android.allowMixedContent = true; } },
    { nome: 'webDir diferente de www', mut: (c) => { c.webDir = 'dist'; } },
  ];

  for (const caso of casos) {
    const copia = structuredClone(baseCfg);
    caso.mut(copia);
    const erros = validarConfigCapacitor(copia);
    assert.ok(erros.length > 0, `deveria reprovar config com ${caso.nome}`);
  }

  const dirCfg = criarDirTemp('cfg');
  const dirDest = criarDirTemp('dest');
  try {
    const cfgRuim = structuredClone(baseCfg);
    cfgRuim.server.url = 'https://nucleo.exemplo';
    const cfgPath = join(dirCfg, 'capacitor.config.json');
    writeFileSync(cfgPath, JSON.stringify(cfgRuim), 'utf8');
    assert.throws(
      () => empacotarWeb({ destino: dirDest, configPath: cfgPath }),
      /server\.url/
    );
  } finally {
    rmSync(dirCfg, { recursive: true, force: true });
    rmSync(dirDest, { recursive: true, force: true });
  }
});

test('W-120.3 / CM-21: validarCspWeb rejeita unsafe-inline, unsafe-eval, CDN externa, media-src blob: e falta de Trusted Types', () => {
  assert.deepEqual(validarCspWeb(CSP_WEB_CANONICA, { exigirFrameAncestors: true }), []);
  assert.ok(validarCspWeb("default-src 'self'; script-src 'unsafe-inline'").length > 0);
  assert.ok(validarCspWeb(`${CSP_WEB_CANONICA}; script-src 'unsafe-eval'`).length > 0);
  assert.ok(validarCspWeb(CSP_WEB_CANONICA.replace("media-src 'self'", "media-src 'self' blob:")).length > 0);
  assert.ok(validarCspWeb(CSP_WEB_CANONICA.replace('trusted-types nucleo', '')).length > 0);
  assert.ok(validarCspWeb(`${CSP_WEB_CANONICA}; img-src https://cdn.exemplo`).length > 0);
});

test('W-120.3 / CM-49 / achado #16: empacotarWeb rejeita todos os sinks proibidos (incl. adoptedStyleSheets, CSSStyleSheet, DOMParser, javascript:) e symlink', () => {
  const mutacoes = [
    { nome: 'HTML style=', arq: 'index.html', repl: (s) => s.replace('<body>', '<body style="color:red">') },
    { nome: 'HTML onclick=', arq: 'index.html', repl: (s) => s.replace('<body>', '<body onclick="x()">') },
    { nome: 'HTML script inline', arq: 'index.html', repl: (s) => s.replace('</body>', '<script>1+1</script></body>') },
    { nome: 'HTML href javascript:', arq: 'index.html', repl: (s) => s.replace('</body>', '<a href="javascript:alert(1)">x</a></body>') },
    { nome: 'JS innerHTML', arq: 'ativos/js/tema.js', repl: (s) => `${s}\ndocument.body.innerHTML = 'x';\n` },
    { nome: 'JS eval', arq: 'ativos/js/tema.js', repl: (s) => `${s}\neval('1');\n` },
    { nome: 'JS new Function', arq: 'ativos/js/tema.js', repl: (s) => `${s}\nnew Function('return 1');\n` },
    { nome: 'JS element.style', arq: 'ativos/js/tema.js', repl: (s) => `${s}\ndocument.body.style.color = 'red';\n` },
    { nome: 'JS setTimeout string', arq: 'ativos/js/tema.js', repl: (s) => `${s}\nsetTimeout('alert(1)', 10);\n` },
    { nome: 'JS adoptedStyleSheets', arq: 'ativos/js/tema.js', repl: (s) => `${s}\ndocument.adoptedStyleSheets = [];\n` },
    { nome: 'JS CSSStyleSheet', arq: 'ativos/js/tema.js', repl: (s) => `${s}\nconst s = new CSSStyleSheet();\n` },
    { nome: 'JS replaceSync', arq: 'ativos/js/tema.js', repl: (s) => `${s}\nfolha.replaceSync('body{}');\n` },
    { nome: 'JS insertRule', arq: 'ativos/js/tema.js', repl: (s) => `${s}\nfolha.insertRule('body{}', 0);\n` },
    { nome: 'JS DOMParser', arq: 'ativos/js/tema.js', repl: (s) => `${s}\nnew DOMParser().parseFromString('<p>x</p>', 'text/html');\n` },
    { nome: 'JS location javascript:', arq: 'ativos/js/tema.js', repl: (s) => `${s}\nlocation = 'javascript:alert(1)';\n` },
    { nome: 'C-33 import estático lazy', arq: 'ativos/js/tema.js', repl: (s) => `import './lazy/config.js';\n${s}` },
  ];

  for (const m of mutacoes) {
    const origemTmp = criarDirTemp('orig');
    const destTmp = criarDirTemp('dest');
    try {
      cpSync(ORIGEM_WEB_PADRAO, origemTmp, { recursive: true });
      const alvo = join(origemTmp, m.arq);
      writeFileSync(alvo, m.repl(readFileSync(alvo, 'utf8')), 'utf8');
      assert.throws(
        () => empacotarWeb({ origem: origemTmp, destino: destTmp }),
        /Auditoria estática/,
        `deveria bloquear ${m.nome}`
      );
    } finally {
      rmSync(origemTmp, { recursive: true, force: true });
      rmSync(destTmp, { recursive: true, force: true });
    }
  }

  // Symlink proibido (usa junction no Windows para não exigir privilégio de administrador)
  const origSym = criarDirTemp('sym');
  const destSym = criarDirTemp('symd');
  const alvoSym = criarDirTemp('sym-alvo');
  try {
    cpSync(ORIGEM_WEB_PADRAO, origSym, { recursive: true });
    symlinkSync(alvoSym, join(origSym, 'link-proibido'), process.platform === 'win32' ? 'junction' : 'dir');
    assert.throws(() => empacotarWeb({ origem: origSym, destino: destSym }), /Symlink proibido/);
  } finally {
    rmSync(origSym, { recursive: true, force: true });
    rmSync(destSym, { recursive: true, force: true });
    rmSync(alvoSym, { recursive: true, force: true });
  }
});
