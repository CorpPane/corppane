#!/usr/bin/env node
// Ponta a ponta da Onda 2 (Arquivos da VPS: Árvore + 8 Visualizadores + Markdown DOM seguro +
// HTML hostil em /previa + troca de área A→B + matriz 360..1440 px claro/escuro) — PS-G5 e PS-G9.
//
// Uso:
//   node portal-testes/e2e-onda2.mjs --sim [--saida /tmp/e2e-onda2-sim]
//   node portal-testes/e2e-onda2.mjs --pilha pilha.json --saida /tmp/e2e-onda2
//   node portal-testes/e2e-onda2.mjs --alvo https://127.0.0.1:8443 --ca ca.pem --pessoa ana --senha ... --saida /tmp/e2e-onda2

import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import https from 'node:https';
import http from 'node:http';
import { createRequire } from 'node:module';
import { configurar, spkiDoAlvo } from './e2e-n1.mjs';
import { criarServidor } from './servidor-simulado/servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const LARGURAS = (argDe('--larguras') || '360,390,430,768,1280,1440').split(',').map((x) => Number(x.trim())).filter((x) => x >= 320);

async function configurarSim() {
  const sim = criarServidor();
  const alvo = await sim.escutar(0, '127.0.0.1');
  const r = await fetch(`${alvo}/_sim/credenciais`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pessoa: 'bia' }),
  });
  const bia = await r.json();
  const saida = argDe('--saida') || '/tmp/e2e-onda2-sim';
  return {
    sim, alvo, https: false, saida,
    pessoaAdm: 'ana', senhaAdm: sim.credenciais.senha,
    pessoaComum: 'bia', senhaComum: bia.senha,
    so: (argDe('--so') || '').split(',').map((x) => x.trim()).filter(Boolean),
  };
}

const esperar = (ms) => new Promise((r) => setTimeout(r, ms));

async function carregarPlaywright() {
  for (const nome of [process.env.PLAYWRIGHT_MODULE, 'playwright'].filter(Boolean)) {
    try {
      const { chromium } = await import(nome);
      if (chromium) return { chromium };
    } catch { /* tenta o próximo */ }
  }
  const req = createRequire(import.meta.url);
  for (const nome of [process.env.PLAYWRIGHT_MODULE, 'playwright', 'playwright-core'].filter(Boolean)) {
    try {
      const m = req(nome);
      if (m && m.chromium) return m;
    } catch { /* tenta o próximo */ }
  }
  throw new Error('Playwright não encontrado.');
}

function monitor() {
  document.addEventListener('securitypolicyviolation', (e) => {
    try {
      window.__cspNode({ diretiva: e.violatedDirective, bloqueado: e.blockedURI, amostra: e.sample });
    } catch { /* ignora */ }
  }, true);
}

function pedir(cfg, metodo, caminho, { cab = {}, corpo } = {}) {
  return new Promise((ok, falha) => {
    const u = new URL(cfg.alvo + caminho);
    const mod = u.protocol === 'https:' ? https : http;
    const dados = corpo === undefined ? null : Buffer.from(JSON.stringify(corpo));
    const h = { ...cab };
    if (dados) {
      h['Content-Type'] = 'application/json';
      h['Content-Length'] = dados.length;
    }
    const r = mod.request(u, { method: metodo, headers: h, ca: cfg.caPem, agent: false }, (res) => {
      const proto = res.socket && typeof res.socket.getProtocol === 'function' ? res.socket.getProtocol() : null;
      const partes = [];
      res.on('data', (c) => partes.push(c));
      res.on('end', () => {
        const buf = Buffer.concat(partes);
        let json = null;
        try { json = JSON.parse(buf.toString('utf8')); } catch { /* não é JSON */ }
        ok({ status: res.statusCode, cab: res.headers, buf, json, proto });
      });
    });
    r.on('error', falha);
    if (dados) r.write(dados);
    r.end();
  });
}

class Relatorio {
  constructor(cfg) { this.cfg = cfg; this.passos = []; }
  async passo(id, nome, fn) {
    if (this.cfg.so.length && !this.cfg.so.includes(String(id))) return;
    const t = Date.now();
    const det = { verificacoes: [] };
    const v = {
      ok: (c, msg) => { det.verificacoes.push({ ok: !!c, msg }); if (!c) throw new Error(msg); },
      nota: (k, x) => { det[k] = x; },
    };
    let erro = null;
    try { await fn(v, det); } catch (e) { erro = String(e && e.stack ? e.stack.split('\n').slice(0, 3).join(' | ') : e); }
    const r = { passo: id, nome, ok: !erro, tempo_ms: Date.now() - t, detalhe: det, erro };
    this.passos.push(r);
    console.log(`${r.ok ? 'PASS' : 'FAIL'} ${id}. ${nome} (${r.tempo_ms} ms)${erro ? ` — ${erro}` : ''}`);
  }
  gravar() {
    mkdirSync(this.cfg.saida, { recursive: true });
    const ok = this.passos.every((p) => p.ok);
    writeFileSync(join(this.cfg.saida, 'relatorio.json'), JSON.stringify({ ok, alvo: this.cfg.alvo, passos: this.passos }, null, 2));
    console.log(`\nresumo: ${this.passos.filter((p) => p.ok).length}/${this.passos.length} passos ok → ${join(this.cfg.saida, 'relatorio.json')}`);
    return ok;
  }
}

async function principal() {
  const cfg = argv.includes('--sim') ? await configurarSim() : configurar();
  const rel = new Relatorio(cfg);
  const pw = await carregarPlaywright();
  const lanc = { headless: true };
  if (process.env.PLAYWRIGHT_CHROME_PATH) lanc.executablePath = process.env.PLAYWRIGHT_CHROME_PATH;
  if (cfg.https) lanc.args = [`--ignore-certificate-errors-spki-list=${await spkiDoAlvo(cfg)}`];
  const nav = await pw.chromium.launch(lanc);
  const obsTodos = [];
  // Declarados: 401 inicial sem cookie, 409 intencional do teste de conflito de edição
  const ACEITOS = [
    { status: 401, re: /^\/api\/v1\/sessao-web\/(atual|entrar)$/ },
    { status: 409, re: /^\/api\/v1\/areas\/[^/]+\/arquivos\/conteudo$/ },
  ];

  async function contexto({ largura = 1440, altura = 900, tema = 'claro' } = {}) {
    const movel = largura <= 430;
    const ctx = await nav.newContext({
      viewport: { width: largura, height: altura },
      colorScheme: tema === 'escuro' ? 'dark' : 'light',
      isMobile: movel, hasTouch: movel, deviceScaleFactor: movel ? 2 : 1,
      baseURL: cfg.alvo, locale: 'pt-BR',
    });
    const obs = { rot: `${largura}px/${tema}`, console: [], bloqueiosPrevia: [], rede: [], externas: [], pendentesExt: new Set(), csp: [] };
    await ctx.exposeBinding('__cspNode', (_origem, d) => { obs.csp.push(d); });
    await ctx.addInitScript(monitor);
    const page = await ctx.newPage();
    obsTodos.push({ obs, page });
    page.on('console', (m) => {
      if (m.type() !== 'error') return;
      const t = m.text();
      if (/status of (401|409)/.test(t)) return;
      // Bloqueios do próprio iframe sandboxado /previa provam que o HTML hostil foi neutralizado
      if (/sandboxed.*allow-scripts|Blocked form submission|Unsafe attempt to initiate navigation|(Refused to load|Loading) the image 'https:\/\/externo\.exemplo\.invalid/i.test(t)) {
        obs.bloqueiosPrevia.push(t);
        return;
      }
      obs.console.push(t);
    });
    page.on('pageerror', (e) => obs.console.push(`pageerror: ${e.message}`));
    page.on('request', (r) => {
      const u = r.url();
      if (!u.startsWith(cfg.alvo) && !/^(data|blob|about):/.test(u)) obs.pendentesExt.add(r);
    });
    page.on('requestfailed', (r) => {
      if (!obs.pendentesExt.has(r)) return;
      obs.pendentesExt.delete(r);
      const err = r.failure()?.errorText || '';
      const frameUrl = (() => { try { return r.frame()?.url() || ''; } catch { return ''; } })();
      if (/^(csp|net::ERR_BLOCKED_BY_CSP)$/i.test(err) && /\/arquivos\/previa\?/.test(frameUrl)) {
        obs.bloqueiosPrevia.push(`CSP bloqueou ${r.url()}`);
      } else {
        obs.externas.push(`${r.url()} (${err || 'falhou'})`);
      }
    });
    page.on('requestfinished', (r) => {
      if (!obs.pendentesExt.has(r)) return;
      obs.pendentesExt.delete(r);
      obs.externas.push(r.url());
    });
    page.on('response', (r) => {
      const u = r.url().replace(cfg.alvo, '');
      const camLimpo = u.split('?')[0];
      if (r.status() >= 400 && !ACEITOS.some((a) => a.status === r.status() && a.re.test(camLimpo))) {
        obs.rede.push(`${r.status()} ${r.request().method()} ${u}`);
      }
    });
    return { ctx, page, obs };
  }

  async function entrar(page, pessoa, senha) {
    await page.goto('/');
    const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
    await form.waitFor({ timeout: 15000 });
    await form.locator('input[name="pessoa"]').fill(pessoa);
    await form.locator('input[name="senha"]').fill(senha);
    await form.locator('button[type="submit"]').click();
    await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
  }

  async function abrirPainelArquivos(page) {
    const aberto = await page.locator('#casca').getAttribute('data-lat');
    if (aberto !== 'arquivos') {
      await page.locator('#aba-arquivos').click();
    }
    await page.locator('#painel-lat [role="tree"]').waitFor({ timeout: 10000 });
  }

  const { ctx, page } = await contexto({ largura: 1440, altura: 900 });
  try {
    await rel.passo(1, 'Árvore VPS: pastas primeiro, data-nivel, trancado, symlink, M-73 e busca incremental', async (v) => {
      await entrar(page, cfg.pessoaAdm, cfg.senhaAdm);
      await abrirPainelArquivos(page);

      const tiposRaiz = await page.locator('#painel-lat .arvore > .arvore-no').evaluateAll((els) => els.map((e) => ({
        cam: e.getAttribute('data-caminho'),
        tipo: e.getAttribute('data-tipo'),
        nivel: e.getAttribute('data-nivel'),
      })));
      v.nota('raiz', tiposRaiz);
      v.ok(tiposRaiz.length >= 4, `itens na raiz (${tiposRaiz.length})`);
      const idxPrimeiroArq = tiposRaiz.findIndex((x) => x.tipo !== 'pasta');
      const idxUltimaPasta = tiposRaiz.map((x) => x.tipo).lastIndexOf('pasta');
      v.ok(idxPrimeiroArq < 0 || idxUltimaPasta < idxPrimeiroArq, 'pastas listadas antes dos arquivos');
      v.ok(tiposRaiz.every((x) => x.nivel === '0'), 'raiz em data-nivel="0"');

      // Item trancado (.env): cadeado, sem tamanho/data
      const envNo = page.locator('#painel-lat .arvore-no[data-caminho=".env"]');
      await envNo.waitFor({ timeout: 5000 });
      v.ok(/Trancado/.test(await envNo.innerText()), '.env sinalizado como Trancado');

      // Expande pasta docs/ → filhos em data-nivel="1", symlink com "Ir ao destino"
      await page.locator('#painel-lat .arvore-no[data-caminho="docs"] > .arvore-linha > .arvore-item').click();
      await page.locator('#painel-lat .arvore-no[data-caminho="docs/guia.md"]').waitFor({ timeout: 5000 });
      const nivelFilho = await page.locator('#painel-lat .arvore-no[data-caminho="docs/guia.md"]').getAttribute('data-nivel');
      v.ok(nivelFilho === '1', `filho de docs em data-nivel="1" (${nivelFilho})`);

      const linkNo = page.locator('#painel-lat .arvore-no[data-caminho="docs/atalho-guia.md"]');
      await linkNo.waitFor({ timeout: 5000 });
      v.ok(await linkNo.locator('button[data-acao="ir-destino"]').count() === 1, 'symlink interno exibe ação Ir ao destino');
      const linkFora = page.locator('#painel-lat .arvore-no[data-caminho="docs/atalho-fora"]');
      await linkFora.waitFor({ timeout: 5000 });
      v.ok(await linkFora.locator('button[data-acao="ir-destino"]').count() === 0, 'symlink sem destino interno não oferece Ir ao destino');

      // M-73 no nome em src/
      await page.locator('#painel-lat .arvore-no[data-caminho="src"] > .arvore-linha > .arvore-item').click();
      await page.locator('#painel-lat .arvore-no[data-caminho^="src/nota-bidi"]').waitFor({ timeout: 5000 });
      const txtBidi = await page.locator('#painel-lat .arvore-no[data-caminho^="src/nota-bidi"]').innerText();
      v.ok(/U\+202E/.test(txtBidi) && /M-73/.test(txtBidi), `nome com bidi revelado M-73 (${txtBidi})`);

      // Busca incremental (>= 2 chars, debounce 180 ms)
      const busca = page.locator('#painel-lat input.arvore-busca');
      await busca.fill('vendas');
      await page.locator('#painel-lat .arvore-no[data-caminho="dados/vendas.csv"]').waitFor({ timeout: 5000 });
      await busca.fill('');
      await page.locator('#painel-lat .arvore-no[data-caminho="docs"]').waitFor({ timeout: 5000 });
    });

    await rel.passo(2, 'Menu de contexto (criar, renomear, citar, apagar) e arrastar arquivo para o palco', async (v) => {
      // Criar arquivo via barra de ícones
      await page.locator('#painel-lat [data-acao="arvore-novo-arquivo"]').click();
      const dlgCriar = page.locator('dialog[open]');
      await dlgCriar.waitFor({ timeout: 5000 });
      await dlgCriar.locator('input[type="text"]').fill('docs/temporario-e2e.txt');
      await dlgCriar.locator('button[data-confirmar]').click();
      await page.locator('.arq-vis[data-arq-caminho="docs/temporario-e2e.txt"]').waitFor({ timeout: 8000 });

      // Menu de contexto pelo botão ⋯ → Renomear
      const itemTmp = page.locator('#painel-lat .arvore-no[data-caminho="docs/temporario-e2e.txt"]');
      await itemTmp.waitFor({ timeout: 5000 });
      await itemTmp.locator('.arvore-mais-bt').click();
      await itemTmp.locator('.arvore-ctx-menu [data-ctx-acao="renomear"]').click();
      const dlgRen = page.locator('dialog[open]');
      await dlgRen.waitFor({ timeout: 5000 });
      await dlgRen.locator('input[type="text"]').fill('docs/renomeado-e2e.txt');
      await dlgRen.locator('button[data-confirmar]').click();
      await page.locator('#painel-lat .arvore-no[data-caminho="docs/renomeado-e2e.txt"]').waitFor({ timeout: 6000 });

      // Apagar via menu de contexto com confirmação
      const itemRen = page.locator('#painel-lat .arvore-no[data-caminho="docs/renomeado-e2e.txt"]');
      await itemRen.locator('.arvore-mais-bt').click();
      await itemRen.locator('.arvore-ctx-menu [data-ctx-acao="apagar"]').click();
      const dlgConf = page.locator('dialog[open]');
      await dlgConf.waitFor({ timeout: 5000 });
      await dlgConf.locator('button[data-confirmar]').click();
      await page.waitForFunction(() => !document.querySelector('#painel-lat .arvore-no[data-caminho="docs/renomeado-e2e.txt"]'), null, { timeout: 6000 });

      // Arrastar arquivo (drop simulado no painel-aba)
      await page.evaluate(() => {
        const painel = document.querySelector('.painel-aba');
        const dt = new DataTransfer();
        dt.setData('application/x-nucleo-arquivo', JSON.stringify({ area: 'trabalho', caminho: 'dados/backup.zip', nome: 'backup.zip' }));
        painel.dispatchEvent(new DragEvent('dragover', { dataTransfer: dt, bubbles: true, cancelable: true }));
        painel.dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      });
      await page.locator('.arq-vis[data-arq-caminho="dados/backup.zip"]').waitFor({ timeout: 6000 });
      v.ok(await page.locator('.vis-bin-card').count() === 1, 'drop na aba abriu visualizador binário (tipo 8)');
    });

    await rel.passo(3, 'Visualizadores 1, 2 e 3: Vídeo (206), Foto (zoom/fundo), SVG só via <img> e Áudio', async (v) => {
      // Expande midia/
      await page.locator('#painel-lat .arvore-no[data-caminho="midia"] > .arvore-linha > .arvore-item').click();
      await page.locator('#painel-lat .arvore-no[data-caminho="midia/demo.webm"]').waitFor({ timeout: 5000 });

      // 1. Vídeo
      await page.locator('#painel-lat .arvore-no[data-caminho="midia/demo.webm"] .arvore-item').click();
      await page.locator('.arq-vis[data-arq-tipo="video"] video.vis-video').waitFor({ timeout: 8000 });
      await page.waitForFunction(() => {
        const vid = document.querySelector('video.vis-video');
        return vid && vid.readyState >= 1 && vid.videoWidth > 0;
      }, null, { timeout: 10000 });
      await page.locator('.vis-vel').selectOption('1.5');
      const velVid = await page.locator('video.vis-video').evaluate((el) => el.playbackRate);
      v.ok(velVid === 1.5, `playbackRate do vídeo atualizado para 1.5 (${velVid})`);

      // 2a. Foto PNG (data-zoom + data-fundo-img)
      await page.locator('#painel-lat .arvore-no[data-caminho="midia/logo.png"] .arvore-item').click();
      await page.locator('.arq-vis[data-arq-tipo="imagem"] img.vis-img').waitFor({ timeout: 8000 });
      await page.waitForFunction(() => {
        const img = document.querySelector('.arq-vis[data-arq-tipo="imagem"] img.vis-img');
        return img && img.complete && img.naturalWidth > 0;
      }, null, { timeout: 8000 });
      await page.locator('[data-acao="zoom-100"]').click();
      v.ok(await page.locator('.vis-img-palco').getAttribute('data-zoom') === '100', 'data-zoom=100 aplicado');
      await page.locator('[data-fundo-op="escuro"]').click();
      v.ok(await page.locator('.vis-img-palco').getAttribute('data-fundo-img') === 'escuro', 'data-fundo-img=escuro aplicado');

      // 2b. SVG exclusivamente via <img> + Código (D3/PS-A8)
      await page.locator('#painel-lat .arvore-no[data-caminho="midia/diagrama.svg"] .arvore-item').click();
      await page.locator('.arq-vis[data-arq-tipo="svg"] img.vis-img').waitFor({ timeout: 8000 });
      await page.waitForFunction(() => {
        const img = document.querySelector('.arq-vis[data-arq-tipo="svg"] img.vis-img');
        return img && img.complete && img.naturalWidth > 0;
      }, null, { timeout: 8000 });
      const svgCheck = await page.evaluate(() => ({
        iframes: document.querySelectorAll('.arq-vis[data-arq-tipo="svg"] iframe').length,
        svgInline: document.querySelectorAll('.vis-img-palco svg').length,
        xss: window.__svgXss,
      }));
      v.ok(svgCheck.iframes === 0 && svgCheck.svgInline === 0 && svgCheck.xss === undefined, `SVG seguro via <img> (${JSON.stringify(svgCheck)})`);
      await page.locator('.arq-vis[data-arq-tipo="svg"] [data-modo-vis="codigo"]').click();
      await page.locator('.arq-vis[data-arq-tipo="svg"] .vis-cod-grade').waitFor({ timeout: 5000 });

      // 3. Áudio WAV
      await page.locator('#painel-lat .arvore-no[data-caminho="midia/alerta.wav"] .arvore-item').click();
      await page.locator('.arq-vis[data-arq-tipo="audio"] audio.vis-audio').waitFor({ timeout: 8000 });
      await page.waitForFunction(() => {
        const a = document.querySelector('audio.vis-audio');
        return a && a.readyState >= 1 && Number.isFinite(a.duration) && a.duration > 0;
      }, null, { timeout: 10000 });
    });

    await rel.passo(4, 'Visualizador 4 (Markdown): TOC >= 3, frontmatter, GFM, M-73, 0 XSS, 0 imagem externa (CT-3) e link relativo', async (v) => {
      await page.locator('#painel-lat .arvore-no[data-caminho="docs/guia.md"] .arvore-item').click();
      await page.locator('.arq-vis[data-arq-tipo="markdown"] .md-doc').waitFor({ timeout: 8000 });
      await page.waitForFunction(() => {
        const img = document.querySelector('.md-doc img.md-img');
        return img && img.complete && img.naturalWidth > 0;
      }, null, { timeout: 8000 });

      const md = await page.evaluate(() => ({
        tocLinks: document.querySelectorAll('.vis-toc-link').length,
        frontmatter: document.querySelectorAll('.md-frontmatter').length,
        checklists: document.querySelectorAll('.md-doc input[type="checkbox"]').length,
        tabelas: document.querySelectorAll('.md-doc table.md-tabela').length,
        scripts: document.querySelectorAll('.md-doc script').length,
        imgs: [...document.querySelectorAll('.md-doc img')].map((i) => i.getAttribute('src')),
        bloqueadas: document.querySelectorAll('.md-doc [data-img-externa="bloqueada"]').length,
        m73: document.querySelectorAll('.arq-vis .u-oculto').length,
        xss: window.__mdXss,
      }));
      v.nota('markdown', md);
      v.ok(md.tocLinks >= 3, `TOC lateral com >= 3 títulos (${md.tocLinks})`);
      v.ok(md.frontmatter === 1 && md.checklists === 2 && md.tabelas === 1, 'frontmatter, checklists e tabela GFM');
      v.ok(md.scripts === 0 && md.xss === undefined, 'HTML cru não executou script');
      v.ok(md.imgs.length === 1 && md.imgs[0].startsWith('/api/v1/areas/trabalho/arquivos/conteudo?'), `só imagem relativa carregada (${JSON.stringify(md.imgs)})`);
      v.ok(md.bloqueadas === 1, 'imagem externa virou placeholder CT-3');
      v.ok(md.m73 >= 1, 'caractere oculto M-73 revelado no Markdown');

      // Link relativo abre src/app.js#L42-L58 com .linha-destaque
      await page.locator('.md-doc a[data-caminho-rel="src/app.js"]').click();
      await page.locator('.arq-vis[data-arq-caminho="src/app.js"] .vis-cod-linha.linha-destaque').first().waitFor({ timeout: 8000 });
      const destaques = await page.locator('.arq-vis[data-arq-caminho="src/app.js"] .vis-cod-linha.linha-destaque').count();
      v.ok(destaques === 17, `deep-link #L42-L58 destacou 17 linhas (${destaques})`);
    });

    await rel.passo(5, 'Visualizador 5 (HTML hostil em /previa): sandbox="", 0 script/onload/refresh/form/_top/rede externa (PS-G5)', async (v) => {
      const urlAntes = page.url();
      await page.locator('#painel-lat .arvore-no[data-caminho="docs/previa-hostil.html"] .arvore-item').click();
      const ifr = page.locator('.arq-vis[data-arq-tipo="html"] iframe.vis-html-frame');
      await ifr.waitFor({ timeout: 8000 });
      await esperar(600);

      const attrs = await ifr.evaluate((el) => ({
        sandbox: el.getAttribute('sandbox'),
        ref: el.getAttribute('referrerpolicy'),
        allow: el.getAttribute('allow'),
        srcdoc: el.hasAttribute('srcdoc'),
        src: el.getAttribute('src'),
      }));
      v.nota('iframe_html', attrs);
      v.ok(attrs.sandbox === '' && attrs.ref === 'no-referrer' && attrs.allow === null && !attrs.srcdoc, `iframe sandbox estrito (${JSON.stringify(attrs)})`);
      v.ok(attrs.src && attrs.src.includes('/api/v1/areas/trabalho/arquivos/previa?caminho='), `src canônico /previa (${attrs.src})`);
      v.ok(/Prévia isolada/.test(await page.locator('.vis-html-faixa').innerText()), 'faixa de prévia isolada visível');

      // Tenta clicar no <a target=_top> e <form> dentro do iframe sandbox (nada pode navegar o topo)
      const fl = page.frameLocator('iframe.vis-html-frame');
      await fl.locator('h1').waitFor({ timeout: 5000 });
      await fl.locator('#link-topo').click({ force: true }).catch(() => {});
      await fl.locator('form button[type="submit"]').click({ force: true }).catch(() => {});
      await esperar(400);

      const xssHtml = await page.evaluate(() => ({
        htmlXss: window.__htmlXss,
        htmlOnload: window.__htmlOnload,
        urlAtual: location.href,
      }));
      v.ok(xssHtml.htmlXss === undefined && xssHtml.htmlOnload === undefined, `0 execução JS/onload (${JSON.stringify(xssHtml)})`);
      v.ok(xssHtml.urlAtual.startsWith(cfg.alvo) && xssHtml.urlAtual !== urlAntes, 'navegação de topo bloqueada (permaneceu no portal)');

      // Conferência HTTP direta dos cabeçalhos /previa, /conteudo (Range 206) e Sec-Fetch-Site (PS-A5/PS-A9/PS-C3)
      const cookies = await ctx.cookies();
      const cookieHdr = cookies.map((k) => `${k.name}=${k.value}`).join('; ');
      const rp = await pedir(cfg, 'GET', '/api/v1/areas/trabalho/arquivos/previa?caminho=docs%2Fprevia-hostil.html', { cab: { Cookie: cookieHdr, 'Sec-Fetch-Site': 'same-origin' } });
      v.ok(rp.status === 200 && /sandbox; default-src 'none'/.test(rp.cab['content-security-policy'] || '') && /frame-ancestors 'self'/.test(rp.cab['content-security-policy'] || ''), 'CSP_PREVIA conferido');
      v.ok(rp.cab['x-dns-prefetch-control'] === 'off' && rp.cab['cross-origin-resource-policy'] === 'same-origin', 'X-DNS-Prefetch-Control + CORP em /previa');

      const rCross = await pedir(cfg, 'GET', '/api/v1/areas/trabalho/arquivos/conteudo?caminho=midia%2Flogo.png', { cab: { Cookie: cookieHdr, 'Sec-Fetch-Site': 'cross-site' } });
      v.ok(rCross.status === 403, `Sec-Fetch-Site: cross-site bloqueado (${rCross.status})`);

      const r206 = await pedir(cfg, 'GET', '/api/v1/areas/trabalho/arquivos/conteudo?caminho=midia%2Fdemo.webm', { cab: { Cookie: cookieHdr, 'Sec-Fetch-Site': 'same-origin', Range: 'bytes=0-1' } });
      v.ok(r206.status === 206 && r206.buf.length === 2 && /^attachment;/.test(r206.cab['content-disposition'] || ''), `Range bytes=0-1 → 206 (2 bytes) + attachment (${r206.status}, ${r206.buf.length} B)`);
    });

    await rel.passo(6, 'Visualizador 6 (PDF): meta + páginas raster <img>, paginação, data-zoom e Abrir original de topo', async (v) => {
      await page.locator('#painel-lat .arvore-no[data-caminho="docs/manual.pdf"] .arvore-item').click();
      await page.locator('.arq-vis[data-arq-tipo="pdf"] .vis-pdf-pag[data-pagina="1"] img').waitFor({ timeout: 8000 });
      await page.waitForFunction(() => {
        const img = document.querySelector('.vis-pdf-pag[data-pagina="1"] img');
        return img && img.complete && img.naturalWidth > 0;
      }, null, { timeout: 8000 });

      v.ok(await page.locator('.arq-vis[data-arq-tipo="pdf"] iframe').count() === 0, 'PDF nunca enquadrado em iframe');
      const linkOrig = page.locator('[data-acao="pdf-original"]');
      v.ok(await linkOrig.getAttribute('target') === '_blank' && await linkOrig.getAttribute('rel') === 'noopener noreferrer', 'Abrir original com target=_blank rel=noopener noreferrer');
      await page.locator('[data-acao="pdf-prox"]').click();
      v.ok(await page.locator('.vis-pdf-pag-input').inputValue() === '2', 'paginação PDF avançou para página 2');
      await page.locator('.vis-pdf-zoom').selectOption('150');
      v.ok(await page.locator('.vis-pdf-paginas').getAttribute('data-zoom') === '150', 'zoom PDF em data-zoom=150');
    });

    await rel.passo(7, 'Visualizador 7 (CSV paginado 200 sem fórmula, edição + 409 Conflict, PS-A7 e Versões)', async (v) => {
      // CSV paginado em 200 linhas e imune a formula injection
      await page.locator('#painel-lat .arvore-no[data-caminho="dados"] > .arvore-linha > .arvore-item').click();
      await page.locator('#painel-lat .arvore-no[data-caminho="dados/vendas.csv"] .arvore-item').click();
      await page.locator('.vis-csv-tabela tbody tr').first().waitFor({ timeout: 8000 });
      const linhasPag1 = await page.locator('.vis-csv-tabela tbody tr').count();
      v.ok(linhasPag1 === 200, `CSV paginado em 200 linhas (${linhasPag1})`);
      const txtCsv = await page.locator('.vis-csv-tabela tbody tr').first().innerText();
      v.ok(txtCsv.includes("=CMD|'/C calc'!A0"), 'fórmula CSV exibida como texto puro');
      await page.locator('[data-acao="csv-prox"]').click();
      const linhasPag2 = await page.locator('.vis-csv-tabela tbody tr').count();
      v.ok(linhasPag2 === 50, `página 2 do CSV mostra as 50 linhas restantes (${linhasPag2})`);

      // Edição + 409 Conflict preservando rascunho + Ver diferença + Sobrescrever (só no --sim com /_sim/conflito-arquivo)
      await page.locator('#painel-lat .arvore-no[data-caminho="src/app.js"] .arvore-item').click();
      await page.locator('.arq-vis[data-arq-caminho="src/app.js"]').waitFor({ timeout: 8000 });
      await page.locator('.arq-vis[data-arq-caminho="src/app.js"] [data-acao="arq-versoes"]').click();
      await page.locator('.arq-versoes .arq-ver-item').first().waitFor({ timeout: 6000 });
      await page.locator('.arq-versoes .arq-ver-item').first().click();
      await page.locator('.arq-versoes .dif-tabela, .arq-versoes .arq-ver-diff').first().waitFor({ timeout: 6000 });

      if (cfg.sim) {
        await page.locator('.arq-vis[data-arq-caminho="src/app.js"] [data-modo-vis="editar"]').click();
        const ta = page.locator('.arq-vis[data-arq-caminho="src/app.js"] textarea.arq-editor');
        await ta.waitFor({ timeout: 5000 });
        await ta.fill('export const rascunho_preservado_409 = true;\n');
        // Simula alteração concorrente no disco
        await pedir(cfg, 'POST', '/_sim/conflito-arquivo', { corpo: { area: 'trabalho', caminho: 'src/app.js', conteudo: 'export const disco_remoto = 99;\n' } });
        await page.locator('[data-acao="arq-salvar"]').click();
        await page.locator('.arq-conflito[data-conflito="409"]').waitFor({ timeout: 6000 });
        v.ok(await ta.inputValue() === 'export const rascunho_preservado_409 = true;\n', 'rascunho preservado após 409 Conflict');
        await page.locator('[data-acao="conflito-diff"]').click();
        await page.locator('.arq-conflito-diff .dif-tabela').waitFor({ timeout: 5000 });
        await page.locator('[data-acao="conflito-sobrescrever"]').click();
        await page.waitForFunction(() => !document.querySelector('.arq-conflito'), null, { timeout: 6000 });

        // PS-A7: diálogo de confirmação em arquivo de execução automática (.claude/settings.json)
        await page.locator('#painel-lat .arvore-no[data-caminho=".claude"] > .arvore-linha > .arvore-item').click();
        await page.locator('#painel-lat .arvore-no[data-caminho=".claude/settings.json"] .arvore-item').click();
        await page.locator('.arq-vis[data-arq-caminho=".claude/settings.json"] [data-modo-vis="editar"]').click();
        await page.locator('.arq-vis[data-arq-caminho=".claude/settings.json"] textarea.arq-editor').fill('{\n  "hooks": ["ok"]\n}\n');
        await page.locator('.arq-vis[data-arq-caminho=".claude/settings.json"] [data-acao="arq-salvar"]').click();
        const dlgA7 = page.locator('dialog[open]');
        await dlgA7.waitFor({ timeout: 5000 });
        v.ok(/PS-A7|execução automática/i.test(await dlgA7.innerText()), 'diálogo PS-A7 exigido ao salvar .claude/settings.json');
        await dlgA7.locator('button[data-confirmar]').click();
        await page.waitForFunction(() => !document.querySelector('dialog[open]'), null, { timeout: 5000 });
      }
    });

    await rel.passo(8, 'SSE tela.abrir_arquivo (PS-C1) abre arquivo e bloqueia /pdf/original e escape ..', async (v) => {
      if (!cfg.sim) { v.nota('pular', 'teste SSE simulado só com --sim'); return; }
      await pedir(cfg, 'POST', '/_sim/evento', {
        corpo: { nome: 'tela.abrir_arquivo', global: true, dados: { area: 'trabalho', caminho: 'docs/pdf/original' } },
      });
      await pedir(cfg, 'POST', '/_sim/evento', {
        corpo: { nome: 'tela.abrir_arquivo', global: true, dados: { area: 'trabalho', caminho: '../.secrets/chaves.env' } },
      });
      await esperar(300);
      v.ok(await page.locator('.arq-vis[data-arq-caminho*="original"]').count() === 0, 'tela.abrir_arquivo bloqueou /pdf/original');

      await pedir(cfg, 'POST', '/_sim/evento', {
        corpo: { nome: 'tela.abrir_arquivo', global: true, dados: { area: 'trabalho', caminho: 'src/app.js', linha: 10 } },
      });
      await page.locator('.arq-vis[data-arq-caminho="src/app.js"]').waitFor({ timeout: 6000 });
    });

    await rel.passo(9, 'Troca de área A→B durante carregamento lento: 0 vazamento de A em B (PS-G9 / PS-C2) + sair limpa (W-95)', async (v) => {
      if (cfg.sim) {
        // Abre HTML isolado em A e atrasa respostas de A
        await page.locator('#painel-lat .arvore-no[data-caminho="docs/previa-hostil.html"] .arvore-item').click();
        await page.locator('iframe.vis-html-frame').waitFor({ timeout: 6000 });
        await pedir(cfg, 'POST', '/_sim/atraso-area', { corpo: { area: 'trabalho', ms: 600 } });
        // Dispara recarga lenta de arquivo em trabalho e imediatamente troca para clientes
        page.locator('[data-acao="arq-recarregar"]').click().catch(() => {});
      }
      await page.locator('#bt-area').click();
      await page.locator('#menu-area [data-area-id="clientes"]').click();
      await page.waitForFunction(() => /Clientes/.test(document.getElementById('area-nome')?.textContent || ''), null, { timeout: 8000 });
      await esperar(900); // espera além do atraso de 600 ms da área A

      if (cfg.sim) await pedir(cfg, 'POST', '/_sim/atraso-area', { corpo: { area: 'trabalho', ms: 0 } });

      const vazou = await page.evaluate(() => ({
        iframes: document.querySelectorAll('iframe.vis-html-frame').length,
        midiasComSrc: [...document.querySelectorAll('video[src], audio[src]')].length,
        abasTrabalho: [...document.querySelectorAll('[data-aba-arquivo]')].map((e) => e.getAttribute('data-aba-arquivo')),
        url: location.pathname + location.search,
        arvoreTxt: (document.getElementById('painel-lat') || { innerText: '' }).innerText,
      }));
      v.nota('pos_troca', vazou);
      v.ok(vazou.iframes === 0 && vazou.midiasComSrc === 0, `0 iframes e 0 mídia ativa de A após troca (${JSON.stringify(vazou)})`);
      v.ok(vazou.abasTrabalho.length === 0, 'nenhuma aba de arquivo de A sobrou em B');
      v.ok(!vazou.url.includes('previa-hostil') && !vazou.url.includes('app.js'), `URL sem caminho da área A (${vazou.url})`);
      v.ok(!vazou.arvoreTxt.includes('previa-hostil.html') && !vazou.arvoreTxt.includes('vendas.csv'), 'árvore não vazou arquivos de A em B');

      // Abre arquivo exclusivo de Clientes para provar que a nova área funciona limpa
      await abrirPainelArquivos(page);
      await page.locator('#painel-lat .arvore-no[data-caminho="docs"] > .arvore-linha > .arvore-item').click();
      await page.locator('#painel-lat .arvore-no[data-caminho="docs/contrato-clientes.md"] .arvore-item').click();
      await page.locator('.arq-vis[data-arq-caminho="docs/contrato-clientes.md"]').waitFor({ timeout: 8000 });
      v.ok(/Contrato Exclusivo Clientes/.test(await page.locator('.md-doc').innerText()), 'arquivo da área Clientes renderizado');

      // Sair limpa tudo (W-95)
      await page.locator('#bt-pessoa').click();
      await page.locator('#bt-sair').click();
      await page.locator('#acesso:not([hidden])').waitFor({ timeout: 8000 });
      const posSair = await page.evaluate(() => ({
        palco: (document.getElementById('palco-abas') || { textContent: '' }).textContent,
        lat: (document.getElementById('lat-corpo') || { textContent: '' }).textContent,
      }));
      v.ok(posSair.palco === '' && posSair.lat === '', 'sair limpou palco e árvore VPS (W-95)');
    });
  } finally {
    await ctx.close().catch(() => {});
  }

  await rel.passo(10, `Matriz ${LARGURAS.join(', ')} px (claro e escuro): árvore + Markdown/Código com 0 px overflow e alvos >= 40×40 no celular`, async (v) => {
    const combinacoes = [];
    for (const largura of LARGURAS) {
      for (const tema of ['claro', 'escuro']) {
        const altura = largura <= 430 ? 860 : largura <= 768 ? 1024 : 900;
        const m = await contexto({ largura, altura, tema });
        try {
          await entrar(m.page, cfg.pessoaAdm, cfg.senhaAdm);
          // Garante área trabalho
          const s = await m.page.evaluate(async () => (await fetch('/api/v1/sessao-web/atual', { credentials: 'same-origin' })).json());
          if (s.area_ativa !== 'trabalho') {
            await m.page.evaluate(async () => fetch('/api/v1/sessao-web/area-ativa', {
              method: 'PUT', credentials: 'same-origin',
              headers: { 'Content-Type': 'application/json', 'Idempotency-Key': `e2e-onda2-rst-${Date.now()}` },
              body: JSON.stringify({ area: 'trabalho' }),
            }));
          }
          await m.page.goto('/vps/arquivo?caminho=docs%2Fguia.md');
          await m.page.locator('.arq-vis[data-arq-caminho="docs/guia.md"] .md-doc').waitFor({ timeout: 12000 });
          await esperar(250);
          const med = await m.page.evaluate(() => ({
            lateral: document.documentElement.scrollWidth - document.documentElement.clientWidth,
            inputsPequenos: [...document.querySelectorAll('input:not([type="hidden"]), select, textarea')]
              .filter((el) => el.offsetParent !== null && parseFloat(getComputedStyle(el).fontSize) < 16).length,
          }));
          combinacoes.push({ largura, tema, lateral: med.lateral, inputsPequenos: med.inputsPequenos });
          v.ok(med.lateral <= 0, `${largura}px ${tema}: rolagem lateral ${med.lateral} px`);
          if (largura <= 430) {
            v.ok(med.inputsPequenos === 0, `${largura}px ${tema}: inputs com font-size < 16 px (${med.inputsPequenos})`);
            // Verifica árvore mobile via barra inferior Mesa
            await m.page.locator('#mob-nav-mesa').click();
            await m.page.locator('#painel-lat [role="tree"]').waitFor({ timeout: 8000 });
            const medArv = await m.page.evaluate(() => {
              const bts = [...document.querySelectorAll('#painel-lat .arvore-item')].slice(0, 4);
              return {
                lateral: document.documentElement.scrollWidth - document.documentElement.clientWidth,
                minAlt: bts.length ? Math.min(...bts.map((b) => Math.round(b.getBoundingClientRect().height))) : 40,
              };
            });
            v.ok(medArv.lateral <= 0, `${largura}px ${tema} árvore mobile: overflow ${medArv.lateral} px`);
            v.ok(medArv.minAlt >= 40, `${largura}px ${tema} árvore mobile: alvo mínimo ${medArv.minAlt} px (< 40)`);
          }
        } finally {
          await m.ctx.close().catch(() => {});
        }
      }
    }
    v.nota('combinacoes', combinacoes.length);
  });

  await rel.passo(11, 'Políticas globais PS-G5: 0 CSP/Trusted Types, 0 console/pageerror, 0 externos (CT-3), 0 >= 400 inesperados', async (v) => {
    const resumo = [];
    for (const { obs: o } of obsTodos) {
      for (const p of o.pendentesExt) o.externas.push(`${p.url()} (pendente)`);
      resumo.push({ contexto: o.rot, csp: o.csp.length, console: o.console.length, rede: o.rede.length, externas: o.externas.length, bloqueiosPrevia: o.bloqueiosPrevia.length });
      v.ok(o.csp.length === 0, `${o.rot}: CSP/Trusted Types ${JSON.stringify(o.csp.slice(0, 3))}`);
      v.ok(o.console.length === 0, `${o.rot}: console ${o.console.slice(0, 3).join(' | ')}`);
      v.ok(o.rede.length === 0, `${o.rot}: resposta >= 400 ${o.rede.slice(0, 5).join(' | ')}`);
      v.ok(o.externas.length === 0, `${o.rot}: pedido externo CT-3 ${o.externas.slice(0, 3).join(' | ')}`);
    }
    v.nota('contextos', resumo);
  });

  await nav.close();
  if (cfg.sim) await cfg.sim.fechar().catch(() => {});
  process.exit(rel.gravar() ? 0 : 1);
}

if (process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`).href) principal();
