#!/usr/bin/env node
// Prova Playwright (desktop 1440px + mobile 360/390/430px, claro e escuro) dos leitores de código do CorpPane.
// Uso: node portal-testes/realce-codigo-playwright.mjs [--saida /tmp/corppane-leitores-codigo-prints]

import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { criarServidor } from './servidor-simulado/servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const SAIDA = argDe('--saida') || '/tmp/corppane-leitores-codigo-prints';

async function carregarPlaywright() {
  for (const nome of [process.env.PLAYWRIGHT_MODULE, 'playwright'].filter(Boolean)) {
    try {
      const { chromium } = await import(nome);
      if (chromium) return { chromium };
    } catch { /* tenta próximo */ }
  }
  const req = createRequire(import.meta.url);
  for (const nome of [process.env.PLAYWRIGHT_MODULE, 'playwright', 'playwright-core'].filter(Boolean)) {
    try {
      const m = req(nome);
      if (m && m.chromium) return m;
    } catch { /* tenta próximo */ }
  }
  throw new Error('Playwright não encontrado.');
}

async function main() {
  mkdirSync(SAIDA, { recursive: true });
  const sim = criarServidor();
  const base = await sim.escutar(0, '127.0.0.1');
  const pw = await carregarPlaywright();
  const lanc = { headless: true };
  if (process.env.PLAYWRIGHT_CHROME_PATH) lanc.executablePath = process.env.PLAYWRIGHT_CHROME_PATH;
  const nav = await pw.chromium.launch(lanc);

  const relatorio = { ok: true, checagens: [], erros: [] };
  const assertOk = (cond, msg) => {
    relatorio.checagens.push({ ok: !!cond, msg });
    if (!cond) {
      relatorio.ok = false;
      relatorio.erros.push(msg);
      throw new Error(msg);
    }
  };

  async function abrirContexto(largura, altura, tema) {
    const movel = largura <= 430;
    const ctx = await nav.newContext({
      viewport: { width: largura, height: altura },
      colorScheme: tema === 'escuro' ? 'dark' : 'light',
      isMobile: movel,
      hasTouch: movel,
      deviceScaleFactor: movel ? 2 : 1,
      baseURL: base,
      locale: 'pt-BR',
    });
    const obs = { console: [], csp: [] };
    await ctx.exposeBinding('__cspEvt', (_o, d) => obs.csp.push(d));
    await ctx.addInitScript(() => {
      document.addEventListener('securitypolicyviolation', (e) => {
        try { window.__cspEvt({ d: e.violatedDirective, b: e.blockedURI }); } catch { /* ignora */ }
      }, true);
    });
    const page = await ctx.newPage();
    page.on('console', (m) => {
      if (m.type() !== 'error') return;
      const t = m.text();
      if (/status of 401|sandboxed.*allow-scripts|(Refused to load|Loading) the image 'https:\/\/externo\.exemplo\.invalid/i.test(t)) return;
      obs.console.push(t);
    });
    page.on('pageerror', (e) => obs.console.push(`pageerror: ${e.message}`));

    await page.goto('/');
    const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
    await form.waitFor({ timeout: 15000 });
    await form.locator('input[name="pessoa"]').fill('ana');
    await form.locator('input[name="senha"]').fill(sim.credenciais.senha);
    await form.locator('button[type="submit"]').click();
    await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
    await page.evaluate((t) => { document.documentElement.dataset.tema = t; }, tema);
    return { ctx, page, obs };
  }

  async function abrirArquivoViaArvore(page, pasta, caminho, movel) {
    if (movel) {
      await page.locator('#mob-menu').click();
      await page.locator('#aba-arquivos').click();
    } else {
      const aberto = await page.locator('#casca').getAttribute('data-lat');
      if (aberto !== 'arquivos') await page.locator('#aba-arquivos').click();
    }
    const arvore = page.locator('#painel-lat [role="tree"], #vista-arquivos [role="tree"]').first();
    await arvore.waitFor({ timeout: 10000 });
    if (pasta) {
      const itemAlvo = arvore.locator(`.arvore-no[data-caminho="${caminho}"]`);
      if (await itemAlvo.count() === 0) {
        await arvore.locator(`.arvore-no[data-caminho="${pasta}"] > .arvore-linha > .arvore-item`).click();
        await itemAlvo.waitFor({ timeout: 8000 });
      }
    }
    await arvore.locator(`.arvore-no[data-caminho="${caminho}"] > .arvore-linha > .arvore-item`).click();
    await page.locator(`.arq-vis[data-arq-caminho="${caminho}"]`).waitFor({ timeout: 10000 });
  }

  try {
    // 1. Desktop 1440px (claro e escuro): HTML modo Código, busca inline, quebra, Shift+clique, JS, Markdown, Chat
    for (const tema of ['claro', 'escuro']) {
      const { ctx, page, obs } = await abrirContexto(1440, 900, tema);
      try {
        // HTML em modo Código
        await abrirArquivoViaArvore(page, 'docs', 'docs/previa-hostil.html', false);
        await page.locator('.arq-vis[data-arq-tipo="html"] [data-modo-vis="codigo"]').click();
        await page.locator('.arq-vis[data-arq-tipo="html"] .vis-cod-shell').waitFor({ timeout: 8000 });
        await page.locator('.arq-vis[data-arq-tipo="html"] .syn-tag').first().waitFor({ timeout: 5000 });

        const statsHtml = await page.evaluate(() => {
          const vis = document.querySelector('.arq-vis[data-arq-tipo="html"]');
          return {
            lang: vis.querySelector('.cod-lang')?.textContent?.trim(),
            tags: vis.querySelectorAll('.syn-tag').length,
            attrs: vis.querySelectorAll('.syn-attr').length,
            strs: vis.querySelectorAll('.syn-str').length,
            metas: vis.querySelectorAll('.syn-meta').length,
            overflow: document.documentElement.scrollWidth > window.innerWidth,
          };
        });
        assertOk(statsHtml.lang === 'HTML', `1440/${tema} HTML rotulo (${statsHtml.lang})`);
        assertOk(statsHtml.tags >= 5 && statsHtml.attrs >= 2 && statsHtml.strs >= 2, `1440/${tema} HTML tokens (${JSON.stringify(statsHtml)})`);
        assertOk(!statsHtml.overflow, `1440/${tema} HTML 0 overflow horizontal`);

        // Busca inline no código
        const inpBusca = page.locator('.arq-vis[data-arq-tipo="html"] .cod-busca-inp');
        await inpBusca.fill('script');
        await page.locator('.arq-vis[data-arq-tipo="html"] mark.cod-acha.atual').waitFor({ timeout: 5000 });
        const contTxt = await page.locator('.arq-vis[data-arq-tipo="html"] .cod-busca-cont').textContent();
        assertOk(/^\d+\/\d+$/.test((contTxt || '').trim()), `1440/${tema} contador busca (${contTxt})`);
        await page.screenshot({ path: join(SAIDA, `desktop-1440-${tema}-html.png`) });
        await inpBusca.fill('');

        // Quebra de linha + Shift+clique faixa
        await page.locator('.arq-vis[data-arq-tipo="html"] [data-acao="cod-quebra"]').click();
        const quebra = await page.locator('.arq-vis[data-arq-tipo="html"] .vis-cod-wrap').getAttribute('data-quebra');
        assertOk(quebra === '1', `1440/${tema} toggle quebra de linha`);
        await page.locator('.arq-vis[data-arq-tipo="html"] .vis-cod-linha[data-linha="2"] .vis-cod-num').click();
        await page.locator('.arq-vis[data-arq-tipo="html"] .vis-cod-linha[data-linha="5"] .vis-cod-num').click({ modifiers: ['Shift'] });
        const dest = await page.locator('.arq-vis[data-arq-tipo="html"] .vis-cod-linha.linha-destaque').count();
        assertOk(dest === 4, `1440/${tema} Shift+clique destacou 4 linhas (${dest})`);

        // Markdown com bloco de código + frontmatter YAML
        await abrirArquivoViaArvore(page, 'docs', 'docs/guia.md', false);
        await page.locator('.arq-vis[data-arq-tipo="markdown"] .md-bloco-cod .syn-kw').first().waitFor({ timeout: 8000 });
        await page.locator('.arq-vis[data-arq-tipo="markdown"] .md-frontmatter summary').click();
        const yamlProps = await page.locator('.arq-vis[data-arq-tipo="markdown"] .md-yaml .syn-prop').count();
        assertOk(yamlProps >= 1, `1440/${tema} frontmatter YAML realçado (${yamlProps})`);
        await page.screenshot({ path: join(SAIDA, `desktop-1440-${tema}-markdown.png`) });

        // Markdown relatório (tabelas 2 e 6 cols + Sumário longo + parágrafo com quebra suave)
        await abrirArquivoViaArvore(page, 'docs', 'docs/auditoria-exemplo.md', false);
        await page.locator('.arq-vis[data-arq-caminho="docs/auditoria-exemplo.md"] .vis-toc-link').first().waitFor({ timeout: 8000 });
        const mdStats = await page.evaluate(() => {
          const vis = document.querySelector('.arq-vis[data-arq-caminho="docs/auditoria-exemplo.md"]');
          const princ = vis.querySelector('.arq-principal');
          const toc = vis.querySelector('.vis-toc');
          const linksToc = [...toc.querySelectorAll('.vis-toc-link')];
          const tabs = [...vis.querySelectorAll('table.md-tabela')];
          const linhasTexto = (el) => {
            if (!el || !el.firstChild) return 99;
            const rg = document.createRange();
            rg.selectNodeContents(el);
            return rg.getClientRects().length;
          };
          const celRes = tabs[0]?.querySelector('tbody tr:nth-child(2) td:first-child');
          const celId = tabs[1]?.querySelector('tbody tr:first-child td:first-child');
          const celSt = tabs[1]?.querySelector('tbody tr:first-child td:last-child');
          const pSuave = vis.querySelector('.md-doc > p');
          return {
            princOverflow: princ.scrollWidth > princ.clientWidth + 1,
            tocOverflow: toc.scrollWidth > toc.clientWidth + 1,
            tocComCrase: linksToc.some((a) => a.textContent.includes('`')),
            resLinhas: linhasTexto(celRes),
            idLinhas: linhasTexto(celId),
            stLinhas: linhasTexto(celSt),
            pBrs: pSuave ? pSuave.querySelectorAll('br').length : -1,
          };
        });
        assertOk(!mdStats.princOverflow, `1440/${tema} Markdown relatório 0 overflow horizontal no painel`);
        assertOk(!mdStats.tocOverflow, `1440/${tema} Sumário não vaza horizontalmente da caixa`);
        assertOk(!mdStats.tocComCrase, `1440/${tema} Sumário sem crases literais`);
        assertOk(mdStats.resLinhas === 1 && mdStats.idLinhas === 1 && mdStats.stLinhas === 1, `1440/${tema} células curtas em 1 linha sem quebra letra-a-letra (res=${mdStats.resLinhas} id=${mdStats.idLinhas} st=${mdStats.stLinhas})`);
        assertOk(mdStats.pBrs === 0, `1440/${tema} parágrafo com quebra suave sem <br> forçado (${mdStats.pBrs})`);
        await page.screenshot({ path: join(SAIDA, `desktop-1440-${tema}-md-auditoria.png`) });

        // Arquivo JS (src/app.js) + Versões/commits (diff imediatamente visível acima da lista + Expandir)
        await abrirArquivoViaArvore(page, 'src', 'src/app.js', false);
        await page.locator('.arq-vis[data-arq-caminho="src/app.js"] .syn-kw').first().waitFor({ timeout: 8000 });
        if (tema === 'escuro') {
          await page.screenshot({ path: join(SAIDA, `desktop-1440-${tema}-js.png`) });
        }

        const urlsDiff = [];
        page.on('request', (req) => {
          if (req.url().includes('/arquivos/versoes/')) urlsDiff.push(req.url());
        });
        await page.locator('.arq-vis[data-arq-caminho="src/app.js"] [data-acao="arq-versoes"]').click();
        await page.locator('.arq-vis[data-arq-caminho="src/app.js"] .arq-versoes .arq-ver-item').first().waitFor({ timeout: 8000 });
        await page.locator('.arq-vis[data-arq-caminho="src/app.js"] .arq-versoes .arq-ver-item').first().click();
        await page.locator('.arq-vis[data-arq-caminho="src/app.js"] .arq-versoes .arq-ver-detalhe .dif-tabela').waitFor({ timeout: 8000 });

        const verStats = await page.evaluate(() => {
          const vis = document.querySelector('.arq-vis[data-arq-caminho="src/app.js"]');
          const aside = vis.querySelector('.arq-versoes');
          const det = aside.querySelector('.arq-ver-detalhe');
          const prov = det.querySelector('.arq-ver-prov');
          const lista = aside.querySelector('.arq-versoes-lista');
          const ra = aside.getBoundingClientRect();
          const rd = det.getBoundingClientRect();
          const rl = lista.getBoundingClientRect();
          return {
            antesDaLista: rd.top < rl.top,
            visivelSemRolar: rd.top >= ra.top - 2 && rd.top < ra.bottom - 24,
            tokensDiff: det.querySelectorAll('.dif-tabela .syn-kw').length,
            comDiffClasse: vis.querySelector('.arq-corpo').classList.contains('com-diff'),
            provTxt: prov ? prov.textContent : '',
            temCorrigir: !!det.querySelector('[data-acao="ver-diff-corrigir"]'),
            temAbrirChat: !!det.querySelector('[data-acao="ver-diff-abrir-chat"]'),
            listaIa: !!lista.querySelector('.arq-ver-ia'),
            overflow: document.documentElement.scrollWidth > window.innerWidth,
          };
        });
        assertOk(urlsDiff.some((u) => /\/arquivos\/versoes\/[0-9a-f]{7,40}\/diff\?/.test(u)), `1440/${tema} usou rota /versoes/{sha}/diff (${JSON.stringify(urlsDiff)})`);
        assertOk(verStats.antesDaLista, `1440/${tema} detalhe do commit aparece antes da lista`);
        assertOk(verStats.visivelSemRolar, `1440/${tema} diff do commit imediatamente visível sem rolar`);
        assertOk(verStats.tokensDiff >= 1, `1440/${tema} diff do commit com realce sintático (${verStats.tokensDiff})`);
        assertOk(verStats.comDiffClasse, `1440/${tema} coluna lateral alargada (.com-diff)`);
        assertOk(verStats.listaIa && verStats.provTxt.includes('Claude') && verStats.provTxt.includes('claude-opus-4-6') && verStats.provTxt.includes('@front-ui') && verStats.provTxt.includes('Contexto usado'), `1440/${tema} proveniência IA/chat/contexto visível (${verStats.provTxt})`);
        assertOk(verStats.temCorrigir && verStats.temAbrirChat, `1440/${tema} ações Mandar corrigir neste chat e Abrir chat`);
        assertOk(!verStats.overflow, `1440/${tema} Versões com diff 0 overflow horizontal`);
        if (tema === 'escuro') {
          await page.screenshot({ path: join(SAIDA, `desktop-1440-${tema}-versoes.png`) });
        }

        // Expandir diff no painel principal e voltar ao arquivo
        await page.locator('.arq-vis[data-arq-caminho="src/app.js"] [data-acao="ver-diff-expandir"]').click();
        await page.locator('.arq-vis[data-arq-caminho="src/app.js"] .arq-principal .arq-ver-detalhe.expandido .dif-tabela').waitFor({ timeout: 5000 });
        if (tema === 'escuro') {
          await page.screenshot({ path: join(SAIDA, `desktop-1440-${tema}-versoes-expandido.png`) });
        }
        await page.locator('.arq-vis[data-arq-caminho="src/app.js"] [data-acao="ver-diff-expandir"]').click();
        await page.locator('.arq-vis[data-arq-caminho="src/app.js"] .vis-cod-shell').waitFor({ timeout: 5000 });

        // Mandar corrigir neste chat: abre diretamente a sessão original s-login e pré-preenche o compositor
        await page.locator('.arq-vis[data-arq-caminho="src/app.js"] [data-acao="ver-diff-corrigir"]').click();
        const compChat = page.locator('#conversa:not([hidden]) textarea.comp-texto');
        await compChat.waitFor({ timeout: 6000 });
        const valChat = await compChat.inputValue();
        assertOk(valChat.includes('@src/app.js') && valChat.includes('f001ba2') && valChat.includes('Claude') && valChat.includes('Contexto anterior:'), `1440/${tema} Mandar corrigir abriu o chat e pré-preencheu contexto (${valChat})`);
        if (tema === 'escuro') {
          await page.screenshot({ path: join(SAIDA, `desktop-1440-${tema}-versoes-corrigir-chat.png`) });
        }

        // Voltar a docs/auditoria-exemplo.md COM #conversa aberto ao lado (painel estreito):
        // Sumário deve empilhar acima do texto via @container arq-principal, com 0 overflow
        await abrirArquivoViaArvore(page, 'docs', 'docs/auditoria-exemplo.md', false);
        await page.locator('.arq-vis[data-arq-caminho="docs/auditoria-exemplo.md"] .vis-toc').waitFor({ timeout: 6000 });
        const estreitoStats = await page.evaluate(() => {
          const vis = document.querySelector('.arq-vis[data-arq-caminho="docs/auditoria-exemplo.md"]');
          const princ = vis.querySelector('.arq-principal');
          const toc = vis.querySelector('.vis-toc');
          const corpo = vis.querySelector('.vis-md-corpo');
          const rt = toc.getBoundingClientRect();
          const rc = corpo.getBoundingClientRect();
          return {
            princLarg: Math.round(princ.clientWidth),
            princOverflow: princ.scrollWidth > princ.clientWidth + 1,
            tocOverflow: toc.scrollWidth > toc.clientWidth + 1,
            tocAcima: rt.bottom <= rc.top + 8,
          };
        });
        assertOk(!estreitoStats.princOverflow && !estreitoStats.tocOverflow, `1440/${tema} Markdown estreito com chat 0 overflow (${JSON.stringify(estreitoStats)})`);
        assertOk(estreitoStats.tocAcima, `1440/${tema} Sumário empilha acima do texto em painel estreito (${JSON.stringify(estreitoStats)})`);
        if (tema === 'claro') {
          await page.screenshot({ path: join(SAIDA, `desktop-1440-${tema}-md-estreito.png`) });
        }

        assertOk(obs.console.length === 0, `1440/${tema} 0 console errors (${JSON.stringify(obs.console)})`);
        assertOk(obs.csp.length === 0, `1440/${tema} 0 CSP violations (${JSON.stringify(obs.csp)})`);
      } finally {
        await ctx.close();
      }
    }

    // 2. Mobile 360px, 390px, 430px (claro e escuro): 0 overflow horizontal + alvos >= 40px
    for (const [larg, alt, tema] of [[360, 800, 'claro'], [390, 844, 'escuro'], [430, 932, 'claro']]) {
      const { ctx, page, obs } = await abrirContexto(larg, alt, tema);
      try {
        await page.goto('/vps/arquivo?caminho=docs%2Fprevia-hostil.html');
        await page.evaluate((t) => { document.documentElement.dataset.tema = t; }, tema);
        await page.locator('.arq-vis[data-arq-tipo="html"] [data-modo-vis="codigo"]').waitFor({ timeout: 10000 });
        await page.locator('.arq-vis[data-arq-tipo="html"] [data-modo-vis="codigo"]').click();
        await page.locator('.arq-vis[data-arq-tipo="html"] .vis-cod-shell').waitFor({ timeout: 8000 });
        await page.locator('.arq-vis[data-arq-tipo="html"] .syn-tag').first().waitFor({ timeout: 5000 });

        // Ativa quebra de linha no mobile
        await page.locator('.arq-vis[data-arq-tipo="html"] [data-acao="cod-quebra"]').click();
        const mobStats = await page.evaluate(() => {
          const vis = document.querySelector('.arq-vis[data-arq-tipo="html"]');
          const barra = vis.querySelector('.cod-barra');
          const botoes = [...barra.querySelectorAll('button')];
          const menorAlt = Math.min(...botoes.map((b) => Math.round(b.getBoundingClientRect().height)));
          const inp = barra.querySelector('.cod-busca-inp');
          const inpFs = inp ? parseFloat(getComputedStyle(inp).fontSize) : 16;
          return {
            overflow: document.documentElement.scrollWidth > window.innerWidth,
            tags: vis.querySelectorAll('.syn-tag').length,
            menorAlt,
            inpFs,
          };
        });
        assertOk(!mobStats.overflow, `${larg}px/${tema} 0 overflow horizontal`);
        assertOk(mobStats.tags >= 5, `${larg}px/${tema} tags HTML realçadas (${mobStats.tags})`);
        assertOk(mobStats.menorAlt >= 40, `${larg}px/${tema} alvos >= 40px (menor: ${mobStats.menorAlt}px)`);
        assertOk(mobStats.inpFs >= 16, `${larg}px/${tema} input busca >= 16px (${mobStats.inpFs}px)`);

        if (larg === 360 || larg === 390) {
          await page.screenshot({ path: join(SAIDA, `mobile-${larg}-${tema}-html.png`) });
        }

        // Versões/commits no mobile (src/app.js): diff imediatamente visível, 0 overflow e alvos >= 40px
        await page.goto('/vps/arquivo?caminho=src%2Fapp.js');
        await page.evaluate((t) => { document.documentElement.dataset.tema = t; }, tema);
        await page.locator('.arq-vis[data-arq-caminho="src/app.js"] [data-acao="arq-versoes"]').waitFor({ timeout: 10000 });
        await page.locator('.arq-vis[data-arq-caminho="src/app.js"] [data-acao="arq-versoes"]').click();
        await page.locator('.arq-vis[data-arq-caminho="src/app.js"] .arq-versoes .arq-ver-item').first().waitFor({ timeout: 8000 });
        await page.locator('.arq-vis[data-arq-caminho="src/app.js"] .arq-versoes .arq-ver-item').first().click();
        await page.locator('.arq-vis[data-arq-caminho="src/app.js"] .arq-versoes .arq-ver-detalhe .dif-tabela').waitFor({ timeout: 8000 });
        const mobVerStats = await page.evaluate(() => {
          const vis = document.querySelector('.arq-vis[data-arq-caminho="src/app.js"]');
          const aside = vis.querySelector('.arq-versoes');
          const det = aside.querySelector('.arq-ver-detalhe');
          const dif = det.querySelector('.dif-tabela');
          const bts = [...det.querySelectorAll('button'), ...aside.querySelectorAll('.arq-ver-item')];
          const menorAlt = Math.min(...bts.map((b) => Math.round(b.getBoundingClientRect().height)));
          const ra = aside.getBoundingClientRect();
          const rd = det.getBoundingClientRect();
          const rf = dif.getBoundingClientRect();
          return {
            overflow: document.documentElement.scrollWidth > window.innerWidth,
            visivelSemRolar: rd.top >= ra.top - 2 && rf.top >= 0 && rf.top < window.innerHeight - 60,
            menorAlt,
          };
        });
        assertOk(!mobVerStats.overflow, `${larg}px/${tema} Versões diff 0 overflow horizontal`);
        assertOk(mobVerStats.visivelSemRolar, `${larg}px/${tema} Versões diff visível sem rolar`);
        assertOk(mobVerStats.menorAlt >= 40, `${larg}px/${tema} Versões alvos >= 40px (menor: ${mobVerStats.menorAlt}px)`);
        if (larg === 390 || larg === 360) {
          await page.screenshot({ path: join(SAIDA, `mobile-${larg}-${tema}-versoes.png`) });
        }

        // Markdown relatório no mobile: Sumário contido, tabelas legíveis sem estourar página
        await page.goto('/vps/arquivo?caminho=docs%2Fauditoria-exemplo.md');
        await page.evaluate((t) => { document.documentElement.dataset.tema = t; }, tema);
        await page.locator('.arq-vis[data-arq-caminho="docs/auditoria-exemplo.md"] .vis-toc').waitFor({ timeout: 10000 });
        const mobMdStats = await page.evaluate(() => {
          const vis = document.querySelector('.arq-vis[data-arq-caminho="docs/auditoria-exemplo.md"]');
          const toc = vis.querySelector('.vis-toc');
          const btToc = toc.querySelector('[data-acao="toc-alternar"]');
          const tabs = [...vis.querySelectorAll('table.md-tabela')];
          const celId = tabs[1]?.querySelector('tbody tr:first-child td:first-child');
          const rg = celId ? document.createRange() : null;
          if (rg) rg.selectNodeContents(celId);
          return {
            overflow: document.documentElement.scrollWidth > window.innerWidth,
            tocOverflow: toc.scrollWidth > toc.clientWidth + 1,
            btAlt: btToc ? Math.round(btToc.getBoundingClientRect().height) : 0,
            idLinhas: rg ? rg.getClientRects().length : 99,
          };
        });
        assertOk(!mobMdStats.overflow, `${larg}px/${tema} Markdown relatório 0 overflow horizontal`);
        assertOk(!mobMdStats.tocOverflow, `${larg}px/${tema} Sumário 0 overflow horizontal`);
        assertOk(mobMdStats.btAlt >= 40, `${larg}px/${tema} botão Sumário >= 40px (${mobMdStats.btAlt}px)`);
        assertOk(mobMdStats.idLinhas === 1, `${larg}px/${tema} ID na tabela 6 cols em 1 linha (${mobMdStats.idLinhas})`);
        if (larg === 390 || larg === 360) {
          await page.screenshot({ path: join(SAIDA, `mobile-${larg}-${tema}-md-auditoria.png`) });
        }

        assertOk(obs.console.length === 0, `${larg}px/${tema} 0 console errors (${JSON.stringify(obs.console)})`);
        assertOk(obs.csp.length === 0, `${larg}px/${tema} 0 CSP violations (${JSON.stringify(obs.csp)})`);
      } finally {
        await ctx.close();
      }
    }
  } finally {
    await nav.close();
    await sim.fechar();
  }

  writeFileSync(join(SAIDA, 'relatorio.json'), JSON.stringify(relatorio, null, 2));
  console.log(`PASS realce-codigo-playwright: ${relatorio.checagens.length} checagens ok → ${SAIDA}`);
}

main().catch((e) => {
  console.error('FAIL realce-codigo-playwright:', e);
  process.exit(1);
});
