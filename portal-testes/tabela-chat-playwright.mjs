#!/usr/bin/env node
// E2E no Chromium (#105381): tabela na resposta do agente vira tabela e cola certo.
// 1. A resposta com tabela GFM (alinhamento, negrito, código, `\|`, caminho numa célula), mandada
//    em pedaços como no ao vivo, vira <table> com a barra "tabela · Copiar"; nada de `|---|` na tela.
// 2. Botão Copiar: text/plain em colunas por tabulação e text/html com <table> (cola em células na
//    planilha e como tabela no documento), com o caminho inteiro e sem o rótulo da barra.
// 3. Ctrl+C de um trecho com tabela e caminho encurtado: uma linha por bloco (antes grudava tudo
//    numa linha só), células por tabulação, caminho inteiro e text/html com a tabela.
// 4. Matriz 1440 claro/escuro e 360/430 no celular: 0 overflow horizontal da página (a tabela larga
//    rola dentro da própria caixa), 0 violação de CSP, 0 atributo style, 0 erro de página.
// Uso: PLAYWRIGHT_CHROME_PATH=/usr/bin/google-chrome node portal-testes/tabela-chat-playwright.mjs [--saida <dir>]

import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { criarServidorN3a } from './n3a-servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const SAIDA = argDe('--saida') || '/tmp/corppane-tabela-chat-prints';
mkdirSync(SAIDA, { recursive: true });

async function carregarPlaywright() {
  for (const nome of [process.env.PLAYWRIGHT_MODULE, 'playwright'].filter(Boolean)) {
    try {
      const m = await import(nome);
      if (m.chromium) return m;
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

let falhas = 0;
function conferir(ok, msg) {
  if (!ok) falhas++;
  process.stdout.write(`${ok ? 'ok  ' : 'FALHA'} ${msg}\n`);
}

const CAMINHO = 'projetos/orquestrador-nucleo/crates/servico/web/ativos/js/formatar.js';
// Em pedaços, como o motor manda: a tabela aparece linha a linha.
const PEDACOS = [
  'Segue o resumo:\n\n| Loja | Preço | Situação |\n',
  '|:---|---:|:---:|\n| Amazon | R$ 1.299,90 | **ok** |\n| KaBuM | R$ 1.349,00 | `fora` |\n',
  `| Magalu | R$ 1.310,00 | ok \\| revisar |\n| Arquivo | \`${CAMINHO}\` | |\n\n`,
  `Fonte: \`${CAMINHO}\`\n\n`,
  '| Coluna larga A | Coluna larga B | Coluna larga C | Coluna larga D | Coluna larga E | Coluna larga F |\n',
  '|---|---|---|---|---|---|\n| texto comprido que não cabe | texto comprido que não cabe | texto comprido que não cabe | texto comprido que não cabe | texto comprido que não cabe | fim |\n',
];
const TSV_ESPERADO = [
  'Loja\tPreço\tSituação',
  'Amazon\tR$ 1.299,90\tok',
  'KaBuM\tR$ 1.349,00\tfora',
  'Magalu\tR$ 1.310,00\tok | revisar',
  `Arquivo\t${CAMINHO}\t`,
].join('\n');

const { chromium } = await carregarPlaywright();
const sim = criarServidorN3a();
const alvo = await sim.escutar(0, '127.0.0.1');
const lanc = { headless: true };
if (process.env.PLAYWRIGHT_CHROME_PATH) lanc.executablePath = process.env.PLAYWRIGHT_CHROME_PATH;
const navegador = await chromium.launch(lanc);

async function novoContexto(largura, tema) {
  const movel = largura <= 430;
  const ctx = await navegador.newContext({
    baseURL: alvo,
    viewport: { width: largura, height: movel ? 820 : 900 },
    colorScheme: tema === 'escuro' ? 'dark' : 'light',
    hasTouch: movel,
    isMobile: movel,
    locale: 'pt-BR',
  });
  await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: alvo });
  const page = await ctx.newPage();
  const csp = [];
  const erros = [];
  await page.exposeFunction('__cspTab', (v) => csp.push(v));
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      try { window.__cspTab(`${e.violatedDirective} ${e.blockedURI}`); } catch { /* */ }
    }, true);
  });
  page.on('pageerror', (e) => erros.push(String(e && e.message)));
  return { ctx, page, csp, erros };
}

async function entrar(page, tema) {
  await page.goto('/');
  const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
  await form.waitFor({ timeout: 15000 });
  await form.locator('input[name="pessoa"]').fill('ana');
  await form.locator('input[name="senha"]').fill(sim.credenciais.senha);
  await form.locator('button[type="submit"]').click();
  await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
  await page.evaluate((t) => { document.documentElement.dataset.tema = t; }, tema);
  const j = await (await page.request.get('/api/v1/sessoes')).json();
  const s = (j.sessoes || j.itens || []).filter((x) => x.estado !== 'fechada')[0];
  if (!s) throw new Error('nenhuma sessão aberta no simulado');
  await page.goto(`/sessoes/${encodeURIComponent(s.sessao)}`);
  await page.locator('.compositor .comp-texto:visible').first().waitFor({ timeout: 15000 });
  return s.sessao;
}

const evento = (sessao, nome, dados) => fetch(`${alvo}/_sim/evento`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ sessao, nome, dados }),
});

async function lerAreaDeTransferencia(page) {
  return page.evaluate(async () => {
    const out = {};
    for (const it of await navigator.clipboard.read()) {
      for (const t of it.types) out[t] = await (await it.getType(t)).text();
    }
    return out;
  });
}

async function responderComTabelas(page, sessao, turno) {
  await evento(sessao, 'turno.inicio', { turno, origem: 'pessoa', pedido: { texto: 'me passa uma tabela' } });
  for (const p of PEDACOS) {
    await evento(sessao, 'mensagem.pedaco', { de: 'agente', texto: p, mensagem: `m${turno}` });
    await page.waitForTimeout(60);
  }
  await evento(sessao, 'turno.fim', { turno, motivo: 'fim' });
  const prosa = page.locator('#conversa:not([hidden]) .prosa').filter({ hasText: 'Segue o resumo' }).last();
  await prosa.waitFor({ timeout: 10000 });
  await prosa.locator('.md-tabela-chat').nth(1).waitFor({ timeout: 10000 });
  await prosa.locator('code.n3a-cam-curto').first().waitFor({ timeout: 10000 });
  return prosa;
}

async function medirLayout(page, rotulo, movel) {
  const m = await page.evaluate(() => {
    const wraps = [...document.querySelectorAll('#conversa .md-tabela-chat')];
    const prosa = wraps[0] && wraps[0].closest('.prosa');
    const larg = prosa ? prosa.getBoundingClientRect().right + 1 : 0;
    return {
      transborda: document.documentElement.scrollWidth > window.innerWidth + 1,
      comStyle: document.querySelectorAll('[style]').length,
      caixasDentro: wraps.every((w) => w.getBoundingClientRect().right <= larg),
      largaRola: wraps.length > 1 && (() => { const w = wraps[1].querySelector('.md-tabela-wrap'); return w.scrollWidth > w.clientWidth; })(),
      btAltura: wraps[0] ? wraps[0].querySelector('[data-acao="tabela-copiar"]').getBoundingClientRect().height : 0,
    };
  });
  conferir(!m.transborda, `${rotulo}: 0 overflow horizontal da página`);
  conferir(m.comStyle === 0, `${rotulo}: 0 atributo style (CSP C-8)`);
  conferir(m.caixasDentro, `${rotulo}: a caixa da tabela fica dentro da prosa`);
  if (movel) {
    conferir(m.largaRola, `${rotulo}: a tabela larga rola dentro da própria caixa`);
    conferir(m.btAltura >= 39.5, `${rotulo}: botão Copiar com alvo de toque >= 40 px (${Math.round(m.btAltura)})`);
  }
}

let turno = 900;
try {
  for (const [largura, tema] of [[1440, 'claro'], [1440, 'escuro'], [360, 'claro'], [430, 'escuro']]) {
    const movel = largura <= 430;
    const rot = `${movel ? 'mobile' : 'desktop'}-${largura}-${tema}`;
    const { ctx, page, csp, erros } = await novoContexto(largura, tema);
    try {
      const sessao = await entrar(page, tema);
      const prosa = await responderComTabelas(page, sessao, ++turno);

      const est = await prosa.evaluate((el) => {
        const tabs = [...el.querySelectorAll('.md-tabela-chat table.md-tabela')];
        const t = tabs[0];
        return {
          tabelas: tabs.length,
          cab: [...t.querySelectorAll('thead th')].map((x) => x.textContent),
          alins: [...t.querySelectorAll('thead th')].map((x) => x.getAttribute('data-alin') || 'esq'),
          linhas: t.querySelectorAll('tbody tr').length,
          celula: t.querySelectorAll('tbody tr')[2].children[2].textContent,
          forte: !!t.querySelector('tbody td strong'),
          codigo: !!t.querySelector('tbody td code'),
          caminhoNaCelula: !!t.querySelector('tbody td code.n3a-cam-curto[data-caminho-completo]'),
          rotulo: el.querySelector('.md-tabela-cab span').textContent,
          cru: /\|\s*:?-{3}/.test(el.textContent),
          paragrafos: [...el.children].map((x) => x.tagName + (x.classList.contains('md-tabela-chat') ? '.tabela' : '')),
        };
      });
      conferir(est.tabelas === 2, `${rot}: 2 tabelas montadas (achou ${est.tabelas})`);
      conferir(est.cab.join('|') === 'Loja|Preço|Situação', `${rot}: cabeçalho (${est.cab.join('|')})`);
      conferir(est.alins.join(',') === 'esq,dir,centro', `${rot}: alinhamentos da linha separadora (${est.alins.join(',')})`);
      conferir(est.linhas === 4, `${rot}: 4 linhas de dados (achou ${est.linhas})`);
      conferir(est.celula === 'ok | revisar', `${rot}: \\| vira barra dentro da célula (${est.celula})`);
      conferir(est.forte && est.codigo, `${rot}: negrito e código continuam nas células`);
      conferir(est.caminhoNaCelula, `${rot}: caminho na célula também é encurtado`);
      conferir(est.rotulo === 'tabela · 4 linhas', `${rot}: barra "tabela · 4 linhas" (${est.rotulo})`);
      conferir(!est.cru, `${rot}: nada de linha "|---|" crua na tela`);
      conferir(est.paragrafos.join(' ') === 'P DIV.tabela P DIV.tabela', `${rot}: ordem dos blocos (${est.paragrafos.join(' ')})`);

      // Botão Copiar
      const btCopiar = prosa.locator('[data-acao="tabela-copiar"]').first();
      await btCopiar.click();
      await btCopiar.filter({ hasNotText: /^Copiar$/ }).waitFor({ timeout: 5000 });
      conferir(await btCopiar.textContent() === 'Copiado', `${rot}: botão avisa "Copiado"`);
      const cb = await lerAreaDeTransferencia(page);
      conferir(cb['text/plain'] === TSV_ESPERADO, `${rot}: Copiar põe colunas por tabulação (${JSON.stringify(cb['text/plain'])})`);
      const html = cb['text/html'] || '';
      conferir(/<table>[\s\S]*<th>Loja<\/th>[\s\S]*<td align="right">R\$ 1\.299,90<\/td>[\s\S]*<\/table>/.test(html), `${rot}: Copiar põe text/html com <table>`);
      conferir(html.includes(`<code>${CAMINHO}</code>`) && !/class=|style=|Copiar|tabela ·/.test(html), `${rot}: HTML com caminho inteiro, sem classe, estilo nem rótulo da barra`);

      if (!movel) {
        // Ctrl+C do trecho inteiro (parágrafo + tabela + caminho encurtado)
        await prosa.evaluate((el) => {
          const r = document.createRange();
          r.selectNodeContents(el);
          const s = window.getSelection();
          s.removeAllRanges();
          s.addRange(r);
        });
        await page.keyboard.press('Control+C');
        await page.waitForTimeout(200);
        const sel = await lerAreaDeTransferencia(page);
        const txt = sel['text/plain'] || '';
        conferir(txt.startsWith(`Segue o resumo:\n\n${TSV_ESPERADO}\n\nFonte: ${CAMINHO}\n\nColuna larga A\t`), `${rot}: Ctrl+C mantém as quebras de linha e as tabulações (${JSON.stringify(txt.slice(0, 160))}…)`);
        conferir(!txt.includes('Copiar') && !txt.includes('tabela ·'), `${rot}: Ctrl+C sem o rótulo da barra`);
        conferir(/<p>Segue o resumo:<\/p>[\s\S]*<table>[\s\S]*<\/table>[\s\S]*<code>/.test(sel['text/html'] || ''), `${rot}: Ctrl+C põe text/html com a tabela`);

        // Ctrl+C de só duas células de uma linha
        await prosa.evaluate((el) => {
          const tr = el.querySelectorAll('.md-tabela tbody tr')[0];
          const r = document.createRange();
          r.setStart(tr.children[0].firstChild, 0);
          r.setEnd(tr.children[1].firstChild, tr.children[1].firstChild.length);
          const s = window.getSelection();
          s.removeAllRanges();
          s.addRange(r);
        });
        await page.keyboard.press('Control+C');
        await page.waitForTimeout(200);
        const duas = await lerAreaDeTransferencia(page);
        conferir(duas['text/plain'] === 'Amazon\tR$ 1.299,90', `${rot}: Ctrl+C de duas células (${JSON.stringify(duas['text/plain'])})`);
        // o Chrome devolve o HTML lido da área de transferência já com o <tbody> que o parser põe
        conferir(/^(?:<meta[^>]*>)?<table>(?:<tbody>)?<tr><td>Amazon<\/td><td align="right">R\$ 1\.299,90<\/td><\/tr>(?:<\/tbody>)?<\/table>$/.test(duas['text/html'] || ''), `${rot}: HTML das duas células dentro de <table> (${duas['text/html']})`);
        await page.evaluate(() => window.getSelection().removeAllRanges());
      }

      await medirLayout(page, rot, movel);
      await prosa.scrollIntoViewIfNeeded();
      await page.screenshot({ path: join(SAIDA, `${rot}.png`) });
      await prosa.screenshot({ path: join(SAIDA, `${rot}-prosa.png`) });
      conferir(csp.length === 0, `${rot}: 0 violações CSP (${csp.join('; ')})`);
      conferir(erros.length === 0, `${rot}: 0 erros de página (${erros.join('; ')})`);
    } finally {
      await ctx.close();
    }
  }
} finally {
  await navegador.close();
  await sim.fechar();
}

process.stdout.write(`\nResumo: ${falhas === 0 ? 'TUDO OK' : `${falhas} FALHA(S)`} · prints em ${SAIDA}\n`);
process.exit(falhas === 0 ? 0 : 1);
