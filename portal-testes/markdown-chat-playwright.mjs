#!/usr/bin/env node
// E2E no Chromium (#105544): markdown completo na resposta do agente, sem 1 byte na Faixa 1.
// 1. Uma resposta mandada em pedaços, como no ao vivo, com títulos, negrito com código, itálico,
//    riscado, alerta e citação, linha, lista numerada com código dentro (a contagem não recomeça),
//    sublista, tarefas, tabela dentro de item, link, chip de arquivo e `![](imagem da área)`: cada um
//    vira o elemento certo e nada de marcação crua fica na tela.
// 2. Ao vivo: o código ainda aberto dentro do item vem marcado e o realce espera; no fim, realça.
// 3. Matriz 1440 claro/escuro e 360/430 no celular: 0 overflow horizontal da página, 0 violação de
//    CSP, 0 atributo style, 0 erro de página; prints da prosa em cada um.
// Uso: PLAYWRIGHT_CHROME_PATH=/usr/bin/google-chrome node portal-testes/markdown-chat-playwright.mjs [--saida <dir>]

import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { criarServidorN3a } from './n3a-servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const SAIDA = argDe('--saida') || '/tmp/corppane-markdown-chat-prints';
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

// Em pedaços, como o motor manda (o 3º para no meio do código dentro do item 1).
const PEDACOS = [
  '## Resumo da entrega\n\nCorrigi o **parser de `markdown`** do chat: agora *itálico*, ~~riscado~~ e ***os dois*** aparecem.\n\n',
  '> [!WARNING]\n> A tabela abaixo é **exemplo**.\n\n> Citação comum com `código` e lista:\n> - um\n> - dois\n\n---\n\n### Passos\n\n',
  '1. Rode os testes:\n   ```bash\n   npm test -- --grep markdown\n',
  '   ```\n2. Confira a tela\n   - no desktop\n   - no celular\n     - claro e escuro\n3. Suba\n\n',
  '- [x] parser\n- [ ] subir\n\n- Lojas:\n\n  | Loja | Preço |\n  |:--|--:|\n  | Amazon | R$ 10,00 |\n  | KaBuM | R$ 12,50 |\n\n',
  'Fonte: [site](https://exemplo.com/a_(b)) e [guia](docs/guia.md#L3).\n\n![](saida/grafico.png)\n',
];
const CRUS = ['**', '```', '[!WARNING]', '~~', '- [x]', '|--', '![](', '## ', '> '];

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
  const page = await ctx.newPage();
  const csp = [];
  const erros = [];
  const imagens = [];
  await page.exposeFunction('__cspMd', (v) => csp.push(v));
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      try { window.__cspMd(`${e.violatedDirective} ${e.blockedURI}`); } catch { /* */ }
    }, true);
  });
  page.on('pageerror', (e) => erros.push(String(e && e.message)));
  // a imagem da área: o simulado não tem arquivo, então a rota do leitor devolve um PNG
  await page.route((u) => /^\/api\/v1\/areas\/[^/]+\/arquivos\/conteudo$/.test(u.pathname), async (rota) => {
    imagens.push(rota.request().url());
    await rota.fulfill({ status: 200, contentType: 'image/png', body: PNG });
  });
  return { ctx, page, csp, erros, imagens };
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

let PNG = null;

async function responder(page, sessao, turno, rot) {
  await evento(sessao, 'turno.inicio', { turno, origem: 'pessoa', pedido: { texto: 'mostra o markdown' } });
  const prosa = page.locator('#conversa:not([hidden]) .prosa').filter({ hasText: 'Resumo da entrega' }).last();
  for (let k = 0; k < PEDACOS.length; k++) {
    await evento(sessao, 'mensagem.pedaco', { de: 'agente', texto: PEDACOS[k], mensagem: `m${turno}` });
    if (k === 2) {
      // código aberto dentro do item 1: marcado, sem realce ainda, e a lista é uma só
      await prosa.locator('ol li .codigo-bloco').first().waitFor({ timeout: 10000 });
      const aberto = await prosa.evaluate((el) => {
        const b = el.querySelector('ol li .codigo-bloco');
        return { aberta: b.getAttribute('data-cerca-aberta'), realcado: b.getAttribute('data-realcado'), ativa: el.classList.contains('ativa') };
      });
      conferir(aberto.ativa && aberto.aberta === '1' && aberto.realcado === null, `${rot}: ao vivo, o código aberto dentro do item espera o fecho (${JSON.stringify(aberto)})`);
    }
    await page.waitForTimeout(60);
  }
  await evento(sessao, 'turno.fim', { turno, motivo: 'fim' });
  await prosa.waitFor({ timeout: 10000 });
  await prosa.locator('.n3a-img-chat img').waitFor({ timeout: 10000 });
  await prosa.locator('ol li .codigo-bloco[data-realcado="1"]').waitFor({ timeout: 10000 });
  return prosa;
}

let turno = 950;
try {
  for (const [largura, tema] of [[1440, 'claro'], [1440, 'escuro'], [360, 'claro'], [430, 'escuro']]) {
    const movel = largura <= 430;
    const rot = `${movel ? 'mobile' : 'desktop'}-${largura}-${tema}`;
    const { ctx, page, csp, erros, imagens } = await novoContexto(largura, tema);
    try {
      if (!PNG) {
        await page.setContent('<body style="margin:0;background:#e9d47b"><div style="width:240px;height:120px;background:linear-gradient(90deg,#0a7955,#f6d419)"></div></body>');
        PNG = await page.screenshot({ clip: { x: 0, y: 0, width: 240, height: 120 } });
      }
      const sessao = await entrar(page, tema);
      const prosa = await responder(page, sessao, ++turno, rot);

      const est = await prosa.evaluate((el) => {
        const filhos = [...el.children].map((x) => x.tagName.toLowerCase() + (x.className ? `.${x.className.split(' ')[0]}` : ''));
        const ol = el.querySelector(':scope > ol');
        const itensOl = ol ? [...ol.children] : [];
        const img = el.querySelector('.n3a-img-chat img');
        return {
          filhos,
          h2: el.querySelector('h2') && el.querySelector('h2').textContent,
          h3: el.querySelector('h3') && el.querySelector('h3').textContent,
          negritoCodigo: !!el.querySelector('p strong > code'),
          italico: [...el.querySelectorAll('p > em')].map((x) => x.textContent),
          riscado: el.querySelector('del') && el.querySelector('del').textContent,
          osDois: el.querySelector('em > strong') && el.querySelector('em > strong').textContent,
          alerta: el.querySelector('.md-alerta') && [el.querySelector('.md-alerta').getAttribute('data-alerta'), el.querySelector('.md-alerta-tit').textContent],
          citacaoLista: el.querySelectorAll('blockquote:not(.md-alerta) > ul > li').length,
          hr: el.querySelectorAll(':scope > hr').length,
          ols: el.querySelectorAll(':scope > ol').length,
          itensOl: itensOl.length,
          codigoNoItem: itensOl[0] ? (itensOl[0].querySelector('.codigo-bloco code') || {}).textContent : null,
          subSub: !!(itensOl[1] && itensOl[1].querySelector('ul > li > ul > li')),
          tarefas: [...el.querySelectorAll('li.md-tarefa > input[type="checkbox"]')].map((c) => c.checked && c.disabled),
          tabelaNoItem: [...el.querySelectorAll('li .md-tabela-chat tbody tr')].map((tr) => [...tr.children].map((c) => c.textContent)),
          alinPreco: (el.querySelector('li .md-tabela-chat th:nth-child(2)') || { getAttribute: () => null }).getAttribute('data-alin'),
          link: (() => { const a = el.querySelector('a[href="https://exemplo.com/a_(b)"]'); return a && [a.textContent, a.target, a.rel]; })(),
          chipGuia: !!el.querySelector('.n3a-arq-chip[data-caminho="docs/guia.md"]'),
          imagem: img ? [img.complete, img.naturalWidth, img.alt] : null,
          texto: el.textContent,
        };
      });
      conferir(est.h2 === 'Resumo da entrega' && est.h3 === 'Passos', `${rot}: títulos h2 e h3 (${est.h2} / ${est.h3})`);
      conferir(est.negritoCodigo, `${rot}: código dentro do negrito vira <code> (antes ficavam as crases)`);
      conferir(est.italico.join('|') === 'itálico|os dois' && est.riscado === 'riscado' && est.osDois === 'os dois', `${rot}: itálico, riscado e negrito+itálico (${est.italico} / ${est.riscado} / ${est.osDois})`);
      conferir(JSON.stringify(est.alerta) === '["atencao","Atenção"]', `${rot}: alerta [!WARNING] vira caixa "Atenção" (${JSON.stringify(est.alerta)})`);
      conferir(est.citacaoLista === 2, `${rot}: lista dentro da citação (${est.citacaoLista})`);
      conferir(est.hr === 1, `${rot}: linha horizontal (${est.hr})`);
      conferir(est.ols === 1 && est.itensOl === 3, `${rot}: uma lista numerada só, com 3 itens, mesmo com código no item 1 (${est.ols} ol, ${est.itensOl} itens)`);
      conferir(est.codigoNoItem === 'npm test -- --grep markdown', `${rot}: o código fica dentro do item 1 (${est.codigoNoItem})`);
      conferir(est.subSub, `${rot}: sublista de sublista no item 2`);
      conferir(JSON.stringify(est.tarefas) === '[true,false]', `${rot}: caixas de tarefa desabilitadas (${JSON.stringify(est.tarefas)})`);
      conferir(JSON.stringify(est.tabelaNoItem) === '[["Amazon","R$ 10,00"],["KaBuM","R$ 12,50"]]' && est.alinPreco === 'dir', `${rot}: tabela dentro do item, preço à direita (${JSON.stringify(est.tabelaNoItem)} ${est.alinPreco})`);
      conferir(JSON.stringify(est.link) === '["site","_blank","noopener noreferrer"]', `${rot}: link com parênteses abre fora (${JSON.stringify(est.link)})`);
      conferir(est.chipGuia, `${rot}: link de arquivo continua virando chip`);
      conferir(est.imagem && est.imagem[0] && est.imagem[1] === 240 && imagens.length >= 1, `${rot}: ![](saida/grafico.png) vira prévia carregada pela rota do leitor (${JSON.stringify(est.imagem)}, ${imagens.length} pedido)`);
      const crus = CRUS.filter((x) => est.texto.includes(x));
      conferir(crus.length === 0, `${rot}: nada de marcação crua na tela (${crus.join(' ')})`);
      conferir(est.filhos.join(' ') === 'h2 p blockquote.md-alerta blockquote hr h3 ol ul.md-tarefas p p', `${rot}: ordem dos blocos (${est.filhos.join(' ')})`);

      const m = await page.evaluate(() => {
        const prosas = [...document.querySelectorAll('#conversa .prosa')];
        const p = prosas[prosas.length - 1];
        const dir = p.getBoundingClientRect().right + 1;
        const textoDe = (li) => {
          const t = [...li.childNodes].find((n) => n.nodeType === 3 && n.textContent.trim());
          const rg = document.createRange();
          rg.selectNodeContents(t);
          return rg.getBoundingClientRect();
        };
        const tarefas = [...p.querySelectorAll('li.md-tarefa')];
        const comum = p.querySelector('ul.md-tarefas > li:not(.md-tarefa)');
        return {
          // no celular o input ganha 44px de altura mínima: a caixa descia o texto para a linha de baixo
          tarefas: tarefas.map((li) => {
            const c = li.querySelector(':scope > input').getBoundingClientRect();
            const t = textoDe(li);
            return c.height < 30 && Math.abs((c.top + c.bottom) / 2 - (t.top + t.bottom) / 2) < 8;
          }),
          // lista mista: o texto do item comum começa onde começa o da tarefa
          alinhada: !!comum && tarefas.length > 0 && Math.abs(textoDe(comum).left - textoDe(tarefas[0]).left) < 2,
          // no celular (e dentro do item) os botões do cabeçalho cobriam a linguagem
          cabCodigo: [...p.querySelectorAll('.codigo-bloco[data-realcado="1"] .codigo-cab')].map((cab) => {
            const e = cab.querySelector('.cod-barra-esq').getBoundingClientRect();
            const a = cab.querySelector('.cod-bloco-acoes').getBoundingClientRect();
            const sobre = !(e.right <= a.left || a.right <= e.left || e.bottom <= a.top || a.bottom <= e.top);
            return !sobre && a.right <= cab.getBoundingClientRect().right + 0.5;
          }),
          transborda: document.documentElement.scrollWidth > window.innerWidth + 1,
          comStyle: document.querySelectorAll('[style]').length,
          dentro: [...p.querySelectorAll('.md-tabela-chat, .codigo-bloco, .n3a-img-chat, blockquote, h2')].every((x) => x.getBoundingClientRect().right <= dir),
          h2Maior: parseFloat(getComputedStyle(p.querySelector('h2')).fontSize) > parseFloat(getComputedStyle(p.querySelector('p')).fontSize),
          citacaoBorda: getComputedStyle(p.querySelector('blockquote:not(.md-alerta)')).borderLeftWidth,
        };
      });
      conferir(!m.transborda, `${rot}: 0 overflow horizontal da página`);
      conferir(m.comStyle === 0, `${rot}: 0 atributo style (CSP C-8)`);
      conferir(m.dentro, `${rot}: tabela, código, imagem, citação e título ficam dentro da prosa`);
      conferir(m.h2Maior && m.citacaoBorda === '3px', `${rot}: CSS do markdown aplicado (h2 maior que o texto, citação com borda ${m.citacaoBorda})`);
      conferir(m.tarefas.length === 2 && m.tarefas.every(Boolean), `${rot}: caixa de tarefa na linha do texto, sem os 44px de toque (${JSON.stringify(m.tarefas)})`);
      conferir(m.alinhada, `${rot}: lista mista alinhada (item comum e tarefa começam no mesmo x)`);
      conferir(m.cabCodigo.length >= 1 && m.cabCodigo.every(Boolean), `${rot}: cabeçalho do código sem botão por cima da linguagem (${JSON.stringify(m.cabCodigo)})`);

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
