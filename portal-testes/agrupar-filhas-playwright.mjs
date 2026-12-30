#!/usr/bin/env node
// Prova real em Chromium (Playwright) para agrupamento de conversas filhas/ligadas:
// - Mesmo card em "Trabalhando agora" (Caixa + Rail) e ocultação de filhas como cards avulsos (Pedidos, Quadro, Painel Lateral)
// - Sub-abas (Principal + filhas) dentro da mesma sessão (#conversa) sem fechar/reabrir a raiz
// - Desktop (1440×900) e Mobile (360×800, 390×844, 430×932) em temas claro e escuro:
//   overflow-x === 0, 0 atributo style inline, 0 violações CSP, 0 erros JS, toque >= 40 px no mobile.
//
// Uso: NODE_PATH=<dir_playwright> node portal-testes/agrupar-filhas-playwright.mjs [--saida <dir>]

import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { criarServidorN3a } from './n3a-servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const SAIDA = argDe('--saida') || join(process.cwd(), 'tmp-pw-agrupar');
mkdirSync(SAIDA, { recursive: true });

async function carregarPlaywright() {
  try {
    const m = await import('playwright');
    if (m.chromium) return m;
  } catch { /* fallback */ }
  return createRequire(import.meta.url)('playwright');
}

let falhas = 0;
let total = 0;
function conferir(ok, msg) {
  total++;
  if (!ok) falhas++;
  process.stdout.write(`${ok ? 'ok  ' : 'FALHA'} ${msg}\n`);
}

const sim = criarServidorN3a();
const alvo = await sim.escutar(0, '127.0.0.1');
const senha = sim.credenciais.senha;

const rCen = await fetch(`${alvo}/_sim/cenario`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ nome: 'multi_agente' }),
});
conferir(rCen.ok, 'cenário multi_agente semeado no simulado');

// Coloca algumas mensagens de exemplo na raiz e nas filhas para provar troca de conteúdo real nas sub-abas
for (const [sid, msg] of [
  ['s-eq-mae', 'Coordenação principal: delegando interface e revisão de segurança.'],
  ['s-eq-front', 'Filha Frontend: ajustando avatares e cartões da Caixa.'],
  ['s-eq-rev', 'Filha Revisor: aguardando aprovação para finalizar a revisão S-23.'],
]) {
  await fetch(`${alvo}/_sim/evento`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sessao: sid, nome: 'mensagem.pedaco', dados: { de: 'agente', mensagem: `m-${sid}`, texto: msg } }),
  });
}

const { chromium } = await carregarPlaywright();
const navegador = await chromium.launch();

async function abrirCtx(largura, altura, tema) {
  const movel = largura <= 430;
  const ctx = await navegador.newContext({
    baseURL: alvo,
    viewport: { width: largura, height: altura },
    colorScheme: tema === 'escuro' ? 'dark' : 'light',
    hasTouch: movel,
    isMobile: movel,
  });
  const page = await ctx.newPage();
  const csp = [];
  const erros = [];
  await page.exposeFunction('__cspAg', (v) => csp.push(v));
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      try { window.__cspAg({ diretiva: e.violatedDirective, bloqueado: e.blockedURI }); } catch { /* */ }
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
  await form.locator('input[name="senha"]').fill(senha);
  await form.locator('button[type="submit"]').click();
  await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
  await page.evaluate((t) => document.documentElement.setAttribute('data-tema', t), tema);
  await page.locator('#vista-caixa .agora-cartao').first().waitFor({ timeout: 15000 });
}

async function checarHigiene(page, rotulo, { movel = false, checarToqueSubabas = false } = {}) {
  const m = await page.evaluate(({ checarToque }) => {
    const ov = Math.max(0, document.documentElement.scrollWidth - window.innerWidth);
    const estilosEls = [...document.querySelectorAll('[style]')]
      .filter((el) => (el.getAttribute('style') || '').trim().length > 0 || el.closest('#conversa'))
      .map((el) => `${el.tagName}.${el.className}=${el.getAttribute('style')}`);
    const estilos = estilosEls.length;
    let menorAba = null;
    if (checarToque) {
      const abas = [...document.querySelectorAll('.n3a-filhas-barra:not([hidden]) button.n3a-filha-aba')];
      for (const b of abas) {
        const h = Math.round(b.getBoundingClientRect().height);
        if (menorAba === null || h < menorAba) menorAba = h;
      }
    }
    return { ov, estilos, estilosEls, menorAba };
  }, { checarToque: checarToqueSubabas });
  conferir(m.ov === 0, `${rotulo}: overflow-x === 0 (obtido=${m.ov})`);
  conferir(m.estilos === 0, `${rotulo}: 0 atributos style inline (obtido=${m.estilos}${m.estilos ? ': ' + m.estilosEls.join(', ') : ''})`);
  if (movel && checarToqueSubabas && m.menorAba !== null) {
    conferir(m.menorAba >= 40, `${rotulo}: alvo de toque das sub-abas >= 40 px (obtido=${m.menorAba}px)`);
  }
}

try {
  // 1) Desktop 1440×900 (claro e escuro)
  for (const tema of ['claro', 'escuro']) {
    const { ctx, page, csp, erros } = await abrirCtx(1440, 900, tema);
    await entrar(page, tema);

    // Caixa: apenas 1 card consolidado para s-eq-mae em Trabalhando agora (em vez de 4!)
    const agoraIds = await page.evaluate(() => [...document.querySelectorAll('#vista-caixa .agora-cartao')].map((e) => e.getAttribute('data-sessao')));
    conferir(agoraIds.includes('s-eq-mae'), `desktop ${tema}: s-eq-mae aparece em Trabalhando agora (${agoraIds.join(',')})`);
    conferir(!agoraIds.includes('s-eq-front') && !agoraIds.includes('s-eq-sub2') && !agoraIds.includes('s-eq-rev'), `desktop ${tema}: filhas NÃO duplicam como cards separados em Trabalhando agora (${agoraIds.join(',')})`);

    // Rail: idem, s-eq-mae consolidada sem filhas soltas
    const railIds = await page.evaluate(() => [...document.querySelectorAll('#rail-vivo-lista [data-vivo-sessao]')].map((e) => e.getAttribute('data-vivo-sessao')));
    conferir(railIds.includes('s-eq-mae') && !railIds.includes('s-eq-front') && !railIds.includes('s-eq-rev'), `desktop ${tema}: rail Trabalhando agora consolida por raiz (${railIds.join(',')})`);

    // Lista de Pedidos: filhas não aparecem como cards avulsos
    const pedidosIds = await page.evaluate(() => [...document.querySelectorAll('#vista-caixa .pedido[data-sessao]')].map((e) => e.getAttribute('data-sessao')));
    conferir(pedidosIds.includes('s-eq-mae') && !pedidosIds.includes('s-eq-front') && !pedidosIds.includes('s-eq-rev'), `desktop ${tema}: Pedidos oculta filhas como cards avulsos (${pedidosIds.join(',')})`);

    await checarHigiene(page, `desktop ${tema} caixa`);
    if (tema === 'claro') await page.screenshot({ path: join(SAIDA, 'desktop-claro-caixa.png'), fullPage: false });

    // Clica no avatar da filha s-eq-front no card consolidado -> abre raiz s-eq-mae já na sub-aba s-eq-front!
    await page.locator('#vista-caixa .agora-cartao[data-sessao="s-eq-mae"] button[data-abrir-sessao="s-eq-front"]').click();
    await page.locator('#conversa:not([hidden]) .n3a-filhas-barra:not([hidden])').waitFor({ timeout: 10000 });
    await page.locator('#conversa .n3a-filha-palco:not([hidden])').waitFor({ timeout: 10000 });

    const estadoSub = await page.evaluate(() => {
      const raizAttr = document.querySelector('#conversa')?.getAttribute('data-subaba-filha');
      const abas = [...document.querySelectorAll('#conversa .n3a-filhas-barra button.n3a-filha-aba')].map((b) => ({
        id: b.getAttribute('data-filha-aba'),
        sel: b.getAttribute('aria-selected'),
        txt: b.textContent.trim(),
      }));
      const corpoTxt = document.querySelector('#conversa .n3a-filha-corpo')?.textContent || '';
      return { raizAttr, abas, corpoTxt };
    });
    conferir(estadoSub.raizAttr === 's-eq-front', `desktop ${tema}: clique no avatar da filha abriu sub-aba s-eq-front na mesma sessão (${estadoSub.raizAttr})`);
    conferir(estadoSub.abas.length >= 4 && estadoSub.abas[0].id === 'principal', `desktop ${tema}: barra mostra Principal + filhas (${estadoSub.abas.length} abas)`);
    conferir(estadoSub.abas.some((a) => a.id === 's-eq-front' && a.sel === 'true'), `desktop ${tema}: aba s-eq-front selecionada`);
    conferir(estadoSub.corpoTxt.includes('Filha Frontend'), `desktop ${tema}: conteúdo da filha s-eq-front visível na mesma sessão`);

    // Confirma que mesmo DEPOIS de n3a-lembrete.js carregar, a lista da Caixa continua escondendo filhas como cards avulsos!
    const pedidosDepois = await page.evaluate(() => [...document.querySelectorAll('#vista-caixa .pedido[data-sessao]')].map((e) => e.getAttribute('data-sessao')));
    conferir(pedidosDepois.includes('s-eq-mae') && !pedidosDepois.includes('s-eq-front') && !pedidosDepois.includes('s-eq-rev'), `desktop ${tema}: Pedidos segue ocultando filhas após carga lazy (${pedidosDepois.join(',')})`);

    await checarHigiene(page, `desktop ${tema} sub-aba filha`);
    await page.screenshot({ path: join(SAIDA, `desktop-${tema}-subaba-filha.png`), fullPage: false });

    // Troca para a sub-aba do Revisor (s-eq-rev) dentro da mesma sessão
    await page.locator('#conversa .n3a-filhas-barra button[data-filha-aba="s-eq-rev"]').click();
    await page.locator('#conversa .n3a-filha-corpo').getByText('Filha Revisor').waitFor({ timeout: 10000 });
    const revAttr = await page.locator('#conversa').getAttribute('data-subaba-filha');
    conferir(revAttr === 's-eq-rev', `desktop ${tema}: trocou para sub-aba s-eq-rev sem sair da sessão`);

    // Volta para Principal dentro da mesma sessão
    await page.locator('#conversa .n3a-filhas-barra button[data-filha-aba="principal"]').click();
    await page.locator('#conversa .linha-tempo').getByText('Coordenação principal').waitFor({ timeout: 10000 });
    const voltou = await page.evaluate(() => ({
      attr: document.querySelector('#conversa')?.getAttribute('data-subaba-filha'),
      palcoOculto: document.querySelector('#conversa .n3a-filha-palco')?.hidden,
      princSel: document.querySelector('#conversa button[data-filha-aba="principal"]')?.getAttribute('aria-selected'),
    }));
    conferir(voltou.attr === null && voltou.palcoOculto === true && voltou.princSel === 'true', `desktop ${tema}: voltou para Principal preservando barra de sub-abas`);
    if (tema === 'claro') await page.screenshot({ path: join(SAIDA, 'desktop-claro-principal.png'), fullPage: false });

    conferir(csp.length === 0, `desktop ${tema}: 0 violações CSP (${JSON.stringify(csp)})`);
    conferir(erros.length === 0, `desktop ${tema}: 0 erros JS (${JSON.stringify(erros)})`);
    await ctx.close();
  }

  // 2) Mobile 360×800, 390×844 e 430×932 (claro e escuro)
  for (const [w, h, tema] of [
    [360, 800, 'claro'],
    [390, 844, 'escuro'],
    [430, 932, 'claro'],
  ]) {
    const { ctx, page, csp, erros } = await abrirCtx(w, h, tema);
    await entrar(page, tema);
    const rot = `mobile ${w}x${h} ${tema}`;

    const agoraIds = await page.evaluate(() => [...document.querySelectorAll('#vista-caixa .agora-cartao')].map((e) => e.getAttribute('data-sessao')));
    conferir(agoraIds.includes('s-eq-mae') && !agoraIds.includes('s-eq-front'), `${rot}: card consolidado em Trabalhando agora`);
    await checarHigiene(page, `${rot} caixa`, { movel: true });
    if (w === 360) await page.screenshot({ path: join(SAIDA, 'mobile-360-claro-caixa.png'), fullPage: false });

    // Abre a conversa consolidada no mobile e navega entre Principal e filha
    await page.locator('#vista-caixa .agora-cartao[data-sessao="s-eq-mae"] button.agora-corpo-bt').click();
    await page.locator('#conversa:not([hidden]) .n3a-filhas-barra:not([hidden])').waitFor({ timeout: 10000 });
    await checarHigiene(page, `${rot} sessão Principal`, { movel: true, checarToqueSubabas: true });

    await page.locator('#conversa .n3a-filhas-barra button[data-filha-aba="s-eq-front"]').click();
    await page.locator('#conversa .n3a-filha-palco:not([hidden])').waitFor({ timeout: 10000 });
    await page.locator('#conversa .n3a-filha-corpo').getByText('Filha Frontend').waitFor({ timeout: 10000 });
    await checarHigiene(page, `${rot} sub-aba filha`, { movel: true, checarToqueSubabas: true });
    await page.screenshot({ path: join(SAIDA, `mobile-${w}-${tema}-subaba.png`), fullPage: false });

    conferir(csp.length === 0, `${rot}: 0 violações CSP`);
    conferir(erros.length === 0, `${rot}: 0 erros JS`);
    await ctx.close();
  }
} finally {
  await navegador.close();
  await sim.fechar();
}

process.stdout.write(`\nResumo Playwright: ${total - falhas}/${total} passaram, ${falhas} falhas (prints em ${SAIDA})\n`);
process.exit(falhas === 0 ? 0 : 1);
