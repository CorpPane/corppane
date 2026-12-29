#!/usr/bin/env node
// Prova visual e responsiva da barra compacta da Caixa (#106398):
// - Celular (360 / 390 / 430 × 844, toque, claro/escuro):
//   * 2 linhas compactas (<= 85 px) no modo Lista (1 linha <= 44 px em Quadro/Enviados)
//   * Lista|Quadro|Enviados + botão Filtros na linha 1; sub-abas em 1 faixa rolável na linha 2
//   * Filtros (Quem + Buscar) abrem em 1 toque numa linha (font-size >= 16 px), badge ativo e reset
//   * 0 transbordo horizontal, 0 style=, 0 erro CSP/console
// - Desktop (1440 × 900, claro/escuro):
//   * Botão Filtros oculto; Lista|Quadro|Enviados + Quem + Buscar na linha 1; sub-abas na linha 2 (<= 78 px)
//
// Uso: node portal-testes/caixa-barra-compacta-playwright.mjs [--prints <pasta>]

import { mkdirSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { createRequire } from 'node:module';
import { criarServidorN3a } from './n3a-servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const PRINTS = argDe('--prints') ? resolve(argDe('--prints')) : '';
if (PRINTS) mkdirSync(PRINTS, { recursive: true });

async function carregarPlaywright() {
  for (const mod of ['playwright', process.env.PLAYWRIGHT_MODULE].filter(Boolean)) {
    try {
      const m = await import(mod);
      if (m.chromium) return m;
    } catch { /* tenta require */ }
    try {
      const m = createRequire(import.meta.url)(mod);
      if (m.chromium) return m;
    } catch { /* proximo */ }
  }
  throw new Error('Playwright não encontrado (defina PLAYWRIGHT_MODULE ou instale playwright).');
}

let falhas = 0;
function conferir(ok, msg) {
  if (!ok) falhas++;
  process.stdout.write(`${ok ? 'ok  ' : 'FALHA'} ${msg}\n`);
}

const sim = criarServidorN3a();
const alvo = await sim.escutar(0, '127.0.0.1');
const simPost = async (rota, corpo = {}) => (await fetch(`${alvo}/_sim/${rota}`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(corpo),
})).json();

await fetch(`${alvo}/_n3a/caixa-orq`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    eu: {
      modelo: 'jev',
      esforco: 'low',
      considerar_abertas: true,
      entrega_servidor: true,
      entrega_servidor_disponivel: true,
      permissao: 'bypassPermissions',
    },
    roteador: {
      ligado: true,
      opcoes: {
        modelos_roteador: [
          { valor: 'jev', nome: 'JEV, na dúvida Gemini Helium (Low)' },
          { valor: 'haiku', nome: 'Claude Haiku' },
        ],
        modelos_tarefa: [{ valor: 'sonnet', nome: 'Claude Sonnet' }],
        esforcos: [{ valor: 'low', nome: 'Baixo' }, { valor: 'medium', nome: 'Médio' }],
      },
    },
    funcionarios: [
      { id: 10, slug: 'front-ui', nome: 'Especialista Frontend', modelo_efetivo: { modelo: 'sonnet', esforco: 'medium' }, ativo: true },
    ],
  }),
});

for (let i = 0; i < 12; i++) {
  const s = (await simPost('cenario', { nome: 'abrir-sessao-teste', titulo: `Pedido de teste ${i + 1}` })).sessao;
  const obj = sim.mundo.sessoes.get(s);
  if (obj && i < 3) sim.mundo.mudarEstado(obj, 'rodando');
  if (obj && i === 3) sim.mundo.mudarEstado(obj, 'erro');
}

const { chromium } = await carregarPlaywright();
const lanc = { headless: true };
if (process.env.PLAYWRIGHT_CHROME_PATH) lanc.executablePath = process.env.PLAYWRIGHT_CHROME_PATH;
const navegador = await chromium.launch(lanc);

async function entrar(page) {
  await page.goto('/');
  const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
  await form.waitFor({ timeout: 15000 });
  await form.locator('input[name="pessoa"]').fill('ana');
  await form.locator('input[name="senha"]').fill(sim.credenciais.senha);
  await form.locator('button[type="submit"]').click();
  await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
  await page.locator('#vista-caixa .caixa-modos').waitFor({ timeout: 10000 });
  await page.locator('#vista-caixa .compor.caixa-modo-roteado').waitFor({ timeout: 10000 });
  await page.locator('#vista-caixa [data-acao="caixa-filtros-toggle"]').waitFor({ state: 'attached', timeout: 10000 });
}

const medir = (page) => page.evaluate(() => {
  const barra = document.querySelector('#vista-caixa .caixa-barra');
  const compor = document.querySelector('#vista-caixa .compor');
  const compBarra = compor.querySelector('.compor-barra');
  const btAnexar = compor.querySelector('[data-acao="anexar"]');
  const btMandar = compor.querySelector('[data-acao="mandar-pedido"]');
  const ajustesSum = compor.querySelector('.caixa-ajustes > summary');
  const avOrfao = compor.querySelector('.compor-quem-av');
  const modos = barra.querySelector('.caixa-modos');
  const btF = barra.querySelector('[data-acao="caixa-filtros-toggle"]');
  const sub = barra.querySelector('.sub-abas');
  const chips = [...barra.querySelectorAll('.sub-aba')];
  const filtros = barra.querySelector('.caixa-filtros');
  const quem = barra.querySelector('.caixa-quem');
  const busca = barra.querySelector('.caixa-busca');
  const r = (el) => (el ? el.getBoundingClientRect() : { top: 0, bottom: 0, left: 0, right: 0, width: 0, height: 0 });
  const cs = (el) => (el ? getComputedStyle(el) : null);
  const topsChips = [...new Set(chips.filter((c) => c.getClientRects().length).map((c) => Math.round(r(c).top)))];
  return {
    overflow: document.documentElement.scrollWidth > window.innerWidth + 1,
    scrollW: document.documentElement.scrollWidth,
    innerW: window.innerWidth,
    inlineStyles: document.querySelectorAll('#vista-caixa :is(.compor, .caixa-barra) [style]').length,
    comporRoteado: compor.classList.contains('caixa-modo-roteado'),
    comporH: Math.round(r(compor).height),
    compBarraH: Math.round(r(compBarra).height),
    anexarTop: Math.round(r(btAnexar).top),
    mandarTop: Math.round(r(btMandar).top),
    ajustesSumH: Math.round(r(ajustesSum).height),
    avOrfaoVis: Boolean(avOrfao && avOrfao.getClientRects().length > 0),
    barraH: Math.round(r(barra).height),
    modosTop: Math.round(r(modos).top),
    modosH: Math.round(r(modos).height),
    btFVis: cs(btF).display !== 'none',
    btFTop: Math.round(r(btF).top),
    btFH: Math.round(r(btF).height),
    subVis: !sub.hidden && cs(sub).display !== 'none',
    subH: Math.round(r(sub).height),
    subOverflowX: cs(sub).overflowX,
    subLinhas: topsChips.length,
    filtrosVis: cs(filtros).display !== 'none',
    filtrosTop: Math.round(r(filtros).top),
    filtrosH: Math.round(r(filtros).height),
    quemTop: Math.round(r(quem).top),
    buscaTop: Math.round(r(busca).top),
    buscaFont: parseFloat(cs(busca).fontSize || '0'),
    quemFont: parseFloat(cs(quem).fontSize || '0'),
    temFiltro: btF.getAttribute('data-tem-filtro'),
    badgeTxt: (btF.querySelector('.caixa-filtros-bt-cont')?.textContent || '').trim(),
    badgeHidden: btF.querySelector('.caixa-filtros-bt-cont')?.hidden ?? true,
  };
});

async function rodar(largura, tema) {
  const movel = largura <= 430;
  const ctx = await navegador.newContext({
    baseURL: alvo,
    viewport: { width: largura, height: movel ? 844 : 900 },
    colorScheme: tema === 'escuro' ? 'dark' : 'light',
    hasTouch: movel,
    isMobile: movel,
  });
  const page = await ctx.newPage();
  const erros = [];
  page.on('pageerror', (e) => erros.push(e.message));
  page.on('console', (m) => {
    if (m.type() === 'error' && !m.text().startsWith('Failed to load resource:')) erros.push(m.text());
  });

  await entrar(page);
  await page.evaluate((t) => document.documentElement.setAttribute('data-tema', t), tema);
  await page.waitForTimeout(120);

  const tag = `${largura}px-${tema}`;
  const m1 = await medir(page);
  conferir(!m1.overflow, `${tag}: sem overflow (${m1.scrollW}/${m1.innerW})`);
  conferir(m1.inlineStyles === 0, `${tag}: 0 style inline no compositor/barra`);
  conferir(m1.comporRoteado && !m1.avOrfaoVis, `${tag}: sem avatar órfão no modo roteado`);
  conferir(m1.ajustesSumH <= 36, `${tag}: resumo do roteador em 1 linha (${m1.ajustesSumH}px <= 36px)`);
  conferir(Math.abs(m1.anexarTop - m1.mandarTop) <= 6, `${tag}: ações e Mandar na mesma linha (${m1.anexarTop}/${m1.mandarTop}, barra=${m1.compBarraH}px)`);
  conferir(m1.subVis && m1.subLinhas === 1, `${tag}: .sub-abas em 1 linha única (linhas=${m1.subLinhas}, h=${m1.subH}px, overflowX=${m1.subOverflowX})`);

  if (movel) {
    conferir(m1.comporH <= 175, `${tag}: compositor compacto (${m1.comporH}px <= 175px)`);
    conferir(m1.barraH <= 85, `${tag}: barra recolhida compacta (${m1.barraH}px <= 85px)`);
    conferir(m1.btFVis && Math.abs(m1.btFTop - m1.modosTop) <= 6, `${tag}: Lista|Quadro|Enviados e Filtros na mesma linha (modosTop=${m1.modosTop}, btFTop=${m1.btFTop})`);
    conferir(!m1.filtrosVis, `${tag}: .caixa-filtros oculta por padrão no celular`);
    if (PRINTS) {
      await page.screenshot({ path: join(PRINTS, `tela-${tag}.png`) });
      await page.locator('#vista-caixa .compor').screenshot({ path: join(PRINTS, `compor-${tag}.png`) });
      await page.locator('#vista-caixa .caixa-barra').screenshot({ path: join(PRINTS, `barra-${tag}-recolhida.png`) });
    }

    // Abre filtros no celular
    await page.locator('#vista-caixa [data-acao="caixa-filtros-toggle"]').click();
    await page.waitForTimeout(80);
    const m2 = await medir(page);
    conferir(m2.filtrosVis && !m2.overflow, `${tag}: filtros abrem sem overflow (${m2.barraH}px)`);
    conferir(Math.abs(m2.quemTop - m2.buscaTop) <= 4, `${tag}: Quem e Buscar na mesma linha (${m2.quemTop}/${m2.buscaTop})`);
    conferir(m2.buscaFont >= 16 && m2.quemFont >= 16, `${tag}: campos mobile >= 16px (${m2.quemFont}/${m2.buscaFont})`);
    conferir(m2.barraH <= 130, `${tag}: barra expandida ainda compacta (${m2.barraH}px <= 130px)`);
    if (PRINTS) {
      await page.locator('#vista-caixa .caixa-barra').screenshot({ path: join(PRINTS, `barra-${tag}-aberta.png`) });
    }

    // Busca ativa badge
    await page.locator('#vista-caixa .caixa-busca').fill('Pedido');
    await page.waitForTimeout(80);
    const m3 = await medir(page);
    conferir(m3.temFiltro === '1' && m3.badgeTxt === '1' && !m3.badgeHidden, `${tag}: badge de filtro ativo = 1`);
    await page.locator('#vista-caixa .caixa-busca').fill('');
    await page.locator('#vista-caixa [data-acao="caixa-filtros-toggle"]').click();
  } else {
    conferir(!m1.btFVis && m1.filtrosVis, `${tag}: desktop mostra filtros direto sem botão recolher`);
    conferir(Math.abs(m1.modosTop - m1.filtrosTop) <= 6, `${tag}: desktop alinha modos e filtros na linha 1 (${m1.modosTop}/${m1.filtrosTop})`);
    conferir(m1.barraH <= 78, `${tag}: desktop barra compacta (${m1.barraH}px <= 78px)`);
    if (PRINTS) {
      await page.locator('#vista-caixa .caixa-barra').screenshot({ path: join(PRINTS, `barra-${tag}.png`) });
    }
  }

  // Modo Quadro: esconde sub-abas e vira 1 linha
  await page.locator('#vista-caixa [data-modo-caixa="quadro"]').click();
  await page.waitForTimeout(80);
  const mQ = await medir(page);
  conferir(!mQ.subVis && mQ.barraH <= 46, `${tag} Quadro: 1 linha única (${mQ.barraH}px <= 46px)`);
  conferir(erros.length === 0, `${tag}: 0 erros console/page (${erros.join('; ')})`);
  await ctx.close();
}

try {
  for (const w of [360, 390, 430, 1440]) {
    await rodar(w, 'claro');
    await rodar(w, 'escuro');
  }
} finally {
  await navegador.close();
  await sim.fechar();
}

process.stdout.write(`\nResumo: ${falhas === 0 ? 'TUDO OK' : `${falhas} falha(s)`}\n`);
process.exit(falhas === 0 ? 0 : 1);
