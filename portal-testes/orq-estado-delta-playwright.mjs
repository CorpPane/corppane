#!/usr/bin/env node
// Leitura incremental de GET /api/orq/estado e sonda das Opções no Chromium de verdade (tarefas 8 e 13).
// O que os testes de unidade não veem: fetch e cache do navegador, CSP, módulo sob demanda, SSE e tela.
//
//  1. servidor com `versao`: a 1ª leitura vem inteira; evento com mudança pede só a diferença e a tela
//     muda; evento sem mudança volta 304 e a tela não é redesenhada; outra área começa inteira;
//  2. aprovar em Subir relê o estado inteiro do servidor (sem `versao`);
//  3. servidor de antes da #2257, sem `versao`: a tela segue mudando com o estado inteiro;
//  4. `orq-delta.js` fora do ar: a tela segue mudando com o estado inteiro;
//  5. sonda: abrir Opções sonda 1 vez, `nos-lista` e aba escondida não sondam, "Sondar agente" fura o cache.
//
// Uso: node portal-testes/orq-estado-delta-playwright.mjs [--json <arquivo>]
// (PLAYWRIGHT_CHROME_PATH=/usr/bin/google-chrome na VPS)

import { writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { criarServidorN3a } from './n3a-servidor.mjs';

const JSON_SAIDA = process.argv.includes('--json') ? process.argv[process.argv.indexOf('--json') + 1] : '';
async function carregarPlaywright() {
  try {
    const m = await import('playwright');
    if (m.chromium) return m;
  } catch { /* fallback require */ }
  return createRequire(import.meta.url)('playwright');
}

let falhas = 0;
const medidas = {};
function conferir(ok, msg) {
  if (!ok) falhas++;
  process.stdout.write(`${ok ? 'ok  ' : 'FALHA'} ${msg}\n`);
}
/** Espera a condição (a VPS cheia atrasa tudo; o relógio só limita). */
async function ate(fn, ms = 10000) {
  for (const fim = Date.now() + ms; Date.now() < fim;) {
    const v = await fn();
    if (v) return v;
    await new Promise((r) => setTimeout(r, 40));
  }
  return null;
}
const calma = (ms = 900) => new Promise((r) => setTimeout(r, ms)); // janela para algo indevido aparecer

const t0 = Date.now();
const { chromium } = await carregarPlaywright();
const navegador = await chromium.launch(process.env.PLAYWRIGHT_CHROME_PATH ? { executablePath: process.env.PLAYWRIGHT_CHROME_PATH } : {});

/** Uma conversa por item, para o estado ter tamanho de estado e o delta compensar (regra dos 80%). */
const itens = (n) => Array.from({ length: n }, (_, i) => ({ id: 500 + i, origem: 'caixa', texto: `Pedido de exemplo ${i} ${'texto '.repeat(20)}`, estado: 'pronto', criado_em: 1798000000000 + i }));
const duvida = (id) => ({ id, titulo: `Dúvida ${id}`, pergunta: `Pergunta ${id}?`, estado: 'aberta', criada_em: 1798000000000 + id });

/** Portal novo, já dentro, com o registro de cada leitura do estado e de cada sonda. */
async function abrir({ antigo = false, semModulo = false } = {}) {
  const sim = criarServidorN3a();
  const url = await sim.escutar(0, '127.0.0.1');
  const { mundo } = sim;
  mundo.orqEstadoAntigo = antigo;
  const area = mundo.orqPorArea.get('trabalho');
  Object.assign(area, { itens: itens(60), duvidas: [duvida(1)] });
  const ctx = await navegador.newContext({ baseURL: url, viewport: { width: 1440, height: 900 }, serviceWorkers: semModulo ? 'block' : 'allow' }); // o SW buscaria o módulo por fora do bloqueio
  const page = await ctx.newPage();
  const leituras = [], sondas = [], erros = [], listas = [];
  page.on('pageerror', (e) => erros.push(String(e && e.message)));
  await page.addInitScript(() => {
    window.__csp = [];
    document.addEventListener('securitypolicyviolation', (e) => window.__csp.push(`${e.violatedDirective} ${e.blockedURI}`), true);
    let oculta = false;
    Object.defineProperty(document, 'hidden', { get: () => oculta });
    Object.defineProperty(document, 'visibilityState', { get: () => (oculta ? 'hidden' : 'visible') });
    window.__ocultar = (v) => { oculta = v; document.dispatchEvent(new Event('visibilitychange')); };
  });
  if (semModulo) await page.route('**/js/lazy/orq-delta.js', (r) => r.abort());
  page.on('response', async (r) => {
    const u = new URL(r.url());
    if (u.pathname === '/api/orq/estado') {
      const l = { q: u.searchParams, st: r.status(), modo: r.headers()['x-orq-estado-modo'] || '', inm: r.request().headers()['if-none-match'] || '', bytes: 0, pronto: false };
      leituras.push(l);
      l.bytes = await r.request().sizes().then((s) => s.responseBodySize, () => 0);
      l.pronto = true;
    } else if (u.pathname === '/api/v1/nos') listas.push(r.status());
    else if (/\/sondar$/.test(u.pathname)) sondas.push({ q: u.search, corpo: r.request().postData(), st: r.status() });
  });
  await page.goto('/');
  const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
  await form.waitFor({ timeout: 20000 });
  await form.locator('input[name="pessoa"]').fill('ana');
  await form.locator('input[name="senha"]').fill(sim.credenciais.senha);
  await form.locator('button[type="submit"]').click();
  await page.locator('#casca:not([hidden])').waitFor({ timeout: 20000 });
  const quieto = () => ate(async () => { const n = leituras.length; await calma(500); return n && n === leituras.length && leituras.every((l) => l.pronto); });
  await quieto();
  return {
    sim, mundo, area, page, leituras, sondas, listas, erros, quieto,
    evento: (nome = 'orq.atualizado', dados = {}, no = null) => mundo.publicar(null, nome, dados, { no, visivelPara: () => true }),
    porTi: () => page.locator('#contador-porti').textContent(),
    async fechar(rotulo) {
      const csp = await page.evaluate(() => window.__csp);
      conferir(!erros.length && !csp.length, `${rotulo}: sem erro de página nem violação de CSP${erros.length || csp.length ? ` (${[...erros, ...csp].slice(0, 3).join(' | ')})` : ''}`);
      await ctx.close();
      sim.servidor.closeAllConnections?.();
      sim.servidor.close();
    },
  };
}

async function servidorNovo() {
  const p = await abrir();
  const { area, page, leituras } = p;
  conferir(leituras.length >= 1 && !leituras[0].q.has('versao') && leituras[0].st === 200, 'nova: a primeira leitura pede o estado inteiro');
  medidas.inteiro = leituras[0].bytes;
  const antes = Number(await p.porTi());

  // só as leituras da tela principal: a Caixa lê `?aba=caixa` por conta própria, na hora que quiser
  const tela = (de) => leituras.slice(de).find((l) => !l.q.get('aba'));
  let n = leituras.length;
  area.duvidas.push(duvida(2));
  p.evento();
  const mudou = await ate(async () => Number(await p.porTi()) === antes + 1);
  await p.quieto();
  const d = tela(n);
  conferir(mudou, `nova: dúvida nova chega à tela pela diferença (Por ti ${antes} → ${await p.porTi()})`);
  conferir(d && d.modo === 'delta' && d.q.get('modo') === 'delta' && d.inm === `W/"${d.q.get('versao')}"`, `nova: o pedido leva versao, modo=delta e If-None-Match (veio ${d && d.modo})`);
  medidas.delta = d && d.bytes;

  // sem mudança: 304 e nenhuma mexida na tela
  n = leituras.length;
  await page.evaluate(() => {
    window.__mexidas = 0;
    window.__obs = new MutationObserver((ms) => { window.__mexidas += ms.length; });
    for (const el of document.querySelectorAll('#contador-porti, #contador-caixa, #contador-subir, [id^="vista-"]')) window.__obs.observe(el, { childList: true, subtree: true, characterData: true });
  });
  p.evento();
  await ate(() => tela(n));
  await p.quieto();
  const s = tela(n);
  conferir(s && s.st === 304, `nova: evento sem mudança volta 304 (veio ${s && s.st})`);
  medidas.sem_mudanca = s && s.bytes;
  conferir(await page.evaluate(() => window.__mexidas) === 0, 'nova: sem mudança, a tela não é redesenhada');

  // some e muda: remoção e alteração também chegam
  area.duvidas = [];
  p.evento('subir.entrega');
  conferir(await ate(() => page.evaluate(() => document.getElementById('contador-porti').hidden || Number(document.getElementById('contador-porti').textContent) === 0)) || Number(await p.porTi()) === antes - 1, 'nova: dúvida respondida em outro lugar sai da tela');
  await p.quieto();

  // aprovar em Subir: a conferência do commit não usa estado remontado
  n = leituras.length;
  await page.goto('/subir');
  const cartao = page.locator('#vista-subir [data-acao="aprovar-entrega"]').first();
  await cartao.waitFor({ timeout: 12000 });
  await p.quieto();
  n = leituras.length;
  await cartao.click();
  await page.locator('dialog[open], .dialogo').getByRole('button', { name: 'Aprovar', exact: true }).first().click();
  const conferencia = await ate(() => leituras.slice(n).find((l) => l.q.get('aba') === 'subir'));
  conferir(conferencia && !conferencia.q.has('versao') && !conferencia.inm && conferencia.st === 200, 'nova: aprovar relê o estado inteiro, sem versao nem If-None-Match');
  await p.quieto();
  await p.fechar('nova');
}

async function outraArea() {
  const p = await abrir();
  const { page, leituras } = p;
  p.area.duvidas.push(duvida(2));
  p.evento();
  await ate(() => leituras.some((l) => l.modo === 'delta'));
  await p.quieto();
  const areas = await page.evaluate(async () => (await (await fetch('/api/v1/areas')).json()).areas.map((a) => a.id));
  const outra = areas.find((a) => a !== 'trabalho');
  const n = leituras.length;
  await page.evaluate(async (id) => (await import(document.querySelector('script[type="module"][src*="main.js"]').src)).trocarArea?.(id), outra);
  const l = await ate(() => leituras.slice(n).find((x) => x.q.get('area') === outra));
  conferir(l && !l.q.has('versao') && !l.inm, `área: "${outra}" começa inteira, sem a versão de "trabalho"`);
  await p.quieto();
  await p.fechar('área');
}

async function semIncremental(rotulo, opcoes) {
  const p = await abrir(opcoes);
  const { area, leituras } = p;
  const antes = Number(await p.porTi());
  const n = leituras.length;
  area.duvidas.push(duvida(2));
  p.evento();
  conferir(await ate(async () => Number(await p.porTi()) === antes + 1), `${rotulo}: a tela muda com o estado inteiro`);
  await p.quieto();
  conferir(leituras.slice(n).every((l) => !l.q.has('versao') && l.modo !== 'delta'), `${rotulo}: nenhum pedido de diferença`);
  await p.fechar(rotulo);
}

async function sonda() {
  const p = await abrir();
  const { mundo, page, sondas, listas } = p;
  await page.goto('/caixa');
  const opcoes = page.locator('#vista-caixa [data-acao="compor-opcoes"]');
  await opcoes.waitFor({ timeout: 12000 });
  await p.quieto();
  conferir(sondas.length === 0, 'sonda: com Opções fechada ninguém sonda');
  await opcoes.click();
  await ate(() => sondas.length);
  await calma();
  conferir(sondas.length === 1 && sondas[0].q === '' && sondas[0].st === 200, `sonda: abrir Opções sonda 1 vez, sem forçar (${sondas.length})`);
  const no = [...mundo.nos.keys()][0];
  const l0 = listas.length;
  for (let i = 0; i < 8; i++) {
    if (i === 5) await page.evaluate(() => { window.__ocultar(true); });
    const l = listas.length;
    p.evento('no.conexao', { no, conectado: true }, no);
    await ate(() => listas.length > l, 4000);
  }
  await page.evaluate(() => { window.__ocultar(false); });
  await calma();
  conferir(listas.length - l0 >= 8 && sondas.length === 1, `sonda: ${listas.length - l0} listas de máquinas novas, aba escondida e de volta não repetem a sonda (${sondas.length})`);
  medidas.sondas_por_abertura = sondas.length;
  await page.goto('/conexoes/servidores/parear');
  const bt = page.locator('.cartao-no [data-acao="sondar"]:not([disabled])').first();
  await bt.waitFor({ timeout: 12000 });
  const n = sondas.length;
  await bt.click();
  await ate(() => sondas.length > n);
  conferir(sondas[n] && sondas[n].q === '?forcar=1' && JSON.parse(sondas[n].corpo).agente && sondas[n].st === 200, `sonda: "Sondar agente" manda ?forcar=1 com o agente (${sondas[n] && sondas[n].q})`);
  await p.fechar('sonda');
}

try {
  const partes = { nova: servidorNovo, area: outraArea, antigo: () => semIncremental('servidor antigo', { antigo: true }), modulo: () => semIncremental('sem o módulo', { semModulo: true }), sonda };
  const so = process.argv.includes('--so') ? process.argv[process.argv.indexOf('--so') + 1].split(',') : Object.keys(partes);
  // cada parte tem servidor e contexto próprios: rodam juntas
  await Promise.all(so.map((k) => partes[k]().catch((e) => conferir(false, `${k}: ${String(e && e.stack).split('\n').slice(0, 3).join(' ')}`))));
} finally {
  await navegador.close();
}
process.stdout.write(`medidas ${JSON.stringify(medidas)} em ${Math.round((Date.now() - t0) / 1000)} s\n`);
if (JSON_SAIDA) writeFileSync(JSON_SAIDA, `${JSON.stringify({ falhas, medidas }, null, 2)}\n`);
process.stdout.write(falhas ? `\n${falhas} falha(s)\n` : '\ntudo certo\n');
process.exit(falhas ? 1 : 0);
