#!/usr/bin/env node
// Fatia R · coordenação no Por ti (lazy/n3a-coordenacao.js) no Chromium real contra o simulador N3-A.
// O simulador emite `fluxo.coordenacao` nos itens de GET /api/orq/estado (POST /_n3a/orq-itens) e
// responde POST /api/orq/itens/{id}/retomar. Confere, em 360 e 1440 px, claro e escuro:
//   - um cartão por item com faixa, o título certo (colegas, retornos guardados, só o erro), motivos e nota;
//   - o botão "Continuar em nova conversa" só nos itens em precisa_acao;
//   - fonte >= 13 px, nada vazando do cartão, contraste do texto da faixa >= 4.5:1, sem erro de página;
// nas 8 paletas (e na padrão), em 1440 px, o contraste e a fonte; e o clique: botão desabilitado enquanto
// envia, corpo { novaConversa: true }, a nota "Continuou da conversa #…" depois e o erro 503 em linguagem
// de produto com o botão de volta.
//
// Uso: node portal-testes/coordenacao-playwright.mjs [--saida <dir>] [--web <pasta web>]   (sai com 1 se falhar)

import { mkdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { createRequire } from 'node:module';
import { criarServidorN3a } from './n3a-servidor.mjs';
import { PALETAS } from '../scripts/gerar-paletas.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const SAIDA = resolve(argDe('--saida') || '/tmp/coordenacao-prints');
const WEB = argDe('--web') ? resolve(argDe('--web')) : undefined;
mkdirSync(join(SAIDA, 'paletas'), { recursive: true });

async function carregarPlaywright() {
  try {
    const m = await import('playwright');
    if (m.chromium) return m;
  } catch { /* tenta require */ }
  return createRequire(import.meta.url)('playwright');
}

let falhas = 0;
function conferir(ok, msg) {
  if (!ok) falhas++;
  process.stdout.write(`${ok ? 'ok  ' : 'FALHA'} ${msg}\n`);
}

const coord = (c) => ({ maeComErro: true, delegadosAtivos: 0, retornosPendentes: 0, motivoMae: null, recuperadaDeId: null, recuperacaoEstado: 'tentando', ...c });
const ITENS = () => [
  { id: 201, texto: 'Migrar a tela de coordenação do legado para o núcleo, com testes de portal e prints', conversa_id: 2284, conversa_titulo: 'Núcleo CorpPane', fluxo: { coordenacao: coord({ delegadosAtivos: 2, retornosPendentes: 1, motivoMae: 'a conta da coordenadora bateu o limite de 5 h' }) } },
  { id: 202, texto: 'Consolidar os retornos da revisão cross-model', conversa_id: 2301, conversa_titulo: 'Revisão', fluxo: { coordenacao: coord({ retornosPendentes: 3, recuperacaoEstado: 'precisa_acao', motivoMae: 'erro na conversa mãe', motivoAcao: 'escolha o servidor que recebe o retorno' }) } },
  { id: 203, texto: 'Fechar o relatório semanal', conversa_id: 2310, conversa_titulo: null, fluxo: { coordenacao: coord({ recuperacaoEstado: 'precisa_acao', motivoMae: 'conversa mãe arquivada' }) } },
  { id: 204, texto: 'Ajustar o simulador do Por ti', conversa_id: 2402, conversa_titulo: 'Simulador', fluxo: { coordenacao: coord({ maeComErro: false, recuperadaDeId: 2399, recuperacaoEstado: 'ok' }) } },
  { id: 205, texto: 'Pedido sem coordenação (não aparece)', conversa_id: 2500, fluxo: { coordenacao: null } },
];
const TITULOS = {
  201: 'Coordenadora com erro · 2 colegas seguem trabalhando',
  202: 'Coordenadora com erro · 3 retornos guardados',
  203: 'Coordenadora com erro',
};

const sim = criarServidorN3a(WEB ? { pasta: WEB } : {});
const alvo = await sim.escutar(0, '127.0.0.1');
const ctl = async (rota, corpo) => (await fetch(`${alvo}/_n3a/${rota}`, { method: corpo ? 'POST' : 'GET', headers: { 'Content-Type': 'application/json' }, body: corpo ? JSON.stringify(corpo) : undefined })).json();
const semear = () => ctl('orq-itens', { area: 'trabalho', itens: ITENS() });

const { chromium } = await carregarPlaywright();
const navegador = await chromium.launch();

async function abrir(largura, tema, paleta = null) {
  const movel = largura <= 430;
  const ctx = await navegador.newContext({ baseURL: alvo, viewport: { width: largura, height: movel ? 860 : 900 }, colorScheme: tema === 'escuro' ? 'dark' : 'light', isMobile: movel, hasTouch: movel, deviceScaleFactor: 1 });
  await ctx.addInitScript(([t, p]) => {
    localStorage.setItem('portal.tema', t);
    if (p) localStorage.setItem('portal.aparencia', JSON.stringify({ paleta: p, matiz: 268, cantos: 'arredondados', texto: 'padrao', v: 2 }));
  }, [tema, paleta]);
  const page = await ctx.newPage();
  const erros = [];
  page.on('pageerror', (e) => erros.push(String(e && e.message)));
  page.on('console', (m) => { if (m.type() === 'error' && !/status of (401|404|503)/.test(m.text())) erros.push(m.text()); });
  await page.goto('/');
  const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
  await form.waitFor({ timeout: 15000 });
  await form.locator('input[name="pessoa"]').fill(sim.credenciais.pessoa || 'ana');
  await form.locator('input[name="senha"]').fill(sim.credenciais.senha);
  await form.locator('button[type="submit"]').click();
  await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
  await page.goto('/por-ti');
  await page.locator('#vista-porti .n3a-coord').first().waitFor({ timeout: 15000 });
  await page.waitForTimeout(200);
  return { ctx, page, erros };
}

/** Medidas da seção: cartões, títulos, botões, fonte mínima, vazamentos e contraste do texto. */
function medir(page) {
  return page.evaluate(() => {
    const rgb = (c) => {
      const cv = document.createElement('canvas');
      cv.width = 1; cv.height = 1;
      const x = cv.getContext('2d');
      x.fillStyle = '#000'; x.fillStyle = c; x.fillRect(0, 0, 1, 1);
      const d = x.getImageData(0, 0, 1, 1).data;
      return [d[0], d[1], d[2], d[3]];
    };
    const lum = ([r, g, b]) => { const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }; return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b); };
    const fundo = (el) => { for (let n = el; n; n = n.parentElement) { const c = rgb(getComputedStyle(n).backgroundColor); if (c[3] > 200) return c; } return [255, 255, 255, 255]; };
    const razao = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
    const sec = document.querySelector('#vista-porti .n3a-coord-sec');
    if (!sec) return null;
    const cartoes = [...sec.querySelectorAll('[data-item-coord]')].map((c) => ({
      id: Number(c.getAttribute('data-item-coord')),
      titulo: c.querySelector('.n3a-coord-tit')?.textContent || '',
      nota: c.querySelector('.n3a-coord-nota')?.textContent || '',
      texto: c.textContent,
      botao: !!c.querySelector('[data-acao="coord-nova-conversa"]'),
    }));
    let fonteMin = 99;
    const contrastes = [];
    const vaza = [];
    for (const el of sec.querySelectorAll('*')) {
      if (!el.getClientRects().length) continue;
      const temTexto = [...el.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim());
      if (temTexto) {
        const cs = getComputedStyle(el);
        fonteMin = Math.min(fonteMin, parseFloat(cs.fontSize));
        if (el.closest('.n3a-coord') && !el.closest('button')) contrastes.push({ cls: el.className, r: Math.round(razao(rgb(cs.color), fundo(el)) * 100) / 100 });
      }
      const pai = el.parentElement;
      if (pai && el.getBoundingClientRect().right > pai.getBoundingClientRect().right + 1 && getComputedStyle(pai).overflowX === 'visible') vaza.push(el.className || el.tagName);
      if (el.scrollWidth > el.clientWidth + 1 && el.clientWidth > 0 && getComputedStyle(el).overflowX === 'visible' && getComputedStyle(el).display !== 'inline') vaza.push(`${el.className || el.tagName} (scroll)`);
    }
    const doc = document.documentElement;
    return { cartoes, fonteMin, contrastes, vaza, rolaX: doc.scrollWidth > doc.clientWidth + 1 };
  });
}

function conferirTela(m, rot) {
  conferir(!!m, `${rot}: seção de coordenação no Por ti`);
  if (!m) return;
  conferir(m.cartoes.map((c) => c.id).join(',') === '201,202,203,204', `${rot}: 4 cartões, sem o item sem coordenação (${m.cartoes.map((c) => c.id)})`);
  for (const [id, t] of Object.entries(TITULOS)) {
    const c = m.cartoes.find((x) => x.id === Number(id));
    conferir(c && c.titulo === t, `${rot}: #${id} título "${t}" (${c && c.titulo})`);
  }
  const c201 = m.cartoes.find((x) => x.id === 201);
  conferir(c201 && /1 retorno guardado para juntar/.test(c201.texto) && /Na coordenadora: a conta da coordenadora/.test(c201.texto), `${rot}: #201 retornos e motivoMae`);
  const c202 = m.cartoes.find((x) => x.id === 202);
  conferir(c202 && /O que falta: escolha o servidor/.test(c202.texto), `${rot}: #202 motivoAcao`);
  const c204 = m.cartoes.find((x) => x.id === 204);
  conferir(c204 && c204.nota === 'Continuou da conversa #2399 · delegados preservados' && !c204.titulo, `${rot}: #204 só a nota (${c204 && c204.nota})`);
  conferir(m.cartoes.filter((c) => c.botao).map((c) => c.id).join(',') === '202,203', `${rot}: botão só em precisa_acao (${m.cartoes.filter((c) => c.botao).map((c) => c.id)})`);
  conferir(m.fonteMin >= 13, `${rot}: fonte >= 13 px (menor ${m.fonteMin})`);
  const baixos = m.contrastes.filter((c) => c.r < 4.5);
  conferir(!baixos.length, `${rot}: contraste do texto da faixa >= 4.5 (${baixos.length ? JSON.stringify(baixos.slice(0, 3)) : `menor ${Math.min(...m.contrastes.map((c) => c.r))}`})`);
  conferir(!m.vaza.length && !m.rolaX, `${rot}: nada vaza do cartão nem rola na horizontal (${[...new Set(m.vaza)].slice(0, 3).join('; ')})`);
}

try {
  await semear();
  // ---------- 360 e 1440, claro e escuro ----------
  for (const largura of [360, 1440]) {
    for (const tema of ['claro', 'escuro']) {
      const { ctx, page, erros } = await abrir(largura, tema);
      const rot = `${largura}/${tema}`;
      conferirTela(await medir(page), rot);
      await page.locator('#vista-porti .n3a-coord-sec').scrollIntoViewIfNeeded();
      await page.screenshot({ path: join(SAIDA, `coordenacao-${largura}-${tema}.png`), fullPage: true });
      // sub-aba Paradas também mostra a faixa
      await page.locator('#vista-porti [data-subvista="paradas"]').first().click();
      await page.waitForTimeout(200);
      conferir(await page.locator('#vista-porti [data-item-coord]').count() === 4, `${rot}: sub-aba Paradas mostra os 4 cartões`);
      if (largura === 360) await page.screenshot({ path: join(SAIDA, `coordenacao-${largura}-${tema}-paradas.png`), fullPage: true });
      conferir(!erros.length, `${rot}: sem erro de página (${erros.slice(0, 2).join(' | ')})`);
      await ctx.close();
    }
  }

  // ---------- paletas (padrão + 8), 1440 ----------
  for (const p of [{ id: null }, ...PALETAS]) {
    for (const tema of p.soEscura ? ['escuro'] : ['claro', 'escuro']) {
      const { ctx, page, erros } = await abrir(1440, tema, p.id);
      const nome = p.id || 'padrao';
      const m = await medir(page);
      const baixos = m ? m.contrastes.filter((c) => c.r < 4.5) : [{}];
      conferir(m && m.cartoes.length === 4 && m.fonteMin >= 13 && !baixos.length, `paleta ${nome}/${tema}: 4 cartões, fonte >= 13, contraste >= 4.5 (${baixos.length ? JSON.stringify(baixos.slice(0, 2)) : `menor ${m && Math.min(...m.contrastes.map((c) => c.r))}`})`);
      conferir(!erros.length, `paleta ${nome}/${tema}: sem erro de página`);
      await page.locator('#vista-porti .n3a-coord-sec').screenshot({ path: join(SAIDA, 'paletas', `coordenacao-${nome}-${tema}.png`) });
      await ctx.close();
    }
  }

  // ---------- clique: enviando, sucesso e erro ----------
  for (const largura of [1440, 360]) {
    await semear();
    const { ctx, page, erros } = await abrir(largura, 'claro');
    const rot = `clique ${largura}`;
    const daRota = async () => (await ctl('registro')).registro.filter((r) => r.caminho === '/api/orq/itens/202/retomar');
    const antes = (await daRota()).length;
    await ctl('falhas', { retomarAtrasoMs: 900 });
    const bt = page.locator('[data-item-coord="202"] [data-acao="coord-nova-conversa"]');
    await bt.click();
    await page.waitForTimeout(150);
    const bt2 = page.locator('[data-item-coord="202"] [data-acao="coord-nova-conversa"]');
    conferir(await bt2.isDisabled() && (await bt2.textContent()) === 'Abrindo conversa nova…', `${rot}: botão desabilitado enquanto envia`);
    if (largura === 1440) await page.locator('[data-item-coord="202"]').screenshot({ path: join(SAIDA, 'coordenacao-1440-claro-enviando.png') });
    await page.locator('[data-item-coord="202"] .n3a-coord-nota').waitFor({ timeout: 5000 });
    const nota = await page.locator('[data-item-coord="202"] .n3a-coord-nota').textContent();
    conferir(nota === 'Continuou da conversa #2301 · delegados preservados', `${rot}: depois do retomar, a nota da conversa anterior (${nota})`);
    conferir(await page.locator('[data-item-coord="202"] [data-acao="coord-nova-conversa"]').count() === 0, `${rot}: botão some depois do sucesso`);
    const reg = (await daRota()).slice(antes);
    conferir(reg.length === 1 && JSON.stringify(reg[0].corpo) === '{"novaConversa":true}', `${rot}: um POST com { novaConversa: true } (${JSON.stringify(reg.map((r) => r.corpo))})`);

    await ctl('falhas', { retomarAtrasoMs: 0, retomar: [{ status: 503, codigo: 'servidor.indisponivel', mensagem: 'Serviço temporariamente indisponível.' }] });
    await page.locator('[data-item-coord="203"] [data-acao="coord-nova-conversa"]').click();
    const alerta = page.locator('[data-item-coord="203"] [role="alert"]');
    await alerta.waitFor({ timeout: 5000 });
    const txtErro = await alerta.textContent();
    conferir(/não está disponível neste servidor/.test(txtErro) && !/servidor\.|HTTP|503/.test(txtErro), `${rot}: erro em linguagem de produto (${txtErro})`);
    conferir(await page.locator('[data-item-coord="203"] [data-acao="coord-nova-conversa"]').isEnabled(), `${rot}: botão volta depois do erro`);
    await page.locator('[data-item-coord="203"]').screenshot({ path: join(SAIDA, `coordenacao-${largura}-claro-erro.png`) });
    conferir(!erros.length, `${rot}: sem erro de página (${erros.slice(0, 2).join(' | ')})`);
    await ctx.close();
  }
} catch (e) {
  conferir(false, `exceção: ${e && e.stack ? e.stack.split('\n').slice(0, 3).join(' ') : e}`);
} finally {
  await navegador.close();
  sim.servidor.close();
}

process.stdout.write(`\n${falhas ? `${falhas} FALHA(S)` : 'tudo ok'} · prints em ${SAIDA}\n`);
process.exit(falhas ? 1 : 0);
