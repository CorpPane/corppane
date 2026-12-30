#!/usr/bin/env node
// Leo: "lugares que estão quadrados, sem borda arredondada". Percorre as vistas (inclusive as
// lazy e as seções de Configurações) em claro e escuro, 360 e 1440 px, e as paletas com arquivo
// próprio, e reprova controle de formulário visível (input de texto, select, textarea) com
// border-radius 0, sem borda ou com fonte fora dos tokens (a do corpo ou a --f-mono): a aparência crua do navegador.
// Prints das telas com controles em --saida.
//
// Uso: node portal-testes/campos-tokens.mjs [--web <pasta web>] [--saida <dir>] [--rotulo depois] [--rapido]
// (--web aponta para outra árvore para tirar o "antes"; sai com 1 se falhar.)

import { mkdirSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { criarServidorN3a } from './n3a-servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const SAIDA = argDe('--saida') || '/tmp/campos-tokens';
const ROTULO = argDe('--rotulo') || 'depois';
const WEB = argDe('--web') ? resolve(argDe('--web')) : undefined;
const RAPIDO = argv.includes('--rapido');
mkdirSync(SAIDA, { recursive: true });

const PASTA_WEB = WEB || fileURLToPath(new URL('../crates/servico/web/', import.meta.url));
const PALETAS = readdirSync(join(PASTA_WEB, 'ativos', 'css', 'lazy'))
  .map((f) => /^paleta-([a-z]+)\.css$/.exec(f)).filter(Boolean).map((m) => m[1]);

const SECOES_CONFIG = ['conta', 'pessoas', 'avisos', 'agentes', 'trabalho', 'filtros-revisao', 'ditado', 'empresa', 'instalacao', 'rede', 'meu-uso-rede', 'atualizacoes', 'areas', 'aparencia', 'ajuda', 'sobre'];
const ROTAS = [
  '/caixa', '/por-ti', '/subir', '/equipe', '/agenda', '/agenda/gatilhos', '/conversas', '/conhecimento',
  '/arquivos', '/apps', '/conexoes/servidores', '/conexoes/maquinas', '/conexoes/navegadores', '/conexoes/conectores',
  '/conexoes/integracoes', '/conexoes/chaves',
  ...SECOES_CONFIG.map((s) => `/config/${s}`),
];
// Telas com mais formulário, para passar todas as paletas sem multiplicar o tempo do resto.
const ROTAS_PALETA = ['/conexoes/servidores', '/config/aparencia', '/agenda', '/caixa'];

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
  if (!ok || !RAPIDO) process.stdout.write(`${ok ? 'ok  ' : 'FALHA'} ${msg}\n`);
}

const sim = criarServidorN3a(WEB ? { pasta: WEB } : {});
const alvo = await sim.escutar(0, '127.0.0.1');
const { chromium } = await carregarPlaywright();
const navegador = await chromium.launch();

/** Controles visíveis fora da aparência da casa. */
function medirControles(page) {
  return page.evaluate(() => {
    const fonteCorpo = getComputedStyle(document.body).fontFamily;
    // a fonte mono da casa (--f-mono) vale para campo de caminho ou código
    const sonda = document.createElement('span');
    sonda.style.setProperty('font-family', 'var(--f-mono)');
    document.body.append(sonda);
    const fonteMono = getComputedStyle(sonda).fontFamily;
    sonda.remove();
    const ruins = [];
    let n = 0;
    const sel = 'input:not([type=checkbox]):not([type=radio]):not([type=range]):not([type=color]):not([type=file]):not([type=hidden]):not([type=image]), select, textarea';
    for (const el of document.querySelectorAll(sel)) {
      if (!el.getClientRects().length || el.closest('[hidden]')) continue;
      const r = el.getBoundingClientRect();
      if (r.width < 4 || r.height < 4) continue; // campo técnico escondido (captura de teclado do terminal)
      const cs = getComputedStyle(el);
      if (cs.visibility === 'hidden' || cs.opacity === '0') continue;
      n++;
      const raio = parseFloat(cs.borderTopLeftRadius) || 0;
      // campo sem borda de propósito (o compositor, a busca dentro de outra caixa) tem fundo próprio: só confere raio e fonte quando há borda
      const semBorda = cs.borderTopStyle === 'none' || parseFloat(cs.borderTopWidth) === 0;
      const dentroDeCaixa = semBorda && el.parentElement && parseFloat(getComputedStyle(el.parentElement).borderTopLeftRadius) > 0;
      const problemas = [];
      if (!semBorda && raio === 0) problemas.push('raio 0');
      if (semBorda && !dentroDeCaixa && !el.matches('textarea')) problemas.push('sem borda nem caixa');
      if (cs.fontFamily !== fonteCorpo && cs.fontFamily !== fonteMono) problemas.push(`fonte ${cs.fontFamily.split(',')[0]}`);
      if (problemas.length) {
        const nome = `${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : ''}${typeof el.className === 'string' && el.className ? `.${el.className.trim().split(/\s+/).join('.')}` : ''}`;
        ruins.push(`${nome}[${el.getAttribute('aria-label') || el.getAttribute('placeholder') || el.name || ''}]: ${problemas.join(', ')}`);
      }
    }
    return { n, ruins };
  });
}

async function contexto({ largura, tema, paleta }) {
  const ctx = await navegador.newContext({ baseURL: alvo, viewport: { width: largura, height: largura < 600 ? 800 : 900 }, ...(largura < 600 ? { hasTouch: true, isMobile: true } : {}) });
  await ctx.addInitScript(([t, p]) => {
    try {
      localStorage.setItem('portal.tema', t);
      if (p) localStorage.setItem('portal.aparencia', JSON.stringify({ paleta: p, v: 2 }));
    } catch { /* navegação privada */ }
  }, [tema, paleta || null]);
  const page = await ctx.newPage();
  const erros = [];
  page.on('pageerror', (e) => erros.push(String(e && e.message)));
  await page.goto('/');
  const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
  await form.waitFor({ timeout: 15000 });
  // tela de acesso também tem campos
  const acesso = await medirControles(page);
  await form.locator('input[name="pessoa"]').fill('ana');
  await form.locator('input[name="senha"]').fill(sim.credenciais.senha);
  await form.locator('button[type="submit"]').click();
  await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
  return { ctx, page, erros, acesso };
}

async function percorrer(rotulo, cfg, rotas, prints) {
  const x = await contexto(cfg);
  const total = { controles: x.acesso.n, telas: 0 };
  conferir(x.acesso.ruins.length === 0, `${rotulo} /acesso: ${x.acesso.n} controles na aparência da casa${x.acesso.ruins.length ? ` (${x.acesso.ruins.slice(0, 4).join('; ')})` : ''}`);
  for (const rota of rotas) {
    await x.page.goto(rota);
    await x.page.waitForTimeout(700);
    const m = await medirControles(x.page);
    total.controles += m.n;
    total.telas++;
    conferir(m.ruins.length === 0, `${rotulo} ${rota}: ${m.n} controles na aparência da casa${m.ruins.length ? ` (${m.ruins.slice(0, 4).join('; ')})` : ''}`);
    if (prints && m.n > 0) await x.page.screenshot({ path: join(SAIDA, `${ROTULO}-${rotulo.replace(/[^a-z0-9]+/gi, '-')}-${rota.replace(/[^a-z0-9]+/gi, '-')}.png`) });
  }
  conferir(x.erros.length === 0, `${rotulo}: nenhum erro de página (${x.erros.slice(0, 2).join(' | ')})`);
  await x.ctx.close();
  return total;
}

try {
  const resumo = [];
  for (const tema of ['claro', 'escuro']) {
    for (const largura of [1440, 360]) {
      const t = await percorrer(`padrão ${tema} ${largura}`, { largura, tema }, ROTAS, tema === 'claro');
      resumo.push(`${tema}/${largura}: ${t.controles} controles em ${t.telas} telas`);
    }
  }
  for (const paleta of PALETAS) {
    for (const tema of ['claro', 'escuro']) {
      await percorrer(`paleta ${paleta} ${tema} 1440`, { largura: 1440, tema, paleta }, ROTAS_PALETA, false);
    }
  }
  process.stdout.write(`\n${resumo.join(' · ')} · paletas: ${PALETAS.join(', ')}\n`);
} catch (e) {
  conferir(false, `exceção: ${e && e.stack ? e.stack.split('\n').slice(0, 3).join(' ') : e}`);
} finally {
  await navegador.close();
  sim.servidor.close();
}

process.stdout.write(`\n${falhas ? `FALHOU: ${falhas} conferência(s)` : 'OK'} · prints em ${SAIDA}\n`);
process.exit(falhas ? 1 : 0);
