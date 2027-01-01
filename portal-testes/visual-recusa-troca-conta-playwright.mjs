#!/usr/bin/env node
// E2E Playwright dos cartões visuais de recusa (`O agente recusou o pedido`), limite de turno
// e troca de conta (`sessao.perfil_trocado`) na linha do tempo da Conversa.
// Captura screenshots reais ANTES e DEPOIS (desktop 1280x800 claro/escuro e celular 390x844).
//
// Uso: node portal-testes/visual-recusa-troca-conta-playwright.mjs [pasta-prints]

import http from 'node:http';
import { readFile, mkdirSync } from 'node:fs';
import { join, extname, normalize, sep, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const WEB = fileURLToPath(new URL('../crates/servico/web/', import.meta.url));
const TIPOS = {
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.html': 'text/html; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
};

async function carregarPlaywright() {
  for (const nome of [process.env.PLAYWRIGHT_MODULE, 'playwright', 'playwright-core'].filter(Boolean)) {
    try {
      const m = await import(nome);
      if (m && m.chromium) return m;
    } catch {}
  }
  const req = createRequire(import.meta.url);
  for (const nome of [process.env.PLAYWRIGHT_MODULE, 'playwright', 'playwright-core'].filter(Boolean)) {
    try {
      const m = req(nome);
      if (m && m.chromium) return m;
    } catch {}
  }
  throw new Error('Playwright não encontrado.');
}

const EVENTOS_DEMO = [
  {
    evento_id: 1,
    sessao: 's-demo-vis',
    nome: 'turno.inicio',
    hora: '2027-01-01T05:56:10Z',
    turno: 't1',
    dados: {
      turno: 't1',
      origem: 'pessoa',
      pedido: { texto: 'sim faça\n1 não\n2 sim fazer\n3 sim' },
    },
  },
  {
    evento_id: 2,
    sessao: 's-demo-vis',
    nome: 'sessao.perfil_trocado',
    hora: '2027-01-01T05:56:12Z',
    dados: {
      perfil_anterior: 'c10-ct_f44a8250660fcf595c2799aa',
      perfil_novo: 'c10-ct_71bc0912be4504be2b69ee11',
      agente: 'claude',
      modelo: 'claude-opus-4-6',
      reiniciou_processo: true,
      sessao_acp_renovada: false,
    },
  },
  {
    evento_id: 3,
    sessao: 's-demo-vis',
    nome: 'mensagem.pedaco',
    hora: '2027-01-01T05:56:18Z',
    turno: 't1',
    dados: {
      de: 'agente',
      mensagem: 'm1',
      texto: 'Entendido — aplicando os itens 2 e 3 agora a partir do histórico da conversa.',
    },
  },
  {
    evento_id: 4,
    sessao: 's-demo-vis',
    nome: 'turno.fim',
    hora: '2027-01-01T05:56:25Z',
    turno: 't1',
    dados: {
      turno: 't1',
      motivo: 'fim',
      tokens: { total: 42100 },
    },
  },
  {
    evento_id: 5,
    sessao: 's-demo-vis',
    nome: 'turno.inicio',
    hora: '2027-01-01T05:57:02Z',
    turno: 't2',
    dados: {
      turno: 't2',
      origem: 'pessoa',
      pedido: { texto: 'Agora revise o roteiro da extensão e gere a versão final.' },
    },
  },
  {
    evento_id: 6,
    sessao: 's-demo-vis',
    nome: 'turno.fim',
    hora: '2027-01-01T05:57:14Z',
    turno: 't2',
    dados: {
      turno: 't2',
      motivo: 'recusa',
      tokens: { total: 4912300 },
    },
  },
  {
    evento_id: 7,
    sessao: 's-demo-vis',
    nome: 'sessao.perfil_trocado',
    hora: '2027-01-01T05:58:01Z',
    dados: {
      perfil_anterior: 'c10-ct_d1018250660fcf595c275146',
      perfil_novo: 'c10-ct_8977b069be4504be2b69f046',
      perfil_anterior_rotulo: 'alonso40 (Ultra 1)',
      perfil_novo_rotulo: 'alonso (Ultra 3)',
      agente: 'antigravity',
      modelo: 'gemini-4-neon',
      reiniciou_processo: true,
      sessao_acp_renovada: true,
    },
  },
  {
    evento_id: 8,
    sessao: 's-demo-vis',
    nome: 'turno.fim',
    hora: '2027-01-01T05:59:00Z',
    turno: 't3',
    dados: {
      turno: 't3',
      motivo: 'limite_de_tokens',
      tokens: { total: 128000 },
    },
  },
];

const paginaDepois = (tema) => `<!DOCTYPE html><html lang="pt-BR" data-tema="${tema}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="stylesheet" href="/ativos/app.css">
<style>html,body{margin:0;height:100%}#m{width:100%;height:100vh;height:100dvh}</style></head>
<body><main id="m" class="painel-conversa"></main>
<script type="module">
import { Conversa } from '/ativos/js/conversa.js';
import { estado } from '/ativos/js/estado.js';
estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
estado.areaAtiva = 'trabalho';
estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: false }];
const raiz = document.getElementById('m');
estado.sessaoAberta = 's-demo-vis';
const c = new Conversa('s-demo-vis', raiz);
window.conv = c;
await c.abrir();
await c.n3aFaz(() => {});
window.pronto = true;
</script></body></html>`;

const paginaAntes = (tema) => `<!DOCTYPE html><html lang="pt-BR" data-tema="${tema}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="stylesheet" href="/ativos/app.css">
<style>
  html,body{margin:0;height:100%;background:var(--fundo);color:var(--texto)}
  .wrap{max-width:760px;margin:0 auto;padding:24px 16px;display:flex;flex-direction:column;gap:14px}
  .balao-demo{align-self:flex-end;background:var(--painel);border:1px solid var(--linha);border-radius:12px;padding:10px 14px;font-size:14px;max-width:80%}
  .prosa-demo{background:transparent;padding:6px 2px;font-size:14px;line-height:1.5}
</style></head>
<body><div class="wrap">
  <div class="balao-demo">sim faça<br>1 não<br>2 sim fazer<br>3 sim</div>
  <div class="nota-inline n3a-troca" role="note">Conta da conversa trocada: de c10-ct_d1018250660fcf595c275146 para c10-ct_8977b069be4504be2b69f046 · o agente reiniciou; o histórico continua aqui</div>
  <div class="prosa-demo">Entendido — aplicando os itens 2 e 3 agora a partir do histórico da conversa.</div>
  <div class="divisor-turno" role="separator">Turno concluído · 42 mil tokens</div>
  <div class="balao-demo">Agora revise o roteiro da extensão e gere a versão final.</div>
  <div class="divisor-turno" role="separator">O agente recusou o pedido · 4,9 mi tokens · ~US$ 0,42</div>
  <div class="nota-inline n3a-troca" role="note">Conta da conversa trocada: de c10-ct_f44a8250660fcf595c2799aa para c10-ct_71bc0912be4504be2b69ee11 · o agente reiniciou; o histórico continua aqui</div>
  <div class="divisor-turno" role="separator">Parou no limite de tokens · 128 mil tokens</div>
</div></body></html>`;

function iniciarServidor() {
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const p = u.pathname;
    const json = (status, obj) => {
      res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(obj));
    };

    if (p === '/depois') {
      const tema = u.searchParams.get('tema') || 'claro';
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(paginaDepois(tema));
    }
    if (p === '/antes') {
      const tema = u.searchParams.get('tema') || 'claro';
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(paginaAntes(tema));
    }
    if (p === '/api/v1/sessoes/s-demo-vis') {
      return json(200, {
        ok: true,
        sessao: {
          sessao: 's-demo-vis',
          titulo: 'Auditoria de Tutoriais',
          estado: 'livre',
          agente: 'antigravity',
          modelo: 'gemini-4-neon',
          pasta: '/srv/trabalho',
          no: 'no-vps',
          dono: 'leo',
          perfil: 'c10-ct_8977b069be4504be2b69f046',
          gasto: {
            total_usd: 0.42,
            por_turno: {
              t1: { agente: 'antigravity', modelo: 'gemini-4-neon', custo_usd: 0.04, origem_custo: 'estimado' },
              t2: { agente: 'antigravity', modelo: 'gemini-4-neon', custo_usd: 0.42, origem_custo: 'estimado' },
              t3: { agente: 'claude', modelo: 'claude-opus-4-6', custo_usd: 0.31, origem_custo: 'estimado' },
            },
          },
        },
      });
    }
    if (p === '/api/v1/sessoes/s-demo-vis/eventos') {
      return json(200, { ok: true, eventos: EVENTOS_DEMO, mais: false, seq_atual: 'g1:8' });
    }
    if (p === '/api/v1/sessoes/s-demo-vis/conta') {
      return json(200, {
        ok: true,
        conta: { conta_id: 'ct_8977b069be4504be2b69f046', apelido: 'alonso (Ultra 3)' },
        contas: [
          { conta_id: 'ct_d1018250660fcf595c275146', apelido: 'alonso40 (Ultra 1)' },
          { conta_id: 'ct_8977b069be4504be2b69f046', apelido: 'alonso (Ultra 3)' },
        ],
      });
    }
    if (p === '/api/v1/sessoes/s-demo-vis/fluxo') {
      res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-cache' });
      res.write(': ok\n\n');
      return;
    }
    if (p.startsWith('/api/v1/')) {
      return json(200, { ok: true, itens: [], provedores: [], comandos: [], permissoes: [] });
    }
    if (p.startsWith('/ativos/')) {
      const rel = normalize(p.slice(1)).replace(/^(\.\.(\/|\\|$))+/, '');
      const arq = resolve(WEB, rel);
      if (!arq.startsWith(resolve(WEB) + sep)) {
        res.writeHead(403);
        return res.end();
      }
      return readFile(arq, (err, buf) => {
        if (err) {
          res.writeHead(404);
          return res.end('nao encontrado');
        }
        res.writeHead(200, { 'Content-Type': TIPOS[extname(arq)] || 'application/octet-stream' });
        res.end(buf);
      });
    }
    res.writeHead(404);
    res.end();
  });
  return new Promise((ok) => srv.listen(0, '127.0.0.1', () => ok(srv)));
}

function assert(cond, msg) {
  if (!cond) throw new Error(`FALHA: ${msg}`);
}

const pastaPrints = process.argv[2] ? resolve(process.argv[2]) : '';
if (pastaPrints) mkdirSync(pastaPrints, { recursive: true });

const pw = await carregarPlaywright();
const srv = await iniciarServidor();
const base = `http://127.0.0.1:${srv.address().port}`;
const browser = await pw.chromium.launch({ headless: true });

try {
  const erros = [];
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 }, deviceScaleFactor: 2 });
  const page = await ctx.newPage();
  page.on('console', (m) => { if (m.type() === 'error') erros.push(`console.error: ${m.text()}`); });
  page.on('pageerror', (e) => erros.push(`pageerror: ${e.message}`));

  // 1. Desktop claro (DEPOIS)
  await page.goto(`${base}/depois?tema=claro`, { waitUntil: 'domcontentloaded' });
  await page.waitForFunction(() => window.pronto === true, null, { timeout: 10000 });
  await page.waitForSelector('.n3a-ev-recusa', { timeout: 5000 });
  await page.waitForSelector('.n3a-ev-troca-conta', { timeout: 5000 });
  await page.waitForTimeout(300);

  const checksDesktop = await page.evaluate(() => {
    const rec = document.querySelector('.n3a-ev-recusa');
    const lim = document.querySelector('.n3a-ev-limite');
    const trocas = [...document.querySelectorAll('.n3a-ev-troca-conta')];
    const divNormal = [...document.querySelectorAll('.divisor-turno:not(.divisor-cartao)')];
    const overflow = document.documentElement.scrollWidth > document.documentElement.clientWidth;
    const inlineStyles = document.querySelectorAll('.n3a-ev-cartao [style]').length;
    return {
      recTitulo: rec?.querySelector('.n3a-ev-tit')?.textContent,
      recMod: rec?.querySelector('.n3a-ev-mod-txt')?.textContent,
      recSvg: Boolean(rec?.querySelector('.n3a-ev-mod-pill svg.sim-ag')),
      recMeta: rec?.querySelector('.n3a-ev-meta')?.textContent,
      limTitulo: lim?.querySelector('.n3a-ev-tit')?.textContent,
      limMod: lim?.querySelector('.n3a-ev-mod-txt')?.textContent,
      trocasQtd: trocas.length,
      t0De: trocas[0]?.querySelector('.n3a-ev-conta-de')?.textContent,
      t0Para: trocas[0]?.querySelector('.n3a-ev-conta-para')?.textContent,
      t0Mod: trocas[0]?.querySelector('.n3a-ev-mod-txt')?.textContent,
      t0Svg: Boolean(trocas[0]?.querySelector('.n3a-ev-ico svg.sim-ag')),
      t1De: trocas[1]?.querySelector('.n3a-ev-conta-de')?.textContent,
      t1Para: trocas[1]?.querySelector('.n3a-ev-conta-para')?.textContent,
      t1Mod: trocas[1]?.querySelector('.n3a-ev-mod-txt')?.textContent,
      divNormalQtd: divNormal.length,
      overflow,
      inlineStyles,
    };
  });

  assert(checksDesktop.recTitulo === 'O agente recusou o pedido', `titulo recusa: ${checksDesktop.recTitulo}`);
  assert(checksDesktop.recMod === 'neon', `modelo recusa: ${checksDesktop.recMod}`);
  assert(checksDesktop.recSvg, 'recusa deve ter icone SVG do provedor');
  assert(/4,9 mi tokens/i.test(checksDesktop.recMeta || ''), `meta recusa: ${checksDesktop.recMeta}`);
  assert(checksDesktop.limTitulo === 'Parou no limite de tokens', `titulo limite: ${checksDesktop.limTitulo}`);
  assert(checksDesktop.limMod === 'Opus 4.6', `modelo limite: ${checksDesktop.limMod}`);
  assert(checksDesktop.trocasQtd === 2, `trocasQtd: ${checksDesktop.trocasQtd}`);
  assert(checksDesktop.t0De === 'Conta f44a…99aa', `fallback curto t0De: ${checksDesktop.t0De}`);
  assert(checksDesktop.t0Para === 'Conta 71bc…ee11', `fallback curto t0Para: ${checksDesktop.t0Para}`);
  assert(checksDesktop.t0Mod === 'Opus 4.6', `t0Mod: ${checksDesktop.t0Mod}`);
  assert(checksDesktop.t0Svg, 'troca deve ter icone SVG do provedor');
  assert(checksDesktop.t1De === 'alonso40 (Ultra 1)', `t1De: ${checksDesktop.t1De}`);
  assert(checksDesktop.t1Para === 'alonso (Ultra 3)', `t1Para: ${checksDesktop.t1Para}`);
  assert(checksDesktop.t1Mod === 'neon', `t1Mod: ${checksDesktop.t1Mod}`);
  assert(checksDesktop.divNormalQtd === 1, `turno normal deve continuar simples: ${checksDesktop.divNormalQtd}`);
  assert(!checksDesktop.overflow, 'zero overflow horizontal desktop');
  assert(checksDesktop.inlineStyles === 0, 'zero estilo inline nos cartoes');

  // Re-aplicar atualizarDivisoresGasto não pode destruir o cartão de recusa!
  await page.evaluate(() => { window.conv.atualizarDivisoresGasto(); });
  await page.waitForTimeout(100);
  const recAindaVivo = await page.evaluate(() => Boolean(document.querySelector('.n3a-ev-recusa .n3a-ev-mod-pill svg.sim-ag')));
  assert(recAindaVivo, 'atualizarDivisoresGasto preservou o cartao rico');

  if (pastaPrints) {
    const lt = page.locator('.linha-tempo');
    await lt.evaluate((el) => { el.scrollTop = el.scrollHeight; });
    await page.waitForTimeout(150);
    await page.screenshot({ path: join(pastaPrints, 'depois-desktop-claro.png') });
  }

  // 2. Desktop escuro (DEPOIS)
  await page.goto(`${base}/depois?tema=escuro`, { waitUntil: 'domcontentloaded' });
  await page.waitForFunction(() => window.pronto === true, null, { timeout: 10000 });
  await page.waitForSelector('.n3a-ev-recusa', { timeout: 5000 });
  await page.waitForTimeout(250);
  if (pastaPrints) {
    const lt = page.locator('.linha-tempo');
    await lt.evaluate((el) => { el.scrollTop = el.scrollHeight; });
    await page.waitForTimeout(150);
    await page.screenshot({ path: join(pastaPrints, 'depois-desktop-escuro.png') });
  }

  // 3. Mobile 390x844 (DEPOIS)
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`${base}/depois?tema=claro`, { waitUntil: 'domcontentloaded' });
  await page.waitForFunction(() => window.pronto === true, null, { timeout: 10000 });
  await page.waitForSelector('.n3a-ev-recusa', { timeout: 5000 });
  await page.waitForTimeout(250);
  const mobileOverflow = await page.evaluate(() => {
    const docOv = document.documentElement.scrollWidth > document.documentElement.clientWidth;
    const lt = document.querySelector('.linha-tempo');
    const ltOv = lt ? lt.scrollWidth > lt.clientWidth + 1 : false;
    return { docOv, ltOv };
  });
  assert(!mobileOverflow.docOv && !mobileOverflow.ltOv, `overflow mobile 390px: ${JSON.stringify(mobileOverflow)}`);
  if (pastaPrints) {
    const lt = page.locator('.linha-tempo');
    await lt.evaluate((el) => { el.scrollTop = el.scrollHeight; });
    await page.waitForTimeout(150);
    await page.screenshot({ path: join(pastaPrints, 'depois-mobile-390.png') });
  }

  // 4. Capturas ANTES (desktop claro, desktop escuro, mobile 390px) para o estudo Antes x Depois
  if (pastaPrints) {
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto(`${base}/antes?tema=claro`, { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(150);
    await page.screenshot({ path: join(pastaPrints, 'antes-desktop-claro.png') });

    await page.goto(`${base}/antes?tema=escuro`, { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(150);
    await page.screenshot({ path: join(pastaPrints, 'antes-desktop-escuro.png') });

    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(`${base}/antes?tema=claro`, { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(150);
    await page.screenshot({ path: join(pastaPrints, 'antes-mobile-390.png') });
  }

  assert(erros.length === 0, `erros no navegador:\n${erros.join('\n')}`);
  console.log('OK: todos os checks visuais Playwright (desktop claro/escuro + 390px) passaram com 0 erros.');
} finally {
  await browser.close();
  srv.close();
}
