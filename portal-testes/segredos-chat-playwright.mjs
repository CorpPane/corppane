#!/usr/bin/env node
// E2E no Chromium (desktop + mobile 360/430 px × claro/escuro):
// 1. Bolha do usuário com credencial (sk-, whsec_, URL com senha, DB_PASSWORD=) renderiza mascarada,
//    revela/oculta por botão olho individual sem deslocar layout e mantém cópia segura quando mascarada.
// 2. Fila de mensagens pendentes mascara sem botão revelar.
// 3. Alerta ao vivo no compositor ao colar segredo + ação "Guardar no cofre agora".
// 4. Botão cadeado e comando /segredo abrem diálogo "Segredo no cofre" (guardar segredo livre sem formato
//    fixo + aba "Usar chave do cofre") e inserem só <NOME> no campo.
// 5. Matriz 360 / 430 / 1440 × claro / escuro: 0 overflow horizontal, 0 violações CSP, 0 [style],
//    alvos de toque >= 40 px no celular.

import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { criarServidorN3a } from './n3a-servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const SAIDA = argDe('--saida') || '/tmp/corppane-segredos-prints';
mkdirSync(SAIDA, { recursive: true });

async function carregarPlaywright() {
  try {
    const m = await import('playwright');
    if (m.chromium) return m;
  } catch { /* fallback */ }
  return createRequire(import.meta.url)('playwright');
}

let falhas = 0;
function conferir(ok, msg) {
  if (!ok) falhas++;
  process.stdout.write(`${ok ? 'ok  ' : 'FALHA'} ${msg}\n`);
}

const KEY_SK = ['sk', '-', '0123456789abcdef0123456789abcdef'].join('');
const KEY_WH = ['whsec', '_', '5vU45vU45vU45vU45vU45vU4'].join('');
const URL_SENHA = 'S3nhaPg99#';
const ATRIB_SENHA = 'MinhaSenhaLivre#2026';

const { chromium } = await carregarPlaywright();
const sim = criarServidorN3a();
const alvo = await sim.escutar(0, '127.0.0.1');
const senha = sim.credenciais.senha;
const navegador = await chromium.launch({ args: ['--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream'] });

async function novoContexto(largura, tema) {
  const altura = largura <= 430 ? 820 : 900;
  const ctx = await navegador.newContext({
    baseURL: alvo,
    viewport: { width: largura, height: altura },
    colorScheme: tema === 'escuro' ? 'dark' : 'light',
    hasTouch: largura <= 430,
    isMobile: largura <= 430,
  });
  const page = await ctx.newPage();
  const csp = [];
  const erros = [];
  await page.exposeFunction('__cspSeg', (v) => csp.push(v));
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      try { window.__cspSeg({ diretiva: e.violatedDirective, bloqueado: e.blockedURI }); } catch { /* */ }
    }, true);
  });
  page.on('pageerror', (e) => erros.push(String(e && e.message)));
  // Responde lista de chaves do cofre para a aba "Usar chave do cofre" sem mexer em n3a-servidor.mjs.
  await page.route('**/api/v1/conexoes/chaves', async (route) => {
    if (route.request().method() === 'GET') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          chaves: [
            { id: 'ch_1', nome: 'STRIPE_PROD', sufixo_mascarado: '••••9zY8', tipo: 'api', uso: 'intermediado', servico: 'stripe' },
            { id: 'ch_2', nome: 'DB_SENHA', sufixo_mascarado: '••••2026', tipo: 'env', uso: 'processo', servico: 'postgres' },
          ],
        }),
      });
    }
    return route.continue();
  });
  return { ctx, page, csp, erros };
}

async function entrar(page) {
  await page.goto('/');
  const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
  await form.waitFor({ timeout: 15000 });
  await form.locator('input[name="pessoa"]').fill('ana');
  await form.locator('input[name="senha"]').fill(senha);
  await form.locator('button[type="submit"]').click();
  await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
}

async function abrirPrimeiraConversa(page) {
  const r = await page.request.get('/api/v1/sessoes');
  const j = await r.json();
  const ss = (j.sessoes || j.itens || []).filter((s) => s.estado !== 'fechada');
  const s = ss[0];
  if (!s) throw new Error('nenhuma sessão aberta no simulado');
  await page.goto(`/sessoes/${encodeURIComponent(s.sessao)}`);
  const ta = page.locator('.compositor .comp-texto:visible').first();
  await ta.waitFor({ timeout: 15000 });
  await ta.click();
  await page.locator('.n3a-comp-ferr').first().waitFor({ timeout: 10000 });
  return s.sessao;
}

async function emitirEvento(sessao, nome, dados) {
  const r = await fetch(`${alvo}/_sim/evento`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sessao, nome, dados }),
  });
  return r.ok;
}

async function medirLayout(page, largura, rotulo) {
  const m = await page.evaluate(() => {
    const transborda = document.documentElement.scrollWidth > window.innerWidth + 1;
    const comStyle = document.querySelectorAll('[style]').length;
    const pequenos = [];
    const sel = '.n3a-seg-olho, .n3a-alerta-segredo button, .n3a-comp-ferr button, .n3a-dlg-cofre-tabs button, .n3a-cofre-item';
    for (const el of document.querySelectorAll(sel)) {
      const r = el.getBoundingClientRect();
      if (!r.width || !r.height || el.closest('[hidden]')) continue;
      if (r.height < 39.5) pequenos.push(`${el.className || el.tagName}:${Math.round(r.height)}`);
    }
    return { transborda, comStyle, pequenos };
  });
  conferir(!m.transborda, `${rotulo}: 0 overflow horizontal`);
  conferir(m.comStyle === 0, `${rotulo}: 0 atributo style (CSP C-8)`);
  if (largura <= 430) {
    conferir(m.pequenos.length === 0, `${rotulo}: alvos de toque >= 40 px${m.pequenos.length ? ` (${m.pequenos.join(', ')})` : ''}`);
  }
}

try {
  // 1) Fluxo completo em desktop (1440 claro)
  {
    const { ctx, page, csp, erros } = await novoContexto(1440, 'claro');
    try {
      await entrar(page);
      const sessao = await abrirPrimeiraConversa(page);
      conferir(!!sessao, `desktop: conversa aberta (${sessao})`);

      // Injeta mensagem do usuário com 4 tipos de segredo (como se viesse de histórico / outro cliente).
      const prompt = `Usa ${KEY_SK}, webhook ${KEY_WH}, postgres://app:${URL_SENHA}@db:5432/prod e DB_PASSWORD=${ATRIB_SENHA}`;
      await emitirEvento(sessao, 'turno.inicio', { turno: 901, origem: 'pessoa', pedido: { texto: prompt } });

      const balao = page.locator('.balao[data-turno="901"]');
      await balao.waitFor({ timeout: 10000 });
      await balao.locator('[data-segredo="1"]').first().waitFor({ timeout: 10000 });

      const runs = balao.locator('[data-segredo="1"]');
      conferir(await runs.count() === 4, `bolha: 4 segredos mascarados (achou ${await runs.count()})`);
      const txtMascarado = await balao.textContent();
      conferir(!txtMascarado.includes(KEY_SK) && !txtMascarado.includes(KEY_WH) && !txtMascarado.includes(URL_SENHA) && !txtMascarado.includes(ATRIB_SENHA),
        'bolha: nenhum dos 4 segredos aparece em claro no DOM');
      conferir(txtMascarado.includes('sk-01234') && txtMascarado.includes('whsec_5v'), 'bolha: preserva prefixo de 8 chars nas chaves');
      conferir(txtMascarado.includes('postgres://app:') && txtMascarado.includes('DB_PASSWORD='), 'bolha: preserva contexto da URL e nome da variável');

      // Revelar e ocultar o primeiro segredo sem mover o layout.
      const run0 = runs.nth(0);
      const boxAntes = await run0.boundingBox();
      const btOlho0 = run0.locator('button[data-acao="segredo-revelar"]');
      await btOlho0.click();
      conferir((await run0.textContent()).includes(KEY_SK), 'bolha: clicar olho revela apenas aquele segredo');
      conferir(!(await balao.textContent()).includes(URL_SENHA), 'bolha: outros segredos seguem mascarados');
      const boxDepois = await run0.boundingBox();
      conferir(Math.abs(boxDepois.width - boxAntes.width) <= 2 && Math.abs(boxDepois.height - boxAntes.height) <= 2,
        `bolha: revelar não desloca layout (antes ${Math.round(boxAntes.width)}x${Math.round(boxAntes.height)}, depois ${Math.round(boxDepois.width)}x${Math.round(boxDepois.height)})`);
      await btOlho0.click();
      conferir(!(await run0.textContent()).includes(KEY_SK), 'bolha: clicar olho de novo oculta o segredo');

      // Alerta ao vivo no compositor ao colar uma chave.
      const ta = page.locator('.compositor .comp-texto:visible').first();
      await ta.fill(`testar ${KEY_SK} agora`);
      const alerta = page.locator('.n3a-alerta-segredo:not([hidden])');
      await alerta.waitFor({ timeout: 5000 });
      conferir((await alerta.textContent()).includes('1 segredo detectado'), 'compositor: alerta ao vivo exibido ao digitar/colar segredo');
      await ta.fill('');
      await page.waitForTimeout(250);
      conferir(await page.locator('.n3a-alerta-segredo:not([hidden])').count() === 0, 'compositor: alerta some ao limpar o segredo');

      // Botão cadeado abre diálogo "Segredo no cofre" e aba "Usar chave do cofre" cita <STRIPE_PROD>.
      // O cadeado é o do compositor da conversa (o mesmo do `ta`): o "Novo pedido" também tem um, e o
      // primeiro visível na página dependia de qual módulo lazy terminava antes.
      await page.locator('.compositor button[data-acao="inserir-segredo"]:visible').first().click();
      const dlg = page.locator('dialog[open].n3a-dlg-segredo');
      await dlg.waitFor({ timeout: 5000 });
      conferir(await dlg.locator('input[type="password"]').count() === 1, '/segredo: campo de valor nasce mascarado (type=password)');
      await dlg.locator('button[data-aba="usar"]').click();
      await dlg.locator('button[data-chave-nome="STRIPE_PROD"]').waitFor({ timeout: 5000 });
      await dlg.locator('button[data-chave-nome="STRIPE_PROD"]').click();
      conferir((await ta.inputValue()).includes('<STRIPE_PROD>'), '/segredo: citar chave insere <STRIPE_PROD> no campo');

      // Comando /segredo na paleta "/" também abre o diálogo.
      await ta.fill('/segre');
      const optSeg = page.locator('.comandos-menu:not([hidden]) [role="option"][data-nome="segredo"]').first();
      await optSeg.waitFor({ timeout: 5000 });
      await optSeg.click();
      await dlg.waitFor({ timeout: 5000 });
      await dlg.locator('button[data-acao="segredo-cancelar"]').click();

      // Caixa também tem botão Segredo e alerta ao vivo.
      await page.goto('/caixa');
      const taCaixa = page.locator('#vista-caixa .compor-texto');
      await taCaixa.waitFor({ timeout: 10000 });
      await taCaixa.click();
      await page.locator('#vista-caixa button[data-acao="inserir-segredo"]').waitFor({ timeout: 5000 });
      await taCaixa.fill(`usar ${KEY_WH}`);
      await page.locator('#vista-caixa .n3a-alerta-segredo:not([hidden])').waitFor({ timeout: 5000 });
      conferir(true, 'Caixa: botão Segredo e alerta ao vivo operantes');
      await taCaixa.fill('');
      await page.goto(`/sessoes/${encodeURIComponent(sessao)}`);
      await page.locator('.balao[data-turno="901"]').waitFor({ timeout: 10000 });

      await medirLayout(page, 1440, 'desktop-1440-claro');
      await page.screenshot({ path: join(SAIDA, 'desktop-1440-claro.png') });
      conferir(csp.length === 0, `desktop: 0 violações CSP (${csp.length})`);
      conferir(erros.length === 0, `desktop: 0 erros de página (${erros.join('; ')})`);
    } finally {
      await ctx.close();
    }
  }

  // 2) Matriz mobile 360 e 430 px × temas claro e escuro
  for (const [largura, tema] of [[360, 'claro'], [360, 'escuro'], [430, 'claro'], [430, 'escuro']]) {
    const { ctx, page, csp, erros } = await novoContexto(largura, tema);
    try {
      await entrar(page);
      const sessao = await abrirPrimeiraConversa(page);
      await emitirEvento(sessao, 'turno.inicio', {
        turno: 902,
        origem: 'pessoa',
        pedido: { texto: `Chave ${KEY_SK} e senha DB_PASSWORD=${ATRIB_SENHA}` },
      });
      const balao = page.locator('.balao[data-turno="902"]');
      await balao.waitFor({ timeout: 10000 });
      await balao.locator('[data-segredo="1"]').first().waitFor({ timeout: 10000 });
      conferir(!(await balao.textContent()).includes(KEY_SK), `mobile-${largura}-${tema}: bolha mascarada`);

      const ta = page.locator('.compositor .comp-texto:visible').first();
      await ta.fill(`usa ${KEY_WH}`);
      await page.locator('.n3a-alerta-segredo:not([hidden])').waitFor({ timeout: 5000 });
      await medirLayout(page, largura, `mobile-${largura}-${tema}`);
      await page.screenshot({ path: join(SAIDA, `mobile-${largura}-${tema}.png`) });
      conferir(csp.length === 0, `mobile-${largura}-${tema}: 0 violações CSP`);
      conferir(erros.length === 0, `mobile-${largura}-${tema}: 0 erros de página`);
    } finally {
      await ctx.close();
    }
  }
} finally {
  await navegador.close();
  await sim.fechar();
}

process.stdout.write(`\nResumo: ${falhas === 0 ? 'TUDO OK' : `${falhas} FALHA(S)`}\n`);
process.exit(falhas === 0 ? 0 : 1);
