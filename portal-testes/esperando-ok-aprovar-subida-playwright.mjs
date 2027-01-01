#!/usr/bin/env node
// CorpPane · Prova real no Chromium (desktop 1440×900 e celular 390×844, claro e escuro OKLCH):
// 1) Por ti › Esperando teu ok exibe detalhe de espera + botão "Aprovar subida" (entrega pronta e chat sem entrega).
// 2) Conversas exibe botão "Aprovar subida" nos cartões esperando ok pra subir sem sobrepor ⋯ e com alvo >= 44 px no celular.
// 3) Conversa aberta exibe faixa acima do compositor com "Aprovar subida"; enviar mensagem limpa o status na hora.
// 4) Sempre: 0 overflow-x, 0 atributo style, 0 erro JS/console, alvos >= 44 px no 390 px.
//
// Uso:
//   node portal-testes/esperando-ok-aprovar-subida-playwright.mjs --saida <dir> [--antes]

import { mkdirSync, existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const SAIDA = argDe('--saida') || '/tmp/esperando-ok-prints';
const MODO_ANTES = argv.includes('--antes');
const SERVIDOR_MOD = argDe('--servidor')
  ? pathToFileURL(resolve(argDe('--servidor'))).href
  : new URL('./n3a-servidor.mjs', import.meta.url).href;
mkdirSync(SAIDA, { recursive: true });

const { criarServidorN3a } = await import(SERVIDOR_MOD);

async function carregarPlaywright() {
  try {
    const m = await import('playwright');
    if (m.chromium) return m;
  } catch { /* fallback */ }
  return createRequire(import.meta.url)('playwright');
}

function chromeLocal() {
  if (process.env.PLAYWRIGHT_CHROME_PATH && existsSync(process.env.PLAYWRIGHT_CHROME_PATH)) {
    return process.env.PLAYWRIGHT_CHROME_PATH;
  }
  for (const p of [
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
  ]) {
    if (existsSync(p)) return p;
  }
  return undefined;
}

const { chromium } = await carregarPlaywright();
const execPath = chromeLocal();
const browser = await chromium.launch(execPath ? { executablePath: execPath } : {});

let total = 0;
let falhas = 0;

async function rodada(nome, largura, altura, tema) {
  const linhas = [];
  const conferir = (ok, msg) => {
    total++;
    if (!ok) falhas++;
    linhas.push(`${ok ? 'ok  ' : 'FALHA'} ${nome}: ${msg}`);
  };
  const celular = largura <= 720;
  const sim = criarServidorN3a();
  const alvo = await sim.escutar();
  sim.n3a.estado.duvidas.splice(0);
  sim.n3a.estado.avisos.splice(0);
  sim.n3a.estado.envios.splice(0);

  const agora = Date.now();
  const entregaPronta = {
    id: 2761,
    conversa_id: 106226,
    sessao: 's-ent-2761',
    produto: 'nota-do-afiliado',
    repo: 'CssEoCAO/nota-do-afiliado',
    branch: 'fix/nota-admin-vendedores-d1',
    sha: '68392dcd11111111111111111111111111111111',
    muda: 'Corrige filtro admin D1 de vendedores',
    sobe: 'release',
    migracao: '',
    estado: 'pronta',
    criado_em: agora - 180000,
    atualizado_em: agora - 60000,
  };
  const entregaNoAr = {
    id: 2765,
    conversa_id: 106262,
    sessao: 's-ja-subiu',
    produto: 'nota-do-afiliado',
    repo: 'CssEoCAO/nota-do-afiliado',
    branch: 'feat/nota-seo-cluster-nbs-sefin',
    sha: 'a6c77e9a31111111111111111111111111111111',
    muda: 'Consolida cluster SEO fiscal 170601',
    sobe: 'release',
    migracao: '',
    estado: 'no_ar',
    criado_em: agora - 600000,
    atualizado_em: agora - 120000,
    fim_em: agora - 120000,
  };
  const entregasEstado = [entregaPronta, entregaNoAr];

  const semearSessao = (id, titulo, agente, orq) => {
    const s = sim.mundo.criarSessao({
      no: 'no-estacao',
      dono: 'ana',
      agente,
      perfil: 'pessoal',
      pasta: '/srv/trabalho/corppane',
      modo: { classe: 'pergunta_sempre' },
      titulo,
      sessao: id,
      area: 'trabalho',
    });
    sim.mundo.mudarEstado(s, 'livre');
    s.orq = orq;
    return s;
  };
  // Limpa sessões default e semeia cenário realista
  sim.mundo.sessoes.clear();
  semearSessao('s-ent-2761', '@dev-nota · Filtro admin vendedores D1', 'claude', {
    conversa_id: 106226,
    situacao: 'esperando',
    espera: 'Aprovação/subida da entrega #2761 (fix/nota-admin-vendedores-d1 @ 68392dcd) na aba Subir',
    esperando_ok: true,
    motivo_espera: 'subir',
  });
  semearSessao('s-chat-subir', '@dev-bot · Subir ajuste webhook Telegram', 'claude', {
    conversa_id: 106300,
    situacao: 'esperando',
    espera: 'Aguardando teu ok para declarar e subir o fix de retry no Worker',
    esperando_ok: true,
    motivo_espera: 'subir',
  });
  semearSessao('s-enviar-ok', '@nerd-site · Ajuste contraste botão WhatsApp', 'claude', {
    conversa_id: 106310,
    situacao: 'esperando',
    espera: 'Aguardando teu ok para subir ajuste de contraste na LP',
    esperando_ok: true,
    motivo_espera: 'subir',
  });
  // No modo ANTES, simula a conversa cuja entrega #2765 já foi no_ar mas o backend antigo mantinha esperando_ok=true.
  // No modo DEPOIS, o backend reconcilia para concluida / esperando_ok=false.
  semearSessao('s-ja-subiu', '@dev-nota · SEO cluster fiscal 170601 (#2765)', 'claude', MODO_ANTES ? {
    conversa_id: 106262,
    situacao: 'esperando',
    espera: 'Aprovação/subida da entrega #2765 (já no ar, mas presa em Esperando teu ok)',
    esperando_ok: true,
    motivo_espera: 'subir',
  } : {
    conversa_id: 106262,
    situacao: 'concluida',
    espera: '',
    esperando_ok: false,
    motivo_espera: null,
  });

  const ctx = await browser.newContext({
    viewport: { width: largura, height: altura },
    colorScheme: tema === 'escuro' ? 'dark' : 'light',
    hasTouch: celular,
  });
  const page = await ctx.newPage();
  page.setDefaultTimeout(12000);
  const erros = [];
  const chamadas = [];
  page.on('pageerror', (e) => erros.push(`pageerror: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error' && !/status of (401|404)/.test(m.text())) erros.push(m.text());
  });

  await page.route('**/api/orq/estado**', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        ok: true,
        entregas: entregasEstado,
        lotes: [],
        duvidas: [],
        avisos: [],
        conversas: [],
      }),
    });
  });
  await page.route('**/api/orq/subidas/lotes/aprovar', async (route) => {
    const body = JSON.parse(route.request().postData() || '{}');
    chamadas.push({ rota: 'lotes/aprovar', body });
    entregaPronta.estado = 'aprovada';
    await route.fulfill({
      status: 201,
      contentType: 'application/json',
      body: JSON.stringify({ ok: true, lote_id: 501 }),
    });
  });
  await page.route('**/api/orq/subidas/lotes/501/mandar', async (route) => {
    chamadas.push({ rota: 'lotes/501/mandar' });
    entregaPronta.estado = 'subindo';
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ ok: true, lote_id: 501 }),
    });
  });
  await page.route('**/api/v1/sessoes/*/mensagens', async (route) => {
    const url = new URL(route.request().url());
    const body = JSON.parse(route.request().postData() || '{}');
    chamadas.push({ rota: url.pathname, body });
    const sid = url.pathname.split('/')[4];
    const s = sim.mundo.sessoes.get(sid);
    if (s && s.orq && !MODO_ANTES) {
      s.orq = { ...s.orq, situacao: 'trabalhando', espera: '', esperando_ok: false, motivo_espera: null };
    }
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ ok: true, resultado: { situacao: 'entregue_agora' } }),
    });
  });

  const pref = MODO_ANTES ? 'antes' : 'depois';
  const print = (arq) => page.screenshot({ path: join(SAIDA, `${pref}-${arq}-${nome}.png`), caret: 'initial' });
  const medir = async (rotulo, seletor) => {
    const m = await page.evaluate((sel) => {
      const doc = document.documentElement;
      const raiz = document.querySelector(sel);
      if (!raiz) return { sw: doc.scrollWidth, cw: doc.clientWidth, dentro: false, vazam: 1, inline: 0, baixos: ['raiz ausente'] };
      const r = raiz.getBoundingClientRect();
      const bts = [...raiz.querySelectorAll('.n3a-ok-acoes .botao, .n3a-subir-conv-acoes .botao, [data-acao="conv-aprovar-subida"]')]
        .filter((b) => !b.hidden && b.getBoundingClientRect().width > 0);
      return {
        sw: doc.scrollWidth,
        cw: doc.clientWidth,
        dentro: r.left >= -0.5 && r.right <= doc.clientWidth + 0.5 && raiz.scrollWidth <= raiz.clientWidth + 1,
        vazam: [...raiz.querySelectorAll('*')].filter((el) => {
          const br = el.getBoundingClientRect();
          return br.width > 0 && br.right > doc.clientWidth + 1.5;
        }).length,
        inline: document.querySelectorAll('[style]').length,
        baixos: bts.filter((b) => b.getBoundingClientRect().height < 43.5)
          .map((b) => `${b.textContent.trim().slice(0, 22)}=${Math.round(b.getBoundingClientRect().height)}`),
      };
    }, seletor);
    conferir(m.sw <= m.cw && m.dentro && m.vazam === 0, `${rotulo}: 0 overflow-x (${m.sw}<=${m.cw}, ${m.vazam} fora)`);
    conferir(m.inline === 0, `${rotulo}: 0 atributo style`);
    if (celular && !MODO_ANTES) conferir(m.baixos.length === 0, `${rotulo}: alvos >= 44 px (${m.baixos.join(', ') || 'ok'})`);
  };

  try {
    await page.addInitScript((t) => {
      try {
        localStorage.setItem('portal.tema', t);
      } catch { /* ok */ }
    }, tema);
    await page.goto(`${alvo}/por-ti`, { waitUntil: 'domcontentloaded' });
    await page.locator('#acesso input[name="pessoa"]').fill('ana');
    await page.locator('#acesso input[name="senha"]').fill(sim.credenciais.senha);
    await page.locator('#acesso button[type="submit"]').first().click();
    await page.locator('#casca:not([hidden])').waitFor();

    // 1) Por ti › Esperando teu ok
    await page.locator('[data-secao-porti="esperando-ok"]').waitFor();
    await page.waitForTimeout(250);
    await print('01-porti-esperando-ok');
    await medir('Por ti › Esperando ok', '#vista-porti');

    if (!MODO_ANTES) {
      conferir(await page.locator('[data-esperando-ok-item="ses:s-ja-subiu"]').count() === 0, 'entrega #2765 já no_ar NÃO aparece em Esperando teu ok');
      const btEnt = page.locator('[data-esperando-ok-item="ent:2761"] [data-acao="ok-aprovar-subida"]');
      conferir(await btEnt.isVisible(), 'Por ti: botão Aprovar subida visível na entrega #2761');
      const btChat = page.locator('[data-esperando-ok-item="ses:s-chat-subir"] [data-acao="ok-aprovar-subida"]');
      conferir(await btChat.isVisible(), 'Por ti: botão Aprovar subida visível no chat esperando ok pra subir');

      // Aprova entrega #2761 via diálogo de confirmação
      await btEnt.click();
      await page.locator('dialog[open]').waitFor();
      conferir((await page.locator('dialog[open]').innerText()).includes('68392dcd11'), 'diálogo confirma commit SHA antes de aprovar');
      await page.locator('dialog[open] button.primario').click();
      await page.locator('[data-esperando-ok-item="ent:2761"]').waitFor({ state: 'detached' });
      conferir(chamadas.some((c) => c.rota === 'lotes/aprovar'), 'chamou /api/orq/subidas/lotes/aprovar');
      conferir(chamadas.some((c) => c.rota === 'lotes/501/mandar'), 'chamou /api/orq/subidas/lotes/501/mandar');

      // Aprova chat-only s-chat-subir
      await btChat.click();
      await page.locator('dialog[open]').waitFor();
      await page.locator('dialog[open] button.primario').click();
      await page.locator('[data-esperando-ok-item="ses:s-chat-subir"]').waitFor({ state: 'detached' });
      conferir(
        chamadas.some((c) => c.rota === '/api/v1/sessoes/s-chat-subir/mensagens' && c.body.texto === 'Aprovado, pode subir.'),
        'enviou "Aprovado, pode subir." e removeu cartão da lista',
      );
    }

    // 2) Vista Conversas (navegação SPA real -> botão Aprovar subida no cartão)
    const navConv = celular
      ? page.locator('#mob-nav-conversas')
      : page.locator('#aba-conversas');
    await navConv.click();
    await page.locator('#vista-conversas [data-sessao="s-enviar-ok"]').waitFor();
    if (!MODO_ANTES) {
      await page.locator('#vista-conversas [data-acao="conv-aprovar-subida"]:not([hidden])').first().waitFor({ timeout: 5000 });
    }
    await page.waitForTimeout(250);
    await print('02-conversas-lista');
    await medir('Conversas', '#vista-conversas');
    if (!MODO_ANTES) {
      const btConv = page.locator('#vista-conversas [data-acao="conv-aprovar-subida"]:not([hidden])').first();
      conferir(await btConv.isVisible(), 'Conversas: botão Aprovar subida visível no cartão');
    }

    // 3) Conversa aberta: faixa acima do compositor + envio limpa status imediatamente
    await page.locator('#vista-conversas .cartao-sessao[data-sessao="s-enviar-ok"]').click();
    await page.locator('#conversa:not([hidden])').waitFor();
    await page.waitForTimeout(350);
    await print('03-conversa-aberta');
    if (!MODO_ANTES) {
      const faixa = page.locator('#conversa [data-n3a-subir-ok="1"]');
      conferir(await faixa.isVisible(), 'Conversa aberta: faixa Esperando ok · Subir visível acima do compositor');
      conferir(await faixa.locator('[data-acao="conv-topo-aprovar-subida"]').isVisible(), 'Conversa aberta: botão Aprovar subida visível');
      await medir('Conversa aberta', '#conversa');

      // Envia mensagem na conversa -> faixa e status somem imediatamente
      const campo = page.locator('#conversa textarea').first();
      await campo.fill('Pode subir assim mesmo');
      await page.locator('#conversa [data-acao="enviar"]').click();
      await faixa.waitFor({ state: 'hidden' });
      conferir(await faixa.isHidden(), 'após enviar mensagem, faixa Esperando ok · Subir desapareceu na hora');
      await print('04-conversa-apos-enviar');
    }

    conferir(erros.length === 0, `0 erros JS/console (${erros.join(' | ') || 'ok'})`);
  } finally {
    await ctx.close();
    await sim.fechar();
  }
  console.log(linhas.join('\n'));
}

try {
  await rodada('desktop-claro', 1440, 900, 'claro');
  await rodada('desktop-escuro', 1440, 900, 'escuro');
  await rodada('mobile-390-claro', 390, 844, 'claro');
  await rodada('mobile-390-escuro', 390, 844, 'escuro');
} finally {
  await browser.close();
}

console.log(`\nResumo (${MODO_ANTES ? 'ANTES' : 'DEPOIS'}): ${total - falhas}/${total} OK (${falhas} falhas)`);
if (falhas > 0) process.exit(1);
