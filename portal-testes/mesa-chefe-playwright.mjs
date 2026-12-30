#!/usr/bin/env node
// E2E + auditoria visual/responsiva do Modo Mesa do Chefe no Chrome real.
// Matriz: 360 / 390 / 430 / 1440 × claro / escuro (zero overflow, 0 pageerror, 0 style=,
// alvos >= 44 px no mobile, abertura pela barra lateral e pelo topo mobile, fluxo completo de
// dúvida -> confirmação 3 s -> cancelar -> trocar pra Caixa -> responder dúvida -> conferir concluído -> fila vazia -> Esc).

import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import { criarServidorN3a } from './n3a-servidor.mjs';

async function carregarPlaywright() {
  try {
    const m = await import('playwright');
    if (m.chromium) return m;
  } catch { /* fallback require */ }
  return createRequire(import.meta.url)('playwright');
}

const esperar = (ms) => new Promise((r) => setTimeout(r, ms));
let falhas = 0;
function conferir(ok, msg) {
  if (!ok) falhas++;
  process.stdout.write(`${ok ? 'ok  ' : 'FALHA'} ${msg}\n`);
}

const { chromium } = await carregarPlaywright();
const sim = criarServidorN3a();
const alvo = await sim.escutar(0, '127.0.0.1');
const senha = sim.credenciais.senha;

let duvidasMock = [
  {
    id: 'duv-mc-1',
    titulo: 'Escolher provedor de voz',
    pergunta: 'Qual provedor ativar primeiro na fila de voz?',
    opcoes: [
      { id: 'op-1', rotulo: 'ElevenLabs' },
      { id: 'op-2', rotulo: 'OpenAI TTS' },
    ],
    contexto: 'Ambos já estão com chave no cofre.',
    conversa_id: 901,
    area: 'trabalho',
    agente: 'antigravity',
    criada_em: new Date().toISOString(),
    respondida: false,
    resumo: 'sha-mc-1',
    pode_responder: true,
  },
];

const chromeSistema = ['/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/opt/google/chrome/chrome'].find((p) => existsSync(p));
const navegador = await chromium.launch({
  ...(chromeSistema ? { executablePath: chromeSistema } : {}),
  args: ['--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream'],
});

try {
  const ctx = await navegador.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  const errosPagina = [];
  page.on('pageerror', (e) => errosPagina.push(String(e)));

  const chamadas = [];
  await page.route('**/api/orq/estado**', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        ok: true,
        funcionarios: [
          { id: 1, slug: 'dev-infra', nome: 'Engenheiro Infra', cargo: 'SO & Latência' },
          { id: 2, slug: 'pesquisador', nome: 'Pesquisador', cargo: 'Radar & SEO' },
        ],
        duvidas: [],
        conversas: [
          {
            id: 901,
            sessao: 'ses-mc-901',
            titulo: 'Escolher provedor de voz',
            funcionario_id: 1,
            agente: 'antigravity',
            modelo: 'gemini-3-pro',
            situacao: 'esperando',
            area: 'trabalho',
          },
          {
            id: 902,
            sessao: 'ses-mc-902',
            titulo: 'Relatório semanal de latência',
            funcionario_id: 2,
            agente: 'antigravity',
            modelo: 'claude-sonnet-4',
            situacao: 'concluida',
            conferir: true,
            resumo: 'Latência p50 caiu 18% após o ajuste do cache.',
            area: 'trabalho',
            atualizado_em: Date.now(),
          },
        ],
        entregas: [{ id: 12, estado: 'pronta', produto: 'corppane', muda: 'Mesa do Chefe' }],
      }),
    });
  });

  await page.route('**/api/orq/equipe**', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        ok: true,
        funcionarios: [
          { slug: 'dev-infra', nome: 'Engenheiro Infra', cargo: 'SO & Latência' },
          { slug: 'pesquisador', nome: 'Pesquisador', cargo: 'Radar & SEO' },
        ],
      }),
    });
  });

  await page.route('**/api/v1/config/voz', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        ok: true,
        tts: { modo: 'navegador', provedor: 'navegador', velocidade: 1, metodos: [{ id: 't1', provedor: 'navegador', ativo: true, velocidade: 1 }] },
        stt: { modo: 'local', provedor: 'local', metodos: [{ id: 's1', provedor: 'local', ativo: true }] },
        idioma: 'pt-BR',
      }),
    });
  });

  await page.route('**/api/v1/voz/falar', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ ok: true, modo: 'navegador', provedor: 'navegador', texto: 'ok', idioma: 'pt-BR', velocidade: 1 }),
    });
  });

  await page.route('**/api/orq/conversas/conferir-todas', async (route) => {
    const body = route.request().postDataJSON();
    chamadas.push({ rota: 'conferir-todas', body });
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, marcadas: 1 }) });
  });

  await page.route('**/api/orq/itens', async (route) => {
    if (route.request().method() === 'POST') {
      const body = route.request().postDataJSON();
      chamadas.push({ rota: 'caixa', body });
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, item: { id: 999 } }) });
      return;
    }
    await route.continue();
  });

  await page.route('**/api/v1/por-ti/duvidas**', async (route) => {
    if (route.request().method() === 'GET') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ ok: true, duvidas: duvidasMock }),
      });
      return;
    }
    await route.continue();
  });

  await page.route('**/api/v1/por-ti/duvidas/*/responder', async (route) => {
    const body = route.request().postDataJSON();
    chamadas.push({ rota: 'responder-duvida', body });
    duvidasMock = [];
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, duvida: { id: 'duv-mc-1', respondida: true } }) });
  });

  // Login
  await page.goto(alvo, { waitUntil: 'networkidle' });
  const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
  await form.waitFor({ timeout: 10000 });
  await form.locator('input[name="pessoa"]').fill('ana');
  await form.locator('input[name="senha"]').fill(senha);
  await form.locator('button[type="submit"]').click();
  await page.locator('#casca:not([hidden])').waitFor({ timeout: 10000 });
  await page.waitForSelector('#aba-mesa-chefe', { timeout: 10000 });
  conferir(true, 'desktop: botão #aba-mesa-chefe injetado na barra lateral');

  // Regressão: badge mobile #mob-cont-mesa-chefe ancora no canto superior direito de #bt-mob-mesa-chefe
  // mesmo ANTES de mesa-chefe.css carregar (carregamento inicial no celular).
  const conferirBadgeMobile = async (fase) => {
    for (const [larg, alt] of [[360, 800], [390, 844], [430, 932]]) {
      await page.setViewportSize({ width: larg, height: alt });
      await esperar(80);
      const geo = await page.evaluate(() => {
        const bt = document.getElementById('bt-mob-mesa-chefe');
        const bg = document.getElementById('mob-cont-mesa-chefe');
        const cssLazy = Boolean(document.getElementById('css-lazy-mesa-chefe'));
        if (!bt || !bg) return { ok: false, motivo: 'elemento ausente', cssLazy };
        const eraOculto = bg.hidden;
        if (eraOculto) {
          bg.textContent = '17';
          bg.hidden = false;
        }
        const rb = bt.getBoundingClientRect();
        const rg = bg.getBoundingClientRect();
        const pos = getComputedStyle(bt).position;
        if (eraOculto) bg.hidden = true;
        return {
          ok: true,
          cssLazy,
          pos,
          bt: { l: rb.left, r: rb.right, t: rb.top, b: rb.bottom, w: rb.width, h: rb.height, cx: rb.left + rb.width / 2 },
          bg: { l: rg.left, r: rg.right, t: rg.top, b: rg.bottom, w: rg.width, h: rg.height, cx: rg.left + rg.width / 2 },
        };
      });
      conferir(
        geo.ok
        && geo.pos === 'relative'
        && geo.bg.cx >= geo.bt.cx
        && geo.bg.l >= geo.bt.l
        && geo.bg.r <= geo.bt.r + 4
        && geo.bg.t >= 0
        && geo.bg.b <= geo.bt.b,
        `${fase} ${larg}px: badge #mob-cont-mesa-chefe no canto superior direito de #bt-mob-mesa-chefe (pos=${geo.pos}, cssLazy=${geo.cssLazy}, bt=[${Math.round(geo.bt?.l ?? 0)}..${Math.round(geo.bt?.r ?? 0)}], bg=[${Math.round(geo.bg?.l ?? 0)}..${Math.round(geo.bg?.r ?? 0)}] top=${Math.round(geo.bg?.t ?? -1)})`,
      );
    }
    await page.setViewportSize({ width: 1440, height: 900 });
    await esperar(80);
  };
  await conferirBadgeMobile('antes-de-abrir-mesa');

  // Abre Mesa do Chefe pela barra lateral
  await page.click('#aba-mesa-chefe');
  await page.waitForSelector('#mesa-chefe-palco .mc-cartao[data-item-tipo="duvida"]', { timeout: 8000 });
  const identCartao = await page.textContent('#mesa-chefe-palco .mc-item-cab');
  const identFila = await page.textContent('#mesa-chefe-palco .mc-fila');
  conferir(
    /Engenheiro Infra/.test(identCartao || '') && /@dev-infra/.test(identCartao || '') && !/@antigravity/i.test(identFila || ''),
    'desktop: exibe agente real (@dev-infra / @pesquisador) em vez do provedor @antigravity',
  );

  // Ajusta volume pelo slider e alterna mudo
  await page.locator('[data-acao="mc-volume"]').fill('40');
  await page.locator('[data-acao="mc-volume"]').dispatchEvent('input');
  const pctDepois = await page.textContent('#mesa-chefe-palco .mc-vol-pct');
  conferir(pctDepois === '40%', `desktop: slider de volume atualiza para 40% (lido=${pctDepois})`);
  await page.click('[data-acao="mc-mudo"]');
  const mudoApos = await page.getAttribute('[data-acao="mc-mudo"]', 'aria-pressed');
  const pctMudo = await page.textContent('#mesa-chefe-palco .mc-vol-pct');
  conferir(mudoApos === 'true' && pctMudo === '0%', `desktop: botão mudo silencia (pressed=${mudoApos}, pct=${pctMudo})`);
  await page.click('[data-acao="mc-mudo"]');
  const pctVoltou = await page.textContent('#mesa-chefe-palco .mc-vol-pct');
  conferir(pctVoltou === '40%', `desktop: desmutar restaura volume anterior (pct=${pctVoltou})`);

  // Move dúvida para o final da fila -> concluído assume a frente; traz dúvida de volta pro topo
  await page.click('[data-acao="mc-final-fila"]');
  await page.waitForSelector('#mesa-chefe-palco .mc-cartao[data-item-tipo="concluido"]', { timeout: 4000 });
  const ordemDepoisFinal = await page.locator('#mesa-chefe-palco .mc-fila-item').evaluateAll((els) => els.map((e) => e.getAttribute('data-fila-chave')));
  conferir(
    ordemDepoisFinal[0] === 'concluido:902' && ordemDepoisFinal[1] === 'duvida:duv-mc-1',
    `desktop: Final da fila move dúvida para depois do concluído (${ordemDepoisFinal.join(' -> ')})`,
  );
  await page.click('[data-acao="mc-item-topo"][data-fila-alvo="duvida:duv-mc-1"]');
  await page.waitForSelector('#mesa-chefe-palco .mc-cartao[data-item-tipo="duvida"]', { timeout: 4000 });
  conferir(true, 'desktop: botão Topo traz a tarefa de volta para o início da fila');

  // Alterna modo Mãos livres <-> Toque pra falar
  const modoAntes = await page.getAttribute('[data-acao="mc-modo"]', 'aria-pressed');
  await page.click('[data-acao="mc-modo"]');
  const modoDepois = await page.getAttribute('[data-acao="mc-modo"]', 'aria-pressed');
  conferir(modoAntes === 'true' && modoDepois === 'false', 'desktop: alterna Mãos livres -> Toque pra falar');

  // Clica na opção 1 -> entra em confirmação -> cancela
  await page.click('[data-acao="mc-opcao"][data-opcao-indice="1"]');
  await page.waitForSelector('[data-mc-confirmacao="responder_duvida_opcao"]', { timeout: 4000 });
  await page.click('[data-acao="mc-cancelar-conf"]');
  await page.waitForSelector('[data-mc-confirmacao]', { state: 'detached', timeout: 4000 });
  conferir(chamadas.length === 0, 'desktop: cancelar confirmação aborta o envio');

  // Digita comando "caixa: ..." -> envia direto pra Caixa
  await page.fill('.mc-texto-rapido', 'caixa: revisar orçamento do servidor');
  await page.click('[data-acao="mc-enviar-texto"]');
  await page.waitForSelector('[data-mc-confirmacao="caixa"]', { timeout: 4000 });
  await page.click('[data-acao="mc-confirmar-agora"]');
  await esperar(250);
  conferir(chamadas.some((c) => c.rota === 'caixa' && /revisar orçamento/.test(c.body.texto)), 'desktop: comando "caixa:" despacha para POST /api/orq/itens');

  // Responde a dúvida com opção 1 e confirma agora
  await page.click('[data-acao="mc-opcao"][data-opcao-indice="1"]');
  await page.waitForSelector('[data-mc-confirmacao="responder_duvida_opcao"]', { timeout: 4000 });
  await page.click('[data-acao="mc-confirmar-agora"]');
  await page.waitForSelector('#mesa-chefe-palco .mc-cartao[data-item-tipo="concluido"]', { timeout: 6000 });
  conferir(chamadas.some((c) => c.rota === 'responder-duvida' && Array.isArray(c.body.opcoes) && c.body.opcoes[0] === 'op-1'), 'desktop: dúvida respondida e avançou para trabalho concluído');

  // Auditoria visual/responsiva em claro e escuro nos breakpoints 1440, 430, 390, 360
  for (const tema of ['claro', 'escuro']) {
    await page.evaluate((t) => document.documentElement.setAttribute('data-tema', t), tema);
    for (const larg of [1440, 430, 390, 360]) {
      await page.setViewportSize({ width: larg, height: larg < 600 ? 800 : 900 });
      await esperar(80);
      const met = await page.evaluate(() => {
        const doc = document.documentElement;
        const palco = document.getElementById('mesa-chefe-palco');
        const inlineStyle = palco ? palco.querySelectorAll('[style]').length : 0;
        const bts = palco ? [...palco.querySelectorAll('button')].filter((b) => b.offsetParent !== null) : [];
        const menorBt = bts.reduce((m, b) => Math.min(m, b.getBoundingClientRect().height), 999);
        return {
          overflowX: doc.scrollWidth > doc.clientWidth,
          scrollW: doc.scrollWidth,
          clientW: doc.clientWidth,
          inlineStyle,
          menorBt: Math.round(menorBt),
        };
      });
      conferir(!met.overflowX, `${tema} ${larg}px: zero overflow horizontal (${met.scrollW}/${met.clientW})`);
      conferir(met.inlineStyle === 0, `${tema} ${larg}px: zero atributos style inline`);
      if (larg <= 430) {
        conferir(met.menorBt >= 44, `${tema} ${larg}px: todos os botões >= 44 px (menor=${met.menorBt} px)`);
      }
    }
  }

  // Volta pra 1440, marca concluído como conferido -> cai na mesa livre
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.click('[data-acao="mc-conferir-direto"]');
  await page.waitForSelector('[data-mc-confirmacao="conferir"]', { timeout: 4000 });
  await page.click('[data-acao="mc-confirmar-agora"]');
  await page.waitForSelector('#mesa-chefe-palco .mc-vazio', { timeout: 6000 });
  conferir(chamadas.some((c) => c.rota === 'conferir-todas' && c.body.ids[0] === 902), 'desktop: concluído marcado como conferido e exibiu estado vazio');

  // Escape fecha e remove o palco
  await page.keyboard.press('Escape');
  await page.waitForSelector('#mesa-chefe-palco', { state: 'detached', timeout: 4000 });
  conferir(true, 'desktop: Escape fecha a Mesa do Chefe');

  // Mobile 360px: botão #bt-mob-mesa-chefe no topo abre a Mesa e mantém o badge à direita após carregar mesa-chefe.css
  await conferirBadgeMobile('depois-de-abrir-mesa');
  await page.setViewportSize({ width: 360, height: 800 });
  await esperar(80);
  const mobVis = await page.isVisible('#bt-mob-mesa-chefe');
  conferir(mobVis, 'mobile 360px: botão #bt-mob-mesa-chefe visível no topo');
  await page.click('#bt-mob-mesa-chefe');
  await page.waitForSelector('#mesa-chefe-palco', { timeout: 5000 });
  await page.click('[data-acao="mc-fechar"]');
  await page.waitForSelector('#mesa-chefe-palco', { state: 'detached', timeout: 4000 });
  conferir(true, 'mobile 360px: abre e fecha pelo topo mobile');

  conferir(errosPagina.length === 0, `zero pageerror (${errosPagina.length})`);
  await ctx.close();
} finally {
  await navegador.close();
  await sim.fechar();
}

process.exit(falhas ? 1 : 0);
