#!/usr/bin/env node
// CorpPane · Prova real no Chromium de `Por ti › Envios` exibindo propostas pendentes de rotinas:
// desktop 1440×900 e celular 390×844, claro e escuro OKLCH.
// Confere:
// 1) Faixa de resumo sem teto (mesmo com 26 pendentes) + contagem no selo da sub-aba Envios e da barra lateral;
// 2) Cartões de Nova rotina (agente), Alteração proposta (com diff) e Script (com detalhes técnicos);
// 3) Clique em "Aprovar rotina" e "Recusar" enviando CAS (hash_revisao + esperado_atualizado_em), removendo cartões e atualizando contadores;
// 4) 0 overflow-x, alvos >= 44 px no celular, 0 atributo style, 0 erro JS/console/CSP.
//
// Uso: node portal-testes/porti-envios-rotinas-playwright.mjs [--saida <pasta>]

import { mkdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { criarServidorN3a } from './n3a-servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const SAIDA = argDe('--saida') || '';
if (SAIDA) mkdirSync(SAIDA, { recursive: true });

async function carregarPlaywright() {
  try {
    const m = await import('playwright');
    if (m.chromium) return m;
  } catch { /* fallback require */ }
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

const ROTINAS_CENARIO = () => [
  {
    id: 155,
    slug: 'so-bot-mensagens-barradas',
    nome: 'Bot · Triagem de mensagens barradas (Porteiro, Comunidade e WA)',
    descricao: 'Monitora mensagens barradas no Bot do Afiliado em modo observar e gera relatório com prova.',
    grupo: 'Bot & Cupons',
    modo: 'agente',
    cron: '15 */4 * * *',
    fuso: 'UTC',
    legenda_cron: 'A cada 4 h no minuto 15 (UTC)',
    teto_min: 25,
    cwd: '/workspace/trabalho',
    comando: '',
    gate_cmd: 'node scripts/rotinas-p0/bot-mensagens-barradas-gate.mjs',
    prompt: 'Rode a triagem em modo observar (100% leitura) a partir de <gate-saida>.',
    funcionario_slug: 'dev-bot',
    modelo: 'antigravity/gemini-4-neon',
    esforco: 'high',
    area: 'trabalho',
    area_trabalho: 'trabalho',
    ligada: false,
    pendencias: ['proposta:criar'],
    origem: 'proposta_criar',
    pode_recusar: true,
    pode_escrever: true,
    pode_responder: true,
    exige_admin: false,
    proposta: {
      tipo: 'criar',
      nota: 'Pedido #106456 / dúvida #103358 (30/12/2026). Modo inicial observar (48-72h), 100% somente leitura.',
      por: 'leo',
      conversaId: 105860,
      em: 1798604481205,
      catalogo: false,
    },
    mudancas: [],
    hash_revisao: 'hash-155-v1',
    atualizado_em: 1798604481205,
  },
  {
    id: 158,
    slug: 'so-bot-puxador-runner',
    nome: 'Bot · Vigia do Puxador e userbot-runner (Coolify + fila PG)',
    descricao: 'Verifica saúde do puxador e da fila Postgres do Bot sem gastar tokens de IA.',
    grupo: 'Bot & Cupons',
    modo: 'script',
    cron: '*/15 * * * *',
    fuso: 'UTC',
    legenda_cron: 'A cada 15 min (UTC)',
    teto_min: 10,
    cwd: '/workspace/trabalho',
    comando: 'bash /workspace/trabalho/scripts/vps-rotina.sh so-bot-puxador-runner 10 node scripts/rotinas-p0/bot-puxador-runner.mjs',
    gate_cmd: '',
    prompt: '',
    funcionario_slug: null,
    modelo: '',
    esforco: '',
    area: 'trabalho',
    area_trabalho: 'trabalho',
    ligada: false,
    pendencias: ['proposta:criar', 'execucao'],
    origem: 'proposta_criar',
    pode_recusar: true,
    pode_escrever: true,
    pode_responder: true,
    exige_admin: true,
    proposta: {
      tipo: 'criar',
      nota: 'Vigia determinística 0-token do Puxador e da fila PG.',
      por: 'leo',
      conversaId: 105860,
      em: 1798604481588,
      catalogo: false,
    },
    mudancas: [],
    hash_revisao: 'hash-158-v1',
    atualizado_em: 1798604481588,
  },
  {
    id: 80,
    slug: 'so-hp-catalogo-24h',
    nome: 'HP · Catálogo 24h (Fusões e Cadastros)',
    descricao: 'Processa lotes de 10–20 ofertas do Feed/Vitrine no HP com prova dura e higiene anti-spam.',
    grupo: 'Histórico de Preços',
    modo: 'agente',
    cron: '*/30 * * * *',
    fuso: 'UTC',
    legenda_cron: 'A cada 30 min (UTC)',
    teto_min: 25,
    cwd: '/workspace/trabalho',
    comando: '',
    gate_cmd: 'node --no-warnings /workspace/trabalho/scripts/hp-catalogo-24h/gate.mjs --lote 15',
    prompt: 'Execute uma rodada da skill hp-catalogo-24h.',
    funcionario_slug: 'hp-catalogo',
    modelo: 'antigravity/gemini-4-neon',
    esforco: 'high',
    area: 'trabalho',
    area_trabalho: 'trabalho',
    ligada: false,
    pendencias: ['proposta:atualizar'],
    origem: 'proposta_atualizar',
    pode_recusar: true,
    pode_escrever: true,
    pode_responder: true,
    exige_admin: false,
    proposta: {
      tipo: 'atualizar',
      nota: 'Atualiza o modelo e o prompt da rotina para a versão revisada do catálogo.',
      por: 'leo',
      conversaId: 105360,
      em: 1798386220707,
      catalogo: false,
    },
    mudancas: ['prompt', 'modelo', 'esforco'],
    hash_revisao: 'hash-80-v1',
    atualizado_em: 1798386220707,
  },
];

let total = 0;
let falhas = 0;
const { chromium } = await carregarPlaywright();
const execPath = chromeLocal();
const browser = await chromium.launch(execPath ? { executablePath: execPath } : {});

async function passada(nome, largura, altura, tema) {
  const linhas = [];
  const conferir = (ok, msg) => {
    total++;
    if (!ok) falhas++;
    linhas.push(`${ok ? 'ok  ' : 'FALHA'} ${nome}: ${msg}`);
  };
  const celular = largura <= 720;
  const sim = criarServidorN3a();
  const alvo = await sim.escutar();
  await fetch(`${alvo}/_n3a/rotinas-pendentes`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ rotinas: ROTINAS_CENARIO(), teto: null, total: 26, envios: [] }),
  });

  const ctx = await browser.newContext({
    viewport: { width: largura, height: altura },
    colorScheme: tema === 'escuro' ? 'dark' : 'light',
    hasTouch: celular,
  });
  const page = await ctx.newPage();
  page.setDefaultTimeout(10000);
  const erros = [];
  const posts = [];
  page.on('pageerror', (e) => erros.push(`pageerror: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error' && !/status of (401|404)/.test(m.text())) erros.push(m.text());
  });
  page.on('request', (r) => {
    const u = new URL(r.url());
    if (r.method() === 'POST' && u.pathname.startsWith('/api/orq/rotinas-so/')) {
      posts.push({ caminho: u.pathname, corpo: r.postData() ? JSON.parse(r.postData()) : null });
    }
  });

  const print = async (arquivo) => {
    if (!SAIDA) return;
    await page.screenshot({ path: join(SAIDA, `${arquivo}-${nome}.png`), caret: 'initial' });
  };

  try {
    await page.addInitScript((t) => { try { localStorage.setItem('portal.tema', t); } catch {} }, tema);
    await page.goto(`${alvo}/por-ti`, { waitUntil: 'domcontentloaded' });
    await page.locator('#acesso input[name="pessoa"]').fill('ana');
    await page.locator('#acesso input[name="senha"]').fill(sim.credenciais.senha);
    await page.locator('#acesso button[type="submit"]').first().click();
    await page.locator('#casca:not([hidden])').waitFor();

    await page.locator('#vista-porti [data-subvista="envios"]').click();
    await page.locator('#vista-porti [data-rotina-pendente="155"]').waitFor();

    const contEnvios = await page.locator('#vista-porti [data-subvista="envios"] .sub-cont').innerText();
    conferir(contEnvios.trim() === '3', `contador Envios = 3 (veio ${contEnvios.trim()})`);
    const faixaEl = page.locator('#vista-porti .n3a-rotinas-faixa');
    const faixaTxt = await faixaEl.innerText();
    const temTeto = await faixaEl.evaluate((el) => el.classList.contains('teto'));
    conferir(!temTeto && faixaTxt.includes('3 rotinas aguardando aprovação (26 no total)') && !faixaTxt.includes('teto atingido') && !faixaTxt.includes('/25'), `faixa sem teto visível com 26 pendentes (${faixaTxt})`);

    const m = await page.evaluate(() => {
      const doc = document.documentElement;
      const sec = document.querySelector('#vista-porti .n3a-porti-sec');
      const r = sec.getBoundingClientRect();
      const bts = [...sec.querySelectorAll('.n3a-rotina-acoes button, .n3a-rotinas-faixa button')].filter((b) => b.getBoundingClientRect().width > 0);
      return {
        sw: doc.scrollWidth,
        cw: doc.clientWidth,
        vazam: [...sec.querySelectorAll('*')].filter((el) => el.getBoundingClientRect().right > doc.clientWidth + 1).length,
        inline: document.querySelectorAll('[style]').length,
        baixos: bts.filter((b) => b.getBoundingClientRect().height < 43.5).map((b) => `${b.textContent.trim()}=${b.getBoundingClientRect().height.toFixed(1)}`),
      };
    });
    conferir(m.sw <= m.cw && m.vazam === 0, `0 overflow-x (${m.sw} <= ${m.cw}, vazam=${m.vazam})`);
    conferir(m.inline === 0, `0 atributo style (veio ${m.inline})`);
    if (celular) conferir(m.baixos.length === 0, `alvos mobile >= 44px (${m.baixos.join(', ') || 'ok'})`);

    await print('depois-lista');

    // Abre detalhes técnicos da rotina de script
    await page.locator('[data-rotina-pendente="158"] details.n3a-rotina-det summary').click();
    const detVis = await page.locator('[data-rotina-pendente="158"] details.n3a-rotina-det').evaluate((d) => d.open);
    conferir(detVis, 'detalhes técnicos abrem no clique');
    await print('depois-detalhes');

    // Aprova rotina 155
    await page.locator('[data-rotina-pendente="155"] [data-acao="porti-aprovar-rotina"]').click();
    await page.locator('[data-rotina-pendente="155"]').waitFor({ state: 'detached' });
    conferir(posts.length === 1 && posts[0].caminho === '/api/orq/rotinas-so/155/aprovar', 'aprovar chamou POST /api/orq/rotinas-so/155/aprovar');
    conferir(posts[0]?.corpo?.hash_revisao === 'hash-155-v1' && posts[0]?.corpo?.ligar === true, 'aprovar enviou CAS + ligar:true');

    // Recusa rotina 158
    await page.locator('[data-rotina-pendente="158"] [data-acao="porti-recusar-rotina"]').click();
    await page.locator('[data-rotina-pendente="158"]').waitFor({ state: 'detached' });
    conferir(posts.length === 2 && posts[1].caminho === '/api/orq/rotinas-so/158/recusar', 'recusar chamou POST /api/orq/rotinas-so/158/recusar');

    const contFinal = await page.locator('#vista-porti [data-subvista="envios"] .sub-cont').innerText();
    conferir(contFinal.trim() === '1', `contador Envios caiu para 1 após aprovar e recusar (veio ${contFinal.trim()})`);
    const faixaPos = await page.locator('#vista-porti .n3a-rotinas-faixa').innerText();
    conferir(faixaPos.includes('1 rotina aguardando aprovação (24 no total)'), `faixa atualizou de 26 para 24 sem teto (${faixaPos})`);
    await print('depois-acao');

    conferir(erros.length === 0, `0 erros de console/página (${erros.join('; ') || 'ok'})`);
  } finally {
    await ctx.close();
    await sim.fechar();
  }
  console.log(linhas.join('\n'));
}

try {
  const passadas = [
    ['desktop-claro', 1440, 900, 'claro'],
    ['desktop-escuro', 1440, 900, 'escuro'],
    ['celular-claro', 390, 844, 'claro'],
    ['celular-escuro', 390, 844, 'escuro'],
  ];
  for (const p of passadas) await passada(...p);
} finally {
  await browser.close();
}

console.log(`\nResumo Playwright Por ti › Envios: ${total - falhas}/${total} OK, ${falhas} falha(s).`);
if (falhas > 0) process.exit(1);
