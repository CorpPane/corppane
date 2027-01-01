#!/usr/bin/env node
// CorpPane · Prova visual no Chromium de `Por ti › Envios` (aprovação de rotinas):
// desktop 1440×900 e celular 390×844, claro e escuro OKLCH.
// Reproduz tanto rotinas existentes pendentes (shell · prompt, sem botão Recusar, como no print de produção)
// quanto propostas novas (agente e script) e alteração proposta.
//
// Uso:
//   node portal-testes/visual-aprovacao-rotinas-playwright.mjs --saida <dir> [--antes]

import { mkdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { criarServidorN3a } from './n3a-servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const SAIDA = argDe('--saida') || '';
const MODO_ANTES = argv.includes('--antes');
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
    id: 201,
    slug: 'so-email-processar',
    nome: 'Processamento contínuo da caixa SaaSmail',
    descricao: 'Processa e-mails novos da caixa SaaSmail via webhook + fallback cron, marca ruído mecânico óbvio como lido e abre dúvidas 1-clique no Orquestrador para respostas externas, bloqueios e alertas.',
    grupo: 'Suporte & Operação',
    modo: 'agente',
    cron: '*/30 * * * *',
    fuso: 'America/Sao_Paulo',
    legenda_cron: 'a cada 30 min · pelo webhook',
    teto_min: 20,
    cwd: '/srv/ratoeira/areas/trabalho',
    comando: '',
    gate_cmd: 'node scripts/email-caixa.mjs nao-lidos --resumo',
    prompt: 'Leia os e-mails novos da caixa SaaSmail, marque ruído mecânico como lido e abra dúvida 1-clique apenas para respostas externas ou alertas reais.',
    funcionario_slug: 'suporte-nota',
    modelo: '',
    esforco: '',
    area: 'trabalho',
    area_trabalho: 'trabalho',
    ligada: false,
    pendencias: ['shell', 'prompt'],
    origem: 'pendente',
    pode_recusar: false,
    pode_escrever: true,
    pode_responder: true,
    exige_admin: false,
    proposta: null,
    mudancas: [],
    hash_revisao: 'hash-201-v1',
    atualizado_em: 1798765000000,
  },
  {
    id: 202,
    slug: 'so-vigia-saude',
    nome: 'Saúde: investigar e preparar correção',
    descricao: 'Acordada pelo Painel SO (webhook) ou a cada 15 min (rede de segurança) quando há erro novo de health; filtra soluções sem IA e deixa correção em branch pronta na aba Subir ou dúvida pro admin.',
    grupo: 'SO & Infra',
    modo: 'agente',
    cron: '*/15 * * * *',
    fuso: 'America/Sao_Paulo',
    legenda_cron: 'a cada 15 min · pelo webhook',
    teto_min: 45,
    cwd: '/srv/ratoeira/areas/trabalho',
    comando: '',
    gate_cmd: 'node scripts/saude-gate.mjs',
    prompt: 'Investigue somente erros novos de health e prepare correção em branch isolada.',
    funcionario_slug: 'dev-infra',
    modelo: '',
    esforco: '',
    area: 'trabalho',
    area_trabalho: 'trabalho',
    ligada: false,
    pendencias: ['shell', 'prompt'],
    origem: 'pendente',
    pode_recusar: false,
    pode_escrever: true,
    pode_responder: true,
    exige_admin: false,
    proposta: null,
    mudancas: [],
    hash_revisao: 'hash-202-v1',
    atualizado_em: 1798764900000,
  },
  {
    id: 203,
    slug: 'so-feed-auditoria-barradas',
    nome: 'Feed Ofertas · Auditoria de ofertas barradas',
    descricao: 'Monitora ofertas barradas na fila de publicação do Feed em modo observar e gera relatório consolidado com prova.',
    grupo: 'Feed Ofertas',
    modo: 'agente',
    cron: '30 11,19 * * *',
    fuso: 'America/Sao_Paulo',
    legenda_cron: 'todo dia · 08:30, 16:30 BRT',
    teto_min: 20,
    cwd: '/srv/ratoeira/areas/trabalho',
    comando: '',
    gate_cmd: 'node scripts/feed-barradas-gate.mjs',
    prompt: 'Audite ofertas barradas nas últimas 12h sem alterar filtros em produção.',
    funcionario_slug: 'dev-feed',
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
      nota: 'Pedido #106456: auditar ofertas barradas 2x/dia em modo somente leitura antes de ajustar regras.',
      por: 'leo',
      conversaId: 105860,
      em: 1798764800000,
      catalogo: false,
    },
    mudancas: [],
    hash_revisao: 'hash-203-v1',
    atualizado_em: 1798764800000,
  },
  {
    id: 204,
    slug: 'so-hp-catalogo-24h',
    nome: 'HP · Catálogo 24h (Fusões e Cadastros)',
    descricao: 'Processa lotes de 10–20 ofertas do Feed/Vitrine no Histórico de Preços com prova dura e higiene anti-spam.',
    grupo: 'Histórico de Preços',
    modo: 'script',
    cron: '*/30 * * * *',
    fuso: 'UTC',
    legenda_cron: 'a cada 30 min',
    teto_min: 25,
    cwd: '/srv/ratoeira/areas/trabalho',
    comando: 'node --no-warnings scripts/hp-catalogo-24h/gate.mjs --lote 15',
    gate_cmd: '',
    prompt: '',
    funcionario_slug: 'hp-catalogo',
    modelo: '',
    esforco: '',
    area: 'trabalho',
    area_trabalho: 'trabalho',
    ligada: false,
    pendencias: ['proposta:atualizar', 'execucao'],
    origem: 'proposta_atualizar',
    pode_recusar: true,
    pode_escrever: true,
    pode_responder: true,
    exige_admin: true,
    proposta: {
      tipo: 'atualizar',
      nota: 'Ajusta o lote de processamento e adiciona checagem de duplicata.',
      por: 'leo',
      conversaId: 105360,
      em: 1798764700000,
      catalogo: false,
    },
    mudancas: ['comando', 'cron'],
    hash_revisao: 'hash-204-v1',
    atualizado_em: 1798764700000,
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
    body: JSON.stringify({ rotinas: ROTINAS_CENARIO(), teto: 25, total: 4, envios: [] }),
  });

  const ctx = await browser.newContext({
    viewport: { width: largura, height: altura },
    colorScheme: tema === 'escuro' ? 'dark' : 'light',
    hasTouch: celular,
  });
  const page = await ctx.newPage();
  page.setDefaultTimeout(10000);
  const erros = [];
  page.on('pageerror', (e) => erros.push(`pageerror: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error' && !/status of (401|404)/.test(m.text())) erros.push(m.text());
  });

  const pref = MODO_ANTES ? 'antes' : 'depois';
  const print = async (arquivo) => {
    if (!SAIDA) return;
    await page.screenshot({ path: join(SAIDA, `${pref}-${arquivo}-${nome}.png`), caret: 'initial' });
  };

  try {
    await page.addInitScript((t) => { try { localStorage.setItem('portal.tema', t); } catch {} }, tema);
    await page.goto(`${alvo}/por-ti`, { waitUntil: 'domcontentloaded' });
    await page.locator('#acesso input[name="pessoa"]').fill('ana');
    await page.locator('#acesso input[name="senha"]').fill(sim.credenciais.senha);
    await page.locator('#acesso button[type="submit"]').first().click();
    await page.locator('#casca:not([hidden])').waitFor();

    await page.locator('#vista-porti [data-subvista="envios"]').click();
    await page.locator('#vista-porti [data-rotina-pendente="201"]').waitFor();
    await page.waitForTimeout(150);

    const m = await page.evaluate(() => {
      const doc = document.documentElement;
      const sec = document.querySelector('#vista-porti .n3a-porti-sec');
      const cards = [...sec.querySelectorAll('.n3a-rotina-card')];
      const cs1 = cards[0] ? getComputedStyle(cards[0]) : null;
      const r1 = cards[0] ? cards[0].getBoundingClientRect() : null;
      const r2 = cards[1] ? cards[1].getBoundingClientRect() : null;
      const gapCards = r1 && r2 ? Math.round(r2.top - r1.bottom) : 0;
      const bts = [...sec.querySelectorAll('.n3a-rotina-acoes button, .n3a-rotinas-faixa button, .n3a-rotina-det > summary')].filter((b) => b.getBoundingClientRect().width > 0);
      return {
        sw: doc.scrollWidth,
        cw: doc.clientWidth,
        vazam: [...sec.querySelectorAll('*')].filter((el) => el.getBoundingClientRect().right > doc.clientWidth + 1).length,
        inline: document.querySelectorAll('[style]').length,
        padTop: cs1 ? parseFloat(cs1.paddingTop) : 0,
        padLeft: cs1 ? parseFloat(cs1.paddingLeft) : 0,
        gapCards,
        baixos: bts.filter((b) => b.getBoundingClientRect().height < 43.5).map((b) => `${b.textContent.trim()}=${b.getBoundingClientRect().height.toFixed(1)}`),
      };
    });

    conferir(m.sw <= m.cw && m.vazam === 0, `0 overflow-x (${m.sw} <= ${m.cw}, vazam=${m.vazam})`);
    conferir(m.inline === 0, `0 atributo style (veio ${m.inline})`);
    if (!MODO_ANTES) {
      conferir(m.padTop >= 14 && m.padLeft >= 16, `padding interno adequado (${m.padTop}px / ${m.padLeft}px)`);
      conferir(m.gapCards >= 12, `espaço entre cartões >= 12px (veio ${m.gapCards}px)`);
      if (celular) conferir(m.baixos.length === 0, `alvos mobile >= 44px (${m.baixos.join(', ') || 'ok'})`);
    }

    await print('01-lista');

    // Expande detalhes técnicos do primeiro cartão
    await page.locator('[data-rotina-pendente="201"] details.n3a-rotina-det summary').click();
    const aberto = await page.locator('[data-rotina-pendente="201"] details.n3a-rotina-det').evaluate((d) => d.open);
    conferir(aberto, 'detalhes técnicos abrem no clique');
    await print('02-detalhes');

    // Rola para mostrar cartões 203 (Nova rotina com nota + Recusar + Abrir chat) e 204 (Script / Alteração proposta)
    await page.locator('[data-rotina-pendente="203"]').scrollIntoViewIfNeeded();
    await page.waitForTimeout(100);
    await print('03-propostas');

    conferir(erros.length === 0, `0 erros JS/console (${erros.join('; ') || 'ok'})`);
  } finally {
    await ctx.close();
    await sim.fechar();
  }
  console.log(linhas.join('\n'));
}

try {
  for (const p of [
    ['desktop-claro', 1440, 900, 'claro'],
    ['desktop-escuro', 1440, 900, 'escuro'],
    ['celular-claro', 390, 844, 'claro'],
    ['celular-escuro', 390, 844, 'escuro'],
  ]) {
    await passada(...p);
  }
} finally {
  await browser.close();
}

console.log(`\nResumo (${MODO_ANTES ? 'ANTES' : 'DEPOIS'}): ${total - falhas}/${total} OK, ${falhas} falha(s).`);
if (falhas > 0) process.exit(1);
