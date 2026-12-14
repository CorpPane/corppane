#!/usr/bin/env node
// CorpPane P0-UI · Prova real no Chromium (Playwright) contra o servidor simulado N3-A:
// Desktop 1440×900 e celular 360×800 / 430×932, claro e escuro (6 passadas).
// - P0-1: cartão de Avisos / Sino: rota_destino abre o destino, hora em segundos sem NaN, gravidade à vista,
//         aviso sem área (segurança, sistema, app) aparece porque a tela não manda `area`, filtros, paginação
//         além dos 50 com "Carregar mais", "Marcar todos" sem tocar em atenção/crítico, detalhe em 3 linhas com
//         "Ver mais / Ver menos" só quando o texto de fato corta naquela largura.
// - P0-2: faixa "O CorpPane foi atualizado" + "Recarregar" quando `versao_ativos` muda na reconexão do fluxo:
//         à vista e clicável com a página rolada e com a conversa aberta (sem cobrir os controles dela), "Depois"
//         dispensa, "Recarregar" recarrega; item "Recarregar a página" no menu da conta só no celular/app.
// - P0-4 UI: ficha do funcionário com low/medium/high/xhigh/max/persistent e valor desconhecido preservado.
// - 0 CSP, 0 erros JS, 0 respostas >= 400 inesperadas, 0 overflow-x, 0 atributo style, alvos >= 40 px.
//
// Uso: node portal-testes/corppane-p0-ui-playwright.mjs [--saida /tmp/corppane-p0-ui-prints]

import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { criarServidorN3a } from './n3a-servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const SAIDA = argDe('--saida') || '/tmp/corppane-p0-ui-prints';
mkdirSync(SAIDA, { recursive: true });

async function carregarPlaywright() {
  try {
    const m = await import('playwright');
    if (m.chromium) return m;
  } catch { /* fallback require */ }
  return createRequire(import.meta.url)('playwright');
}

const esperar = (ms) => new Promise((r) => setTimeout(r, ms));
let falhas = 0;
let total = 0;
function conferir(ok, msg) {
  total++;
  if (!ok) falhas++;
  process.stdout.write(`${ok ? 'ok  ' : 'FALHA'} ${msg}\n`);
}

const sim = criarServidorN3a();
const alvo = await sim.escutar();
const senha = sim.credenciais.senha;
const postSim = (caminho, corpo) => fetch(`${alvo}${caminho}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(corpo) });

// Sessão alvo para provar a abertura por rota_destino: /conversas/<sessao>
await postSim('/_sim/cenario', { nome: 'multi_agente' });
const sessaoAlvo = sim.mundo.sessoes.has('s-eq-mae') ? 's-eq-mae' : [...sim.mundo.sessoes.keys()][0];

// Equipe simulada: um funcionário com esforço persistent e outro com um valor que a tela não conhece
const eqArea = sim.mundo.orqPorArea.get('trabalho');
if (eqArea) {
  eqArea.funcionarios = [
    { id: 101, slug: 'dev-persistente', nome: 'Dev Persistente', cargo: 'Engenharia de serviços', harness: 'codex', modelo: 'gpt-5.4', esforco: 'persistent', ativo: true, etag: 'v1' },
    { id: 102, slug: 'pesq-custom', nome: 'Pesquisador Custom', cargo: 'Análise técnica', harness: 'claude', modelo: 'sonnet', esforco: 'ultra_custom', ativo: true, etag: 'v1' },
  ];
}

// corta em qualquer largura (bem mais que 3 linhas de 65 caracteres)
const DETALHE_LONGO = 'A conferência automática encontrou p99 acima da meta na rota principal depois da última atualização. '
  + 'Confira o relatório detalhado na conversa da equipe, valide os índices do banco e decida se o lote deve aguardar ajuste antes da liberação final. '
  + 'Enquanto isso as rotinas de publicação seguem pausadas, os agendados da madrugada ficam na fila e a equipe de plantão recebe este mesmo aviso a cada nova medição reprovada, '
  + 'com o número de ocorrências somado aqui em vez de um aviso novo por medição.';
// corta no celular (5 linhas) e cabe em 3 linhas no desktop largo: lá o "Ver mais" não tem o que mostrar
const DETALHE_MEDIO = 'Revise as contas configuradas antes de iniciar lotes pesados: a principal está perto do teto e a reserva ainda não foi verificada nesta semana, então uma pausa no meio do turno é provável.';
const TOTAL_AVISOS = 56;

async function semearAvisos() {
  const agoraS = Math.floor(Date.now() / 1000);
  // todos sem área (`area_id` nulo), como o servidor grava os de segurança, sistema, agenda e app
  const itens = [
    { id: 'av-crit-1', titulo: 'Deploy bloqueado por verificação de latência', detalhe: DETALHE_LONGO, gravidade: 'critico', categoria: 'latencia', origem_tipo: 'rotina', origem_id: 'vigia-latencia', rota_destino: `/conversas/${sessaoAlvo}`, ocorrencias: 3, lido: false, criado_em: agoraS - 90, atualizado_em: agoraS - 90 },
    { id: 'av-seg-1', titulo: 'Aparelho novo pareado na tua conta', detalhe: 'Um aparelho novo entrou na conta agora há pouco.', gravidade: 'critico', categoria: 'aviso', origem_tipo: 'seguranca', origem_id: 'aparelho-9', rota_destino: '', ocorrencias: 1, lido: false, criado_em: agoraS - 150, atualizado_em: agoraS - 150 },
    { id: 'av-atencao-1', titulo: 'Conta principal chegou a 88% da janela de 5 h', detalhe: DETALHE_MEDIO, gravidade: 'atencao', categoria: 'cota', origem_tipo: 'sistema', origem_id: 'limites', rota_destino: '/config/agentes', ocorrencias: 1, lido: false, criado_em: agoraS - 180, atualizado_em: agoraS - 180 },
    { id: 'av-app-1', titulo: 'Achados: 3 ofertas novas para curar', detalhe: 'O app avisou que há ofertas esperando curadoria.', gravidade: 'info', categoria: 'aviso', origem_tipo: 'app', origem_id: 'achados', rota_destino: '/apps/achados/abrir', ocorrencias: 1, lido: false, criado_em: agoraS - 200, atualizado_em: agoraS - 200 },
  ];
  for (let i = 1; itens.length < TOTAL_AVISOS; i++) {
    itens.push({
      id: `av-info-${String(i).padStart(3, '0')}`, titulo: `Rotina informativa #${i} concluída`, detalhe: `Execução #${i} terminou sem alertas.`,
      gravidade: 'info', categoria: 'rotina', origem_tipo: i % 3 === 0 ? 'pessoa' : 'rotina', origem_id: `rot-${i}`, rota_destino: '/agenda/rotinas',
      ocorrencias: 1, lido: false, criado_em: agoraS - 240 - i * 30, atualizado_em: agoraS - 240 - i * 30,
    });
  }
  await postSim('/_n3a/avisos', { itens });
}

const definirVersao = (v) => postSim('/_n3a/versao-ativos', { versao_ativos: v });

const { chromium } = await carregarPlaywright();
const browser = await chromium.launch();

async function criarContexto(largura, altura, tema, extra = {}) {
  const ctx = await browser.newContext({ viewport: { width: largura, height: altura }, colorScheme: tema === 'escuro' ? 'dark' : 'light', ...extra });
  const page = await ctx.newPage();
  const erros = [];
  const csp = [];
  const httpRuim = [];
  const pedidosAvisos = [];
  page.on('pageerror', (e) => erros.push(`pageerror: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() !== 'error') return;
    const t = m.text();
    if (/Content Security Policy|Trusted Types/i.test(t)) csp.push(t);
    // o 401 de antes do login (sessao-web/atual) é esperado; 401 de outra rota cai em httpRuim abaixo
    else if (!/status of 401/.test(t)) erros.push(`console.error: ${t}`);
  });
  page.on('response', (r) => {
    const u = r.url();
    if (r.status() >= 400 && !u.includes('/api/v1/sessao-web/atual') && !u.includes('/favicon')) httpRuim.push(`${r.status()} ${u}`);
  });
  page.on('request', (r) => {
    const u = new URL(r.url());
    if (r.method() === 'GET' && u.pathname === '/api/v1/por-ti/avisos') pedidosAvisos.push(Object.fromEntries(u.searchParams));
  });
  return { ctx, page, erros, csp, httpRuim, pedidosAvisos };
}

async function entrar(page, tema) {
  await page.addInitScript((t) => {
    try { localStorage.setItem('portal.tema', t); } catch { /* ok */ }
  }, tema);
  await page.goto(`${alvo}/por-ti`, { waitUntil: 'domcontentloaded' });
  const campoSenha = page.locator('#acesso input[name="senha"]');
  await campoSenha.waitFor({ state: 'visible', timeout: 10000 });
  await page.locator('#acesso input[name="pessoa"]').fill('ana');
  await campoSenha.fill(senha);
  await page.locator('#acesso button[type="submit"]').first().click();
  await page.locator('#casca:not([hidden])').waitFor({ state: 'visible', timeout: 10000 });
  await page.waitForFunction(() => Boolean(document.querySelector('#menu-pessoa .menu-texto-chat')), null, { timeout: 10000 });
  await esperar(250);
}

// print sem mexer no cursor de texto: o padrão do Playwright (`caret: 'hide'`) deixa `style=""` em input/textarea
const print = (page, arquivo) => page.screenshot({ path: join(SAIDA, arquivo), fullPage: false, caret: 'initial' });

async function medirOverflowEInline(page, rotulo) {
  const m = await page.evaluate(() => {
    const doc = document.documentElement;
    const els = [...document.querySelectorAll('[style]')];
    return {
      sw: doc.scrollWidth,
      cw: doc.clientWidth,
      inline: els.length,
      inlineInfo: els.slice(0, 6).map((el) => `${el.tagName.toLowerCase()}#${el.id}.${String(el.className || '').replace(/\s+/g, '.')}[style="${el.getAttribute('style')}"]`),
    };
  });
  conferir(m.sw <= m.cw + 1, `${rotulo}: 0 overflow-x (${m.sw} <= ${m.cw})`);
  conferir(m.inline === 0, `${rotulo}: 0 atributo style (${m.inline}${m.inline ? ': ' + m.inlineInfo.join('; ') : ''})`);
}

async function emitirFluxoAberto(page) {
  await page.evaluate(async () => {
    const sc = document.querySelector('script[src*="/ativos/"]');
    const m = sc && /\/ativos\/([0-9a-f]+)\//.exec(sc.getAttribute('src') || '');
    const mod = await import(`${m ? `/ativos/${m[1]}` : '/ativos'}/js/estado.js`);
    mod.emitir('fluxo-aberto');
  });
}

/** Onde a faixa está, se cabe na tela e se o toque no meio de cada botão cai no próprio botão. */
const medirFaixa = (page) => page.evaluate(() => {
  const f = document.getElementById('faixa-atualizacao');
  if (!f || f.hidden) return { visivel: false };
  const r = f.getBoundingClientRect();
  const alcanca = (el) => {
    const b = el.getBoundingClientRect();
    const alvoEl = document.elementFromPoint(b.left + b.width / 2, b.top + b.height / 2);
    return Boolean(alvoEl) && (alvoEl === el || el.contains(alvoEl));
  };
  const bt = f.querySelector('[data-acao="recarregar-atualizacao"]');
  const disp = f.querySelector('[data-acao="dispensar-atualizacao"]');
  const txt = f.querySelector('.n3a-atualizacao-txt');
  const tr = txt.getBoundingClientRect();
  return {
    visivel: true,
    texto: txt.textContent,
    topo: r.top,
    base: r.bottom,
    naTela: r.top >= -0.5 && r.bottom <= window.innerHeight + 0.5 && r.left >= -0.5 && r.right <= window.innerWidth + 0.5,
    btH: bt.getBoundingClientRect().height,
    dispH: disp.getBoundingClientRect().height,
    btAlcanca: alcanca(bt),
    dispAlcanca: alcanca(disp),
    textoInteiro: tr.width > 0 && txt.scrollHeight <= txt.clientHeight + 1 && txt.scrollWidth <= txt.clientWidth + 1,
  };
});

/** Com a conversa aberta: onde ela começa e se o botão de voltar/fechar dela recebe o toque. */
const medirConversa = (page) => page.evaluate(() => {
  const c = document.getElementById('conversa');
  if (!c || c.hidden) return null;
  const bt = [...c.querySelectorAll('[data-acao="voltar"], [data-acao="fechar"]')].find((b) => b.getBoundingClientRect().width > 0);
  let btAlcanca = false;
  if (bt) {
    const b = bt.getBoundingClientRect();
    const alvoEl = document.elementFromPoint(b.left + b.width / 2, b.top + b.height / 2);
    btAlcanca = Boolean(alvoEl) && (alvoEl === bt || bt.contains(alvoEl));
  }
  return { topo: c.getBoundingClientRect().top, temBt: Boolean(bt), btAlcanca };
});

async function testarViewport(nome, largura, altura, tema) {
  await definirVersao(null);
  await semearAvisos();
  const ehCelular = largura <= 720;
  const telaCheia = largura < 1280; // abaixo disso a conversa aberta é fixa e cobre a tela (app.css)
  const { ctx, page, erros, csp, httpRuim, pedidosAvisos } = await criarContexto(largura, altura, tema, { hasTouch: ehCelular });
  const qtdCartoes = () => page.evaluate(() => document.querySelectorAll('#vista-porti article.n3a-aviso').length);
  // o número do sino (#contador-sino) chega a `n`? devolve o que estava lá se não chegar em 5 s
  const sinoChega = async (n) => {
    const chegou = await page.waitForFunction((q) => document.getElementById('contador-sino')?.textContent === q, String(n), { timeout: 5000 }).then(() => true, () => false);
    return { chegou, valor: await page.evaluate(() => document.getElementById('contador-sino')?.textContent ?? null) };
  };
  const esperarCartoes = (n) => page.waitForFunction((q) => document.querySelectorAll('#vista-porti article.n3a-aviso').length === q, n, { timeout: 8000 });
  try {
    await entrar(page, tema);

    // 1) Por ti › Avisos
    await page.locator(ehCelular ? '#mob-nav-porti' : '#aba-porti').click();
    await page.locator('#vista-porti [data-subvista="avisos"]').waitFor({ state: 'visible', timeout: 10000 });
    await page.locator('#vista-porti [data-subvista="avisos"]').click();
    await page.locator('article[data-aviso="av-crit-1"]').waitFor({ state: 'visible', timeout: 10000 });
    await esperar(350);

    const lista = await page.evaluate(() => {
      const q = (sel, raiz = document) => raiz.querySelector(sel);
      const cartao = (id) => q(`article[data-aviso="${id}"]`);
      const horas = [...document.querySelectorAll('#vista-porti .n3a-aviso-hora')].map((x) => x.textContent || '');
      const detalhe = (id) => {
        const det = q('.n3a-aviso-det', cartao(id));
        const bt = q('[data-acao="aviso-expandir"]', cartao(id));
        return {
          truncado: det.classList.contains('truncado'),
          corta: det.scrollHeight > det.clientHeight + 1,
          alt: det.getBoundingClientRect().height,
          btVisivel: Boolean(bt) && !bt.hidden,
          btAlt: bt && !bt.hidden ? bt.getBoundingClientRect().height : 0,
        };
      };
      // regra do produto: "Ver mais" à vista se, e só se, o detalhe truncado de fato corta
      const incoerentes = [...document.querySelectorAll('#vista-porti .n3a-aviso-det.truncado')].filter((det) => {
        const bt = det.nextElementSibling;
        return bt && bt.getAttribute('data-acao') === 'aviso-expandir' && (det.scrollHeight > det.clientHeight + 1) === bt.hidden;
      }).length;
      const app = q('a[data-rota-destino="/apps/achados/abrir"]', cartao('av-app-1'));
      const seg = cartao('av-seg-1');
      const selos = [...document.querySelectorAll('#vista-porti .n3a-aviso-cab .selo')].map((s) => Math.round(s.getBoundingClientRect().height));
      const mais = q('[data-acao="avisos-mais"]');
      return {
        qtd: document.querySelectorAll('#vista-porti article.n3a-aviso').length,
        horas: horas.length,
        temNan: horas.some((x) => /NaN/i.test(x)),
        horaCrit: q('.n3a-aviso-hora', cartao('av-crit-1'))?.textContent,
        gravCrit: cartao('av-crit-1').getAttribute('data-gravidade'),
        rotCrit: q('[data-gravidade-rotulo="critico"]', cartao('av-crit-1'))?.textContent,
        rotAtencao: q('[data-gravidade-rotulo="atencao"]', cartao('av-atencao-1'))?.textContent,
        longo: detalhe('av-crit-1'),
        medio: detalhe('av-atencao-1'),
        incoerentes,
        seg: seg ? { selo: q('.selo', seg).textContent, semAbrir: !q('[data-rota-destino]', seg), marcar: Boolean(q('[data-acao="aviso-lido"]', seg)) } : null,
        app: app ? { href: app.getAttribute('href'), target: app.getAttribute('target'), rel: app.getAttribute('rel'), alt: app.getBoundingClientRect().height } : null,
        selosAlt: [...new Set(selos)],
        maisAlt: mais ? mais.getBoundingClientRect().height : 0,
        abaAvisos: q('#vista-porti [data-subvista="avisos"] .sub-cont')?.textContent,
      };
    });
    conferir(lista.qtd === 50, `${nome}: carrega os 50 primeiros avisos (${lista.qtd})`);
    conferir(lista.abaAvisos === String(TOTAL_AVISOS), `${nome}: a aba mostra o total de não lidos da pessoa (${lista.abaAvisos})`);
    const sino1 = await sinoChega(TOTAL_AVISOS);
    conferir(sino1.chegou, `${nome}: o sino mostra o mesmo total da aba, não só a página carregada (${sino1.valor})`);
    conferir(lista.horas === 50 && !lista.temNan && /há|agora/.test(lista.horaCrit || ''), `${nome}: hora em segundos sem NaN ("${lista.horaCrit}", ${lista.horas} horas)`);
    conferir(lista.gravCrit === 'critico' && lista.rotCrit === 'Crítico' && lista.rotAtencao === 'Atenção', `${nome}: gravidade crítico e atenção à vista`);
    conferir(lista.seg && lista.seg.selo === 'segurança' && lista.seg.semAbrir && lista.seg.marcar, `${nome}: aviso de segurança sem área aparece (sem rota: só marcar como lido)`);
    conferir(lista.app && lista.app.href === '/apps/achados/abrir' && lista.app.target === '_blank' && lista.app.rel === 'noopener noreferrer', `${nome}: aviso de app abre o lançador do app em aba própria`);
    conferir(lista.longo.truncado && lista.longo.corta && lista.longo.btVisivel, `${nome}: detalhe longo cortado em 3 linhas com "Ver mais"`);
    conferir(lista.incoerentes === 0, `${nome}: "Ver mais" só aparece onde o detalhe corta (${lista.incoerentes} fora da regra)`);
    // o detalhe médio corta em 360 px e cabe em 3 linhas no desktop; em 430 px fica no limite (vale a regra acima)
    if (largura <= 360) conferir(lista.medio.corta && lista.medio.btVisivel, `${nome}: detalhe médio corta no celular estreito e tem "Ver mais"`);
    else if (!ehCelular) conferir(!lista.medio.corta && !lista.medio.btVisivel, `${nome}: detalhe médio cabe em 3 linhas na tela larga, sem "Ver mais" inútil`);
    conferir(lista.selosAlt.length === 1, `${nome}: selos dos cartões com a mesma altura (${lista.selosAlt.join('/')} px)`);
    conferir(lista.maisAlt >= 40, `${nome}: "Carregar mais avisos" >= 40 px (${lista.maisAlt.toFixed(1)})`);
    conferir(lista.longo.btAlt >= 40, `${nome}: "Ver mais" >= 40 px (${lista.longo.btAlt.toFixed(1)})`);
    const p1 = pedidosAvisos[0] || {};
    conferir(pedidosAvisos.length > 0 && pedidosAvisos.every((p) => !('area' in p)) && p1.filtro === 'nao_lidos' && p1.limite === '50', `${nome}: a lista pede filtro e limite, sem area (${JSON.stringify(p1)})`);
    if (ehCelular) {
      const pequenos = await page.evaluate(() => [...document.querySelectorAll('#vista-porti .n3a-porti-sec button, #vista-porti .n3a-porti-sec a.botao')]
        .filter((b) => !b.hidden && b.getBoundingClientRect().width > 0 && b.getBoundingClientRect().height < 39.5)
        .slice(0, 6).map((b) => `${(b.textContent || '').trim().slice(0, 24)}=${b.getBoundingClientRect().height.toFixed(1)}`));
      conferir(pequenos.length === 0, `${nome}: todo alvo da seção de avisos >= 40 px (${pequenos.join(', ') || 'ok'})`);
    }
    await medirOverflowEInline(page, `${nome} avisos`);
    await print(page, `01-avisos-${nome}.png`);

    // Ver mais -> Ver menos -> Ver mais
    const btExpandir = page.locator('article[data-aviso="av-crit-1"] [data-acao="aviso-expandir"]');
    await btExpandir.click();
    await esperar(150);
    const aberto = await page.evaluate(() => {
      const c = document.querySelector('article[data-aviso="av-crit-1"]');
      const det = c.querySelector('.n3a-aviso-det');
      const bt = c.querySelector('[data-acao="aviso-expandir"]');
      return { truncado: det.classList.contains('truncado'), alt: det.getBoundingClientRect().height, txt: bt.textContent, exp: bt.getAttribute('aria-expanded') };
    });
    conferir(!aberto.truncado && aberto.alt > lista.longo.alt + 10 && aberto.txt === 'Ver menos' && aberto.exp === 'true', `${nome}: "Ver mais" abre o detalhe (${lista.longo.alt.toFixed(0)} -> ${aberto.alt.toFixed(0)} px)`);
    await medirOverflowEInline(page, `${nome} aviso aberto`);
    await btExpandir.click();
    await esperar(150);
    const fechado = await page.evaluate(() => {
      const c = document.querySelector('article[data-aviso="av-crit-1"]');
      return { truncado: c.querySelector('.n3a-aviso-det').classList.contains('truncado'), txt: c.querySelector('[data-acao="aviso-expandir"]').textContent };
    });
    conferir(fechado.truncado && fechado.txt === 'Ver mais', `${nome}: "Ver menos" recolhe de volta`);

    // 2) Paginação além dos 50, filtros e "Marcar todos" sem tocar em atenção/crítico
    await page.locator('[data-acao="avisos-mais"]').click();
    await esperarCartoes(TOTAL_AVISOS);
    const pMais = pedidosAvisos.find((p) => p.cursor);
    conferir(Boolean(pMais) && pMais.limite === '50' && !('area' in pMais), `${nome}: "Carregar mais" pede a página seguinte pelo cursor e traz os ${TOTAL_AVISOS}`);
    conferir(await page.locator('[data-acao="avisos-mais"]').count() === 0, `${nome}: fim da lista: o botão de carregar mais some`);

    await page.locator('#vista-porti [data-filtro="precisa_de_ti"]').click();
    await esperarCartoes(3);
    const precisa = await page.evaluate(() => [...document.querySelectorAll('#vista-porti article.n3a-aviso')].map((a) => a.getAttribute('data-aviso')).sort());
    conferir(precisa.join(',') === 'av-atencao-1,av-crit-1,av-seg-1', `${nome}: filtro "Precisa de ti" traz só atenção e crítico (${precisa.join(',')})`);
    const sinoFiltro = await sinoChega(TOTAL_AVISOS);
    conferir(sinoFiltro.chegou, `${nome}: trocar de filtro não mexe no sino (${sinoFiltro.valor})`);
    await page.locator('#vista-porti [data-filtro="nao_lidos"]').click();
    await esperarCartoes(50);
    await page.locator('[data-acao="avisos-mais"]').click();
    await esperarCartoes(TOTAL_AVISOS);

    await page.locator('[data-acao="avisos-lidos"]').click();
    await esperarCartoes(3);
    const restantes = await page.evaluate(() => [...document.querySelectorAll('#vista-porti article.n3a-aviso')].map((a) => a.getAttribute('data-aviso')).sort());
    conferir(restantes.join(',') === 'av-atencao-1,av-crit-1,av-seg-1', `${nome}: "Marcar todos como lidos" deixou atenção e críticos abertos (${restantes.join(',')})`);
    conferir(sim.n3a.estado.avisos.filter((a) => !a.lido).length === 3, `${nome}: no servidor só os 3 de atenção/crítico seguem não lidos`);
    const sinoLidos = await sinoChega(3);
    conferir(sinoLidos.chegou, `${nome}: depois do "Marcar todos" o sino desce para os 3 que seguem abertos (${sinoLidos.valor})`);
    conferir(await page.locator('[data-nota-atencao="1"]').count() === 1 && await page.locator('[data-acao="avisos-lidos"]').count() === 0, `${nome}: sem informativo sobrando, a tela diz que atenção e crítico se confirmam um a um`);

    // 3) P0-2: versão nova no servidor + reconexão do fluxo -> faixa à vista
    await definirVersao('deadbeefcafebabe');
    await emitirFluxoAberto(page);
    await page.locator('#faixa-atualizacao:not([hidden])').waitFor({ state: 'visible', timeout: 8000 });
    await page.evaluate(() => {
      // rola tudo o que rola (no celular a página; no desktop a aba do palco): a faixa tem que seguir à vista
      window.scrollTo(0, document.documentElement.scrollHeight);
      for (const el of document.querySelectorAll('.aba-palco-corpo, #palco, #coluna')) el.scrollTop = el.scrollHeight;
    });
    await esperar(200);
    const fx = await medirFaixa(page);
    conferir(fx.visivel && fx.texto === 'O CorpPane foi atualizado', `${nome}: faixa "O CorpPane foi atualizado" aparece na reconexão com versão nova`);
    conferir(fx.naTela && fx.btAlcanca && fx.dispAlcanca, `${nome}: faixa à vista e clicável com a página rolada (topo ${Math.round(fx.topo)} px)`);
    conferir(fx.btH >= 40 && fx.dispH >= 40, `${nome}: botões da faixa >= 40 px (${fx.btH.toFixed(1)} / ${fx.dispH.toFixed(1)})`);
    conferir(fx.textoInteiro, `${nome}: o texto da faixa cabe inteiro`);
    await medirOverflowEInline(page, `${nome} faixa`);
    await print(page, `03-faixa-versao-${nome}.png`);
    await page.evaluate(() => window.scrollTo(0, 0));

    // 4) rota_destino /conversas/<sessao> abre a conversa; a faixa segue à vista sem cobrir os controles dela
    await page.locator('article[data-aviso="av-crit-1"] [data-abrir-sessao]').click();
    await page.locator('#conversa:not([hidden])').waitFor({ state: 'visible', timeout: 8000 });
    await esperar(300);
    conferir(true, `${nome}: rota_destino /conversas/${sessaoAlvo} abriu a conversa`);
    const fxConv = await medirFaixa(page);
    const conv = await medirConversa(page);
    conferir(fxConv.visivel && fxConv.naTela && fxConv.btAlcanca && fxConv.dispAlcanca, `${nome}: com a conversa aberta a faixa segue à vista e clicável`);
    conferir(conv && conv.temBt && conv.btAlcanca, `${nome}: a faixa não cobre o voltar/fechar da conversa`);
    if (telaCheia) conferir(conv && conv.topo >= fxConv.base - 1, `${nome}: a conversa em tela cheia começa abaixo da faixa (${Math.round(conv ? conv.topo : -1)} >= ${Math.round(fxConv.base)})`);
    await medirOverflowEInline(page, `${nome} faixa + conversa`);
    await print(page, `03b-faixa-conversa-${nome}.png`);

    // "Depois" dispensa esta versão; a conversa volta ao lugar e a mesma versão não reaparece
    await page.locator('#faixa-atualizacao [data-acao="dispensar-atualizacao"]').click();
    await esperar(150);
    const semFaixa = await medirFaixa(page);
    const convSem = await medirConversa(page);
    conferir(!semFaixa.visivel, `${nome}: "Depois" esconde a faixa`);
    if (telaCheia) conferir(convSem && Math.abs(convSem.topo) <= 1, `${nome}: sem a faixa a conversa volta ao topo da tela (${Math.round(convSem ? convSem.topo : -1)})`);
    await emitirFluxoAberto(page);
    await esperar(400);
    conferir(!(await medirFaixa(page)).visivel, `${nome}: versão já dispensada não volta a incomodar`);
    await page.locator(`#conversa [data-acao="${telaCheia ? 'voltar' : 'fechar'}"]`).first().click();
    await page.locator('#conversa').waitFor({ state: 'hidden', timeout: 8000 });

    // 5) P0-2: menu da conta — "Recarregar a página" no celular/app; ausente no navegador de mesa
    if (ehCelular) {
      await page.locator('#bt-mob-menu').click();
      await esperar(200);
    }
    await page.locator('#bt-pessoa').click();
    await page.locator('#menu-pessoa:not([hidden])').waitFor({ state: 'visible', timeout: 5000 });
    const menu = await page.evaluate(() => {
      const bt = document.getElementById('bt-recarregar-menu');
      const prox = bt && bt.nextElementSibling;
      return { existe: Boolean(bt), txt: bt ? bt.textContent : '', alt: bt ? bt.getBoundingClientRect().height : 0, antesDeSair: Boolean(prox && prox.id === 'bt-sair') };
    });
    if (ehCelular) {
      conferir(menu.existe && menu.txt === 'Recarregar a página' && menu.alt >= 40 && menu.antesDeSair, `${nome}: "Recarregar a página" no menu da conta, antes de Sair (${menu.alt.toFixed(1)} px)`);
      await medirOverflowEInline(page, `${nome} menu da conta`);
      await print(page, `02-menu-recarregar-${nome}.png`);
      await page.locator('#bt-pessoa').click();
      await page.keyboard.press('Escape');
      await esperar(150);
    } else {
      conferir(!menu.existe, `${nome}: sem "Recarregar a página" no navegador de mesa`);
      await page.locator('#bt-pessoa').click();
    }

    // 6) P0-4 UI: ficha do funcionário (persistent, valores do servidor e desconhecido preservado)
    if (ehCelular) {
      await page.locator('#bt-mob-menu').click();
      await esperar(150);
    }
    await page.locator('#aba-equipe').click();
    await page.locator('#vista-equipe [data-acao="abrir-ficha"]').first().waitFor({ state: 'visible', timeout: 10000 });
    await esperar(200);
    await page.locator('#vista-equipe [data-acao="abrir-ficha"]').nth(0).click();
    await page.locator('dialog[open] select[name="esforco"]').waitFor({ state: 'visible', timeout: 8000 });
    const esf = await page.evaluate(() => {
      const sel = document.querySelector('dialog[open] select[name="esforco"]');
      return { valor: sel.value, ops: [...sel.querySelectorAll('option')].map((o) => [o.value, o.textContent]), alt: sel.getBoundingClientRect().height };
    });
    const valores = esf.ops.map(([v]) => v);
    conferir(valores.join(',') === ',low,medium,high,xhigh,max,persistent', `${nome}: o seletor de esforço tem os valores do servidor (${valores.join(',')})`);
    conferir(esf.ops.some(([v, r]) => v === 'persistent' && r === 'Persistente'), `${nome}: rótulo "Persistente"`);
    conferir(esf.valor === 'persistent', `${nome}: a ficha abre com persistent selecionado ("${esf.valor}")`);
    if (ehCelular) conferir(esf.alt >= 40, `${nome}: seletor de esforço >= 40 px (${esf.alt.toFixed(1)})`);
    await medirOverflowEInline(page, `${nome} ficha`);
    await print(page, `04-ficha-esforco-${nome}.png`);
    await page.locator('dialog[open] button', { hasText: 'Cancelar' }).first().click();
    await esperar(150);
    await page.locator('#vista-equipe [data-acao="abrir-ficha"]').nth(1).click();
    await page.locator('dialog[open] select[name="esforco"]').waitFor({ state: 'visible', timeout: 8000 });
    const esfDesc = await page.evaluate(() => {
      const sel = document.querySelector('dialog[open] select[name="esforco"]');
      return { valor: sel.value, ops: [...sel.querySelectorAll('option')].map((o) => o.value) };
    });
    conferir(esfDesc.valor === 'ultra_custom' && esfDesc.ops.includes('ultra_custom') && esfDesc.ops.length === 8, `${nome}: esforço desconhecido do servidor fica selecionado, sem zerar ("${esfDesc.valor}")`);
    // salvar a ficha com o desconhecido à vista: o PATCH não leva o esforço (o servidor de teste dá 400
    // a valor fora da lista, como o backend P0-R1) e a ficha salva
    const respFicha = page.waitForResponse((r) => r.request().method() === 'PATCH' && r.url().includes('/api/v1/equipe/funcionarios/'), { timeout: 8000 });
    await page.locator('dialog[open] [data-acao="salvar-ficha"]').click();
    const rf = await respFicha;
    const corpoFicha = JSON.parse(rf.request().postData() || '{}');
    conferir(rf.status() === 200 && !('esforco' in corpoFicha), `${nome}: salvar a ficha com esforço desconhecido não manda o esforço e não dá 400 (${rf.status()})`);
    await page.waitForFunction(() => !document.querySelector('dialog[open] select[name="esforco"]'), null, { timeout: 8000 }).catch(() => {});
    conferir(await page.locator('dialog[open] select[name="esforco"]').count() === 0, `${nome}: a ficha fecha depois de salvar`);
    await esperar(150);

    // 7) versão ainda mais nova: a faixa volta e "Recarregar" recarrega a página de verdade
    await definirVersao('cafebabedeadbeef');
    await emitirFluxoAberto(page);
    await page.locator('#faixa-atualizacao:not([hidden])').waitFor({ state: 'visible', timeout: 8000 });
    const fxNova = await medirFaixa(page);
    conferir(fxNova.visivel && fxNova.naTela && fxNova.btAlcanca, `${nome}: outra versão nova traz a faixa de volta`);
    const navP = page.waitForNavigation({ waitUntil: 'domcontentloaded', timeout: 10000 });
    await page.locator('#faixa-atualizacao [data-acao="recarregar-atualizacao"]').click();
    await navP;
    conferir(true, `${nome}: "Recarregar" recarregou a página`);

    conferir(csp.length === 0, `${nome}: 0 violações CSP/TT (${csp.join(' | ')})`);
    conferir(erros.length === 0, `${nome}: 0 erros JS (${erros.join(' | ')})`);
    conferir(httpRuim.length === 0, `${nome}: 0 HTTP >= 400 inesperados (${httpRuim.join(' | ')})`);
  } catch (e) {
    conferir(false, `${nome}: o roteiro parou no meio (${String(e && e.message).split('\n')[0]})`);
    await print(page, `99-parou-${nome}.png`).catch(() => {});
    conferir(csp.length === 0, `${nome}: 0 violações CSP/TT até parar (${csp.join(' | ')})`);
    conferir(erros.length === 0, `${nome}: 0 erros JS até parar (${erros.join(' | ')})`);
  } finally {
    await ctx.close();
  }
}

try {
  await testarViewport('1440-claro', 1440, 900, 'claro');
  await testarViewport('1440-escuro', 1440, 900, 'escuro');
  await testarViewport('360-claro', 360, 800, 'claro');
  await testarViewport('360-escuro', 360, 800, 'escuro');
  await testarViewport('430-claro', 430, 932, 'claro');
  await testarViewport('430-escuro', 430, 932, 'escuro');
} finally {
  await browser.close();
  await sim.fechar();
}

process.stdout.write(`\nResumo P0-UI Playwright: ${total - falhas}/${total} ok (${falhas} falhas), prints em ${SAIDA}\n`);
process.exit(falhas ? 1 : 0);
