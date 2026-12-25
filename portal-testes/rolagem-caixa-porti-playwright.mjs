#!/usr/bin/env node
// Caixa e Por ti não voltam ao topo sozinhos (Leo, #105383): "fica rolando lá pro topo da tela de novo,
// tenho que ficar voltando toda hora". Com a lista rolada para baixo, o que chega de fora (conversa que
// muda de estado, lembrete, leitura noutro aparelho, título de aba, janela que muda de largura) e o que a
// pessoa faz num item (responder dúvida) não podem tirar a tela de onde ela estava.
//
// Desktop 1440 × 900 (a moldura `.aba-palco-corpo` rola) e celular 390 × 844 (o documento rola). Para cada
// gatilho: rola para o meio da lista, dispara, espera dois quadros e 300 ms e confere que a rolagem não
// voltou (tolerância de 40 px; quando o item da própria pessoa some, um cartão).
//
// As duas causas: remontar o palco das abas (moldura nova, vista fora do documento por um instante) e trocar
// os cartões com o foco num deles (o navegador mede a página no meio da troca, com a lista pela metade, e
// corta a rolagem). Por isso há gatilhos com o foco num cartão: descartar, responder escrevendo, conversa que
// sobe na Caixa depois de voltar dela, ir e voltar pelo menu.
//
// Uso: PLAYWRIGHT_CHROME_PATH=/usr/bin/google-chrome node portal-testes/rolagem-caixa-porti-playwright.mjs [--web <pasta web>]
// (--web aponta para outra árvore, por exemplo a de antes da correção; sai com 1 se falhar.)

import { resolve } from 'node:path';
import { createRequire } from 'node:module';
import { criarServidorN3a } from './n3a-servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const WEB = argDe('--web') ? resolve(argDe('--web')) : undefined;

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

const sim = criarServidorN3a(WEB ? { pasta: WEB } : {});
const alvo = await sim.escutar(0, '127.0.0.1');
const simPost = async (rota, corpo = {}) => (await fetch(`${alvo}/_sim/${rota}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(corpo) })).json();

// 30 conversas na Caixa (as 10 últimas paradas com erro, que o Por ti também mostra) e 24 dúvidas no Por ti:
// as duas listas passam bem da altura da tela.
const sessoes = [];
for (let i = 0; i < 30; i++) sessoes.push((await simPost('cenario', { nome: 'abrir-sessao-teste', titulo: `Conversa de teste ${i + 1}` })).sessao);
for (const id of sessoes.slice(20)) sim.mundo.mudarEstado(sim.mundo.sessoes.get(id), 'erro');
await simPost('cenario', { nome: 'orq_duvida' });
const orq = sim.mundo.orqPorArea.get('trabalho');
orq.duvidas = Array.from({ length: 24 }, (_, i) => ({
  id: 3000 + i,
  pergunta: `Dúvida ${i + 1}: ${'confere o texto desta pergunta antes de decidir. '.repeat(6)}`,
  opcoes: '["Sim","Não"]',
  estado: 'aberta',
  area_trabalho: 'trabalho',
  criado_em: Date.now() - i * 60000,
}));

const { chromium } = await carregarPlaywright();
const lanc = { headless: true };
if (process.env.PLAYWRIGHT_CHROME_PATH) lanc.executablePath = process.env.PLAYWRIGHT_CHROME_PATH;
const navegador = await chromium.launch(lanc);

async function entrar(page) {
  await page.goto('/');
  const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
  await form.waitFor({ timeout: 15000 });
  await form.locator('input[name="pessoa"]').fill('ana');
  await form.locator('input[name="senha"]').fill(sim.credenciais.senha);
  await form.locator('button[type="submit"]').click();
  await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
}

const quadro = (page) => page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));

/** Quem rola a vista `sel`: a moldura com overflow que tem o que rolar, ou o documento. */
function medir(page, sel) {
  return page.evaluate((s) => {
    const v = document.querySelector(s);
    for (let el = v && v.parentElement; el && el !== document.body && el !== document.documentElement; el = el.parentElement) {
      const oy = getComputedStyle(el).overflowY;
      if ((oy === 'auto' || oy === 'scroll') && el.scrollHeight > el.clientHeight + 1) {
        return { onde: el.className || el.tagName, topo: Math.round(el.scrollTop), max: el.scrollHeight - el.clientHeight };
      }
    }
    const d = document.scrollingElement || document.documentElement;
    return { onde: 'documento', topo: Math.round(d.scrollTop), max: d.scrollHeight - d.clientHeight };
  }, sel);
}

/**
 * Espera a vista assentar depois de carregar a página: os módulos sob demanda ainda enriquecem o que fica
 * acima da lista (o compositor da Caixa cresce uns 90 px) e isso empurraria os cartões no meio da medida.
 */
async function assentar(page, sel) {
  const assinatura = () => page.evaluate((s) => {
    const v = document.querySelector(s);
    const ul = v && v.querySelector('ul.lista');
    return ul ? `${Math.round(ul.getBoundingClientRect().top + window.scrollY)}:${document.documentElement.scrollHeight}:${ul.children.length}` : '';
  }, sel);
  let ultima = await assinatura();
  let iguais = 0;
  for (let i = 0; i < 40 && iguais < 4; i++) {
    await page.waitForTimeout(250);
    const a = await assinatura();
    iguais = a === ultima ? iguais + 1 : 0;
    ultima = a;
  }
}

/** Rola com a roda do mouse (como a pessoa) até passar de `alvoPx` ou chegar no fim. */
async function rolarAte(page, sel, alvoPx) {
  const box = await page.locator(sel).boundingBox();
  await page.mouse.move(box.x + Math.min(box.width / 2, 400), Math.min(box.y + 300, 700));
  for (let i = 0; i < 30; i++) {
    const m = await medir(page, sel);
    if (m.topo >= Math.min(alvoPx, m.max - 2)) break;
    await page.mouse.wheel(0, 400);
    await page.waitForTimeout(60);
  }
  return rolagemParada(page, sel);
}

/** A roda rola suave: só mede quando duas leituras seguidas (com um quadro entre elas) batem. */
async function rolagemParada(page, sel) {
  let m = await medir(page, sel);
  for (let i = 0; i < 40; i++) {
    await quadro(page);
    await page.waitForTimeout(50);
    const n = await medir(page, sel);
    if (n.topo === m.topo) return n;
    m = n;
  }
  return m;
}

/** Leva a vista ao topo (a moldura que rola e a página). */
async function rolarAoTopo(page, sel) {
  await page.evaluate((s) => {
    const v = document.querySelector(s);
    for (let el = v && v.parentElement; el && el !== document.body && el !== document.documentElement; el = el.parentElement) {
      const oy = getComputedStyle(el).overflowY;
      if ((oy === 'auto' || oy === 'scroll') && el.scrollHeight > el.clientHeight + 1) el.scrollTop = 0;
    }
    (document.scrollingElement || document.documentElement).scrollTop = 0;
  }, sel);
  await quadro(page);
  await page.waitForTimeout(200);
}

/** Emite um evento no barramento da tela: o estado.js ao lado do main.js da página (caminho com a versão dos ativos). */
function emitirNaTela(page, nome, dados) {
  return page.evaluate(async ([n, d]) => {
    const main = document.querySelector('script[type="module"][src*="/js/main.js"]');
    const m = await import(new URL('estado.js', main.src).href);
    m.emitir(n, d);
  }, [nome, dados ?? null]);
}

/** Marca as conversas como não lidas (abrir uma delas marca lida e emite `sessao-prefs`, como na vida real). */
function marcarNaoLidas(page, ids) {
  return page.evaluate(async (lista) => {
    const main = document.querySelector('script[type="module"][src*="/js/main.js"]');
    const m = await import(new URL('estado.js', main.src).href);
    for (const id of lista) m.marcarSessaoLida(id, true);
  }, ids);
}

/**
 * Leva o `indice`-ésimo `seletor` para o meio da tela e devolve um seletor estável dele (pelo id da conversa:
 * o cartão pode ser refeito entre a medida e o clique).
 */
function trazerAoMeio(page, seletor, indice) {
  return page.evaluate(([sel, i]) => {
    const lista = document.querySelectorAll(sel);
    const el = lista[Math.min(i, lista.length - 1)];
    if (!el) return null;
    el.scrollIntoView({ block: 'center' });
    for (const a of ['data-abrir-sessao', 'data-sessao']) {
      const v = el.getAttribute(a);
      if (v) return `${sel}[${a}="${v}"]`;
    }
    return null;
  }, [seletor, indice]);
}

/**
 * Abrir uma conversa pelo cartão (ela estava não lida) e fechar de volta: a lista fica onde estava nas duas pontas.
 * No largo a conversa abre ao lado e a lista segue à vista; no celular ela cobre a tela e o "Voltar" devolve a lista.
 */
async function abrirEFechar(page, sel, rotulo, seletorBotao, indice, movel) {
  const alvoBt = await trazerAoMeio(page, seletorBotao, indice);
  if (!alvoBt) {
    conferir(false, `${rotulo}: nada com ${seletorBotao}`);
    return;
  }
  await quadro(page);
  const antes = await medir(page, sel);
  if (antes.topo < 300) {
    conferir(false, `${rotulo}: não deu para rolar a lista (topo ${antes.topo}, em ${antes.onde})`);
    return;
  }
  await page.locator(alvoBt).first().click();
  await page.locator('#conversa:not([hidden])').waitFor({ timeout: 10000 });
  await page.waitForTimeout(400);
  if (!movel) {
    const aberta = await medir(page, sel);
    conferir(aberta.topo >= antes.topo - 40, `${rotulo}: abrir a conversa mantém a lista: ${antes.topo} → ${aberta.topo} px`);
  }
  await page.locator(`#conversa [data-acao="${movel ? 'voltar' : 'fechar'}"]`).first().click();
  await page.locator('#conversa').waitFor({ state: 'hidden', timeout: 10000 });
  await quadro(page);
  await page.waitForTimeout(300);
  const fechada = await medir(page, sel);
  conferir(fechada.topo >= antes.topo - 40, `${rotulo}: fechar a conversa devolve a lista onde estava: ${antes.topo} → ${fechada.topo} px`);
}

/** O primeiro cartão de dúvida com `seletor` habilitado e inteiro dentro da janela (id da dúvida), ou null. */
function duvidaNaJanela(page, vista, seletor) {
  return page.evaluate(([v, s]) => {
    for (const art of document.querySelectorAll(`${v} .duvida`)) {
      const el = art.querySelector(s);
      if (!el || el.disabled) continue; // a dúvida recém-respondida fica travada durante o "Desfazer"
      const r = el.getBoundingClientRect();
      if (r.top > 80 && r.bottom < window.innerHeight - 80) return art.getAttribute('data-duvida');
    }
    return null;
  }, [vista, seletor]);
}

/**
 * O primeiro cartão à vista em `sel` (pela chave: dúvida, conversa ou pedido) e a altura dele na tela; com
 * `chave`, só a altura daquele cartão (null se ele saiu).
 */
function cartaoAVista(page, sel, chave) {
  return page.evaluate(([s, ch]) => {
    const v = document.querySelector(s);
    if (!v) return null;
    if (ch) {
      const el = v.querySelector(`.lista [${ch.nome}="${ch.valor}"]`);
      return el ? { ...ch, y: Math.round(el.getBoundingClientRect().top) } : null;
    }
    let topo = 0;
    for (let el = v.parentElement; el && el !== document.body; el = el.parentElement) {
      const oy = getComputedStyle(el).overflowY;
      if ((oy === 'auto' || oy === 'scroll') && el.scrollHeight > el.clientHeight + 1) {
        topo = el.getBoundingClientRect().top;
        break;
      }
    }
    // só nas listas: a faixa "Agora" da Caixa repete a conversa (mesmo data-sessao) acima da lista
    for (const el of v.querySelectorAll('.lista [data-duvida], .lista [data-sessao], .lista [data-pedido]')) {
      const r = el.getBoundingClientRect();
      if (r.height <= 0 || r.bottom <= topo + 1) continue;
      const nome = ['data-duvida', 'data-sessao', 'data-pedido'].find((k) => el.hasAttribute(k));
      return { nome, valor: el.getAttribute(nome), y: Math.round(r.top) };
    }
    return null;
  }, [sel, chave || null]);
}

/**
 * Desce de 200 em 200 px (com a roda, como a pessoa) até um cartão de dúvida com `seletor` ficar inteiro no
 * meio da janela: com cartões altos (celular) a posição de chegada pode não ter nenhum.
 */
async function rolarAteDuvida(page, sel, seletor) {
  for (let i = 0; i < 15; i++) {
    if (await duvidaNaJanela(page, sel, seletor)) return;
    await page.mouse.wheel(0, 200);
    await rolagemParada(page, sel);
  }
}

async function gatilho(page, sel, rotulo, fazer, { tolerancia = 40, alvoPx = 1400, duvidaCom = null } = {}) {
  let antes = await rolarAte(page, sel, alvoPx);
  if (duvidaCom) {
    await rolarAteDuvida(page, sel, duvidaCom);
    antes = await rolagemParada(page, sel);
  }
  if (antes.topo < 300) {
    conferir(false, `${rotulo}: não deu para rolar a lista (topo ${antes.topo}, máximo ${antes.max}, em ${antes.onde})`);
    return;
  }
  const visto = await cartaoAVista(page, sel);
  await fazer();
  await quadro(page);
  await page.waitForTimeout(300);
  await quadro(page);
  const depois = await medir(page, sel);
  // o cartão que estava no alto da tela continua no mesmo ponto (se ele mesmo não saiu)
  const agora = visto ? await cartaoAVista(page, sel, visto) : null;
  const andou = agora ? agora.y - visto.y : null;
  conferir(
    depois.topo >= antes.topo - tolerancia && (andou === null || Math.abs(andou) <= tolerancia),
    `${rotulo}: rolagem ${antes.topo} → ${depois.topo} px (${antes.onde}); cartão à vista ${andou === null ? 'saiu' : `andou ${andou} px`}`,
  );
}

async function cenario({ largura, altura, movel }) {
  const nome = `${largura}×${altura}`;
  const ctx = await navegador.newContext({ baseURL: alvo, viewport: { width: largura, height: altura }, hasTouch: !!movel, isMobile: !!movel });
  const page = await ctx.newPage();
  const erros = [];
  page.on('pageerror', (e) => erros.push(String(e && e.message)));
  await entrar(page);

  // ---------- Por ti ----------
  await page.goto('/por-ti');
  const PORTI = '#vista-porti';
  await page.locator(`${PORTI} .duvida`).nth(10).waitFor({ timeout: 15000 });
  await page.waitForTimeout(3500); // passa a janela de abertura (JANELA_ABERTURA_MS)
  await assentar(page, PORTI);

  await gatilho(page, PORTI, `${nome} Por ti · preferência de conversa (lembrete, lida noutro aparelho)`, () => emitirNaTela(page, 'sessao-prefs', { sessao: sessoes[3], naoLida: true }));
  await gatilho(page, PORTI, `${nome} Por ti · conversa muda de estado (SSE)`, async () => {
    sim.mundo.mudarEstado(sim.mundo.sessoes.get(sessoes[5]), 'rodando');
    await page.waitForTimeout(200);
  });
  await gatilho(page, PORTI, `${nome} Por ti · estado do orquestrador chega`, () => emitirNaTela(page, 'orq-estado'));
  await gatilho(page, PORTI, `${nome} Por ti · responder dúvida no meio da lista`, async () => {
    const id = await duvidaNaJanela(page, PORTI, '.perm-opcoes button');
    if (!id) throw new Error('nenhuma dúvida com botão visível');
    await page.locator(`${PORTI} .duvida[data-duvida="${id}"] .perm-opcoes button`, { hasText: 'Sim' }).first().click();
    await page.waitForTimeout(500);
  }, { tolerancia: 400, duvidaCom: '.perm-opcoes button' });
  // o foco fica no cartão que some (botão Descartar, campo da resposta): é aqui que a lista pulava para o topo
  await gatilho(page, PORTI, `${nome} Por ti · descartar uma dúvida no meio da lista`, async () => {
    const id = await duvidaNaJanela(page, PORTI, '[data-acao="duvida-descartar"]');
    if (!id) throw new Error('nenhuma dúvida com Descartar visível');
    await page.locator(`${PORTI} .duvida[data-duvida="${id}"] [data-acao="duvida-descartar"]`).first().click();
    await page.waitForTimeout(500);
  }, { tolerancia: 700, duvidaCom: '[data-acao="duvida-descartar"]' });
  await gatilho(page, PORTI, `${nome} Por ti · responder escrevendo no meio da lista`, async () => {
    const id = await duvidaNaJanela(page, PORTI, '.duv-acoes input.campo');
    if (!id) throw new Error('nenhuma dúvida com campo visível');
    const card = page.locator(`${PORTI} .duvida[data-duvida="${id}"]`).first();
    await card.locator('.duv-acoes input.campo').fill('Pode seguir assim.');
    await card.locator('.duv-acoes button.primario').click();
    await page.waitForTimeout(800);
  }, { tolerancia: 700, duvidaCom: '.duv-acoes input.campo' });
  // Com o cabeçalho à vista, o "Atualizar" mostra o que chegou no alto da lista: a tela não segura o primeiro
  // cartão (isso esconderia a dúvida nova acima dele).
  {
    await rolarAoTopo(page, PORTI);
    const idNovo = movel ? 2998 : 2999;
    orq.duvidas.unshift({ id: idNovo, pergunta: `Dúvida que acabou de chegar (${nome})`, opcoes: '["Sim","Não"]', estado: 'aberta', area_trabalho: 'trabalho', criado_em: Date.now() });
    await page.locator(`${PORTI} [data-acao="porti-atualizar"]`).first().click();
    const nova = page.locator(`${PORTI} .duvida[data-duvida="${idNovo}"]`).first();
    await nova.waitFor({ timeout: 10000 });
    await quadro(page);
    await page.waitForTimeout(300);
    const m = await medir(page, PORTI);
    const y = await nova.evaluate((el) => Math.round(el.getBoundingClientRect().top));
    conferir(m.topo <= 40 && y > 0 && y < (movel ? 844 : 900) - 60, `${nome} Por ti · "Atualizar" perto do topo mostra a dúvida que chegou: rolagem ${m.topo} px, dúvida nova em y=${y}`);
  }
  if (!movel) {
    await gatilho(page, PORTI, `${nome} Por ti · janela cruza 1280 px`, async () => {
      await page.setViewportSize({ width: 1270, height: altura });
      await page.waitForTimeout(200);
      await page.setViewportSize({ width: largura, height: altura });
    });
  }
  await marcarNaoLidas(page, sessoes);
  await abrirEFechar(page, PORTI, `${nome} Por ti · "Abrir conversa" de uma parada não lida`, `${PORTI} .porti-parada [data-abrir-sessao]`, 4, movel);

  // ---------- Caixa ----------
  await page.goto('/caixa');
  const CAIXA = '#vista-caixa';
  await page.locator(`${CAIXA} .cartao-sessao`).nth(20).waitFor({ timeout: 15000 });
  await assentar(page, CAIXA);
  await gatilho(page, CAIXA, `${nome} Caixa · preferência de conversa (lembrete, lida noutro aparelho)`, () => emitirNaTela(page, 'sessao-prefs', { sessao: sessoes[7], naoLida: true }), { alvoPx: 900 });
  await gatilho(page, CAIXA, `${nome} Caixa · conversa muda de estado (SSE)`, async () => {
    sim.mundo.mudarEstado(sim.mundo.sessoes.get(sessoes[9]), 'rodando');
    await page.waitForTimeout(200);
  }, { alvoPx: 900 });
  await gatilho(page, CAIXA, `${nome} Caixa · estado do orquestrador chega`, () => emitirNaTela(page, 'orq-estado'), { alvoPx: 900 });
  await marcarNaoLidas(page, sessoes);
  await abrirEFechar(page, CAIXA, `${nome} Caixa · abrir uma conversa não lida pelo cartão`, `${CAIXA} .cartao-sessao`, 18, movel);
  // o foco voltou ao cartão da conversa fechada; uma conversa lá de baixo ganha atividade e sobe para o topo
  await gatilho(page, CAIXA, `${nome} Caixa · conversa de baixo sobe com o foco num cartão`, async () => {
    sim.mundo.mudarEstado(sim.mundo.sessoes.get(sessoes[1]), 'rodando');
    await page.waitForTimeout(300);
  }, { alvoPx: 900, tolerancia: 400 });

  // Ir ao Por ti pelo menu e voltar: a Caixa volta onde estava, e o Por ti também (como abas de navegador).
  {
    const menu = (v) => (movel ? `#mob-nav-${v}` : `#aba-${v}`);
    const caixaAntes = await rolarAte(page, CAIXA, 900);
    await page.locator(menu('porti')).click();
    await page.locator(`${PORTI}:not([hidden]) .duvida`).first().waitFor({ timeout: 15000 });
    await quadro(page);
    const portiAntes = await rolarAte(page, PORTI, 1400);
    await page.locator(menu('caixa')).click();
    await page.locator(`${CAIXA}:not([hidden])`).waitFor();
    await quadro(page);
    await page.waitForTimeout(200);
    const caixaDepois = await medir(page, CAIXA);
    conferir(Math.abs(caixaDepois.topo - caixaAntes.topo) <= 40, `${nome} Caixa · voltar pelo menu devolve a rolagem: ${caixaAntes.topo} → ${caixaDepois.topo} px`);
    await page.locator(menu('porti')).click();
    await page.locator(`${PORTI}:not([hidden])`).waitFor();
    await quadro(page);
    await page.waitForTimeout(200);
    const portiDepois = await medir(page, PORTI);
    conferir(Math.abs(portiDepois.topo - portiAntes.topo) <= 40, `${nome} Por ti · voltar pelo menu devolve a rolagem: ${portiAntes.topo} → ${portiDepois.topo} px`);
  }

  conferir(!erros.length, `${nome} sem erro de página${erros.length ? `: ${erros.slice(0, 3).join(' | ')}` : ''}`);
  await ctx.close();
}

try {
  await cenario({ largura: 1440, altura: 900 });
  await cenario({ largura: 390, altura: 844, movel: true });
} finally {
  await navegador.close();
  sim.servidor.close();
}
process.stdout.write(`\n${falhas ? `${falhas} falha(s)` : 'tudo ok'}\n`);
process.exit(falhas ? 1 : 0);
