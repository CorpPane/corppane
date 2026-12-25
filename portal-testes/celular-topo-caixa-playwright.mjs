#!/usr/bin/env node
// Conversa no celular, no Chromium de verdade (tarefa nucleo-portal-celular-topo-e-caixa-apertam-conversa-20261223).
// O Leo viu no iPhone (440×956) uma conversa rodando em que o topo empilhava 8 faixas e a caixa de texto
// crescia até 40vh: sobrava uma linha da conversa. Aqui a mesma cena, em 440×956 e 375×667 (toque,
// pointer coarse): conversa rodando, custo, #id, acesso total, política gerenciada, contexto e cache, e
// 600 caracteres na caixa; sem e com teclado. O teclado do iPhone não encolhe a janela de layout: o
// visualViewport encolhe e desce até a caixa. A simulação troca window.visualViewport por um igual
// (altura = janela − teclado, offsetTop = teclado) e mede só a parte visível.
//
// Critérios (sem --so-medir, sai 1 se algum falha):
//  1. topo: tudo acima da conversa cabe em 2 linhas (<= 120 px) e o resto abre num toque (gaveta),
//     com alvos de toque >= 40 px;
//  2. caixa: Parar e Pôr na fila só com o ícone, a caixa de texto com o resto da linha, até 25% da altura
//     (com teclado, da parte visível) e rolando por dentro;
//  3. conversa: >= 50% da altura útil (com teclado: da parte visível) com o agente rodando;
//  4. não pula: chegando texto, plano, uso e fim de turno, o trecho que a pessoa lê fica parado
//     (rolada para cima) e o fim continua à vista (no fim, inclusive com a caixa crescendo);
//  5. desktop (1440×900): o topo largo continua igual (identidade e #id na barra única, custo,
//     contexto e política à vista; Parar e Pôr na fila com o nome), sem botão de gaveta.
//
// Uso: node portal-testes/celular-topo-caixa-playwright.mjs [--web <pasta web>] [--prints <pasta>]
//        [--rotulo antes|depois] [--json <arquivo>] [--so-medir]
// (PLAYWRIGHT_CHROME_PATH=/usr/bin/google-chrome na VPS)

import http from 'node:http';
import { readFile, mkdirSync, writeFileSync, existsSync } from 'node:fs';
import { join, extname, normalize, sep, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const arg = (nome, padrao = '') => {
  const i = process.argv.indexOf(nome);
  return i > 0 && process.argv[i + 1] ? process.argv[i + 1] : padrao;
};
const WEB_ARG = arg('--web');
const WEB = (WEB_ARG ? resolve(WEB_ARG) : fileURLToPath(new URL('../crates/servico/web/', import.meta.url))).replace(/[\\/]?$/, sep);
const PRINTS = arg('--prints') ? resolve(arg('--prints')) : '';
const ROTULO = arg('--rotulo', 'depois');
const JSON_SAIDA = arg('--json') ? resolve(arg('--json')) : '';
const SO_MEDIR = process.argv.includes('--so-medir');
const TIPOS = { '.js': 'text/javascript', '.css': 'text/css', '.html': 'text/html', '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.json': 'application/json' };

/** Tamanhos medidos: janela e altura visível com o teclado aberto (iPhone 16 Pro Max e iPhone SE). */
const TELAS = [
  { nome: '440x956', w: 440, h: 956, escala: 3, teclado: 380 },
  { nome: '375x667', w: 375, h: 667, escala: 2, teclado: 300 },
];
const SESSAO = 's-104670-cel';
const TEXTO_600 = ('E sair da rotina, travar no erro, é meio chato, né? Porque pode parar de rodar e nunca mais rodar. '
  + 'Como assim, o Antigravity tiver marcado não suportado em rotina? Isso é uma falha muito grave. ').repeat(4).slice(0, 600);

const pagina = () => `<!DOCTYPE html><html lang="pt-BR" data-tema="claro"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover"><link rel="stylesheet" href="/ativos/app.css">
<style>html,body{margin:0;height:100%}</style></head>
<body class="com-conversa"><section id="m" class="painel-conversa cvp" aria-label="Conversa"></section>
<script type="module">
import { Conversa } from '/ativos/js/conversa.js';
import { estado } from '/ativos/js/estado.js';
window.Conversa = Conversa; window.estadoPortal = estado; window.pronto = true;</script></body></html>`;

/** visualViewport igual ao do iPhone: a janela fica, a parte visível encolhe e desce até a caixa. */
function instalarVisualViewport() {
  const alvo = new EventTarget();
  const st = { ativo: false, altura: 0 };
  const deslocado = () => (st.ativo ? Math.max(0, window.innerHeight - st.altura) : 0);
  Object.defineProperties(alvo, {
    height: { get: () => (st.ativo ? st.altura : window.innerHeight) },
    width: { get: () => window.innerWidth },
    offsetTop: { get: deslocado },
    offsetLeft: { get: () => 0 },
    pageTop: { get: () => deslocado() + window.scrollY },
    pageLeft: { get: () => window.scrollX },
    scale: { get: () => 1 },
  });
  Object.defineProperty(window, 'visualViewport', { configurable: true, get: () => alvo });
  window.__vv = {
    st,
    abrir(altura) { st.ativo = true; st.altura = altura; alvo.dispatchEvent(new Event('resize')); },
    fechar() { st.ativo = false; alvo.dispatchEvent(new Event('resize')); },
  };
}

async function carregarPlaywright() {
  for (const nome of [process.env.PLAYWRIGHT_MODULE, 'playwright'].filter(Boolean)) {
    try {
      const { chromium } = await import(nome);
      if (chromium) return { chromium };
    } catch { /* tenta o próximo */ }
  }
  const req = createRequire(import.meta.url);
  for (const nome of [process.env.PLAYWRIGHT_MODULE, 'playwright', 'playwright-core', '/opt/ratoeira/playwright/node_modules/playwright'].filter(Boolean)) {
    try {
      const m = req(nome);
      if (m && m.chromium) return m;
    } catch { /* tenta o próximo */ }
  }
  throw new Error('Playwright não encontrado.');
}

/** Histórico: 6 turnos encerrados (o último com cache) e um 7º rodando, com texto chegando. */
function historico() {
  let id = 0;
  let turno = 't1';
  const evs = [];
  const ev = (nome, dados) => evs.push({ evento_id: ++id, sessao: SESSAO, turno, nome, dados });
  const paragrafo = (n) => `Parágrafo ${n}: conferi a rotina, o motor e o registro de auditoria; `
    + 'o login, o 2FA e a troca de conta ficam no mesmo lugar, e a próxima rodada já sai com o ajuste.';
  for (let t = 1; t <= 6; t++) {
    turno = `t${t}`;
    ev('turno.inicio', { turno, origem: 'pessoa', pedido: { texto: `Pedido ${t}: confere a segurança do CorpPane contra a Ratoeira e me diz o que falta.` } });
    ev('mensagem.pedaco', {
      de: 'agente',
      mensagem: `m${t}`,
      texto: `Resposta ${t}.\n\n${[1, 2, 3].map((k) => paragrafo(`${t}.${k}`)).join('\n\n')}\n\n- **Registro de auditoria que não se altera** (login, 2FA, troca de conta)\n- Sessões com prazo e revogação`,
    });
    ev('turno.fim', { turno, motivo: 'fim', tokens: t === 6 ? { total: 812345, cache_lida: 24214292, cache_gravada: 812345 } : { total: 18200 } });
  }
  ev('uso', { contexto_usado: 57000, janela: 400000 });
  turno = 't7';
  ev('turno.inicio', { turno, origem: 'pessoa', pedido: { texto: 'Agora roda a auditoria inteira de novo e me avisa.' } });
  ev('mensagem.pedaco', { de: 'agente', mensagem: 'm7', texto: 'Rodando a auditoria. ' });
  return evs;
}

const INFO = {
  sessao: SESSAO,
  titulo: 'Segurança do portal e do motor',
  agente: 'claude',
  modelo: 'opus',
  esforco: 'max',
  estado: 'rodando',
  pasta: '/srv/areas/trabalho',
  modo: { classe: 'sem_permissao', id: 'bypassPermissions' },
  config_imposta: { ativa: true },
  orq: { conversa_id: 104670 },
  gasto: { custo_usd: 9.74, origem_custo: 'informado', tokens_total: 25026637, turnos: 6 },
  anuncio: {
    modos: [
      { id: 'default', nome: 'Default', classe: 'pergunta_sempre' },
      { id: 'bypassPermissions', nome: 'Bypass permissions', classe: 'sem_permissao' },
    ],
    opcoes: [
      { categoria: 'model', atual: 'opus', valores: [{ valor: 'opus', nome: 'Opus 5.5' }, { valor: 'sonnet', nome: 'Sonnet 5.5' }] },
      { categoria: 'thought_level', atual: 'max', valores: [{ valor: 'max', nome: 'Max' }, { valor: 'high', nome: 'High' }] },
    ],
  },
};

/** Medidas na página (sem teclado: altura útil = janela; com teclado: a parte visível do visualViewport). */
function medirNaPagina() {
  const c = window.c;
  const vvSt = window.__vv.st;
  const H = window.innerHeight;
  const util = vvSt.ativo ? { topo: H - vvSt.altura, alt: vvSt.altura } : { topo: 0, alt: H };
  const rect = (el) => el.getBoundingClientRect();
  const visivel = (el) => !!el && el.getClientRects().length > 0 && rect(el).height > 0;
  const rLt = rect(c.lt);
  const rPainel = rect(c.raiz);
  // faixas acima da conversa (topo + slots + faixas + barra técnica), cada uma com a altura
  const faixas = [];
  for (const el of [...c.raiz.querySelector('.conv-topo').children, ...[...c.raiz.children].slice(1)]) {
    if (el === c.caixaLt || el.matches('.cvp-sub, .rodape')) continue;
    if (!visivel(el) || el.matches('.menu')) continue;
    const r = rect(el);
    if (r.bottom > rLt.top + 1) continue;
    faixas.push({ classe: String(el.className).split(' ').slice(0, 2).join('.'), altura: Math.round(r.height) });
  }
  const tx = c.texto;
  const rTx = rect(tx);
  const linha = c.compositor.querySelector('.comp-linha');
  const rLinha = rect(linha);
  const rRod = rect(c.rodape);
  const larg = (el) => (visivel(el) ? Math.round(rect(el).width) : 0);
  const visTopo = Math.max(rLt.top, util.topo);
  const visBase = Math.min(rLt.bottom, util.topo + util.alt);
  const conversaVisivel = Math.max(0, visBase - visTopo);
  return {
    janela: { w: window.innerWidth, h: H },
    util,
    topo: { altura: Math.round(rLt.top - rPainel.top), faixas, linhas: faixas.length },
    caixa: {
      largura: Math.round(rTx.width),
      larguraLinha: Math.round(rLinha.width),
      pctLargura: +(rTx.width / rLinha.width).toFixed(3),
      altura: Math.round(rTx.height),
      pctAltura: +(rTx.height / util.alt).toFixed(3),
      rolaPorDentro: tx.scrollHeight > tx.clientHeight + 1 && /auto|scroll/.test(getComputedStyle(tx).overflowY),
      parar: larg(c.btParar),
      enviar: larg(c.btEnviar),
      rotuloEnviar: c.btEnviar.getAttribute('aria-label'),
      rotuloParar: c.btParar.getAttribute('aria-label') || c.btParar.textContent.trim(),
    },
    rodape: { altura: Math.round(rRod.height), pct: +(rRod.height / util.alt).toFixed(3) },
    conversa: { altura: Math.round(conversaVisivel), pct: +(conversaVisivel / util.alt).toFixed(3) },
  };
}

async function main() {
  if (PRINTS) mkdirSync(PRINTS, { recursive: true });
  const srv = http.createServer((q, r) => {
    const url = decodeURIComponent((q.url || '/').split('?')[0]);
    if (url === '/') {
      r.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      r.end(pagina());
      return;
    }
    if (url.startsWith('/api/')) {
      r.writeHead(404, { 'content-type': 'application/json' });
      r.end(JSON.stringify({ erro: { codigo: 'sim.ausente', mensagem: 'sem servidor neste roteiro' } }));
      return;
    }
    const p = normalize(join(WEB, url));
    if (!p.startsWith(WEB)) {
      r.writeHead(403);
      r.end();
      return;
    }
    readFile(p, (e, b) => {
      if (e) {
        r.writeHead(404);
        r.end();
        return;
      }
      r.writeHead(200, { 'content-type': TIPOS[extname(p)] || 'application/octet-stream' });
      r.end(b);
    });
  }).listen(0, '127.0.0.1');
  await new Promise((ok) => srv.on('listening', ok));
  const base = `http://127.0.0.1:${srv.address().port}/`;
  const pw = await carregarPlaywright();
  const lanc = { headless: true };
  if (process.env.PLAYWRIGHT_CHROME_PATH) lanc.executablePath = process.env.PLAYWRIGHT_CHROME_PATH;
  const nav = await pw.chromium.launch(lanc);
  const erros = [];
  const resultado = { rotulo: ROTULO, web: WEB, telas: {} };
  const prints = [];
  const foto = async (pg, nome, clip) => {
    if (!PRINTS) return;
    const arq = join(PRINTS, `${ROTULO}-${nome}.png`);
    await pg.screenshot(clip ? { path: arq, clip } : { path: arq });
    prints.push(arq);
  };
  const quadros = (pg, n = 3) => pg.evaluate((k) => new Promise((ok) => {
    let i = 0;
    const passo = () => (++i >= k ? ok() : requestAnimationFrame(passo));
    requestAnimationFrame(passo);
  }), n);
  // `semCssCelular`: não espera o css/lazy/n3a-celular.css (critério 6 segura esse arquivo no caminho)
  const montarConversa = async (pg, { semCssCelular = false } = {}) => {
    await pg.goto(base);
    await pg.waitForFunction(() => window.pronto === true);
    await pg.evaluate(async ({ info, evs, sessao, texto }) => {
      window.estadoPortal.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'tudo' };
      window.estadoPortal.sessoes.set(sessao, { ...info });
      const c = new window.Conversa(sessao, document.getElementById('m'), {});
      window.c = c;
      for (const e of evs) c.aplicar(e, false);
      c.renderInicial();
      c.texto.value = texto;
      c.texto.dispatchEvent(new Event('input', { bubbles: true }));
    }, { info: INFO, evs: historico(), sessao: SESSAO, texto: TEXTO_600 });
    // o módulo N3-A e o CSS lazy chegam depois do 1º quadro
    await pg.waitForFunction(() => window.c && window.c.n3aTopo && window.c.n3aBarra);
    await pg.waitForFunction((sem) => [...document.querySelectorAll('link[rel="stylesheet"]')]
      .every((l) => l.sheet || (sem && l.id === 'css-lazy-n3a-celular')), semCssCelular);
    await pg.evaluate(() => document.fonts && document.fonts.ready);
    await pg.waitForTimeout(250);
    await pg.evaluate(() => window.c.rolarAoFim(false, true));
    await quadros(pg, 10);
  };

  try {
    for (const t of TELAS) {
      const ctx = await nav.newContext({ viewport: { width: t.w, height: t.h }, deviceScaleFactor: t.escala, isMobile: true, hasTouch: true });
      await ctx.addInitScript(instalarVisualViewport);
      const pg = await ctx.newPage();
      pg.on('pageerror', (e) => erros.push(`${t.nome} pageerror: ${e.message}`));
      await montarConversa(pg);
      const r = { semTeclado: null, comTeclado: null, gaveta: null, pulo: null };

      // 1-3 sem teclado
      r.semTeclado = await pg.evaluate(medirNaPagina);
      await foto(pg, `${t.nome}-sem-teclado`);

      // com teclado: foco na caixa e visualViewport menor (a parte de cima sai da tela, como no iPhone)
      await pg.evaluate((alt) => {
        window.c.texto.focus();
        window.__vv.abrir(alt);
      }, t.h - t.teclado);
      await quadros(pg, 6);
      await pg.evaluate(() => window.c.rolarAoFim(false, true));
      await quadros(pg, 10);
      r.comTeclado = await pg.evaluate(medirNaPagina);
      await foto(pg, `${t.nome}-com-teclado`, { x: 0, y: t.teclado, width: t.w, height: t.h - t.teclado });
      await pg.evaluate(() => {
        window.c.texto.blur();
        window.__vv.fechar();
      });
      await quadros(pg, 6);

      // gaveta: o que saiu do topo abre num toque (só na versão nova)
      const temGaveta = await pg.evaluate(() => !!document.querySelector('[data-acao="detalhes-conversa"]'));
      if (temGaveta) {
        const bt = pg.locator('[data-acao="detalhes-conversa"]');
        r.gaveta = { visivelNoTopo: await bt.isVisible() };
        await bt.tap();
        await quadros(pg, 6);
        r.gaveta.aberta = await pg.evaluate(() => {
          const c = window.c;
          const vis = (sel) => {
            const el = c.raiz.querySelector(sel);
            return !!el && el.getClientRects().length > 0 && el.getBoundingClientRect().height > 0;
          };
          return {
            expandido: c.raiz.querySelector('[data-acao="detalhes-conversa"]').getAttribute('aria-expanded'),
            modelo: vis('.n3a-cab-ident-slot'),
            id: vis('.n3a-id-copiar') ? c.raiz.querySelector('.n3a-id-copiar').textContent.trim() : '',
            custo: vis('.n3a-cel-gasto') ? c.raiz.querySelector('.n3a-cel-gasto').textContent.trim() : '',
            acessoTotal: vis('.n3a-topo-acesso-mob [data-acesso-total]'),
            politica: vis('.conv-faixas > .faixa.marca'),
            contexto: vis('.n3a-barra .n3a-ctx'),
            cache: vis('.n3a-barra .n3a-cache'),
            escudoNoBotao: !!c.raiz.querySelector('[data-acao="detalhes-conversa"] .n3a-acesso-ico'),
            // alvos de toque da gaveta (altura e largura em px)
            alvoBotao: (() => {
              const r = c.raiz.querySelector('[data-acao="detalhes-conversa"]').getBoundingClientRect();
              return Math.round(Math.min(r.width, r.height));
            })(),
            alvoCusto: vis('.n3a-cel-gasto') ? Math.round(c.raiz.querySelector('.n3a-cel-gasto').getBoundingClientRect().height) : 0,
          };
        });
        await foto(pg, `${t.nome}-gaveta-aberta`);
        await bt.tap();
        await quadros(pg, 6);
        r.gaveta.fechou = await pg.evaluate(() => window.c.raiz.querySelector('[data-acao="detalhes-conversa"]').getAttribute('aria-expanded') === 'false'
          && !window.c.raiz.querySelector('.n3a-cab-ident-bar').getClientRects().length);
      }

      // 4. não pula: rolada para cima, chegam texto, plano, uso e o fim do turno
      await pg.evaluate(() => window.c.rolarAoFim(false, true));
      await quadros(pg, 10);
      await pg.evaluate(() => {
        const lt = window.c.lt;
        lt.scrollTop = Math.max(0, lt.scrollHeight - lt.clientHeight - 240);
      });
      // a pessoa continua rolando depois da janela de 450 ms da rolagem automática: aí noFim vira false
      await pg.waitForTimeout(600);
      await pg.evaluate(() => { window.c.lt.scrollTop -= 4; });
      await quadros(pg, 4);
      const ref = await pg.evaluate(() => {
        const lt = window.c.lt;
        const rLt = lt.getBoundingClientRect();
        // o 1º trecho com o topo à vista; com a conversa espremida (versão antiga), o 1º que aparece
        const candidatos = [...lt.querySelectorAll('.prosa *, .balao, .divisor-turno')].filter((el) => {
          const r = el.getBoundingClientRect();
          return r.height > 0 && r.bottom > rLt.top && r.top < rLt.bottom;
        });
        const alvo = candidatos.find((el) => el.getBoundingClientRect().top >= rLt.top) || candidatos[0];
        if (!alvo) return null;
        alvo.setAttribute('data-ref-pulo', '1');
        return { topo: alvo.getBoundingClientRect().top, noFim: window.c.noFim };
      });
      const eventosVivos = [
        ['mensagem.pedaco', { de: 'agente', mensagem: 'm7', texto: 'Conferi o login e o 2FA. ' }],
        ['plano', { passos: [
          { conteudo: 'Rodar a auditoria', estado: 'em_andamento', prioridade: 'alta' },
          { conteudo: 'Conferir o registro', estado: 'pendente', prioridade: 'media' },
          { conteudo: 'Resumir para o Leo', estado: 'pendente', prioridade: 'baixa' },
        ] }],
        ['mensagem.pedaco', { de: 'agente', mensagem: 'm7', texto: 'Agora o registro de auditoria. ' }],
        ['uso', { contexto_usado: 98000, janela: 400000 }],
        ['mensagem.pedaco', { de: 'agente', mensagem: 'm7', texto: 'Tudo certo até aqui.\n\n- item novo da auditoria' }],
        ['turno.fim', { turno: 't7', motivo: 'fim', tokens: { total: 1200345, cache_lida: 31987654, cache_gravada: 1500321 } }],
      ];
      let maxDesvio = 0;
      const desvios = [];
      if (ref) {
        let id = 1000;
        for (const [nome, dados] of eventosVivos) {
          await pg.evaluate(({ nome, dados, id }) => window.c.aplicar({ evento_id: id, sessao: window.c.sessao, turno: 't7', nome, dados }, true), { nome, dados, id: ++id });
          await quadros(pg, 4);
          const agora = await pg.evaluate(() => {
            const el = document.querySelector('[data-ref-pulo="1"]');
            return el ? el.getBoundingClientRect().top : null;
          });
          const d = agora === null ? 9999 : Math.round(Math.abs(agora - ref.topo));
          desvios.push(`${nome}:${d}`);
          maxDesvio = Math.max(maxDesvio, d);
        }
      }
      // no fim: chegando texto e com a caixa crescendo (ditado), o fim da conversa fica à vista
      await pg.evaluate(() => {
        window.c.aplicar({ evento_id: 2000, sessao: window.c.sessao, turno: 't8', nome: 'turno.inicio', dados: { turno: 't8', origem: 'pessoa', pedido: { texto: 'Mais uma rodada.' } } }, true);
        window.c.rolarAoFim(false, true);
      });
      await quadros(pg, 12);
      const noFim = [];
      let id2 = 2000;
      for (let k = 0; k < 4; k++) {
        await pg.evaluate(({ id, k }) => {
          const c = window.c;
          c.aplicar({ evento_id: id, sessao: c.sessao, turno: 't8', nome: 'mensagem.pedaco', dados: { de: 'agente', mensagem: 'm8', texto: `Pedaço ${k + 1} da resposta nova, com uma frase comprida o bastante para quebrar a linha no celular. ` } }, true);
        }, { id: ++id2, k });
        await quadros(pg, 4);
        noFim.push(await pg.evaluate(() => Math.round(window.c.distanciaDoFim())));
      }
      // a caixa cresce (ditado) sem chegar texto novo
      await pg.evaluate(() => {
        const c = window.c;
        c.texto.value = '';
        c.texto.dispatchEvent(new Event('input', { bubbles: true }));
      });
      await quadros(pg, 6);
      await pg.evaluate(() => window.c.rolarAoFim(false, true));
      await quadros(pg, 12);
      await pg.evaluate((texto) => {
        const c = window.c;
        c.texto.value = texto;
        c.texto.dispatchEvent(new Event('input', { bubbles: true }));
      }, TEXTO_600);
      await quadros(pg, 6);
      const caixaCresceu = await pg.evaluate(() => Math.round(window.c.distanciaDoFim()));
      r.pulo = { referencia: !!ref, lendoAcima: !!ref && ref.noFim === false, maxDesvio, desvios, noFim, caixaCresceu };
      await foto(pg, `${t.nome}-depois-do-streaming`);
      resultado.telas[t.nome] = r;
      await ctx.close();
    }

    // 5. desktop (1440×900, mouse): o topo largo fica como era, sem botão de gaveta nem pílula de custo
    {
      const ctx = await nav.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
      await ctx.addInitScript(instalarVisualViewport);
      const pg = await ctx.newPage();
      pg.on('pageerror', (e) => erros.push(`1440x900 pageerror: ${e.message}`));
      await montarConversa(pg);
      const m = await pg.evaluate(medirNaPagina);
      const vis = await pg.evaluate(() => {
        const c = window.c;
        const v = (sel) => {
          const el = c.raiz.querySelector(sel);
          return !!el && el.getClientRects().length > 0 && el.getBoundingClientRect().height > 0;
        };
        return {
          botaoGaveta: v('[data-acao="detalhes-conversa"]'),
          pilulaCusto: v('.n3a-cel-gasto'),
          identidade: v('.n3a-topo-bar .n3a-ident-ag'),
          idNoTopo: v('.n3a-topo-bar [data-acao="copiar-id-conversa"]'),
          usoNoTopo: v('.conv-acoes > .uso-botao'),
          contexto: v('.n3a-barra .n3a-ctx'),
          politica: v('.conv-faixas > .faixa.marca'),
          gaveta: c.raiz.getAttribute('data-n3a-gaveta'),
        };
      });
      await foto(pg, '1440x900-desktop');
      resultado.desktop = { ...m, vis };
      await ctx.close();
    }

    // 6. CSS do celular atrasado: enquanto ele não chega, nem o botão "Detalhes" nem a pílula de custo
    //    aparecem (no desktop nada pisca; no celular fica o topo de antes, inteiro). Só na versão nova.
    if (existsSync(join(WEB, 'ativos', 'css', 'lazy', 'n3a-celular.css'))) {
      resultado.cssAtrasado = {};
      for (const t of [{ nome: '1440x900', w: 1440, h: 900, movel: false }, { nome: '375x667', w: 375, h: 667, movel: true }]) {
        const ctx = await nav.newContext({ viewport: { width: t.w, height: t.h }, deviceScaleFactor: 1, isMobile: t.movel, hasTouch: t.movel });
        await ctx.addInitScript(instalarVisualViewport);
        const pg = await ctx.newPage();
        pg.on('pageerror', (e) => erros.push(`${t.nome} (CSS atrasado) pageerror: ${e.message}`));
        let soltar = () => {};
        const preso = new Promise((ok) => {
          soltar = ok;
        });
        await pg.route('**/css/lazy/n3a-celular.css', async (rota) => {
          await preso;
          await rota.continue();
        });
        await montarConversa(pg, { semCssCelular: true });
        const visiveis = () => pg.evaluate(() => {
          const v = (sel) => {
            const el = window.c.raiz.querySelector(sel);
            return !!el && el.getClientRects().length > 0 && el.getBoundingClientRect().height > 0;
          };
          return {
            botaoGaveta: v('[data-acao="detalhes-conversa"]'),
            pilulaCusto: v('.n3a-cel-gasto'),
            identidade: v('.n3a-cab-ident-bar') || v('.n3a-topo-bar .n3a-ident-ag'),
          };
        });
        const antes = await visiveis();
        soltar();
        await pg.waitForFunction(() => {
          const l = document.getElementById('css-lazy-n3a-celular');
          return !!(l && l.sheet);
        });
        await quadros(pg, 4);
        const depois = await visiveis();
        resultado.cssAtrasado[t.nome] = { movel: t.movel, antes, depois };
        await ctx.close();
      }
    }
  } finally {
    await nav.close();
    srv.close();
  }

  // ---------- critérios ----------
  const falhas = [];
  for (const [nome, r] of Object.entries(resultado.telas)) {
    const s = r.semTeclado;
    const k = r.comTeclado;
    if (s.topo.altura > 120) falhas.push(`${nome}: topo com ${s.topo.altura} px (${s.topo.linhas} faixas) acima da conversa, teto 120`);
    if (s.caixa.parar > 48 || s.caixa.enviar > 48) falhas.push(`${nome}: Parar (${s.caixa.parar} px) e Pôr na fila (${s.caixa.enviar} px) com rótulo, esperado só o ícone (<= 48 px)`);
    if (!/fila/i.test(s.caixa.rotuloEnviar || '') || !/Parar/.test(s.caixa.rotuloParar || '')) falhas.push(`${nome}: rótulos acessíveis de Parar/Pôr na fila perdidos (${s.caixa.rotuloParar} / ${s.caixa.rotuloEnviar})`);
    for (const [quando, m] of [['sem teclado', s], ['com teclado', k]]) {
      if (m.caixa.pctAltura > 0.255) falhas.push(`${nome} ${quando}: caixa com ${m.caixa.altura} px = ${(m.caixa.pctAltura * 100).toFixed(1)}% da altura útil (${m.util.alt} px), teto 25%`);
      if (!m.caixa.rolaPorDentro) falhas.push(`${nome} ${quando}: 600 caracteres e a caixa não rola por dentro`);
      if (m.conversa.pct < 0.5) falhas.push(`${nome} ${quando}: conversa com ${m.conversa.altura} px = ${(m.conversa.pct * 100).toFixed(1)}% da altura útil (${m.util.alt} px), mínimo 50%`);
    }
    if (!r.gaveta) falhas.push(`${nome}: sem o botão "Detalhes" no topo`);
    else {
      const g = r.gaveta.aberta;
      if (!r.gaveta.visivelNoTopo || g.expandido !== 'true') falhas.push(`${nome}: gaveta não abriu num toque`);
      for (const campo of ['modelo', 'acessoTotal', 'politica', 'contexto', 'cache']) if (!g[campo]) falhas.push(`${nome}: gaveta aberta sem ${campo}`);
      if (g.id !== '#104670') falhas.push(`${nome}: gaveta sem o #id (veio "${g.id}")`);
      if (!/US\$\s?9,74/.test(g.custo)) falhas.push(`${nome}: gaveta sem o custo (veio "${g.custo}")`);
      if (!g.escudoNoBotao) falhas.push(`${nome}: acesso total sem o escudo no botão da gaveta`);
      if (g.alvoBotao < 40 || g.alvoCusto < 40) falhas.push(`${nome}: alvo de toque < 40 px na gaveta (botão ${g.alvoBotao} px, custo ${g.alvoCusto} px)`);
      if (!r.gaveta.fechou) falhas.push(`${nome}: gaveta não fechou no segundo toque`);
    }
    if (!r.pulo.referencia) falhas.push(`${nome}: sem trecho de referência para medir o pulo`);
    else if (!r.pulo.lendoAcima) falhas.push(`${nome}: roteiro: a conversa seguiu "no fim" depois de rolar para cima`);
    if (r.pulo.maxDesvio > 1) falhas.push(`${nome}: a conversa pulou ${r.pulo.maxDesvio} px com a pessoa lendo acima do fim (${r.pulo.desvios.join(', ')})`);
    if (r.pulo.noFim.some((d) => d > 2)) falhas.push(`${nome}: no fim, o texto novo ficou fora da tela (distâncias ${r.pulo.noFim.join(', ')})`);
    if (r.pulo.caixaCresceu > 2) falhas.push(`${nome}: a caixa cresceu e escondeu o fim da conversa (${r.pulo.caixaCresceu} px)`);
  }
  const dk = resultado.desktop;
  if (dk) {
    if (dk.vis.botaoGaveta || dk.vis.pilulaCusto || dk.vis.gaveta) falhas.push('1440x900: botão "Detalhes" ou pílula de custo apareceram no desktop');
    for (const campo of ['identidade', 'idNoTopo', 'usoNoTopo', 'contexto', 'politica']) if (!dk.vis[campo]) falhas.push(`1440x900: ${campo} sumiu do topo no desktop`);
    if (dk.caixa.parar <= 48 || dk.caixa.enviar <= 48) falhas.push(`1440x900: Parar (${dk.caixa.parar} px) e Pôr na fila (${dk.caixa.enviar} px) perderam o nome no desktop`);
  }
  for (const [nome, r] of Object.entries(resultado.cssAtrasado || {})) {
    if (r.antes.botaoGaveta || r.antes.pilulaCusto) falhas.push(`${nome}: com o CSS do celular ainda a caminho, o botão "Detalhes" ou a pílula de custo já apareceram`);
    if (!r.antes.identidade) falhas.push(`${nome}: com o CSS do celular a caminho, a identidade sumiu do topo`);
    if (r.movel && !r.depois.botaoGaveta) falhas.push(`${nome}: o CSS do celular chegou e o botão "Detalhes" não apareceu`);
    if (!r.movel && (r.depois.botaoGaveta || r.depois.pilulaCusto)) falhas.push(`${nome}: botão "Detalhes" ou pílula de custo no desktop depois do CSS`);
  }
  falhas.push(...erros);
  resultado.falhas = falhas;
  resultado.prints = prints;
  if (JSON_SAIDA) writeFileSync(JSON_SAIDA, JSON.stringify(resultado, null, 2));
  for (const [nome, r] of Object.entries(resultado.telas)) {
    const s = r.semTeclado;
    const k = r.comTeclado;
    console.log(`${ROTULO} ${nome}: topo ${s.topo.altura} px (${s.topo.linhas} faixas: ${s.topo.faixas.map((f) => `${f.classe} ${f.altura}`).join(' | ')})`);
    console.log(`  sem teclado (útil ${s.util.alt} px): caixa ${s.caixa.largura}/${s.caixa.larguraLinha} px de largura (${(s.caixa.pctLargura * 100).toFixed(0)}%), ${s.caixa.altura} px de altura (${(s.caixa.pctAltura * 100).toFixed(1)}%), rola por dentro: ${s.caixa.rolaPorDentro}; Parar ${s.caixa.parar} px, Pôr na fila ${s.caixa.enviar} px; rodapé ${s.rodape.altura} px; conversa ${s.conversa.altura} px (${(s.conversa.pct * 100).toFixed(1)}%)`);
    console.log(`  com teclado (útil ${k.util.alt} px): caixa ${k.caixa.altura} px (${(k.caixa.pctAltura * 100).toFixed(1)}%); rodapé ${k.rodape.altura} px (${(k.rodape.pct * 100).toFixed(1)}%); conversa ${k.conversa.altura} px (${(k.conversa.pct * 100).toFixed(1)}%)`);
    if (r.gaveta) console.log(`  gaveta: ${JSON.stringify(r.gaveta)}`);
    console.log(`  pulo: maior desvio ${r.pulo.maxDesvio} px (${r.pulo.desvios.join(', ')}); no fim ${r.pulo.noFim.join(', ')}; caixa crescendo ${r.pulo.caixaCresceu}`);
  }
  if (dk) {
    console.log(`${ROTULO} 1440x900 (desktop): topo ${dk.topo.altura} px (${dk.topo.faixas.map((f) => `${f.classe} ${f.altura}`).join(' | ')}); caixa ${dk.caixa.largura}x${dk.caixa.altura} px; Parar ${dk.caixa.parar} px, Pôr na fila ${dk.caixa.enviar} px; rodapé ${dk.rodape.altura} px; conversa ${dk.conversa.altura} px; ${JSON.stringify(dk.vis)}`);
  }
  for (const [nome, r] of Object.entries(resultado.cssAtrasado || {})) {
    console.log(`${ROTULO} ${nome} com o CSS do celular atrasado: antes ${JSON.stringify(r.antes)}; depois ${JSON.stringify(r.depois)}`);
  }
  if (prints.length) console.log(`prints: ${prints.join(' ')}`);
  if (SO_MEDIR) {
    console.log(`(só medir: ${falhas.length} critério(s) fora)`);
    for (const f of falhas) console.log(`  - ${f}`);
    return;
  }
  if (falhas.length) {
    console.error(`FALHOU (${falhas.length}):\n- ${falhas.join('\n- ')}`);
    process.exit(1);
  }
  console.log('ok: topo em 2 linhas, caixa baixa e larga, conversa >= 50% e sem pulo');
}

main().catch((e) => {
  console.error(e && e.stack ? e.stack : e);
  process.exit(1);
});
