#!/usr/bin/env node
// Leo: vista Simplificada da conversa, no Chromium de verdade.
// Conversa longa sintética no formato real dos eventos do motor: 3 turnos encerrados com
// muitas ferramentas (comandos, leituras, edições com diff, raciocínio), uma ferramenta que
// falhou e uma com alerta de sinais_texto, e um 4º turno ainda rodando.
// Confere: a trilha e o raciocínio somem na Simplificada; o que pede atenção fica; uma faixa
// por turno, de altura fixa, com aria-expanded; abre e fecha pelo teclado; a faixa do turno
// rodando troca a ação sem empurrar o texto; a Detalhada fica igual à de antes.
// Uso: node portal-testes/conversa-simples-playwright.mjs [pasta-dos-prints]
//      (sem pasta, só confere; sai 0 = ok, 1 = falhou)

import http from 'node:http';
import { readFile, mkdirSync } from 'node:fs';
import { join, extname, normalize, sep, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const WEB = fileURLToPath(new URL('../crates/servico/web/', import.meta.url));
const TIPOS = { '.js': 'text/javascript', '.css': 'text/css', '.html': 'text/html', '.svg': 'image/svg+xml', '.woff2': 'font/woff2' };
const pagina = (tema, vista) => `<!DOCTYPE html><html lang="pt-BR" data-tema="${tema}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/ativos/app.css">
<style>html,body{margin:0;height:100%}</style></head>
<body><main id="m" class="painel-conversa" style="width:100%;height:100vh;display:flex;flex-direction:column"></main>
<script type="module">
${vista ? `localStorage.setItem('portal.vistaConversa', '${vista}');` : 'localStorage.clear();'}
import { Conversa } from '/ativos/js/conversa.js'; window.Conversa = Conversa; window.pronto = true;</script></body></html>`;

async function carregarPlaywright() {
  for (const nome of [process.env.PLAYWRIGHT_MODULE, 'playwright'].filter(Boolean)) {
    try {
      const { chromium } = await import(nome);
      if (chromium) return { chromium };
    } catch { /* tenta o próximo */ }
  }
  const req = createRequire(import.meta.url);
  for (const nome of [process.env.PLAYWRIGHT_MODULE, 'playwright', 'playwright-core'].filter(Boolean)) {
    try {
      const m = req(nome);
      if (m && m.chromium) return m;
    } catch { /* tenta o próximo */ }
  }
  throw new Error('Playwright não encontrado.');
}

const SAIDA = Array.from({ length: 12 }, (_, i) => `ok ${i + 1} - caso ${i + 1}`).join('\n');

/** Eventos dos turnos encerrados (t1..t3) e do turno que segue rodando (t4). */
export function sequencia() {
  let id = 0;
  let turno = 't1';
  const evs = [];
  const ev = (nome, dados, extra = {}) => evs.push({ evento_id: ++id, sessao: 's-5934', turno, nome, dados, ...extra });
  const fer = (ch, tipo, titulo, fim = {}, extra = {}) => {
    ev('ferramenta', { estado: 'pendente', chamada: ch, tipo, titulo: tipo === 'executar' ? 'Terminal' : titulo, locais: [] });
    ev('ferramenta', { estado: 'rodando', chamada: ch, tipo, titulo, locais: fim.locais || [] });
    ev('ferramenta', { estado: 'concluida', chamada: ch, tipo, titulo, locais: [], ...fim }, extra);
  };
  const cmd = (ch, c) => fer(ch, 'executar', c, { conteudo: [{ tipo: 'saida_comando', cauda: SAIDA, total_bytes: SAIDA.length, completa: true }] });
  const ler = (ch, cam) => fer(ch, 'ler', `Ler ${cam}`, { locais: [{ caminho: cam }] });
  const editar = (ch, cam, n) => fer(ch, 'editar', `Editar ${cam}`, {
    locais: [{ caminho: cam }],
    conteudo: [{ tipo: 'mudanca', mudanca: { caminho: cam, linhas_postas: n, linhas_tiradas: 1, trechos: [{ antigo_inicio: 10, antigo_linhas: 3, novo_inicio: 10, novo_linhas: 3 + n, linhas: [
      { op: 'contexto', antiga: 10, nova: 10, texto: 'export function somar(a, b) {' },
      { op: 'tirada', antiga: 11, texto: '  return a + b' },
      ...Array.from({ length: n }, (_, i) => ({ op: 'posta', nova: 11 + i, texto: i === 0 ? '  return Number(a) + Number(b);' : `  // linha ${i}` })),
      { op: 'contexto', antiga: 12, nova: 12 + n, texto: '}' },
    ] }] } }],
  });
  const pedido = (t, texto) => {
    turno = t;
    ev('turno.inicio', { turno: t, origem: 'pessoa', pedido: { texto } }, { hora: '2026-12-15T13:0' + t.slice(1) + ':00Z' });
  };
  const prosa = (texto, msg) => ev('mensagem.pedaco', { de: 'agente', texto, mensagem: msg });
  const pensar = (texto, msg) => ev('mensagem.pedaco', { de: 'raciocinio', texto, mensagem: msg });
  const fim = (t) => ev('turno.fim', { turno: t, motivo: 'fim', tokens: { total: 18400 } });

  pedido('t1', 'Roda os testes do módulo de soma e corrige o que falhar.');
  pensar('Vou começar rodando a suíte inteira para ver o estado atual.', 'r1');
  cmd('c1', 'npm test');
  ler('l1', 'src/soma.js');
  ler('l2', 'src/soma.test.js');
  ler('l3', 'src/util/numeros.js');
  pensar('O teste quebra porque soma recebe strings. Converter com Number.', 'r2');
  editar('e1', 'src/soma.js', 2);
  editar('e2', 'src/util/numeros.js', 3);
  editar('e3', 'src/soma.test.js', 1);
  cmd('c2', 'npm test -- soma');
  prosa('Corrigi a soma: ela recebia **strings** vindas do formulário e concatenava em vez de somar. Agora converte com `Number()` antes.\n\n- `src/soma.js`: conversão na entrada\n- `src/util/numeros.js`: helper reaproveitado\n- `src/soma.test.js`: caso novo com `"2" + "3"`\n\nOs 12 testes passam.', 'p1');
  fim('t1');

  pedido('t2', 'Agora publica o pacote de teste no registro interno.');
  cmd('c3', 'git status --short');
  cmd('c4', 'npm version patch');
  ev('ferramenta', { estado: 'pendente', chamada: 'c5', tipo: 'executar', titulo: 'Terminal', locais: [] });
  ev('ferramenta', { estado: 'falhou', chamada: 'c5', tipo: 'executar', titulo: 'npm publish --registry https://npm.interno', locais: [],
    conteudo: [{ tipo: 'saida_comando', cauda: 'npm ERR! code E401\nnpm ERR! Unable to authenticate', total_bytes: 52, completa: true }] });
  ler('l4', '.npmrc');
  ev('ferramenta', { estado: 'concluida', chamada: 'c6', tipo: 'buscar', titulo: 'Buscar "registry" em .', locais: [{ caminho: 'package.json', linha: 4 }],
    conteudo: [{ tipo: 'texto', texto: 'package.json:4 "registry": "https://npm.interno"' }] },
  { sinais_texto: [{ campo: '/titulo', tipos: ['bidi'] }] });
  prosa('Não consegui publicar: o registro interno respondeu **401** (falta login). Precisa rodar `npm login --registry https://npm.interno` com a tua conta; eu não peço essa senha aqui.', 'p2');
  fim('t2');

  pedido('t3', 'Beleza, deixa pra depois. Resume o que mudou hoje.');
  cmd('c7', 'git log --oneline -5');
  cmd('c8', 'git diff --stat HEAD~2');
  prosa('Hoje mudou só o módulo de soma (3 arquivos, +6 −3) e a versão do pacote subiu para **1.4.1**. A publicação ficou pendente do login no registro.', 'p3');
  fim('t3');
  return evs;
}

/** Turno ainda rodando: duas ações feitas e a terceira em curso. */
export function turnoRodando(base) {
  let id = base;
  const ev = (nome, dados) => ({ evento_id: ++id, sessao: 's-5934', turno: 't4', nome, dados });
  return [
    ev('turno.inicio', { turno: 't4', origem: 'pessoa', pedido: { texto: 'Roda a suíte completa de novo, com cobertura.' } }),
    ev('mensagem.pedaco', { de: 'agente', texto: 'Rodando a suíte com cobertura; já volto com o resultado.', mensagem: 'p4' }),
    ev('ferramenta', { estado: 'concluida', chamada: 'c9', tipo: 'ler', titulo: 'Ler package.json', locais: [{ caminho: 'package.json' }] }),
    ev('ferramenta', { estado: 'concluida', chamada: 'c10', tipo: 'executar', titulo: 'npm ci', locais: [], conteudo: [{ tipo: 'saida_comando', cauda: 'added 212 packages', total_bytes: 18, completa: true }] }),
    ev('ferramenta', { estado: 'rodando', chamada: 'c11', tipo: 'executar', titulo: 'npm test -- --coverage', locais: [] }),
  ];
}

async function main() {
  const pasta = process.argv[2] ? resolve(process.argv[2]) : '';
  if (pasta) mkdirSync(pasta, { recursive: true });
  let temaAtual = 'claro';
  let vistaAtual = '';
  const srv = http.createServer((q, r) => {
    const url = decodeURIComponent((q.url || '/').split('?')[0]);
    if (url === '/') {
      r.writeHead(200, { 'content-type': 'text/html' });
      r.end(pagina(temaAtual, vistaAtual));
      return;
    }
    const p = normalize(join(WEB, url));
    if (!p.startsWith(WEB.endsWith(sep) ? WEB : WEB + sep)) {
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
  const pw = await carregarPlaywright();
  const lanc = { headless: true };
  if (process.env.PLAYWRIGHT_CHROME_PATH) lanc.executablePath = process.env.PLAYWRIGHT_CHROME_PATH;
  const nav = await pw.chromium.launch(lanc);
  const erros = [];
  const prints = [];
  const evs = sequencia();
  const vivos = turnoRodando(evs.length);
  const base = `http://127.0.0.1:${srv.address().port}/`;

  async function abrir(pg, { rodando = false } = {}) {
    await pg.goto(base);
    await pg.waitForFunction(() => window.pronto === true);
    await pg.evaluate(async ({ evs, vivos, rodando }) => {
      const c = new window.Conversa('s-5934', document.getElementById('m'), {});
      window.c = c;
      c.info.titulo = 'Testes do módulo de soma';
      for (const e of evs) c.aplicar(e, false);
      if (rodando) for (const e of vivos) c.aplicar(e, false);
      c.renderInicial();
      await new Promise((ok) => setTimeout(ok, 50));
      // a conversa passa do lote inicial: carrega as anteriores (a faixa do turno 1 se reposiciona)
      c.renderAnteriores(0);
    }, { evs, vivos, rodando });
    // o módulo lazy e o CSS da vista chegam depois do 1º quadro
    await pg.waitForFunction(() => window.c && window.c.n3aTopo && window.c.n3aTopo.btVista);
    await pg.waitForFunction(() => {
      const simples = localStorage.getItem('portal.vistaConversa') !== 'detalhada';
      if (!simples) return true;
      const css = document.getElementById('css-lazy-conversa-simples');
      return window.c.cs && css && css.sheet;
    });
    await pg.evaluate(() => document.fonts && document.fonts.ready);
  }

  async function foto(pg, nome) {
    if (!pasta) return;
    const arq = join(pasta, `${nome}.png`);
    await pg.screenshot({ path: arq });
    prints.push(arq);
  }

  const medir = (pg) => pg.evaluate(() => {
    const lt = window.c.lt;
    const vis = (el) => el.getClientRects().length > 0;
    return {
      trilhasVisiveis: [...lt.querySelectorAll(':scope > details.trilha, :scope > .bloco-fer')].filter(vis).map((el) => el.getAttribute('data-chamada')),
      raciociniosVisiveis: [...lt.querySelectorAll(':scope > details.raciocinio')].filter(vis).length,
      prosas: [...lt.querySelectorAll(':scope > .turno-agente')].filter(vis).length,
      baloes: [...lt.querySelectorAll(':scope > .balao')].filter(vis).length,
      faixas: [...lt.querySelectorAll(':scope > .cs-faixa')].map((f) => ({
        turno: f.getAttribute('data-cs-turno'),
        altura: f.getBoundingClientRect().height,
        texto: f.textContent,
        aria: f.querySelector('button').getAttribute('aria-expanded'),
        rodando: f.classList.contains('cs-rodando'),
      })),
      botao: (document.querySelector('[data-acao="vista-conversa"]') || {}).textContent || '',
    };
  });

  try {
    for (const [largura, altura, rot] of [[1280, 900, 'desktop'], [375, 812, 'celular']]) {
      for (const tema of ['claro', 'escuro']) {
        temaAtual = tema;
        const pg = await nav.newPage({ viewport: { width: largura, height: altura }, deviceScaleFactor: rot === 'celular' ? 2 : 1 });
        pg.on('pageerror', (e) => erros.push(`${rot}/${tema} pageerror: ${e.message}`));
        const quem = `${rot}/${tema}`;

        // 1. Padrão (nada guardado) = Simplificada
        vistaAtual = '';
        await abrir(pg);
        let m = await medir(pg);
        if (m.trilhasVisiveis.join() !== 'c5,c6') erros.push(`${quem}: na Simplificada só a falha (c5) e o alerta (c6) ficam, vieram ${m.trilhasVisiveis.join()}`);
        if (m.raciociniosVisiveis) erros.push(`${quem}: raciocínio visível na Simplificada`);
        if (m.prosas !== 3 || m.baloes !== 3) erros.push(`${quem}: respostas e pedidos inteiros (3 e 3), vieram ${m.prosas} e ${m.baloes}`);
        if (m.faixas.length !== 3) erros.push(`${quem}: esperava 3 faixas, vieram ${m.faixas.length}`);
        for (const f of m.faixas) {
          if (f.altura > 42 || f.altura < 30) erros.push(`${quem}: faixa ${f.turno} com ${f.altura}px (1 linha, 34-40px)`);
          if (f.aria !== 'false') erros.push(`${quem}: faixa ${f.turno} sem aria-expanded=false`);
        }
        const f1 = m.faixas[0] || { texto: '' };
        if (!/Editou 3 arquivos/.test(f1.texto) || !/npm test -- soma/.test(f1.texto) || !/\+4 ações/.test(f1.texto)) {
          erros.push(`${quem}: rótulo da faixa do turno 1 inesperado: ${f1.texto}`);
        }
        if (!/Simplificada/.test(m.botao) && rot === 'desktop') erros.push(`${quem}: botão da vista sem "Simplificada": ${m.botao}`);
        await pg.evaluate(() => { window.c.lt.scrollTop = 0; });
        await foto(pg, `${rot}-${tema}-1-simplificada-recolhida`);

        // 2. Expande o turno 1 pelo teclado (Tab até a faixa + Enter) e recolhe com Espaço
        await pg.focus('.cs-faixa[data-cs-turno="t1"] button');
        await pg.keyboard.press('Enter');
        m = await medir(pg);
        const aberta = m.faixas.find((f) => f.turno === 't1');
        if (!aberta || aberta.aria !== 'true') erros.push(`${quem}: Enter não expandiu a faixa (aria-expanded)`);
        const doT1 = ['c1', 'l1', 'l2', 'l3', 'e1', 'e2', 'e3', 'c2'];
        for (const ch of doT1) if (!m.trilhasVisiveis.includes(ch)) erros.push(`${quem}: faixa expandida sem a chamada ${ch}`);
        if (m.trilhasVisiveis.includes('c3')) erros.push(`${quem}: expandir o turno 1 abriu o turno 2`);
        if (m.raciociniosVisiveis !== 2) erros.push(`${quem}: faixa expandida deve mostrar os 2 raciocínios, vieram ${m.raciociniosVisiveis}`);
        await pg.evaluate(() => { const f = document.querySelector('.cs-faixa[data-cs-turno="t1"]'); window.c.lt.scrollTop = f.offsetTop - 60; });
        await foto(pg, `${rot}-${tema}-2-simplificada-expandida`);
        await pg.keyboard.press('Space');
        m = await medir(pg);
        if (m.trilhasVisiveis.includes('c1') || (m.faixas[0] && m.faixas[0].aria !== 'false')) erros.push(`${quem}: Espaço não recolheu a faixa`);
        const focoNaFaixa = await pg.evaluate(() => document.activeElement && document.activeElement.classList.contains('cs-faixa-bt'));
        if (!focoNaFaixa) erros.push(`${quem}: o foco saiu da faixa ao recolher`);

        // 3. Detalhada pelo botão do topo: tudo volta, sem faixa
        await pg.click('[data-acao="vista-conversa"]');
        await pg.waitForFunction(() => !window.c.cs);
        m = await medir(pg);
        if (m.faixas.length) erros.push(`${quem}: faixa sobrou na Detalhada`);
        if (m.trilhasVisiveis.length !== 15) erros.push(`${quem}: a Detalhada deve mostrar as 15 chamadas, vieram ${m.trilhasVisiveis.length}`);
        if (m.raciociniosVisiveis !== 2) erros.push(`${quem}: a Detalhada deve mostrar os 2 raciocínios`);
        const guardada = await pg.evaluate(() => localStorage.getItem('portal.vistaConversa'));
        if (guardada !== 'detalhada') erros.push(`${quem}: a troca não ficou guardada (${guardada})`);
        await pg.evaluate(() => { window.c.lt.scrollTop = 0; });
        await foto(pg, `${rot}-${tema}-3-detalhada`);

        // 4. Recarrega: a Detalhada guardada vale; volta pra Simplificada pelo botão
        vistaAtual = 'detalhada';
        await abrir(pg);
        m = await medir(pg);
        if (m.faixas.length || m.trilhasVisiveis.length !== 15) erros.push(`${quem}: a Detalhada guardada não valeu ao reabrir`);
        await pg.click('[data-acao="vista-conversa"]');
        await pg.waitForFunction(() => window.c.cs && document.querySelectorAll('.cs-faixa').length === 3);

        // 5. Turno rodando: spinner + ação atual; trocar a ação não empurra o texto
        vistaAtual = 'simples';
        await abrir(pg, { rodando: true });
        await pg.evaluate(() => { window.c.turnoAtivo = 't4'; window.c.lt.scrollTop = window.c.lt.scrollHeight; });
        // reflete o turno ativo (o fluxo ao vivo faria isso no próximo evento)
        await pg.evaluate(() => { window.c.aplicar({ evento_id: 9000, sessao: 's-5934', turno: 't4', nome: 'uso', dados: {} }, true); window.c.descarregar(); });
        await pg.evaluate(() => window.c.csMod.marcar(window.c));
        m = await medir(pg);
        const viva = m.faixas.find((f) => f.turno === 't4');
        if (!viva || !viva.rodando || !/Rodando npm test -- --coverage…/.test(viva.texto)) erros.push(`${quem}: faixa do turno rodando: ${viva && viva.texto}`);
        const antes = await pg.evaluate(() => [...window.c.lt.querySelectorAll('.turno-agente')].pop().getBoundingClientRect().top);
        await pg.evaluate(() => {
          const c = window.c;
          c.aplicar({ evento_id: 9001, sessao: 's-5934', turno: 't4', nome: 'ferramenta', dados: { estado: 'concluida', chamada: 'c11', tipo: 'executar', titulo: 'npm test -- --coverage', locais: [], conteudo: [{ tipo: 'saida_comando', cauda: 'Cobertura 91%', total_bytes: 13, completa: true }] } }, true);
          c.aplicar({ evento_id: 9002, sessao: 's-5934', turno: 't4', nome: 'ferramenta', dados: { estado: 'rodando', chamada: 'c12', tipo: 'ler', titulo: 'Ler coverage/resumo.txt', locais: [{ caminho: 'coverage/resumo.txt' }] } }, true);
          c.descarregar();
        });
        const depois = await pg.evaluate(() => [...window.c.lt.querySelectorAll('.turno-agente')].pop().getBoundingClientRect().top);
        m = await medir(pg);
        const viva2 = m.faixas.find((f) => f.turno === 't4');
        if (!viva2 || !/Lendo resumo\.txt…/.test(viva2.texto)) erros.push(`${quem}: a faixa não trocou para a ação atual: ${viva2 && viva2.texto}`);
        // a faixa fica antes da resposta do turno 4? só a resposta já escrita antes das ferramentas
        if (Math.abs(depois - antes) > 1) erros.push(`${quem}: a ação nova empurrou o texto ${depois - antes}px`);
        if (m.trilhasVisiveis.some((ch) => ch === 'c11' || ch === 'c12')) erros.push(`${quem}: ferramenta do turno rodando apareceu fora da faixa`);
        await foto(pg, `${rot}-${tema}-4-turno-rodando`);
        await pg.close();
      }
    }
  } finally {
    await nav.close();
    srv.close();
  }
  for (const p of prints) process.stdout.write(`print: ${p}\n`);
  if (erros.length) {
    for (const e of erros) process.stderr.write(`FALHOU: ${e}\n`);
    process.exit(1);
  }
  process.stdout.write('ok\n');
}

main().catch((e) => {
  process.stderr.write(`FALHOU: ${e && e.stack ? e.stack : e}\n`);
  process.exit(1);
});
