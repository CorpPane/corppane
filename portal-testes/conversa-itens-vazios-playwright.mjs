#!/usr/bin/env node
// Regressão (Leo): itens vazios na conversa do portal.
// Sequência sintética no formato real dos eventos do motor (claude-agent-acp 0.112):
// texto do agente; 9 chamadas Bash (pendente "Terminal" → rodando com o comando →
// concluída com saída); pedaço de raciocínio vazio; raciocínio com texto; 3 chamadas.
// A linha do tempo tem altura fixa e o conteúdo passa dela, como numa conversa longa.
// Antes da correção, cada .bloco-fer encolhia (flex-shrink) até sobrar só a borda (2 px).
// Uso: node portal-testes/conversa-itens-vazios-playwright.mjs   (sai 0 = ok, 1 = falhou)

import http from 'node:http';
import { readFile } from 'node:fs';
import { join, extname, normalize, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const WEB = fileURLToPath(new URL('../crates/servico/web/', import.meta.url));
const TIPOS = { '.js': 'text/javascript', '.css': 'text/css', '.html': 'text/html', '.svg': 'image/svg+xml', '.woff2': 'font/woff2' };
const PAGINA = `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><link rel="stylesheet" href="/ativos/app.css"></head>
<body><main id="m" style="width:900px;height:760px;display:flex;flex-direction:column"></main>
<script type="module">import { Conversa } from '/ativos/js/conversa.js'; window.Conversa = Conversa; window.pronto = true;</script></body></html>`;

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

export function sequencia() {
  let id = 0;
  const ev = (nome, dados) => ({ evento_id: ++id, sessao: 's-5672', turno: 't1', nome, dados });
  const evs = [
    ev('turno.inicio', { turno: 't1', origem: 'rotina', pedido: { texto: 'Rotina semanal' } }),
    ev('mensagem.pedaco', { de: 'agente', texto: 'Texto do agente antes das ferramentas.', mensagem: 'msg_a' }),
  ];
  const chamada = (n) => {
    const ch = `toolu_sintetico_${n}`;
    const cmd = `echo passo-${n} && seq 1 40`;
    evs.push(ev('ferramenta', { estado: 'pendente', chamada: ch, tipo: 'executar', titulo: 'Terminal', locais: [] }));
    evs.push(ev('ferramenta', { estado: 'rodando', chamada: ch, tipo: 'executar', titulo: cmd, locais: [] }));
    evs.push(ev('uso', { janela: 400000, contexto_usado: 1000 + n, modelo: 'modelo-x' }));
    evs.push(ev('ferramenta', { estado: 'concluida', chamada: ch, tipo: 'executar', titulo: cmd, locais: [],
      conteudo: [{ tipo: 'saida_comando', cauda: Array.from({ length: 40 }, (_, i) => `linha ${i + 1}`).join('\n'), total_bytes: 300, completa: true }] }));
  };
  for (let n = 1; n <= 9; n++) chamada(n);
  evs.push(ev('mensagem.pedaco', { de: 'raciocinio', texto: '', mensagem: 'msg_b' }));
  evs.push(ev('ferramenta', { estado: 'pendente', chamada: 'toolu_sintetico_vazio', tipo: 'executar', titulo: 'Terminal', locais: [] }));
  evs.push(ev('mensagem.pedaco', { de: 'raciocinio', texto: 'Raciocínio com texto.', mensagem: 'msg_c' }));
  for (let n = 10; n <= 12; n++) chamada(n);
  return evs;
}

async function main() {
  const srv = http.createServer((q, r) => {
    const url = decodeURIComponent((q.url || '/').split('?')[0]);
    if (url === '/') {
      r.writeHead(200, { 'content-type': 'text/html' });
      r.end(PAGINA);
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
  try {
    const pg = await nav.newPage({ viewport: { width: 950, height: 900 } });
    pg.on('pageerror', (e) => erros.push(`pageerror: ${e.message}`));
    await pg.goto(`http://127.0.0.1:${srv.address().port}/`);
    await pg.waitForFunction(() => window.pronto === true);
    const r = await pg.evaluate(async (evs) => {
      const c = new window.Conversa('s-5672', document.getElementById('m'), {});
      c.renderInicial();
      for (const e of evs) {
        c.aplicar(e, true);
        c.descarregar();
      }
      await new Promise((ok) => setTimeout(ok, 100));
      return {
        rola: c.lt.scrollHeight > c.lt.clientHeight + 50,
        fer: [...c.lt.querySelectorAll('.bloco-fer')].map((el) => ({
          altura: el.getBoundingClientRect().height,
          titulo: (el.querySelector('.bloco-fer-cab .cmd') || {}).textContent || '',
        })),
        raciocinios: [...c.lt.querySelectorAll('details.raciocinio')].map((el) => (el.querySelector('.raciocinio-texto') || {}).textContent || ''),
      };
    }, sequencia());
    if (!r.rola) erros.push('a linha do tempo não rola: os itens encolheram para caber na altura');
    if (r.fer.length !== 13) erros.push(`esperava 13 blocos de ferramenta, vieram ${r.fer.length}`);
    for (const [i, f] of r.fer.entries()) {
      if (f.altura < 30) erros.push(`ferramenta ${i + 1} encolheu para ${f.altura.toFixed(1)} px (só a borda)`);
      if (!f.titulo.trim()) erros.push(`ferramenta ${i + 1} sem linha legível`);
    }
    if (r.raciocinios.length !== 1 || r.raciocinios[0] !== 'Raciocínio com texto.') {
      erros.push(`raciocínio: esperava só o com texto, vieram ${JSON.stringify(r.raciocinios)}`);
    }
    const menor = Math.min(...r.fer.map((f) => f.altura));
    process.stdout.write(`# #5672: ${r.fer.length} ferramentas, menor altura ${menor.toFixed(1)} px; raciocínios ${r.raciocinios.length}\n`);
  } finally {
    await nav.close();
    srv.close();
  }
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
