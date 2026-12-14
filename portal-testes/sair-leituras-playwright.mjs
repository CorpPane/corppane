#!/usr/bin/env node
//  · sair × leituras no Chromium contra o simulado N3-A. Reproduz o passo 6 do e2e-n1 que caiu
// com "401 POST /api/v1/leituras": o simulado segura cada POST /api/v1/leituras antes de conferir a
// sessão (servidor sob carga que atende o sair primeiro) e só solta depois do logout.
// Cada rodada: entrar, abrir a conversa (a leitura "ao abrir" fica em voo), andar o cursor (o fechar
// da conversa mandaria outra), Sair. Esperado: nenhuma resposta ≥ 400 de /leituras, nenhum POST de
// leitura depois do clique em Sair, a tela de acesso do sair (não a de "sessão terminou") e sem erro.
//
// Uso: node portal-testes/sair-leituras-playwright.mjs [--rodadas 5]

import { createRequire } from 'node:module';
import { criarServidorN3a } from './n3a-servidor.mjs';

const argv = process.argv.slice(2);
const RODADAS = Math.max(1, Number(argv[argv.indexOf('--rodadas') + 1]) || 5);

async function carregarPlaywright() {
  try {
    const m = await import('playwright');
    if (m.chromium) return m;
  } catch { /* tenta require */ }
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
const navegador = await chromium.launch();
const controle = async (b) => (await fetch(`${alvo}/_n3a/falhas`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) })).json();
const evento = (sessao, nome, dados) => fetch(`${alvo}/_sim/evento`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ sessao, nome, dados }) });
const RE_LEITURA = /\/api\/v1\/leituras$/;

try {
  for (let r = 1; r <= RODADAS; r++) {
    const ctx = await navegador.newContext({ baseURL: alvo, viewport: { width: 1440, height: 900 } });
    const page = await ctx.newPage();
    const erros = [];
    const ruins = [];
    const leituras = []; // { t, falha? }
    let tSair = Infinity;
    page.on('pageerror', (e) => erros.push(String(e && e.message)));
    page.on('request', (q) => { if (RE_LEITURA.test(q.url()) && q.method() === 'POST') leituras.push({ t: Date.now() }); });
    page.on('response', (s) => {
      const u = s.url().replace(alvo, '');
      // o 401 de /sessao-web/atual na primeira carga sem cookie é declarado (como no e2e-n1)
      if (s.status() >= 400 && !/\/api\/v1\/sessao-web\/atual$/.test(u)) ruins.push(`${s.status()} ${s.request().method()} ${u}`);
    });
    try {
      await page.goto('/');
      const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
      await form.waitFor({ timeout: 15000 });
      await form.locator('input[name="pessoa"]').fill('ana');
      await form.locator('input[name="senha"]').fill(senha);
      await form.locator('button[type="submit"]').click();
      await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });

      const ss = (await (await page.request.get('/api/v1/sessoes')).json()).sessoes || [];
      const sessao = ss[0] && ss[0].sessao;
      conferir(!!sessao, `r${r}: há sessão no simulado`);
      if (!sessao) continue;

      await controle({ segurarLeituras: true });
      await page.goto(`/sessoes/${sessao}`);
      await page.locator('#conversa:not([hidden])').waitFor({ timeout: 15000 });
      // o fluxo traz o cursor; a leitura "ao abrir" sai e fica presa no servidor
      await evento(sessao, 'uso', { contexto_usado: 1000 * r, janela: 200000 });
      let presas = 0;
      for (let i = 0; i < 50 && presas < 1; i++) {
        presas = (await controle({})).leiturasSeguras;
        if (presas < 1) await esperar(100);
      }
      conferir(presas >= 1, `r${r}: leitura em voo antes do sair (${presas} presa(s) no servidor)`);
      // o cursor anda: sem a correção, o fechar da conversa no sair mandaria mais uma (keepalive)
      await evento(sessao, 'uso', { contexto_usado: 1000 * r + 500, janela: 200000 });
      await esperar(300);

      tSair = Date.now();
      await page.locator('#bt-pessoa').click();
      await page.locator('#bt-sair').click();
      await page.locator('#acesso:not([hidden])').waitFor({ timeout: 8000 });
      await esperar(300);
      // agora o servidor atende as leituras presas, já sem sessão: responderia 401
      await controle({ segurarLeituras: false });
      await esperar(700);

      const depois = leituras.filter((x) => x.t >= tSair).length;
      conferir(depois === 0, `r${r}: nenhum POST /leituras depois do clique em Sair (${depois})`);
      const de401 = ruins.filter((x) => RE_LEITURA.test(x));
      conferir(de401.length === 0, `r${r}: nenhuma resposta ≥ 400 de /leituras ${JSON.stringify(de401)}`);
      conferir(ruins.length === 0, `r${r}: nenhuma resposta ≥ 400 ${JSON.stringify(ruins.slice(0, 3))}`);
      const txtAcesso = await page.locator('#acesso').innerText();
      conferir(!/sessão terminou/i.test(txtAcesso), `r${r}: tela de acesso do sair, não a do 401`);
      conferir(erros.length === 0, `r${r}: sem erro na página ${erros.slice(0, 2).join(' | ')}`);
    } finally {
      await controle({ segurarLeituras: false }).catch(() => null);
      await ctx.close();
    }
  }
} finally {
  await navegador.close();
}
console.log(falhas ? `FALHOU (${falhas})` : `OK (${RODADAS} rodadas)`);
process.exit(falhas ? 1 : 0);
