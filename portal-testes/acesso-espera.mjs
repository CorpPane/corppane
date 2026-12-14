#!/usr/bin/env node
// : a casca liga o N3-A do Por ti num temporizador de 1,2 s. Se a pessoa ficar na tela de acesso
// mais que isso, `vistas` ainda é null e a página caía com "Cannot read properties of null (reading 'porti')".
// Com carga, o login do e2e-n1 passava de 1,2 s e o erro aparecia às vezes; aqui a espera é fixa (2,5 s),
// então o teste não depende da carga da máquina. Confere também que, depois de entrar, o N3-A liga
// (sub-aba "Envios" no Por ti), nas duas ordens: temporizador antes do login e login antes do temporizador.
//
// Uso: node portal-testes/acesso-espera.mjs [--web <pasta web>]   (sai com 1 se falhar)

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
const { chromium } = await carregarPlaywright();
const navegador = await chromium.launch();

async function rodada(rotulo, esperaNoAcessoMs, rota) {
  const ctx = await navegador.newContext({ baseURL: alvo, viewport: { width: 1280, height: 800 } });
  const page = await ctx.newPage();
  const erros = [];
  page.on('pageerror', (e) => erros.push(String(e && e.message)));
  await page.goto(rota);
  const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
  await form.waitFor({ timeout: 15000 });
  await page.waitForTimeout(esperaNoAcessoMs);
  conferir(erros.length === 0, `${rotulo}: nenhum erro de página parado ${esperaNoAcessoMs} ms na tela de acesso (${erros.slice(0, 2).join(' | ')})`);
  await form.locator('input[name="pessoa"]').fill('ana');
  await form.locator('input[name="senha"]').fill(sim.credenciais.senha);
  await form.locator('button[type="submit"]').click();
  await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
  await page.goto('/por-ti');
  const envios = page.locator('#vista-porti [data-subvista="envios"]');
  const ligou = await envios.first().waitFor({ timeout: 6000 }).then(() => true, () => false);
  conferir(ligou, `${rotulo}: N3-A do Por ti ligado depois de entrar (sub-aba Envios)`);
  conferir(erros.length === 0, `${rotulo}: nenhum erro de página até o fim (${erros.slice(0, 2).join(' | ')})`);
  await ctx.close();
}

try {
  await rodada('temporizador vence na tela de acesso', 2500, '/');
  await rodada('acesso direto no /por-ti (temporizador de 0 ms)', 500, '/por-ti');
} catch (e) {
  conferir(false, `exceção: ${e && e.stack ? e.stack.split('\n').slice(0, 3).join(' ') : e}`);
} finally {
  await navegador.close();
  sim.servidor.close();
}

process.stdout.write(`\n${falhas ? `FALHOU: ${falhas} conferência(s)` : 'OK'}\n`);
process.exit(falhas ? 1 : 0);
