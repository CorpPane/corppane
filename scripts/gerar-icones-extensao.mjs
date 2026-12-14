#!/usr/bin/env node
// Gera os PNG da extensão Chrome (extensao/ativos/icones/icone-16.png, -48 e -128) a partir de
// desenho/corppane/simbolo.svg, a mesma fonte única dos ícones do PWA (scripts/gerar-icones-pwa.mjs).
// Para caber em 16 px, o SVG é recortado em volta da janela (viewBox mais justo) e os cantos saem
// arredondados com o resto transparente, como pede a barra de extensões do Chrome.
// Renderiza no Chromium do Playwright, então roda pela fila:
//   node scripts/a fila de testes.mjs --prioridade rapido --prazo-min 10 -- node <repo>/scripts/gerar-icones-extensao.mjs

import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const RAIZ = fileURLToPath(new URL('../', import.meta.url));
const RECORTE = '104 104 304 304';
const SVG = readFileSync(`${RAIZ}desenho/corppane/simbolo.svg`, 'utf8')
  .replace(/viewBox="[^"]*"/, `viewBox="${RECORTE}"`);
const SAIDA = `${RAIZ}extensao/ativos/icones/`;
mkdirSync(SAIDA, { recursive: true });

async function carregarPlaywright() {
  try {
    const m = await import('playwright');
    if (m.chromium) return m;
  } catch { /* tenta require */ }
  return createRequire(`${RAIZ}portal-testes/`)('playwright');
}

const LADOS = [16, 48, 128];
const RAIO = 0.2;

const { chromium } = await carregarPlaywright();
const navegador = await chromium.launch();
try {
  const page = await navegador.newPage({ deviceScaleFactor: 1 });
  const dado = `data:image/svg+xml;base64,${Buffer.from(SVG).toString('base64')}`;
  for (const lado of LADOS) {
    await page.setViewportSize({ width: lado, height: lado });
    await page.setContent(`<!doctype html><html><body style="margin:0;background:transparent">
      <div style="width:${lado}px;height:${lado}px;border-radius:${Math.round(lado * RAIO)}px;overflow:hidden">
      <img src="${dado}" width="${lado}" height="${lado}" style="display:block"></div></body></html>`);
    await page.waitForFunction(() => document.images[0].complete);
    const png = await page.screenshot({ omitBackground: true, clip: { x: 0, y: 0, width: lado, height: lado } });
    const nome = `icone-${lado}.png`;
    writeFileSync(SAIDA + nome, png);
    process.stdout.write(`${nome} ${lado}x${lado} ${png.length} B\n`);
  }
} finally {
  await navegador.close();
}
