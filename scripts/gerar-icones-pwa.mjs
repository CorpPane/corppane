#!/usr/bin/env node
// Gera os PNG do PWA a partir de desenho/corppane/simbolo.svg, a fonte única do símbolo:
//   ativos/pwa/lazy/icone-192.png e icone-512.png    "any": cantos arredondados, fora do canto transparente
//   ativos/pwa/lazy/icone-maskable-512.png           "maskable": sangria total (o sistema recorta; o desenho fica na zona segura)
//   ativos/pwa/lazy/apple-touch-icon.png (180)       iOS: opaco e quadrado (o iOS arredonda sozinho)
// Renderiza no Chromium do Playwright, então roda pela fila:
//   node scripts/a fila de testes.mjs --prioridade rapido --prazo-min 10 -- node <repo>/scripts/gerar-icones-pwa.mjs
// Trocou o símbolo? Edita o SVG e roda de novo; depois `node scripts/portal-n1b.mjs`.

import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const RAIZ = fileURLToPath(new URL('../', import.meta.url));
const SVG = readFileSync(`${RAIZ}desenho/corppane/simbolo.svg`, 'utf8');
const SAIDA = `${RAIZ}crates/servico/web/ativos/pwa/lazy/`;
mkdirSync(SAIDA, { recursive: true });

async function carregarPlaywright() {
  try {
    const m = await import('playwright');
    if (m.chromium) return m;
  } catch { /* tenta require */ }
  return createRequire(`${RAIZ}portal-testes/`)('playwright');
}

const ALVOS = [
  { nome: 'icone-192.png', lado: 192, raio: 0.22 },
  { nome: 'icone-512.png', lado: 512, raio: 0.22 },
  { nome: 'icone-maskable-512.png', lado: 512, raio: 0 },
  { nome: 'apple-touch-icon.png', lado: 180, raio: 0 },
];

const { chromium } = await carregarPlaywright();
const navegador = await chromium.launch();
try {
  const page = await navegador.newPage({ deviceScaleFactor: 1 });
  const dado = `data:image/svg+xml;base64,${Buffer.from(SVG).toString('base64')}`;
  for (const a of ALVOS) {
    await page.setViewportSize({ width: a.lado, height: a.lado });
    await page.setContent(`<!doctype html><html><body style="margin:0;background:transparent">
      <div style="width:${a.lado}px;height:${a.lado}px;border-radius:${Math.round(a.lado * a.raio)}px;overflow:hidden">
      <img src="${dado}" width="${a.lado}" height="${a.lado}" style="display:block"></div></body></html>`);
    await page.waitForFunction(() => document.images[0].complete);
    const png = await page.screenshot({ omitBackground: a.raio > 0, clip: { x: 0, y: 0, width: a.lado, height: a.lado } });
    writeFileSync(SAIDA + a.nome, png);
    process.stdout.write(`${a.nome} ${a.lado}x${a.lado} ${png.length} B\n`);
  }
} finally {
  await navegador.close();
}
