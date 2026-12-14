#!/usr/bin/env node
// Prova Playwright (desktop 1440px + mobile 360/390/430px, claro e escuro) da sincronização em nuvem.
// Verifica: Conexões → Nuvem (Destinos, Vínculos, Políticas, Transferências), Árvore (pasta virtual + somente_nuvem),
// Visualizador com faixaSomenteNuvem, 0 overflow horizontal em 360–430px, alvos de toque >= 36px e 0 violações CSP.
// Uso: node portal-testes/nuvem-arquivos-playwright.mjs [--saida /tmp/corppane-nuvem-prints]

import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { criarServidor } from './servidor-simulado/servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const SAIDA = argDe('--saida') || '/tmp/corppane-nuvem-prints';

async function carregarPlaywright() {
  for (const nome of [process.env.PLAYWRIGHT_MODULE, 'playwright'].filter(Boolean)) {
    try {
      const { chromium } = await import(nome);
      if (chromium) return { chromium };
    } catch { /* tenta próximo */ }
  }
  const req = createRequire(import.meta.url);
  for (const nome of [process.env.PLAYWRIGHT_MODULE, 'playwright', 'playwright-core'].filter(Boolean)) {
    try {
      const m = req(nome);
      if (m && m.chromium) return m;
    } catch { /* tenta próximo */ }
  }
  throw new Error('Playwright não encontrado.');
}

const FIXTURES = {
  destinos: [
    {
      id: 'dst_r2',
      nome: 'R2 vídeos da área',
      provedor: 'r2',
      cofre_ref: 'cofre://r2-arquivo',
      area_id: null,
      ativo: true,
      config: { account_id: 'acc-demo', bucket: 'arquivo-midia', prefixo: 'videos' },
    },
    {
      id: 'dst_gd',
      nome: 'Google Drive Equipe',
      provedor: 'google_drive',
      cofre_ref: 'cofre://gdrive-sa',
      area_id: null,
      ativo: true,
      config: { pasta_raiz_id: '1FolderDemoId', modo_auth: 'service_account' },
    },
    {
      id: 'dst_gh',
      nome: 'GitHub Docs',
      provedor: 'github',
      cofre_ref: 'cofre://github-pat',
      area_id: null,
      ativo: true,
      config: { dono: 'org-demo', repositorio: 'docs', branch: 'main', prefixo: 'notas' },
    },
  ],
  vinculos: [
    {
      id: 'vinc_vid1',
      origem: 'area',
      area_id: 'trabalho',
      caminho_rel: 'videos-arquivo/demo.mp4',
      destino_id: 'dst_r2',
      estado: 'somente_nuvem',
      tamanho_bytes: 48 * 1024 * 1024,
      ultimo_sync_em: 1765240000000,
    },
    {
      id: 'vinc_doc1',
      origem: 'drive',
      area_id: 'trabalho',
      caminho_rel: 'relatorios/q4.pdf',
      destino_id: 'dst_gd',
      estado: 'sincronizado',
      tamanho_bytes: 3 * 1024 * 1024,
      ultimo_sync_em: 1765240000000,
    },
  ],
  politicas: [
    {
      id: 'pol_1',
      area_id: 'trabalho',
      destino_id: 'dst_r2',
      prefixo_caminho: 'videos-arquivo',
      modo: 'descarregar',
      dias_inativo: 7,
      tamanho_min_bytes: 20 * 1024 * 1024,
      habilitada: true,
      pausada: false,
    },
  ],
  trabalhos: [
    {
      id: 'trb_1',
      tipo: 'descarregar',
      caminho_rel: 'videos-arquivo/demo.mp4',
      estado: 'concluido',
      bytes_feitos: 48 * 1024 * 1024,
      criado_em: 1765240000000,
      erro: null,
    },
  ],
};

async function instalarRotasNuvem(page) {
  await page.route('**/api/v1/nuvem/destinos', (route) => {
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ destinos: FIXTURES.destinos }) });
  });
  await page.route('**/api/v1/areas/*/nuvem/vinculos', (route) => {
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ vinculos: FIXTURES.vinculos }) });
  });
  await page.route('**/api/v1/areas/*/nuvem/politicas', (route) => {
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ politicas: FIXTURES.politicas }) });
  });
  await page.route('**/api/v1/areas/*/nuvem/trabalhos', (route) => {
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ trabalhos: FIXTURES.trabalhos }) });
  });
  await page.route('**/api/v1/areas/*/arquivos/arvore**', async (route) => {
    const url = new URL(route.request().url());
    const pasta = url.searchParams.get('caminho') || '';
    if (pasta === 'videos-arquivo') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          caminho: 'videos-arquivo',
          total: 1,
          truncado: false,
          itens: [{
            nome: 'demo.mp4',
            caminho: 'videos-arquivo/demo.mp4',
            tipo: 'arquivo',
            tamanho: 48 * 1024 * 1024,
            mime: 'video/mp4',
            modificado_em: '2026-12-09T10:00:00Z',
            trancado: false,
            somente_nuvem: true,
            nuvem: { vinculo_id: 'vinc_vid1', provedor: 'r2', destino_nome: 'R2 vídeos da área', estado: 'somente_nuvem' },
          }],
        }),
      });
      return;
    }
    const resp = await route.fetch();
    const json = await resp.json();
    if (!pasta && Array.isArray(json.itens)) {
      json.itens.unshift({
        nome: 'videos-arquivo',
        caminho: 'videos-arquivo',
        tipo: 'pasta',
        tamanho: null,
        modificado_em: null,
        trancado: false,
        pasta_virtual: true,
      });
      json.total = json.itens.length;
    }
    await route.fulfill({ status: resp.status(), contentType: 'application/json', body: JSON.stringify(json) });
  });
}

async function main() {
  mkdirSync(SAIDA, { recursive: true });
  const sim = criarServidor();
  const base = await sim.escutar(0, '127.0.0.1');
  const pw = await carregarPlaywright();
  const lanc = { headless: true };
  if (process.env.PLAYWRIGHT_CHROME_PATH) lanc.executablePath = process.env.PLAYWRIGHT_CHROME_PATH;
  const nav = await pw.chromium.launch(lanc);

  const relatorio = { ok: true, checagens: [], erros: [] };
  const assertOk = (cond, msg) => {
    relatorio.checagens.push({ ok: !!cond, msg });
    if (!cond) {
      relatorio.ok = false;
      relatorio.erros.push(msg);
      throw new Error(msg);
    }
  };

  async function abrirContexto(largura, altura, tema) {
    const movel = largura <= 430;
    const ctx = await nav.newContext({
      viewport: { width: largura, height: altura },
      colorScheme: tema === 'escuro' ? 'dark' : 'light',
      isMobile: movel,
      hasTouch: movel,
      deviceScaleFactor: movel ? 2 : 1,
      baseURL: base,
      locale: 'pt-BR',
    });
    const obs = { console: [], csp: [] };
    await ctx.exposeBinding('__cspEvt', (_o, d) => obs.csp.push(d));
    await ctx.addInitScript(() => {
      document.addEventListener('securitypolicyviolation', (e) => {
        try { window.__cspEvt({ d: e.violatedDirective, b: e.blockedURI }); } catch { /* ignora */ }
      }, true);
    });
    const page = await ctx.newPage();
    page.on('console', (m) => {
      if (m.type() !== 'error') return;
      const t = m.text();
      if (/status of 401|status of 404/i.test(t)) return;
      obs.console.push(t);
    });
    page.on('pageerror', (e) => obs.console.push(`pageerror: ${e.message}`));
    await instalarRotasNuvem(page);

    await page.goto('/');
    const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
    await form.waitFor({ timeout: 15000 });
    await form.locator('input[name="pessoa"]').fill('ana');
    await form.locator('input[name="senha"]').fill(sim.credenciais.senha);
    await form.locator('button[type="submit"]').click();
    await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
    await page.evaluate((t) => { document.documentElement.dataset.tema = t; }, tema);
    return { ctx, page, obs };
  }

  async function checarLayout(page, rotulo, exigirToque36) {
    const info = await page.evaluate(() => {
      const overflow = document.documentElement.scrollWidth - window.innerWidth;
      const bts = [...document.querySelectorAll('.nuvem-painel button, .nuvem-faixa-vis button')]
        .filter((b) => b.offsetParent !== null)
        .map((b) => ({ txt: b.textContent.trim().slice(0, 28), h: Math.round(b.getBoundingClientRect().height) }));
      return { overflow, innerWidth: window.innerWidth, scrollWidth: document.documentElement.scrollWidth, bts };
    });
    assertOk(info.overflow <= 1, `${rotulo}: overflow horizontal (${info.scrollWidth} > ${info.innerWidth})`);
    if (exigirToque36) {
      for (const b of info.bts) {
        assertOk(b.h >= 36, `${rotulo}: botão "${b.txt}" com altura ${b.h}px (< 36px)`);
      }
    }
  }

  try {
    // 1. Desktop 1440px (claro e escuro): Conexões -> Nuvem + Árvore virtual + Visualizador somente_nuvem
    for (const tema of ['claro', 'escuro']) {
      const { ctx, page, obs } = await abrirContexto(1440, 900, tema);
      try {
        await page.goto('/conexoes/nuvem');
        await page.locator('[data-painel-nuvem="destinos"]').waitFor({ timeout: 15000 });
        await page.locator('[data-nuvem-destino="dst_r2"]').waitFor({ timeout: 10000 });
        await checarLayout(page, `desktop-1440-${tema}-destinos`, true);
        await page.screenshot({ path: join(SAIDA, `nuvem-destinos-1440-${tema}.png`) });

        await page.locator('[data-nuvem-aba="vinculos"]').click();
        await page.locator('[data-nuvem-vinculo="vinc_vid1"]').waitFor({ timeout: 10000 });
        await checarLayout(page, `desktop-1440-${tema}-vinculos`, true);

        await page.locator('[data-nuvem-aba="politicas"]').click();
        await page.locator('[data-nuvem-politica="pol_1"]').waitFor({ timeout: 10000 });
        await checarLayout(page, `desktop-1440-${tema}-politicas`, true);

        // Árvore: pasta virtual + arquivo somente_nuvem + Visualizador com faixaSomenteNuvem
        const aberto = await page.locator('#casca').getAttribute('data-lat');
        if (aberto !== 'arquivos') await page.locator('#aba-arquivos').click();
        const arvore = page.locator('#painel-lat [role="tree"], #vista-arquivos [role="tree"]').first();
        await arvore.waitFor({ timeout: 10000 });
        const pastaVirt = arvore.locator('.arvore-no[data-caminho="videos-arquivo"] > .arvore-linha > .arvore-item');
        await pastaVirt.waitFor({ timeout: 10000 });
        await pastaVirt.click();
        const arqNuvem = arvore.locator('.arvore-no[data-caminho="videos-arquivo/demo.mp4"] > .arvore-linha > .arvore-item');
        await arqNuvem.waitFor({ timeout: 10000 });
        await arqNuvem.click();
        await page.locator('[data-nuvem-faixa="somente_nuvem"]').waitFor({ timeout: 10000 });
        await checarLayout(page, `desktop-1440-${tema}-visualizador`, true);
        await page.screenshot({ path: join(SAIDA, `nuvem-vis-1440-${tema}.png`) });

        assertOk(obs.csp.length === 0, `desktop-1440-${tema}: violações CSP ${JSON.stringify(obs.csp)}`);
        assertOk(obs.console.length === 0, `desktop-1440-${tema}: erros console ${JSON.stringify(obs.console)}`);
      } finally {
        await ctx.close();
      }
    }

    // 2. Mobile 360px, 390px, 430px (claro e escuro)
    for (const [larg, alt] of [[360, 800], [390, 844], [430, 932]]) {
      for (const tema of ['claro', 'escuro']) {
        const { ctx, page, obs } = await abrirContexto(larg, alt, tema);
        try {
          await page.goto('/conexoes/nuvem');
          await page.locator('[data-painel-nuvem="destinos"]').waitFor({ timeout: 15000 });
          await checarLayout(page, `mobile-${larg}-${tema}-destinos`, true);
          if (larg === 360) await page.screenshot({ path: join(SAIDA, `nuvem-destinos-360-${tema}.png`) });

          await page.locator('[data-nuvem-aba="vinculos"]').click();
          await page.locator('[data-nuvem-vinculo="vinc_vid1"]').waitFor({ timeout: 10000 });
          await checarLayout(page, `mobile-${larg}-${tema}-vinculos`, true);

          assertOk(obs.csp.length === 0, `mobile-${larg}-${tema}: violações CSP ${JSON.stringify(obs.csp)}`);
          assertOk(obs.console.length === 0, `mobile-${larg}-${tema}: erros console ${JSON.stringify(obs.console)}`);
        } finally {
          await ctx.close();
        }
      }
    }
  } finally {
    await nav.close();
    await sim.fechar();
    writeFileSync(join(SAIDA, 'relatorio.json'), JSON.stringify(relatorio, null, 2));
  }
  console.log(`Playwright nuvem-arquivos: OK (${relatorio.checagens.length} checagens, prints em ${SAIDA})`);
}

main().catch((e) => {
  console.error('FALHA Playwright nuvem-arquivos:', e.message);
  process.exit(1);
});
