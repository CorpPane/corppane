// Prints e medição N3-B no Chromium real contra o servidor simulado (+ dados de exemplo por
// page.route, só nas rotas N3-B). Para cada tela × largura (360, 390, 430, 1440) × tema (claro,
// escuro): print em /tmp/n3b-prints/, rolagem lateral, alvos de toque < 40×40 px na vista ativa (W-4, Mobile item 2; reprova só no celular),
// violações de CSP/Trusted Types e erros de console. Sai 1 se algo reprovar.
// Rodar: node portal-testes/n3b-prints.mjs [--saida /tmp/n3b-prints] [--so equipe,agenda]

import { createRequire } from 'node:module';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { criarServidor } from './servidor-simulado/servidor.mjs';
import { rotear } from './n3b-dados.mjs';

const args = process.argv.slice(2);
const arg = (n, p) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : p; };
const SAIDA = arg('--saida', '/tmp/n3b-prints');
const SO = (arg('--so', '') || '').split(',').filter(Boolean);
const LARGURAS = (arg('--larguras', '360,390,430,1440')).split(',').map(Number);
mkdirSync(SAIDA, { recursive: true });

const req = createRequire(import.meta.url);
let pw;
for (const n of [process.env.PLAYWRIGHT_MODULE, 'playwright', 'playwright-core'].filter(Boolean)) {
  try { pw = req(n); if (pw.chromium) break; } catch { /* próximo */ }
}
if (!pw) { console.error('Playwright não encontrado'); process.exit(2); }

export const TELAS = [
  ['equipe-funcionarios', '/equipe/funcionarios', '#vista-equipe'],
  ['equipe-organograma', '/equipe/organograma', '#vista-equipe'],
  ['equipe-setores', '/equipe/setores', '#vista-equipe'],
  ['equipe-modelos', '/equipe/modelos', '#vista-equipe'],
  ['equipe-trocas', '/equipe/trocas', '#vista-equipe'],
  ['equipe-memoria', '/equipe/memoria', '#vista-equipe'],
  ['agenda-tarefas', '/agenda/tarefas', '#vista-agenda'],
  ['agenda-kanban', '/agenda/tarefas', '#vista-agenda', async (p) => { await p.locator('#vista-agenda [data-valor="kanban"]').click(); }],
  ['agenda-agendados', '/agenda/agendados', '#vista-agenda'],
  ['agenda-rotinas', '/agenda/rotinas', '#vista-agenda'],
  ['agenda-scripts', '/agenda/scripts', '#vista-agenda'],
  ['agenda-gatilhos', '/agenda/gatilhos', '#vista-agenda'],
  ['subir-esperando', '/subir/esperando', '#vista-subir'],
  ['subir-subindo', '/subir/subindo', '#vista-subir'],
  ['subir-no-ar', '/subir/no-ar', '#vista-subir'],
  ['subir-ajustes', '/subir/ajustes', '#vista-subir'],
  ['arquivos-drive', '/arquivos/drive', '#vista-conhecimento'],
  ['arquivos-wiki', '/arquivos/wiki', '#vista-conhecimento'],
  ['arquivos-wiki-grafo', '/arquivos/wiki', '#vista-conhecimento', async (p) => { await p.locator('#vista-conhecimento [data-valor="grafo"]').click(); }],
  ['arquivos-wiki-revisao', '/arquivos/wiki', '#vista-conhecimento', async (p) => { await p.locator('#vista-conhecimento [data-valor="revisao"]').click(); }],
  // "Copiar link" da Wiki: /arquivos/wiki?pagina=<caminho|slug> abre a página sozinho.
  ['arquivos-wiki-link', '/arquivos/wiki?pagina=latencia', '#casca', async (p) => { await p.locator('dialog[open] .n3b-wiki-leitor').waitFor({ timeout: 8000 }); }],
  // W-52: /arquivos/pastas são os Arquivos da VPS, não o Drive.
  ['arquivos-pastas', '/arquivos/pastas', '#vista-arquivos', async (p) => { await p.locator('#vista-arquivos:not([hidden])').waitFor({ timeout: 8000 }); }],
  ['arquivos-midia', '/arquivos/midia', '#vista-conhecimento'],
  // Consumo mora em Config › Agentes e consumo (N4 W-69, montado pela N4-telas): aqui a prova monta
  // montarConsumo() numa seção dentro da vista Config, como a Config vai fazer.
  ...['limites', 'tokens', 'conversas'].map((aba) => [`consumo-${aba}`, '/config/modelos', '#n3b-consumo-prova', async (p) => {
    // Mesma URL (com a versão no caminho) que o main.js usa, pra pegar a mesma instância do estado logado.
    await p.evaluate((a) => {
      const principal = [...document.querySelectorAll('script[type="module"]')].map((x) => x.src).find((u) => /\/main\.js/.test(u));
      return import(principal.replace(/main\.js.*$/, 'lazy/n3b-consumo.js')).then((m) => {
        const raiz = document.createElement('section');
        raiz.id = 'n3b-consumo-prova';
        raiz.setAttribute('aria-label', 'Agentes e consumo');
        document.querySelector('#vista-config').replaceChildren(raiz);
        m.montarConsumo(raiz, { aba: a, aoLigarConta: () => {} });
      });
    }, aba);
    await p.locator('#n3b-consumo-prova .n3b-corpo > *').first().waitFor({ timeout: 8000 });
  }]),
  ['maquinas-7d', '/conexoes/servidores/parear', '#vista-conexoes', async (p) => { const d = p.locator('#vista-conexoes details.n3b-hist7').first(); if (await d.count()) { await d.locator('summary').click(); } }],
  // irPara (n3b-base) navega pelo popstate do main.js: a vista e a sub-vista têm de abrir de verdade.
  ['ir-para-subir', '/caixa', '#vista-subir', async (p) => {
    await p.evaluate(() => import('/ativos/js/lazy/n3b-base.js').then((m) => m.irPara('subir', 'como-sobe')));
    await p.locator('#vista-subir:not([hidden]) [data-politica], #vista-subir:not([hidden]) .n3b-seg').first().waitFor({ timeout: 8000 });
  }],
  ['pedido-na-caixa', '/agenda/tarefas', '#vista-caixa', async (p) => {
    await p.evaluate(() => import('/ativos/js/lazy/n3b-base.js').then((m) => m.pedidoNaCaixa('Revisar a entrega #801')));
    await p.waitForFunction(() => document.querySelector('#vista-caixa textarea.compor-texto')?.value === 'Revisar a entrega #801', null, { timeout: 8000 });
  }],
  ['busca', '/caixa', '#casca', async (p) => { await p.keyboard.press('Control+Shift+K'); await p.locator('dialog.n3b-dlg-busca input').fill('margem'); await p.waitForTimeout(500); }],
];

const monitor = () => {
  window.__csp = [];
  document.addEventListener('securitypolicyviolation', (e) => window.__csp.push(`${e.violatedDirective} ${e.blockedURI}`));
};

async function medir(page, sel, minimo) {
  return page.evaluate(([s, MIN]) => {
    const lateral = document.documentElement.scrollWidth - document.documentElement.clientWidth;
    const raiz = document.querySelector('dialog[open]') || document.querySelector(s);
    const pequenos = [];
    if (raiz) {
      for (const el of raiz.querySelectorAll('button, a[href], input:not([type=hidden]), select, summary, [role=radio], [role=tab]')) {
        if (el.closest('.so-leitor') || el.hidden) continue;
        const b = el.getBoundingClientRect();
        if (!b.width || !b.height) continue;
        const cs = getComputedStyle(el);
        if (cs.visibility === 'hidden' || cs.display === 'none') continue;
        if (el.type === 'checkbox' || el.type === 'radio') {
          const lab = el.closest('label');
          const lb = lab ? lab.getBoundingClientRect() : b;
          if (lb.height >= MIN) continue;
        }
        if (b.height < MIN || b.width < MIN) pequenos.push(`${el.tagName.toLowerCase()}${el.className ? `.${String(el.className).split(' ')[0]}` : ''} "${(el.textContent || el.getAttribute('aria-label') || '').trim().slice(0, 24)}" ${Math.round(b.width)}×${Math.round(b.height)}`);
      }
    }
    return { lateral, pequenos, csp: window.__csp || [], estilo: document.querySelectorAll('[style]').length };
  }, [sel, minimo]);
}

const sim = criarServidor();
const alvo = await sim.escutar();
const nav = await pw.chromium.launch({ headless: true });
const relatorio = [];
let falhas = 0;
try {
  for (const largura of LARGURAS) {
    for (const tema of ['claro', 'escuro']) {
      const movel = largura <= 430;
      const ctx = await nav.newContext({ viewport: { width: largura, height: movel ? 860 : 900 }, colorScheme: tema === 'escuro' ? 'dark' : 'light', isMobile: movel, hasTouch: movel, deviceScaleFactor: 1, baseURL: alvo, locale: 'pt-BR' });
      await ctx.addInitScript(monitor);
      await rotear(ctx);
      const page = await ctx.newPage();
      const erros = [];
      page.on('pageerror', (e) => erros.push(e.message));
      page.on('console', (m) => { if (m.type() === 'error' && !/status of (401|404)/.test(m.text())) erros.push(m.text()); });
      await page.goto('/');
      const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
      await form.waitFor({ timeout: 15000 });
      await form.locator('input[name="pessoa"]').fill(sim.credenciais.pessoa);
      await form.locator('input[name="senha"]').fill(sim.credenciais.senha);
      await form.locator('button[type="submit"]').click();
      await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
      for (const [nome, url, sel, acao] of TELAS) {
        if (SO.length && !SO.some((s) => nome.startsWith(s))) continue;
        erros.length = 0;
        await page.goto(url);
        await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
        await page.waitForTimeout(700);
        if (acao) { try { await acao(page); } catch (e) { erros.push(`ação: ${e.message}`); } await page.waitForTimeout(500); }
        const m = await medir(page, sel, movel ? 40 : 30);
        const arq = join(SAIDA, `${nome}-${largura}-${tema}.png`);
        await page.screenshot({ path: arq, fullPage: false });
        // Alvo de 40×40 é regra de toque (360–430); no desktop o app usa a densidade de 30 px do .botao: só registra.
        const ok = m.lateral <= 0 && (!movel || !m.pequenos.length) && !m.csp.length && !erros.length;
        if (!ok) falhas += 1;
        relatorio.push({ nome, largura, tema, ok, lateral: m.lateral, pequenos: m.pequenos, csp: m.csp, erros: [...erros], print: arq });
        process.stdout.write(`${ok ? 'ok  ' : 'FALHA'} ${nome} ${largura} ${tema}${m.lateral > 0 ? ` lateral=${m.lateral}` : ''}${m.pequenos.length ? ` pequenos=${m.pequenos.length}` : ''}${m.csp.length ? ` csp=${m.csp.length}` : ''}${erros.length ? ` erros=${erros.length}` : ''}\n`);
        await page.keyboard.press('Escape').catch(() => {});
      }
      await ctx.close();
    }
  }
} finally {
  await nav.close();
  await sim.fechar();
}
writeFileSync(join(SAIDA, 'relatorio.json'), JSON.stringify(relatorio, null, 2));
const tot = relatorio.length;
console.log(`\n${tot - falhas}/${tot} telas sem problema; relatório em ${join(SAIDA, 'relatorio.json')}`);
process.exit(falhas ? 1 : 0);
