// Prints das paletas no Chromium real contra o servidor simulado: o seletor de Aparência e uma
// conversa em cada paleta, por largura e tema. Confere também, em cada carga: a paleta guardada já vale
// no primeiro quadro (o `--fundo` do primeiro quadro é o da receita), só o CSS dela foi pedido fora da
// tela de Aparência, sem rolagem lateral, sem violação de CSP e sem erro de console. Sai 1 se reprovar.
// Rodar: node portal-testes/paletas-prints.mjs [--saida DIR] [--larguras 390,1280]

import { createRequire } from 'node:module';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { criarServidor } from './servidor-simulado/servidor.mjs';
import { PALETAS, tokensDe, tokensOldSchool } from '../scripts/gerar-paletas.mjs';

const args = process.argv.slice(2);
const arg = (n, p) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : p; };
const SAIDA = arg('--saida', '/tmp/paletas-prints');
const LARGURAS = arg('--larguras', '390,1280').split(',').map(Number);
mkdirSync(SAIDA, { recursive: true });

const req = createRequire(import.meta.url);
let pw;
for (const n of [process.env.PLAYWRIGHT_MODULE, 'playwright', 'playwright-core'].filter(Boolean)) {
  try { pw = req(n); if (pw.chromium) break; } catch { /* próximo */ }
}
if (!pw) { console.error('Playwright não encontrado'); process.exit(2); }

const sim = criarServidor();
const mundo = sim.mundo;
const s = mundo.criarSessao({ no: 'no-estacao', dono: 'ana', agente: 'claude', perfil: 'pessoal', pasta: '/home/ana/projetos/portal', modo: { classe: 'pergunta_sempre' }, titulo: 'Relatório da semana', sessao: 's-paletas', area: 'trabalho' });
let n = 0;
function turno(texto, resposta) {
  const t = `t-pal-${(n += 1)}`;
  mundo.publicar(s, 'turno.inicio', { turno: t, origem: 'pessoa', pedido: { texto, origem: 'pessoa' } }, { turno: t });
  mundo.publicar(s, 'mensagem.pedaco', { de: 'agente', texto: resposta, mensagem: 'm1' }, { turno: t });
  mundo.publicar(s, 'turno.fim', { turno: t, motivo: 'fim', tokens: { entrada: 900, saida: 200, total: 1100 } }, { turno: t });
}
turno('Monta o relatório da semana com os números de vendas.', 'Pronto. O relatório tem **três partes**:\n\n1. Vendas por dia\n2. Os cinco produtos que mais saíram\n3. O que mudou em relação à semana passada\n\nO arquivo está em `relatorios/semana-49.md` e a conta usa `soma(vendas) / dias`.');
turno('Qual foi o melhor dia?', 'Quinta-feira, com 184 pedidos. Veja o [resumo](https://exemplo.test/resumo) e o trecho:\n\n```\nqui  184\nsex  171\n```');

// As dez da tela: as duas que já existiam e as oito novas.
const TODAS = [
  { id: 'grade', nome: 'Grade' },
  { id: 'oldschool', nome: 'Old School' },
  ...PALETAS,
];

const monitor = () => {
  window.__csp = [];
  document.addEventListener('securitypolicyviolation', (e) => window.__csp.push(`${e.violatedDirective} ${e.blockedURI}`));
  requestAnimationFrame(() => {
    const cs = getComputedStyle(document.documentElement);
    window.__quadro1 = { paleta: document.documentElement.dataset.paleta || '', fundo: cs.getPropertyValue('--fundo').trim(), marca: cs.getPropertyValue('--marca').trim() };
  });
};

const alvo = await sim.escutar();
const nav = await pw.chromium.launch({ headless: true });
const relatorio = [];
let falhas = 0;
try {
  for (const largura of LARGURAS) {
    for (const p of TODAS) {
      for (const tema of p.soEscura ? ['escuro'] : ['claro', 'escuro']) {
        const movel = largura <= 430;
        const ctx = await nav.newContext({ viewport: { width: largura, height: movel ? 860 : 900 }, colorScheme: tema === 'escuro' ? 'dark' : 'light', isMobile: movel, hasTouch: movel, deviceScaleFactor: 1, baseURL: alvo });
        await ctx.addInitScript(monitor);
        await ctx.addInitScript(([id, t]) => {
          localStorage.setItem('portal.tema', t);
          if (id !== 'grade') localStorage.setItem('portal.aparencia', JSON.stringify({ paleta: id, matiz: 268, cantos: 'arredondados', texto: 'padrao', v: 2 }));
        }, [p.id, tema]);
        const page = await ctx.newPage();
        const erros = [];
        const pedidos = [];
        page.on('pageerror', (e) => erros.push(e.message));
        page.on('console', (m) => { if (m.type() === 'error' && !/status of (401|404)/.test(m.text())) erros.push(m.text()); });
        page.on('request', (r) => { const m = /\/css\/lazy\/(paleta-[a-z]+)\.css/.exec(r.url()); if (m) pedidos.push(m[1]); });
        await page.goto('/');
        const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
        await form.waitFor({ timeout: 15000 });
        await form.locator('input[name="pessoa"]').fill(sim.credenciais.pessoa);
        await form.locator('input[name="senha"]').fill(sim.credenciais.senha);
        await form.locator('button[type="submit"]').click();
        await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
        const esperado = p.escuro ? tokensDe(p)[tema] : null;
        for (const [tela, url, pronto] of [['conversa', '/sessoes/s-paletas', '#conversa .balao'], ['seletor', '/config/aparencia', `[data-paleta-config="${p.id}"][aria-pressed="true"]`]]) {
          erros.length = 0;
          pedidos.length = 0;
          await page.goto(url);
          await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
          const problemas = [];
          try { await page.locator(pronto).first().waitFor({ timeout: 10000 }); } catch (e) { problemas.push(`espera: ${e.message.split('\n')[0]}`); }
          await page.waitForTimeout(500);
          const m = await page.evaluate(() => {
            const cs = getComputedStyle(document.documentElement);
            const pequenas = new Set();
            for (const el of document.querySelectorAll('#casca *')) {
              if (!el.childNodes.length || ![...el.childNodes].some((c) => c.nodeType === 3 && c.textContent.trim())) continue;
              const b = el.getBoundingClientRect();
              if (!b.width || !b.height) continue;
              const f = parseFloat(getComputedStyle(el).fontSize);
              if (f < 13) pequenas.add(`${el.tagName.toLowerCase()}.${String(el.className).split(' ')[0]} ${f}px`);
            }
            return {
              lateral: document.documentElement.scrollWidth - document.documentElement.clientWidth,
              csp: window.__csp || [],
              quadro1: window.__quadro1 || null,
              agora: { paleta: document.documentElement.dataset.paleta || '', fundo: cs.getPropertyValue('--fundo').trim(), esquema: cs.colorScheme },
              opcoes: document.querySelectorAll('[data-paleta-config]').length,
              nomes: [...document.querySelectorAll('[data-paleta-config] strong')].map((e) => e.textContent),
              amostras: [...document.querySelectorAll('[data-amostra-paleta]')].map((e) => getComputedStyle(e).backgroundColor),
              pequenas: [...pequenas].slice(0, 6),
            };
          });
          if (m.lateral > 0) problemas.push(`rolagem lateral ${m.lateral}px`);
          if (m.csp.length) problemas.push(`CSP: ${m.csp.join('; ')}`);
          if (erros.length) problemas.push(`console: ${erros.join('; ')}`);
          if (esperado) {
            if (!m.quadro1 || m.quadro1.fundo !== esperado['--fundo'] || m.quadro1.marca !== esperado['--marca']) problemas.push(`primeiro quadro fora da paleta: ${JSON.stringify(m.quadro1)} (esperado ${esperado['--fundo']})`);
            if (p.soEscura && m.agora.esquema !== 'dark') problemas.push(`esquema ${m.agora.esquema}`);
          }
          const novas = PALETAS.map((x) => `paleta-${x.id}`).sort();
          if (tela === 'conversa') {
            const devia = esperado ? [`paleta-${p.id}`] : [];
            if (JSON.stringify([...pedidos].sort()) !== JSON.stringify(devia)) problemas.push(`CSS de paleta pedido fora da tela de Aparência: ${pedidos.join(',') || 'nenhum'} (devia ${devia.join(',') || 'nenhum'})`);
          } else {
            if (JSON.stringify([...new Set(pedidos)].sort()) !== JSON.stringify(novas)) problemas.push(`seletor não ligou as oito: ${pedidos.join(',')}`);
            if (m.opcoes !== TODAS.length) problemas.push(`opções: ${m.opcoes}`);
            if (!m.nomes.includes('Old School') || !m.nomes.includes('Matrix')) problemas.push(`nomes: ${m.nomes.join(', ')}`);
            if (m.amostras.length !== PALETAS.length || new Set(m.amostras).size < PALETAS.length - 1) problemas.push(`amostras sem cor própria: ${m.amostras.join(' | ')}`);
          }
          if (m.pequenas.length) problemas.push(`fonte < 13px: ${m.pequenas.join(', ')}`);
          const arq = join(SAIDA, `${tela}-${p.id}-${largura}-${tema}.png`);
          await page.screenshot({ path: arq, fullPage: tela === 'seletor' });
          const ok = !problemas.length;
          if (!ok) falhas += 1;
          relatorio.push({ tela, paleta: p.id, largura, tema, ok, problemas, print: arq });
          process.stdout.write(`${ok ? 'ok   ' : 'FALHA'} ${tela} ${p.id} ${largura} ${tema}${ok ? '' : ` :: ${problemas.join(' | ')}`}\n`);
        }
        // Troca ao vivo: com as oito já ligadas pelo seletor, o clique aplica na hora e guarda o id.
        if (p.id === 'grade') {
          for (const alvoId of ['matrix', 'oldschool', 'sepia']) {
            await page.locator(`[data-paleta-config="${alvoId}"]`).click();
            await page.locator(`[data-paleta-config="${alvoId}"][aria-pressed="true"]`).waitFor({ timeout: 5000 });
            const r = await page.evaluate(() => ({ p: document.documentElement.dataset.paleta, fundo: getComputedStyle(document.documentElement).getPropertyValue('--fundo').trim(), ls: JSON.parse(localStorage.getItem('portal.aparencia') || 'null') }));
            const quer = alvoId === 'oldschool' ? null : tokensDe(PALETAS.find((x) => x.id === alvoId))[tema]['--fundo'];
            const ok = r.p === alvoId && r.ls && r.ls.paleta === alvoId && (!quer || r.fundo === quer);
            if (!ok) falhas += 1;
            relatorio.push({ tela: `troca-${alvoId}`, paleta: 'grade', largura, tema, ok, problemas: ok ? [] : [JSON.stringify(r)] });
            process.stdout.write(`${ok ? 'ok   ' : 'FALHA'} troca grade → ${alvoId} ${largura} ${tema}${ok ? '' : ` :: ${JSON.stringify(r)}`}\n`);
          }
        }
        await ctx.close();
      }
    }
    // Só escura com o tema "claro": cores de área e ícones de app iguais às do tema escuro.
    for (const p of PALETAS.filter((x) => x.soEscura)) {
      const ctx = await nav.newContext({ viewport: { width: largura, height: 900 }, colorScheme: 'light', baseURL: alvo });
      await ctx.addInitScript(monitor);
      await ctx.addInitScript((id) => {
        localStorage.setItem('portal.tema', 'claro');
        localStorage.setItem('portal.aparencia', JSON.stringify({ paleta: id, matiz: 268, cantos: 'arredondados', texto: 'padrao', v: 2 }));
      }, p.id);
      const page = await ctx.newPage();
      await page.goto('/');
      const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
      await form.waitFor({ timeout: 15000 });
      await form.locator('input[name="pessoa"]').fill(sim.credenciais.pessoa);
      await form.locator('input[name="senha"]').fill(sim.credenciais.senha);
      await form.locator('button[type="submit"]').click();
      await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
      await page.goto('/sessoes/s-paletas');
      await page.locator('#conversa .balao').first().waitFor({ timeout: 10000 });
      await page.waitForTimeout(400);
      const ler = () => page.evaluate(() => ({
        tema: document.documentElement.dataset.tema,
        fundo: getComputedStyle(document.documentElement).getPropertyValue('--fundo').trim(),
        pecas: [...document.querySelectorAll('.area-cor, .appic-p')].map((e) => { const c = getComputedStyle(e); return `${c.backgroundColor} ${c.color}`; }),
      }));
      const claro = await ler();
      const arq = join(SAIDA, `conversa-${p.id}-${largura}-tema-claro.png`);
      await page.screenshot({ path: arq });
      await page.evaluate(() => { document.documentElement.dataset.tema = 'escuro'; });
      const escuro = await ler();
      const ok = claro.tema === 'claro' && claro.pecas.length > 0 && JSON.stringify(claro.pecas) === JSON.stringify(escuro.pecas) && claro.fundo === escuro.fundo && claro.fundo === tokensDe(p).escuro['--fundo'];
      if (!ok) falhas += 1;
      relatorio.push({ tela: 'so-escura-tema-claro', paleta: p.id, largura, tema: 'claro', ok, problemas: ok ? [] : [JSON.stringify({ claro, escuro })], print: arq });
      process.stdout.write(`${ok ? 'ok   ' : 'FALHA'} ${p.id} com tema claro ${largura} (${claro.pecas.length} peças)${ok ? '' : ` :: ${JSON.stringify({ claro, escuro }).slice(0, 400)}`}\n`);
      await ctx.close();
    }
    // Escolha guardada no formato antigo (sem versão, id que não existe mais): já abre com a Old School
    // do app.css, sem pedir arquivo de paleta, e a tela de Aparência regrava no formato de hoje.
    {
      const ctx = await nav.newContext({ viewport: { width: largura, height: 900 }, colorScheme: 'light', baseURL: alvo });
      await ctx.addInitScript(monitor);
      await ctx.addInitScript(() => {
        if (!localStorage.getItem('teste.semeado')) {
          localStorage.setItem('portal.tema', 'claro');
          localStorage.setItem('portal.aparencia', JSON.stringify({ paleta: 'paleta-de-antes', matiz: 268, cantos: 'arredondados', texto: 'padrao' }));
          localStorage.setItem('teste.semeado', '1');
        }
      });
      const page = await ctx.newPage();
      const pedidos = [];
      page.on('request', (r) => { if (/\/css\/lazy\/paleta-/.test(r.url())) pedidos.push(r.url()); });
      await page.goto('/');
      const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
      await form.waitFor({ timeout: 15000 });
      const q1 = await page.evaluate(() => window.__quadro1);
      await form.locator('input[name="pessoa"]').fill(sim.credenciais.pessoa);
      await form.locator('input[name="senha"]').fill(sim.credenciais.senha);
      await form.locator('button[type="submit"]').click();
      await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
      const antes = pedidos.length;
      await page.goto('/config/aparencia');
      let marcada = true;
      try { await page.locator('[data-paleta-config="oldschool"][aria-pressed="true"]').waitFor({ timeout: 10000 }); } catch { marcada = false; }
      const r = await page.evaluate(() => ({ ls: JSON.parse(localStorage.getItem('portal.aparencia') || 'null'), p: document.documentElement.dataset.paleta, fundo: getComputedStyle(document.documentElement).getPropertyValue('--fundo').trim() }));
      const old = tokensOldSchool().claro;
      const ok = !!q1 && q1.fundo === old['--fundo'] && q1.marca === old['--marca'] && antes === 0 && marcada && r.ls && r.ls.paleta === 'oldschool' && r.ls.v === 2 && r.p === 'oldschool' && r.fundo === old['--fundo'];
      if (!ok) falhas += 1;
      relatorio.push({ tela: 'migracao', paleta: 'oldschool', largura, tema: 'claro', ok, problemas: ok ? [] : [JSON.stringify({ q1, antes, marcada, r })] });
      process.stdout.write(`${ok ? 'ok   ' : 'FALHA'} migração da escolha antiga ${largura}${ok ? '' : ` :: ${JSON.stringify({ q1, antes, marcada, r })}`}\n`);
      await ctx.close();
    }
  }
} finally {
  await nav.close();
  await sim.fechar();
}
writeFileSync(join(SAIDA, 'relatorio.json'), JSON.stringify(relatorio, null, 2));
console.log(`\n${relatorio.length - falhas}/${relatorio.length} conferências sem problema; relatório em ${join(SAIDA, 'relatorio.json')}`);
process.exit(falhas ? 1 : 0);
