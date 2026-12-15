// Espaço entre o símbolo do agente e o nome (Leo), medido no Chromium real contra o servidor
// simulado, em toda tela onde o símbolo aparece ao lado de um texto.
//
// Medida: da borda direita da TINTA do glifo (caixa dos <path>/<circle> do svg na tela, com meio
// traço nos glifos de traço) até o começo da caixa do primeiro caractere do texto (num <select>,
// borda + padding esquerdo). Mede depois do CSS lazy carregar (espera a folha #css-lazy-simbolos).
// Alvo: 2 a 3 px em toda tela, claro e escuro. Sai 1 se alguma medida sair da faixa ou a tela não
// tiver símbolo.
//
// Rodar (pela fila): node portal-testes/simbolos-espaco-playwright.mjs [--saida DIR] [--sem-faixa]
//   --sem-faixa: só mede e tira os prints (para a medida "antes"), sem reprovar.

import { createRequire } from 'node:module';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { criarServidor } from './servidor-simulado/servidor.mjs';
import { rotear } from './n3b-dados.mjs';
import { MundoN4, PERFIS } from './n4t-mundo.mjs';

const args = process.argv.slice(2);
const arg = (n, p) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : p; };
const SAIDA = arg('--saida', '/tmp/simbolos-espaco');
const SEM_FAIXA = args.includes('--sem-faixa');
export const FAIXA = [2, 3];
mkdirSync(SAIDA, { recursive: true });

const req = createRequire(import.meta.url);
let pw;
for (const n of [process.env.PLAYWRIGHT_MODULE, 'playwright', 'playwright-core'].filter(Boolean)) {
  try { pw = req(n); if (pw.chromium) break; } catch { /* próximo */ }
}
if (!pw) { console.error('Playwright não encontrado'); process.exit(2); }

const sim = criarServidor();
const mundo = sim.mundo;
const base = { no: 'no-estacao', dono: 'ana', perfil: 'pessoal', modo: { classe: 'pergunta_sempre' }, area: 'trabalho' };
const mae = mundo.criarSessao({ ...base, agente: 'claude', modelo: 'opus', pasta: '/home/ana/projetos/portal', titulo: 'Símbolos dos agentes', sessao: 's-simb-mae' });
mundo.criarSessao({ ...base, agente: 'codex', modelo: 'gpt-5', pasta: '/home/ana/projetos/portal', titulo: 'Revisão do módulo', sessao: 's-simb-codex', sessao_mae: mae.sessao });
mundo.criarSessao({ ...base, agente: 'grok', modelo: 'grok-4', pasta: '/home/ana/projetos/portal', titulo: 'Pesquisa de licenças', sessao: 's-simb-grok', sessao_mae: mae.sessao });
mundo.criarSessao({ ...base, agente: 'opencode', pasta: '/home/ana/projetos/portal', titulo: 'Rotas da API', sessao: 's-simb-oc-filha', sessao_mae: mae.sessao });
mundo.criarSessao({ ...base, agente: 'antigravity', modelo: 'gemini-3', pasta: '/srv/trabalho/site', titulo: 'Site novo', sessao: 's-simb-ag' });
mundo.criarSessao({ ...base, agente: 'opencode', pasta: '/srv/trabalho/api', titulo: 'API de pedidos', sessao: 's-simb-oc' });
mundo.criarSessao({ ...base, agente: 'gemini', modelo: 'gemini-3', pasta: '/srv/trabalho/dados', titulo: 'Planilha de vendas', sessao: 's-simb-gem' });
const parada = mundo.criarSessao({ ...base, agente: 'grok', modelo: 'grok-4', pasta: '/srv/trabalho/parada', titulo: 'Conversa que parou', sessao: 's-simb-parada' });
const parada2 = mundo.criarSessao({ ...base, agente: 'opencode', pasta: '/srv/trabalho/parada2', titulo: 'Outra que parou', sessao: 's-simb-parada2' });
mundo.publicar(mae, 'mensagem.pedaco', { de: 'agente', texto: 'Os símbolos estão ao lado do nome do agente.', mensagem: 'm1' });
mundo.mudarEstado(parada, 'erro');
mundo.mudarEstado(parada2, 'erro');

const monitor = () => {
  window.__csp = [];
  document.addEventListener('securitypolicyviolation', (e) => window.__csp.push(`${e.violatedDirective} ${e.blockedURI}`));
};

const n4 = new MundoN4({ rpId: 'localhost' });
const alvo = await sim.escutar();
const nav = await pw.chromium.launch({ headless: true });

async function novoContexto(largura, tema) {
  const ctx = await nav.newContext({ viewport: { width: largura, height: 860 }, colorScheme: tema === 'escuro' ? 'dark' : 'light', deviceScaleFactor: 2, baseURL: alvo, locale: 'pt-BR' });
  await ctx.addInitScript(monitor);
  await ctx.addInitScript((t) => localStorage.setItem('portal.tema', t), tema);
  await rotear(ctx);
  await ctx.route('**/api/v1/config/agentes**', async (route) => {
    const r = route.request();
    const u = new URL(r.url());
    if (u.pathname === '/api/v1/config/agentes/consumo') return route.fallback();
    let corpo = {};
    try { corpo = r.postDataJSON() || {}; } catch { corpo = {}; }
    const resp = n4.responderN4({ metodo: r.method(), caminho: u.pathname, busca: u.search.slice(1), corpo });
    if (!resp) return route.fallback();
    return route.fulfill({ status: resp.status, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(resp.json) });
  });
  await ctx.route('**/api/v1/sessao-web/atual', async (route) => {
    const r = await route.fetch();
    let j = null;
    try { j = await r.json(); } catch { /* não é JSON */ }
    if (j && j.autenticado) Object.assign(j, PERFIS.admin);
    return route.fulfill({ response: r, json: j || undefined });
  });
  const page = await ctx.newPage();
  const erros = [];
  page.on('pageerror', (e) => erros.push(e.message));
  page.on('console', (m) => { if (m.type() === 'error' && !/status of (401|403|404)/.test(m.text())) erros.push(m.text()); });
  await page.goto('/');
  const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
  await form.waitFor({ timeout: 15000 });
  await form.locator('input[name="pessoa"]').fill(sim.credenciais.pessoa);
  await form.locator('input[name="senha"]').fill(sim.credenciais.senha);
  await form.locator('button[type="submit"]').click();
  await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
  return { ctx, page, erros };
}

/** Roda na página: mede cada símbolo visível dentro de `escopo` (seletor CSS; vazio = documento). */
function medirNaPagina(escopo) {
  const folha = document.getElementById('css-lazy-simbolos');
  const cssCarregado = !!(folha && folha.sheet);
  const raizes = escopo ? [...document.querySelectorAll(escopo)] : [document];
  const svgs = [...new Set(raizes.flatMap((r) => [...r.querySelectorAll('svg.sim-ag')]))]
    .filter((s) => { const b = s.getBoundingClientRect(); return b.width > 0 && b.height > 0 && getComputedStyle(s).visibility !== 'hidden'; });
  const out = [];
  for (const svg of svgs) {
    const caixa = svg.getBoundingClientRect();
    const escala = caixa.width / (svg.viewBox.baseVal && svg.viewBox.baseVal.width ? svg.viewBox.baseVal.width : 24);
    let dir = -Infinity;
    for (const n of svg.querySelectorAll('path, circle')) {
      const b = n.getBoundingClientRect();
      const cs = getComputedStyle(n);
      const traco = cs.stroke && cs.stroke !== 'none' ? (parseFloat(n.getAttribute('stroke-width') || '0') * escala) / 2 : 0;
      dir = Math.max(dir, b.right + traco);
    }
    const dec = svg.getAttribute('data-sim-de') === '1';
    let texto = dec ? svg.nextElementSibling : svg.nextSibling;
    let x = null;
    let rotulo = '';
    if (texto && texto.nodeType === 1 && texto.tagName === 'SELECT') {
      const cs = getComputedStyle(texto);
      // Campo com fundo ou borda: até a borda do campo; sem isso, até o texto (borda + padding).
      const caixaVisivel = parseFloat(cs.borderLeftWidth) > 0 || !/rgba\(0, 0, 0, 0\)|transparent/.test(cs.backgroundColor);
      x = texto.getBoundingClientRect().left + (caixaVisivel ? 0 : parseFloat(cs.borderLeftWidth) + parseFloat(cs.paddingLeft));
      rotulo = texto.selectedOptions[0] ? texto.selectedOptions[0].textContent : '';
    } else if (texto) {
      // Texto dentro de uma pílula (fundo ou borda, como .selo): a distância que se vê é até a pílula.
      const w = document.createTreeWalker(texto.nodeType === 3 ? texto.parentNode : texto, NodeFilter.SHOW_TEXT);
      let tn = texto.nodeType === 3 ? texto : null;
      if (!tn) { while (w.nextNode()) { if (/\S/.test(w.currentNode.data)) { tn = w.currentNode; break; } } }
      if (tn) {
        const i = tn.data.search(/\S/);
        const r = document.createRange();
        r.setStart(tn, i);
        r.setEnd(tn, i + 1);
        const rs = r.getClientRects()[0] || r.getBoundingClientRect();
        x = rs.left;
        for (let e = tn.parentElement; e && e !== svg.parentElement; e = e.parentElement) {
          const cs = getComputedStyle(e);
          const fundo = cs.backgroundColor && !/rgba\(0, 0, 0, 0\)|transparent/.test(cs.backgroundColor);
          if (fundo || parseFloat(cs.borderLeftWidth) > 0) x = Math.min(x, e.getBoundingClientRect().left);
        }
        rotulo = tn.data.trim().slice(0, 30);
      }
    }
    const pai = svg.parentElement;
    const csPai = getComputedStyle(pai);
    const flexOuGrade = /flex|grid/.test(csPai.display);
    // O texto tem que estar na mesma linha do símbolo (senão a distância lateral não diz nada).
    const tb = texto && texto.nodeType === 1 ? texto.getBoundingClientRect() : null;
    const mesmaLinha = !tb || (tb.top < caixa.bottom && tb.bottom > caixa.top);
    out.push({
      mesmaLinha,
      agente: svg.getAttribute('data-sim-agente'),
      fonte: svg.getAttribute('data-sim-fonte'),
      decoracao: dec,
      pai: `${pai.tagName.toLowerCase()}.${[...pai.classList].join('.')}`,
      vaoPai: flexOuGrade ? csPai.columnGap : '—',
      margem: getComputedStyle(svg).marginInlineEnd,
      largura: Math.round(caixa.width * 10) / 10,
      rotulo,
      tinta: x == null ? null : Math.round((x - dir) * 100) / 100,
      caixa: x == null ? null : Math.round((x - caixa.right) * 100) / 100,
      folga: Math.round((caixa.right - dir) * 100) / 100,
    });
  }
  return { cssCarregado, csp: window.__csp || [], medidas: out };
}

async function esperarCss(page) {
  await page.waitForFunction(() => { const f = document.getElementById('css-lazy-simbolos'); return !!(f && f.sheet); }, null, { timeout: 10000 }).catch(() => {});
}

// [nome, url, escopo das medidas, ação antes de medir]
const TELAS = [
  ['lista-de-conversas', '/sessoes/s-simb-mae', '#casca .cartao-sessao'],
  ['cabecalho-da-conversa', '/sessoes/s-simb-mae', '.conv-sub'],
  ['chips-multiagente', '/sessoes/s-simb-mae', '.ma-chip', async (p) => {
    const bt = p.locator('[data-acao="equipe-expandir"], .ma-pilha-mais, .ma-equipe-cab button').first();
    if (await bt.count()) await bt.click().catch(() => {});
  }],
  ['caixa-seletor-de-agente', '/caixa', '.compor-grupo', async (p) => {
    const t = p.locator('textarea').first();
    await t.click();
    await p.waitForTimeout(600);
    // No modo roteador o seletor de agente fica oculto; escolher "__direto__" abre o seletor direto.
    const info = await p.evaluate(() => {
      const func = document.querySelector('select[name="funcionario"]');
      if (func && [...func.options].some((x) => x.value === '__direto__')) {
        func.value = '__direto__';
        func.dispatchEvent(new Event('change', { bubbles: true }));
      }
      const ss = [...document.querySelectorAll('select.compor-sel[name="agente"]')];
      const s = ss.find((x) => x.getBoundingClientRect().width > 0) || ss[0];
      if (!s) return 'sem select';
      const o = [...s.options].find((x) => x.value && !x.disabled);
      if (!o) return `sem opção: ${[...s.options].map((x) => `${x.value}|${x.textContent}`).join(', ')}`;
      s.value = o.value;
      s.dispatchEvent(new Event('change', { bubbles: true }));
      return '';
    });
    if (info) throw new Error(info);
    await p.waitForTimeout(300);
  }],
  ['nova-sessao-seletor', '/conversas', 'dialog[open]', async (p) => {
    await p.locator('[data-acao="nova-sessao"]').first().click();
    await p.locator('dialog[open] select[name="agente"]').waitFor({ timeout: 8000 });
    await p.waitForTimeout(500);
  }],
  ['por-ti-cartao-parado', '/por-ti', '.porti-parada', async (p) => {
    const aba = p.locator('[role="tab"]:has-text("Paradas"), button:has-text("Paradas")').first();
    if (await aba.count()) await aba.click().catch(() => {});
    await p.waitForTimeout(500);
  }],
  ['equipe-funcionarios', '/equipe/funcionarios', ''],
  ['equipe-modelos-reservas', '/equipe/modelos', ''],
  ['config-agentes', '/config/agentes', ''],
];

const relatorio = [];
let falhas = 0;
for (const tema of ['claro', 'escuro']) {
  const { ctx, page, erros } = await novoContexto(1280, tema);
  for (const [nome, url, escopo, acao] of TELAS) {
    erros.length = 0;
    await page.goto(url);
    await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
    await page.waitForTimeout(800);
    const problemas = [];
    if (acao) { try { await acao(page); } catch (e) { problemas.push(`ação: ${e.message.split('\n')[0]}`); } }
    await page.locator(`${escopo ? `:is(${escopo}) ` : ''}svg.sim-ag`).first().waitFor({ timeout: 8000 }).catch(() => {});
    await esperarCss(page);
    await page.waitForTimeout(300);
    const m = await page.evaluate(medirNaPagina, escopo);
    if (!m.cssCarregado) problemas.push('CSS lazy dos símbolos não carregou');
    if (!m.medidas.length) problemas.push('sem símbolo visível');
    const fora = m.medidas.filter((x) => x.tinta == null || x.tinta < FAIXA[0] - 0.05 || x.tinta > FAIXA[1] + 0.05);
    if (fora.length && !SEM_FAIXA) problemas.push(`${fora.length} fora de ${FAIXA.join('–')} px: ${[...new Set(fora.map((x) => `${x.agente}@${x.pai}=${x.tinta}`))].slice(0, 6).join(', ')}`);
    const foraDaLinha = m.medidas.filter((x) => !x.mesmaLinha);
    if (foraDaLinha.length && !SEM_FAIXA) problemas.push(`${foraDaLinha.length} símbolo(s) numa linha e o nome noutra`);
    if (m.csp.length) problemas.push(`CSP: ${m.csp.join('; ')}`);
    if (erros.length) problemas.push(`console: ${erros.join('; ')}`);
    const arq = join(SAIDA, `${nome}-${tema}.png`);
    await page.screenshot({ path: arq });
    const tintas = m.medidas.map((x) => x.tinta).filter((x) => x != null);
    const faixa = tintas.length ? [Math.min(...tintas), Math.max(...tintas)] : [null, null];
    const ok = !problemas.length;
    if (!ok) falhas += 1;
    relatorio.push({ tela: nome, tema, ok, problemas, faixa, medidas: m.medidas, print: arq });
    process.stdout.write(`${ok ? 'ok   ' : 'FALHA'} ${nome.padEnd(26)} ${tema.padEnd(6)} n=${String(m.medidas.length).padStart(2)} tinta→texto ${faixa[0]}–${faixa[1]} px${ok ? '' : ` :: ${problemas.join(' | ')}`}\n`);
    if (acao && nome === 'nova-sessao-seletor') await page.keyboard.press('Escape').catch(() => {});
  }
  await ctx.close();
}

await nav.close();
await sim.fechar?.();
writeFileSync(join(SAIDA, 'relatorio.json'), JSON.stringify(relatorio, null, 2));
console.log(`${falhas ? 'REPROVADO' : 'APROVADO'}: ${relatorio.length - falhas}/${relatorio.length} · ${SAIDA}`);
process.exit(falhas ? 1 : 0);
