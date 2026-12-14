// Prints dos símbolos dos agentes (Leo) no Chromium real contra o servidor simulado:
//   1. folha de contato: opção (A) e opção (B) lado a lado, em 3 paletas × claro/escuro, num PNG só;
//   2. um print de cada tela onde o símbolo entrou (lista, cabeçalho + sub chats, Caixa, Equipe,
//      Modelos e reservas, Agentes e consumo).
// Em cada tela confere: símbolo presente com nome acessível, sem violação de CSP/Trusted Types, sem
// erro de console. Sai 1 se reprovar.
// Rodar (pela fila): node portal-testes/simbolos-prints.mjs [--saida DIR]

import { createRequire } from 'node:module';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { criarServidor } from './servidor-simulado/servidor.mjs';
import { rotear } from './n3b-dados.mjs';
import { MundoN4, PERFIS } from './n4t-mundo.mjs';

const args = process.argv.slice(2);
const arg = (n, p) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : p; };
const SAIDA = arg('--saida', '/tmp/simbolos-prints');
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
mundo.criarSessao({ ...base, agente: 'antigravity', modelo: 'gemini-3', pasta: '/srv/trabalho/site', titulo: 'Site novo', sessao: 's-simb-ag' });
mundo.criarSessao({ ...base, agente: 'opencode', pasta: '/srv/trabalho/api', titulo: 'API de pedidos', sessao: 's-simb-oc' });
mundo.criarSessao({ ...base, agente: 'gemini', modelo: 'gemini-3', pasta: '/srv/trabalho/dados', titulo: 'Planilha de vendas', sessao: 's-simb-gem' });
mundo.criarSessao({ ...base, agente: 'falso', pasta: '/home/ana/projetos/teste', titulo: 'Agente desconhecido', sessao: 's-simb-falso' });
mundo.publicar(mae, 'mensagem.pedaco', { de: 'agente', texto: 'Os símbolos estão ao lado do nome do agente.', mensagem: 'm1' });

const monitor = () => {
  window.__csp = [];
  document.addEventListener('securitypolicyviolation', (e) => window.__csp.push(`${e.violatedDirective} ${e.blockedURI}`));
};

const n4 = new MundoN4({ rpId: 'localhost' });
const alvo = await sim.escutar();
const nav = await pw.chromium.launch({ headless: true });
const relatorio = [];
let falhas = 0;

async function novoContexto(largura, tema) {
  const ctx = await nav.newContext({ viewport: { width: largura, height: 860 }, colorScheme: tema === 'escuro' ? 'dark' : 'light', deviceScaleFactor: 2, baseURL: alvo, locale: 'pt-BR' });
  await ctx.addInitScript(monitor);
  await ctx.addInitScript((t) => localStorage.setItem('portal.tema', t), tema);
  await rotear(ctx);
  // Agentes e consumo (N4): contas, logins e regras do mundo N4; o resto segue pro simulado.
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

const urlModulo = (page) => page.evaluate(() => {
  const principal = [...document.querySelectorAll('script[type="module"]')].map((x) => x.src).find((u) => /\/main\.js/.test(u));
  return principal.replace(/main\.js.*$/, 'lazy/simbolos-agentes.js');
});

// ---- 1. Folha de contato ----
const PALETAS_FOLHA = [['grade', 'Grade'], ['sepia', 'Sépia'], ['lavanda', 'Lavanda']];
const quadros = [];
{
  const { ctx, page, erros } = await novoContexto(1280, 'claro');
  const mod = await urlModulo(page);
  for (const [pal, nomePal] of PALETAS_FOLHA) {
    for (const tema of ['claro', 'escuro']) {
      const png = await page.evaluate(async ([u, p, t, rot]) => {
        const M = await import(u);
        const raiz = document.documentElement;
        raiz.dataset.tema = t;
        if (p === 'grade') delete raiz.dataset.paleta;
        else {
          raiz.dataset.paleta = p;
          if (!document.getElementById(`folha-pal-${p}`)) {
            const k = document.createElement('link');
            k.id = `folha-pal-${p}`;
            k.rel = 'stylesheet';
            k.href = u.replace(/js\/lazy\/simbolos-agentes\.js$/, `css/lazy/paleta-${p}.css`);
            document.head.append(k);
            await new Promise((r) => { k.onload = r; k.onerror = r; });
          }
        }
        document.getElementById('folha-simbolos')?.remove();
        const f = document.createElement('section');
        f.id = 'folha-simbolos';
        f.className = 'cartao';
        Object.assign(f.style, { position: 'fixed', top: '0', left: '0', bottom: '0', width: '720px', boxSizing: 'border-box', zIndex: '99999', background: 'var(--fundo)', color: 'var(--texto)', padding: '18px 22px', fontSize: '14px', overflow: 'hidden' });
        const tit = document.createElement('h2');
        tit.textContent = `${rot} · ${t}`;
        Object.assign(tit.style, { margin: '0 0 10px', fontSize: '16px' });
        f.append(tit);
        const tab = document.createElement('table');
        Object.assign(tab.style, { borderCollapse: 'collapse', width: '100%' });
        const cab = document.createElement('tr');
        for (const c of ['Agente', '(A) próprio', '(B) oficial', 'No texto']) {
          const th = document.createElement('th');
          th.textContent = c;
          Object.assign(th.style, { textAlign: 'left', padding: '4px 8px', color: 'var(--apagado)', fontWeight: '600', fontSize: '13px' });
          cab.append(th);
        }
        tab.append(cab);
        for (const id of [...Object.keys(M.NOMES), 'desconhecido']) {
          const tr = document.createElement('tr');
          const td = (...n) => { const x = document.createElement('td'); x.append(...n); Object.assign(x.style, { padding: '5px 8px', borderTop: '1px solid var(--linha)' }); tr.append(x); return x; };
          td(M.nomeDoAgente(id === 'desconhecido' ? 'agente-x' : id));
          td(M.simboloAgente(id, { tamanho: 20, estilo: 'proprio' }));
          const b = M.simboloAgente(id, { tamanho: 20, estilo: 'oficial' });
          const nota = document.createElement('span');
          nota.textContent = b.getAttribute('data-sim-fonte') === 'oficial' ? ' oficial' : ' sem licença → (A)';
          Object.assign(nota.style, { fontSize: '13px', color: 'var(--apagado)', marginLeft: '6px' });
          td(b, nota);
          const sel = document.createElement('span');
          sel.className = 'selo';
          sel.textContent = id === 'desconhecido' ? 'agente-x' : id;
          td(M.comSimbolo(id === 'desconhecido' ? 'agente-x' : id, sel));
          tab.append(tr);
        }
        f.append(tab);
        document.body.append(f);
        await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
        const b = f.getBoundingClientRect();
        return { w: Math.ceil(b.width), h: Math.ceil(tab.getBoundingClientRect().bottom + 18) };
      }, [mod, pal, tema, nomePal]);
      const buf = await page.screenshot({ clip: { x: 0, y: 0, width: 720, height: png.h } });
      quadros.push({ rot: `${nomePal} · ${tema}`, b64: buf.toString('base64') });
    }
  }
  const csp = await page.evaluate(() => window.__csp || []);
  if (csp.length || erros.length) { falhas += 1; console.log(`FALHA folha :: ${[...csp, ...erros].join(' | ')}`); }
  // monta as seis numa página sem CSP (só imagens) e tira o PNG final
  const folha = await ctx.newPage();
  await folha.setViewportSize({ width: 1600, height: 1200 });
  await folha.setContent(`<!doctype html><meta charset="utf-8"><body style="margin:0;background:#888;font:14px system-ui">`
    + `<div style="padding:12px 16px;color:#fff;font-size:16px">Símbolos dos agentes · opção (A) próprio e (B) oficial lado a lado · Grade, Sépia e Lavanda, claro e escuro</div>`
    + `<div style="display:grid;grid-template-columns:repeat(2,720px);gap:12px;padding:0 16px 16px">`
    + quadros.map((q) => `<img style="width:720px;display:block" src="data:image/png;base64,${q.b64}">`).join('')
    + '</div>');
  await folha.waitForTimeout(300);
  const arq = join(SAIDA, 'folha-de-contato.png');
  await folha.locator('body').screenshot({ path: arq });
  relatorio.push({ tela: 'folha-de-contato', ok: true, print: arq });
  console.log(`ok    folha-de-contato ${arq}`);
  await ctx.close();
}

// ---- 2. Telas ----
const TELAS = [
  ['lista-e-cabecalho', '/sessoes/s-simb-mae', '#casca .cartao-sessao .sim-ag, .conv-sub > .sim-ag'],
  ['subchats', '/sessoes/s-simb-mae', '.ma-chip > .sim-ag', async (p) => {
    const bt = p.locator('[data-acao="equipe-expandir"], .ma-pilha-mais, .ma-equipe-cab button').first();
    if (await bt.count()) await bt.click().catch(() => {});
  }],
  ['caixa', '/caixa', 'select[name="agente"]', async (p) => {
    const t = p.locator('textarea').first();
    await t.click();
    await p.waitForTimeout(600);
  }],
  ['equipe-funcionarios', '/equipe/funcionarios', '.func-pe .sim-ag'],
  ['equipe-modelos-reservas', '/equipe/modelos', '.mod-nome .sim-ag'],
  ['config-agentes', '/config/agentes', '.n4t-tabela .sim-ag, table .sim-ag, .sim-ag'],
];

for (const tema of ['claro', 'escuro']) {
  const { ctx, page, erros } = await novoContexto(1280, tema);
  for (const [nome, url, seletor, acao] of TELAS) {
    erros.length = 0;
    await page.goto(url);
    await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
    await page.waitForTimeout(800);
    if (acao) { try { await acao(page); } catch (e) { erros.push(`ação: ${e.message.split('\n')[0]}`); } }
    const problemas = [];
    try { await page.locator(seletor).first().waitFor({ timeout: 8000 }); } catch { /* conta abaixo */ }
    await page.waitForTimeout(400);
    const m = await page.evaluate((sel) => {
      const svgs = [...document.querySelectorAll('svg.sim-ag')].filter((s) => s.getBoundingClientRect().width > 0);
      return {
        csp: window.__csp || [],
        total: svgs.length,
        noAlvo: document.querySelectorAll(sel).length,
        semNome: svgs.filter((s) => !s.getAttribute('aria-label')).length,
        tamanhos: [...new Set(svgs.map((s) => Math.round(s.getBoundingClientRect().width)))],
        ids: [...new Set(svgs.map((s) => s.getAttribute('data-sim-agente')))],
      };
    }, seletor);
    if (nome === 'caixa') {
      // o seletor da Caixa: símbolo antes do <select name=agente>
      const temSel = await page.evaluate(() => { const s = document.querySelector('select[name="agente"]'); return !!(s && s.previousElementSibling && s.previousElementSibling.matches('svg.sim-ag')); });
      if (!temSel) problemas.push('Caixa: sem símbolo antes do seletor de agente');
    } else if (!m.noAlvo) problemas.push(`sem símbolo em ${seletor}`);
    if (m.semNome) problemas.push(`${m.semNome} símbolo(s) sem nome acessível`);
    if (m.tamanhos.some((t) => t < 16 || t > 20)) problemas.push(`tamanho fora de 16–20: ${m.tamanhos.join(',')}`);
    if (m.csp.length) problemas.push(`CSP: ${m.csp.join('; ')}`);
    if (erros.length) problemas.push(`console: ${erros.join('; ')}`);
    const arq = join(SAIDA, `${nome}-${tema}.png`);
    await page.screenshot({ path: arq });
    const ok = !problemas.length;
    if (!ok) falhas += 1;
    relatorio.push({ tela: nome, tema, ok, problemas, ids: m.ids, total: m.total, print: arq });
    process.stdout.write(`${ok ? 'ok   ' : 'FALHA'} ${nome} ${tema} símbolos=${m.total} ids=${m.ids.join(',')}${ok ? '' : ` :: ${problemas.join(' | ')}`}\n`);
  }
  await ctx.close();
}

await nav.close();
await sim.fechar?.();
writeFileSync(join(SAIDA, 'relatorio.json'), JSON.stringify(relatorio, null, 2));
console.log(`${falhas ? 'REPROVADO' : 'APROVADO'}: ${relatorio.length - falhas}/${relatorio.length} · ${SAIDA}`);
process.exit(falhas ? 1 : 0);
