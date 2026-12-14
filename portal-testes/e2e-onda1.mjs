#!/usr/bin/env node
// Ponta a ponta da casca da Onda 1 no Chromium real, contra a pilha
// local de verdade (`servico` + `motor` + agente falso, `scripts/pilha-local.sh`),
// com TLS 1.3 na interface de consumo. Cobre o que o `e2e-n1.mjs` (N1) e o
// `tw-n1b.mjs` (N1b) não tocam: barra lateral, áreas reais
// (criar, trocar pela tela, sessão confirma), vistas da orquestração dedicada
// lendo `/api/orq/*`, abas com divisão do palco, celular e as políticas
// (CSP, Trusted Types, console, rede).
//
// Uso (mesma interface do e2e-n1.mjs):
//   scripts/pilha-local.sh --tls > pilha.json &
//   node portal-testes/e2e-onda1.mjs --pilha pilha.json --saida /tmp/e2e-onda1
// Contra o simulador (sobe sozinho, com credenciais aleatórias; correções C-F8):
//   node portal-testes/e2e-onda1.mjs --sim --saida /tmp/e2e-onda1-sim
// `--larguras 360,390,430,768,1280,1440` troca a matriz do passo 14.
//
// Grava <saida>/relatorio.json e sai com código 1 se algum passo falhar.

import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import https from 'node:https';
import http from 'node:http';
import { createRequire } from 'node:module';
import { configurar, spkiDoAlvo } from './e2e-n1.mjs';
import { criarServidor } from './servidor-simulado/servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const LARGURAS = (argDe('--larguras') || '360,390,430,768,1280,1440').split(',').map((x) => Number(x.trim())).filter((x) => x >= 320);

/** --sim: sobe o simulador no processo, com as senhas aleatórias de ana (admin) e bia (usuária). */
async function configurarSim() {
  const sim = criarServidor();
  const alvo = await sim.escutar(0, '127.0.0.1');
  const r = await fetch(`${alvo}/_sim/credenciais`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ pessoa: 'bia' }) });
  const bia = await r.json();
  const saida = argDe('--saida');
  if (!saida) throw new Error('falta --saida');
  return {
    sim, alvo, https: false, saida,
    pessoaAdm: 'ana', senhaAdm: sim.credenciais.senha, pessoaComum: 'bia', senhaComum: bia.senha,
    so: (argDe('--so') || '').split(',').map((x) => x.trim()).filter(Boolean),
  };
}

const esperar = (ms) => new Promise((r) => setTimeout(r, ms));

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

// Cada violação de CSP ou Trusted Types vai na hora para o Node (sobrevive a recarga).
function monitor() {
  document.addEventListener('securitypolicyviolation', (e) => {
    try {
      window.__cspNode({ diretiva: e.violatedDirective, bloqueado: e.blockedURI, amostra: e.sample });
    } catch { /* sem a ponte, o passo 7 acusa pela falta de registro */ }
  }, true);
}

/** Pedido por Node com o certificado conferido contra a autoridade da pilha; devolve também o protocolo TLS. */
function pedir(cfg, metodo, caminho, { cab = {}, corpo } = {}) {
  return new Promise((ok, falha) => {
    const u = new URL(cfg.alvo + caminho);
    const mod = u.protocol === 'https:' ? https : http;
    const dados = corpo === undefined ? null : Buffer.from(JSON.stringify(corpo));
    const h = { ...cab };
    if (dados) {
      h['Content-Type'] = 'application/json';
      h['Content-Length'] = dados.length;
    }
    const r = mod.request(u, { method: metodo, headers: h, ca: cfg.caPem, agent: false }, (res) => {
      const proto = res.socket && typeof res.socket.getProtocol === 'function' ? res.socket.getProtocol() : null;
      const partes = [];
      res.on('data', (c) => partes.push(c));
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(Buffer.concat(partes).toString('utf8')); } catch { /* não é JSON */ }
        ok({ status: res.statusCode, cab: res.headers, json, proto });
      });
    });
    r.on('error', falha);
    if (dados) r.write(dados);
    r.end();
  });
}

class Relatorio {
  constructor(cfg) { this.cfg = cfg; this.passos = []; }
  async passo(id, nome, fn) {
    if (this.cfg.so.length && !this.cfg.so.includes(String(id))) return;
    const t = Date.now();
    const det = { verificacoes: [] };
    const v = {
      ok: (c, msg) => { det.verificacoes.push({ ok: !!c, msg }); if (!c) throw new Error(msg); },
      nota: (k, x) => { det[k] = x; },
    };
    let erro = null;
    try { await fn(v, det); } catch (e) { erro = String(e && e.stack ? e.stack.split('\n').slice(0, 3).join(' | ') : e); }
    const r = { passo: id, nome, ok: !erro, tempo_ms: Date.now() - t, detalhe: det, erro };
    this.passos.push(r);
    console.log(`${r.ok ? 'PASS' : 'FAIL'} ${id}. ${nome} (${r.tempo_ms} ms)${erro ? ` — ${erro}` : ''}`);
  }
  gravar() {
    mkdirSync(this.cfg.saida, { recursive: true });
    const ok = this.passos.every((p) => p.ok);
    writeFileSync(join(this.cfg.saida, 'relatorio.json'), JSON.stringify({ ok, alvo: this.cfg.alvo, passos: this.passos }, null, 2));
    console.log(`\nresumo: ${this.passos.filter((p) => p.ok).length}/${this.passos.length} passos ok → ${join(this.cfg.saida, 'relatorio.json')}`);
    return ok;
  }
}

const VISTAS_ORQ = [
  ['aba-caixa', 'vista-caixa'],
  ['aba-porti', 'vista-porti'],
  ['aba-subir', 'vista-subir'],
  ['aba-equipe', 'vista-equipe'],
  ['aba-agenda', 'vista-agenda'],
  ['aba-conhecimento', 'vista-conhecimento'],
  ['aba-conversas', 'vista-conversas'],
];

async function principal() {
  const cfg = argv.includes('--sim') ? await configurarSim() : configurar();
  const rel = new Relatorio(cfg);
  const pw = await carregarPlaywright();
  const lanc = { headless: true };
  if (process.env.PLAYWRIGHT_CHROME_PATH) lanc.executablePath = process.env.PLAYWRIGHT_CHROME_PATH;
  if (cfg.https) lanc.args = [`--ignore-certificate-errors-spki-list=${await spkiDoAlvo(cfg)}`];
  const nav = await pw.chromium.launch(lanc);
  const obsTodos = [];
  // Declarados: a primeira carga sem cookie pede a sessão e recebe 401.
  const ACEITOS = [{ status: 401, re: /^\/api\/v1\/sessao-web\/(atual|entrar)$/ }];

  async function contexto({ largura = 1440, altura = 900, tema = 'claro' } = {}) {
    const movel = largura <= 430;
    const ctx = await nav.newContext({
      viewport: { width: largura, height: altura }, colorScheme: tema === 'escuro' ? 'dark' : 'light',
      isMobile: movel, hasTouch: movel, deviceScaleFactor: movel ? 2 : 1, baseURL: cfg.alvo, locale: 'pt-BR',
    });
    const obs = { rot: `${largura}px/${tema}`, console: [], rede: [], externas: [], orq: [], csp: [] };
    await ctx.exposeBinding('__cspNode', (_origem, d) => { obs.csp.push(d); });
    await ctx.addInitScript(monitor);
    const page = await ctx.newPage();
    obsTodos.push({ obs, page });
    page.on('console', (m) => { if (m.type() === 'error' && !/status of 401/.test(m.text())) obs.console.push(m.text()); });
    page.on('pageerror', (e) => obs.console.push(`pageerror: ${e.message}`));
    page.on('request', (r) => {
      const u = r.url();
      if (!u.startsWith(cfg.alvo) && !/^(data|blob|about):/.test(u)) obs.externas.push(u);
    });
    page.on('response', (r) => {
      const u = r.url().replace(cfg.alvo, '');
      if (u.startsWith('/api/orq/')) obs.orq.push(`${r.status()} ${r.request().method()} ${u.split('?')[0]}`);
      if (r.status() >= 400 && !ACEITOS.some((a) => a.status === r.status() && a.re.test(u.split('?')[0]))) {
        obs.rede.push(`${r.status()} ${r.request().method()} ${u}`);
      }
    });
    return { ctx, page, obs };
  }

  async function entrar(page, pessoa, senha) {
    await page.goto('/');
    const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
    await form.waitFor({ timeout: 15000 });
    await form.locator('input[name="pessoa"]').fill(pessoa);
    await form.locator('input[name="senha"]').fill(senha);
    await form.locator('button[type="submit"]').click();
    await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
  }

  const visivel = (page, sel) => page.locator(sel).first().evaluate((el) => {
    if (el.checkVisibility && !el.checkVisibility({ checkVisibilityCSS: true })) return false;
    const b = el.getBoundingClientRect();
    return b.width > 0 && b.height > 0;
  }).catch(() => false);
  const sessao = (page) => page.evaluate(async () => (await fetch('/api/v1/sessao-web/atual', { credentials: 'same-origin' })).json());

  const { ctx, page, obs } = await contexto({ largura: 1440, altura: 900 });
  try {
    await rel.passo(1, 'entrar pelo formulário: casca com barra lateral, seletor de áreas e capacidades declaradas', async (v) => {
      await entrar(page, cfg.pessoaAdm, cfg.senhaAdm);
      v.ok(await visivel(page, '#rail'), 'barra lateral (#rail) visível em 1440 px');
      v.ok(await visivel(page, '#bt-area'), 'seletor de áreas visível');
      const s = await sessao(page);
      v.nota('sessao', { area_ativa: s.area_ativa, areas: (s.areas || []).map((a) => a.id), capacidades: s.capacidades });
      v.ok(s.escopo_acesso === 'completo', `escopo_acesso completo (${s.escopo_acesso})`);
      v.ok(Array.isArray(s.areas) && s.areas.length >= 1, 'sessão lista as áreas');
      // capacidades e CSP das rotas são do servidor real (o simulador não as imita): só com --pilha
      if (!cfg.sim) v.ok(s.capacidades && s.capacidades.orquestracao === true && s.capacidades.apps === false, 'capacidades da Onda 1');
      const nome = (await page.locator('#area-nome').innerText()).trim();
      v.ok(nome.length > 0, `nome da área ativa na barra (${nome})`);
    });

    await rel.passo(2, 'áreas reais: criar a segunda área (admin), trocar pela tela, a sessão confirma e volta', async (v) => {
      const criada = await page.evaluate(async () => {
        const r = await fetch('/api/v1/areas', {
          method: 'POST', credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json', 'Idempotency-Key': `e2e-onda1-${Date.now()}` },
          body: JSON.stringify({ id: 'e2e-onda1', nome: 'E2E Onda 1', cor: 'verde' }),
        });
        return { status: r.status, json: await r.json().catch(() => null) };
      });
      v.ok(criada.status === 201 || criada.status === 409, `POST /api/v1/areas → ${criada.status}`);
      await page.reload();
      await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
      await page.locator('#bt-area').click();
      const item = page.locator('#menu-area [data-area-id="e2e-onda1"]');
      await item.waitFor({ timeout: 8000 });
      await item.click();
      let s = null;
      for (let i = 0; i < 50; i++) {
        s = await sessao(page);
        if (s.area_ativa === 'e2e-onda1') break;
        await esperar(100);
      }
      v.ok(s && s.area_ativa === 'e2e-onda1', `sessão com a área nova ativa (${s && s.area_ativa})`);
      await page.waitForFunction(() => /E2E Onda 1/.test(document.getElementById('area-nome')?.textContent || ''), null, { timeout: 8000 });
      await page.locator('#bt-area').click();
      await page.locator('#menu-area [data-area-id="trabalho"]').click();
      for (let i = 0; i < 50; i++) {
        s = await sessao(page);
        if (s.area_ativa === 'trabalho') break;
        await esperar(100);
      }
      v.ok(s.area_ativa === 'trabalho', 'voltou para trabalho');
    });

    await rel.passo(3, 'orquestração dedicada: cada vista da barra lateral abre e lê /api/orq/* sem erro', async (v) => {
      const vistos = [];
      for (const [aba, vista] of VISTAS_ORQ) {
        await page.locator(`#${aba}`).click();
        await page.waitForFunction((id) => {
          const el = document.getElementById(id);
          if (!el) return false;
          const b = el.getBoundingClientRect();
          return b.width > 0 && b.height > 0;
        }, vista, { timeout: 10000 });
        await esperar(400);
        vistos.push(vista);
      }
      v.nota('vistas', vistos);
      const orq = [...new Set(obs.orq)];
      v.nota('orq', orq);
      v.ok(orq.length > 0, 'a tela chamou /api/orq/*');
      v.ok(orq.every((x) => /^2\d\d /.test(x)), `toda resposta /api/orq/* 2xx: ${orq.filter((x) => !/^2\d\d /.test(x)).join(' | ')}`);
    });

    await rel.passo(4, 'abas e divisão: vistas viram abas no palco e o palco divide lado a lado (≥ 1280 px)', async (v) => {
      const abas = await page.locator('#palco-abas [role="tab"]').count();
      v.nota('abas', abas);
      v.ok(abas >= 2, `abas abertas no palco (${abas})`);
      await page.locator('[aria-label="Dividir painel"]').first().click();
      await page.locator('.split-no[data-dir="h"]').first().waitFor({ timeout: 8000 });
      const split = await page.locator('.split-no[data-dir="h"]').first().getAttribute('data-split');
      v.nota('data_split', split);
      v.ok(/^(20|25|30|35|40|45|50|55|60|65|70|75|80)$/.test(split || ''), `data-split na lista fechada (${split})`);
      // O divisor do chat só aparece com conversa aberta no palco; aqui
      // confere o contrato: separador acessível 25..90 que controla #conversa (C-F7).
      const div = await page.locator('#divisor-chat').evaluate((el) => ({
        role: el.getAttribute('role'), min: el.getAttribute('aria-valuemin'), max: el.getAttribute('aria-valuemax'), controla: el.getAttribute('aria-controls'),
      })).catch(() => null);
      v.nota('divisor_chat', div);
      v.ok(div && div.role === 'separator' && div.min === '25' && div.max === '90' && div.controla === 'conversa', `#divisor-chat ${JSON.stringify(div)}`);
    });

    await rel.passo(5, 'Node: rotas da orquestração e de áreas com o cookie, sobre TLS 1.3', async (v) => {
      const cookies = await ctx.cookies();
      const c = cookies.map((k) => `${k.name}=${k.value}`).join('; ');
      const res = {};
      for (const rota of ['/api/v1/areas', '/api/orq/estado', '/api/orq/por-ti/resumo', '/api/orq/equipe', '/api/orq/wiki/paginas', '/api/orq/subidas/entregas', '/api/orq/conectores/pedidos']) {
        const r = await pedir(cfg, 'GET', rota, { cab: { Cookie: c, 'Sec-Fetch-Site': 'same-origin' } });
        res[rota] = r.status;
        if (cfg.https) v.ok(r.proto === 'TLSv1.3', `${rota}: protocolo ${r.proto}`);
        const csp = r.cab['content-security-policy'] || '';
        if (!cfg.sim) v.ok(/frame-ancestors 'none'/.test(csp), `${rota}: CSP com frame-ancestors 'none'`);
      }
      v.nota('status', res);
      v.ok(Object.values(res).every((s) => s === 200), `todas 200: ${JSON.stringify(res)}`);
    });

    // ---------- C-F8: casos novos sobre as correções do frontend ----------
    const vista = (id) => page.waitForFunction((x) => {
      const el = document.getElementById(x);
      if (!el) return false;
      const b = el.getBoundingClientRect();
      return b.width > 0 && b.height > 0;
    }, id, { timeout: 10000 });
    const confirmarDialogo = async (rotulo) => {
      const bt = page.locator('dialog[open] button', { hasText: rotulo }).last();
      await bt.waitFor({ timeout: 5000 });
      await bt.click();
    };
    let sessaoCriada = null;

    await rel.passo(8, 'Drive: criar pasta manda { caminho }, a pasta aparece e a tela entra nela por ?pasta=', async (v) => {
      await page.locator('#aba-conhecimento').click();
      await vista('vista-conhecimento');
      await page.locator('#vista-conhecimento [data-subvista="drive"]').click();
      const form = page.locator('#vista-conhecimento form[aria-label="Criar pasta no Drive"]');
      await form.waitFor({ timeout: 8000 });
      const nome = `e2e-${Date.now().toString(36)}`;
      await form.locator('input').fill(nome);
      const [req] = await Promise.all([
        page.waitForRequest((r) => r.url().includes('/api/orq/drive/pasta') && r.method() === 'POST'),
        form.locator('button[type="submit"]').click(),
      ]);
      const corpo = JSON.parse(req.postData() || '{}');
      v.nota('corpo_criar_pasta', corpo);
      v.ok(corpo.caminho === nome && !('pasta' in corpo), `POST /api/orq/drive/pasta com { caminho } (${JSON.stringify(corpo)})`);
      const resp = await req.response();
      v.ok(resp && resp.status() < 300, `criar pasta → ${resp && resp.status()}`);
      const bt = page.locator(`#vista-conhecimento button[data-acao="drive-entrar"][data-caminho="${nome}"]`);
      await bt.waitFor({ timeout: 8000 });
      const [r2] = await Promise.all([
        page.waitForResponse((r) => r.url().includes('/api/orq/drive?') && new URL(r.url()).searchParams.get('pasta') === nome),
        bt.click(),
      ]);
      v.ok(r2.status() === 200, `GET /api/orq/drive?pasta=${nome} → ${r2.status()}`);
      await page.locator(`#vista-conhecimento [data-drive-pasta="${nome}"]`).waitFor({ timeout: 8000 });
      await page.locator('#vista-conhecimento [data-acao="drive-raiz"]').click();
    });

    await rel.passo(9, 'busca na Wiki lê { busca } e a Memória busca por ?consulta=', async (v) => {
      await page.locator('#aba-conhecimento').click();
      await page.locator('#vista-conhecimento [data-subvista="wiki"]').click();
      const campo = page.locator('#vista-conhecimento input.wiki-busca');
      await campo.waitFor({ timeout: 8000 });
      await campo.fill('margem');
      const [rw] = await Promise.all([
        page.waitForResponse((r) => r.url().includes('/api/orq/wiki/paginas') && new URL(r.url()).searchParams.get('q') === 'margem'),
        campo.press('Enter'),
      ]);
      const j = await rw.json().catch(() => null);
      v.ok(rw.status() === 200 && j && j.busca && Array.isArray(j.busca.resultados), `resposta com { busca } (${rw.status()})`);
      await page.locator('#vista-conhecimento [data-wiki-resultados="busca"], #vista-conhecimento .vazio').first().waitFor({ timeout: 8000 });
      const achados = await page.locator('#vista-conhecimento article[data-wiki-pagina]').count();
      v.nota('wiki_resultados', { servidor: j.busca.resultados.length, tela: achados });
      v.ok(achados === j.busca.resultados.length, `a tela mostra os ${j.busca.resultados.length} resultados (${achados})`);
      if (cfg.sim) v.ok(achados >= 1, 'simulador: "Margem por loja" encontrada');
      await page.locator('#aba-equipe').click();
      await vista('vista-equipe');
      await page.locator('#vista-equipe [data-subvista="memoria"]').click();
      // Equipe N3-B (c31bfa1): a busca da Memória mora em n3b-equipe-mais.js (renderMemoria), com
      // debounce de 250 ms no input (sem Enter); a lista leve de orq-equipe.js só aparece até o módulo chegar.
      const cm = page.locator('#vista-equipe input[type="search"][aria-label="Buscar memória"]');
      await cm.waitFor({ timeout: 8000 });
      const [rm] = await Promise.all([
        page.waitForRequest((r) => r.url().includes('/api/orq/memorias?'), { timeout: 8000 }),
        cm.fill('margem'),
      ]);
      const u = new URL(rm.url());
      v.ok(u.searchParams.get('consulta') === 'margem' && !u.searchParams.has('q'), `Memória com ?consulta= (${u.search})`);
    });

    await rel.passo(10, 'Subir: Esperando só pronta/falhou com Aprovar, No ar sem Aprovar, Subindo pelo lote da entrega e o selo pelo subir_pedem', async (v) => {
      await page.locator('#aba-subir').click();
      await vista('vista-subir');
      const ler = () => page.locator('#vista-subir article[data-entrega]').evaluateAll((els) => els.map((e) => [e.getAttribute('data-entrega'), e.getAttribute('data-estado'), !!e.querySelector('[data-acao="aprovar-entrega"]')]));
      await page.locator('#vista-subir [data-subvista="esperando"]').click();
      await esperar(300);
      const esp = await ler();
      v.ok(esp.every(([, e, a]) => (e === 'pronta' || e === 'falhou') && a), `Esperando: ${JSON.stringify(esp)}`);
      await page.locator('#vista-subir [data-subvista="no-ar"]').click();
      await esperar(300);
      const noar = await ler();
      v.ok(noar.every(([, e, a]) => (e === 'no_ar' || e === 'retirada') && !a), `No ar sem Aprovar: ${JSON.stringify(noar)}`);
      await page.locator('#vista-subir [data-subvista="subindo"]').click();
      await esperar(300);
      const lotes = await page.locator('#vista-subir article[data-lote]').evaluateAll((els) => els.map((e) => e.getAttribute('data-lote')));
      v.nota('subir', { esperando: esp.length, no_ar: noar.length, lotes });
      if (cfg.sim) {
        v.ok(esp.length === 2 && noar.length === 2 && lotes.includes('42'), 'simulador: 2 esperando, 2 no ar e o lote 42');
        const est = await page.evaluate(async () => (await fetch('/api/orq/estado?area=trabalho', { credentials: 'same-origin' })).json());
        const selo = await page.locator('#contador-subir').innerText().catch(() => '');
        v.ok(String(est.contagens.subir_pedem) === selo.trim(), `selo do Subir = contagens.subir_pedem (${selo} × ${est.contagens.subir_pedem})`);
        await page.locator('#vista-subir [data-subvista="esperando"]').click();
        const [ra] = await Promise.all([
          page.waitForRequest((r) => r.url().endsWith('/api/orq/subidas/lotes/aprovar')),
          (async () => {
            await page.locator('#vista-subir article[data-entrega="801"] [data-acao="aprovar-entrega"]').click();
            await confirmarDialogo('Aprovar');
          })(),
        ]);
        v.ok(JSON.stringify(JSON.parse(ra.postData())) === '{"entregas":[801]}', `corpo do aprovar: ${ra.postData()}`);
        await page.waitForFunction(() => !document.querySelector('#vista-subir article[data-entrega="801"]'), null, { timeout: 8000 });
      }
    });

    await rel.passo(11, 'conversa aberta pela Caixa leva a área no POST e continua na lista da área depois de recarregar', async (v) => {
      await page.locator('#aba-caixa').click();
      await vista('vista-caixa');
      const area = (await sessao(page)).area_ativa;
      await page.waitForFunction(() => {
        const b = document.querySelector('#vista-caixa [data-acao="mandar-pedido"]');
        return b && !b.disabled;
      }, null, { timeout: 15000 });
      await page.locator('#compor-texto').fill('E2E C-F8: sessão com área');
      const [rq] = await Promise.all([
        page.waitForRequest((r) => new URL(r.url()).pathname === '/api/v1/sessoes' && r.method() === 'POST'),
        page.locator('#vista-caixa [data-acao="mandar-pedido"]').click(),
      ]);
      const corpo = JSON.parse(rq.postData() || '{}');
      v.ok(corpo.area === area, `POST /api/v1/sessoes com area=${area} (${corpo.area})`);
      await page.waitForURL(/\/sessoes\//, { timeout: 15000 });
      sessaoCriada = decodeURIComponent(new URL(page.url()).pathname.split('/').pop());
      v.nota('sessao', sessaoCriada);
      await page.goto('/caixa');
      await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
      await page.locator('#aba-caixa').click();
      await page.locator(`#vista-caixa .pedido[data-sessao="${sessaoCriada}"]`).waitFor({ timeout: 10000 });
      const lista = await page.evaluate(async (a) => (await fetch(`/api/v1/sessoes?limite=200&area=${encodeURIComponent(a)}`, { credentials: 'same-origin' })).json(), area);
      v.ok((lista.sessoes || []).some((x) => x.sessao === sessaoCriada), 'GET /api/v1/sessoes?area= traz a conversa nova');
    });

    await rel.passo(12, 'Agenda: criar agendado, Mandar agora, e os botões de Rotinas (Rodar agora, Pausar/Ligar) respondem 2xx', async (v) => {
      if (page.url().includes('/sessoes/')) await page.goto('/agenda');
      await page.locator('#aba-agenda').click();
      await vista('vista-agenda');
      await page.locator('#vista-agenda [data-subvista="agendados"]').click();
      const form = page.locator('#vista-agenda form[aria-label="Novo agendamento"]');
      await form.waitFor({ timeout: 8000 });
      const quando = await page.evaluate(() => {
        const d = new Date(Date.now() + 3 * 3600e3);
        const p = (n) => String(n).padStart(2, '0');
        return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
      });
      const texto = `E2E agendado ${Date.now().toString(36)}`;
      await form.locator('input[type="datetime-local"]').fill(quando);
      await form.locator('input[type="text"]').fill(texto);
      const [rc] = await Promise.all([
        page.waitForResponse((r) => new URL(r.url()).pathname === '/api/orq/agendados' && r.request().method() === 'POST'),
        form.locator('button[type="submit"]').click(),
      ]);
      v.ok(rc.status() < 300, `POST /api/orq/agendados → ${rc.status()}`);
      const cartao = page.locator('#vista-agenda article[data-agendado-id]', { hasText: texto });
      await cartao.waitFor({ timeout: 8000 });
      const [rm] = await Promise.all([
        page.waitForResponse((r) => /\/api\/orq\/agendados\/[^/]+\/mandar-agora$/.test(new URL(r.url()).pathname)),
        cartao.locator('button', { hasText: 'Mandar agora' }).click(),
      ]);
      v.ok(rm.status() < 300, `Mandar agora → ${rm.status()}`);
      await page.locator('#vista-agenda [data-subvista="rotinas"]').click();
      await esperar(500);
      const rodar = page.locator('#vista-agenda button', { hasText: 'Rodar agora' }).first();
      if (await rodar.count()) {
        const [rr] = await Promise.all([
          page.waitForResponse((r) => /\/api\/orq\/rotinas-so\/[^/]+\/rodar$/.test(new URL(r.url()).pathname)),
          rodar.click(),
        ]);
        v.ok(rr.status() < 300, `Rodar agora → ${rr.status()}`);
        const alt = page.locator('#vista-agenda button', { hasText: /^(Pausar|Ligar)$/ }).first();
        await alt.waitFor({ timeout: 5000 });
        const [ra] = await Promise.all([
          page.waitForResponse((r) => /\/api\/orq\/rotinas-so\/[^/]+\/alternar$/.test(new URL(r.url()).pathname)),
          alt.click(),
        ]);
        v.ok(ra.status() < 300, `Pausar/Ligar → ${ra.status()}`);
      } else {
        v.nota('rotinas', 'nenhuma rotina nesta pilha: botões de Rotinas não exercitados');
        v.ok(!cfg.sim, 'o simulador tem rotinas');
      }
    });

    await rel.passo(13, 'sair com rascunho na Caixa e entrar outra pessoa na mesma aba: nada da primeira fica (W-95)', async (v) => {
      await page.goto('/caixa');
      await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
      // com abas salvas, a casca volta na aba que estava ativa: vai à Caixa pela barra
      await page.locator('#aba-caixa').click();
      await vista('vista-caixa');
      await page.locator('#compor-texto').fill('RASCUNHO-SECRETO-ADM');
      const pasta = page.locator('#vista-caixa input.compor-pasta');
      await pasta.fill('/tmp/segredo-e2e-adm');
      await pasta.press('Tab');
      const antes = await page.evaluate(() => Object.keys(localStorage));
      v.nota('storage_antes', antes);
      await page.locator('#bt-pessoa').click();
      await page.locator('#bt-sair').click();
      await page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]').waitFor({ timeout: 10000 });
      const depois = await page.evaluate(() => ({
        chaves: Object.keys(localStorage),
        texto: (document.getElementById('compor-texto') || {}).value || '',
        palco: (document.getElementById('palco-abas') || { textContent: '' }).textContent,
      }));
      v.nota('storage_depois', depois.chaves);
      v.ok(!depois.chaves.some((k) => k.startsWith('portal.pastas') || k.startsWith('nucleo.abas.v1.')), `pastas e abas apagadas: ${JSON.stringify(depois.chaves)}`);
      v.ok(depois.texto === '' && depois.palco === '', 'rascunho e palco vazios já na tela de entrar');
      const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
      await form.locator('input[name="pessoa"]').fill(cfg.pessoaComum);
      await form.locator('input[name="senha"]').fill(cfg.senhaComum);
      await form.locator('button[type="submit"]').click();
      await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
      await page.locator('#aba-caixa').click();
      await vista('vista-caixa');
      await esperar(500);
      const b = await page.evaluate((s) => ({
        texto: document.getElementById('compor-texto').value,
        pasta: (document.querySelector('#vista-caixa input.compor-pasta') || {}).value || '',
        sessaoAdm: s ? !!document.querySelector(`[data-sessao="${s}"]`) : false,
        nome: document.getElementById('menu-pessoa-nome').textContent,
      }), sessaoCriada);
      v.nota('segunda_pessoa', b);
      v.ok(b.texto === '', 'a 2ª pessoa não vê o rascunho da 1ª');
      v.ok(b.pasta !== '/tmp/segredo-e2e-adm', 'a 2ª pessoa não herda a pasta da 1ª');
      v.ok(!b.sessaoAdm, 'a conversa da 1ª pessoa não aparece');
    });
  } finally {
    await ctx.close().catch(() => {});
  }

  await rel.passo(6, 'celular 390 px (claro e escuro): barra inferior, sem barra lateral fixa, sem rolagem lateral', async (v) => {
    for (const tema of ['claro', 'escuro']) {
      const m = await contexto({ largura: 390, altura: 844, tema });
      try {
        await entrar(m.page, cfg.pessoaAdm, cfg.senhaAdm);
        v.ok(await visivel(m.page, '#mob-barra'), `${tema}: barra inferior (#mob-barra)`);
        const lateral = await m.page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        v.ok(lateral <= 0, `${tema}: rolagem lateral ${lateral} px`);
        await m.page.locator('#mob-nav-porti').click();
        await m.page.waitForFunction(() => {
          const el = document.getElementById('vista-porti');
          if (!el) return false;
          const b = el.getBoundingClientRect();
          return b.width > 0 && b.height > 0;
        }, null, { timeout: 10000 });
      } finally {
        await m.ctx.close().catch(() => {});
      }
    }
  });

  await rel.passo(14, `larguras ${LARGURAS.join(', ')} px (claro e escuro): Caixa, Subir, Drive & Wiki, Agenda e /config/aparencia sem rolagem lateral`, async (v) => {
    const rotas = ['/caixa', '/subir', '/conhecimento', '/agenda', '/config/aparencia'];
    const res = [];
    for (const largura of LARGURAS) {
      for (const tema of ['claro', 'escuro']) {
        const altura = largura <= 430 ? 860 : largura <= 768 ? 1024 : 900;
        const m = await contexto({ largura, altura, tema });
        try {
          await entrar(m.page, cfg.pessoaAdm, cfg.senhaAdm);
          for (const rota of rotas) {
            await m.page.goto(rota);
            await m.page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
            await esperar(350);
            const med = await m.page.evaluate(() => ({ lateral: document.documentElement.scrollWidth - document.documentElement.clientWidth, caminho: location.pathname }));
            res.push({ largura, tema, rota, lateral: med.lateral });
            v.ok(med.lateral <= 0, `${largura}px ${tema} ${rota}: rolagem lateral ${med.lateral} px`);
            if (rota === '/config/aparencia') {
              v.ok(med.caminho === '/config/aparencia', `${largura}px: a URL da subseção fica (${med.caminho})`);
              v.ok(await m.page.locator('[data-config="aparencia"][aria-selected="true"]').count() === 1, `${largura}px: /config/aparencia abre Aparência`);
            }
            if (largura <= 430 || largura === 1440) {
              mkdirSync(cfg.saida, { recursive: true });
              await m.page.screenshot({ path: join(cfg.saida, `cf8-${largura}-${tema}${rota.replace(/\//g, '-')}.png`), fullPage: false });
            }
          }
        } finally {
          await m.ctx.close().catch(() => {});
        }
      }
    }
    v.nota('combinacoes', res.length);
  });

  await rel.passo(7, 'políticas em todos os contextos: 0 CSP/Trusted Types, 0 console, 0 ≥ 400 fora do declarado, 0 externos', async (v) => {
    const resumo = [];
    for (const { obs: o } of obsTodos) {
      const csp = o.csp;
      resumo.push({ contexto: o.rot, csp: csp.length, console: o.console.length, rede: o.rede.length, externas: o.externas.length });
      v.ok(csp.length === 0, `${o.rot}: CSP/Trusted Types ${JSON.stringify(csp.slice(0, 3))}`);
      v.ok(o.console.length === 0, `${o.rot}: console ${o.console.slice(0, 3).join(' | ')}`);
      v.ok(o.rede.length === 0, `${o.rot}: resposta ≥ 400 ${o.rede.slice(0, 5).join(' | ')}`);
      v.ok(o.externas.length === 0, `${o.rot}: pedido externo ${o.externas.slice(0, 3).join(' | ')}`);
    }
    v.nota('contextos', resumo);
  });

  await nav.close();
  if (cfg.sim) await cfg.sim.fechar().catch(() => {});
  process.exit(rel.gravar() ? 0 : 1);
}

if (process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`).href) principal();
