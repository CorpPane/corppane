#!/usr/bin/env node
// Ponta a ponta da Onda 3 (Trilha 3A): Navegador ao Vivo + Terminal Interativo +
// Apps no Palco Web (CM-20.5/CTM-43) + Cartão APP-34 + Ponte Rascunho/Tela (CM-22.4..22.6/CTM-42) +
// Espaços Salvos + Matriz PS-G5 (360..1440 px claro/escuro, 0 CSP/Trusted Types/style).
//
// Uso:
//   node portal-testes/e2e-onda3.mjs [--sim] [--saida /tmp/e2e-onda3-sim]
//   node portal-testes/e2e-onda3.mjs --pilha pilha.json --saida /tmp/e2e-onda3
//   node portal-testes/e2e-onda3.mjs --alvo https://127.0.0.1:8443 --ca ca.pem --pessoa ana --senha ...

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import http from 'node:http';
import https from 'node:https';
import { createRequire } from 'node:module';
import { configurar, spkiDoAlvo } from './e2e-n1.mjs';
import { criarServidor, criarServidorAppCrossOrigin } from './servidor-simulado/servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const LARGURAS = (argDe('--larguras') || '360,390,430,768,1280,1440')
  .split(',')
  .map((x) => Number(x.trim()))
  .filter((x) => x >= 320);

const esperar = (ms) => new Promise((r) => setTimeout(r, ms));

async function configurarSim() {
  const appSrv = criarServidorAppCrossOrigin({ slug: 'achados', nome: 'Achados' });
  const origemApp = await appSrv.escutar(0, '127.0.0.1');
  const sim = criarServidor({
    origensApps: [origemApp],
    aoRevogarSessao: (pessoa) => appSrv.revogarSessoes(pessoa),
  });
  const alvo = await sim.escutar(0, '127.0.0.1');
  appSrv.definirMundo(sim.mundo);
  appSrv.definirOrigemPortal(alvo);
  const saida = argDe('--saida') || '/tmp/e2e-onda3-sim';
  return {
    sim,
    appSrv,
    origemApp,
    alvo,
    https: false,
    saida,
    pessoaAdm: 'ana',
    senhaAdm: sim.credenciais.senha,
    so: (argDe('--so') || '').split(',').map((x) => x.trim()).filter(Boolean),
  };
}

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

function monitor() {
  document.addEventListener('securitypolicyviolation', (e) => {
    try {
      if (typeof window.__cspNode === 'function') {
        window.__cspNode({ diretiva: e.violatedDirective, bloqueado: e.blockedURI, amostra: e.sample, url: location.href });
      }
    } catch { /* ignora */ }
  }, true);
  if (window === window.top) {
    new MutationObserver((ms) => {
      for (const m of ms) {
        if (m.attributeName === 'style' && typeof window.__estiloNode === 'function') {
          const cls = m.target.className && m.target.className.baseVal !== undefined
            ? m.target.className.baseVal
            : m.target.className;
          window.__estiloNode(`${m.target.tagName || ''}.${cls || ''}`);
        }
      }
    }).observe(document, { attributes: true, attributeFilter: ['style'], subtree: true });
  }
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

function pedirHttp(cfg, metodo, caminho, { cab = {}, corpo } = {}) {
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
        const buf = Buffer.concat(partes);
        let json = null;
        try { json = JSON.parse(buf.toString('utf8')); } catch { /* não JSON */ }
        ok({ status: res.statusCode, cab: res.headers, buf, json, proto });
      });
    });
    r.on('error', falha);
    if (dados) r.write(dados);
    r.end();
  });
}

function lerMetaPilha(caminho) {
  if (!caminho) return {};
  try {
    const linhas = readFileSync(caminho, 'utf8').split('\n').map((l) => l.trim()).filter((l) => l.startsWith('{'));
    return linhas.length ? JSON.parse(linhas[linhas.length - 1]) : {};
  } catch {
    return {};
  }
}

async function principal() {
  const usaSim = argv.includes('--sim') || (!argDe('--alvo') && !argDe('--pilha'));
  const cfg = usaSim ? await configurarSim() : configurar();
  if (!usaSim) {
    const meta = lerMetaPilha(argDe('--pilha') || process.env.E2E_PILHA);
    cfg.origemApp = argDe('--origem-app') || meta.origem_app || null;
    cfg.rascunhoTesteId = argDe('--rascunho-id') || meta.rascunho_teste_id || null;
    cfg.areaExtra = meta.area_extra || 'clientes';
  }
  const rel = new Relatorio(cfg);
  const pw = await carregarPlaywright();
  const lanc = { headless: true };
  if (process.env.PLAYWRIGHT_CHROME_PATH) lanc.executablePath = process.env.PLAYWRIGHT_CHROME_PATH;
  if (cfg.https) {
    const spkis = [await spkiDoAlvo(cfg)];
    if (cfg.origemApp && cfg.origemApp.startsWith('https:')) {
      try {
        spkis.push(await spkiDoAlvo({ alvo: cfg.origemApp, caPem: cfg.caPem }));
      } catch { /* mesma chave ou servidor sem TLS próprio */ }
    }
    lanc.args = [`--ignore-certificate-errors-spki-list=${[...new Set(spkis)].join(',')}`];
  }
  const nav = await pw.chromium.launch(lanc);
  const obsTodos = [];

  const simPost = async (rota, corpo = {}) => {
    const r = await fetch(`${cfg.alvo}/_sim/${rota}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(corpo),
    });
    const j = await r.json();
    if (!j.ok) throw new Error(`/_sim/${rota}: ${JSON.stringify(j)}`);
    return j;
  };

  // Status HTTP intencionais em cenários negativos declarados (login inicial, sem_sessao, rascunho já usado, upload .env)
  const ACEITOS = [
    { status: 401, re: /^\/api\/v1\/sessao-web\/(atual|entrar)$/ },
    { status: 401, re: /^\/achados$/ },
    { status: 403, re: /^\/api\/v1\/areas\/[^/]+\/navegador\/abas\/[^/]+\/upload$/ },
    { status: 404, re: /^\/api\/v1\/conversas\/rascunhos\/[^/]+\/abrir$/ },
  ];

  async function contexto({ largura = 1440, altura = 900, tema = 'claro' } = {}) {
    const movel = largura <= 430;
    const ctx = await nav.newContext({
      viewport: { width: largura, height: altura },
      colorScheme: tema === 'escuro' ? 'dark' : 'light',
      isMobile: movel,
      hasTouch: movel,
      deviceScaleFactor: movel ? 2 : 1,
      baseURL: cfg.alvo,
      locale: 'pt-BR',
    });
    const obs = { rot: `${largura}px/${tema}`, console: [], rede: [], externas: [], csp: [], estilos: [] };
    await ctx.exposeBinding('__cspNode', (_orig, d) => { obs.csp.push(d); });
    await ctx.exposeBinding('__estiloNode', (_orig, d) => { obs.estilos.push(d); });
    await ctx.addInitScript(monitor);
    const page = await ctx.newPage();
    obsTodos.push({ obs, page });
    page.on('console', (m) => {
      if (m.type() !== 'error') return;
      const t = m.text();
      if (/status of (401|403|404)/.test(t)) return;
      obs.console.push(t);
    });
    page.on('pageerror', (e) => obs.console.push(`pageerror: ${e.message}`));
    page.on('request', (r) => {
      const u = r.url();
      const permitida = u.startsWith(cfg.alvo)
        || (cfg.origemApp && u.startsWith(cfg.origemApp))
        || /^(data|blob|about):/.test(u);
      if (!permitida) obs.externas.push(u);
    });
    page.on('response', (r) => {
      const u = r.url();
      const caminho = u.startsWith(cfg.alvo)
        ? u.slice(cfg.alvo.length).split('?')[0]
        : (cfg.origemApp && u.startsWith(cfg.origemApp) ? u.slice(cfg.origemApp.length).split('?')[0] : u);
      if (r.status() >= 400 && !ACEITOS.some((a) => a.status === r.status() && a.re.test(caminho))) {
        obs.rede.push(`${r.status()} ${r.request().method()} ${u}`);
      }
    });
    return { ctx, page, obs };
  }

  async function entrar(page, pessoa, senha, rota = '/') {
    await page.goto(rota);
    const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
    await form.waitFor({ timeout: 15000 });
    await form.locator('input[name="pessoa"]').fill(pessoa);
    await form.locator('input[name="senha"]').fill(senha);
    await form.locator('button[type="submit"]').click();
    await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
  }

  async function abrirNovaAbaAtalho(page, atalho, largura = 1440) {
    const bt = largura < 1024 ? '#bt-mob-nova' : '#bt-nova-aba';
    await page.locator(bt).click();
    await page.locator(`.nova-aba-card[data-nova-atalho="${atalho}"]`).waitFor({ timeout: 5000 });
    await page.locator(`.nova-aba-card[data-nova-atalho="${atalho}"]`).click();
  }

  try {
    // =========================================================================
    // PASSO 1: Navegador ao Vivo — múltiplas abas, canvas real, sub-abas, Assistir/Assumir, Esc 2x
    // =========================================================================
    await rel.passo(1, 'Navegador ao Vivo: múltiplas abas, canvas JPEG, sub-abas, URL + M-73, Assistir/Assumir e Esc 2×', async (v) => {
      const { ctx, page } = await contexto({ largura: 1440, altura: 900 });
      try {
        if (cfg.https) {
          const rRaiz = await pedirHttp(cfg, 'GET', '/', { cab: { Accept: 'text/html' } });
          v.ok(rRaiz.proto === 'TLSv1.3', `TLS 1.3 ativo na interface de consumo (${rRaiz.proto})`);
          const csp = String(rRaiz.cab['content-security-policy'] || '');
          v.ok(csp.includes('frame-src'), `CSP inclui frame-src fechado (${csp})`);
          v.ok(!rRaiz.cab['cross-origin-embedder-policy'], 'PS-C4: sem cabeçalho COEP na casca');
        }
        await entrar(page, cfg.pessoaAdm, cfg.senhaAdm);
        const sessAtual = await page.evaluate(async () => (await fetch('/api/v1/sessao-web/atual', { credentials: 'same-origin' })).json());
        const navCap = !!(sessAtual && sessAtual.capacidades && sessAtual.capacidades.navegador_interno);

        // Abre 1ª aba Navegador pelo rail
        await page.locator('#aba-navegador').click();
        if (!navCap && !cfg.sim) {
          await page.locator('#vista-navegador').waitFor({ timeout: 5000 });
          v.ok(true, 'navegador_interno=false exibiu tela honesta de indisponibilidade sem erro');
          return;
        }
        const nav1 = page.locator('.nav-aba').first();
        await nav1.waitFor({ timeout: 6000 });
        v.ok((await nav1.getAttribute('data-nav-estado')) === 'desligado', 'navegador nasce em estado desligado');

        // Abre 2ª aba Navegador independente pelo lançador Nova aba
        await abrirNovaAbaAtalho(page, 'navegador');
        v.ok((await page.locator('.aba-nav', { hasText: 'Navegador' }).count()) >= 2, 'suporta múltiplas abas tipo navegador');

        // Confere perfis no seletor e liga o navegador na aba ativa
        const navAtiva = page.locator('.nav-aba').last();
        const qtdPerfis = await navAtiva.locator('select.nav-perfil option').count();
        v.ok(qtdPerfis >= 2, `seletor oferece perfis (${qtdPerfis})`);

        await navAtiva.locator('button[data-nav-acao="ligar-desligar"]').click();
        await page.waitForFunction(() => {
          const el = document.querySelector('.nav-aba[data-nav-estado="ao_vivo"]');
          return !!el;
        }, { timeout: 15000 });

        // Verifica que createImageBitmap + drawImage realmente pintou pixels no <canvas class="nav-tela">
        await page.waitForFunction((ehSim) => {
          const cv = document.querySelector('.nav-aba[data-nav-estado="ao_vivo"] canvas.nav-tela');
          if (!cv || cv.width === 0 || cv.height === 0) return false;
          const c = cv.getContext('2d');
          if (!c) return false;
          const px = c.getImageData(2, 2, 1, 1).data;
          return ehSim ? (px[3] > 200 && px[2] > px[0] + 60) : px[3] > 200;
        }, Boolean(cfg.sim), { timeout: 12000 });
        v.ok(true, '<canvas class="nav-tela"> recebeu e pintou quadro JPEG via createImageBitmap + drawImage');

        const navViva = page.locator('.nav-aba[data-nav-estado="ao_vivo"]').first();

        // Navega para URL com caractere oculto (M-73) e verifica faixa M-73
        await navViva.locator('input.nav-url').fill('https://exemplo.org/pagina-\u202Eteste');
        await navViva.locator('button[data-nav-acao="ir"]').click();
        await navViva.locator('.nav-m73:not([hidden])').waitFor({ timeout: 8000 });
        const txtM73 = await navViva.locator('.nav-m73').innerText();
        v.ok(/U\+202E/.test(txtM73), `M-73 revelou bidi na URL (${txtM73})`);

        // Cria segunda sub-aba remota e alterna/fecha
        await navViva.locator('button[data-nav-acao="nova-subaba"]').click();
        await page.waitForFunction(() => document.querySelectorAll('.nav-aba[data-nav-estado="ao_vivo"] .nav-subaba').length >= 2, { timeout: 10000 });
        v.ok(true, 'faixa de sub-abas remotas criou e listou 2ª sub-aba');

        // Modo Assistir padrão: cliques no canvas enviam 0 POSTs /entrada
        v.ok((await navViva.getAttribute('data-nav-modo')) === 'observar', 'modo padrão é Assistir (observar)');
        let postsEntradaAssistir = 0;
        page.on('request', (r) => {
          if (r.method() === 'POST' && /\/navegador\/abas\/[^/]+\/entrada$/.test(r.url())) postsEntradaAssistir++;
        });
        const cvBox = await navViva.locator('canvas.nav-tela').boundingBox();
        await page.mouse.click(cvBox.x + cvBox.width / 2, cvBox.y + cvBox.height / 2);
        await esperar(120);
        v.ok(postsEntradaAssistir === 0, `Assistir enviou 0 POSTs /entrada (obtido ${postsEntradaAssistir})`);

        // Alterna para Assumir: exibe faixa "Você está no controle", envia lote /entrada e Esc 2× solta foco
        await navViva.locator('button[data-nav-modo-bt="assumir"]').click();
        await navViva.locator('.nav-faixa-controle:not([hidden])').waitFor({ timeout: 6000 });
        const txtControle = await navViva.locator('.nav-faixa-controle').innerText();
        v.ok(/Você está no controle/.test(txtControle), 'faixa "Você está no controle" visível em Assumir');

        let postsAssumir = 0;
        const esperaEntrada = page.waitForResponse((r) => r.request().method() === 'POST' && /\/navegador\/abas\/[^/]+\/entrada$/.test(r.url()) && r.status() === 200, { timeout: 8000 });
        await page.mouse.click(cvBox.x + 80, cvBox.y + 80);
        await page.keyboard.press('KeyA');
        await esperaEntrada;
        postsAssumir++;
        v.ok(postsAssumir >= 1, 'Assumir despacha lote de ponteiro/teclado em /entrada');

        // Esc 2× solta foco do canvas
        await navViva.locator('canvas.nav-tela').focus();
        await page.keyboard.press('Escape');
        await esperar(80);
        await page.keyboard.press('Escape');
        const focoSolto = await page.evaluate(() => document.activeElement?.tagName !== 'CANVAS');
        v.ok(focoSolto, 'Esc 2× soltou o foco de teclado do canvas');

        // Devolver ao agente volta para Assistir
        await navViva.locator('button[data-nav-acao="devolver"]').click();
        await page.waitForFunction(() => document.querySelector('.nav-aba[data-nav-estado="ao_vivo"]')?.getAttribute('data-nav-modo') === 'observar', { timeout: 6000 });
        v.ok(true, 'Devolver ao agente retornou para Assistir');

        // Escala caber <-> real
        await navViva.locator('button[data-nav-acao="escala"]').click();
        v.ok((await navViva.locator('.nav-palco').getAttribute('data-escala')) === 'real', 'toggle escala mudou data-escala para real');

        // Encerra o perfil no servidor real para não deixar Chrome ocioso entre passos
        if (!cfg.sim) {
          await navViva.locator('button[data-nav-acao="ligar-desligar"]').click();
          await esperar(250);
        }
      } finally {
        await ctx.close();
      }
    });

    // =========================================================================
    // PASSO 2: Navegador — Colar mascarado, Copiar, Print, Upload PS-N4, Aguardando ajuda e Reload UX §3.4
    // =========================================================================
    await rel.passo(2, 'Navegador ao Vivo: Colar mascarado, Copiar, Print na área, Upload PS-N4, aguardando_ajuda e reload desligado', async (v) => {
      const { ctx, page } = await contexto({ largura: 1440, altura: 900 });
      try {
        await entrar(page, cfg.pessoaAdm, cfg.senhaAdm);
        const sessAtual = await page.evaluate(async () => (await fetch('/api/v1/sessao-web/atual', { credentials: 'same-origin' })).json());
        if (!cfg.sim && !(sessAtual && sessAtual.capacidades && sessAtual.capacidades.navegador_interno)) {
          v.nota('pular', 'navegador_interno desabilitado nesta pilha');
          return;
        }
        await page.locator('#aba-navegador').click();
        const navEl = page.locator('.nav-aba').first();
        await navEl.waitFor({ timeout: 6000 });
        await navEl.locator('button[data-nav-acao="ligar-desligar"]').click();
        await page.locator('.nav-aba[data-nav-estado="ao_vivo"]').waitFor({ timeout: 15000 });

        // Assume para poder colar
        await navEl.locator('button[data-nav-modo-bt="assumir"]').click();
        await navEl.locator('.nav-faixa-controle:not([hidden])').waitFor({ timeout: 6000 });

        // Modal Colar com checkbox Texto sensível / mascarado (<input type="password">)
        await navEl.locator('button[data-nav-acao="colar"]').click();
        const dlgColar = page.locator('dialog[open]');
        await dlgColar.waitFor({ timeout: 4000 });
        await dlgColar.locator('input[data-nav-colar-sensivel]').check();
        const campoPass = dlgColar.locator('input[type="password"]:not([hidden])');
        await campoPass.waitFor({ timeout: 3000 });
        await campoPass.fill('segredo-nao-logado-999');
        const espColar = page.waitForResponse((r) => r.request().method() === 'POST' && /\/navegador\/abas\/[^/]+\/entrada$/.test(r.url()) && r.status() === 200, { timeout: 8000 });
        await dlgColar.locator('button[data-confirmar]').click();
        await espColar;
        v.ok(true, 'Colar mascarado enviou texto via <input type="password">');

        // Copiar
        const espCopiar = page.waitForResponse((r) => r.request().method() === 'POST' && /\/navegador\/abas\/[^/]+\/copiar$/.test(r.url()) && r.status() === 200, { timeout: 8000 });
        await navEl.locator('button[data-nav-acao="copiar"]').click();
        await espCopiar;
        // Fecha eventual modal fallback de cópia se clipboard não estiver disponível em headless
        const dlgAberto = page.locator('dialog[open]');
        if (await dlgAberto.count()) await dlgAberto.locator('button').last().click();
        v.ok(true, 'Copiar consultou /copiar com sucesso');

        // Capturar print + Salvar na área
        await navEl.locator('button[data-nav-acao="captura"]').click();
        const dlgPrint = page.locator('dialog[open]');
        await dlgPrint.waitFor({ timeout: 8000 });
        const espSalva = page.waitForResponse((r) => r.request().method() === 'POST' && /\/navegador\/abas\/[^/]+\/captura$/.test(r.url()) && r.status() === 200, { timeout: 10000 });
        await dlgPrint.locator('button[data-confirmar]').click();
        const resSalva = await (await espSalva).json();
        v.ok(Boolean(resSalva.caminho_salvo), `Print salvo na área (${resSalva.caminho_salvo})`);

        // Volta para a aba do navegador (salvar print pode abrir o visualizador de arquivo)
        await page.locator('.aba-nav', { hasText: /Navegador|Nova guia|exemplo/i }).first().click();
        await navEl.waitFor({ timeout: 4000 });

        if (cfg.sim) {
          // Injeta event: upload_pedido via simulador -> modal oculta .env (PS-N4) e envia arquivo permitido da área
          const abaRemotaId = [...cfg.sim.mundo.navAbas.keys()].pop();
          await simPost('nav-evento', {
            aba_id: abaRemotaId,
            evento: 'upload_pedido',
            dados: { pedido_id: 'up-e2e-1', aceita: '*/*', multiplo: false },
          });
          const dlgUp = page.locator('dialog[open]');
          await dlgUp.waitFor({ timeout: 5000 });
          await dlgUp.locator('button[data-nav-upload-area]').first().waitFor({ timeout: 5000 });
          v.ok((await dlgUp.locator('button[data-nav-upload-area=".env"]').count()) === 0, 'PS-N4: arquivo trancado .env não aparece no modal de upload');
          const espUp = page.waitForResponse((r) => r.request().method() === 'POST' && /\/navegador\/abas\/[^/]+\/upload$/.test(r.url()) && r.status() === 200, { timeout: 5000 });
          await dlgUp.locator('button[data-nav-upload-area]').first().click();
          await espUp;
          v.ok(true, 'Upload de arquivo permitido da área concluído');

          // Injeta aguardando_ajuda via evento de estado do fluxo SSE
          await simPost('nav-evento', {
            aba_id: abaRemotaId,
            evento: 'estado',
            dados: { aguardando_ajuda: { agente: '@suporte', motivo: 'Confirme o código 2FA no site' } },
          });
          await navEl.locator('.nav-faixa-ajuda:not([hidden])').waitFor({ timeout: 5000 });
          v.ok((await navEl.getAttribute('data-nav-estado')) === 'aguardando_ajuda', 'estado aguardando_ajuda exibido com faixa');
        } else {
          // No servidor real: prova bloqueio PS-N4 de upload de .env (403)
          const stEnv = await page.evaluate(async () => {
            const ls = await (await fetch('/api/v1/areas/trabalho/navegador/abas?perfil=padrao', { credentials: 'same-origin' })).json();
            const aid = ls.abas && ls.abas[0] && ls.abas[0].aba_id;
            if (!aid) return 0;
            const r = await fetch(`/api/v1/areas/trabalho/navegador/abas/${encodeURIComponent(aid)}/upload`, {
              method: 'POST',
              credentials: 'same-origin',
              headers: { 'Content-Type': 'application/json', 'X-Nucleo-Acao': '1' },
              body: JSON.stringify({ pedido_id: 'up-real-env', origem: 'area', caminho: '.env' }),
            });
            return r.status;
          });
          v.ok(stEnv === 403, `PS-N4 real: upload de .env recusado com 403 (obtido ${stEnv})`);
        }

        // Reload restaura a aba Navegador em estado desligado (UX §3.4 — nunca religa fluxo sozinho)
        await page.reload();
        await page.locator('#casca:not([hidden])').waitFor({ timeout: 10000 });
        await page.locator('.aba-nav', { hasText: /Navegador|Nova guia|about:blank/i }).first().click();
        const navPos = page.locator('.nav-aba').first();
        await navPos.waitFor({ timeout: 6000 });
        v.ok((await navPos.getAttribute('data-nav-estado')) === 'desligado', 'UX §3.4: reload restaurou aba navegador em estado desligado');
      } finally {
        await ctx.close();
      }
    });

    // =========================================================================
    // PASSO 3: Terminal Interativo — múltiplas abas, ANSI DOM, M-73, Ctrl+C, Limpar e Fechar
    // =========================================================================
    await rel.passo(3, 'Terminal Interativo: múltiplas abas, ANSI 16 cores DOM, comando, M-73, Ctrl+C, Limpar e Fechar', async (v) => {
      const { ctx, page } = await contexto({ largura: 1440, altura: 900 });
      try {
        await entrar(page, cfg.pessoaAdm, cfg.senhaAdm);
        await abrirNovaAbaAtalho(page, 'terminal');
        const term1 = page.locator('.term-aba[data-term-estado="ativo"]').first();
        await term1.waitFor({ timeout: 8000 });

        if (cfg.sim) {
          // Prompt inicial ANSI verde em negrito via classes CSS (zero style)
          v.ok((await term1.locator('.term-saida .ansi-fg-2.ansi-bold').count()) >= 1, 'saída ANSI renderizada por classe CSS (.ansi-fg-2.ansi-bold)');
        }

        // Abre 2ª aba Terminal simultânea
        await abrirNovaAbaAtalho(page, 'terminal');
        await page.waitForFunction(() => document.querySelectorAll('.aba-nav').length >= 3, { timeout: 5000 });
        const termAtivo = page.locator('.term-aba[data-term-estado="ativo"]').last();
        await termAtivo.waitFor({ timeout: 8000 });

        if (cfg.sim) {
          // Envia comando normal e valida resposta colorida
          await termAtivo.locator('input.term-input').fill('echo onda3');
          await termAtivo.locator('button[data-term-acao="enviar"]').click();
          await page.waitForFunction(() => {
            const s = document.querySelector('.term-aba[data-term-estado="ativo"] .term-saida');
            return s && s.textContent.includes('[ok] echo onda3');
          }, { timeout: 5000 });
          v.ok(true, 'comando enviado e saída recebida via SSE');

          // Comando m73 dispara alerta de caracteres ocultos e toggle M-73 revela U+202E
          await termAtivo.locator('input.term-input').fill('m73');
          await termAtivo.locator('button[data-term-acao="enviar"]').click();
          await termAtivo.locator('.term-m73-alerta:not([hidden])').waitFor({ timeout: 5000 });
          await termAtivo.locator('button[data-term-acao="m73"]').click();
          const txtSaida = await termAtivo.locator('.term-saida').innerText();
          v.ok(/U\+202E/.test(txtSaida), 'toggle M-73 revelou U+202E na saída do terminal');
        } else {
          // Servidor real PTY: imprime ANSI verde em negrito e M-73 bidi de verdade pelo shell /bin/sh
          await termAtivo.locator('input.term-input').fill("printf '\\033[1;32mONDA3_ANSI_OK\\033[0m\\n'");
          await termAtivo.locator('button[data-term-acao="enviar"]').click();
          await page.waitForFunction(() => {
            const el = document.querySelector('.term-aba[data-term-estado="ativo"] .term-saida .ansi-fg-2.ansi-bold');
            return el && el.textContent.includes('ONDA3_ANSI_OK');
          }, { timeout: 8000 });
          v.ok(true, 'PTY real renderizou ANSI 16 cores via classe CSS (.ansi-fg-2.ansi-bold)');

          await termAtivo.locator('input.term-input').fill("printf 'Alerta oculto: abc\\342\\200\\256def\\n'");
          await termAtivo.locator('button[data-term-acao="enviar"]').click();
          await termAtivo.locator('.term-m73-alerta:not([hidden])').waitFor({ timeout: 8000 });
          await termAtivo.locator('button[data-term-acao="m73"]').click();
          const txtSaida = await termAtivo.locator('.term-saida').innerText();
          v.ok(/U\+202E/.test(txtSaida), 'PTY real + toggle M-73 revelou U+202E');
        }

        // Ctrl+C e Limpar
        await termAtivo.locator('button[data-term-acao="ctrl-c"]').click();
        if (cfg.sim) {
          await page.waitForFunction(() => {
            const s = document.querySelector('.term-aba[data-term-estado="ativo"] .term-saida');
            return s && s.textContent.includes('^C');
          }, { timeout: 4000 });
        } else {
          await esperar(250);
        }
        await termAtivo.locator('button[data-term-acao="limpar"]').click();
        v.ok((await termAtivo.locator('.term-saida').innerText()).trim() === '', 'botão Limpar zerou scrollback');

        // Fechar encerra sessão e exibe estado encerrado + botão Nova sessão
        await termAtivo.locator('button[data-term-acao="fechar"]').click();
        await page.locator('.term-aba[data-term-estado="encerrado"] button[data-term-acao="nova-sessao"]').waitFor({ timeout: 8000 });
        v.ok(true, 'Fechar encerrou sessão remotamente e ofereceu Nova sessão');

        // Encerra também a 1ª aba terminal aberta no início do passo para liberar vaga
        const abasTerm = page.locator('.aba-nav', { hasText: /Terminal/i });
        if (await abasTerm.count() >= 1) {
          await abasTerm.first().click();
          const btF1 = page.locator('.term-aba[data-term-estado="ativo"] button[data-term-acao="fechar"]').first();
          if (await btF1.count()) {
            await btF1.click();
            await esperar(200);
          }
        }
      } finally {
        await ctx.close();
      }
    });

    // =========================================================================
    // PASSO 4: Apps no Palco Web (CM-20.5 / CTM-43) — sandbox, handshake d1-d5, tema, lista fechada, COOP
    // =========================================================================
    await rel.passo(4, 'Apps no Palco Web (CM-20.5/CTM-43): sandbox exato, /_nucleo/embutir d1-d5, tema, silêncio e COOP target=_blank', async (v) => {
      if (cfg.appSrv) {
        cfg.appSrv.definirModo('ok');
        cfg.appSrv.definirPublicado(false);
      }
      const { ctx, page } = await contexto({ largura: 1440, altura: 900 });
      try {
        await entrar(page, cfg.pessoaAdm, cfg.senhaAdm);
        if (!cfg.sim && !cfg.origemApp) {
          // Pilha sem app cross-origin dedicado: valida contrato /api/v1/apps e rotas SPA da Onda 3
          const rApps = await page.evaluate(async () => (await fetch('/api/v1/apps?area=trabalho', { credentials: 'same-origin' })).json());
          v.ok(rApps && rApps.ok === true && Array.isArray(rApps.apps), 'GET /api/v1/apps respondeu no contrato');
          v.nota('pular_palco', 'sem --origem-app nesta pilha');
          return;
        }
        await page.locator('#aba-apps').click();
        await page.locator('#vista-apps .app-card[data-app="achados"] [data-acao="abrir-app"]').click();

        const ifr = page.locator('.app-aba-wrap iframe.app-iframe');
        await ifr.waitFor({ timeout: 8000 });
        v.ok(
          (await ifr.getAttribute('sandbox')) === 'allow-scripts allow-same-origin allow-forms allow-downloads allow-popups allow-popups-to-escape-sandbox',
          'CM-20.5: sandbox exato do palco (sem allow-top-navigation*)',
        );
        v.ok((await ifr.getAttribute('referrerpolicy')) === 'no-referrer', 'CM-20.5: referrerpolicy="no-referrer"');
        v.ok((await ifr.getAttribute('allow')) === null, 'CM-20.5: atributo allow ausente');
        const srcInicial = await ifr.getAttribute('src');
        v.ok(srcInicial === `${cfg.origemApp}/_nucleo/embutir` && !/bilhete=/.test(srcInicial), `d1: src inicia em /_nucleo/embutir sem bilhete (${srcInicial})`);

        const fl = page.frameLocator('.app-aba-wrap iframe.app-iframe');
        await fl.locator('#app-titulo').waitFor({ timeout: 10000 });
        v.ok(/Achados Isolado Ativo/.test(await fl.locator('#app-titulo').innerText()), 'd1-d5: handshake autenticou app no palco');

        // Propagação de tema via nucleo:tema (claro -> escuro)
        await page.waitForFunction(() => {
          const f = document.querySelector('.app-aba-wrap iframe.app-iframe');
          return !!f;
        });
        await fl.locator('#tema-atual').waitFor({ timeout: 6000 });
        await page.locator('#aba-config').click();
        await page.locator('#vista-config [data-tema-config="escuro"]').click();
        await page.locator('.aba-nav', { hasText: 'Achados' }).click();
        await fl.locator('#tema-atual', { hasText: 'tema:escuro' }).waitFor({ timeout: 12000 });
        v.ok(true, 'nucleo:tema propagou tema escuro ao app no palco');

        // Mensagem fora da lista fechada ignorada silenciosamente (resp:0) + nucleo:altura ignorado no palco
        await fl.locator('#bt-desconhecido').click();
        await fl.locator('#bt-altura').click();
        await esperar(250);
        v.ok((await fl.locator('#resp-desconhecido').innerText()) === 'resp:0', 'CM-22.5: mensagem desconhecida ignorada sem resposta');
        v.ok((await ifr.getAttribute('data-altura-px')) === null, 'CM-22.5: nucleo:altura ignorado no palco');

        // CTM-43: <a target="_blank"> para destino COOP: same-origin abre nova aba com window.opener === null
        const [popup] = await Promise.all([
          ctx.waitForEvent('page', { timeout: 6000 }),
          fl.locator('#link-blank').click(),
        ]);
        await popup.locator('#coop-ok').waitFor({ timeout: 6000 });
        const openerTxt = await popup.locator('#opener-estado').innerText();
        v.ok(openerTxt === 'opener:null', `CTM-43: link target=_blank abriu com window.opener === null (${openerTxt})`);
        await popup.close();
      } finally {
        await ctx.close();
      }
    });

    // =========================================================================
    // PASSO 5: Ponte Rascunho & Contexto da Tela (CM-22.4..22.6 / CTM-42) + Cartão APP-34
    // =========================================================================
    await rel.passo(5, 'Ponte CM-22.4..22.6 (CTM-42) e Cartão APP-34: tela opt-in, rascunho em split, /conversas/nova#rascunho e altura', async (v) => {
      if (cfg.appSrv) cfg.appSrv.definirModo('ok');
      const { ctx, page } = await contexto({ largura: 1440, altura: 900 });
      try {
        await entrar(page, cfg.pessoaAdm, cfg.senhaAdm);

        if (cfg.sim) {
          // Abre uma conversa aberta e divide o palco lado a lado com o app Achados
          const pedMigra = page.locator('#vista-caixa .pedido[data-sessao="s-migra"]');
          const primPedido = (await pedMigra.count()) ? pedMigra.first() : page.locator('#vista-caixa .pedido').first();
          await primPedido.waitFor({ timeout: 8000 });
          const sessId = (await primPedido.getAttribute('data-sessao')) || 's-migra';
          await primPedido.click();
          await page.locator('#conversa .compositor').waitFor({ timeout: 10000 });
          await page.locator('#bt-dividir-painel').click();
          await page.locator('.split-no[data-dir="h"]').waitFor({ timeout: 4000 });
          await page.locator('#aba-apps').click();
          await page.locator('#vista-apps .app-card[data-app="achados"] [data-acao="abrir-app"]').click();
          const fl = page.frameLocator('.app-aba-wrap iframe.app-iframe');
          await fl.locator('#app-titulo').waitFor({ timeout: 6000 });

          // 1. nucleo:tela -> chip opt-in aparece no compositor com corte 120/140 e alerta M-73
          await fl.locator('#bt-tela').click();
          const chipTela = page.locator('#conversa .comp-telas-barra .tela-chip-bt[data-tela-app="achados"]');
          await chipTela.waitFor({ timeout: 5000 });
          const chipTxt = await chipTela.innerText();
          v.ok(/M-73/.test(chipTxt) && /U\+202E/.test(chipTxt), `CM-22.6: chip contexto_tela exibe alerta M-73 (${chipTxt})`);
          v.ok((await chipTela.getAttribute('aria-pressed')) === 'false', 'CM-22.6: contexto da tela começa desmarcado (opt-in)');
          await chipTela.click();
          v.ok((await chipTela.getAttribute('aria-pressed')) === 'true', 'CM-22.6: pessoa anexou contexto_tela por clique explícito');

          // 2. nucleo:rascunho -> cai no chat ao lado com aviso de origem + M-73, ignora auto_enviar:true, só envia ao clicar Enviar
          const qtdAntes = cfg.sim.mundo.mensagensExtras.length;
          await fl.locator('#bt-rasc').click();
          const faixaRasc = page.locator('#conversa .comp-rascunho-app:not([hidden])');
          await faixaRasc.waitFor({ timeout: 5000 });
          const txtFaixa = await faixaRasc.innerText();
          v.ok(/Rascunho vindo do app/.test(txtFaixa) && /Achados/.test(txtFaixa) && /M-73/.test(txtFaixa), `CM-22.4: faixa de rascunho com origem e M-73 (${txtFaixa})`);
          await esperar(250);
          v.ok(cfg.sim.mundo.mensagensExtras.length === qtdAntes, 'CM-22.4: nunca envia rascunho automaticamente (auto_enviar ignorado)');

          const espMsg = page.waitForResponse((r) => r.request().method() === 'POST' && /\/mensagens$/.test(r.url()) && r.status() >= 200 && r.status() < 300, { timeout: 5000 });
          await page.locator('#conversa .compositor button[data-acao="enviar"]').click();
          await espMsg;
          const ultExtra = cfg.sim.mundo.mensagensExtras[cfg.sim.mundo.mensagensExtras.length - 1];
          v.ok(ultExtra && ultExtra.origem_entrada === 'compartilhar', `CM-22.4: enviou origem_entrada="compartilhar" (${JSON.stringify(ultExtra)})`);
          v.ok(ultExtra && ultExtra.contexto_tela && ultExtra.contexto_tela.app_slug === 'achados'
            && ultExtra.contexto_tela.titulo.length <= 120 && ultExtra.contexto_tela.detalhe.length <= 140,
            'CM-22.6: enviou contexto_tela separado com limites 120/140');

          // 3. Cartão APP-34 embutido na conversa: sandbox fechado (sem allow-popups) + nucleo:altura clamped 1200 sem style
          await simPost('evento', {
            sessao: sessId,
            nome: 'cartao_app',
            dados: { id: 'card-ach-1', slug: 'achados', nome: 'Achados', urlIsolada: `${cfg.origemApp}/achados` },
          });
          const ifrCard = page.locator('#conversa .cartao-app34 iframe.cartao-app34-iframe');
          await ifrCard.waitFor({ timeout: 6000 });
          v.ok((await ifrCard.getAttribute('sandbox')) === 'allow-scripts allow-same-origin allow-forms', 'CM-22.1: cartão APP-34 mantém sandbox fechado sem popups');
          const flCard = page.frameLocator('#conversa .cartao-app34 iframe.cartao-app34-iframe');
          await flCard.locator('#bt-altura').waitFor({ timeout: 6000 });
          await flCard.locator('#bt-altura').click();
          await page.waitForFunction(() => document.querySelector('.cartao-app34 iframe.cartao-app34-iframe')?.getAttribute('data-altura-px') === '1200', { timeout: 4000 });
          v.ok((await ifrCard.getAttribute('data-altura-cartao')) === '1200', 'CM-22.5: cartão APP-34 aplicou nucleo:altura=1200 via data-altura-cartao sem style');

          // 4. Rota /conversas/nova#rascunho=<id>: limpa fragmento imediatamente via replaceState e preenche Caixa sem enviar
          const rCria = await simPost('rascunho', {
            pessoa: 'ana',
            app_slug: 'achados',
            app_nome: 'Achados',
            origem_app: cfg.origemApp,
            texto: 'Pedido por fragmento\u202E seguro',
          });
          await page.goto(`/conversas/nova#rascunho=${rCria.id}`);
          await page.locator('#vista-caixa .comp-rascunho-app:not([hidden])').waitFor({ timeout: 6000 });
          const hashPos = await page.evaluate(() => location.hash);
          v.ok(hashPos === '', `CM-22.4: fragmento #rascunho limpo imediatamente via replaceState (hash="${hashPos}")`);
          const valCaixa = await page.locator('#vista-caixa .compor textarea').inputValue();
          v.ok(valCaixa.includes('Pedido por fragmento'), 'CM-22.4: rascunho preenchido no compositor da Caixa');
        } else {
          // Modo servidor Rust TLS 1.3 real: valida /api/v1/apps/telas, 404 não-oráculo e /conversas/nova#rascunho=<id>
          const st404 = await page.evaluate(async () => {
            const r = await fetch('/api/v1/conversas/rascunhos/inexistente-onda3-nao-oraculo-0000000000/abrir', {
              method: 'POST',
              credentials: 'same-origin',
              headers: { 'Content-Type': 'application/json', 'X-Nucleo-Acao': '1' },
              body: '{}',
            });
            return r.status;
          });
          v.ok(st404 === 404, `CM-22.4 real: rascunho inexistente devolve 404 não-oráculo (${st404})`);

          if (cfg.origemApp) {
            await page.locator('#aba-apps').click();
            await page.locator('#vista-apps .app-card[data-app="achados"] [data-acao="abrir-app"]').click();
            const fl = page.frameLocator('.app-aba-wrap iframe.app-iframe');
            await fl.locator('#app-titulo').waitFor({ timeout: 10000 });
            await fl.locator('#bt-tela').click();
            await page.locator('.aba-nav', { hasText: 'Caixa' }).first().click();
            const chipCaixa = page.locator('#vista-caixa .comp-telas-barra .tela-chip-bt[data-tela-app="achados"]');
            await chipCaixa.waitFor({ timeout: 6000 });
            const chipTxt = await chipCaixa.innerText();
            v.ok(/M-73/.test(chipTxt) && /U\+202E/.test(chipTxt), `CM-22.6 real: chip contexto_tela com M-73 (${chipTxt})`);
          }

          if (cfg.rascunhoTesteId) {
            await page.goto(`/conversas/nova#rascunho=${cfg.rascunhoTesteId}`);
            await page.locator('#vista-caixa .comp-rascunho-app:not([hidden])').waitFor({ timeout: 8000 });
            const hashPos = await page.evaluate(() => location.hash);
            v.ok(hashPos === '', `CM-22.4 real: fragmento #rascunho limpo via replaceState (hash="${hashPos}")`);
            const valCaixa = await page.locator('#vista-caixa .compor textarea').inputValue();
            v.ok(valCaixa.includes('Pedido por fragmento'), 'CM-22.4 real: rascunho preenchido na Caixa sem auto-envio');
          } else {
            await page.goto('/conversas/nova#rascunho=inexistente-onda3-0000000000000000');
            await page.locator('#casca:not([hidden])').waitFor({ timeout: 8000 });
            const hashPos = await page.evaluate(() => location.hash);
            v.ok(hashPos === '', `CM-22.4 real: fragmento #rascunho limpo imediatamente (hash="${hashPos}")`);
          }
        }
      } finally {
        await ctx.close();
      }
    });

    // =========================================================================
    // PASSO 6: Fallback sem laço (CM-20.5), Espaços Salvos, Troca de área (PS-C2) e Sair (W-95)
    // =========================================================================
    await rel.passo(6, 'Fallback sem laço (CM-20.5/CM-22.1), Espaços Salvos, PS-C2 na troca de área e W-95 no sair', async (v) => {
      // 6a. Fallback sem laço quando app retorna 401 -> nucleo:sem_sessao (modo simulador)
      if (cfg.appSrv) {
        cfg.appSrv.definirModo('sem_sessao');
        const { ctx, page } = await contexto({ largura: 1440, altura: 900 });
        try {
          await entrar(page, cfg.pessoaAdm, cfg.senhaAdm);
          await page.locator('#aba-apps').click();
          await page.locator('#vista-apps .app-card[data-app="achados"] [data-acao="abrir-app"]').click();
          await page.locator('.app-aba-wrap .app-fallback-box').waitFor({ timeout: 8000 });
          v.ok((await page.locator('.app-aba-wrap iframe.app-iframe').count()) === 0, 'CM-20.5: iframe removido após nucleo:sem_sessao');
          v.ok(/Abrir em aba própria/.test(await page.locator('.app-aba-wrap .app-fallback-box').innerText()), 'exibe botão Abrir em aba própria');

          // Fecha aba e tenta abrir Achados de novo na mesma carga -> 0 novas tentativas de iframe
          await page.locator('.aba-nav', { hasText: 'Achados' }).locator('button[aria-label^="Fechar aba"]').click();
          let reqsEmbutir = 0;
          page.on('request', (r) => { if (r.url().includes('/_nucleo/embutir')) reqsEmbutir++; });
          await page.locator('#aba-apps').click();
          await page.locator('#vista-apps .app-card[data-app="achados"] [data-acao="abrir-app"]').click();
          await page.locator('.app-aba-wrap .app-fallback-box').waitFor({ timeout: 5000 });
          await esperar(200);
          v.ok(reqsEmbutir === 0, `CM-20.5: sem laço — 2ª abertura na mesma carga fez 0 tentativas de iframe (obtido ${reqsEmbutir})`);
        } finally {
          await ctx.close();
          cfg.appSrv.definirModo('ok');
        }
      }

      // 6b. Espaços Salvos + PS-C2 troca de área + W-95 sair
      const { ctx: ctx2, page: page2 } = await contexto({ largura: 1440, altura: 900 });
      try {
        await entrar(page2, cfg.pessoaAdm, cfg.senhaAdm);
        const sessAtual = await page2.evaluate(async () => (await fetch('/api/v1/sessao-web/atual', { credentials: 'same-origin' })).json());
        const navCap = !!(cfg.sim || (sessAtual && sessAtual.capacidades && sessAtual.capacidades.navegador_interno));
        const termCap = !!(cfg.sim || (sessAtual && sessAtual.capacidades && sessAtual.capacidades.terminal));
        if (navCap) {
          await page2.locator('#aba-navegador').click();
          await page2.locator('.nav-aba').first().waitFor({ timeout: 6000 });
        }
        await page2.locator('#bt-dividir-painel').click();
        await page2.locator('.split-no[data-dir="h"]').waitFor({ timeout: 4000 });
        if (termCap) {
          await abrirNovaAbaAtalho(page2, 'terminal');
          await page2.locator('.term-aba[data-term-estado="ativo"]').waitFor({ timeout: 8000 });
        }

        // Salva espaço atual
        await page2.locator('#bt-espacos').click();
        const dlgEsp = page2.locator('dialog[open]');
        await dlgEsp.waitFor({ timeout: 4000 });
        await dlgEsp.locator('form.espacos-form input.campo').fill('Setup Onda 3');
        await dlgEsp.locator('button[data-espaco-acao="salvar"]').click();
        await dlgEsp.locator('li.espaco-item', { hasText: 'Setup Onda 3' }).waitFor({ timeout: 4000 });
        await page2.keyboard.press('Escape');

        // Fecha painel dividido e restaura espaço salvo
        await page2.locator('button[aria-label="Fechar painel dividido"]').first().click();
        v.ok((await page2.locator('.split-no').count()) === 0, 'divisão fechada antes de restaurar espaço');
        await page2.locator('#bt-espacos').click();
        const dlgEsp2 = page2.locator('dialog[open]');
        await dlgEsp2.locator('li.espaco-item button[data-espaco-acao="restaurar"]').first().click();
        await page2.locator('.split-no[data-dir="h"]').waitFor({ timeout: 5000 });
        if (navCap) {
          v.ok((await page2.locator('.nav-aba[data-nav-estado="desligado"]').count()) >= 1, 'Espaço restaurado trouxe divisão e Navegador em desligado');
        }

        // Abre app no palco (quando configurado) e troca de área -> destrói iframe, navegador e terminal (PS-C2)
        if (cfg.sim || cfg.origemApp) {
          await page2.locator('#aba-apps').click();
          await page2.locator('#vista-apps .app-card[data-app="achados"] [data-acao="abrir-app"]').click();
          await page2.frameLocator('.app-aba-wrap iframe.app-iframe').locator('#app-titulo').waitFor({ timeout: 10000 });
          if (cfg.appSrv) v.ok(cfg.appSrv.sessoesAtivas() >= 1, 'sessão ativa no host cross-origin do app');
        }

        const temClientes = Array.isArray(sessAtual && sessAtual.areas) && sessAtual.areas.some((a) => a.id === 'clientes' && !a.arquivada);
        if (cfg.sim || temClientes) {
          await page2.locator('#bt-area').click();
          await page2.locator('#menu-area:not([hidden]) [data-area-id="clientes"]').click();
          if (cfg.sim) {
            await page2.locator('#vista-caixa .pedido[data-sessao="s-clientes-1"]').waitFor({ timeout: 5000 });
          } else {
            await page2.locator('#area-nome', { hasText: /Clientes/i }).waitFor({ timeout: 6000 });
          }
          v.ok((await page2.locator('iframe.app-iframe').count()) === 0, 'PS-C2: troca de área destruiu iframe do palco');
          v.ok((await page2.locator('.nav-aba').count()) === 0 && (await page2.locator('.term-aba').count()) === 0, 'PS-C2: troca de área desmontou abas de navegador e terminal');

          // Volta para trabalho, confirma espaço salvo existe
          await page2.locator('#bt-area').click();
          await page2.locator('#menu-area:not([hidden]) [data-area-id="trabalho"]').click();
          await page2.locator('#area-nome', { hasText: 'Trabalho' }).waitFor({ timeout: 6000 });
        }

        const chavesAntes = await page2.evaluate(() => Object.keys(localStorage).filter((k) => k.startsWith('nucleo.espacos.v1.')));
        v.ok(chavesAntes.length >= 1, 'nucleo.espacos.v1.* presente antes de sair');

        await page2.locator('#aba-config').click();
        await page2.locator('#vista-config [data-acao="sair-conta"]').click();
        await page2.locator('#acesso:not([hidden])').waitFor({ timeout: 8000 });
        const chavesDepois = await page2.evaluate(() => Object.keys(localStorage).filter((k) => k.startsWith('nucleo.espacos.v1.')));
        v.ok(chavesDepois.length === 0, 'W-95: sair limpou nucleo.espacos.v1.* do localStorage');
        if (cfg.appSrv) v.ok(cfg.appSrv.sessoesAtivas() === 0, 'sair revogou sessão do app cross-origin');
      } finally {
        await ctx2.close();
      }
    });

    // =========================================================================
    // PASSO 7: Matriz PS-G5 (360, 390, 430, 768, 1280, 1440 px × claro/escuro) + Mobile UX
    // =========================================================================
    await rel.passo(7, 'Matriz PS-G5 (360..1440 px × claro/escuro): 0 px overflow, < 1280 sem palco iframe, alvos mobile >= 40 px e 0 CSP/style', async (v) => {
      if (cfg.appSrv) cfg.appSrv.definirModo('ok');
      const falhasMatriz = [];
      for (const tema of ['claro', 'escuro']) {
        for (const largura of LARGURAS) {
          const altura = largura <= 430 ? 844 : largura <= 768 ? 1024 : 900;
          const { ctx, page } = await contexto({ largura, altura, tema });
          try {
            await entrar(page, cfg.pessoaAdm, cfg.senhaAdm);
            const sessAtual = await page.evaluate(async () => (await fetch('/api/v1/sessao-web/atual', { credentials: 'same-origin' })).json());
            const navCap = !!(cfg.sim || (sessAtual && sessAtual.capacidades && sessAtual.capacidades.navegador_interno));
            const termCap = !!(cfg.sim || (sessAtual && sessAtual.capacidades && sessAtual.capacidades.terminal));
            // Testa Navegador
            if (largura < 1024) {
              await page.locator('#bt-mob-menu').click();
              await page.locator('#aba-navegador').click();
            } else {
              await page.locator('#aba-navegador').click();
            }
            if (navCap) {
              await page.locator('.nav-aba').first().waitFor({ timeout: 6000 });
            } else {
              await page.locator('#vista-navegador').waitFor({ timeout: 6000 });
            }
            const ovNav = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
            if (ovNav > 0) falhasMatriz.push(`${largura}px/${tema} navegador overflow=${ovNav}px`);

            if (navCap && largura <= 430) {
              const medMob = await page.evaluate(() => {
                const bts = [...document.querySelectorAll('.nav-mob-barra > button')];
                const minH = Math.min(...bts.map((b) => Math.round(b.getBoundingClientRect().height)));
                const minW = Math.min(...bts.map((b) => Math.round(b.getBoundingClientRect().width)));
                const fsUrl = parseFloat(getComputedStyle(document.querySelector('.nav-url')).fontSize);
                return { qtd: bts.length, minW, minH, fsUrl };
              });
              if (medMob.qtd < 4 || medMob.minW < 40 || medMob.minH < 40 || medMob.fsUrl < 16) {
                falhasMatriz.push(`${largura}px/${tema} mobile nav alvos/fonte=${JSON.stringify(medMob)}`);
              }
            }

            // Testa Terminal
            if (termCap) {
              await abrirNovaAbaAtalho(page, 'terminal', largura);
              await page.locator('.term-aba[data-term-estado="ativo"]').waitFor({ timeout: 12000 });
              const ovTerm = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
              if (ovTerm > 0) falhasMatriz.push(`${largura}px/${tema} terminal overflow=${ovTerm}px`);
              // Encerra a sessão de terminal ao fim da medição para não acumular contra o teto de 8 sessões vivas
              await page.locator('.term-aba button[data-term-acao="fechar"]').click();
              await page.locator('.term-aba[data-term-estado="encerrado"]').waitFor({ timeout: 8000 });
            }

            // Testa Apps: em < 1280 px nunca monta iframe do palco (CM-20.5)
            if (largura < 1024) {
              await page.locator('#bt-mob-menu').click();
              await page.locator('#aba-apps').click();
            } else {
              await page.locator('#aba-apps').click();
            }
            if (cfg.sim || cfg.origemApp) {
              await page.locator('#vista-apps .app-card[data-app="achados"] [data-acao="abrir-app"]').waitFor({ timeout: 6000 });
              if (largura < 1280) {
                // Em < 1280 px, clicar abrir-app não deve montar iframe.app-iframe no palco
                const [pop] = await Promise.all([
                  ctx.waitForEvent('page', { timeout: 1500 }).catch(() => null),
                  page.locator('#vista-apps .app-card[data-app="achados"] [data-acao="abrir-app"]').click(),
                ]);
                if (pop) await pop.close();
                const qtdIfr = await page.locator('iframe.app-iframe').count();
                if (qtdIfr !== 0) falhasMatriz.push(`${largura}px/${tema} montou iframe.app-iframe em largura < 1280`);
              } else {
                await page.locator('#vista-apps .app-card[data-app="achados"] [data-acao="abrir-app"]').click();
                await page.locator('.app-aba-wrap iframe.app-iframe').waitFor({ timeout: 6000 });
              }
            } else {
              await page.locator('#vista-apps').waitFor({ timeout: 5000 });
            }
            const ovApp = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
            if (ovApp > 0) falhasMatriz.push(`${largura}px/${tema} apps overflow=${ovApp}px`);
          } finally {
            await ctx.close();
          }
        }
      }
      v.nota('matriz', { larguras: LARGURAS, temas: ['claro', 'escuro'], falhas: falhasMatriz });
      v.ok(falhasMatriz.length === 0, `PS-G5 matriz 0 px overflow e regras mobile/desktop: ${falhasMatriz.join('; ')}`);

      // Auditoria consolidada: 0 CSP/Trusted Types, 0 element.style, 0 console/pageerror, 0 externas, 0 HTTP >= 400 inesperados
      const csp = obsTodos.flatMap(({ obs }) => obs.csp.map((x) => `${obs.rot}: ${JSON.stringify(x)}`));
      const estilos = obsTodos.flatMap(({ obs }) => obs.estilos.map((x) => `${obs.rot}: ${x}`));
      const cons = obsTodos.flatMap(({ obs }) => obs.console.map((x) => `${obs.rot}: ${x}`));
      const rede = obsTodos.flatMap(({ obs }) => obs.rede.map((x) => `${obs.rot}: ${x}`));
      const ext = obsTodos.flatMap(({ obs }) => obs.externas.map((x) => `${obs.rot}: ${x}`));
      v.nota('auditoria', { csp: csp.length, estilos: estilos.length, console: cons.length, rede: rede.length, externas: ext.length });
      v.ok(csp.length === 0, `0 violações CSP/Trusted Types: ${csp.slice(0, 5).join(' | ')}`);
      v.ok(estilos.length === 0, `0 mutações element.style: ${estilos.slice(0, 5).join(' | ')}`);
      v.ok(cons.length === 0, `0 erros de console/pageerror: ${cons.slice(0, 5).join(' | ')}`);
      v.ok(rede.length === 0, `0 erros HTTP inesperados: ${rede.slice(0, 5).join(' | ')}`);
      v.ok(ext.length === 0, `0 requisições externas não autorizadas: ${ext.slice(0, 5).join(' | ')}`);
    });
  } finally {
    await nav.close();
    if (cfg.sim) await cfg.sim.fechar();
    if (cfg.appSrv) await cfg.appSrv.fechar();
  }

  const ok = rel.gravar();
  process.exit(ok ? 0 : 1);
}

principal().catch((e) => {
  console.error(e);
  process.exit(1);
});
