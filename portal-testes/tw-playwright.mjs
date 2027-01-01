#!/usr/bin/env node
// Suíte de aceite TW-1..TW-16 (Caderno de Tela N1, seção 6) em navegador real.
//
// Roda no HOST, fora do contêiner de desenvolvimento, com Playwright já
// instalado (o pacote não é dependência do repositório):
//
//   NODE_PATH="$(npm root -g)" node portal-testes/tw-playwright.mjs
//   PLAYWRIGHT_CHROME_PATH=/caminho/do/chrome NODE_PATH=... node portal-testes/tw-playwright.mjs
//   node portal-testes/tw-playwright.mjs --so TW-3,TW-7     (só alguns casos)
//
// - `playwright` é carregado por createRequire(import.meta.url) (respeita
//   NODE_PATH) com alternativas `playwright-core` e `@playwright/test`, ou pelo
//   caminho em PLAYWRIGHT_MODULE.
// - PLAYWRIGHT_CHROME_PATH, quando definido, vira `executablePath`.
// - Um único navegador Chromium headless por vez; cada caso abre seus próprios
//   contextos e os fecha antes do próximo.
// - O servidor simulado sobe neste processo em 127.0.0.1, porta efêmera: o
//   servidor-simulado/ embrulhado pelo n3a-servidor.mjs (rotas N3-A, SW versionado e
//   ativos em /ativos/<hex>/ como o Rust). As rotas que o servidor ainda não tem
//   vêm dos mundos já usados pelas outras suítes, ligados por ctx.route em todo
//   contexto: N4 pelo n4t-mundo.mjs (confere cada mutação contra
//   docs/api-v1.schema.json; divergência reprova o caso) e as leituras N3-B de
//   LEITURAS_FALTANDO_N3B (n3b-dados.mjs). Nada de rota à mão aqui.
// - Saída: uma linha PASS/FAIL por caso com métricas + resumo JSON; código 0
//   só se os 16 casos passarem.

import { createRequire } from 'node:module';
import { resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import http from 'node:http';

/** Rotas de controle /_sim/* que esta suíte usa (conferidas em testes/unidade.test.mjs). */
export const ROTAS_SIM_USADAS = [
  'reiniciar', 'credenciais', 'registro', 'falha', 'limpar-falhas', 'evento', 'cortar-sse', 'reconectar-sse',
  'sem-efeito', 'politica', 'conexao', 'permissao', 'tentativa', 'cenario', 'atraso-area',
];
/** Cenários de /_sim/cenario usados (conferidos em testes/unidade.test.mjs). */
export const CENARIOS_SIM_USADOS = ['historico2000', 'rajada', 'excecoes', 'saida_longa', 'binario', 'abrir-sessao-teste', 'multi_agente', 'orq_duvida'];

export const VIEWPORTS = [[360, 740], [390, 844], [430, 932], [1024, 768], [1280, 800], [1440, 900]];
const LIMITE_CROMO_PX = 120;
const LIMITE_FCP_MS = 800;
const LIMITE_ABRIR_2000_MS = 300;
const LIMITE_GZIP_KIB = 150;

// ---------------------------------------------------------------------------
// Carregamento do Playwright
// ---------------------------------------------------------------------------
function carregarPlaywright() {
  const req = createRequire(import.meta.url);
  const tentativas = [process.env.PLAYWRIGHT_MODULE, 'playwright', 'playwright-core', '@playwright/test'].filter(Boolean);
  const erros = [];
  for (const nome of tentativas) {
    try {
      const m = req(nome);
      if (m && m.chromium) return { pw: m, nome };
    } catch (e) {
      erros.push(`${nome}: ${e.code || e.message}`);
    }
  }
  throw new Error(`Playwright não encontrado (${erros.join('; ')}). Instale no host e rode com NODE_PATH apontando para a pasta global de módulos.`);
}

// ---------------------------------------------------------------------------
// Utilidades
// ---------------------------------------------------------------------------
const esperar = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * Barreira controlada para page.route (TW-13): cada requisição interceptada
 * chama aguardar() e fica retida até liberar(); presas() conta as retidas.
 */
export function barreira() {
  let soltar;
  const aberta = new Promise((r) => (soltar = r));
  let n = 0;
  let livre = false;
  return {
    aguardar() {
      n++;
      return aberta;
    },
    liberar() {
      livre = true;
      soltar();
    },
    presas: () => n,
    get livre() {
      return livre;
    },
  };
}

class Verificacao {
  constructor() {
    this.falhas = [];
    this.metricas = {};
    this.contextos = new Set(); // contextos do navegador abertos por abrir() neste caso
    this.encerrado = false; // true depois do fim do caso (inclusive por tempo limite)
  }

  /** Fecha todo contexto que o caso deixou aberto (exceção ou tempo limite). */
  async encerrar() {
    this.encerrado = true;
    const sobra = [...this.contextos];
    this.contextos.clear();
    await Promise.all(sobra.map((c) => c.close().catch(() => null)));
    return sobra.length;
  }
  ok(cond, msg) {
    if (!cond) this.falhas.push(msg);
    return !!cond;
  }
  igual(a, b, msg) {
    return this.ok(a === b, `${msg} (obtido ${JSON.stringify(a)}, esperado ${JSON.stringify(b)})`);
  }
  max(valor, limite, msg) {
    return this.ok(Number.isFinite(valor) && valor <= limite, `${msg}: ${valor} > ${limite}`);
  }
  min(valor, limite, msg) {
    return this.ok(Number.isFinite(valor) && valor >= limite, `${msg}: ${valor} < ${limite}`);
  }
  metrica(k, v) {
    this.metricas[k] = v;
  }
}

/** Script de monitoramento instalado antes de qualquer código da página. */
function monitor() {
  window.__csp = [];
  window.__estilos = [];
  document.addEventListener('securitypolicyviolation', (e) => {
    window.__csp.push({ diretiva: e.violatedDirective, bloqueado: e.blockedURI, amostra: e.sample });
  }, true);
  // qualquer escrita em element.style / atributo style aparece como mutação
  new MutationObserver((ms) => {
    for (const m of ms) {
      if (m.attributeName === 'style') window.__estilos.push(`${m.target.tagName || ''}.${(m.target.className && m.target.className.baseVal !== undefined ? m.target.className.baseVal : m.target.className) || ''}`);
    }
  }).observe(document, { attributes: true, attributeFilter: ['style'], subtree: true });
}

/** Medidas de layout na página (TW-1). Roda dentro do navegador. */
function medirLayout(opcoes) {
  const de = document.documentElement;
  const vw = de.clientWidth;
  const r = {
    overflow: de.scrollWidth - de.clientWidth,
    estouros: [],
    menorFonte: Infinity,
    fonteEl: '',
    menorCampo: Infinity,
    campoEl: '',
    alvos: [],
    menorAlvo: Infinity,
    vazamentos: [],
  };
  const visivel = (el) => {
    if (el.checkVisibility && !el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) return false;
    const b = el.getBoundingClientRect();
    return b.width > 0 && b.height > 0;
  };
  const desc = (el) => {
    const c = typeof el.className === 'string' ? el.className.trim().split(/\s+/).filter(Boolean).slice(0, 3).join('.') : '';
    return `${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : ''}${c ? `.${c}` : ''}`;
  };
  const dentroDeRolagem = (el) => {
    for (let p = el.parentElement; p && p !== document.body; p = p.parentElement) {
      const ox = getComputedStyle(p).overflowX;
      if (ox === 'auto' || ox === 'scroll' || ox === 'hidden' || ox === 'clip') return true;
    }
    return false;
  };
  const SEL_INTERATIVO = 'button, a[href], input:not([type="hidden"]), select, textarea, summary, [role="button"], [role="tab"], [role="option"], [role="menuitem"], [tabindex]:not([tabindex="-1"])';
  for (const el of document.body.querySelectorAll('*')) {
    if (!visivel(el)) continue;
    const b = el.getBoundingClientRect();
    if ((b.right > vw + 0.5 || b.left < -0.5) && !dentroDeRolagem(el)) r.estouros.push(desc(el));
    const textos = [...el.childNodes].filter((n) => n.nodeType === 3 && n.textContent.trim());
    if (textos.length) {
      const fs = parseFloat(getComputedStyle(el).fontSize);
      if (fs < r.menorFonte) {
        r.menorFonte = fs;
        r.fonteEl = desc(el);
      }
      for (const n of textos) if (/\bnull\b|\bundefined\b|\[object Object\]/.test(n.textContent)) r.vazamentos.push(`${desc(el)}: ${n.textContent.trim().slice(0, 80)}`);
    }
    if (/^(INPUT|SELECT|TEXTAREA)$/.test(el.tagName)) {
      const fs = parseFloat(getComputedStyle(el).fontSize);
      if (fs < r.menorCampo) {
        r.menorCampo = fs;
        r.campoEl = desc(el);
      }
    }
    if (opcoes.alvos && el.matches(SEL_INTERATIVO)) {
      const linkInline = el.tagName === 'A' && !!el.closest('p, li');
      if (!linkInline && el.getAttribute('role') !== 'log') {
        const menor = Math.min(b.width, b.height);
        if (menor < r.menorAlvo) r.menorAlvo = Math.round(menor * 10) / 10;
        if (b.width < 39.5 || b.height < 39.5) r.alvos.push(`${desc(el)} ${Math.round(b.width)}×${Math.round(b.height)}`);
      }
    }
  }
  r.estouros = r.estouros.slice(0, 10);
  r.alvos = r.alvos.slice(0, 12);
  return r;
}

/** Altura do cromo superior da conversa (cabeçalho + plano + faixas) — W-10. */
function medirCromo() {
  const painel = document.getElementById('conversa');
  const topo = painel && painel.querySelector('.conv-topo');
  if (!topo) return NaN;
  const base = painel.getBoundingClientRect().top;
  let fundo = topo.getBoundingClientRect().bottom;
  for (const f of painel.querySelectorAll('.conv-faixas > *')) {
    const b = f.getBoundingClientRect();
    if (b.height > 0 && f.checkVisibility && f.checkVisibility()) fundo = Math.max(fundo, b.bottom);
  }
  return Math.round((fundo - base) * 10) / 10;
}

// ---------------------------------------------------------------------------
// Execução
// ---------------------------------------------------------------------------
export async function executar(opcoes = {}) {
  const { so } = opcoes;
  const { pw, nome: modulo } = carregarPlaywright();
  const { criarServidorAppCrossOrigin } = await import('./servidor-simulado/servidor.mjs');
  const { criarServidorN3a: criarServidor } = await import('./n3a-servidor.mjs');
  const { MundoN4, ehRotaN4 } = await import('./n4t-mundo.mjs');
  const { LEITURAS_FALTANDO_N3B } = await import('./n3b-dados.mjs');
  const { medirPacote, auditar, documentosObrigatorios } = await import('./medir.mjs');
  const cor = await import('./cor.mjs');

  const sim = criarServidor();
  const base = await sim.escutar(0, '127.0.0.1');
  const mundoN4 = new MundoN4();

  /**
   * Rotas que o servidor ainda não tem (ROTAS-FALTANDO-N4T.md, ROTAS-FALTANDO-N3B.md), por ctx.route,
   * do mesmo jeito que o n4t-playwright: N4 pelo MundoN4 e as leituras N3-B. O resto segue ao simulado.
   */
  async function ligarRotasFaltando(ctx) {
    await ctx.route('**/api/v1/**', async (route) => {
      const req = route.request();
      const u = new URL(req.url());
      const metodo = req.method();
      if (metodo === 'GET' && Object.hasOwn(LEITURAS_FALTANDO_N3B, u.pathname)) {
        return route.fulfill({ status: 200, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }, body: JSON.stringify({ ok: true, ...LEITURAS_FALTANDO_N3B[u.pathname] }) });
      }
      if (!ehRotaN4(u.pathname, metodo)) return route.continue();
      let corpo = {};
      try { corpo = req.postDataJSON() || {}; } catch { corpo = {}; }
      const r = mundoN4.responderN4({ metodo, caminho: u.pathname, busca: u.search.slice(1), corpo });
      if (!r) return route.continue();
      if (r.sse !== undefined) return route.fulfill({ status: r.status, headers: { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store' }, body: r.sse });
      return route.fulfill({ status: r.status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }, body: JSON.stringify(r.json) });
    });
  }
  const host = base.replace(/^http:\/\//, '');
  const cred = sim.credenciais;

  const simPost = async (rota, corpo = {}) => {
    const r = await fetch(`${base}/_sim/${rota}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(corpo) });
    const j = await r.json();
    if (!j.ok) throw new Error(`/_sim/${rota}: ${JSON.stringify(j)}`);
    return j;
  };
  const apiNode = async (metodo, caminho, corpo) => {
    const r = await fetch(base + caminho, { method: metodo, headers: { Authorization: `Bearer ${cred.token}`, 'Content-Type': 'application/json', 'Idempotency-Key': `tw-${Date.now()}-${Math.random().toString(36).slice(2)}` }, body: corpo === undefined ? undefined : JSON.stringify(corpo) });
    return { status: r.status, json: await r.json() };
  };
  const registro = async () => (await simPost('registro')).registro;
  const ate = async (fn, ms = 5000, passo = 30) => {
    const fim = Date.now() + ms;
    for (;;) {
      const v = await fn();
      if (v) return v;
      if (Date.now() > fim) return null;
      await esperar(passo);
    }
  };
  const eventosDe = (s) => sim.mundo.eventos.filter((e) => e.sessao === s);

  const lanc = { headless: true };
  if (process.env.PLAYWRIGHT_CHROME_PATH) lanc.executablePath = process.env.PLAYWRIGHT_CHROME_PATH;
  const navegador = await pw.chromium.launch(lanc);
  const versaoNavegador = navegador.version();

  // acumuladores globais (TW-16)
  const global = { csp: 0, estilos: 0, consoleErros: 0, paginaErros: 0, externas: 0 };

  /**
   * Abre contexto + página monitorados. `aceitar`: status HTTP ≥ 400 esperados
   * no caso (erros injetados de propósito); `entrar`: cria sessão por cookie;
   * `aceitarCorteSse`: só TW-9 — tolera net::ERR_INCOMPLETE_CHUNKED_ENCODING
   * em /fluxo, efeito do corte forçado de socket pelo simulador.
   *
   * Todo contexto aberto fica registrado em `v.contextos` e o executor fecha
   * os que sobrarem em `finally` (exceção ou tempo limite), para nenhum
   * contexto residual reconectar SSE com cookie durante o caso seguinte.
   */
  async function abrir(v, { largura = 1440, altura = 900, tema = 'claro', reduzido = false, entrar = true, aceitar = [], caminho = '/', aceitarCorteSse = false, conta = cred, aparencia = null } = {}) {
    if (v.encerrado) throw new Error('caso já encerrado (tempo limite): contexto novo recusado');
    const movel = largura <= 430;
    const ctx = await navegador.newContext({
      viewport: { width: largura, height: altura },
      colorScheme: tema === 'escuro' ? 'dark' : 'light',
      reducedMotion: reduzido ? 'reduce' : 'no-preference',
      isMobile: movel,
      hasTouch: movel,
      deviceScaleFactor: movel ? 2 : 1,
      baseURL: base,
      locale: 'pt-BR',
    });
    v.contextos.add(ctx);
    await ligarRotasFaltando(ctx);
    const divergenciasAntes = mundoN4.divergencias.length;
    if (v.encerrado) {
      v.contextos.delete(ctx);
      await ctx.close().catch(() => null);
      throw new Error('caso já encerrado (tempo limite): contexto novo recusado');
    }
    await ctx.addInitScript(monitor);
    // : os TW antigos provam a vista Detalhada; a Simplificada tem roteiro próprio (conversa-simples-playwright.mjs)
    await ctx.addInitScript(() => localStorage.setItem('portal.vistaConversa', 'detalhada'));
    // Aparência guardada antes do tema.js rodar (: sem escolha, o padrão é a Grade)
    if (aparencia) await ctx.addInitScript((a) => localStorage.setItem('portal.aparencia', a), JSON.stringify(aparencia));
    const obs = { console: [], pagina: [], rede: [], externas: [], falhasReq: [], consoleTexto: [], urls: [], corteSse: 0 };
    const page = await ctx.newPage();
    const aceito = (status) => aceitar.includes(status);
    const RE_CORTE = /ERR_INCOMPLETE_CHUNKED_ENCODING/;
    const RE_FLUXO = /\/api\/v1\/(sessoes\/[^/?#]+\/)?fluxo(\?|$)/;
    const corteSseEsperado = (texto, url) => aceitarCorteSse && RE_CORTE.test(texto || '') && RE_FLUXO.test(String(url || '').replace(base, ''));
    page.on('console', (m) => {
      obs.consoleTexto.push(m.text());
      if (m.type() !== 'error') return;
      const st = /status of (\d{3})/.exec(m.text());
      if (st && aceito(Number(st[1]))) return;
      const loc = typeof m.location === 'function' ? m.location() : null;
      if (corteSseEsperado(m.text(), (loc && loc.url) || (/(https?:\/\/\S+)/.exec(m.text()) || [])[1])) {
        obs.corteSse++;
        return;
      }
      obs.console.push(m.text());
    });
    page.on('pageerror', (e) => obs.pagina.push(String(e && e.message)));
    page.on('request', (r) => {
      obs.urls.push(r.url());
      const u = r.url();
      if (!u.startsWith(base) && !u.startsWith('data:') && !u.startsWith('blob:') && u !== 'about:blank') obs.externas.push(u);
    });
    page.on('response', (r) => {
      if (r.status() >= 400 && !aceito(r.status())) obs.rede.push(`${r.status()} ${r.request().method()} ${r.url().replace(base, '')}`);
    });
    page.on('requestfailed', (r) => {
      const t = (r.failure() && r.failure().errorText) || '';
      // cancelamentos normais: SSE/hidratação abortados ao fechar a conversa ou navegar
      if (/ERR_ABORTED/.test(t) && ['fetch', 'xhr', 'document'].includes(r.resourceType())) return;
      // TW-9: corte forçado do socket SSE pelo simulador (só com a opção explícita)
      if (corteSseEsperado(t, r.url())) {
        obs.corteSse++;
        return;
      }
      obs.falhasReq.push(`${t} ${r.url().replace(base, '')}`);
    });
    if (entrar) {
      const r = await ctx.request.post(`${base}/api/v1/sessao-web/entrar`, { data: { pessoa: conta.pessoa, senha: conta.senha }, headers: { Origin: base } });
      if (r.status() !== 200) throw new Error(`login falhou: ${r.status()}`);
    }
    if (caminho !== null) {
      await page.goto(caminho);
      if (entrar) await page.locator('#casca:not([hidden])').waitFor({ timeout: 8000 });
    }
    const fechar = async () => {
      try {
        const m = await page.evaluate(() => ({ csp: window.__csp || [], estilos: window.__estilos || [] }));
        v.ok(m.csp.length === 0, `violação de CSP: ${JSON.stringify(m.csp.slice(0, 3))}`);
        v.ok(m.estilos.length === 0, `escrita em element.style / atributo style: ${m.estilos.slice(0, 3).join(', ')}`);
        global.csp += m.csp.length;
        global.estilos += m.estilos.length;
      } catch {
        // página já fechada
      }
      v.ok(obs.console.length === 0, `erro de console: ${obs.console.slice(0, 3).join(' | ')}`);
      v.ok(obs.pagina.length === 0, `erro de página: ${obs.pagina.slice(0, 3).join(' | ')}`);
      v.ok(obs.rede.length === 0, `resposta de rede ≥ 400: ${obs.rede.slice(0, 4).join(' | ')}`);
      v.ok(obs.externas.length === 0, `requisição fora da origem: ${obs.externas.slice(0, 3).join(' | ')}`);
      v.ok(obs.falhasReq.length === 0, `requisição falhou: ${obs.falhasReq.slice(0, 3).join(' | ')}`);
      const divergencias = mundoN4.divergencias.slice(divergenciasAntes);
      v.ok(divergencias.length === 0, `mutação fora do api-v1.schema.json (mundo N4): ${JSON.stringify(divergencias.slice(0, 3))}`);
      global.consoleErros += obs.console.length;
      global.paginaErros += obs.pagina.length;
      global.externas += obs.externas.length;
      v.contextos.delete(ctx);
      await ctx.close().catch(() => null);
    };
    return { ctx, page, obs, fechar };
  }

  const irParaVista = async (page, vista) => {
    const vp = page.viewportSize();
    if (vp && vp.width < 1024) {
      const mob = page.locator(`#mob-nav-${vista}`);
      if (await mob.count() && await mob.isVisible()) {
        await mob.click();
        return;
      }
      if (!(await page.locator('#rail.gaveta-aberta').count())) {
        await page.locator('#bt-mob-menu').click();
        await page.locator('#rail.gaveta-aberta').waitFor({ timeout: 3000 });
      }
      await page.locator(`#aba-${vista}`).click();
      return;
    }
    await page.locator(`#aba-${vista}`).click();
  };
  // : Conexões abre em Servidores; a lista de máquinas (VistaNos,.cartao-no) fica em
  // /conexoes/servidores/parear. Vai direto para lá pela rota da própria SPA (popstate), numa entrada
  // só na vista, como o clique na aba antigo: a recarga de nós ao entrar acontece uma vez (TW-13 conta).
  const irParaConexoes = async (page) => {
    await page.evaluate(() => {
      history.pushState(null, '', '/conexoes/servidores/parear');
      dispatchEvent(new PopStateEvent('popstate'));
    });
    await page.waitForURL('**/conexoes/servidores/parear');
  };
  const abrirSessaoNaLista = async (page, sessao) => {
    await irParaVista(page, 'conversas');
    await page.locator(`#vista-conversas .cartao-sessao[data-sessao="${sessao}"]`).click();
    await page.locator('#conversa:not([hidden]) .linha-tempo:not([aria-busy])').waitFor({ timeout: 8000 });
  };
  const compositor = (page) => page.locator('#conversa .comp-texto');
  const enviarPeloCompositor = async (page, texto) => {
    await compositor(page).fill(texto);
    await page.locator('#conversa [data-acao="enviar"]').click();
  };
  const textoLinhaTempo = (page) => page.locator('#conversa .linha-tempo').innerText();

  // =========================================================================
  // Casos
  // =========================================================================
  const casos = {};

  casos['TW-1'] = async (v) => {
    await simPost('reiniciar');
    const r = await apiNode('POST', '/api/v1/sessoes/s-login/mensagens', { texto: 'Revise o módulo de login' });
    // api-v1: { ok, resultado: { situacao, item, turno }, repetida? }
    const turnoTw1 = r.json && r.json.resultado && r.json.resultado.turno;
    v.ok(typeof turnoTw1 === 'string', 'POST /mensagens devolve resultado.turno');
    await ate(() => eventosDe('s-login').some((e) => e.nome === 'turno.fim' && e.dados.turno === turnoTw1), 8000);
    await simPost('permissao', { sessao: 's-migra' });
    let piorOverflow = 0;
    let menorFonte = Infinity;
    let menorCampo = Infinity;
    let menorAlvo = Infinity;
    let cromo390 = NaN;
    let medidas = 0;
    for (const [largura, altura] of VIEWPORTS) {
      for (const tema of ['claro', 'escuro']) {
        const { page, fechar } = await abrir(v, { largura, altura, tema });
        const rot = `${largura}×${altura} ${tema}`;
        v.igual(await page.evaluate(() => document.documentElement.getAttribute('data-tema')), tema, `${rot}: data-tema segue prefers-color-scheme`);
        const movel = largura <= 430;
        const medir = async (vista) => {
          await page.waitForTimeout(150);
          const m = await page.evaluate(medirLayout, { alvos: movel });
          medidas++;
          piorOverflow = Math.max(piorOverflow, m.overflow);
          menorFonte = Math.min(menorFonte, m.menorFonte);
          if (largura <= 720) menorCampo = Math.min(menorCampo, m.menorCampo);
          if (movel) menorAlvo = Math.min(menorAlvo, m.menorAlvo);
          v.igual(m.overflow, 0, `${rot} ${vista}: scrollWidth - clientWidth`);
          v.ok(m.estouros.length === 0, `${rot} ${vista}: elementos estourando a janela: ${m.estouros.join(', ')}`);
          v.min(m.menorFonte, 13, `${rot} ${vista}: menor fonte (${m.fonteEl})`);
          if (largura <= 720 && Number.isFinite(m.menorCampo)) v.min(m.menorCampo, 16, `${rot} ${vista}: fonte de campo (${m.campoEl})`);
          if (movel) v.ok(m.alvos.length === 0, `${rot} ${vista}: alvos < 40×40: ${m.alvos.join(', ')}`);
          v.ok(m.vazamentos.length === 0, `${rot} ${vista}: texto vazado: ${m.vazamentos.join(' | ')}`);
        };
        await page.locator('#vista-caixa .cartao-sessao').first().waitFor();
        await medir('Caixa');
        await irParaVista(page, 'conversas');
        await page.locator('#vista-conversas .cartao-sessao').first().waitFor();
        await medir('Conversas');
        await irParaVista(page, 'porti');
        await page.locator('#vista-porti .permissao').first().waitFor();
        await medir('Por ti');
        await irParaConexoes(page);
        await page.locator('#vista-conexoes .cartao-no').first().waitFor();
        await medir('Conexões');
        await abrirSessaoNaLista(page, 's-login');
        await page.locator('#conversa .turno-agente').first().waitFor();
        await medir('Conversa');
        if (largura < 1280) {
          v.ok(await page.evaluate(() => getComputedStyle(document.getElementById('conversa')).position === 'fixed'), `${rot}: conversa em tela cheia (position: fixed)`);
          v.ok(await page.evaluate(() => document.documentElement.classList.contains('trava-rolagem')), `${rot}: rolagem do documento travada`);
          v.ok(await page.locator('#conversa [data-acao="voltar"]').isVisible(), `${rot}: botão voltar visível`);
        } else {
          v.ok(await page.locator('#coluna').isVisible(), `${rot}: grade de 2 colunas com a lista visível`);
          v.ok(await page.locator('#conversa [data-acao="foco"]').isVisible(), `${rot}: botão Modo Foco`);
        }
        if (largura === 390) {
          cromo390 = await page.evaluate(medirCromo);
          v.max(cromo390, LIMITE_CROMO_PX, `${rot}: cromo superior da conversa (px)`);
          // compositor recolhido a 1 linha quando vazio e sem foco (W-10)
          v.ok(!(await page.locator('#conversa .comp-ajustes').isVisible()), `${rot}: ajustes do compositor recolhidos sem foco`);
          await compositor(page).focus();
          await page.waitForTimeout(100);
          v.ok(await page.locator('#conversa .comp-ajustes').isVisible(), `${rot}: ajustes aparecem ao focar`);
          const m = await page.evaluate(medirLayout, { alvos: true });
          v.min(m.menorCampo, 16, `${rot}: seletores do compositor com 16px (${m.campoEl})`);
          v.ok(m.alvos.length === 0, `${rot} compositor focado: alvos < 40×40: ${m.alvos.join(', ')}`);
          menorCampo = Math.min(menorCampo, m.menorCampo);
        }
        await fechar();
      }
    }
    v.metrica('medidas', medidas);
    v.metrica('overflow_max_px', piorOverflow);
    v.metrica('menor_fonte_px', menorFonte);
    v.metrica('menor_campo_px_ate_720', menorCampo);
    v.metrica('menor_alvo_px_360_430', menorAlvo);
    v.metrica('cromo_390x844_px', cromo390);
  };

  casos['TW-2'] = async (v) => {
    const css = await (await fetch(`${base}/ativos/app.css`)).text();
    const blocos = cor.extrairTokens(css);
    let menorTexto = Infinity;
    let menorGrafico = Infinity;
    let pares = 0;
    for (const tema of ['claro', 'escuro']) {
      const r = cor.avaliarPares(blocos[tema].tokens);
      for (const p of r) {
        pares++;
        v.ok(p.ok, `${tema}: ${p.frente} sobre ${p.fundo} = ${p.razao}:1 < ${p.minimo}:1`);
        if (p.tipo === 'texto') menorTexto = Math.min(menorTexto, p.razao);
        else menorGrafico = Math.min(menorGrafico, p.razao);
      }
      // conferência no navegador: tokens aplicados e conversão sRGB do próprio Chrome. Os tokens acima são os
      // do app.css (paleta Old School); com a Grade como padrão, a página abre com a Old School escolhida.
      // O AA da Grade (73 matizes, claro e escuro, sobre o config.css) fica na unidade e no TW-AP do n4t.
      const { page, fechar } = await abrir(v, { tema, aparencia: { paleta: 'oldschool', matiz: 268, cantos: 'arredondados', texto: 'padrao' } });
      const noNavegador = await page.evaluate((lista) => {
        const cs = getComputedStyle(document.documentElement);
        const c = document.createElement('canvas');
        c.width = 1;
        c.height = 1;
        const g = c.getContext('2d', { willReadFrequently: true });
        const lin = (v8) => {
          const x = v8 / 255;
          return x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4;
        };
        const lum = (tok) => {
          g.clearRect(0, 0, 1, 1);
          g.fillStyle = '#000';
          g.fillStyle = cs.getPropertyValue(tok).trim();
          g.fillRect(0, 0, 1, 1);
          const [r, gg, b] = g.getImageData(0, 0, 1, 1).data;
          return 0.2126 * lin(r) + 0.7152 * lin(gg) + 0.0722 * lin(b);
        };
        return lista.map(([f, s]) => {
          const a = lum(f);
          const b = lum(s);
          return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
        });
      }, cor.PARES_W2.map((p) => [p.frente, p.fundo]));
      r.forEach((p, i) => {
        v.ok(Math.abs(noNavegador[i] - p.razao) < 0.15, `${tema}: ${p.frente}/${p.fundo} no Chrome ${noNavegador[i].toFixed(2)} ≠ calculado ${p.razao}`);
        v.ok(noNavegador[i] >= p.minimo - 0.02, `${tema}: ${p.frente}/${p.fundo} no Chrome ${noNavegador[i].toFixed(2)}:1`);
      });
      await fechar();
    }
    const okClaro = cor.avaliarPares(blocos.claro.tokens).filter((p) => p.frente === '--ok');
    v.metrica('pares', pares);
    v.metrica('menor_texto', menorTexto);
    v.metrica('menor_grafico', menorGrafico);
    v.metrica('ok_claro', Object.fromEntries(okClaro.map((p) => [p.fundo, p.razao])));
  };

  casos['TW-3'] = async (v) => {
    await simPost('reiniciar');
    const { page, obs, fechar } = await abrir(v, { caminho: '/conexoes/servidores/parear' });
    await page.locator('#vista-conexoes .cartao-no').first().waitFor();
    const fontes = await page.evaluate(async () => {
      await Promise.all([document.fonts.load('800 21px "Bricolage Grotesque"'), document.fonts.load('400 14px "Geist"'), document.fonts.load('400 14px "Geist Mono"')]);
      await document.fonts.ready;
      return [...document.fonts].map((f) => ({ familia: f.family.replace(/"/g, ''), status: f.status }));
    });
    for (const fam of ['Bricolage Grotesque', 'Geist', 'Geist Mono']) {
      v.ok(fontes.some((f) => f.familia === fam && f.status === 'loaded'), `fonte ${fam} carregada (document.fonts)`);
    }
    const reqFontes = obs.urls.filter((u) => /\.woff2(\?|$)/.test(u));
    v.ok(reqFontes.length >= 3 && reqFontes.every((u) => u.startsWith(`${base}/ativos/`)), `fontes só da própria origem: ${reqFontes.join(', ')}`);
    v.metrica('fontes_carregadas', fontes.filter((f) => f.status === 'loaded').map((f) => f.familia));
    // sessão rodando → .ag-ativo com spinner 3×3 (8 pontos em 880ms steps); avatar <canvas> não vazio
    await apiNode('POST', '/api/v1/sessoes/s-login/mensagens', { texto: 'tarefa demorada para o avatar' });
    await page.locator('#aba-conversas').click();
    const ind = page.locator('#vista-conversas .cartao-sessao[data-sessao="s-login"] .ag-ativo');
    await ind.waitFor({ timeout: 5000 });
    const pontos = await ind.evaluate((el) => [...el.children].map((i) => {
      const cs = getComputedStyle(i);
      const b = i.getBoundingClientRect();
      return { tag: i.tagName, nome: cs.animationName, dur: cs.animationDuration, timing: cs.animationTimingFunction, atrasoMs: Math.round(parseFloat(cs.animationDelay) * 1000), w: b.width, h: b.height };
    }));
    v.igual(pontos.length, 8, '.ag-ativo com 8 pontos em grade 3×3');
    v.ok(pontos.every((b) => b.tag === 'I' && b.nome === 'orbitPasso' && b.dur === '0.88s' && b.timing === 'steps(1)' && b.w >= 2 && b.h >= 2), `8 pontos animados em 880ms steps(1, end): ${JSON.stringify(pontos)}`);
    v.igual(pontos.map((b) => b.atrasoMs).join(','), '0,-110,-220,-330,-440,-550,-660,-770', `defasagem -110ms por passo: ${pontos.map((b) => b.atrasoMs)}`);
    const pixels = await page.locator('#vista-conversas .cartao-sessao[data-sessao="s-login"] canvas.av').evaluate((c) => {
      const d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data;
      let n = 0;
      for (let i = 3; i < d.length; i += 4) if (d[i] > 0) n++;
      return { n, total: c.width * c.height, w: c.width, h: c.height, smooth: c.getContext('2d').imageSmoothingEnabled, render: getComputedStyle(c).imageRendering, raio: getComputedStyle(c).borderRadius };
    });
    v.ok(pixels.n > pixels.total * 0.5, `canvas do avatar com pixels pintados (${pixels.n}/${pixels.total})`);
    v.igual(pixels.smooth, false, 'imageSmoothingEnabled = false');
    v.igual(pixels.render, 'pixelated', 'image-rendering: pixelated');
    v.metrica('canvas_pintado', `${pixels.n}/${pixels.total}`);
    await fechar();
    // prefers-reduced-motion: animações pausadas, spinner 3×3 legível e avatar estático
    const red = await abrir(v, { reduzido: true, caminho: '/conversas' });
    const ind2 = red.page.locator('#vista-conversas .cartao-sessao[data-sessao="s-login"] .ag-ativo');
    await ind2.waitFor({ timeout: 5000 });
    const redPontos = await ind2.evaluate((el) => [...el.children].map((i) => {
      const cs = getComputedStyle(i);
      return { nome: cs.animationName, dur: cs.animationDuration, it: cs.animationIterationCount, op: parseFloat(cs.opacity) };
    }));
    v.igual(redPontos.length, 8, 'reduced-motion mantém os 8 pontos do spinner');
    v.ok(redPontos.every((p) => p.nome === 'none' || parseFloat(p.dur) <= 0.00001), `animação parada em reduced-motion: ${JSON.stringify(redPontos[0])}`);
    v.ok(redPontos[0].op >= 0.9 && redPontos[1].op >= 0.55 && redPontos.slice(2).every((p) => p.op >= 0.25), `spinner 3×3 visível em reduced-motion (sem sumir em 0.16): ${redPontos.map((p) => p.op).join(',')}`);
    const auraRed = await red.page.locator('#vista-conversas .cartao-sessao[data-sessao="s-login"] .av-casulo.est-trabalhando').evaluate((el) => {
      const cs = getComputedStyle(el, '::after');
      return { nome: cs.animationName, op: parseFloat(cs.opacity) };
    });
    v.ok(auraRed.nome === 'none' && auraRed.op >= 0.5, `aura estática e visível em reduced-motion: ${JSON.stringify(auraRed)}`);
    const quadro = () => red.page.locator('#vista-conversas .cartao-sessao[data-sessao="s-login"] canvas.av').evaluate((c) => {
      const d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data;
      let h = 0;
      for (let i = 0; i < d.length; i++) h = (h * 31 + d[i]) >>> 0;
      return h;
    });
    const q1 = await quadro();
    await red.page.waitForTimeout(700);
    v.igual(await quadro(), q1, 'avatar congelado em 1 quadro sob prefers-reduced-motion');
    v.metrica('reduzido', { ponto1: redPontos[0], aura: auraRed });
    await red.fechar();
    await apiNode('POST', '/api/v1/sessoes/s-login/parar', {});
  };

  casos['TW-4'] = async (v) => {
    await simPost('reiniciar');
    const { page, fechar } = await abrir(v, { caminho: '/conversas' });
    await page.locator('#vista-conversas [data-acao="nova-sessao"]').click();
    const dlg = page.locator('dialog[open]');
    await dlg.waitFor();
    await dlg.locator('[data-pasta]').first().waitFor({ timeout: 5000 });
    v.igual(await dlg.locator('select[name="modo"]').inputValue(), 'pergunta_sempre', 'modo padrão pergunta_sempre');
    const pastas = await dlg.locator('[data-pasta]').evaluateAll((els) => els.map((e) => e.getAttribute('data-pasta')));
    v.ok(pastas.includes('/home/ana/projetos') && pastas.includes('/srv/trabalho'), `sugestões de pastas_permitidas: ${pastas}`);
    const livres = await dlg.locator('input').evaluateAll((els) => els.filter((e) => e.type === 'url' || /url|servidor|ferrament/i.test(`${e.name} ${e.placeholder} ${e.getAttribute('aria-label') || ''}`)).length);
    v.igual(livres, 0, 'sem campo livre de URL para servidores_ferramentas');
    await dlg.locator('select[name="agente"] option').first().waitFor({ state: 'attached' });
    await dlg.locator('input[name="pasta"]').fill('/home/ana/projetos/tw4');
    await dlg.locator('[data-acao="confirmar-nova"]').click();
    await page.locator('#conversa:not([hidden]) .linha-tempo:not([aria-busy])').waitFor({ timeout: 8000 });
    const abrir_ = (await registro()).find((x) => x.metodo === 'POST' && x.caminho === '/api/v1/sessoes');
    v.ok(abrir_ && abrir_.corpo.modo && abrir_.corpo.modo.classe === 'pergunta_sempre' && !('servidores_ferramentas' in abrir_.corpo), `sessao.abrir com { classe: "pergunta_sempre" }: ${JSON.stringify(abrir_ && abrir_.corpo)}`);
    v.ok(abrir_ && /^[A-Za-z0-9._:-]{16,128}$/.test(abrir_.idempotency_key || ''), 'sessao.abrir com Idempotency-Key');
    // observa .prosa.ativa ANTES de enviar: não depende de pegar a janela do streaming
    await page.evaluate(() => {
      window.__viuProsaAtiva = false;
      const raiz = document.getElementById('conversa');
      const ver = () => {
        if (raiz.querySelector('.prosa.ativa')) {
          window.__viuProsaAtiva = true;
          mo.disconnect();
        }
      };
      const mo = new MutationObserver(ver);
      mo.observe(raiz, { subtree: true, childList: true, attributes: true, attributeFilter: ['class'] });
      ver();
    });
    const t0 = Date.now();
    await compositor(page).fill('Revise o login e rode os testes');
    await compositor(page).press('Enter');
    await page.waitForFunction(() => window.__viuProsaAtiva === true, null, { timeout: 8000 });
    v.ok(true, 'mensagem.pedaco em streaming com cursor');
    const rac = page.locator('#conversa details.raciocinio').first();
    await rac.waitFor();
    v.igual(await rac.evaluate((d) => d.open), false, 'raciocínio nasce recolhido');
    await rac.locator('summary').click();
    v.igual(await rac.evaluate((d) => d.open), true, 'raciocínio abre ao clicar');
    await page.locator('#conversa .divisor-turno').filter({ hasText: 'Turno concluído' }).waitFor({ timeout: 10000 });
    v.metrica('turno_ms', Date.now() - t0);
    v.igual(await page.locator('#conversa .prosa.ativa').count(), 0, 'turno.fim remove o cursor');
    v.ok(await page.locator('#conversa details.trilha').count() >= 1, 'leitura em trilha (.trilha)');
    v.ok(await page.locator('#conversa .dif-tabela .dif-l.posta').count() >= 1 && await page.locator('#conversa .dif-tabela .dif-l.tirada').count() >= 1, 'edição em diff com + e −');
    v.ok(await page.locator('#conversa .conta-mais').first().isVisible(), 'contagem +N −M');
    v.ok(await page.locator('#conversa .bloco-fer.terminal pre.saida').count() >= 1, 'comando em terminal');
    const plano = await page.locator('#conversa .plano-faixa').innerText();
    v.ok(/passo 3 de 3/.test(plano), `plano atualizado: ${plano}`);
    const uso = await page.locator('#conversa .uso-botao progress').evaluate((p) => ({ v: p.value, max: p.max, cls: p.className }));
    v.ok(uso.v > 0 && uso.max === 100 && uso.cls === 'uso-normal', `uso atualizado: ${JSON.stringify(uso)}`);
    const envio = (await registro()).find((x) => x.metodo === 'POST' && /\/mensagens$/.test(x.caminho));
    v.ok(envio && /^[A-Za-z0-9._:-]{16,128}$/.test(envio.idempotency_key || ''), 'sessao.enviar com Idempotency-Key');
    await fechar();
  };

  casos['TW-5'] = async (v) => {
    await simPost('reiniciar');
    // histórico longo acima, para que rolar para cima tire o cartão da vista
    for (let i = 0; i < 30; i++) await simPost('evento', { sessao: 's-login', nome: 'aviso', dados: { tipo: 'teste', de: 'motor', texto: `aviso ${i + 1} para alongar a linha do tempo` } });
    const { page, fechar } = await abrir(v);
    await abrirSessaoNaLista(page, 's-login');
    await enviarPeloCompositor(page, 'Preciso de permissão para criar notas');
    const cartao = page.locator('#conversa .permissao').last();
    await cartao.waitFor({ timeout: 6000 });
    const pedido = await cartao.getAttribute('data-pedido');
    await page.locator('#contador-porti:not([hidden])').waitFor();
    v.igual(await page.locator('#contador-porti').innerText(), '1', 'contador de Por ti = 1');
    const faixa = page.locator('#conversa .faixa-permissao');
    await page.waitForTimeout(400);
    v.ok(await faixa.isHidden(), 'sem faixa enquanto o cartão está visível');
    await page.locator('#conversa .linha-tempo').evaluate((lt) => lt.scrollTo({ top: 0 }));
    await faixa.waitFor({ state: 'visible', timeout: 4000 });
    v.ok(/1 permissão esperando/.test(await faixa.innerText()), 'faixa fixa "1 permissão esperando"');
    await faixa.locator('button').click();
    await page.waitForTimeout(700);
    v.ok(await cartao.isVisible() && !(await faixa.isVisible()), '"Ver" rola até o cartão e a faixa some');
    // aprovar em Por ti
    await page.locator('#aba-porti').click();
    const noPorTi = page.locator(`#vista-porti .permissao[data-pedido="${pedido}"]`);
    await noPorTi.waitFor();
    await noPorTi.locator('button[data-tipo="permitir_uma_vez"]').click();
    await noPorTi.locator('.perm-resultado.permitida').waitFor({ timeout: 4000 });
    await page.locator(`#conversa .permissao[data-pedido="${pedido}"] .perm-resultado.permitida`).waitFor({ timeout: 4000 });
    v.igual(await page.locator(`#conversa .permissao[data-pedido="${pedido}"] .perm-opcoes`).count(), 0, 'cartão da conversa sem botões após aprovar');
    v.ok(await page.locator('#contador-porti').isHidden(), 'contador zerado e oculto');
    await page.locator('#conversa .linha-tempo').filter({ hasText: 'criei o arquivo NOTAS.md' }).waitFor({ timeout: 5000 });
    const resp = (await registro()).find((x) => x.caminho === `/api/v1/permissoes/${pedido}/responder`);
    const ev = eventosDe('s-login').find((e) => e.nome === 'permissao.pedida' && e.dados.pedido === pedido);
    v.ok(resp && resp.corpo.resumo === ev.dados.resumo && resp.corpo.sessao === 's-login' && resp.corpo.turno === ev.dados.turno && resp.corpo.pedido === pedido && resp.corpo.opcao === 'allow_once' && !('quem' in resp.corpo), `corpo de permissao.responder: ${JSON.stringify(resp && resp.corpo)}`);
    v.ok(resp && /^[A-Za-z0-9._:-]{16,128}$/.test(resp.idempotency_key || ''), 'responder com Idempotency-Key');
    // negar na conversa
    await page.locator('#conversa .divisor-turno').last().waitFor();
    await enviarPeloCompositor(page, 'Mais uma permissão, por favor');
    await ate(() => sim.mundo.pendentesDe('s-login').length === 1, 6000);
    const p2 = sim.mundo.pendentesDe('s-login')[0].pedido;
    const c2 = page.locator(`#conversa .permissao[data-pedido="${p2}"]`);
    await c2.waitFor();
    await c2.locator('button[data-tipo="negar_uma_vez"]').click();
    await c2.locator('.perm-resultado.negada').waitFor({ timeout: 4000 });
    v.ok(/Negada/.test(await c2.locator('.perm-resultado').innerText()), 'estado negado visível');
    await page.locator('#conversa .linha-tempo').filter({ hasText: 'A ação foi negada' }).waitFor({ timeout: 5000 });
    v.ok(!eventosDe('s-login').some((e) => e.nome === 'ferramenta' && e.dados.chamada === sim.mundo.permissoes.get(p2).p.chamada && e.dados.estado === 'concluida'), 'negar impede a ação');
    v.ok(await page.locator('#contador-porti').isHidden(), 'contador oculto depois de negar');
    await fechar();
  };

  casos['TW-6'] = async (v) => {
    await simPost('reiniciar');
    const { page, fechar } = await abrir(v);
    await abrirSessaoNaLista(page, 's-login');
    await enviarPeloCompositor(page, 'Apague o arquivo oculto m73');
    const c = page.locator('#conversa .permissao').last();
    await c.waitFor({ timeout: 6000 });
    const marcas = async (loc) => loc.locator('.u-oculto').evaluateAll((els) => els.map((e) => e.textContent));
    const esperadas = ['U+061C', 'U+202E', 'U+200B', 'U+2060', 'U+0085', 'U+E0001'];
    for (const [rot, sel] of [['titulo', '.perm-titulo'], ['conteudo_cru', '.cru pre'], ['caminhos', '.perm-fora .perm-caminhos']]) {
      const m = await marcas(c.locator(sel));
      v.ok(esperadas.every((x) => m.includes(x)), `${rot}: marcadores ${m.join(' ')}`);
    }
    const cor_ = await c.locator('.u-oculto').first().evaluate((e) => ({ fundo: getComputedStyle(e).backgroundColor, texto: getComputedStyle(e).color }));
    v.ok(cor_.fundo !== 'rgba(0, 0, 0, 0)', `marcador em destaque: ${JSON.stringify(cor_)}`);
    const fer = await marcas(page.locator('#conversa details.trilha summary').filter({ hasText: 'Ler' }).last());
    v.ok(esperadas.every((x) => fer.includes(x)), `ferramenta com sinais_texto revelada: ${fer.join(' ')}`);
    const notas = await c.locator('.perm-notas').innerText();
    v.ok(/caracteres invisíveis revelados/.test(notas), 'nota com contagem de revelados');
    v.ok(/Alerta do motor/.test(notas), 'alertas extras de sinais_texto');
    v.ok(/mascarados pelo motor/.test(notas), 'nota de mascarado: true');
    v.ok(/Fora da pasta da sessão/.test(await c.locator('.perm-fora').innerText()), 'selo "Fora da pasta da sessão"');
    v.ok(await c.evaluate((el) => {
      const f = el.querySelector('.perm-fora');
      const o = el.querySelector('.perm-opcoes');
      return !!f && !!o && !!(f.compareDocumentPosition(o) & Node.DOCUMENT_POSITION_FOLLOWING);
    }), 'selo e caminhos antes dos botões');
    v.ok(/\/etc\//.test(await c.locator('.perm-fora .perm-caminhos').innerText()), 'caminho fora da pasta listado');
    // permitir_sempre_proibido: aviso e demais opções clicáveis
    await simPost('politica', { politica: { permitir_sempre_proibido: true } });
    await c.locator('button[data-tipo="permitir_sempre"]').click();
    await c.locator('.perm-aviso').waitFor({ timeout: 4000 });
    v.ok(/proíbe/.test(await c.locator('.perm-aviso').innerText()), 'aviso de permitir_sempre_proibido');
    v.ok(await c.locator('button[data-tipo="permitir_sempre"]').isDisabled(), 'opção recusada desabilitada');
    v.ok(await c.locator('button[data-tipo="permitir_uma_vez"]').isEnabled() && await c.locator('button[data-tipo="negar_uma_vez"]').isEnabled(), 'demais opções continuam clicáveis');
    // resumo_diferente: aviso e recarga da projeção
    const antes = (await registro()).filter((x) => x.caminho === '/api/v1/permissoes').length;
    await simPost('sem-efeito', { motivo: 'resumo_diferente' });
    await c.locator('button[data-tipo="negar_uma_vez"]').click();
    await c.locator('.perm-aviso.erro').filter({ hasText: 'resumo diferente' }).waitFor({ timeout: 4000 });
    await ate(async () => (await registro()).filter((x) => x.caminho === '/api/v1/permissoes').length > antes, 4000);
    v.ok((await registro()).filter((x) => x.caminho === '/api/v1/permissoes').length > antes, 'resumo_diferente recarrega GET /api/v1/permissoes');
    await c.locator('.perm-aviso').filter({ hasText: 'recarregados' }).waitFor({ timeout: 4000 });
    v.ok(await c.locator('button[data-tipo="permitir_uma_vez"]').isEnabled(), 'após recarregar, nova decisão é possível');
    // motivo terminal fecha os botões
    await simPost('sem-efeito', { motivo: 'ja_respondida' });
    await c.locator('button[data-tipo="permitir_uma_vez"]').click();
    await c.locator('.perm-resultado').waitFor({ timeout: 4000 });
    v.ok(/Outra resposta já foi aceita/.test(await c.locator('.perm-resultado').innerText()), 'motivo terminal legível');
    v.igual(await c.locator('.perm-opcoes').count(), 0, 'motivo terminal fecha os botões');
    // prazo regressivo e vencimento por último: vencer encerra o turno (e os demais pedidos dele)
    const pv = await simPost('permissao', { sessao: 's-login', opcoes: { vence_s: 5 } });
    const cv = page.locator(`#conversa .permissao[data-pedido="${pv.pedido}"]`);
    await cv.waitFor();
    const p1 = await cv.locator('.perm-prazo-txt').innerText();
    await page.waitForTimeout(2100);
    const p2 = await cv.locator('.perm-prazo-txt').innerText();
    const n1 = Number((/(\d+) s/.exec(p1) || [])[1]);
    const n2 = Number((/(\d+) s/.exec(p2) || [])[1]);
    v.ok(n2 < n1, `prazo regressivo: "${p1}" → "${p2}"`);
    await cv.locator('.perm-resultado').waitFor({ timeout: 6000 });
    v.ok(/Prazo vencido/.test(await cv.locator('.perm-resultado').innerText()), 'vencimento (permissao.encerrada) mostra motivo');
    v.igual(await cv.locator('.perm-opcoes').count(), 0, 'vencimento fecha os botões');
    await fechar();
  };

  casos['TW-7'] = async (v) => {
    await simPost('reiniciar');
    const { page, fechar } = await abrir(v);
    await abrirSessaoNaLista(page, 's-login');
    await enviarPeloCompositor(page, 'teste xss');
    await page.locator('#conversa .permissao').last().waitFor({ timeout: 6000 });
    await page.waitForTimeout(300);
    const r = await page.evaluate(() => {
      const conv = document.getElementById('conversa');
      const porTodos = (sel) => document.querySelectorAll(sel).length;
      return {
        xss: window.__xss,
        scriptsCorpo: document.body.querySelectorAll('script').length,
        imgX: porTodos('img[src="x"]'),
        onerror: [...document.querySelectorAll('*')].filter((e) => [...e.attributes].some((a) => /^on/i.test(a.name))).length,
        jsLinks: porTodos('a[href^="javascript:" i], a[href^="data:" i], a[href^="vbscript:" i], a[href^="file:" i]'),
        links: [...conv.querySelectorAll('.linha-tempo a')].map((a) => ({ href: a.getAttribute('href'), alvo: a.target, rel: a.rel })),
        texto: conv.textContent,
      };
    });
    v.igual(r.xss, undefined, 'window.__xss === undefined');
    v.igual(r.scriptsCorpo, 0, 'nenhum <script> no corpo');
    v.igual(r.imgX, 0, 'nenhum <img src=x>');
    v.igual(r.onerror, 0, 'nenhum atributo on*');
    v.igual(r.jsLinks, 0, 'nenhum link javascript:/data:/vbscript:/file:');
    v.ok(r.links.length >= 1 && r.links.every((l) => /^https?:\/\//.test(l.href) && l.alvo === '_blank' && l.rel === 'noopener noreferrer'), `links seguros: ${JSON.stringify(r.links)}`);
    for (const lit of ['<script>window.__xss=1</script>', '<img src=x onerror=window.__xss=2>', '[link](javascript:alert(1))']) v.ok(r.texto.includes(lit), `texto literal exibido: ${lit}`);
    v.ok(/<img src=x onerror=window\.__xss=3>/.test(await page.locator('#conversa .permissao').last().innerText()), 'payload em caminhos de permissao.pedida exibido como texto');
    v.metrica('xss', String(r.xss));
    await fechar();
  };

  casos['TW-8'] = async (v) => {
    await simPost('reiniciar');
    const { page, fechar } = await abrir(v);
    await abrirSessaoNaLista(page, 's-login');
    await enviarPeloCompositor(page, 'tarefa demorada');
    await page.locator('#conversa [data-acao="parar"]:visible').waitFor({ timeout: 4000 });
    v.igual(await page.locator('#conversa [data-acao="enviar"]').getAttribute('aria-label'), 'Pôr na fila', 'botão principal vira "Pôr na fila"');
    await enviarPeloCompositor(page, 'segundo pedido');
    await enviarPeloCompositor(page, 'terceiro pedido');
    const itens = page.locator('#conversa .fila .fila-item');
    await ate(async () => (await itens.count()) === 2, 4000);
    v.igual(await itens.count(), 2, 'dois pedidos na faixa da fila');
    await itens.nth(0).locator('[data-acao="editar"]').click();
    await itens.nth(0).locator('textarea').fill('segundo pedido editado');
    await itens.nth(0).locator('[data-acao="salvar"]').click();
    await page.locator('#conversa .fila .fila-item .txt').filter({ hasText: 'segundo pedido editado' }).waitFor({ timeout: 4000 });
    await itens.nth(1).locator('[data-acao="tirar"]').click();
    await ate(async () => (await itens.count()) === 1, 4000);
    v.igual(await itens.count(), 1, 'fila.tirar remove o 2º');
    await page.locator('#conversa [data-acao="parar"]').click();
    await page.locator('#conversa .fila.parada').waitFor({ timeout: 4000 });
    v.ok(/Fila parada · 1/.test(await page.locator('#conversa .fila-cab').innerText()), '"Fila parada" com contagem');
    v.ok(await page.locator('#conversa .divisor-turno').filter({ hasText: 'Turno cancelado' }).count() >= 1, 'Parar cancela o turno');
    await page.locator('#conversa [data-acao="soltar"]').click();
    await page.locator('#conversa .balao').filter({ hasText: 'segundo pedido editado' }).waitFor({ timeout: 6000 });
    v.ok(true, '"Retomar fila" entrega o pedido restante');
    const reg = await registro();
    for (const [m, re, rot] of [['PATCH', /\/fila\/[^/]+$/, 'fila.editar'], ['DELETE', /\/fila\/[^/]+$/, 'fila.tirar'], ['POST', /\/parar$/, 'sessao.parar'], ['POST', /\/fila\/soltar$/, 'fila.soltar']]) {
      const x = reg.find((y) => y.metodo === m && re.test(y.caminho));
      v.ok(x && /^[A-Za-z0-9._:-]{16,128}$/.test(x.idempotency_key || ''), `${rot} com Idempotency-Key`);
    }
    await fechar();
  };

  casos['TW-9'] = async (v) => {
    await simPost('reiniciar');
    const s = (await simPost('cenario', { nome: 'abrir-sessao-teste', titulo: 'Rajada' })).sessao;
    for (let i = 0; i < 40; i++) await simPost('evento', { sessao: s, nome: 'aviso', dados: { tipo: 'preenchimento', de: 'motor', texto: `linha ${i + 1}` } });
    // único caso com corte abrupto de socket SSE: tolera ERR_INCOMPLETE_CHUNKED_ENCODING em /fluxo
    const { page, obs, fechar } = await abrir(v, { aceitarCorteSse: true });
    await abrirSessaoNaLista(page, s);
    const r = await simPost('cenario', { nome: 'rajada', sessao: s, total: 100, corte_em: 50, intervalo_ms: 15 });
    await page.locator('#conversa .faixa').filter({ hasText: 'Reconectando' }).waitFor({ timeout: 4000 }).catch(() => null);
    await page.locator('#conversa .prosa').filter({ hasText: '[100]' }).waitFor({ timeout: 10000 });
    const texto = await page.locator('#conversa .prosa').last().innerText();
    const esperado = Array.from({ length: 100 }, (_, i) => `[${String(i + 1).padStart(3, '0')}]`).join('');
    v.igual(texto.replace(/\s+/g, ''), esperado, '100 eventos em ordem exata e sem duplicata');
    const reg = (await registro()).filter((x) => x.caminho === `/api/v1/sessoes/${s}/fluxo`);
    v.ok(reg.length >= 2 && reg.slice(1).every((x) => /^g1:\d+$/.test(x.last_event_id || '')), `reconexão com Last-Event-ID: ${reg.map((x) => x.last_event_id).join(',')}`);
    v.metrica('conexoes_sse', reg.length);
    v.metrica('turno', r.turno);
    // rolagem inteligente: espera a rolagem automática do [100] assentar antes de subir
    const lt = page.locator('#conversa .linha-tempo');
    await page.waitForTimeout(500);
    await lt.evaluate((el) => el.scrollTo({ top: 0 }));
    await page.waitForTimeout(200);
    const topo0 = await lt.evaluate((el) => el.scrollTop);
    for (let i = 0; i < 10; i++) await simPost('evento', { sessao: s, nome: 'aviso', dados: { tipo: 'novo', de: 'motor', texto: `novo ${i + 1}` } });
    await page.locator('#conversa .novas-mensagens:visible').waitFor({ timeout: 4000 });
    const topo1 = await lt.evaluate((el) => el.scrollTop);
    v.ok(Math.abs(topo1 - topo0) < 2, `posição preservada (${topo0} → ${topo1})`);
    await page.locator('#conversa .novas-mensagens').click();
    await page.waitForTimeout(800);
    const dist = await lt.evaluate((el) => el.scrollHeight - el.scrollTop - el.clientHeight);
    v.max(dist, 90, '"Novas mensagens" leva ao fim (distância px)');
    v.ok(await page.locator('#conversa .novas-mensagens').isHidden(), 'botão some no fim');
    v.metrica('cortes_sse_tolerados', obs.corteSse);
    await fechar();
  };

  casos['TW-10'] = async (v) => {
    await simPost('reiniciar');
    const { page, fechar } = await abrir(v);
    await abrirSessaoNaLista(page, 's-deps');
    await simPost('cenario', { nome: 'excecoes', sessao: 's-deps' });
    const lt = page.locator('#conversa .linha-tempo');
    await lt.locator('.faixa.erro[role="alert"]').waitFor({ timeout: 4000 });
    const t = await lt.innerText();
    v.ok(await lt.locator('.faixa.vez').filter({ hasText: 'Limite atingido' }).count() === 1 && /janela 5h/.test(t), 'limite em faixa âmbar com janela e retorno');
    v.ok(/Parada no limite/.test(await page.locator('#conversa .estado-txt').innerText()), 'estado parada_no_limite no cabeçalho');
    v.ok(/Troca: de pessoal \/ modelo-a para reserva \/ modelo-b · motivo: limite do perfil/.test(t), 'troca como nota inline');
    v.ok(await lt.locator('.faixa.vez').filter({ hasText: 'precisa de login' }).count() === 1, 'conta.estado sem login orienta login no agente');
    v.ok(await lt.locator('.faixa').filter({ hasText: 'compactado' }).count() === 1, 'aviso informativo');
    v.ok(/Intervalo omitido: 42 pedaços/.test(await lt.locator('.marca-lacuna').innerText()), 'lacuna com intervalo');
    const erro = lt.locator('.faixa.erro[role="alert"]').last();
    v.ok(/sessao\.interrompida_por_reinicio/.test(await erro.innerText()), 'erro com código estável');
    v.ok(await erro.locator('button').filter({ hasText: 'Tentar de novo' }).count() === 1, 'erro com pode_repetir mostra "Tentar de novo"');
    // evento desconhecido: ignorado (sem erro; o monitor confere console/página no fechamento)
    v.ok(!/evento\.do\.futuro|qualquer/.test(t), 'evento desconhecido não renderiza nada');
    await page.locator('#conversa button[aria-label="Ações da conversa"]').click();
    await page.locator('#conversa [data-acao="fechar-sessao"]').click();
    await page.locator('dialog[open] [data-confirmar]').click();
    await page.locator('#conversa .leitura:visible').waitFor({ timeout: 4000 });
    v.ok(await page.locator('#conversa .compositor').isHidden(), 'sessão fechada trava o compositor (modo leitura)');
    await fechar();
  };

  casos['TW-11'] = async (v) => {
    await simPost('reiniciar');
    const { page, fechar } = await abrir(v);
    await abrirSessaoNaLista(page, 's-login');
    const sl = await simPost('cenario', { nome: 'saida_longa', sessao: 's-login' });
    const bloco = page.locator(`#conversa .bloco-fer.terminal[data-chamada="${sl.chamada}"]`);
    await bloco.waitFor({ timeout: 4000 });
    const cauda = await bloco.locator('pre.saida').innerText();
    v.ok(/linha 2000 da saída completa/.test(cauda) && !/linha 1 da saída/.test(cauda), 'mostra só a cauda');
    await bloco.locator('button').filter({ hasText: 'Ver saída completa' }).click();
    await bloco.locator('pre.saida.completa').waitFor({ timeout: 4000 });
    const completa = await bloco.locator('pre.saida.completa').innerText();
    v.igual(completa.trim().split('\n').length, 2000, 'saída completa com 2000 linhas');
    v.ok((await registro()).some((x) => x.caminho === '/api/v1/sessoes/s-login/eventos' && x.metodo === 'GET'), 'carregada via GET .../eventos?saida_de=');
    await simPost('cenario', { nome: 'binario', sessao: 's-login' });
    const bin = page.locator('#conversa .bloco-fer').filter({ hasText: 'logo.png' }).last();
    await bin.waitFor({ timeout: 4000 });
    v.ok(await bin.locator('.selo').filter({ hasText: 'binário' }).count() === 1, 'etiqueta "binário"');
    v.ok(/Tamanho 20,0 KiB → 24,0 KiB/.test(await bin.innerText()), 'tamanho do binário');
    v.igual(await bin.locator('.dif-tabela').count(), 0, 'sem diff de texto para binário');
    const res = page.locator('#conversa .bloco-fer').filter({ hasText: 'dados.csv' }).last();
    v.ok(/Diff resumido/.test(await res.innerText()), 'aviso de diff resumido');
    v.ok(/\+90000/.test(await res.innerText()), 'contagem do arquivo inteiro no resumido');
    await fechar();
  };

  casos['TW-12'] = async (v) => {
    await simPost('reiniciar');
    const { page, fechar } = await abrir(v, { caminho: '/conexoes/servidores/parear', aceitar: [409] });
    const meu = page.locator('.cartao-no[data-no="no-estacao"]');
    await meu.waitFor();
    v.ok(/Sessões abertas/.test(await meu.locator('.no-detalhe').innerText()), 'no.estado detalhado para o dono');
    v.ok(await meu.locator('[data-acao="sondar"]').isEnabled() && await meu.locator('[data-acao="abrir-no"]').isEnabled(), 'sondar e abrir sessão habilitados');
    v.ok(/Versão incompatível/.test(await page.locator('.cartao-no[data-no="no-antigo"]').innerText()), 'versao_incompativel exibido');
    const alheio = page.locator('.cartao-no[data-no="no-servidor-bia"]');
    v.igual(await alheio.locator('[data-acao="abrir-no"], [data-acao="sondar"], .no-detalhe').count(), 0, 'nó alheio sem detalhe, sondar nem abrir sessão (S-22)');
    v.ok(/mesmo para administrador/.test(await alheio.innerText()), 'aviso claro para administrador');
    v.ok(await alheio.locator('[data-acao="revogar"]').count() === 1 && await alheio.locator('[data-acao="autorizados"]').count() === 1, 'administrador mantém autorizados e revogar');
    v.ok(await meu.locator('[data-autorizados]').count() === 1 && await alheio.locator('[data-autorizados]').count() === 1, 'linha "autorizados:" para dono e administrador (servidor manda a lista)');
    await meu.locator('[data-acao="sondar"]').click();
    await meu.locator('.nota[role="status"]').filter({ hasText: 'instalado' }).waitFor({ timeout: 4000 });
    // pareamento
    await page.locator('[data-acao="parear"]').first().click();
    const cod = await page.locator('.codigo-par').innerText();
    const comando = await page.locator('[data-comando]').innerText();
    v.igual(comando, `motor parear ${host} ${cod}`, 'comando posicional <executavel> parear <endereco> <codigo>');
    const tudo = await page.locator('#vista-conexoes').innerText();
    v.ok(!/curl[^\n]*\|\s*(ba)?sh|irm[^\n]*\|\s*iex/i.test(tudo), 'sem curl | sh nem irm | iex');
    v.ok(/Válido por (9:\d\d|10:00)/.test(await page.locator('.pareamento').innerText()), 'contador de validade de 10 min');
    const t = await simPost('tentativa', { codigo: cod, maquina: 'notebook-novo', usuario: 'dev' });
    const card = page.locator(`.tentativa[data-tentativa="${t.id}"]`);
    await card.waitFor({ timeout: 6000 });
    v.igual(await card.locator('.impressao').innerText(), t.impressao_digital, 'impressao_digital exata');
    v.ok(/notebook-novo/.test(await card.innerText()) && /dev/.test(await card.innerText()), 'máquina e usuário exibidos');
    await simPost('falha', { status: 409, rota: '/confirmar$', codigo: 'pareamento.impressao_divergente', mensagem: 'A impressão digital não confere.' });
    await card.locator('[data-acao="confirmar-pareamento"]').click();
    await page.locator(`.tentativa[data-tentativa="${t.id}"] .alerta[role="alert"]`).waitFor({ timeout: 4000 });
    v.ok(/HTTP 409/.test(await page.locator(`.tentativa[data-tentativa="${t.id}"] .alerta`).innerText()), 'divergência (409) exibe erro claro');
    await page.locator(`.tentativa[data-tentativa="${t.id}"] [data-acao="confirmar-pareamento"]`).click();
    const novo = page.locator('.cartao-no').filter({ hasText: 'notebook-novo' });
    await novo.waitFor({ timeout: 6000 });
    v.ok(/Conectado/.test(await novo.innerText()), 'confirmar pareia o nó');
    const conf = (await registro()).filter((x) => /\/confirmar$/.test(x.caminho)).at(-1);
    v.igual(conf && conf.corpo.impressao_digital, t.impressao_digital, 'Confirmar envia a impressão exibida');
    await novo.locator('[data-acao="revogar"]').click();
    const dlg = page.locator('dialog[open]');
    v.ok(/desparelhado/.test(await dlg.innerText()), 'revogar pede confirmação explicando a queda');
    await dlg.locator('[data-confirmar]').click();
    await page.locator('.cartao-no').filter({ hasText: 'notebook-novo' }).filter({ hasText: 'Revogado' }).waitFor({ timeout: 5000 });
    v.ok(true, 'revogar derruba o nó');
    await fechar();
    // api-v1 / S-22: usuária comum (bia) autorizada no nó de ana recebe o nó sem
    // `autorizados` e com `ultimo_estado`: vê detalhe e ações; nada de "autorizados:"
    await simPost('reiniciar');
    const contaBia = await simPost('credenciais', { pessoa: 'bia' });
    const b = await abrir(v, { caminho: '/conexoes/servidores/parear', conta: contaBia });
    const reserva = b.page.locator('.cartao-no[data-no="no-reserva"]');
    await reserva.waitFor();
    v.ok(/autorizado/.test(await reserva.locator('.selo').first().innerText()), 'selo "autorizado" sem a lista autorizados');
    v.igual(await reserva.locator('[data-autorizados]').count(), 0, 'linha "autorizados:" omitida quando o campo não vem');
    v.ok(!/autorizados:\s*(—|nenhum)/.test(await reserva.innerText()), 'sem "autorizados: —" nem lista vazia enganosa');
    v.ok(/Sessões abertas/.test(await reserva.locator('.no-detalhe').innerText()), 'autorizada vê no.estado detalhado');
    v.ok(await reserva.locator('[data-acao="sondar"]').count() === 1 && await reserva.locator('[data-acao="abrir-no"]').count() === 1, 'sondar e abrir presentes (desabilitados só por estar desconectado)');
    v.igual(await reserva.locator('[data-acao="autorizados"], [data-acao="revogar"]').count(), 0, 'não dono nem administrador: sem gerir autorizados nem revogar (S-21, S-19)');
    v.igual(await b.page.locator('.cartao-no[data-no="no-estacao"]').count(), 0, 'nó em que bia não está autorizada nem aparece');
    v.ok(await b.page.locator('.cartao-no[data-no="no-servidor-bia"] [data-autorizados]').count() === 1, 'dona vê a lista do próprio nó');
    await b.fechar();
  };

  casos['TW-13'] = async (v) => {
    const combos = [[390, 844, 'claro'], [390, 844, 'escuro'], [1440, 900, 'claro'], [1440, 900, 'escuro']];
    let verificados = 0;
    for (const [largura, altura, tema] of combos) {
      const rot = `${largura}×${altura} ${tema}`;
      // vazio
      await simPost('reiniciar', { cenario: 'vazio' });
      let a = await abrir(v, { largura, altura, tema });
      await a.page.locator('#vista-caixa .vazio').waitFor();
      v.ok(/Nenhum pedido ainda/.test(await a.page.locator('#vista-caixa .vazio').innerText()) && await a.page.locator('#vista-caixa .vazio canvas.av').count() === 1, `${rot}: Caixa vazia com avatar dormindo`);
      await irParaVista(a.page, 'conversas');
      await a.page.locator('#vista-conversas .vazio').waitFor();
      v.ok(/Nenhuma conversa ainda/.test(await a.page.locator('#vista-conversas .vazio').innerText()) && await a.page.locator('#vista-conversas .vazio canvas.av').count() === 1, `${rot}: Conversas vazia com avatar dormindo`);
      v.ok(await a.page.locator('#vista-conversas .vazio button').filter({ hasText: 'Nova conversa' }).count() === 1, `${rot}: ação primária no vazio`);
      await irParaVista(a.page, 'porti');
      v.ok(/Nada esperando por ti agora/.test(await a.page.locator('#vista-porti').innerText()), `${rot}: Por ti vazia`);
      await irParaConexoes(a.page);
      await a.page.locator('#vista-conexoes .vazio').waitFor();
      v.ok(/Nenhuma máquina pareada/.test(await a.page.locator('#vista-conexoes .vazio').innerText()), `${rot}: Conexões vazia com "Parear máquina"`);
      await a.fechar();
      verificados++;
      // carregando: as respostas ficam presas numa barreira e só são liberadas
      // DEPOIS de conferir aria-busy em Caixa, Conexões e Por ti (sem atraso fixo)
      await simPost('reiniciar');
      a = await abrir(v, { largura, altura, tema, caminho: null });
      const RE_LISTAS = /\/api\/v1\/(sessoes|permissoes|nos)(\?|$)/;
      const RE_EVENTOS = /\/api\/v1\/sessoes\/s-login\/eventos/;
      const listas = barreira();
      const eventos = barreira();
      try {
        await a.page.route(RE_LISTAS, async (route) => {
          await listas.aguardar();
          await route.continue().catch(() => null);
        });
        await a.page.goto('/', { waitUntil: 'domcontentloaded' });
        const busy = (vista) => a.page.locator(`#${vista} [aria-busy="true"][aria-label="Carregando"]`).first();
        v.ok(await busy('vista-caixa').waitFor({ timeout: 4000 }).then(() => true, () => false), `${rot}: Caixa carregando com aria-busy`);
        await irParaConexoes(a.page);
        v.ok(await busy('vista-conexoes').waitFor({ timeout: 4000 }).then(() => true, () => false), `${rot}: Conexões carregando`);
        await irParaVista(a.page, 'porti');
        v.ok(await busy('vista-porti').waitFor({ timeout: 4000 }).then(() => true, () => false), `${rot}: Por ti carregando`);
        // C-F2 / M-1: os pendentes saem depois da lista de sessões da área (filtram por ela), então
        // ficam presas sessoes e nos; permissoes nem saiu e o Por ti segue "carregando".
        v.ok(listas.presas() >= 2, `${rot}: respostas de sessoes/nos retidas durante a verificação (${listas.presas()})`);
        listas.liberar();
        await a.page.unroute(RE_LISTAS);
        await a.page.route(RE_EVENTOS, async (route) => {
          await eventos.aguardar();
          await route.continue().catch(() => null);
        });
        await a.page.goto('/sessoes/s-login', { waitUntil: 'domcontentloaded' });
        v.ok(await a.page.locator('#conversa .linha-tempo[aria-busy="true"] [aria-label="Carregando"]').waitFor({ timeout: 4000 }).then(() => true, () => false), `${rot}: Conversa carregando`);
        eventos.liberar();
        await a.page.locator('#conversa .linha-tempo:not([aria-busy])').waitFor({ timeout: 5000 });
        await a.page.unroute(RE_EVENTOS);
      } finally {
        listas.liberar();
        eventos.liberar();
      }
      await a.fechar();
      // erro em cada vista (503 com "Tentar de novo")
      a = await abrir(v, { largura, altura, tema, caminho: null, aceitar: [503] });
      // Conexões recarrega ao entrar na aba: a falha vale para a carga inicial e para essa recarga
      for (const [rota, vezes] of [['^/api/v1/sessoes$', 1], ['^/api/v1/permissoes$', 1], ['^/api/v1/nos$', 2]]) await simPost('falha', { status: 503, rota, codigo: 'servidor.indisponivel', mensagem: 'Serviço indisponível agora.', pode_repetir: true, vezes });
      await a.page.goto('/');
      const erroS = a.page.locator('#vista-caixa .bloco-erro[role="alert"]');
      await erroS.waitFor({ timeout: 4000 });
      v.ok(/HTTP 503/.test(await erroS.innerText()), `${rot}: Caixa com erro + código`);
      await erroS.locator('button').filter({ hasText: 'Tentar de novo' }).click();
      await a.page.locator('#vista-caixa .cartao-sessao').first().waitFor({ timeout: 4000 });
      await irParaVista(a.page, 'porti');
      const erroP = a.page.locator('#vista-porti .bloco-erro[role="alert"]');
      await erroP.waitFor({ timeout: 4000 });
      await erroP.locator('button').filter({ hasText: 'Tentar de novo' }).click();
      await a.page.locator('#vista-porti .porti-parada, #vista-porti .vazio').first().waitFor({ timeout: 4000 });
      await irParaConexoes(a.page);
      const erroN = a.page.locator('#vista-conexoes .bloco-erro[role="alert"]');
      await erroN.waitFor({ timeout: 4000 });
      await erroN.locator('button').filter({ hasText: 'Tentar de novo' }).click();
      await a.page.locator('#vista-conexoes .cartao-no').first().waitFor({ timeout: 4000 });
      v.ok(true, `${rot}: erro + "Tentar de novo" em Caixa, Por ti e Conexões`);
      await a.fechar();
      // 403 / 404 na conversa
      a = await abrir(v, { largura, altura, tema, caminho: '/sessoes/s-bia', aceitar: [403, 404] });
      await a.page.locator('#conversa .bloco-erro[role="alert"]').waitFor({ timeout: 4000 });
      v.ok(/permissão/.test(await a.page.locator('#conversa .bloco-erro').innerText()) && /HTTP 403/.test(await a.page.locator('#conversa .bloco-erro').innerText()), `${rot}: 403 na conversa`);
      await a.page.goto('/sessoes/nao-existe');
      await a.page.locator('#conversa .bloco-erro[role="alert"]').waitFor({ timeout: 4000 });
      v.ok(/HTTP 404/.test(await a.page.locator('#conversa .bloco-erro').innerText()), `${rot}: 404 na conversa`);
      await a.fechar();
      // 413, 503 no_desconectado (texto preservado) e 202 no compositor
      a = await abrir(v, { largura, altura, tema, aceitar: [413, 503] });
      await abrirSessaoNaLista(a.page, 's-login');
      // Rodada 004: a palavra contínua é longa mas realista (2.000 caracteres);
      // o limite de bytes é testado com texto com espaços (204.000 bytes UTF-8).
      // 200.001 caracteres sem espaço travavam o shaping do Blink.
      const enviarNaTela = async (o) => {
        const vp = a.page.viewportSize();
        const bt = await a.page.locator('#conversa [data-acao="enviar"]').boundingBox();
        const ta = await compositor(a.page).boundingBox();
        const dentro = !!bt && bt.x >= 0 && bt.y >= 0 && bt.x + bt.width <= vp.width + 0.5 && bt.y + bt.height <= vp.height + 0.5;
        v.ok(dentro, `${rot}: ${o} — Enviar inteiro dentro da viewport (${bt && Math.round(bt.x + bt.width)} ≤ ${vp.width})`);
        v.ok(!!ta && ta.x + ta.width <= vp.width + 0.5, `${rot}: ${o} — campo não alarga a linha (${ta && Math.round(ta.x + ta.width)})`);
        if (largura === 390) v.metrica(`enviar_right_${tema}_${o.split(' ')[0]}`, bt ? Math.round(bt.x + bt.width) : null);
      };
      await compositor(a.page).fill('x'.repeat(2000));
      await enviarNaTela('palavra contínua de 2.000 caracteres');
      const grande = 'texto longo '.repeat(17000);
      v.igual(Buffer.byteLength(grande, 'utf8'), 204000, `${rot}: texto de teste acima do limite (bytes UTF-8)`);
      const t0 = Date.now();
      await compositor(a.page).fill(grande);
      v.metrica(`fill_204000_ms_${largura}_${tema}`, Date.now() - t0);
      await enviarNaTela('texto de 204.000 bytes');
      await a.page.locator('#conversa [data-acao="enviar"]').click();
      v.ok(/limite é 200\.000 bytes/.test(await a.page.locator('#conversa .compositor .alerta').innerText()), `${rot}: validação prévia de 200.000 bytes`);
      v.igual(await compositor(a.page).inputValue(), grande, `${rot}: texto acima do limite fica no campo para editar`);
      await simPost('falha', { status: 413, rota: '/s-login/mensagens$', codigo: 'pedido.grande_demais', mensagem: 'O corpo passa do limite aceito.' });
      await compositor(a.page).fill('texto aceito localmente');
      await a.page.locator('#conversa [data-acao="enviar"]').click();
      await a.page.locator('#conversa .compositor .alerta').filter({ hasText: 'pedido.grande_demais' }).waitFor({ timeout: 4000 });
      v.ok(true, `${rot}: 413 do servidor com feedback`);
      await simPost('falha', { status: 503, rota: '/s-login/mensagens$', codigo: 'no_desconectado', mensagem: 'O nó não está conectado agora.', pode_repetir: true });
      const rascunho = `rascunho que não pode sumir ${tema} ${largura}`;
      await compositor(a.page).fill(rascunho);
      await a.page.locator('#conversa [data-acao="enviar"]').click();
      await a.page.locator('#conversa .compositor .alerta').filter({ hasText: 'fora do ar' }).waitFor({ timeout: 4000 });
      v.igual(await compositor(a.page).inputValue(), rascunho, `${rot}: 503 no_desconectado preserva o texto`);
      await a.page.locator('#conversa .compositor .alerta button').filter({ hasText: 'Tentar de novo' }).click();
      await a.page.locator('#conversa .balao').filter({ hasText: rascunho }).waitFor({ timeout: 6000 });
      await a.page.locator('#conversa .divisor-turno').last().waitFor({ timeout: 8000 });
      await ate(() => sim.mundo.sessoes.get('s-login').estado === 'livre', 8000);
      await simPost('falha', { status: 202, rota: '/s-login/mensagens$' });
      await compositor(a.page).fill('aceito com 202');
      await a.page.locator('#conversa [data-acao="enviar"]').click();
      await a.page.locator('.aviso-flutua').filter({ hasText: 'aceito pelo nó' }).waitFor({ timeout: 4000 });
      await a.page.locator('#conversa .balao').filter({ hasText: 'aceito com 202' }).waitFor({ timeout: 6000 });
      v.ok(true, `${rot}: 202 Accepted confirma e acompanha pelo SSE`);
      v.igual((await registro()).filter((x) => /\/s-login\/mensagens$/.test(x.caminho) && x.corpo && x.corpo.texto === 'aceito com 202').length, 1, `${rot}: 202 sem reenvio com chave nova`);
      await a.fechar();
      // 401 → tela de acesso requerido e novo login
      a = await abrir(v, { largura, altura, tema, aceitar: [401] });
      // A falha vale até a tela de acesso aparecer: com `vezes: 1`, a carga de /permissoes da abertura
      // (que pode chegar depois da casca visível) gastava a falha antes do reload e a casca voltava.
      await simPost('falha', { status: 401, rota: '^/api/v1/permissoes$', codigo: 'acesso.requerido', mensagem: 'Acesso requerido.', vezes: 1e6 });
      await a.page.reload();
      await a.page.locator('#acesso:not([hidden]) h1').filter({ hasText: 'Entrar no CorpPane' }).waitFor({ timeout: 5000 });
      v.ok(await a.page.locator('#casca').isHidden(), `${rot}: 401 limpa a casca`);
      await simPost('limpar-falhas');
      await a.page.locator('#acesso input[name="pessoa"]').fill(cred.pessoa);
      await a.page.locator('#acesso input[name="senha"]').fill(cred.senha);
      await a.page.locator('#acesso form button[type="submit"]').first().click();
      await a.page.locator('#casca:not([hidden])').waitFor({ timeout: 5000 });
      v.ok(true, `${rot}: login pelo formulário volta à casca`);
      await a.fechar();
      verificados++;
    }
    v.metrica('combinacoes', verificados / 2);
  };

  casos['TW-14'] = async (v) => {
    await simPost('reiniciar');
    const { page, fechar } = await abrir(v);
    await page.locator('#aba-caixa').focus();
    await page.keyboard.press('Control+K');
    const busca = page.locator('dialog.busca[open]');
    await busca.waitFor({ timeout: 3000 });
    v.ok(await busca.locator('input[type="search"]').evaluate((e) => e === document.activeElement), 'Ctrl K abre a busca com foco no campo');
    await page.keyboard.type('login');
    v.ok(await busca.locator('[data-sessao="s-login"]').count() === 1, 'busca filtra conversas');
    await page.keyboard.press('Escape');
    await busca.waitFor({ state: 'detached', timeout: 3000 });
    v.igual(await page.evaluate(() => document.activeElement && document.activeElement.id), 'aba-caixa', 'Escape fecha a busca e devolve o foco');
    await abrirSessaoNaLista(page, 's-login');
    const ta = compositor(page);
    await ta.click();
    await page.keyboard.type('/');
    const menu = page.locator('#conversa .comandos-menu');
    await menu.waitFor({ state: 'visible', timeout: 3000 });
    const ops = await menu.locator('[role="option"] .nome').allInnerTexts();
    v.ok(['/revisar', '/testar', '/resumir'].every((x) => ops.includes(x)), `"/" abre comandos de sessao.info: ${ops}`);
    await page.keyboard.press('ArrowDown');
    await page.keyboard.press('Enter');
    v.igual(await ta.inputValue(), '/testar ', 'escolher comando com teclado');
    await ta.fill('');
    await page.keyboard.type('/');
    await menu.waitFor({ state: 'visible' });
    await page.keyboard.press('Escape');
    v.ok(await menu.isHidden(), 'Escape fecha o menu de comandos');
    await ta.fill('linha 1');
    const antes = (await registro()).filter((x) => /\/mensagens$/.test(x.caminho)).length;
    await ta.press('Shift+Enter');
    await page.keyboard.type('linha 2');
    v.igual(await ta.inputValue(), 'linha 1\nlinha 2', 'Shift+Enter quebra linha');
    v.igual((await registro()).filter((x) => /\/mensagens$/.test(x.caminho)).length, antes, 'Shift+Enter não envia');
    await ta.press('Enter');
    await ate(async () => (await registro()).some((x) => /\/mensagens$/.test(x.caminho) && x.corpo && x.corpo.texto === 'linha 1\nlinha 2'), 3000);
    v.ok((await registro()).some((x) => /\/mensagens$/.test(x.caminho) && x.corpo && x.corpo.texto === 'linha 1\nlinha 2'), 'Enter envia no desktop');
    const btMenu = page.locator('#conversa button[aria-label="Ações da conversa"]');
    await btMenu.click();
    await page.locator('#conversa .menu[role="menu"]:visible').waitFor();
    await page.keyboard.press('Escape');
    v.ok(await page.locator('#conversa .menu[role="menu"]').isHidden(), 'Escape fecha o menu da conversa');
    v.ok(await btMenu.evaluate((b) => b === document.activeElement), 'foco volta ao botão do menu');
    const btNova = page.locator('#vista-conversas [data-acao="nova-sessao"]');
    await btNova.click();
    await page.locator('dialog[open]').waitFor();
    await page.keyboard.press('Escape');
    await page.locator('dialog[open]').waitFor({ state: 'detached', timeout: 3000 });
    v.ok(await btNova.evaluate((b) => b === document.activeElement), 'Escape fecha diálogo e devolve o foco');
    await fechar();
    // celular: Escape fecha a conversa em tela cheia e devolve o foco ao cartão
    const m = await abrir(v, { largura: 390, altura: 844 });
    const cartao = m.page.locator('#vista-caixa .cartao-sessao[data-sessao="s-login"]');
    await cartao.click();
    await m.page.locator('#conversa:not([hidden]) .linha-tempo:not([aria-busy])').waitFor();
    await m.page.keyboard.press('Escape');
    await m.page.locator('#conversa').waitFor({ state: 'hidden', timeout: 3000 });
    v.ok(await cartao.evaluate((b) => b === document.activeElement), 'Escape fecha a conversa no celular e devolve o foco');
    // Rodada 004: o re-render agendado da lista (setTimeout 50 ms) não tira o
    // foco do cartão quando a ordem não mudou
    await m.page.waitForTimeout(200);
    v.ok(await cartao.evaluate((b) => b === document.activeElement), 'foco continua no cartão depois do re-render da lista');
    await m.fechar();
  };

  casos['TW-15'] = async (v) => {
    await simPost('reiniciar');
    const h = await simPost('cenario', { nome: 'historico2000' });
    v.igual(h.eventos, 2000, 'sessão com 2.000 eventos');
    const { page, fechar } = await abrir(v);
    await page.locator(`#vista-caixa .cartao-sessao[data-sessao="${h.sessao}"]`).waitFor();
    const ms = await page.evaluate(async (id) => {
      const t0 = performance.now();
      document.querySelector(`#vista-caixa .cartao-sessao[data-sessao="${id}"]`).click();
      await new Promise((ok) => {
        const tique = () => {
          const lt = document.querySelector('#conversa .linha-tempo');
          if (lt && !lt.hasAttribute('aria-busy') && lt.querySelector('.turno-agente, .balao')) requestAnimationFrame(() => ok());
          else requestAnimationFrame(tique);
        };
        tique();
      });
      return performance.now() - t0;
    }, h.sessao);
    v.metrica('abrir_2000_ms', Math.round(ms));
    v.max(ms, LIMITE_ABRIR_2000_MS, 'abertura de 2.000 eventos até a primeira pintura (ms)');
    const anteriores = page.locator('#conversa .lt-anteriores');
    v.ok(await anteriores.isVisible(), '"Carregar mensagens anteriores" com lote inicial enxuto');
    let lotes = 0;
    // lote de 24 itens (rodada 004): ~37 lotes para os ~888 itens de 2.000 eventos
    while (await anteriores.isVisible() && lotes < 120) {
      await anteriores.click();
      lotes++;
    }
    v.ok(await anteriores.isHidden(), 'todos os lotes antigos carregados sob demanda');
    v.metrica('lotes_antigos', lotes);
    const quadro = await page.locator('#conversa .linha-tempo').evaluate(async (lt) => {
      lt.scrollTop = 0;
      // Rodada 005: o salto de volta do fim (scrollHeight) até 0 não entra no
      // 1º quadro medido. O rAF do quadro N roda antes da pintura de N (a do
      // salto); o 2º rAF roda no quadro N+1, com o salto já pintado.
      await new Promise((r) => requestAnimationFrame(r));
      await new Promise((r) => requestAnimationFrame(r));
      let pior = 0;
      let antes = performance.now();
      while (lt.scrollTop + lt.clientHeight < lt.scrollHeight - 2) {
        lt.scrollTop += Math.max(200, lt.clientHeight * 0.8);
        await new Promise((r) => requestAnimationFrame(r));
        const t = performance.now();
        pior = Math.max(pior, t - antes);
        antes = t;
      }
      return pior;
    });
    v.metrica('pior_quadro_rolagem_ms', Math.round(quadro));
    v.max(quadro, 100, 'rolagem do topo ao fim sem travar (pior quadro, ms)');
    await fechar();
    // FCP da primeira pintura
    const f = await abrir(v, { caminho: null });
    await f.page.goto('/', { waitUntil: 'load' });
    const fcp = await f.page.evaluate(() => new Promise((ok) => {
      const e = performance.getEntriesByName('first-contentful-paint')[0];
      if (e) return ok(e.startTime);
      new PerformanceObserver((l) => ok(l.getEntries()[0].startTime)).observe({ type: 'paint', buffered: true });
    }));
    v.metrica('fcp_ms', Math.round(fcp));
    v.max(fcp, LIMITE_FCP_MS, 'primeira pintura (FCP, ms)');
    await f.fechar();
    // peso comprimido real servido pelo servidor (gzip) e medido no disco
    const pacote = medirPacote();
    let servido = 0;
    for (const a of pacote.arquivos) {
      const caminho = a.arquivo === 'index.html' ? '/' : a.arquivo === 'manifest.webmanifest' ? '/manifest.webmanifest' : `/${a.arquivo}`;
      servido += await new Promise((ok, falha) => {
        http.get(`${base}${caminho}`, { headers: { 'Accept-Encoding': 'gzip' } }, (res) => {
          let n = 0;
          res.on('data', (c) => (n += c.length));
          res.on('end', () => ok(n));
        }).on('error', falha);
      });
    }
    v.metrica('gzip_kib_disco', Number(pacote.gzipKiB.toFixed(2)));
    v.metrica('gzip_kib_servido', Number((servido / 1024).toFixed(2)));
    v.max(pacote.gzipKiB, LIMITE_GZIP_KIB, 'pacote inicial gzip (KiB, disco)');
    v.max(servido / 1024, LIMITE_GZIP_KIB, 'pacote inicial gzip (KiB, servido)');
  };

  casos['TW-16'] = async (v) => {
    const aud = auditar();
    v.igual(aud.violacoes.length, 0, `auditoria estática: ${aud.violacoes.slice(0, 5).map((x) => `${x.regra} ${x.arquivo}:${x.linha}`).join(' | ')}`);
    const docs = documentosObrigatorios();
    v.ok(docs.LICENSE && docs['PROVENANCE.md'] && docs['THIRD-PARTY-NOTICES.md'] && Object.values(docs.ofl).every(Boolean), `documentos e licenças OFL: ${JSON.stringify(docs)}`);
    // token Bearer só em memória (W-13)
    await simPost('reiniciar');
    const a = await abrir(v, { entrar: false, aceitar: [401] });
    await a.page.locator('#acesso:not([hidden])').waitFor();
    await a.page.locator('#acesso details summary').click();
    await a.page.locator('#acesso input[name="token"]').fill(cred.token);
    await a.page.locator('#acesso form[aria-label="Entrar com token"] button[type="submit"]').click();
    await a.page.locator('#casca:not([hidden])').waitFor({ timeout: 5000 });
    const pedidosApi = [];
    a.page.on('request', (r) => {
      if (r.url().includes('/api/v1/')) pedidosApi.push({ url: r.url(), auth: r.headers().authorization || '' });
    });
    await abrirSessaoNaLista(a.page, 's-login');
    // o SSE abre depois da 1ª pintura (TW-15): espera o /fluxo sair antes de trocar de vista
    await ate(() => pedidosApi.some((p) => /\/fluxo$/.test(p.url)), 5000);
    await irParaConexoes(a.page);
    await a.page.locator('#vista-conexoes .cartao-no').first().waitFor();
    await a.page.locator('#aba-porti').click();
    const arm = await a.page.evaluate(() => ({ local: Object.keys(localStorage).map((k) => [k, localStorage.getItem(k)]), sessao: sessionStorage.length, url: location.href }));
    const chavePermitida = (k) => ['portal.tema', 'portal.aparencia', 'portal.pastas', 'portal.chatLarg', 'portal.vistaConversa', 'nucleo.rail', 'nucleo.lat', 'nucleo.latW'].includes(k) || /^nucleo\.abas\.v1\.[a-z0-9._-]{1,64}\.[a-z0-9-]{1,31}$/.test(k);
    v.ok(arm.local.every(([k]) => chavePermitida(k)), `localStorage só com preferências não sensíveis: ${JSON.stringify(arm.local.map(([k]) => k))}`);
    v.ok(!JSON.stringify(arm.local).includes(cred.token), 'token fora do localStorage');
    v.igual(arm.sessao, 0, 'sessionStorage vazio');
    v.ok(!arm.url.includes(cred.token) && !a.obs.urls.some((u) => u.includes(cred.token)), 'token fora de URLs');
    v.ok(!a.obs.consoleTexto.some((t) => t.includes(cred.token)), 'token fora do console');
    v.igual(await a.page.locator('#acesso input[name="token"]').count(), 0, 'campo de token descartado após entrar');
    v.ok(pedidosApi.length > 0 && pedidosApi.every((p) => p.auth === `Bearer ${cred.token}`), 'Authorization: Bearer em HTTP e SSE');
    v.ok(pedidosApi.some((p) => /\/fluxo$/.test(p.url)), 'SSE lido por fetch com Authorization');
    const sem = (await registro()).filter((x) => /\/fluxo$/.test(x.caminho));
    v.ok(sem.length > 0 && sem.every((x) => x.autorizacao === 'bearer'), 'servidor recebeu o fluxo com Bearer');
    const vaz = await a.page.evaluate(medirLayout, { alvos: false });
    v.ok(vaz.vazamentos.length === 0, `texto null/undefined/[object Object] visível: ${vaz.vazamentos.join(' | ')}`);
    await a.fechar();
    v.metrica('violacoes_estaticas', aud.violacoes.length);
    v.metrica('csp_suite', global.csp);
    v.metrica('style_suite', global.estilos);
    v.metrica('console_suite', global.consoleErros);
    v.metrica('externas_suite', global.externas);
    v.ok(global.csp === 0 && global.estilos === 0 && global.externas === 0, 'zero CSP, element.style e requisição externa na suíte inteira');
  };

  // =========================================================================
  // Casos N1b (TW-17..TW-22)
  // =========================================================================
  casos['TW-17'] = async (v) => {
    await simPost('reiniciar');
    const { page, fechar } = await abrir(v, { largura: 1440, altura: 900 });
    v.igual(await page.title(), 'CorpPane', 'título da página é CorpPane');
    v.igual((await page.locator('#marca .marca-nome').innerText()).trim(), 'CorpPane', 'wordmark CorpPane');
    for (const id of ['aba-caixa', 'aba-porti', 'aba-subir', 'aba-conversas', 'aba-equipe', 'aba-agenda', 'aba-conhecimento', 'aba-arquivos', 'aba-navegador', 'aba-terminal', 'aba-apps', 'aba-conexoes', 'aba-config']) {
      v.ok(await page.locator(`#${id}`).isVisible(), `#${id} visível na rail em 1440px`);
    }
    const railTxt = await page.locator('#rail').innerText();
    v.ok(!/\bPortal\b|\bSessões\b|\bNós\b/.test(railTxt), `rail sem rótulos antigos: ${railTxt.replace(/\s+/g, ' ')}`);
    // Popover de máquinas (.topo-maq)
    await page.locator('#bt-nos-topo').click();
    await page.locator('#pop-maquinas:not([hidden])').waitFor({ timeout: 3000 });
    v.ok(/estacao-ana/.test(await page.locator('#pop-maquinas').innerText()), 'popover lista máquina real');
    await page.keyboard.press('Escape');
    await page.locator('#pop-maquinas').waitFor({ state: 'hidden', timeout: 3000 });
    // Menu pessoa (.pessoa)
    await page.locator('#bt-pessoa').click();
    await page.locator('#menu-pessoa:not([hidden])').waitFor({ timeout: 3000 });
    v.ok(/Ana/.test(await page.locator('#menu-pessoa').innerText()), 'menu mostra nome real da conta');
    await page.keyboard.press('Escape');
    // Paleta Ctrl K com grupos reais
    await page.keyboard.press('Control+K');
    const dlg = page.locator('dialog.busca[open]');
    await dlg.waitFor({ timeout: 3000 });
    const grupos = await dlg.locator('.busca-grupo h3').allInnerTexts();
    for (const g of ['AÇÕES', 'ÁREAS', 'IR PARA', 'CONVERSAS', 'AGENTES EM USO']) {
      v.ok(grupos.some((x) => x.toUpperCase() === g), `grupo "${g}" presente na paleta Ctrl K (${grupos.join(', ')})`);
    }
    v.ok((await dlg.locator('canvas.av').count()) >= 1, 'paleta Ctrl K renderiza avatares 16×16');
    await page.keyboard.press('Escape');
    await fechar();
    // Móvel 390×844: topo compacto 48px, gaveta lateral e folha de abas
    const m = await abrir(v, { largura: 390, altura: 844 });
    const hTopo = await m.page.evaluate(() => document.querySelector('.topo').getBoundingClientRect().height);
    v.max(hTopo, 56, 'altura da barra superior no móvel (px)');
    const hBarra = await m.page.evaluate(() => document.getElementById('mob-barra').getBoundingClientRect().height);
    v.min(hBarra, 52, 'altura da barra inferior fixa no móvel (px)');
    await m.page.locator('#bt-mob-menu').click();
    await m.page.locator('#rail.gaveta-aberta').waitFor({ timeout: 3000 });
    v.ok(/Conexões/.test(await m.page.locator('#rail').innerText()), 'gaveta lateral contém Conexões');
    await m.page.keyboard.press('Escape');
    await m.page.locator('#bt-mob-abas').click();
    await m.page.locator('#folha-abas:not([hidden])').waitFor({ timeout: 3000 });
    v.ok(/Orquestração e Conversas/.test(await m.page.locator('#folha-abas').innerText()), 'folha de abas agrupa Orquestração e Conversas');
    await m.page.keyboard.press('Escape');
    await m.page.locator('#folha-abas').waitFor({ state: 'hidden', timeout: 3000 });
    await m.fechar();
  };

  casos['TW-18'] = async (v) => {
    await simPost('reiniciar');
    const { page, fechar } = await abrir(v, { largura: 1440, altura: 900 });
    await page.locator('#compor-texto').waitFor({ timeout: 5000 });
    v.igual(await page.locator('#vista-caixa .sub-aba').count(), 6, '6 sub-vistas na Caixa');
    // S-22 no compositor da Caixa: só nós autorizados (no-servidor-bia fora)
    const opsNo = await page.locator('#vista-caixa select[name="no"] option').evaluateAll((els) => els.map((e) => e.value));
    v.ok(opsNo.includes('no-estacao') && !opsNo.includes('no-servidor-bia'), `Onde respeita S-22: ${opsNo.join(', ')}`);
    await page.locator('#vista-caixa [data-acao="compor-opcoes"]').click();
    v.igual(await page.locator('#vista-caixa select[name="modo"]').inputValue(), 'pergunta_sempre', 'modo padrão pergunta_sempre');
    await page.locator('#vista-caixa [data-pasta]').first().click();
    await page.locator('#compor-texto').fill('Pedido direto pela Caixa TW-18');
    await page.locator('#vista-caixa [data-acao="mandar-pedido"]').click();
    await page.locator('#conversa:not([hidden]) .linha-tempo:not([aria-busy])').waitFor({ timeout: 8000 });
    v.igual(await page.locator('#compor-texto').inputValue(), '', 'compositor limpo após envio');
    // Trabalhando agora com avatar 16×16
    await apiNode('POST', '/api/v1/sessoes/s-login/mensagens', { texto: 'trabalhando agora' });
    await page.locator('#vista-caixa .agora-cartao .ag-ativo').first().waitFor({ timeout: 5000 });
    v.ok((await page.locator('#vista-caixa .agora-cartao canvas.av').count()) >= 1, 'Trabalhando agora com avatar 16×16');
    // Filtro de busca e sub-vista na Caixa
    await page.locator('#vista-caixa .caixa-busca').fill('login');
    v.ok((await page.locator('#vista-caixa .pedido[data-sessao="s-login"]').count()) === 1, 'busca na Caixa encontra s-login');
    await apiNode('POST', '/api/v1/sessoes/s-login/parar', {});
    await fechar();
  };

  casos['TW-19'] = async (v) => {
    await simPost('reiniciar');
    await simPost('cenario', { nome: 'orq_duvida' });
    const p1 = await simPost('permissao', { sessao: 's-migra', fora_da_pasta: true });
    const { page, fechar } = await abrir(v, { largura: 1440, altura: 900, caminho: '/por-ti' });
    v.igual(await page.locator('#vista-porti .sub-aba').count(), 6, '6 sub-vistas em Por ti');
    const cartao = page.locator(`#vista-porti .permissao[data-pedido="${p1.pedido}"]`);
    await cartao.waitFor({ timeout: 5000 });
    v.ok((await cartao.locator('canvas.av').count()) === 1, 'cartão de permissão tem avatar 16×16');
    await cartao.locator('button[data-tipo="permitir_uma_vez"]').click();
    await cartao.locator('.perm-resultado.permitida').waitFor({ timeout: 5000 });
    // Respondidas mostra a decisão
    await page.locator('#vista-porti [data-subvista="respondidas"]').click();
    v.ok((await page.locator(`#vista-porti .permissao[data-pedido="${p1.pedido}"]`).count()) === 1, 'decisão aparece em Por ti › Respondidas');
    // Dúvidas vivas via /api/orq/estado e Avisos com estado vazio honesto
    await page.locator('#vista-porti [data-subvista="duvidas"]').click();
    v.ok(/orçamento|duvida/i.test(await page.locator('#vista-porti').innerText()), 'Dúvidas exibe pendência viva do /api/orq/estado');
    await page.locator('#vista-porti [data-subvista="avisos"]').click();
    v.ok(/Nenhum aviso|avisos/i.test(await page.locator('#vista-porti').innerText()), 'Avisos exibe estado vazio honesto');
    await fechar();
  };

  casos['TW-20'] = async (v) => {
    await simPost('reiniciar');
    const { page, fechar } = await abrir(v, { largura: 1440, altura: 900, caminho: '/conversas' });
    v.igual(await page.locator('#vista-conversas .sub-aba').count(), 4, '4 sub-vistas em Conversas');
    await page.locator('#vista-conversas .cartao-sessao[data-sessao="s-login"]').click();
    await page.locator('#conversa:not([hidden]) .cvp-vistas').waitFor({ timeout: 5000 });
    v.ok(await page.evaluate(() => document.body.classList.contains('com-conversa')), 'body.com-conversa aplicado');
    for (const [id, rot] of [['mudancas', 'Mudanças'], ['pasta', 'Pasta'], ['terminal', 'Terminal'], ['conversa', 'Conversa']]) {
      await page.locator(`#conversa [data-cvp-vista="${id}"]`).click();
      v.igual(await page.locator(`#conversa [data-cvp-vista="${id}"]`).getAttribute('aria-selected'), 'true', `sub-aba interna ${rot} selecionada`);
    }
    await fechar();
  };

  casos['TW-21'] = async (v) => {
    await simPost('reiniciar');
    const { page, fechar } = await abrir(v, { largura: 1440, altura: 900, caminho: '/conexoes/maquinas' });
    // : /conexoes/maquinas é atalho de Servidores; o pareamento (VistaNos) fica em /conexoes/servidores/parear
    await page.waitForURL('**/conexoes/servidores');
    v.igual(await page.locator('#vista-conexoes .sub-aba').count(), 5, '5 sub-vistas em Conexões (Servidores, Navegadores, Conectores, Integrações, Chaves)');
    v.igual(await page.locator('#vista-conexoes [data-subvista="maquinas"]').count(), 0, 'sem sub-aba Máquinas');
    await page.locator('#vista-conexoes [data-subvista="conectores"]').click();
    // Leo: pedidos de conector reais (c7_conectores.rs), atendidos pelo MundoN4.
    await page.locator('#vista-conexoes [data-pedidos="conectores"]').waitFor({ timeout: 4000 });
    await page.locator('#vista-conexoes [data-subvista="chaves"]').click();
    await page.locator('#vista-conexoes .orq-card').first().waitFor({ timeout: 4000 });
    // Vistas de orquestração vivas (carregadas lazy sob demanda)
    await page.locator('#aba-subir').click();
    await page.locator('#vista-subir .orq-card').first().waitFor({ timeout: 4000 });
    await page.locator('#aba-equipe').click();
    // Equipe N3-B (c31bfa1): cartão de funcionário é article.func[data-func]
    await page.locator('#vista-equipe .func[data-func]').first().waitFor({ timeout: 4000 });
    await page.locator('#aba-agenda').click();
    // módulo sob demanda: espera a barra existir antes de contar (contar logo após o clique é corrida)
    await page.locator('#vista-agenda .sub-aba').first().waitFor({ timeout: 5000 });
    v.igual(await page.locator('#vista-agenda .sub-aba').count(), 5, '5 sub-vistas em Agenda');
    await page.locator('#aba-apps').click();
    await page.locator('#vista-apps .n4t-app').first().waitFor({ timeout: 4000 });
    await page.locator('#aba-navegador').click();
    await page.locator('.nav-aba[data-nav-estado="desligado"]').waitFor({ timeout: 5000 });
    await page.locator('#aba-config').click();
    await page.locator('#vista-config [data-tema-config="escuro"]').click();
    v.igual(await page.evaluate(() => document.documentElement.getAttribute('data-tema')), 'escuro', 'tema escuro via Configurações › Conta');
    await page.locator('#vista-config [data-tema-config="claro"]').click();
    v.igual(await page.evaluate(() => document.documentElement.getAttribute('data-tema')), 'claro', 'tema claro via Configurações › Conta');
    // Sair em Configurações › Conta encerra sessão
    await page.locator('#vista-config [data-acao="sair-conta"]').click();
    await page.locator('#acesso:not([hidden])').waitFor({ timeout: 5000 });
    await fechar();
  };

  casos['TW-22'] = async (v) => {
    await simPost('reiniciar');
    await simPost('permissao', { sessao: 's-migra', fora_da_pasta: true });
    const matriz = [[1440, 900], [390, 844], [360, 800]];
    const telas = [
      ['caixa', '/caixa'],
      ['porti', '/por-ti'],
      ['conversas', '/conversas'],
      ['conexoes', '/conexoes/servidores'],
      ['config', '/config/conta'],
    ];
    let capturas = 0;
    for (const [w, h] of matriz) {
      for (const tema of ['claro', 'escuro']) {
        const { page, fechar } = await abrir(v, { largura: w, altura: h, tema });
        for (const [nome, rota] of telas) {
          await page.goto(rota);
          await page.locator('#casca:not([hidden])').waitFor({ timeout: 6000 });
          await page.waitForTimeout(180);
          const m = await page.evaluate(medirLayout, { alvos: w <= 430 });
          v.igual(m.overflow, 0, `${nome} ${w}x${h} ${tema}: overflow`);
          v.ok(m.estouros.length === 0, `${nome} ${w}x${h} ${tema}: estouros ${m.estouros.join(', ')}`);
          v.min(m.menorFonte, 13, `${nome} ${w}x${h} ${tema}: menor fonte (${m.fonteEl})`);
          if (w <= 430) v.ok(m.alvos.length === 0, `${nome} ${w}x${h} ${tema}: alvos < 40×40: ${m.alvos.join(', ')}`);
          if (opcoes.saida) {
            const { mkdirSync } = await import('node:fs');
            mkdirSync(opcoes.saida, { recursive: true });
            await page.screenshot({ path: join(opcoes.saida, `tw22-${nome}-${w}x${h}-${tema}.png`), fullPage: false, caret: 'initial' });
            capturas++;
          }
        }
        await fechar();
      }
    }
    v.metrica('combinacoes_visuais', matriz.length * 2 * telas.length);
    if (capturas) v.metrica('capturas', capturas);
  };

  casos['TW-23'] = async (v) => {
    await simPost('reiniciar');
    const cEq = await simPost('cenario', { nome: 'multi_agente' });
    v.igual(cEq.mae, 's-eq-mae', 'cenário multi_agente criado');

    // 1. Desktop 1440×900 (claro e escuro) + Mobile 360×800 (claro e escuro): 4 superfícies + layout
    const grades = [[1440, 900, 'claro'], [1440, 900, 'escuro'], [360, 800, 'claro'], [360, 800, 'escuro']];
    let capturas = 0;
    for (const [w, h, tema] of grades) {
      const movel = w <= 430;
      const { page, fechar } = await abrir(v, { largura: w, altura: h, tema, caminho: '/caixa' });
      const rot = `multi ${w}x${h} ${tema}`;
      await page.locator('#vista-caixa .agora-multi[data-sessao="s-eq-mae"]').waitFor({ timeout: 5000 });

      // Superfície C: Trabalhando agora com pilha em Z-order reverso + contador "9 agentes" (principal + 8 delegados)
      const cardAgora = page.locator('#vista-caixa .agora-multi[data-sessao="s-eq-mae"]');
      v.ok(/9 agentes/.test(await cardAgora.innerText()), `${rot}: contador 9 agentes`);
      v.ok((await cardAgora.locator('.ma-pilha-mais').innerText()).trim() === '+5', `${rot}: overflow +5 na pilha`);
      // A pilha redesenha enquanto a Caixa termina de carregar (rotas N4 respondendo): lê até o valor
      // assentar, em vez de uma leitura única que às vezes pegava o quadro do meio (0,0,0,0,0).
      const reverso = (zs) => zs.length >= 4 && zs[0] > zs[1] && zs[1] > zs[2] && zs[2] > zs[3];
      const lerZs = () => cardAgora.locator('.ma-pilha > *').evaluateAll((els) => els.map((e) => Number(getComputedStyle(e).zIndex) || 0));
      let zs = [];
      await ate(async () => reverso((zs = await lerZs())), 3000, 50);
      v.ok(reverso(zs), `${rot}: Z-order reverso na pilha (${zs.join(',')})`);
      if (opcoes.saida) {
        const { mkdirSync } = await import('node:fs');
        mkdirSync(opcoes.saida, { recursive: true });
        await page.screenshot({ path: join(opcoes.saida, `tw23-caixa-topo-${w}x${h}-${tema}.png`), fullPage: false, caret: 'initial' });
        capturas++;
      }

      // Superfície D: Lista de Pedidos com faixa expansível + chip ← @coordenador
      const pedMae = page.locator('#vista-caixa li.pedido-com-equipe').filter({ has: page.locator('[data-sessao="s-eq-mae"]') });
      v.ok((await pedMae.locator('.ma-pedido-faixa .ma-chip').count()) === 2, `${rot}: 2 chips trabalhando iniciais no pedido mãe`);
      v.ok((await pedMae.locator('[data-acao="pedido-equipe-mais"]').innerText()).trim() === '+6 mais', `${rot}: botão +6 mais no pedido mãe`);
      await pedMae.locator('[data-acao="pedido-equipe-mais"]').click();
      v.ok((await pedMae.locator('.ma-superadas-tit').innerText()).includes('Tentativas anteriores'), `${rot}: Tentativas anteriores ao expandir pedido`);
      await pedMae.locator('[data-acao="pedido-equipe-menos"]').click();

      const mCaixa = await page.evaluate(medirLayout, { alvos: movel });
      v.igual(mCaixa.overflow, 0, `${rot} Caixa: overflow`);
      v.ok(mCaixa.estouros.length === 0, `${rot} Caixa: estouros ${mCaixa.estouros.join(', ')}`);
      v.min(mCaixa.menorFonte, 13, `${rot} Caixa: menor fonte (${mCaixa.fonteEl})`);
      if (movel) v.ok(mCaixa.alvos.length === 0, `${rot} Caixa: alvos < 40×40: ${mCaixa.alvos.join(', ')}`);
      if (opcoes.saida) {
        await page.screenshot({ path: join(opcoes.saida, `tw23-caixa-${w}x${h}-${tema}.png`), fullPage: false, caret: 'initial' });
        capturas++;
      }

      // Superfície A: Lista de Conversas (ativa + Concluídas estática 0% CPU)
      await irParaVista(page, 'conversas');
      const convMae = page.locator('#vista-conversas li.cs-com-equipe').filter({ has: page.locator('[data-sessao="s-eq-mae"]') });
      await convMae.waitFor({ timeout: 5000 });
      v.ok((await convMae.locator('.ma-mini-av').count()) === 4, `${rot}: 4 mini-avatares clicáveis em Conversas`);
      v.ok((await convMae.locator('.ma-mais-av').innerText()).trim() === '+4', `${rot}: +4 overflow em Conversas`);
      const resTxt = (await convMae.locator('.ma-resumo').innerText()).trim();
      v.ok(movel ? /2 ativos · 8/.test(resTxt) : /2 trabalhando · 8 delegados/.test(resTxt), `${rot}: pílula-resumo (${resTxt})`);
      const mConv = await page.evaluate(medirLayout, { alvos: movel });
      v.igual(mConv.overflow, 0, `${rot} Conversas: overflow`);
      v.ok(mConv.estouros.length === 0, `${rot} Conversas: estouros ${mConv.estouros.join(', ')}`);
      v.min(mConv.menorFonte, 13, `${rot} Conversas: menor fonte (${mConv.fonteEl})`);
      if (movel) v.ok(mConv.alvos.length === 0, `${rot} Conversas: alvos < 40×40: ${mConv.alvos.join(', ')}`);
      if (opcoes.saida) {
        await page.screenshot({ path: join(opcoes.saida, `tw23-conversas-${w}x${h}-${tema}.png`), fullPage: false, caret: 'initial' });
        capturas++;
      }

      // Aba Concluídas: s-eq-fechada estática (0% CPU)
      await page.locator('#vista-conversas [data-filtro="concluidas"]').click();
      const convFech = page.locator('#vista-conversas li.cs-com-equipe').filter({ has: page.locator('[data-sessao="s-eq-fechada"]') });
      await convFech.waitFor({ timeout: 5000 });
      v.ok((await convFech.locator('.ma-card-faixa.ma-estatico').count()) === 1, `${rot}: Concluídas renderiza faixa estática`);
      await page.locator('#vista-conversas [data-filtro="todas"]').click();

      // Superfície B: Painel lateral aberto em s-eq-mae (badge +2, 3 modos, compositor visível)
      await page.locator('#vista-conversas .cartao-sessao[data-sessao="s-eq-mae"]').click();
      await page.locator('#conversa:not([hidden]) .ma-equipe-painel').waitFor({ timeout: 5000 });
      v.igual((await page.locator('#conversa .ma-cab-badge').innerText()).trim(), '+2', `${rot}: badge +2 no cabeçalho`);
      v.igual(await page.locator('#conversa .ma-equipe-painel .ma-chip').count(), 4, `${rot}: modo padrão com 4 chips`);
      await page.locator('#conversa [data-acao="equipe-mais"]').click();
      await page.locator('#conversa .ma-superadas-tit').waitFor({ timeout: 3000 });
      v.igual(await page.locator('#conversa .ma-equipe-painel').getAttribute('data-ma-modo'), 'expandida', `${rot}: modo expandida`);
      v.igual(await page.locator('#conversa .ma-superadas .ma-chip').count(), 1, `${rot}: 1 tentativa superada em Tentativas anteriores`);
      // Botão Enviar segue dentro da viewport mesmo expandida (crítico em 360×800)
      const envioBox = await page.locator('#conversa [data-acao="enviar"]').boundingBox();
      v.ok(envioBox && envioBox.y + envioBox.height <= h + 1, `${rot}: botão Enviar visível com Equipe expandida (${JSON.stringify(envioBox)})`);
      const mPainel = await page.evaluate(medirLayout, { alvos: movel });
      v.igual(mPainel.overflow, 0, `${rot} Painel: overflow`);
      v.ok(mPainel.estouros.length === 0, `${rot} Painel: estouros ${mPainel.estouros.join(', ')}`);
      v.min(mPainel.menorFonte, 13, `${rot} Painel: menor fonte (${mPainel.fonteEl})`);
      if (movel) v.ok(mPainel.alvos.length === 0, `${rot} Painel: alvos < 40×40: ${mPainel.alvos.join(', ')}`);
      if (opcoes.saida) {
        await page.screenshot({ path: join(opcoes.saida, `tw23-painel-${w}x${h}-${tema}.png`), fullPage: false, caret: 'initial' });
        capturas++;
      }

      // Recolher → barra única compacta com mini-pilha → Expandir
      await page.locator('#conversa [data-acao="equipe-recolher"]').click();
      v.igual(await page.locator('#conversa .ma-equipe-painel').getAttribute('data-ma-modo'), 'recolhida', `${rot}: modo recolhida`);
      v.ok((await page.locator('#conversa .ma-equipe-painel .ma-pilha-mini').count()) === 1, `${rot}: mini-pilha na barra recolhida`);
      await page.locator('#conversa [data-acao="equipe-expandir"]').click();
      v.igual(await page.locator('#conversa .ma-equipe-painel').getAttribute('data-ma-modo'), 'padrao', `${rot}: volta para padrão`);

      // Clique no chip de @frontend abre s-eq-front com chip "Delegada por @coordenador", e clique no chip volta à mãe
      await page.locator('#conversa .ma-chip[data-abrir-sessao="s-eq-front"]').click();
      await page.locator('#conversa .ma-chip-mae-chat[data-abrir-sessao="s-eq-mae"]').waitFor({ timeout: 5000 });
      v.ok(/Delegada por @coordenador/.test(await page.locator('#conversa .ma-chip-mae-chat').innerText()), `${rot}: chip Delegada por @coordenador`);
      await page.locator('#conversa .ma-chip-mae-chat').click();
      await page.locator('#conversa .ma-cab-badge').waitFor({ timeout: 5000 });

      await fechar();
    }

    // 2. Navegação direta pela pilha em Caixa › Trabalhando agora + foco de teclado (WCAG 2.4.3) + SSE ao vivo
    const vivo = await abrir(v, { largura: 1440, altura: 900, caminho: '/caixa' });
    // Enter em "+N mais" e "Mostrar menos" na lista de Pedidos mantém o foco fora de body
    const pedMaeVivo = vivo.page.locator('#vista-caixa li.pedido-com-equipe').filter({ has: vivo.page.locator('[data-sessao="s-eq-mae"]') });
    await pedMaeVivo.locator('[data-acao="pedido-equipe-mais"]').focus();
    await vivo.page.keyboard.press('Enter');
    v.igual(await vivo.page.evaluate(() => document.activeElement && document.activeElement.getAttribute('data-acao')), 'pedido-equipe-menos', 'WCAG 2.4.3: Enter em +N mais (Pedidos) mantém foco em Mostrar menos');
    await vivo.page.keyboard.press('Enter');
    v.igual(await vivo.page.evaluate(() => document.activeElement && document.activeElement.getAttribute('data-acao')), 'pedido-equipe-mais', 'WCAG 2.4.3: Enter em Mostrar menos (Pedidos) devolve foco para +N mais');

    await vivo.page.locator('#vista-caixa .agora-multi[data-sessao="s-eq-mae"] .ma-pilha-bt[data-abrir-sessao="s-eq-front"]').click();
    await vivo.page.locator('#conversa .ma-chip-mae-chat[data-abrir-sessao="s-eq-mae"]').waitFor({ timeout: 5000 });
    await vivo.page.locator('#conversa .ma-chip-mae-chat').click();
    // Enter em "+N mais", "Recolher" e "Expandir" no painel lateral preserva foco (nunca body)
    await vivo.page.locator('#conversa [data-acao="equipe-mais"]').focus();
    await vivo.page.keyboard.press('Enter');
    await vivo.page.locator('#conversa .ma-equipe-painel[data-ma-modo="expandida"]').waitFor({ timeout: 3000 });
    v.igual(await vivo.page.evaluate(() => document.activeElement && document.activeElement.getAttribute('data-acao')), 'equipe-menos', 'WCAG 2.4.3: Enter em +N mais (Painel) mantém foco em Mostrar menos');
    await vivo.page.locator('#conversa [data-acao="equipe-recolher"]').focus();
    await vivo.page.keyboard.press('Enter');
    v.igual(await vivo.page.evaluate(() => document.activeElement && document.activeElement.getAttribute('data-acao')), 'equipe-expandir', 'WCAG 2.4.3: Enter em Recolher move foco para Expandir');
    await vivo.page.keyboard.press('Enter');
    v.igual(await vivo.page.evaluate(() => document.activeElement && document.activeElement.getAttribute('data-acao')), 'equipe-recolher', 'WCAG 2.4.3: Enter em Expandir move foco para Recolher');

    // Reexpande, foca chip de delegado e dispara SSE equipe.atualizada → foco segue no chip (não body)
    await vivo.page.locator('#conversa [data-acao="equipe-mais"]').click();
    await vivo.page.locator('#conversa .ma-equipe-painel[data-ma-modo="expandida"]').waitFor({ timeout: 3000 });
    await vivo.page.locator('#conversa .ma-chip[data-abrir-sessao="s-eq-front"]').focus();
    await apiNode('POST', '/api/v1/sessoes/s-eq-front/fechar', {});
    await ate(async () => ((await vivo.page.locator('#conversa .ma-cab-badge').innerText()).trim()) === '+1', 5000);
    v.igual((await vivo.page.locator('#conversa .ma-cab-badge').innerText()).trim(), '+1', 'SSE equipe.atualizada atualiza badge para +1 ao vivo');
    v.igual(await vivo.page.locator('#conversa .ma-equipe-painel').getAttribute('data-ma-modo'), 'expandida', 'SSE preserva modo expandida');
    v.igual(await vivo.page.evaluate(() => document.activeElement && document.activeElement.getAttribute('data-abrir-sessao')), 's-eq-front', 'WCAG 2.4.3: SSE equipe.atualizada preserva foco no chip de delegado');
    // Foco no compositor também continua preservado em atualização subsequente
    await vivo.page.locator('#conversa .comp-texto').focus();
    await apiNode('POST', '/api/v1/sessoes/s-eq-sub2/fechar', {});
    await ate(async () => ((await vivo.page.locator('#conversa .ma-cab-badge').innerText()).trim()) === '1!', 5000);
    v.ok(await vivo.page.evaluate(() => document.activeElement && document.activeElement.classList.contains('comp-texto')), 'SSE preserva foco no compositor');
    // B4: esvaziar "Trabalhando agora" com o foco dentro transfere foco para #compor-texto (nunca body)
    await vivo.page.locator('#conversa [data-acao="fechar"]').click();
    await vivo.page.locator('#vista-caixa .agora-multi[data-sessao="s-eq-mae"] .ma-pilha-bt').first().focus();
    await apiNode('POST', '/api/v1/sessoes/s-eq-rev/fechar', {});
    await apiNode('POST', '/api/v1/sessoes/s-eq-mae/fechar', {});
    await vivo.page.locator('#vista-caixa .agora-vazio').waitFor({ timeout: 5000 });
    v.igual(await vivo.page.evaluate(() => document.activeElement && document.activeElement.id), 'compor-texto', 'WCAG 2.4.3 (B4): esvaziar Trabalhando agora foca #compor-texto');
    await vivo.fechar();

    // 3. prefers-reduced-motion: animações pausadas e micro-selos legíveis
    await simPost('reiniciar');
    await simPost('cenario', { nome: 'multi_agente' });
    const red = await abrir(v, { largura: 1440, altura: 900, reduzido: true, caminho: '/conversas' });
    await red.page.locator('#vista-conversas .cartao-sessao[data-sessao="s-eq-mae"]').click();
    await red.page.locator('#conversa [data-acao="equipe-mais"]').click();
    const seloFila = await red.page.locator('#conversa .ma-selo-enfileirado > i').evaluateAll((els) => els.map((i) => ({ nome: getComputedStyle(i).animationName, op: parseFloat(getComputedStyle(i).opacity) })));
    v.ok(seloFila.length === 3 && seloFila.every((x) => x.nome === 'none') && seloFila[0].op >= 0.9, `enfileirado legível em reduced-motion: ${JSON.stringify(seloFila)}`);
    const conRed = await red.page.locator('#vista-conversas li.cs-com-equipe .ma-conector.ma-anim > i').first().evaluate((i) => ({ nome: getComputedStyle(i).animationName, op: parseFloat(getComputedStyle(i).opacity) }));
    v.ok(conRed.nome === 'none' && conRed.op >= 0.7, `conector estático e visível em reduced-motion: ${JSON.stringify(conRed)}`);
    await red.fechar();

    v.metrica('combinacoes', grades.length);
    if (capturas) v.metrica('capturas', capturas);
  };

  casos['TW-24'] = async (v) => {
    await simPost('reiniciar');
    let capturas = 0;

    // 1. Desktop 1440×900: divisor oculto sem conversa, arraste para aumentar/diminuir, limites,
    // persistência após reload, duplo clique reset, teclado, resize aria-valuenow, .foco e fechamento do chat.
    const { page, fechar } = await abrir(v, { largura: 1440, altura: 900, tema: 'claro', caminho: '/equipe' });
    const div = page.locator('#divisor-chat');
    v.igual(await div.isVisible(), false, 'divisor oculto em /equipe com conversa fechada');

    await page.goto('/sessoes/s-login');
    await page.locator('#conversa:not([hidden]) .linha-tempo:not([aria-busy])').waitFor({ timeout: 8000 });
    await div.waitFor({ state: 'visible', timeout: 3000 });
    v.igual(await div.getAttribute('role'), 'separator', 'role="separator" no divisor');
    v.igual(await div.getAttribute('aria-orientation'), 'vertical', 'aria-orientation="vertical"');
    v.igual(await div.getAttribute('aria-controls'), 'conversa', 'aria-controls="conversa" (APG)');
    v.igual(await div.getAttribute('aria-valuemin'), '25', 'aria-valuemin="25"');
    v.igual(await div.getAttribute('aria-valuemax'), '90', 'aria-valuemax="90"');
    v.igual(await div.evaluate((el) => getComputedStyle(el).cursor), 'col-resize', 'cursor col-resize no divisor');

    const palcoBox = await page.locator('#palco').boundingBox();
    const largPadrao = await page.locator('#conversa').evaluate((el) => Math.round(el.getBoundingClientRect().width));

    // Redimensionar janela (1440 -> 1920) sem largura salva atualiza aria-valuenow automaticamente.
    // Na casca da Onda 1 (com a barra lateral) a proporção padrão depende do palco: o valor
    // esperado é a proporção medida (chat / palco), como o divisor calcula (C-F7).
    const proporcao = (pg) => pg.evaluate(() => {
      const p = document.getElementById('palco').getBoundingClientRect().width;
      const c = document.getElementById('conversa').getBoundingClientRect().width;
      return String(Math.max(25, Math.min(90, Math.round((c / p) * 100))));
    });
    const p1440 = await proporcao(page);
    v.igual(await div.getAttribute('aria-valuenow'), p1440, `aria-valuenow inicial em 1440px = proporção real (${p1440})`);
    await page.setViewportSize({ width: 1920, height: 1080 });
    await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
    const p1920 = await proporcao(page);
    v.ok(p1920 !== p1440, `a proporção muda com a janela (${p1440} → ${p1920})`);
    v.igual(await div.getAttribute('aria-valuenow'), p1920, `aria-valuenow atualizado via resize em 1920px (${p1920})`);
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
    v.igual(await div.getAttribute('aria-valuenow'), p1440, `aria-valuenow volta para ${p1440} ao retornar a 1440px`);

    // C-F7: o teto efetivo é o que o CSS deixa (calc(100% - 268px)), não o nominal 90.
    const maxEfetivo = () => page.locator('#palco').evaluate((el) => {
      const w = el.getBoundingClientRect().width;
      return String(Math.min(90, Math.floor(((w - 268) / w) * 100)));
    });
    const minEfetivo = () => page.locator('#palco').evaluate((el) => {
      const w = el.getBoundingClientRect().width;
      return String(Math.max(25, Math.min(90, Math.ceil((340 / w) * 100))));
    });
    const proporcaoReal = () => page.evaluate(() => {
      const p = document.getElementById('palco').getBoundingClientRect().width;
      const c = document.getElementById('conversa').getBoundingClientRect().width;
      return Math.round((c / p) * 100);
    });
    // Arraste para a esquerda aumenta o chat até o limite máximo efetivo (calc(100% - 268px))
    const box0 = await div.boundingBox();
    v.ok(!!box0 && box0.width >= 7 && box0.height > 200, `caixa inicial do divisor: ${JSON.stringify(box0)}`);
    await page.mouse.move(box0.x + box0.width / 2, box0.y + box0.height / 2);
    await page.mouse.down();
    v.ok(await page.evaluate(() => document.body.classList.contains('arrastando-divisor')), 'body.arrastando-divisor ativa durante o arraste');
    await page.mouse.move(40, box0.y + box0.height / 2, { steps: 12 });
    const largMax = await page.locator('#conversa').evaluate((el) => Math.round(el.getBoundingClientRect().width));
    const colMin = await page.locator('#coluna').evaluate((el) => Math.round(el.getBoundingClientRect().width));
    const tetoArraste = await maxEfetivo();
    v.igual(await page.locator('#palco').getAttribute('data-chat-larg'), tetoArraste, `arraste extremo esquerdo trava no teto efetivo (${tetoArraste}%)`);
    v.ok(largMax > largPadrao, `arraste esquerdo aumentou o chat (${largPadrao} -> ${largMax})`);
    v.min(colMin, 260, 'coluna não esmagada no limite máximo do chat');

    // Arraste para a direita diminui o chat até o limite mínimo (25%)
    await page.mouse.move(1410, box0.y + box0.height / 2, { steps: 16 });
    const largMin = await page.locator('#conversa').evaluate((el) => Math.round(el.getBoundingClientRect().width));
    const pisoArraste = await minEfetivo();
    v.igual(await page.locator('#palco').getAttribute('data-chat-larg'), pisoArraste, `arraste extremo direito trava no piso efetivo (${pisoArraste}%, 340 px)`);
    v.ok(largMin < largPadrao, `arraste direito diminuiu o chat (${largPadrao} -> ${largMin})`);
    v.min(largMin, 340, 'painel da conversa não esmagado no limite mínimo');

    // Arraste para valor intermediário (~45% da largura do palco) e soltar
    const xAlvo45 = Math.round(palcoBox.x + palcoBox.width * 0.55);
    await page.mouse.move(xAlvo45, box0.y + box0.height / 2, { steps: 10 });
    await page.mouse.up();
    v.igual(await page.evaluate(() => document.body.classList.contains('arrastando-divisor')), false, 'body.arrastando-divisor removida após pointerup');
    const largSalvaAttr = await page.locator('#palco').getAttribute('data-chat-larg');
    const largSalvaStorage = await page.evaluate(() => localStorage.getItem('portal.chatLarg'));
    const largSalvaPx = await page.locator('#conversa').evaluate((el) => Math.round(el.getBoundingClientRect().width));
    v.ok(Number(largSalvaAttr) >= 40 && Number(largSalvaAttr) <= 50, `largura intermediária esperada ~45% (obtido ${largSalvaAttr}%)`);
    v.igual(largSalvaStorage, largSalvaAttr, 'portal.chatLarg persistido no localStorage');
    v.igual(await div.getAttribute('aria-valuenow'), largSalvaAttr, 'aria-valuenow sincronizado');

    if (opcoes.saida) {
      const { mkdirSync } = await import('node:fs');
      mkdirSync(opcoes.saida, { recursive: true });
      await page.screenshot({ path: join(opcoes.saida, 'tw24-resize-45-1440x900-claro.png'), fullPage: false, caret: 'initial' });
      capturas++;
    }

    // Reload preserva largura escolhida
    await page.reload();
    await page.locator('#conversa:not([hidden]) .linha-tempo:not([aria-busy])').waitFor({ timeout: 8000 });
    await div.waitFor({ state: 'visible', timeout: 3000 });
    v.igual(await page.locator('#palco').getAttribute('data-chat-larg'), largSalvaAttr, 'data-chat-larg preservado após reload');
    const largPosReloadPx = await page.locator('#conversa').evaluate((el) => Math.round(el.getBoundingClientRect().width));
    v.ok(Math.abs(largPosReloadPx - largSalvaPx) <= 2, `largura real preservada após reload (${largSalvaPx} vs ${largPosReloadPx})`);

    // Modo foco oculta o divisor e expande o chat em toda a largura do palco mesmo com data-chat-larg definido
    await page.locator('#conversa [data-acao="foco"]').click();
    v.igual(await div.isVisible(), false, 'divisor oculto em .foco');
    const largFocoPx = await page.locator('#conversa').evaluate((el) => Math.round(el.getBoundingClientRect().width));
    v.min(largFocoPx, Math.round(palcoBox.width) - 6, 'modo foco ocupa largura total do palco mesmo com data-chat-larg');
    await page.locator('#conversa [data-acao="foco"]').click();
    await div.waitFor({ state: 'visible', timeout: 3000 });
    const largVoltaFocoPx = await page.locator('#conversa').evaluate((el) => Math.round(el.getBoundingClientRect().width));
    v.ok(Math.abs(largVoltaFocoPx - largSalvaPx) <= 2, `sair do modo foco restaura largura personalizada (${largSalvaPx} vs ${largVoltaFocoPx})`);

    // Duplo clique restaura tamanho padrão e limpa localStorage
    await div.dblclick();
    v.igual(await page.locator('#palco').getAttribute('data-chat-larg'), null, 'dblclick remove data-chat-larg');
    v.igual(await page.evaluate(() => localStorage.getItem('portal.chatLarg')), null, 'dblclick remove portal.chatLarg');
    const largResetPx = await page.locator('#conversa').evaluate((el) => Math.round(el.getBoundingClientRect().width));
    v.ok(Math.abs(largResetPx - largPadrao) <= 2, `dblclick restaura largura padrão (${largPadrao} vs ${largResetPx})`);

    // Teclado
    await div.focus();
    const valBase = Number(await div.getAttribute('aria-valuenow'));
    await page.keyboard.press('ArrowLeft');
    const teto = Number(await maxEfetivo());
    v.igual(Number(await page.locator('#palco').getAttribute('data-chat-larg')), Math.min(teto, valBase + 2), 'ArrowLeft soma +2%');
    await page.keyboard.press('Shift+ArrowLeft');
    v.igual(Number(await page.locator('#palco').getAttribute('data-chat-larg')), Math.min(teto, valBase + 7), 'Shift+ArrowLeft soma +5%');
    await page.keyboard.press('ArrowRight');
    const aposDir = Number(await page.locator('#palco').getAttribute('data-chat-larg'));
    await page.keyboard.press('Shift+ArrowRight');
    v.igual(Number(await page.locator('#palco').getAttribute('data-chat-larg')), Math.max(Number(await minEfetivo()), aposDir - 5), 'Shift+ArrowRight subtrai -5%');
    await page.keyboard.press('Home');
    const piso = await minEfetivo();
    v.igual(await page.locator('#palco').getAttribute('data-chat-larg'), piso, `Home vai para o mínimo efetivo (${piso}%)`);
    await page.keyboard.press('End');
    v.igual(await page.locator('#palco').getAttribute('data-chat-larg'), String(teto), `End vai para o máximo efetivo (${teto}%)`);
    {
      const real = await proporcaoReal();
      const anunciado = Number(await div.getAttribute('aria-valuenow'));
      v.ok(Math.abs(real - anunciado) <= 1, `End em 1440 px: aria-valuenow ${anunciado} = largura real ${real}%`);
    }
    // 1280 px: antes o End anunciava 90 com o painel parado em ~79%.
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.waitForTimeout(150);
    await div.focus();
    await page.keyboard.press('End');
    {
      const real = await proporcaoReal();
      const anunciado = Number(await div.getAttribute('aria-valuenow'));
      v.ok(anunciado < 90 && Math.abs(real - anunciado) <= 1, `End em 1280 px: aria-valuenow ${anunciado} = largura real ${real}%`);
      await page.keyboard.press('Home');
      const realMin = await proporcaoReal();
      const anuncMin = Number(await div.getAttribute('aria-valuenow'));
      v.ok(Math.abs(realMin - anuncMin) <= 1, `Home em 1280 px: aria-valuenow ${anuncMin} = largura real ${realMin}%`);
    }
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.waitForTimeout(150);
    await div.focus();
    await page.keyboard.press('Enter');
    v.igual(await page.locator('#palco').getAttribute('data-chat-larg'), null, 'Enter restaura padrão');
    await page.keyboard.press('Home');
    await page.keyboard.press('0');
    v.igual(await page.locator('#palco').getAttribute('data-chat-larg'), null, 'tecla 0 restaura padrão');

    await page.locator('#conversa [data-acao="fechar"]').click();
    v.igual(await div.isVisible(), false, 'divisor oculto ao fechar a conversa');
    await fechar();

    // 2. Tela ultrawide 2560×1440: ArrowLeft, End e arraste à esquerda SEMPRE aumentam o chat (nunca encolhem)
    const ultra = await abrir(v, { largura: 2560, altura: 1440, tema: 'claro', caminho: '/sessoes/s-login' });
    const divUltra = ultra.page.locator('#divisor-chat');
    await ultra.page.locator('#conversa:not([hidden]) .linha-tempo:not([aria-busy])').waitFor({ timeout: 8000 });
    await divUltra.waitFor({ state: 'visible', timeout: 3000 });
    const largPadrao2560 = await ultra.page.locator('#conversa').evaluate((el) => Math.round(el.getBoundingClientRect().width));
    const p2560 = await proporcao(ultra.page);
    v.igual(await divUltra.getAttribute('aria-valuenow'), p2560, `2560px: aria-valuenow padrão = proporção real (${p2560})`);
    await divUltra.focus();
    await ultra.page.keyboard.press('ArrowLeft');
    const largEsq2560 = await ultra.page.locator('#conversa').evaluate((el) => Math.round(el.getBoundingClientRect().width));
    const esq2560 = String(Math.min(90, Number(p2560) + 2));
    v.igual(await ultra.page.locator('#palco').getAttribute('data-chat-larg'), esq2560, `2560px: ArrowLeft sobe ${p2560} -> ${esq2560}%`);
    v.ok(largEsq2560 > largPadrao2560, `2560px: ArrowLeft aumentou chat (${largPadrao2560} -> ${largEsq2560})`);
    await ultra.page.keyboard.press('End');
    const largEnd2560 = await ultra.page.locator('#conversa').evaluate((el) => Math.round(el.getBoundingClientRect().width));
    const colEnd2560 = await ultra.page.locator('#coluna').evaluate((el) => Math.round(el.getBoundingClientRect().width));
    const teto2560 = await ultra.page.locator('#palco').evaluate((el) => {
      const w = el.getBoundingClientRect().width;
      return String(Math.min(90, Math.floor(((w - 268) / w) * 100)));
    });
    v.igual(await ultra.page.locator('#palco').getAttribute('data-chat-larg'), teto2560, `2560px: End vai para o teto efetivo (${teto2560}%)`);
    v.ok(largEnd2560 > largEsq2560, `2560px: End aumentou chat (${largEsq2560} -> ${largEnd2560})`);
    v.min(colEnd2560, 260, `2560px: coluna preservada >= 260px (${colEnd2560})`);
    await ultra.page.keyboard.press('Enter');
    const boxUltra = await divUltra.boundingBox();
    await ultra.page.mouse.move(boxUltra.x + boxUltra.width / 2, boxUltra.y + boxUltra.height / 2);
    await ultra.page.mouse.down();
    await ultra.page.mouse.move(280, boxUltra.y + boxUltra.height / 2, { steps: 10 });
    await ultra.page.mouse.up();
    const largArraste2560 = await ultra.page.locator('#conversa').evaluate((el) => Math.round(el.getBoundingClientRect().width));
    v.ok(largArraste2560 > largPadrao2560, `2560px: arraste à esquerda aumentou chat (${largPadrao2560} -> ${largArraste2560})`);
    const m2560 = await ultra.page.evaluate(medirLayout, { alvos: false });
    v.igual(m2560.overflow, 0, '2560px: overflow = 0');
    await ultra.fechar();

    // 3. Matriz 1440×900, 1280×800 (claro e escuro): contraste WCAG 1.4.11 da alça em repouso + 0 overflow em padrão/25/90
    const desktopMatriz = [[1440, 900], [1280, 800]];
    let menorContrasteAlca = Infinity;
    for (const [w, h] of desktopMatriz) {
      for (const tema of ['claro', 'escuro']) {
        const ctx = await abrir(v, { largura: w, altura: h, tema, caminho: '/sessoes/s-login' });
        const rot = `resize ${w}x${h} ${tema}`;
        await ctx.page.locator('#conversa:not([hidden]) .linha-tempo:not([aria-busy])').waitFor({ timeout: 8000 });
        await ctx.page.locator('#divisor-chat').waitFor({ state: 'visible', timeout: 3000 });

        // Contraste real da alça em repouso (WCAG 1.4.11 >= 3:1 sobre --fundo e --painel)
        if (w === 1440) {
          const alca = await ctx.page.evaluate(() => {
            const el = document.getElementById('divisor-chat');
            const after = getComputedStyle(el, '::after');
            const root = getComputedStyle(document.documentElement);
            return {
              bg: after.backgroundColor,
              op: parseFloat(after.opacity),
              fundo: root.getPropertyValue('--fundo').trim(),
              painel: root.getPropertyValue('--painel').trim(),
            };
          });
          v.igual(alca.op, 1, `${rot}: alça em repouso com opacity 1`);
          const cFundo = cor.contraste(cor.lerCor(alca.bg), cor.lerCor(alca.fundo));
          const cPainel = cor.contraste(cor.lerCor(alca.bg), cor.lerCor(alca.painel));
          menorContrasteAlca = Math.min(menorContrasteAlca, cFundo, cPainel);
          v.min(cFundo, 3.0, `${rot}: contraste alça/--fundo (${cFundo.toFixed(2)}:1)`);
          v.min(cPainel, 3.0, `${rot}: contraste alça/--painel (${cPainel.toFixed(2)}:1)`);
        }

        for (const passo of ['padrao', '25', '90']) {
          if (passo === '25') {
            await ctx.page.locator('#divisor-chat').focus();
            await ctx.page.keyboard.press('Home');
          } else if (passo === '90') {
            await ctx.page.locator('#divisor-chat').focus();
            await ctx.page.keyboard.press('End');
          }
          await ctx.page.waitForTimeout(80);
          const m = await ctx.page.evaluate(medirLayout, { alvos: false });
          v.igual(m.overflow, 0, `${rot} (${passo}): overflow`);
          v.ok(m.estouros.length === 0, `${rot} (${passo}): estouros ${m.estouros.join(', ')}`);
          const dim = await ctx.page.evaluate(() => {
            const c = document.getElementById('coluna');
            const vEl = document.getElementById('conversa');
            return {
              colW: Math.round(c.getBoundingClientRect().width),
              convW: Math.round(vEl.getBoundingClientRect().width),
              colOverflow: c.scrollWidth - c.clientWidth,
              convOverflow: vEl.scrollWidth - vEl.clientWidth,
            };
          });
          v.min(dim.colW, 260, `${rot} (${passo}): coluna >= 260px (${dim.colW})`);
          v.min(dim.convW, 340, `${rot} (${passo}): conversa >= 340px (${dim.convW})`);
          v.max(dim.colOverflow, 1, `${rot} (${passo}): sem overflow interno em #coluna`);
          v.max(dim.convOverflow, 1, `${rot} (${passo}): sem overflow interno em #conversa`);
        }
        await ctx.fechar();
      }
    }
    for (const [w, h] of [[390, 844], [360, 800]]) {
      for (const tema of ['claro', 'escuro']) {
        const ctx = await abrir(v, { largura: w, altura: h, tema, caminho: '/caixa' });
        const rot = `resize-movel ${w}x${h} ${tema}`;
        await ctx.page.evaluate(() => localStorage.setItem('portal.chatLarg', '35'));
        await ctx.page.goto('/sessoes/s-login');
        await ctx.page.locator('#conversa:not([hidden]) .linha-tempo:not([aria-busy])').waitFor({ timeout: 8000 });
        v.igual(await ctx.page.locator('#divisor-chat').isVisible(), false, `${rot}: divisor oculto no celular`);
        const m = await ctx.page.evaluate(medirLayout, { alvos: true });
        v.igual(m.overflow, 0, `${rot}: overflow`);
        v.ok(m.estouros.length === 0, `${rot}: estouros ${m.estouros.join(', ')}`);
        v.ok(m.alvos.length === 0, `${rot}: alvos < 40×40: ${m.alvos.join(', ')}`);
        await ctx.fechar();
      }
    }
    v.metrica('larg_padrao_1440_px', largPadrao);
    v.metrica('larg_min_1440_px', largMin);
    v.metrica('larg_max_1440_px', largMax);
    v.metrica('larg_padrao_2560_px', largPadrao2560);
    v.metrica('larg_max_2560_px', largEnd2560);
    v.metrica('menor_contraste_alca', Math.round(menorContrasteAlca * 100) / 100);
    v.metrica('larg_salva_pct', Number(largSalvaAttr));
    if (capturas) v.metrica('capturas', capturas);
  };

  casos['TW-25'] = async (v) => {
    await simPost('reiniciar');
    const { page, fechar } = await abrir(v, { largura: 1440, altura: 900, aceitar: [501] });

    // 1. Rail recolhível (224px <-> 56px) com Ctrl+B e persistência
    const wAberta = await page.locator('#rail').evaluate((el) => Math.round(el.getBoundingClientRect().width));
    v.igual(wAberta, 224, 'rail aberta mede 224px');
    await page.keyboard.press('Control+b');
    v.igual(await page.locator('#casca').getAttribute('data-rail'), 'recolhida', 'Ctrl+B recolhe rail');
    const wMini = await page.locator('#rail').evaluate((el) => Math.round(el.getBoundingClientRect().width));
    v.igual(wMini, 56, 'rail recolhida mede 56px');
    await page.keyboard.press('Control+b');
    v.igual(await page.locator('#casca').getAttribute('data-rail'), 'aberta', 'Ctrl+B reabre rail');

    // 2. Painel lateral retrátil (Ctrl+\) + degraus data-lat-w + árvore VPS Onda 2
    await page.keyboard.press('Control+\\');
    await page.locator('#painel-lat:not([hidden])').waitFor({ timeout: 3000 });
    v.igual(await page.locator('#casca').getAttribute('data-lat'), 'conversas', 'Ctrl+\\ abre painel em Conversas');
    await page.locator('#divisor-lat').focus();
    await page.keyboard.press('ArrowRight');
    v.igual(await page.locator('#casca').getAttribute('data-lat-w'), '320', 'ArrowRight sobe degrau para 320');
    await page.locator('#divisor-lat').dblclick();
    v.igual(await page.locator('#casca').getAttribute('data-lat-w'), '280', 'dblclick restaura degrau 280');
    await page.locator('#bt-lat-arquivos').click();
    await page.locator('#painel-lat [role="tree"]').waitFor({ timeout: 4000 });
    v.ok(await page.locator('#painel-lat [role="treeitem"]').count() >= 3, 'Arquivos carrega árvore VPS real da Onda 2');
    await page.locator('#bt-lat-fechar').click();
    await page.locator('#painel-lat').waitFor({ state: 'hidden', timeout: 3000 });

    // 3. Orquestração dedicada: Subir (+Fiscal), Equipe, Agenda (5 sub-vistas + /agenda/gatilhos), Drive & Wiki
    await page.locator('#aba-subir').click();
    await page.locator('#vista-subir [data-subvista="subindo"]').click();
    await ate(async () => /Fiscal de subida/.test(await page.locator('#vista-subir').innerText()), 4000);
    v.ok(/Fiscal de subida/.test(await page.locator('#vista-subir').innerText()), 'Subir › Subindo exibe Fiscal');

    await page.locator('#aba-agenda').click();
    await page.locator('#vista-agenda .sub-aba').first().waitFor({ timeout: 5000 });
    v.igual(await page.locator('#vista-agenda .sub-aba').count(), 5, 'Agenda possui 5 sub-vistas exatas');
    const textoAgenda = async (sel = '') => page.locator(`#vista-agenda ${sel}`.trim()).innerText().catch(() => '');
    // Contrato real do backend (707935c): o simulador recusa como o serde/validação do Rust recusam.
    // Tarefas: POST leva titulo + objetivo + fazer
    await page.locator('#vista-agenda [data-tarefa-id="concluir-onda-1"]').waitFor({ timeout: 4000 });
    await page.locator('#vista-agenda input[aria-label="Título da nova tarefa"]').fill('Revisar contrato da Agenda');
    await page.locator('#vista-agenda form[aria-label="Criar tarefa"] button[type="submit"]').click();
    v.ok(await ate(async () => /Revisar contrato da Agenda/.test(await textoAgenda()), 4000), 'POST /api/orq/tarefas aceito (titulo + objetivo + fazer)');
    // Agendados: quando em ms (no futuro) e hora do backend em ms exibida como "em …"
    await page.locator('#vista-agenda [data-subvista="agendados"]').click();
    await page.locator('#vista-agenda [data-agendado-id="1"]').waitFor({ timeout: 4000 });
    v.ok(/quando: em \d+ (min|h)/.test(await textoAgenda('[data-agendado-id="1"]')), `agendado mostra a hora futura em ms: ${await textoAgenda('[data-agendado-id="1"]')}`);
    const futuro = await page.evaluate(() => {
      const d = new Date(Date.now() + 2 * 86400000);
      const p = (n) => String(n).padStart(2, '0');
      return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
    });
    await page.locator('#vista-agenda input[aria-label="Data e hora do agendamento"]').fill(futuro);
    await page.locator('#vista-agenda input[aria-label="Texto do agendamento"]').fill('Conferir latência do núcleo');
    await page.locator('#vista-agenda form[aria-label="Novo agendamento"] button[type="submit"]').click();
    v.ok(await ate(async () => /Conferir latência do núcleo/.test(await textoAgenda()), 4000), 'POST /api/orq/agendados aceito (quando em ms)');
    // Rotinas (modo=agente) vs Scripts (modo=script) —
    await page.locator('#vista-agenda [data-subvista="rotinas"]').click();
    await page.locator('#vista-agenda [data-rotina-id="11"]').waitFor({ timeout: 4000 });
    v.igual(await page.locator('#vista-agenda [data-rotina-id="12"]').count(), 0, 'Rotinas não mistura modo=script');
    v.ok(/próxima em \d+ min/.test(await textoAgenda('[data-rotina-id="11"]')), 'próxima execução (ms, futuro) aparece como "em N min"');
    // Execuções: estado real (uma falhou) não vira "ok"
    await page.locator('#vista-agenda [data-rotina-id="11"] button', { hasText: 'Execuções' }).click();
    await page.locator('#vista-agenda [data-rotina-id="11"] [data-execucao-estado="falhou"] .selo.erro').waitFor({ timeout: 4000 });
    // Editar: PATCH leva cron (não "quando") com CAS (esperado_atualizado_em + hash_revisao)
    await page.locator('#vista-agenda [data-rotina-id="11"] button', { hasText: 'Editar' }).click();
    await page.locator('#vista-agenda [data-rotina-id="11"] input[aria-label="Cron da rotina"]').fill('*/30 * * * *');
    await page.locator('#vista-agenda [data-rotina-id="11"] form button[type="submit"]').click();
    v.ok(await ate(async () => /\*\/30 \* \* \* \*/.test(await textoAgenda('[data-rotina-id="11"] .orq-card-meta')), 4000), 'PATCH /rotinas-so grava o cron novo');
    await page.locator('#vista-agenda [data-subvista="scripts"]').click();
    await page.locator('#vista-agenda [data-rotina-id="12"]').waitFor({ timeout: 4000 });
    v.igual(await page.locator('#vista-agenda [data-rotina-id="11"]').count(), 0, 'Scripts mostra apenas modo=script');

    await page.locator('#vista-agenda [data-subvista="gatilhos"]').click();
    await page.locator('#vista-agenda [data-subvista-ativa="gatilhos"]').waitFor({ timeout: 4000 });
    v.igual(new URL(page.url()).pathname, '/agenda/gatilhos', 'sub-vista Webhooks & Eventos atualiza URL para /agenda/gatilhos');
    const txtGat = await textoAgenda();
    v.ok(/GitHub Releases/.test(txtGat) && /Avisar entrega pronta/.test(txtGat), 'Webhooks & Eventos lista fontes e regras vindas da API');
    v.ok(txtGat.includes('hooks-sim.exemplo.invalid/api/orq/webhooks/fontes/github'), 'URL pública da fonte = base_url_publica + url_relativa');
    // Recarga por SSE (agenda.evento) não apaga o que se digita nem tira o foco
    const campoRegra = page.locator('#vista-agenda input[aria-label="Nome da regra de gatilho"]');
    await campoRegra.fill('Rascunho vivo');
    const recarga = page.waitForResponse((r) => r.url().includes('/api/orq/webhooks/fontes') && r.request().method() === 'GET', { timeout: 6000 });
    await simPost('evento', { nome: 'agenda.evento', dados: { evento: 'externo.github' }, global: true });
    await recarga;
    await page.waitForTimeout(250);
    v.igual(await campoRegra.inputValue(), 'Rascunho vivo', 'recarga por agenda.evento preserva o rascunho');
    v.ok(await campoRegra.evaluate((el) => el === document.activeElement), 'recarga por agenda.evento devolve o foco ao campo');
    // Fonte: slug obrigatório, modo_auth do backend, segredo 1x com a URL pública
    await page.locator('#vista-agenda input[aria-label="Nome da fonte webhook"]').fill('Stripe Live');
    await page.locator('#vista-agenda input[aria-label="Slug da fonte webhook"]').fill('stripe');
    await page.locator('#vista-agenda form[aria-label="Criar fonte de webhook"] button[type="submit"]').click();
    await page.locator('#vista-agenda [data-segredo-unico="1"]').waitFor({ timeout: 4000 });
    const txtSeg = await textoAgenda('[data-segredo-unico="1"]');
    v.ok(/whsec_sim_stripe_once/.test(txtSeg), 'POST /webhooks/fontes exibe segredo 1x');
    v.ok(txtSeg.includes('hooks-sim.exemplo.invalid/api/orq/webhooks/fontes/stripe'), 'cartão do segredo traz a URL pública da fonte nova');
    await page.locator('#vista-agenda input[aria-label="Nome da fonte webhook"]').fill('Pedidos da Loja');
    await page.locator('#vista-agenda form[aria-label="Criar fonte de webhook"] button[type="submit"]').click();
    await page.locator('#vista-agenda [data-fonte-slug="pedidos-da-loja"]').waitFor({ timeout: 4000 });
    // Regra: gatilho_evento + acao_config com o campo da ação
    await campoRegra.fill('Tarefa no alerta');
    await page.locator('#vista-agenda input[aria-label="Padrão de evento da regra"]').fill('saude.*');
    await page.locator('#vista-agenda select[aria-label="Tipo de ação da regra"]').selectOption('criar_tarefa');
    await page.locator('#vista-agenda input[aria-label="Conteúdo da ação da regra"]').fill('Investigar alerta de saúde');
    await page.locator('#vista-agenda form[aria-label="Criar regra de gatilho"] button[type="submit"]').click();
    v.ok(await ate(async () => /Tarefa no alerta/.test(await textoAgenda('[aria-label="Regras de gatilho"]')), 4000), 'POST /gatilhos/regras aceito (gatilho_evento + acao_config.titulo)');
    // Chave: prefixos/teto_hora do backend; vazio vira externo.*
    await page.locator('#vista-agenda input[aria-label="Nome da chave API"]').fill('Loja');
    await page.locator('#vista-agenda form[aria-label="Criar chave de API de eventos"] button[type="submit"]').click();
    v.ok(await ate(async () => /orq_ev_sim_/.test(await textoAgenda('[data-segredo-unico="1"]')), 4000), 'POST /eventos/chaves exibe o token 1x');
    v.ok(/externo\.\*/.test(await textoAgenda('[aria-label="Chaves API de eventos"]')), 'chave sem prefixo fica com externo.*');
    // Simulador dry-run: resultado estruturado com os alvos que casam
    await page.locator('#vista-agenda input[aria-label="Nome do evento a simular"]').fill('subir.entrega_pronta');
    await page.locator('#vista-agenda form[aria-label="Simular evento no barramento"] button[type="submit"]').click();
    await page.locator('#vista-agenda [data-simulacao="dry-run"]').waitFor({ timeout: 4000 });
    v.ok(/Avisar entrega pronta/.test(await textoAgenda('[data-simulacao="dry-run"]')), 'simulação lista a regra que casa');
    // sair → entrar de novo na mesma aba (sem recarregar): o segredo 1x não sobrevive
    v.igual(await page.locator('#vista-agenda [data-segredo-unico="1"]').count(), 1, 'segredo 1x visível antes de sair');
    await page.locator('#aba-config').click();
    await page.locator('#vista-config [data-acao="sair-conta"]').click();
    await page.locator('#acesso:not([hidden])').waitFor({ timeout: 5000 });
    v.igual(await page.locator('#vista-agenda [data-segredo-unico="1"]').count(), 0, 'sair apaga o segredo 1x da Agenda (estado-limpo)');
    await page.locator('#acesso input[name="pessoa"]').fill(cred.pessoa);
    await page.locator('#acesso input[name="senha"]').fill(cred.senha);
    await page.locator('#acesso form[aria-label="Entrar com conta"] button[type="submit"]').click();
    await page.locator('#casca:not([hidden])').waitFor({ timeout: 5000 });
    await page.locator('#aba-agenda').click();
    await page.locator('#vista-agenda .sub-aba').first().waitFor({ timeout: 5000 });
    await page.locator('#vista-agenda [data-subvista="gatilhos"]').click();
    await page.locator('#vista-agenda [data-subvista-ativa="gatilhos"]').waitFor({ timeout: 4000 });
    v.igual(await page.locator('#vista-agenda [data-segredo-unico="1"]').count(), 0, 'depois de entrar de novo, o segredo 1x não volta');

    await page.locator('#aba-conhecimento').click();
    await ate(async () => /guia-marca\.pdf/.test(await page.locator('#vista-conhecimento').innerText()), 4000);
    await page.locator('#vista-conhecimento [data-subvista="wiki"]').click();
    await ate(async () => /Arquitetura do Núcleo/.test(await page.locator('#vista-conhecimento').innerText()), 4000);

    // 4. PS-G9: troca de área com atraso na área A não vaza nenhum item da área A para a área B
    await page.locator('#aba-caixa').click();
    await page.locator('#vista-caixa .pedido[data-sessao="s-login"]').waitFor({ timeout: 4000 });
    v.igual((await page.locator('#area-sinal').innerText()).trim(), '2', 'badge amarelo anuncia 2 pendências em outras áreas');

    // Injeta atraso de 650ms em "trabalho", dispara recarga e troca imediatamente para "clientes"
    await simPost('atraso-area', { area: 'trabalho', ms: 650 });
    await page.locator('#bt-area').click();
    await page.locator('#menu-area:not([hidden]) [data-area-id="clientes"]').click();
    await page.locator('#vista-caixa .pedido[data-sessao="s-clientes-1"]').waitFor({ timeout: 5000 });
    // Aguarda mais que o atraso da área anterior para garantir que nenhuma resposta atrasada de "trabalho" vazou
    await page.waitForTimeout(800);
    v.igual(await page.locator('#vista-caixa .pedido[data-sessao="s-login"]').count(), 0, 'PS-G9: zero sessões de Trabalho vazaram para Clientes');
    v.igual(await page.locator('#vista-caixa .pedido[data-sessao="s-clientes-1"]').count(), 1, 'PS-G9: sessão exclusiva de Clientes mantida');
    v.igual((await page.locator('#area-nome').innerText()).trim(), 'Clientes', 'seletor mostra área ativa Clientes');
    v.igual(await page.locator('#area-cor').getAttribute('data-cor-area'), 'azul', 'data-cor-area atualizado para azul');

    await simPost('atraso-area', { area: 'trabalho', ms: 0 });
    await fechar();
  };

  casos['TW-26'] = async (v) => {
    await simPost('reiniciar');
    // Sobe uma segunda origem local isolada real (porta diferente = origem diferente, CM-20.5/PS-C5)
    const appSrv = criarServidorAppCrossOrigin({ slug: 'achados', nome: 'Achados' });
    const origemApp = await appSrv.escutar(0, '127.0.0.1');
    const simIso = criarServidor({
      origensApps: [origemApp],
      aoRevogarSessao: (pessoa) => appSrv.revogarSessoes(pessoa),
    });
    const baseIso = await simIso.escutar(0, '127.0.0.1');
    appSrv.definirMundo(simIso.mundo);
    appSrv.definirOrigemPortal(baseIso);
    const credIso = simIso.credenciais;

    try {
      const ctx = await navegador.newContext({ viewport: { width: 1440, height: 900 }, baseURL: baseIso, locale: 'pt-BR' });
      v.contextos.add(ctx);
      await ligarRotasFaltando(ctx);
      await ctx.addInitScript(monitor);
      const page = await ctx.newPage();
      await page.goto('/');
      await page.locator('#acesso input[name="pessoa"]').fill(credIso.pessoa);
      await page.locator('#acesso input[name="senha"]').fill(credIso.senha);
      await page.locator('#acesso form[aria-label="Entrar com conta"] button[type="submit"]').click();
      await page.locator('#casca:not([hidden])').waitFor({ timeout: 5000 });

      // 1. Entrada padrão em Caixa
      v.igual(await page.locator('#barra-abas .aba-nav.ativa').innerText(), 'Caixa', 'entrada padrão abre na aba Caixa (#900)');

      // 2. Abre >= 8 abas para validar busca automática no popover de abas
      for (const id of ['aba-porti', 'aba-subir', 'aba-equipe', 'aba-agenda', 'aba-conversas', 'aba-conhecimento', 'aba-apps']) {
        await page.locator(`#${id}`).click();
      }
      v.min(await page.locator('#barra-abas .aba-nav').count(), 8, '8 abas abertas na barra');
      await page.locator('#barra-abas button[aria-label="Listar todas as abas"]').click();
      await page.locator('.abas-pop .abas-pop-busca').waitFor({ timeout: 3000 });
      await page.locator('.abas-pop .abas-pop-busca').fill('Agenda');
      v.igual(await page.locator('.abas-pop .abas-pop-item').count(), 1, 'busca de abas filtra corretamente para Agenda');
      await page.keyboard.press('Escape');

      // 3. Clique do meio fecha aba
      const antesFechar = await page.locator('#barra-abas .aba-nav').count();
      await page.locator('#barra-abas .aba-nav[title="Drive & Wiki"]').click({ button: 'middle' });
      v.igual(await page.locator('#barra-abas .aba-nav').count(), antesFechar - 1, 'clique do meio fecha a aba');

      // 4. Split H/V (data-split 20..80) + persistência após reload
      await page.locator('#bt-dividir-painel').click();
      await page.locator('.split-no[data-dir="h"][data-split="50"]').waitFor({ timeout: 3000 });
      await page.locator('.split-div').focus();
      await page.keyboard.press('ArrowRight');
      v.igual(await page.locator('.split-no').getAttribute('data-split'), '55', 'teclado ajusta split para 55');
      await page.reload();
      await page.locator('.split-no[data-dir="h"][data-split="55"]').waitFor({ timeout: 5000 });
      v.min(await page.locator('.aba-nav').count(), 5, 'reload restaura abas salvas e split da área (#900)');

      // 5. CM-20.5 / PS-C5: abertura de App dedicado no palco via handshake /_nucleo/embutir + destruição na troca de área (PS-C2)
      await page.locator('#aba-apps').click();
      await page.locator('#vista-apps .n4t-app[data-app="achados"] [data-acao="abrir-app"]').click();
      const ifr = page.locator('.app-aba-wrap iframe.app-iframe');
      await ifr.waitFor({ timeout: 5000 });
      v.igual(
        await ifr.getAttribute('sandbox'),
        'allow-scripts allow-same-origin allow-forms allow-downloads allow-popups allow-popups-to-escape-sandbox',
        'CM-20.5: sandbox exato do palco',
      );
      v.igual(await ifr.getAttribute('referrerpolicy'), 'no-referrer', 'PS-C5: referrerpolicy no-referrer');
      v.igual(await ifr.getAttribute('allow'), null, 'PS-C5: sem atributo allow');
      v.igual(await ifr.getAttribute('src'), `${origemApp}/_nucleo/embutir`, 'CM-20.5: src inicia em /_nucleo/embutir sem bilhete na URL');
      await page.frameLocator('.app-aba-wrap iframe.app-iframe').locator('#app-titulo').waitFor({ timeout: 5000 });

      // Troca de área destrói iframe (PS-C2)
      await page.locator('#bt-area').click();
      await page.locator('#menu-area:not([hidden]) [data-area-id="clientes"]').click();
      await page.locator('#vista-caixa .pedido[data-sessao="s-clientes-1"]').waitFor({ timeout: 5000 });
      v.igual(await page.locator('iframe.app-iframe').count(), 0, 'PS-C2: troca de área destrói iframe do app');

      const mon = await page.evaluate(() => ({ csp: window.__csp || [], estilos: window.__estilos || [] }));
      v.ok(mon.csp.length === 0, `TW-26 zero violações CSP/Trusted Types: ${JSON.stringify(mon.csp)}`);
      v.ok(mon.estilos.length === 0, `TW-26 zero element.style: ${JSON.stringify(mon.estilos)}`);
      v.contextos.delete(ctx);
      await ctx.close();
    } finally {
      await simIso.fechar();
      await appSrv.fechar();
    }
  };

  casos['TW-27'] = async (v) => {
    await simPost('reiniciar');
    const matriz = [[360, 800], [390, 844], [430, 932], [768, 1024], [1280, 800], [1440, 900]];
    const rotas = [
      ['caixa', '/caixa'],
      ['subir', '/subir'],
      ['gatilhos', '/agenda/gatilhos'],
      ['areas', '/config/areas'],
    ];
    let capturas = 0;
    for (const [w, h] of matriz) {
      const movel = w <= 430;
      for (const tema of ['claro', 'escuro']) {
        const { page, fechar } = await abrir(v, { largura: w, altura: h, tema });
        for (const [nome, rota] of rotas) {
          await page.goto(rota);
          await page.locator('#casca:not([hidden])').waitFor({ timeout: 6000 });
          await page.waitForTimeout(160);
          const m = await page.evaluate(medirLayout, { alvos: movel });
          v.igual(m.overflow, 0, `${nome} ${w}x${h} ${tema}: overflow`);
          v.ok(m.estouros.length === 0, `${nome} ${w}x${h} ${tema}: estouros ${m.estouros.join(', ')}`);
          v.min(m.menorFonte, 13, `${nome} ${w}x${h} ${tema}: menor fonte (${m.fonteEl})`);
          if (w <= 720 && Number.isFinite(m.menorCampo)) v.min(m.menorCampo, 16, `${nome} ${w}x${h} ${tema}: campo < 16px (${m.campoEl})`);
          if (movel) v.ok(m.alvos.length === 0, `${nome} ${w}x${h} ${tema}: alvos < 40×40: ${m.alvos.join(', ')}`);
          if (opcoes.saida && (w === 390 || w === 1440) && (nome === 'caixa' || nome === 'gatilhos')) {
            const { mkdirSync } = await import('node:fs');
            mkdirSync(opcoes.saida, { recursive: true });
            await page.screenshot({ path: join(opcoes.saida, `tw27-${nome}-${w}x${h}-${tema}.png`), fullPage: false, caret: 'initial' });
            capturas++;
          }
        }
        await fechar();
      }
    }
    v.metrica('combinacoes_onda1', matriz.length * 2 * rotas.length);
    if (capturas) v.metrica('capturas', capturas);
  };


  casos['TW-28'] = async (v) => {
    await simPost('reiniciar');
    const dentroViewport = async (page, rotulo) => {
      const box = await page.evaluate(() => {
        const el = document.querySelector('.menu-ctx[role="menu"]');
        if (!el) return null;
        const r = el.getBoundingClientRect();
        return { l: r.left, t: r.top, r: r.right, b: r.bottom, w: r.width, h: r.height, vw: window.innerWidth, vh: window.innerHeight };
      });
      v.ok(Boolean(box), `${rotulo}: menu presente na tela`);
      if (box) {
        v.ok(box.l >= -0.5 && box.t >= -0.5 && box.r <= box.vw + 0.5 && box.b <= box.vh + 0.5,
          `${rotulo}: menu dentro da viewport (${Math.round(box.l)},${Math.round(box.t)}..${Math.round(box.r)},${Math.round(box.b)} em ${box.vw}x${box.vh})`);
      }
    };

    // Desktop 1440x900 claro e escuro: botão direito em cartão de conversa, aba de conversa, aba comum, cabeçalho do chat e botões da casca
    for (const tema of ['claro', 'escuro']) {
      const { page, fechar } = await abrir(v, { largura: 1440, altura: 900, tema });
      await page.goto('/caixa');
      await page.locator('#casca:not([hidden])').waitFor({ timeout: 6000 });
      await page.locator('.cartao-sessao[data-sessao]').first().waitFor({ timeout: 6000 });

      // 1) Botão direito em botão da barra lateral (#aba-conversas) e no botão + (#bt-nova-aba)
      await page.locator('#aba-conversas').click({ button: 'right' });
      const menuRail = page.locator('.menu-ctx[role="menu"]');
      await menuRail.waitFor({ state: 'visible', timeout: 4000 });
      v.ok(await menuRail.locator('[data-ctx-acao="abrir-vista-lado"]').isVisible(), `${tema}: rail mostra Abrir ao lado`);
      v.ok(await menuRail.locator('[data-ctx-acao="nova-conversa"]').isVisible(), `${tema}: rail Conversas mostra Nova conversa`);
      await dentroViewport(page, `desktop ${tema} rail`);
      await page.keyboard.press('Escape');
      v.ok((await menuRail.count()) === 0, `${tema}: Escape fecha menu da rail`);

      await page.locator('#bt-nova-aba').click({ button: 'right' });
      await menuRail.waitFor({ state: 'visible', timeout: 4000 });
      v.ok(await menuRail.locator('[data-ctx-acao="nova-aba"]').isVisible(), `${tema}: + mostra Nova aba`);
      v.ok(await menuRail.locator('[data-ctx-acao="nova-conversa"]').isVisible(), `${tema}: + mostra Nova conversa`);
      await dentroViewport(page, `desktop ${tema} nova-aba`);
      await page.keyboard.press('Escape');

      // 2) Botão direito em cartão de conversa (livre/rodando) -> Abrir em aba
      const cartao = page.locator('.cartao-sessao[data-sessao]:not(.vez):not(.erro)').first();
      await cartao.click({ button: 'right' });
      const menuCartao = page.locator('.menu-ctx[role="menu"]');
      await menuCartao.waitFor({ state: 'visible', timeout: 4000 });
      v.ok(await menuCartao.locator('[data-ctx-acao="abrir-em-aba"]').isVisible(), `${tema}: cartão mostra Abrir em aba`);
      v.ok(await menuCartao.locator('[data-ctx-acao="copiar-link"]').isVisible(), `${tema}: cartão mostra Copiar link`);
      v.ok(await menuCartao.locator('[data-ctx-acao="fixar-conversa"]').isVisible(), `${tema}: cartão mostra Fixar conversa`);
      await dentroViewport(page, `desktop ${tema} cartao`);
      await menuCartao.locator('[data-ctx-acao="abrir-em-aba"]').click();

      // 3) Aba de conversa criada na barra de abas -> botão direito traz opções do chat + da aba
      const abaChat = page.locator('.aba-nav[data-aba-tipo="conversa"]').first();
      await abaChat.waitFor({ state: 'visible', timeout: 4000 });
      await page.locator('#conversa:not([hidden]) .conv-topo').waitFor({ state: 'visible', timeout: 5000 });
      await abaChat.click({ button: 'right' });
      const menuAbaChat = page.locator('.menu-ctx[role="menu"]');
      await menuAbaChat.waitFor({ state: 'visible', timeout: 4000 });
      v.ok(await menuAbaChat.locator('[data-ctx-acao="fixar-conversa"]').isVisible(), `${tema}: aba chat mostra Fixar conversa`);
      v.ok(await menuAbaChat.locator('[data-ctx-acao="alternar-lida"]').isVisible(), `${tema}: aba chat mostra Marcar não lida`);
      v.ok(await menuAbaChat.locator('[data-ctx-acao="fechar-aba"]').isVisible(), `${tema}: aba chat mostra Fechar aba`);
      v.ok(await menuAbaChat.locator('[data-ctx-acao="fechar-outras"]').isVisible(), `${tema}: aba chat mostra Fechar outras abas`);
      await dentroViewport(page, `desktop ${tema} aba-chat`);

      // Fixa a conversa e checa no painel lateral
      await menuAbaChat.locator('[data-ctx-acao="fixar-conversa"]').click();
      await page.keyboard.press('Control+\\');
      await page.locator('#painel-lat:not([hidden])').waitFor({ state: 'visible', timeout: 4000 });
      await page.locator('#bt-lat-conversas').click();
      await page.locator('#lat-corpo .lat-grupo-tit', { hasText: 'Fixadas' }).waitFor({ state: 'visible', timeout: 4000 });
      const txtLat = await page.locator('#lat-corpo').textContent();
      v.ok(txtLat && txtLat.includes('Fixadas'), `${tema}: conversa fixada aparece no grupo Fixadas`);

      // 4) Botão direito no cabeçalho da conversa aberta (#conversa .conv-topo) — perto da borda direita
      await page.locator('#conversa .conv-topo').click({ button: 'right' });
      const menuCab = page.locator('.menu-ctx[role="menu"]');
      await menuCab.waitFor({ state: 'visible', timeout: 4000 });
      v.ok(await menuCab.locator('[data-ctx-acao="modo-foco"]').isVisible(), `${tema}: cabeçalho mostra Modo foco`);
      v.ok(await menuCab.locator('[data-ctx-acao="ver-contexto"]').isVisible(), `${tema}: cabeçalho mostra Ver contexto e custo`);
      await dentroViewport(page, `desktop ${tema} cabecalho-chat`);
      const mDesk = await page.evaluate(medirLayout, { alvos: false });
      v.igual(mDesk.overflow, 0, `desktop ${tema}: overflow com menu aberto`);
      v.ok(mDesk.estouros.length === 0, `desktop ${tema}: estouros com menu aberto (${mDesk.estouros.join(', ')})`);
      await page.keyboard.press('Escape');
      await fechar();
    }

    // Mobile 360x740, 390x844 e 430x932 claro e escuro: bottom sheet sem overflow, dentro da viewport e alvos >= 40x40
    for (const [w, hgt] of [[360, 740], [390, 844], [430, 932]]) {
      for (const tema of ['claro', 'escuro']) {
        const { page, fechar } = await abrir(v, { largura: w, altura: hgt, tema });
        await page.goto('/caixa');
        await page.locator('#casca:not([hidden])').waitFor({ timeout: 6000 });
        await page.locator('.cartao-sessao[data-sessao]').first().waitFor({ timeout: 6000 });

        // Cartão de conversa -> bottom sheet
        await page.locator('.cartao-sessao[data-sessao]').first().dispatchEvent('contextmenu');
        const menuMob = page.locator('.menu-ctx[role="menu"]');
        await menuMob.waitFor({ state: 'visible', timeout: 4000 });
        await dentroViewport(page, `mobile ${w}x${hgt} ${tema} cartao`);
        const mMob = await page.evaluate(medirLayout, { alvos: true });
        v.igual(mMob.overflow, 0, `mobile ${w}x${hgt} ${tema}: overflow com menu aberto`);
        v.ok(mMob.estouros.length === 0, `mobile ${w}x${hgt} ${tema}: estouros (${mMob.estouros.join(', ')})`);
        v.ok(mMob.alvos.length === 0, `mobile ${w}x${hgt} ${tema}: alvos < 40x40 (${mMob.alvos.join(', ')})`);
        await page.keyboard.press('Escape');

        // Botão Mesa na barra inferior -> bottom sheet
        await page.locator('#mob-nav-mesa').dispatchEvent('contextmenu');
        await menuMob.waitFor({ state: 'visible', timeout: 4000 });
        v.ok(await menuMob.locator('[data-ctx-acao="abrir-arquivos"]').isVisible(), `mobile ${w}x${hgt} ${tema}: Mesa mostra Arquivos da VPS`);
        await dentroViewport(page, `mobile ${w}x${hgt} ${tema} mesa`);
        await page.keyboard.press('Escape');

        // Folha de abas mobile -> menu de contexto na aba
        await page.locator('#bt-mob-abas').click();
        const btFolhaAba = page.locator('#folha-abas .folha-aba-bt[data-aba-id]').first();
        await btFolhaAba.waitFor({ state: 'visible', timeout: 4000 });
        await btFolhaAba.dispatchEvent('contextmenu');
        await menuMob.waitFor({ state: 'visible', timeout: 4000 });
        v.ok(await menuMob.locator('[data-ctx-acao="fechar-aba"]').isVisible(), `mobile ${w}x${hgt} ${tema}: aba da folha mostra Fechar aba`);
        await dentroViewport(page, `mobile ${w}x${hgt} ${tema} folha-aba`);
        await page.keyboard.press('Escape');
        await fechar();
      }
    }
  };

  // =========================================================================
  const ids = Object.keys(casos);
  const escolhidos = so && so.length ? ids.filter((i) => so.includes(i)) : ids;
  const resultados = [];
  process.stdout.write(`# Playwright ${modulo} · Chromium ${versaoNavegador} · servidor ${base}\n`);
  try {
    for (const id of escolhidos) {
      const v = new Verificacao();
      const t0 = Date.now();
      let relogio = null;
      try {
        await Promise.race([casos[id](v), new Promise((_, falhar) => {
          relogio = setTimeout(() => falhar(new Error('tempo limite de 240 s')), 240000);
        })]);
      } catch (e) {
        v.falhas.push(`exceção: ${(e && e.message ? e.message : String(e)).split('\n').slice(0, 3).join(' | ')}`);
      } finally {
        clearTimeout(relogio);
        // contexto residual (exceção/tempo limite) não pode seguir vivo no próximo caso
        const sobra = await v.encerrar();
        if (sobra) v.metrica('contextos_fechados_no_finally', sobra);
      }
      const ms = Date.now() - t0;
      const ok = v.falhas.length === 0;
      resultados.push({ id, ok, ms, metricas: v.metricas, falhas: v.falhas });
      const met = Object.entries(v.metricas).map(([k, x]) => `${k}=${typeof x === 'object' ? JSON.stringify(x) : x}`).join(' ');
      process.stdout.write(`${ok ? 'PASS' : 'FAIL'} ${id} (${ms} ms)${met ? ` ${met}` : ''}${ok ? '' : ` · ${v.falhas.length} falha(s): ${v.falhas.slice(0, 4).join(' ; ')}`}\n`);
    }
  } finally {
    await navegador.close().catch(() => null);
    await sim.fechar().catch(() => null);
  }
  const passou = resultados.filter((r) => r.ok).length;
  const resumo = { navegador: `Chromium ${versaoNavegador}`, total: escolhidos.length, passou, falhou: escolhidos.length - passou, todos: passou === ids.length && escolhidos.length === ids.length, resultados };
  process.stdout.write(`${JSON.stringify(resumo)}\n`);
  return resumo;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const i = process.argv.indexOf('--so');
  const so = i > 0 ? String(process.argv[i + 1] || '').split(',').map((x) => x.trim()).filter(Boolean) : null;
  const is = process.argv.indexOf('--saida');
  const saida = is > 0 ? String(process.argv[is + 1] || '') : null;
  executar({ so, saida })
    .then((r) => process.exit(r.todos ? 0 : 1))
    .catch((e) => {
      process.stderr.write(`ERRO ${e && e.stack ? e.stack : e}\n`);
      process.exit(2);
    });
}
