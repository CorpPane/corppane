#!/usr/bin/env node
// Prova Playwright (desktop 1440px + mobile 360/390/430px, claro e escuro) da sub-vista lazy Conexões > Colab.
// Cobre as 13 rotas de /api/v1/conexoes/colab/*, desafio titular_reauth e os 3 eventos SSE colab.* (CONTRATO.md §8).
//
// Uso: node portal-testes/colab-playwright.mjs [--saida /tmp/corppane-colab-playwright]

import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { criarServidor } from './servidor-simulado/servidor.mjs';
import { medirPacote, medirModulosLazy, auditar, WEB } from './medir.mjs';

const argv = process.argv.slice(2);
const arg = (n, p) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : p; };
const SAIDA = arg('--saida', '/tmp/corppane-colab-playwright');

async function carregarPlaywright() {
  for (const nome of [process.env.PLAYWRIGHT_MODULE, 'playwright'].filter(Boolean)) {
    try { const m = await import(nome); if (m.chromium) return m; } catch { /* próximo */ }
  }
  const req = createRequire(import.meta.url);
  for (const nome of [process.env.PLAYWRIGHT_MODULE, 'playwright', 'playwright-core'].filter(Boolean)) {
    try { const m = req(nome); if (m && m.chromium) return m; } catch { /* próximo */ }
  }
  throw new Error('Playwright não encontrado.');
}

function criarEstadoColabSimulado() {
  const agora = Date.now();
  const rotasChamadas = new Set();
  const desafios = new Map();
  let seqDes = 0;

  const dados = {
    disponivel_no_servidor: true,
    cli_versao: '0.8.1',
    politica: { todas_gpus_liberadas: true, rodizio_automatico: true },
    contas: [
      {
        id: 'clb_01',
        perfil_slug: 'principal',
        apelido: 'Colab\u202EPrincipal',
        area_id: 'trabalho',
        identificacao_mascarada: 'leo\u200B•••@exemplo.com',
        estado: 'ativa',
        motivo_estado: '',
        usar_public_api: 0,
        teto_padrao_min: 30,
        timeout_ocioso_padrao_s: 120,
        max_sessoes_simultaneas: 2,
        cu_saldo: 94.5,
        cu_taxa_hora: 1.96,
        cu_medido_em: agora - 180000,
        etag: 'etag-c1-v1',
      },
      {
        id: 'clb_02',
        perfil_slug: 'video',
        apelido: 'Colab Vídeo',
        area_id: null,
        identificacao_mascarada: 'vid•••@exemplo.com',
        estado: 'login_vencido',
        motivo_estado: 'invalid_grant\u202E',
        usar_public_api: 1,
        teto_padrao_min: 60,
        timeout_ocioso_padrao_s: 300,
        max_sessoes_simultaneas: 1,
        cu_saldo: 12.0,
        cu_taxa_hora: 13.08,
        cu_medido_em: agora - 3600000,
        etag: 'etag-c2-v1',
      },
      {
        id: 'clb_03',
        perfil_slug: 'evals',
        apelido: 'Colab Evals',
        area_id: null,
        identificacao_mascarada: 'ev•••@exemplo.com',
        estado: 'pausada',
        motivo_estado: '',
        usar_public_api: 0,
        teto_padrao_min: 20,
        timeout_ocioso_padrao_s: 120,
        max_sessoes_simultaneas: 2,
        cu_saldo: 48.0,
        cu_taxa_hora: 0.0,
        cu_medido_em: agora - 7200000,
        etag: 'etag-c3-v1',
      },
    ],
    padroes_area: [
      { area_id: 'trabalho', conta_id: 'clb_01', definido_em: agora - 600000 },
    ],
    sessoes_ativas: [
      {
        conta_id: 'clb_01',
        perfil_slug: 'principal',
        endpoint: 'm-s-cp01\u202E',
        sessao_colab: 'cp-abc123def456',
        acelerador: 'A100',
        shape: 'highmem',
        variant: 'gpu',
        origem: 'corppane',
        execucao_id: 'cex_01',
        iniciada_em: agora - 95000,
      },
      {
        conta_id: 'clb_01',
        perfil_slug: 'principal',
        endpoint: 'm-s-ext99',
        sessao_colab: 'notebook-manual',
        acelerador: 'T4',
        shape: 'standard',
        variant: 'gpu',
        origem: 'externa',
        execucao_id: null,
        iniciada_em: agora - 420000,
      },
    ],
    execucoes_recentes: [
      {
        id: 'cex_01',
        conta_id: 'clb_01',
        perfil_slug: 'principal',
        origem: 'mcp',
        acelerador: 'A100',
        high_mem: 1,
        estado: 'rodando',
        codigo_saida: null,
        motivo_erro: '',
        saida_resumo: '',
        iniciada_em: agora - 95000,
        encerrada_em: null,
      },
      {
        id: 'cex_02',
        conta_id: 'clb_01',
        perfil_slug: 'principal',
        origem: 'codemode',
        acelerador: 'T4',
        high_mem: 0,
        estado: 'concluida',
        codigo_saida: 0,
        motivo_erro: '',
        saida_resumo: '',
        iniciada_em: agora - 600000,
        encerrada_em: agora - 540000,
      },
    ],
  };

  const saidas = {
    cex_01: 'GPU A100 alocada · passo 1/4\u200B rodando...',
    cex_02: '<saida-colab conta="principal" acelerador="T4">Whisper concluido\u202E em 42s · segredo [REDIGIDO]</saida-colab>',
  };

  function responder(metodo, pathname, search, corpo = {}) {
    // Desafio titular_reauth (n4t-desafio.js)
    if (metodo === 'POST' && pathname === '/api/v1/auth/titular/desafios') {
      const id = `des-titular-${++seqDes}`;
      const d = {
        desafio_id: id,
        tipo: 'titular_reauth',
        acao_codigo: corpo.acao_codigo || 'colab.acao',
        resumo_canonico: JSON.stringify({ acao: corpo.acao_codigo || 'colab.acao', alvo: corpo.alvo || {} }),
        metodos_aceitos: ['senha_totp'],
        expira_em: Date.now() + 180000,
      };
      desafios.set(id, d);
      return { status: 201, json: { ok: true, desafio: d } };
    }
    const mDesGet = /^\/api\/v1\/auth\/titular\/desafios\/([^/]+)$/.exec(pathname);
    if (metodo === 'GET' && mDesGet) {
      const d = desafios.get(decodeURIComponent(mDesGet[1]));
      return d ? { status: 200, json: { ok: true, ...d } } : { status: 404, json: { ok: false } };
    }
    const mDesConf = /^\/api\/v1\/auth\/titular\/desafios\/([^/]+)\/confirmar$/.exec(pathname);
    if (metodo === 'POST' && mDesConf) {
      return { status: 200, json: { ok: true, confirmado: true } };
    }

    // 13 rotas fechadas de /api/v1/conexoes/colab/*
    if (metodo === 'GET' && pathname === '/api/v1/conexoes/colab') {
      rotasChamadas.add('GET /api/v1/conexoes/colab');
      return { status: 200, json: { ok: true, ...structuredClone(dados) } };
    }
    if (metodo === 'POST' && pathname === '/api/v1/conexoes/colab/contas/iniciar-login') {
      rotasChamadas.add('POST /api/v1/conexoes/colab/contas/iniciar-login');
      return {
        status: 201,
        json: {
          ok: true,
          login_id: 'cll_pw_01',
          auth_url: 'https://accounts.google.com/o/oauth2/v2/auth?response_type=code&client_id=test',
          redirect_uri: 'https://sdk.cloud.google.com/applicationdefaultauthcode.html',
          expira_em: Date.now() + 600000,
        },
      };
    }
    const mCod = /^\/api\/v1\/conexoes\/colab\/logins\/([^/]+)\/codigo$/.exec(pathname);
    if (metodo === 'POST' && mCod) {
      rotasChamadas.add('POST /api/v1/conexoes/colab/logins/{login_id}/codigo');
      const lid = decodeURIComponent(mCod[1]);
      if (lid === 'cll_reauth_02') {
        const c2 = dados.contas.find((c) => c.id === 'clb_02');
        c2.estado = 'ativa';
        c2.motivo_estado = '';
        return { status: 200, json: { ok: true, conta: { ...c2 } } };
      }
      const nova = {
        id: 'clb_04',
        perfil_slug: 'pesquisa',
        apelido: 'Colab Pesquisa',
        area_id: 'trabalho',
        identificacao_mascarada: 'pes•••@exemplo.com',
        estado: 'ativa',
        motivo_estado: '',
        usar_public_api: 0,
        teto_padrao_min: 45,
        timeout_ocioso_padrao_s: 180,
        max_sessoes_simultaneas: 2,
        cu_saldo: 100.0,
        cu_taxa_hora: 0.0,
        cu_medido_em: Date.now(),
        etag: 'etag-c4-v1',
      };
      dados.contas.push(nova);
      return { status: 200, json: { ok: true, conta: nova } };
    }
    const mReauth = /^\/api\/v1\/conexoes\/colab\/contas\/([^/]+)\/reautenticar$/.exec(pathname);
    if (metodo === 'POST' && mReauth) {
      rotasChamadas.add('POST /api/v1/conexoes/colab/contas/{id}/reautenticar');
      return {
        status: 201,
        json: {
          ok: true,
          login_id: 'cll_reauth_02',
          auth_url: 'https://accounts.google.com/o/oauth2/v2/auth?response_type=code&reauth=1',
          redirect_uri: 'https://sdk.cloud.google.com/applicationdefaultauthcode.html',
          expira_em: Date.now() + 600000,
        },
      };
    }
    const mConf = /^\/api\/v1\/conexoes\/colab\/contas\/([^/]+)\/conferir$/.exec(pathname);
    if (metodo === 'POST' && mConf) {
      rotasChamadas.add('POST /api/v1/conexoes/colab/contas/{id}/conferir');
      const cid = decodeURIComponent(mConf[1]);
      const c = dados.contas.find((x) => x.id === cid);
      c.cu_saldo = 91.25;
      c.cu_medido_em = Date.now();
      return {
        status: 200,
        json: { ok: true, conta: { ...c }, sessoes_remotas: dados.sessoes_ativas.filter((s) => s.conta_id === cid) },
      };
    }
    const mEnc = /^\/api\/v1\/conexoes\/colab\/contas\/([^/]+)\/sessoes\/encerrar$/.exec(pathname);
    if (metodo === 'POST' && mEnc) {
      rotasChamadas.add('POST /api/v1/conexoes/colab/contas/{id}/sessoes/encerrar');
      dados.sessoes_ativas = dados.sessoes_ativas.filter((s) => s.endpoint !== corpo.endpoint);
      return { status: 200, json: { ok: true, endpoint: corpo.endpoint } };
    }
    const mConta = /^\/api\/v1\/conexoes\/colab\/contas\/([^/]+)$/.exec(pathname);
    if (metodo === 'PATCH' && mConta) {
      rotasChamadas.add('PATCH /api/v1/conexoes/colab/contas/{id}');
      const c = dados.contas.find((x) => x.id === decodeURIComponent(mConta[1]));
      if (corpo.pausada !== undefined) c.estado = corpo.pausada ? 'pausada' : 'ativa';
      if (corpo.apelido !== undefined) c.apelido = corpo.apelido;
      if (corpo.teto_padrao_min !== undefined) c.teto_padrao_min = corpo.teto_padrao_min;
      if (corpo.timeout_ocioso_padrao_s !== undefined) c.timeout_ocioso_padrao_s = corpo.timeout_ocioso_padrao_s;
      if (corpo.max_sessoes_simultaneas !== undefined) c.max_sessoes_simultaneas = corpo.max_sessoes_simultaneas;
      if (corpo.usar_public_api !== undefined) c.usar_public_api = corpo.usar_public_api ? 1 : 0;
      c.etag = `${c.etag}-u`;
      return { status: 200, json: { ok: true, conta: { ...c } } };
    }
    if (metodo === 'DELETE' && mConta) {
      rotasChamadas.add('DELETE /api/v1/conexoes/colab/contas/{id}');
      const cid = decodeURIComponent(mConta[1]);
      dados.contas = dados.contas.filter((x) => x.id !== cid);
      dados.padroes_area = dados.padroes_area.filter((p) => p.conta_id !== cid);
      dados.sessoes_ativas = dados.sessoes_ativas.filter((s) => s.conta_id !== cid);
      return { status: 200, json: { ok: true, sessoes_encerradas: 0 } };
    }
    if (metodo === 'PUT' && pathname === '/api/v1/conexoes/colab/padrao') {
      rotasChamadas.add('PUT /api/v1/conexoes/colab/padrao');
      const padrao = { area_id: corpo.area_id, conta_id: corpo.conta_id, definido_em: Date.now() };
      dados.padroes_area = [...dados.padroes_area.filter((p) => p.area_id !== corpo.area_id), padrao];
      return { status: 200, json: { ok: true, padrao } };
    }
    if (metodo === 'DELETE' && pathname === '/api/v1/conexoes/colab/padrao') {
      rotasChamadas.add('DELETE /api/v1/conexoes/colab/padrao');
      const areaId = new URLSearchParams(search).get('area_id') || '';
      dados.padroes_area = dados.padroes_area.filter((p) => p.area_id !== areaId);
      return { status: 200, json: { ok: true } };
    }
    if (metodo === 'POST' && pathname === '/api/v1/conexoes/colab/execucoes') {
      rotasChamadas.add('POST /api/v1/conexoes/colab/execucoes');
      const contaEscolhida = corpo.conta_id || ((dados.contas.find((x) => x.estado === 'ativa') || {}).id || 'clb_01');
      const nova = {
        id: 'cex_03',
        conta_id: contaEscolhida,
        perfil_slug: (dados.contas.find((x) => x.id === contaEscolhida) || {}).perfil_slug || 'principal',
        origem: 'api_humana',
        acelerador: corpo.acelerador,
        high_mem: corpo.high_mem ? 1 : 0,
        estado: 'rodando',
        codigo_saida: null,
        motivo_erro: '',
        saida_resumo: '',
        iniciada_em: Date.now(),
        encerrada_em: null,
      };
      saidas.cex_03 = 'GPU check ok';
      dados.execucoes_recentes.unshift(nova);
      return { status: 201, json: { ok: true, execucao: nova } };
    }
    const mExecCanc = /^\/api\/v1\/conexoes\/colab\/execucoes\/([^/]+)\/cancelar$/.exec(pathname);
    if (metodo === 'POST' && mExecCanc) {
      rotasChamadas.add('POST /api/v1/conexoes/colab/execucoes/{id}/cancelar');
      const ex = dados.execucoes_recentes.find((x) => x.id === decodeURIComponent(mExecCanc[1]));
      ex.estado = 'cancelada';
      ex.encerrada_em = Date.now();
      return { status: 200, json: { ok: true, execucao: { ...ex } } };
    }
    const mExecDet = /^\/api\/v1\/conexoes\/colab\/execucoes\/([^/]+)$/.exec(pathname);
    if (metodo === 'GET' && mExecDet) {
      rotasChamadas.add('GET /api/v1/conexoes/colab/execucoes/{id}');
      const ex = dados.execucoes_recentes.find((x) => x.id === decodeURIComponent(mExecDet[1]));
      return { status: 200, json: { ok: true, execucao: { ...ex, saida_resumo: saidas[ex.id] || '' } } };
    }
    return null;
  }

  return { dados, rotasChamadas, responder };
}

function medirLayout(minAlvo, escopoSel = '#vista-conexoes') {
  const de = document.documentElement;
  const raiz = document.querySelector(escopoSel) || document.body;
  const visivel = (el) => {
    if (el.checkVisibility && !el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) return false;
    const b = el.getBoundingClientRect();
    return b.width > 0 && b.height > 0;
  };
  const pequenos = [];
  const alvos = [...raiz.querySelectorAll('button, a[href], select, summary, input:not([type="hidden"]):not([type="checkbox"]):not([type="radio"]):not([type="range"]), [role="tab"]')]
    .filter((el) => visivel(el));
  for (const el of alvos) {
    const b = el.getBoundingClientRect();
    if (b.height < minAlvo - 0.5 || b.width < minAlvo - 0.5) {
      pequenos.push(`${el.tagName.toLowerCase()}${el.dataset.acao ? `[${el.dataset.acao}]` : ''}:${Math.round(b.width)}x${Math.round(b.height)}px`);
    }
  }
  const inlineStyles = [...raiz.querySelectorAll('[style]')].length;
  const texto = raiz.innerText || '';
  const vazado = /\bundefined\b|\[object Object\]|\bNaN\b/.test(texto);
  let culpado = '';
  if (de.scrollWidth > de.clientWidth) {
    const fora = [...raiz.querySelectorAll('*')].filter((el) => visivel(el) && el.getBoundingClientRect().right > de.clientWidth + 0.5);
    culpado = fora.slice(0, 5).map((el) => `${el.tagName.toLowerCase()}.${String(el.className || '').replace(/\s+/g, '.')}:${Math.round(el.getBoundingClientRect().right)}`).join(', ');
  }
  return {
    overflow: de.scrollWidth - de.clientWidth,
    culpado,
    alvos: alvos.length,
    pequenos,
    inlineStyles,
    vazado,
  };
}

async function confirmarDesafioTitular(page) {
  const dlgDes = page.locator('dialog.n4t-dlg').last();
  await dlgDes.locator('[data-acao="desafio-senha"]').waitFor({ timeout: 8000 });
  await dlgDes.locator('input[name="senha-atual"]').fill('senha-teste');
  await dlgDes.locator('input[name="codigo-totp"]').fill('123456');
  await dlgDes.locator('[data-acao="desafio-senha"]').click();
}

async function abrirAbaConexoesColab(page, movel) {
  if (movel) {
    await page.locator('#bt-mob-menu').click();
  }
  await page.locator('#aba-conexoes').click();
  await page.locator('#vista-conexoes:not([hidden])').waitFor({ timeout: 10000 });
}

async function main() {
  mkdirSync(SAIDA, { recursive: true });
  const sim = criarServidor();
  const baseIp = await sim.escutar(0, '127.0.0.1');
  const porta = new URL(baseIp).port;
  const base = `http://localhost:${porta}`;
  const pw = await carregarPlaywright();
  const lanc = { headless: true };
  if (process.env.PLAYWRIGHT_CHROME_PATH) lanc.executablePath = process.env.PLAYWRIGHT_CHROME_PATH;
  const nav = await pw.chromium.launch(lanc);

  const relatorio = {
    ok: true,
    medir: {
      faixa1_gzip_b: medirPacote(WEB).gzip,
      faixa1_kib: Number((medirPacote(WEB).gzip / 1024).toFixed(2)),
      colab_js_kib: Number((medirModulosLazy(WEB).arquivos.find((a) => a.arquivo === 'ativos/js/lazy/colab-painel.js').gzip / 1024).toFixed(2)),
      colab_css_kib: Number((medirModulosLazy(WEB).arquivos.find((a) => a.arquivo === 'ativos/css/lazy/colab.css').gzip / 1024).toFixed(2)),
      violacoes: auditar(WEB).violacoes.length,
    },
    checagens: [],
    viewports: [],
    rotas_exercitadas: [],
    sse_exercitados: [],
    erros: [],
  };

  const assertOk = (cond, msg) => {
    relatorio.checagens.push({ ok: !!cond, msg });
    if (!cond) {
      relatorio.ok = false;
      relatorio.erros.push(msg);
      throw new Error(msg);
    }
  };

  function emitirSseColab(nome, dados) {
    const env = {
      evento_id: ++sim.mundo.seq,
      nome,
      dados,
      visivelPara: (p) => p === 'ana',
    };
    for (const fn of sim.mundo.ouvintes) fn(env);
  }

  async function abrirContexto(largura, altura, tema, mock) {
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
    const obs = { console: [], csp: [], pedidosAtivos: [] };
    await ctx.exposeBinding('__cspEvt', (_o, d) => obs.csp.push(d));
    await ctx.addInitScript(() => {
      document.addEventListener('securitypolicyviolation', (e) => {
        try { window.__cspEvt({ d: e.violatedDirective, b: e.blockedURI }); } catch { /* ignora */ }
      }, true);
    });
    await ctx.route('**/api/v1/**', async (route) => {
      const req = route.request();
      const u = new URL(req.url());
      if (u.pathname.startsWith('/api/v1/conexoes/colab') || u.pathname.startsWith('/api/v1/auth/titular/desafios')) {
        let corpo = {};
        try { corpo = req.postDataJSON() || {}; } catch { corpo = {}; }
        const r = mock.responder(req.method(), u.pathname, u.search, corpo);
        if (r) {
          return route.fulfill({
            status: r.status,
            headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
            body: JSON.stringify(r.json),
          });
        }
      }
      return route.continue();
    });

    const page = await ctx.newPage();
    page.on('request', (req) => {
      const u = req.url();
      if (u.includes('colab')) obs.pedidosAtivos.push(u);
    });
    page.on('console', (m) => {
      if (m.type() !== 'error') return;
      const t = m.text();
      if (/status of 401|status of 404/i.test(t)) return;
      obs.console.push(t);
    });
    page.on('pageerror', (e) => obs.console.push(`pageerror: ${e.message}`));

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

  try {
    // 1. Desktop 1440px (claro): prova completa das 13 rotas + 3 eventos SSE + carregamento lazy
    const mockFull = criarEstadoColabSimulado();
    {
      const { ctx, page, obs } = await abrirContexto(1440, 900, 'claro', mockFull);
      try {
        await abrirAbaConexoesColab(page, false);
        assertOk(obs.pedidosAtivos.length === 0, `Lazy: zero pedidos colab antes do 1º clique (${obs.pedidosAtivos.length})`);

        await page.locator('[data-subvista="colab"]').click();
        await page.locator('[data-vista-colab="1"] [data-colab-conta="clb_01"]').waitFor({ timeout: 10000 });
        assertOk(new URL(page.url()).pathname === '/conexoes/colab', 'URL atualizada para /conexoes/colab');
        assertOk(obs.pedidosAtivos.some((u) => u.includes('colab-painel.js')), 'colab-painel.js baixado sob demanda');
        assertOk(obs.pedidosAtivos.some((u) => u.includes('colab.css')), 'colab.css baixado sob demanda');

        const layoutClaro = await page.evaluate(medirLayout, 30);
        assertOk(layoutClaro.overflow <= 0, `1440/claro overflow=${layoutClaro.overflow} (${layoutClaro.culpado})`);
        assertOk(layoutClaro.inlineStyles === 0, `1440/claro inlineStyles=${layoutClaro.inlineStyles}`);
        assertOk(!layoutClaro.vazado, '1440/claro sem undefined/NaN/[object Object]');
        relatorio.viewports.push({ largura: 1440, tema: 'claro', ...layoutClaro });

        // Verifica M-73 revelado nos cartões e sessões
        const ocultos = await page.locator('[data-vista-colab="1"] .u-oculto').count();
        assertOk(ocultos >= 3, `1440/claro M-73 revelou ${ocultos} caracteres ocultos`);
        await page.screenshot({ path: join(SAIDA, 'desktop-1440-claro.png'), fullPage: true });

        // Exercita Conferir (rota 9)
        await page.locator('[data-colab-conta="clb_01"] [data-acao="colab-conferir"]').click();
        await page.locator('[data-colab-conta="clb_01"]:has-text("91,25 CUs")').waitFor({ timeout: 8000 });

        // Exercita Definir padrão da área (rotas 7 e 8)
        await page.locator('[data-colab-conta="clb_01"] [data-acao="colab-padrao"]').click();
        const dlgPad = page.locator('dialog.clb-dlg');
        await dlgPad.locator('[data-acao="colab-remover-padrao"]').click();
        await dlgPad.locator('[data-campo="colab-padrao-area"]').selectOption('*');
        await dlgPad.locator('[data-acao="dialogo-ok"]').click();
        await page.locator('[data-colab-conta="clb_01"] [data-padrao-area="*"]').waitFor({ timeout: 8000 });

        // Exercita Editar tetos (rota 5a)
        await page.locator('[data-colab-conta="clb_01"] [data-acao="colab-editar"]').click();
        const dlgEd = page.locator('dialog.clb-dlg');
        await dlgEd.locator('[data-campo="colab-edit-teto"]').fill('45');
        await dlgEd.locator('[data-acao="dialogo-ok"]').click();
        await page.locator('[data-colab-conta="clb_01"]:has-text("Teto 45 min")').waitFor({ timeout: 8000 });

        // Exercita Pausar/Retomar (rota 5b)
        await page.locator('[data-colab-conta="clb_03"] [data-acao="colab-pausar"]').click();
        await page.locator('[data-colab-conta="clb_03"][data-estado-conta="ativa"]').waitFor({ timeout: 8000 });

        // Exercita Modal Conectar conta 2 passos (rotas 2 e 3 + obterDesafio titular_reauth)
        await page.locator('[data-acao="colab-conectar"]').click();
        const dlgCon = page.locator('dialog.clb-dlg');
        await dlgCon.locator('[data-campo="colab-apelido"]').fill('Colab Pesquisa');
        await dlgCon.locator('[data-campo="colab-slug"]').fill('pesquisa');
        await page.screenshot({ path: join(SAIDA, 'modal-1440-claro-passo1.png') });
        await dlgCon.locator('[data-acao="colab-iniciar-login"]').click();
        await dlgCon.locator('[data-acao="colab-abrir-google"]').waitFor({ timeout: 8000 });
        await page.screenshot({ path: join(SAIDA, 'modal-1440-claro-passo2.png') });
        await dlgCon.locator('[data-campo="colab-codigo"]').fill('4/0Acv_pw_novo');
        await dlgCon.locator('[data-acao="colab-enviar-codigo"]').click();
        await page.locator('[data-colab-conta="clb_04"]').waitFor({ timeout: 8000 });

        // Exercita Reautenticar (rota 4 + rota 3 + titular_reauth)
        await page.locator('[data-colab-conta="clb_02"] [data-acao="colab-reautenticar"]').click();
        await confirmarDesafioTitular(page);
        const dlgReauth = page.locator('dialog.clb-dlg');
        await dlgReauth.locator('[data-campo="colab-codigo"]').waitFor({ timeout: 8000 });
        await dlgReauth.locator('[data-campo="colab-codigo"]').fill('4/0Acv_pw_reauth');
        await dlgReauth.locator('[data-acao="colab-enviar-codigo"]').click();
        await page.locator('[data-colab-conta="clb_02"][data-estado-conta="ativa"]').waitFor({ timeout: 8000 });

        // Exercita Remover (rota 6 + confirmar + titular_reauth)
        await page.locator('[data-colab-conta="clb_04"] [data-acao="colab-remover"]').click();
        await page.locator('dialog [data-confirmar]').click();
        await confirmarDesafioTitular(page);
        await page.locator('[data-colab-conta="clb_04"]').waitFor({ state: 'detached', timeout: 8000 });

        // Exercita Sessões ativas & Reconciliação: 2 cliques em Encerrar (rota 10)
        const btEncExt = page.locator('[data-origem-sessao="externa"] [data-acao="colab-encerrar-sessao"]');
        await btEncExt.click();
        assertOk((await btEncExt.getAttribute('data-armado')) === '1', '1º clique armou confirmação rápida');
        await btEncExt.click();
        await page.locator('[data-origem-sessao="externa"]').waitFor({ state: 'detached', timeout: 8000 });

        // Exercita Executar job (rota 11) + L4 desabilita high_mem
        await page.locator('[data-acao="colab-executar"]').click();
        const dlgEx = page.locator('dialog.clb-dlg');
        await dlgEx.locator('[data-campo="colab-exec-acc"]').selectOption('L4');
        assertOk(await dlgEx.locator('[data-campo="colab-exec-high-mem"]').isDisabled(), 'L4 desabilita High-RAM');
        await dlgEx.locator('[data-campo="colab-exec-acc"]').selectOption('H100');
        await dlgEx.locator('[data-campo="colab-exec-codigo"]').fill('print("H100 ok")');
        await dlgEx.locator('[data-acao="dialogo-ok"]').click();
        await page.locator('[data-colab-execucao="cex_03"]').waitFor({ timeout: 8000 });

        // Exercita <details><pre> saída redigida (rota 12) + M-73
        await page.locator('[data-colab-execucao="cex_02"] [data-acao="colab-toggle-saida"]').click();
        await page.locator('[data-colab-execucao="cex_02"] pre .u-oculto').waitFor({ timeout: 8000 });

        // Exercita Cancelar execução ativa (rota 13)
        await page.locator('[data-colab-execucao="cex_03"] [data-acao="colab-cancelar-exec"]').click();
        await page.locator('[data-colab-execucao="cex_03"][data-estado-exec="cancelada"]').waitFor({ timeout: 8000 });

        // Exercita os 3 eventos SSE reais via /api/v1/fluxo
        emitirSseColab('colab.conta.alterada', {
          conta_id: 'clb_01', perfil_slug: 'principal', estado: 'login_vencido',
          motivo_estado: 'token_expirado_sse', cu_saldo: 40.5, cu_taxa_hora: 2.0, cu_medido_em: Date.now(),
        });
        await page.locator('[data-colab-conta="clb_01"][data-estado-conta="login_vencido"]').waitFor({ timeout: 8000 });
        relatorio.sse_exercitados.push('colab.conta.alterada');

        emitirSseColab('colab.execucao.alterada', {
          execucao_id: 'cex_sse_live', conta_id: 'clb_01', acelerador: 'V5E1', estado: 'rodando',
        });
        await page.locator('[data-colab-execucao="cex_sse_live"]').waitFor({ timeout: 8000 });
        relatorio.sse_exercitados.push('colab.execucao.alterada');

        emitirSseColab('colab.orfa.encerrada', {
          conta_id: 'clb_01', endpoint: 'm-s-cp01\u202E', execucao_id: 'cex_sse_live',
        });
        await page.locator('[data-colab-execucao="cex_sse_live"][data-estado-exec="orfa_encerrada"]').waitFor({ timeout: 8000 });
        await page.locator('[data-origem-sessao="corppane"]').waitFor({ state: 'detached', timeout: 8000 });
        relatorio.sse_exercitados.push('colab.orfa.encerrada');

        assertOk(obs.csp.length === 0, `1440/claro 0 violações CSP/TT (${JSON.stringify(obs.csp)})`);
        assertOk(obs.console.length === 0, `1440/claro 0 erros console (${JSON.stringify(obs.console)})`);
        relatorio.rotas_exercitadas = [...mockFull.rotasChamadas].sort();
        assertOk(relatorio.rotas_exercitadas.length === 13, `Todas as 13 rotas exercitadas (${relatorio.rotas_exercitadas.length}/13)`);
      } finally {
        await ctx.close();
      }
    }

    // 2. Desktop 1440px (escuro) + Mobile 360px, 390px, 430px (claro e escuro)
    const matriz = [
      { largura: 1440, altura: 900, tema: 'escuro', minAlvo: 30 },
      { largura: 360, altura: 780, tema: 'claro', minAlvo: 40 },
      { largura: 360, altura: 780, tema: 'escuro', minAlvo: 40 },
      { largura: 390, altura: 844, tema: 'claro', minAlvo: 40 },
      { largura: 390, altura: 844, tema: 'escuro', minAlvo: 40 },
      { largura: 430, altura: 932, tema: 'claro', minAlvo: 40 },
      { largura: 430, altura: 932, tema: 'escuro', minAlvo: 40 },
    ];

    for (const item of matriz) {
      const mock = criarEstadoColabSimulado();
      const movel = item.largura <= 430;
      const { ctx, page, obs } = await abrirContexto(item.largura, item.altura, item.tema, mock);
      try {
        await abrirAbaConexoesColab(page, movel);
        await page.locator('[data-subvista="colab"]').click();
        await page.locator('[data-vista-colab="1"] [data-colab-conta="clb_01"]').waitFor({ timeout: 10000 });
        await page.locator('[data-colab-execucao="cex_02"] [data-acao="colab-toggle-saida"]').click();
        await page.locator('[data-colab-execucao="cex_02"] pre').waitFor({ timeout: 8000 });

        const med = await page.evaluate(medirLayout, item.minAlvo);
        relatorio.viewports.push({ largura: item.largura, tema: item.tema, ...med });
        assertOk(med.overflow <= 0, `${item.largura}/${item.tema} overflow=${med.overflow} (${med.culpado})`);
        assertOk(med.pequenos.length === 0, `${item.largura}/${item.tema} alvos < ${item.minAlvo}px: ${med.pequenos.join(', ')}`);
        assertOk(med.inlineStyles === 0, `${item.largura}/${item.tema} inlineStyles=${med.inlineStyles}`);
        assertOk(!med.vazado, `${item.largura}/${item.tema} sem texto vazado`);
        assertOk(obs.csp.length === 0, `${item.largura}/${item.tema} 0 CSP/TT (${JSON.stringify(obs.csp)})`);
        assertOk(obs.console.length === 0, `${item.largura}/${item.tema} 0 console (${JSON.stringify(obs.console)})`);

        await page.screenshot({ path: join(SAIDA, `${movel ? 'mobile' : 'desktop'}-${item.largura}-${item.tema}.png`), fullPage: true });

        // Em 360px escuro, confere também o modal 2 passos aberto (0 overflow e alvos >= 40px)
        if (item.largura === 360 && item.tema === 'escuro') {
          await page.locator('[data-acao="colab-conectar"]').click();
          await page.locator('dialog.clb-dlg [data-campo="colab-apelido"]').waitFor({ timeout: 8000 });
          const medDlg = await page.evaluate(({ min }) => {
            const de = document.documentElement;
            const dlg = document.querySelector('dialog.clb-dlg');
            const alvos = [...dlg.querySelectorAll('button, a[href], select, input:not([type="hidden"]):not([type="checkbox"])')]
              .filter((el) => el.getBoundingClientRect().width > 0);
            const pequenos = alvos
              .filter((el) => el.getBoundingClientRect().height < min - 0.5 || el.getBoundingClientRect().width < min - 0.5)
              .map((el) => `${el.tagName}:${Math.round(el.getBoundingClientRect().width)}x${Math.round(el.getBoundingClientRect().height)}`);
            return { overflow: de.scrollWidth - de.clientWidth, pequenos };
          }, { min: 40 });
          assertOk(medDlg.overflow <= 0, `360/escuro modal overflow=${medDlg.overflow}`);
          assertOk(medDlg.pequenos.length === 0, `360/escuro modal alvos < 40px: ${medDlg.pequenos.join(', ')}`);
          await page.screenshot({ path: join(SAIDA, 'modal-360-escuro.png') });
          await page.locator('dialog.clb-dlg [data-acao="dialogo-cancelar"]').click();
        }
      } finally {
        await ctx.close();
      }
    }
  } finally {
    await nav.close();
    await sim.fechar();
    writeFileSync(join(SAIDA, 'relatorio.json'), JSON.stringify(relatorio, null, 2));
  }

  console.log(JSON.stringify({
    ok: relatorio.ok,
    medir: relatorio.medir,
    rotas: relatorio.rotas_exercitadas.length,
    sse: relatorio.sse_exercitados,
    viewports: relatorio.viewports.map((v) => `${v.largura}/${v.tema}:ov=${v.overflow},alvos=${v.alvos},peq=${v.pequenos.length}`),
    checagens_ok: relatorio.checagens.filter((c) => c.ok).length,
    checagens_total: relatorio.checagens.length,
    saida: SAIDA,
  }, null, 2));
  if (!relatorio.ok) process.exit(1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
