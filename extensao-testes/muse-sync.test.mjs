// Suíte de testes da sincronização de cota da Meta Muse AI:
// - Extração recursiva JSON, Next.js RSC / self.__next_f / __NEXT_DATA__ e fallback seguro do DOM
// - content-muse-main.js (fetch, XHR, __next_f, __NEXT_DATA__, DOM fallback, ORQ_MUSE_EXTRAIR_AGORA)
// - content-muse.js (runtime.onMessage -> window.postMessage -> runtime.sendMessage + sendResponse)
// - background.js (ORQ_SINCRONIZAR_COTA_MUSE: sem aba, aba ativa, fallback executeScript, erro servidor, segurança sender)
// - sidepanel.html + sidepanel.js (botão "Sincronizar agora", estado carregando, atualização imediata e avisos)

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

import {
  extrairCotaDeNextFlightMuse,
  extrairCotaDeObjetoMuse,
  extrairCotaDeTextoMuse,
  extrairCotaDoDomMuse,
  fnMuseExtrairCotaMain,
  normalizarCotaMuse,
} from '../extensao/lib/muse.js';
import { criarControladorExtensao } from '../extensao/background.js';

const DIR_EXTENSAO = join(dirname(fileURLToPath(import.meta.url)), '..', 'extensao');
const SRC_MAIN = readFileSync(join(DIR_EXTENSAO, 'content-muse-main.js'), 'utf8');
const SRC_ISOLADO = readFileSync(join(DIR_EXTENSAO, 'content-muse.js'), 'utf8');
const SRC_HTML = readFileSync(join(DIR_EXTENSAO, 'sidepanel.html'), 'utf8');
const SRC_SIDEPANEL = readFileSync(join(DIR_EXTENSAO, 'sidepanel.js'), 'utf8');

const EXT_ID = 'ext-muse-sync-teste';
const URL_PAINEL = `chrome-extension://${EXT_ID}/sidepanel.html`;
const SENDER_PAINEL = { id: EXT_ID, url: URL_PAINEL };

test('extração recursiva JSON: Muse RSC, payload genérico de credits/usage/plan/reset, anti-falso-positivo e sem segredos', () => {
  // 1) Formato Muse RSC com chunk hexadecimal (ex.: 1a:)
  const rscHex = [
    '0:{"ok":true}',
    '1a:["$","$L1",null,{"subscription":{"tier":{"name":"Muse Pro"},"usage":{"percentUsed":42.38,"resetsAt":1798000000},"topupBalance":7,"statusSubtitle":"Renova segunda"}}]',
  ].join('\n');
  const cotaRsc = extrairCotaDeTextoMuse(rscHex);
  assert.ok(cotaRsc);
  assert.equal(cotaRsc.percent_used, 42.4);
  assert.equal(cotaRsc.plan, 'Muse Pro');
  assert.equal(cotaRsc.reset_at, 1798000000000);
  assert.equal(cotaRsc.topup_balance, 7);
  assert.equal(cotaRsc.status_subtitle, 'Renova segunda');

  // 2) JSON aninhado genérico: não quebra no primeiro campo, herda plan do pai e calcula percent_used + remaining
  const generico = {
    meta: { page: 1, limit: 20, total: 200 }, // paginação não deve vencer!
    account: {
      planName: 'Muse Team',
      token: 'segredo-super-confidencial',
      cookie: 'sid=123',
      billing: {
        resetsAt: '2026-12-31T12:00:00Z',
        credits: {
          used: 30,
          limit: 120,
          remaining: 90,
        },
      },
    },
  };
  const cotaGen = extrairCotaDeObjetoMuse(generico);
  assert.ok(cotaGen);
  assert.equal(cotaGen.percent_used, 25);
  assert.equal(cotaGen.used, 30);
  assert.equal(cotaGen.limit, 120);
  assert.equal(cotaGen.remaining, 90);
  assert.equal(cotaGen.plan, 'Muse Team');
  assert.equal(cotaGen.reset_at, Date.parse('2026-12-31T12:00:00Z'));
  const jsonSerializado = JSON.stringify(cotaGen);
  assert.equal(jsonSerializado.includes('segredo-super-confidencial'), false);
  assert.equal(jsonSerializado.includes('sid=123'), false);

  // 3) Paginação isolada nunca vira cota
  assert.equal(extrairCotaDeObjetoMuse({ page: 1, limit: 25, total: 500 }), null);

  // 4) percentRemaining + UNMETERED
  const porRestante = extrairCotaDeObjetoMuse({ quota: { percentRemaining: 35, plan: 'Plus' } });
  assert.equal(porRestante.percent_used, 65);
  assert.equal(porRestante.plan, 'Plus');

  const ilimitado = extrairCotaDeObjetoMuse({ subscription: { usage: { quotaStatus: 'UNMETERED' }, tier: { name: 'Enterprise' } } });
  assert.equal(ilimitado.unlimited, true);
  assert.equal(ilimitado.percent_used, 0);
  assert.equal(ilimitado.plan, 'Enterprise');
});

test('parsing de self.__next_f e scripts inline __next_f.push', () => {
  // Array runtime self.__next_f
  const nextF = [
    [1, '0:["$","html",null,{}]\n'],
    [1, '2b:{"subscription":{"tier":{"name":"Muse Plus"},"usage":{"percentUsed":71.2,"resetsAt":1798500000}}}\n'],
  ];
  const deArray = extrairCotaDeNextFlightMuse(nextF);
  assert.ok(deArray);
  assert.equal(deArray.percent_used, 71.2);
  assert.equal(deArray.plan, 'Muse Plus');
  assert.equal(deArray.source, 'next_f');

  // Script inline HTML com self.__next_f.push([1,"..."])
  const payloadEscapado = JSON.stringify('9:["$","section",null,{"usage":{"percentUsed":19.5},"plan":"Muse Pro"}]\n');
  const scriptHtml = `(self.__next_f=self.__next_f||[]).push([1,${payloadEscapado}])`;
  const deScript = extrairCotaDeNextFlightMuse(null, [scriptHtml]);
  assert.ok(deScript);
  assert.equal(deScript.percent_used, 19.5);
  assert.equal(deScript.plan, 'Muse Pro');
});

test('fallback seguro do DOM visível: progressbar, percentuais, fração e bloqueio de segredos', () => {
  const criarDocFake = ({ elementos = [], innerText = '' }) => ({
    querySelectorAll(sel) {
      if (sel.includes('progressbar')) return elementos;
      return [];
    },
    body: { innerText },
  });

  // 1) Elemento progressbar
  const cotaProg = extrairCotaDoDomMuse(
    criarDocFake({
      elementos: [
        {
          tagName: 'DIV',
          getAttribute: (n) =>
            n === 'role'
              ? 'progressbar'
              : n === 'aria-label'
                ? 'Weekly quota usage'
                : n === 'aria-valuenow'
                  ? '48'
                  : n === 'aria-valuemax'
                    ? '100'
                    : null,
          hasAttribute: (n) => n === 'aria-valuenow',
          textContent: '',
          parentElement: { textContent: 'Muse Pro · Resets in 3 days' },
        },
      ],
    }),
  );
  assert.ok(cotaProg);
  assert.equal(cotaProg.percent_used, 48);
  assert.equal(cotaProg.plan, 'Muse Pro');
  assert.equal(cotaProg.status_subtitle, 'Resets in 3 days');
  assert.equal(cotaProg.source, 'dom');

  // 2) Fração no innerText + linha com segredo ignorada
  const cotaTexto = extrairCotaDoDomMuse(
    criarDocFake({
      innerText: [
        'token=Bearer abcdefgh123456 99% used',
        'Muse Free',
        '45 / 150 credits',
      ].join('\n'),
    }),
  );
  assert.ok(cotaTexto);
  assert.equal(cotaTexto.used, 45);
  assert.equal(cotaTexto.limit, 150);
  assert.equal(cotaTexto.percent_used, 30);
  assert.equal(cotaTexto.plan, 'Muse Free');
});

function criarAmbienteMainSandbox({ nextData = null, nextF = null, innerText = '', scripts = [] } = {}) {
  const listenersWindow = new Map();
  const mensagensPostadas = [];
  const datasetDoc = {};

  function FakeXhr() {
    this.status = 200;
    this.responseURL = '';
    this.responseType = '';
    this.response = null;
    this.responseText = '';
    this._headers = {};
    this._listeners = {};
  }
  FakeXhr.prototype.open = function () {};
  FakeXhr.prototype.send = function () {};
  FakeXhr.prototype.addEventListener = function (ev, fn) {
    this._listeners[ev] = this._listeners[ev] || [];
    this._listeners[ev].push(fn);
  };
  FakeXhr.prototype.getResponseHeader = function (k) {
    return this._headers[String(k).toLowerCase()] || '';
  };

  const doc = {
    readyState: 'complete',
    documentElement: { dataset: datasetDoc },
    body: { innerText },
    querySelectorAll(sel) {
      if (sel.includes('script')) return scripts.map((textContent) => ({ textContent }));
      return [];
    },
    addEventListener() {},
  };

  let vmGlobal = null;
  const win = {
    location: { origin: 'https://muse.ai', href: 'https://muse.ai/' },
    document: doc,
    __NEXT_DATA__: nextData,
    __next_f: nextF,
    XMLHttpRequest: FakeXhr,
    CustomEvent: class CustomEvent {
      constructor(type, init = {}) {
        this.type = type;
        this.detail = init.detail;
      }
    },
    fetch: async () => ({
      ok: true,
      url: 'https://muse.ai/api/noop',
      headers: { get: () => 'application/json' },
      clone() {
        return this;
      },
      async text() {
        return '{}';
      },
    }),
    addEventListener(tipo, fn) {
      if (!listenersWindow.has(tipo)) listenersWindow.set(tipo, new Set());
      listenersWindow.get(tipo).add(fn);
    },
    removeEventListener(tipo, fn) {
      listenersWindow.get(tipo)?.delete(fn);
    },
    dispatchEvent(ev) {
      for (const fn of listenersWindow.get(ev.type) || []) fn(ev);
      return true;
    },
    postMessage(data, targetOrigin) {
      mensagensPostadas.push({ data, targetOrigin });
      for (const fn of listenersWindow.get('message') || []) {
        fn({ source: vmGlobal || win, data });
      }
    },
  };
  win.window = win;
  win.self = win;
  win.setTimeout = setTimeout;
  win.clearTimeout = clearTimeout;

  const ctx = vm.createContext(win);
  vmGlobal = vm.runInContext('this', ctx);
  vm.runInContext(SRC_MAIN, ctx);

  return { win, doc, datasetDoc, mensagensPostadas, FakeXhr, listenersWindow };
}

test('content-muse-main.js: intercepta fetch + XHR, lê __next_f e responde ORQ_MUSE_EXTRAIR_AGORA', async () => {
  // 1) Fetch API de billing/usage + XHR + listener ORQ_MUSE_EXTRAIR_AGORA
  const sb = criarAmbienteMainSandbox({
    innerText: '30% remaining',
  });

  // Simula resposta XHR JSON de API de créditos
  const xhr = new sb.FakeXhr();
  xhr.open('GET', 'https://muse.ai/api/billing/credits');
  xhr.send();
  xhr.status = 200;
  xhr.responseURL = 'https://muse.ai/api/billing/credits';
  xhr.responseType = 'json';
  xhr.response = {
    plan: 'Muse Pro',
    credits: { used: 18, limit: 90, remaining: 72 },
    resetsAt: 1799000000,
  };
  for (const fn of xhr._listeners.load || []) fn();

  assert.equal(sb.win.__corppaneMusePonteV1.cota.percent_used, 20);
  assert.equal(sb.win.__corppaneMusePonteV1.cota.plan, 'Muse Pro');
  assert.equal(sb.win.__corppaneMusePonteV1.cota.source, 'xhr');

  // Dispara ORQ_MUSE_EXTRAIR_AGORA via window.postMessage
  sb.mensagensPostadas.length = 0;
  sb.win.postMessage({ tipo: 'ORQ_MUSE_EXTRAIR_AGORA', requestId: 'req-1' }, '*');
  await new Promise((r) => setTimeout(r, 30));

  const resp = sb.mensagensPostadas.find((m) => m.data?.tipo === 'ORQ_MUSE_COTA_EXTRAIDA');
  assert.ok(resp);
  assert.equal(resp.data.requestId, 'req-1');
  assert.equal(resp.data.ok, true);
  assert.equal(resp.data.cota.percent_used, 20);

  // 2) Fallback DOM quando não há cache/Next.js/API
  const sbDom = criarAmbienteMainSandbox({
    innerText: 'Muse Free\n64% used\nResets in 4 days',
  });
  sbDom.win.postMessage({ tipo: 'ORQ_MUSE_EXTRAIR_AGORA', requestId: 'req-dom' }, '*');
  await new Promise((r) => setTimeout(r, 30));
  const respDom = sbDom.mensagensPostadas.find((m) => m.data?.tipo === 'ORQ_MUSE_COTA_EXTRAIDA');
  assert.ok(respDom);
  assert.equal(respDom.data.ok, true);
  assert.equal(respDom.data.cota.percent_used, 64);
  assert.equal(respDom.data.cota.plan, 'Muse Free');
  assert.equal(respDom.data.cota.source, 'dom');
});

test('content-muse.js: ponte ISOLATED encaminha ORQ_MUSE_EXTRAIR_AGORA, grava cache e envia ao background', async () => {
  const listenersRuntime = [];
  const listenersWindow = new Map();
  const enviadasRuntime = [];
  const storageLocal = {};

  let vmGlobal = null;
  const win = {
    location: { origin: 'https://muse.ai', href: 'https://muse.ai/' },
    document: {
      documentElement: { dataset: {}, classList: { contains: () => false, toggle: () => {} } },
      body: null,
      querySelector: () => null,
      querySelectorAll: () => [],
      getElementById: () => null,
      addEventListener() {},
    },
    MutationObserver: class {
      observe() {}
      takeRecords() { return []; }
    },
    chrome: {
      runtime: {
        id: EXT_ID,
        onMessage: { addListener: (fn) => listenersRuntime.push(fn) },
        sendMessage: async (msg) => {
          enviadasRuntime.push(msg);
          return { ok: true };
        },
      },
      storage: {
        local: {
          async get() { return {}; },
          async set(o) { Object.assign(storageLocal, o); },
        },
        onChanged: { addListener() {} },
      },
    },
    addEventListener(tipo, fn) {
      if (!listenersWindow.has(tipo)) listenersWindow.set(tipo, new Set());
      listenersWindow.get(tipo).add(fn);
    },
    removeEventListener(tipo, fn) {
      listenersWindow.get(tipo)?.delete(fn);
    },
    postMessage(data) {
      if (data?.tipo === 'ORQ_MUSE_EXTRAIR_AGORA') {
        setTimeout(() => {
          const resposta = {
            source: vmGlobal || win,
            data: {
              tipo: 'ORQ_MUSE_COTA_EXTRAIDA',
              requestId: data.requestId,
              ok: true,
              cota: { percent_used: 55, plan: 'Muse Pro', unlimited: false },
            },
          };
          for (const fn of listenersWindow.get('message') || []) fn(resposta);
        }, 5);
      }
    },
    setTimeout,
    clearTimeout,
  };
  win.window = win;
  win.self = win;

  const ctx = vm.createContext(win);
  vmGlobal = vm.runInContext('this', ctx);
  vm.runInContext(SRC_ISOLADO, ctx);
  assert.equal(listenersRuntime.length, 1);

  const resp = await new Promise((resolve) => {
    const ret = listenersRuntime[0]({ tipo: 'ORQ_MUSE_EXTRAIR_AGORA' }, {}, resolve);
    assert.equal(ret, true);
  });

  assert.equal(resp.ok, true);
  assert.equal(resp.cota.percent_used, 55);
  assert.equal(storageLocal.muse_cota_cache.percent_used, 55);
  assert.equal(enviadasRuntime.some((m) => m.tipo === 'ORQ_MUSE_COTA_EXTRAIDA' && m.cota.percent_used === 55), true);
});

function criarChromeMockSync({ abas = [], onSendMessage, onExecuteScript } = {}) {
  const storageLocal = {};
  const storageSession = {};
  return {
    _storageLocal: storageLocal,
    runtime: {
      id: EXT_ID,
      getURL: (p) => `chrome-extension://${EXT_ID}/${p}`,
      sendMessage: async () => ({}),
    },
    storage: {
      local: {
        get: async (ks) => {
          const out = {};
          for (const k of Array.isArray(ks) ? ks : Object.keys(storageLocal)) out[k] = storageLocal[k];
          return out;
        },
        set: async (o) => Object.assign(storageLocal, o),
      },
      session: {
        get: async (ks) => {
          const out = {};
          for (const k of Array.isArray(ks) ? ks : Object.keys(storageSession)) out[k] = storageSession[k];
          return out;
        },
        set: async (o) => Object.assign(storageSession, o),
      },
    },
    tabs: {
      query: async () => abas.map((a) => ({ ...a })),
      sendMessage: async (tabId, msg) => {
        if (onSendMessage) return onSendMessage(tabId, msg);
        throw new Error('Receiving end does not exist');
      },
    },
    scripting: {
      executeScript: async (opts) => {
        if (onExecuteScript) return onExecuteScript(opts);
        return [{ result: { ok: false, cota: null } }];
      },
    },
  };
}

test('background.js ORQ_SINCRONIZAR_COTA_MUSE: sem aba, aba presente, fallback executeScript, erro real e segurança', async () => {
  // 1) Sem nenhuma aba muse.ai aberta
  const ctrlSemAba = criarControladorExtensao({
    chromeApi: criarChromeMockSync({ abas: [{ id: 1, url: 'https://exemplo.com', active: true }] }),
    autoPoll: false,
  });
  const rSemAba = await ctrlSemAba.tratarMensagem({ tipo: 'ORQ_SINCRONIZAR_COTA_MUSE' }, SENDER_PAINEL);
  assert.equal(rSemAba.ok, false);
  assert.equal(rSemAba.motivo, 'sem_aba_muse');
  assert.match(rSemAba.mensagem, /Abra muse\.ai/i);

  // 2) Aba presente e content script responde normalmente
  const calls = { sendMessage: 0, executeScript: 0 };
  const ctrlComAba = criarControladorExtensao({
    chromeApi: criarChromeMockSync({
      abas: [{ id: 42, url: 'https://muse.ai/c/123', active: true }],
      onSendMessage: async (tabId, msg) => {
        calls.sendMessage += 1;
        assert.equal(tabId, 42);
        assert.equal(msg.tipo, 'ORQ_MUSE_EXTRAIR_AGORA');
        return { ok: true, cota: { percentUsed: 33.3, plan: 'Muse Pro', resetsAt: 1799000000 } };
      },
      onExecuteScript: async () => {
        calls.executeScript += 1;
        return [];
      },
    }),
    autoPoll: false,
  });
  const rOk = await ctrlComAba.tratarMensagem({ tipo: 'ORQ_SINCRONIZAR_COTA_MUSE' }, SENDER_PAINEL);
  assert.equal(rOk.ok, true);
  assert.equal(rOk.cota.percent_used, 33.3);
  assert.equal(calls.sendMessage, 1);
  assert.equal(calls.executeScript, 0);
  const estDepois = await ctrlComAba.obterEstadoCompleto();
  assert.equal(estDepois.muse.cota.percent_used, 33.3);

  // 3) Aba aberta antes de recarregar extensão (sendMessage falha -> fallback executeScript world MAIN)
  let mundoInjetado = '';
  let funcInjetada = null;
  const ctrlFallback = criarControladorExtensao({
    chromeApi: criarChromeMockSync({
      abas: [{ id: 77, url: 'https://app.muse.ai/', active: false }],
      onSendMessage: async () => {
        throw new Error('Could not establish connection. Receiving end does not exist.');
      },
      onExecuteScript: async (opts) => {
        mundoInjetado = opts.world;
        funcInjetada = opts.func;
        return [{ result: { ok: true, cota: { percent_used: 81.5, plan: 'Meta Muse', source: 'next_f' } } }];
      },
    }),
    autoPoll: false,
  });
  const rFallback = await ctrlFallback.tratarMensagem({ tipo: 'ORQ_SINCRONIZAR_COTA_MUSE' }, SENDER_PAINEL);
  assert.equal(rFallback.ok, true);
  assert.equal(mundoInjetado, 'MAIN');
  assert.equal(funcInjetada, fnMuseExtrairCotaMain);
  assert.equal(rFallback.cota.percent_used, 81.5);

  // 4) Aba sem cota detectada não finge sucesso
  const ctrlVazia = criarControladorExtensao({
    chromeApi: criarChromeMockSync({
      abas: [{ id: 88, url: 'https://muse.ai/', active: true }],
      onSendMessage: async () => ({ ok: false, motivo: 'cota_nao_detectada', cota: null }),
    }),
    autoPoll: false,
  });
  const rVazia = await ctrlVazia.tratarMensagem({ tipo: 'ORQ_SINCRONIZAR_COTA_MUSE' }, SENDER_PAINEL);
  assert.equal(rVazia.ok, false);
  assert.equal(rVazia.motivo, 'cota_nao_detectada');

  // 5) Sessão pareada com falha HTTP 500 no servidor retorna erro descritivo real (não finge sucesso)
  const ctrlErroServ = criarControladorExtensao({
    chromeApi: criarChromeMockSync({
      abas: [{ id: 99, url: 'https://muse.ai/', active: true }],
      onSendMessage: async () => ({ ok: true, cota: { percent_used: 40, plan: 'Muse Pro' } }),
    }),
    fetchImpl: async () => ({
      ok: false,
      status: 500,
      headers: { get: () => null },
      async text() {
        return JSON.stringify({ erro: { codigo: 'servidor.indisponivel', mensagem: 'Erro interno ao sincronizar pulso.' } });
      },
    }),
    autoPoll: false,
  });
  await ctrlErroServ.armazenamento.salvarConfig({
    url_base: 'https://corppane.exemplo.com',
    token: 'orqchrome:0123456789abcdef0123456789abcdef0123456789abcdef',
  });
  const rErroServ = await ctrlErroServ.tratarMensagem({ tipo: 'ORQ_SINCRONIZAR_COTA_MUSE' }, SENDER_PAINEL);
  assert.equal(rErroServ.ok, false);
  assert.equal(rErroServ.motivo, 'erro_servidor');
  assert.match(rErroServ.mensagem, /Erro interno ao sincronizar pulso/);

  // 6) Segurança: aba externa não pode enviar ORQ_MUSE_COTA_EXTRAIDA; aba muse.ai pode
  const rHostil = await ctrlComAba.tratarMensagem(
    { tipo: 'ORQ_MUSE_COTA_EXTRAIDA', cota: { percent_used: 10 } },
    { id: EXT_ID, tab: { id: 5, url: 'https://evil.example/' }, frameId: 0 },
  );
  assert.equal(rHostil.ok, false);
  assert.equal(rHostil.erro.codigo, 'extensao.remetente_nao_autorizado');

  const rMuseAba = await ctrlComAba.tratarMensagem(
    { tipo: 'ORQ_MUSE_COTA_EXTRAIDA', cota: { percent_used: 62, plan: 'Muse Pro' } },
    { id: EXT_ID, tab: { id: 42, url: 'https://muse.ai/' }, frameId: 0 },
  );
  assert.equal(rMuseAba.ok, true);
  assert.equal((await ctrlComAba.obterEstadoCompleto()).muse.cota.percent_used, 62);
});

test('sidepanel.html + sidepanel.js: botão Sincronizar agora, carregamento, atualização imediata e avisos', async () => {
  assert.match(SRC_HTML, /id="btn-sincronizar-muse"/);
  assert.match(SRC_HTML, /data-acao="sincronizar-cota-muse"/);
  assert.match(SRC_HTML, />Sincronizar agora</);
  assert.match(SRC_HTML, /id="muse-cota-aviso"/);

  // Simula DOM mínimo do Side Panel para validar o fluxo real de click em sidepanel.js
  const elementos = new Map();
  const criarEl = (id, props = {}) => {
    const el = {
      id,
      hidden: false,
      disabled: false,
      textContent: '',
      className: '',
      value: 0,
      checked: false,
      dataset: {},
      attributes: {},
      _listeners: {},
      setAttribute(k, v) {
        this.attributes[k] = String(v);
      },
      removeAttribute(k) {
        delete this.attributes[k];
      },
      getAttribute(k) {
        return this.attributes[k] ?? null;
      },
      addEventListener(tipo, fn) {
        this._listeners[tipo] = this._listeners[tipo] || [];
        this._listeners[tipo].push(fn);
      },
      async click() {
        for (const fn of this._listeners.click || []) await fn({ target: this });
      },
      replaceChildren() {},
      appendChild() {},
      ...props,
    };
    elementos.set(id, el);
    return el;
  };

  const btnSync = criarEl('btn-sincronizar-muse', { textContent: 'Sincronizar agora' });
  const cotaBarra = criarEl('muse-cota-barra');
  const cotaDetalhe = criarEl('muse-cota-detalhe');
  const cotaAviso = criarEl('muse-cota-aviso', { hidden: true });
  const painelCota = criarEl('muse-painel-cota');
  const painelEstado = criarEl('muse-painel-estado');
  const abaEstado = criarEl('muse-aba-estado');

  let estadoServidor = {
    ok: true,
    versao: '0.5.1',
    cfg: { conectado: true, modo: 'todas', paleta: 'grade', tema: 'claro', muse_aprovacao: 'perguntar' },
    runtime: { estado_conexao: 'conectado', historico: [], aprovacoes_pendentes: [] },
    abaAtiva: null,
    abasGrupo: 0,
    muse: { aba_aberta: false, tab_id: null, cota: null, aprovacoes_hoje: 0, ultimas_aprovacoes: [], gatilhos: [], pastas: { grupos: [], atribuicoes: {} } },
  };
  let respostaSync = { ok: false, motivo: 'sem_aba_muse', mensagem: 'Abra muse.ai em uma aba logada para sincronizar a cota.' };
  let estadoDuranteEnvio = null;

  const docMock = {
    documentElement: {
      attributes: {},
      setAttribute(k, v) { this.attributes[k] = String(v); },
      getAttribute(k) { return this.attributes[k] ?? null; },
    },
    getElementById: (id) => elementos.get(id) || null,
    querySelectorAll: () => [],
    createElement: (tag) => criarEl(`dyn_${tag}_${Math.random()}`),
  };

  const winMock = {
    document: docMock,
    __ORQ_BRIDGE__: {
      enviar: async (msg) => {
        if (msg.tipo === 'ORQ_OBTER_ESTADO') return estadoServidor;
        if (msg.tipo === 'ORQ_SINCRONIZAR_COTA_MUSE') {
          estadoDuranteEnvio = { disabled: btnSync.disabled, texto: btnSync.textContent, busy: btnSync.getAttribute('aria-busy') };
          return respostaSync;
        }
        return { ok: true };
      },
      assinar: () => {},
    },
  };
  winMock.window = winMock;

  // Carrega sidepanel.js removendo imports ES para execução direta em VM com stubs mínimos
  const codigoSemImport = SRC_SIDEPANEL
    .replace(/^import\s+[\s\S]*?from\s+['"][^'"]+['"];\r?\n/gm, '')
    .concat('\n;globalThis.__vincular = vincularEventos; globalThis.__carregar = carregarEstado;\n');

  const contexto = vm.createContext({
    ...winMock,
    PRODUTO: 'CorpPane',
    PALETAS_PAINEL: ['grade', 'oldschool', 'matrix', 'ambar', 'contraste', 'neutro', 'noturno', 'solar', 'sepia', 'lavanda'],
    h: () => docMock.createElement('div'),
    icone: () => docMock.createElement('span'),
    limpar: () => {},
    criarCanvasAvatar: () => docMock.createElement('canvas'),
    repintarCanvasAvatar: () => {},
    normalizarDominio: (d) => d,
    normalizarEntradaAllowlist: (d) => d,
    validarUrlBase: () => ({ ok: true, url: 'https://corppane.exemplo.com' }),
    normalizarCodigoPareamento: (c) => c,
    parsearEVerificarConvite: async () => ({ ok: false, erro: 'inválido' }),
    URL,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
  });
  vm.runInContext(codigoSemImport, contexto);
  await contexto.__carregar();

  // 1) Clique sem aba muse.ai mostra aviso útil e restaura botão
  await btnSync.click();
  assert.equal(estadoDuranteEnvio.disabled, true);
  assert.equal(estadoDuranteEnvio.texto, 'Sincronizando...');
  assert.equal(estadoDuranteEnvio.busy, 'true');
  assert.equal(btnSync.disabled, false);
  assert.equal(btnSync.textContent, 'Sincronizar agora');
  assert.equal(cotaAviso.hidden, false);
  assert.match(cotaAviso.textContent, /Abra muse\.ai/i);

  // 2) Clique com cota extraída atualiza barra, detalhe e estado imediatamente
  const novaCota = { percent_used: 38, plan: 'Muse Pro', unlimited: false };
  estadoServidor = {
    ...estadoServidor,
    muse: { ...estadoServidor.muse, aba_aberta: true, tab_id: 42, cota: novaCota },
  };
  respostaSync = { ok: true, tab_id: 42, cota: novaCota };
  await btnSync.click();
  assert.equal(cotaBarra.value, 62);
  assert.match(cotaDetalhe.textContent, /38% usado/);
  assert.match(painelCota.textContent, /38% usado/);
  assert.equal(abaEstado.textContent, 'Aba Muse ativa');
  assert.equal(painelEstado.textContent, 'Aba Muse ativa');
  assert.equal(cotaAviso.hidden, false);
  assert.equal(cotaAviso.className, 'aviso-inline ok');
  assert.match(cotaAviso.textContent, /sincronizada/i);
});

test('content-muse-main.js: promove ponte versaoPonte 1 para versaoPonte 2 preservando cabecalhos e cota', async () => {
  const listenersWindow = new Map();
  const mensagensPostadas = [];
  const datasetDoc = {};
  const doc = {
    readyState: 'complete',
    documentElement: { dataset: datasetDoc },
    body: { innerText: '52% used' },
    querySelectorAll: () => [],
    addEventListener() {},
  };
  let vmGlobal = null;
  const win = {
    location: { origin: 'https://muse.ai', href: 'https://muse.ai/thread/abc' },
    document: doc,
    __corppaneMusePonteV1: {
      instalada: true,
      versaoPonte: 1,
      cota: null,
      cabecalhos: { actionId: 'act-123', routerStateTree: 'tree-abc', deploymentId: 'dep-9' },
      carimbarTodosIds: () => 0,
      atualizarCotaAgora: async () => null,
    },
    CustomEvent: class CustomEvent {
      constructor(type, init = {}) {
        this.type = type;
        this.detail = init.detail;
      }
    },
    fetch: async () => ({ ok: false, url: 'https://muse.ai/', headers: { get: () => '' }, async text() { return ''; } }),
    addEventListener(tipo, fn) {
      if (!listenersWindow.has(tipo)) listenersWindow.set(tipo, new Set());
      listenersWindow.get(tipo).add(fn);
    },
    removeEventListener(tipo, fn) {
      listenersWindow.get(tipo)?.delete(fn);
    },
    dispatchEvent(ev) {
      for (const fn of listenersWindow.get(ev.type) || []) fn(ev);
      return true;
    },
    postMessage(data, targetOrigin) {
      mensagensPostadas.push({ data, targetOrigin });
      for (const fn of listenersWindow.get('message') || []) {
        fn({ source: vmGlobal || win, data });
      }
    },
  };
  win.window = win;
  win.self = win;
  win.setTimeout = setTimeout;
  win.clearTimeout = clearTimeout;
  const ctx = vm.createContext(win);
  vmGlobal = vm.runInContext('this', ctx);
  vm.runInContext(SRC_MAIN, ctx);

  assert.equal(win.__corppaneMusePonteV1.versaoPonte, 2);
  assert.equal(typeof win.__corppaneMusePonteV1.extrairCotaCompleta, 'function');
  assert.equal(win.__corppaneMusePonteV1.cabecalhos.actionId, 'act-123');
  assert.equal(win.__corppaneMusePonteV1.cabecalhos.routerStateTree, 'tree-abc');
  assert.equal(win.__corppaneMusePonteV1.cabecalhos.deploymentId, 'dep-9');

  win.postMessage({ tipo: 'ORQ_MUSE_EXTRAIR_AGORA', requestId: 'req-up' }, '*');
  await new Promise((r) => setTimeout(r, 30));
  const resp = mensagensPostadas.find((m) => m.data?.tipo === 'ORQ_MUSE_COTA_EXTRAIDA');
  assert.ok(resp);
  assert.equal(resp.data.ok, true);
  assert.equal(resp.data.cota.percent_used, 52);
});

test('background.js ORQ_SINCRONIZAR_COTA_MUSE: executa fallback executeScript quando sendMessage volta cota_nao_detectada', async () => {
  let execCalls = 0;
  const ctrl = criarControladorExtensao({
    chromeApi: criarChromeMockSync({
      abas: [{ id: 55, url: 'https://muse.ai/thread/xyz', active: true }],
      onSendMessage: async () => ({ ok: false, motivo: 'cota_nao_detectada', cota: null }),
      onExecuteScript: async () => {
        execCalls += 1;
        return [{ result: { ok: true, cota: { percent_used: 27, plan: 'Muse Pro', source: 'next_f' } } }];
      },
    }),
    autoPoll: false,
  });
  const r = await ctrl.tratarMensagem({ tipo: 'ORQ_SINCRONIZAR_COTA_MUSE' }, SENDER_PAINEL);
  assert.equal(execCalls, 1);
  assert.equal(r.ok, true);
  assert.equal(r.cota.percent_used, 27);

  // Quando nem o fallback acha cota, retorna orientação com F5
  const ctrlSem = criarControladorExtensao({
    chromeApi: criarChromeMockSync({
      abas: [{ id: 56, url: 'https://muse.ai/thread/xyz', active: true }],
      onSendMessage: async () => ({ ok: false, motivo: 'cota_nao_detectada', cota: null }),
      onExecuteScript: async () => [{ result: { ok: false, cota: null, sem_captura_inicial: true } }],
    }),
    autoPoll: false,
  });
  const rSem = await ctrlSem.tratarMensagem({ tipo: 'ORQ_SINCRONIZAR_COTA_MUSE' }, SENDER_PAINEL);
  assert.equal(rSem.ok, false);
  assert.equal(rSem.motivo, 'cota_nao_detectada');
  assert.match(rSem.mensagem, /F5/i);
});

test('fnMuseExtrairCotaMain: fallback GET same-origin extrai __next_f quando DOM e self.__next_f estão vazios', async () => {
  const chunkObj = JSON.stringify({ subscription: { usage: { percentUsed: 44.5, resetsAt: 1799000000 }, tier: { name: 'Muse Pro' } } });
  const html = `<html><head><script>self.__next_f.push([1,${JSON.stringify(`1:${chunkObj}\n`)}])</script></head><body></body></html>`;
  const origWin = globalThis.window;
  const origSelf = globalThis.self;
  const origDoc = globalThis.document;
  const origLoc = globalThis.location;
  try {
    let urlBuscada = '';
    const mockFetch = async (u) => {
      urlBuscada = String(u);
      return { ok: true, async text() { return html; } };
    };
    globalThis.location = { origin: 'https://muse.ai', href: 'https://muse.ai/thread/123' };
    globalThis.document = {
      documentElement: { dataset: {} },
      body: { innerText: 'Conversa sem cota visível' },
      querySelectorAll: () => [],
    };
    globalThis.self = { __next_f: [] };
    globalThis.window = { fetch: mockFetch };

    const res = await fnMuseExtrairCotaMain();
    assert.equal(urlBuscada, 'https://muse.ai/');
    assert.equal(res.ok, true);
    assert.equal(res.cota.percent_used, 44.5);
    assert.equal(res.cota.plan, 'Muse Pro');
    assert.equal(res.sem_captura_inicial, true);
  } finally {
    globalThis.window = origWin;
    globalThis.self = origSelf;
    globalThis.document = origDoc;
    globalThis.location = origLoc;
  }
});
