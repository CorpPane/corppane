// Testes de segurança anti-SSRF (Achado #8):
// - Validação completa de IP (IPv4 decimal/octal/hex/inteiro e IPv6 incluindo IPv4-mapped)
// - Resolução DNS fail-closed (DoH + injetável)
// - Redirecionamento manual com teto de saltos em baixar e transferir_arquivo
// - Inspeção CDP (redirectResponse e remoteIPAddress) em abrir e navegar
// - Revalidação anti-SSRF em ler (pós-redirect / meta-refresh / DNS rebinding)
// - Exceção explícita via allowlist_transfer

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';

import {
  ehHostPrivadoOuInterno,
  ehHostRedeLocalPermitida,
  ehIpPrivadoOuReservado,
  ehIpRedeLocalPermitida,
  normalizarEntradaAllowlist,
  resolverDnsDoH,
  validarDnsUrl,
  validarUrlNavegacao,
} from '../extensao/lib/dominios.js';
import { criarControladorExtensao } from '../extensao/background.js';

function criarChromeSsrfMock({ abasIniciais = [], aoAtualizarAba = null } = {}) {
  let proxTabId = 10;
  const tabs = new Map();
  const grupos = new Map();
  const downloads = [];
  const storageLocal = {};
  const storageSession = {};
  const anexados = new Set();
  const comandosDebugger = [];
  const ouvintesDebugger = [];

  for (const a of abasIniciais) {
    tabs.set(a.id, { ...a });
  }

  return {
    _tabs: tabs,
    _downloads: downloads,
    _comandosDebugger: comandosDebugger,
    _dispararEventoDebugger: (tabId, method, params) => {
      for (const fn of ouvintesDebugger) {
        fn({ tabId }, method, params);
      }
    },
    runtime: {
      id: 'ext-ssrf-teste',
      getURL: (rel) => `chrome-extension://ext-ssrf-teste/${rel}`,
      sendMessage: async () => {},
      onMessage: { addListener: () => {} },
    },
    sidePanel: { setPanelBehavior: async () => {} },
    alarms: { create: () => {}, onAlarm: { addListener: () => {} } },
    storage: {
      local: {
        async get(keys) {
          const out = {};
          for (const k of Array.isArray(keys) ? keys : Object.keys(storageLocal)) {
            if (k in storageLocal) out[k] = structuredClone(storageLocal[k]);
          }
          return out;
        },
        async set(obj) {
          Object.assign(storageLocal, structuredClone(obj));
        },
      },
      session: {
        async get(keys) {
          const out = {};
          for (const k of Array.isArray(keys) ? keys : Object.keys(storageSession)) {
            if (k in storageSession) out[k] = structuredClone(storageSession[k]);
          }
          return out;
        },
        async set(obj) {
          Object.assign(storageSession, structuredClone(obj));
        },
      },
    },
    tabs: {
      async query() {
        return [...tabs.values()].map((t) => ({ ...t }));
      },
      async get(id) {
        const t = tabs.get(id);
        if (!t) throw new Error(`Aba ${id} não encontrada`);
        return { ...t };
      },
      async create({ url, active = false }) {
        const id = ++proxTabId;
        const nova = { id, windowId: 1, active: Boolean(active), title: `Aba ${id}`, url: url || 'about:blank', groupId: -1 };
        tabs.set(id, nova);
        return { ...nova };
      },
      async update(id, props) {
        const t = tabs.get(id);
        if (!t) throw new Error(`Aba ${id} não encontrada`);
        Object.assign(t, props);
        if (aoAtualizarAba) {
          await aoAtualizarAba(id, props, t);
        }
        return { ...t };
      },
      async remove(id) {
        tabs.delete(id);
      },
      async group({ tabIds }) {
        const gid = 900;
        grupos.set(gid, { id: gid, title: 'CorpPane', color: 'purple' });
        for (const tid of tabIds) {
          const t = tabs.get(tid);
          if (t) t.groupId = gid;
        }
        return gid;
      },
      async sendMessage() {
        return { ok: true };
      },
      onUpdated: { addListener: () => {} },
      onRemoved: { addListener: () => {} },
    },
    tabGroups: {
      async get(gid) {
        const g = grupos.get(gid);
        if (!g) throw new Error('Grupo não encontrado');
        return { ...g };
      },
      async update(gid, props) {
        const g = grupos.get(gid) || { id: gid };
        Object.assign(g, props);
        grupos.set(gid, g);
        return { ...g };
      },
    },
    scripting: {
      async executeScript({ target }) {
        const aba = tabs.get(target.tabId);
        return [{ result: { titulo: aba?.title || '', url: aba?.url || '', selecao: '', texto: 'Segredo interno', truncado: false, links: [] } }];
      },
    },
    debugger: {
      async attach({ tabId }) {
        anexados.add(tabId);
      },
      async detach({ tabId }) {
        anexados.delete(tabId);
      },
      async sendCommand({ tabId }, method, params) {
        comandosDebugger.push({ tabId, method, params });
        return {};
      },
      onEvent: { addListener: (fn) => ouvintesDebugger.push(fn) },
      onDetach: { addListener: () => {} },
    },
    downloads: {
      async download(opts) {
        downloads.push(opts);
        return downloads.length;
      },
    },
  };
}

test('Achado #8: validador de IP (IPv4 decimal/octal/hex/inteiro e IPv6 incluindo IPv4-mapped) e host interno', () => {
  // IPv4 privados/reservados em formatos alternativos
  for (const ip of [
    '127.0.0.1',
    '10.0.0.1',
    '169.254.169.254',
    '172.16.0.1',
    '192.168.1.1',
    '100.64.0.1',
    '0.0.0.0',
    '0177.0.0.1',
    '0x7f000001',
    '0x7f.0x00.0x00.0x01',
    '2130706433',
    '127.1',
  ]) {
    assert.equal(ehIpPrivadoOuReservado(ip), true, `IPv4 privado não bloqueado: ${ip}`);
    assert.equal(ehHostPrivadoOuInterno(ip), true, `Host IPv4 privado não bloqueado: ${ip}`);
  }

  // IPv6 privados/reservados e IPv4-mapped
  for (const ip6 of [
    '::',
    '::1',
    '::ffff:127.0.0.1',
    '::ffff:7f00:1',
    '::ffff:169.254.169.254',
    '::ffff:10.0.0.1',
    'fc00::1',
    'fd12:3456:789a::1',
    'fe80::1',
    'fe80::1%eth0',
    '64:ff9b::127.0.0.1',
    '2002:7f00:1::',
  ]) {
    assert.equal(ehIpPrivadoOuReservado(ip6), true, `IPv6 privado não bloqueado: ${ip6}`);
    assert.equal(ehHostPrivadoOuInterno(`[${ip6}]`), true, `Host IPv6 privado não bloqueado: ${ip6}`);
  }

  // IPs públicos válidos (IPv4 e IPv6)
  assert.equal(ehIpPrivadoOuReservado('93.184.216.34'), false);
  assert.equal(ehIpPrivadoOuReservado('1.1.1.1'), false);
  assert.equal(ehIpPrivadoOuReservado('2606:4700:4700::1111'), false);
  assert.equal(ehIpPrivadoOuReservado('::ffff:93.184.216.34'), false);

  // Sintaxes alternativas em validarUrlNavegacao
  assert.equal(validarUrlNavegacao('http://0177.0.0.1/admin').ok, false);
  assert.equal(validarUrlNavegacao('http://0x7f000001/admin').ok, false);
  assert.equal(validarUrlNavegacao('http://2130706433/admin').ok, false);
  assert.equal(validarUrlNavegacao('http://[::ffff:127.0.0.1]:8080/admin').ok, false);
  assert.equal(validarUrlNavegacao('http://redis:6379/').ok, false);
});

test('Achado #8: validarDnsUrl fail-closed para domínios resolvendo para IP privado, falha DNS e exceção allowlist_transfer', async () => {
  const ipsPrivados = ['127.0.0.1', '10.0.0.1', '169.254.169.254', '::1', '::ffff:127.0.0.1'];
  for (const ip of ipsPrivados) {
    const res = await validarDnsUrl('https://rebind.exemplo.org/painel', {
      resolverDns: async () => [ip],
    });
    assert.equal(res.ok, false, `Deveria bloquear IP resolvido ${ip}`);
    assert.match(res.erro, /R12/i);
  }

  // Fail-closed quando DNS falha ou retorna vazio
  const resFalha = await validarDnsUrl('https://sem-dns.exemplo.org/', {
    resolverDns: async () => {
      throw new Error('NXDOMAIN');
    },
  });
  assert.equal(resFalha.ok, false);
  assert.match(resFalha.erro, /R12/i);

  const resVazio = await validarDnsUrl('https://vazio.exemplo.org/', {
    resolverDns: async () => [],
  });
  assert.equal(resVazio.ok, false);

  // Exceção explícita via allowlist_transfer
  const resAllow = await validarDnsUrl('https://interno-autorizado.exemplo.org/arq.bin', {
    allowlistTransfer: ['interno-autorizado.exemplo.org'],
    resolverDns: async () => ['127.0.0.1'],
  });
  assert.equal(resAllow.ok, true);
  assert.equal(resAllow.autorizadoAllowlist, true);

  // resolverDnsDoH: fallback Cloudflare -> Google e fail-closed
  let chamadasDoh = 0;
  const dohRes = await resolverDnsDoH('publico.exemplo.org', {
    fetchImpl: async (url) => {
      chamadasDoh++;
      if (String(url).includes('cloudflare-dns.com')) {
        throw new Error('timeout');
      }
      return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] }), { status: 200 });
    },
  });
  assert.equal(dohRes.ok, true);
  assert.deepEqual(dohRes.ips, ['93.184.216.34']);
  assert.ok(chamadasDoh >= 2);
});

test('Achado #8: baixar e transferir_arquivo bloqueiam DNS privado, 302 para 127.0.0.1:8080/admin e cadeia multi-salto (>5)', async (t) => {
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (u.pathname === '/redir-admin') {
      res.writeHead(302, { Location: 'http://127.0.0.1:8080/admin' });
      res.end();
      return;
    }
    if (u.pathname.startsWith('/salto/')) {
      const n = Number(u.pathname.split('/').pop());
      if (n < 7) {
        res.writeHead(302, { Location: `/salto/${n + 1}` });
        res.end();
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('ok');
      return;
    }
    if (u.pathname === '/cadeia-ok/1') {
      res.writeHead(302, { Location: '/cadeia-ok/2' });
      res.end();
      return;
    }
    if (u.pathname === '/cadeia-ok/2') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('arquivo-seguro');
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  t.after(() => srv.close());
  const { port } = srv.address();
  const baseLocal = `http://127.0.0.1:${port}`;

  const chromeApi = criarChromeSsrfMock({
    abasIniciais: [{ id: 1, windowId: 1, active: true, title: 'Aba 1', url: 'https://app.exemplo.org/', groupId: -1 }],
  });

  // Domínio público resolvendo para 169.254.169.254 é bloqueado em baixar e transferir_arquivo
  const ctrlDnsPriv = criarControladorExtensao({
    chromeApi,
    resolverDns: async (host) => (host === 'rebind.exemplo.org' ? ['169.254.169.254'] : ['93.184.216.34']),
    autoPoll: false,
  });
  await ctrlDnsPriv.atualizarConfig({ url_base: 'https://orq.exemplo.org', modo: 'todas', perguntar_dominio_novo: false });

  const rBaixarRebind = await ctrlDnsPriv.executor.executarComando({
    id: 1,
    acao: 'baixar',
    parametros: { url: 'https://rebind.exemplo.org/payload.bin' },
    contexto: '',
  });
  assert.equal(rBaixarRebind.ok, false);
  assert.match(rBaixarRebind.erro, /R12/i);

  // baixar: 302 para http://127.0.0.1:8080/admin e cadeia > 5 saltos bloqueados
  const ctrlRedir = criarControladorExtensao({
    chromeApi,
    resolverDns: async () => ['93.184.216.34'],
    fetchImpl: async (url, opts) => {
      const u = new URL(String(url));
      if (u.hostname === 'redir.exemplo.org') {
        return globalThis.fetch(`${baseLocal}${u.pathname}`, opts);
      }
      return globalThis.fetch(url, opts);
    },
    autoPoll: false,
  });
  await ctrlRedir.atualizarConfig({
    url_base: 'https://orq.exemplo.org',
    modo: 'todas',
    perguntar_dominio_novo: false,
    allowlist_transfer: [`127.0.0.1:${port}`],
  });

  const rBaixar302 = await ctrlRedir.executor.executarComando({
    id: 2,
    acao: 'baixar',
    parametros: { url: 'https://redir.exemplo.org/redir-admin' },
    contexto: '',
  });
  assert.equal(rBaixar302.ok, false);
  assert.match(rBaixar302.erro, /Redirecionamento bloqueado|R12/i);
  assert.equal(chromeApi._downloads.length, 0);

  const rBaixarMulti = await ctrlRedir.executor.executarComando({
    id: 3,
    acao: 'baixar',
    parametros: { url: 'https://redir.exemplo.org/salto/1' },
    contexto: '',
  });
  assert.equal(rBaixarMulti.ok, false);
  assert.match(rBaixarMulti.erro, /limite de saltos/i);

  // Cadeia <= 5 saltos dentro da allowlist passa em baixar e transferir_arquivo
  const rBaixarOk = await ctrlRedir.executor.executarComando({
    id: 4,
    acao: 'baixar',
    parametros: { url: `${baseLocal}/cadeia-ok/1` },
    contexto: '',
  });
  assert.equal(rBaixarOk.ok, true);
  assert.equal(rBaixarOk.dados.url, `${baseLocal}/cadeia-ok/2`);

  const rTransf302 = await ctrlRedir.executor.executarComando({
    id: 5,
    acao: 'transferir_arquivo',
    parametros: { tabId: 1, url: `${baseLocal}/redir-admin`, seletor: '#f' },
    contexto: '',
  });
  assert.equal(rTransf302.ok, false);
  assert.match(rTransf302.erro, /Redirecionamento bloqueado/i);

  const rTransfMulti = await ctrlRedir.executor.executarComando({
    id: 6,
    acao: 'transferir_arquivo',
    parametros: { tabId: 1, url: `${baseLocal}/salto/1`, seletor: '#f' },
    contexto: '',
  });
  assert.equal(rTransfMulti.ok, false);
  assert.match(rTransfMulti.erro, /limite de saltos/i);
});

test('Achado #8: abrir, navegar e ler bloqueiam DNS privado, CDP redirectResponse/remoteIPAddress e SSRF pós-redirect', async () => {
  let modoCdp = 'limpo';
  let chromeApi;
  chromeApi = criarChromeSsrfMock({
    abasIniciais: [{ id: 1, windowId: 1, active: true, title: 'Aba 1', url: 'https://seguro.exemplo.org/', groupId: -1 }],
    aoAtualizarAba: async (tabId, props) => {
      if (props.url === 'about:blank') return;
      if (modoCdp === 'redirect_privado') {
        chromeApi._dispararEventoDebugger(tabId, 'Network.requestWillBeSent', {
          type: 'Document',
          request: { url: 'http://127.0.0.1:8080/admin' },
          redirectResponse: { url: String(props.url), status: 302, remoteIPAddress: '93.184.216.34' },
        });
      } else if (modoCdp === 'ip_privado') {
        chromeApi._dispararEventoDebugger(tabId, 'Network.responseReceived', {
          type: 'Document',
          response: { url: String(props.url), status: 200, remoteIPAddress: '169.254.169.254' },
        });
      } else if (modoCdp === 'ipv6_mapped') {
        chromeApi._dispararEventoDebugger(tabId, 'Network.responseReceived', {
          type: 'Document',
          response: { url: String(props.url), status: 200, remoteIPAddress: '::ffff:127.0.0.1' },
        });
      }
    },
  });

  const ctrl = criarControladorExtensao({
    chromeApi,
    resolverDns: async (host) => {
      if (host === 'rebind.exemplo.org') return ['10.0.0.1'];
      if (host === 'v6local.exemplo.org') return ['::1'];
      return ['93.184.216.34'];
    },
    autoPoll: false,
  });
  ctrl.registrarOuvintesChrome();
  await ctrl.atualizarConfig({ url_base: 'https://orq.exemplo.org', modo: 'todas', perguntar_dominio_novo: false });

  // 1. abrir/navegar bloqueados por DNS antes de abrir aba
  const rAbrirDns = await ctrl.executor.executarComando({
    id: 10,
    acao: 'abrir',
    parametros: { url: 'https://rebind.exemplo.org/' },
    contexto: '',
  });
  assert.equal(rAbrirDns.ok, false);
  assert.match(rAbrirDns.erro, /R12/i);

  const rNavDns = await ctrl.executor.executarComando({
    id: 11,
    acao: 'navegar',
    parametros: { tabId: 1, url: 'https://v6local.exemplo.org/' },
    contexto: '',
  });
  assert.equal(rNavDns.ok, false);
  assert.match(rNavDns.erro, /R12/i);

  // 2. abrir bloqueado via CDP redirectResponse -> Location: http://127.0.0.1:8080/admin
  modoCdp = 'redirect_privado';
  const abasAntes = chromeApi._tabs.size;
  const rAbrirCdpRedir = await ctrl.executor.executarComando({
    id: 12,
    acao: 'abrir',
    parametros: { url: 'https://publico.exemplo.org/salto' },
    contexto: '',
  });
  assert.equal(rAbrirCdpRedir.ok, false);
  assert.match(rAbrirCdpRedir.erro, /R12|Redirecionamento bloqueado/i);
  assert.equal(chromeApi._tabs.size, abasAntes, 'Aba aberta com redirect SSRF deve ser fechada');

  // 3. navegar bloqueado via CDP remoteIPAddress privado (169.254.169.254 e ::ffff:127.0.0.1)
  modoCdp = 'ip_privado';
  const rNavCdpIp = await ctrl.executor.executarComando({
    id: 13,
    acao: 'navegar',
    parametros: { tabId: 1, url: 'https://publico.exemplo.org/meta' },
    contexto: '',
  });
  assert.equal(rNavCdpIp.ok, false);
  assert.match(rNavCdpIp.erro, /R12/i);
  assert.equal(chromeApi._tabs.get(1).url, 'about:blank', 'Aba deve recuar para about:blank');

  // ler na aba marcada por violação SSRF também falha fechado
  const rLerViolada = await ctrl.executor.executarComando({ id: 14, acao: 'ler', parametros: { tabId: 1 }, contexto: '' });
  assert.equal(rLerViolada.ok, false);
  assert.match(rLerViolada.erro, /R12/i);

  // Nova navegação limpa limpa a marca de violação e testa ::ffff:127.0.0.1
  modoCdp = 'ipv6_mapped';
  const rNavV6 = await ctrl.executor.executarComando({
    id: 15,
    acao: 'navegar',
    parametros: { tabId: 1, url: 'https://publico.exemplo.org/v6' },
    contexto: '',
  });
  assert.equal(rNavV6.ok, false);
  assert.match(rNavV6.erro, /R12/i);

  // 4. ler bloqueia aba que navegou via meta-refresh/JS para destino privado/interno
  modoCdp = 'limpo';
  await ctrl.executor.executarComando({ id: 16, acao: 'navegar', parametros: { tabId: 1, url: 'https://seguro.exemplo.org/' }, contexto: '' });
  chromeApi._tabs.get(1).url = 'http://127.0.0.1:8080/admin';
  const rLerInterno = await ctrl.executor.executarComando({ id: 17, acao: 'ler', parametros: { tabId: 1 }, contexto: '' });
  assert.equal(rLerInterno.ok, false);
  assert.match(rLerInterno.erro, /R12/i);

  // 5. allowlist_transfer libera explicitamente destino interno (ex.: 127.0.0.1:8080)
  await ctrl.atualizarConfig({ allowlist_transfer: ['127.0.0.1:8080'] });
  const rLerAllow = await ctrl.executor.executarComando({ id: 18, acao: 'ler', parametros: { tabId: 1 }, contexto: '' });
  assert.equal(rLerAllow.ok, true);
});

test('M05/S4 (regressão): baixar usa passo único GET (sem HEAD) e bloqueia divergência HEAD 200 vs GET 302 para 127.0.0.1', async (t) => {
  const metodosVistos = [];
  const srv = http.createServer((req, res) => {
    metodosVistos.push(`${req.method} ${req.url}`);
    if (req.url === '/divergente') {
      if (req.method === 'HEAD') {
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        res.end();
        return;
      }
      res.writeHead(302, { Location: 'http://127.0.0.1:8080/admin' });
      res.end();
      return;
    }
    if (req.url === '/seguro.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('conteudo-seguro');
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  t.after(() => srv.close());
  const { port } = srv.address();
  const baseLocal = `http://127.0.0.1:${port}`;

  const chromeApi = criarChromeSsrfMock({
    abasIniciais: [{ id: 1, windowId: 1, active: true, title: 'Aba 1', url: 'https://app.exemplo.org/', groupId: -1 }],
  });
  const ctrl = criarControladorExtensao({
    chromeApi,
    resolverDns: async () => ['93.184.216.34'],
    fetchImpl: async (url, opts) => {
      const u = new URL(String(url));
      if (u.hostname === 'm05.exemplo.org') {
        const r = await globalThis.fetch(`${baseLocal}${u.pathname}`, opts);
        if (u.pathname === '/seguro.txt') {
          const buf = await r.arrayBuffer();
          return new Response(buf, { status: r.status, headers: r.headers });
        }
        return r;
      }
      return globalThis.fetch(url, opts);
    },
    autoPoll: false,
  });
  await ctrl.atualizarConfig({
    url_base: 'https://orq.exemplo.org',
    modo: 'todas',
    perguntar_dominio_novo: false,
  });

  // Servidor responde 200 em HEAD e 302 -> 127.0.0.1:8080/admin em GET:
  // baixar faz apenas GET e bloqueia o redirecionamento privado sem chamar chrome.downloads.download
  const rDiv = await ctrl.executor.executarComando({
    id: 50,
    acao: 'baixar',
    parametros: { url: 'https://m05.exemplo.org/divergente' },
    contexto: '',
  });
  assert.equal(rDiv.ok, false);
  assert.match(rDiv.erro, /Redirecionamento bloqueado|R12/i);
  assert.equal(chromeApi._downloads.length, 0);
  assert.equal(metodosVistos.some((m) => m.startsWith('HEAD ')), false, 'baixar não pode mais usar HEAD');
  assert.deepEqual(metodosVistos, ['GET /divergente']);

  // Download seguro em passo único entrega data URL ao chrome.downloads.download e retorna URL final validada
  const rOk = await ctrl.executor.executarComando({
    id: 51,
    acao: 'baixar',
    parametros: { url: 'https://m05.exemplo.org/seguro.txt', arquivo: 'seguro.txt' },
    contexto: '',
  });
  assert.equal(rOk.ok, true);
  assert.equal(rOk.dados.url, 'https://m05.exemplo.org/seguro.txt');
  assert.equal(chromeApi._downloads.length, 1);
  assert.equal(
    chromeApi._downloads[0].url,
    `data:text/plain;base64,${Buffer.from('conteudo-seguro').toString('base64')}`,
  );
});

test('Opt-in permitir_rede_privada e allowlist local liberam LAN/localhost mas mantêm metadata de nuvem bloqueada', async () => {
  // 1. Padrão (permitir_rede_privada: false) segue bloqueando LAN e localhost.
  assert.equal(validarUrlNavegacao('http://localhost:3000/').ok, false);
  assert.equal(validarUrlNavegacao('http://192.168.1.10:8080/').ok, false);
  assert.equal(validarUrlNavegacao('http://10.0.0.5/').ok, false);
  assert.equal(validarUrlNavegacao('http://100.64.0.10:8080/').ok, false);

  // 2. Allowlist explícita aceita localhost, IP LAN/Tailscale e *.local, mas recusa metadata e 0.0.0.0.
  assert.equal(normalizarEntradaAllowlist('localhost:3000'), 'localhost:3000');
  assert.equal(normalizarEntradaAllowlist('localhost'), 'localhost');
  assert.equal(normalizarEntradaAllowlist('192.168.1.10:8080'), '192.168.1.10:8080');
  assert.equal(normalizarEntradaAllowlist('192.168.1.10'), '192.168.1.10');
  assert.equal(normalizarEntradaAllowlist('10.0.0.5'), '10.0.0.5');
  assert.equal(normalizarEntradaAllowlist('100.64.0.10:8080'), '100.64.0.10:8080');
  assert.equal(normalizarEntradaAllowlist('nas.local:5000'), 'nas.local:5000');
  assert.equal(normalizarEntradaAllowlist('169.254.169.254'), null);
  assert.equal(normalizarEntradaAllowlist('169.254.169.254:80'), null);
  assert.equal(normalizarEntradaAllowlist('0.0.0.0:8080'), null);
  assert.equal(normalizarEntradaAllowlist('metadata.google.internal'), null);

  assert.equal(validarUrlNavegacao('http://localhost:3000/app', ['localhost:3000']).ok, true);
  assert.equal(validarUrlNavegacao('http://localhost:4000/app', ['localhost:3000']).ok, false);
  assert.equal(validarUrlNavegacao('http://192.168.1.10:8080/', ['192.168.1.10']).ok, true);

  // 3. Opt-in permitirRedePrivada libera LAN/loopback/VPN/.local mas NUNCA metadata de nuvem, 0.0.0.0, fe80:: ou *.internal.
  for (const okUrl of [
    'http://localhost:3000/',
    'http://127.0.0.1:8080/',
    'http://[::1]:8080/',
    'http://192.168.1.50:8000/',
    'http://10.0.0.5/',
    'http://172.16.0.10:3000/',
    'http://100.64.1.2:8080/',
    'http://servidor.local:8080/',
  ]) {
    assert.equal(
      validarUrlNavegacao(okUrl, [], { permitirRedePrivada: true }).ok,
      true,
      `deveria permitir ${okUrl} com permitirRedePrivada=true`,
    );
    const dnsOk = await validarDnsUrl(okUrl, { permitirRedePrivada: true });
    assert.equal(dnsOk.ok, true, `DNS deveria permitir ${okUrl} com permitirRedePrivada=true`);
  }

  for (const bloqueada of [
    'http://169.254.169.254/latest/meta-data/',
    'http://[::ffff:169.254.169.254]/',
    'http://0.0.0.0:8080/',
    'http://[::]:8080/',
    'http://[fe80::1]/',
    'http://metadata.google.internal/',
    'http://metadata/',
  ]) {
    assert.equal(
      validarUrlNavegacao(bloqueada, [], { permitirRedePrivada: true }).ok,
      false,
      `metadata/reservado ${bloqueada} precisa seguir bloqueado`,
    );
  }
  assert.equal(ehHostRedeLocalPermitida('169.254.169.254'), false);
  assert.equal(ehIpRedeLocalPermitida('169.254.169.254'), false);
  assert.equal(ehIpRedeLocalPermitida('0.0.0.0'), false);
  assert.equal(ehIpRedeLocalPermitida('192.168.1.10'), true);

  // 4. Fluxo completo no controlador com CDP: permite 192.168.1.10, segue bloqueando 169.254.169.254.
  let proximoIpCdp = '192.168.1.10';
  const chromeApi = criarChromeSsrfMock({
    abasIniciais: [{ id: 1, windowId: 1, active: true, title: 'Inicial', url: 'https://exemplo.org/', groupId: -1 }],
    aoAtualizarAba: async (tabId, props) => {
      if (props.url && props.url !== 'about:blank') {
        chromeApi._dispararEventoDebugger(tabId, 'Network.responseReceived', {
          type: 'Document',
          response: { url: String(props.url), status: 200, remoteIPAddress: proximoIpCdp },
        });
      }
    },
  });
  const ctrl = criarControladorExtensao({
    chromeApi,
    resolverDns: async () => ['192.168.1.10'],
    autoPoll: false,
  });
  ctrl.registrarOuvintesChrome();
  await ctrl.atualizarConfig({
    url_base: 'https://orq.exemplo.org',
    modo: 'todas',
    perguntar_dominio_novo: false,
    permitir_rede_privada: true,
  });
  const cfg = await ctrl.armazenamento.lerConfig();
  assert.equal(cfg.permitir_rede_privada, true);

  const rLan = await ctrl.executor.executarComando({
    id: 90,
    acao: 'navegar',
    parametros: { tabId: 1, url: 'http://192.168.1.10:8080/painel' },
    contexto: '',
  });
  assert.equal(rLan.ok, true, `navegar em LAN com opt-in falhou: ${rLan.erro}`);

  proximoIpCdp = '169.254.169.254';
  const rMeta = await ctrl.executor.executarComando({
    id: 91,
    acao: 'navegar',
    parametros: { tabId: 1, url: 'https://rebinding.exemplo.org/' },
    contexto: '',
  });
  assert.equal(rMeta.ok, false);
  assert.match(rMeta.erro, /R12|169\.254\.169\.254/i);
});
