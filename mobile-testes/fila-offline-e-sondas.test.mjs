import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

import { criarFilaOffline } from '../mobile/ponte/fila-offline.mjs';

const RAIZ = resolve(fileURLToPath(new URL('..', import.meta.url)));

// Extrai o bootstrap de WKUserScript isolado de OrquestradorBridgePlugin.swift para executá-lo de verdade em VM
function extrairScriptMundoIsoladoSwift() {
  const swift = readFileSync(
    resolve(RAIZ, 'mobile/ios/App/App/OrquestradorBridgePlugin.swift'),
    'utf8'
  );
  const m = swift.match(/let scriptMundoIsolado = """([\s\S]*?)"""/);
  assert.ok(m, 'scriptMundoIsolado deve existir em OrquestradorBridgePlugin.swift');
  return m[1];
}

// Simula o despacho fail-closed do bridge Capacitor (Android + iOS) após override de CapacitorHttp/CapacitorCookies
function criarSimuladorBridgeCapacitor() {
  const pluginsBloqueados = new Set(['CapacitorHttp', 'CapacitorCookies']);
  const allowlist = new Set(['OrquestradorBridge']);

  return {
    async nativePromise(plugin, metodo, args = {}) {
      if (pluginsBloqueados.has(plugin) || !allowlist.has(plugin)) {
        const err = new Error(`CM-40.4: ${plugin} bloqueado pela allowlist nativa.`);
        err.code = 'permissao_negada';
        throw err;
      }
      return { ok: true, plugin, metodo, args };
    },
  };
}

// Simula o filtro WKUIDelegate de R2-3 (`promptTentaAcessarPluginBloqueado` em OrquestradorWebViewDelegateProxy)
function promptTentaAcessarPluginBloqueado(prompt) {
  const low = String(prompt || '').toLowerCase();
  if (low.includes('capacitorcookies.') || low.includes('capacitorcookies') || low.includes('capacitorhttp')) {
    return true;
  }
  try {
    const json = JSON.parse(prompt);
    const tipo = typeof json?.type === 'string' ? json.type.toLowerCase() : '';
    if (tipo.includes('capacitorcookies') || tipo.includes('capacitorhttp')) return true;
  } catch {
    // não é JSON
  }
  return false;
}

test('R1-MOB-20 / Sec-W10 / M-12 / R2-4: sonda de contextos não-canônicos + ponte WKContentWorld funcional em capacitor://localhost', async () => {
  const scriptIsolado = extrairScriptMundoIsoladoSwift();

  // Contextos onde a ponte nativa NUNCA pode ser injetada nem escutar eventos
  const contextosProibidos = [
    { nome: 'about:blank', protocol: 'about:', hostname: '', ehFramePrincipal: true },
    { nome: 'data:text/html', protocol: 'data:', hostname: '', ehFramePrincipal: true },
    { nome: 'about:srcdoc (srcdoc)', protocol: 'about:', hostname: '', ehFramePrincipal: false },
    { nome: 'blob:https://localhost/...', protocol: 'blob:', hostname: '', ehFramePrincipal: true },
    { nome: 'iframe não-principal em capacitor://localhost', protocol: 'capacitor:', hostname: 'localhost', ehFramePrincipal: false },
    { nome: 'página de erro do WebView', protocol: 'chrome-error:', hostname: 'chromewebdata', ehFramePrincipal: true },
    { nome: 'origem externa HTTPS', protocol: 'https:', hostname: 'evil.exemplo', ehFramePrincipal: true },
    { nome: 'origem HTTP local insegura', protocol: 'http:', hostname: 'localhost', ehFramePrincipal: true },
  ];

  for (const ctx of contextosProibidos) {
    const topObj = ctx.ehFramePrincipal ? null : { marcador: 'top' };
    const ouvintesRegistrados = [];
    const sandbox = {
      location: { protocol: ctx.protocol, hostname: ctx.hostname },
      addEventListener(nome, fn) { ouvintesRegistrados.push({ nome, fn }); },
      dispatchEvent() {},
      CustomEvent: class { constructor(type, init) { this.type = type; this.detail = init?.detail; } },
      webkit: {
        messageHandlers: {
          orquestradorNativoCanal: { postMessage: () => Promise.resolve({ ok: true }) },
        },
      },
    };
    sandbox.window = sandbox;
    sandbox.globalThis = sandbox;
    sandbox.top = ctx.ehFramePrincipal ? sandbox : topObj;

    vm.runInNewContext(scriptIsolado, sandbox);
    assert.equal(ouvintesRegistrados.length, 0, `nenhum listener da ponte pode ser registrado em ${ctx.nome}`);
    assert.equal(sandbox.orquestradorNativo, undefined, `window.orquestradorNativo deve ser undefined em ${ctx.nome}`);
    assert.equal(sandbox.CapacitorCookiesAndroidInterface, undefined, `CapacitorCookiesAndroidInterface deve ser undefined em ${ctx.nome}`);
  }

  // Contexto canônico (capacitor://localhost + frame principal) conecta orq:ponte:req -> messageHandler -> orq:ponte:resp
  const ouvintes = new Map();
  const respostas = [];
  const mensagensPostadas = [];
  const sandboxOk = {
    location: { protocol: 'capacitor:', hostname: 'localhost' },
    addEventListener(nome, fn) { ouvintes.set(nome, fn); },
    dispatchEvent(ev) { respostas.push(ev); },
    CustomEvent: class { constructor(type, init) { this.type = type; this.detail = init?.detail; } },
    webkit: {
      messageHandlers: {
        orquestradorNativoCanal: {
          postMessage(p) {
            mensagensPostadas.push(p);
            return Promise.resolve({ autenticado: true });
          },
        },
      },
    },
  };
  sandboxOk.window = sandboxOk;
  sandboxOk.globalThis = sandboxOk;
  sandboxOk.top = sandboxOk;
  vm.runInNewContext(scriptIsolado, sandboxOk);

  assert.equal(ouvintes.has('orq:ponte:req'), true, 'listener orq:ponte:req deve ser registrado em capacitor://localhost');
  ouvintes.get('orq:ponte:req')({ detail: { id: 'req_1', metodo: 'auth.estadoSessao', args: {} } });
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(JSON.parse(JSON.stringify(mensagensPostadas)), [{ plugin: 'OrquestradorBridge', metodo: 'auth.estadoSessao', args: {} }]);
  assert.equal(respostas.length, 1);
  assert.equal(respostas[0].type, 'orq:ponte:resp');
  assert.deepEqual(JSON.parse(JSON.stringify(respostas[0].detail)), { id: 'req_1', ok: true, dados: { autenticado: true } });

  // offline.html embarcada não carrega nativo.js nem expõe window.orquestradorNativo
  const offlineHtml = readFileSync(resolve(RAIZ, 'mobile/ponte/offline.html'), 'utf8');
  assert.equal(/nativo\.js|orquestradorNativo/i.test(offlineHtml), false, 'offline.html não pode carregar a ponte nativa');
});

test('R1-MOB-04 / CM-40.4 / R2-3: invocação direta e bypass window.prompt de CapacitorHttp/CapacitorCookies são bloqueados', async () => {
  const capBridge = criarSimuladorBridgeCapacitor();

  for (const [plugin, metodo] of [
    ['CapacitorHttp', 'request'],
    ['CapacitorHttp', 'get'],
    ['CapacitorHttp', 'post'],
    ['CapacitorCookies', 'getCookies'],
    ['CapacitorCookies', 'setCookie'],
    ['CapacitorCookies', 'clearAllCookies'],
    ['PluginDesconhecido', 'executar'],
  ]) {
    await assert.rejects(
      () => capBridge.nativePromise(plugin, metodo, { url: 'https://exfiltracao.exemplo' }),
      (err) => err.code === 'permissao_negada',
      `${plugin}.${metodo} deveria falhar com permissao_negada`
    );
  }

  const ok = await capBridge.nativePromise('OrquestradorBridge', 'invocar', { metodo: 'auth.estadoSessao' });
  assert.equal(ok.ok, true);

  // R2-3: bypass síncrono via window.prompt de CapacitorCookies.get/set no WKUIDelegate iOS
  for (const payloadBloqueado of [
    JSON.stringify({ type: 'CapacitorCookies.get' }),
    JSON.stringify({ type: 'CapacitorCookies.set', domain: 'https://alvo.exemplo', action: 'a=1' }),
    '{"type":"capacitorcookies.get"}',
    'CapacitorCookies.set:a=1',
    JSON.stringify({ type: 'CapacitorHttp.request' }),
  ]) {
    assert.equal(promptTentaAcessarPluginBloqueado(payloadBloqueado), true, `prompt deveria ser bloqueado: ${payloadBloqueado}`);
  }
  assert.equal(promptTentaAcessarPluginBloqueado('Digite o nome da pasta:'), false);

  // Confirma que Android e iOS sobrescrevem CapacitorHttp/CapacitorCookies no bridge e iOS bloqueia no WKUIDelegate
  const kt = readFileSync(resolve(RAIZ, 'mobile/android/app/src/main/java/com/orquestrador/mobile/OrquestradorBridgePlugin.kt'), 'utf8');
  const mainKt = readFileSync(resolve(RAIZ, 'mobile/android/app/src/main/java/com/orquestrador/mobile/MainActivity.kt'), 'utf8');
  const swift = readFileSync(resolve(RAIZ, 'mobile/ios/App/App/OrquestradorBridgePlugin.swift'), 'utf8');

  assert.match(kt, /@CapacitorPlugin\(name\s*=\s*"CapacitorHttp"\)\s*class CapacitorHttpBloqueadoPlugin/);
  assert.match(kt, /@CapacitorPlugin\(name\s*=\s*"CapacitorCookies"\)\s*class CapacitorCookiesBloqueadoPlugin/);
  assert.match(mainKt, /registerPlugin\(CapacitorHttpBloqueadoPlugin::class\.java\)/);
  assert.match(mainKt, /registerPlugin\(CapacitorCookiesBloqueadoPlugin::class\.java\)/);
  assert.match(swift, /public final class CapacitorHttpBloqueadoPlugin:[\s\S]*?public let jsName = "CapacitorHttp"/);
  assert.match(swift, /public final class CapacitorCookiesBloqueadoPlugin:[\s\S]*?public let jsName = "CapacitorCookies"/);
  assert.match(swift, /bridge\?\.registerPluginInstance\(httpBloqueado\)/);
  assert.match(swift, /bridge\?\.registerPluginInstance\(cookiesBloqueado\)/);
  assert.match(swift, /runJavaScriptTextInputPanelWithPrompt[\s\S]*?promptTentaAcessarPluginBloqueado\(prompt\)/);
});

test('R1-MOB-20 / CM-31 / R2-9 (F-1, F-2, F-7): fila offline portátil (sem node:*) preserva Idempotency-Key e força origem_entrada=fila_offline', async () => {
  // R2-9: garante compatibilidade WebView/browser (zero import node:*)
  const srcFila = readFileSync(resolve(RAIZ, 'mobile/ponte/fila-offline.mjs'), 'utf8');
  assert.equal(/['"]node:/.test(srcFila), false, 'fila-offline.mjs não pode importar especificador node:*');
  assert.match(srcFila, /globalThis\.crypto\.randomUUID\(\)/);

  const enviadas = [];
  let tentativa = 0;
  const fila = criarFilaOffline({
    async enviarItem(req) {
      enviadas.push(req);
      tentativa += 1;
      if (tentativa === 1) return { ok: false, status: 0, dados: null };
      return { ok: true, status: 200, dados: { ok: true } };
    },
  });

  // F-1: recusa Nível 3, envio externo e aprovação de permissão
  assert.throws(() => fila.enfileirar({ conversa_id: 'c1', tipo: 'mensagem', nivel: 3, rota: '/api/v1/conversas/c1/mensagens', corpo: {}, visto_ate_evento_id: 'g1:1' }), /F-1/);
  assert.throws(() => fila.enfileirar({ conversa_id: 'c1', tipo: 'envio_externo', rota: '/api/v1/conversas/c1/mensagens', corpo: {}, visto_ate_evento_id: 'g1:1' }), /F-1/);
  assert.throws(() => fila.enfileirar({ conversa_id: 'c1', tipo: 'mensagem', acao_permissao: 'permitir', rota: '/api/v1/conversas/c1/mensagens', corpo: {}, visto_ate_evento_id: 'g1:1' }), /F-1/);
  assert.throws(() => fila.enfileirar({ conversa_id: 'c1', tipo: 'mensagem', dispara_envio_externo: true, rota: '/api/v1/conversas/c1/mensagens', corpo: {}, visto_ate_evento_id: 'g1:1' }), /F-1/);
  // F-7: valida cursor g1:<n>
  assert.throws(() => fila.enfileirar({ conversa_id: 'c1', tipo: 'mensagem', rota: '/api/v1/conversas/c1/mensagens', corpo: {}, visto_ate_evento_id: '42' }), /g1:<n>/);

  const item = fila.enfileirar({
    conversa_id: 'c1',
    tipo: 'mensagem',
    rota: '/api/v1/conversas/c1/mensagens',
    corpo: { texto: 'oi offline' },
    visto_ate_evento_id: 'g1:17',
  });
  assert.match(item.idempotency_key, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);

  const r1 = await fila.drenar();
  assert.deepEqual(r1.pendentes, [item.id]);
  assert.equal(fila.estadoConversa('c1').travada, false);

  const r2 = await fila.drenar();
  assert.deepEqual(r2.entregues, [item.id]);
  assert.equal(enviadas.length, 2);
  assert.equal(enviadas[0].idempotency_key, item.idempotency_key);
  assert.equal(enviadas[1].idempotency_key, item.idempotency_key);
  assert.equal(enviadas[1].origem_entrada, 'fila_offline');
  assert.equal(enviadas[1].visto_ate_evento_id, 'g1:17');
});

test('R1-MOB-20 / CM-31 (F-6): falha no item N trava estritamente a conversa A sem bloquear a conversa B e destrava ao descartar', async () => {
  const ordemEnvio = [];
  const fila = criarFilaOffline({
    async enviarItem(req) {
      ordemEnvio.push(`${req.rota}:${req.corpo.seq}`);
      if (req.corpo.seq === 'A1') {
        return { ok: false, status: 409, dados: { codigo: 'contrato.conflito_idempotencia' } };
      }
      return { ok: true, status: 200, dados: { ok: true } };
    },
  });

  const a1 = fila.enfileirar({
    conversa_id: 'conv_A',
    tipo: 'mensagem',
    rota: '/api/v1/conversas/conv_A/mensagens',
    corpo: { seq: 'A1' },
    visto_ate_evento_id: 'g1:10',
  });
  const a2 = fila.enfileirar({
    conversa_id: 'conv_A',
    tipo: 'mensagem',
    rota: '/api/v1/conversas/conv_A/mensagens',
    corpo: { seq: 'A2' },
    visto_ate_evento_id: 'g1:10',
  });
  const b1 = fila.enfileirar({
    conversa_id: 'conv_B',
    tipo: 'mensagem',
    rota: '/api/v1/conversas/conv_B/mensagens',
    corpo: { seq: 'B1' },
    visto_ate_evento_id: 'g1:5',
  });

  const res1 = await fila.drenar();
  assert.deepEqual(ordemEnvio, [
    '/api/v1/conversas/conv_A/mensagens:A1',
    '/api/v1/conversas/conv_B/mensagens:B1',
  ]);
  assert.deepEqual(res1.entregues, [b1.id]);
  assert.equal(res1.travados.length, 1);
  assert.equal(res1.travados[0].conversa_id, 'conv_A');
  assert.equal(res1.travados[0].motivo, 'contrato.conflito_idempotencia');
  assert.equal(fila.estadoConversa('conv_A').travada, true);
  assert.equal(fila.estadoConversa('conv_B').travada, false);

  const res2 = await fila.drenar();
  assert.equal(res2.entregues.length, 0);
  assert.equal(ordemEnvio.length, 2);

  assert.equal(fila.descartar(a1.id), true);
  assert.equal(fila.estadoConversa('conv_A').travada, false);

  const res3 = await fila.drenar();
  assert.deepEqual(res3.entregues, [a2.id]);
  assert.deepEqual(ordemEnvio, [
    '/api/v1/conversas/conv_A/mensagens:A1',
    '/api/v1/conversas/conv_B/mensagens:B1',
    '/api/v1/conversas/conv_A/mensagens:A2',
  ]);
});

test('R1-MOB-20 / CM-31 (F-3 / F-8): 409 fila.vencida obedece relógio do servidor e exige reenviarComNovoToque com nova Idempotency-Key', async () => {
  const chavesRecebidas = [];
  const fila = criarFilaOffline({
    agoraMs: () => 0,
    async enviarItem(req) {
      chavesRecebidas.push(req.idempotency_key);
      if (chavesRecebidas.length === 1) {
        return { ok: false, status: 409, dados: { codigo: 'fila.vencida' } };
      }
      return { ok: true, status: 200, dados: { ok: true } };
    },
  });

  const item = fila.enfileirar({
    conversa_id: 'conv_vencida',
    tipo: 'rascunho',
    rota: '/api/v1/conversas/conv_vencida/mensagens',
    corpo: { texto: 'depois de 24h' },
    visto_ate_evento_id: 'g1:3',
  });
  const chaveOriginal = item.idempotency_key;

  const r1 = await fila.drenar();
  assert.equal(r1.travados[0].motivo, 'fila.vencida');
  assert.equal(fila.estadoConversa('conv_vencida').travada, true);
  assert.equal(fila.estadoConversa('conv_vencida').itens[0].estado, 'vencido');

  await fila.drenar();
  assert.equal(chavesRecebidas.length, 1);

  const renovado = fila.reenviarComNovoToque(item.id);
  assert.notEqual(renovado.idempotency_key, chaveOriginal);
  assert.equal(fila.estadoConversa('conv_vencida').travada, false);

  const r2 = await fila.drenar();
  assert.deepEqual(r2.entregues, [item.id]);
  assert.equal(chavesRecebidas.length, 2);
  assert.equal(chavesRecebidas[1], renovado.idempotency_key);
});
