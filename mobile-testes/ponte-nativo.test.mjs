import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

import {
  criarPonteNativa,
  instalarPonteNativa,
  registrarPoliticaTrustedTypes,
} from '../mobile/ponte/nativo-contrato.mjs';

const RAIZ = resolve(fileURLToPath(new URL('..', import.meta.url)));

const CAPACIDADES_ESPERADAS = [
  'http_nativo', 'sse_nativo', 'midia_nativa', 'push', 'haptics',
  'share_entrada', 'share_saida', 'download_nativo', 'abrir_externo',
  'status_bar', 'microfone_nativo', 'botao_voltar', 'biometria_nivel3',
  'tela_segura', 'clipboard_sensivel', 'ciclo_vida', 'cache_cifrado',
];

const NAMESPACES_ESPERADOS = [
  'api', 'auth', 'push', 'navegacao', 'arquivos',
  'share', 'aparencia', 'privacidade', 'audio', 'haptics',
];

test('W-122 / CM-47: nativo-contrato.mjs respeita orçamento <= 3 KiB (3072 bytes) gzip -9', () => {
  const buf = readFileSync(resolve(RAIZ, 'mobile/ponte/nativo-contrato.mjs'));
  const gz = gzipSync(buf, { level: 9 }).length;
  assert.ok(gz <= 3072, `nativo-contrato.mjs excedeu 3 KiB gzip: ${gz} > 3072`);
});

test('W-122 / CM-42.2: instalarPonteNativa congela objeto, define data-plataforma e não permite sobrescrita', () => {
  let attrPlataforma = null;
  let themeColor = null;
  let ttPolicy = null;

  const fakeGlobal = {
    trustedTypes: {
      createPolicy(nome, regras) {
        ttPolicy = { nome, regras };
        return ttPolicy;
      },
    },
    document: {
      documentElement: {
        setAttribute(k, v) {
          if (k === 'data-plataforma') attrPlataforma = v;
        },
      },
      querySelector(sel) {
        if (sel.includes('theme-color')) {
          return { setAttribute(k, v) { if (k === 'content') themeColor = v; } };
        }
        return null;
      },
    },
  };

  const ponte = instalarPonteNativa({ plataforma: 'android', capacidades: { status_bar: false }, globalObj: fakeGlobal });
  assert.equal(ponte.versao_ponte, 1);
  assert.equal(ponte.plataforma, 'android');
  assert.equal(attrPlataforma, 'android');
  assert.equal(Object.isFrozen(ponte), true);
  assert.equal(Object.isFrozen(ponte.capacidades), true);
  for (const cap of CAPACIDADES_ESPERADAS) {
    assert.equal(typeof ponte.capacidades[cap], 'boolean', `capacidade ausente: ${cap}`);
  }
  for (const ns of NAMESPACES_ESPERADOS) {
    assert.equal(Object.isFrozen(ponte[ns]), true, `namespace ${ns} deve estar congelado`);
  }
  assert.equal(typeof ponte.ouvir, 'function');

  // Propriedade window.orquestradorNativo não gravável / não configurável
  const desc = Object.getOwnPropertyDescriptor(fakeGlobal, 'orquestradorNativo');
  assert.equal(desc.writable, false);
  assert.equal(desc.configurable, false);
  assert.equal(instalarPonteNativa({ plataforma: 'ios', globalObj: fakeGlobal }), ponte);

  // Trusted Types política `nucleo`
  assert.equal(ttPolicy?.nome, 'nucleo');
  assert.equal(ttPolicy.regras.createScriptURL('/sw.js'), '/sw.js');
  assert.equal(ttPolicy.regras.createScriptURL('/ativos/js/main.js'), '/ativos/js/main.js');
  assert.throws(() => ttPolicy.regras.createScriptURL('https://evil.exemplo/x.js'));
  assert.throws(() => ttPolicy.regras.createScriptURL('/ativos/../segredo.js'));
  assert.throws(() => ttPolicy.regras.createScriptURL('/ativos//main.js'));

  // sincronizarTema atualiza meta[name=theme-color]
  ponte.aparencia.sincronizarTema({ tema: 'escuro', fundo_hex: '#100e0b', barra_clara: false });
  assert.equal(themeColor, '#100e0b');
});

test('W-122: invariante zero-token remove segredos de todas as respostas e eventos nativos', async () => {
  let emitir = null;
  const ponte = criarPonteNativa({
    plataforma: 'ios',
    capacidades: { http_nativo: true, push: true, biometria_nivel3: true },
    transporte: {
      assinarEventos(cb) { emitir = cb; },
      async invocar(metodo) {
        if (metodo === 'auth.estadoSessao') {
          return {
            autenticado: true,
            aparelho_id: 'ap_01',
            escopo: 'admin',
            host_base: 'nucleo.exemplo',
            access_token: 'VAZAMENTO_AT',
            refresh_token: 'VAZAMENTO_RT',
            chave_privada: 'BEGIN_KEY',
            aninhado: { orq_at: 'LEAK', ok: 1 },
          };
        }
        if (metodo === 'push.registrar') {
          return { ok: true, canal: 'apns', token_push: 'APNS_SECRETO', device_token: 'DEV_SECRETO' };
        }
        return { ok: true };
      },
    },
  });

  const sessao = await ponte.auth.estadoSessao();
  assert.equal(sessao.autenticado, true);
  assert.equal(sessao.aparelho_id, 'ap_01');
  assert.equal('access_token' in sessao, false);
  assert.equal('refresh_token' in sessao, false);
  assert.equal('chave_privada' in sessao, false);
  assert.equal('orq_at' in sessao.aninhado, false);
  assert.equal(sessao.aninhado.ok, 1);

  const pushRes = await ponte.push.registrar();
  assert.equal(pushRes.ok, true);
  assert.equal(pushRes.canal, 'apns');
  assert.equal('token_push' in pushRes, false);
  assert.equal('device_token' in pushRes, false);

  let recebido = null;
  ponte.ouvir('push:abrir', (d) => { recebido = d; });
  emitir('push:abrir', { ref: 'av_1', cat: 'duvida', token_push: 'NAO_PASSAR', access_token: 'NO' });
  assert.deepEqual(recebido, { ref: 'av_1', cat: 'duvida' });
});

test('CM-28.2 / CM-29 / W-122: cursor g1:<n>, visto_ate_evento_id nunca fabricado/inflado e confirmarNivel3 só com desafio_id', async () => {
  const chamadas = [];
  let emitir = null;
  const ponte = criarPonteNativa({
    plataforma: 'android',
    capacidades: { http_nativo: true, sse_nativo: true, biometria_nivel3: true },
    transporte: {
      assinarEventos(cb) { emitir = cb; },
      async invocar(metodo, args) {
        chamadas.push({ metodo, args });
        return { ok: true, assinatura_dispositivo: 'sig_1', cancelado: false };
      },
    },
  });

  // Mesmo após receber eventos de retomada/push com seq alto, a ponte nunca fabrica visto_ate_evento_id
  emitir('app:retomou', { segundos_fora: 15, ultimo_evento_id: 'g1:999' });
  await ponte.api.chamar({ metodo: 'POST', rota: '/api/v1/conversas/c1/mensagens', corpo: { texto: 'oi' } });
  assert.equal('visto_ate_evento_id' in chamadas.at(-1).args, false);

  // Quando o renderizador passa visto_ate_evento_id válido g1:<n>, ele é repassado intacto
  await ponte.api.chamar({
    metodo: 'POST',
    rota: '/api/v1/conversas/c1/mensagens',
    corpo: { texto: 'ok' },
    visto_ate_evento_id: 'g1:42',
    origem_entrada: 'app',
  });
  assert.equal(chamadas.at(-1).args.visto_ate_evento_id, 'g1:42');
  assert.equal(chamadas.at(-1).args.origem_entrada, 'app');

  // Cursor sem versão, não-string ou malformado é rejeitado
  await assert.rejects(() => ponte.api.chamar({ rota: '/api/v1/x', visto_ate_evento_id: '42' }), /cursor/);
  await assert.rejects(() => ponte.api.chamar({ rota: '/api/v1/x', visto_ate_evento_id: 42 }), /cursor/);
  await assert.rejects(() => ponte.api.abrirFluxo({ rota: '/api/v1/fluxo', ultimo_evento_id: 'v2:5' }), /cursor/);
  await assert.rejects(() => ponte.api.sincronizarDelta({ desde_seq: '100' }), /cursor/);

  // confirmarNivel3 descarta qualquer texto/título injetado pelo JS, enviando exclusivamente desafio_id
  await ponte.auth.confirmarNivel3({
    desafio_id: 'des_12345678',
    texto: 'TEXTO MALICIOSO DO JS',
    titulo: 'APROVAR TUDO',
    resumo_oficial: 'FALSO',
  });
  assert.deepEqual(chamadas.at(-1), {
    metodo: 'auth.confirmarNivel3',
    args: { desafio_id: 'des_12345678' },
  });
  await assert.rejects(() => ponte.auth.confirmarNivel3({ desafio_id: '' }));
});

test('CM-42.2 / W-130.1 / Sec-W2 / CM-34.5: allowlist de rotas, urlMidiaLocal (>= 22 chars), MIME limpo, TTL e URLs bloqueadas', async () => {
  const chamadas = [];
  const ponte = criarPonteNativa({
    plataforma: 'android',
    capacidades: {
      http_nativo: true,
      midia_nativa: true,
      download_nativo: true,
      abrir_externo: true,
      clipboard_sensivel: true,
    },
    transporte: {
      async invocar(metodo, args) {
        chamadas.push({ metodo, args });
        return { ok: true };
      },
    },
  });

  // Rotas bloqueadas
  for (const ruim of [
    'https://evil.exemplo/api/v1/x',
    '/api/v1/../etc/passwd',
    '/api/v1/%2e%2e/x',
    '/api/v1/x@evil',
    '/api/v1/x?token=1',
    '/api/v1/x?access%5ftoken=1',
    '/api/v1/x?__host-motor_web=1',
  ]) {
    await assert.rejects(() => ponte.api.chamar({ rota: ruim }), /rota/);
  }
  // `sessao` permitido
  await ponte.api.chamar({ rota: '/api/v1/conversas?sessao=s1' });
  assert.equal(chamadas.at(-1).args.rota, '/api/v1/conversas?sessao=s1');

  // urlMidiaLocal exige id >= 22 chars (CM-34.5)
  assert.equal(
    ponte.arquivos.urlMidiaLocal('/api/v1/areas/trabalho/arquivos/conteudo?caminho=a.png'),
    '/_nucleo_midia/api/v1/areas/trabalho/arquivos/conteudo?caminho=a.png'
  );
  assert.equal(
    ponte.arquivos.urlMidiaLocal('/api/v1/midias/0123456789abcdefABCDEF'),
    '/_nucleo_midia/api/v1/midias/0123456789abcdefABCDEF'
  );
  assert.throws(() => ponte.arquivos.urlMidiaLocal('/api/v1/midias/0123456789abcdef'), /rota/);
  assert.throws(() => ponte.arquivos.urlMidiaLocal('/api/v1/aparelhos'), /rota/);

  // baixarRota limpa ;charset= do MIME
  await ponte.arquivos.baixarRota({
    rota: '/api/v1/areas/trabalho/arquivos/conteudo',
    nome: 'relatorio.pdf',
    mime: 'application/pdf; charset=utf-8',
  });
  assert.equal(chamadas.at(-1).args.mime, 'application/pdf');

  // copiarSensivel limita TTL <= 120s
  await ponte.privacidade.copiarSensivel('segredo', 999);
  assert.equal(chamadas.at(-1).args.ttl_s, 120);

  // abrirExterno bloqueia URLs maliciosas Sec-W2 + achado #14 (sub.localhost, 127.0.0.1, hífen inválido, porta vazia :)
  for (const ruim of [
    'http://nucleo.exemplo/',
    'javascript:alert(1)',
    'data:text/html,x',
    'file:///etc/passwd',
    'https://nucleo.exemplo@evil.exemplo/',
    'https://nucleo%2eexemplo/',
    'https://Nucleo.Exemplo/',
    'https://nucleo.exemplo:444/',
    'https://nucleo.exemplo:/',
    'https://nucleo.c\u03bfm/',
    'https://xn--abc-123.exemplo/',
    'https://localhost/x',
    'https://sub.localhost/x',
    'https://127.0.0.1/x',
    'https://-bad.exemplo/',
    'https://bad-.exemplo/',
  ]) {
    await assert.rejects(() => ponte.navegacao.abrirExterno(ruim), /url/, `abrirExterno deveria rejeitar: ${ruim}`);
  }
  await ponte.navegacao.abrirExterno('https://apps-isolados.exemplo/doc');
  assert.equal(chamadas.at(-1).args.url, 'https://apps-isolados.exemplo/doc');
});

test('W-122 / W-133 / R1-MOB-17: fallback web gracioso (sem body em GET/HEAD, POST com cursor+origem, voltar LIFO)', async () => {
  const fetchCalls = [];
  const abertos = [];
  let copiado = null;
  let callbackVoltar = null;

  const ponte = criarPonteNativa({
    plataforma: 'web',
    capacidades: {},
    transporte: { definirVoltar(fn) { callbackVoltar = fn; } },
    globalObj: {
      open(u) { abertos.push(u); },
      navigator: {
        clipboard: { async writeText(t) { copiado = t; } },
      },
      async fetch(url, opts) {
        fetchCalls.push({ url, opts });
        return { ok: true, status: 200, async json() { return { ok: true, itens: [] }; } };
      },
    },
  });

  const delta = await ponte.api.sincronizarDelta({ desde_seq: 'g1:10', area: 'trabalho' });
  assert.equal(delta.ok, true);
  assert.equal(fetchCalls[0].url, '/api/v1/sincronizar/delta?desde_seq=g1%3A10&area=trabalho');
  assert.equal(fetchCalls[0].opts.credentials, 'same-origin');

  // Achado #14: GET e HEAD no fallback web nunca enviam body nem Content-Type mesmo com visto_ate_evento_id
  await ponte.api.chamar({ metodo: 'GET', rota: '/api/v1/caixa', visto_ate_evento_id: 'g1:5', origem_entrada: 'app' });
  assert.equal(fetchCalls.at(-1).opts.body, undefined);
  assert.equal(fetchCalls.at(-1).opts.headers['Content-Type'], undefined);

  await ponte.api.chamar({ metodo: 'HEAD', rota: '/api/v1/caixa', visto_ate_evento_id: 'g1:5' });
  assert.equal(fetchCalls.at(-1).opts.body, undefined);
  assert.equal(fetchCalls.at(-1).opts.headers['Content-Type'], undefined);

  // POST no fallback web preserva visto_ate_evento_id e origem_entrada no payload JSON
  await ponte.api.chamar({
    metodo: 'POST',
    rota: '/api/v1/conversas/c1/mensagens',
    corpo: { texto: 'confirmar' },
    visto_ate_evento_id: 'g1:42',
    origem_entrada: 'app',
  });
  assert.deepEqual(JSON.parse(fetchCalls.at(-1).opts.body), {
    texto: 'confirmar',
    visto_ate_evento_id: 'g1:42',
    origem_entrada: 'app',
  });

  const sessao = await ponte.auth.estadoSessao();
  assert.equal(sessao.autenticado, true);
  assert.equal((await ponte.auth.confirmarNivel3({ desafio_id: 'des_12345678' })).ok, false);
  assert.deepEqual(await ponte.push.registrar(), { ok: false, canal: 'vapid' });

  await ponte.navegacao.abrirExterno('https://docs.exemplo/guia');
  await ponte.navegacao.abrirAppIsolado({ slug: 'caixa' });
  assert.deepEqual(abertos, ['https://docs.exemplo/guia', '/apps/caixa/abrir']);

  await ponte.privacidade.copiarSensivel('codigo-sas', 30);
  assert.equal(copiado, 'codigo-sas');

  // urlMidiaLocal sem midia_nativa retorna rota relativa original (exigindo >= 22 chars)
  assert.equal(
    ponte.arquivos.urlMidiaLocal('/api/v1/midias/0123456789abcdefABCDEF'),
    '/api/v1/midias/0123456789abcdefABCDEF'
  );

  // Voltar LIFO
  const ordem = [];
  const off1 = ponte.navegacao.registrarManipuladorVoltar(() => { ordem.push(1); return { consumido: false }; });
  const off2 = ponte.navegacao.registrarManipuladorVoltar(() => { ordem.push(2); return { consumido: true }; });
  assert.deepEqual(callbackVoltar(), { consumido: true });
  assert.deepEqual(ordem, [2]);
  off2();
  assert.deepEqual(callbackVoltar(), { consumido: false });
  off1();

  // Evento fora da allowlist falha
  assert.throws(() => ponte.ouvir('evento:invalido', () => {}));
  // Trusted Types em ambiente sem suporte não lança
  assert.equal(registrarPoliticaTrustedTypes({}), null);
});
