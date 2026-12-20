// Testes do convite/link criptográfico Ed25519 (`corppane-chrome:1.<payload>.<sig>`)
// e da prova mútua do servidor no pareamento da Extensão Chrome MV3.

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { readFileSync } from 'node:fs';

import {
  codificarBase64Url,
  DOMINIO_ASSINATURA_CONVITE,
  DOMINIO_ASSINATURA_PAREAR,
  pareceConviteCripto,
  parsearEVerificarConvite,
  PREFIXO_CONVITE_CHROME,
  sha256Hex,
  verificarProvaServidor,
} from '../extensao/lib/convite.js';
import { criarControladorExtensao } from '../extensao/background.js';

function criarChaveEd25519PorSemente(seedByte = 7) {
  const seed = Buffer.alloc(32, seedByte);
  const pkcs8 = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
  const privKey = crypto.createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
  const pubKey = crypto.createPublicKey(privKey);
  const spki = pubKey.export({ format: 'der', type: 'spki' });
  const pubRaw = new Uint8Array(spki.subarray(spki.length - 32));
  return {
    privKey,
    pubRaw,
    pubB64: codificarBase64Url(pubRaw),
  };
}

function gerarSegredoCpc(byteInicial = 11) {
  const bytes = Buffer.alloc(32);
  for (let i = 0; i < 32; i += 1) bytes[i] = (byteInicial + i * 17) & 0xff;
  return `CPC-${codificarBase64Url(bytes)}`;
}

function assinarConviteTeste({
  chave,
  urlServidor,
  codigo = gerarSegredoCpc(),
  expiraEm,
  nome = 'Chrome Desktop',
  sessaoId = 42,
}) {
  const payload = {
    v: 1,
    u: urlServidor,
    s: codigo,
    k: chave.pubB64,
    e: expiraEm,
    ...(nome ? { n: nome } : {}),
    ...(sessaoId ? { sid: sessaoId } : {}),
  };
  const payloadB64 = codificarBase64Url(Buffer.from(JSON.stringify(payload), 'utf8'));
  const msg = Buffer.from(`${DOMINIO_ASSINATURA_CONVITE}${payloadB64}`, 'utf8');
  const sig = crypto.sign(null, msg, chave.privKey);
  const textoConvite = `${PREFIXO_CONVITE_CHROME}1.${payloadB64}.${codificarBase64Url(sig)}`;
  return {
    textoConvite,
    link: `${urlServidor}/#${textoConvite}`,
    payloadB64,
    codigo,
  };
}

async function assinarProvaServidorTeste({ chave, codigo, nonceExtensao, token }) {
  const [hashCod, hashTok] = await Promise.all([sha256Hex(codigo), sha256Hex(token)]);
  const msg = Buffer.from(`${DOMINIO_ASSINATURA_PAREAR}${hashCod}\0${nonceExtensao}\0${hashTok}`, 'utf8');
  const sig = crypto.sign(null, msg, chave.privKey);
  return codificarBase64Url(sig);
}

function criarChromeMockMinimo() {
  const storageLocal = {};
  const storageSession = {};
  const extId = 'ext-convite-teste';
  return {
    runtime: {
      id: extId,
      getURL: (rel) => `chrome-extension://${extId}/${rel}`,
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
      async query() { return []; },
      onUpdated: { addListener: () => {} },
      onRemoved: { addListener: () => {} },
    },
  };
}

test('parsearEVerificarConvite valida assinatura Ed25519 em chave compacta e link HTTPS/#', async () => {
  const chave = criarChaveEd25519PorSemente(7);
  const agora = 1_800_000_000_000;
  const convite = assinarConviteTeste({
    chave,
    urlServidor: 'https://painel.corppane.exemplo',
    expiraEm: agora + 600_000,
    nome: 'Chrome Trabalho',
    sessaoId: 19,
  });

  assert.equal(pareceConviteCripto(convite.textoConvite), true);
  assert.equal(pareceConviteCripto(convite.link), true);
  assert.equal(pareceConviteCripto('CHR-1234-5678'), false);

  const resChave = await parsearEVerificarConvite(convite.textoConvite, agora);
  assert.equal(resChave.ok, true);
  assert.equal(resChave.urlBase, 'https://painel.corppane.exemplo');
  assert.equal(resChave.codigo, convite.codigo);
  assert.equal(resChave.chaveServidorB64, chave.pubB64);
  assert.equal(resChave.nomeSugerido, 'Chrome Trabalho');
  assert.equal(resChave.sessaoId, 19);

  const resLink = await parsearEVerificarConvite(`${convite.link}`, agora);
  assert.equal(resLink.ok, true);
  assert.equal(resLink.codigo, convite.codigo);
});

test('parsearEVerificarConvite falha fechado em origem divergente, HTTP remoto, adulteração e expiração', async () => {
  const chave = criarChaveEd25519PorSemente(7);
  const agora = 1_800_000_000_000;
  const convite = assinarConviteTeste({
    chave,
    urlServidor: 'https://painel.corppane.exemplo',
    expiraEm: agora + 600_000,
  });

  const rOrigem = await parsearEVerificarConvite(
    `https://atacante.exemplo/#${convite.textoConvite}`,
    agora,
  );
  assert.equal(rOrigem.ok, false);
  assert.equal(rOrigem.codigo, 'extensao.convite_origem_divergente');

  const convHttp = assinarConviteTeste({
    chave,
    urlServidor: 'http://remoto.inseguro.exemplo:8080',
    expiraEm: agora + 600_000,
  });
  const rHttp = await parsearEVerificarConvite(convHttp.textoConvite, agora);
  assert.equal(rHttp.ok, false);
  assert.equal(rHttp.codigo, 'extensao.convite_url_invalida');

  const partes = convite.textoConvite.split('.');
  const ultimoChar = partes[2].at(-1) === 'A' ? 'B' : 'A';
  const adulterado = `${partes[0]}.${partes[1]}.${partes[2].slice(0, -1)}${ultimoChar}`;
  const rAdulterado = await parsearEVerificarConvite(adulterado, agora);
  assert.equal(rAdulterado.ok, false);
  assert.equal(rAdulterado.codigo, 'extensao.convite_assinatura_invalida');

  const rExpirado = await parsearEVerificarConvite(convite.textoConvite, agora + 600_001);
  assert.equal(rExpirado.ok, false);
  assert.equal(rExpirado.codigo, 'extensao.convite_expirado');

  const rVersao = await parsearEVerificarConvite(`${PREFIXO_CONVITE_CHROME}2.${partes[1]}.${partes[2]}`, agora);
  assert.equal(rVersao.ok, false);
  assert.equal(rVersao.codigo, 'extensao.convite_versao');
});

test('verificarProvaServidor e ctrl.parear exigem prova Ed25519 mútua e rejeitam servidor forjado', async (t) => {
  const chaveReal = criarChaveEd25519PorSemente(7);
  const chaveFalsa = criarChaveEd25519PorSemente(9);
  const tokenAtivo = `orqchrome:${'a'.repeat(48)}`;

  let modoResposta = 'prova_invalida';
  let ultimoBodyParear = null;

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      if (req.method === 'POST' && req.url === '/api/v1/conexoes/navegadores/extensao/parear') {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
        ultimoBodyParear = body;
        const chaveUsada = modoResposta === 'prova_ok' ? chaveReal : chaveFalsa;
        const provaServidor = await assinarProvaServidorTeste({
          chave: chaveUsada,
          codigo: body.codigo,
          nonceExtensao: body.nonce_extensao,
          token: tokenAtivo,
        });
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(
          JSON.stringify({
            sessao: {
              id: 7,
              slug: 'chrome-cripto',
              nome: body.nome || 'Chrome Cripto',
              versao: body.versao || '0.4.4',
              modo: 'todas',
              estado: 'ativo',
              tokenDica: '…aaaaaa',
            },
            token: tokenAtivo,
            chave_servidor: chaveUsada.pubB64,
            prova_servidor: modoResposta === 'sem_prova' ? null : provaServidor,
          }),
        );
        return;
      }
      res.writeHead(404);
      res.end();
    });
  });

  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => server.close(r)));
  const urlServidor = `http://127.0.0.1:${server.address().port}`;

  const convite = assinarConviteTeste({
    chave: chaveReal,
    urlServidor,
    expiraEm: Date.now() + 600_000,
    nome: 'Chrome Seguro',
  });

  const okProva = await verificarProvaServidor({
    chaveServidorB64: chaveReal.pubB64,
    codigo: convite.codigo,
    nonceExtensao: 'nonce-abc-123',
    token: tokenAtivo,
    provaServidorB64: await assinarProvaServidorTeste({
      chave: chaveReal,
      codigo: convite.codigo,
      nonceExtensao: 'nonce-abc-123',
      token: tokenAtivo,
    }),
  });
  assert.equal(okProva, true);

  const badNonce = await verificarProvaServidor({
    chaveServidorB64: chaveReal.pubB64,
    codigo: convite.codigo,
    nonceExtensao: 'nonce-adulterado',
    token: tokenAtivo,
    provaServidorB64: await assinarProvaServidorTeste({
      chave: chaveReal,
      codigo: convite.codigo,
      nonceExtensao: 'nonce-abc-123',
      token: tokenAtivo,
    }),
  });
  assert.equal(badNonce, false);

  const chromeApi = criarChromeMockMinimo();
  const ctrl = criarControladorExtensao({ chromeApi, autoPoll: false });

  // Prova assinada com chave errada não grava token
  modoResposta = 'prova_invalida';
  const rFalha = await ctrl.parear({ convite: convite.link, nome: 'Meu Chrome' });
  assert.equal(rFalha.ok, false);
  assert.equal(rFalha.erro.codigo, 'extensao.prova_servidor_invalida');
  assert.ok(ultimoBodyParear.nonce_extensao && ultimoBodyParear.nonce_extensao.length >= 20);
  assert.equal((await ctrl.armazenamento.lerConfig()).token, '');

  // Prova omitida também falha fechado
  modoResposta = 'sem_prova';
  const rSemProva = await ctrl.parear({ convite: convite.textoConvite });
  assert.equal(rSemProva.ok, false);
  assert.equal((await ctrl.armazenamento.lerConfig()).token, '');

  // Prova válida grava token e chave_servidor sem vazar token no retorno
  modoResposta = 'prova_ok';
  const rOk = await ctrl.parear({ convite: convite.link });
  assert.equal(rOk.ok, true);
  assert.equal('token' in rOk, false);
  const cfgFinal = await ctrl.armazenamento.lerConfig();
  assert.equal(cfgFinal.token, tokenAtivo);
  assert.equal(cfgFinal.url_base, urlServidor);
  assert.equal(cfgFinal.chave_servidor, chaveReal.pubB64);
});

test('sidepanel.css: .aviso-faixa.aviso-ok e .aviso-faixa.ok usam paleta verde (--ok-*)', () => {
  const css = readFileSync(new URL('../extensao/sidepanel.css', import.meta.url), 'utf8');
  assert.match(css, /\.aviso-faixa\.aviso-ok\s*\{[\s\S]*?--ok-suave/);
  assert.match(css, /\.aviso-faixa\.aviso-erro\s*\{[\s\S]*?--erro-suave/);
});

test('1-clique background: tratarUrlConviteAba pareia convite válido, limpa hash, ignora conectado e bloqueia origem divergente', async (t) => {
  const chave = criarChaveEd25519PorSemente(42);
  const urlSrv = 'https://painel.exemplo.com';
  const convite = assinarConviteTeste({ chave, urlServidor: urlSrv, expiraEm: Date.now() + 600_000, nome: 'Meu Chrome' });
  const tokenAtivo = 'orqchrome:' + 'b'.repeat(48);
  let scriptsExecutados = 0;

  const fetchOrig = globalThis.fetch;
  t.after(() => { globalThis.fetch = fetchOrig; });
  globalThis.fetch = async (url, init) => {
    const body = JSON.parse(init.body);
    assert.equal(url, `${urlSrv}/api/v1/conexoes/navegadores/extensao/parear`);
    const prova = await assinarProvaServidorTeste({
      chave,
      codigo: body.codigo,
      nonceExtensao: body.nonce_extensao,
      token: tokenAtivo,
    });
    return new Response(JSON.stringify({ ok: true, token: tokenAtivo, sessao: { id: 9, nome: 'Meu Chrome', modo: 'todas' }, chave_servidor: chave.pubB64, prova_servidor: prova }), {
      status: 201,
      headers: { 'content-type': 'application/json' },
    });
  };

  const chromeApi = criarChromeMockMinimo();
  chromeApi.scripting = { executeScript: async () => { scriptsExecutados++; return []; } };
  const ctrl = criarControladorExtensao({ chromeApi, autoPoll: false });

  // Origem divergente é recusada sem chamar /parear
  const ruim = await ctrl.tratarUrlConviteAba(7, `https://malicioso.exemplo.com/#${convite.textoConvite}`);
  assert.equal(ruim.ok, false);
  assert.equal(ruim.erro.codigo, 'extensao.convite_origem_divergente');
  assert.equal((await ctrl.armazenamento.lerConfig()).token, '');

  // Link válido pareia automaticamente e limpa fragmento
  const ok = await ctrl.tratarUrlConviteAba(7, convite.link);
  assert.equal(ok.ok, true);
  assert.equal((await ctrl.armazenamento.lerConfig()).token, tokenAtivo);
  assert.ok(scriptsExecutados >= 1);

  // Já conectado: ignora silenciosamente sem sobrescrever a sessão ativa
  const ig = await ctrl.tratarUrlConviteAba(7, convite.link);
  assert.equal(ig.ignorado, true);
  assert.equal(ig.motivo, 'ja_conectado');
});
