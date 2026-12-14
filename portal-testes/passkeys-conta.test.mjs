// Testes de unidade e fluxo UI para Passkeys na aba Conta (Frente E · item)
// e atalhos de busca do portal (Passkey / 2FA / Conta).
// DOM falso (sem innerHTML nem element.style) + MundoN4 + mock de navigator.credentials.create.

import { test, describe, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';

import { instalarDomFalso } from './dom-falso.mjs';
import { MundoN4, conferirEsquema } from './n4t-mundo.mjs';
import { conferirResposta as respostaNoEsquema } from './n3a-contrato.mjs';

const RAIZ = new URL('../crates/servico/web/ativos/', import.meta.url);
const js = (rel) => new URL(`js/${rel}`, RAIZ);
const assentar = async (n = 10) => { for (let i = 0; i < n; i++) await new Promise((r) => setTimeout(r, 0)); };
const clicar = (el) => {
  assert.ok(el, 'elemento para clicar deve existir');
  el.dispatch('click');
};

function encB64u(texto) {
  return Buffer.from(texto, 'utf8').toString('base64url');
}

function bytesDe(texto) {
  return new Uint8Array(Buffer.from(texto, 'utf8'));
}

function fetchDoMundo(mundo) {
  const chamadas = [];
  const f = async (url, opc = {}) => {
    const u = new URL(String(url), 'http://localhost');
    const metodo = (opc.method || 'GET').toUpperCase();
    let corpo = null;
    try { corpo = opc.body ? JSON.parse(opc.body) : null; } catch { corpo = opc.body; }
    chamadas.push({ metodo, caminho: u.pathname, corpo, cab: opc.headers || {} });
    const r = mundo.responderN4({ metodo, caminho: u.pathname, busca: u.search, corpo: corpo || {} });
    if (!r) {
      return new Response(JSON.stringify({ ok: false, erro: { codigo: 'recurso.nao_encontrado', mensagem: 'Rota não encontrada.', pode_repetir: false } }), {
        status: 404,
        headers: { 'content-type': 'application/json' },
      });
    }
    return new Response(JSON.stringify(r.json), {
      status: r.status,
      headers: { 'content-type': 'application/json' },
    });
  };
  f.chamadas = chamadas;
  return f;
}

function emitirDesafioTitular(mundo, acao_codigo, alvo) {
  const d = mundo.responderN4({ metodo: 'POST', caminho: '/api/v1/auth/titular/desafios', corpo: { acao_codigo, alvo } });
  assert.ok(d.status === 200 || d.status === 201, `criar desafio titular ${acao_codigo} (status ${d.status})`);
  const id = d.json.desafio_id;
  const c = mundo.responderN4({ metodo: 'POST', caminho: `/api/v1/auth/titular/desafios/${id}/confirmar`, corpo: { metodo: 'senha_totp', senha: 'x'.repeat(14), codigo_totp: '123456' } });
  assert.equal(c.status, 200, `confirmar desafio titular ${acao_codigo}`);
  return id;
}

function definirNavigatorCredentials(valor) {
  const desc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    writable: true,
    value: valor,
  });
  return () => {
    if (desc) Object.defineProperty(globalThis, 'navigator', desc);
    else delete globalThis.navigator;
  };
}

let desinstalarDom;
let fetchOrig;
let E;
let Api;
let CfgA;
let N3Busca;
let Busca;

before(async () => {
  desinstalarDom = instalarDomFalso();
  fetchOrig = globalThis.fetch;
  E = await import(js('estado.js'));
  Api = await import(js('api.js'));
  CfgA = await import(js('lazy/n4t-config-a.js'));
  N3Busca = await import(js('lazy/n3b-busca.js'));
  Busca = await import(js('lazy/busca.js'));
});

after(() => {
  globalThis.fetch = fetchOrig;
  desinstalarDom();
});

function prepararDom() {
  for (const el of [...document.body.children]) el.remove();
  const avisos = document.createElement('div');
  avisos.id = 'avisos';
  document.body.append(avisos);
  E.limparEstado();
  E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo', capacidades: {} };
  E.estado.areaAtiva = 'trabalho';
  E.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', papel: 'dono', arquivada: false }];
  return avisos;
}

function montarPainel(mundo, { obter } = {}) {
  const raiz = document.createElement('div');
  document.body.append(raiz);
  let painel;
  const redesenhar = () => {
    raiz.replaceChildren();
    const out = painel.render();
    for (const no of [].concat(out).filter(Boolean)) raiz.append(no);
  };
  painel = new CfgA.PainelContaExtra({
    aoMudar: redesenhar,
    obter: obter || (async (tipo, { acao_codigo, alvo }) => {
      assert.equal(tipo, 'titular_reauth');
      return emitirDesafioTitular(mundo, acao_codigo, alvo);
    }),
  });
  redesenhar();
  return { raiz, painel, redesenhar };
}

describe('Passkeys na Conta — helpers puros e contrato OpenAPI', () => {
  test('apelidoPasskeyValido aceita vazio (padrão servidor) e até 60 chars, recusa >60 e controle', () => {
    assert.equal(CfgA.apelidoPasskeyValido(''), '');
    assert.equal(CfgA.apelidoPasskeyValido('   '), '');
    assert.equal(CfgA.apelidoPasskeyValido('  YubiKey 5C  '), 'YubiKey 5C');
    assert.equal(CfgA.apelidoPasskeyValido('a'.repeat(60)), 'a'.repeat(60));
    assert.equal(CfgA.apelidoPasskeyValido('a'.repeat(61)), null);
    assert.equal(CfgA.apelidoPasskeyValido('chave\u0007ruim'), null);
  });

  test('opcoesCriacaoPasskey converte OpcoesRegistroPasskey (base64url → Uint8Array)', () => {
    const challengeRaw = 'desafio-webauthn-123';
    const userRaw = 'ana';
    const exclRaw = 'cred-antiga-1';
    const pub = CfgA.opcoesCriacaoPasskey({
      challenge: encB64u(challengeRaw),
      rpId: 'painel.exemplo.test',
      rpName: 'CorpPane Teste',
      userId: encB64u(userRaw),
      userName: 'ana',
      userDisplayName: 'Ana Souza',
      userVerification: 'required',
      residentKey: 'required',
      pubKeyCredParams: [-7, -8, -257],
      excludeCredentialIds: [encB64u(exclRaw)],
      timeoutMs: 90000,
    });
    assert.ok(pub.challenge instanceof Uint8Array);
    assert.equal(Buffer.from(pub.challenge).toString('utf8'), challengeRaw);
    assert.deepEqual(pub.rp, { id: 'painel.exemplo.test', name: 'CorpPane Teste' });
    assert.ok(pub.user.id instanceof Uint8Array);
    assert.equal(Buffer.from(pub.user.id).toString('utf8'), userRaw);
    assert.equal(pub.user.name, 'ana');
    assert.equal(pub.user.displayName, 'Ana Souza');
    assert.deepEqual(pub.pubKeyCredParams, [
      { type: 'public-key', alg: -7 },
      { type: 'public-key', alg: -8 },
      { type: 'public-key', alg: -257 },
    ]);
    assert.equal(pub.excludeCredentials.length, 1);
    assert.equal(pub.excludeCredentials[0].type, 'public-key');
    assert.equal(Buffer.from(pub.excludeCredentials[0].id).toString('utf8'), exclRaw);
    assert.deepEqual(pub.authenticatorSelection, {
      userVerification: 'required',
      residentKey: 'required',
      requireResidentKey: true,
    });
    assert.equal(pub.timeout, 90000);
    assert.equal(pub.attestation, 'none');
  });

  test('serializarRegistroPasskey devolve exatamente os campos camelCase de RespostaRegistroPasskey', () => {
    const rawId = bytesDe('cred-id-novo').buffer;
    const clientDataJSON = bytesDe('{"type":"webauthn.create"}').buffer;
    const attestationObject = bytesDe('cbor-atestado-binario');
    const out = CfgA.serializarRegistroPasskey({
      id: 'ignorado-se-rawId-existe',
      rawId,
      response: { clientDataJSON, attestationObject },
    });
    assert.deepEqual(Object.keys(out).sort(), [
      'attestationObjectB64url',
      'clientDataJsonB64url',
      'credentialIdB64url',
    ]);
    assert.equal(out.credentialIdB64url, encB64u('cred-id-novo'));
    assert.equal(out.clientDataJsonB64url, encB64u('{"type":"webauthn.create"}'));
    assert.equal(out.attestationObjectB64url, encB64u('cbor-atestado-binario'));
    assert.throws(() => CfgA.serializarRegistroPasskey(null));
    assert.throws(() => CfgA.serializarRegistroPasskey({ response: {} }));
  });

  test('erroPasskey traduz 501, NotAllowedError, InvalidStateError, SecurityError, 409 último fator e falta de 2FA sem mascarar erros reais', () => {
    assert.match(CfgA.erroPasskey({ status: 501, codigo: 'servidor.nao_ligado' }), /não estão habilitadas/i);
    assert.match(CfgA.erroPasskey(Object.assign(new Error('cancel'), { name: 'NotAllowedError' })), /cancelado/i);
    assert.match(CfgA.erroPasskey(Object.assign(new Error('dup'), { name: 'InvalidStateError' })), /já possui uma Passkey/i);
    assert.match(CfgA.erroPasskey(Object.assign(new Error('sec'), { name: 'SecurityError' })), /HTTPS/i);
    assert.match(CfgA.erroPasskey({ status: 409, codigo: 'auth.ultimo_fator_obrigatorio' }, { acao: 'remover' }), /último fator obrigatório/i);
    assert.match(CfgA.erroPasskey({ status: 409, codigo: 'auth.passkey_ausente' }, { acao: 'registrar', doisPassosAtivo: false, temPasskey: false }), /ative antes a verificação em dois passos/i);
    assert.match(CfgA.erroPasskey({ status: 403, codigo: 'auth.reauth_titular_obrigatoria' }, { acao: 'registrar', doisPassosAtivo: false, temPasskey: false }), /ative antes a verificação em dois passos/i);
    // Erros específicos do servidor e erros na remoção ou em contas que já têm fator NÃO devem ser mascarados como "ative 2FA".
    const msgOrigem = CfgA.erroPasskey(new Api.ErroApi(403, { codigo: 'passkey.origem_divergente', mensagem: 'Origem divergente.' }), { acao: 'registrar', doisPassosAtivo: false, temPasskey: false });
    assert.doesNotMatch(msgOrigem, /verificação em dois passos/i);
    assert.match(msgOrigem, /Origem divergente/i);
    assert.match(msgOrigem, /passkey\.origem_divergente/);
    const msgRemover = CfgA.erroPasskey(new Api.ErroApi(403, { codigo: 'auth.reauth_titular_obrigatoria', mensagem: 'Reautenticação obrigatória.' }), { acao: 'remover', doisPassosAtivo: false, temPasskey: true });
    assert.doesNotMatch(msgRemover, /primeira Passkey/i);
    assert.match(msgRemover, /Reautenticação obrigatória/i);
    const msgComFator = CfgA.erroPasskey(new Api.ErroApi(403, { codigo: 'auth.reauth_titular_obrigatoria', mensagem: 'Confirme novamente.' }), { acao: 'registrar', doisPassosAtivo: true, temPasskey: false });
    assert.doesNotMatch(msgComFator, /primeira Passkey/i);
    assert.match(msgComFator, /Confirme novamente/i);
  });

  test('rotas de Passkeys do MundoN4 respeitam docs/api-v1.schema.json', () => {
    const mundo = new MundoN4();
    const g = mundo.responderN4({ metodo: 'GET', caminho: '/api/v1/config/conta/passkeys' });
    assert.equal(g.status, 200);
    assert.deepEqual(respostaNoEsquema('GET', '/api/v1/config/conta/passkeys', g.status, g.json), []);

    const dReg = emitirDesafioTitular(mundo, 'conta.passkey_registrar', {});
    assert.equal(conferirEsquema('POST', '/api/v1/config/conta/passkeys/registrar/iniciar', { desafio_id: dReg }), null);
    const ini = mundo.responderN4({ metodo: 'POST', caminho: '/api/v1/config/conta/passkeys/registrar/iniciar', corpo: { desafio_id: dReg } });
    assert.equal(ini.status, 200);
    assert.deepEqual(respostaNoEsquema('POST', '/api/v1/config/conta/passkeys/registrar/iniciar', ini.status, ini.json), []);

    const corpoConcluir = {
      desafio_id: ini.json.desafio_id,
      apelido: 'Chave reserva',
      resposta: {
        credentialIdB64url: encB64u('cid-2'),
        clientDataJsonB64url: encB64u('cdj-2'),
        attestationObjectB64url: encB64u('att-2'),
      },
    };
    assert.equal(conferirEsquema('POST', '/api/v1/config/conta/passkeys/registrar/concluir', corpoConcluir), null);
    const fim = mundo.responderN4({ metodo: 'POST', caminho: '/api/v1/config/conta/passkeys/registrar/concluir', corpo: corpoConcluir });
    assert.equal(fim.status, 200);
    assert.deepEqual(respostaNoEsquema('POST', '/api/v1/config/conta/passkeys/registrar/concluir', fim.status, fim.json), []);

    const idNova = fim.json.passkey.id;
    const dRem = emitirDesafioTitular(mundo, 'conta.passkey_remover', { id: idNova });
    assert.equal(conferirEsquema('DELETE', `/api/v1/config/conta/passkeys/${idNova}`, { desafio_id: dRem }), null);
    const rem = mundo.responderN4({ metodo: 'DELETE', caminho: `/api/v1/config/conta/passkeys/${idNova}`, corpo: { desafio_id: dRem } });
    assert.equal(rem.status, 200);
    assert.deepEqual(respostaNoEsquema('DELETE', '/api/v1/config/conta/passkeys/{id}', rem.status, rem.json), []);
    assert.deepEqual(mundo.divergencias, []);
  });
});

describe('Passkeys na Conta — fluxos completos de UI', () => {
  beforeEach(() => {
    prepararDom();
  });

  test('lista Passkeys cadastradas (incl. M-73 oculto), cadastra nova e remove atualizando contador', async () => {
    const mundo = new MundoN4();
    mundo.passkeys[0].apelido = 'Chave\u202Eprincipal';
    const f = fetchDoMundo(mundo);
    globalThis.fetch = f;

    let ultimoPublicKey = null;
    const restaurarNav = definirNavigatorCredentials({
      credentials: {
        create: async ({ publicKey }) => {
          ultimoPublicKey = publicKey;
          return {
            id: encB64u('cred-touchid'),
            rawId: bytesDe('cred-touchid').buffer,
            response: {
              clientDataJSON: bytesDe('{"type":"webauthn.create","origin":"http://localhost"}').buffer,
              attestationObject: bytesDe('atestado-touchid').buffer,
            },
          };
        },
      },
    });

    try {
      const { raiz } = montarPainel(mundo);
      await assentar();

      assert.equal(raiz.querySelector('[data-conta-passkeys-total]').textContent, '1');
      const bloco = raiz.querySelector('[data-bloco="passkeys"]');
      assert.ok(bloco, 'bloco Passkeys existe');
      const linha1 = bloco.querySelector('tr[data-passkey="passkey_0000000000000001"]');
      assert.ok(linha1, 'linha da Passkey inicial renderizada');
      assert.ok(linha1.querySelector('.u-oculto'), 'M-73 revela caractere bidi oculto no apelido');

      // 1. Cadastrar nova Passkey com apelido
      clicar(bloco.querySelector('[data-acao="cadastrar-passkey"]'));
      await assentar();
      const dlg = document.querySelector('dialog');
      assert.ok(dlg, 'diálogo de cadastro abriu');
      dlg.querySelector('input.campo').value = 'MacBook Touch ID';
      clicar(dlg.querySelector('[data-acao="dialogo-ok"]'));
      await assentar(16);

      assert.ok(ultimoPublicKey, 'navigator.credentials.create foi chamado');
      assert.ok(ultimoPublicKey.challenge instanceof Uint8Array);
      assert.equal(ultimoPublicKey.authenticatorSelection.userVerification, 'required');
      assert.equal(ultimoPublicKey.excludeCredentials.length, 1);

      const chamadaConcluir = f.chamadas.find((c) => c.metodo === 'POST' && c.caminho === '/api/v1/config/conta/passkeys/registrar/concluir');
      assert.ok(chamadaConcluir, 'chamou registrar/concluir');
      assert.equal(chamadaConcluir.corpo.apelido, 'MacBook Touch ID');
      assert.deepEqual(Object.keys(chamadaConcluir.corpo.resposta).sort(), [
        'attestationObjectB64url',
        'clientDataJsonB64url',
        'credentialIdB64url',
      ]);
      assert.equal(chamadaConcluir.corpo.resposta.credentialIdB64url, encB64u('cred-touchid'));

      assert.equal(raiz.querySelector('[data-conta-passkeys-total]').textContent, '2');
      assert.equal(raiz.querySelectorAll('tr[data-passkey]').length, 2);
      assert.match(raiz.querySelector('[data-bloco="passkeys"]').textContent, /MacBook Touch ID/);
      assert.match(raiz.querySelector('[data-bloco="passkeys"]').textContent, /Ainda não usada/);

      // 2. Remover a Passkey recém-criada
      const novaId = mundo.passkeys[1].id;
      const linhaNova = raiz.querySelector(`tr[data-passkey="${novaId}"]`);
      const btRemover = linhaNova && linhaNova.querySelector('[data-acao="remover-passkey"]');
      assert.ok(btRemover, 'botão Remover da nova Passkey existe');
      assert.equal(btRemover.getAttribute('aria-label'), 'Remover Passkey MacBook Touch ID');
      clicar(btRemover);
      await assentar(16);

      const chamadaRemover = f.chamadas.find((c) => c.metodo === 'DELETE' && c.caminho === `/api/v1/config/conta/passkeys/${novaId}`);
      assert.ok(chamadaRemover, 'chamou DELETE /passkeys/{id}');
      assert.deepEqual(Object.keys(chamadaRemover.corpo), ['desafio_id']);
      assert.equal(raiz.querySelector('[data-conta-passkeys-total]').textContent, '1');
      assert.equal(raiz.querySelectorAll('tr[data-passkey]').length, 1);
      assert.deepEqual(mundo.divergencias, []);
    } finally {
      restaurarNav();
    }
  });

  test('cadastro sem apelido omite o campo e servidor grava "Passkey"', async () => {
    const mundo = new MundoN4();
    const f = fetchDoMundo(mundo);
    globalThis.fetch = f;
    const restaurarNav = definirNavigatorCredentials({
      credentials: {
        create: async () => ({
          rawId: bytesDe('cred-sem-apelido').buffer,
          response: {
            clientDataJSON: bytesDe('{}').buffer,
            attestationObject: bytesDe('att').buffer,
          },
        }),
      },
    });
    try {
      const { raiz } = montarPainel(mundo);
      await assentar();
      clicar(raiz.querySelector('[data-acao="cadastrar-passkey"]'));
      await assentar();
      clicar(document.querySelector('dialog').querySelector('[data-acao="dialogo-ok"]'));
      await assentar(16);

      const chamadaConcluir = f.chamadas.find((c) => c.caminho === '/api/v1/config/conta/passkeys/registrar/concluir');
      assert.ok(chamadaConcluir);
      assert.equal('apelido' in chamadaConcluir.corpo, false, 'apelido vazio não é enviado');
      assert.equal(mundo.passkeys[1].apelido, 'Passkey');
      assert.equal(raiz.querySelector('[data-conta-passkeys-total]').textContent, '2');
    } finally {
      restaurarNav();
    }
  });

  test('erros limpos: navegador sem WebAuthn, 501 desligado, cancelamento NotAllowedError e 409 último fator', async () => {
    const avisos = document.getElementById('avisos');
    const mundo = new MundoN4();
    globalThis.fetch = fetchDoMundo(mundo);

    // 1. Navegador sem WebAuthn
    let restaurarNav = definirNavigatorCredentials({});
    try {
      const { raiz } = montarPainel(mundo);
      await assentar();
      clicar(raiz.querySelector('[data-acao="cadastrar-passkey"]'));
      await assentar();
      assert.equal(document.querySelector('dialog'), null, 'não abre diálogo se navegador não tem WebAuthn');
      assert.match(avisos.textContent, /não oferece suporte a Passkeys/i);
    } finally {
      restaurarNav();
    }

    // 2. 501 WebAuthn desligado no servidor
    prepararDom();
    mundo.resetar();
    mundo.webauthnLigado = false;
    globalThis.fetch = fetchDoMundo(mundo);
    restaurarNav = definirNavigatorCredentials({ credentials: { create: async () => { throw new Error('não deveria chamar'); } } });
    try {
      const { raiz } = montarPainel(mundo);
      await assentar();
      clicar(raiz.querySelector('[data-acao="cadastrar-passkey"]'));
      await assentar();
      const dlg501 = document.querySelector('dialog');
      clicar(dlg501.querySelector('[data-acao="dialogo-ok"]'));
      await assentar(16);
      const alerta = dlg501.querySelector('.alerta');
      assert.ok(alerta && !alerta.hidden);
      assert.match(alerta.textContent, /não estão habilitadas/i);
    } finally {
      restaurarNav();
    }

    // 3. Cancelamento NotAllowedError
    prepararDom();
    mundo.resetar();
    globalThis.fetch = fetchDoMundo(mundo);
    restaurarNav = definirNavigatorCredentials({
      credentials: {
        create: async () => { throw Object.assign(new Error('user canceled'), { name: 'NotAllowedError' }); },
      },
    });
    try {
      const { raiz } = montarPainel(mundo);
      await assentar();
      clicar(raiz.querySelector('[data-acao="cadastrar-passkey"]'));
      await assentar();
      const dlgCancel = document.querySelector('dialog');
      clicar(dlgCancel.querySelector('[data-acao="dialogo-ok"]'));
      await assentar(16);
      const alerta = dlgCancel.querySelector('.alerta');
      assert.ok(alerta && !alerta.hidden);
      assert.match(alerta.textContent, /cancelado/i);
    } finally {
      restaurarNav();
    }

    // 4. 409 último fator obrigatório ao remover única Passkey sem 2FA
    const avisos409 = prepararDom();
    mundo.resetar();
    mundo.doisPassosAtivo = false;
    mundo.exige2fa = true;
    globalThis.fetch = fetchDoMundo(mundo);
    const { raiz } = montarPainel(mundo);
    await assentar();
    clicar(raiz.querySelector('[data-acao="remover-passkey"]'));
    await assentar(16);
    assert.match(avisos409.textContent, /último fator obrigatório/i);
    assert.equal(mundo.passkeys.length, 1, 'Passkey não foi removida');
  });

  test('conta sem 2FA nem Passkey exibe orientação para ativar 2FA antes e trata recusa do titular_reauth', async () => {
    const mundo = new MundoN4();
    mundo.doisPassosAtivo = false;
    mundo.passkeys = [];
    globalThis.fetch = fetchDoMundo(mundo);
    const restaurarNav = definirNavigatorCredentials({ credentials: { create: async () => null } });

    try {
      const { raiz } = montarPainel(mundo, {
        obter: async () => {
          throw Object.assign(new Error('sem fator'), { status: 409, codigo: 'auth.passkey_ausente' });
        },
      });
      await assentar();

      assert.equal(raiz.querySelector('[data-conta-passkeys-total]').textContent, '0');
      assert.ok(raiz.querySelector('[data-aviso="passkey-requer-2fa"]'), 'aviso orientando 2FA aparece no bloco');
      assert.ok(raiz.querySelector('[data-estado="vazio"]'), 'estado vazio visível');

      clicar(raiz.querySelector('[data-acao="cadastrar-passkey"]'));
      await assentar();
      const dlg = document.querySelector('dialog');
      assert.ok(dlg.querySelector('[data-aviso="passkey-requer-2fa"]'), 'aviso orientando 2FA aparece no diálogo');
      clicar(dlg.querySelector('[data-acao="dialogo-ok"]'));
      await assentar(12);
      const alerta = dlg.querySelector('.alerta');
      assert.ok(alerta && !alerta.hidden);
      assert.match(alerta.textContent, /ative antes a verificação em dois passos/i);
    } finally {
      restaurarNav();
    }
  });

  test('falha transitória em GET /passkeys não exibe aviso falso de 2FA quando a conta já tem Passkey', async () => {
    const mundo = new MundoN4();
    mundo.doisPassosAtivo = false;
    const baseFetch = fetchDoMundo(mundo);
    globalThis.fetch = async (url, opc) => {
      const u = new URL(String(url), 'http://localhost');
      if (u.pathname === '/api/v1/config/conta/passkeys' && (opc?.method || 'GET').toUpperCase() === 'GET') {
        return new Response(JSON.stringify({ ok: false, erro: { codigo: 'servidor.indisponivel', mensagem: 'Temporariamente indisponível.', pode_repetir: true } }), {
          status: 503,
          headers: { 'content-type': 'application/json' },
        });
      }
      return baseFetch(url, opc);
    };
    const { raiz } = montarPainel(mundo);
    await assentar();

    assert.equal(raiz.querySelector('[data-conta-passkeys-total]').textContent, '1');
    assert.ok(raiz.querySelector('[data-bloco="passkeys"]').querySelector('.alerta'), 'mostra erro da listagem');
    assert.equal(raiz.querySelector('[data-aviso="passkey-requer-2fa"]'), null, 'não contradiz contador Passkeys: 1 com aviso falso de 2FA');
  });
});

describe('Busca do portal — atalhos Passkey / 2FA / Conta', () => {
  beforeEach(() => {
    prepararDom();
  });

  function capturarNavegacao(fn) {
    const urls = [];
    const origHistory = globalThis.history;
    const origDispatch = globalThis.dispatchEvent;
    const origPop = globalThis.PopStateEvent;
    globalThis.history = { pushState: (_s, _t, u) => urls.push(u) };
    globalThis.PopStateEvent = class PopStateEvent extends Event { constructor(t) { super(t); } };
    globalThis.dispatchEvent = () => true;
    return Promise.resolve().then(() => fn(urls)).finally(() => {
      if (origHistory === undefined) delete globalThis.history; else globalThis.history = origHistory;
      if (origDispatch === undefined) delete globalThis.dispatchEvent; else globalThis.dispatchEvent = origDispatch;
      if (origPop === undefined) delete globalThis.PopStateEvent; else globalThis.PopStateEvent = origPop;
    });
  }

  test('buscarAtalhosConfig encontra Passkeys, 2FA e Conta com ou sem acento e abrirResultado navega', async () => {
    for (const q of ['passkey', 'Passkeys', '2FA', 'dois passos', 'conta', 'biometria', 'webauthn']) {
      const achados = N3Busca.buscarAtalhosConfig(q);
      assert.ok(achados.length >= 1, `consulta "${q}" devolve atalho de configuração`);
      assert.equal(achados[0].tipo, 'config');
      assert.equal(achados[0].secao, 'conta');
    }
    assert.deepEqual(N3Busca.buscarAtalhosConfig('termo-inexistente-xyz'), []);

    await capturarNavegacao((urls) => {
      N3Busca.abrirResultado({ tipo: 'config', secao: 'conta' });
      assert.deepEqual(urls, ['/config/conta']);
    });
  });

  test('abrirBusca exibe atalho de Passkeys/2FA mesmo se /api/v1/busca responder 501', async () => {
    globalThis.fetch = async () => new Response(JSON.stringify({ ok: false, erro: { codigo: 'servidor.nao_ligado', mensagem: 'Busca desligada.' } }), {
      status: 501,
      headers: { 'content-type': 'application/json' },
    });
    await capturarNavegacao(async (urls) => {
      N3Busca.abrirBusca('passkey');
      await assentar(16);
      const dlg = document.querySelector('dialog');
      assert.ok(dlg, 'diálogo de busca N3-B abriu');
      assert.match(dlg.textContent, /Configurações/);
      assert.match(dlg.textContent, /Conta · Passkeys, 2FA e senha/);
      clicar(dlg.querySelector('.n3b-busca-item'));
      assert.deepEqual(urls, ['/config/conta']);
    });
  });

  test('paleta de comandos (busca.js) encontra Passkeys e 2FA e navega para config/conta', async () => {
    const destino = [];
    Busca.abrirDialogoBusca({
      temaEfetivo: () => 'claro',
      alternarTemaClaroEscuro: () => {},
      irNovoPedido: () => {},
      abrirEspacos: () => {},
      iniciarPareamento: () => {},
      trocarArea: () => {},
      navegar: (vista, hist, sub) => destino.push([vista, hist, sub]),
      abrirSessao: () => {},
      fecharSessaoMovel: () => {},
      rotulosVistas: { caixa: 'Caixa', config: 'Configurações', conexoes: 'Conexões' },
      rotas: { caixa: '/caixa', config: '/config', conexoes: '/conexoes' },
      vistasLista: ['caixa', 'config', 'conexoes'],
    });
    await assentar();
    const dlg = document.querySelector('dialog');
    assert.ok(dlg);
    const campo = dlg.querySelector('input[type="search"]');
    campo.value = 'passkey';
    campo.dispatch('input');
    await assentar();
    assert.match(dlg.textContent, /Passkeys e 2FA/);
    const itens = [...dlg.querySelectorAll('button.busca-item')];
    const alvo = itens.find((b) => /Passkeys e 2FA/.test(b.textContent));
    assert.ok(alvo, 'item Passkeys e 2FA na paleta');
    clicar(alvo);
    assert.deepEqual(destino, [['config', true, 'conta']]);
  });
});
