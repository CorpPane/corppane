// Regressão #106298: links de tela passavam o `conversa_id` numérico (ex.: 105364) como se
// fosse chave de sessão; `GET /api/v1/sessoes/105364/eventos` respondia 404 "Sessão desconhecida."
// e o auto-erro abria correção. O UUID real mora em `estado.sessoes` (`orq.conversa_id`) ou em
// `estado.orqEstado.conversas` (id → sessao).
// Rodar: node --test portal-testes/conversa-id-numerico-sessao.test.mjs

import { test, describe, before, after, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { instalarDomFalso } from './dom-falso.mjs';

const RAIZ = new URL('../crates/servico/web/ativos/', import.meta.url);
const js = (rel) => new URL(`js/${rel}`, RAIZ);

const CONV = '105364';
const UUID = '0f75a248-73a4-49dc-b9ab-6b1557a2a8fa';

let E;
let S;
let desinstalar;
before(async () => {
  desinstalar = instalarDomFalso();
  E = await import(js('estado.js'));
  S = await import(js('lazy/sessao-id.js'));
});
after(() => desinstalar());

function preparar({ sessoes = [], orqEstado = null } = {}) {
  E.limparEstado();
  for (const s of sessoes) E.estado.sessoes.set(s.sessao, s);
  E.estado.orqEstado = orqEstado;
}

describe('resolverIdSessao — conversa_id numérico vira UUID de sessão (#106298)', () => {
  beforeEach(() => preparar());

  test('resolve por estado.sessoes (orq.conversa_id) e aceita número ou texto', () => {
    preparar({ sessoes: [{ sessao: UUID, orq: { conversa_id: 105364 } }] });
    assert.equal(S.resolverIdSessao(CONV), UUID);
    assert.equal(S.resolverIdSessao(105364), UUID);
  });

  test('resolve por estado.orqEstado.conversas (id → sessao)', () => {
    preparar({ orqEstado: { conversas: [{ id: 105364, sessao: UUID }] } });
    assert.equal(S.resolverIdSessao(CONV), UUID);
  });

  test('UUID passa intacto; zero e vazio viram vazio', () => {
    assert.equal(S.resolverIdSessao(UUID), UUID);
    assert.equal(S.resolverIdSessao('s-sessao-1'), 's-sessao-1');
    assert.equal(S.resolverIdSessao('0'), '');
    assert.equal(S.resolverIdSessao(''), '');
    assert.equal(S.resolverIdSessao(null), '');
  });

  test('conversa_id sem UUID conhecido nunca devolve o número cru', () => {
    preparar({ orqEstado: { conversas: [{ id: 999999, sessao: null }] } });
    assert.equal(S.resolverIdSessao('999999'), '');
    // sessao que é só dígito não é chave de sessão do servidor
    preparar({ orqEstado: { conversas: [{ id: 105364, sessao: '105364' }] } });
    assert.equal(S.resolverIdSessao(CONV), '');
  });
});

describe('n3b-base: abrirConversa e linkConversa (#106298)', () => {
  let B;
  let abertos;
  let off;
  before(async () => {
    B = await import(js('lazy/n3b-base.js'));
  });
  beforeEach(() => {
    preparar({ orqEstado: { conversas: [{ id: 105364, sessao: UUID }] } });
    abertos = [];
    off = E.ouvir('abrir-sessao', (d) => abertos.push(d));
  });
  afterEach(() => { if (off) off(); off = null; });

  test('abrirConversa com conversa_id numérico emite o UUID da sessão', () => {
    B.abrirConversa(105364);
    assert.equal(abertos.length, 1);
    assert.equal(abertos[0].sessao, UUID);
  });

  test('abrirConversa com número desconhecido não emite (mesmo em seguida)', () => {
    B.abrirConversa(999999);
    assert.equal(abertos.length, 0);
  });

  test('linkConversa usa o UUID no data-abrir-sessao e no clique, mantendo o rótulo da conversa', () => {
    const bt = B.linkConversa(105364);
    assert.ok(bt);
    assert.equal(bt.getAttribute('data-abrir-sessao'), UUID);
    assert.equal(bt.textContent, `conversa #${CONV}`);
    bt.dispatch('click');
    assert.equal(abertos.length, 1);
    assert.equal(abertos[0].sessao, UUID);
    bt.remove();
  });

  test('linkConversa some quando a conversa numérica não tem UUID conhecido', () => {
    assert.equal(B.linkConversa(999999), null);
  });
});

describe('menuContexto e arquivos-vis resolvem conversa_id numérico (#106298)', () => {
  beforeEach(() => preparar({ orqEstado: { conversas: [{ id: 105364, sessao: UUID }] } }));

  test('construirMenuSessao usa o UUID nas ações de abrir', async () => {
    const M = await import(js('lazy/menuContexto.js'));
    const chamadas = [];
    const ctx = {
      abrirSessao: (id) => chamadas.push(id),
      abrirEmAba: (id) => chamadas.push(`aba:${id}`),
    };
    const menu = M.construirMenuSessao('105364', ctx);
    const abrir = menu.itens.find((i) => i.id === 'abrir-conversa');
    const emAba = menu.itens.find((i) => i.id === 'abrir-em-aba');
    assert.ok(abrir && emAba);
    abrir.acao();
    emAba.acao();
    assert.deepEqual(chamadas, [UUID, `aba:${UUID}`]);
  });

  test('normalizarProveniencia resolve o conversa_id do trailer para UUID', async () => {
    const A = await import(js('lazy/arquivos-vis.js'));
    const prov = A.normalizarProveniencia({ mensagem: 'fix' }, { conversa_id: '105364' });
    assert.equal(prov.chatId, UUID);
  });
});

describe('pedirNaSessao resolve conversa_id numérico (#106298)', () => {
  beforeEach(() => preparar({ orqEstado: { conversas: [{ id: 105364, sessao: UUID }] } }));

  test('pedirNaSessao(105364) emite o UUID da sessão', async () => {
    const P = await import(js('lazy/pedir-ia.js'));
    E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo', capacidades: {} };
    E.estado.areaAtiva = 'trabalho';
    E.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', papel: 'dono', somente_leitura: false, arquivada: false }];
    const abertos = [];
    const off = E.ouvir('abrir-sessao', (d) => abertos.push(d));
    try {
      P.pedirNaSessao(105364, 'Ajuste rápido', { fallbackCaixa: false });
      assert.equal(abertos.length, 1);
      assert.equal(abertos[0].sessao, UUID);
    } finally {
      off();
    }
  });
});
