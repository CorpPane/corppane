// : o portal reconecta sozinho em 502/503/504 e falha de rede (rodar: node --test portal-testes/reconecta.test.mjs).
// Leitura com falha passageira repete com recuo (1, 2, 4, 8, 16, 30 s; aqui encurtado) e mostra
// "Reconectando…"; 4xx e 503 com recusa S-44 do servidor continuam erro; mutação não repete.

import { test, describe, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';

import { instalarDomFalso } from './dom-falso.mjs';
import {
  api, chamar, ErroApi, RECUO_MS, aoReconectando, definirReconexao, reconectando, ehFalhaPassageira,
} from '../crates/servico/web/ativos/js/api.js';
import { Conversa } from '../crates/servico/web/ativos/js/conversa.js';

const RECUO_TESTE = [5, 10, 20];
const json = (status, corpo) => new Response(JSON.stringify(corpo), { status, headers: { 'content-type': 'application/json' } });
const htmlBorda = (status) => new Response('<html>Bad gateway</html>', { status, headers: { 'content-type': 'text/html' } });

let fetchOrig;
beforeEach(() => {
  fetchOrig = globalThis.fetch;
  definirReconexao({ recuoMs: RECUO_TESTE, jitter: 0 });
});
afterEach(() => {
  globalThis.fetch = fetchOrig;
  aoReconectando(null);
  definirReconexao();
});

/** fetch falso: cada chamada usa a próxima função da lista (a última se repete). */
function roteiro(respostas) {
  const pedidos = [];
  globalThis.fetch = async (url, o = {}) => {
    pedidos.push({ url: String(url), metodo: o.method || 'GET' });
    const r = respostas.length > 1 ? respostas.shift() : respostas[0];
    return r();
  };
  return pedidos;
}

describe('#5673 reconexão no chamar()', () => {
  test('recuo padrão: 1, 2, 4, 8, 16 e 30 s', () => {
    assert.deepEqual([...RECUO_MS], [1000, 2000, 4000, 8000, 16000, 30000]);
  });

  test('502 duas vezes e depois 200: avisa "reconectando" e volta sem clique', async () => {
    const estados = [];
    aoReconectando((sim) => estados.push(sim));
    const pedidos = roteiro([() => htmlBorda(502), () => htmlBorda(502), () => json(200, { ok: true, valor: 7 })]);
    const p = chamar('/api/v1/sessoes/s-1');
    await new Promise((r) => setTimeout(r, 1));
    assert.equal(reconectando(), true, 'esperando a volta do servidor');
    const { status, dados } = await p;
    assert.equal(status, 200);
    assert.equal(dados.valor, 7);
    assert.equal(pedidos.length, 3);
    assert.deepEqual(estados, [true, false], 'liga uma vez e desliga na volta');
    assert.equal(reconectando(), false);
  });

  test('falha de rede, 503 da borda e 504 também repetem', async () => {
    for (const falha of [() => { throw new TypeError('Failed to fetch'); }, () => htmlBorda(503), () => htmlBorda(504)]) {
      const pedidos = roteiro([falha, () => json(200, { ok: true })]);
      const { status } = await chamar('/api/v1/conta');
      assert.equal(status, 200);
      assert.equal(pedidos.length, 2);
    }
  });

  test('servico.iniciando (503 S-44 da subida) repete', async () => {
    const pedidos = roteiro([() => json(503, { ok: false, erro: { codigo: 'servico.iniciando', mensagem: 'Subindo.' } }), () => json(200, { ok: true })]);
    assert.equal((await chamar('/api/v1/fluxo')).status, 200);
    assert.equal(pedidos.length, 2);
  });

  test('404 continua erro, sem repetir nem avisar', async () => {
    const estados = [];
    aoReconectando((sim) => estados.push(sim));
    const pedidos = roteiro([() => json(404, { ok: false, erro: { codigo: 'recurso.sessao_nao_encontrada', mensagem: 'Sessão não encontrada.' } })]);
    const e = await chamar('/api/v1/sessoes/s-x').catch((x) => x);
    assert.ok(e instanceof ErroApi);
    assert.equal(e.status, 404);
    assert.equal(pedidos.length, 1);
    assert.deepEqual(estados, []);
  });

  test('503 com recusa do servidor (nó fora) continua erro', async () => {
    const pedidos = roteiro([() => json(503, { ok: false, erro: { codigo: 'no_desconectado', mensagem: 'Nó fora.', pode_repetir: true } })]);
    const e = await chamar('/api/v1/nos/n1/estado').catch((x) => x);
    assert.equal(e.status, 503);
    assert.equal(e.codigo, 'no_desconectado');
    assert.equal(ehFalhaPassageira(e), false);
    assert.equal(pedidos.length, 1);
  });

  test('mutação (POST) não repete sozinha', async () => {
    const pedidos = roteiro([() => htmlBorda(502), () => json(200, { ok: true })]);
    const e = await chamar('/api/v1/sessoes/s-1/mensagens', { metodo: 'POST', corpo: { texto: 'x' } }).catch((x) => x);
    assert.equal(e.status, 502);
    assert.equal(pedidos.length, 1);
  });

  test('o sinal corta a espera (AbortError) e o aviso some', async () => {
    const estados = [];
    aoReconectando((sim) => estados.push(sim));
    definirReconexao({ recuoMs: [10000], jitter: 0 });
    roteiro([() => htmlBorda(502)]);
    const ctl = new AbortController();
    const p = chamar('/api/v1/conta', { sinal: ctl.signal });
    await new Promise((r) => setTimeout(r, 5));
    ctl.abort();
    const e = await p.catch((x) => x);
    assert.equal(e.name, 'AbortError');
    assert.deepEqual(estados, [true, false]);
  });

  test('prazo total vencido: o erro aparece', async () => {
    definirReconexao({ recuoMs: [5], jitter: 0, prazoMs: 20 });
    roteiro([() => htmlBorda(502)]);
    const e = await chamar('/api/v1/conta').catch((x) => x);
    assert.equal(e.status, 502);
    assert.equal(e.codigo, 'http_502');
  });

  test('leituras ao mesmo tempo dividem o mesmo recuo (sem subir a cada falha)', async () => {
    definirReconexao({ recuoMs: [30, 60, 120], jitter: 0 });
    let n = 0;
    globalThis.fetch = async () => (++n <= 3 ? htmlBorda(502) : json(200, { ok: true }));
    const t0 = Date.now();
    await Promise.all([chamar('/a'), chamar('/b'), chamar('/c')]);
    // as três falham na 1ª rodada (um recuo de 30 ms), e voltam juntas na 2ª
    assert.ok(Date.now() - t0 < 120, `voltou em ${Date.now() - t0} ms`);
  });
});

describe('#5673 conversa aberta durante a subida', () => {
  const env = (id) => ({ evento_id: id, sessao: 's-r', nome: 'aviso', hora: '2026-12-14T14:04:00Z', dados: { tipo: 't', texto: `aviso ${id}` } });

  test('502, 502, 200: mostra o esqueleto, não o erro, e carrega sem clique', async () => {
    const des = instalarDomFalso();
    try {
      let retrato = 0;
      globalThis.fetch = async (url) => {
        const u = String(url);
        if (/\/eventos\?/.test(u)) return json(200, { ok: true, eventos: [env(1), env(2)], mais: false });
        retrato += 1;
        return retrato <= 2 ? htmlBorda(502) : json(200, { ok: true, sessao: { sessao: 's-r', estado: 'livre' } });
      };
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-r', raiz, {});
      c.iniciarFluxo = () => {};
      const p = c.abrir();
      await new Promise((r) => setTimeout(r, 1));
      assert.equal(reconectando(), true);
      assert.equal(c.lt.querySelector('div.bloco-erro'), null, 'sem erro fixo enquanto reconecta');
      await p;
      assert.equal(retrato, 3);
      assert.equal(c.lt.querySelector('div.bloco-erro'), null);
      assert.equal(c.itens.length, 2);
      assert.equal(reconectando(), false);
      c.fechar();
      raiz.remove();
    } finally {
      des();
    }
  });

  test('#5672: lista de eventos com 502 (1ª e 2ª página) e depois 200 fica completa, sem casca e sem clique', async () => {
    const des = instalarDomFalso();
    try {
      const falhas = { 0: 2, 2: 1 }; // desde_evento → quantos 502 antes do 200
      const pedidos = [];
      globalThis.fetch = async (url) => {
        const u = String(url);
        if (!/\/eventos\?/.test(u)) return json(200, { ok: true, sessao: { sessao: 's-r', estado: 'livre' } });
        const desde = Number(new URL(u, 'http://x').searchParams.get('desde_evento'));
        pedidos.push(desde);
        if (falhas[desde] > 0) {
          falhas[desde] -= 1;
          return htmlBorda(502);
        }
        return desde === 0
          ? json(200, { ok: true, eventos: [env(1), env(2)], mais: true })
          : json(200, { ok: true, eventos: [env(3)], mais: false });
      };
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-r', raiz, {});
      let fluxos = 0;
      c.iniciarFluxo = () => fluxos++;
      await c.abrir();
      assert.deepEqual(pedidos, [0, 0, 0, 2, 2], 'repete cada página até o 200, sem recomeçar do zero');
      assert.equal(c.lt.querySelector('div.bloco-erro'), null);
      assert.equal(c.itens.length, 3, 'lista completa');
      assert.equal(c.ultimoId, 3, 'o fluxo retoma do último evento');
      await new Promise((r) => setTimeout(r, 120));
      assert.equal(fluxos, 1, 'fluxo ao vivo abre depois da carga completa');
      c.fechar();
      raiz.remove();
    } finally {
      des();
    }
  });

  test('404: o erro aparece como hoje', async () => {
    const des = instalarDomFalso();
    try {
      globalThis.fetch = async () => json(404, { ok: false, erro: { codigo: 'recurso.sessao_nao_encontrada', mensagem: 'Sessão não encontrada.' } });
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-r', raiz, {});
      c.iniciarFluxo = () => assert.fail('sem fluxo após erro');
      await c.abrir();
      const erro = c.lt.querySelector('div.bloco-erro');
      assert.ok(erro);
      assert.match(erro.textContent, /HTTP 404/);
      c.fechar();
      raiz.remove();
    } finally {
      des();
    }
  });
});

describe('#5673 faixa global', () => {
  test('aparece com "Reconectando…" e some na volta', async () => {
    const des = instalarDomFalso();
    try {
      const fg = document.createElement('div');
      fg.id = 'faixa-global';
      fg.hidden = true;
      document.body.append(fg);
      // main.js liga o aoReconectando ao ser importado (primeira importação deste arquivo de teste)
      await import(new URL('../crates/servico/web/ativos/js/main.js', import.meta.url));
      let n = 0;
      globalThis.fetch = async () => (++n <= 2 ? htmlBorda(502) : json(200, { ok: true }));
      const vistas = [];
      const p = api.nos();
      await new Promise((r) => setTimeout(r, 1));
      vistas.push([fg.hidden, fg.textContent]);
      await p;
      vistas.push([fg.hidden, fg.textContent]);
      assert.deepEqual(vistas[0], [false, 'Reconectando…']);
      assert.equal(vistas[1][0], true);
    } finally {
      des();
    }
  });
});
