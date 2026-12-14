// : o passo 3 do e2e-n1 conta os eventos de pedaço que a tela recebe, não amostras por tempo.
// Aqui roda a mesma instrumentação (instrumentarFluxo) sobre um fetch falso de SSE, em Node, e o
// julgamento (avaliarPedacos). O passo inteiro só roda contra a pilha real (scripts/pilha-local.sh).
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { instrumentarFluxo, avaliarPedacos } from './e2e-n1.mjs';

const ev = (id, dados, nome = 'mensagem.pedaco') => `id: g1:${id}\nevent: ${nome}\ndata: ${JSON.stringify({ evento_id: id, nome, sessao: 's1', dados })}\n\n`;

/** fetch falso: o fluxo da sessão devolve `partes` em pedaços de bytes, com pausa entre eles. */
function mundo(partes) {
  const pedidos = [];
  const g = {
    async fetch(url) {
      pedidos.push(String(url));
      if (!/\/fluxo$/.test(String(url))) return new Response('{}', { status: 200 });
      const bytes = new TextEncoder().encode(partes.join(''));
      let i = 0;
      const body = new ReadableStream({
        async pull(c) {
          if (i >= bytes.length) { c.close(); return; }
          const n = 7 + (i % 11); // corta no meio de linha e de evento
          c.enqueue(bytes.slice(i, i + n));
          i += n;
          await new Promise((r) => setImmediate(r));
        },
      });
      return new Response(body, { status: 200, headers: { 'content-type': 'text/event-stream' } });
    },
  };
  return { g, pedidos };
}

async function lerTudo(resp) {
  const leitor = resp.body.getReader();
  const dec = new TextDecoder();
  let t = '';
  for (;;) { const { done, value } = await leitor.read(); if (done) break; t += dec.decode(value, { stream: true }); }
  return t;
}

const esperarFim = async (reg, n) => { for (let k = 0; k < 200 && reg.eventos.length < n; k++) await new Promise((r) => setImmediate(r)); };

describe('#4669 e2e-n1 passo 3: pedaços contados por evento', () => {
  test('a tela recebe o fluxo intacto e a cópia registra só os pedaços de prosa, em ordem, sem repetir na retomada', async () => {
    const partes = [
      ev(10, { de: 'pedido', texto: 'Conte em pedaços, por favor.' }),
      ev(11, { de: 'raciocinio', texto: 'pensando' }),
      ev(12, { texto: '#0001 ' }), ev(13, { texto: '#0002 ' }), ev(14, { texto: '#0003 ' }),
      ev(14, { texto: '#0003 ' }), // retomada repetida: não conta duas vezes
      ev(15, { estado: 'x' }, 'sessao.estado'),
      ev(16, { texto: 'Fim da resposta em pedaços.' }),
    ];
    const { g } = mundo(partes);
    assert.equal(instrumentarFluxo(g), 0);
    assert.equal(instrumentarFluxo(g), 0, 'instalar de novo não embrulha duas vezes');
    const outra = await g.fetch('/api/v1/sessoes', {});
    assert.equal(await outra.text(), '{}', 'outros pedidos passam direto');
    const resp = await g.fetch('/api/v1/sessoes/s1/fluxo', { headers: { Accept: 'text/event-stream' } });
    assert.equal(resp.status, 200);
    assert.equal(await lerTudo(resp), partes.join(''), 'a tela lê exatamente o mesmo corpo');
    const reg = g.__e2ePedacos;
    await esperarFim(reg, 4);
    assert.equal(reg.conexoes, 1);
    assert.deepEqual(reg.eventos.map((e) => e.id), [12, 13, 14, 16]);
    const r = avaliarPedacos(reg, '#0001 #0002 #0003 Fim da resposta em pedaços.');
    assert.equal(r.pedacos, 4);
    assert.equal(r.emOrdem, true);
    assert.equal(r.ultimo, true);
  });

  test('CRLF e um evento por pedaço de bytes também contam', async () => {
    const partes = [ev(1, { texto: '#0001 ' }), ev(2, { texto: '#0002 ' }), ev(3, { texto: 'Fim da resposta em pedaços.' })].map((x) => x.replace(/\n/g, '\r\n'));
    const { g } = mundo(partes);
    instrumentarFluxo(g);
    await lerTudo(await g.fetch('/api/v1/sessoes/s9/fluxo'));
    await esperarFim(g.__e2ePedacos, 3);
    assert.equal(g.__e2ePedacos.eventos.length, 3);
  });

  test('julgamento: poucos pedaços, fora de ordem, tela sem o texto ou sem o fim reprovam', () => {
    const reg = (xs) => ({ eventos: xs.map(([id, texto]) => ({ id, texto })) });
    const ok = reg([[1, '#0001 '], [2, '#0002 '], [3, 'Fim da resposta em pedaços.']]);
    const final = '#0001 #0002\nFim da resposta em pedaços.';
    assert.deepEqual([avaliarPedacos(ok, final).pedacos, avaliarPedacos(ok, final).emOrdem, avaliarPedacos(ok, final).ultimo], [3, true, true]);
    assert.equal(avaliarPedacos(reg([[1, 'Fim da resposta em pedaços.']]), 'Fim da resposta em pedaços.').pedacos, 1);
    assert.equal(avaliarPedacos(reg([[2, '#0001 '], [1, '#0002 '], [3, 'Fim da resposta em pedaços.']]), final).emOrdem, false, 'evento_id fora de ordem');
    assert.equal(avaliarPedacos(reg([[1, '#0002 '], [2, '#0001 '], [3, 'Fim da resposta em pedaços.']]), '#0002 #0001 Fim da resposta em pedaços.').emOrdem, false, 'filler fora de ordem');
    assert.equal(avaliarPedacos(ok, '#0001 Fim da resposta em pedaços.').emOrdem, false, 'a tela perdeu um pedaço');
    assert.equal(avaliarPedacos(reg([[1, '#0001 '], [2, 'Fim da resposta em pedaços.'], [3, '#0002 ']]), final).ultimo, false, 'o fim não foi o último');
    assert.equal(avaliarPedacos({}, '').pedacos, 0);
  });
});
