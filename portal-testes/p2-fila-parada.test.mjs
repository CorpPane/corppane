// P-2 na tela: a frase da fila parada depende do motivo (`fila.parada_por`).
// Rodar: node --test portal-testes/p2-fila-parada.test.mjs.
// Só a parada por queda diz que a próxima mensagem retoma a fila. A parada pela pessoa, a de
// sessão gravada antes do motivo (sem `parada_por`) e a de motivo que a tela não conhece seguem
// com a frase de sempre: nada sai sem revisão.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { instalarDomFalso } from './dom-falso.mjs';
import { Conversa, assinaturaFila } from '../crates/servico/web/ativos/js/conversa.js';
import { estado } from '../crates/servico/web/ativos/js/estado.js';

const QUEDA = 'O agente caiu. A próxima mensagem retoma a fila.';
const PARAR = 'Pausada depois de Parar: nada sai sem tua revisão.';

test('fila parada: a frase muda só na parada por queda', () => {
  const des = instalarDomFalso();
  const eu0 = estado.eu;
  try {
    estado.eu = { pessoa: 'ana', tipo_ator: 'pessoa' };
    const raiz = document.createElement('div');
    document.body.append(raiz);
    const c = new Conversa('s-p2-fila', raiz, {});
    c.info.dono = 'ana';
    let id = 0;
    const itens = [{ item: 'f1', posicao: 1, texto: 'pedido guardado', meu: true }];
    const mudou = (extra) => {
      c.aplicar({ evento_id: ++id, sessao: 's-p2-fila', nome: 'fila.mudou', dados: { parada: true, itens, ...extra } }, true);
      c.descarregar();
      return c.elFila.querySelector('span.apoio')?.textContent;
    };
    assert.equal(mudou({ parada_por: 'queda' }), QUEDA, 'queda');
    assert.equal(c.elFila.querySelector('span.rot').textContent, 'Fila parada · 1');
    // Mesmos itens e mesma `parada`: só o motivo mudou, e a frase tem de acompanhar.
    assert.equal(mudou({ parada_por: 'pessoa' }), PARAR, 'a pessoa parou');
    assert.equal(mudou({ parada_por: 'queda' }), QUEDA, 'de volta à queda');
    assert.equal(mudou({}), PARAR, 'sem motivo: sessão gravada antes do campo');
    assert.equal(mudou({ parada_por: 'queda', motivo_espera: 'parada' }), QUEDA, 'queda com motivo_espera');
    assert.equal(mudou({ parada_por: 'laco' }), PARAR, 'freio contra laço');
    assert.equal(mudou({ parada_por: 'motivo_que_a_tela_nao_conhece' }), PARAR, 'motivo desconhecido');
    // Fila solta: a faixa segue com o item e sem frase de parada.
    c.aplicar({ evento_id: ++id, sessao: 's-p2-fila', nome: 'fila.mudou', dados: { parada: false, itens } }, true);
    c.descarregar();
    assert.equal(c.elFila.querySelector('span.apoio'), null);
    assert.equal(c.elFila.querySelector('span.rot').textContent, 'Na fila · 1');

    // O retrato da sessão (a cópia do servidor) traz a fila inteira, com o motivo.
    c.fila = { parada: true, parada_por: 'queda', itens };
    c.renderFila(true);
    assert.equal(c.elFila.querySelector('span.apoio').textContent, QUEDA, 'pelo retrato');

    // A assinatura que evita redesenho muda com o motivo e segue cega ao `motivo_espera`.
    const [i1] = itens;
    assert.notEqual(assinaturaFila({ parada: true, parada_por: 'queda' }, [i1]), assinaturaFila({ parada: true, parada_por: 'pessoa' }, [i1]));
    assert.notEqual(assinaturaFila({ parada: true, parada_por: 'queda' }, [i1]), assinaturaFila({ parada: true }, [i1]));
    assert.equal(assinaturaFila({ parada: true }, [i1]), assinaturaFila({ parada: true, motivo_espera: 'parada' }, [{ ...i1 }]));
    c.fechar();
    raiz.remove();
  } finally {
    estado.eu = eu0;
    des();
  }
});
