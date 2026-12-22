// Fatia R · coordenação no Por ti (lazy/n3a-coordenacao.js): texto da faixa em cada combinação,
// botão só em precisa_acao, corpo do POST /api/orq/itens/{id}/retomar, erro em linguagem de
// produto e o botão desabilitado enquanto envia. DOM falso (sem innerHTML nem style) e fetch simulado.
// Rodar: node scripts/a fila de testes.mjs --prioridade rapido -- node --test portal-testes/n3a-coordenacao.test.mjs

import { test, describe, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { instalarDomFalso } from './dom-falso.mjs';

const RAIZ = new URL('../crates/servico/web/ativos/', import.meta.url);
const js = (rel) => new URL(`js/${rel}`, RAIZ);
const assentar = async (n = 8) => { for (let i = 0; i < n; i++) await new Promise((r) => setTimeout(r, 0)); };

let E;
let C;
let desinstalar;
let fetchOrig;
before(async () => {
  desinstalar = instalarDomFalso();
  fetchOrig = globalThis.fetch;
  E = await import(js('estado.js'));
  C = await import(js('lazy/n3a-coordenacao.js'));
});
after(() => { globalThis.fetch = fetchOrig; desinstalar(); });

function logar(somenteLeitura = false) {
  E.limparEstado();
  E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo', capacidades: {} };
  E.estado.areaAtiva = 'trabalho';
  E.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: somenteLeitura, arquivada: false }];
  C.limparEnvios();
}

const coord = (c) => ({ maeComErro: true, delegadosAtivos: 0, retornosPendentes: 0, motivoMae: null, recuperadaDeId: null, recuperacaoEstado: 'tentando', ...c });
const item = (c, extra = {}) => ({ id: 7, texto: 'Migrar a tela', conversa_id: 41, conversa_titulo: 'Coordenação', fluxo: { fase: 'trabalhando', coordenacao: c }, ...extra });
const textoDe = (el) => (el ? el.textContent : '');

describe('fluxo.coordenacao · texto da faixa', () => {
  const casos = [
    [{ delegadosAtivos: 1 }, 'Coordenadora com erro · 1 colega segue trabalhando'],
    [{ delegadosAtivos: 3 }, 'Coordenadora com erro · 3 colegas seguem trabalhando'],
    [{ delegadosAtivos: 2, retornosPendentes: 4 }, 'Coordenadora com erro · 2 colegas seguem trabalhando'],
    [{ retornosPendentes: 1 }, 'Coordenadora com erro · 1 retorno guardado'],
    [{ retornosPendentes: 5 }, 'Coordenadora com erro · 5 retornos guardados'],
    [{}, 'Coordenadora com erro'],
    [{ maeComErro: false, recuperacaoEstado: 'ok' }, ''],
    [{ maeComErro: false, retornosPendentes: 2, recuperacaoEstado: 'precisa_acao' }, '2 retornos guardados · precisa de ti'],
    [{ maeComErro: false, recuperacaoEstado: 'precisa_acao' }, 'A coordenação precisa de ti'],
  ];
  for (const [c, esperado] of casos) {
    test(`${JSON.stringify(c)} → "${esperado}"`, () => {
      assert.equal(C.tituloFaixa(C.coordenacaoDe(item(coord(c)))), esperado);
    });
  }

  test('colegas e retornos juntos: retornos vão para a linha de apoio', () => {
    const d = C.detalhesFaixa(C.coordenacaoDe(item(coord({ delegadosAtivos: 2, retornosPendentes: 1 }))));
    assert.equal(d[0], '1 retorno guardado para juntar.');
  });

  test('tentando e precisa_acao ganham a linha certa', () => {
    assert.deepEqual(C.detalhesFaixa(C.coordenacaoDe(item(coord({ delegadosAtivos: 1 })))), ['Passando para uma conversa nova…']);
    assert.match(C.detalhesFaixa(C.coordenacaoDe(item(coord({ delegadosAtivos: 1, recuperacaoEstado: 'precisa_acao' }))))[0], /colegas seguem normalmente/);
    assert.match(C.detalhesFaixa(C.coordenacaoDe(item(coord({ retornosPendentes: 2, recuperacaoEstado: 'precisa_acao' }))))[0], /juntar os retornos guardados/);
    assert.match(C.detalhesFaixa(C.coordenacaoDe(item(coord({ recuperacaoEstado: 'precisa_acao' }))))[0], /seguir com este pedido/);
  });

  test('nota da passagem de bastão só com recuperadaDeId', () => {
    assert.equal(C.notaRecuperada(C.coordenacaoDe(item(coord({ recuperadaDeId: 12 })))), 'Continuou da conversa #12 · delegados preservados');
    assert.equal(C.notaRecuperada(C.coordenacaoDe(item(coord({})))), '');
    assert.equal(C.notaRecuperada(C.coordenacaoDe(item(coord({ recuperadaDeId: 0 })))), '');
  });

  test('null, objeto estranho e estado fora do contrato', () => {
    assert.equal(C.coordenacaoDe(item(null)), null);
    assert.equal(C.coordenacaoDe({ id: 1 }), null);
    assert.equal(C.coordenacaoDe(item(coord({ recuperacaoEstado: 'xyz' }))).recuperacaoEstado, '');
    assert.equal(C.coordenacaoDe(item(coord({ delegadosAtivos: -3 }))).delegadosAtivos, 0);
    // mãe sem erro, sem nota e sem ação: nada a mostrar
    assert.equal(C.temFaixa(C.coordenacaoDe(item(coord({ maeComErro: false, delegadosAtivos: 2, recuperacaoEstado: 'ok' })))), false);
    assert.deepEqual(C.itensComCoordenacao({ itens: [item(null, { id: 1 }), item(coord({}), { id: 2 }), item(coord({ maeComErro: false, recuperacaoEstado: 'ok', recuperadaDeId: 9 }), { id: 3 })] }).map((i) => i.id), [2, 3]);
  });
});

describe('fluxo.coordenacao · faixa no DOM', () => {
  beforeEach(() => logar());

  test('botão só em precisa_acao', () => {
    for (const est of ['ok', 'tentando', 'precisa_acao', '']) {
      const f = C.faixaCoordenacao(item(coord({ delegadosAtivos: 1, recuperacaoEstado: est })), () => {});
      assert.equal(!!f.querySelector('[data-acao="coord-nova-conversa"]'), est === 'precisa_acao', est);
    }
    assert.equal(C.contarPrecisaAcao({ itens: [item(coord({ recuperacaoEstado: 'precisa_acao' })), item(coord({}), { id: 8 })] }), 1);
  });

  test('somente leitura não vê o botão', () => {
    logar(true);
    const f = C.faixaCoordenacao(item(coord({ recuperacaoEstado: 'precisa_acao' })), () => {});
    assert.equal(f.querySelector('[data-acao="coord-nova-conversa"]'), null);
  });

  test('mostra motivoMae, motivoAcao e a nota', () => {
    const f = C.faixaCoordenacao(item(coord({ delegadosAtivos: 2, motivoMae: 'limite da conta', motivoAcao: 'escolha o servidor', recuperadaDeId: 33, recuperacaoEstado: 'precisa_acao' })), () => {});
    const t = textoDe(f);
    assert.match(t, /Coordenadora com erro · 2 colegas seguem trabalhando/);
    assert.match(t, /Na coordenadora: limite da conta/);
    assert.match(t, /O que falta: escolha o servidor/);
    assert.match(t, /Continuou da conversa #33 · delegados preservados/);
    assert.equal(f.getAttribute('data-tom'), 'acao');
  });

  test('só a nota quando a mãe já foi trocada', () => {
    const f = C.faixaCoordenacao(item(coord({ maeComErro: false, recuperadaDeId: 5, recuperacaoEstado: 'ok' })), () => {});
    assert.equal(f.querySelector('.n3a-coord-tit'), null);
    assert.equal(textoDe(f.querySelector('.n3a-coord-nota')), 'Continuou da conversa #5 · delegados preservados');
  });

  test('cartão do Por ti traz o pedido, a conversa e botão Abrir chat quando a sessão existe', () => {
    const abertas = [];
    const des = E.ouvir('abrir-sessao', (p) => abertas.push(p));
    try {
      E.estado.sessoes.set('sess-coord-41', { sessao: 'sess-coord-41', orq: { conversa_id: 41 } });
      const li = C.cartaoCoordenacao(item(coord({ delegadosAtivos: 1 })), () => {});
      assert.match(textoDe(li), /Pedido #7/);
      assert.match(textoDe(li), /Conversa #41 · Coordenação/);
      assert.match(textoDe(li), /Migrar a tela/);
      const bt = li.querySelector('.n3a-coord-topo')?.querySelector('button[data-abrir-sessao="sess-coord-41"]');
      assert.ok(bt, 'botão Abrir chat no cabeçalho do cartão de coordenação');
      bt.dispatch('click');
      assert.equal(abertas.length, 1);
      assert.equal(abertas[0].sessao, 'sess-coord-41');
    } finally {
      des();
    }
  });
});

describe('fluxo.coordenacao · POST retomar', () => {
  beforeEach(() => logar());

  test('corpo { novaConversa: true }, X-Nucleo-Acao, chave e botão desabilitado enquanto envia', async () => {
    const pedidos = [];
    let soltar;
    globalThis.fetch = async (url, opc = {}) => {
      const u = new URL(String(url), 'http://x');
      pedidos.push({ metodo: opc.method, caminho: u.pathname, corpo: opc.body ? JSON.parse(opc.body) : null, cab: opc.headers || {} });
      if (u.pathname === '/api/orq/estado') return new Response(JSON.stringify({ itens: [] }), { status: 200, headers: { 'content-type': 'application/json' } });
      await new Promise((r) => { soltar = r; });
      return new Response(JSON.stringify({ ok: true, modo: 'nova_conversa', novaConversa: true, conversaId: 99, recuperadaDeId: 41 }), { status: 200, headers: { 'content-type': 'application/json' } });
    };
    const it = item(coord({ delegadosAtivos: 1, recuperacaoEstado: 'precisa_acao' }));
    const raiz = document.createElement('div');
    document.body.append(raiz);
    const desenhar = () => raiz.replaceChildren(C.faixaCoordenacao(it, desenhar));
    desenhar();
    raiz.querySelector('[data-acao="coord-nova-conversa"]').dispatch('click');
    await assentar();
    const bt = raiz.querySelector('[data-acao="coord-nova-conversa"]');
    assert.equal(bt.disabled, true);
    assert.equal(bt.getAttribute('aria-busy'), 'true');
    assert.equal(textoDe(bt), 'Abrindo conversa nova…');
    // clique repetido enquanto envia não manda outro pedido
    await C.continuarEmNovaConversa(7, desenhar);
    const posts = pedidos.filter((p) => p.metodo === 'POST');
    assert.equal(posts.length, 1);
    assert.equal(posts[0].caminho, '/api/orq/itens/7/retomar');
    assert.deepEqual(posts[0].corpo, { novaConversa: true });
    assert.deepEqual(C.corpoRetomar(), { novaConversa: true });
    assert.equal(posts[0].cab['X-Nucleo-Acao'], '1');
    assert.ok(posts[0].cab['Idempotency-Key']);
    soltar();
    await assentar(20);
    assert.equal(C.estadoEnvio(7).enviando, false);
    assert.ok(pedidos.some((p) => p.caminho === '/api/orq/estado'), 'recarrega o estado depois');
    raiz.remove();
  });

  const erros = [
    [409, 'recurso.conflito', 'Já existe uma retomada em andamento nesta conversa.', /retomada em andamento/],
    [503, 'servidor.indisponivel', 'Serviço temporariamente indisponível.', /não está disponível neste servidor/],
    [500, 'servidor.interno', 'Falha interna do servidor.', /Tente de novo em instantes/],
    [404, 'recurso.nao_encontrado', 'Item não encontrado.', /não está mais aqui/],
    [403, 'acesso.proibido', 'x', /Só quem opera esta área/],
  ];
  for (const [status, codigo, mensagem, re] of erros) {
    test(`erro ${status} vira linguagem de produto e o botão volta`, async () => {
      globalThis.fetch = async () => new Response(JSON.stringify({ ok: false, erro: { codigo, mensagem } }), { status, headers: { 'content-type': 'application/json' } });
      const it = item(coord({ recuperacaoEstado: 'precisa_acao' }));
      const raiz = document.createElement('div');
      const desenhar = () => raiz.replaceChildren(C.faixaCoordenacao(it, desenhar));
      desenhar();
      const r = await C.continuarEmNovaConversa(7, desenhar);
      assert.equal(r, null);
      const alerta = raiz.querySelector('[role="alert"]');
      assert.match(textoDe(alerta), re);
      assert.doesNotMatch(textoDe(alerta), /servidor\.|recurso\.|HTTP/);
      const bt = raiz.querySelector('[data-acao="coord-nova-conversa"]');
      assert.equal(bt.disabled, undefined);
      assert.equal(textoDe(bt), 'Continuar em nova conversa');
    });
  }
});

describe('fluxo.coordenacao · limites da tela', () => {
  const fonte = readFileSync(js('lazy/n3a-coordenacao.js'), 'utf8');
  const css = readFileSync(new URL('css/lazy/n3a.css', RAIZ), 'utf8');
  test('sem innerHTML nem style no módulo', () => {
    assert.doesNotMatch(fonte, /innerHTML|outerHTML|insertAdjacentHTML|\.style\b|style=/);
  });
  test('só o Por ti lazy importa o módulo (pacote inicial não muda)', () => {
    for (const f of ['main.js', 'vistas.js', 'estado.js', 'api.js']) {
      assert.doesNotMatch(readFileSync(js(f), 'utf8'), /n3a-coordenacao/, f);
    }
    assert.match(readFileSync(js('lazy/n3a-porti.js'), 'utf8'), /from '\.\/n3a-coordenacao\.js'/);
  });
  test('CSS da faixa só com tokens e fonte >= 13 px', () => {
    const bloco = css.slice(css.indexOf('Por ti · coordenação'), css.indexOf('página offline'));
    assert.ok(bloco.length > 100);
    assert.doesNotMatch(bloco, /#[0-9a-f]{3,8}\b|rgb\(|hsl\(/i);
    for (const m of bloco.matchAll(/font-size:\s*(\d+)px/g)) assert.ok(Number(m[1]) >= 13, m[0]);
  });
});
