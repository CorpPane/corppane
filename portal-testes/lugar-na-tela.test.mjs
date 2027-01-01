// Caixa e Por ti não voltam ao topo sozinhos (Leo, #105383): lazy/lugar-na-tela.js.
// - trocarFilhos, listaNoLugar e desenharNoLugar: o cartão que fica não sai da página (e o foco nele fica);
// - abas (o ligarCasca liga): remontar o palco devolve a rolagem de cada aba e o foco; título igual não remonta;
// - Por ti: a lista e o corpo trocam no lugar a cada desenho.
// O caminho inteiro no navegador, com a rolagem medida: rolagem-caixa-porti-playwright.mjs.
// Execução: node --test portal-testes/lugar-na-tela.test.mjs

import test from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';

import { WEB } from './medir.mjs';
import { instalarDomFalso } from './dom-falso.mjs';

const JS = join(WEB, 'ativos', 'js');
const MOD = join(JS, 'lazy', 'lugar-na-tela.js');

/**
 * O DOM falso não tem insertBefore (e vários módulos escolhem caminho por ele): só o nó do teste ganha um,
 * que anota o que entrou ou andou.
 */
function comInsertBefore(el, movidos = []) {
  el.insertBefore = (n, ref) => {
    movidos.push(n);
    n._soltar();
    n.parentNode = el;
    const i = ref ? el.childNodes.indexOf(ref) : -1;
    if (i < 0) el.childNodes.push(n);
    else el.childNodes.splice(i, 0, n);
    return n;
  };
  return el;
}

/** Conta as vezes que o nó saiu da página (remover, mover ou esvaziar o pai passa por _soltar). */
function contarSaidas(...nos) {
  const c = { n: 0 };
  for (const el of nos) {
    const soltar = el._soltar.bind(el);
    el._soltar = () => {
      if (el.parentNode) c.n++;
      soltar();
    };
  }
  return c;
}

function item(k) {
  const li = document.createElement('li');
  li.setAttribute('data-k', k);
  const campo = document.createElement('input');
  li.append(campo);
  li.campo = campo;
  return li;
}
const chaves = (pai) => pai.childNodes.map((x) => (x.getAttribute ? x.getAttribute('data-k') : x.textContent));

test('#105383: trocarFilhos troca no lugar: o novo entra, o que sai sai, o que fica não se mexe', async () => {
  const des = instalarDomFalso();
  try {
    const { trocarFilhos } = await import(MOD);
    const movidos = [];
    const ul = comInsertBefore(document.createElement('ul'), movidos);
    document.body.append(ul);
    const [a, b, c, d, e] = ['a', 'b', 'c', 'd', 'e'].map(item);
    ul.append(a, b, c, d);
    c.campo.focus();
    const saidas = contarSaidas(a, c);
    trocarFilhos(ul, [a, e, c]);
    assert.deepEqual(chaves(ul), ['a', 'e', 'c']);
    assert.deepEqual(movidos, [e], 'só o novo entrou');
    assert.equal(saidas.n, 0, 'a e c não saíram da página');
    assert.equal(document.activeElement, c.campo, 'o foco no cartão que fica, fica');
    assert.equal(b.parentNode, null);
    assert.equal(d.parentNode, null);
    // ordem nova: anda só o que precisa
    movidos.length = 0;
    trocarFilhos(ul, [c, a, e]);
    assert.deepEqual(chaves(ul), ['c', 'a', 'e']);
    assert.deepEqual(movidos, [c]);
    trocarFilhos(ul, []);
    assert.equal(ul.childNodes.length, 0);
  } finally {
    des();
  }
});

test('#105383: listaNoLugar só vale com insertBefore; vazio, texto e fragmento seguem o replaceChildren de sempre', async () => {
  const des = instalarDomFalso();
  try {
    const { listaNoLugar } = await import(MOD);
    const sem = document.createElement('ul');
    const rcSem = sem.replaceChildren;
    assert.equal(listaNoLugar(sem), sem);
    assert.equal(sem.replaceChildren, rcSem, 'sem insertBefore (DOM de teste) nada muda');
    assert.equal(Object.prototype.hasOwnProperty.call(sem, 'replaceChildren'), false);

    const movidos = [];
    const ul = listaNoLugar(comInsertBefore(document.createElement('ul'), movidos));
    const rc = ul.replaceChildren;
    listaNoLugar(ul);
    assert.equal(ul.replaceChildren, rc, 'não envolve duas vezes');
    document.body.append(ul);
    const [a, b, c] = ['a', 'b', 'c'].map(item);
    ul.replaceChildren(a, b);
    b.campo.focus();
    const saidas = contarSaidas(b);
    movidos.length = 0;
    ul.replaceChildren(b, c);
    assert.deepEqual(chaves(ul), ['b', 'c']);
    assert.deepEqual(movidos, [c]);
    assert.equal(saidas.n, 0);
    assert.equal(document.activeElement, b.campo);

    ul.replaceChildren('só texto');
    assert.deepEqual(chaves(ul), ['só texto']);
    const fr = document.createDocumentFragment();
    fr.append(a, c);
    ul.replaceChildren(fr);
    assert.deepEqual(chaves(ul), ['a', 'c']);
    ul.replaceChildren();
    assert.equal(ul.childNodes.length, 0);
  } finally {
    des();
  }
});

test('#105383: desenharNoLugar: o desenho que esvazia e refaz o contêiner troca no lugar no fim', async () => {
  const des = instalarDomFalso();
  try {
    const { desenharNoLugar } = await import(MOD);
    const { limpar } = await import(join(JS, 'dom.js'));
    const movidos = [];
    const corpo = comInsertBefore(document.createElement('div'), movidos);
    const lista = document.createElement('ul');
    lista.setAttribute('data-k', 'lista');
    const secao = document.createElement('section');
    secao.setAttribute('data-k', 'secao');
    const li = item('x');
    lista.append(li);
    corpo.append(lista, secao);
    document.body.append(corpo);
    li.campo.focus();
    const saidas = contarSaidas(lista);
    let durante = null;
    const r = desenharNoLugar(corpo, () => {
      limpar(corpo, lista, 'fim');
      durante = chaves(corpo);
      return 7;
    });
    assert.equal(r, 7);
    assert.deepEqual(durante, ['lista', 'secao'], 'durante o desenho o contêiner ainda mostra o de antes');
    assert.deepEqual(chaves(corpo), ['lista', 'fim']);
    assert.equal(saidas.n, 0, 'a lista não saiu da página');
    assert.equal(movidos.length, 1, 'só o texto novo entrou');
    assert.equal(document.activeElement, li.campo);
    for (const k of ['replaceChildren', 'append']) assert.equal(Object.prototype.hasOwnProperty.call(corpo, k), false, `${k} de volta ao original`);

    // texto direto no append: faz o de sempre
    desenharNoLugar(corpo, () => corpo.append('mais'));
    assert.deepEqual(chaves(corpo), ['lista', 'fim', 'mais']);
    // erro no meio: os métodos voltam
    assert.throws(() => desenharNoLugar(corpo, () => { throw new Error('quebrou'); }), /quebrou/);
    assert.equal(Object.prototype.hasOwnProperty.call(corpo, 'append'), false);
    // sem insertBefore: só roda
    const sem = document.createElement('div');
    assert.equal(desenharNoLugar(sem, () => 3), 3);
  } finally {
    des();
  }
});

/** Palco com a Caixa (vista com um campo) e uma conversa, com o lugar na tela ligado. */
async function montar({ largo = true } = {}) {
  const palco = document.createElement('div');
  palco.id = 'palco-abas';
  const deposito = document.createElement('div');
  deposito.id = 'vistas-deposito';
  const vista = document.createElement('section');
  vista.id = 'vista-caixa';
  vista.className = 'vista';
  const campo = document.createElement('input');
  vista.append(campo);
  deposito.append(vista);
  document.body.append(palco, deposito);
  const { GerenciadorAbas } = await import(join(JS, 'abas.js'));
  const E = await import(join(JS, 'estado.js'));
  const L = await import(MOD);
  L.ligarLugarNaTela();
  assert.equal(GerenciadorAbas.prototype.__lugarNaTela, true);
  // como o main.js, que acha a vista no palco ou no depósito (o DOM falso não move as vistas para o depósito)
  const g = new GerenciadorAbas({ ehDesktopLargo: () => largo, obterElementoVista: (v) => (v === 'caixa' ? vista : null) });
  const caixa = g.abrir({ tipo: 'orq', vista: 'caixa', chave: 'orq:caixa', titulo: 'Caixa' }, { persistir: false });
  const conversa = g.abrir({ tipo: 'conversa', sessao: 's-105383', chave: 'conversa:s-105383', titulo: 'Conversa' }, { persistir: false });
  return { g, E, L, caixa, conversa, campo };
}

const moldura = (g) => g.raiz.querySelector('.aba-palco-corpo');
/** A conversa fica lida ou não lida (o contrário de agora): `sessao-prefs`, que remonta o palco. */
const alternarLida = (E) => E.marcarSessaoLida('s-105383', !E.estado.conversasNaoLidas.has('s-105383'));

test('#105383: conversa lida ou não lida remonta o palco e a Caixa fica onde estava, com o foco e a seleção do campo', async () => {
  const des = instalarDomFalso();
  try {
    const { g, E, caixa, campo } = await montar();
    g.ativar(caixa.id, null, false);
    const antes = moldura(g);
    assert.ok(antes.contains(campo), 'a Caixa está na moldura');
    antes.scrollTop = 480;
    campo.focus();
    campo.selectionStart = 2;
    campo.selectionEnd = 5;
    let sel = null;
    campo.setSelectionRange = (a, b) => { sel = [a, b]; };
    alternarLida(E); // sessao-prefs: o palco remonta
    const depois = moldura(g);
    assert.notEqual(depois, antes, 'remontou: a moldura é nova');
    assert.equal(depois.scrollTop, 480, 'a Caixa volta onde estava');
    assert.equal(document.activeElement, campo, 'o campo segue com o foco');
    assert.deepEqual(sel, [2, 5]);
  } finally {
    des();
  }
});

test('#105383: cada aba guarda a sua rolagem, como num navegador; fechar a aba ou trocar de área esquece', async () => {
  const des = instalarDomFalso();
  try {
    const { g, L, caixa, conversa } = await montar();
    g.ativar(caixa.id, null, false);
    moldura(g).scrollTop = 480;
    g.ativar(conversa.id, null, false);
    assert.ok(!moldura(g).scrollTop, 'aba nunca vista abre no topo');
    moldura(g).scrollTop = 120;
    g.ativar(caixa.id, null, false);
    assert.equal(moldura(g).scrollTop, 480);
    g.ativar(conversa.id, null, false);
    assert.equal(moldura(g).scrollTop, 120);
    await g.fechar(conversa.id, { forcar: true });
    assert.equal(L.telaDe(g).rolagens.has(conversa.id), false);
    assert.equal(L.telaDe(g).rolagens.has(caixa.id), true);
    g.limparTudoParaTroca();
    assert.equal(L.telaDe(g).rolagens.size, 0);
  } finally {
    des();
  }
});

test('#105383: abaixo de 1024 px quem rola é a página: remontar devolve a rolagem dela', async () => {
  const des = instalarDomFalso();
  try {
    const { g, E, caixa } = await montar({ largo: false });
    g.ativar(caixa.id, null, false);
    const pg = document.documentElement;
    pg.scrollTop = 900;
    // o navegador corta a rolagem da página enquanto a vista está fora dela
    let remontou = 0;
    const montarPainel = g.montarPainel.bind(g);
    g.montarPainel = (p) => {
      remontou++;
      pg.scrollTop = 0;
      return montarPainel(p);
    };
    alternarLida(E);
    assert.equal(remontou, 1);
    assert.equal(pg.scrollTop, 900);
  } finally {
    des();
  }
});

test('#105383: título repetido igual não remonta; título novo remonta', async () => {
  const des = instalarDomFalso();
  try {
    const { g, conversa } = await montar();
    let remontou = 0;
    const render = g.render.bind(g);
    g.render = () => {
      remontou++;
      render();
    };
    g.definirTituloAba(conversa.id, 'Conversa');
    assert.equal(remontou, 0);
    g.definirTituloAba(conversa.id, 'Conversa renomeada');
    assert.equal(remontou, 1);
    assert.equal(conversa.titulo, 'Conversa renomeada');
  } finally {
    des();
  }
});

test('#105383: Por ti troca a lista e o corpo no lugar; o cartão em que a pessoa escreve não sai da página', async () => {
  const des = instalarDomFalso();
  const E = await import(join(JS, 'estado.js'));
  const V = await import(join(JS, 'lazy', 'vista-porti.js'));
  const L = await import(MOD);
  try {
    E.limparEstado();
    E.estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };
    E.estado.permissoesSituacao = 'ok';
    const duvida = (id) => ({ id, pergunta: `Dúvida ${id}`, opcoes: '["Sim","Não"]', estado: 'aberta', area_trabalho: 'trabalho', criado_em: Date.now() - id * 1000 });
    E.estado.orqDuvidas = [1, 2, 3, 4].map(duvida);
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new V.VistaPorTi(raiz, { aoRecarregar() {} });
    const movidos = [];
    comInsertBefore(v.lista, movidos);
    comInsertBefore(v.corpo, movidos);
    L.listaNoLugar(v.lista); // como o n3a-porti.ligar
    const desenhar = () => L.desenharNoLugar(v.corpo, () => v.render());
    desenhar();
    const lista = v.lista;
    const cartoes = () => lista.children.map((li) => li.querySelector('[data-duvida]').getAttribute('data-duvida'));
    assert.deepEqual(cartoes(), ['1', '2', '3', '4']);
    // a pessoa escreve na resposta da dúvida 3 enquanto a 2 é respondida (ou descartada) e a lista redesenha
    const li3 = lista.children[2];
    const campo = li3.querySelector('input.campo');
    campo.focus();
    const saidas = contarSaidas(lista, li3);
    E.estado.orqDuvidas[1].estado = 'respondida';
    movidos.length = 0;
    desenhar();
    assert.deepEqual(cartoes(), ['1', '3', '4']);
    assert.equal(saidas.n, 0, 'nem a lista nem o cartão 3 saíram da página');
    assert.deepEqual(movidos, [], 'nada entrou nem andou');
    assert.equal(document.activeElement, campo);
    assert.equal(lista.parentNode, v.corpo);
    // dúvida nova chega no topo: entra no lugar, sem tirar as outras
    E.estado.orqDuvidas.unshift(duvida(0));
    desenhar();
    assert.deepEqual(cartoes(), ['0', '1', '3', '4']);
    assert.equal(saidas.n, 0);
    assert.equal(movidos.length, 1);
    raiz.remove();
  } finally {
    E.limparEstado();
    des();
  }
});
