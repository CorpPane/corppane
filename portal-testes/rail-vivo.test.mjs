// Testes unitários do bloco "Trabalhando agora" na rail (Sidebar.renderVivo + sessoesTrabalhandoAgora).
// Rodar: node --test portal-testes/rail-vivo.test.mjs

import { test, describe, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { instalarDomFalso } from './dom-falso.mjs';

const RAIZ = new URL('../crates/servico/web/ativos/', import.meta.url);
const js = (rel) => new URL(`js/${rel}`, RAIZ);

let E;
let Sidebar;
let sessoesTrabalhandoAgora;
let desinstalar;

before(async () => {
  desinstalar = instalarDomFalso();
  E = await import(js('estado.js'));
  ({ Sidebar, sessoesTrabalhandoAgora } = await import(js('sidebar.js')));
});

after(() => desinstalar());

function montarCascaMinima() {
  document.body.replaceChildren();
  const ids = [
    ['div', 'casca'],
    ['aside', 'rail'],
    ['div', 'rail-veu'],
    ['button', 'bt-rail-recolher'],
    ['button', 'bt-area'],
    ['div', 'menu-area'],
    ['span', 'area-cor'],
    ['span', 'area-nome'],
    ['span', 'area-sinal'],
    ['div', 'rail-apps-lista'],
    ['button', 'bt-rail-mais-apps'],
    ['section', 'rail-vivo-sec'],
    ['div', 'rail-vivo-lista'],
    ['span', 'rail-vivo-cont'],
  ];
  const casca = document.createElement('div');
  casca.id = 'casca';
  for (const [tag, id] of ids.slice(1)) {
    const el = document.createElement(tag);
    el.id = id;
    casca.append(el);
  }
  document.body.append(casca);
}

describe('Trabalhando agora na rail', () => {
  beforeEach(() => {
    E.limparEstado();
    montarCascaMinima();
  });

  test('sessoesTrabalhandoAgora filtra rodando/esperando_permissao e prioriza esperando_permissao', () => {
    const mapa = new Map([
      ['s1', { sessao: 's1', estado: 'livre', ultima_atividade: '2026-12-17T10:00:00Z' }],
      ['s2', { sessao: 's2', estado: 'rodando', ultima_atividade: '2026-12-17T10:01:00Z' }],
      ['s3', { sessao: 's3', estado: 'esperando_permissao', ultima_atividade: '2026-12-17T09:50:00Z' }],
      ['s4', { sessao: 's4', estado: 'rodando', ultima_atividade: '2026-12-17T10:05:00Z' }],
      ['s5', { sessao: 's5', estado: 'fechada', ultima_atividade: '2026-12-17T10:10:00Z' }],
      ['s6', { sessao: 's6', estado: 'erro', ultima_atividade: '2026-12-17T10:10:00Z' }],
    ]);
    const res = sessoesTrabalhandoAgora(mapa);
    assert.deepEqual(res.map((s) => s.sessao), ['s3', 's4', 's2']);
    assert.equal(mapa.size, 6, 'não muta o mapa original');
  });

  test('renderVivo oculta quando 0, limita em 4 com botão +N, revela M-73 e emite abrir-sessao', () => {
    const sb = new Sidebar({});
    sb.renderVivo();
    const sec = document.getElementById('rail-vivo-sec');
    assert.equal(sec.hidden, true, 'oculto sem sessões ativas');

    E.estado.sessoes.set('a1', {
      sessao: 'a1',
      estado: 'rodando',
      titulo: 'Corrigir\u202Ebug',
      agente: 'claude',
      funcionario: { nome: 'Dev API', slug: 'dev-api' },
      ultima_atividade: '2026-12-17T10:01:00Z',
    });
    E.estado.sessoes.set('a2', {
      sessao: 'a2',
      estado: 'esperando_permissao',
      pasta: '/srv/app/checkout',
      agente: 'codex',
      ultima_atividade: '2026-12-17T10:00:00Z',
    });
    sb.renderVivo();
    assert.equal(sec.hidden, false);
    assert.equal(document.getElementById('rail-vivo-cont').textContent, '2');
    const bts = document.getElementById('rail-vivo-lista').querySelectorAll('button.rail-vivo-item');
    assert.equal(bts.length, 2);
    assert.equal(bts[0].getAttribute('data-vivo-sessao'), 'a2', 'esperando_permissao aparece primeiro');
    assert.match(bts[0].textContent, /aguardando/);
    assert.ok(bts[1].querySelector('.u-oculto'), 'M-73 revela U+202E no título');

    let aberta = null;
    const desligar = E.ouvir('abrir-sessao', (ev) => { aberta = ev.sessao; });
    bts[1].dispatch('click');
    desligar();
    assert.equal(aberta, 'a1');

    for (let i = 3; i <= 6; i++) {
      E.estado.sessoes.set(`a${i}`, {
        sessao: `a${i}`,
        estado: 'rodando',
        titulo: `Tarefa ${i}`,
        agente: 'claude',
        ultima_atividade: `2026-12-17T10:0${i}:00Z`,
      });
    }
    sb.renderVivo();
    assert.equal(document.getElementById('rail-vivo-cont').textContent, '6');
    assert.equal(document.getElementById('rail-vivo-lista').querySelectorAll('button.rail-vivo-item').length, 4);
    const btMais = document.getElementById('rail-vivo-lista').querySelector('button.rail-mais-apps');
    assert.ok(btMais && btMais.textContent === '+2 em curso');
  });
});
