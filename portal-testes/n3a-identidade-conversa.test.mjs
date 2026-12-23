// Testes unitários: identidade clara (#ID copiável + especialista/modelo) e agentes trabalhando
// em conjunto (equipe + trocas) na aba Chat (n3a-topo-conversa.js) e em Por ti (n3a-porti.js).

import { test, describe, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';

import { instalarDomFalso } from './dom-falso.mjs';

const RAIZ = new URL('../crates/servico/web/ativos/', import.meta.url);
const js = (rel) => new URL(`js/${rel}`, RAIZ);

let E;
let dom;
let ident;
let topo;
let porti;
let desinstalar;

before(async () => {
  desinstalar = instalarDomFalso();
  E = await import(js('estado.js'));
  dom = await import(js('dom.js'));
  ident = await import(js('lazy/n3a-identidade-conversa.js'));
  topo = await import(js('lazy/n3a-topo-conversa.js'));
  porti = await import(js('lazy/n3a-porti.js'));
});

after(() => {
  desinstalar();
});

beforeEach(() => {
  E.estado.sessoes.clear();
  E.estado.permissoes.clear();
  E.estado.orqDuvidas = [];
  E.estado.orqEstado = null;
});

describe('n3a-identidade-conversa', () => {
  test('resolverIdentidadeConversa prioriza conversa_id numérico (#ID) e cruza especialista/modelo', () => {
    E.estado.orqEstado = {
      funcionarios: [
        { id: 7, slug: 'dev-nota', nome: 'Dev Nota', cargo: 'Fiscal e NF-e' },
      ],
      conversas: [
        { id: 104930, sessao: '96378979-ed74-41d2-9a80-21bdabe583dd', funcionario_id: 7, titulo: 'Certificado' },
      ],
    };
    const r = ident.resolverIdentidadeConversa({
      sessao: '96378979-ed74-41d2-9a80-21bdabe583dd',
      agente: 'antigravity',
      modelo: 'gemini-4-neon',
      orq: { conversa_id: 104930, funcionario_slug: 'dev-nota' },
    });
    assert.equal(r.conversaId, 104930);
    assert.equal(r.idCopia, '#104930');
    assert.equal(r.idRotulo, '#104930');
    assert.equal(r.especialistaNome, 'Dev Nota');
    assert.equal(r.especialistaSlug, 'dev-nota');
    assert.equal(r.especialistaCargo, 'Fiscal e NF-e');
    assert.ok(r.modeloCurto);

    const semOrq = ident.resolverIdentidadeConversa({
      sessao: 'abcdef12-3456-7890-abcd-ef1234567890',
      agente: 'claude',
      modelo: 'sonnet',
    });
    assert.equal(semOrq.conversaId, 0);
    assert.equal(semOrq.idCopia, 'abcdef12-3456-7890-abcd-ef1234567890');
    assert.equal(semOrq.idRotulo, 'abcdef12');
  });

  test('resolverColaboradores une equipe (mãe + delegados) e trocas deduplicando', () => {
    E.estado.orqEstado = {
      funcionarios: [
        { id: 1, slug: 'coord', nome: 'Coordenador' },
        { id: 2, slug: 'dev-infra', nome: 'Dev Infra' },
        { id: 3, slug: 'revisor', nome: 'Revisor' },
      ],
      conversas: [
        { id: 10, sessao: 's-mae', funcionario_id: 1, titulo: 'Orquestração' },
        { id: 20, sessao: 's-atual', funcionario_id: 2, titulo: 'Atual' },
        { id: 30, sessao: 's-rev', funcionario_id: 3, titulo: 'Revisão' },
      ],
      trocas: [
        { origem_conversa_id: 20, destino_conversa_id: 30, tipo: 'revisao', estado: 'esperando', assunto: 'Revisar PR' },
        { origem_conversa_id: 10, destino_conversa_id: 20, tipo: 'repasse', estado: 'aberta', assunto: 'Orquestrar' },
      ],
    };
    E.estado.sessoes.set('s-mae', { sessao: 's-mae', estado: 'rodando', orq: { conversa_id: 10 } });
    E.estado.sessoes.set('s-rev', { sessao: 's-rev', estado: 'esperando_permissao', orq: { conversa_id: 30 } });

    const info = {
      sessao: 's-atual',
      orq: { conversa_id: 20 },
      equipe: {
        mae: { sessao: 's-mae', slug: 'coord', nome: 'Coordenador', titulo: 'Orquestração' },
        delegados: [
          { sessao: 's-rev', slug: 'revisor', nome: 'Revisor', papel: 'revisor', estado: 'trabalhando', assunto: 'Revisar PR' },
        ],
      },
    };
    const res = ident.resolverColaboradores(info, { sessaoId: 's-atual' });
    assert.ok(res.principal);
    assert.equal(res.principal.slug, 'coord');
    assert.equal(res.colegas.length, 1);
    assert.equal(res.colegas[0].slug, 'revisor');
  });

  test('criarBotaoCopiarId copia o ID via clipboard', async () => {
    let copiado = '';
    const origClip = globalThis.navigator?.clipboard;
    if (globalThis.navigator) {
      Object.defineProperty(globalThis.navigator, 'clipboard', {
        configurable: true,
        value: { writeText: async (t) => { copiado = t; } },
      });
    }
    try {
      const bt = ident.criarBotaoCopiarId({ conversaId: 104930, sessaoId: 'uuid-x', idCopia: '#104930', idRotulo: '#104930' });
      assert.ok(bt);
      assert.equal(bt.getAttribute('data-acao'), 'copiar-id-conversa');
      bt.dispatch('click');
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(copiado, '#104930');
    } finally {
      if (globalThis.navigator && origClip !== undefined) {
        Object.defineProperty(globalThis.navigator, 'clipboard', { configurable: true, value: origClip });
      }
    }
  });

  test('ligarTopoConversa e atualizarTopoConversa resumem identidade e #ID sem faixa Trabalhando junto', () => {
    const h = dom.h;
    const elTitulo = h('div.conv-titulo', 'Certificado');
    const convSub = h('div.conv-sub');
    const convLinha = h('div.conv-linha', h('div.conv-id', h('div.conv-tit-linha', elTitulo), convSub));
    const header = h('header.conv-topo', convLinha);
    const elFila = h('div.fila');
    const raiz = h('section.painel-conversa', header, elFila);
    const c = {
      sessao: 's-chat-1',
      raiz,
      elTitulo,
      elFila,
      elMeta: h('span.conv-meta'),
      avatar: h('span.av-casulo'),
      info: {
        sessao: 's-chat-1',
        estado: 'rodando',
        agente: 'claude',
        modelo: 'sonnet',
        pasta: '/srv/areas/trabalho',
        funcionario: { slug: 'dev-nota', nome: 'Dev Nota' },
        orq: { conversa_id: 104955 },
        equipe: {
          delegados: [{ sessao: 's-filha', slug: 'revisor', nome: 'Revisor', papel: 'revisor', estado: 'trabalhando' }],
        },
      },
      modoEquipe: 'recolhida',
      desligar: [],
      itens: [],
      alternarEquipe: () => {},
      trocarSubvista: () => {},
    };
    assert.equal(topo.ligarTopoConversa(c), true);
    const bar = raiz.querySelector('.n3a-topo-bar');
    assert.ok(bar && !bar.hidden, 'barra única resumida visível');
    assert.equal(bar.getAttribute('data-tem-ident'), '1', 'marca identidade para ocultar .conv-meta duplicado');
    assert.ok(bar.querySelector('.n3a-ident-ag'), 'identidade especialista + modelo dentro da barra única');
    const btId = bar.querySelector('button[data-acao="copiar-id-conversa"]');
    assert.ok(btId, 'botão copiar #ID dentro da barra única');
    assert.equal(btId.getAttribute('data-conversa-id'), '104955');
    assert.ok(bar.querySelector('[data-acao="topo-ligadas"]'), 'chip Ligadas preservado');
    assert.equal(raiz.querySelector('.n3a-colabs-bar'), null, 'faixa Trabalhando junto removida do cabeçalho');
    assert.equal(raiz.querySelector('.n3a-colabs-slot'), null, 'slot de colaboradores removido do cabeçalho');
  });

  test('enriquecerIdentidadeEColaboradoresPorTi adiciona identidade, copiar #ID e colaboradores em Por ti', () => {
    const h = dom.h;
    E.estado.sessoes.set('s-pt-1', {
      sessao: 's-pt-1',
      agente: 'antigravity',
      modelo: 'gemini-4-neon',
      funcionario: { slug: 'dev-feed', nome: 'Dev Feed' },
      orq: { conversa_id: 103891 },
      equipe: {
        mae: { sessao: 's-mae-pt', slug: 'coord', nome: 'Coordenador', titulo: 'Lote' },
      },
    });
    E.estado.permissoes.set('ped-1', { p: { pedido: 'ped-1', sessao: 's-pt-1' } });
    const permId = h('div.perm-id');
    const permCab = h('div.perm-cab', permId);
    const btRodape = h('button', { type: 'button', 'data-abrir-sessao': 's-pt-1' }, 'Abrir conversa');
    const acoesRodape = h('div.acoes', btRodape);
    const art = h('article.permissao', { 'data-pedido': 'ped-1' }, permCab, acoesRodape);
    const corpo = h('div', art);

    porti.enriquecerIdentidadeEColaboradoresPorTi({ corpo });
    assert.ok(art.querySelector('.n3a-porti-ident'));
    assert.ok(art.querySelector('.n3a-ident-ag'));
    assert.equal(art.querySelector('button[data-acao="copiar-id-conversa"]').getAttribute('data-conversa-id'), '103891');
    assert.ok(art.querySelector('.n3a-porti-colabs'));
    assert.ok(art.querySelector('[data-abrir-sessao="s-mae-pt"]'));
    assert.ok(permCab.querySelector('button[data-abrir-sessao="s-pt-1"]'), 'botão Abrir chat promovido ao cabeçalho da permissão');
    assert.equal(art.querySelector('div.acoes'), null, 'rodapé duplicado de Abrir conversa removido');
  });
});
