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

  test('chips Trabalhando junto mostram @dev-nota com avatar e símbolo do provedor (e título em subchat sem especialista)', async () => {
    const ma = await import(js('multiAgente.js'));
    const folha = await import(js('lazy/n3a-conversa-folha.js'));

    E.estado.orqEstado = {
      funcionarios: [
        { id: 5, slug: 'dev-nota', nome: 'Dev Nota & notas.dev', aparencia: '{"cor":"esmeralda","olhos":"pixel","acessorio":"bone"}' },
        { id: 1, slug: 'rev-codigo', nome: 'Revisor de Código & Banco' },
        { id: 12, slug: 'pesquisador', nome: 'Pesquisador & Radar' },
      ],
      conversas: [
        { id: 105729, sessao: 's-pesq', funcionario_id: 12, titulo: 'Estudar Blood' },
        { id: 105841, sessao: 's-dev-nota', funcionario_id: 5, titulo: '@dev-nota · Corrigir XML', agente: 'antigravity' },
        { id: 105842, sessao: 's-rev', funcionario_id: 1, titulo: '@rev-codigo · Revisão', agente: 'codex' },
        { id: 105772, sessao: 's-blood-1', funcionario_id: null, titulo: 'Blood #01 · minijinja (Jinja2)', agente: 'antigravity' },
        { id: 105773, sessao: 's-blood-2', funcionario_id: null, titulo: 'Blood #02 · jsonschema', agente: 'claude' },
      ],
      trocas: [
        { origem_conversa_id: 105729, destino_conversa_id: 105842, destino_funcionario_id: 1, tipo: 'revisao', estado: 'devolvida', parecer: 'aprovado', assunto: 'Revisar lote' },
      ],
    };

    // Delegados vieram legados sem slug e com nome='antigravity' — deve enriquecer e nunca repetir "Subchat: antigravity"
    const info = {
      sessao: 's-pesq',
      agente: 'antigravity',
      orq: { conversa_id: 105729, funcionario_slug: 'pesquisador' },
      equipe: {
        delegados: [
          { sessao: 's-dev-nota', slug: null, nome: 'antigravity', papel: 'subchat', agente: 'antigravity', estado: 'concluido' },
          { sessao: 's-rev', slug: null, nome: 'codex', papel: 'subchat', agente: 'codex', estado: 'concluido' },
          { sessao: 's-blood-1', slug: null, nome: 'antigravity', papel: 'subchat', agente: 'antigravity', estado: 'concluido', assunto: 'Blood #01 · minijinja (Jinja2)' },
          { sessao: 's-blood-2', slug: null, nome: 'claude', papel: 'subchat', agente: 'claude', estado: 'trabalhando', assunto: 'Blood #02 · jsonschema' },
        ],
      },
    };

    const colabs = ident.resolverColaboradores(info, { sessaoId: 's-pesq', conversaId: 105729 });
    assert.equal(colabs.colegas.length, 4);

    const dev = colabs.colegas.find((c) => c.sessao === 's-dev-nota');
    assert.equal(dev.slug, 'dev-nota');
    assert.equal(dev.nome, 'Dev Nota & notas.dev');
    assert.equal(dev.agente, 'antigravity');

    const rev = colabs.colegas.find((c) => c.sessao === 's-rev');
    assert.equal(rev.slug, 'rev-codigo');
    assert.equal(rev.papel, 'revisor', 'troca de revisão enriquece papel em vez de ser descartada');
    assert.equal(rev.parecer, 'aprovado');

    const faixa = ident.criarFaixaColaboradores(colabs, { limite: 2 });
    assert.ok(faixa);
    const chipsIniciais = faixa.querySelectorAll('button.n3a-colab-chip[data-acao="abrir-colaborador"]');
    assert.equal(chipsIniciais.length, 2);
    const btMais = faixa.querySelector('button[data-acao="colabs-mais"]');
    assert.ok(btMais, 'mostra botão +2');
    assert.equal(btMais.textContent, '+2');

    // Expandir inline funciona sem precisar de callback externo
    btMais.dispatch('click');
    const chipsTodos = faixa.querySelectorAll('button.n3a-colab-chip[data-acao="abrir-colaborador"]');
    assert.equal(chipsTodos.length, 4, 'clicar em +2 expande todos os 4 agentes inline');
    const btMenos = faixa.querySelector('button[data-acao="colabs-menos"]');
    assert.ok(btMenos, 'mostra botão Mostrar menos após expandir');

    const chipDev = [...chipsTodos].find((b) => b.getAttribute('data-abrir-sessao') === 's-dev-nota');
    assert.ok(chipDev);
    assert.equal(chipDev.querySelector('.n3a-colab-nome').textContent, '@dev-nota');
    assert.doesNotMatch(chipDev.textContent, /Subchat:/i);
    const avDev = chipDev.querySelector('.n3a-colab-av');
    assert.ok(avDev && avDev.querySelector('canvas'), 'chip de especialista tem avatar pixelado');
    const simDevWrap = chipDev.querySelector('.n3a-colab-sim');
    const simDev = simDevWrap && simDevWrap.querySelector('svg.sim-ag');
    assert.ok(simDev, 'chip tem símbolo SVG do provedor');
    assert.equal(simDev.getAttribute('data-sim-agente'), 'antigravity');

    const chipRev = [...chipsTodos].find((b) => b.getAttribute('data-abrir-sessao') === 's-rev');
    assert.ok(chipRev);
    assert.match(chipRev.textContent, /Revisor:/);
    assert.equal(chipRev.querySelector('.n3a-colab-nome').textContent, '@rev-codigo');
    assert.match(chipRev.textContent, /Aprovado/);
    assert.equal(chipRev.querySelector('.n3a-colab-sim').querySelector('svg.sim-ag').getAttribute('data-sim-agente'), 'codex');

    const chipBlood = [...chipsTodos].find((b) => b.getAttribute('data-abrir-sessao') === 's-blood-1');
    assert.ok(chipBlood);
    assert.equal(chipBlood.querySelector('.n3a-colab-nome').textContent, 'Blood #01 · minijinja (Jinja2)');
    assert.doesNotMatch(chipBlood.textContent, /Subchat:/i);
    assert.equal(chipBlood.querySelector('.n3a-colab-sim').querySelector('svg.sim-ag').getAttribute('data-sim-agente'), 'antigravity');

    // Recolher volta para o limite
    btMenos.dispatch('click');
    assert.equal(faixa.querySelectorAll('button.n3a-colab-chip[data-acao="abrir-colaborador"]').length, 2);

    // multiAgente.rotuloParticipante também evita exibir nome cru do provedor quando há assunto
    assert.equal(ma.rotuloParticipante({ slug: 'dev-nota', nome: 'Dev Nota', agente: 'antigravity' }), '@dev-nota');
    assert.equal(ma.rotuloParticipante({ slug: null, nome: 'antigravity', agente: 'antigravity', assunto: 'Blood #01 · minijinja' }), 'Blood #01 · minijinja');
    assert.equal(ma.rotuloParticipante({ slug: null, nome: 'antigravity', agente: 'antigravity', assunto: '' }), 'antigravity');

    // Cartão rico de delegado na aba Equipe inclui símbolo do provedor e não repete o assunto
    const cardSub = folha.criarCartaoDelegadoRico(ma.normalizarEquipe({
      delegados: [{ sessao: 's-blood-1', slug: null, nome: 'antigravity', agente: 'antigravity', estado: 'concluido', assunto: 'Blood #01 · minijinja' }],
    }).delegados[0]);
    const simCard = cardSub.querySelector('.n3a-eq-sim');
    assert.ok(simCard && simCard.querySelector('svg.sim-ag') && simCard.querySelector('svg.sim-ag').getAttribute('data-sim-agente') === 'antigravity');
    assert.match(cardSub.querySelector('.n3a-eq-nome').textContent, /Blood #01 · minijinja/);
    assert.equal(cardSub.querySelector('.n3a-eq-agora'), null, 'não duplica o assunto quando ele já é o título do cartão');
  });

  test('enriquecerIdentidadeEColaboradoresPorTi troca avatar padrão pelo do especialista na dúvida', () => {
    const h = dom.h;
    const origFetch = globalThis.fetch;
    globalThis.fetch = async () => ({
      ok: true,
      status: 200,
      headers: { get: () => 'application/json' },
      text: async () => '{"ok":true,"cofres":[]}',
    });
    try {
      E.estado.orqEstado = {
        funcionarios: [{ id: 12, slug: 'pesquisador', nome: 'Pesquisador & Radar' }],
        conversas: [{ id: 105729, sessao: 's-pesq-duv', funcionario_id: 12 }],
      };
      E.estado.sessoes.set('s-pesq-duv', {
        sessao: 's-pesq-duv',
        agente: 'antigravity',
        modelo: 'gemini-4-neon',
        funcionario: { slug: 'pesquisador', nome: 'Pesquisador & Radar' },
        orq: { conversa_id: 105729 },
      });
      E.estado.orqDuvidas = [{ id: 103353, conversa_id: 105729, pergunta: 'Ok?', estado: 'aberta' }];
      const avAntigo = h('span.av-casulo.pal-ouro');
      const permCab = h('div.perm-cab', avAntigo, h('div.perm-id'));
      const art = h('article.permissao.duvida', { 'data-duvida': '103353' }, permCab);
      const corpo = h('div', art);

      porti.enriquecerIdentidadeEColaboradoresPorTi({ corpo });
      const avNovo = permCab.querySelector('.av-casulo');
      assert.ok(avNovo);
      assert.notEqual(avNovo, avAntigo, 'substitui avatar genérico coordenador pelo do especialista');
      assert.ok(String(avNovo.getAttribute('data-n3a-av-seed') || '').startsWith('pesquisador|'));
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});
