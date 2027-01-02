// Testes unitários e de integração:
// - Agrupamento de conversas iniciadas/delegadas (subchat, repasse, consulta, revisão, failover)
//   na mesma sessão (sub-abas) e no mesmo card de "Trabalhando agora", Pedidos, Quadro, Rail e Painel Lateral.
// Rodar: node --test portal-testes/agrupar-filhas-sessao.test.mjs

import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import { instalarDomFalso } from './dom-falso.mjs';

const RAIZ = new URL('../crates/servico/web/ativos/', import.meta.url);
const js = (rel) => new URL(`js/${rel}`, RAIZ);

const E = await import(js('estado.js'));
const MA = await import(js('multiAgente.js'));
const { VistaCaixa } = await import(js('caixa.js'));
const { Sidebar, sessoesTrabalhandoAgora } = await import(js('sidebar.js'));
const { PainelLateral } = await import(js('lazy/painelLateral.js'));
const { Conversa } = await import(js('conversa.js'));
const { agruparQuadro, classificarRaiaQuadro, montarListaEnviados } = await import(js('lazy/caixa-quadro.js'));
const subAbas = await import(js('lazy/n3a-sessao-filhas.js'));
const n3aConv = await import(js('lazy/n3a-conversa.js'));
const folhaMod = await import(js('lazy/n3a-conversa-folha.js'));

function mockFetch(handler) {
  const orig = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    const res = await handler(String(url), init);
    const status = res.status ?? 200;
    const body = res.body ?? {};
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: { get: (k) => (String(k).toLowerCase() === 'content-type' ? 'application/json' : null) },
      json: async () => body,
      text: async () => JSON.stringify(body),
    };
  };
  return () => { globalThis.fetch = orig; };
}

function arvoreExemplo({ estadoRaiz = 'rodando', estadoF1 = 'rodando', estadoF2 = 'rodando' } = {}) {
  const raiz = {
    sessao: 's-raiz',
    titulo: 'Entrega principal',
    agente: 'claude',
    no: 'no-1',
    pasta: '/srv/app',
    estado: estadoRaiz,
    ultima_atividade: '2026-12-30T10:00:00Z',
    funcionario: { slug: 'chefe', nome: 'Chefe' },
    equipe: {
      mae: null,
      delegados: [
        { sessao: 's-f1', tipo: 'repasse', papel: 'delegado', slug: 'dev-api', nome: 'Dev API', estado: estadoF1 === 'rodando' ? 'trabalhando' : estadoF1 === 'esperando_permissao' ? 'esperando' : 'concluido', assunto: 'Ajustar rota v1', agente: 'codex', nivel: 1, atualizado_em: '2026-12-30T10:02:00Z' },
        { sessao: 's-f2', tipo: 'revisao', papel: 'revisor', slug: 'revisor', nome: 'Revisor', estado: estadoF2 === 'rodando' ? 'trabalhando' : estadoF2 === 'esperando_permissao' ? 'esperando' : 'concluido', assunto: 'Revisar entrega', agente: 'gemini', nivel: 2, atualizado_em: '2026-12-30T10:03:00Z' },
      ],
    },
  };
  const f1 = {
    sessao: 's-f1',
    titulo: '@dev-api · Ajustar rota v1',
    agente: 'codex',
    no: 'no-1',
    pasta: '/srv/app',
    estado: estadoF1,
    ultima_atividade: '2026-12-30T10:02:00Z',
    funcionario: { slug: 'dev-api', nome: 'Dev API' },
    equipe: { mae: { sessao: 's-raiz', titulo: 'Entrega principal', agente: 'claude', slug: 'chefe', nome: 'Chefe' }, delegados: [] },
  };
  const f2 = {
    sessao: 's-f2',
    titulo: '@revisor · Revisar entrega',
    agente: 'gemini',
    no: 'no-1',
    pasta: '/srv/app',
    estado: estadoF2,
    ultima_atividade: '2026-12-30T10:03:00Z',
    funcionario: { slug: 'revisor', nome: 'Revisor' },
    equipe: { mae: { sessao: 's-f1', titulo: '@dev-api · Ajustar rota v1', agente: 'codex', slug: 'dev-api', nome: 'Dev API' }, delegados: [] },
  };
  return { raiz, f1, f2 };
}

describe('1. Helpers de agrupamento por raiz (multiAgente.js)', () => {
  test('resolverRaizSessaoId sobe múltiplos níveis, segue substituida_por, evita ciclos e preserva órfã', () => {
    const { raiz, f1, f2 } = arvoreExemplo();
    const orfa = {
      sessao: 's-orfa',
      estado: 'rodando',
      equipe: { mae: { sessao: 's-ausente', titulo: 'Fora' }, delegados: [] },
    };
    const antiga = { sessao: 's-old', estado: 'fechada', substituida_por: 's-raiz' };
    const cicloA = { sessao: 's-ca', estado: 'rodando', equipe: { mae: { sessao: 's-cb' }, delegados: [] } };
    const cicloB = { sessao: 's-cb', estado: 'rodando', equipe: { mae: { sessao: 's-ca' }, delegados: [] } };

    const mapa = new Map([raiz, f1, f2, orfa, antiga, cicloA, cicloB].map((s) => [s.sessao, s]));
    assert.equal(MA.resolverRaizSessaoId('s-f2', mapa), 's-raiz');
    assert.equal(MA.resolverRaizSessaoId('s-f1', mapa), 's-raiz');
    assert.equal(MA.resolverRaizSessaoId('s-old', mapa), 's-raiz');
    assert.equal(MA.resolverRaizSessaoId('s-orfa', mapa), 's-orfa');
    assert.equal(MA.ehFilhaAgrupada(f1, mapa), true);
    assert.equal(MA.ehFilhaAgrupada(f2, mapa), true);
    assert.equal(MA.ehFilhaAgrupada(raiz, mapa), false);
    assert.equal(MA.ehFilhaAgrupada(orfa, mapa), false);
    // Ciclo não entra em loop infinito
    assert.ok(['s-ca', 's-cb'].includes(MA.resolverRaizSessaoId('s-ca', mapa)));
  });

  test('resumoGrupoSessao mantém raiz livre ativa quando filha roda ou espera permissão', () => {
    const { raiz, f1, f2 } = arvoreExemplo({ estadoRaiz: 'livre', estadoF1: 'rodando', estadoF2: 'esperando_permissao' });
    const mapa = new Map([raiz, f1, f2].map((s) => [s.sessao, s]));
    const r = MA.resumoGrupoSessao(raiz, mapa);
    assert.equal(r.ativo, true);
    assert.equal(r.rodando, true);
    assert.equal(r.esperandoPermissao, true);
    assert.equal(r.estado, 'esperando_permissao');
    assert.equal(r.totalAgentes, 3);
    assert.equal(r.ultimaAtividade, Date.parse('2026-12-30T10:03:00Z'));
  });
});

describe('2. Consolidação em Trabalhando agora, Pedidos, Quadro, Rail e Painel Lateral', () => {
  test('Caixa consolida raiz + 2 filhas em 1 único card em Trabalhando agora e 1 card na lista', () => {
    const des = instalarDomFalso();
    try {
      E.limparEstado();
      const { raiz, f1, f2 } = arvoreExemplo({ estadoRaiz: 'livre', estadoF1: 'rodando', estadoF2: 'esperando_permissao' });
      const orfa = {
        sessao: 's-orfa',
        titulo: 'Órfã visível',
        agente: 'claude',
        no: 'no-1',
        pasta: '/srv/outro',
        estado: 'rodando',
        ultima_atividade: '2026-12-30T10:01:00Z',
        equipe: { mae: { sessao: 's-outra-area', titulo: 'Outra' }, delegados: [] },
      };
      for (const s of [raiz, f1, f2, orfa]) E.estado.sessoes.set(s.sessao, s);

      const host = document.createElement('section');
      document.body.append(host);
      const vc = new VistaCaixa(host, { aoRecarregar: () => {}, aoIrMaquinas: () => {}, aoParear: () => {}, aoVerConversas: () => {} });
      vc.renderLista();

      // Trabalhando agora: 2 cards (s-raiz consolidado + s-orfa), NÃO 4!
      assert.equal(vc.agoraCont.textContent, '2');
      const cardsAgora = [...vc.agoraFaixa.querySelectorAll('.agora-cartao')];
      assert.deepEqual(cardsAgora.map((el) => el.getAttribute('data-sessao')), ['s-raiz', 's-orfa']);
      assert.match(cardsAgora[0].textContent, /Por ti/, 'esperando_permissao na filha sobe pro selo do card da raiz');
      assert.match(cardsAgora[0].textContent, /3 agentes/);

      // Lista de Pedidos: apenas raízes + órfãs (filhas ficam dentro do card da raiz)
      const itensLista = [...vc.lista.querySelectorAll('.pedido[data-sessao]')];
      assert.deepEqual(itensLista.map((el) => el.getAttribute('data-sessao')), ['s-raiz', 's-orfa']);

      // Clique no avatar da filha dentro de .agora-multi abre a raiz com filha selecionada
      const abertos = [];
      const desligar = E.ouvir('abrir-sessao', (ev) => abertos.push(ev));
      const btFilha = cardsAgora[0].querySelector('button[data-abrir-sessao="s-f1"]');
      assert.ok(btFilha, 'avatar da filha existe no card consolidado');
      btFilha.dispatch('click');
      desligar();
      assert.equal(abertos.length, 1);
      assert.equal(abertos[0].sessao, 's-raiz');
      assert.equal(abertos[0].filha, 's-f1');

      // Busca por texto exclusivo da filha encontra o card da raiz
      vc.busca = 'revisar entrega';
      vc.renderLista();
      assert.deepEqual([...vc.lista.querySelectorAll('.pedido[data-sessao]')].map((el) => el.getAttribute('data-sessao')), ['s-raiz']);

      host.remove();
    } finally {
      E.limparEstado();
      des();
    }
  });

  test('Quadro Kanban, Enviados, Sidebar rail e Painel Lateral consolidam por raiz', () => {
    const des = instalarDomFalso();
    try {
      E.limparEstado();
      const { raiz, f1, f2 } = arvoreExemplo({ estadoRaiz: 'livre', estadoF1: 'rodando', estadoF2: 'esperando_permissao' });
      for (const s of [raiz, f1, f2]) E.estado.sessoes.set(s.sessao, s);

      // Quadro Kanban
      const colunas = agruparQuadro(E.estado.sessoes, null, { pendentesFn: () => 0 });
      assert.equal(colunas.get('porti').length, 1, 'raiz vai para Por ti pela filha esperando_permissao');
      assert.equal(colunas.get('porti')[0].sessao.sessao, 's-raiz');
      assert.equal(colunas.get('rodando').length, 0, 'filhas não duplicam como cards soltos');
      assert.equal(classificarRaiaQuadro(raiz, 0, E.estado.sessoes), 'porti');

      // Enviados
      const env = montarListaEnviados(null, E.estado.sessoes, []);
      assert.deepEqual(env.map((x) => x.sessaoId), ['s-raiz']);

      // Sidebar rail
      const ativasRail = sessoesTrabalhandoAgora(E.estado.sessoes);
      assert.deepEqual(ativasRail.map((s) => s.sessao), ['s-raiz']);

      // Painel Lateral
      const ids = [['div', 'casca'], ['aside', 'painel-lat'], ['div', 'divisor-lat'], ['div', 'lat-corpo'], ['button', 'bt-lat-arquivos'], ['button', 'bt-lat-conversas'], ['button', 'bt-lat-fechar']];
      const casca = document.createElement('div');
      casca.id = 'casca';
      for (const [tag, id] of ids.slice(1)) {
        const el = document.createElement(tag);
        el.id = id;
        casca.append(el);
      }
      document.body.append(casca);
      const pl = new PainelLateral({});
      const alvo = document.createElement('div');
      pl.renderListaConversas(alvo);
      const itensLat = [...alvo.querySelectorAll('button.lat-item[data-sessao]')];
      assert.deepEqual(itensLat.map((el) => el.getAttribute('data-sessao')), ['s-raiz']);
      assert.match(itensLat[0].textContent, /3 agentes/);
      casca.remove();
    } finally {
      E.limparEstado();
      des();
    }
  });
});

describe('3. Sub-abas de conversas filhas dentro da mesma sessão (n3a-sessao-filhas.js)', () => {
  test('renderiza Principal + filhas + fila, troca sem desmontar Principal, preserva scroll/rascunho e Ctrl+clique abre aba', () => {
    const des = instalarDomFalso();
    const restFetch = mockFetch(async (url) => {
      if (url.includes('/eventos')) return { body: { eventos: [], mais: false, seq_atual: 'g1:1' } };
      return { body: { ok: true, sessao: { sessao: 's-f1', titulo: 'Filha API', agente: 'codex', estado: 'rodando' } } };
    });
    try {
      E.limparEstado();
      folhaMod.limparRascunhosFolha();
      E.estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      const { raiz, f1, f2 } = arvoreExemplo({ estadoRaiz: 'rodando', estadoF1: 'rodando', estadoF2: 'esperando_permissao' });
      raiz.equipe.delegados.push({
        troca_id: '99', tipo: 'consulta', papel: 'delegado', sessao: null,
        slug: 'infra', nome: 'Infra', estado: 'enfileirado', assunto: 'Aguardando vaga',
        agente: '', nivel: 1, criado_em: '2026-12-30T10:04:00Z', atualizado_em: '2026-12-30T10:04:00Z',
      });
      for (const s of [raiz, f1, f2]) E.estado.sessoes.set(s.sessao, s);

      const host = document.createElement('section');
      host.id = 'conversa';
      document.body.append(host);
      const c = new Conversa('s-raiz', host, {});
      c.lt.scrollTop = 280;
      subAbas.ligarSubAbasSessao(c);

      const barra = host.querySelector('.n3a-filhas-barra');
      assert.ok(barra && barra.hidden === false, 'barra de sub-abas visível quando há filhas');
      const abas = [...barra.querySelectorAll('button.n3a-filha-aba')];
      assert.equal(abas.length, 4, 'Principal + s-f1 + s-f2 + 1 enfileirada');
      assert.equal(abas[0].getAttribute('data-filha-aba'), 'principal');
      assert.equal(abas[0].getAttribute('aria-selected'), 'true');
      assert.equal(abas[3].disabled, true, 'delegado na fila sem sessão fica desabilitado');

      // Troca para s-f1 dentro da mesma sessão
      abas[1].dispatch('click');
      assert.equal(c.filhaAtiva, 's-f1');
      assert.equal(host.getAttribute('data-subaba-filha'), 's-f1');
      assert.equal(c.caixaLt.hidden, true, 'timeline da principal oculta mas preservada');
      const palco = host.querySelector('.n3a-filha-palco');
      assert.equal(palco.hidden, false);
      assert.ok(c.__subAbas.instFilha && c.__subAbas.instFilha.sessao === 's-f1');

      // Digita rascunho na filha s-f1, troca pra s-f2 e volta pra s-f1
      c.__subAbas.instFilha.texto.value = 'mensagem pra dev-api';
      c.__subAbas.instFilha.texto.dispatch('input');
      subAbas.selecionarFilhaSessao(c, 's-f2');
      assert.equal(c.filhaAtiva, 's-f2');
      subAbas.selecionarFilhaSessao(c, 's-f1');
      assert.equal(c.__subAbas.instFilha.texto.value, 'mensagem pra dev-api', 'rascunho preservado entre sub-abas');

      // Ctrl+clique na aba da filha abre em aba separada
      const abertos = [];
      const desl = E.ouvir('abrir-sessao', (ev) => abertos.push(ev));
      const btF2 = barra.querySelector('button[data-filha-aba="s-f2"]');
      btF2.dispatch('click', { ctrlKey: true });
      desl();
      assert.equal(abertos.length, 1);
      assert.equal(abertos[0].sessao, 's-f2');
      assert.equal(abertos[0].emAba, true);

      // Voltar pra Principal restaura visibilidade e scrollTop
      const btPrinc = barra.querySelector('button[data-filha-aba="principal"]');
      btPrinc.dispatch('click');
      assert.equal(c.filhaAtiva, null);
      assert.equal(host.getAttribute('data-subaba-filha'), null);
      assert.equal(palco.hidden, true);
      assert.equal(c.caixaLt.hidden, false);
      assert.equal(c.lt.scrollTop, 280, 'scroll da Principal preservado');

      // abrirDelegado com clique normal seleciona sub-aba inline (em vez de abrir folha modal)
      n3aConv.abrirDelegado(c, 's-f2', null, {});
      assert.equal(c.filhaAtiva, 's-f2');

      // Fechar a sessão raiz limpa a instância da filha e os elementos
      c.fechar();
      assert.equal(c.__subAbas, null);
      host.remove();
    } finally {
      restFetch();
      folhaMod.limparRascunhosFolha();
      E.limparEstado();
      des();
    }
  });

  test('abrir Conversa raiz com filhaInicial já abre a sub-aba da filha selecionada', () => {
    const des = instalarDomFalso();
    const restFetch = mockFetch(async (url) => {
      if (url.includes('/eventos')) return { body: { eventos: [], mais: false, seq_atual: 'g1:1' } };
      return { body: { ok: true, sessao: { sessao: 's-f1', titulo: 'Filha API', agente: 'codex', estado: 'rodando' } } };
    });
    try {
      E.limparEstado();
      const { raiz, f1 } = arvoreExemplo();
      E.estado.sessoes.set(raiz.sessao, raiz);
      E.estado.sessoes.set(f1.sessao, f1);

      const host = document.createElement('section');
      host.id = 'conversa';
      document.body.append(host);
      const c = new Conversa('s-raiz', host, { filhaInicial: 's-f1' });
      subAbas.ligarSubAbasSessao(c);
      assert.equal(c.filhaAtiva, 's-f1');
      assert.equal(host.querySelector('.n3a-filha-palco').hidden, false);
      c.fechar();
      host.remove();
    } finally {
      restFetch();
      E.limparEstado();
      des();
    }
  });
});
