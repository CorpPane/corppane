// Testes unitários · Por ti › Entregáveis (sessões concluídas sem subida):
// - coletarEntregaveis (filtro, ordenação, fallback de resumo, ignorar subidas)
// - sub-aba Entregáveis + seção em Tudo + contadores + chavesNaTela
// - Conferido individual, Conferir todos, rollback em erro e Abrir chat
// - badge de Por ti na sidebar (antes e depois de abrir Por ti)
// - resolverDestinoAviso (/por-ti/entregaveis e legado /#duvidas)
// - orçamento lazy e auditoria estática TW-16/PS-C4

import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { instalarDomFalso } from './dom-falso.mjs';
import { medirModulosLazy, auditar, ORCAMENTO_LAZY_KIB } from './medir.mjs';

const WEB = fileURLToPath(new URL('../crates/servico/web/', import.meta.url));
const estadoMod = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
const vistasMod = await import(new URL('../crates/servico/web/ativos/js/lazy/vista-porti.js', import.meta.url));
const portiN3a = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-porti.js', import.meta.url));
const lembMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-lembrete.js', import.meta.url));
const sidebarMod = await import(new URL('../crates/servico/web/ativos/js/sidebar.js', import.meta.url));

const { estado, limparEstado, ouvir } = estadoMod;
const { VistaPorTi } = vistasMod;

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

function criarVistaPorTi() {
  const raiz = document.createElement('section');
  raiz.id = 'vista-porti';
  document.body.append(raiz);
  const v = new VistaPorTi(raiz, { aoRecarregar: () => {} });
  portiN3a.ligar(v);
  return { raiz, v };
}

function esperarTicks() {
  return new Promise((r) => setTimeout(r, 15));
}

function clicar(el) {
  assert.ok(el, 'elemento clicável ausente');
  el.dispatch('click', { currentTarget: el, target: el, preventDefault() {}, stopPropagation() {} });
}

function acharCartao(raiz, id) {
  return raiz.querySelectorAll('article').find((a) => a.getAttribute('data-entregavel-conversa') === String(id)) || null;
}

function acharBotao(escopo, acao) {
  return escopo.querySelectorAll('button').find((b) => b.getAttribute('data-acao') === acao) || null;
}

describe('Por ti › Entregáveis (sessões concluídas sem subida)', () => {
  test('coletarEntregaveis filtra conferir=true sem subida, ordena por conferir_em desc e aplica fallback', () => {
    const orq = {
      conversas: [
        { id: 101, titulo: 'Mais antiga', area: 'bot/suporte', resumo: 'Resumo antigo.', conferir: true, conferir_em: 1000, sessao: 's-101' },
        { id: 102, titulo: 'Sem resumo', area: 'corppane/ui', resumo: '', conferir: true, conferir_em: 3000, sessao: 's-102' },
        { id: 103, titulo: 'Com subida', area: 'bot/api', resumo: 'Subindo', conferir: true, conferir_em: 4000, subida: 55, sessao: 's-103' },
        { id: 104, titulo: 'Ja conferida', area: 'bot/api', resumo: 'Ok', conferir: false, conferir_em: null, sessao: 's-104' },
        { id: 105, titulo: 'Mais nova', area: 'coordenacao/chefe', resumo: 'Relatório final pronto.', conferir: true, conferir_em: 2000, sessao: 's-105' },
      ],
    };
    const itens = portiN3a.coletarEntregaveis({ orqEstado: orq, sessoes: [], conferidos: new Set() });
    assert.deepEqual(itens.map((x) => x.id), [102, 105, 101]);
    assert.equal(itens[0].resumo, 'Resposta pronta para conferir no chat.');
    assert.equal(itens[1].resumo, 'Relatório final pronto.');
  });

  test('sub-aba Entregáveis e seção em Tudo renderizam cartões, contadores, Abrir chat, Conferido e Conferir todos', async () => {
    const des = instalarDomFalso();
    const chamadas = [];
    const desfazerFetch = mockFetch(async (url, init) => {
      chamadas.push({ url, metodo: init.method || 'GET', headers: init.headers || {}, corpo: init.body ? JSON.parse(init.body) : null });
      if (url.includes('/api/v1/por-ti/')) return { status: 200, body: { ok: true, duvidas: [], avisos: [], envios: [], itens: [] } };
      if (url.includes('/api/orq/conversas/conferir-todas')) return { status: 200, body: { ok: true, marcadas: 1 } };
      return { status: 200, body: { ok: true } };
    });
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', papel: 'administrador', escopo_acesso: 'completo' };
      estado.sessoes.set('s-10', { sessao: 's-10', titulo: 'Verificação assinatura', agente: 'claude', funcionario: { slug: 'dev-bot', nome: 'Dev Bot' } });
      estado.sessoes.set('s-11', { sessao: 's-11', titulo: 'Auditoria multi-setor', agente: 'antigravity', funcionario: { slug: 'chefe', nome: 'Chefe' } });
      estado.orqEstado = {
        conversas: [
          { id: 10, sessao: 's-10', titulo: 'Verificação assinatura', area: 'bot/assinatura', resumo: '**Tudo ativo** sem precisar subir nada.', conferir: true, conferir_em: 1798033200000, agente: 'claude' },
          { id: 11, sessao: 's-11', titulo: 'Auditoria multi-setor', area: 'coordenacao/chefe', resumo: 'Relatório consolidado entregue com 3 ondas.', conferir: true, conferir_em: 1798033100000, agente: 'antigravity' },
        ],
        entregas: [],
        itens: [],
        duvidas: [],
      };

      const { raiz, v } = criarVistaPorTi();
      v.render();
      await esperarTicks();

      // Sub-aba Entregáveis vira chip em Ações e conta 2; Tudo (Ações) também soma os 2
      const abaEnt = v.chipsEls.get('entregaveis');
      assert.ok(abaEnt, 'chip entregaveis criado');
      assert.equal(abaEnt.cont.textContent, '2');
      assert.equal(v.abas.get('tudo').cont.textContent, '2');
      assert.equal(estado.n3aPorTi.entregaveis, 2);

      // Em Tudo: seção Entregáveis para conferir aparece e estado vazio some
      assert.ok(raiz.querySelector('[data-secao-porti="entregaveis"]'), 'seção entregáveis em Tudo');
      assert.equal(raiz.querySelectorAll('article[data-entregavel-conversa]').length, 2);
      assert.equal(raiz.querySelector('.vazio'), null, 'estado vazio removido quando há entregáveis');

      // chavesNaTela inclui os entregáveis
      const chavesTudo = portiN3a.chavesNaTela(v);
      assert.ok(chavesTudo.includes('ent:10') && chavesTudo.includes('ent:11'));

      // Abrir chat emite abrir-sessao e mantém o cartão até clicar em Conferido
      let aberta = null;
      const off = ouvir('abrir-sessao', (ev) => { aberta = ev; });
      clicar(acharBotao(acharCartao(raiz, 10), 'ent-abrir-chat'));
      off();
      assert.equal(aberta && aberta.sessao, 's-10');
      assert.equal(raiz.querySelectorAll('article[data-entregavel-conversa]').length, 2);

      // Ir para sub-aba Entregáveis
      v.definirSubvista('entregaveis');
      assert.equal(v.subvista, 'entregaveis');
      assert.equal(raiz.querySelectorAll('article[data-entregavel-conversa]').length, 2);
      assert.ok(acharBotao(raiz, 'ent-conferir-todos'), 'botão Conferir todos presente com >= 2 itens');

      // Marcar 1 como Conferido
      clicar(acharBotao(acharCartao(raiz, 10), 'ent-conferido'));
      await esperarTicks();
      const post1 = chamadas.find((c) => c.url.includes('/api/orq/conversas/conferir-todas'));
      assert.ok(post1, 'POST conferir-todas disparado');
      assert.equal(post1.headers['X-Nucleo-Acao'], '1');
      assert.deepEqual(post1.corpo, { ids: [10] });
      assert.equal(raiz.querySelectorAll('article[data-entregavel-conversa]').length, 1);
      assert.equal(v.chipsEls.get('entregaveis').cont.textContent, '1');
      assert.equal(estado.n3aPorTi.entregaveis, 1);

      // Recolocar mais 1 e testar Conferir todos
      estado.orqEstado.conversas.push({ id: 12, sessao: 's-12', titulo: 'Pesquisa rápida', area: 'seo', resumo: 'Diagnóstico pronto.', conferir: true, conferir_em: 1798033300000 });
      v.render();
      assert.equal(raiz.querySelectorAll('article[data-entregavel-conversa]').length, 2);
      clicar(acharBotao(raiz, 'ent-conferir-todos'));
      await esperarTicks();
      const postLote = chamadas.filter((c) => c.url.includes('/api/orq/conversas/conferir-todas')).at(-1);
      assert.deepEqual(postLote.corpo.ids.sort((a, b) => a - b), [11, 12]);
      assert.equal(raiz.querySelectorAll('article[data-entregavel-conversa]').length, 0);
      assert.ok(raiz.querySelector('[data-vazio="n3a-entregaveis"]'), 'estado vazio da sub-aba Entregáveis');
      assert.equal(v.chipsEls.get('entregaveis').cont.textContent, '0');
    } finally {
      await esperarTicks();
      desfazerFetch();
      des();
    }
  });

  test('rollback em erro de rede restaura o entregável e o contador', async () => {
    const des = instalarDomFalso();
    const desfazerFetch = mockFetch(async (url) => {
      if (url.includes('/api/v1/por-ti/')) return { status: 200, body: { ok: true, duvidas: [], avisos: [], envios: [], itens: [] } };
      if (url.includes('/api/orq/conversas/conferir-todas')) return { status: 500, body: { ok: false, erro: { codigo: 'interno', mensagem: 'falha simulada' } } };
      return { status: 200, body: { ok: true } };
    });
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', papel: 'administrador', escopo_acesso: 'completo' };
      estado.orqEstado = {
        conversas: [
          { id: 77, sessao: 's-77', titulo: 'Dúvida fiscal', area: 'nota/suporte', resumo: 'Explicação pronta.', conferir: true, conferir_em: 1798033200000 },
        ],
        entregas: [],
        itens: [],
        duvidas: [],
      };
      const { raiz, v } = criarVistaPorTi();
      v.definirSubvista('entregaveis');
      assert.equal(raiz.querySelectorAll('article[data-entregavel-conversa]').length, 1);

      clicar(acharBotao(raiz, 'ent-conferido'));
      await esperarTicks();

      assert.equal(raiz.querySelectorAll('article[data-entregavel-conversa]').length, 1, 'cartão restaurado após erro 500');
      assert.equal(v.chipsEls.get('entregaveis').cont.textContent, '1');
      assert.equal(estado.orqEstado.conversas[0].conferir, true);
    } finally {
      await esperarTicks();
      desfazerFetch();
      des();
    }
  });

  test('contarEntregaveisPendentes e badge de Por ti funcionam antes e depois de abrir Por ti', () => {
    const des = instalarDomFalso();
    try {
      limparEstado();
      const cPorti = document.createElement('span');
      cPorti.id = 'contador-porti';
      const mPorti = document.createElement('span');
      mPorti.id = 'mob-cont-porti';
      const abaPorti = document.createElement('button');
      abaPorti.id = 'aba-porti';
      document.body.append(cPorti, mPorti, abaPorti);

      estado.orqEstado = {
        conversas: [
          { id: 1, conferir: true, subida: null },
          { id: 2, conferir: true, subida: null },
          { id: 3, conferir: false, subida: null },
        ],
      };

      // Antes de Por ti publicar estado.n3aPorTi, conta direto do orqEstado
      assert.equal(lembMod.contarEntregaveisPendentes(), 2);

      lembMod.ligarCasca();
      const sb = Object.create(sidebarMod.Sidebar.prototype);
      sb.atualizarBadges();
      assert.equal(cPorti.hidden, false);
      assert.equal(cPorti.textContent, '2');
      assert.equal(mPorti.textContent, '2');

      // Depois de Por ti publicar entregaveis = 0, badge zera
      estado.n3aPorTi = { duvidas: 0, avisos: 0, envios: 0, entregaveis: 0, esperandoOk: 0 };
      sb.atualizarBadges();
      assert.equal(cPorti.hidden, true);
      assert.equal(cPorti.textContent, '0');
    } finally {
      des();
    }
  });

  test('resolverDestinoAviso leva /por-ti/entregaveis e /#duvidas legado de conclusão para Por ti › Entregáveis', () => {
    const dNovo = portiN3a.resolverDestinoAviso({ rota_destino: '/por-ti/entregaveis', titulo: 'Concluído: Análise' });
    assert.deepEqual(dNovo, { tipo: 'vista', vista: 'porti', subvista: 'entregaveis', rotulo: 'Ver entregável', rota: '/por-ti/entregaveis' });

    const dLegadoConc = portiN3a.resolverDestinoAviso({ rota_destino: '/#duvidas', origem_id: 'concluida-104679-123', titulo: 'Concluído: @dev-bot' });
    assert.deepEqual(dLegadoConc, { tipo: 'vista', vista: 'porti', subvista: 'entregaveis', rotulo: 'Ver entregável', rota: '/#duvidas' });

    const dLegadoConcComSessao = portiN3a.resolverDestinoAviso({ rota_destino: '/#duvidas', origem_id: 'concluida-104679-123', sessao: 'uuid-104679', titulo: 'Concluído: @dev-bot' });
    assert.deepEqual(dLegadoConcComSessao, { tipo: 'sessao', sessao: 'uuid-104679', rotulo: 'Abrir chat', rota: '/#duvidas' });

    const dLegadoDuv = portiN3a.resolverDestinoAviso({ rota_destino: '/#duvidas', origem_id: 'duvida-99', titulo: 'Dúvida aberta' });
    assert.deepEqual(dLegadoDuv, { tipo: 'vista', vista: 'porti', subvista: 'duvidas', rotulo: 'Abrir Dúvidas', rota: '/#duvidas' });
  });

  test('módulos lazy ficam dentro de 60 KiB gzip e passam na auditoria estática TW-16/PS-C4', () => {
    const lz = medirModulosLazy(WEB);
    assert.equal(lz.dentro, true, 'algum módulo lazy passou de 60 KiB');
    for (const a of lz.arquivos) {
      assert.ok(a.gzip <= ORCAMENTO_LAZY_KIB * 1024, `${a.arquivo}: ${a.gzip} B`);
    }
    const aud = auditar(WEB);
    assert.deepEqual(aud.violacoes, [], `violações TW-16/PS-C4: ${JSON.stringify(aud.violacoes)}`);
  });
});
