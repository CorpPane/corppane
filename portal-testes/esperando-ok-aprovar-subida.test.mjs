// Testes unitários: botão "Aprovar subida" em conversas "Esperando teu ok · Subir"
// (Por ti › Esperando teu ok, lista de Conversas e faixa da Conversa aberta) + atualização imediata
// do status ao enviar mensagem ou aprovar.
// Rodar: node --test portal-testes/esperando-ok-aprovar-subida.test.mjs

import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import { instalarDomFalso } from './dom-falso.mjs';

const desfazerDom = instalarDomFalso();
const domMod = await import(new URL('../crates/servico/web/ativos/js/dom.js', import.meta.url));
const estadoMod = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
const vistaPortiMod = await import(new URL('../crates/servico/web/ativos/js/lazy/vista-porti.js', import.meta.url));
const vistaConvMod = await import(new URL('../crates/servico/web/ativos/js/lazy/vista-conversas.js', import.meta.url));
const vistasMod = { VistaPorTi: vistaPortiMod.VistaPorTi, VistaConversas: vistaConvMod.VistaConversas };
const portiMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-porti.js', import.meta.url));
const lembMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-lembrete.js', import.meta.url));
const topoMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-topo-conversa.js', import.meta.url));
const subirOkMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-subir-ok.js', import.meta.url));
test.after(() => {
  estadoMod.emitir('estado-limpo');
  desfazerDom();
});

function prepararEstadoAdmin() {
  estadoMod.estado.sessoes.clear();
  estadoMod.estado.sessoesSituacao = 'ok';
  estadoMod.estado.orqDuvidas = [];
  estadoMod.estado.orqAvisos = [];
  estadoMod.estado.orqEstado = { entregas: [], lotes: [], conversas: [] };
  estadoMod.estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa', capacidades: { subir_aprovar: true } };
  estadoMod.estado.areaAtiva = 'trabalho';
  estadoMod.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', meu_papel: 'dono' }];
  estadoMod.estado.geracaoArea = 1;
  estadoMod.estado.somenteLeitura = false;
  estadoMod.estado.n3aPorTi = null;
}

function clicarConfirmarDialogo() {
  const dlg = document.body.querySelector('dialog');
  assert.ok(dlg, 'diálogo de confirmação deve abrir');
  const btOk = dlg.querySelector('button.primario') || dlg.querySelectorAll('button')[1];
  assert.ok(btOk, 'botão de confirmação no diálogo deve existir');
  btOk.dispatch('click');
}

describe('Aprovar subida em conversas Esperando teu ok', () => {
  test('Por ti › Esperando teu ok exibe detalhe e botão Aprovar subida que aprova entrega via lote + mandar', async () => {
    prepararEstadoAdmin();
    const entrega = {
      id: 2761,
      conversa_id: 106226,
      sessao: 'ses-nota-2761',
      produto: 'nota-do-afiliado',
      repo: 'CssEoCAO/nota-do-afiliado',
      branch: 'fix/nota-admin-vendedores-d1',
      sha: '68392dcd11111111111111111111111111111111',
      muda: 'Corrige filtro admin D1',
      sobe: 'release',
      migracao: '',
      estado: 'pronta',
    };
    estadoMod.estado.orqEstado = { entregas: [entrega], lotes: [], conversas: [] };
    estadoMod.estado.sessoes.set('ses-nota-2761', {
      sessao: 'ses-nota-2761',
      titulo: '@dev-nota · Filtro admin D1',
      agente: 'dev-nota',
      estado: 'livre',
      orq: {
        conversa_id: 106226,
        situacao: 'esperando',
        espera: 'Aprovação/subida da entrega #2761 na aba Subir',
        esperando_ok: true,
        motivo_espera: 'subir',
      },
    });

    const chamadas = [];
    const fetchAnt = globalThis.fetch;
    globalThis.fetch = async (url, opts = {}) => {
      const u = String(url);
      chamadas.push({ url: u, method: opts.method || 'GET', body: opts.body ? JSON.parse(opts.body) : null });
      if (u.includes('/api/orq/estado')) {
        return { ok: true, status: 200, headers: new Headers({ 'content-type': 'application/json' }), json: async () => ({ entregas: [entrega] }) };
      }
      if (u.includes('/api/orq/subidas/lotes/aprovar')) {
        return { ok: true, status: 201, headers: new Headers({ 'content-type': 'application/json' }), json: async () => ({ ok: true, lote_id: 501 }) };
      }
      if (u.includes('/api/orq/subidas/lotes/501/mandar')) {
        return { ok: true, status: 200, headers: new Headers({ 'content-type': 'application/json' }), json: async () => ({ ok: true }) };
      }
      return { ok: true, status: 200, headers: new Headers({ 'content-type': 'application/json' }), json: async () => ({ ok: true }) };
    };

    try {
      const raiz = domMod.h('div', { id: 'vista-porti' });
      const v = new vistasMod.VistaPorTi(raiz, {});
      portiMod.ligar(v);
      await new Promise((r) => setTimeout(r, 20));
      v.n3a.dados = { duvidas: [], avisos: [], envios: [], rotinas: [] };
      v.render();

      const card = raiz.querySelector('[data-esperando-ok-item="ent:2761"]');
      assert.ok(card, 'cartão da entrega pronta em Esperando teu ok');
      const btAprovar = card.querySelector('[data-acao="ok-aprovar-subida"]');
      assert.ok(btAprovar, 'botão Aprovar subida presente');
      assert.equal(btAprovar.textContent, 'Aprovar subida');

      btAprovar.dispatch('click');
      await Promise.resolve();
      clicarConfirmarDialogo();
      await new Promise((r) => setTimeout(r, 80));

      assert.ok(chamadas.some((c) => c.url.includes('/api/orq/subidas/lotes/aprovar') && c.body.entregas[0] === 2761), 'aprovou lote da entrega #2761');
      assert.ok(chamadas.some((c) => c.url.includes('/api/orq/subidas/lotes/501/mandar')), 'mandou lote #501 para subida');
      assert.equal(estadoMod.estado.sessoes.get('ses-nota-2761').orq.esperando_ok, false, 'sessão saiu de esperando_ok imediatamente');
      assert.equal(estadoMod.estado.sessoes.get('ses-nota-2761').orq.situacao, 'trabalhando', 'situação atualizou para trabalhando');
      assert.equal(raiz.querySelector('[data-esperando-ok-item="ent:2761"]'), null, 'cartão removido de Esperando teu ok');
    } finally {
      globalThis.fetch = fetchAnt;
    }
  });

  test('Conversa esperando ok pra subir SEM entrega pronta envia "Aprovado, pode subir." e limpa status', async () => {
    prepararEstadoAdmin();
    estadoMod.estado.sessoes.set('ses-chat-subir', {
      sessao: 'ses-chat-subir',
      titulo: '@dev-bot · Subir ajuste webhook',
      agente: 'dev-bot',
      estado: 'livre',
      orq: {
        conversa_id: 106300,
        situacao: 'esperando',
        espera: 'Aguardando teu ok para subir no Cloudflare',
        esperando_ok: true,
        motivo_espera: 'subir',
      },
    });

    const chamadas = [];
    const fetchAnt = globalThis.fetch;
    globalThis.fetch = async (url, opts = {}) => {
      chamadas.push({ url: String(url), method: opts.method || 'GET', body: opts.body ? JSON.parse(opts.body) : null });
      return { ok: true, status: 200, headers: new Headers({ 'content-type': 'application/json' }), json: async () => ({ ok: true }) };
    };

    try {
      const raiz = domMod.h('div', { id: 'vista-porti' });
      const v = new vistasMod.VistaPorTi(raiz, {});
      portiMod.ligar(v);
      await new Promise((r) => setTimeout(r, 20));
      v.n3a.dados = { duvidas: [], avisos: [], envios: [], rotinas: [] };
      v.render();

      const card = raiz.querySelector('[data-esperando-ok-item="ses:ses-chat-subir"]');
      assert.ok(card, 'cartão da sessão esperando subir');
      assert.match(card.querySelector('.n3a-ok-det')?.textContent || '', /Cloudflare/, 'detalhe exibe texto de espera');
      const btAprovar = card.querySelector('[data-acao="ok-aprovar-subida"]');
      assert.ok(btAprovar, 'botão Aprovar subida presente mesmo sem entrega cadastrada');

      btAprovar.dispatch('click');
      await Promise.resolve();
      clicarConfirmarDialogo();
      await new Promise((r) => setTimeout(r, 80));

      const envio = chamadas.find((c) => c.url.includes('/api/v1/sessoes/ses-chat-subir/mensagens'));
      assert.ok(envio, 'enviou mensagem de aprovação na sessão');
      assert.equal(envio.body.texto, 'Aprovado, pode subir.');
      assert.equal(estadoMod.estado.sessoes.get('ses-chat-subir').orq.esperando_ok, false);
      assert.equal(estadoMod.estado.sessoes.get('ses-chat-subir').orq.situacao, 'trabalhando');
    } finally {
      globalThis.fetch = fetchAnt;
    }
  });

  test('VistaConversas mostra botão Aprovar subida no cartão e Conversa aberta limpa faixa ao enviar mensagem', () => {
    prepararEstadoAdmin();
    lembMod.ligarCasca();
    const s = {
      sessao: 'ses-conv-subir',
      titulo: 'Subir ajuste CSS',
      agente: 'nerd-site',
      estado: 'livre',
      ultima_atividade: Date.now(),
      orq: {
        conversa_id: 106310,
        situacao: 'esperando',
        espera: 'Subir entrega na aba Subir',
        esperando_ok: true,
        motivo_espera: 'subir',
      },
    };
    estadoMod.estado.sessoes.set(s.sessao, s);

    // 1) Lista de Conversas
    const raizConv = domMod.h('div', { id: 'vista-conversas' });
    const vc = new vistasMod.VistaConversas(raizConv, {});
    vc.render();
    const btLista = raizConv.querySelector('[data-acao="conv-aprovar-subida"]');
    assert.ok(btLista && !btLista.hidden, 'cartão em Conversas exibe botão Aprovar subida');

    // 2) Faixa acima do compositor na Conversa aberta
    const raizChat = domMod.h('section',
      domMod.h('header.conv-topo', domMod.h('div.conv-linha', domMod.h('h2', 'Subir ajuste CSS'))),
      domMod.h('div.conv-comp'),
    );
    const convFalsa = {
      raiz: raizChat,
      sessao: s.sessao,
      info: { ...s, orq: { ...s.orq } },
      compositor: raizChat.querySelector('.conv-comp'),
      desligar: [],
      itens: [],
      destruida: false,
    };
    topoMod.ligarTopoConversa(convFalsa);
    const faixa = raizChat.querySelector('[data-n3a-subir-ok="1"]');
    assert.ok(faixa && !faixa.hidden, 'faixa de aprovação de subida visível acima do compositor');
    assert.ok(faixa.querySelector('[data-acao="conv-topo-aprovar-subida"]'), 'botão Aprovar subida presente na faixa');

    // 3) Ao enviar qualquer mensagem na conversa, o status atualiza imediatamente e a faixa/botão somem
    const mudou = subirOkMod.limparEsperaLocalAoEnviar(convFalsa);
    assert.equal(mudou, true, 'limparEsperaLocalAoEnviar atualizou status na hora');
    assert.equal(convFalsa.info.orq.situacao, 'trabalhando');
    assert.equal(convFalsa.info.orq.esperando_ok, false);
    assert.equal(estadoMod.estado.sessoes.get(s.sessao).orq.esperando_ok, false);
    assert.equal(faixa.hidden, true, 'faixa some imediatamente após envio');
  });

  test('Sem permissão subir_aprovar (somente leitura), botão Aprovar subida não aparece', async () => {
    prepararEstadoAdmin();
    estadoMod.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: true }];
    estadoMod.estado.sessoes.set('ses-ro', {
      sessao: 'ses-ro',
      titulo: 'Somente leitura',
      agente: 'dev',
      estado: 'livre',
      orq: { conversa_id: 106320, situacao: 'esperando', espera: 'Subir entrega', esperando_ok: true, motivo_espera: 'subir' },
    });
    const fetchAnt = globalThis.fetch;
    globalThis.fetch = async () => ({ ok: true, status: 200, headers: new Headers({ 'content-type': 'application/json' }), json: async () => ({ ok: true, duvidas: [], avisos: [], envios: [] }) });
    try {
      const raiz = domMod.h('div', { id: 'vista-porti' });
      const v = new vistasMod.VistaPorTi(raiz, {});
      portiMod.ligar(v);
      await new Promise((r) => setTimeout(r, 20));
      v.n3a.dados = { duvidas: [], avisos: [], envios: [], rotinas: [] };
      v.render();
      assert.equal(raiz.querySelector('[data-acao="ok-aprovar-subida"]'), null);
    } finally {
      globalThis.fetch = fetchAnt;
    }
  });
});
