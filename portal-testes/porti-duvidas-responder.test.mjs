// Regressão (#106047): responder dúvida em /por-ti não pode ressuscitar cópia congelada do núcleo
// nem engolir conflito HTTP 409 de pré-condição como se a dúvida já estivesse respondida.
// Rodar: node --test portal-testes/porti-duvidas-responder.test.mjs

import test, { describe, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { instalarDomFalso } from './dom-falso.mjs';

const desfazerDom = instalarDomFalso();
const domMod = await import(new URL('../crates/servico/web/ativos/js/dom.js', import.meta.url));
const estadoMod = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
const vistasMod = {
  ...(await import(new URL('../crates/servico/web/ativos/js/vistas.js', import.meta.url))),
  ...(await import(new URL('../crates/servico/web/ativos/js/lazy/vista-porti.js', import.meta.url))),
};
const portiMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-porti.js', import.meta.url));
const duvConvMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-duvida-conversa.js', import.meta.url));
const apiMod = await import(new URL('../crates/servico/web/ativos/js/api.js', import.meta.url));
test.after(() => {
  estadoMod.limparEstado();
  desfazerDom();
});

const { estado } = estadoMod;
const esperar = (ms) => new Promise((r) => setTimeout(r, ms));
const json = (corpo, status = 200) => new Response(JSON.stringify(corpo), { status, headers: { 'content-type': 'application/json' } });
const fetchOrig = globalThis.fetch;

function prepararEstado() {
  estadoMod.limparEstado();
  estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
  estado.areaAtiva = 'trabalho';
  estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: false, arquivada: false }];
  estado.permissoesSituacao = 'ok';
  estado.sessoesSituacao = 'ok';
  estado.orqDuvidas = [];
  estado.orqAvisos = [];
  estado.orqEstado = { itens: [], entregas: [] };
  vistasMod.rascunhosDuvida.clear();
  vistasMod.duvidasDescartadas.clear();
}

async function montarPorTi(listas = {}) {
  const chamadas = [];
  globalThis.fetch = async (url, opc = {}) => {
    const u = new URL(String(url), 'http://x');
    const metodo = opc.method || 'GET';
    chamadas.push({ metodo, pathname: u.pathname, corpo: opc.body ? JSON.parse(opc.body) : null });
    if (listas.resposta && metodo !== 'GET') return listas.resposta(u.pathname, opc);
    if (u.pathname === '/api/v1/por-ti/duvidas') return json({ ok: true, duvidas: listas.duvidas || [] });
    if (u.pathname === '/api/v1/por-ti/envios') return json({ ok: true, envios: listas.envios || [] });
    if (u.pathname === '/api/v1/por-ti/avisos') return json({ ok: true, itens: [], contadores: { nao_lidos_total: 0 } });
    return json({ ok: true });
  };
  const raiz = domMod.h('section');
  document.body.append(raiz);
  const v = new vistasMod.VistaPorTi(raiz, { aoRecarregar: () => Promise.resolve() });
  v.n3aDesfazerMs = 20;
  portiMod.ligar(v);
  await esperar(40);
  v.n3a.em = Date.now();
  if (Array.isArray(listas.duvidas)) {
    v.n3a.dados.duvidas = listas.duvidas;
    v.n3a.situacao.duvidas = 'ok';
  }
  v.definirSubvista('duvidas');
  return { raiz, v, chamadas };
}

beforeEach(() => {
  globalThis.fetch = fetchOrig;
  prepararEstado();
});

describe('Responder dúvidas sem ressurreição de cartão nem falso 409', () => {
  test('responder dúvida ORQ por opção sincroniza cópia congelada de /api/v1/por-ti/duvidas e não ressuscita cartão N3A', async () => {
    const dOrq = { id: 103099, conversa_id: 105367, pergunta: 'Usar AnyAPI?', estado: 'aberta', opcoes: ['Sim', 'Não'] };
    const dV1 = { id: '103099', conversa_id: 105367, pergunta: 'Usar AnyAPI?', opcoes: ['Sim', 'Não'], respondida: false, resumo: 'r1' };
    estado.orqDuvidas = [dOrq];

    const { raiz, chamadas } = await montarPorTi({
      duvidas: [dV1],
      resposta: (p) => {
        if (p === '/api/orq/duvidas/103099/responder') return json({ ok: true });
        return json({ ok: true });
      },
    });
    try {
      const cardOrq = raiz.querySelector('[data-duvida="103099"]');
      assert.ok(cardOrq, 'cartão ORQ aparece antes da resposta');
      assert.equal(raiz.querySelector('[data-duvida-n3a="103099"]'), null, 'cópia N3A fica deduplicada');

      const bt = cardOrq.querySelector('button[data-opcao-orq="Não"]');
      assert.ok(bt, 'botão de opção ORQ existe');
      bt.dispatch('click');
      await esperar(80);

      assert.equal(dOrq.respondida, true);
      assert.equal(dV1.respondida, true, 'cópia N3A congelada deve ser marcada como respondida');
      assert.equal(raiz.querySelector('[data-duvida="103099"]'), null, 'cartão ORQ some após resposta');
      assert.equal(raiz.querySelector('[data-duvida-n3a="103099"]'), null, 'cartão N3A NÃO pode ressuscitar após resposta');
      assert.equal(chamadas.filter((c) => c.pathname === '/api/orq/duvidas/103099/responder').length, 1);
    } finally {
      raiz.remove();
      estadoMod.limparEstado();
    }
  });

  test('409 de pré-condição em /api/orq/duvidas/{id}/responder NÃO fecha o cartão como já respondida', async () => {
    const dOrq = { id: 103120, conversa_id: 105367, pergunta: 'Confirmar?', estado: 'aberta', opcoes: ['Confirmar'] };
    estado.orqDuvidas = [dOrq];

    const { raiz } = await montarPorTi({
      resposta: (p) => {
        if (p === '/api/orq/duvidas/103120/responder') {
          return json({ ok: false, erro: { codigo: 'duvida.conflito', mensagem: 'A conversa dessa dúvida não está mais ao alcance.' } }, 409);
        }
        return json({ ok: true });
      },
    });
    try {
      const cardOrq = raiz.querySelector('[data-duvida="103120"]');
      assert.ok(cardOrq);
      const bt = cardOrq.querySelector('button[data-opcao-orq="Confirmar"]');
      assert.ok(bt);
      bt.dispatch('click');
      await esperar(80);

      assert.equal(dOrq.respondida, undefined, 'dúvida não pode ser marcada como respondida em 409 de pré-condição');
      assert.equal(dOrq.estado, 'aberta');
      assert.ok(raiz.querySelector('[data-duvida="103120"]'), 'cartão continua visível para a pessoa ver o erro');
      assert.equal(bt.disabled, false, 'botão volta a ficar habilitado após erro');
    } finally {
      raiz.remove();
      estadoMod.limparEstado();
    }
  });

  test('conflitoDuvidaJaEncerrada distingue dúvida já respondida de conflitos de pré-condição', () => {
    const eJa = new apiMod.ErroApi(409, { codigo: 'duvida.ja_respondida', mensagem: 'Essa dúvida já foi respondida.' });
    const eResolvida = new apiMod.ErroApi(409, { codigo: 'duvida.conflito', mensagem: 'Essa dúvida já foi resolvida.' });
    const eAlcance = new apiMod.ErroApi(409, { codigo: 'duvida.conflito', mensagem: 'A conversa dessa dúvida não está mais ao alcance.' });
    const eResumo = new apiMod.ErroApi(409, { codigo: 'duvida.resumo_divergente', mensagem: 'A dúvida não é mais a que a tela mostrou: recarregue e confira antes de responder.' });
    const eFiscal = new apiMod.ErroApi(409, { codigo: 'duvida.conflito', mensagem: 'Esta ação do Fiscal de Subidas exige o botão próprio na tela (/api/orq/subidas/fiscal/executar).' });
    const eUsuario = new apiMod.ErroApi(409, { codigo: 'duvida.conflito', mensagem: 'Sua conta não tem usuário local configurado para executar rotinas.' });

    assert.equal(duvConvMod.conflitoDuvidaJaEncerrada(eJa), true);
    assert.equal(duvConvMod.conflitoDuvidaJaEncerrada(eResolvida), true);
    assert.equal(duvConvMod.conflitoDuvidaJaEncerrada(eAlcance), false);
    assert.equal(duvConvMod.conflitoDuvidaJaEncerrada(eResumo), false);
    assert.equal(duvConvMod.conflitoDuvidaJaEncerrada(eFiscal), false);
    assert.equal(duvConvMod.conflitoDuvidaJaEncerrada(eUsuario), false);
  });

  test('cartão N3A com modo fiscal-acao executa /api/orq/subidas/fiscal/executar ao clicar na opção', async () => {
    const dFiscal = {
      id: '103105',
      conversa_id: 105351,
      pergunta: 'Retirar #2538?',
      origem: 'so-fiscal-subidas',
      modo: 'fiscal-acao',
      opcoes: ['Retirar #2538'],
      dados: JSON.stringify({ acoes: [{ rotulo: 'Retirar #2538', acao: 'retirar', entregas: [2538] }] }),
      respondida: false,
      resumo: 'rf1',
    };

    const { raiz, chamadas } = await montarPorTi({
      duvidas: [dFiscal],
      resposta: (p) => {
        if (p === '/api/orq/subidas/fiscal/executar') return json({ ok: true, resumo: 'Entregas #2538 retiradas da fila.' });
        return json({ ok: false, erro: { codigo: 'duvida.conflito', mensagem: 'rota errada' } }, 409);
      },
    });
    try {
      const cardN3a = raiz.querySelector('[data-duvida-n3a="103105"]');
      assert.ok(cardN3a, 'cartão N3A existe');
      const bt = cardN3a.querySelector('button[data-opcao="Retirar #2538"]');
      assert.ok(bt, 'botão fiscal no cartão N3A existe');
      bt.dispatch('click');
      await esperar(80);

      assert.equal(dFiscal.respondida, true);
      assert.equal(dFiscal.estado, 'entregue');
      assert.equal(chamadas.filter((c) => c.pathname === '/api/orq/subidas/fiscal/executar').length, 1);
      assert.equal(chamadas.filter((c) => c.pathname.endsWith('/responder')).length, 0);
    } finally {
      raiz.remove();
      estadoMod.limparEstado();
    }
  });

  test('sair do Por ti (podar) ou trocar sub-aba antes de 3 s faz flush imediato da resposta e impede ressurreição por snapshot atrasado', async () => {
    const dOrq = { id: 103306, conversa_id: 104345, pergunta: 'Confirmar pausa do anúncio?', estado: 'aberta', opcoes: ['Pausar agora', 'Manter'] };
    estado.orqDuvidas = [dOrq];

    const { raiz, v, chamadas } = await montarPorTi({
      resposta: (p) => {
        if (p === '/api/orq/duvidas/103306/responder') return json({ ok: true });
        return json({ ok: true });
      },
    });
    try {
      v.n3aDesfazerMs = 3000;
      const cardOrq = raiz.querySelector('[data-duvida="103306"]');
      assert.ok(cardOrq, 'cartão ORQ aparece');
      const bt = cardOrq.querySelector('button[data-opcao-orq="Pausar agora"]');
      assert.ok(bt);
      bt.dispatch('click');
      assert.equal(cardOrq.getAttribute('data-desfazer-ativo'), '1', 'cartão ORQ protegido contra clobber durante contagem');
      assert.equal(chamadas.filter((c) => c.pathname === '/api/orq/duvidas/103306/responder').length, 0, 'nenhum POST antes do flush');

      // Pessoa sai da aba /por-ti antes dos 3 s -> flush imediato (sem perder o clique)
      v.podar();
      await esperar(40);
      assert.equal(chamadas.filter((c) => c.pathname === '/api/orq/duvidas/103306/responder').length, 1, 'podar disparou o POST na hora');

      // Mesmo se chegar um snapshot atrasado com a dúvida ainda aberta, respostaDuvida segura por 60 s
      estado.orqDuvidas = [{ id: 103306, conversa_id: 104345, pergunta: 'Confirmar pausa do anúncio?', estado: 'aberta', opcoes: ['Pausar agora', 'Manter'] }];
      v.render();
      assert.equal(raiz.querySelector('[data-duvida="103306"]'), null, 'snapshot atrasado não ressuscita dúvida já respondida');
    } finally {
      raiz.remove();
      estadoMod.limparEstado();
    }
  });
});
