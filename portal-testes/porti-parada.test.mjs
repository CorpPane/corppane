// Por ti aberto não muda sozinho (Leo, #104982): com a aba aberta e itens na tela, o que chega de fora
// (SSE, recarga, outro aparelho) só acende o "Atualizar" com o número de itens novos da sub-aba. A lista
// muda ao atualizar (botão ou "Recarregar" do menu da aba), ao reabrir a aba, ao trocar de sub-aba ou
// quando a pessoa age num item. Escondida ou vazia, a vista segue em dia. Logo depois de abrir, o que a
// abertura pediu ainda entra, se a pessoa não mexeu. A lógica mora em lazy/n3a-porti.js (pararLista);
// vistas.js só passa o que vem de fora por `fora()` e o "Recarregar" por `atualizar()`.
// Rodar: node --test portal-testes/porti-parada.test.mjs

import test, { describe, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { instalarDomFalso } from './dom-falso.mjs';

const desfazerDom = instalarDomFalso();
const domMod = await import(new URL('../crates/servico/web/ativos/js/dom.js', import.meta.url));
const estadoMod = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
const vistasMod = {
  ...(await import(new URL('../crates/servico/web/ativos/js/vistas.js', import.meta.url))),
  ...(await import(new URL('../crates/servico/web/ativos/js/lazy/vista-porti.js', import.meta.url))),
};
const portiMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-porti.js', import.meta.url));
test.after(() => desfazerDom());

const { estado, emitir } = estadoMod;
const esperar = (ms) => new Promise((r) => setTimeout(r, ms));
const json = (corpo, status = 200) => new Response(JSON.stringify(corpo), { status, headers: { 'content-type': 'application/json' } });
const fetchOrig = globalThis.fetch;

/** Rotas do núcleo (GET /api/v1/por-ti/*) com as listas de `listas`; `listas.resposta` atende o que não é GET. */
function servidor(listas) {
  globalThis.fetch = async (url, opc = {}) => {
    const u = new URL(String(url), 'http://x');
    if (listas.resposta && (opc.method || 'GET') !== 'GET') return listas.resposta(u.pathname);
    if (u.pathname === '/api/v1/por-ti/duvidas') return json({ ok: true, duvidas: listas.duvidas || [] });
    if (u.pathname === '/api/v1/por-ti/envios') return json({ ok: true, envios: listas.envios || [] });
    if (u.pathname === '/api/v1/por-ti/avisos') return json({ ok: true, itens: [], contadores: { nao_lidos_total: 0 } });
    return json({ ok: true });
  };
}

function prepararEstado() {
  estadoMod.limparEstado();
  estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
  estado.areaAtiva = 'trabalho';
  estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: false, arquivada: false }];
  estado.permissoesSituacao = 'ok';
  estado.sessoesSituacao = 'ok';
  estado.orqDuvidas = [];
  estado.orqAvisos = [];
  estado.orqEstado = { itens: [], entregas: [] };
}

/** VistaPorTi com o núcleo ligado (como no portal) e a primeira carga do núcleo já desenhada. */
async function montarPorTi({ aoRecarregar, listas = {} } = {}) {
  servidor(listas);
  const raiz = domMod.h('section');
  document.body.append(raiz);
  const v = new vistasMod.VistaPorTi(raiz, { aoRecarregar: aoRecarregar || (() => Promise.resolve()) });
  portiMod.ligar(v);
  await esperar(80);
  return { raiz, v };
}

/** O que o main.js faz quando a pessoa abre (ou reabre) a aba Por ti. */
const abrir = (v) => v.definirSubvista(v.subvista);
const duvida = (id, pergunta) => ({ id, pergunta, estado: 'aberta', opcoes: ['Sim', 'Não'] });
const temDuvida = (raiz, id) => !!raiz.querySelector(`[data-duvida="${id}"]`);
const novas = (v) => (v.contNovas.hidden ? 0 : Number(v.contNovas.textContent));

/** A pessoa mexe na aba depois de aberta (o relógio anda para o gesto ficar depois da abertura). */
async function mexer(raiz, ev = 'pointermove') {
  await esperar(2);
  raiz.dispatch(ev);
}

beforeEach(() => {
  globalThis.fetch = fetchOrig;
  prepararEstado();
  vistasMod.rascunhosDuvida.clear();
  vistasMod.duvidasDescartadas.clear();
});

describe('Por ti aberto não muda sozinho', () => {
  test('o botão Atualizar fica no cabeçalho da aba, sem número', async () => {
    const { raiz, v } = await montarPorTi();
    try {
      const bt = raiz.querySelector('.vista-cab').querySelector('[data-acao="porti-atualizar"]');
      assert.equal(bt, v.btAtualizar);
      assert.equal(novas(v), 0);
      assert.equal(bt.getAttribute('aria-label'), 'Atualizar');
    } finally {
      raiz.remove();
    }
  });

  test('aberto com itens e a pessoa mexendo: o que chega só acende o Atualizar, e o texto digitado fica', async () => {
    const { raiz, v } = await montarPorTi();
    try {
      estado.orqDuvidas = [duvida(1, 'Qual porta usar?')];
      abrir(v);
      assert.ok(temDuvida(raiz, 1));
      const campo = raiz.querySelector('[data-duvida="1"]').querySelector('input.campo');
      campo.focus();
      campo.value = 'usar a 8080';
      campo.dispatch('input');
      await mexer(raiz, 'keydown');

      estado.orqDuvidas = [duvida(2, 'Pode subir agora?'), duvida(1, 'Qual porta usar?')];
      emitir('orq-estado');
      emitir('sessao', { sessao: 'x' });
      await esperar(60);

      assert.equal(temDuvida(raiz, 2), false, 'a dúvida nova não entrou sozinha');
      const campoDepois = raiz.querySelector('[data-duvida="1"]').querySelector('input.campo');
      assert.equal(campoDepois, campo, 'o mesmo campo segue na tela');
      assert.equal(campoDepois.value, 'usar a 8080', 'o que a pessoa digitou ficou');
      assert.equal(document.activeElement, campo, 'o foco não saiu do campo');
      assert.equal(novas(v), 1, 'o Atualizar mostra 1 item novo');
      assert.equal(v.btAtualizar.getAttribute('aria-label'), 'Atualizar: 1 item novo');

      v.btAtualizar.dispatch('click');
      await esperar(10);
      assert.ok(temDuvida(raiz, 2), 'Atualizar traz a dúvida nova');
      assert.equal(novas(v), 0, 'e apaga o número');
      assert.equal(raiz.querySelector('[data-duvida="1"]').querySelector('input.campo').value, 'usar a 8080', 'o rascunho sobrevive ao Atualizar');
    } finally {
      raiz.remove();
    }
  });

  test('o que saiu noutro lugar fica na tela até atualizar e não conta como novo', async () => {
    const { raiz, v } = await montarPorTi();
    try {
      estado.orqDuvidas = [duvida(1, 'A'), duvida(2, 'B')];
      abrir(v);
      await mexer(raiz);
      estado.orqDuvidas = [duvida(2, 'B')];
      emitir('orq-estado');
      await esperar(60);
      assert.ok(temDuvida(raiz, 1), 'o cartão não sumiu embaixo da pessoa');
      assert.equal(novas(v), 0);
      v.atualizar();
      await esperar(10);
      assert.equal(temDuvida(raiz, 1), false, 'some ao atualizar');
    } finally {
      raiz.remove();
    }
  });

  test('passado o tempo de abrir, mesmo sem mexer, a lista também fica parada', async () => {
    const { raiz, v } = await montarPorTi();
    try {
      estado.orqDuvidas = [duvida(1, 'A')];
      abrir(v);
      v.parada.abertaEm -= portiMod.JANELA_ABERTURA_MS + 1;
      estado.orqDuvidas = [duvida(1, 'A'), duvida(2, 'B')];
      emitir('orq-estado');
      await esperar(60);
      assert.equal(temDuvida(raiz, 2), false);
      assert.equal(novas(v), 1);
    } finally {
      raiz.remove();
    }
  });

  test('logo depois de abrir, sem a pessoa mexer, o que chega ainda entra; mexeu, para', async () => {
    const { raiz, v } = await montarPorTi();
    try {
      estado.orqDuvidas = [duvida(1, 'A')];
      abrir(v);
      estado.orqDuvidas = [duvida(1, 'A'), duvida(2, 'B')];
      emitir('orq-estado');
      await esperar(60);
      assert.ok(temDuvida(raiz, 2), 'chegou na janela da abertura: entra');

      await mexer(raiz, 'pointermove');
      estado.orqDuvidas = [duvida(1, 'A'), duvida(2, 'B'), duvida(3, 'C')];
      emitir('orq-estado');
      await esperar(60);
      assert.equal(temDuvida(raiz, 3), false, 'passar o mouse já segura a lista');
      assert.equal(novas(v), 1);
    } finally {
      raiz.remove();
    }
  });

  test('escondida, segue em dia; reabrir mostra tudo', async () => {
    const { raiz, v } = await montarPorTi();
    try {
      estado.orqDuvidas = [duvida(1, 'A')];
      abrir(v);
      await mexer(raiz, 'pointerdown');
      raiz.hidden = true;
      estado.orqDuvidas = [duvida(1, 'A'), duvida(2, 'B')];
      emitir('orq-estado');
      await esperar(60);
      assert.ok(temDuvida(raiz, 2), 'escondida, desenha (ninguém está olhando)');
      assert.equal(novas(v), 0);
      raiz.hidden = false;
      estado.orqDuvidas = [duvida(1, 'A'), duvida(2, 'B'), duvida(3, 'C')];
      abrir(v);
      assert.ok(temDuvida(raiz, 3), 'reabrir a aba atualiza');
    } finally {
      raiz.remove();
    }
  });

  test('vazia, o primeiro item entra sozinho (nada na tela para mudar de lugar)', async () => {
    const { raiz, v } = await montarPorTi();
    try {
      abrir(v);
      await mexer(raiz, 'pointerdown');
      assert.equal(raiz.querySelector('.porti-item'), null);
      estado.orqDuvidas = [duvida(7, 'Primeira')];
      emitir('orq-estado');
      await esperar(60);
      assert.ok(temDuvida(raiz, 7));
    } finally {
      raiz.remove();
    }
  });

  test('trocar de sub-aba atualiza; trocar de área limpa a tela da área anterior', async () => {
    const { raiz, v } = await montarPorTi();
    try {
      estado.orqDuvidas = [duvida(1, 'A')];
      abrir(v);
      await mexer(raiz, 'pointerdown');
      estado.orqDuvidas = [duvida(1, 'A'), duvida(2, 'B')];
      emitir('orq-estado');
      await esperar(60);
      assert.equal(novas(v), 1);
      v.definirSubvista('duvidas');
      assert.ok(temDuvida(raiz, 2));
      assert.equal(novas(v), 0);
      estadoMod.iniciarTrocaArea('outra');
      assert.equal(raiz.querySelector('.porti-item'), null, 'nada da área anterior fica');
      assert.equal(novas(v), 0);
    } finally {
      raiz.remove();
    }
  });

  test('o número conta só o que a sub-aba aberta mostra', async () => {
    const { raiz, v } = await montarPorTi();
    try {
      estado.sessoes.set('s1', { sessao: 's1', estado: 'erro', titulo: 'Caiu no meio', agente: 'front' });
      v.definirSubvista('paradas');
      assert.ok(raiz.querySelector('[data-sessao="s1"]'));
      await mexer(raiz, 'pointerdown');

      estado.orqDuvidas = [duvida(9, 'Fica na sub-aba Dúvidas')];
      emitir('orq-estado');
      await esperar(60);
      assert.equal(novas(v), 0, 'dúvida nova não aparece em Paradas: o botão não acende');

      estado.sessoes.set('s2', { sessao: 's2', estado: 'parada_no_limite', titulo: 'Parou no limite', agente: 'back' });
      emitir('sessoes-lista');
      await esperar(60);
      assert.equal(raiz.querySelector('[data-sessao="s2"]'), null, 'a conversa parada nova não entrou sozinha');
      assert.equal(novas(v), 1);
    } finally {
      raiz.remove();
    }
  });

  test('Atualizar busca de novo e mostra o que a busca trouxe; se a pessoa agiu no meio, só avisa', async () => {
    let chegar = null;
    const { raiz, v } = await montarPorTi({
      aoRecarregar: () => new Promise((r) => { chegar = () => { emitir('orq-estado'); r(); }; }),
    });
    try {
      estado.orqDuvidas = [duvida(1, 'A')];
      abrir(v);
      await mexer(raiz, 'pointerdown');

      await esperar(2);
      v.btAtualizar.dispatch('click');
      assert.equal(v.btAtualizar.getAttribute('aria-busy'), 'true');
      await mexer(raiz, 'pointermove'); // passar o mouse não segura o resultado do Atualizar
      estado.orqDuvidas = [duvida(1, 'A'), duvida(2, 'B')];
      chegar();
      await esperar(60);
      assert.ok(temDuvida(raiz, 2), 'o que a busca trouxe entrou');
      assert.equal(v.btAtualizar.getAttribute('aria-busy'), null);
      assert.equal(novas(v), 0);

      await esperar(2);
      v.btAtualizar.dispatch('click');
      await mexer(raiz, 'keydown'); // começou a escrever enquanto buscava
      estado.orqDuvidas = [duvida(1, 'A'), duvida(2, 'B'), duvida(3, 'C')];
      chegar();
      await esperar(60);
      assert.equal(temDuvida(raiz, 3), false, 'a pessoa já estava usando a aba: não muda');
      assert.equal(novas(v), 1, 'mas o Atualizar avisa');
    } finally {
      raiz.remove();
    }
  });
});

describe('Por ti aberto não muda sozinho · núcleo', () => {
  const nd = (id) => ({ id, titulo: `Dúvida ${id}`, pergunta: `Pergunta ${id}?`, resumo: `resumo-${id}`, opcoes: [] });
  const temNd = (raiz, id) => !!raiz.querySelector(`[data-duvida-n3a="${id}"]`);

  test('recarga com a lista parada: não redesenha, o selo segue contando e o Atualizar mostra a nova', async () => {
    const listas = { duvidas: [nd('a')] };
    const { raiz, v } = await montarPorTi({ listas });
    try {
      assert.ok(temNd(raiz, 'a'), 'a dúvida do núcleo entrou ao abrir');
      await mexer(raiz, 'pointerdown');

      listas.duvidas = [nd('b'), nd('a')];
      emitir('n3a-porti', { nome: 'por_ti.duvida' });
      await esperar(60);
      assert.equal(temNd(raiz, 'b'), false, 'não entrou sozinha');
      assert.equal(estado.n3aPorTi.duvidas, 2, 'o selo do menu e o sino seguem ao vivo');
      assert.equal(novas(v), 1);

      v.btAtualizar.dispatch('click');
      await esperar(60);
      assert.ok(temNd(raiz, 'b'), 'Atualizar traz a dúvida do núcleo');
      assert.equal(novas(v), 0);
    } finally {
      raiz.remove();
    }
  });

  test('"Tentar novamente" redesenha mesmo com a lista parada (foi a pessoa que pediu)', async () => {
    const listas = { duvidas: [nd('a')] };
    const { raiz, v } = await montarPorTi({ listas });
    try {
      await mexer(raiz, 'pointerdown');
      listas.duvidas = [nd('a'), nd('c')];
      await portiMod.carregar(v, true, { daPessoa: true });
      await esperar(5);
      assert.ok(temNd(raiz, 'c'));
    } finally {
      raiz.remove();
    }
  });

  test('resumo divergente (a dúvida mudou desde que a tela abriu) não vira "já respondida"', async () => {
    const listas = {
      duvidas: [nd('a')],
      resposta: () => json({ ok: false, erro: { codigo: 'duvida.resumo_divergente', mensagem: 'A dúvida não é mais a que a tela mostrou: recarregue e confira antes de responder.' } }, 409),
    };
    const { raiz, v } = await montarPorTi({ listas });
    try {
      const cartao = raiz.querySelector('[data-duvida-n3a="a"]');
      const campo = cartao.querySelector('input.campo');
      campo.value = 'pode';
      campo.dispatch('input');
      cartao.querySelector('[data-acao="duvida-responder"]').dispatch('click');
      await esperar(80);
      assert.ok(temNd(raiz, 'a'), 'o cartão fica');
      assert.equal(v.n3a.dados.duvidas[0].respondida, undefined, 'não foi marcada como respondida');
      const alerta = raiz.querySelector('[data-duvida-n3a="a"]').querySelector('[role="alert"]');
      assert.match(alerta.textContent, /recarregue e confira/);
    } finally {
      raiz.remove();
    }
  });
});

describe('Por ti aberto não muda sozinho · casca', () => {
  test('sem o núcleo ligado, a VistaPorTi segue desenhando o que chega (fora() é a render)', async () => {
    const raiz = domMod.h('section');
    document.body.append(raiz);
    try {
      const v = new vistasMod.VistaPorTi(raiz, { aoRecarregar: () => 'buscou' });
      estado.orqDuvidas = [duvida(1, 'A')];
      v.render();
      await mexer(raiz, 'pointerdown');
      estado.orqDuvidas = [duvida(1, 'A'), duvida(2, 'B')];
      emitir('orq-estado');
      assert.ok(temDuvida(raiz, 2));
      assert.equal(v.atualizar(), 'buscou', 'atualizar() da base é o aoRecarregar');
    } finally {
      raiz.remove();
    }
  });

  test('reabrir a aba passa pela sub-aba e o "Recarregar" do menu da aba usa o Atualizar', () => {
    const main = readFileSync(new URL('../crates/servico/web/ativos/js/main.js', import.meta.url), 'utf8');
    const lazy = readFileSync(new URL('../crates/servico/web/ativos/js/lazy/vistas-lazy.js', import.meta.url), 'utf8');
    assert.match(main, /inst\.definirSubvista\(aba\.subvista \|\| inst\.subvista\)/);
    assert.match(main, /if \(vistas && vistas\.porti\) vistas\.porti\.atualizar\(\)/);
    assert.match(main, /aoRecarregarPorTi: \(\) => Promise\.allSettled\(\[recarregarPendentes\(\), carregarOrqEstado\(\)\]\)/);
    assert.match(lazy, /new m\.VistaPorTi\(raiz, \{ aoRecarregar: dep\.aoRecarregarPorTi \}\)/);
  });
});
