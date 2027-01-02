// CorpPane · Suíte unitária das duas limpezas do #102844:
// - "Limpar chats antigos" (lazy/orq-conversas.js): grupos sem chat repetido, prévia que não escreve nada, só conclui o
//   que segue parado, falha no meio, servidor sem a rota (404) sem abrir chat de correção.
// - "Marcar todos como lidos" (lazy/n3a-porti.js): o texto da pergunta, aviso que chega com ela aberta, sobra no
//   contador do servidor, conta só de apps e falha no pedido.
// A prova no navegador é a porti-limpeza-playwright.mjs.

import { test, describe, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';

import { instalarDomFalso } from './dom-falso.mjs';

const js = (rel) => new URL(`../crates/servico/web/ativos/js/${rel}`, import.meta.url);
const assentar = async (n = 12) => { for (let i = 0; i < n; i++) await new Promise((r) => setTimeout(r, 0)); };
const json = (corpo, status = 200) => new Response(JSON.stringify(corpo), { status, headers: { 'content-type': 'application/json' } });
const erro = (status, codigo, mensagem) => json({ ok: false, erro: { codigo, mensagem } }, status);
const faixa = (n, desde, extra = {}) => Array.from({ length: n }, (_, i) => ({ id: desde + i, titulo: `Chat ${desde + i}`, situacao: 'parou', ...extra }));

let E, api, vistas, lemb, chats, porti;
let desinstalar, fetchOrig;

before(async () => {
  desinstalar = instalarDomFalso();
  fetchOrig = globalThis.fetch;
  E = await import(js('estado.js'));
  api = await import(js('api.js'));
  vistas = {
    ...(await import(js('vistas.js'))),
    ...(await import(js('lazy/vista-porti.js'))),
    ...(await import(js('lazy/vista-conversas.js'))),
  };
  lemb = await import(js('lazy/n3a-lembrete.js'));
  chats = await import(js('lazy/orq-conversas.js'));
  porti = await import(js('lazy/n3a-porti.js'));
});

after(async () => {
  E.limparEstado();
  await new Promise((r) => setTimeout(r, 130)); // as listas agendam desenho (50 e 100 ms), e ele precisa do DOM
  globalThis.fetch = fetchOrig;
  desinstalar();
});

function logar({ escopo = 'completo', somenteLeitura = false } = {}) {
  E.limparEstado();
  document.body.replaceChildren();
  const avisos = document.createElement('div');
  avisos.id = 'avisos';
  document.body.append(avisos);
  E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: escopo, capacidades: {} };
  E.estado.areaAtiva = 'trabalho';
  E.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', papel: 'dono', somente_leitura: somenteLeitura, arquivada: false }];
}

const flutuantes = () => document.getElementById('avisos').childNodes.map((n) => n.textContent);
const dialogo = () => document.querySelector('dialog[open]');
const clicar = (el) => el.dispatch('click');

/** A rota do lote em memória. `falhar(corpo, n)` pode responder no lugar dela. */
function servidorDeChats(lista, falhar = () => null) {
  const srv = { lista, pedidos: [], falhar };
  globalThis.fetch = async (url, opc = {}) => {
    const corpo = JSON.parse(opc.body);
    srv.pedidos.push({ url: String(url), metodo: opc.method, cab: opc.headers, corpo });
    const pronta = await srv.falhar(corpo, srv.pedidos.length);
    if (pronta) return pronta;
    const abertos = srv.lista.filter((c) => c.situacao !== 'concluida');
    const alvo = corpo.modo === 'ids'
      ? corpo.ids.map((id) => abertos.find((c) => c.id === id)).filter(Boolean)
      : abertos.filter((c) => (corpo.modo === 'legadas' ? c.id < 10000 : !c.andou));
    const amostra = alvo.slice(0, 50).map(({ id, titulo, situacao }) => ({ id, titulo, situacao }));
    if (!corpo.dry_run) for (const c of alvo) c.situacao = 'concluida';
    return json({ ok: true, dry_run: corpo.dry_run, total: alvo.length, concluidas: corpo.dry_run ? 0 : alvo.length, ids: alvo.map((c) => c.id), amostra });
  };
  srv.escritas = () => srv.pedidos.filter((p) => p.corpo.dry_run !== true).map((p) => p.corpo);
  return srv;
}

describe('Limpar chats antigos (orq-conversas.js)', () => {
  beforeEach(() => logar());

  test('agruparPrevia não repete chat, põe quem espera algo à parte e desmarcado, e conta quem ficou de fora', () => {
    const { grupos, fora } = chats.agruparPrevia({
      legadas: { ids: [1, 2, 3], amostra: [{ id: 1, titulo: 'a' }, { id: 2, titulo: 'b' }, { id: 3, titulo: 'c' }] },
      parados: { ids: [1, 2, 20000, 20001, 20002] },
      detalhes: [{ id: 20000, situacao: 'parou' }, { id: 20001, situacao: 'esperando' }, { id: 20002, situacao: 'trabalhando' }],
    });
    assert.deepEqual(grupos.map((g) => [g.id, g.ids, g.marcado]), [
      ['antigos', [1, 2], true],
      ['parados', [20002, 20000], true], // o mais novo primeiro
      ['esperando', [20001], false],
    ]);
    assert.deepEqual(grupos[0].amostra.map((c) => c.id), [1, 2], 'o 3 tem mensagem agendada ou andou há pouco: não aparece');
    assert.equal(fora, 1);
    assert.deepEqual(chats.agruparPrevia({ legadas: {}, parados: {}, detalhes: [] }), { grupos: [], fora: 0 });
  });

  test('pedirLote: 404 não vira erro de tela (o auto-erro abriria um chat), 500 vira, e 401 leva ao login', async () => {
    const telas = [];
    const soltar = E.ouvir('erro-tela', (e) => telas.push(e.status));
    let login = 0;
    api.aoReceber401(() => { login++; });
    try {
      const srv = servidorDeChats(faixa(2, 1));
      const r = await chats.pedirLote({ modo: 'legadas', dry_run: true });
      assert.deepEqual(r.ids, [1, 2]);
      const [p] = srv.pedidos;
      assert.equal(p.url, '/api/orq/conversas/concluir-lote');
      assert.equal(p.metodo, 'POST');
      assert.equal(p.cab['X-Nucleo-Acao'], '1');
      assert.match(p.cab['Idempotency-Key'], api.RE_CHAVE);

      srv.falhar = () => erro(404, 'recurso.nao_encontrado', 'Rota desconhecida.');
      await assert.rejects(chats.pedirLote({ modo: 'legadas', dry_run: true }), (e) => e.status === 404);
      assert.deepEqual(telas, []);

      srv.falhar = () => erro(500, 'interno', 'boom');
      await assert.rejects(chats.pedirLote({ modo: 'legadas', dry_run: true }), (e) => e.status === 500 && e.codigo === 'interno');
      assert.deepEqual(telas, [500]);

      srv.falhar = () => erro(401, 'acesso.nao_autenticado', 'Entre de novo.');
      await assert.rejects(chats.pedirLote({ modo: 'legadas', dry_run: true }), (e) => e.status === 401);
      assert.equal(login, 1);

      globalThis.fetch = async () => { throw new TypeError('Failed to fetch'); };
      await assert.rejects(chats.pedirLote({ modo: 'legadas', dry_run: true }), (e) => e.status === 0 && e.rede === true);
      assert.deepEqual(telas, [500], 'sem rede não é erro para corrigir');
    } finally {
      api.aoReceber401(() => {});
      if (typeof soltar === 'function') soltar();
    }
  });

  test('concluirParados confere de novo na hora e manda só quem segue parado, em lotes de 500', async () => {
    const srv = servidorDeChats(faixa(1201, 1));
    srv.lista[0].andou = true; // alguém escreveu no chat 1 depois da prévia
    const ids = srv.lista.map((c) => c.id);
    assert.equal(await chats.concluirParados(ids), 1200);
    assert.deepEqual(srv.escritas().map((c) => [c.modo, c.dry_run, c.ids.length]), [['ids', false, 500], ['ids', false, 500], ['ids', false, 200]]);
    assert.equal(srv.lista[0].situacao, 'parou');

    // cai no segundo lote: diz quantos já foram
    const outro = servidorDeChats(faixa(1000, 1), (c) => (c.dry_run === false && c.ids[0] === 501 ? erro(500, 'interno', 'boom') : null));
    await assert.rejects(chats.concluirParados(outro.lista.map((c) => c.id)), (e) => e.status === 500 && e.feitos === 500);
  });

  test('a prévia não escreve nada; "Concluir" manda só os grupos marcados, avisa quantos foram e fecha', async () => {
    const srv = servidorDeChats([...faixa(3, 1), ...faixa(60, 20000), ...faixa(2, 30000, { situacao: 'esperando' })]);
    let voltas = 0;
    await chats.abrirLimpezaChats({ aoConcluir: () => { voltas++; } });
    assert.deepEqual(srv.escritas(), []);
    const detalhes = srv.pedidos.filter((p) => p.corpo.modo === 'ids');
    assert.deepEqual(detalhes.map((p) => p.corpo.ids.length), [50, 12], 'o servidor manda 50 títulos por pedido');

    const bt = dialogo().querySelector('[data-acao="limpeza-concluir"]');
    assert.equal(bt.hidden, false);
    assert.equal(bt.textContent, 'Concluir 63 chats');
    const caixas = dialogo().querySelectorAll('input[data-grupo]');
    assert.deepEqual(caixas.map((c) => [c.getAttribute('data-grupo'), !!c.checked]), [['antigos', true], ['parados', true], ['esperando', false]]);
    caixas[1].checked = false;
    caixas[1].dispatch('change');
    assert.equal(bt.textContent, 'Concluir 3 chats');
    caixas[0].checked = false;
    caixas[0].dispatch('change');
    assert.equal(bt.disabled, true, 'sem grupo marcado não há o que concluir');
    caixas[0].checked = true;
    caixas[0].dispatch('change');

    clicar(bt);
    assert.equal(bt.disabled, true, 'dois cliques não mandam duas vezes');
    await assentar();
    assert.deepEqual(srv.escritas(), [{ modo: 'ids', ids: [1, 2, 3], dry_run: false }]);
    assert.equal(voltas, 1);
    assert.deepEqual(flutuantes(), ['3 chats concluídos.']);
    assert.equal(dialogo(), null);
  });

  test('quem tem mais de uma área lê que o lote vale para todas', async () => {
    servidorDeChats(faixa(1, 1));
    await chats.abrirLimpezaChats();
    assert.doesNotMatch(dialogo().textContent, /tuas áreas/);
    dialogo().close();
    E.estado.areas.push({ id: 'clientes', nome: 'Clientes', papel: 'dono' });
    await chats.abrirLimpezaChats();
    assert.match(dialogo().textContent, /Vale para todas as tuas áreas\./);
    assert.equal(dialogo().querySelector('[data-acao="limpeza-concluir"]').textContent, 'Concluir 1 chat');
    dialogo().close();
  });

  test('falha no meio: diz quantos foram, busca as listas e refaz a prévia com o que sobrou', async () => {
    const srv = servidorDeChats(faixa(700, 1), (c) => (c.dry_run === false && c.ids.length === 200 ? erro(500, 'interno', 'Não deu agora.') : null));
    let voltas = 0;
    await chats.abrirLimpezaChats({ aoConcluir: () => { voltas++; } });
    clicar(dialogo().querySelector('[data-acao="limpeza-concluir"]'));
    await assentar(20);
    assert.equal(voltas, 1);
    assert.match(dialogo().querySelector('[role="alert"]').textContent, /^Só 500 chats foram concluídos\. .*Não deu agora\./);
    assert.equal(dialogo().querySelector('[data-acao="limpeza-concluir"]').textContent, 'Concluir 200 chats');

    srv.falhar = () => null;
    clicar(dialogo().querySelector('[data-acao="limpeza-concluir"]'));
    await assentar(20);
    assert.equal(srv.lista.filter((c) => c.situacao === 'concluida').length, 700);
    assert.equal(dialogo(), null);
  });

  test('fechar o diálogo com o lote em voo não esconde a falha', async () => {
    let soltar;
    const srv = servidorDeChats(faixa(2, 1), (c) => (c.dry_run === false ? new Promise((r) => { soltar = () => r(erro(500, 'interno', 'Não deu agora.')); }) : null));
    await chats.abrirLimpezaChats();
    clicar(dialogo().querySelector('[data-acao="limpeza-concluir"]'));
    await assentar();
    dialogo().close();
    soltar();
    await assentar();
    assert.equal(srv.escritas().length, 1);
    assert.match(flutuantes().join(), /Não deu agora\./);
  });

  test('servidor sem a rota explica; prévia que falha dá para tentar de novo; sem chat antigo a tela diz', async () => {
    const srv = servidorDeChats([], () => erro(404, 'recurso.nao_encontrado', 'Rota desconhecida.'));
    await chats.abrirLimpezaChats();
    assert.ok(dialogo().querySelector('[data-limpeza="sem-rota"]'));
    assert.equal(dialogo().querySelector('[data-acao="limpeza-concluir"]').hidden, true);
    dialogo().close();

    srv.falhar = () => erro(500, 'interno', 'Não deu agora.');
    await chats.abrirLimpezaChats();
    assert.match(dialogo().querySelector('[role="alert"]').textContent, /Não deu agora\./);
    assert.equal(dialogo().querySelector('[data-acao="limpeza-concluir"]').hidden, true);
    srv.falhar = () => null;
    clicar(dialogo().querySelectorAll('button').find((b) => b.textContent === 'Tentar de novo'));
    await assentar();
    assert.ok(dialogo().querySelector('[data-limpeza="vazio"]'));
    assert.equal(dialogo().querySelector('[data-acao="limpeza-concluir"]').hidden, true);
    assert.deepEqual(srv.escritas(), []);
    dialogo().close();
  });

  test('o botão entra em Por ti e em Conversas, só para quem pode escrever', () => {
    const montar = () => {
      const rConv = document.createElement('section');
      rConv.id = 'vista-conversas';
      const rPorti = document.createElement('section');
      rPorti.id = 'vista-porti';
      document.body.append(rConv, rPorti);
      new vistas.VistaConversas(rConv, { aoNova: () => {}, aoRecarregar: () => {} });
      globalThis.fetch = async () => json({ ok: true, itens: [], duvidas: [], envios: [] });
      porti.ligar(new vistas.VistaPorTi(rPorti, { aoRecarregar: () => {} }));
      return [rPorti, rConv].map((r) => r.querySelector('.vista-cab').querySelector('[data-acao="limpar-chats"]'));
    };
    assert.deepEqual(montar().map((b) => b.hidden), [false, false]);
    logar({ somenteLeitura: true });
    const soLe = montar();
    assert.deepEqual(soLe.map((b) => b.hidden), [true, true]);
    E.estado.areas[0].somente_leitura = false;
    E.emitir('areas-lista');
    assert.deepEqual(soLe.map((b) => b.hidden), [false, false], 'a permissão que chega depois mostra o botão');
  });
});

/** Avisos em memória. `sobra` é o que o contador do servidor guarda a mais. */
function servidorDeAvisos(lista, { sobra = 0 } = {}) {
  const agoraS = Math.floor(Date.now() / 1000) - 300;
  const srv = { sobra, posts: [], falhar: () => null, lista: [] };
  srv.novo = (id, extra = {}) => srv.lista.push({ id, titulo: `Aviso ${id}`, detalhe: '', gravidade: 'info', origem_tipo: 'sistema', lido: false, lido_em: null, criado_em: agoraS, atualizado_em: agoraS, ...extra });
  for (const [id, extra] of lista) srv.novo(id, extra);
  srv.naoLidos = () => srv.lista.filter((a) => !a.lido);
  const contadores = () => ({
    nao_lidos_total: srv.naoLidos().length + srv.sobra,
    nao_lidos_rotinas: 0,
    nao_lidos_criticos: srv.naoLidos().filter((a) => a.gravidade === 'critico').length,
    atualizado_em: agoraS,
  });
  globalThis.fetch = async (url, opc = {}) => {
    const u = new URL(String(url), 'http://x');
    const corpo = opc.body ? JSON.parse(opc.body) : null;
    if (u.pathname === '/api/v1/por-ti/avisos') {
      const todos = u.searchParams.get('filtro') === 'todos' ? srv.lista : srv.naoLidos();
      const limite = Number(u.searchParams.get('limite'));
      return json({ ok: true, itens: todos.slice(0, limite), contadores: contadores(), proximo_cursor: todos.length > limite ? 'aabb' : null });
    }
    if (opc.method === 'POST') {
      srv.posts.push([u.pathname, corpo]);
      const pronta = srv.falhar(u.pathname);
      if (pronta) return pronta;
      const ids = corpo.recurso_id ? [corpo.recurso_id] : corpo.ids;
      const alvo = srv.naoLidos().filter((a) => !ids || ids.includes(a.id));
      for (const a of alvo) Object.assign(a, { lido: true, lido_em: agoraS });
      return json({ ok: true, marcados: alvo.length, contadores: contadores() });
    }
    return json({ ok: true, duvidas: [], envios: [] });
  };
  return srv;
}

// Cada chat que o lote conclui manda o seu sessao.situacao, até 500 seguidos (lazy/n3a-lembrete.js).
describe('Rajada de sessao.situacao', () => {
  beforeEach(() => logar());
  const concluida = (sessao, extra = {}) => ({ sessao, conversa_id: 1, situacao: 'concluida', resumo: '', espera: '', esperando_ok: false, motivo_espera: '', ...extra });

  test('cem eventos seguidos não custam cem desenhos da lista, e o último já mostra todos', async () => {
    lemb.ligarCasca();
    await new Promise((r) => setTimeout(r, 130)); // sobra de outro teste
    E.estado.sessoesSituacao = 'ok';
    for (let i = 0; i < 100; i++) E.estado.sessoes.set(`s-${i}`, { sessao: `s-${i}`, titulo: `Chat ${i}`, estado: 'fechada', orq: { esperando_ok: true, motivo_espera: 'subir' } });
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new vistas.VistaConversas(raiz, { aoAbrir() {}, aoNova() {}, aoRecarregar() {} });
    v.filtro = 'concluidas';
    v.render();
    const naTela = () => raiz.querySelectorAll('.cartao-sessao').length;
    assert.equal(naTela(), 0);
    const desenhar = v.render;
    let desenhos = 0;
    v.render = () => { desenhos++; desenhar.call(v); };
    for (let i = 0; i < 100; i++) lemb.tratarEventoSituacao(concluida(`s-${i}`));
    assert.equal(desenhos, 1, 'um na hora');
    await new Promise((r) => setTimeout(r, 130));
    assert.ok(desenhos <= 3, `${desenhos} desenhos: na hora, o que a própria lista agenda (vistas.js) e o do fim`);
    assert.equal(naTela(), 24, 'primeira página paginada em 24 cartões');
    assert.equal(v.chips.get('concluidos').cont.textContent, '100', 'os 100 itens chegaram no contador');
  });

  test('concluída que a lista não carregou não vira cartão só com o código; a que espera ok continua entrando', () => {
    lemb.tratarEventoSituacao(concluida('s-antiga'));
    assert.equal(E.estado.sessoes.has('s-antiga'), false);
    lemb.tratarEventoSituacao(concluida('s-espera', { situacao: 'esperando', esperando_ok: true, motivo_espera: 'subir' }));
    lemb.tratarEventoSituacao(concluida('s-duvida', { esperando_ok: true, motivo_espera: 'duvida' }));
    assert.deepEqual([...E.estado.sessoes.keys()], ['s-espera', 's-duvida']);
  });
});

describe('Marcar todos como lidos (n3a-porti.js)', () => {
  let v = null;
  beforeEach(() => logar());

  async function abrirAvisos() {
    const raiz = document.createElement('section');
    raiz.id = 'vista-porti';
    document.body.append(raiz);
    v = new vistas.VistaPorTi(raiz, { aoRecarregar: () => {} });
    porti.ligar(v);
    v.definirSubvista('avisos');
    await porti.carregar(v, true);
    await assentar();
    return v;
  }
  const botaoTodos = () => v.raiz.querySelector('[data-acao="avisos-lidos"]');

  test('a pergunta diz quantos, o que entra junto e o que não volta', () => {
    const t = porti.textoMarcarTodos;
    assert.deepEqual(t({ total: 1, criticos: 0, atencao: false }), { titulo: 'Marcar 1 aviso como lido?', texto: 'Não dá para desfazer.' });
    assert.deepEqual(t({ total: 1358, criticos: 61, atencao: true }), {
      titulo: 'Marcar 1.358 avisos como lidos?',
      texto: 'Inclui 61 críticos e os de atenção. Não dá para desfazer, e só 200 ficam no histórico.',
    });
    assert.equal(t({ total: 9, criticos: 1, atencao: false }).texto, 'Inclui 1 crítico. Não dá para desfazer.');
    for (const f of ['precisa_de_ti', 'rotinas', 'pessoas']) {
      assert.match(t({ total: 9, criticos: 0, atencao: true }, f).texto, /^Inclui os de atenção\. Vale para todos os avisos, não só os deste filtro\./);
    }
    assert.equal(t({ total: 9, criticos: 0, atencao: false }, 'todos').texto, 'Não dá para desfazer.');
  });

  test('contadoresDaLista: com "Não lidos" inteira em mãos quem conta é a lista; senão, o servidor', () => {
    const contadores = { nao_lidos_total: 9, nao_lidos_rotinas: 5, nao_lidos_criticos: 4, atualizado_em: 7 };
    const lista = [{ id: 1, gravidade: 'critico', origem_tipo: 'rotina' }, { id: 2, gravidade: 'info', origem_tipo: 'script' }, { id: 3, lido: true }];
    assert.deepEqual(porti.contadoresDaLista({ contadores, proximo_cursor: null }, 'nao_lidos', lista), { nao_lidos_total: 2, nao_lidos_rotinas: 2, nao_lidos_criticos: 1, atualizado_em: 7 });
    assert.equal(porti.contadoresDaLista({ contadores, proximo_cursor: 'aabb' }, 'nao_lidos', lista), contadores);
    assert.equal(porti.contadoresDaLista({ contadores, proximo_cursor: null }, 'todos', lista), contadores);
    assert.equal(porti.contadoresDaLista({}, 'nao_lidos', lista), null, 'servidor sem contador');
  });

  test('mais avisos do que a página: um pedido só zera tudo, e o sino apaga mesmo com sobra no contador do servidor', async () => {
    const srv = servidorDeAvisos(Array.from({ length: 70 }, (_, i) => [`a${i}`, { gravidade: i === 60 ? 'critico' : 'info' }]), { sobra: 6 });
    await abrirAvisos();
    assert.equal(lemb.contarAvisosSinoUnificado(), 76);
    clicar(botaoTodos());
    await assentar();
    assert.match(dialogo().textContent, /Marcar 76 avisos como lidos\?Inclui 1 crítico e os de atenção\./, 'o crítico está fora da página carregada: quem conta é o servidor');
    clicar(dialogo().querySelector('[data-confirmar]'));
    await assentar();
    assert.deepEqual(srv.posts, [['/api/v1/por-ti/avisos/marcar-lidos', { filtro: 'nao_lidos' }]]);
    assert.equal(srv.naoLidos().length, 0);
    assert.deepEqual(flutuantes(), ['70 avisos marcados como lidos.'], 'diz o que o servidor marcou, não a sobra');
    assert.equal(lemb.contarAvisosSinoUnificado(), 0);
    assert.equal(botaoTodos(), null);
    assert.equal(v.raiz.querySelector('[data-acao="avisos-mais"]'), null, 'não sobra "Carregar mais" numa lista zerada');
  });

  test('aviso que chega com a pergunta aberta não é marcado sem a pessoa saber: a pergunta volta com a contagem nova', async () => {
    const srv = servidorDeAvisos([['a1'], ['a2']], { sobra: 6 });
    await abrirAvisos();
    clicar(botaoTodos());
    await assentar();
    assert.match(dialogo().textContent, /Marcar 2 avisos como lidos\?Não dá para desfazer\./);
    srv.novo('c1', { gravidade: 'critico' });
    await porti.carregar(v, true);
    clicar(dialogo().querySelector('[data-confirmar]'));
    await assentar();
    assert.deepEqual(srv.posts, []);
    assert.match(dialogo().textContent, /Marcar 3 avisos como lidos\?Inclui 1 crítico\./);
    clicar(dialogo().querySelector('[data-confirmar]'));
    await assentar();
    assert.equal(srv.posts.length, 1);
    assert.equal(srv.naoLidos().length, 0);
    assert.equal(lemb.contarAvisosSinoUnificado(), 0, 'a sobra do servidor não acende o sino de volta');
  });

  test('conta só de apps marca um a um por /leituras, só o que está na tela', async () => {
    logar({ escopo: 'so_apps' });
    const srv = servidorDeAvisos([['a1'], ['a2', { gravidade: 'atencao' }]], { sobra: 6 });
    await abrirAvisos();
    clicar(botaoTodos());
    await assentar();
    assert.match(dialogo().textContent, /Marcar 2 avisos como lidos\?/);
    clicar(dialogo().querySelector('[data-confirmar]'));
    await assentar(20);
    assert.deepEqual(srv.posts, ['a1', 'a2'].map((id) => ['/api/v1/leituras', { recurso_tipo: 'aviso', recurso_id: id }]));
  });

  test('falha no pedido: a lista fica como estava e o botão volta', async () => {
    const srv = servidorDeAvisos([['a1'], ['a2']]);
    srv.falhar = () => erro(500, 'interno', 'Não deu agora.');
    await abrirAvisos();
    clicar(botaoTodos());
    await assentar();
    clicar(dialogo().querySelector('[data-confirmar]'));
    await assentar();
    assert.match(flutuantes().join(), /Não deu agora\./);
    assert.equal(v.raiz.querySelectorAll('article.n3a-aviso').length, 2);
    assert.equal(botaoTodos().textContent, 'Marcar todos como lidos');
    assert.ok(!botaoTodos().disabled);
  });
});
