// #106026: "Mudanças pedidas na fila" da Agenda › Tarefas.
// A tela pedia uma rota v1 só da fila de mudanças, que o servidor nunca teve: 404 "Rota desconhecida."
// a cada visita, que a Auto-correção despachava como erro. As mudanças pedidas vêm em `pedidos` do
// próprio GET /api/orq/tarefas, e desfazer é POST /api/orq/tarefas/pedidos/{id}/cancelar.
// Rodar: node --test portal-testes/agenda-mudancas-fila.test.mjs
// DOM falso (sem innerHTML nem element.style) e um fetch que responde 404 como o servidor de verdade.

import { test, describe, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { instalarDomFalso } from './dom-falso.mjs';

const AQUI = fileURLToPath(new URL('.', import.meta.url));
const REPO = join(AQUI, '..');
const js = (rel) => new URL(`../crates/servico/web/ativos/js/${rel}`, import.meta.url);
const assentar = async (n = 16) => { for (let i = 0; i < n; i++) await new Promise((r) => setTimeout(r, 0)); };
const esperar = (ms) => new Promise((r) => setTimeout(r, ms));
const ROTA_QUE_NUNCA_EXISTIU = ['/api/v1/agenda', 'fila-mudancas'].join('/');

/**
 * fetch que responde como o servidor de verdade: o que não está no mapa é 404
 * `recurso.nao_encontrado` · "Rota desconhecida." (`crates/servico/src/web.rs`), nunca um 200 de simulador.
 */
function fetchComoServidor(mapa) {
  const pedidos = [];
  const json = (status, corpo) => new Response(JSON.stringify(corpo), { status, headers: { 'content-type': 'application/json' } });
  const f = async (url, opc = {}) => {
    const u = new URL(String(url), 'http://x');
    const metodo = (opc.method || 'GET').toUpperCase();
    let corpo = null;
    try { corpo = opc.body ? JSON.parse(opc.body) : null; } catch { corpo = opc.body; }
    const reg = { metodo, caminho: u.pathname, busca: u.searchParams, corpo, cab: opc.headers || {}, status: 200 };
    pedidos.push(reg);
    let r = mapa[`${metodo} ${u.pathname}`];
    if (typeof r === 'function') r = r(u, corpo);
    if (r === undefined) {
      reg.status = 404;
      return json(404, { ok: false, erro: { codigo: 'recurso.nao_encontrado', mensagem: 'Rota desconhecida.', pode_repetir: false } });
    }
    if (r && r.__status) {
      reg.status = r.__status;
      return json(r.__status, { ok: false, erro: r.erro });
    }
    return json(200, { ok: true, ...r });
  };
  f.pedidos = pedidos;
  f.conta = (metodo, caminho) => pedidos.filter((p) => p.metodo === metodo && p.caminho === caminho).length;
  return f;
}

const AGORA = Date.now();
const MIN = 60_000;
const TAREFAS = {
  tarefas: [
    { id: 't-pronta', titulo: 'Pronta baixa', status: 'prontas', prioridade: 4, owner: 'dev' },
    { id: 't-blq', titulo: 'Bloqueada', status: 'bloqueadas', bloqueio: { motivo: 'falta chave' } },
  ],
  concluidas: [{ id: 't-ok', titulo: 'Feita', status: 'concluidas' }],
};
/** Um pedido como `GET /api/orq/tarefas` devolve (`PedidoTarefaTela`, crates/arquivos-eventos/src/tarefas.rs). */
const pedido = (o) => ({
  id: 'aaaa000000000001', acao: 'anotar', tarefa: 't-pronta', titulo: 'Pronta baixa', estado: 'pendente', erro: '', aviso: '',
  criado_em: AGORA - MIN, fim_em: null, item: null, resumo: 'uma nota', fazer: false, nome: 'Ana', minha: true,
  item_estado: null, pode_cancelar: false, ...o,
});
const SEM_PONTE = 'A área não tem scripts/tarefas.mjs (a ponte da fila de tarefas).';
const PEDIDOS = [
  pedido({ id: 'aaaa000000000001' }), // acabou de pedir: o executor ainda pode pegar
  pedido({ id: 'aaaa000000000002', acao: 'desbloquear', tarefa: 't-blq', criado_em: AGORA - 12 * MIN, pode_cancelar: true }),
  pedido({ id: 'aaaa000000000003', acao: 'criar', tarefa: 'nova-20261227', estado: 'erro', erro: SEM_PONTE, fim_em: AGORA - 3 * MIN, pode_cancelar: true }),
  pedido({ id: 'aaaa000000000004', estado: 'feito', fim_em: AGORA - 5 * MIN }), // já aplicado: não é mais fila
  pedido({ id: 'aaaa000000000005', nome: 'Bia', minha: false, criado_em: AGORA - 20 * MIN }), // de outra pessoa
];

let E;
let desinstalar;
let fetchOrig;
before(async () => {
  desinstalar = instalarDomFalso();
  fetchOrig = globalThis.fetch;
  E = await import(js('estado.js'));
});
after(() => { globalThis.fetch = fetchOrig; desinstalar(); });

function logar(papel = 'administrador', areaPapel = 'dono') {
  E.limparEstado();
  E.estado.eu = { pessoa: papel === 'administrador' ? 'ana' : 'bia', nome: 'Ana', papel, tipo_ator: 'pessoa', escopo_acesso: 'completo', capacidades: {} };
  E.estado.areaAtiva = 'trabalho';
  E.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', papel: areaPapel, somente_leitura: areaPapel === 'somente_leitura', arquivada: false }];
  for (const d of document.querySelectorAll('dialog')) d.remove();
}

/** Abre a Agenda › Tarefas numa raiz nova e espera a primeira carga. */
async function abrirTarefas(mapa) {
  const f = fetchComoServidor(mapa);
  globalThis.fetch = f;
  const { VistaAgenda } = await import(js('lazy/orq-agenda.js'));
  const raiz = document.createElement('section');
  document.body.append(raiz);
  const v = new VistaAgenda(raiz);
  v.definirSubvista('tarefas');
  await assentar();
  return { f, v, raiz };
}

const linha = (raiz, id) => raiz.querySelector(`li[data-mudanca-id="${id}"]`);
const botoes = (no) => no.querySelectorAll('button').map((b) => b.textContent);

describe('Agenda › Tarefas: mudanças pedidas na fila (#106026)', () => {
  beforeEach(() => logar());

  test('abrir a aba não pede rota que o servidor não tem: nenhum 404 e nada para a Auto-correção', async () => {
    const { aoErroApi } = await import(js('api.js'));
    const { erroEhAcionavel } = await import(js('lazy/auto-erro.js'));
    const erros = [];
    aoErroApi((ev) => erros.push(ev));
    try {
      const { f, raiz } = await abrirTarefas({ 'GET /api/orq/tarefas': { ...TAREFAS, pedidos: PEDIDOS } });
      const rotulo = (p) => `${p.metodo} ${p.caminho}`;
      assert.deepEqual(f.pedidos.filter((p) => p.status === 404).map(rotulo), [], 'a aba só chama rota que existe');
      assert.deepEqual(erros.filter((ev) => erroEhAcionavel({ tipo: 'api', ...ev })).map(rotulo), [], 'nada que despache agente');
      assert.equal(f.pedidos.some((p) => p.caminho.includes('fila-mudancas')), false);
      assert.equal(f.conta('GET', '/api/orq/tarefas'), 1, 'a fila de mudanças não tem leitura à parte');
      assert.ok(raiz.querySelector('section.n3b-mudancas'), 'o bloco aparece com o que a lista já trouxe');
      raiz.remove();
    } finally {
      aoErroApi(null);
    }
  });

  test('o bloco mostra o que espera o executor e o que ele recusou, com botão só onde o servidor deixa', async () => {
    const { raiz } = await abrirTarefas({ 'GET /api/orq/tarefas': { ...TAREFAS, pedidos: PEDIDOS } });
    const bloco = raiz.querySelector('section.n3b-mudancas');
    assert.equal(bloco.getAttribute('aria-label'), 'Mudanças pedidas na fila');
    assert.equal(bloco.querySelector('strong').textContent, 'Mudanças pedidas na fila (4)');
    assert.deepEqual(
      bloco.querySelectorAll('li[data-mudanca-id]').map((li) => li.getAttribute('data-mudanca-id')),
      ['aaaa000000000001', 'aaaa000000000002', 'aaaa000000000003', 'aaaa000000000005'],
      'o que já foi aplicado (feito) não é mais fila',
    );

    const novo = linha(raiz, 'aaaa000000000001');
    assert.equal(novo.getAttribute('data-estado'), 'pendente');
    assert.match(novo.textContent, /t-pronta/);
    assert.match(novo.textContent, /anotar: esperando o executor/);
    assert.deepEqual(botoes(novo), [], 'recém-pedida: o executor ainda pode pegar');

    const presa = linha(raiz, 'aaaa000000000002');
    assert.match(presa.textContent, /desbloquear: esperando o executor/);
    assert.deepEqual(botoes(presa), ['Cancelar']);

    const recusada = linha(raiz, 'aaaa000000000003');
    assert.equal(recusada.getAttribute('data-estado'), 'erro');
    assert.match(recusada.textContent, /criar falhou/);
    assert.ok(recusada.textContent.includes(SEM_PONTE), 'o motivo da recusa aparece');
    assert.equal(recusada.querySelector('span.selo').getAttribute('data-estado'), 'erro');
    assert.deepEqual(botoes(recusada), ['Dispensar']);

    const alheia = linha(raiz, 'aaaa000000000005');
    assert.match(alheia.textContent, /pedido por Bia/);
    assert.deepEqual(botoes(alheia), [], 'só quem pediu cancela');
    raiz.remove();
  });

  test('Dispensar manda POST /api/orq/tarefas/pedidos/{id}/cancelar com a área e relê a lista', async () => {
    let lista = PEDIDOS;
    const { f, raiz } = await abrirTarefas({
      'GET /api/orq/tarefas': () => ({ ...TAREFAS, pedidos: lista }),
      'POST /api/orq/tarefas/pedidos/aaaa000000000003/cancelar': () => {
        lista = lista.filter((p) => p.id !== 'aaaa000000000003');
        return { pedido_id: 'aaaa000000000003', area: 'trabalho' };
      },
    });
    linha(raiz, 'aaaa000000000003').querySelector('button').dispatch('click');
    await assentar();
    const p = f.pedidos.find((x) => x.metodo === 'POST');
    assert.equal(p.caminho, '/api/orq/tarefas/pedidos/aaaa000000000003/cancelar');
    assert.deepEqual(p.corpo, { area: 'trabalho' });
    assert.ok(p.cab['Idempotency-Key'] || p.cab['idempotency-key'], 'Idempotency-Key');
    assert.equal(f.conta('GET', '/api/orq/tarefas'), 2, 'relê a lista depois de dispensar');
    assert.equal(linha(raiz, 'aaaa000000000003'), null, 'a recusada some');
    assert.equal(raiz.querySelector('section.n3b-mudancas').querySelector('strong').textContent, 'Mudanças pedidas na fila (3)');
    assert.deepEqual(f.pedidos.filter((x) => x.status === 404), []);
    raiz.remove();
  });

  test('clique em lista velha (outra aba já tirou, ou o executor pegou): relê a fila e não despacha agente', async () => {
    const { aoErroApi } = await import(js('api.js'));
    const { erroEhAcionavel } = await import(js('lazy/auto-erro.js'));
    const erros = [];
    aoErroApi((ev) => erros.push(ev));
    try {
      let lista = PEDIDOS;
      const { f, raiz } = await abrirTarefas({
        'GET /api/orq/tarefas': () => ({ ...TAREFAS, pedidos: lista }),
        // Já dispensada em outra aba: 404 com código próprio do pedido, não o de rota desconhecida.
        'POST /api/orq/tarefas/pedidos/aaaa000000000003/cancelar': () => {
          lista = lista.filter((p) => p.id !== 'aaaa000000000003');
          return { __status: 404, erro: { codigo: 'tarefa.pedido_nao_encontrado', mensagem: 'Pedido não encontrado (só quem pediu cancela).', pode_repetir: false } };
        },
        // O executor pegou no meio do clique: 409, e o pedido deixa de poder ser cancelado.
        'POST /api/orq/tarefas/pedidos/aaaa000000000002/cancelar': () => {
          lista = lista.map((p) => (p.id === 'aaaa000000000002' ? { ...p, pode_cancelar: false } : p));
          return { __status: 409, erro: { codigo: 'recurso.conflito', mensagem: 'O executor acabou de pegar esse pedido: espere o recibo.', pode_repetir: false } };
        },
      });
      linha(raiz, 'aaaa000000000003').querySelector('button').dispatch('click');
      await assentar();
      assert.equal(linha(raiz, 'aaaa000000000003'), null, 'a linha que já não existe sai da tela');
      linha(raiz, 'aaaa000000000002').querySelector('button').dispatch('click');
      await assentar();
      assert.deepEqual(botoes(linha(raiz, 'aaaa000000000002')), [], 'o botão some quando o executor pegou');
      assert.equal(f.conta('GET', '/api/orq/tarefas'), 3, 'relê depois de cada tentativa');
      assert.equal(erros.length, 2);
      assert.deepEqual(erros.filter((ev) => erroEhAcionavel({ tipo: 'api', ...ev })), [], 'recusa de pedido não é bug da tela');
      raiz.remove();
    } finally {
      aoErroApi(null);
    }
  });

  test('sem tarefa nenhuma e no quadro, a mudança recusada continua à vista', async () => {
    const recusada = pedido({ id: 'bbbb000000000001', acao: 'criar', tarefa: 'primeira-20261227', estado: 'erro', erro: SEM_PONTE, fim_em: AGORA - MIN, pode_cancelar: true });
    const vazia = await abrirTarefas({ 'GET /api/orq/tarefas': { tarefas: [], concluidas: [], pedidos: [recusada] } });
    assert.ok(vazia.raiz.querySelector('div.vazio'), 'estado vazio da fila');
    assert.ok(linha(vazia.raiz, 'bbbb000000000001'), 'criar a primeira tarefa falhou: aparece mesmo sem tarefa');
    vazia.raiz.remove();

    const semNada = await abrirTarefas({ 'GET /api/orq/tarefas': { tarefas: [], concluidas: [], pedidos: [] } });
    assert.ok(semNada.raiz.querySelector('div.vazio'));
    assert.equal(semNada.raiz.querySelector('section.n3b-mudancas'), null, 'sem mudança pedida não há bloco');
    semNada.raiz.remove();

    const { v, raiz } = await abrirTarefas({ 'GET /api/orq/tarefas': { ...TAREFAS, pedidos: PEDIDOS } });
    v.n3b.modo = 'kanban';
    v.render();
    assert.equal(raiz.querySelectorAll('section.n3b-kan-col').length, 5);
    assert.equal(raiz.querySelectorAll('section.n3b-mudancas').length, 1, 'no quadro o bloco vem uma vez, antes das colunas');
    v.n3b.modo = 'lista';
    v.render();
    assert.equal(raiz.querySelectorAll('section.n3b-mudancas').length, 1, 'na lista também uma vez');
    raiz.remove();
  });

  test('somente leitura: vê a mudança pedida, sem botão', async () => {
    logar('usuario', 'somente_leitura');
    const { raiz } = await abrirTarefas({ 'GET /api/orq/tarefas': { ...TAREFAS, pedidos: PEDIDOS } });
    const bloco = raiz.querySelector('section.n3b-mudancas');
    assert.equal(bloco.querySelectorAll('li[data-mudanca-id]').length, 4);
    assert.deepEqual(botoes(bloco), []);
    raiz.remove();
  });

  test('o executor terminou (orq.atualizado · tarefas.executadas): relê a fila da área, só a de tarefas', async () => {
    let lista = [pedido({ id: 'cccc000000000001' })];
    const { f, v, raiz } = await abrirTarefas({
      'GET /api/orq/tarefas': () => ({ ...TAREFAS, pedidos: lista }),
      'GET /api/orq/agendados': { agendados: [] },
    });
    assert.ok(linha(raiz, 'cccc000000000001'), 'esperando o executor');

    // Aviso de outra área, e aviso que não é do executor: nada muda.
    E.emitir('n4t-evento', { nome: 'orq.atualizado', dados: { tipo: 'tarefas.executadas', area: 'outra', detalhe: { feitos: 1, erros: 0 } } });
    E.emitir('n4t-evento', { nome: 'orq.atualizado', dados: { tipo: 'tarefa.criada', area: 'trabalho', detalhe: { id: 'x' } } });
    await esperar(800);
    await assentar();
    assert.equal(f.conta('GET', '/api/orq/tarefas'), 1);

    // O executor desta área aplicou o pedido: a lista relê sozinha e a linha some.
    lista = [pedido({ id: 'cccc000000000001', estado: 'feito', fim_em: Date.now() })];
    E.emitir('n4t-evento', { nome: 'orq.atualizado', dados: { tipo: 'tarefas.executadas', area: 'trabalho', detalhe: { feitos: 1, erros: 0 } } });
    await esperar(800);
    await assentar();
    assert.equal(f.conta('GET', '/api/orq/tarefas'), 2);
    assert.equal(raiz.querySelector('section.n3b-mudancas'), null, 'aplicada: o bloco some sem apertar Atualizar');

    // Em outra sub-aba, o aviso não relê o que está na tela; as tarefas relêem ao voltar.
    v.definirSubvista('agendados');
    await assentar();
    const agendadosAntes = f.conta('GET', '/api/orq/agendados');
    E.emitir('n4t-evento', { nome: 'orq.atualizado', dados: { tipo: 'tarefas.executadas', area: 'trabalho', detalhe: { feitos: 0, erros: 1 } } });
    await esperar(800);
    await assentar();
    assert.equal(f.conta('GET', '/api/orq/agendados'), agendadosAntes, 'agendados não relê por aviso de tarefas');
    assert.equal(f.conta('GET', '/api/orq/tarefas'), 2);
    v.definirSubvista('tarefas');
    await assentar();
    assert.equal(f.conta('GET', '/api/orq/tarefas'), 3, 'voltando às tarefas, relê');
    raiz.remove();
  });
});

describe('contrato tela × servidor da Agenda (#106026)', () => {
  const ler = (rel) => readFileSync(join(REPO, rel), 'utf8');
  const arquivos = (dir) => readdirSync(dir, { withFileTypes: true, recursive: true })
    .filter((e) => e.isFile())
    .map((e) => join(e.parentPath || e.path, e.name));
  const rotasV1 = () => {
    const s = new Set();
    // A tabela tem entrada de uma linha e, nas rotas compridas, de três (rustfmt): a vírgula final é opcional.
    for (const m of ler('crates/servico/src/api_v1.rs').matchAll(/\(\s*"([A-Z]+)",\s*"(\/api\/v1\/[^"]+)",?\s*\)/g)) s.add(`${m[1]} ${m[2].replace(/\{[^}]+\}/g, '{}')}`);
    assert.ok(s.has('POST /api/v1/config/agentes/contas/{}/reautenticar'), 'leu as entradas de três linhas da tabela');
    return s;
  };
  const caminhosV1 = () => new Set([...rotasV1()].map((r) => r.split(' ')[1]));

  test('nada em web/ nem nos simuladores cita a rota de fila de mudanças que o servidor nunca teve', () => {
    assert.equal(caminhosV1().has(ROTA_QUE_NUNCA_EXISTIU), false, 'se a rota passar a existir, este teste perde o sentido: revise');
    const citam = [...arquivos(join(REPO, 'crates/servico/web')), ...arquivos(AQUI).filter((a) => !a.includes('node_modules'))]
      .filter((a) => /\.(?:m?js|css|html|json)$/.test(a))
      .filter((a) => readFileSync(a, 'utf8').includes(ROTA_QUE_NUNCA_EXISTIU));
    assert.deepEqual(citam, []);
  });

  test('a Agenda só chama rota /api/v1 que está em api_v1::ROTAS (sem dívida pendente)', () => {
    // /api/v1/agenda/tarefas/{id}/acao foi ligada no servidor (#107188): nenhuma dívida restante.
    const DIVIDA = [];
    const existentes = [...caminhosV1()].map((r) => r.split('/'));
    // `${enc(id)}` vira `{}` (casa com qualquer segmento). Caminho que continua num `${cond ? … : …}` (query ou
    // último segmento por condição) é cortado ali: se sobrar barra no fim, casa por prefixo.
    const normal = (c) => c.replace(/\$\{[^}]*\}/g, '{}').replace(/\$\{.*$/, '').replace(/([^/])\{\}$/, '$1');
    const existe = (chamada) => {
      const prefixo = chamada.endsWith('/');
      const segs = chamada.replace(/\/$/, '').split('/');
      return existentes.some((r) => (prefixo ? r.length > segs.length : r.length === segs.length)
        && segs.every((seg, i) => seg === '{}' || seg === r[i]));
    };
    const chamadas = [];
    for (const arq of ['n3b-agenda.js', 'orq-agenda.js']) {
      const src = ler(`crates/servico/web/ativos/js/lazy/${arq}`);
      const doArquivo = [...new Set([...src.matchAll(/[`'"](\/api\/v1\/[^`'"?\s]+)/g)].map((m) => normal(m[1])))];
      assert.ok(doArquivo.length >= 3, `esperava rotas /api/v1 em ${arq}`);
      chamadas.push(...doArquivo);
    }
    assert.deepEqual(chamadas.filter((c) => !existe(c) && !DIVIDA.includes(c)), [], 'rota que o servidor não tem');
    assert.deepEqual(DIVIDA.filter((c) => existe(c)), [], 'rota da dívida já existe: tire da lista');
    assert.deepEqual(DIVIDA.filter((c) => !chamadas.includes(c)), [], 'rota da dívida não é mais chamada: tire da lista');
    // O extrator enxerga o caso do #106026: caminho seguido de query montada por condição.
    const exemplo = ['`', ROTA_QUE_NUNCA_EXISTIU, "${estado.areaAtiva ? `?area=${enc(estado.areaAtiva)}` : ''}`"].join('');
    const visto = [...exemplo.matchAll(/[`'"](\/api\/v1\/[^`'"?\s]+)/g)].map((m) => normal(m[1]));
    assert.deepEqual(visto, [ROTA_QUE_NUNCA_EXISTIU]);
    assert.equal(existe(ROTA_QUE_NUNCA_EXISTIU), false);
  });

  test('botões de ação da tarefa mandam POST /api/v1/agenda/tarefas/{id}/acao com area ativa e 404 tarefa.ausente não dispara Auto-correção (#107188)', async () => {
    const id = 'vps-disco-100gb-e-cache-de-pacotes-20261223';
    const enviados = [];
    const tarefaEspera = {
      id,
      titulo: 'VPS: disco 100GB',
      status: 'bloqueadas',
      espera: true,
      prioridade: 1,
      pede: 'espera-leo: sim — rodar du',
    };
    const { raiz, f } = await abrirTarefas({
      'GET /api/orq/tarefas': { tarefas: [tarefaEspera], concluidas: [], pedidos: [] },
      [`POST /api/v1/agenda/tarefas/${id}/acao`]: (_u, corpo) => {
        enviados.push(corpo);
        return { ok: true, acao: corpo.acao, pedido_id: 'abcd1234abcd1234', tarefa_id: id, area: 'trabalho', status: 'concluidas', status_anterior: 'bloqueadas', owner: null };
      },
    });
    const btAprovar = [...raiz.querySelectorAll('button')].find((b) => b.textContent.trim() === 'Aprovar');
    const btConcluir = [...raiz.querySelectorAll('button')].find((b) => b.textContent.trim() === 'Concluir');
    assert.ok(btAprovar, 'botão Aprovar presente para tarefa em espera');
    assert.ok(btConcluir, 'botão Concluir presente');

    btAprovar.dispatch('click');
    await assentar();
    btConcluir.dispatch('click');
    await assentar();

    assert.equal(enviados.length, 2);
    assert.deepEqual(enviados[0], { acao: 'aprovar', area: 'trabalho' });
    assert.deepEqual(enviados[1], { acao: 'concluir', area: 'trabalho' });
    assert.ok(f.conta('GET', '/api/orq/tarefas') >= 3, 'recarrega a lista após cada ação');

    // 404 tarefa.ausente (código próprio da rota) não confunde ehFaltando nem aciona auto-erro.
    const { ErroApi } = await import('../crates/servico/web/ativos/js/api.js');
    const { ehFaltando } = await import('../crates/servico/web/ativos/js/lazy/n3b-base.js');
    const { erroEhAcionavel } = await import('../crates/servico/web/ativos/js/lazy/auto-erro.js');
    const errAusente = new ErroApi(404, { codigo: 'tarefa.ausente', mensagem: 'Tarefa não encontrada na fila desta área.' });
    assert.equal(ehFaltando(errAusente), false, 'tarefa.ausente não é rota faltando');
    assert.equal(erroEhAcionavel({ tipo: 'api', status: 404, codigo: 'tarefa.ausente', caminho: `/api/v1/agenda/tarefas/${id}/acao`, metodo: 'POST', erro: errAusente }), false, 'tarefa.ausente não dispara auto-erro');
    raiz.remove();
  });

  test('o cancelar que a tela chama é rota do servidor (/api/orq/tarefas/pedidos/{id}/cancelar)', () => {
    const src = ler('crates/servico/web/ativos/js/lazy/n3b-agenda.js');
    assert.match(src, /mandar\('POST', `\/api\/orq\/tarefas\/pedidos\/\$\{enc\(m\.id\)\}\/cancelar`/);
    const rs = ler('crates/servico/src/nucleo_rotas_api.rs');
    assert.match(rs, /\.route\(\s*"\/tarefas\/pedidos\/\{id\}\/cancelar",\s*post\(post_tarefa_pedido_cancelar\),?\s*\)/);
    assert.match(rs, /\.route\("\/tarefas", get\(get_tarefas\)\)/, 'a lista que traz `pedidos`');
    assert.match(ler('crates/arquivos-eventos/src/tarefas.rs'), /pub pedidos: Vec<PedidoTarefaTela>/);
  });

  test('as leituras de exemplo dos simuladores só fingem rota que existe em api_v1::ROTAS', async () => {
    const { LEITURAS_FALTANDO_N3B } = await import('./n3b-dados.mjs');
    const existentes = rotasV1();
    const fingidas = Object.keys(LEITURAS_FALTANDO_N3B);
    assert.ok(fingidas.length > 0);
    assert.deepEqual(fingidas.filter((c) => !existentes.has(`GET ${c}`)), [], 'simulador responde rota que o servidor não tem');
  });
});
