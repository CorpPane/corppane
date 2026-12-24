// Tarefa 13 · POST /api/v1/nos/{no}/sondar no portal: a sonda automática (Opções da Caixa) não repete a cada
// `nos-lista`, espera a aba voltar e não apaga a escolha da pessoa; o botão de sondar fura o cache do servidor
// (`?forcar=1`); e máquina que cai aparece pelo aviso ao vivo, sem depender de sonda nenhuma.
// Rodar: node --test portal-testes/sondar-leve.test.mjs

import { test, describe, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { instalarDomFalso } from './dom-falso.mjs';

const js = (p) => new URL(`../crates/servico/web/ativos/js/${p}`, import.meta.url);
const { api } = await import(js('api.js'));
const { estado, emitir, limparEstado, iniciarTrocaArea } = await import(js('estado.js'));
const { VistaCaixa } = await import(js('caixa.js'));
const { aplicarGlobal } = await import(js('main.js'));
const { VistaNos } = await import(js('lazy/nos.js'));
const { montarPainelServidores } = await import(js('lazy/servidores-painel.js'));

const NO = 'no-estacao';
const dormir = (ms) => new Promise((r) => setTimeout(r, ms));
async function ate(cond, msg, ms = 4000) {
  const fim = Date.now() + ms;
  while (!cond()) {
    assert.ok(Date.now() < fim, msg);
    await dormir(5);
  }
}
const no = (parcial = {}) => ({
  no: NO, dono: 'ana', estado_conexao: 'conectado',
  ultimo_estado: {
    agentes: [{ agente: 'claude', instalado: true }, { agente: 'codex', instalado: true }],
    perfis: [{ nome: 'padrao', tipo: 'login', agente: 'claude' }],
    politica: { pastas_permitidas: ['/srv/trabalho'] },
  },
  ...parcial,
});
const ANUNCIO = {
  opcoes: [
    { categoria: 'model', valores: [{ valor: 'opus', nome: 'Opus' }, { valor: 'haiku', nome: 'Haiku' }] },
    { categoria: 'thought_level', valores: [{ valor: 'alto', nome: 'Alto' }] },
  ],
};

let desfazerDom;
let relogio;
let sondas;
let responderSonda;
let nosDoServidor;
const fetchOrig = globalThis.fetch;
const agoraReal = Date.now;

beforeEach(() => {
  desfazerDom = instalarDomFalso();
  document.hidden = false;
  limparEstado();
  estado.eu = { pessoa: 'ana', tipo_ator: 'pessoa', papel: 'administrador', escopo_acesso: 'completo' };
  estado.areaAtiva = 'trabalho';
  estado.areas = [{ id: 'trabalho', nome: 'Trabalho' }];
  estado.maiorEventoGlobal = 0;
  estado.nos = [no()];
  relogio = 0;
  Date.now = () => agoraReal() + relogio;
  sondas = [];
  nosDoServidor = [no()];
  responderSonda = () => ({ status: 200, corpo: { ok: true, resultado: { agente: 'claude', instalado: true, anuncio: ANUNCIO } } });
  globalThis.fetch = async (url, op = {}) => {
    const u = String(url);
    let r = { status: 200, corpo: { ok: true } };
    if (u.includes('/sondar')) {
      sondas.push({ url: u, corpo: JSON.parse(op.body) });
      r = await responderSonda();
    } else if (u.endsWith(`/${NO}/estado`)) r.corpo = { ok: true, resultado: no().ultimo_estado };
    else if (u === '/api/v1/nos') r.corpo = { ok: true, nos: nosDoServidor };
    else if (u === '/api/v1/nos/pareamentos') r.corpo = { ok: true, pareamentos: [] };
    return new Response(JSON.stringify(r.corpo), { status: r.status, headers: { 'content-type': 'application/json' } });
  };
});
afterEach(() => {
  Date.now = agoraReal;
  globalThis.fetch = fetchOrig;
  limparEstado();
  desfazerDom();
});

/** Caixa montada com `claude` escolhido (no dom-falso, <select> não escolhe a 1ª opção sozinho). */
async function abrirCaixa() {
  const raiz = document.createElement('section');
  document.body.append(raiz);
  const vc = new VistaCaixa(raiz, {});
  vc.render();
  vc.sincronizarNos();
  vc.selAgente.value = 'claude';
  vc.aoTrocarAgente();
  await dormir(10);
  return vc;
}
const modelos = (vc) => vc.selModelo.querySelectorAll('option').map((o) => o.value);
async function abrirOpcoes(vc) {
  vc.btOpcoes.dispatch('click');
  await ate(() => sondas.length === 1 && modelos(vc).length === 3, 'abrir Opções sonda uma vez e preenche os modelos');
}

describe('sonda automática das Opções da Caixa', () => {
  test('60 `nos-lista` com Opções abertas: 1 sonda só, e o modelo e o esforço escolhidos ficam', async () => {
    const vc = await abrirCaixa();
    emitir('nos-lista');
    await dormir(20);
    assert.equal(sondas.length, 0, 'Opções fechadas: nenhuma sonda');
    await abrirOpcoes(vc);
    vc.selModelo.value = 'haiku';
    vc.selEsforco.value = 'alto';
    // o ritmo medido em produção antes: um `nos-lista` a cada ~19 s e uma sonda em cada um
    for (let i = 0; i < 30; i++) { relogio += 19_000; emitir('nos-lista'); }
    await dormir(30);
    assert.equal(sondas.length, 1, '30 avisos em 9,5 min: a mesma máquina e o mesmo agente não são sondados de novo');
    assert.deepEqual([vc.selModelo.value, vc.selEsforco.value], ['haiku', 'alto']);
    for (let i = 0; i < 30; i++) { relogio += 19_000; emitir('nos-lista'); }
    await ate(() => sondas.length === 2, 'passados 10 min, sonda outra vez');
    await dormir(30);
    assert.equal(sondas.length, 2);
    assert.deepEqual([vc.selModelo.value, vc.selEsforco.value], ['haiku', 'alto'], 'a sonda nova não apaga a escolha');
    assert.deepEqual(sondas[0], { url: `/api/v1/nos/${NO}/sondar`, corpo: { agente: 'claude' } }, 'automática: aceita a resposta guardada no servidor');
  });

  test('fechar Opções também não apaga a escolha no próximo aviso das máquinas', async () => {
    const vc = await abrirCaixa();
    await abrirOpcoes(vc);
    vc.selModelo.value = 'opus';
    vc.btOpcoes.dispatch('click');
    emitir('nos-lista');
    assert.equal(vc.selModelo.value, 'opus');
    vc.btOpcoes.dispatch('click');
    await dormir(30);
    assert.deepEqual([vc.selModelo.value, sondas.length], ['opus', 1], 'reabrir usa o que já veio');
  });

  test('modelo que o agente deixou de oferecer sai da escolha', async () => {
    const vc = await abrirCaixa();
    await abrirOpcoes(vc);
    vc.selModelo.value = 'opus';
    responderSonda = () => ({ status: 200, corpo: { ok: true, resultado: { anuncio: { opcoes: [{ categoria: 'model', valores: [{ valor: 'haiku' }] }] } } } });
    relogio += 11 * 60_000;
    emitir('nos-lista');
    await ate(() => modelos(vc).length === 2, 'lista nova');
    assert.equal(vc.selModelo.value, '', 'volta ao padrão do agente');
  });

  test('aba escondida não sonda; ao voltar, sonda uma vez', async () => {
    const vc = await abrirCaixa();
    await vc.n3aFaz(() => {});
    document.hidden = true;
    vc.btOpcoes.dispatch('click');
    for (let i = 0; i < 20; i++) { relogio += 60_000; emitir('nos-lista'); }
    await dormir(30);
    assert.equal(sondas.length, 0, 'escondida: 20 min sem uma sonda');
    document.hidden = false;
    emitir('tela-visivel');
    await ate(() => sondas.length === 1 && modelos(vc).length === 3, 'voltou: sonda e preenche');
    emitir('tela-visivel');
    await dormir(20);
    assert.equal(sondas.length, 1);
  });

  test('sonda que falha espera 1 min antes de tentar de novo', async () => {
    const vc = await abrirCaixa();
    responderSonda = () => ({ status: 503, corpo: { ok: false, erro: { codigo: 'no_desconectado', mensagem: 'O nó não está conectado' } } });
    vc.btOpcoes.dispatch('click');
    await ate(() => sondas.length === 1, 'primeira');
    await dormir(20);
    for (let i = 0; i < 5; i++) { relogio += 10_000; emitir('nos-lista'); }
    await dormir(20);
    assert.equal(sondas.length, 1, '50 s: ainda não repete');
    relogio += 11_000;
    emitir('nos-lista');
    await ate(() => sondas.length === 2, 'depois de 1 min tenta de novo');
  });

  test('outro agente, ou a máquina que caiu e voltou, é sondado na hora', async () => {
    const vc = await abrirCaixa();
    await abrirOpcoes(vc);
    vc.selAgente.value = 'codex';
    vc.selAgente.dispatch('change');
    await ate(() => sondas.length === 2, 'agente trocado');
    assert.equal(sondas[1].corpo.agente, 'codex');
    estado.nos = [no({ estado_conexao: 'desconectado' })];
    emitir('nos-lista');
    assert.deepEqual(modelos(vc), [''], 'caiu: as opções daquela sonda saem');
    await dormir(20);
    assert.equal(sondas.length, 2, 'máquina caída não é sondada');
    estado.nos = [no()];
    emitir('nos-lista');
    await ate(() => sondas.length === 3 && modelos(vc).length === 3, 'voltou: sonda e preenche');
  });

  test('resposta que chega depois de trocar de área ou de sair não entra', async () => {
    const vc = await abrirCaixa();
    let soltar;
    responderSonda = () => new Promise((ok) => { soltar = () => ok({ status: 200, corpo: { ok: true, resultado: { anuncio: ANUNCIO } } }); });
    vc.btOpcoes.dispatch('click');
    await ate(() => soltar, 'sonda em voo');
    iniciarTrocaArea('outra');
    soltar();
    await dormir(20);
    assert.ok(modelos(vc).length <= 1, 'área trocada');
    soltar = null;
    estado.nos = [no()];
    vc.selAgente.value = 'claude';
    emitir('nos-lista');
    await ate(() => soltar, 'a área nova sonda de novo');
    limparEstado();
    soltar();
    await dormir(20);
    assert.equal(modelos(vc).length, 0, 'saiu: nada da pessoa anterior volta');
  });
});

describe('botão de sondar fura o cache do servidor', () => {
  test('Conexões › máquina: "Sondar agente" manda ?forcar=1 com o agente escolhido', async () => {
    const vista = { resultados: new Map(), render() {} };
    await VistaNos.prototype.sondar.call(vista, no(), 'codex', document.createElement('button'));
    assert.deepEqual(sondas, [{ url: `/api/v1/nos/${NO}/sondar?forcar=1`, corpo: { agente: 'codex' } }]);
    assert.ok(vista.resultados.has(NO));
  });

  test('Servidores: "Sondar" do nó leva um agente instalado (sem ele a rota recusa) e ?forcar=1', async () => {
    const pedidosEstado = [];
    const el = document.createElement('div');
    document.body.append(el);
    const itemNo = { ...no(), nome: 'Estação', ultimo_estado: { agentes: [{ agente: 'codex', instalado: false }, { agente: 'claude', instalado: true }] } };
    const store = { estado: { situacao: 'ok', servidores_ssh: [], nos: [itemNo], totais: {} }, carregarPainel: async () => {}, aplicarEventoSse() {}, ouvir: () => () => {}, assinar: () => () => {} };
    montarPainelServidores(el, { store, apiNos: { sondar: api.sondar, noEstado: async (id) => { pedidosEstado.push(id); return { dados: {} }; } } }).atualizar();
    const clicar = async () => {
      el.querySelectorAll('button').find((b) => b.textContent.trim() === 'Sondar').dispatch('click');
      await dormir(20);
    };
    await clicar();
    assert.deepEqual(sondas, [{ url: `/api/v1/nos/${NO}/sondar?forcar=1`, corpo: { agente: 'claude' } }]);
    itemNo.ultimo_estado = { agentes: [] };
    estado.nos = [];
    await clicar();
    assert.deepEqual([sondas.length, pedidosEstado], [1, [NO]], 'nó sem agente: pergunta o estado ao próprio nó');
  });
});

describe('máquina que cai aparece', () => {
  test('o aviso ao vivo troca o rótulo da máquina bem antes de 1 min, sem nenhuma sonda', async () => {
    const vc = await abrirCaixa();
    await abrirOpcoes(vc);
    const rotulo = () => vc.selNo.querySelectorAll('option').map((o) => o.textContent).join(' | ');
    assert.match(rotulo(), /conectad/i);
    assert.equal(vc.avisoSemMaquina.hidden, true);
    nosDoServidor = [no({ estado_conexao: 'desconectado' })];
    aplicarGlobal('no.conexao', { evento_id: 1, nome: 'no.conexao', no: NO, dados: { no: NO, estado_conexao: 'desconectado' } });
    await ate(() => /desconectad/i.test(rotulo()), 'o rótulo muda em até 10 s (o normal é 250 ms mais uma leitura)', 10_000);
    assert.equal(vc.avisoSemMaquina.hidden, false, 'e a Caixa avisa que não há máquina conectada');
    assert.equal(sondas.length, 1, 'só a sonda de quando as Opções abriram');
  });
});
