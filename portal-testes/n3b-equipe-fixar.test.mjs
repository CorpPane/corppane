// Equipe › Modelos e reservas: "Fixar outro modelo" (modelo fora do ranking posto em 1º pela tela).
// Rodar: node --test portal-testes/n3b-equipe-fixar.test.mjs
// DOM falso (sem innerHTML nem element.style: qualquer uso quebra o teste) e fetch simulado.

import { test, describe, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';

import { instalarDomFalso } from './dom-falso.mjs';

const RAIZ = new URL('../crates/servico/web/ativos/', import.meta.url);
const js = (rel) => new URL(`js/${rel}`, RAIZ);
const assentar = async (n = 16) => { for (let i = 0; i < n; i++) await new Promise((r) => setTimeout(r, 0)); };

/** fetch simulado: mapa "MÉTODO caminho" → corpo (ou função, que pode ser assíncrona); registra os pedidos. */
function fetchFalso(mapa) {
  const pedidos = [];
  const f = async (url, opc = {}) => {
    const u = new URL(String(url), 'http://x');
    const metodo = (opc.method || 'GET').toUpperCase();
    let corpo = null;
    try { corpo = opc.body ? JSON.parse(opc.body) : null; } catch { corpo = opc.body; }
    pedidos.push({ metodo, caminho: u.pathname, corpo, cab: opc.headers || {} });
    let r = mapa[`${metodo} ${u.pathname}`];
    if (typeof r === 'function') r = await r(u, corpo);
    if (r === undefined) return new Response(JSON.stringify({ erro: { codigo: 'rota.inexistente', mensagem: 'Rota não encontrada.' } }), { status: 404, headers: { 'content-type': 'application/json' } });
    return new Response(JSON.stringify({ ok: true, ...r }), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  f.pedidos = pedidos;
  return f;
}

const ID_1214 = 'lyber/deepseek-v4.1-flash-1214-abliterated';
const ID_1017 = 'lyber/deepseek-v4.1-flash-1017-abliterated';
const NOME_1214 = 'Lyber/DeepSeek V4.1 Flash 1214 abliterated (Lyber)';

const equipeDados = () => ({
  funcionarios: [{ id: 7, slug: 'buscador-bugs', nome: 'Buscador de bugs', especialidade: 'revisao', modelo_efetivo: { harness: 'opencode', modelo: ID_1017 } }],
  setores: [],
  startups: [],
  catalogo_modelos: [{ harness: 'claude', modelo: 'fable', nome: 'Claude Fable 5.2' }, { harness: 'grok', modelo: 'grok-4.7', nome: 'Grok 4.7' }],
  benchmarks: [
    { especialidade: 'sem_censura', rotulo: 'Sem Censura / Red Team & Lotes DSH', ranking: [
      { harness: 'deepseek', modelo: 'lyber:kimi-k31-pro-abliterated', nome: 'Kimi K3.1 Pro abliterated', score: 80 },
      { harness: 'grok', modelo: 'grok-4.7', nome: 'Grok 4.7', score: 60 },
    ] },
    { especialidade: 'arquitetura', rotulo: 'Arquitetura', ranking: [{ harness: 'claude', modelo: 'fable', nome: 'Claude Fable 5.2', score: 65 }] },
  ],
  memorias: [],
  disputas: [],
  trocas: [],
  config: { perfil_benchmark: 'desempenho' },
  propostas_pendentes: 0,
});

const CONTAS = { contas: [
  { conta_id: 'c-oc', provedor: 'opencode', variante: 'lyber' },
  { conta_id: 'c-oc-fora', provedor: 'opencode', variante: 'opencode' },
  { conta_id: 'c-cl', provedor: 'claude' },
] };
const MODELOS_OC = { conta_id: 'c-oc', provedor: 'opencode', nos: [{ no_id: 'n1', modelos: [
  { id: ID_1214, nome: NOME_1214, grupo_cota: 'lyber' },
  { id: 'opencode/big-pickle', nome: 'opencode/big-pickle', grupo_cota: 'opencode' },
], esforcos: [], medidas_em: 1, versao_cli: '1.19.6', vencida: false }] };

let E;
let desinstalar;
let fetchOrig;
let avisos;
before(async () => {
  desinstalar = instalarDomFalso();
  fetchOrig = globalThis.fetch;
  E = await import(js('estado.js'));
});
after(() => { globalThis.fetch = fetchOrig; desinstalar(); });

function logar(papel = 'administrador') {
  E.limparEstado();
  E.estado.eu = { pessoa: papel === 'administrador' ? 'ana' : 'bia', nome: 'Ana', papel, tipo_ator: 'pessoa', escopo_acesso: 'completo', capacidades: {} };
  E.estado.areaAtiva = 'trabalho';
  E.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', papel: 'dono', somente_leitura: false, arquivada: false }];
  for (const d of document.querySelectorAll('dialog')) d.remove();
  if (avisos) avisos.remove();
  avisos = document.createElement('div');
  avisos.id = 'avisos';
  document.body.append(avisos);
}

/** Abre a vista Modelos e devolve a raiz depois de a equipe carregar. */
async function abrirModelos() {
  const { VistaEquipe } = await import(js('lazy/orq-equipe.js'));
  const raiz = document.createElement('section');
  document.body.append(raiz);
  const v = new VistaEquipe(raiz);
  v.definirSubvista('modelos');
  await assentar();
  return raiz;
}

/** Clica em "Fixar outro modelo" no cartão da especialidade e devolve as peças do diálogo. */
function abrirDialogoDe(raiz, esp) {
  raiz.querySelector(`article[data-especialidade="${esp}"]`).querySelector('button[data-acao="fixar-outro-modelo"]').dispatch('click');
  const dlg = document.querySelectorAll('dialog').at(-1);
  const campo = (tag, nome) => dlg.querySelector(`${tag}[data-campo="${nome}"]`);
  const pecas = {
    dlg,
    motor: campo('select', 'motor'),
    modelo: campo('select', 'modelo'),
    id: campo('input', 'id-modelo'),
    confirmar: dlg.querySelector('button[data-acao="confirmar-fixar-modelo"]'),
    aviso: dlg.querySelector('div[data-aviso="sem-agente"]'),
    avisoConta: dlg.querySelector('div[data-aviso="conta"]'),
    opcoes: (sel) => sel.querySelectorAll('option').map((o) => o.value),
    escolher: (sel, valor) => { sel.value = valor; sel.dispatch('change'); },
  };
  return pecas;
}

const puts = () => globalThis.fetch.pedidos.filter((p) => p.metodo === 'PUT');

describe('Equipe › Modelos: fixar outro modelo', () => {
  beforeEach(() => logar());

  test('modelosConhecidos junta as fontes sem repetir e opcoesDeModelo ordena por nome', async () => {
    const F = await import(js('lazy/n3b-equipe-fixar.js'));
    const { normalizarEquipe } = await import(js('lazy/orq-equipe.js'));
    const eq = normalizarEquipe(equipeDados());
    const base = F.modelosConhecidos(eq);
    assert.deepEqual(base.map((m) => `${m.harness}|${m.modelo}`), [
      'claude|fable', 'grok|grok-4.7', 'deepseek|lyber:kimi-k31-pro-abliterated', `opencode|${ID_1017}`,
    ], 'catálogo, rankings e o que a equipe usa, cada par uma vez');
    // o medido entra primeiro e dá o nome; "motor/modelo" e o próprio id não contam como nome
    const com = F.modelosConhecidos(eq, [
      { harness: 'opencode', modelo: ID_1214, nome: NOME_1214 },
      { harness: 'opencode', modelo: ID_1017, nome: `opencode/${ID_1017}` },
      { harness: 'claude', modelo: 'fable', nome: 'fable' },
      { harness: '', modelo: 'sem-motor', nome: 'x' },
    ]);
    assert.equal(com.find((m) => m.modelo === ID_1214).nome, NOME_1214);
    assert.equal(com.find((m) => m.modelo === ID_1017).nome, '');
    assert.equal(com.find((m) => m.modelo === 'fable').nome, 'Claude Fable 5.2', 'nome de verdade do catálogo vence o id');
    assert.equal(com.some((m) => m.modelo === 'sem-motor'), false);
    assert.deepEqual(F.opcoesDeModelo('opencode', com), [
      ['', 'Escolhe o modelo…'],
      [ID_1214, `${NOME_1214} · ${ID_1214}`],
      [ID_1017, ID_1017],
      [F.OUTRO, 'Outro: digitar o id do modelo…'],
    ], 'por ordem do rótulo que a pessoa lê');
    assert.deepEqual(F.opcoesDeModelo('codex', com), [[F.OUTRO, 'Digitar o id do modelo…']]);
    assert.deepEqual(F.modelosConhecidos(null), []);
    assert.deepEqual([...F.agentesNasMaquinas([{ ultimo_estado: { agentes: [{ agente: 'claude' }, { agente: 'opencode', versao: '1.19.6' }] } }, {}, null])], ['claude', 'opencode']);
    assert.equal(F.agentesNasMaquinas(undefined).size, 0);
  });

  test('só admin vê o botão; o modelo medido na conta do agente entra em 1º com o PUT da rota que já existia', async () => {
    logar('usuario');
    globalThis.fetch = fetchFalso({ 'GET /api/orq/equipe': equipeDados() });
    const raizUser = await abrirModelos();
    assert.equal(raizUser.querySelectorAll('article[data-especialidade]').length, 2);
    assert.equal(raizUser.querySelector('button[data-acao="fixar-outro-modelo"]'), null, 'quem não administra não vê');
    raizUser.remove();

    logar('administrador');
    globalThis.fetch = fetchFalso({
      'GET /api/orq/equipe': equipeDados(),
      'GET /api/v1/config/agentes/contas': CONTAS,
      'GET /api/v1/config/agentes/contas/c-oc/modelos': MODELOS_OC,
      'PUT /api/v1/equipe/modelos/sem_censura': { especialidade: 'sem_censura', benchmark: {} },
    });
    const raiz = await abrirModelos();
    assert.equal(raiz.querySelectorAll('button[data-acao="fixar-outro-modelo"]').length, 2, 'um por especialidade');
    const d = abrirDialogoDe(raiz, 'sem_censura');
    assert.match(d.dlg.textContent, /Especialidade: Sem Censura \/ Red Team & Lotes DSH/);
    assert.deepEqual(d.opcoes(d.motor), ['claude', 'antigravity', 'grok', 'codex', 'opencode', 'deepseek']);
    assert.equal(d.motor.value, 'deepseek', 'começa no agente do 1º do ranking');
    assert.equal(d.aviso.hidden, true, 'sem máquinas à vista não há o que avisar');
    await assentar();

    d.escolher(d.motor, 'opencode');
    await assentar();
    assert.deepEqual(d.opcoes(d.modelo), ['', ID_1214, ID_1017, 'opencode/big-pickle', '::outro::']);
    assert.equal(d.modelo.querySelectorAll('option').find((o) => o.value === ID_1214).textContent, `${NOME_1214} · ${ID_1214}`);
    assert.equal(d.modelo.value, '', 'nada vem escolhido');
    assert.equal(d.id.parentNode.hidden, true, 'campo do id só com "Outro"');
    const lidas = globalThis.fetch.pedidos.filter((p) => p.metodo === 'GET' && p.caminho.startsWith('/api/v1/config/agentes/contas')).map((p) => p.caminho);
    assert.deepEqual(lidas, [
      '/api/v1/config/agentes/contas',
      '/api/v1/config/agentes/contas/c-oc/modelos',
      '/api/v1/config/agentes/contas/c-oc-fora/modelos',
    ], 'contas lidas uma vez; modelos só das contas do agente escolhido (a que falha não derruba a lista)');

    // sem escolher: avisa e não manda nada
    d.confirmar.dispatch('click');
    await assentar();
    assert.match(avisos.textContent, /Escolhe um modelo ou digita o id\./);
    assert.equal(puts().length, 0);

    d.escolher(d.modelo, ID_1214);
    d.confirmar.dispatch('click');
    await assentar();
    assert.equal(puts().length, 1);
    const p = puts()[0];
    assert.equal(p.caminho, '/api/v1/equipe/modelos/sem_censura');
    assert.deepEqual(p.corpo, { fixar: { harness: 'opencode', modelo: ID_1214 } });
    assert.equal(p.cab['X-Nucleo-Acao'], '1');
    assert.ok(p.cab['Idempotency-Key'] || p.cab['idempotency-key'], 'Idempotency-Key');
    assert.equal(document.querySelectorAll('dialog').length, 0, 'diálogo fechado');
    assert.match(avisos.textContent, /Modelo posto em 1º e fixado\./);
    assert.equal(globalThis.fetch.pedidos.filter((x) => x.metodo === 'GET' && x.caminho === '/api/orq/equipe').length, 2, 'a tela relê a equipe');
    raiz.remove();
  });

  test('id digitado: vai sem espaços nas pontas, com a lista das contas fora do ar; vazio e longo demais não saem', async () => {
    globalThis.fetch = fetchFalso({
      'GET /api/orq/equipe': equipeDados(),
      'PUT /api/v1/equipe/modelos/arquitetura': { especialidade: 'arquitetura', benchmark: {} },
    });
    const raiz = await abrirModelos();
    const d = abrirDialogoDe(raiz, 'arquitetura');
    await assentar();
    assert.equal(d.motor.value, 'claude');
    assert.deepEqual(d.opcoes(d.modelo), ['', 'fable', '::outro::']);

    // agente sem modelo conhecido: sobra o digitar, já com o campo à vista
    d.escolher(d.motor, 'codex');
    await assentar();
    assert.deepEqual(d.opcoes(d.modelo), ['::outro::']);
    assert.equal(d.id.parentNode.hidden, false);
    d.confirmar.dispatch('click');
    await assentar();
    assert.match(avisos.textContent, /Digita o id do modelo\./);

    d.escolher(d.motor, 'opencode');
    await assentar();
    assert.deepEqual(d.opcoes(d.modelo), ['', ID_1017, '::outro::'], 'sem as contas, ficam os que a equipe já usa');
    assert.equal(d.modelo.value, '', 'o digitar não fica marcado sem a pessoa ter marcado');
    assert.equal(d.id.parentNode.hidden, true);
    d.escolher(d.modelo, '::outro::');
    assert.equal(d.id.parentNode.hidden, false);
    assert.equal(document.activeElement, d.id, 'foco no campo do id');

    d.id.value = 'x'.repeat(81);
    d.confirmar.dispatch('click');
    await assentar();
    assert.match(avisos.textContent, /passa de 80 caracteres/);
    assert.equal(puts().length, 0);

    d.id.value = `  ${ID_1214} `;
    d.dlg.querySelector('form').dispatch('submit');
    await assentar();
    assert.deepEqual(puts().map((p) => [p.caminho, p.corpo]), [['/api/v1/equipe/modelos/arquitetura', { fixar: { harness: 'opencode', modelo: ID_1214 } }]]);
    assert.equal(document.querySelectorAll('dialog').length, 0);
    raiz.remove();
  });

  test('lista que chega depois não troca o que a pessoa escolheu nem deixa o "digitar" marcado sozinho', async () => {
    let soltarContas;
    const contasLentas = new Promise((ok) => { soltarContas = ok; });
    globalThis.fetch = fetchFalso({
      'GET /api/orq/equipe': equipeDados(),
      'GET /api/v1/config/agentes/contas': () => contasLentas,
      'GET /api/v1/config/agentes/contas/c-cx/modelos': { provedor: 'codex', nos: [{ no_id: 'n1', modelos: [{ id: 'gpt-x', nome: 'GPT X' }] }] },
      'GET /api/v1/config/agentes/contas/c-oc/modelos': MODELOS_OC,
    });
    const raiz = await abrirModelos();
    const d = abrirDialogoDe(raiz, 'arquitetura');
    const buscando = d.dlg.querySelectorAll('p.apoio').find((p) => /Buscando os modelos/.test(p.textContent));
    d.escolher(d.motor, 'codex');
    await assentar();
    assert.deepEqual(d.opcoes(d.modelo), ['::outro::']);
    assert.equal(buscando.hidden, false, 'diz que está buscando');
    d.escolher(d.motor, 'opencode');
    d.escolher(d.modelo, ID_1017);

    soltarContas({ contas: [{ conta_id: 'c-cx', provedor: 'codex' }, ...CONTAS.contas] });
    await assentar();
    assert.equal(buscando.hidden, true);
    assert.deepEqual(d.opcoes(d.modelo), ['', ID_1214, ID_1017, 'opencode/big-pickle', '::outro::']);
    assert.equal(d.modelo.value, ID_1017, 'a escolha feita antes de a lista chegar fica');
    d.escolher(d.motor, 'codex');
    assert.deepEqual(d.opcoes(d.modelo), ['', 'gpt-x', '::outro::']);
    assert.equal(d.modelo.value, '', 'com modelos na lista, o digitar não vem marcado');
    assert.equal(d.id.parentNode.hidden, true);

    // quem marcou o digitar e escreveu não perde o texto ao trocar de agente
    d.escolher(d.modelo, '::outro::');
    d.id.value = 'meu/modelo';
    d.escolher(d.motor, 'opencode');
    assert.equal(d.modelo.value, '::outro::');
    assert.equal(d.id.value, 'meu/modelo');
    assert.equal(d.id.parentNode.hidden, false);
    d.dlg.close();
    assert.equal(puts().length, 0);
    raiz.remove();
  });

  test('agente que nenhuma máquina tem: marcado na lista, com aviso, e não é o que vem escolhido', async () => {
    E.estado.nos = [{ no: 'n1', ultimo_estado: { agentes: [{ agente: 'claude', versao: '2.1' }, { agente: 'opencode', versao: '1.19.6' }] } }];
    globalThis.fetch = fetchFalso({ 'GET /api/orq/equipe': equipeDados() });
    const raiz = await abrirModelos();
    const d = abrirDialogoDe(raiz, 'sem_censura');
    assert.equal(d.motor.value, 'claude', 'o 1º do ranking é deepseek, que nenhuma máquina tem');
    const rot = Object.fromEntries(d.motor.querySelectorAll('option').map((o) => [o.value, o.textContent]));
    assert.equal(rot.deepseek, 'DeepSeek (sem agente nas máquinas)');
    assert.equal(rot.opencode, 'opencode');
    assert.equal(d.aviso.hidden, true);
    d.escolher(d.motor, 'deepseek');
    assert.equal(d.aviso.hidden, false);
    assert.match(d.aviso.textContent, /Nenhuma máquina à vista tem este agente instalado/);
    d.escolher(d.motor, 'opencode');
    assert.equal(d.aviso.hidden, true);
    d.dlg.close();
    raiz.remove();
  });

  test('contaDoMotor: sem conta, só chave de API, ou nada a dizer', async () => {
    const F = await import(js('lazy/n3b-equipe-fixar.js'));
    assert.equal(F.contaDoMotor('codex', null), '', 'lista que não deu pra ler não afirma nada');
    assert.equal(F.contaDoMotor('codex', undefined), '');
    assert.equal(F.contaDoMotor('codex', []), 'sem_conta');
    assert.equal(F.contaDoMotor('codex', [{ provedor: 'claude', tipo: 'login_assinatura' }]), 'sem_conta');
    assert.equal(F.contaDoMotor('opencode', [{ provedor: 'opencode', tipo: 'sem_conta' }]), 'sem_conta', 'o "uso sem conta" não é conta');
    assert.equal(F.contaDoMotor('opencode', [{ provedor: 'opencode', tipo: 'chave_api' }, { provedor: 'opencode', tipo: 'sem_conta' }]), 'so_chave');
    assert.equal(F.contaDoMotor('opencode', [{ provedor: 'opencode', tipo: 'chave_api' }, { provedor: 'opencode', tipo: 'login_assinatura' }]), '');
    assert.equal(F.contaDoMotor('claude', [{ provedor: 'claude', tipo: 'token_longo' }]), '');
    assert.equal(F.contaDoMotor('claude', [{ provedor: 'claude' }]), '', 'conta sem o tipo conta como conta');
    // 7: modelo da variante da chave abre sozinho na conta dela
    const lyber = [{ provedor: 'opencode', tipo: 'chave_api', variante: 'lyber' }, { provedor: 'opencode', tipo: 'sem_conta' }];
    assert.equal(F.contaDoMotor('opencode', lyber, ID_1214), '');
    assert.equal(F.contaDoMotor('opencode', lyber, 'opencode/big-pickle'), 'so_chave');
    assert.equal(F.contaDoMotor('opencode', lyber, 'lyber'), 'so_chave', 'sem a barra não é modelo da variante');
    assert.equal(F.contaDoMotor('opencode', [{ provedor: 'opencode', tipo: 'chave_api', variante: 'opencode' }], 'opencode/big-pickle'), 'so_chave', 'grupo do próprio agente não conta');
  });

  test('aviso de conta: agente sem conta, agente só com chave de API, e silêncio quando a lista não veio', async () => {
    const contas = { contas: [
      { conta_id: 'c-cl', provedor: 'claude', tipo: 'login_assinatura' },
      { conta_id: 'c-oc', provedor: 'opencode', tipo: 'chave_api', variante: 'lyber' },
      { conta_id: 'ct_sem_conta_opencode', provedor: 'opencode', tipo: 'sem_conta' },
    ] };
    let soltarContas;
    const contasLentas = new Promise((ok) => { soltarContas = ok; });
    globalThis.fetch = fetchFalso({
      'GET /api/orq/equipe': equipeDados(),
      'GET /api/v1/config/agentes/contas': () => contasLentas,
      'GET /api/v1/config/agentes/contas/c-oc/modelos': MODELOS_OC,
    });
    const raiz = await abrirModelos();
    const d = abrirDialogoDe(raiz, 'arquitetura');
    assert.equal(d.motor.value, 'claude');
    d.escolher(d.motor, 'codex');
    await assentar();
    assert.equal(d.avisoConta.hidden, true, 'antes de a lista chegar não afirma nada');
    assert.equal(d.avisoConta.textContent, '');

    soltarContas(contas);
    await assentar();
    assert.equal(d.avisoConta.hidden, false, 'a lista chegou com o agente já escolhido');
    assert.equal(d.avisoConta.getAttribute('data-conta'), 'sem_conta');
    assert.match(d.avisoConta.textContent, /Nenhuma conta deste agente ao teu alcance/);

    d.escolher(d.motor, 'opencode');
    await assentar();
    assert.equal(d.avisoConta.hidden, false);
    assert.equal(d.avisoConta.getAttribute('data-conta'), 'so_chave');
    assert.match(d.avisoConta.textContent, /só há conta por chave de API/);
    assert.ok(d.opcoes(d.modelo).includes(ID_1214), 'o aviso não tira o modelo da lista');
    d.escolher(d.modelo, ID_1214);
    assert.equal(d.avisoConta.hidden, true, 'modelo lyber/… entra sozinho na conta Lyber');
    d.escolher(d.modelo, 'opencode/big-pickle');
    assert.equal(d.avisoConta.getAttribute('data-conta'), 'so_chave');

    d.escolher(d.motor, 'claude');
    assert.equal(d.avisoConta.hidden, true, 'agente com conta que entra sozinha');
    assert.equal(d.avisoConta.textContent, '');
    assert.equal(d.aviso.hidden, true);
    d.dlg.close();
    raiz.remove();

    // agente que nenhuma máquina tem: fica só o aviso do agente, a conta nem chega a importar
    logar();
    E.estado.nos = [{ no: 'n1', ultimo_estado: { agentes: [{ agente: 'claude' }, { agente: 'opencode' }] } }];
    globalThis.fetch = fetchFalso({ 'GET /api/orq/equipe': equipeDados(), 'GET /api/v1/config/agentes/contas': contas });
    const raiz2 = await abrirModelos();
    const d2 = abrirDialogoDe(raiz2, 'arquitetura');
    await assentar();
    d2.escolher(d2.motor, 'codex');
    await assentar();
    assert.equal(d2.aviso.hidden, false);
    assert.equal(d2.avisoConta.hidden, true);
    d2.escolher(d2.motor, 'opencode');
    await assentar();
    assert.equal(d2.aviso.hidden, true);
    assert.equal(d2.avisoConta.getAttribute('data-conta'), 'so_chave');
    d2.dlg.close();
    raiz2.remove();

    // lista das contas fora do ar: nenhum aviso de conta, em agente nenhum
    logar();
    globalThis.fetch = fetchFalso({ 'GET /api/orq/equipe': equipeDados() });
    const raiz3 = await abrirModelos();
    const d3 = abrirDialogoDe(raiz3, 'arquitetura');
    for (const m of ['codex', 'opencode', 'claude']) {
      d3.escolher(d3.motor, m);
      await assentar();
      assert.equal(d3.avisoConta.hidden, true, m);
    }
    d3.dlg.close();
    raiz3.remove();
  });

  test('a área Equipe com o módulo novo segue abaixo de 60 KiB gzip', () => {
    const lazy = fileURLToPath(new URL('js/lazy/', RAIZ));
    const css = fileURLToPath(new URL('css/lazy/', RAIZ));
    const arqs = [`${lazy}orq-equipe.js`, `${lazy}n3b-base.js`, `${lazy}n3b-equipe-mais.js`, `${lazy}n3b-equipe-ficha.js`, `${lazy}n3b-equipe-fixar.js`, `${css}n3b-base.css`, `${css}n3b-equipe.css`];
    const kib = arqs.reduce((t, a) => t + gzipSync(readFileSync(a)).length, 0) / 1024;
    assert.ok(kib < 60, `equipe: ${kib.toFixed(1)} KiB gzip`);
    assert.match(readFileSync(`${lazy}n3b-equipe-mais.js`, 'utf8'), /from '\.\/n3b-equipe-fixar\.js'/, 'módulo ligado à tela');
  });
});
