// Suíte N3-B: Equipe, Agenda, Subir, Drive/Wiki/Mídia, Consumo, Máquinas (7 dias) e Busca.
// Rodar: node --test portal-testes/n3b-telas.test.mjs
// DOM falso (sem innerHTML nem element.style: qualquer uso quebra o teste) e fetch simulado.

import { test, describe, before, after, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';

import { instalarDomFalso } from './dom-falso.mjs';

const RAIZ = new URL('../crates/servico/web/ativos/', import.meta.url);
const js = (rel) => new URL(`js/${rel}`, RAIZ);
const assentar = async (n = 8) => { for (let i = 0; i < n; i++) await new Promise((r) => setTimeout(r, 0)); };

/** fetch simulado: mapa "MÉTODO caminho" → corpo (ou função); registra os pedidos. */
function fetchFalso(mapa) {
  const pedidos = [];
  const f = async (url, opc = {}) => {
    const u = new URL(String(url), 'http://x');
    const metodo = (opc.method || 'GET').toUpperCase();
    let corpo = null;
    try { corpo = opc.body ? JSON.parse(opc.body) : null; } catch { corpo = opc.body; }
    pedidos.push({ metodo, caminho: u.pathname, busca: u.searchParams, corpo, cab: opc.headers || {} });
    const k = `${metodo} ${u.pathname}`;
    let r = mapa[k];
    if (typeof r === 'function') r = r(u, corpo);
    if (r === undefined) return new Response(JSON.stringify({ erro: { codigo: 'rota.inexistente', mensagem: 'Rota não encontrada.' } }), { status: 404, headers: { 'content-type': 'application/json' } });
    if (r && r.__status) return new Response(JSON.stringify({ erro: r.erro || { codigo: 'erro', mensagem: 'Erro.' } }), { status: r.__status, headers: { 'content-type': 'application/json' } });
    return new Response(JSON.stringify({ ok: true, ...r }), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  f.pedidos = pedidos;
  return f;
}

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

const TAREFAS = {
  tarefas: [
    { id: 't-pronta', titulo: 'Pronta baixa', status: 'prontas', prioridade: 4, owner: 'dev' },
    { id: 't-urg', titulo: 'Urgente', status: 'prontas', prioridade: 1, owner: 'dev' },
    { id: 't-and', titulo: 'Andando', status: 'em-andamento', prioridade: 3, owner: 'ops' },
    { id: 't-esp', titulo: 'Espera', status: 'prontas', espera: true, pede: 'Aprovar o gasto', prioridade: 2 },
    { id: 't-blq', titulo: 'Bloqueada', status: 'bloqueadas', bloqueio: { motivo: 'falta chave' }, onde: 'pc' },
  ],
  concluidas: [{ id: 't-ok', titulo: 'Feita', status: 'concluidas' }],
};

describe('Agenda N3-B (W-48..W-51)', () => {
  beforeEach(() => logar());

  test('estados, filtros e ordenação por prioridade', async () => {
    const A = await import(js('lazy/n3b-agenda.js'));
    const todas = [...TAREFAS.tarefas, ...TAREFAS.concluidas];
    assert.deepEqual(todas.map(A.colunaDe), ['prontas', 'prontas', 'andando', 'espera', 'bloqueadas', 'concluidas']);
    assert.deepEqual(A.contarFiltros(todas), { espera: 1, prontas: 2, andando: 1, bloqueadas: 1, maquina: 1, todas: 5 });
    assert.deepEqual(A.ordenarPorPrioridade(TAREFAS.tarefas).map((t) => t.id).slice(0, 2), ['t-urg', 't-esp']);
    assert.deepEqual(A.filtrarTarefas(TAREFAS.tarefas, { busca: '@ops' }).map((t) => t.id), ['t-and']);
    assert.deepEqual(A.filtrarTarefas(TAREFAS.tarefas, { busca: 't-blq' }).map((t) => t.id), ['t-blq']);
    assert.equal(A.fraseCron('0 9 * * 1-5', 'UTC'), 'de segunda a sexta às 09:00 (UTC)');
    assert.equal(A.fraseCron('15 * * * *', 'UTC'), 'de hora em hora, aos 15 min (UTC)');
    assert.match(A.fraseRotina({ cron: '0 9 * * *', funcionario_slug: 'ops', avisar: 'so-erro' }), /Todo dia às 09:00.*@ops faz.*avisa só em erro/);
    assert.equal(A.grupoRotina({ gatilho_evento: 'subir.no_ar' }), 'evento');
  });

  test('Lista: título continua o 1º form, Precisa de ti, filtros com contagem, ações por estado', async () => {
    globalThis.fetch = fetchFalso({ 'GET /api/orq/tarefas': TAREFAS });
    const { VistaAgenda } = await import(js('lazy/orq-agenda.js'));
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new VistaAgenda(raiz);
    v.definirSubvista('tarefas');
    await assentar();
    assert.equal(raiz.querySelector('form').getAttribute('aria-label'), 'Criar tarefa', 'primeiro form segue o do título');
    assert.equal(raiz.querySelector('input').getAttribute('aria-label'), 'Título da nova tarefa');
    assert.ok(raiz.querySelector('.n3b-precisa'), 'faixa Precisa de ti');
    assert.match(raiz.querySelector('.n3b-precisa').textContent, /1 tarefa esperando por ti/);
    assert.equal(raiz.querySelectorAll('article[data-tarefa-id]').length, 6, '5 abertas + 1 concluída');
    assert.equal(raiz.querySelector('article[data-tarefa-id="t-urg"]').getAttribute('data-prioridade'), '1');
    const textos = (id) => raiz.querySelector(`article[data-tarefa-id="${id}"]`).querySelectorAll('button').map((b) => b.textContent);
    assert.ok(textos('t-urg').includes('Tocar a tarefa'));
    assert.ok(textos('t-esp').includes('Aprovar') && textos('t-esp').includes('Negar'), 'decisão humana só pra pessoa');
    assert.ok(textos('t-blq').includes('Desbloquear'));
    assert.ok(raiz.querySelector('.orq-concluidas'));
    // Tocar → POST /api/orq/tarefas/{id}/acao {acao:'fazer', area}
    const f = globalThis.fetch;
    raiz.querySelector('article[data-tarefa-id="t-urg"]').querySelectorAll('button').find((b) => b.textContent === 'Tocar a tarefa').dispatch('click');
    await assentar();
    const p = f.pedidos.find((x) => x.metodo === 'POST' && x.caminho === '/api/orq/tarefas/t-urg/acao');
    assert.deepEqual(p.corpo, { acao: 'fazer', area: 'trabalho' });
    assert.ok(p.cab['Idempotency-Key'] || p.cab['idempotency-key'], 'Idempotency-Key');
    // Kanban: 5 colunas
    v.n3b.modo = 'kanban';
    v.render();
    assert.deepEqual(raiz.querySelectorAll('section.n3b-kan-col').map((c) => c.getAttribute('data-coluna')), ['prontas', 'andando', 'espera', 'bloqueadas', 'concluidas']);
    raiz.remove();
  });

  test('Somente leitura: sem Nova tarefa, sem ações e sem Aprovar', async () => {
    logar('usuario', 'somente_leitura');
    globalThis.fetch = fetchFalso({ 'GET /api/orq/tarefas': TAREFAS });
    const { VistaAgenda } = await import(js('lazy/orq-agenda.js'));
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new VistaAgenda(raiz);
    v.definirSubvista('tarefas');
    await assentar();
    const rot = raiz.querySelectorAll('button').map((b) => b.textContent);
    for (const proibido of ['Nova tarefa', 'Tocar a tarefa', 'Aprovar', 'Desbloquear', 'Concluir']) assert.ok(!rot.includes(proibido), proibido);
    assert.equal(raiz.querySelectorAll('form').length, 0);
    raiz.remove();
  });

  test('Agendados: selo "da conversa" com a nota S-24 e Editar a hora; Scripts com resumo', async () => {
    const quando = Date.now() + 3600000;
    globalThis.fetch = fetchFalso({
      'GET /api/orq/agendados': { agendados: [{ id: 7, texto: 'Lembrar', quando, de_agente: true, conversa_id: 12 }] },
      'GET /api/orq/rotinas-so': { rotinas: [{ id: 'r1', nome: 'Backup', modo: 'script', comando: 'tar czf x', cron: '0 3 * * *', ultimo_codigo: 1 }, { id: 'r2', nome: 'Resumo', cron: '0 9 * * 1-5' }] },
      'PATCH /api/orq/agendados/7': {},
    });
    const { VistaAgenda } = await import(js('lazy/orq-agenda.js'));
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new VistaAgenda(raiz);
    v.definirSubvista('agendados');
    await assentar();
    const art = raiz.querySelector('article[data-agendado-id="7"]');
    assert.ok(art.querySelector('.n3b-da-conversa'));
    assert.match(art.textContent, /não autoriza gasto, deploy nem ação externa/);
    assert.ok(raiz.querySelector('form[aria-label="Novo agendamento"]'));
    assert.ok(art.querySelectorAll('button').some((b) => b.textContent === 'Editar a hora'));
    v.definirSubvista('scripts');
    await assentar();
    assert.ok(raiz.querySelector('.n3b-resumo-scripts'));
    assert.match(raiz.querySelector('.n3b-resumo-scripts').textContent, /1\s*falharam/);
    assert.ok(raiz.querySelector('article[data-rotina-id="r1"]').querySelector('pre'));
    v.definirSubvista('rotinas');
    await assentar();
    assert.ok(raiz.querySelector('section[data-grupo-rotina="horario"]'));
    assert.ok(raiz.querySelector('.n3b-fronteira'), 'fronteira S-8/S-24 visível');
    raiz.remove();
  });
});

describe('Subir N3-B (W-61)', () => {
  beforeEach(() => logar());
  const ENT = [
    { id: 1, estado: 'pronta', produto: 'bot', branch: 'b1', sha: 'aaaaaaaaaaaa', testes: 'ok 120', revisao_estado: 'aprovada', risco: 'baixo', conversa_id: 9 },
    { id: 2, estado: 'pronta', produto: 'hp', branch: 'b2', sha: 'bbbbbbbbbbbb' },
    { id: 3, estado: 'subindo', produto: 'bot', lote: 4, mandada_em: 1 },
    { id: 5, estado: 'no_ar', produto: 'hp', sha: 'cccccccccc', latencia: { '10m': 'aprovado' } },
  ];

  test('agrupa por projeto, marca subida em curso e mostra verificações', async () => {
    const S = await import(js('lazy/n3b-subir.js'));
    const g = S.agruparPorProjeto(ENT.slice(0, 2), [ENT[2]]);
    assert.deepEqual(g.map((x) => [x.projeto, x.emCurso]), [['bot', true], ['hp', false]]);
    assert.equal(S.etapaAtiva(ENT[2]), 2);
    assert.deepEqual(S.verificacoes(ENT[0]).map((v) => v[0]), ['testes', 'revisao', 'risco']);
    globalThis.fetch = fetchFalso({ 'GET /api/v1/subir/politica': { modo_automatico: 'desligada', revisao_cruzada: 'com_migracao', etag: 'e1' } });
    E.estado.orqEstado = { entregas: ENT };
    const { VistaSubir } = await import(js('lazy/orq-subir.js'));
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const vs = new VistaSubir(raiz);
    vs.definirSubvista('esperando');
    await assentar();
    assert.deepEqual(raiz.querySelectorAll('section.n3b-proj').map((s) => s.getAttribute('data-projeto')), ['bot', 'hp']);
    assert.equal(raiz.querySelectorAll('button[data-acao="aprovar-entrega"]').length, 2);
    assert.equal(raiz.querySelectorAll('button[data-acao="retirar-entrega"]').length, 2);
    assert.ok(raiz.querySelector('ul.n3b-verif'));
    vs.definirSubvista('subindo');
    await assentar();
    assert.ok(raiz.querySelector('ol.n3b-etapas'));
    assert.ok(raiz.querySelector('progress'), 'etapa ativa com <progress>');
    vs.definirSubvista('no-ar');
    assert.ok(raiz.querySelector('ul.n3b-lat'));
    assert.ok(raiz.querySelector('button[data-acao="reverter"]'));
    vs.definirSubvista('como-sobe');
    await assentar();
    assert.match(raiz.textContent, /Nasce desligada/);
    assert.match(raiz.textContent, /Uma subida por projeto por vez/);
    raiz.remove();
  });

  test('Subir: organiza entregas, lotes, No ar e Como sobe por startup e filtra ao clicar', async () => {
    const S = await import(js('lazy/n3b-subir.js'));
    const bruto = {
      startups: [
        { id: 3, slug: 'nota-do-afiliado', nome: 'Nota / notas.dev', area_trabalho: 'trabalho', cwd_padrao: '/var/areas/trabalho/produtos/nota-do-afiliado', repos: '["produtos/nota-do-afiliado","produtos/calcula-impostos"]', regras: 'Testar emissor antes.', subida_auto: 1, ativa: 1 },
        { id: 4, slug: 'historico-precos', nome: 'Histórico de Preços', area_trabalho: 'trabalho', repos: ['produtos/historico-precos', 'produtos/feed-ofertas'], regras: 'Zero SQL cru.', subida_auto: true, ativa: true },
        { id: 7, slug: 'so-infra', nome: 'SO & Infraestrutura', area_trabalho: 'trabalho', cwd_padrao: '/var/areas/trabalho', repos: ['painel', 'apps/orquestrador', 'agentes'], subida_auto: false, ativa: true },
        { id: 9, slug: 'inativa', nome: 'Desativada', area_trabalho: 'trabalho', repos: ['produtos/nao-entra'], ativa: 0 },
      ],
    };
    const startups = S.normalizarStartups(bruto, 'trabalho');
    assert.deepEqual(startups.map((s) => s.slug), ['nota-do-afiliado', 'historico-precos', 'so-infra']);
    assert.deepEqual(startups[0].repos, ['produtos/nota-do-afiliado', 'produtos/calcula-impostos']);
    assert.equal(S.resolverStartup({ produto: 'nota-do-afiliado' }, startups).slug, 'nota-do-afiliado');
    assert.equal(S.resolverStartup({ produto: 'calcula-impostos', repo: 'OrgTeste/calcula-impostos' }, startups).slug, 'nota-do-afiliado');
    assert.equal(S.resolverStartup({ produto: 'historico-precos', repo: 'OrgTeste/grupo-historico-precos' }, startups).slug, 'historico-precos');
    assert.equal(S.resolverStartup({ produto: 'orquestrador-desktop' }, startups).slug, 'so-infra');
    assert.equal(S.resolverStartup({ produto: 'so' }, startups).slug, 'so-infra');
    assert.equal(S.resolverStartup({ produto: 'projeto-avulso' }, startups).slug, '_outros');

    const entregas = [
      { id: 10, estado: 'pronta', produto: 'nota-do-afiliado', branch: 'fix/nota', sha: 'aaaaaaaaaaaa' },
      { id: 11, estado: 'pronta', produto: 'calcula-impostos', branch: 'feat/calc', sha: 'bbbbbbbbbbbb' },
      { id: 12, estado: 'pronta', produto: 'orquestrador-desktop', branch: 'fix/so', sha: 'cccccccccccc' },
      { id: 13, estado: 'no_ar', produto: 'historico-precos', repo: 'OrgTeste/grupo-historico-precos', sha: 'dddddddddddd', fim_em: 200 },
      { id: 14, estado: 'no_ar', produto: 'calcula-impostos', sha: 'eeeeeeeeeeee', fim_em: 100 },
    ];
    globalThis.fetch = fetchFalso({
      'GET /api/orq/equipe': bruto,
      'GET /api/v1/subir/politica': { modo_automatico: 'desligada', revisao_cruzada: 'sempre', etag: 'e1' },
      'GET /api/v1/subir/sem-declaracao': { itens: [{ conversa_id: 99, titulo: 'Ajuste no calcula-impostos', pedido: 'subir' }] },
    });
    E.estado.orqEstado = { entregas };
    const { VistaSubir } = await import(js('lazy/orq-subir.js'));
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const vs = new VistaSubir(raiz);
    vs.definirSubvista('esperando');
    await assentar();

    const barra = raiz.querySelector('.n3b-startup-barra');
    assert.ok(barra, 'barra de filtro por startup deve aparecer');
    assert.deepEqual(
      raiz.querySelectorAll('section.n3b-startup').map((s) => s.getAttribute('data-startup')),
      ['nota-do-afiliado', 'so-infra'],
    );
    assert.deepEqual(
      raiz.querySelector('section.n3b-startup[data-startup="nota-do-afiliado"]').querySelectorAll('section.n3b-proj').map((p) => p.getAttribute('data-projeto')),
      ['calcula-impostos', 'nota-do-afiliado'],
    );
    assert.equal(raiz.querySelector('article[data-sem-declaracao="99"]')?.querySelector('.n3b-startup-selo')?.textContent, 'Nota / notas.dev');

    // Filtra para SO & Infraestrutura
    barra.querySelector('button[data-filtro-startup="so-infra"]').dispatch('click');
    await assentar();
    assert.deepEqual(
      raiz.querySelectorAll('section.n3b-startup').map((s) => s.getAttribute('data-startup')),
      ['so-infra'],
    );
    assert.equal(raiz.querySelectorAll('article[data-sem-declaracao]').length, 0, 'sem declaracao do nota fica oculta no filtro do so-infra');

    // Volta para Todas e testa No ar agrupado por startup
    raiz.querySelector('.n3b-startup-barra').querySelector('button[data-filtro-startup=""]').dispatch('click');
    vs.definirSubvista('no-ar');
    await assentar();
    assert.deepEqual(
      raiz.querySelectorAll('section.n3b-startup').map((s) => s.getAttribute('data-startup')),
      ['historico-precos', 'nota-do-afiliado'],
    );

    // Como sobe mostra resumo Por startup
    vs.definirSubvista('como-sobe');
    await assentar();
    assert.match(raiz.textContent, /Por startup/);
    assert.equal(raiz.querySelectorAll('[data-startup-politica]').length, 3);
    raiz.remove();
  });
});

describe('Subir · subida automática (#104930): ligar/desligar, sem ou com migration', () => {
  beforeEach(() => logar());
  // Contrato de GET/PUT /api/v1/subir/politica combinado com o backend.
  const POL = {
    modo_automatico: 'desligada', subida_auto_em: null, sem_janela: false, revisao_cruzada: 'com_migracao',
    agente_release: true, agente_release_editavel: true, fiscal: true, fiscal_editavel: false, etag: 'e1',
  };
  const dialogo = () => document.querySelectorAll('dialog').at(-1);
  const pedidosPol = (metodo) => globalThis.fetch.pedidos.filter((x) => x.metodo === metodo && x.caminho === '/api/v1/subir/politica');
  const textoBotao = (raiz, t) => raiz.querySelectorAll('button').find((b) => b.textContent.trim() === t);
  // Vista que fica na tela segue ouvindo os eventos: um teste que falha no meio não pode sujar o próximo.
  const criadas = [];
  afterEach(() => { for (const r of criadas.splice(0)) r.remove(); });
  const anexar = () => {
    const r = document.createElement('section');
    document.body.append(r);
    criadas.push(r);
    return r;
  };
  /** Servidor da política: o PUT recusa etag_base velho com 409 e devolve a política com etag novo (ou nada). */
  function servidorPolitica(inicial, { putSemCorpo = false } = {}) {
    const s = { pol: { ...inicial }, n: 1 };
    s.rotas = {
      'GET /api/v1/subir/politica': () => ({ ...s.pol }),
      'PUT /api/v1/subir/politica': (_u, corpo) => {
        if (corpo.etag_base !== undefined && corpo.etag_base !== s.pol.etag) return { __status: 409, erro: { codigo: 'conflito.versao', mensagem: 'A política mudou.' } };
        const { etag_base: _e, ...mud } = corpo;
        s.pol = { ...s.pol, ...mud, etag: `e${++s.n}` };
        return putSemCorpo ? {} : { ...s.pol };
      },
    };
    return s;
  }
  async function abrir(rotas, subvista = 'como-sobe') {
    globalThis.fetch = fetchFalso(rotas);
    const { VistaSubir } = await import(js('lazy/orq-subir.js'));
    const raiz = anexar();
    const vs = new VistaSubir(raiz);
    vs.definirSubvista(subvista);
    await assentar();
    return { raiz, vs };
  }
  const interruptor = (raiz) => raiz.querySelector('button[data-acao="subida-auto"]');
  const selo = (raiz) => raiz.querySelector('[data-politica-selo]').textContent;
  const marcar = async (input, valor) => {
    input.checked = valor;
    input.dispatch('change');
    await assentar(16);
  };

  test('contrato: três modos, revisão com padrão "só com migration", valor cru do domínio e campos travados', async () => {
    const S = await import(js('lazy/n3b-subir.js'));
    assert.deepEqual(S.MODOS_AUTO.map(([k]) => k), ['desligada', 'sem_migracao', 'com_migracao']);
    assert.deepEqual(S.REVISAO_CRUZADA, [['nunca', 'Nunca'], ['com_migracao', 'Só com migration'], ['risco_medio_alto', 'Migration e risco médio/alto']]);
    const p = S.lerPolitica({ ok: true, modo_automatico: 'com_migracao', subida_auto_em: 1797000000000, sem_janela: true, agente_release: true, fiscal: true, fiscal_editavel: false, pode_editar: false, etag: 'x' });
    assert.deepEqual(
      [p.modo, p.subidaAutoEm, p.semJanela, p.revisao, p.agenteReleaseEditavel, p.fiscalEditavel, p.podeEditar, p.etag],
      ['com_migracao', 1797000000000, true, 'com_migracao', true, false, false, 'x'],
      'revisão ausente vira "só com migration"; só *_editavel: false trava',
    );
    assert.deepEqual(['', 'sem-migracao', 'todas'].map((m) => S.lerPolitica({ modo_automatico: m }).modo), ['desligada', 'sem_migracao', 'com_migracao'], 'valor cru do domínio');
    assert.deepEqual(['', 'migracao', 'risco'].map((r) => S.lerPolitica({ revisao_cruzada: r }).revisao), ['nunca', 'com_migracao', 'risco_medio_alto']);
    assert.equal(S.lerPolitica({}).modo, 'desligada', 'nasce desligada');
    assert.equal(S.lerPolitica({ modo_automatico: 'risco_baixo' }).modo, 'risco_baixo', 'modo desconhecido fica como veio');
    assert.equal(S.lerPolitica({ subida_auto_em: null }).subidaAutoEm, null);
    assert.equal(S.lerPolitica({ fiscal: true }).podeEditar, null, 'sem pode_editar, a tela decide pelo papel');
    assert.deepEqual(['desligada', 'sem_migracao', 'com_migracao'].map(S.rotuloModo),
      ['Subida automática desligada', 'Subida automática ligada · sem migration', 'Subida automática ligada · com migration']);
  });

  test('Desligada: o interruptor liga só depois de confirmar, sempre sem migration; desligar não pergunta', async () => {
    const srv = servidorPolitica(POL);
    const { raiz } = await abrir(srv.rotas);
    assert.equal(interruptor(raiz).getAttribute('role'), 'switch');
    assert.equal(interruptor(raiz).getAttribute('aria-checked'), 'false');
    assert.equal(selo(raiz), 'Desligada');
    assert.match(raiz.textContent, /Nasce desligada/);
    assert.equal(raiz.querySelector('input[data-politica="sem_janela"]'), null, '"sem janela" só com a subida ligada');
    assert.equal(raiz.querySelector('[data-foco="modo"]'), null, 'escolha do modo só com a subida ligada');
    // cancelar não muda nada
    interruptor(raiz).dispatch('click');
    await assentar();
    assert.match(dialogo().textContent, /Ligar a subida automática\?/);
    assert.match(dialogo().textContent, /com migration continua esperando o teu clique/);
    assert.match(dialogo().textContent, /declarado ou atualizado depois de ligar/);
    textoBotao(dialogo(), 'Cancelar').dispatch('click');
    await assentar();
    assert.equal(pedidosPol('PUT').length, 0, 'cancelar não manda nada');
    assert.equal(interruptor(raiz).getAttribute('aria-checked'), 'false');
    // confirmar liga sem migration, com o etag que a tela leu
    interruptor(raiz).dispatch('click');
    await assentar();
    dialogo().querySelector('[data-confirmar]').dispatch('click');
    await assentar(16);
    assert.deepEqual(pedidosPol('PUT').map((x) => x.corpo), [{ modo_automatico: 'sem_migracao', etag_base: 'e1' }]);
    assert.ok(pedidosPol('PUT')[0].cab['Idempotency-Key'], 'PUT com Idempotency-Key');
    assert.equal(interruptor(raiz).getAttribute('aria-checked'), 'true');
    assert.equal(selo(raiz), 'Ligada · sem migration');
    assert.ok(raiz.querySelector('input[data-politica="sem_janela"]'), '"sem janela" à vista com a subida ligada');
    assert.match(raiz.querySelector('[data-politica-desde="nao"]').textContent, /declarada ou atualizada depois de ligar/);
    // desligar: sem diálogo, com o etag novo
    interruptor(raiz).dispatch('click');
    await assentar(16);
    assert.equal(document.querySelectorAll('dialog').length, 0, 'desligar não pergunta');
    assert.deepEqual(pedidosPol('PUT').at(-1).corpo, { modo_automatico: 'desligada', etag_base: 'e2' });
    assert.equal(interruptor(raiz).getAttribute('aria-checked'), 'false');
    assert.equal(raiz.querySelector('input[data-politica="sem_janela"]'), null);
    raiz.remove();
  });

  test('Com migration pede confirmação reforçada ("entendi" marcado); a opção já marcada não manda PUT', async () => {
    const em = Date.UTC(2026, 11, 18, 12, 0);
    const srv = servidorPolitica({ ...POL, modo_automatico: 'sem_migracao', subida_auto_em: em, revisao_cruzada: 'nunca' });
    const { raiz } = await abrir(srv.rotas);
    const op = (v) => raiz.querySelector('[data-foco="modo"]').querySelector(`[data-valor="${v}"]`);
    assert.deepEqual(raiz.querySelector('[data-foco="modo"]').querySelectorAll('[role="radio"]').map((b) => b.textContent), ['Sem migration', 'Com e sem migration']);
    assert.match(raiz.querySelector('[data-politica-desde="sim"]').textContent, /^Ligada desde .+: só sobe sozinha a entrega declarada ou atualizada depois disso/);
    op('sem_migracao').dispatch('click');
    await assentar();
    assert.equal(pedidosPol('PUT').length, 0, 'a opção já marcada não muda nada');
    // reforçada: travada até marcar o "entendi"; cancelar volta à opção de antes
    op('com_migracao').dispatch('click');
    await assentar();
    assert.match(dialogo().textContent, /Subir também as migrations sem clique\?/);
    assert.match(dialogo().textContent, /banco de produção é aplicada sem o teu clique/);
    assert.match(dialogo().textContent, /está em "Nunca"/, 'avisa que nenhuma migration passa por outro modelo');
    textoBotao(dialogo(), 'Cancelar').dispatch('click');
    await assentar();
    assert.equal(pedidosPol('PUT').length, 0);
    assert.equal(op('sem_migracao').getAttribute('aria-checked'), 'true', 'cancelar volta à opção de antes');
    op('com_migracao').dispatch('click');
    await assentar();
    const d = dialogo();
    const ok = d.querySelector('[data-confirmar]');
    assert.equal(ok.disabled, true, 'sem o "entendi", o botão fica travado');
    ok.dispatch('click');
    await assentar();
    assert.equal(pedidosPol('PUT').length, 0, 'clique sem o "entendi" não liga');
    await marcar(d.querySelector('input[data-ciente]'), true);
    assert.equal(ok.disabled, false);
    ok.dispatch('click');
    await assentar(16);
    assert.deepEqual(pedidosPol('PUT').map((x) => x.corpo), [{ modo_automatico: 'com_migracao', etag_base: 'e1' }]);
    assert.equal(selo(raiz), 'Ligada · com migration');
    assert.match(raiz.textContent, /Migrations também sobem sem o teu clique/);
    // voltar a sem migration não pergunta
    op('sem_migracao').dispatch('click');
    await assentar(16);
    assert.equal(document.querySelectorAll('dialog').length, 0);
    assert.deepEqual(pedidosPol('PUT').at(-1).corpo, { modo_automatico: 'sem_migracao', etag_base: 'e2' });
    raiz.remove();
  });

  test('"sem janela", revisão nos três modos e campo travado pelo servidor (sem PUT que não muda nada)', async () => {
    const { revisao_cruzada: _r, ...semRevisao } = POL;
    const srv = servidorPolitica({ ...semRevisao, modo_automatico: 'sem_migracao' });
    const { raiz } = await abrir(srv.rotas);
    const janela = () => raiz.querySelector('input[data-politica="sem_janela"]');
    assert.equal(janela().checked, false);
    assert.match(janela().closest('label').textContent, /Subir também sem janela aberta.*CorpPane fechado/);
    await marcar(janela(), true);
    assert.deepEqual(pedidosPol('PUT').at(-1).corpo, { sem_janela: true, etag_base: 'e1' });
    assert.equal(janela().checked, true);
    const rev = () => raiz.querySelector('[data-foco="revisao"]');
    assert.deepEqual(rev().querySelectorAll('[role="radio"]').map((b) => [b.getAttribute('data-valor'), b.textContent]),
      [['nunca', 'Nunca'], ['com_migracao', 'Só com migration'], ['risco_medio_alto', 'Migration e risco médio/alto']]);
    assert.equal(rev().querySelector('[aria-checked="true"]').getAttribute('data-valor'), 'com_migracao', 'ausente: só com migration');
    rev().querySelector('[data-valor="com_migracao"]').dispatch('click');
    await assentar();
    assert.equal(pedidosPol('PUT').length, 1, 'a revisão já marcada não manda PUT');
    rev().querySelector('[data-valor="risco_medio_alto"]').dispatch('click');
    await assentar(16);
    assert.deepEqual(pedidosPol('PUT').at(-1).corpo, { revisao_cruzada: 'risco_medio_alto', etag_base: 'e2' });
    // fiscal_editavel: false fica à vista, desabilitado, e não manda PUT
    const fiscal = raiz.querySelector('input[data-politica="fiscal"]');
    assert.equal(fiscal.checked, true);
    assert.equal(fiscal.disabled, true);
    assert.match(fiscal.closest('label').textContent, /definido pelo servidor/);
    await marcar(fiscal, false);
    assert.equal(pedidosPol('PUT').length, 2, 'campo travado não manda PUT');
    const rel = raiz.querySelector('input[data-politica="agente_release"]');
    assert.ok(!rel.disabled, 'agente_release_editavel: true');
    await marcar(rel, false);
    assert.deepEqual(pedidosPol('PUT').at(-1).corpo, { agente_release: false, etag_base: 'e3' });
    raiz.remove();
  });

  test('pode_editar: o servidor decide (com área gravável); sem ele, só administrador; serviço nunca', async () => {
    const editavel = (raiz) => !interruptor(raiz).disabled;
    logar('usuario');
    let { raiz } = await abrir(servidorPolitica({ ...POL, pode_editar: true }).rotas);
    assert.ok(editavel(raiz), 'usuário comum com pode_editar: true muda');
    assert.equal(raiz.querySelector('[data-politica-so-leitura]'), null);
    raiz.remove();
    logar('administrador');
    ({ raiz } = await abrir(servidorPolitica({ ...POL, modo_automatico: 'sem_migracao', pode_editar: false }).rotas));
    assert.ok(!editavel(raiz), 'administrador com pode_editar: false só lê');
    interruptor(raiz).dispatch('click');
    await assentar();
    assert.equal(document.querySelectorAll('dialog').length, 0, 'interruptor travado não abre diálogo');
    assert.equal(raiz.querySelectorAll('[role="radio"]').length, 0, 'sem controles de modo e de revisão');
    assert.match(raiz.textContent, /Modo: Sem migration/);
    assert.match(raiz.textContent, /Só com migration/);
    assert.ok(raiz.querySelector('[data-politica-so-leitura]'));
    for (const c of raiz.querySelectorAll('input')) assert.equal(c.disabled, true, c.getAttribute('data-politica'));
    assert.equal(pedidosPol('PUT').length, 0);
    raiz.remove();
    logar('usuario');
    ({ raiz } = await abrir(servidorPolitica(POL).rotas));
    assert.ok(!editavel(raiz), 'sem pode_editar, usuário comum só lê');
    raiz.remove();
    logar('administrador', 'somente_leitura');
    ({ raiz } = await abrir(servidorPolitica({ ...POL, pode_editar: true }).rotas));
    assert.ok(!editavel(raiz), 'área somente leitura não muda');
    raiz.remove();
    logar('administrador');
    E.estado.eu.tipo_ator = 'servico';
    ({ raiz } = await abrir(servidorPolitica({ ...POL, pode_editar: true }).rotas));
    assert.ok(!editavel(raiz), 'serviço nunca liga a subida automática');
    raiz.remove();
  });

  test('PUT: 409 relê e avisa; rota faltando e erro do servidor avisam sem mudar; resposta sem a política relê o etag', async () => {
    const avisos = anexar();
    avisos.id = 'avisos';
    const srv = servidorPolitica({ ...POL, modo_automatico: 'sem_migracao' });
    let { raiz } = await abrir(srv.rotas);
    srv.pol = { ...srv.pol, modo_automatico: 'com_migracao', etag: 'de-outra-tela' };
    await marcar(raiz.querySelector('input[data-politica="sem_janela"]'), true);
    assert.equal(pedidosPol('PUT').at(-1).corpo.etag_base, 'e1');
    assert.match(avisos.textContent, /A política mudou em outro lugar antes de salvar\. Recarreguei a versão atual/);
    assert.equal(pedidosPol('GET').length, 2, 'relê a política depois do 409');
    assert.equal(selo(raiz), 'Ligada · com migration', 'mostra a versão atual');
    assert.equal(raiz.querySelector('input[data-politica="sem_janela"]').checked, false, 'a mudança recusada não fica na tela');
    raiz.remove();

    ({ raiz } = await abrir({ 'GET /api/v1/subir/politica': () => ({ ...srv.pol }) }));
    interruptor(raiz).dispatch('click');
    await assentar(16);
    assert.match(avisos.textContent, /Salvar a política ainda não está ligado neste servidor/);
    assert.equal(interruptor(raiz).getAttribute('aria-checked'), 'true', 'nada mudou');
    assert.equal(pedidosPol('GET').length, 1, 'sem 409 não relê');
    raiz.remove();

    ({ raiz } = await abrir({ ...srv.rotas, 'PUT /api/v1/subir/politica': { __status: 500, erro: { codigo: 'interno', mensagem: 'Falhou ao gravar a política.' } } }));
    interruptor(raiz).dispatch('click');
    await assentar(16);
    assert.match(avisos.textContent, /Falhou ao gravar a política\./);
    assert.equal(interruptor(raiz).getAttribute('aria-checked'), 'true');
    raiz.remove();

    const srv2 = servidorPolitica(POL, { putSemCorpo: true });
    ({ raiz } = await abrir(srv2.rotas));
    interruptor(raiz).dispatch('click');
    await assentar();
    dialogo().querySelector('[data-confirmar]').dispatch('click');
    await assentar(16);
    assert.equal(pedidosPol('GET').length, 2, 'PUT sem a política: relê');
    assert.equal(selo(raiz), 'Ligada · sem migration');
    await marcar(raiz.querySelector('input[data-politica="sem_janela"]'), true);
    assert.equal(pedidosPol('PUT').at(-1).corpo.etag_base, 'e2', 'o PUT seguinte vai com o etag relido');
    raiz.remove();
    avisos.remove();
  });

  test('Esperando lê a política ao abrir e a faixa diz o modo, com atalho pra Como sobe', async () => {
    E.estado.orqEstado = { entregas: [{ id: 1, estado: 'pronta', produto: 'bot', branch: 'b', sha: 'aaaaaaaaaaaa' }] };
    const casos = [
      [POL, 'desligada', /^Subida automática desligada: toda entrega abaixo espera o teu clique\.$/],
      [{ ...POL, modo_automatico: 'sem_migracao' }, 'sem_migracao', /^Subida automática ligada · sem migration: .*com migration, ela espera aqui o teu clique\. Só anda com o CorpPane aberto numa tela\.$/],
      [{ ...POL, modo_automatico: 'com_migracao', sem_janela: true }, 'com_migracao', /^Subida automática ligada · com migration: a entrega pronta sobe sozinha .*inclusive com migration\.$/],
    ];
    for (const [pol, modo, re] of casos) {
      const { raiz } = await abrir({ 'GET /api/v1/subir/politica': pol }, 'esperando');
      assert.equal(pedidosPol('GET').length, 1, `${modo}: lida ao abrir Esperando, sem passar por Como sobe`);
      const f = raiz.querySelector('div.n3b-pol-faixa');
      assert.equal(f.getAttribute('data-politica'), modo);
      assert.match(f.querySelector('span').textContent, re);
      assert.ok(raiz.querySelector('article[data-entrega="1"]'), 'a entrega segue abaixo da faixa');
      raiz.remove();
    }
    // o atalho leva a Como sobe, que usa a política já lida
    let { raiz, vs } = await abrir({ 'GET /api/v1/subir/politica': { ...POL, modo_automatico: 'sem_migracao' } }, 'esperando');
    raiz.querySelector('button[data-acao="configurar-subida-auto"]').dispatch('click');
    await assentar();
    assert.equal(vs.subvista, 'como-sobe');
    assert.equal(interruptor(raiz).getAttribute('aria-checked'), 'true');
    assert.equal(pedidosPol('GET').length, 1, 'Como sobe não relê à toa');
    raiz.remove();
    // Atualizar relê a política, e a faixa segue com o último modo lido enquanto isso
    const srv = servidorPolitica(POL);
    ({ raiz, vs } = await abrir({ ...srv.rotas, 'GET /api/orq/estado': () => ({ entregas: E.estado.orqEstado.entregas }) }, 'esperando'));
    srv.pol = { ...srv.pol, modo_automatico: 'com_migracao', etag: 'e9' };
    textoBotao(raiz, 'Atualizar').dispatch('click');
    assert.equal(raiz.querySelector('div.n3b-pol-faixa').getAttribute('data-politica'), 'desligada');
    await assentar(16);
    assert.equal(pedidosPol('GET').length, 2);
    assert.equal(raiz.querySelector('div.n3b-pol-faixa').getAttribute('data-politica'), 'com_migracao');
    raiz.remove();
    // sem política lida, a faixa não afirma modo nenhum
    ({ raiz } = await abrir({ 'GET /api/v1/subir/politica': { __status: 500, erro: { codigo: 'interno', mensagem: 'x' } } }, 'esperando'));
    const f = raiz.querySelector('div.n3b-pol-faixa');
    assert.equal(f.getAttribute('data-politica'), 'desconhecida');
    assert.doesNotMatch(f.textContent, /desligada|ligada ·/);
    raiz.remove();
  });

  test('W-95 e L-01: sair/401 e troca de área zeram a política, resposta em voo não vaza, escondida não lê', async () => {
    const { VistaSubir } = await import(js('lazy/orq-subir.js'));
    E.estado.orqEstado = { entregas: [] };
    globalThis.fetch = fetchFalso({ 'GET /api/v1/subir/politica': POL });
    const oculta = document.createElement('section');
    new VistaSubir(oculta).definirSubvista('esperando');
    await assentar();
    // (a leitura das startups, GET /api/orq/equipe, é do render do fb5a47e7 e fica de fora desta conta)
    assert.deepEqual(globalThis.fetch.pedidos.filter((x) => x.caminho.startsWith('/api/v1/subir/')).map((x) => x.caminho), [],
      'vista fora da tela não busca a política nem o "Sem entrega declarada"');

    const raiz = anexar();
    const vs = new VistaSubir(raiz);
    vs.definirSubvista('esperando');
    await assentar();
    assert.equal(vs.n3b.politica.etag, 'e1');
    E.limparEstado();
    assert.equal(vs.n3b, null, 'sair/401 zera a política e o "Sem entrega declarada"');
    assert.equal(raiz.querySelector('div.n3b-pol-faixa'), null);
    vs.render();
    await assentar();
    assert.equal(pedidosPol('GET').length, 1, 'deslogada, não busca');

    logar();
    vs.render();
    await assentar();
    assert.equal(pedidosPol('GET').length, 2);
    E.emitir('area-trocada', { area: 'outra' });
    assert.equal(vs.n3b.politica, undefined, 'troca de área: nada da política anterior');
    await assentar();
    assert.equal(pedidosPol('GET').length, 3, 'relê na área nova');

    // Esperando: a resposta que voava quando a 1ª pessoa saiu não volta pro cache nem pra tela
    const presos = [];
    // Só a política fica presa; o resto (as startups do fb5a47e7) responde na hora, sem nada.
    const resto = () => Promise.resolve(new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } }));
    globalThis.fetch = (url) => {
      if (!String(url).includes('/api/v1/subir/politica')) return resto();
      const quem = E.estado.eu ? E.estado.eu.pessoa : '';
      const corpo = JSON.stringify({ ok: true, ...POL, modo_automatico: quem === 'ana' ? 'com_migracao' : 'desligada', etag: `da-${quem}` });
      return new Promise((ok) => presos.push(() => ok(new Response(corpo, { status: 200, headers: { 'content-type': 'application/json' } }))));
    };
    logar();
    vs.render();
    await assentar();
    assert.equal(vs.n3b.polSit, 'carregando');
    E.limparEstado();
    for (const soltar of presos.splice(0)) soltar();
    await assentar(16);
    assert.equal(vs.n3b, null, 'a resposta da 1ª pessoa não entra no cache');
    assert.equal(raiz.querySelector('div.n3b-pol-faixa'), null, 'nem na tela');

    // Como sobe: a resposta da 1ª pessoa que chega depois da 2ª também não aparece
    logar();
    vs.definirSubvista('como-sobe');
    await assentar();
    assert.equal(presos.length, 1);
    E.limparEstado();
    logar('usuario');
    vs.render();
    await assentar();
    assert.equal(presos.length, 2, 'a 2ª pessoa lê do zero');
    presos[1]();
    await assentar(16);
    presos[0]();
    await assentar(16);
    assert.equal(vs.n3b.politica.etag, 'da-bia');
    assert.equal(selo(raiz), 'Desligada', 'a resposta atrasada da 1ª pessoa não aparece');
    assert.equal(interruptor(raiz).getAttribute('aria-checked'), 'false');
  });

  test('um PUT por vez: o segundo clique enquanto o primeiro voa não sai (levaria o etag velho)', async () => {
    const srv = servidorPolitica({ ...POL, modo_automatico: 'sem_migracao' });
    const { raiz } = await abrir(srv.rotas);
    raiz.querySelector('[data-foco="revisao"]').querySelector('[data-valor="nunca"]').dispatch('click');
    await marcar(raiz.querySelector('input[data-politica="agente_release"]'), false);
    assert.deepEqual(pedidosPol('PUT').map((x) => x.corpo), [{ revisao_cruzada: 'nunca', etag_base: 'e1' }]);
    assert.equal(raiz.querySelector('input[data-politica="agente_release"]').checked, true, 'a tela volta ao que o servidor tem');
    assert.equal(raiz.querySelector('[data-foco="revisao"]').querySelector('[aria-checked="true"]').getAttribute('data-valor'), 'nunca');
  });

  // Aviso do servidor depois de um PUT (`emitir_aviso_orq` em nucleo_estado.rs), como o main.js o repassa.
  const avisoPolitica = (tipo = 'subir.politica_atualizada', nome = 'orq.atualizado') =>
    E.emitir('n4t-evento', { nome, dados: { tipo, area: 'trabalho', detalhe: {}, em: Date.now() } });

  test('aviso de mudança (SSE subir.politica_atualizada) relê: Como sobe sem piscar nem perder o foco, e a faixa de Esperando', async () => {
    const srv = servidorPolitica(POL);
    const { raiz, vs } = await abrir(srv.rotas);
    assert.equal(pedidosPol('GET').length, 1);
    avisoPolitica('subir.entrega');
    avisoPolitica('subir.politica_atualizada', 'agenda.evento');
    await assentar();
    assert.equal(pedidosPol('GET').length, 1, 'só o aviso da política relê');
    // outra aba liga com migration; o foco está no interruptor desta
    srv.pol = { ...srv.pol, modo_automatico: 'com_migracao', subida_auto_em: Date.UTC(2026, 11, 18, 15, 0), etag: 'e9' };
    interruptor(raiz).focus();
    avisoPolitica();
    assert.equal(vs.n3b.polSit, 'carregando');
    assert.equal(selo(raiz), 'Desligada', 'enquanto relê, segue a última política lida, sem "Carregando…"');
    assert.equal(document.activeElement, interruptor(raiz), 'o foco não cai');
    await assentar(16);
    assert.equal(pedidosPol('GET').length, 2);
    assert.equal(selo(raiz), 'Ligada · com migration');
    assert.equal(interruptor(raiz).getAttribute('aria-checked'), 'true');
    assert.equal(document.activeElement, interruptor(raiz), 'o foco segue no interruptor redesenhado');
    // o PUT seguinte leva o etag relido
    raiz.querySelector('[data-foco="modo"]').querySelector('[data-valor="sem_migracao"]').dispatch('click');
    await assentar(16);
    assert.deepEqual(pedidosPol('PUT').map((x) => x.corpo), [{ modo_automatico: 'sem_migracao', etag_base: 'e9' }]);
    // Esperando: a faixa acompanha
    vs.definirSubvista('esperando');
    await assentar(16);
    assert.equal(raiz.querySelector('div.n3b-pol-faixa').getAttribute('data-politica'), 'sem_migracao');
    srv.pol = { ...srv.pol, modo_automatico: 'desligada', subida_auto_em: null, etag: 'e10' };
    avisoPolitica();
    await assentar(16);
    assert.equal(raiz.querySelector('div.n3b-pol-faixa').getAttribute('data-politica'), 'desligada');
  });

  test('aviso de mudança: escondida ou sem pessoa não lê (L-01 / W-95); a leitura que voava antes do aviso não vale', async () => {
    const srv = servidorPolitica(POL);
    const { raiz, vs } = await abrir(srv.rotas);
    raiz.hidden = true;
    srv.pol = { ...srv.pol, modo_automatico: 'sem_migracao', etag: 'e7' };
    avisoPolitica();
    await assentar();
    assert.equal(pedidosPol('GET').length, 1, 'escondida: só marca a leitura como velha');
    raiz.hidden = false;
    vs.render();
    await assentar(16);
    assert.equal(pedidosPol('GET').length, 2, 'de volta à tela, relê');
    assert.equal(selo(raiz), 'Ligada · sem migration');
    E.limparEstado();
    avisoPolitica();
    vs.render();
    await assentar();
    assert.equal(pedidosPol('GET').length, 2, 'sem pessoa, nada');

    // A leitura que saiu antes do aviso (com a política de antes) e chega depois da seguinte é descartada.
    logar();
    const presos = [];
    const respostas = [{ modo_automatico: 'desligada', etag: 'antes' }, { modo_automatico: 'com_migracao', etag: 'depois' }];
    // Só a política fica presa; o resto (as startups do fb5a47e7) responde na hora, sem nada.
    const resto = () => Promise.resolve(new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } }));
    globalThis.fetch = (url) => {
      if (!String(url).includes('/api/v1/subir/politica')) return resto();
      const corpo = JSON.stringify({ ok: true, ...POL, ...respostas[presos.length] });
      return new Promise((ok) => presos.push(() => ok(new Response(corpo, { status: 200, headers: { 'content-type': 'application/json' } }))));
    };
    vs.render();
    await assentar();
    assert.equal(presos.length, 1);
    avisoPolitica();
    await assentar();
    assert.equal(presos.length, 2, 'o aviso pede uma leitura nova');
    presos[1]();
    await assentar(16);
    presos[0]();
    await assentar(16);
    assert.equal(vs.n3b.politica.etag, 'depois');
    assert.equal(selo(raiz), 'Ligada · com migration', 'a leitura de antes do aviso não volta pra tela');
  });

  test('aviso que chega com o PUT voando não relê no meio: relê depois e pega o que a outra aba mudou', async () => {
    const srv = servidorPolitica({ ...POL, modo_automatico: 'sem_migracao' });
    const put = srv.rotas['PUT /api/v1/subir/politica'];
    let vs = null;
    let durante = null;
    const rotas = {
      ...srv.rotas,
      'PUT /api/v1/subir/politica': (u, corpo) => {
        const r = put(u, corpo);
        // outra aba grava logo depois deste PUT, e o aviso chega antes da resposta dele
        srv.pol = { ...srv.pol, sem_janela: true, etag: 'outra-aba' };
        avisoPolitica();
        durante = { velha: vs.n3b.polVelha, sit: vs.n3b.polSit, gets: pedidosPol('GET').length };
        return r;
      },
    };
    let raiz;
    ({ raiz, vs } = await abrir(rotas));
    raiz.querySelector('[data-foco="revisao"]').querySelector('[data-valor="nunca"]').dispatch('click');
    await assentar(24);
    assert.deepEqual(durante, { velha: true, sit: 'ok', gets: 1 }, 'com o PUT voando, o aviso só anota: nada de reler no meio');
    assert.deepEqual(pedidosPol('PUT').map((x) => x.corpo), [{ revisao_cruzada: 'nunca', etag_base: 'e1' }]);
    assert.equal(pedidosPol('GET').length, 2, 'relê quando o PUT termina');
    assert.equal(vs.n3b.politica.etag, 'outra-aba');
    assert.equal(raiz.querySelector('input[data-politica="sem_janela"]').checked, true, 'o que a outra aba mudou aparece');
    assert.equal(raiz.querySelector('[data-foco="revisao"]').querySelector('[aria-checked="true"]').getAttribute('data-valor'), 'nunca');
  });

  test('troca de área ou saída com o diálogo aberto: confirmar não manda PUT nenhum (W-95 / PS-C2)', async () => {
    const srv = servidorPolitica(POL);
    const { raiz, vs } = await abrir(srv.rotas);
    // Ligar (confirmação simples): a área muda com o diálogo aberto
    interruptor(raiz).dispatch('click');
    await assentar();
    const d1 = dialogo();
    assert.match(d1.textContent, /Ligar a subida automática\?/);
    E.iniciarTrocaArea('outra');
    await assentar(16);
    d1.querySelector('[data-confirmar]').dispatch('click');
    await assentar(16);
    assert.equal(pedidosPol('PUT').length, 0, 'troca de área com o diálogo aberto: o PUT não sai');
    // Com migration (confirmação reforçada): sai uma pessoa e entra outra com o diálogo aberto
    logar();
    srv.pol = { ...srv.pol, modo_automatico: 'sem_migracao', etag: 'e5' };
    vs.render();
    await assentar(16);
    const modo = () => raiz.querySelector('[data-foco="modo"]');
    modo().querySelector('[data-valor="com_migracao"]').dispatch('click');
    await assentar();
    const d2 = dialogo();
    await marcar(d2.querySelector('input[data-ciente]'), true);
    logar('usuario');
    d2.querySelector('[data-confirmar]').dispatch('click');
    await assentar(16);
    assert.equal(pedidosPol('PUT').length, 0, 'outra pessoa entrou com o diálogo aberto: o PUT da 1ª não sai');
    // Sem nada mudar com o diálogo aberto, o mesmo caminho manda o PUT
    logar();
    vs.render();
    await assentar(16);
    modo().querySelector('[data-valor="com_migracao"]').dispatch('click');
    await assentar();
    const d3 = dialogo();
    await marcar(d3.querySelector('input[data-ciente]'), true);
    d3.querySelector('[data-confirmar]').dispatch('click');
    await assentar(16);
    assert.deepEqual(pedidosPol('PUT').map((x) => x.corpo), [{ modo_automatico: 'com_migracao', etag_base: 'e5' }]);
  });

  test('com startups (fb5a47e7): Como sobe redesenha no mesmo nó; o foco fica, o fim do PUT aparece e o filtro vale em "Por startup"', async () => {
    const srv = servidorPolitica({ ...POL, modo_automatico: 'sem_migracao' });
    const equipe = {
      startups: [
        { id: 3, slug: 'nota', nome: 'Nota', area_trabalho: 'trabalho', repos: ['produtos/nota'], subida_auto: true, ativa: true },
        { id: 7, slug: 'so-infra', nome: 'SO & Infra', area_trabalho: 'trabalho', repos: ['painel'], subida_auto: false, ativa: true },
      ],
    };
    const { raiz } = await abrir({ ...srv.rotas, 'GET /api/orq/equipe': equipe });
    const barras = () => raiz.querySelectorAll('.n3b-startup-barra');
    const porStartup = () => raiz.querySelectorAll('[data-startup-politica]').map((li) => li.getAttribute('data-startup-politica'));
    const no = () => raiz.querySelector('section.n3b-pol-auto').parentNode;
    assert.equal(barras().length, 1, 'barra de filtro por startup em Como sobe');
    assert.deepEqual(porStartup(), ['nota', 'so-infra']);
    assert.match(raiz.querySelector('[data-startup-politica="nota"]').textContent, /automática/);
    const corpoComo = no();
    assert.equal(corpoComo.parentNode.firstChild, barras()[0], 'a barra vem antes do corpo de Como sobe');
    // Outro aviso do servidor (orq-estado) e o da política redesenham sem tirar o interruptor da tela.
    interruptor(raiz).focus();
    E.emitir('orq-estado', {});
    await assentar();
    assert.equal(no(), corpoComo, 'o mesmo nó');
    assert.equal(barras().length, 1);
    assert.equal(document.activeElement, interruptor(raiz), 'o foco segue no interruptor');
    srv.pol = { ...srv.pol, modo_automatico: 'com_migracao', etag: 'e8' };
    avisoPolitica();
    await assentar(16);
    assert.equal(selo(raiz), 'Ligada · com migration');
    assert.equal(document.activeElement, interruptor(raiz), 'o foco segue depois de reler');
    // PUT preso até `soltar()`, pra redesenhar com ele voando.
    let portao = null;
    const prender = () => {
      let ok;
      portao = new Promise((r) => { ok = r; });
      return () => { portao = null; ok(); };
    };
    const f0 = globalThis.fetch;
    globalThis.fetch = async (url, opc = {}) => {
      if ((opc.method || 'GET').toUpperCase() === 'PUT' && portao) await portao;
      return f0(url, opc);
    };
    globalThis.fetch.pedidos = f0.pedidos;
    // Outro aviso com o PUT voando: o interruptor volta travado e o foco cai; ao terminar, a tela é a do servidor.
    let soltar = prender();
    interruptor(raiz).dispatch('click');
    await assentar();
    assert.equal(no().getAttribute('aria-busy'), 'true');
    E.emitir('orq-estado', {});
    await assentar();
    assert.equal(interruptor(raiz).disabled, true, 'com o PUT voando, o interruptor redesenhado fica travado');
    soltar();
    await assentar(16);
    assert.deepEqual(pedidosPol('PUT').map((x) => x.corpo), [{ modo_automatico: 'desligada', etag_base: 'e8' }]);
    assert.equal(no(), corpoComo);
    assert.equal(no().getAttribute('aria-busy'), null, 'o corpo na tela sai de ocupado');
    assert.ok(!interruptor(raiz).disabled, 'o interruptor na tela destrava');
    assert.equal(interruptor(raiz).getAttribute('aria-checked'), 'false');
    assert.equal(selo(raiz), 'Desligada');
    assert.equal(document.activeElement, interruptor(raiz), 'o foco volta ao interruptor');
    // Filtro trocado com o PUT voando: o fim do PUT redesenha com o filtro de agora, sem trocar o nó.
    soltar = prender();
    raiz.querySelector('[data-foco="revisao"]').querySelector('[data-valor="nunca"]').dispatch('click');
    await assentar();
    barras()[0].querySelector('button[data-filtro-startup="so-infra"]').dispatch('click');
    await assentar();
    assert.deepEqual(porStartup(), ['so-infra']);
    soltar();
    await assentar(16);
    assert.deepEqual(pedidosPol('PUT').at(-1).corpo, { revisao_cruzada: 'nunca', etag_base: 'e2' }, 'com o etag que o 1º PUT devolveu');
    assert.equal(no(), corpoComo);
    assert.equal(barras().length, 1);
    assert.equal(barras()[0].querySelector('button[data-filtro-startup="so-infra"]').getAttribute('aria-pressed'), 'true');
    assert.deepEqual(porStartup(), ['so-infra'], '"Por startup" segue o filtro marcado na barra');
    assert.equal(raiz.querySelector('[data-foco="revisao"]').querySelector('[aria-checked="true"]').getAttribute('data-valor'), 'nunca');
  });
});

describe('Arquivos N3-B (W-54..W-56)', () => {
  beforeEach(() => logar());

  test('migalhas, ligações [[…]] e filtro de mídia', async () => {
    const A = await import(js('lazy/n3b-arquivos.js'));
    const m = A.migalhas('a/b', () => {});
    assert.deepEqual(m.querySelectorAll('li').map((l) => l.textContent), ['Drive', 'a', 'b']);
    const partes = A.partesComLigacoes('Veja [[Margem]] e [[Nada|outra]].', (t) => t === 'Margem');
    assert.deepEqual(partes.filter((p) => p.link).map((p) => [p.link, p.rot, p.ok]), [['Margem', 'Margem', true], ['Nada', 'outra', false]]);
    const itens = [{ id: 1, nome: 'a.png', tipo: 'image/png' }, { id: 2, nome: 'b.mp4' }, { id: 3, nome: 'c.txt' }, { id: 4, nome: 'd.pdf', por: { funcionario: 'ops' } }];
    assert.deepEqual(A.filtrarMidia(itens, 'tudo', '').map((x) => x.id), [1, 2, 4]);
    assert.deepEqual(A.filtrarMidia(itens, 'tudo', '@ops').map((x) => x.id), [4]);
    const corpo = A.corpoDaPagina('## Título\n- item [[X]]\ntexto', () => false, () => {});
    assert.ok(corpo.querySelector('h3') && corpo.querySelector('li'));
    assert.ok(corpo.querySelector('button.n3b-wiki-link'), 'ligação quebrada vira botão marcado');
  });

  test('Drive: tabela, cota, lixeira com contagem e drive-entrar; Wiki com 5 partes; Mídia em grade', async () => {
    globalThis.fetch = fetchFalso({
      'GET /api/orq/drive': (u) => (u.searchParams.get('pasta') === 'rel'
        ? { pastas: [], arquivos: [{ id: 3, nome: 'dentro.txt', caminho: 'rel/dentro.txt', versao: 1, por: { nome: 'Ana', funcionario: '', via: 'tela' } }], lixeira: 2, uso: { bytes: 900, limite: 1000, arquivos: 2 } }
        : { pastas: [{ nome: 'rel', caminho: 'rel', itens: 1 }], arquivos: [{ id: 1, nome: 'foto.png', caminho: 'foto.png', tipo: 'image/png', tamanho: 10, por: { funcionario: 'ops' } }], lixeira: 2, uso: { bytes: 900, limite: 1000, arquivos: 2 } }),
      'GET /api/orq/wiki/projetos': { projetos: [] },
      'GET /api/orq/wiki/paginas': { paginas: [{ id: 1, titulo: 'Margem por loja', tipo: 'regra', links: ['Outra'] }] },
    });
    const { VistaConhecimento } = await import(js('lazy/orq-conhecimento.js'));
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const vk = new VistaConhecimento(raiz);
    vk.definirSubvista('drive');
    await assentar();
    assert.ok(raiz.querySelector('table.n3b-tabela'));
    assert.ok(raiz.querySelector('progress'), 'cota em <progress>');
    assert.match(raiz.querySelector('button[data-acao="drive-lixeira"]').textContent, /Lixeira \(2\)/);
    raiz.querySelector('button[data-acao="drive-entrar"]').dispatch('click');
    await assentar();
    assert.match(raiz.textContent, /dentro\.txt/);
    assert.deepEqual(raiz.querySelector('nav.n3b-migalhas').querySelectorAll('li').map((l) => l.textContent), ['Drive', 'rel']);
    vk.definirSubvista('wiki');
    await assentar();
    assert.deepEqual(raiz.querySelectorAll('.n3b-seg-op').map((b) => b.getAttribute('data-valor')), ['paginas', 'grafo', 'revisao', 'fontes', 'rotinas']);
    assert.match(raiz.textContent, /Margem por loja/);
    vk.abrirPasta('');
    vk.definirSubvista('midia');
    await assentar();
    assert.equal(raiz.querySelectorAll('button.mid-cartao').length, 1);
    raiz.remove();
  });

  test('grafo em SVG sem style', async () => {
    const A = await import(js('lazy/n3b-arquivos.js'));
    const g = A.grafoSvg({ wikiPaginas: [] }, { nos: [{ id: 'a', titulo: 'A', tipo: 'regra', grau: 2 }, { id: 'b', titulo: 'B', tipo: 'produto', grau: 1 }], arestas: [{ origem: 'a', destino: 'b' }] });
    const svg = g.querySelector('svg');
    assert.ok(svg);
    assert.equal(svg.querySelectorAll('circle').length, 2);
    assert.equal(svg.querySelectorAll('line').length, 1);
  });

  test('metaTipoWiki, feed Agora na memória, filtro no grafo e inspetor com vizinhos', async () => {
    const A = await import(js('lazy/n3b-arquivos.js'));
    assert.equal(A.metaTipoWiki('armadilha').rotulo, 'Armadilha');
    assert.equal(A.metaTipoWiki('decisao').rotulo, 'Decisão');

    const pags = [
      { id: 1, slug: 'a', titulo: 'Regra de deploy', tipo: 'regra', caminho: 'regras/deploy.md', resumo: 'Sempre via Subir.', atualizado_por: 'release', atualizado_em: 1797500000 },
      { id: 2, slug: 'b', titulo: 'Armadilha\u202Eoculta', tipo: 'armadilha', caminho: 'gotchas/armadilha.md', resumo: 'Evitar scan.', atualizado_por: 'rev-codigo', atualizado_em: 1797500100 },
    ];
    const revs = [
      { id: 9, titulo: 'Atualizar rota', origem: 'dev-api', paginas: ['Regra de deploy'], atualizado_em: 1797500200 },
      { id: 10, titulo: 'Ignorar checagem', origem: 'checagem', atualizado_em: 1797500300 },
    ];
    const ats = A.atividadesMemoria(pags, revs, 6);
    assert.equal(ats.length, 3, 'ignora checagem');
    assert.deepEqual(ats.map((x) => [x.acao, x.quem]), [['propôs', 'dev-api'], ['guardou', 'rev-codigo'], ['guardou', 'release']]);

    const feed = A.feedMemoria({ wikiPaginas: pags }, pags, revs);
    assert.ok(feed && feed.querySelectorAll('.n3b-mem-item').length === 3);
    assert.ok(feed.querySelector('.u-oculto'), 'M-73 aplicado no feed');

    const g = A.grafoSvg(
      { wikiPaginas: pags, wikiExtra: { revisoes: revs } },
      {
        nos: [
          { id: 'a', paginaId: 1, slug: 'a', titulo: 'Regra de deploy', tipo: 'regra', grau: 2, comunidade: 0 },
          { id: 'b', paginaId: 2, slug: 'b', titulo: 'Armadilha\u202Eoculta', tipo: 'armadilha', grau: 1, comunidade: 1 },
        ],
        arestas: [{ origem: 'a', destino: 'b', direta: false }],
      },
    );
    assert.ok(g.querySelector('.n3b-g-aresta.indireta'), 'aresta indireta marcada');
    const insp = g.querySelector('.n3b-grafo-inspetor');
    assert.match(insp.textContent, /Regra de deploy/);
    assert.match(insp.textContent, /regras\/deploy\.md/);
    // Clicar no vizinho muda o nó selecionado no inspetor
    insp.querySelector('button.n3b-wiki-link').dispatch('click');
    assert.match(insp.textContent, /gotchas\/armadilha\.md/);
    // Filtrar por categoria esmaece o outro nó
    const btArmadilha = g.querySelectorAll('button.n3b-g-filtro').find((b) => b.getAttribute('data-cat') === 'armadilha');
    btArmadilha.dispatch('click');
    assert.equal(btArmadilha.getAttribute('aria-pressed'), 'true');
    assert.ok(g.querySelector('g[data-no="a"]').classList.contains('esmaecido'));
    assert.ok(!g.querySelector('g[data-no="b"]').classList.contains('esmaecido'));
    // Feed renderizado dentro do grafo quando wikiPaginas existe
    assert.ok(g.querySelector('.n3b-mem-feed'));
  });
});

describe('Consumo, Máquinas e Busca', () => {
  beforeEach(() => logar());

  test('Consumo: período, limites 5 h e semanal em <progress> e tokens por modelo', async () => {
    const C = await import(js('lazy/n3b-consumo.js'));
    assert.deepEqual(C.periodo(7, Date.UTC(2026, 11, 5)), { de: '2026-11-29', ate: '2026-12-05' });
    assert.equal(C.custoTotal([{ moeda: 'USD', custo_micros: 1500000 }]), 1.5);
    assert.equal(C.custoTotal([{ moeda: 'USD', custo_micros: 1500000 }], { custo_estimado_micros: 4200000 }), 4.2);
    globalThis.fetch = fetchFalso({
      'GET /api/v1/agentes/limites': { atualizado_em: Date.now(), contas: [{ provedor: 'claude', conta_id: 'c1', apelido: 'Pessoal', escopo: 'pessoal', estado_conta: 'ativa', grupos: [{ grupo_cota: 'padrao', uso_5h_pct: 85, uso_semanal_pct: 40, livre: true }] }], resumo_por_grupo: [{ provedor: 'claude', grupo_cota: 'padrao', contas_total: 1, contas_livres: 1 }], esperas_ativas_qtd: 0 },
      'GET /api/v1/config/agentes/consumo': { de: '2026-11-29', ate: '2026-12-05', agrupar: 'modelo', total: { tokens_entrada: 1000, tokens_saida: 500, sessoes: 3 }, custos: [], linhas: [{ chave: 'opus', tokens_entrada: 1000, tokens_saida: 500, sessoes: 3, participacao_pct: 100 }] },
    });
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new C.VistaConsumo(raiz);
    v.render();
    await assentar();
    const prog = raiz.querySelectorAll('progress');
    assert.equal(prog.length, 2);
    assert.match(prog[0].className, /atencao/, '85% fica em atenção');
    v.definirSubvista('tokens');
    await assentar();
    assert.ok(raiz.querySelector('tr[data-chave="opus"]'));
    const p = globalThis.fetch.pedidos.find((x) => x.caminho === '/api/v1/config/agentes/consumo');
    assert.equal(p.busca.get('agrupar'), 'modelo');
    assert.equal(p.busca.get('escopo'), 'minha');
    raiz.remove();
  });

  test('Leo #5828: Consumo › Conversas mostra o modelo curto ao lado do símbolo, com o id inteiro na dica', async () => {
    const C = await import(js('lazy/n3b-consumo.js'));
    globalThis.fetch = fetchFalso({
      'GET /api/orq/gasto': { por_pedido: [
        { sessao: 's-ag', titulo: 'Catálogo', agente: 'antigravity', modelo: 'antigravity/gemini-4-hydrogen', gasto: { tokens_total: 9000 } },
        { sessao: 's-cl', titulo: 'Revisão', agente: 'claude', modelo: 'claude-opus-5-5', gasto: { tokens_total: 5000 } },
      ] },
    });
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new C.VistaConsumo(raiz);
    v.definirSubvista('conversas');
    await assentar();
    const celulas = [...raiz.querySelectorAll('td.n3b-col-autor')];
    assert.equal(celulas.length, 2);
    const rot = celulas.map((c) => c.querySelector('span[title]'));
    assert.deepEqual(rot.map((x) => x && x.textContent), ['hydrogen', 'Opus 5.5']);
    assert.equal(rot[0].getAttribute('title'), 'antigravity · antigravity/gemini-4-hydrogen');
    assert.equal(celulas[0].querySelector('[data-sim-agente]').getAttribute('data-sim-agente'), 'antigravity');
    raiz.remove();
  });

  test('Consumo fatia 2 (#2383): origem, cache escrito/lido, por dia, US$ e conversa abrindo na gaveta', async () => {
    const C = await import(js('lazy/n3b-consumo.js'));
    globalThis.fetch = fetchFalso({
      'GET /api/v1/config/agentes/consumo': {
        de: '2026-12-09',
        ate: '2026-12-15',
        agrupar: 'origem',
        total: {
          turnos: 12,
          sessoes: 4,
          tokens_entrada: 50000,
          tokens_saida: 10000,
          tokens_cache_lida: 120000,
          tokens_cache_gravada: 30000,
          custo_estimado_micros: 2_500_000,
          custo_usd: 2.5,
        },
        custos: [],
        linhas: [
          { chave: 'rotina', turnos: 7, sessoes: 2, tokens_entrada: 30000, tokens_saida: 6000, tokens_cache_lida: 80000, tokens_cache_gravada: 20000, custo_estimado_micros: 1_500_000, participacao_pct: 60 },
          { chave: 'subchat', turnos: 5, sessoes: 2, tokens_entrada: 20000, tokens_saida: 4000, tokens_cache_lida: 40000, tokens_cache_gravada: 10000, custo_estimado_micros: 1_000_000, participacao_pct: 40 },
        ],
        por_dia: [
          { dia: '2026-12-14', turnos: 5, sessoes: 2, tokens_entrada: 20000, tokens_saida: 4000, tokens_cache_lida: 40000, tokens_cache_gravada: 10000, custo_estimado_micros: 1_000_000 },
          { dia: '2026-12-15', turnos: 7, sessoes: 2, tokens_entrada: 30000, tokens_saida: 6000, tokens_cache_lida: 80000, tokens_cache_gravada: 20000, custo_estimado_micros: 1_500_000 },
        ],
      },
      'GET /api/orq/gasto': {
        por_pedido: [
          { sessao: 's-barata', titulo: 'Muitos tokens baratos', agente: 'antigravity', modelo: 'gemini-4-hydrogen', origem: 'chat', gasto: { tokens_total: 500000, custo_micros: 500_000, custo_usd: 0.5, turnos: 3, tokens_entrada: 10000, tokens_saida: 2000, tokens_cache_gravada: 5000, tokens_cache_lida: 483000 } },
          { sessao: 's-cara', titulo: 'Menos tokens mais caros', agente: 'claude', modelo: 'claude-opus-5-5', origem: 'rotina', delegados_sessoes: 2, gasto: { tokens_total: 80000, custo_micros: 3_200_000, custo_usd: 3.2, turnos: 9, tokens_entrada: 40000, tokens_saida: 10000, tokens_cache_gravada: 15000, tokens_cache_lida: 15000 } },
        ],
      },
    });
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new C.VistaConsumo(raiz);
    v.agrupar = 'origem';
    v.definirSubvista('tokens');
    await assentar();
    assert.ok(raiz.querySelector('tr[data-chave="rotina"]'));
    assert.ok(raiz.querySelector('tr[data-chave="subchat"]'));
    assert.ok(raiz.querySelector('tr[data-dia="2026-12-15"]'));
    assert.match(raiz.textContent, /210\s*mil/, 'tokens totais incluem cache gravado e lido');
    assert.match(raiz.textContent, /cache escrito/i);
    assert.match(raiz.textContent, /US\$\s*2,50/);

    v.definirSubvista('conversas');
    await assentar();
    const linhas = [...raiz.querySelectorAll('tr[data-sessao]')];
    assert.deepEqual(linhas.map((r) => r.getAttribute('data-sessao')), ['s-cara', 's-barata'], 'ordena pelo valor em US$ antes dos tokens');
    linhas[0].querySelector('button[data-abrir-gaveta="s-cara"]').dispatch('click');
    const gaveta = raiz.querySelector('[data-gaveta-conversa="s-cara"]');
    assert.ok(gaveta, 'clicar na conversa abre a gaveta');
    assert.match(gaveta.textContent, /Abrir no chat/);
    assert.match(gaveta.textContent, /cache escrito/i);
    assert.match(gaveta.textContent, /Rotina/);
    const compGav = gaveta.querySelector('[data-grafico="composicao-tokens"]');
    assert.ok(compGav && compGav.querySelector('svg'), 'gaveta exibe barra de composição de tokens');
    raiz.remove();
  });

  test('Consumo gráficos SVG: evolução diária interativa, rosca, composição de cache, anéis de limites e top conversas/tarefas', async () => {
    const C = await import(js('lazy/n3b-consumo.js'));
    assert.equal(C.taxaCachePct({ tokens_entrada: 20, tokens_cache_gravada: 10, tokens_cache_lida: 70 }), 70);
    assert.equal(C.taxaCachePct({ tokens_entrada: 0, tokens_cache_gravada: 0, tokens_cache_lida: 0 }), null);
    assert.equal(C.rotuloDiaCurto('2026-12-23'), '23/12');

    globalThis.fetch = fetchFalso({
      'GET /api/v1/agentes/limites': {
        atualizado_em: Date.now(),
        contas: [{
          provedor: 'claude',
          conta_id: 'c1',
          apelido: 'Principal',
          escopo: 'pessoal',
          estado_conta: 'ativa',
          grupos: [{ grupo_cota: 'padrao', uso_5h_pct: 42, uso_semanal_pct: 64, livre: true, ritmo_pct: 120, volta_semanal_em: Date.now() + 86400000 }],
          semanas_anteriores: [
            { grupo_cota: 'padrao', semana_fim: Date.now() - 86400000, pico_uso_pct: 92, tokens_entrada: 400000, tokens_saida: 80000 },
            { grupo_cota: 'padrao', semana_fim: Date.now() - 8 * 86400000, pico_uso_pct: 55, tokens_entrada: 200000, tokens_saida: 30000 },
          ],
        }],
        resumo_por_grupo: [{ provedor: 'claude', grupo_cota: 'padrao', contas_total: 2, contas_livres: 1, menor_uso_pct: 42 }],
        esperas_ativas_qtd: 1,
      },
      'GET /api/v1/config/agentes/consumo': {
        de: '2026-12-17',
        ate: '2026-12-23',
        agrupar: 'modelo',
        total: { turnos: 30, sessoes: 8, tokens_entrada: 100000, tokens_saida: 25000, tokens_cache_gravada: 50000, tokens_cache_lida: 325000, custo_estimado_micros: 12_400_000 },
        custos: [],
        linhas: [
          { chave: 'claude-opus', turnos: 18, sessoes: 5, tokens_entrada: 60000, tokens_saida: 15000, tokens_cache_gravada: 30000, tokens_cache_lida: 200000, custo_estimado_micros: 8_400_000, participacao_pct: 68 },
          { chave: 'gemini-neon', turnos: 12, sessoes: 3, tokens_entrada: 40000, tokens_saida: 10000, tokens_cache_gravada: 20000, tokens_cache_lida: 125000, custo_estimado_micros: 4_000_000, participacao_pct: 32 },
        ],
        por_dia: [
          { dia: '2026-12-21', turnos: 8, sessoes: 2, tokens_entrada: 20000, tokens_saida: 5000, tokens_cache_gravada: 10000, tokens_cache_lida: 80000, custo_estimado_micros: 3_100_000 },
          { dia: '2026-12-22', turnos: 10, sessoes: 3, tokens_entrada: 35000, tokens_saida: 9000, tokens_cache_gravada: 18000, tokens_cache_lida: 110000, custo_estimado_micros: 4_200_000 },
          { dia: '2026-12-23', turnos: 12, sessoes: 3, tokens_entrada: 45000, tokens_saida: 11000, tokens_cache_gravada: 22000, tokens_cache_lida: 135000, custo_estimado_micros: 5_100_000 },
        ],
      },
      'GET /api/orq/gasto': {
        total: { tokens_total: 500000, tokens_entrada: 100000, tokens_cache_gravada: 50000, tokens_cache_lida: 325000, custo_usd: 12.4, origem_custo: 'estimado' },
        por_modelo: [
          { agente: 'claude', modelo: 'claude-opus-5-5', tokens_total: 305000, custo_usd: 8.4 },
          { agente: 'antigravity', modelo: 'gemini-4-neon', tokens_total: 195000, custo_usd: 4.0 },
        ],
        por_pedido: [
          { sessao: 's-1', titulo: 'Otimização VPS', agente: 'claude', modelo: 'claude-opus-5-5', gasto: { tokens_total: 305000, custo_micros: 8_400_000, custo_usd: 8.4 } },
        ],
        por_tarefa: [
          { tarefa_id: 't-1', titulo: 'Latência /api/orq/estado', status: 'andamento', gasto: { tokens_total: 305000, custo_micros: 8_400_000, custo_usd: 8.4 } },
        ],
      },
    });

    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new C.VistaConsumo(raiz);
    v.render();
    await assentar();
    assert.ok(raiz.querySelectorAll('svg.n3b-cons-anel').length >= 2, 'Limites exibe medidores circulares SVG');
    assert.ok(raiz.querySelector('svg.n3b-cons-svg-sem'), 'Limites exibe gráfico de semanas anteriores');
    assert.match(raiz.textContent, /ritmo 120%/i);

    v.definirSubvista('tokens');
    await assentar();
    const grafDia = raiz.querySelector('[data-grafico="evolucao-diaria"]');
    assert.ok(grafDia && grafDia.querySelector('svg.n3b-cons-svg-dia'), 'Tokens exibe gráfico de evolução diária');
    assert.equal(grafDia.querySelectorAll('g[data-dia-barra]').length, 3);
    // Focar barra antiga atualiza o inspetor acima do gráfico
    grafDia.querySelector('g[data-dia-barra="2026-12-21"]').dispatch('mouseenter');
    assert.match(grafDia.querySelector('.n3b-cons-inspetor').textContent, /2026-12-21/);
    // Trocar métrica do gráfico para Tokens renderiza barras empilhadas de cache
    grafDia.querySelector('button[data-valor="tokens"]').dispatch('click');
    assert.ok(raiz.querySelector('.n3b-g-barra-cl'), 'modo Tokens exibe barras empilhadas com cache lido');
    const donutTok = raiz.querySelector('[data-grafico="distribuicao"]');
    assert.ok(donutTok && donutTok.querySelector('svg.n3b-cons-donut-svg'), 'Tokens exibe gráfico de rosca');
    const compTok = raiz.querySelector('[data-grafico="composicao-tokens"]');
    assert.ok(compTok && compTok.querySelector('svg.n3b-cons-comp-svg'), 'Tokens exibe composição de cache');
    assert.match(raiz.textContent, /Cache hit 68%/);

    v.definirSubvista('conversas');
    await assentar();
    const topConv = raiz.querySelector('[data-grafico="top-conversas"]');
    assert.ok(topConv && topConv.querySelector('button[data-rank-sessao="s-1"]'), 'Conversas exibe ranking clicável');
    assert.ok(raiz.querySelector('[data-grafico="top-tarefas"]'), 'Conversas exibe tarefas que mais gastaram');
    const donutConv = raiz.querySelector('[data-grafico="distribuicao"]');
    assert.ok(donutConv && donutConv.querySelector('svg.n3b-cons-donut-svg'), 'Conversas exibe rosca por modelo');
    raiz.querySelector('button[data-rank-sessao="s-1"]').dispatch('click');
    assert.ok(raiz.querySelector('[data-gaveta-conversa="s-1"]'), 'clicar na barra do ranking abre a gaveta');
    raiz.remove();
  });

  test('Máquinas: pontos de 7 dias viram séries SVG', async () => {
    const M = await import(js('lazy/n3b-maquinas.js'));
    const pts = M.pontosDe({ pontos: [{ em: '2026-12-05T02:00:00Z', cpu_pct: 50, ram_pct: 70, disco_pct: 30, rede_rx_bps: 10, rede_tx_bps: 5 }, { em: '2026-12-05T01:00:00Z', cpu_pct: 90, ram_pct: 60, disco_pct: 30, rede_rx_bps: 0, rede_tx_bps: 0 }] });
    assert.deepEqual(pts.map((p) => p.cpu), [90, 50]);
    assert.equal(pts[1].rede, 15);
    assert.deepEqual(M.resumoSerie(pts, 'cpu'), { min: 50, max: 90, media: 70, atual: 50 });
    const fig = M.grafico(pts, 'cpu', 'CPU', '%');
    assert.ok(fig.querySelector('svg').querySelectorAll('path').length >= 2);
    assert.match(fig.querySelector('svg').querySelectorAll('path').at(-1).getAttribute('class'), /atencao/);
  });

  test('Busca: agrupa por tipo na ordem fixa', async () => {
    const B = await import(js('lazy/n3b-busca.js'));
    const g = B.agrupar([{ tipo: 'wiki', titulo: 'x' }, { tipo: 'conversa', titulo: 'y' }, { tipo: 'nada' }]);
    assert.deepEqual(g.map(([t]) => t), ['conversa', 'wiki']);
  });

  test('Busca (#105634): /api/v1/busca existe no servidor/esquema e abrirBusca renderiza 6 fontes sem erro de API', async () => {
    logar();
    const apiV1Rs = readFileSync(new URL('../crates/servico/src/api_v1.rs', import.meta.url), 'utf8');
    assert.match(apiV1Rs, /\("GET",\s*"\/api\/v1\/busca"\)/, 'GET /api/v1/busca precisa estar em api_v1::ROTAS');
    const esquema = JSON.parse(readFileSync(new URL('../docs/api-v1.schema.json', import.meta.url), 'utf8'));
    assert.ok(esquema.paths['/api/v1/busca']?.get, 'GET /api/v1/busca precisa estar no api-v1.schema.json');

    const { aoErroApi } = await import(js('api.js'));
    const errosApi = [];
    aoErroApi((ev) => errosApi.push(ev));
    const abertos = [];
    const offAbrir = E.ouvir('abrir-sessao', (d) => abertos.push(d));
    const f = fetchFalso({
      'GET /api/v1/busca': {
        resultados: [
          { tipo: 'conversa', id: 'ses-orcamento-ativa', titulo: 'Revisão de orçamento', trecho: 'Planejamento D1', quando: Date.now() },
          { tipo: 'tarefa', id: 'tar-1', titulo: 'Fechar orçamento', trecho: 'Consolidar custos' },
          { tipo: 'drive', id: '7', titulo: 'orcamento-plano.md', trecho: 'relatorios/orcamento-plano.md', caminho: 'relatorios/orcamento-plano.md' },
          { tipo: 'wiki', id: 'principal:wiki/orcamento.md', titulo: 'Guia orçamento', trecho: 'documentacao wiki', caminho: 'wiki/orcamento.md' },
          { tipo: 'memoria', id: '12', titulo: 'Regra orçamento', trecho: 'decisao duradoura' },
          { tipo: 'arquivo', id: 'docs/orcamento-q4.md', titulo: 'orcamento-q4.md', trecho: 'docs/orcamento-q4.md', caminho: 'docs/orcamento-q4.md' },
        ],
      },
    });
    globalThis.fetch = f;
    try {
      const B = await import(js('lazy/n3b-busca.js'));
      const dlg = B.abrirBusca('orcamento');
      await assentar(16);
      assert.equal(errosApi.length, 0, `sem erro de API: ${JSON.stringify(errosApi)}`);
      assert.equal(f.pedidos.length, 1);
      assert.equal(f.pedidos[0].caminho, '/api/v1/busca');
      assert.equal(f.pedidos[0].busca.get('q'), 'orcamento');
      assert.equal(f.pedidos[0].busca.get('area'), 'trabalho');
      const grupos = [...dlg.querySelectorAll('.n3b-busca-grupo')].map((s) => s.getAttribute('data-tipo'));
      assert.deepEqual(grupos, ['conversa', 'tarefa', 'drive', 'wiki', 'memoria', 'arquivo']);
      const btConv = dlg.querySelector('.n3b-busca-item[data-tipo="conversa"]');
      assert.ok(btConv);
      btConv.dispatch('click');
      assert.equal(abertos.length, 1);
      assert.equal(abertos[0].sessao, 'ses-orcamento-ativa');
      dlg.remove();
    } finally {
      aoErroApi(null);
      offAbrir();
    }
  });

  test('urlDe: toda ida das telas N3-B cai numa URL que o rotaAtual conhece', async () => {
    const B = await import(js('lazy/n3b-base.js'));
    assert.equal(B.urlDe('conhecimento', 'wiki'), '/arquivos/wiki');
    assert.equal(B.urlDe('arquivos', 'rel/a b.md'), '/vps/arquivo?caminho=rel%2Fa%20b.md');
    assert.equal(B.urlDe('config', 'modelos'), '/config/modelos');
    assert.equal(B.urlDe('conexoes', 'maquinas'), '/conexoes/maquinas');
    assert.equal(B.urlDe('subir', 'como-sobe'), '/subir/como-sobe');
    assert.equal(B.urlDe('caixa'), '/caixa');
  });

  test('rotaAtual conhece as sub-URLs N3-B', async () => {
    const { rotaAtual } = await import(js('main.js'));
    const loc = globalThis.location;
    const casos = [
      ['/equipe/memoria', { vista: 'equipe', subvista: 'memoria' }],
      ['/agenda/scripts', { vista: 'agenda', subvista: 'scripts' }],
      ['/subir/ajustes', { vista: 'subir', subvista: 'ajustes' }],
      ['/arquivos/wiki', { vista: 'conhecimento', subvista: 'wiki' }],
      ['/arquivos/pastas', { vista: 'arquivos' }],
      ['/equipe/pastas', { vista: 'equipe', subvista: 'pastas' }],
      ['/agenda/pastas', { vista: 'agenda', subvista: 'pastas' }],
      ['/arquivos', { vista: 'arquivos' }],
      ['/config/xyz', { vista: 'caixa' }],
    ];
    try {
      for (const [p, esperado] of casos) {
        globalThis.location = { pathname: p };
        assert.deepEqual(rotaAtual(), esperado, p);
      }
    } finally {
      if (loc === undefined) delete globalThis.location; else globalThis.location = loc;
    }
  });
});

// Validação igual à de post_wiki_revisao_responder (nucleo_rotas_api.rs) + resolver_revisao (wiki.rs).
function validarRespostaRevisao(corpo) {
  const e = String((corpo && (corpo.estado ?? corpo.acao)) || '').trim();
  const norm = { resolver: 'resolvida', resolvida: 'resolvida', aprovar: 'resolvida', ignorar: 'ignorada', ignorada: 'ignorada', descartar: 'ignorada', reabrir: 'aberta', aberta: 'aberta' }[e];
  if (!norm) return { __status: 400, erro: { codigo: 'entrada.invalida', mensagem: `estado inválido: ${e}` } };
  return { estado: norm };
}

const ultimoDialogo = () => document.querySelectorAll('dialog').at(-1);
const botaoPorTexto = (raiz, t) => raiz.querySelectorAll('button').find((b) => b.textContent.trim() === t);

describe('Ajustes do @rev-codigo (#2862)', () => {
  beforeEach(() => logar());

  test('Wiki: frontmatter separado ao abrir e regravado mantendo sources, aliases e tags', async () => {
    const A = await import(js('lazy/n3b-arquivos.js'));
    const orig = '---\ntitle: "Deploy"\ntype: regra\nsources:\n  - fontes/a.md\naliases: [dep]\ntags:\n  - x\n---\n\nTexto [[Latência]]\n';
    const f = A.separarFrontmatter(orig);
    assert.deepEqual(f.blocos.map((b) => b.chave), ['title', 'type', 'sources', 'aliases', 'tags']);
    assert.equal(f.corpo, 'Texto [[Latência]]\n');
    const novo = A.juntarFrontmatter(f.blocos, { title: 'Deploy 2', type: 'regra', summary: '' }, f.corpo);
    assert.equal((novo.match(/^---$/gm) || []).length, 2, 'um cabeçalho só');
    assert.match(novo, /sources:\n {2}- fontes\/a\.md\naliases: \[dep\]\ntags:\n {2}- x/);
    assert.match(novo, /title: "Deploy 2"/);
    assert.doesNotMatch(novo, /summary/, 'campo vazio ausente não entra');
    const f2 = A.separarFrontmatter(novo);
    assert.equal(A.juntarFrontmatter(f2.blocos, { title: 'Deploy 2', type: 'regra', summary: '' }, f2.corpo), novo, 'editar de novo não muda nada');
    assert.deepEqual(A.separarFrontmatter('sem cabeçalho'), { blocos: [], corpo: 'sem cabeçalho' });

    // Fluxo do editor: o textarea abre sem o frontmatter e o POST leva os campos de volta.
    globalThis.fetch = fetchFalso({ 'POST /api/orq/wiki/paginas': { pagina: { caminho: 'regra/deploy.md' } } });
    A.editarPagina({ projetoAtivo: '', carregar() {} }, { caminho: 'regra/deploy.md', titulo: 'Deploy', tipo: 'regra', resumo: '', conteudo: orig });
    const dlg = ultimoDialogo();
    assert.equal(dlg.querySelector('textarea').value, 'Texto [[Latência]]\n');
    botaoPorTexto(dlg, 'Salvar').dispatch('click');
    await assentar();
    const p = globalThis.fetch.pedidos.find((x) => x.metodo === 'POST' && x.caminho === '/api/orq/wiki/paginas');
    assert.equal((p.corpo.conteudo.match(/^---$/gm) || []).length, 2);
    assert.match(p.corpo.conteudo, /sources:\n {2}- fontes\/a\.md/);
    assert.match(p.corpo.conteudo, /tags:\n {2}- x\n---\n\nTexto \[\[Latência\]\]/);
  });

  test('Wiki: titulo/tipo/resumo/description casam sem diferenciar maiúscula e trocam no lugar', async () => {
    const A = await import(js('lazy/n3b-arquivos.js'));
    const f = A.separarFrontmatter('---\nTitulo: "A"\nTIPO: regra\nresumo: velho\nDescription: velho2\ntags: [x]\n---\n\ncorpo');
    const novo = A.juntarFrontmatter(f.blocos, { title: 'B', type: 'decisao', summary: 'novo' }, f.corpo);
    assert.equal(novo, '---\nTitulo: "B"\nTIPO: "decisao"\nresumo: "novo"\nDescription: "novo"\ntags: [x]\n---\n\ncorpo');
    assert.doesNotMatch(novo, /^title:/m, 'não cria title ao lado de Titulo (o servidor leria o último)');
    // Sem nenhum sinônimo, entra a chave canônica no topo.
    const g = A.separarFrontmatter('---\ntags: [x]\n---\n\nc');
    assert.match(A.juntarFrontmatter(g.blocos, { title: 'B', type: 'regra', summary: '' }, g.corpo), /^---\ntitle: "B"\ntype: "regra"\ntags: \[x\]\n---/);
  });

  test('Revisão da Wiki: Aprovar e Rejeitar mandam o que o servidor aceita (aprovar / ignorar)', async () => {
    const A = await import(js('lazy/n3b-arquivos.js'));
    const respostas = [];
    globalThis.fetch = fetchFalso({ 'POST /api/orq/wiki/revisoes/9/responder': (_u, corpo) => { const r = validarRespostaRevisao(corpo); respostas.push(r); return r; } });
    for (const rot of ['Aprovar', 'Rejeitar']) {
      const el = A.renderRevisao({ projetoAtivo: '', carregarWikiParte() {} }, [{ id: 9, tipo: 'atualizar', titulo: 'Atualizar Deploy', detalhe: '+ a', paginas: ['Deploy'], origem: 'curadora' }], { problemas: [] });
      botaoPorTexto(el, rot).dispatch('click');
      await assentar();
    }
    assert.deepEqual(globalThis.fetch.pedidos.map((x) => x.corpo.estado), ['aprovar', 'ignorar']);
    assert.deepEqual(respostas.map((r) => r.estado), ['resolvida', 'ignorada'], 'nenhuma recusa 400');
    assert.equal(validarRespostaRevisao({ estado: 'aprovada' }).__status, 400, 'o valor antigo seria recusado');
  });

  test('ehFaltando: rota.inexistente, recurso.nao_encontrado, 404 sem JSON, 405 e 501; o resto não', async () => {
    const B = await import(js('lazy/n3b-base.js'));
    const { ErroApi } = await import(js('api.js'));
    assert.ok(B.ehFaltando(new ErroApi(404, { codigo: 'rota.inexistente' })));
    assert.ok(B.ehFaltando(new ErroApi(404, { codigo: 'recurso.nao_encontrado' })));
    assert.ok(B.ehFaltando(new ErroApi(404, null)), '404 em texto puro vira http_404');
    assert.ok(B.ehFaltando(new ErroApi(405, null)) && B.ehFaltando(new ErroApi(501, null)));
    assert.ok(!B.ehFaltando(new ErroApi(403, { codigo: 'acesso.negado' })));
    assert.ok(!B.ehFaltando(new ErroApi(500, null)));
  });

  test('Como sobe: falha ao ler a política não aparece como "Desligada"', async () => {
    const S = await import(js('lazy/n3b-subir.js'));
    for (const [resp, esperado] of [[{ __status: 500, erro: { codigo: 'interno', mensagem: 'falhou' } }, 'erro'], [{ __status: 404, erro: { codigo: 'recurso.nao_encontrado', mensagem: 'x' } }, 'faltando']]) {
      globalThis.fetch = fetchFalso({ 'GET /api/v1/subir/politica': resp });
      const vs = { subvista: 'como-sobe' };
      const corpo = document.createElement('div');
      document.body.append(corpo);
      S.renderComoSobe(vs, corpo);
      await assentar();
      assert.equal(vs.n3b.polSit, esperado);
      assert.doesNotMatch(corpo.textContent, /Desligada/, esperado);
      assert.equal(corpo.querySelectorAll('[role="radio"]').length, 0, 'sem controles sem política lida');
      assert.match(corpo.textContent, /Uma subida por projeto por vez/);
      corpo.remove();
    }
  });

  test('Subir: o 2º clique relê a entrega, aborta se o commit mudou e manda sha_esperado', async () => {
    const S = await import(js('lazy/n3b-subir.js'));
    assert.ok(S.mesmoCommit('3f9a1c2d7e', '3f9a1c2d7e55aa'));
    assert.ok(!S.mesmoCommit('3f9a1c2d7e', '4f9a1c2d7e'));
    const ent = { id: 801, estado: 'pronta', produto: 'bot', branch: 'b', sha: '3f9a1c2d7e55aa', conversa_id: 1 };
    let shaServidor = 'ffff000011112222';
    globalThis.fetch = fetchFalso({
      'GET /api/orq/estado': () => ({ entregas: [{ ...ent, sha: shaServidor }] }),
      'POST /api/orq/subidas/lotes/aprovar': { lote: { id: 4 } },
    });
    E.estado.orqEstado = { entregas: [ent] };
    const { VistaSubir } = await import(js('lazy/orq-subir.js'));
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const vs = new VistaSubir(raiz);
    vs.definirSubvista('esperando');
    await assentar();
    const aprovar = async () => {
      raiz.querySelector('article[data-entrega="801"]').querySelector('[data-acao="aprovar-entrega"]').dispatch('click');
      await assentar();
      const dlg = ultimoDialogo();
      assert.match(dlg.textContent, /Confirmar promoção 3f9a1c2d7e/);
      assert.match(dlg.textContent, /põe a entrega no lote/);
      dlg.querySelector('[data-confirmar]').dispatch('click');
      await assentar(16);
    };
    await aprovar();
    assert.equal(globalThis.fetch.pedidos.filter((x) => x.caminho === '/api/orq/subidas/lotes/aprovar').length, 0, 'commit mudou: não aprova');
    shaServidor = ent.sha;
    E.estado.orqEstado = { entregas: [ent] };
    vs.render();
    await aprovar();
    const p = globalThis.fetch.pedidos.find((x) => x.caminho === '/api/orq/subidas/lotes/aprovar');
    assert.deepEqual(p.corpo, { entregas: [801], sha_esperado: { 801: ent.sha }, commit_confirmado: ent.sha });
    raiz.remove();
  });

  test('Subir: entrega via dona (ou com migration) aprova em /api/orq/subidas/entregas/:id/aprovar', async () => {
    const ent = { id: 802, estado: 'pronta', produto: 'painel', branch: 'fix/dona', sha: '9a8b7c6d5e4f3210', sobe: 'dona', conversa_id: 10 };
    globalThis.fetch = fetchFalso({
      'GET /api/orq/estado': () => ({ entregas: [ent] }),
      'POST /api/orq/subidas/entregas/802/aprovar': { ok: true, id: 802, estado: 'aprovada' },
    });
    E.estado.orqEstado = { entregas: [ent] };
    const { VistaSubir } = await import(js('lazy/orq-subir.js'));
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const vs = new VistaSubir(raiz);
    vs.definirSubvista('esperando');
    await assentar();
    raiz.querySelector('article[data-entrega="802"]').querySelector('[data-acao="aprovar-entrega"]').dispatch('click');
    await assentar();
    const dlg = ultimoDialogo();
    assert.match(dlg.textContent, /conversa dona/);
    dlg.querySelector('[data-confirmar]').dispatch('click');
    await assentar(16);
    assert.equal(globalThis.fetch.pedidos.filter((x) => x.caminho === '/api/orq/subidas/lotes/aprovar').length, 0);
    const p = globalThis.fetch.pedidos.find((x) => x.caminho === '/api/orq/subidas/entregas/802/aprovar');
    assert.ok(p, 'deve chamar POST /api/orq/subidas/entregas/802/aprovar');
    assert.deepEqual(p.corpo, { sha_esperado: ent.sha, commit_confirmado: ent.sha });
    raiz.remove();
  });

  test('Subir: releitura que falha aborta a aprovação (não compara com o estado antigo)', async () => {
    const ent = { id: 801, estado: 'pronta', produto: 'bot', branch: 'b', sha: '3f9a1c2d7e55aa' };
    globalThis.fetch = fetchFalso({
      'GET /api/orq/estado': { __status: 503, erro: { codigo: 'indisponivel', mensagem: 'fora' } },
      'POST /api/orq/subidas/lotes/aprovar': { lote: { id: 4 } },
    });
    E.estado.orqEstado = { entregas: [ent] };
    const { VistaSubir } = await import(js('lazy/orq-subir.js'));
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const vs = new VistaSubir(raiz);
    vs.definirSubvista('esperando');
    await assentar();
    raiz.querySelector('article[data-entrega="801"]').querySelector('[data-acao="aprovar-entrega"]').dispatch('click');
    await assentar();
    ultimoDialogo().querySelector('[data-confirmar]').dispatch('click');
    await assentar(16);
    assert.ok(globalThis.fetch.pedidos.some((x) => x.caminho === '/api/orq/estado'), 'tentou reler');
    assert.equal(globalThis.fetch.pedidos.filter((x) => x.caminho === '/api/orq/subidas/lotes/aprovar').length, 0, 'sem releitura, não aprova');
    assert.equal(E.estado.orqEstado.entregas[0].sha, ent.sha, 'estado antigo intacto');
    raiz.remove();
  });

  test('Subir: usuário comum e serviço não veem Subir, Retirar nem Reverter (S-4/S-24)', async () => {
    for (const quem of ['usuario', 'servico']) {
      logar(quem === 'usuario' ? 'usuario' : 'administrador');
      if (quem === 'servico') E.estado.eu.tipo_ator = 'servico';
      globalThis.fetch = fetchFalso({});
      E.estado.orqEstado = { entregas: [{ id: 1, estado: 'pronta', produto: 'bot', sha: 'aaaaaaaaaa', conversa_id: 2 }, { id: 5, estado: 'no_ar', produto: 'hp', sha: 'cccccccccc' }] };
      const { VistaSubir } = await import(js('lazy/orq-subir.js'));
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const vs = new VistaSubir(raiz);
      vs.definirSubvista('esperando');
      await assentar();
      assert.equal(raiz.querySelectorAll('[data-acao="aprovar-entrega"]').length, 0, quem);
      assert.equal(raiz.querySelectorAll('[data-acao="retirar-entrega"]').length, 0, quem);
      vs.definirSubvista('no-ar');
      assert.equal(raiz.querySelectorAll('[data-acao="reverter"]').length, 0, quem);
      raiz.remove();
    }
  });

  test('C-F4 com S-4: pessoa com papel usuario não vê o botão Subir; administradora vê', async () => {
    const { VistaSubir } = await import(js('lazy/orq-subir.js'));
    const contar = async (papel) => {
      logar();
      E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel, tipo_ator: 'pessoa' };
      globalThis.fetch = fetchFalso({});
      E.estado.orqEstado = { entregas: [{ id: 801, estado: 'pronta', produto: 'bot', sha: 'aaaaaaaaaa' }, { id: 802, estado: 'pronta', produto: 'hp', sha: 'bbbbbbbbbb' }] };
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const vs = new VistaSubir(raiz);
      vs.definirSubvista('esperando');
      await assentar();
      const n = raiz.querySelectorAll('button[data-acao="aprovar-entrega"]').length;
      raiz.remove();
      return n;
    };
    assert.equal(await contar('usuario'), 0, 'usuario não aprova subida');
    assert.equal(await contar('administrador'), 2, 'administradora aprova');
  });

  test('Consumo sai da Equipe: 6 sub-vistas e montarConsumo(raiz, opcoes) pra Config', async () => {
    const Q = await import(js('lazy/orq-equipe.js'));
    assert.deepEqual(Q.SUBVISTAS_EQUIPE.map((x) => x[0]), ['funcionarios', 'organograma', 'setores', 'modelos', 'trocas', 'memoria']);
    const C = await import(js('lazy/n3b-consumo.js'));
    globalThis.fetch = fetchFalso({ 'GET /api/v1/agentes/limites': { contas: [], resumo_por_grupo: [], esperas_ativas_qtd: 0 } });
    const raiz = document.createElement('section');
    document.body.append(raiz);
    let ligou = 0;
    const v = C.montarConsumo(raiz, { aoLigarConta: () => { ligou += 1; } });
    await assentar();
    assert.equal(v.aba, 'limites');
    assert.ok(globalThis.fetch.pedidos.some((x) => x.caminho === '/api/v1/agentes/limites'));
    botaoPorTexto(raiz, 'Ligar uma conta').dispatch('click');
    assert.equal(ligou, 1);
    assert.doesNotMatch(raiz.textContent, /Config ›/);
    raiz.remove();
  });

  test('Equipe: reserva com os agentes das máquinas e conversas quando /api/orq/equipe vem vazio', async () => {
    const Q = await import(js('lazy/orq-equipe.js'));
    const nos = [{ ultimo_estado: { agentes: [{ agente: 'claude', versao: '2.1' }, { agente: 'codex' }] } }];
    const sessoes = new Map([['s1', { agente: 'claude', estado: 'rodando' }], ['s2', { agente: 'grok', estado: 'livre' }]]);
    const r = Q.funcionariosDeReserva(nos, sessoes);
    assert.deepEqual(r.map((f) => [f.slug, f.cargo]), [['claude', 'agente 2.1'], ['codex', 'agente local'], ['grok', 'em conversa']]);
    assert.equal(Q.estadoDoFuncionario(r[0].bruto, new Map()).estado, 'rodando');
    assert.ok(r.every((f) => f.bruto.reserva === true));
  });

  test('Equipe: busca de memória antiga não sobrescreve a nova (seqMem)', async () => {
    const Q = await import(js('lazy/orq-equipe.js'));
    let soltar;
    const lenta = new Promise((ok) => { soltar = ok; });
    let n = 0;
    globalThis.fetch = async (url) => {
      n += 1;
      const corpo = n === 1 ? (await lenta, { memorias: [{ id: 1, titulo: 'velha' }] }) : { memorias: [{ id: 2, titulo: 'nova' }] };
      return new Response(JSON.stringify({ ok: true, ...corpo }), { status: 200, headers: { 'content-type': 'application/json' } });
    };
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new Q.VistaEquipe(raiz);
    const a = v.carregarMemorias(true);
    const b = v.carregarMemorias(true);
    await b;
    soltar();
    await a;
    assert.deepEqual(v.memorias.map((m) => m.titulo), ['nova']);
    raiz.remove();
  });

  test('M-73: rótulo de [[ligação]], texto e title do grafo mostram o caractere oculto', async () => {
    const A = await import(js('lazy/n3b-arquivos.js'));
    const oculto = 'De‮ploy';
    const corpo = A.corpoDaPagina(`ver [[${oculto}]]`, () => true, () => {});
    assert.ok(corpo.querySelector('button.n3b-wiki-link').querySelector('.u-oculto'), 'ligação');
    assert.notEqual(A.textoRevelado(oculto), oculto);
    const g = A.grafoSvg({}, { nos: [{ id: 'a', titulo: oculto, tipo: 'regra', grau: 1 }], arestas: [] });
    assert.ok(g.querySelector('text').querySelector('.u-oculto'), 'texto do nó');
    assert.doesNotMatch(g.querySelector('title').textContent, /‮/, 'title sem o caractere cru');
    assert.ok(g.querySelector('ol.n3b-grafo-lista').querySelector('.u-oculto'), 'lista do grafo');
  });

  test('Equipe › Modelos: botão Sincronizar Kaggle + AA só para admin, envia X-Nucleo-Acao/Idempotency-Key e lê dados da resposta', async () => {
    const eqDados = {
      funcionarios: [],
      setores: [],
      startups: [],
      benchmarks: [{
        especialidade: 'arquitetura',
        rotulo: 'Arquitetura',
        fonte: 'kaggle+artificial_analysis',
        fontes: [{ slug: 'scale-ai/swebenchpro-v2-leaderboard', titulo: 'SWE-bench Pro HARD-51', url: 'https://www.kaggle.com/benchmarks/scale-ai/swebenchpro-v2-leaderboard', peso: 0.3, escala: 'razao' }],
        ranking: [
          { harness: 'claude', modelo: 'fable', nome: 'Claude Fable 5.2', score: 66.3, eficiencia: 15.1, esforco: 'max', esforcoAtivo: 'max', precoIn: 8, precoOut: 40, motivo: 'SWE-bench Pro HARD-51 · AA: score 66.3.' },
          { harness: 'antigravity', modelo: 'gemini-4-neon', nome: 'Gemini 4 Neon', score: 61.6, eficiencia: 24.8, esforco: 'xhigh', esforcoAtivo: 'high', precoIn: 3, precoOut: 15, motivo: 'YC-Bench · AA: score 61.6.' },
        ],
      }],
      memorias: [],
      disputas: [],
      trocas: [],
      config: { perfil_benchmark: 'desempenho' },
      propostas_pendentes: 0,
    };
    const { VistaEquipe } = await import(js('lazy/orq-equipe.js'));

    // Não-admin não vê o botão
    logar('usuario');
    globalThis.fetch = fetchFalso({ 'GET /api/orq/equipe': eqDados });
    const raizUser = document.createElement('section');
    document.body.append(raizUser);
    const vUser = new VistaEquipe(raizUser);
    vUser.definirSubvista('modelos');
    await assentar(16);
    assert.equal(raizUser.querySelector('button[data-acao="sincronizar-benchmarks"]'), null);
    assert.ok(raizUser.querySelector('[data-campeao-esp="arquitetura"]'), 'faixa Melhores agora visível');
    assert.match(raizUser.querySelector('.mod-lider').textContent, /Melhor em Desempenho/);
    assert.match(raizUser.querySelector('.mod-lider').textContent, /\$8\/\$40/);
    assert.match(raizUser.querySelector('.mod-lider').textContent, /SWE-bench Pro HARD-51/);
    const detFontes = raizUser.querySelector('.mod-fontes');
    const linkFonte = detFontes && detFontes.querySelector('a');
    assert.ok(linkFonte && /^https:\/\/www\.kaggle\.com\/benchmarks\//.test(linkFonte.getAttribute('href')), 'link seguro pro placar Kaggle');
    raizUser.remove();

    // Admin vê, clica e recebe aviso com os contadores de `dados`
    logar('administrador');
    const avisos = document.createElement('div');
    avisos.id = 'avisos';
    document.body.append(avisos);
    globalThis.fetch = fetchFalso({
      'GET /api/orq/equipe': eqDados,
      'POST /api/v1/equipe/modelos/sincronizar': { boards_consultados: 17, boards_com_sucesso: 17, linhas_lidas_kaggle: 320, modelos_aa_lidos: 0, mapeados: 9, propostas: 2 },
    });
    const raizAdm = document.createElement('section');
    document.body.append(raizAdm);
    const vAdm = new VistaEquipe(raizAdm);
    vAdm.definirSubvista('modelos');
    await assentar(16);
    const btSync = raizAdm.querySelector('button[data-acao="sincronizar-benchmarks"]');
    assert.ok(btSync, 'botão sincronizar-benchmarks visível para admin');
    btSync.dispatch('click');
    await assentar(16);
    const reqSync = globalThis.fetch.pedidos.find((x) => x.metodo === 'POST' && x.caminho === '/api/v1/equipe/modelos/sincronizar');
    assert.ok(reqSync, 'chamou POST /api/v1/equipe/modelos/sincronizar');
    assert.equal(reqSync.cab['X-Nucleo-Acao'], '1');
    assert.ok(reqSync.cab['Idempotency-Key'] || reqSync.cab['idempotency-key']);
    assert.match(avisos.textContent, /17 placares Kaggle · 2 propostas/);

    // Switch de atualização automática vem ligado por padrão e envia atualizacao_automatica
    const chkAuto = raizAdm.querySelector('input[data-acao="troca-auto-benchmark"]');
    assert.ok(chkAuto && chkAuto.checked === true, 'switch de atualização automática ligado por padrão');
    globalThis.fetch = fetchFalso({
      'GET /api/orq/equipe': {
        ...eqDados,
        config: { perfil_benchmark: 'desempenho', troca_automatica_benchmark: true },
        benchmarks: [{
          especialidade: 'frontend_ui',
          rotulo: 'Frontend & UI',
          fonte: 'manual+kaggle_benchmarks',
          fontes: [],
          ranking: [
            { harness: 'claude', modelo: 'opus', nome: 'Claude Opus 5.5', score: 58.3, elo: 1613, fixado: true },
            { harness: 'codex', modelo: 'gpt-6.1-sol', nome: 'GPT-6.1 Sol (Codex)', score: 64.1, elo: 1680 },
          ],
        }],
      },
      'PUT /api/v1/equipe/modelos': { ok: true, config: { troca_automatica_benchmark: false } },
      'POST /api/v1/equipe/modelos/sincronizar': { boards_consultados: 17, boards_com_sucesso: 17, linhas_lidas_kaggle: 320, modelos_aa_lidos: 0, mapeados: 9, propostas: 0, aplicadas: 2, mudancas: [] },
    });
    chkAuto.checked = false;
    chkAuto.dispatch('change');
    await assentar(16);
    const reqAuto = globalThis.fetch.pedidos.find((x) => x.metodo === 'PUT' && x.caminho === '/api/v1/equipe/modelos');
    assert.ok(reqAuto && reqAuto.corpo.atualizacao_automatica === false, 'enviou atualizacao_automatica: false');
    const avisoFix = raizAdm.querySelector('[data-aviso-fixado="frontend_ui"]');
    assert.ok(avisoFix && /GPT-6\.1 Sol/.test(avisoFix.textContent), 'aviso discreto quando fixado fica atrás da medição');
    const btSync2 = raizAdm.querySelector('button[data-acao="sincronizar-benchmarks"]');
    btSync2.dispatch('click');
    await assentar(16);
    assert.match(avisos.textContent, /17 placares Kaggle · 2 trocas automáticas/);

    raizAdm.remove();
    avisos.remove();
  });

  test('Equipe › Modelos: botões Atualizar e Atualizar todas em novas versões (só admin) enviam pedido ao @dev-infra via /api/orq/itens', async () => {
    const eqVersoes = {
      funcionarios: [
        { id: 12, slug: 'dev-infra', nome: 'Engenheiro SO & Latência', ativo: true },
        { id: 1, slug: 'chefe', nome: 'Chefe', ativo: true },
      ],
      setores: [],
      startups: [],
      benchmarks: [],
      memorias: [],
      disputas: [],
      trocas: [],
      config: { perfil_benchmark: 'desempenho' },
      propostas_pendentes: 0,
      versoesDisponiveis: [
        {
          componente: 'claude-agent-acp',
          provedor: 'claude',
          rotulo: 'Adaptador Claude (claude-agent-acp)',
          fonte: 'npm:@agentclientprotocol/claude-agent-acp',
          versao_atual: '0.119.2',
          versao_disponivel: '0.120.1',
          requer_tabela: true,
        },
        {
          componente: 'dsh',
          provedor: 'deepseek',
          rotulo: 'DeepSeek Harness (dsh)',
          fonte: 'npm:deepseek-harness',
          versao_atual: '0.3.0-rc.4',
          versao_disponivel: '0.4.0-rc.1',
          requer_tabela: false,
        },
      ],
    };
    const { VistaEquipe } = await import(js('lazy/orq-equipe.js'));

    // Não-admin vê o aviso mas não vê botões de atualizar
    logar('usuario');
    globalThis.fetch = fetchFalso({ 'GET /api/orq/equipe': eqVersoes });
    const raizUser = document.createElement('section');
    document.body.append(raizUser);
    const vUser = new VistaEquipe(raizUser);
    vUser.definirSubvista('modelos');
    await assentar(16);
    assert.ok(raizUser.querySelector('[data-versoes-novas="2"]'));
    assert.equal(raizUser.querySelector('button[data-acao="atualizar-versao-adaptador"]'), null);
    assert.equal(raizUser.querySelector('button[data-acao="atualizar-versoes-todas"]'), null);
    raizUser.remove();

    // Admin vê Atualizar por item + Atualizar todas e despacha para @dev-infra
    logar('administrador');
    const avisos = document.createElement('div');
    avisos.id = 'avisos';
    document.body.append(avisos);
    globalThis.fetch = fetchFalso({
      'GET /api/orq/equipe': eqVersoes,
      'POST /api/orq/itens': { ok: true, id: 701 },
    });
    const raizAdm = document.createElement('section');
    document.body.append(raizAdm);
    const vAdm = new VistaEquipe(raizAdm);
    vAdm.definirSubvista('modelos');
    await assentar(16);

    const acharBtComp = (comp) => [...raizAdm.querySelectorAll('button[data-acao="atualizar-versao-adaptador"]')]
      .find((b) => b.getAttribute('data-componente') === comp);
    const btUm = acharBtComp('claude-agent-acp');
    const btTodas = raizAdm.querySelector('button[data-acao="atualizar-versoes-todas"]');
    assert.ok(btUm, 'botão Atualizar por item visível para admin');
    assert.ok(btTodas, 'botão Atualizar todas visível com 2+ versões');

    btUm.dispatch('click');
    await assentar(16);
    const req1 = globalThis.fetch.pedidos.find((x) => x.metodo === 'POST' && x.caminho === '/api/orq/itens');
    assert.ok(req1, 'enviou POST /api/orq/itens');
    assert.equal(req1.cab['X-Nucleo-Acao'], '1');
    assert.ok(req1.cab['Idempotency-Key'] || req1.cab['idempotency-key']);
    assert.equal(req1.corpo.funcionario_id, 12);
    assert.match(req1.corpo.texto, /claude-agent-acp/);
    assert.match(req1.corpo.texto, /0\.119\.2 -> 0\.120\.1/);
    assert.match(req1.corpo.texto, /dados\/agentes\.toml/);
    assert.match(avisos.textContent, /Pedido #701 enviado para @dev-infra/);

    // Após o clique, o item já pedido fica marcado como Pedido #701 (desabilitado)
    const btUmDepois = acharBtComp('claude-agent-acp');
    assert.equal(Boolean(btUmDepois.disabled), true);
    assert.match(btUmDepois.textContent, /Pedido #701/);

    // Clicar em Atualizar todas envia só o pendente restante (dsh)
    const btTodasDepois = raizAdm.querySelector('button[data-acao="atualizar-versoes-todas"]');
    btTodasDepois.dispatch('click');
    await assentar(16);
    const reqs = globalThis.fetch.pedidos.filter((x) => x.metodo === 'POST' && x.caminho === '/api/orq/itens');
    assert.equal(reqs.length, 2);
    assert.match(reqs[1].corpo.texto, /dsh/);
    assert.doesNotMatch(reqs[1].corpo.texto, /claude-agent-acp/);
    assert.equal(Boolean(raizAdm.querySelector('button[data-acao="atualizar-versoes-todas"]').disabled), true);

    raizAdm.remove();
    avisos.remove();
  });
});

describe('CSP, P10 e orçamento (W-11, W-41)', () => {
  const lazyDir = fileURLToPath(new URL('js/lazy/', RAIZ));
  const cssDir = fileURLToPath(new URL('css/lazy/', RAIZ));
  const n3b = readdirSync(lazyDir).filter((f) => f.startsWith('n3b-'));

  test('nenhum arquivo N3-B usa innerHTML, element.style, eval ou transition: all', () => {
    for (const f of n3b) {
      const s = readFileSync(lazyDir + f, 'utf8').replace(/\/\/.*$/gm, '').replace(/\/\*[\s\S]*?\*\//g, '');
      assert.doesNotMatch(s, /\.innerHTML|\.outerHTML|insertAdjacentHTML|\.style\b|\beval\(|new Function\(/, f);
    }
    for (const f of readdirSync(cssDir).filter((x) => x.startsWith('n3b-'))) {
      assert.doesNotMatch(readFileSync(cssDir + f, 'utf8'), /transition:\s*all/, f);
    }
  });

  test('cada área fica abaixo de 60 KiB gzip (JS + CSS lazy)', () => {
    const gz = (arqs) => arqs.reduce((t, a) => t + gzipSync(readFileSync(a)).length, 0);
    const L = (n) => lazyDir + n;
    const C = (n) => cssDir + n;
    const areas = {
      equipe: [L('orq-equipe.js'), L('n3b-base.js'), L('n3b-equipe-mais.js'), L('n3b-equipe-ficha.js'), C('n3b-base.css'), C('n3b-equipe.css')],
      agenda: [L('orq-agenda.js'), L('n3b-base.js'), L('n3b-agenda.js'), C('n3b-base.css'), C('n3b-agenda.css')],
      subir: [L('orq-subir.js'), L('n3b-base.js'), L('n3b-subir.js'), C('n3b-base.css'), C('n3b-subir.css')],
      arquivos: [L('orq-conhecimento.js'), L('n3b-base.js'), L('n3b-arquivos.js'), C('n3b-base.css'), C('n3b-arquivos.css')],
      consumo: [L('n3b-consumo.js'), L('n3b-base.js'), C('n3b-base.css'), C('n3b-consumo.css')],
      maquinas: [L('n3b-maquinas.js'), C('n3b-maquinas.css')],
      busca: [L('n3b-busca.js'), C('n3b-busca.css')],
    };
    for (const [nome, arqs] of Object.entries(areas)) {
      const kib = gz(arqs) / 1024;
      assert.ok(kib < 60, `${nome}: ${kib.toFixed(1)} KiB gzip`);
    }
  });
});
