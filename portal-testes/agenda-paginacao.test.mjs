// #106562: Paginação das listas da Agenda (/agenda/tarefas, /agendados, /rotinas, /scripts, /gatilhos).
// Rodar: node --test portal-testes/agenda-paginacao.test.mjs

import { test, describe, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';

import { instalarDomFalso } from './dom-falso.mjs';

const js = (rel) => new URL(`../crates/servico/web/ativos/js/${rel}`, import.meta.url);
const assentar = async (n = 16) => { for (let i = 0; i < n; i++) await new Promise((r) => setTimeout(r, 0)); };

function fetchFalso(mapa) {
  const json = (status, corpo) => new Response(JSON.stringify(corpo), { status, headers: { 'content-type': 'application/json' } });
  return async (url, opc = {}) => {
    const u = new URL(String(url), 'http://x');
    const metodo = (opc.method || 'GET').toUpperCase();
    let r = mapa[`${metodo} ${u.pathname}`];
    if (typeof r === 'function') r = r(u);
    if (r === undefined) {
      return json(404, { ok: false, erro: { codigo: 'recurso.nao_encontrado', mensagem: 'Rota desconhecida.', pode_repetir: false } });
    }
    return json(200, { ok: true, ...r });
  };
}

const HASH = 'a'.repeat(64);
const AGORA = Date.now();

let E;
let A;
let VistaAgenda;
let desinstalar;
let fetchOrig;

before(async () => {
  desinstalar = instalarDomFalso();
  fetchOrig = globalThis.fetch;
  E = await import(js('estado.js'));
  A = await import(js('lazy/n3b-agenda.js'));
  ({ VistaAgenda } = await import(js('lazy/orq-agenda.js')));
});

after(() => {
  globalThis.fetch = fetchOrig;
  desinstalar();
});

function logar() {
  E.limparEstado();
  E.estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo', capacidades: {} };
  E.estado.areaAtiva = 'trabalho';
  E.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: false, papel: 'dono' }];
}

function navPag(raiz, chave) {
  return [...raiz.querySelectorAll('nav[data-paginacao]')].find((el) => el.getAttribute('data-paginacao') === chave) || null;
}

describe('Paginação da Agenda (#106562)', () => {
  beforeEach(() => logar());

  test('Tarefas (Lista): pagina abertas (24/pág), concluídas (10/pág, mantendo details aberto), mudanças (10/pág) e reseta nos filtros', async () => {
    const tarefas = Array.from({ length: 60 }, (_, i) => ({
      id: `t-${String(i + 1).padStart(3, '0')}`,
      titulo: `Tarefa ${i + 1}`,
      status: i < 40 ? 'prontas' : 'bloqueadas',
      prioridade: (i % 4) + 1,
      owner: i % 2 === 0 ? 'dev' : 'ops',
    }));
    const concluidas = Array.from({ length: 25 }, (_, i) => ({
      id: `c-${String(i + 1).padStart(3, '0')}`,
      titulo: `Concluída ${i + 1}`,
      status: 'concluidas',
    }));
    const pedidos = Array.from({ length: 14 }, (_, i) => ({
      id: `p-${String(i + 1).padStart(3, '0')}`,
      acao: 'anotar',
      tarefa: `t-${String(i + 1).padStart(3, '0')}`,
      estado: 'pendente',
      criado_em: AGORA - i * 60_000,
    }));

    let dadosAtuais = { tarefas, concluidas, pedidos };
    globalThis.fetch = fetchFalso({ 'GET /api/orq/tarefas': () => dadosAtuais });

    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new VistaAgenda(raiz);
    v.definirSubvista('tarefas');
    await assentar();

    // Página 1 das abertas: 24 cartões (não 60) + 10 concluídas = 34 cartões no DOM
    const pagTar = navPag(raiz, 'tarefas');
    assert.ok(pagTar, 'barra de paginação de tarefas presente');
    assert.match(pagTar.textContent, /Mostrando 1–24 de 60 · Página 1 de 3/);
    assert.equal(Boolean(pagTar.querySelector('[data-acao="pag-anterior"]').disabled), true);
    assert.equal(Boolean(pagTar.querySelector('[data-acao="pag-primeira"]').disabled), true);
    assert.equal(Boolean(pagTar.querySelector('[data-acao="pag-proxima"]').disabled), false);
    assert.equal(Boolean(pagTar.querySelector('[data-acao="pag-ultima"]').disabled), false);
    const conclEl = raiz.querySelector('details.orq-concluidas');
    const cardsConclP1 = conclEl.querySelectorAll('article[data-tarefa-id]').length;
    assert.equal(cardsConclP1, A.POR_PAGINA_CONCLUIDAS);
    assert.equal(raiz.querySelectorAll('article[data-tarefa-id]').length, A.POR_PAGINA_TAREFAS + A.POR_PAGINA_CONCLUIDAS);

    // Mudanças pedidas na fila: 10 de 14 na página 1, 4 na página 2
    const mudSec = raiz.querySelector('section.n3b-mudancas');
    assert.equal(mudSec.querySelectorAll('li[data-mudanca-id]').length, A.POR_PAGINA_MUDANCAS);
    const pagMud = navPag(raiz, 'tarefas-mudancas');
    assert.ok(pagMud);
    assert.match(pagMud.textContent, /Mostrando 1–10 de 14 · Página 1 de 2/);
    pagMud.querySelector('[data-acao="pag-proxima"]').dispatch('click');
    assert.equal(raiz.querySelector('section.n3b-mudancas').querySelectorAll('li[data-mudanca-id]').length, 4);
    assert.match(navPag(raiz, 'tarefas-mudancas').textContent, /Mostrando 11–14 de 14 · Página 2 de 2/);

    // Avança tarefas abertas: página 2 → última (página 3: 12 cartões) → primeira
    navPag(raiz, 'tarefas').querySelector('[data-acao="pag-proxima"]').dispatch('click');
    assert.equal(A.ui(v).paginas.tarefas, 2);
    assert.match(navPag(raiz, 'tarefas').textContent, /Mostrando 25–48 de 60 · Página 2 de 3/);

    // Recarga silenciosa mantendo o total preserva a página 2
    await v.carregarSubvista('tarefas', true, { silencioso: true });
    assert.equal(A.ui(v).paginas.tarefas, 2);

    navPag(raiz, 'tarefas').querySelector('[data-acao="pag-ultima"]').dispatch('click');
    assert.equal(A.ui(v).paginas.tarefas, 3);
    assert.match(navPag(raiz, 'tarefas').textContent, /Mostrando 49–60 de 60 · Página 3 de 3/);
    assert.equal(
      raiz.querySelectorAll('article[data-tarefa-id]').length - raiz.querySelector('details.orq-concluidas').querySelectorAll('article[data-tarefa-id]').length,
      12,
    );

    // Concluídas: avançar para página 2 mantém o <details> aberto
    navPag(raiz, 'tarefas-concluidas').querySelector('[data-acao="pag-proxima"]').dispatch('click');
    assert.equal(A.ui(v).paginas['tarefas-concluidas'], 2);
    assert.equal(raiz.querySelector('details.orq-concluidas').open, true, 'details de concluídas fica aberto ao paginar');
    assert.match(navPag(raiz, 'tarefas-concluidas').textContent, /Mostrando 11–20 de 25 · Página 2 de 3/);

    // Filtrar por bloqueadas (20 itens <= 24) reseta para página 1 e oculta a barra de tarefas
    A.ui(v).filtro = 'bloqueadas';
    v.render();
    assert.equal(A.ui(v).paginas.tarefas, 1);
    assert.equal(navPag(raiz, 'tarefas'), null, 'barra some quando resultado filtrado cabe numa página');

    // Clamp: se encolhe para 5 tarefas enquanto estava na página 3, volta sem página vazia
    A.ui(v).filtro = 'todas';
    v.render();
    navPag(raiz, 'tarefas').querySelector('[data-acao="pag-ultima"]').dispatch('click');
    assert.equal(A.ui(v).paginas.tarefas, 3);
    dadosAtuais = { tarefas: tarefas.slice(0, 5), concluidas: [], pedidos: [] };
    await v.carregarSubvista('tarefas', true, { silencioso: true });
    assert.equal(A.ui(v).paginas.tarefas, 1);
    assert.equal(raiz.querySelectorAll('article[data-tarefa-id]').length, 5);
    assert.equal(navPag(raiz, 'tarefas'), null);

    raiz.remove();
  });

  test('Tarefas (Kanban): pagina cada coluna independentemente (15/pág) mantendo total no cabeçalho', async () => {
    const tarefas = [
      ...Array.from({ length: 35 }, (_, i) => ({ id: `kp-${i}`, titulo: `Pronta ${i}`, status: 'prontas', prioridade: 2 })),
      ...Array.from({ length: 20 }, (_, i) => ({ id: `kb-${i}`, titulo: `Bloq ${i}`, status: 'bloqueadas', prioridade: 3 })),
      ...Array.from({ length: 5 }, (_, i) => ({ id: `ka-${i}`, titulo: `And ${i}`, status: 'em-andamento', prioridade: 1 })),
    ];
    globalThis.fetch = fetchFalso({ 'GET /api/orq/tarefas': { tarefas, concluidas: [] } });

    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new VistaAgenda(raiz);
    v.definirSubvista('tarefas');
    await assentar();
    A.ui(v).modo = 'kanban';
    v.render();

    const colProntas = raiz.querySelector('section.n3b-kan-col[data-coluna="prontas"]');
    const colBloq = raiz.querySelector('section.n3b-kan-col[data-coluna="bloqueadas"]');
    const colAnd = raiz.querySelector('section.n3b-kan-col[data-coluna="andando"]');
    assert.equal(colProntas.querySelector('.n3b-seg-n').textContent, '35');
    assert.equal(colProntas.querySelectorAll('article[data-tarefa-id]').length, A.POR_PAGINA_KANBAN_COL);
    assert.equal(colBloq.querySelectorAll('article[data-tarefa-id]').length, A.POR_PAGINA_KANBAN_COL);
    assert.equal(colAnd.querySelectorAll('article[data-tarefa-id]').length, 5);
    assert.equal(navPag(raiz, 'kanban-andando'), null, 'coluna curta sem barra');

    const pagProntas = navPag(raiz, 'kanban-prontas');
    assert.ok(pagProntas && pagProntas.classList.contains('n3b-pag-compacta'));
    assert.match(pagProntas.textContent, /1–15 de 35 · 1\/3/);

    pagProntas.querySelector('[data-acao="pag-proxima"]').dispatch('click');
    assert.equal(A.ui(v).paginas['kanban-prontas'], 2);
    assert.equal(A.ui(v).paginas['kanban-bloqueadas'], 1, 'avançar uma coluna não mexe na outra');
    assert.match(navPag(raiz, 'kanban-prontas').textContent, /16–30 de 35 · 2\/3/);

    navPag(raiz, 'kanban-prontas').querySelector('[data-acao="pag-proxima"]').dispatch('click');
    assert.equal(raiz.querySelector('section.n3b-kan-col[data-coluna="prontas"]').querySelectorAll('article[data-tarefa-id]').length, 5);

    raiz.remove();
  });

  test('Agendados: pagina lista (24/pág) e Disparos recentes (15/pág sem corte em 30, mantendo details aberto)', async () => {
    const agendados = Array.from({ length: 55 }, (_, i) => ({
      id: i + 1,
      texto: `Lembrete ${i + 1}`,
      quando: AGORA + (i + 1) * 60_000,
      estado: 'agendado',
    }));
    const disparos = Array.from({ length: 42 }, (_, i) => ({
      id: i + 1,
      desfecho: 'entregue',
      em: AGORA - i * 60_000,
      texto: `Disparo ${i + 1}`,
    }));
    globalThis.fetch = fetchFalso({ 'GET /api/orq/agendados': { agendados, disparos } });

    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new VistaAgenda(raiz);
    v.definirSubvista('agendados');
    await assentar();

    assert.equal(raiz.querySelectorAll('article[data-agendado-id]').length, A.POR_PAGINA_AGENDADOS);
    assert.match(navPag(raiz, 'agendados').textContent, /Mostrando 1–24 de 55 · Página 1 de 3/);
    navPag(raiz, 'agendados').querySelector('[data-acao="pag-ultima"]').dispatch('click');
    assert.equal(raiz.querySelectorAll('article[data-agendado-id]').length, 7);
    assert.match(navPag(raiz, 'agendados').textContent, /Mostrando 49–55 de 55 · Página 3 de 3/);

    // Disparos recentes: 42 itens (antes cortava em 30), 3 páginas (15, 15, 12)
    assert.match(raiz.querySelector('details.n3b-disparos').querySelector('summary').textContent, /Disparos recentes \(42\)/);
    assert.equal(raiz.querySelector('details.n3b-disparos').querySelectorAll('li[data-disparo-estado]').length, A.POR_PAGINA_DISPAROS);
    navPag(raiz, 'agendados-disparos').querySelector('[data-acao="pag-ultima"]').dispatch('click');
    const dispDet = raiz.querySelector('details.n3b-disparos');
    assert.equal(dispDet.open, true, 'details de disparos continua aberto');
    assert.equal(dispDet.querySelectorAll('li[data-disparo-estado]').length, 12);
    assert.match(navPag(raiz, 'agendados-disparos').textContent, /Mostrando 31–42 de 42 · Página 3 de 3/);

    raiz.remove();
  });

  test('Rotinas & Scripts: pagina núcleo C6 (20/pág preservando seleção em lote), rotinas por horário/evento, scripts e execuções (10/pág)', async () => {
    const c6Scripts = Array.from({ length: 30 }, (_, i) => ({
      id: `sc-${String(i + 1).padStart(3, '0')}`,
      tipo: 'script',
      nome: `Script C6 ${i + 1}`,
      dono_motor: 'antigo',
      ligada: true,
      cron_expr: '0 3 * * *',
      fuso: 'UTC',
      etag: 'e1',
      script: { modo_exec: 'argv', executavel: 'node', args: ['x.mjs'], chaves_refs: [], estado_aprovacao: 'aprovado', hash_exec_sha256: HASH },
    }));
    const c6Rotinas = Array.from({ length: 22 }, (_, i) => ({
      id: `rt-${String(i + 1).padStart(3, '0')}`,
      tipo: 'rotina_agente',
      nome: `Rotina C6 ${i + 1}`,
      dono_motor: 'novo',
      ligada: true,
      cron_expr: '0 9 * * *',
      fuso: 'UTC',
      etag: 'e1',
    }));
    const rotinasSo = [
      ...Array.from({ length: 45 }, (_, i) => ({ id: `rh-${i + 1}`, nome: `Horário ${i + 1}`, modo: 'agente', cron: '0 9 * * *', ligada: true })),
      ...Array.from({ length: 25 }, (_, i) => ({ id: `re-${i + 1}`, nome: `Evento ${i + 1}`, modo: 'agente', gatilho_evento: 'subir.no_ar', ligada: true })),
      ...Array.from({ length: 46 }, (_, i) => ({ id: `sl-${i + 1}`, nome: `Script Leg ${i + 1}`, modo: 'script', comando: 'echo ok', cron: '0 2 * * *', ligada: true })),
    ];
    const execucoes = Array.from({ length: 25 }, (_, i) => ({
      id: i + 1,
      estado: 'ok',
      inicio: AGORA - i * 60_000,
      duracao_ms: 1200,
      codigo: 0,
      resumo: `Execução ${i + 1}`,
    }));

    globalThis.fetch = fetchFalso({
      'GET /api/orq/rotinas-so': { rotinas: rotinasSo },
      'GET /api/v1/agenda/scripts': { scripts: c6Scripts },
      'GET /api/v1/agenda/rotinas': { rotinas: c6Rotinas },
      'GET /api/v1/config/conta/passkeys': { passkeys: [{ id: 'pk-1' }] },
      'GET /api/orq/rotinas-so/rh-1/execucoes': { execucoes },
    });

    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new VistaAgenda(raiz);
    v.definirSubvista('rotinas');
    await assentar();

    // C6 na sub-vista Rotinas: filtra só rotinas (22 itens → 20 na página 1)
    const secC6 = raiz.querySelector('[data-secao-c6="1"]');
    assert.equal(secC6.querySelectorAll('article[data-c6-item-id]').length, A.POR_PAGINA_C6);
    assert.match(navPag(raiz, 'c6-rotina_agente').textContent, /Mostrando 1–20 de 22 · Página 1 de 2/);

    // Seleção em lote sobrevive à troca de página
    const chk1 = secC6.querySelector('input[data-c6-check]');
    const id1 = chk1.getAttribute('data-c6-check');
    chk1.checked = true;
    chk1.dispatch('change');
    navPag(raiz, 'c6-rotina_agente').querySelector('[data-acao="pag-proxima"]').dispatch('click');
    const chk2 = raiz.querySelector('[data-secao-c6="1"]').querySelector('input[data-c6-check]');
    const id2 = chk2.getAttribute('data-c6-check');
    assert.notEqual(id1, id2);
    chk2.checked = true;
    chk2.dispatch('change');
    assert.equal(A.ui(v).c6Sel.size, 2, 'seleção C6 preservada entre páginas');
    assert.match(raiz.querySelector('[data-acao="c6-dono-lote"]').textContent, /· 2/);

    // Na sub-vista Scripts, C6 filtra só os 30 scripts e pagina 20/pág
    v.definirSubvista('scripts');
    await assentar();
    assert.match(navPag(raiz, 'c6-script').textContent, /Mostrando 1–20 de 30 · Página 1 de 2/);
    v.definirSubvista('rotinas');
    await assentar();

    // Rotinas legadas: Por horário (45 → 20/pág) e Por evento (25 → 20/pág) independentes
    const secHor = raiz.querySelector('section[data-grupo-rotina="horario"]');
    const secEvt = raiz.querySelector('section[data-grupo-rotina="evento"]');
    assert.equal(secHor.querySelectorAll('article[data-rotina-id]').length, A.POR_PAGINA_ROTINAS);
    assert.equal(secEvt.querySelectorAll('article[data-rotina-id]').length, A.POR_PAGINA_ROTINAS);
    assert.match(navPag(raiz, 'rotinas-horario').textContent, /Mostrando 1–20 de 45 · Página 1 de 3/);
    assert.match(navPag(raiz, 'rotinas-evento').textContent, /Mostrando 1–20 de 25 · Página 1 de 2/);

    // Execuções de uma rotina (25 → 10/pág)
    const cardRh1 = raiz.querySelector('article[data-rotina-id="rh-1"]');
    cardRh1.querySelectorAll('button').find((b) => b.textContent === 'Execuções').dispatch('click');
    await assentar();
    const cardRh1Aberto = raiz.querySelector('article[data-rotina-id="rh-1"]');
    assert.equal(cardRh1Aberto.querySelectorAll('li[data-execucao-estado]').length, A.POR_PAGINA_EXECUCOES);
    assert.match(navPag(raiz, 'execucoes-rh-1').textContent, /Mostrando 1–10 de 25 · Página 1 de 3/);
    navPag(raiz, 'execucoes-rh-1').querySelector('[data-acao="pag-ultima"]').dispatch('click');
    assert.equal(raiz.querySelector('article[data-rotina-id="rh-1"]').querySelectorAll('li[data-execucao-estado]').length, 5);
    // Ocultar execuções limpa a página daquela rotina
    raiz.querySelector('article[data-rotina-id="rh-1"]').querySelectorAll('button').find((b) => b.textContent === 'Ocultar execuções').dispatch('click');
    assert.equal(A.ui(v).paginas['execucoes-rh-1'], undefined);

    // Sub-vista Scripts legados: resumo mostra 46, lista mostra 20 na página 1 e 6 na página 3
    v.definirSubvista('scripts');
    await assentar();
    assert.match(raiz.querySelector('.n3b-resumo-scripts').textContent, /46\s*scripts/);
    assert.match(navPag(raiz, 'scripts').textContent, /Mostrando 1–20 de 46 · Página 1 de 3/);
    assert.equal(raiz.querySelectorAll('article[data-rotina-id]').length, A.POR_PAGINA_ROTINAS);
    navPag(raiz, 'scripts').querySelector('[data-acao="pag-ultima"]').dispatch('click');
    assert.equal(raiz.querySelectorAll('article[data-rotina-id]').length, 6);

    raiz.remove();
  });

  test('Webhooks & Eventos: pagina fontes, regras, chaves e recentes (sem cortar em 15) + troca de área zera páginas', async () => {
    const fontes = Array.from({ length: 25 }, (_, i) => ({ id: i + 1, slug: `f-${i + 1}`, nome: `Fonte ${i + 1}`, modo_auth: 'bearer', ativa: true }));
    const regras = Array.from({ length: 24 }, (_, i) => ({ id: i + 1, nome: `Regra ${i + 1}`, gatilho_evento: 'subir.*', acao_tipo: 'caixa', acao_config: { texto: 'ok' }, ativa: true }));
    const chaves = Array.from({ length: 22 }, (_, i) => ({ id: i + 1, nome: `Chave ${i + 1}`, prefixos: ['externo.'], ativa: true }));
    const entregas = Array.from({ length: 30 }, (_, i) => ({ id: i + 1, evento_nome: `ent.${i + 1}`, status_http: 200, direcao: 'entrada', recebido_em: AGORA - i * 1000 }));
    const eventos = Array.from({ length: 35 }, (_, i) => ({ id: i + 1, nome: `ev.${i + 1}`, origem: 'nucleo', criado_em: AGORA - i * 1000 }));

    globalThis.fetch = fetchFalso({
      'GET /api/orq/webhooks/fontes': { fontes, base_url_publica: '' },
      'GET /api/orq/webhooks/entregas': { entregas },
      'GET /api/orq/eventos': { eventos, catalogo: [] },
      'GET /api/orq/eventos/chaves': { chaves },
      'GET /api/orq/gatilhos/regras': { regras },
    });

    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new VistaAgenda(raiz);
    v.definirSubvista('gatilhos');
    await assentar();

    assert.equal(raiz.querySelectorAll('li[data-fonte-slug]').length, A.POR_PAGINA_GATILHOS);
    assert.match(navPag(raiz, 'gatilhos-fontes').textContent, /Mostrando 1–20 de 25 · Página 1 de 2/);
    raiz.querySelector('button[data-gatilho-aba="regras"]').dispatch('click');
    assert.equal(raiz.querySelectorAll('li[data-regra-id]').length, A.POR_PAGINA_GATILHOS);
    assert.match(navPag(raiz, 'gatilhos-regras').textContent, /Mostrando 1–20 de 24 · Página 1 de 2/);
    raiz.querySelector('button[data-gatilho-aba="chaves"]').dispatch('click');
    assert.equal(raiz.querySelectorAll('li[data-chave-id]').length, A.POR_PAGINA_GATILHOS);
    assert.match(navPag(raiz, 'gatilhos-chaves').textContent, /Mostrando 1–20 de 22 · Página 1 de 2/);

    // Recentes: 30 entregas + 35 eventos = 65 itens (sem truncar em 15+15)
    raiz.querySelector('button[data-gatilho-aba="recentes"]').dispatch('click');
    assert.match(navPag(raiz, 'gatilhos-recentes').textContent, /Mostrando 1–20 de 65 · Página 1 de 4/);
    navPag(raiz, 'gatilhos-recentes').querySelector('[data-acao="pag-ultima"]').dispatch('click');
    assert.match(navPag(raiz, 'gatilhos-recentes').textContent, /Mostrando 61–65 de 65 · Página 4 de 4/);
    assert.equal(raiz.querySelectorAll('li[data-evento-id]').length, 5);

    // Troca de área zera o estado de paginação
    E.estado.geracaoArea += 1;
    v._conferirGeracao();
    assert.deepEqual(A.ui(v).paginas, {});
    assert.deepEqual(A.ui(v).abertos, {});

    raiz.remove();
  });
});
