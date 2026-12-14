// Suíte unitária de exibição de gasto em tokens e dólar (US$) por pedido/sessão e por tarefa.
// Rodar: node --test portal-testes/gasto.test.mjs

import { test, describe, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';

import { instalarDomFalso } from './dom-falso.mjs';
import * as util from '../crates/servico/web/ativos/js/util.js';
import { Conversa, textoDivisor } from '../crates/servico/web/ativos/js/conversa.js';
import { VistaCaixa } from '../crates/servico/web/ativos/js/caixa.js';
import { VistaConversas, VistaPorTi } from '../crates/servico/web/ativos/js/vistas.js';
import { VistaAgenda } from '../crates/servico/web/ativos/js/lazy/orq-agenda.js';
import { abrirDialogoGastoSessao, abrirDialogoGastoTarefaModal } from '../crates/servico/web/ativos/js/lazy/gasto-dialogo.js';
import { estado, limparEstado, atualizarSessao, ouvir } from '../crates/servico/web/ativos/js/estado.js';

describe('Formatação de gasto (util.js)', () => {
  test('dolar formata zero, centavos pequenos (4 casas), valores maiores (2 casas) e aproximação ~', () => {
    assert.equal(util.dolar(0), 'US$ 0,00');
    assert.equal(util.dolar(0, { aproximado: true }), '~US$ 0,00');
    assert.equal(util.dolar(0.0042), 'US$ 0,0042');
    assert.equal(util.dolar(0.0042, { aproximado: true }), '~US$ 0,0042');
    assert.equal(util.dolar(0.18), 'US$ 0,18');
    assert.equal(util.dolar(12.5, { aproximado: true }), '~US$ 12,50');
    assert.equal(util.dolar(1234.56), 'US$ 1.234,56');
    assert.equal(util.dolar(-1), '');
    assert.equal(util.dolar(NaN), '');
  });

  test('textoGastoCurto respeita informado, estimado (~), indisponivel (sem preço) e zero', () => {
    assert.equal(util.textoGastoCurto(null), '');
    assert.equal(util.textoGastoCurto({ tokens_total: 0, custo_micros: 0, turnos: 0 }), '');
    assert.equal(util.textoGastoCurto({ tokens_total: 0, custo_micros: 0, turnos: 0 }, { mostrarZero: true }), '0 tok · US$ 0,00');

    const inf = {
      proprio: { tokens_total: 10000, custo_micros: 50000, custo_usd: 0.05, origem_custo: 'informado', turnos: 1 },
      total: { tokens_total: 42500, custo_micros: 180000, custo_usd: 0.18, origem_custo: 'informado', turnos: 3 },
      delegados_sessoes: 2,
    };
    assert.equal(util.textoGastoCurto(inf), '43 mil tok · US$ 0,18');

    const est = { tokens_total: 8500, custo_micros: 4200, custo_usd: 0.0042, origem_custo: 'estimado', turnos: 1 };
    assert.equal(util.textoGastoCurto(est), '8,5 mil tok · ~US$ 0,0042');

    const semPreco = { tokens_total: 1500, custo_micros: 0, custo_usd: 0, origem_custo: 'indisponivel', turnos: 1 };
    assert.equal(util.textoGastoCurto(semPreco), '1,5 mil tok · sem preço');

    const dica = util.dicaGasto(inf);
    assert.ok(dica.includes('42.500 tokens'), dica);
    assert.ok(dica.includes('US$ 0,18'), dica);
    assert.ok(dica.includes('informado pelo agente'), dica);
    assert.ok(dica.includes('inclui 2 subchats'), dica);
  });
});

describe('Conversa: divisor de turno, cabeçalho e diálogo Contexto e gasto', () => {
  let desinstalar;
  before(() => {
    desinstalar = instalarDomFalso();
  });
  after(() => desinstalar());
  beforeEach(() => {
    limparEstado();
    estado.eu = { pessoa: 'ana@exemplo.com', nome: 'Ana', papel: 'administrador', escopo_acesso: 'completo', capacidades: {} };
    estado.areaAtiva = 'trabalho';
    estado.areas = [{ id: 'trabalho', nome: 'Trabalho', papel: 'dono', arquivada: false }];
    for (const d of document.querySelectorAll('dialog')) d.remove();
  });

  test('textoDivisor mantém retrocompatibilidade de 2 argumentos e enriquece com custo e cache no 3º', () => {
    assert.equal(textoDivisor('fim', 1200), 'Turno concluído · 1.200 tokens');
    assert.equal(textoDivisor('fim', null), 'Turno concluído');
    assert.equal(
      textoDivisor('fim', 20000, {
        tokens_entrada: 2000,
        tokens_saida: 2000,
        tokens_cache_lida: 16000,
        tokens_cache_gravada: 0,
        tokens_total: 20000,
        custo_usd: 0.06,
        origem_custo: 'informado',
      }),
      'Turno concluído · 20.000 tokens · US$ 0,06 · cache 89%',
    );
    assert.equal(
      textoDivisor('fim', 5000, {
        tokens_entrada: 4000,
        tokens_saida: 1000,
        tokens_total: 5000,
        custo_usd: 0.0042,
        origem_custo: 'estimado',
      }),
      'Turno concluído · 5.000 tokens · ~US$ 0,0042',
    );
    assert.equal(
      textoDivisor('fim', 5000, {
        tokens_total: 5000,
        custo_usd: 0,
        origem_custo: 'indisponivel',
      }),
      'Turno concluído · 5.000 tokens · sem preço',
    );
  });

  test('cabeçalho exibe gasto mesmo sem contexto, combina contexto + gasto e atualiza ao vivo via sessao', async () => {
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const conv = new Conversa('s-1', raiz);

    // 1) Sem contexto mas com gasto → btUso aparece só com elUsoGasto
    conv.aplicarDetalhe({
      sessao: 's-1',
      agente: 'claude',
      modelo: 'claude-sonnet-4-6',
      estado: 'livre',
      gasto: {
        proprio: { tokens_total: 12000, custo_micros: 45000, custo_usd: 0.045, origem_custo: 'estimado', turnos: 1 },
        total: { tokens_total: 12000, custo_micros: 45000, custo_usd: 0.045, origem_custo: 'estimado', turnos: 1 },
        delegados_sessoes: 0,
        por_modelo: [{ modelo: 'claude-sonnet-4-6', agente: 'claude', turnos: 1, tokens_total: 12000, custo_usd: 0.045, origem_custo: 'estimado' }],
        filhas: [],
        por_turno: { t1: { tokens_total: 12000, custo_usd: 0.045, origem_custo: 'estimado', tokens_entrada: 10000, tokens_saida: 2000, tokens_cache_lida: 0, tokens_cache_gravada: 0 } },
        tarefas_ids: ['tar-01'],
      },
    });
    assert.equal(conv.btUso.hidden, false);
    assert.equal(conv.elUsoProg.hidden, true);
    assert.equal(conv.elUsoGasto.hidden, false);
    assert.equal(conv.elUsoGasto.textContent, '12 mil tok · ~US$ 0,05');

    // 2) Chega contexto → combina barra + contexto + gasto compacto
    conv.aplicar({ evento_id: 1, sessao: 's-1', nome: 'uso', dados: { contexto_usado: 42000, janela: 200000 } }, false);
    conv.atualizarUso();
    assert.equal(conv.elUsoProg.hidden, false);
    assert.equal(conv.elUsoNum.textContent, '42 mil · 21%');
    assert.equal(conv.elUsoGasto.textContent, '~US$ 0,05');

    // 3) Atualização ao vivo pelo evento de sessão (gasto.atualizado -> atualizarSessao)
    atualizarSessao('s-1', {
      gasto: {
        proprio: { tokens_total: 12000, custo_micros: 45000, custo_usd: 0.045, origem_custo: 'estimado', turnos: 1 },
        total: { tokens_total: 30000, custo_micros: 190000, custo_usd: 0.19, origem_custo: 'misto', turnos: 3 },
        delegados_sessoes: 1,
      },
    });
    assert.equal(conv.elUsoGasto.textContent, '~US$ 0,19');

    // 4) Divisor de turno usa por_turno[t1]
    conv.aplicar({ evento_id: 2, sessao: 's-1', nome: 'turno.fim', dados: { turno: 't1', motivo: 'fim', tokens: { total: 12000 } } }, false);
    conv.renderInicial();
    const div = raiz.querySelector('.divisor-turno');
    assert.ok(div);
    assert.ok(div.textContent.includes('12.000 tokens'), div.textContent);
    assert.ok(div.textContent.includes('~US$ 0,05'), div.textContent);

    // 5) Diálogo "Contexto e gasto" (lazy) exibe total + subchats clicáveis + modelos + tarefas
    let abriu = null;
    const off = ouvir('abrir-sessao', (ev) => { abriu = ev; });
    conv.info.gasto.filhas = [{ sessao: 's-filha', titulo: 'Subchat revisão', agente: 'codex', modelo: 'gpt-5', papel: 'filha', turnos: 2, tokens_total: 18000, custo_usd: 0.145, origem_custo: 'informado' }];
    const dlg = await conv.dialogoContexto();
    assert.ok(dlg);
    assert.ok(dlg.textContent.includes('Contexto e gasto'), dlg.textContent);
    assert.ok(dlg.textContent.includes('Total do pedido'), dlg.textContent);
    assert.ok(dlg.textContent.includes('Subchat revisão'), dlg.textContent);
    assert.ok(dlg.textContent.includes('claude-sonnet-4-6'), dlg.textContent);
    assert.ok(dlg.textContent.includes('tar-01'), dlg.textContent);
    const btFilha = dlg.querySelector('button[data-abrir-sessao="s-filha"]');
    assert.ok(btFilha);
    btFilha.dispatch('click');
    assert.equal(abriu && abriu.sessao, 's-filha');
    off();
    conv.fechar();
  });
});

describe('Caixa, Conversas e Por ti: chips de gasto por pedido', () => {
  let desinstalar;
  before(() => {
    desinstalar = instalarDomFalso();
  });
  after(() => desinstalar());
  beforeEach(() => {
    limparEstado();
    estado.eu = { pessoa: 'ana@exemplo.com', nome: 'Ana', papel: 'administrador', escopo_acesso: 'completo', capacidades: {} };
    estado.areaAtiva = 'trabalho';
    estado.areas = [{ id: 'trabalho', nome: 'Trabalho', papel: 'dono', arquivada: false }];
    estado.nos = [{ no: 'no-1', maquina: 'vps', estado_conexao: 'conectado', dono: 'ana@exemplo.com' }];
    estado.sessoesSituacao = 'ok';
    estado.permissoesSituacao = 'ok';
  });

  test('VistaCaixa exibe chip em Trabalhando agora e nos cartões de pedido (e atualiza reativamente)', () => {
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const vista = new VistaCaixa(raiz, {});

    estado.sessoes.set('p-1', {
      sessao: 'p-1',
      no: 'no-1',
      agente: 'claude',
      modelo: 'claude-sonnet-4-6',
      pasta: '/srv/proj',
      titulo: 'Pedido com gasto',
      estado: 'rodando',
      ultima_atividade: new Date().toISOString(),
      gasto: {
        proprio: { tokens_total: 5000, custo_micros: 20000, custo_usd: 0.02, origem_custo: 'informado', turnos: 1 },
        total: { tokens_total: 15000, custo_micros: 120000, custo_usd: 0.12, origem_custo: 'informado', turnos: 2 },
        delegados_sessoes: 1,
      },
    });
    estado.sessoes.set('p-2', {
      sessao: 'p-2',
      no: 'no-1',
      agente: 'codex',
      pasta: '/srv/proj',
      titulo: 'Pedido sem gasto ainda',
      estado: 'livre',
      ultima_atividade: new Date().toISOString(),
    });

    vista.render();
    const agoraChip = raiz.querySelector('.agora-faixa').querySelector('[data-gasto-sessao="p-1"]');
    assert.ok(agoraChip);
    assert.equal(agoraChip.textContent, '15 mil tok · US$ 0,12');

    const pedChip1 = raiz.querySelector('.caixa-lista').querySelector('[data-gasto-sessao="p-1"]');
    assert.ok(pedChip1);
    assert.equal(pedChip1.hidden, false);
    assert.equal(pedChip1.textContent, '15 mil tok · US$ 0,12');

    const pedChip2 = raiz.querySelector('.caixa-lista').querySelector('[data-gasto-sessao="p-2"]');
    assert.ok(pedChip2);
    assert.equal(pedChip2.hidden, true);
  });

  test('VistaConversas e VistaPorTi exibem chip de gasto quando há consumo', () => {
    const raizConv = document.createElement('section');
    const raizPorTi = document.createElement('section');
    document.body.append(raizConv, raizPorTi);
    const vc = new VistaConversas(raizConv, { aoRecarregar: () => {}, aoNova: () => {} });
    const vp = new VistaPorTi(raizPorTi, { aoRecarregar: () => {} });

    estado.sessoes.set('c-1', {
      sessao: 'c-1',
      no: 'no-1',
      agente: 'gemini',
      pasta: '/srv/proj',
      titulo: 'Sessão parada no limite',
      estado: 'parada_no_limite',
      ultima_atividade: new Date().toISOString(),
      gasto: {
        proprio: { tokens_total: 80000, custo_micros: 340000, custo_usd: 0.34, origem_custo: 'estimado', turnos: 4 },
        total: { tokens_total: 80000, custo_micros: 340000, custo_usd: 0.34, origem_custo: 'estimado', turnos: 4 },
        delegados_sessoes: 0,
      },
    });

    vc.render();
    const chipConv = raizConv.querySelector('[data-gasto-sessao="c-1"]');
    assert.ok(chipConv);
    assert.equal(chipConv.hidden, false);
    assert.equal(chipConv.textContent, '80 mil tok · ~US$ 0,34');

    vp.render();
    const chipPorTi = raizPorTi.querySelector('.porti-parada').querySelector('.gasto-chip');
    assert.ok(chipPorTi);
    assert.equal(chipPorTi.textContent, '80 mil tok · ~US$ 0,34');
  });
});

describe('Agenda › Tarefas: barra de resumo, chip por tarefa e modal de detalhe', () => {
  let desinstalar;
  let fetchOrig;
  before(() => {
    desinstalar = instalarDomFalso();
    fetchOrig = globalThis.fetch;
  });
  after(() => {
    globalThis.fetch = fetchOrig;
    desinstalar();
  });
  beforeEach(() => {
    limparEstado();
    estado.eu = { pessoa: 'ana@exemplo.com', nome: 'Ana', papel: 'administrador', escopo_acesso: 'completo', capacidades: {} };
    estado.areaAtiva = 'trabalho';
    estado.areas = [{ id: 'trabalho', nome: 'Trabalho', papel: 'dono', arquivada: false }];
    for (const d of document.querySelectorAll('dialog')) d.remove();
  });

  test('renderTarefas mostra barra de resumo, tarefas abertas/concluídas e abre modal detalhado', async () => {
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const agenda = new VistaAgenda(raiz);
    agenda.situacao.tarefas = 'ok';
    agenda.dados.tarefas = {
      gasto_resumo: {
        tarefas_com_gasto: 2,
        sessoes: 3,
        total: { tokens_total: 95000, custo_micros: 410000, custo_usd: 0.41, origem_custo: 'misto', turnos: 5 },
      },
      tarefas: [
        {
          id: 'tar-001',
          titulo: 'Implementar gasto no núcleo',
          status: 'fazendo',
          owner: 'dev',
          gasto: { tokens_total: 70000, custo_micros: 310000, custo_usd: 0.31, origem_custo: 'informado', turnos: 4, pedidos: 2 },
        },
        {
          id: 'tar-002',
          titulo: 'Tarefa recém-criada',
          status: 'fila',
          gasto: { tokens_total: 0, custo_micros: 0, custo_usd: 0, origem_custo: 'vazio', turnos: 0, pedidos: 0 },
        },
      ],
      concluidas: [
        {
          id: 'tar-000',
          titulo: 'Tarefa concluída',
          status: 'concluida',
          gasto: { tokens_total: 25000, custo_micros: 100000, custo_usd: 0.1, origem_custo: 'estimado', turnos: 1, pedidos: 1 },
        },
      ],
    };
    agenda.render();

    const barra = raiz.querySelector('.gasto-resumo-barra');
    assert.ok(barra, 'barra de resumo de gasto ausente');
    assert.ok(barra.textContent.includes('95 mil tok'), barra.textContent);
    assert.ok(barra.textContent.includes('~US$ 0,41'), barra.textContent);

    const bt1 = raiz.querySelector('button[data-tarefa-gasto-bt="tar-001"]');
    assert.ok(bt1);
    assert.equal(bt1.textContent, '70 mil tok · US$ 0,31');

    const bt2 = raiz.querySelector('button[data-tarefa-gasto-bt="tar-002"]');
    assert.ok(bt2);
    assert.equal(bt2.textContent, '0 tok · US$ 0,00');

    const btConcl = raiz.querySelector('.orq-concluidas').querySelector('button[data-tarefa-gasto-bt="tar-000"]');
    assert.ok(btConcl);
    assert.equal(btConcl.textContent, '25 mil tok · ~US$ 0,10');

    // Simula GET /api/orq/tarefas/tar-001/gasto e abre o diálogo
    globalThis.fetch = async (url) => {
      assert.ok(String(url).includes('/api/orq/tarefas/tar-001/gasto'), String(url));
      return {
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        json: async () => ({
          ok: true,
          tarefa_id: 'tar-001',
          titulo: 'Implementar gasto no núcleo',
          resumo: {
            tokens_total: 70000,
            tokens_entrada: 40000,
            tokens_saida: 10000,
            tokens_cache_lida: 20000,
            tokens_cache_gravada: 0,
            turnos: 4,
            pedidos: 2,
            custo_micros: 310000,
            custo_usd: 0.31,
            origem_custo: 'informado',
          },
          por_sessao: [
            { sessao: 'sess-principal', titulo: 'Execução principal', agente: 'claude', modelo: 'claude-opus-4-6', papel: 'principal', turnos: 3, tokens_total: 55000, custo_usd: 0.25, origem_custo: 'informado' },
            { sessao: 'sess-sub', titulo: 'Revisão cross-model', agente: 'codex', modelo: 'gpt-5', papel: 'filha', turnos: 1, tokens_total: 15000, custo_usd: 0.06, origem_custo: 'informado' },
          ],
          por_modelo: [
            { modelo: 'claude-opus-4-6', agente: 'claude', turnos: 3, tokens_total: 55000, custo_usd: 0.25, origem_custo: 'informado' },
            { modelo: 'gpt-5', agente: 'codex', turnos: 1, tokens_total: 15000, custo_usd: 0.06, origem_custo: 'informado' },
          ],
        }),
      };
    };

    let sessaoAberta = null;
    const off = ouvir('abrir-sessao', (ev) => { sessaoAberta = ev; });
    await agenda.abrirDialogoGastoTarefa(agenda.dados.tarefas.tarefas[0]);

    const dlg = document.querySelector('dialog');
    assert.ok(dlg, 'modal Gasto da tarefa não abriu');
    assert.ok(dlg.textContent.includes('Gasto da tarefa'), dlg.textContent);
    assert.ok(dlg.textContent.includes('US$ 0,31'), dlg.textContent);
    assert.ok(dlg.textContent.includes('Execução principal'), dlg.textContent);
    assert.ok(dlg.textContent.includes('Revisão cross-model'), dlg.textContent);
    assert.ok(dlg.textContent.includes('claude-opus-4-6'), dlg.textContent);

    const btAbrir = dlg.querySelector('button[data-abrir-sessao="sess-sub"]');
    assert.ok(btAbrir);
    btAbrir.dispatch('click');
    assert.equal(sessaoAberta && sessaoAberta.sessao, 'sess-sub');
    off();
  });

  test('abrirDialogoGastoSessao e abrirDialogoGastoTarefaModal lidam com modelo sem preço sem inventar US$ 0,00', () => {
    const dlg = abrirDialogoGastoSessao({
      info: {
        agente: 'custom',
        modelo: 'modelo-interno-x',
        gasto: {
          proprio: { tokens_total: 3200, custo_micros: 0, custo_usd: 0, origem_custo: 'indisponivel', turnos: 1 },
          total: { tokens_total: 3200, custo_micros: 0, custo_usd: 0, origem_custo: 'indisponivel', turnos: 1 },
          delegados_sessoes: 0,
          por_modelo: [{ modelo: 'modelo-interno-x', agente: 'custom', turnos: 1, tokens_total: 3200, custo_usd: 0, origem_custo: 'indisponivel' }],
          filhas: [],
          tarefas_ids: [],
        },
      },
    });
    assert.ok(dlg.textContent.includes('sem preço cadastrado'), dlg.textContent);
    dlg.close();

    const dlgT = abrirDialogoGastoTarefaModal({
      tarefaId: 'tar-x',
      titulo: 'Teste sem preço',
      resumo: { tokens_total: 3200, custo_micros: 0, custo_usd: 0, origem_custo: 'indisponivel', turnos: 1, pedidos: 1 },
      porSessao: [],
      porModelo: [],
    });
    assert.ok(dlgT.textContent.includes('sem preço cadastrado'), dlgT.textContent);
    dlgT.close();
  });
});
