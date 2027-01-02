// Suíte unitária de exibição de gasto em tokens e dólar (US$) por pedido/sessão e por tarefa.
// Rodar: node --test portal-testes/gasto.test.mjs

import { test, describe, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { instalarDomFalso } from './dom-falso.mjs';
import * as util from '../crates/servico/web/ativos/js/util.js';
import { Conversa, textoDivisor } from '../crates/servico/web/ativos/js/conversa.js';
import { VistaCaixa } from '../crates/servico/web/ativos/js/caixa.js';
import { VistaConversas } from '../crates/servico/web/ativos/js/lazy/vista-conversas.js';
import { VistaPorTi } from '../crates/servico/web/ativos/js/lazy/vista-porti.js';
import { VistaAgenda } from '../crates/servico/web/ativos/js/lazy/orq-agenda.js';
import { abrirDialogoGastoSessao, abrirDialogoGastoTarefaModal } from '../crates/servico/web/ativos/js/lazy/gasto-dialogo.js';
import { estado, limparEstado, atualizarSessao, ouvir } from '../crates/servico/web/ativos/js/estado.js';
import { definirReconexao } from '../crates/servico/web/ativos/js/api.js';

// : aqui não há servidor; a leitura que falha por rede não fica repetindo por 10 min (o
// timer segurava o processo do teste até o prazo da fila, depois de todos passarem).
definirReconexao({ prazoMs: 0 });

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

  test('textoDivisor (#5671): tokens arredondados, preço com 2 casas, ~ só estimado, sem cache e % da semana 20x', () => {
    assert.equal(textoDivisor('fim', 1200), 'Turno concluído · 1,2 mil tokens');
    assert.equal(textoDivisor('fim', 999), 'Turno concluído · 999 tokens');
    assert.equal(textoDivisor('fim', null), 'Turno concluído');
    // Com base: o caso pedido pelo Leo.
    assert.equal(
      textoDivisor('desconhecido', 45231, {
        tokens_entrada: 2000, tokens_saida: 3000, tokens_cache_lida: 40231, tokens_cache_gravada: 0,
        tokens_total: 45231, custo_usd: 0.82, origem_custo: 'informado', pct_semana_20x: 0.41,
      }),
      'Fim do turno · 45 mil tokens · US$ 0,82 · 0,4% da semana (20x)',
    );
    // Abaixo de 0,1%, e estimado leva ~.
    assert.equal(
      textoDivisor('fim', 5000, {
        tokens_entrada: 4000, tokens_saida: 1000, tokens_total: 5000,
        custo_usd: 0.0642, origem_custo: 'estimado', pct_semana_20x: 0.032,
      }),
      'Turno concluído · 5 mil tokens · ~US$ 0,06 · <0,1% da semana (20x)',
    );
    // Sem base (null ou ausente): a parte do % some, nunca "0%"; o cache não aparece mais na linha.
    assert.equal(
      textoDivisor('fim', 20000, {
        tokens_entrada: 2000, tokens_saida: 2000, tokens_cache_lida: 16000, tokens_cache_gravada: 0,
        tokens_total: 20000, custo_usd: 0.06, origem_custo: 'informado', pct_semana_20x: null,
      }),
      'Turno concluído · 20 mil tokens · US$ 0,06',
    );
    assert.equal(
      textoDivisor('fim', 20000, { tokens_total: 20000, custo_usd: 0.06, origem_custo: 'informado', pct_semana_20x: 0 }),
      'Turno concluído · 20 mil tokens · US$ 0,06',
    );
    assert.equal(
      textoDivisor('fim', 5000, { tokens_total: 5000, custo_usd: 0, origem_custo: 'indisponivel', pct_semana_20x: 1 }),
      'Turno concluído · 5 mil tokens · sem preço',
    );
    assert.equal(
      textoDivisor('fim', 800, { tokens_total: 800, custo_usd: 0.0012, origem_custo: 'informado' }),
      'Turno concluído · 800 tokens · <US$ 0,01',
    );
  });

  test('formatadores do fim de turno (#5671): mil/mi, 2 casas e % da semana', () => {
    assert.equal(util.tokensResumo(0), '0');
    assert.equal(util.tokensResumo(999), '999');
    assert.equal(util.tokensResumo(1000), '1 mil');
    assert.equal(util.tokensResumo(1234), '1,2 mil');
    assert.equal(util.tokensResumo(9960), '10 mil');
    assert.equal(util.tokensResumo(45231), '45 mil');
    assert.equal(util.tokensResumo(999_499), '999 mil');
    assert.equal(util.tokensResumo(999_500), '1 mi');
    assert.equal(util.tokensResumo(1_234_567), '1,2 mi');
    assert.equal(util.tokensResumo(25_400_000), '25 mi');
    assert.equal(util.tokensResumo(NaN), '');
    assert.equal(util.dolarTurno(0.82), 'US$ 0,82');
    assert.equal(util.dolarTurno(0.0642, { aproximado: true }), '~US$ 0,06');
    assert.equal(util.dolarTurno(1234.5), 'US$ 1.234,50');
    assert.equal(util.dolarTurno(0), 'US$ 0,00');
    assert.equal(util.dolarTurno(0.004), '<US$ 0,01');
    assert.equal(util.dolarTurno(-1), '');
    assert.equal(util.pctSemana(0.41), '0,4%');
    assert.equal(util.pctSemana(0.1), '0,1%');
    assert.equal(util.pctSemana(0.0999), '<0,1%');
    assert.equal(util.pctSemana(3), '3%');
    assert.equal(util.pctSemana(12.6), '13%');
    assert.equal(util.pctSemana(0), '');
    assert.equal(util.pctSemana(null), '');
    assert.equal(util.pctSemana(undefined), '');
    assert.equal(util.pctSemana(''), '');
    assert.equal(util.pctSemana(NaN), '');
  });

  test('diálogo Contexto e gasto mostra o cache % e a base do último turno (#5671)', () => {
    const dlg = abrirDialogoGastoSessao({
      info: {
        agente: 'claude',
        gasto: {
          proprio: { tokens_total: 20000, custo_micros: 60000, custo_usd: 0.06, origem_custo: 'informado', turnos: 1 },
          total: { tokens_total: 20000, custo_micros: 60000, custo_usd: 0.06, origem_custo: 'informado', turnos: 1 },
          delegados_sessoes: 0, por_modelo: [], filhas: [], tarefas_ids: [],
          semanal_20x: { usd: 200, fonte: 'config', calibrado_em: null },
        },
      },
      turno: { tokens_entrada: 2000, tokens_cache_lida: 16000, tokens_cache_gravada: 0, custo_usd: 0.06, pct_semana_20x: 0.03 },
    });
    assert.ok(dlg.textContent.includes('Último turno'), dlg.textContent);
    assert.ok(dlg.textContent.includes('89%'), dlg.textContent);
    assert.ok(dlg.textContent.includes('<0,1%'), dlg.textContent);
    assert.ok(dlg.textContent.includes('US$ 200,00 (valor fixo da configuração)'), dlg.textContent);
    dlg.close();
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
    assert.ok(div.textContent.includes('12 mil tokens'), div.textContent);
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

describe('#5932: % da semana de uma conta 20x por tarefa, conversa e período (mesma régua do fim de turno)', () => {
  const BASE = { usd: 2100, fonte: 'config', calibrado_em: null };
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

  test('pctSemanaDe: custo ÷ semanal_20x.usd; <0,1%; some sem base, sem preço ou sem gasto', () => {
    assert.equal(util.pctSemanaDe({ custo_usd: 8.4, origem_custo: 'informado', turnos: 1, semanal_20x: BASE }), '0,4%');
    assert.equal(util.pctSemanaDe({ custo_usd: 0.9, origem_custo: 'informado', turnos: 1, semanal_20x: BASE }), '<0,1%');
    assert.equal(util.pctSemanaDe({ custo_micros: 63_000_000, origem_custo: 'estimado', turnos: 3, semanal_20x: BASE }), '3%');
    // Lista de conversas: números em `total`, régua no topo do `gasto`.
    assert.equal(util.pctSemanaDe({ proprio: { custo_usd: 1, turnos: 1 }, total: { custo_usd: 21, turnos: 2 }, delegados_sessoes: 1, semanal_20x: BASE }), '1%');
    // Régua passada à parte (tabela do Consumo).
    assert.equal(util.pctSemanaDe({ custo_usd: 21, turnos: 1 }, BASE), '1%');
    assert.equal(util.pctSemanaDe({ custo_usd: 8.4, origem_custo: 'informado', turnos: 1 }), '', 'sem base, some');
    assert.equal(util.pctSemanaDe({ custo_usd: 8.4, turnos: 1, semanal_20x: null }), '');
    assert.equal(util.pctSemanaDe({ custo_usd: 8.4, turnos: 1, semanal_20x: { usd: 0 } }), '');
    assert.equal(util.pctSemanaDe({ custo_usd: 0, origem_custo: 'indisponivel', tokens_total: 10, turnos: 1, semanal_20x: BASE }), '', 'sem preço não vira 0%');
    assert.equal(util.pctSemanaDe({ custo_usd: 0, origem_custo: 'vazio', tokens_total: 10, turnos: 1, semanal_20x: BASE }), '', 'custo zero não vira 0%');
    assert.equal(util.pctSemanaDe(null), '');
  });

  test('textoGastoCurto e dicaGasto levam o % (equivalente 20x) só com régua', () => {
    const com = { tokens_total: 42500, custo_usd: 8.4, origem_custo: 'informado', turnos: 3, semanal_20x: BASE };
    assert.equal(util.textoGastoCurto(com), '43 mil tok · US$ 8,40 · 0,4% da semana (20x)');
    assert.ok(util.dicaGasto(com).includes('equivale a 0,4% da semana de uma conta 20x'), util.dicaGasto(com));
    const sem = { tokens_total: 42500, custo_usd: 8.4, origem_custo: 'informado', turnos: 3 };
    assert.equal(util.textoGastoCurto(sem), '43 mil tok · US$ 8,40');
    assert.ok(!util.dicaGasto(sem).includes('20x'));
    const semPreco = { tokens_total: 1500, custo_usd: 0, origem_custo: 'indisponivel', turnos: 1, semanal_20x: BASE };
    assert.equal(util.textoGastoCurto(semPreco), '1,5 mil tok · sem preço');
  });

  test('lista de conversas: chip com o % quando o gasto traz a régua (VistaConversas)', () => {
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const vc = new VistaConversas(raiz, { aoRecarregar: () => {}, aoNova: () => {} });
    estado.sessoesSituacao = 'ok';
    estado.sessoes.set('c-20x', {
      sessao: 'c-20x', no: 'no-1', agente: 'claude', pasta: '/srv/proj', titulo: 'Com régua', estado: 'livre',
      ultima_atividade: new Date().toISOString(),
      gasto: {
        proprio: { tokens_total: 30000, custo_usd: 4.2, origem_custo: 'informado', turnos: 2 },
        total: { tokens_total: 30000, custo_usd: 4.2, origem_custo: 'informado', turnos: 2 },
        delegados_sessoes: 0, semanal_20x: BASE,
      },
    });
    vc.render();
    const chip = raiz.querySelector('[data-gasto-sessao="c-20x"]');
    assert.ok(chip, raiz.textContent);
    assert.equal(chip.textContent, '30 mil tok · US$ 4,20 · 0,2% da semana (20x)');
    raiz.remove();
  });

  test('diálogo de gasto: "Total do pedido" e "Gasto acumulado" com a linha da semana 20x; some sem base', () => {
    const total = { tokens_total: 120000, custo_usd: 10.5, origem_custo: 'informado', turnos: 6 };
    const proprio = { tokens_total: 40000, custo_usd: 0.84, origem_custo: 'informado', turnos: 2 };
    const dlg = abrirDialogoGastoSessao({
      info: { agente: 'claude', gasto: { proprio, total, delegados_sessoes: 2, por_modelo: [], filhas: [{ sessao: 'f-1', titulo: 'Sub', agente: 'codex', tokens_total: 80000, custo_usd: 9.66, origem_custo: 'informado', turnos: 4 }], tarefas_ids: [], semanal_20x: BASE } },
    });
    assert.equal(dlg.querySelector('button[data-abrir-sessao="f-1"]').querySelector('span.gasto-chip').textContent, '80 mil tok · US$ 9,66 · 0,5% da semana (20x)', 'subchat usa a régua da mãe');
    const secoes = Array.from(dlg.querySelectorAll('section.gasto-secao'));
    const tot = secoes.find((s) => s.textContent.includes('Total do pedido'));
    const meu = secoes.find((s) => s.textContent.includes('Gasto só desta conversa'));
    assert.ok(tot && meu, dlg.textContent);
    assert.ok(tot.textContent.includes('Da semana de uma conta 20x0,5% (equivalente)'), tot.textContent);
    assert.ok(meu.textContent.includes('Da semana de uma conta 20x<0,1% (equivalente)'), meu.textContent);
    dlg.close();

    const dlgSem = abrirDialogoGastoSessao({ info: { agente: 'claude', gasto: { proprio, total: proprio, delegados_sessoes: 0, por_modelo: [], filhas: [], tarefas_ids: [] } } });
    assert.ok(dlgSem.textContent.includes('Gasto acumulado'));
    assert.ok(!dlgSem.textContent.includes('conta 20x'), dlgSem.textContent);
    dlgSem.close();
  });

  test('Agenda › Tarefas: chip da tarefa, resumo e modal com o % da semana 20x', () => {
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const agenda = new VistaAgenda(raiz);
    agenda.situacao.tarefas = 'ok';
    agenda.dados.tarefas = {
      gasto_resumo: {
        tarefas_com_gasto: 1, sessoes: 2, semanal_20x: BASE,
        total: { tokens_total: 95000, custo_usd: 21, origem_custo: 'informado', turnos: 5, semanal_20x: BASE },
      },
      tarefas: [{ id: 'tar-020', titulo: 'Com régua', status: 'fazendo', gasto: { tokens_total: 70000, custo_usd: 6.3, origem_custo: 'informado', turnos: 4, pedidos: 2, semanal_20x: BASE } }],
      concluidas: [],
    };
    agenda.render();
    assert.equal(raiz.querySelector('button[data-tarefa-gasto-bt="tar-020"]').textContent, '70 mil tok · US$ 6,30 · 0,3% da semana (20x)');
    const sem = raiz.querySelector('span[data-semana-20x]');
    assert.ok(sem, raiz.textContent);
    assert.equal(sem.textContent, '1% da semana (20x)');
    raiz.remove();

    const dlg = abrirDialogoGastoTarefaModal({ tarefaId: 'tar-020', titulo: 'Com régua', resumo: { tokens_total: 70000, custo_usd: 6.3, origem_custo: 'informado', turnos: 4, pedidos: 2, semanal_20x: BASE } });
    assert.ok(dlg.textContent.includes('Da semana de uma conta 20x0,3% (equivalente)'), dlg.textContent);
    dlg.close();
    const dlgSem = abrirDialogoGastoTarefaModal({ tarefaId: 'tar-021', titulo: 'Sem régua', resumo: { tokens_total: 70000, custo_usd: 6.3, origem_custo: 'informado', turnos: 4, pedidos: 2 } });
    assert.ok(!dlgSem.textContent.includes('conta 20x'), dlgSem.textContent);
    dlgSem.close();
  });

  test('Consumo: coluna "Semana 20x" por conversa, total da área e do período; sem régua, nada aparece', async () => {
    const C = await import('../crates/servico/web/ativos/js/lazy/n3b-consumo.js');
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new C.VistaConsumo(raiz);
    const gastoArea = {
      total: { tokens_total: 9_100_000, custo_usd: 14.7, origem_custo: 'estimado', turnos: 410, semanal_20x: BASE },
      semanal_20x: BASE,
      por_pedido: [
        { sessao: '31', titulo: 'Telas', agente: 'claude', modelo: 'opus', gasto: { tokens_total: 3_100_000, custo_usd: 6.3, origem_custo: 'estimado', semanal_20x: BASE } },
        { sessao: '33', titulo: 'Anúncios', agente: 'codex', modelo: 'gpt-5', gasto: { tokens_total: 420_000, custo_usd: 0.9, origem_custo: 'informado', semanal_20x: BASE } },
      ],
    };
    const el = v.renderConversas(gastoArea);
    const cab = Array.from(el.querySelectorAll('th')).map((t) => t.textContent);
    assert.deepEqual(cab, ['Conversa', 'Agente', 'Gasto', 'Semana 20x']);
    const linha31 = el.querySelector('tr[data-sessao="31"]');
    assert.equal(linha31.querySelector('td[data-semana-20x]').textContent, '0,3%');
    assert.ok(!linha31.textContent.includes('da semana (20x)'), 'o texto do gasto não repete o %');
    assert.equal(el.querySelector('tr[data-sessao="33"]').querySelector('td[data-semana-20x]').textContent, '<0,1%');
    const totArea = el.querySelector('div[data-semana-20x]');
    assert.ok(totArea);
    assert.equal(totArea.querySelector('strong').textContent, '0,7%');
    assert.ok(totArea.textContent.includes('da semana de uma conta 20x (equivalente)'));

    const semBase = v.renderConversas({ ...gastoArea, semanal_20x: null, total: { ...gastoArea.total, semanal_20x: undefined }, por_pedido: gastoArea.por_pedido.map((p) => ({ ...p, gasto: { ...p.gasto, semanal_20x: undefined } })) });
    assert.deepEqual(Array.from(semBase.querySelectorAll('th')).map((t) => t.textContent), ['Conversa', 'Agente', 'Gasto']);
    assert.equal(semBase.querySelector('[data-semana-20x]'), null);

    v.aba = 'tokens';
    const periodo = { de: '2026-12-08', ate: '2026-12-14', total: { tokens_entrada: 1000, tokens_saida: 500, sessoes: 3 }, custos: [{ moeda: 'USD', custo_micros: 105_000_000 }], linhas: [], semanal_20x: BASE };
    const elTok = v.renderTokens(periodo);
    const bloco = elTok.querySelector('[data-semana-20x]');
    assert.ok(bloco, elTok.textContent);
    assert.equal(bloco.querySelector('strong').textContent, '5%');
    assert.equal(v.renderTokens({ ...periodo, semanal_20x: null }).querySelector('[data-semana-20x]'), null);
    assert.equal(v.renderTokens({ ...periodo, custos: [], semanal_20x: BASE }).querySelector('[data-semana-20x]'), null, 'sem custo em US$, some');
    raiz.remove();
  });

  test('app.css: .gasto-chip quebra dentro de .agora-cartao sem vazar', () => {
    const css = readFileSync(new URL('../crates/servico/web/ativos/app.css', import.meta.url), 'utf8');
    const regCartao = /\.agora-cartao\s*\{([^}]+)\}/.exec(css)?.[1] || '';
    const regChip = /\.gasto-chip\s*\{([^}]+)\}/.exec(css)?.[1] || '';
    assert.match(regCartao, /min-width:\s*0/);
    assert.match(regCartao, /overflow:\s*hidden/);
    assert.match(regChip, /white-space:\s*normal/);
    assert.match(regChip, /overflow-wrap:\s*anywhere/);
    assert.match(regChip, /max-width:\s*100%/);
  });
});
