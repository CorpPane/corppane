// Testes unitários da Onda 1B — Paleta Unificada Ctrl+K / Ctrl+Shift+K.
// Cobre: normBusca sem acento, Enter abrindo 1º item, prefixos (> @ # / !),
// itensPaletaServidores() integrado, debounce remoto 180ms com abort/descarte de corrida,
// recentes em memória + limpeza PS-C2, chips clicáveis, ações secundárias inline,
// ARIA combobox/listbox (aria-activedescendant em ArrowDown/Up/Home/End) e CSS 0ms/mobile.

import { describe, test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { instalarDomFalso } from './dom-falso.mjs';

const baseJs = new URL('../crates/servico/web/ativos/js/', import.meta.url);
const js = (p) => new URL(p, baseJs).href;
const cssBuscaPath = new URL('../crates/servico/web/ativos/css/lazy/n3b-busca.css', import.meta.url);

const esperar = (ms) => new Promise((r) => setTimeout(r, ms));
const assentar = async (voltas = 10) => {
  for (let i = 0; i < voltas; i++) await Promise.resolve();
};

const jsonResp = (dados, status = 200) => new Response(JSON.stringify(dados), {
  status,
  headers: { 'content-type': 'application/json' },
});

describe('Onda 1B — Paleta Unificada Ctrl+K', () => {
  let desfazerDom;
  let E;
  let Busca;
  let N3Busca;
  let SrvApi;
  let fetchOrig;

  const criarDep = (extra = {}) => {
    const eventos = { navegar: [], sessao: [], tema: 0, areas: [], filtrarAgente: [], abas: [] };
    const dep = {
      temaEfetivo: () => 'claro',
      alternarTemaClaroEscuro: () => { eventos.tema++; },
      irNovoPedido: () => eventos.navegar.push(['caixa', 'novo']),
      abrirEspacos: () => {},
      iniciarPareamento: () => eventos.navegar.push(['conexoes', 'parear']),
      trocarArea: (id) => eventos.areas.push(id),
      navegar: (vista, hist, sub) => eventos.navegar.push([vista, hist, sub]),
      abrirSessao: (sid) => eventos.sessao.push(sid),
      fecharSessaoMovel: () => {},
      abas: { abrir: (spec) => eventos.abas.push(spec) },
      vistas: { caixa: { filtrarPorAgente: (slug) => eventos.filtrarAgente.push(slug) } },
      rotulosVistas: {
        caixa: 'Caixa',
        conversas: 'Conversas',
        equipe: 'Equipe',
        agenda: 'Agenda',
        subir: 'Subir',
        conexoes: 'Conexões',
        config: 'Configurações',
        arquivos: 'Arquivos',
        terminal: 'Terminal',
      },
      rotas: {
        caixa: '/caixa',
        conversas: '/conversas',
        equipe: '/equipe',
        agenda: '/agenda',
        subir: '/subir',
        conexoes: '/conexoes',
        config: '/config',
        arquivos: '/arquivos',
        terminal: '/terminal',
      },
      vistasLista: ['caixa', 'conversas', 'equipe', 'agenda', 'subir', 'conexoes', 'config', 'arquivos', 'terminal'],
      ...extra,
    };
    return { dep, eventos };
  };

  const limparEstadoTeste = () => {
    E.estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
    E.estado.areaAtiva = 'trabalho';
    E.estado.areas = [
      { id: 'trabalho', nome: 'Trabalho', cor: 'azul', arquivada: false },
      { id: 'pessoal', nome: 'Operações', cor: 'verde', arquivada: false },
    ];
    E.estado.sessoes = new Map([
      ['ses-abc-1', { sessao: 'ses-abc-1', conversa_id: 108939, titulo: 'Evolução de Busca Rápida', agente: 'claude', estado: 'rodando', pasta: '/wt/busca', ultima_atividade: '2027-01-01T06:00:00Z' }],
      ['ses-xyz-2', { sessao: 'ses-xyz-2', conversa_id: 104200, titulo: 'Integração Correios', agente: 'codex', estado: 'livre', pasta: '/wt/cep', ultima_atividade: '2027-01-01T05:00:00Z' }],
    ]);
    E.estado.nos = [
      { no: 'PRINCIPAL1', nome: 'PC Principal', estado: 'conectado', ultimo_estado: { agentes: [{ agente: 'claude' }] } },
    ];
    E.estado.orqEstado = {
      funcionarios: [
        { id: 1, slug: 'hp-web', nome: 'Dev Web', cargo: 'Frontend', especialidade: 'UX' },
        { id: 2, slug: 'front-ui', nome: 'UI Casca', cargo: 'Design', especialidade: 'CSS' },
      ],
      entregas: [
        { id: 77, produto: 'corppane', branch: 'feat/cp-ux-o1-busca', sha: 'bab46554abcdef1234', muda: 'Paleta unificada Ctrl+K', estado: 'pronta' },
      ],
      itens: [
        { id: 501, texto: 'Revisar integrações pendentes', situacao: 'trabalhando', conversa_id: 104200 },
      ],
    };
    SrvApi.storeServidores.zerar();
    SrvApi.storeServidores.estado.servidores_ssh = [
      { id: 'srv-prod', nome: 'vps-prod', host: '10.0.0.10', ambiente: 'producao', transporte: 'direto', estado_conexao: 'online', rtt_ms: 18, tags: ['docker', 'api'], permissao_efetiva: 'operar' },
      { id: 'srv-hmg', nome: 'vps-hmg\u202E', host: '10.0.0.20', ambiente: 'homologacao', transporte: 'direto', estado_conexao: 'degradado', rtt_ms: 95, tags: ['staging'], permissao_efetiva: 'somente_leitura' },
    ];
    SrvApi.storeServidores.estado.nos = [
      { no: 'PRINCIPAL1', nome: 'PC Principal', estado_conexao: 'online' },
    ];
    N3Busca.limparRecentesBusca();
  };

  beforeEach(async () => {
    desfazerDom = instalarDomFalso();
    fetchOrig = globalThis.fetch;
    globalThis.fetch = async () => jsonResp({ ok: true, resultados: [] });
    E = await import(js('estado.js'));
    Busca = await import(js('lazy/busca.js'));
    N3Busca = await import(js('lazy/n3b-busca.js'));
    SrvApi = await import(js('lazy/servidores-api.js'));
    limparEstadoTeste();
  });

  afterEach(() => {
    for (const d of document.querySelectorAll('dialog')) {
      if (typeof d.close === 'function') d.close();
      if (d.isConnected) d.remove();
    }
    globalThis.fetch = fetchOrig;
    desfazerDom();
  });

  test('normBusca remove acentos e caixa (maquinas, integracoes, acoes)', () => {
    assert.equal(Busca.normBusca('Máquinas'), 'maquinas');
    assert.equal(Busca.normBusca('Integrações'), 'integracoes');
    assert.equal(Busca.normBusca('Ações · Orçamento'), 'acoes · orcamento');

    const { dep } = criarDep();
    const dlg = Busca.abrirDialogoBusca(dep);
    const campo = dlg.querySelector('input[type="search"]');

    campo.value = 'maquinas';
    campo.dispatch('input');
    assert.match(dlg.textContent, /Máquinas/);

    campo.value = 'integracao';
    campo.dispatch('input');
    assert.match(dlg.textContent, /Integração Correios/);

    campo.value = 'acoes';
    campo.dispatch('input');
    assert.match(dlg.textContent, /Ações|Configurações|Alternar/);
  });

  test('Enter abre imediatamente o 1º resultado em Ctrl+K e em N3Busca.abrirBusca', async () => {
    const { dep, eventos } = criarDep();
    const dlg1 = Busca.abrirDialogoBusca(dep);
    const campo1 = dlg1.querySelector('input[type="search"]');
    campo1.value = 'passkey';
    campo1.dispatch('input');
    campo1.dispatch('keydown', { key: 'Enter' });
    assert.deepEqual(eventos.navegar, [['config', true, 'conta']]);

    // P0 fix: n3b-busca.js também abre o 1º item no Enter sem precisar de ArrowDown
    const abertos = [];
    const offAbrir = E.ouvir('abrir-sessao', (d) => abertos.push(d));
    globalThis.fetch = async () => jsonResp({
      ok: true,
      resultados: [
        { tipo: 'conversa', id: 'ses-abc-1', titulo: 'Primeira conversa orçamento', trecho: 'topo' },
        { tipo: 'wiki', id: 'w1', titulo: 'Guia orçamento', caminho: 'wiki/orcamento.md' },
      ],
    });
    try {
      const dlg2 = N3Busca.abrirBusca('orcamento');
      await assentar(16);
      const campo2 = dlg2.querySelector('input[type="search"]');
      const primeiro = dlg2.querySelector('.n3b-busca-item');
      assert.ok(primeiro);
      assert.equal(campo2.getAttribute('aria-activedescendant'), primeiro.id);
      assert.equal(primeiro.getAttribute('aria-selected'), 'true');
      campo2.dispatch('keydown', { key: 'Enter' });
      assert.equal(abertos.length, 1);
      assert.equal(abertos[0].sessao, 'ses-abc-1');
    } finally {
      offAbrir();
    }
  });

  test('prefixos > @ # / ! filtram corretamente e ! integra itensPaletaServidores() com M-73', async () => {
    const pedidos = [];
    globalThis.fetch = async (url) => {
      pedidos.push(String(url));
      return jsonResp({
        ok: true,
        resultados: [
          { tipo: 'drive', id: 'd1', titulo: 'plano-ux.md', caminho: 'ux/plano-ux.md' },
          { tipo: 'wiki', id: 'w1', titulo: 'Guia UX', caminho: 'wiki/ux.md' },
        ],
      });
    };
    const { dep, eventos } = criarDep();
    const dlg = Busca.abrirDialogoBusca(dep);
    const campo = dlg.querySelector('input[type="search"]');

    // > comandos
    campo.value = '>tema';
    campo.dispatch('input');
    const opsCmd = [...dlg.querySelectorAll('.n3b-busca-item')];
    assert.ok(opsCmd.length >= 1);
    assert.ok(opsCmd.some((b) => /Alternar tema/.test(b.textContent)));
    assert.equal(dlg.querySelector('[data-chip="comandos"]').getAttribute('aria-pressed'), 'true');

    // @ equipe
    campo.value = '@hp-web';
    campo.dispatch('input');
    assert.equal(dlg.querySelector('[data-chip="equipe"]').getAttribute('aria-pressed'), 'true');
    const opsEq = [...dlg.querySelectorAll('.n3b-busca-item')];
    assert.equal(opsEq.length, 1);
    assert.match(opsEq[0].textContent, /Dev Web.*@hp-web/);

    // # conversas/IDs/entregas/tarefas
    campo.value = '#108939';
    campo.dispatch('input');
    assert.equal(dlg.querySelector('[data-chip="conversas"]').getAttribute('aria-pressed'), 'true');
    assert.match(dlg.textContent, /Evolução de Busca Rápida/);

    campo.value = '#bab46554';
    campo.dispatch('input');
    assert.match(dlg.textContent, /Paleta unificada Ctrl\+K/);

    // ! servidores (itensPaletaServidores + revelação M-73 [U+202E])
    campo.value = '!';
    campo.dispatch('input');
    assert.equal(dlg.querySelector('[data-chip="servidores"]').getAttribute('aria-pressed'), 'true');
    assert.match(dlg.textContent, /vps-prod/);
    assert.match(dlg.textContent, /vps-hmg\[U\+202E\]/);
    assert.match(dlg.textContent, /PC Principal \(Nó\)/);
    assert.match(dlg.textContent, /Ir para Servidores/);
    assert.match(dlg.textContent, /Conectar servidor/);

    // / Drive & Wiki dispara busca remota com debounce 180ms
    campo.value = '/plano';
    campo.dispatch('input');
    assert.equal(dlg.querySelector('[data-chip="conteudo"]').getAttribute('aria-pressed'), 'true');
    assert.equal(pedidos.length, 0, 'antes de 180ms não dispara fetch remoto');
    await esperar(230);
    await assentar(16);
    assert.equal(pedidos.length, 1);
    assert.match(pedidos[0], /q=plano/);
    assert.match(dlg.textContent, /plano-ux\.md/);
    assert.match(dlg.textContent, /Guia UX/);

    // Ação de equipe filtra na Caixa
    campo.value = '@front-ui';
    campo.dispatch('input');
    campo.dispatch('keydown', { key: 'Enter' });
    assert.deepEqual(eventos.filtrarAgente, ['front-ui']);
  });

  test('debounce 180ms aborta e descarta resposta remota atrasada (corrida)', async () => {
    const pendentes = [];
    const sinais = [];
    globalThis.fetch = (url, init) => new Promise((resolve) => {
      sinais.push(init && init.signal);
      pendentes.push({ url: String(url), resolve });
    });

    const { dep } = criarDep();
    const dlg = Busca.abrirDialogoBusca(dep);
    const campo = dlg.querySelector('input[type="search"]');

    campo.value = 'primeira';
    campo.dispatch('input');
    await esperar(210);
    assert.equal(pendentes.length, 1);

    // Segunda busca aborta a primeira
    campo.value = 'segunda';
    campo.dispatch('input');
    await esperar(210);
    assert.equal(pendentes.length, 2);
    assert.equal(sinais[0].aborted, true, 'requisição anterior foi abortada');

    // Resposta mais nova chega primeiro
    pendentes[1].resolve(jsonResp({ ok: true, resultados: [{ tipo: 'wiki', id: 'w2', titulo: 'Resultado Novo' }] }));
    await assentar(16);
    assert.match(dlg.textContent, /Resultado Novo/);

    // Resposta velha chega depois e precisa ser descartada
    pendentes[0].resolve(jsonResp({ ok: true, resultados: [{ tipo: 'wiki', id: 'w1', titulo: 'Resultado Velho' }] }));
    await assentar(16);
    assert.match(dlg.textContent, /Resultado Novo/);
    assert.doesNotMatch(dlg.textContent, /Resultado Velho/);
  });

  test('chips clicáveis, ações secundárias inline e recentes em memória (limpos em estado-limpo)', () => {
    const { dep, eventos } = criarDep();
    const dlg1 = Busca.abrirDialogoBusca(dep);
    const campo1 = dlg1.querySelector('input[type="search"]');

    // Clicar em chip Servidores
    const chipSrv = dlg1.querySelector('[data-chip="servidores"]');
    chipSrv.dispatch('click');
    assert.equal(chipSrv.getAttribute('aria-pressed'), 'true');
    assert.match(dlg1.textContent, /vps-prod/);
    const linhaProd = [...dlg1.querySelectorAll('.busca-linha')].find((li) => /vps-prod/.test(li.textContent));
    assert.ok(linhaProd);
    const acoesSec = [...linhaProd.querySelectorAll('.busca-acao-sec')].map((b) => b.textContent);
    assert.ok(acoesSec.includes('Terminal'));
    assert.ok(acoesSec.includes('Arquivos'));
    assert.ok(acoesSec.includes('Copiar host'));

    // Abrir uma conversa grava em Recentes
    dlg1.querySelector('[data-chip="tudo"]').dispatch('click');
    campo1.value = 'Evolucao';
    campo1.dispatch('input');
    campo1.dispatch('keydown', { key: 'Enter' });
    assert.deepEqual(eventos.sessao, ['ses-abc-1']);

    // Reabrir paleta vazia mostra seção Recentes
    const dlg2 = Busca.abrirDialogoBusca(dep);
    const secRec = dlg2.querySelector('[data-tipo="recente"]');
    assert.ok(secRec, 'seção Recentes visível com campo vazio');
    assert.match(secRec.textContent, /Evolução de Busca Rápida/);
    dlg2.close();

    // PS-C2: estado-limpo zera recentes em memória
    E.emitir('estado-limpo');
    const dlg3 = Busca.abrirDialogoBusca(dep);
    assert.equal(dlg3.querySelector('[data-tipo="recente"]'), null, 'Recentes zerados após estado-limpo');
  });

  test('ARIA combobox/listbox: ArrowDown, ArrowUp, End e Home atualizam aria-activedescendant e aria-selected', () => {
    const { dep } = criarDep();
    const dlg = Busca.abrirDialogoBusca(dep);
    const campo = dlg.querySelector('input[type="search"]');
    const res = dlg.querySelector('[id="n3b-busca-res"]');

    assert.equal(campo.getAttribute('role'), 'combobox');
    assert.equal(campo.getAttribute('aria-expanded'), 'true');
    assert.equal(campo.getAttribute('aria-controls'), 'n3b-busca-res');
    assert.equal(res.getAttribute('role'), 'listbox');

    const ops = [...dlg.querySelectorAll('.n3b-busca-item')];
    assert.ok(ops.length >= 4);
    assert.equal(campo.getAttribute('aria-activedescendant'), ops[0].id);
    assert.equal(ops[0].getAttribute('aria-selected'), 'true');

    campo.dispatch('keydown', { key: 'ArrowDown' });
    assert.equal(campo.getAttribute('aria-activedescendant'), ops[1].id);
    assert.equal(ops[1].getAttribute('aria-selected'), 'true');
    assert.equal(ops[0].getAttribute('aria-selected'), 'false');

    campo.dispatch('keydown', { key: 'ArrowUp' });
    assert.equal(campo.getAttribute('aria-activedescendant'), ops[0].id);

    campo.dispatch('keydown', { key: 'End' });
    assert.equal(campo.getAttribute('aria-activedescendant'), ops.at(-1).id);
    assert.equal(ops.at(-1).getAttribute('aria-selected'), 'true');

    campo.dispatch('keydown', { key: 'Home' });
    assert.equal(campo.getAttribute('aria-activedescendant'), ops[0].id);
  });

  test('CSS impõe 0ms na abertura, regras mobile >=44px/16px e gzip bem abaixo de 12 KiB', () => {
    const css = readFileSync(cssBuscaPath, 'utf8');
    assert.match(css, /dialog\.busca\[open\][\s\S]*?animation:\s*none/);
    assert.match(css, /dialog\.n3b-dlg-busca\[open\][\s\S]*?animation:\s*none/);
    assert.match(css, /font-size:\s*16px/);
    assert.match(css, /min-height:\s*44px/);
    assert.doesNotMatch(css, /transition:\s*all/);

    const gzBusca = gzipSync(readFileSync(new URL('lazy/busca.js', baseJs))).length;
    const gzN3b = gzipSync(readFileSync(new URL('lazy/n3b-busca.js', baseJs))).length;
    assert.ok(gzBusca <= 12 * 1024, `busca.js acima de 12 KiB gz: ${gzBusca}`);
    assert.ok(gzN3b <= 12 * 1024, `n3b-busca.js acima de 12 KiB gz: ${gzN3b}`);
  });

  test('botão limpar, Alt+Enter ao lado, copiar inline, Ctrl+Shift+K e isolamento so_apps', async () => {
    const pedidos = [];
    globalThis.fetch = async (url) => {
      pedidos.push(String(url));
      return jsonResp({ ok: true, resultados: [] });
    };
    const { dep, eventos } = criarDep();

    // Alt+Enter abre conversa ao lado
    const dlgAlt = Busca.abrirDialogoBusca({ ...dep, tudo: true });
    assert.equal(dlgAlt.getAttribute('aria-label'), 'Buscar em tudo');
    const campoAlt = dlgAlt.querySelector('input[type="search"]');
    campoAlt.value = '#108939';
    campoAlt.dispatch('input');
    const btLimpar = dlgAlt.querySelector('.busca-limpar');
    assert.equal(btLimpar.hidden, false);
    campoAlt.dispatch('keydown', { key: 'Enter', altKey: true });
    assert.equal(eventos.abas.length, 1);
    assert.equal(eventos.abas[0].sessao, 'ses-abc-1');
    assert.equal(eventos.abas[0].aoLado, true);

    // Botão limpar reseta valor e chip
    const dlg = Busca.abrirDialogoBusca(dep);
    const campo = dlg.querySelector('input[type="search"]');
    campo.value = '!vps-prod';
    campo.dispatch('input');
    const btCopy = [...dlg.querySelectorAll('.busca-acao-sec')].find((b) => b.textContent === 'Copiar host');
    assert.ok(btCopy);
    btCopy.dispatch('click');
    await assentar(4);
    assert.equal(btCopy.textContent, 'Copiado ✓');
    dlg.querySelector('.busca-limpar').dispatch('click');
    assert.equal(campo.value, '');
    assert.equal(dlg.querySelector('[data-chip="tudo"]').getAttribute('aria-pressed'), 'true');
    assert.equal(dlg.querySelector('.busca-limpar').hidden, true);
    dlg.close();

    // so_apps: não exibe Servidores/Equipe/Drive & Wiki e não chama /api/v1/busca
    E.estado.eu = { pessoa: 'convidado', nome: 'App User', papel: 'membro', tipo_ator: 'pessoa', escopo_acesso: 'so_apps' };
    const dlgApp = Busca.abrirDialogoBusca(dep);
    assert.equal(dlgApp.querySelector('[data-chip="servidores"]'), null);
    assert.equal(dlgApp.querySelector('[data-chip="equipe"]'), null);
    assert.equal(dlgApp.querySelector('[data-chip="conteudo"]'), null);
    const campoApp = dlgApp.querySelector('input[type="search"]');
    campoApp.value = 'orcamento';
    campoApp.dispatch('input');
    await esperar(220);
    assert.equal(pedidos.length, 0);
  });
});
