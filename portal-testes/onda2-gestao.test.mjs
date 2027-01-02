// Suíte Onda 2A — Telas de Gestão & Conhecimento
// Cobre: Ideias, Subir + Filtros Revisão, Equipe & Consumo, Agenda, Drive/Wiki/Nuvem/Leitor MD.
// Rodar: node --test --test-force-exit portal-testes/onda2-gestao.test.mjs

import { test, describe, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { instalarDomFalso } from './dom-falso.mjs';

const RAIZ = new URL('../crates/servico/web/ativos/', import.meta.url);
const js = (rel) => new URL(`js/${rel}`, RAIZ);
const lerCss = (rel) => readFileSync(new URL(`css/${rel}`, RAIZ), 'utf8');
const lerJs = (rel) => readFileSync(new URL(`js/${rel}`, RAIZ), 'utf8');
const assentar = async (n = 10) => { for (let i = 0; i < n; i++) await new Promise((r) => setTimeout(r, 0)); };
const esperarMs = (ms) => new Promise((r) => setTimeout(r, ms));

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
    if (typeof r === 'function') r = r(u, corpo, opc.headers || {});
    if (r === undefined) {
      return new Response(JSON.stringify({ erro: { codigo: 'rota.inexistente', mensagem: 'Rota não encontrada.' } }), { status: 404, headers: { 'content-type': 'application/json' } });
    }
    if (r && r.__status) {
      return new Response(JSON.stringify({ erro: r.erro || { codigo: 'erro', mensagem: 'Erro.' } }), { status: r.__status, headers: { 'content-type': 'application/json' } });
    }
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
  E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel, tipo_ator: 'pessoa', escopo_acesso: 'completo', capacidades: {} };
  E.estado.areaAtiva = 'trabalho';
  E.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', papel: areaPapel, somente_leitura: areaPapel === 'somente_leitura', arquivada: false }];
  for (const d of document.querySelectorAll('dialog')) d.remove();
  for (const x of document.querySelectorAll('#avisos')) x.remove();
  const av = document.createElement('div');
  av.id = 'avisos';
  document.body.append(av);
}

describe('Onda 2A · Ideias', () => {
  beforeEach(() => logar());

  test('CSS expõe .id-rapida no mobile, hierarquia --t-apoio em .id-desc e animações com reduced-motion', () => {
    const css = lerCss('lazy/ideias.css');
    assert.match(css, /\.id-rapida\s*\{[^}]*opacity:\s*0\.65/);
    assert.match(css, /@media\s*\(max-width:\s*720px\)[\s\S]*?\.id-rapida\s*\{[^}]*opacity:\s*1/);
    assert.doesNotMatch(css, /\.id-rapida\s*\{[^}]*display:\s*none/);
    assert.match(css, /\.id-desc\s*\{[^}]*var\(--t-apoio\)/);
    assert.match(css, /id-drawer-entrar-(desk|mob)/);
    assert.match(css, /prefers-reduced-motion:\s*reduce/);
  });

  test('Para você sem banner redundante quando há itens, chips de categoria e modal de agenda com Ajustes avançados', async () => {
    const itens = [
      { id: 'i-1', slug: 's1', titulo: 'Ideia Marketing', descricao: 'Desc 1', categoria: 'conteudo', tipo: 'prompt', esfera: 'pessoal', origem: 'brainstorming', estado_efetivo: 'ativa', criado_em: Date.now() },
      { id: 'i-2', slug: 's2', titulo: 'Ideia Código', descricao: 'Desc 2', categoria: 'codigo', tipo: 'prompt', esfera: 'pessoal', origem: 'brainstorming', estado_efetivo: 'ativa', criado_em: Date.now() },
    ];
    globalThis.fetch = fetchFalso({
      'GET /api/v1/ideias': { itens, brainstorming_em: Date.now() },
      'GET /api/orq/equipe': { funcionarios: [], startups: [], benchmarks: [] },
      'POST /api/v1/ideias/i-1/dispensar': { item: { ...itens[0], estado_efetivo: 'dispensada' } },
      'POST /api/v1/ideias/i-2/dispensar': { item: { ...itens[1], estado_efetivo: 'dispensada' } },
    });
    const { VistaIdeias } = await import(js('lazy/ideias.js'));
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new VistaIdeias(raiz);
    v.definirSubvista('para-voce');
    await assentar();

    assert.equal(raiz.querySelector('.id-banner.compacto'), null, 'banner compacto redundante suprimido quando há itens');
    assert.ok(raiz.querySelector('button[data-acao="brainstorming-atualizar"]'), 'ação de atualizar sugestões segue acessível');
    const chips = raiz.querySelectorAll('.id-cat-chip');
    assert.ok(chips.length >= 3, 'chips de categoria aparecem com >= 2 categorias');

    // Filtrar por categoria reduz os cartões visíveis
    const chipCod = chips.find((c) => /código|codigo/i.test(c.textContent));
    assert.ok(chipCod);
    chipCod.dispatch('click');
    await assentar();
    assert.match(raiz.textContent, /Ideia Código/);
    assert.doesNotMatch(raiz.textContent, /Ideia Marketing/);

    // Dispensar otimista mostra botão Desfazer no aviso
    const btDisp = raiz.querySelector('button[data-acao="dispensar-rapida"]');
    assert.ok(btDisp, 'botão rápido de dispensar presente em Para você');
    btDisp.dispatch('click');
    await assentar();
    assert.match(document.getElementById('avisos').textContent, /Desfazer/);
    raiz.remove();
  });

  test('Modal de instalação na agenda recolhe Ajustes avançados por padrão', async () => {
    const src = lerJs('lazy/ideias.js');
    assert.match(src, /details\.id-avancado[\s\S]*?Ajustes avançados/);
  });
});

describe('Onda 2A · Subir e Filtros de Revisão', () => {
  beforeEach(() => logar());

  test('Subir suprime cabeçalho redundante com 1 item, destaca muda + branch@sha10, colapsa Fiscal saudável e pagina No ar', async () => {
    const now = Math.floor(Date.now() / 1000);
    const noArItens = Array.from({ length: 25 }, (_, i) => ({
      id: 100 + i,
      produto: `prod-${i}`,
      repo: `repo-${i}`,
      branch: 'main',
      sha: `abcdef1234567890${String(i).padStart(2, '0')}`,
      muda: `Mudança ${i}`,
      estado: i === 2 ? 'retirada' : 'no_ar',
      fim_em: now - i * 60,
      latencia: i === 1 ? { '10m': 'reprovada' } : { '10m': 'ok', '75m': 'ok', '24h': 'ok' },
    }));
    E.estado.orqEstado = {
      entregas: [
        { id: 1, produto: 'site', repo: 'site', branch: 'feat/x', sha: '1234567890abcdef', muda: 'Nova landing', estado: 'pronta', revisao_estado: 'aprovado', sobe: 'release', conversa_id: 77 },
        { id: 2, produto: 'api', repo: 'api', branch: 'main', sha: 'aaaa111122223333', muda: 'Ajuste rota', estado: 'subindo', lote: 5 },
        ...noArItens,
      ],
    };
    globalThis.fetch = fetchFalso({
      'GET /api/orq/equipe': { startups: [] },
      'GET /api/orq/subidas/fiscal': { estado: 'ok', verificacoes: [{ nome: 'health', situacao: 'ok' }] },
      'GET /api/v1/subir/politica': { modo_automatico: 'desligada', revisao_cruzada: 'so_migracao', etag: 'e1' },
    });
    const { VistaSubir } = await import(js('lazy/orq-subir.js'));
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new VistaSubir(raiz);
    v.definirSubvista('esperando');
    await assentar(16);

    assert.equal(raiz.querySelector('.n3b-proj-cab'), null, 'cabeçalho triplo suprimido quando projeto tem 1 entrega');
    const cardEsp = raiz.querySelector('article[data-entrega="1"]');
    assert.ok(cardEsp);
    const titEl = cardEsp.querySelector('strong') || cardEsp.querySelector('button.n3b-tarefa-tit');
    assert.ok(titEl);
    assert.match(titEl.textContent, /Nova landing/, 'muda destacado como título');
    assert.equal(cardEsp.querySelector('.n3b-ref-chip').textContent, 'feat/x@1234567890');

    // Subindo: Fiscal ok vem recolhido + stepper horizontal
    v.definirSubvista('subindo');
    await assentar(16);
    const fiscal = raiz.querySelector('details.n3b-fiscal-det');
    assert.ok(fiscal, 'blocoFiscal em <details>');
    assert.ok(!fiscal.open && !fiscal.hasAttribute('open'), 'Fiscal saudável inicia recolhido');
    assert.ok(raiz.querySelector('ol.n3b-etapas.n3b-etapas-horiz'), 'stepper horizontal em Subindo');

    // No ar: pagina 20/pág + Carregar mais + filtro rápido
    v.definirSubvista('no-ar');
    await assentar(16);
    assert.equal(raiz.querySelectorAll('details.n3b-noar-item').length, 20);
    const btMais = raiz.querySelector('button[data-acao="noar-carregar-mais"]');
    assert.ok(btMais && /5/.test(btMais.textContent));
    btMais.dispatch('click');
    await assentar();
    assert.equal(raiz.querySelectorAll('details.n3b-noar-item').length, 25);

    const filtroRet = raiz.querySelector('button[data-filtro-noar="retirada"]');
    assert.ok(filtroRet);
    filtroRet.dispatch('click');
    await assentar();
    assert.equal(raiz.querySelectorAll('details.n3b-noar-item').length, 1);
    raiz.remove();
  });

  test('blocoFiscal abre automaticamente quando há alerta e n4t-filtros-revisao limita selos e recolhe testador', async () => {
    globalThis.fetch = fetchFalso({
      'GET /api/orq/estado': { entregas: { esperando: [], subindo: [], no_ar: [] } },
      'GET /api/orq/equipe': { startups: [] },
      'GET /api/orq/subidas/fiscal': { estado: 'alerta', decorrido_s: 300, mediana_s: 120, verificacoes: [{ nome: 'smoke', situacao: 'falhou' }] },
      'GET /api/v1/config/filtros-revisao': {
        regras: [{
          id: 'r1', nome: 'Liberar testes', ativa: true, fluxo: 'sempre_liberar', portao: 2,
          modo: 'exato', ferramenta: 'Bash', padrao: 'npm test',
        }],
      },
      'GET /api/v1/config/filtros-revisao/presets': { presets: [{ id: 'p1', nome: 'Testes', descricao: 'npm test' }] },
    });
    const { VistaSubir } = await import(js('lazy/orq-subir.js'));
    const rSub = document.createElement('section');
    document.body.append(rSub);
    const vs = new VistaSubir(rSub);
    vs.definirSubvista('subindo');
    await assentar(16);
    const fis = rSub.querySelector('details.n3b-fiscal-det');
    assert.ok(fis && (fis.open || fis.hasAttribute('open')), 'Fiscal com alerta abre automaticamente');
    rSub.remove();

    const { limpar } = await import(js('dom.js'));
    const { PainelFiltrosRevisao } = await import(js('lazy/n4t-filtros-revisao.js'));
    const rFil = document.createElement('section');
    document.body.append(rFil);
    const pf = new PainelFiltrosRevisao({ aoMudar: () => limpar(rFil, pf.render()) });
    limpar(rFil, pf.render());
    await assentar(16);
    const linhas = rFil.querySelectorAll('.n4t-filtro-item');
    assert.ok(linhas.length >= 1, 'regra renderizada no painel de filtros');
    for (const ln of linhas) {
      assert.ok(ln.querySelectorAll('.selo').length <= 2, 'máximo 2 selos por regra');
    }
    const testadorDet = rFil.querySelector('details[data-detalhe-chave="testador-filtro"]');
    assert.ok(testadorDet && !testadorDet.open && !testadorDet.hasAttribute('open'), 'testador recolhido por padrão');
    rFil.remove();
  });
});

describe('Onda 2A · Equipe & Consumo', () => {
  beforeEach(() => logar());

  test('P0 refazerGrade recalcula resumo, Lista|Grade alterna e Modelos expande só a especialidade clicada', async () => {
    const eqDados = {
      funcionarios: [
        { id: 1, slug: 'dev-a', nome: 'Dev A', cargo: 'Backend', especialidade: 'backend', setor: 'eng', ativo: true },
        { id: 2, slug: 'dev-b', nome: 'Dev B', cargo: 'Frontend', especialidade: 'frontend', setor: 'design', ativo: true },
      ],
      setores: [],
      startups: [],
      benchmarks: [
        { especialidade: 'backend', rotulo: 'Backend', ranking: [{ harness: 'claude', modelo: 'fable', nome: 'Fable', score: 70 }] },
        { especialidade: 'frontend', rotulo: 'Frontend', ranking: [{ harness: 'antigravity', modelo: 'neon', nome: 'Neon', score: 65 }] },
      ],
      memorias: [],
      disputas: [],
      trocas: [],
      config: { perfil_benchmark: 'desempenho' },
    };
    globalThis.fetch = fetchFalso({ 'GET /api/orq/equipe': eqDados });
    const { VistaEquipe } = await import(js('lazy/orq-equipe.js'));
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new VistaEquipe(raiz);
    v.definirSubvista('funcionarios');
    await assentar(16);

    const inpBusca = raiz.querySelector('input[type="search"]');
    assert.ok(inpBusca);
    inpBusca.value = 'Frontend';
    inpBusca.dispatch('input');
    await assentar();
    assert.match(raiz.querySelector('.n3b-resumo').textContent, /1\s*de\s*2/i, 'refazerGrade atualiza contador/resumo');

    const btLista = raiz.querySelector('button[data-modo-func="lista"]');
    assert.ok(btLista);
    btLista.dispatch('click');
    await assentar();
    assert.ok(raiz.querySelector('.func-grade.func-lista'), 'toggle Lista aplica classe .func-lista');

    v.definirSubvista('modelos');
    await assentar(16);
    assert.equal(raiz.querySelectorAll('ol.mod-ranking').length, 0, 'com 2 especialidades nenhum ranking expande até clicar');
    const campBack = raiz.querySelector('button[data-campeao-esp="backend"]');
    assert.ok(campBack);
    campBack.dispatch('click');
    await assentar();
    assert.equal(raiz.querySelector('button[data-campeao-esp="backend"]').getAttribute('aria-expanded'), 'true');
    assert.equal(raiz.querySelectorAll('article[data-especialidade]').length, 2, 'ambos cards existem com Fixar outro acessível');
    raiz.remove();
  });

  test('Ficha possui 3 abas internas e diff legível no conflito 409', async () => {
    const src = lerJs('lazy/n3b-equipe-ficha.js');
    assert.match(src, /renderDiffConflito/);
    assert.doesNotMatch(src, /JSON\.stringify\(servidor\)/);

    const { abrirFicha } = await import(js('lazy/n3b-equipe-ficha.js'));
    globalThis.fetch = fetchFalso({
      'GET /api/orq/equipe': { funcionarios: [], setores: [], startups: [], benchmarks: [] },
    });
    const dlg = await abrirFicha(
      { equipe: { funcionarios: [], setores: [], projetos: [], startups: [], benchmarks: [], bruto: {} }, carregarEquipe: async () => {} },
      { id: 7, slug: 'arq', nome: 'Arquiteto', cargo: 'Sistemas', especialidade: 'arquitetura', ativo: true, versao: 1, bruto: {} },
    );
    await assentar();
    const abas = dlg.querySelectorAll('button[role="tab"]');
    const paineis = dlg.querySelectorAll('div[role="tabpanel"]');
    assert.equal(abas.length, 3, '3 abas internas na ficha');
    assert.equal(paineis.length, 3, '3 tabpanels no DOM');
    assert.ok(!paineis[0].hidden && paineis[1].hidden && paineis[2].hidden);
    abas[1].dispatch('click');
    assert.ok(paineis[0].hidden && !paineis[1].hidden && paineis[2].hidden);
    dlg.close();
  });

  test('P0 dialogoMemoria envia Idempotency-Key em POST /api/orq/memorias', async () => {
    const src = lerJs('lazy/n3b-equipe-mais.js');
    assert.match(src, /mandar\('POST',\s*'\/api\/orq\/memorias'[\s\S]*?chaveIdem|mandar\('POST',\s*'\/api\/orq\/memorias'[\s\S]*?,\s*k\)/);
  });

  test('Consumo remove anel duplicado, recolhe Por dia, unifica Conversas, vira cards no mobile e tem focus trap na gaveta', async () => {
    const css = lerCss('lazy/n3b-consumo.css');
    assert.match(css, /n3b-cons-tab-cards/);
    assert.match(css, /attr\(data-label\)/);
    assert.match(css, /prefers-reduced-motion:\s*reduce/);

    globalThis.fetch = fetchFalso({
      'GET /api/v1/agentes/limites': {
        contas: [{ provedor: 'claude', conta_id: 'c1', apelido: 'P1', grupos: [{ grupo_cota: 'padrao', uso_5h_pct: 40, uso_semanal_pct: 60, livre: true }] }],
        resumo_por_grupo: [{ provedor: 'claude', grupo_cota: 'padrao', contas_total: 1, contas_livres: 1, menor_uso_pct: 40 }],
        esperas_ativas_qtd: 0,
      },
      'GET /api/v1/config/agentes/consumo': {
        total: { turnos: 10, sessoes: 3, tokens_entrada: 1000, tokens_saida: 500, tokens_cache_gravada: 100, tokens_cache_lida: 400, custo_estimado_micros: 1_000_000 },
        linhas: [{ chave: 'claude', turnos: 10, sessoes: 3, tokens_entrada: 1000, tokens_saida: 500, custo_estimado_micros: 1_000_000, participacao_pct: 100 }],
        por_dia: [{ dia: '2026-12-23', turnos: 10, sessoes: 3, tokens_entrada: 1000, tokens_saida: 500, custo_estimado_micros: 1_000_000 }],
      },
      'GET /api/orq/gasto': {
        total: { tokens_total: 1500, custo_usd: 1.0, origem_custo: 'estimado' },
        por_modelo: [{ agente: 'claude', modelo: 'fable', tokens_total: 1500, custo_usd: 1.0 }],
        por_pedido: [{ sessao: 's-1', titulo: 'Conv Teste', agente: 'claude', modelo: 'fable', gasto: { tokens_total: 1500, custo_usd: 1.0 } }],
        por_tarefa: [],
      },
      'GET /api/orq/gasto/sessao': { sessao: 's-1', titulo: 'Conv Teste', gasto: { tokens_total: 1500, custo_usd: 1.0 }, passos: [] },
    });

    const { VistaConsumo } = await import(js('lazy/n3b-consumo.js'));
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const vc = new VistaConsumo(raiz);
    vc.render();
    await assentar();
    assert.equal(raiz.querySelectorAll('svg.n3b-cons-anel').length, 2, 'sem anel duplicado em resumo_por_grupo');

    vc.definirSubvista('tokens');
    await assentar();
    assert.equal(raiz.querySelectorAll('.n3b-cons-kpi').length, 4, '4 KPIs principais em Tokens');
    const detDia = raiz.querySelectorAll('details.n3b-cons-det').find((d) => /Por dia/i.test(d.textContent));
    assert.ok(detDia && !detDia.open && !detDia.hasAttribute('open'), 'Por dia recolhido por padrão');

    vc.definirSubvista('conversas');
    await assentar();
    const topConv = raiz.querySelector('[data-grafico="top-conversas"]');
    assert.ok(topConv && topConv.querySelectorAll('table').length === 1, 'Top 8 e tabela unificados em 1 tabela');
    const tds = topConv.querySelectorAll('td');
    assert.ok(tds.some((td) => td.hasAttribute('data-label')), 'células possuem data-label para cards no mobile');

    // Focus trap real na gaveta .n3b-cons-gaveta
    const ouvintesKey = [];
    const addOrig = globalThis.addEventListener;
    const remOrig = globalThis.removeEventListener;
    globalThis.addEventListener = (ev, fn) => { if (ev === 'keydown') ouvintesKey.push(fn); };
    globalThis.removeEventListener = (ev, fn) => {
      if (ev === 'keydown') {
        const i = ouvintesKey.indexOf(fn);
        if (i >= 0) ouvintesKey.splice(i, 1);
      }
    };
    const dispararKey = (key, shiftKey = false) => {
      const ev = { type: 'keydown', key, shiftKey, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
      for (const fn of [...ouvintesKey]) fn(ev);
      return ev;
    };
    try {
      const btConv = topConv.querySelector('button[data-rank-sessao="s-1"]');
      btConv.focus();
      btConv.dispatch('click');
      await assentar(16);
      const gaveta = document.querySelector('.n3b-cons-gaveta');
      assert.ok(gaveta, 'gaveta aberta');
      assert.equal(gaveta.getAttribute('aria-modal'), 'true');
      const focaveis = gaveta.querySelectorAll('button').filter((b) => !b.disabled && !b.hidden);
      assert.ok(focaveis.length >= 1);
      focaveis[focaveis.length - 1].focus();
      const evTab = dispararKey('Tab', false);
      assert.equal(evTab.defaultPrevented, true, 'Tab no último elemento é interceptado');
      assert.equal(document.activeElement, focaveis[0], 'Tab no último elemento volta ao primeiro');
      const evShift = dispararKey('Tab', true);
      assert.equal(evShift.defaultPrevented, true, 'Shift+Tab no primeiro elemento é interceptado');
      assert.equal(document.activeElement, focaveis[focaveis.length - 1], 'Shift+Tab no primeiro volta ao último');
      vc.fecharGavetaConversa();
      assert.equal(document.activeElement, btConv, 'fechar gaveta devolve o foco ao gatilho');
    } finally {
      globalThis.addEventListener = addOrig;
      globalThis.removeEventListener = remOrig;
    }
    raiz.remove();
  });
});

describe('Onda 2A · Agenda & Webhooks', () => {
  beforeEach(() => logar());

  test('C6 filtra por sub-vista, barra de lote não chama v.render(), pedirOpcao usa <select>, 1 badge de prioridade e Webhooks em 5 sub-abas', async () => {
    const css = lerCss('lazy/n3b-agenda.css');
    assert.match(css, /cp-pulso-vivo/);
    assert.match(css, /prefers-reduced-motion:\s*reduce/);
    assert.match(css, /\.n3b-lote-flutuante/);

    const N = await import(js('lazy/n3b-agenda.js'));
    // pedirOpcao cria <select>
    const pOpt = N.pedirOpcao('Mover', 'Coluna', [['prontas', 'Prontas'], ['feitas', 'Feitas']], 'prontas');
    const dlgOpt = document.querySelector('dialog');
    assert.ok(dlgOpt && dlgOpt.querySelector('select'), 'pedirOpcao usa <select>');
    dlgOpt.close();
    await pOpt;

    // secaoNucleoC6 filtra por sub-vista e checkbox não dispara v.render()
    let renders = 0;
    const vMock = {
      render() { renders += 1; },
      stChave: { c6Scripts: 'ok', c6Rotinas: 'ok' },
      dados: {
        c6Scripts: { scripts: [{ id: 'sc-1', nome: 'Script Um', dono_motor: 'antigo', estado: 'ativo', etag: 'e1' }] },
        c6Rotinas: { rotinas: [{ id: 'rt-1', nome: 'Rotina Um', dono_motor: 'antigo', estado: 'ativo', etag: 'e2' }] },
      },
      erroChave: {},
      carregarSubvista() {},
      subvista: 'scripts',
    };
    const secScripts = N.secaoNucleoC6(vMock, { tipoFiltro: 'script' });
    assert.ok(secScripts.textContent.includes('Script Um'));
    assert.ok(!secScripts.textContent.includes('Rotina Um'), 'scripts não duplica rotinas C6');
    const lote = secScripts.querySelector('.n3b-lote-flutuante');
    assert.ok(lote && lote.hidden === true, 'barra de lote oculta com 0 selecionados');
    const chk = secScripts.querySelector('input[type="checkbox"]');
    assert.ok(chk, 'checkbox C6 presente');
    renders = 0;
    chk.checked = true;
    chk.dispatch('change');
    assert.equal(renders, 0, 'marcar checkbox C6 NÃO chama v.render()');
    assert.equal(lote.hidden, false, 'barra de lote aparece ao selecionar item');

    // Webhooks: 5 sub-abas e 1 badge de prioridade em Tarefas
    globalThis.fetch = fetchFalso({
      'GET /api/orq/tarefas': { tarefas: [{ id: 't1', titulo: 'T1', status: 'prontas', prioridade: 1, owner: 'dev' }], concluidas: [] },
      'GET /api/orq/tarefas/pedidos': { pedidos: [] },
      'GET /api/orq/webhooks/fontes': { fontes: [{ slug: 'gh', nome: 'GitHub', ativa: true }] },
      'GET /api/orq/gatilhos/regras': { regras: [] },
      'GET /api/orq/eventos/chaves': { chaves: [] },
      'GET /api/orq/webhooks/entregas': { entregas: [] },
      'GET /api/orq/eventos': { eventos: [] },
    });
    const { VistaAgenda } = await import(js('lazy/orq-agenda.js'));
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const va = new VistaAgenda(raiz);
    va.definirSubvista('tarefas');
    await assentar(16);
    const cardT1 = raiz.querySelector('article[data-tarefa-id="t1"]');
    assert.ok(cardT1, 'cartão t1 renderizado');
    assert.equal(cardT1.querySelectorAll('.n3b-prio').length, 1, 'exatamente 1 badge de prioridade por cartão de tarefa');
    assert.doesNotMatch(cardT1.textContent, /prioridade\s*1/i, 'sem duplicar texto "prioridade 1"');

    va.definirSubvista('gatilhos');
    await assentar(16);
    const abasG = raiz.querySelector('.n3b-gatilho-abas').querySelectorAll('button');
    assert.equal(abasG.length, 5, '5 sub-abas em Webhooks & Eventos');
    const btSim = abasG.find((b) => /Simulador/i.test(b.textContent));
    btSim.dispatch('click');
    await assentar();
    const ta = raiz.querySelector('textarea');
    assert.ok(ta, 'Simulador usa textarea');
    ta.value = '{ invalido';
    ta.dispatch('input');
    assert.ok(raiz.querySelector('.n3b-json-status.erro'), 'validação JSON ao vivo marca erro');
    raiz.remove();
  });
});

describe('Onda 2A · Drive, Wiki, Nuvem & Leitor MD', () => {
  beforeEach(() => logar());

  test('Drive sem código morto apenasMidia, debounce 200ms com foco preservado, drag-and-drop e Nova pasta em <details>', async () => {
    const srcCon = lerJs('lazy/orq-conhecimento.js');
    assert.doesNotMatch(srcCon, /apenasMidia/, 'código morto apenasMidia removido');

    let buscas = [];
    globalThis.fetch = fetchFalso({
      'GET /api/orq/drive': (u) => {
        buscas.push(u.searchParams.get('busca') || '');
        return { pastas: [], arquivos: [{ id: 1, nome: 'doc.md', caminho: 'doc.md', versao: 1, tamanho: 50 }], lixeira: 0, uso: { bytes: 50, limite: 1000, arquivos: 1 } };
      },
      'GET /api/orq/wiki/projetos': { projetos: [] },
      'GET /api/orq/wiki/paginas': { paginas: [] },
    });
    const { VistaConhecimento } = await import(js('lazy/orq-conhecimento.js'));
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const vk = new VistaConhecimento(raiz);
    vk.definirSubvista('drive');
    await assentar();

    const novaPastaDet = raiz.querySelector('details.n3b-nova-pasta-det');
    assert.ok(novaPastaDet && !novaPastaDet.open && !novaPastaDet.hasAttribute('open'), 'Nova pasta recolhida por padrão');

    const inp = raiz.querySelector('input[type="search"]');
    inp.focus();
    inp.value = 'rel';
    inp.dispatch('input');
    await esperarMs(240);
    await assentar();
    assert.ok(buscas.includes('rel'), 'busca do Drive dispara por debounce 200ms');
    assert.equal(document.activeElement, inp, 'foco preservado na busca do Drive');

    const zona = raiz.querySelector('.n3b-drive-drop');
    assert.ok(zona, 'zona drag-and-drop presente no Drive');
    zona.dispatch('dragenter', { dataTransfer: { types: ['Files'] } });
    assert.ok(zona.classList.contains('arrastando'), 'classe .arrastando ativada no dragenter');
    zona.dispatch('dragleave');
    assert.ok(!zona.classList.contains('arrastando'), 'classe .arrastando removida no dragleave');

    const btLimpar = raiz.querySelector('button[data-acao="drive-limpar-busca"]');
    assert.ok(btLimpar && !btLimpar.hidden);
    btLimpar.dispatch('click');
    await assentar();
    assert.equal(inp.value, '');
    raiz.remove();
  });

  test('Mídia preserva foco na busca via dom-patch sem recriar input', async () => {
    const A = await import(js('lazy/n3b-arquivos.js'));
    const vc = { pastaDrive: 'fotos', n3bMidia: { tipo: 'tudo', busca: '' } };
    const itens = [
      { id: 1, nome: 'a.png', tipo: 'image/png', tamanho: 10 },
      { id: 2, nome: 'b.png', tipo: 'image/png', tamanho: 20 },
    ];
    const no = A.gradeMidia(vc, itens);
    document.body.append(no);
    const inp = no.querySelector('input[type="search"]');
    inp.focus();
    inp.value = 'a.png';
    inp.dispatch('input');
    await esperarMs(240);
    assert.equal(document.activeElement, inp, 'foco continua no mesmo input da busca de Mídia');
    assert.equal(no.querySelectorAll('button.mid-cartao').length, 1);
    no.remove();
  });

  test('P0 Wiki abrirPagina resolve [[wikilink]] no índice completo sob filtro e corpoDaPagina usa markdown-doc.js', async () => {
    const A = await import(js('lazy/n3b-arquivos.js'));
    const corpo = A.corpoDaPagina('## Seção\n\n| A | B |\n| --- | --- |\n| 1 | **2** |\n\n`[[literal]]` e [[Alvo\u202EOculto]]', (a) => /Alvo/.test(a), () => {});
    assert.ok(corpo.querySelector('h3'), '## promovido para h3');
    assert.ok(corpo.querySelector('table'), 'tabela Markdown renderizada via markdown-doc.js');
    assert.ok(corpo.querySelector('strong'), 'negrito Markdown renderizado');
    assert.equal(corpo.querySelectorAll('button.n3b-wiki-link').length, 1, '[[literal]] dentro de code não vira botão');
    assert.ok(corpo.querySelector('button.n3b-wiki-link').querySelector('.u-oculto'), 'M-73 preservado no wikilink');

    const pagFiltrada = { id: 1, slug: 'a', titulo: 'Página A', caminho: 'a.md', conteudo: 'Veja [[Página B]]' };
    const pagForaDoFiltro = { id: 2, slug: 'b', titulo: 'Página B', caminho: 'b.md', conteudo: 'Conteúdo B' };
    const vc = { wikiPaginas: [pagFiltrada], wikiIndice: [pagFiltrada, pagForaDoFiltro] };
    await A.abrirPagina(vc, pagFiltrada);
    const dlg = document.querySelector('dialog');
    const lk = dlg.querySelector('button.n3b-wiki-link');
    assert.ok(lk && !lk.classList.contains('quebrado'), 'wikilink fora do filtro é resolvido pelo wikiIndice completo');
    dlg.close();

    const feed = A.feedMemoria(vc, [{ ...pagFiltrada, atualizado_em: Date.now() }], []);
    assert.equal(feed.tagName, 'DETAILS', 'feedMemoria recolhido em <details>');
    assert.ok(!feed.open && !feed.hasAttribute('open'));
  });

  test('Nuvem possui data-label em todas as tabelas e CSS de cards mobile <= 720px', async () => {
    const css = lerCss('lazy/nuvem-arquivos.css');
    assert.match(css, /\.nuvem-tab-cards/);
    assert.match(css, /attr\(data-label\)/);
    assert.match(css, /prefers-reduced-motion:\s*reduce/);

    globalThis.fetch = fetchFalso({
      'GET /api/v1/nuvem/destinos': { destinos: [{ id: 'd1', nome: 'R2 Main', provedor: 'r2', config: { bucket: 'b' }, ativo: true }] },
      'GET /api/v1/areas/trabalho/nuvem/vinculos': { vinculos: [{ id: 'v1', caminho_rel: 'a.mp4', origem: 'area', destino_id: 'd1', estado_local: 'somente_nuvem', tamanho_bytes: 1024 }] },
      'GET /api/v1/areas/trabalho/nuvem/politicas': { politicas: [{ id: 'p1', prefixo_caminho: 'videos/', destino_id: 'd1', modo: 'copiar', habilitada: true, dias_inativo: 7, tamanho_min_bytes: 100 }] },
      'GET /api/v1/areas/trabalho/nuvem/trabalhos': { trabalhos: [{ id: 'j1', tipo: 'enviar', caminho_rel: 'a.mp4', estado: 'rodando', bytes_feitos: 512 }] },
    });
    const { PainelNuvemArquivos } = await import(js('lazy/nuvem-arquivos.js'));
    const alvo = document.createElement('div');
    document.body.append(alvo);
    const pn = new PainelNuvemArquivos({ aoMudar: () => pn.render(alvo) });
    pn.render(alvo);
    await assentar(16);
    for (const aba of ['destinos', 'vinculos', 'politicas', 'trabalhos']) {
      pn.aba = aba;
      pn.render(alvo);
      const tds = alvo.querySelectorAll('td');
      assert.ok(tds.length >= 6, `aba ${aba} tem colunas`);
      assert.ok(tds.every((td) => td.hasAttribute('data-label')), `aba ${aba} tem data-label em todas as células`);
    }
    alvo.remove();
  });

  test('Leitor MD preserva nó/foco/scroll ao alternar modo e possui focus trap Tab/Shift+Tab', async () => {
    const css = lerCss('lazy/leitor-md.css');
    assert.match(css, /cp-entrar-escala/);
    assert.match(css, /prefers-reduced-motion:\s*reduce/);

    const { abrirLeitorMemoria, fecharLeitorMemoria } = await import(js('lazy/n3a-leitor-md.js'));
    const gatilho = document.createElement('button');
    document.body.append(gatilho);
    gatilho.focus();

    const ouvintesDoc = [];
    const addDocOrig = document.addEventListener;
    const remDocOrig = document.removeEventListener;
    document.addEventListener = (ev, fn) => { if (ev === 'keydown') ouvintesDoc.push(fn); };
    document.removeEventListener = (ev, fn) => {
      if (ev === 'keydown') {
        const i = ouvintesDoc.indexOf(fn);
        if (i >= 0) ouvintesDoc.splice(i, 1);
      }
    };
    const dispararDocKey = (key, shiftKey = false) => {
      const ev = { type: 'keydown', key, shiftKey, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
      for (const fn of [...ouvintesDoc]) fn(ev);
      return ev;
    };
    try {
      const ativo = abrirLeitorMemoria({ conteudo: '# Título\n\nTexto longo', langId: 'markdown', titulo: 'Doc' });
      const corpo = ativo.modal.querySelector('.leitor-md-corpo');
      corpo.scrollTop = 180;
      const btCod = ativo.modal.querySelector('button[data-acao="leitor-modo-codigo"]');
      btCod.focus();
      btCod.dispatch('click');
      assert.equal(ativo.modal.querySelector('button[data-acao="leitor-modo-codigo"]'), btCod, 'mesmo nó de botão preservado');
      assert.equal(document.activeElement, btCod, 'foco preservado no botão Código');
      assert.equal(corpo.scrollTop, 180, 'scrollTop preservado ao alternar modo');
      assert.equal(ativo.modal.querySelector('button[data-acao="leitor-quebra"]').hidden, false, 'botão Quebrar visível no modo código');

      const focaveis = ativo.modal.querySelectorAll('button').filter((b) => !b.disabled && !b.hidden);
      focaveis[focaveis.length - 1].focus();
      assert.equal(dispararDocKey('Tab', false).defaultPrevented, true, 'Tab interceptado no modal');
      assert.equal(document.activeElement, focaveis[0], 'Tab cicla para o primeiro focável');
      assert.equal(dispararDocKey('Tab', true).defaultPrevented, true, 'Shift+Tab interceptado no modal');
      assert.equal(document.activeElement, focaveis[focaveis.length - 1], 'Shift+Tab cicla para o último focável');

      fecharLeitorMemoria();
      assert.equal(document.activeElement, gatilho, 'fechar devolve o foco ao gatilho');
    } finally {
      document.addEventListener = addDocOrig;
      document.removeEventListener = remDocOrig;
    }
    gatilho.remove();
  });
});
