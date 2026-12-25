// Testes unitários: aba dedicada Páginas publicadas, gestão (busca/filtros/copiar link) e citação pra IA.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';

import { instalarDomFalso } from './dom-falso.mjs';
import { estado, limparEstado, emitir } from '../crates/servico/web/ativos/js/estado.js';
import { limpar } from '../crates/servico/web/ativos/js/dom.js';
import { Sidebar } from '../crates/servico/web/ativos/js/sidebar.js';
import { VistaApps } from '../crates/servico/web/ativos/js/lazy/apps-ext.js';
import {
  PainelPublicados,
  FILTROS_PUB,
  urlPublicado,
  formatarCitacaoPublicado,
  publicadoCombina,
} from '../crates/servico/web/ativos/js/lazy/n4t-apps.js';
import { Paleta } from '../crates/servico/web/ativos/js/lazy/n3a-compositor.js';
import { construirMenuBotaoRail } from '../crates/servico/web/ativos/js/lazy/menuContexto.js';

const assentar = () => new Promise((r) => setTimeout(r, 20));

const PUBS_MOCK = [
  {
    slug: 'proposta-q4',
    titulo: 'Proposta Q4',
    descricao: 'Landing comercial para parceiros',
    modo: 'aovivo',
    area_id: 'trabalho',
    origem_rel: 'docs/proposta-q4',
    visibilidade: 'time',
    estado: 'ativo',
    pendente_liberacao: false,
    dominio_proprio: '',
    dominio_tls_estado: '',
    acessos_total: 42,
    ultimo_acesso_em: '2026-12-24T12:00:00Z',
    etag: 'e1',
    criado_por: 'leo',
  },
  {
    slug: 'status-api',
    titulo: 'Status da API',
    descricao: 'Página pública de disponibilidade',
    modo: 'foto',
    area_id: 'trabalho',
    origem_rel: 'sites/status',
    visibilidade: 'publico',
    estado: 'ativo',
    pendente_liberacao: false,
    dominio_proprio: 'status.exemplo.com.br',
    dominio_tls_estado: 'ativo',
    acessos_total: 310,
    ultimo_acesso_em: '2026-12-24T15:00:00Z',
    etag: 'e2',
    criado_por: 'leo',
  },
  {
    slug: 'relatorio-privado',
    titulo: 'Relatório Confidencial',
    descricao: '',
    modo: 'aovivo',
    area_id: 'trabalho',
    origem_rel: 'financeiro/relatorio',
    visibilidade: 'senha',
    estado: 'desligado',
    pendente_liberacao: true,
    dominio_proprio: '',
    dominio_tls_estado: '',
    acessos_total: 5,
    etag: 'e3',
    criado_por: 'leo',
  },
];

describe('Páginas publicadas: aba dedicada, gestão e citação pra IA', () => {
  test('formatarCitacaoPublicado e urlPublicado geram referência limpa (com domínio ou lançador) e removem M-73', () => {
    assert.equal(urlPublicado(PUBS_MOCK[0], 'https://painel.local'), 'https://painel.local/publicados/proposta-q4/abrir');
    assert.equal(urlPublicado(PUBS_MOCK[1], 'https://painel.local'), 'https://status.exemplo.com.br/');

    const c0 = formatarCitacaoPublicado(PUBS_MOCK[0], 'https://painel.local');
    assert.equal(
      c0,
      '[Página publicada: "Proposta Q4" · slug=proposta-q4 · pasta=@trabalho/docs/proposta-q4 · modo=página ao vivo · quem_ve=Equipe · link=https://painel.local/publicados/proposta-q4/abrir]',
    );

    const sujo = { ...PUBS_MOCK[1], titulo: 'Status\u202E da API\u0007' };
    const c1 = formatarCitacaoPublicado(sujo, 'https://painel.local');
    assert.ok(!c1.includes('\u202E') && !c1.includes('\u0007'), 'remove controles e invisíveis M-73');
    assert.match(c1, /link=https:\/\/status\.exemplo\.com\.br\//);
  });

  test('publicadoCombina cobre todos os filtros e busca por título, slug, pasta e domínio', () => {
    assert.deepEqual(FILTROS_PUB.map(([k]) => k), ['todas', 'ativas', 'publicas', 'senha', 'pendentes', 'desligadas']);
    assert.equal(PUBS_MOCK.filter((p) => publicadoCombina(p, 'todas', '')).length, 3);
    assert.deepEqual(PUBS_MOCK.filter((p) => publicadoCombina(p, 'ativas', '')).map((p) => p.slug), ['proposta-q4', 'status-api']);
    assert.deepEqual(PUBS_MOCK.filter((p) => publicadoCombina(p, 'publicas', '')).map((p) => p.slug), ['status-api']);
    assert.deepEqual(PUBS_MOCK.filter((p) => publicadoCombina(p, 'senha', '')).map((p) => p.slug), ['relatorio-privado']);
    assert.deepEqual(PUBS_MOCK.filter((p) => publicadoCombina(p, 'pendentes', '')).map((p) => p.slug), ['relatorio-privado']);
    assert.deepEqual(PUBS_MOCK.filter((p) => publicadoCombina(p, 'desligadas', '')).map((p) => p.slug), ['relatorio-privado']);
    assert.deepEqual(PUBS_MOCK.filter((p) => publicadoCombina(p, 'todas', 'status.exemplo')).map((p) => p.slug), ['status-api']);
    assert.deepEqual(PUBS_MOCK.filter((p) => publicadoCombina(p, 'todas', 'financeiro/relatorio')).map((p) => p.slug), ['relatorio-privado']);
  });

  test('PainelPublicados: busca, filtros, Copiar link em página sem domínio, Citar pra IA e Pedir ajuste à IA', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    globalThis.fetch = async (url) => {
      if (String(url).includes('/api/v1/publicados')) {
        return new Response(JSON.stringify({ ok: true, publicados: PUBS_MOCK }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } });
    };
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };
      const citacoes = [];
      const pedidos = [];
      const raiz = document.createElement('section');
      document.body.append(raiz);

      const painel = new PainelPublicados({
        aoMudar: () => {
          const r = painel.render();
          limpar(raiz, ...(Array.isArray(r) ? r : [r]));
        },
        aoCitar: (c) => citacoes.push(c),
        aoNovoPedido: (t) => pedidos.push(t),
      });
      const renderizar = () => {
        const r = painel.render();
        limpar(raiz, ...(Array.isArray(r) ? r : [r]));
      };
      renderizar();
      await assentar();
      renderizar();

      // Resumo e 3 cartões visíveis
      assert.match(raiz.textContent, /357/);
      assert.equal(raiz.querySelectorAll('[data-publicado]').length, 3);

      // Página ativa sem domínio próprio também oferece Copiar link e Citar pra IA
      const card0 = raiz.querySelector('[data-publicado="proposta-q4"]');
      assert.ok(card0.querySelector('button[data-acao="copiar-link"]'), 'página ativa sem domínio tem Copiar link');
      card0.querySelector('button[data-acao="citar-publicado"]').dispatch('click');
      assert.equal(citacoes.length, 1);
      assert.equal(citacoes[0].rotulo, 'Proposta Q4');
      assert.match(citacoes[0].texto, /slug=proposta-q4/);
      assert.match(citacoes[0].texto, /pasta=@trabalho\/docs\/proposta-q4/);

      // Pedir ajuste à IA abre diálogo, aplica atalho e envia pedido à Caixa
      card0.querySelector('button[data-acao="conversar-publicado"]').dispatch('click');
      await assentar();
      const dlg = document.body.querySelectorAll('dialog[open]').slice(-1)[0];
      assert.ok(dlg, 'diálogo Pedir à IA aberto');
      dlg.querySelector('button[data-acao="atalho-ia-pub"]').dispatch('click');
      dlg.querySelector('button[data-acao="dialogo-ok"]').dispatch('click');
      await assentar();
      assert.equal(pedidos.length, 1);
      assert.match(pedidos[0], /Página publicada: "Proposta Q4"/);
      assert.match(pedidos[0], /Revise o visual e a copy/);

      // Filtro "Públicas" deixa apenas status-api
      const btPub = [...raiz.querySelectorAll('[role="radio"]')].find((b) => b.textContent.trim() === 'Públicas');
      assert.ok(btPub, 'filtro Públicas presente');
      btPub.dispatch('click');
      assert.deepEqual([...raiz.querySelectorAll('[data-publicado]')].map((x) => x.getAttribute('data-publicado')), ['status-api']);

      // Busca textual sem resultado mostra botão "Mostrar todas" que limpa o filtro
      painel.campoBusca.value = 'inexistente-xyz';
      painel.campoBusca.dispatch('input');
      assert.equal(raiz.querySelectorAll('[data-publicado]').length, 0);
      raiz.querySelector('button[data-acao="limpar-filtro-pub"]').dispatch('click');
      assert.equal(raiz.querySelectorAll('[data-publicado]').length, 3);

      painel.zerar();
    } finally {
      limparEstado();
      globalThis.fetch = fetchOrig;
      des();
    }
  });

  test('Sidebar destaca aba-publicados exclusivamente em apps/publicados e menuContexto repassa subvista', () => {
    const des = instalarDomFalso();
    try {
      limparEstado();
      const rail = document.createElement('aside');
      rail.id = 'rail';
      const aApps = document.createElement('a');
      aApps.id = 'aba-apps';
      aApps.className = 'rail-item';
      aApps.setAttribute('data-vista', 'apps');
      aApps.setAttribute('href', '/apps');
      const aPub = document.createElement('a');
      aPub.id = 'aba-publicados';
      aPub.className = 'rail-item';
      aPub.setAttribute('data-vista', 'apps');
      aPub.setAttribute('data-subvista', 'publicados');
      aPub.setAttribute('href', '/apps/publicados');
      rail.append(aApps, aPub);
      document.body.append(rail);

      const sb = new Sidebar({});
      estado.vista = 'apps';
      estado.subvista.apps = 'publicados';
      sb.marcarAtiva('apps');
      assert.equal(aPub.classList.contains('ativa'), true);
      assert.equal(aPub.getAttribute('aria-current'), 'page');
      assert.equal(aApps.classList.contains('ativa'), false);
      assert.equal(aApps.getAttribute('aria-current'), 'false');

      // Trocar subvista para biblioteca via evento atualiza o destaque do rail
      estado.subvista.apps = 'biblioteca';
      emitir('apps-subvista', 'biblioteca');
      assert.equal(aPub.classList.contains('ativa'), false);
      assert.equal(aApps.classList.contains('ativa'), true);

      // VistaApps atualiza h1 para "Páginas publicadas" na sub-vista publicados
      const rApps = document.createElement('div');
      const vApps = new VistaApps(rApps, {});
      vApps.definirSubvista('publicados');
      assert.equal(rApps.querySelector('h1').textContent, 'Páginas publicadas');
      vApps.definirSubvista('apps');
      assert.equal(rApps.querySelector('h1').textContent, 'Apps');

      // Menu de contexto em aba-publicados passa subvista: 'publicados' ao navegar
      const chamadasNav = [];
      const spec = construirMenuBotaoRail(
        { tipo: 'vista', vista: 'apps', subvista: 'publicados', rotulo: 'Páginas publicadas', rota: '/apps/publicados' },
        { ehDesktopLargo: () => true, rotaDaVista: () => '/apps', navegar: (v, op) => chamadasNav.push([v, op]) },
      );
      assert.equal(spec.subtitulo, '/apps/publicados');
      spec.itens.find((i) => i.id === 'abrir-vista').acao();
      assert.deepEqual(chamadasNav, [['apps', { dividir: false, subvista: 'publicados' }]]);
    } finally {
      limparEstado();
      des();
    }
  });

  test('Paleta @ do compositor lista páginas publicadas e insere citação completa no cursor', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    globalThis.fetch = async (url) => {
      const s = String(url);
      if (s.includes('/api/v1/publicados')) {
        return new Response(JSON.stringify({ ok: true, publicados: PUBS_MOCK }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      if (s.includes('/api/v1/arquivos/citaveis')) {
        return new Response(JSON.stringify({ ok: true, arquivos: [] }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response(JSON.stringify({ ok: true, agentes: [], funcionarios: [] }), { status: 200, headers: { 'content-type': 'application/json' } });
    };
    try {
      limparEstado();
      estado.areaAtiva = 'trabalho';
      const ta = document.createElement('textarea');
      ta.dispatchEvent = () => true;
      ta.value = 'Ajuste a hero de @status';
      ta.selectionStart = ta.value.length;
      ta.selectionEnd = ta.value.length;
      const menu = document.createElement('ul');
      menu.hidden = true;
      document.body.append(ta, menu);

      const pal = new Paleta(ta, menu, { comandos: () => [], prefixoId: 'pal-pub' });
      await pal.atualizar();
      assert.equal(menu.hidden, false, 'menu @ abre com páginas publicadas');
      const op = [...menu.querySelectorAll('[role="option"]')].find((el) => el.getAttribute('data-grupo') === 'publicados');
      assert.ok(op, 'opção no grupo publicados');
      assert.match(op.textContent, /Status da API/);
      pal.escolher(op);
      assert.match(ta.value, /Ajuste a hero de \[Página publicada: "Status da API" · slug=status-api · pasta=@trabalho\/sites\/status · dominio=status\.exemplo\.com\.br · link=\/publicados\/status-api\/abrir\] /);
      pal.zerar();
    } finally {
      limparEstado();
      globalThis.fetch = fetchOrig;
      des();
    }
  });
});
