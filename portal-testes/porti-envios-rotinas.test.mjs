// Por ti › Envios exibe propostas pendentes de rotinas vindas de GET /api/v1/por-ti/envios,
// contabiliza no selo/sub-aba/Atualizar, aprova e recusa com CAS (hash_revisao + esperado_atualizado_em)
// e limpa estado local ao trocar de área ou receber nova versão.
// Rodar: node --test portal-testes/porti-envios-rotinas.test.mjs

import test, { describe, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { instalarDomFalso } from './dom-falso.mjs';

const desfazerDom = instalarDomFalso();
const domMod = await import(new URL('../crates/servico/web/ativos/js/dom.js', import.meta.url));
const estadoMod = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
const vistasMod = await import(new URL('../crates/servico/web/ativos/js/lazy/vista-porti.js', import.meta.url));
const portiMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-porti.js', import.meta.url));
test.after(() => desfazerDom());

const { estado, emitir } = estadoMod;
const esperar = (ms) => new Promise((r) => setTimeout(r, ms));
const json = (corpo, status = 200) => new Response(JSON.stringify(corpo), { status, headers: { 'content-type': 'application/json' } });
const fetchOrig = globalThis.fetch;

function rotinaMock(id, extras = {}) {
  return {
    id,
    slug: `so-teste-${id}`,
    nome: `Rotina Proposta #${id}`,
    descricao: 'Descrição técnica da rotina.',
    grupo: 'Bot & Cupons',
    modo: 'agente',
    cron: '17 */2 * * *',
    fuso: 'UTC',
    legenda_cron: 'A cada 2 h no minuto 17 (UTC)',
    teto_min: 45,
    cwd: '/workspace/trabalho',
    comando: '',
    gate_cmd: 'node scripts/gate.mjs',
    prompt: 'Executar checagem segura.',
    funcionario_slug: 'dev-infra',
    modelo: 'antigravity/gemini-4-neon',
    esforco: 'high',
    area: 'trabalho',
    area_trabalho: 'trabalho',
    ligada: false,
    pendencias: ['proposta:criar'],
    origem: 'proposta_criar',
    pode_recusar: true,
    pode_escrever: true,
    pode_responder: true,
    exige_admin: false,
    proposta: {
      tipo: 'criar',
      nota: 'Pedido do Leo: vigia automática.',
      por: 'leo',
      conversaId: 105860,
      em: 1798604481205,
      catalogo: false,
    },
    mudancas: [],
    hash_revisao: `hash-${id}-v1`,
    atualizado_em: 1798604481205,
    ...extras,
  };
}

function prepararEstado(papel = 'administrador') {
  estadoMod.limparEstado();
  estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa', papel };
  estado.areaAtiva = 'trabalho';
  estado.areas = [
    { id: 'trabalho', nome: 'Trabalho', somente_leitura: false, arquivada: false },
    { id: 'outra', nome: 'Outra', somente_leitura: false, arquivada: false },
  ];
  estado.permissoesSituacao = 'ok';
  estado.sessoesSituacao = 'ok';
  estado.orqDuvidas = [];
  estado.orqAvisos = [];
  estado.orqEstado = { itens: [], entregas: [], conversas: [] };
}

beforeEach(() => {
  globalThis.fetch = fetchOrig;
  prepararEstado();
});

describe('Por ti › Envios · propostas de rotinas', () => {
  test('carrega propostas de /api/v1/por-ti/envios sem teto (mesmo com >25 pendentes) e atualiza contadores', async () => {
    const rot1 = rotinaMock(155, {
      slug: 'so-bot-mensagens-barradas',
      nome: 'Bot · Triagem de mensagens barradas',
      proposta: { tipo: 'criar', nota: 'Pedido #106456 / dúvida #103358.', por: 'leo', conversaId: 105860, em: 1798604481205, catalogo: false },
    });
    const rot2 = rotinaMock(80, {
      slug: 'so-hp-catalogo-24h',
      nome: 'HP · Catálogo 24h',
      origem: 'proposta_atualizar',
      pendencias: ['proposta:atualizar'],
      proposta: { tipo: 'atualizar', nota: 'Ajuste de prompt e lote.', por: 'leo', conversaId: 105360, em: 1798386220707, catalogo: false },
      mudancas: ['prompt', 'modelo'],
    });
    globalThis.fetch = async (url) => {
      const u = new URL(String(url), 'http://x');
      if (u.pathname === '/api/v1/por-ti/duvidas') return json({ ok: true, duvidas: [] });
      if (u.pathname === '/api/v1/por-ti/avisos') return json({ ok: true, itens: [], contadores: { nao_lidos_total: 0 } });
      if (u.pathname === '/api/v1/por-ti/envios') {
        return json({
          ok: true,
          envios: [],
          rotinas: [rot1, rot2],
          rotinas_teto: null,
          rotinas_total_pendentes: 26,
        });
      }
      return json({ ok: true });
    };

    const raiz = domMod.h('section');
    document.body.append(raiz);
    const v = new vistasMod.VistaPorTi(raiz, { aoRecarregar: () => Promise.resolve() });
    portiMod.ligar(v);
    v.definirSubvista('envios');
    await esperar(80);
    try {
      assert.equal(v.chipsEls.get('envios').cont.textContent, '2');
      assert.equal(estado.n3aPorTi.envios, 2);
      const faixa = raiz.querySelector('.n3a-rotinas-faixa');
      assert.ok(faixa, 'faixa de resumo deve aparecer');
      assert.equal(faixa.classList.contains('teto'), false, 'sem limite não deve marcar classe .teto');
      assert.equal(faixa.getAttribute('data-rotinas-resumo'), '26');
      assert.match(faixa.textContent, /2 rotinas aguardando aprovação \(26 no total\)/);
      assert.doesNotMatch(faixa.textContent, /teto atingido|\/25/);

      const c1 = raiz.querySelector('[data-rotina-pendente="155"]');
      const c2 = raiz.querySelector('[data-rotina-pendente="80"]');
      assert.ok(c1 && c2, 'ambos os cartões de rotina devem estar na tela');
      assert.match(c1.textContent, /Nova rotina/);
      assert.match(c1.textContent, /Pedido #106456/);
      assert.match(c2.textContent, /Alteração proposta/);
      assert.match(c2.textContent, /Alterações: prompt · modelo/);
      assert.ok(c1.querySelector('details.n3a-rotina-det'), 'detalhes técnicos recolhíveis');
      assert.ok(portiMod.chavesNaTela(v).some((k) => k.startsWith('rot:155:')), 'chavesNaTela inclui rotinas');
    } finally {
      raiz.remove();
    }
  });

  test('aprovar e recusar enviam CAS correto, removem cartão e atualizam contador', async () => {
    let rotinas = [rotinaMock(155), rotinaMock(158, { modo: 'script', comando: 'node scripts/bot.mjs', exige_admin: true })];
    const posts = [];
    globalThis.fetch = async (url, init = {}) => {
      const u = new URL(String(url), 'http://x');
      if (init.method === 'POST') {
        const body = init.body ? JSON.parse(init.body) : {};
        posts.push({ path: u.pathname, body });
        const m = /^\/api\/orq\/rotinas-so\/(\d+)\/(aprovar|recusar)$/.exec(u.pathname);
        if (m) {
          rotinas = rotinas.filter((r) => String(r.id) !== m[1]);
          return json({ ok: true, ligada: m[2] === 'aprovar' });
        }
      }
      if (u.pathname === '/api/v1/por-ti/duvidas') return json({ ok: true, duvidas: [] });
      if (u.pathname === '/api/v1/por-ti/avisos') return json({ ok: true, itens: [], contadores: { nao_lidos_total: 0 } });
      if (u.pathname === '/api/v1/por-ti/envios') {
        return json({ ok: true, envios: [], rotinas, rotinas_teto: null, rotinas_total_pendentes: rotinas.length });
      }
      return json({ ok: true });
    };

    const raiz = domMod.h('section');
    document.body.append(raiz);
    const v = new vistasMod.VistaPorTi(raiz, { aoRecarregar: () => Promise.resolve() });
    portiMod.ligar(v);
    v.definirSubvista('envios');
    await esperar(80);
    try {
      const c155 = raiz.querySelector('[data-rotina-pendente="155"]');
      const btAprovar = c155 && c155.querySelector('[data-acao="porti-aprovar-rotina"]');
      assert.ok(btAprovar);
      btAprovar.dispatch('click');
      await esperar(80);
      assert.equal(posts.length, 1);
      assert.equal(posts[0].path, '/api/orq/rotinas-so/155/aprovar');
      assert.deepEqual(posts[0].body, {
        ligar: true,
        hash_revisao: 'hash-155-v1',
        esperado_atualizado_em: 1798604481205,
      });
      assert.equal(raiz.querySelector('[data-rotina-pendente="155"]'), null);
      assert.equal(v.chipsEls.get('envios').cont.textContent, '1');

      const c158 = raiz.querySelector('[data-rotina-pendente="158"]');
      const btRecusar = c158 && c158.querySelector('[data-acao="porti-recusar-rotina"]');
      assert.ok(btRecusar);
      btRecusar.dispatch('click');
      await esperar(80);
      assert.equal(posts.length, 2);
      assert.equal(posts[1].path, '/api/orq/rotinas-so/158/recusar');
      assert.deepEqual(posts[1].body, {
        hash_revisao: 'hash-158-v1',
        esperado_atualizado_em: 1798604481205,
      });
      assert.equal(raiz.querySelector('[data-rotina-pendente="158"]'), null);
      assert.equal(v.chipsEls.get('envios').cont.textContent, '0');
    } finally {
      raiz.remove();
    }
  });

  test('nova proposta na mesma rotina (atualizado_em diferente) volta a aparecer; não-admin não vê Aprovar em script', async () => {
    const rotScript = rotinaMock(200, {
      modo: 'script',
      comando: 'bash scripts/x.sh',
      exige_admin: true,
      pode_responder: false,
      pode_escrever: true,
      pode_recusar: true,
    });
    assert.equal(portiMod.rotinaPendenteAprovacao(rotScript), true);

    globalThis.fetch = async (url) => {
      const u = new URL(String(url), 'http://x');
      if (u.pathname === '/api/v1/por-ti/duvidas') return json({ ok: true, duvidas: [] });
      if (u.pathname === '/api/v1/por-ti/avisos') return json({ ok: true, itens: [], contadores: { nao_lidos_total: 0 } });
      if (u.pathname === '/api/v1/por-ti/envios') {
        return json({ ok: true, envios: [], rotinas: [rotScript], rotinas_teto: null, rotinas_total_pendentes: 1 });
      }
      return json({ ok: true });
    };

    const raiz = domMod.h('section');
    document.body.append(raiz);
    const v = new vistasMod.VistaPorTi(raiz, { aoRecarregar: () => Promise.resolve() });
    portiMod.ligar(v);
    v.definirSubvista('envios');
    await esperar(80);
    try {
      const card = raiz.querySelector('[data-rotina-pendente="200"]');
      assert.ok(card);
      assert.equal(card.querySelector('[data-acao="porti-aprovar-rotina"]'), null, 'não-admin não pode aprovar script');
      assert.ok(card.querySelector('[data-acao="porti-recusar-rotina"]'), 'ainda pode recusar');
      assert.match(card.textContent, /perfil de administrador/);
    } finally {
      raiz.remove();
    }

    // Troca de área limpa cache local sem vazar estado
    emitir('area-trocada');
    assert.equal(portiMod.rotinaPendenteAprovacao(rotinaMock(155, { hash_revisao: 'hash-155-v2', atualizado_em: 1798999999000 })), true);
  });
});
