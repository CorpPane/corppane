// CorpPane P0-UI · Suíte unitária e de contrato:
// - P0-1: Cartão de Avisos / Sino (rota_destino, criado_em em segundos sem NaN, gravidade,
//         Marcar todos com pergunta antes, filtro/cursor/limite > 50, truncamento 3 linhas,
//         alinhamento do mock n3a-servidor.mjs ao contrato C6, lista por pessoa (sem `area`), página
//         seguinte que não trava com recarga no meio e recarga que não encolhe a lista).
// - P0-2: Aviso de versão nova em fluxo-aberto + item "Recarregar a página" no menu da conta em PWA/celular.
// - P0-4 UI: Ficha do funcionário com valores de esforço do servidor (low..max + persistent + desconhecido preservado).
// - Orçamento Faixa 1 <= 152.152 B (0 B de acréscimo) e 0 violações TW-16/PS-C4.

import { test, describe, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';

import { instalarDomFalso } from './dom-falso.mjs';
import { criarServidorN3a } from './n3a-servidor.mjs';
import { medirPacote, medirModulosLazy, auditar } from './medir.mjs';

const RAIZ = new URL('../crates/servico/web/ativos/', import.meta.url);
const js = (rel) => new URL(`js/${rel}`, RAIZ);
const assentar = async (n = 8) => { for (let i = 0; i < n; i++) await new Promise((r) => setTimeout(r, 0)); };

let E;
let porti;
let pwa;
let ficha;
let apiMod;
let desinstalar;
let fetchOrig;

before(async () => {
  desinstalar = instalarDomFalso();
  fetchOrig = globalThis.fetch;
  E = await import(js('estado.js'));
  apiMod = await import(js('api.js'));
  porti = await import(js('lazy/n3a-porti.js'));
  pwa = await import(js('lazy/n3a-pwa.js'));
  ficha = await import(js('lazy/n3b-equipe-ficha.js'));
});

after(() => {
  globalThis.fetch = fetchOrig;
  apiMod.definirToken(null);
  desinstalar();
});

function logarPessoa(papel = 'administrador', escopo = 'completo') {
  E.limparEstado();
  E.estado.eu = {
    pessoa: 'ana',
    nome: 'Ana',
    papel,
    tipo_ator: 'pessoa',
    escopo_acesso: escopo,
    capacidades: {},
  };
  E.estado.areaAtiva = 'trabalho';
  E.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', papel: 'dono', somente_leitura: false, arquivada: false }];
  for (const d of document.querySelectorAll('dialog')) d.remove();
  pwa.esconderAvisoVersaoNova(document);
}

function criarVistaPorTiFalsa() {
  const raiz = document.createElement('section');
  raiz.id = 'vista-porti';
  const barra = document.createElement('div');
  const corpo = document.createElement('div');
  raiz.append(barra, corpo);
  document.body.append(raiz);

  const abas = new Map();
  for (const id of ['tudo', 'permissoes', 'duvidas', 'avisos', 'paradas', 'respondidas']) {
    const cont = document.createElement('span');
    cont.textContent = '0';
    const bt = document.createElement('button');
    bt.setAttribute('data-subvista', id);
    bt.append(cont);
    barra.append(bt);
    abas.set(id, { bt, cont });
  }
  const v = {
    raiz,
    corpo,
    abas,
    subvista: 'avisos',
    definirSubvista(id) {
      this.subvista = id;
      this.render();
    },
    render() {
      for (const [, obj] of this.abas) obj.cont.textContent = '0';
      this.corpo.replaceChildren();
    },
  };
  return v;
}

describe('P0-1 · Cartão de Avisos / Sino (n3a-porti.js)', () => {
  beforeEach(() => logarPessoa());

  test('formatarHoraAviso converte segundos Unix, ms e ISO sem produzir NaN', () => {
    const agora = Date.UTC(2026, 11, 12, 15, 0, 0);
    const seg10m = Math.floor((agora - 10 * 60 * 1000) / 1000);
    assert.equal(porti.formatarHoraAviso(seg10m, agora), 'há 10 min');
    assert.equal(porti.formatarHoraAviso(String(seg10m), agora), 'há 10 min');
    assert.equal(porti.formatarHoraAviso(agora - 2 * 3600 * 1000, agora), 'há 2 h');
    assert.equal(porti.formatarHoraAviso(new Date(agora - 15 * 1000).toISOString(), agora), 'agora');
    assert.equal(porti.formatarHoraAviso(0, agora), '');
    assert.equal(porti.formatarHoraAviso(null, agora), '');
    assert.equal(porti.formatarHoraAviso(undefined, agora), '');
    assert.equal(porti.formatarHoraAviso('invalido', agora), '');
    assert.doesNotMatch(porti.formatarHoraAviso(seg10m, agora), /NaN/);
  });

  test('resolverDestinoAviso prioriza rota_destino segura (C6), bloqueia open-redirect e mantém fallback sessao/vista', () => {
    assert.deepEqual(
      porti.resolverDestinoAviso({ rota_destino: '/conversas/sess-42', sessao: 'outra' }),
      { tipo: 'sessao', sessao: 'sess-42', rotulo: 'Abrir conversa', rota: '/conversas/sess-42' },
    );
    assert.deepEqual(
      porti.resolverDestinoAviso({ rota_destino: '/sessoes/s-99' }),
      { tipo: 'sessao', sessao: 's-99', rotulo: 'Abrir conversa', rota: '/sessoes/s-99' },
    );
    assert.deepEqual(
      porti.resolverDestinoAviso({ rota_destino: '/agenda/rotinas/rot-1' }),
      { tipo: 'vista', vista: 'agenda', subvista: 'rotinas', rotulo: 'Abrir', rota: '/agenda/rotinas/rot-1' },
    );
    assert.deepEqual(
      porti.resolverDestinoAviso({ rota_destino: '/agenda/scripts/scr-9' }),
      { tipo: 'vista', vista: 'agenda', subvista: 'scripts', rotulo: 'Abrir', rota: '/agenda/scripts/scr-9' },
    );
    assert.deepEqual(
      porti.resolverDestinoAviso({ rota_destino: '/config/agentes' }),
      { tipo: 'vista', vista: 'config', subvista: 'agentes', rotulo: 'Abrir', rota: '/config/agentes' },
    );
    // aviso de app (c6_avisos.rs manda /apps/<slug>/abrir): o destino é o lançador do próprio app, não a lista
    assert.deepEqual(
      porti.resolverDestinoAviso({ rota_destino: '/apps/meu-app/abrir' }),
      { tipo: 'externo', url: '/apps/meu-app/abrir', rotulo: 'Abrir app ↗', rota: '/apps/meu-app/abrir' },
    );
    assert.deepEqual(
      porti.resolverDestinoAviso({ rota_destino: '/apps' }),
      { tipo: 'vista', vista: 'apps', subvista: 'apps', rotulo: 'Abrir', rota: '/apps' },
    );
    assert.deepEqual(
      porti.resolverDestinoAviso({ rota_destino: '/seguranca' }),
      { tipo: 'vista', vista: 'config', subvista: 'conta', rotulo: 'Abrir', rota: '/seguranca' },
    );
    assert.deepEqual(
      porti.resolverDestinoAviso({ rota_destino: '/equipe/modelos' }),
      { tipo: 'vista', vista: 'equipe', subvista: 'modelos', rotulo: 'Abrir', rota: '/equipe/modelos' },
    );

    // Anti-open-redirect: qualquer esquema externo, //, .., \ ou percent-encoding perigoso é descartado
    for (const mal of [
      'https://evil.example/roubar',
      '//evil.example/x',
      '/%2fevil',
      '/%5cevil',
      '/a/../b',
      '/a/%2e%2e/b',
      'javascript:alert(1)',
      '/x\nSet-Cookie: a=1',
    ]) {
      assert.equal(porti.rotaDestinoSegura(mal), '', `deve recusar ${mal}`);
      assert.equal(porti.resolverDestinoAviso({ rota_destino: mal }), null, `destino nulo para ${mal}`);
    }

    // Fallback para a.sessao e a.vista quando rota_destino está vazia ou inválida
    assert.deepEqual(
      porti.resolverDestinoAviso({ rota_destino: '', sessao: 's-legado' }),
      { tipo: 'sessao', sessao: 's-legado', rotulo: 'Abrir conversa', rota: null },
    );
    assert.deepEqual(
      porti.resolverDestinoAviso({ rota_destino: null, vista: 'subir', subvista: 'esperando' }),
      { tipo: 'vista', vista: 'subir', subvista: 'esperando', rotulo: 'Abrir', rota: null },
    );
  });

  test('cartaoAviso: rota_destino emite abrir-sessao/navegar, gravidade aparece, detalhe longo trunca com Ver mais / Ver menos', () => {
    const abertas = [];
    const navegadas = [];
    const off1 = E.ouvir('abrir-sessao', (d) => abertas.push(d));
    const off2 = E.ouvir('navegar', (d) => navegadas.push(d));
    try {
      const agoraS = Math.floor(Date.now() / 1000) - 180;
      const detalheLongo = 'Linha detalhada do incidente em produção com diagnóstico completo. '.repeat(5);
      const avisoCrit = {
        id: 'av-crit',
        titulo: 'Falha crítica na rotina',
        detalhe: detalheLongo,
        gravidade: 'critico',
        categoria: 'rotina',
        origem_tipo: 'rotina',
        rota_destino: '/conversas/sess-crit-1',
        ocorrencias: 3,
        lido: false,
        lido_em: null,
        criado_em: agoraS,
      };
      const vFake = { render() {}, n3a: { avisosExpandidos: new Set() } };
      const el = porti.cartaoAviso(vFake, avisoCrit);
      assert.equal(el.getAttribute('data-gravidade'), 'critico');
      assert.ok(el.querySelector('.selo').classList.contains('erro'));
      assert.equal(el.querySelector('[data-gravidade-rotulo="critico"]').textContent, 'Crítico');
      const hora = el.querySelector('.n3a-aviso-hora');
      assert.ok(hora && hora.textContent.includes('há 3 min') && !hora.textContent.includes('NaN'));

      // Truncamento em 3 linhas com Ver mais / Ver menos
      const det = el.querySelector('.n3a-aviso-det');
      const btVer = el.querySelector('[data-acao="aviso-expandir"]');
      assert.ok(det.classList.contains('truncado'), 'inicia truncado');
      assert.equal(btVer.textContent, 'Ver mais');
      assert.equal(btVer.getAttribute('aria-expanded'), 'false');
      btVer.dispatch('click');
      assert.ok(!det.classList.contains('truncado'), 'expande ao clicar');
      assert.equal(btVer.textContent, 'Ver menos');
      assert.equal(btVer.getAttribute('aria-expanded'), 'true');
      assert.ok(vFake.n3a.avisosExpandidos.has('av-crit'));
      btVer.dispatch('click');
      assert.ok(det.classList.contains('truncado'), 'recolhe ao clicar de novo');
      assert.equal(btVer.textContent, 'Ver mais');

      // Botão de abrir rota_destino (/conversas/...) emite abrir-sessao
      const btAbrir = el.querySelector('[data-abrir-sessao="sess-crit-1"]');
      assert.ok(btAbrir);
      btAbrir.dispatch('click');
      assert.equal(abertas.length, 1);
      assert.equal(abertas[0].sessao, 'sess-crit-1');

      // Aviso curto não exibe botão Ver mais e rota interna emite navegar
      const avisoAt = {
        id: 'av-at',
        titulo: 'Cota em 85%',
        detalhe: 'Curto.',
        gravidade: 'atencao',
        categoria: 'cota',
        rota_destino: '/config/agentes',
        lido: false,
        criado_em: agoraS,
      };
      const elAt = porti.cartaoAviso(vFake, avisoAt);
      assert.equal(elAt.getAttribute('data-gravidade'), 'atencao');
      assert.equal(elAt.querySelector('[data-gravidade-rotulo="atencao"]').textContent, 'Atenção');
      assert.equal(elAt.querySelector('[data-acao="aviso-expandir"]'), null);
      elAt.querySelector('[data-abrir-vista="config"]').dispatch('click');
      assert.deepEqual(navegadas[0], { vista: 'config', subvista: 'agentes' });

      // Aviso de app abre o lançador do app em aba própria (âncora, sem deixar o portal para trás)
      const elApp = porti.cartaoAviso(vFake, {
        id: 'av-app', titulo: 'Pedido novo no app', detalhe: 'Chegou um pedido.', gravidade: 'info',
        origem_tipo: 'app', origem_id: 'achados', rota_destino: '/apps/achados/abrir', lido: false, criado_em: agoraS,
      });
      const linkApp = elApp.querySelector('a[data-rota-destino="/apps/achados/abrir"]');
      assert.ok(linkApp, 'aviso de app ganha link de abrir');
      assert.equal(linkApp.getAttribute('href'), '/apps/achados/abrir');
      assert.equal(linkApp.getAttribute('target'), '_blank');
      assert.equal(linkApp.getAttribute('rel'), 'noopener noreferrer');

      // Aviso de segurança sem rota (m1_aparelhos.rs manda rota vazia): sem botão de abrir, só marcar como lido
      const elSeg = porti.cartaoAviso(vFake, {
        id: 'av-seg', titulo: 'Aparelho novo pareado', detalhe: 'Um aparelho novo entrou na conta.', gravidade: 'critico',
        origem_tipo: 'seguranca', rota_destino: '', lido: false, criado_em: agoraS,
      });
      assert.equal(elSeg.querySelector('[data-rota-destino]'), null);
      assert.equal(elSeg.querySelector('.selo').textContent, 'segurança');
      assert.ok(elSeg.querySelector('[data-acao="aviso-lido"]'));

      // Rotas legadas com hash (/#duvidas, /#agendados, /#subir) com sessão resolvida abrem o chat diretamente
      // e oferecem ação secundária para a vista certa (exceto concluida-*, que só abre o chat)
      const elDuvChat = porti.cartaoAviso(vFake, {
        id: 'av-duv-chat', titulo: 'Dúvida de @muse', detalhe: 'Precisa decidir.', gravidade: 'atencao',
        origem_tipo: 'sistema', origem_id: 'duvida-102741', rota_destino: '/#duvidas',
        sessao: 'sess-muse-1', conversa_id: 104741, lido: false, criado_em: agoraS,
      });
      const btChatDuv = elDuvChat.querySelector('[data-abrir-sessao="sess-muse-1"]');
      const btIrDuv = elDuvChat.querySelector('[data-abrir-vista="porti"]');
      assert.ok(btChatDuv && btChatDuv.textContent.includes('Abrir chat'), 'aviso de dúvida com sessão exibe Abrir chat');
      assert.ok(btIrDuv && btIrDuv.textContent.includes('Abrir Dúvidas'), 'aviso de dúvida mantém atalho Abrir Dúvidas');
      btChatDuv.dispatch('click');
      assert.equal(abertas[abertas.length - 1].sessao, 'sess-muse-1');
      btIrDuv.dispatch('click');
      assert.deepEqual(navegadas[navegadas.length - 1], { vista: 'porti', subvista: 'duvidas' });

      const elConc = porti.cartaoAviso(vFake, {
        id: 'av-conc-chat', titulo: 'Concluído: @dev-hp', detalhe: 'Terminou.', gravidade: 'info',
        origem_tipo: 'sistema', origem_id: 'concluida-104754-1798058825086', rota_destino: '/#duvidas',
        sessao: 'sess-hp-2', conversa_id: 104754, lido: false, criado_em: agoraS,
      });
      const btChatConc = elConc.querySelector('[data-abrir-sessao="sess-hp-2"]');
      assert.ok(btChatConc && btChatConc.textContent.includes('Abrir chat'));
      assert.equal(elConc.querySelector('[data-abrir-vista]'), null, 'aviso concluida-* não mostra botão Abrir Dúvidas');
      btChatConc.dispatch('click');
      assert.equal(abertas[abertas.length - 1].sessao, 'sess-hp-2');

      // Aviso /#duvidas sem sessão (dúvida de rotina ainda sem chat) vai para Por ti › Dúvidas, nunca Caixa
      const elDuvSemChat = porti.cartaoAviso(vFake, {
        id: 'av-duv-sem', titulo: 'Dúvida da rotina', detalhe: 'Sem conversa ainda.', gravidade: 'atencao',
        origem_tipo: 'sistema', origem_id: 'duvida-99999', rota_destino: '/#duvidas', lido: false, criado_em: agoraS,
      });
      assert.equal(elDuvSemChat.querySelector('[data-abrir-sessao]'), null);
      const btDuvSem = elDuvSemChat.querySelector('[data-abrir-vista="porti"]');
      assert.ok(btDuvSem);
      btDuvSem.dispatch('click');
      assert.deepEqual(navegadas[navegadas.length - 1], { vista: 'porti', subvista: 'duvidas' });
    } finally {
      off1();
      off2();
    }
  });

  test('resolverDestinoAviso trata hashes legados (/#duvidas, /#agendados, /#subir), sessao enriquecida e nunca manda conversa_id numérico cru', () => {
    assert.deepEqual(
      porti.resolverDestinoAviso({ rota_destino: '/#duvidas' }),
      { tipo: 'vista', vista: 'porti', subvista: 'duvidas', rotulo: 'Abrir Dúvidas', rota: '/#duvidas' },
    );
    assert.deepEqual(
      porti.resolverDestinoAviso({ rota_destino: '/#agendados' }),
      { tipo: 'vista', vista: 'agenda', subvista: 'agendados', rotulo: 'Abrir Agendados', rota: '/#agendados' },
    );
    assert.deepEqual(
      porti.resolverDestinoAviso({ rota_destino: '/#subir' }),
      { tipo: 'vista', vista: 'subir', subvista: null, rotulo: 'Abrir Subir', rota: '/#subir' },
    );
    assert.deepEqual(
      porti.resolverDestinoAviso({ rota_destino: '/#duvidas', origem_id: 'duvida-42', sessao: 'uuid-duv-42' }),
      {
        tipo: 'sessao',
        sessao: 'uuid-duv-42',
        rotulo: 'Abrir chat',
        rota: '/#duvidas',
        secundario: { tipo: 'vista', vista: 'porti', subvista: 'duvidas', rotulo: 'Abrir Dúvidas', rota: '/#duvidas' },
      },
    );
    assert.deepEqual(
      porti.resolverDestinoAviso({ rota_destino: '/#duvidas', origem_id: 'concluida-77-179805', sessao: 'uuid-conc-77' }),
      { tipo: 'sessao', sessao: 'uuid-conc-77', rotulo: 'Abrir chat', rota: '/#duvidas' },
    );
    assert.deepEqual(
      porti.resolverDestinoAviso({ rota_destino: '/#agendados', origem_id: 'agendado-10', sessao: 'uuid-ag-10' }),
      {
        tipo: 'sessao',
        sessao: 'uuid-ag-10',
        rotulo: 'Abrir chat',
        rota: '/#agendados',
        secundario: { tipo: 'vista', vista: 'agenda', subvista: 'agendados', rotulo: 'Abrir Agendados', rota: '/#agendados' },
      },
    );
    assert.deepEqual(
      porti.resolverDestinoAviso({ rota_destino: '/conversas/104754', sessao: 'uuid-real-104754' }),
      { tipo: 'sessao', sessao: 'uuid-real-104754', rotulo: 'Abrir conversa', rota: '/conversas/104754' },
    );
    // Sem UUID resolvido na memória, conversa_id numérico cru não vira destino 404
    assert.equal(porti.resolverDestinoAviso({ rota_destino: '', conversa_id: 987654 }), null);
    // Fallback por origem_id contra estado.sessoes / estado.orqDuvidas quando o payload não traz sessao
    const prevSessoes = new Map(E.estado.sessoes);
    const prevDuv = E.estado.orqDuvidas;
    try {
      E.estado.sessoes.set('uuid-mem-55', { sessao: 'uuid-mem-55', orq: { conversa_id: 55 } });
      E.estado.orqDuvidas = [{ id: 88, conversa_id: 55 }];
      assert.equal(porti.resolverSessaoDoAviso({ origem_id: 'concluida-55-12345' }), 'uuid-mem-55');
      assert.equal(porti.resolverSessaoDoAviso({ origem_id: 'duvida-88' }), 'uuid-mem-55');
      assert.equal(porti.resolverSessaoDoAviso({ origem_id: 'fiscal-acao-88' }), 'uuid-mem-55');
    } finally {
      E.estado.sessoes.clear();
      for (const [k, v] of prevSessoes) E.estado.sessoes.set(k, v);
      E.estado.orqDuvidas = prevDuv;
    }
  });

  test('Marcar todos como lidos pergunta antes e marca todos, atencao e critico inclusive; individual segue por ids', async () => {
    const chamadas = [];
    const agoraS = Math.floor(Date.now() / 1000) - 300;
    let listaServidor = [
      { id: 'i1', titulo: 'Info 1', detalhe: 'ok', gravidade: 'info', lido: false, lido_em: null, criado_em: agoraS, atualizado_em: agoraS },
      { id: 'a1', titulo: 'Atenção 1', detalhe: 'cuidado', gravidade: 'atencao', lido: false, lido_em: null, criado_em: agoraS - 1, atualizado_em: agoraS - 1 },
      { id: 'c1', titulo: 'Crítico 1', detalhe: 'grave', gravidade: 'critico', lido: false, lido_em: null, criado_em: agoraS - 2, atualizado_em: agoraS - 2 },
      { id: 'i2', titulo: 'Info 2', detalhe: 'ok 2', gravidade: 'info', lido: false, lido_em: null, criado_em: agoraS - 3, atualizado_em: agoraS - 3 },
    ];
    globalThis.fetch = async (url, opc = {}) => {
      const u = new URL(String(url), 'http://x');
      const metodo = (opc.method || 'GET').toUpperCase();
      const corpo = opc.body ? JSON.parse(opc.body) : null;
      chamadas.push({ metodo, caminho: u.pathname, busca: Object.fromEntries(u.searchParams), corpo });
      if (u.pathname === '/api/v1/por-ti/avisos') {
        return new Response(JSON.stringify({
          ok: true,
          itens: listaServidor.filter((x) => !x.lido),
          contadores: { nao_lidos_total: listaServidor.filter((x) => !x.lido).length, nao_lidos_rotinas: 0, nao_lidos_criticos: listaServidor.filter((x) => !x.lido && x.gravidade === 'critico').length, atualizado_em: agoraS },
          proximo_cursor: null,
        }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      if (u.pathname === '/api/v1/por-ti/avisos/marcar-lidos') {
        const alvo = listaServidor.filter((a) => !a.lido && (corpo.ids ? corpo.ids.includes(a.id) : corpo.filtro === 'nao_lidos'));
        for (const a of alvo) { a.lido = true; a.lido_em = agoraS; }
        const rest = listaServidor.filter((x) => !x.lido);
        return new Response(JSON.stringify({
          ok: true,
          marcados: alvo.length,
          contadores: { nao_lidos_total: rest.length, nao_lidos_rotinas: 0, nao_lidos_criticos: rest.filter((x) => x.gravidade === 'critico').length, atualizado_em: agoraS },
        }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response(JSON.stringify({ ok: true, duvidas: [], envios: [] }), { status: 200, headers: { 'content-type': 'application/json' } });
    };

    const v = criarVistaPorTiFalsa();
    v.n3aAvisoDesfazerMs = 0;
    try {
      porti.ligar(v);
      await porti.carregar(v, true);
      await assentar();

      // Conferir query params enviados na busca inicial
      const getAv = chamadas.find((c) => c.caminho === '/api/v1/por-ti/avisos');
      assert.equal(getAv.busca.filtro, 'nao_lidos');
      assert.equal(getAv.busca.limite, '50');
      // sem `area`: com ela o servidor esconde todo aviso sem área (segurança, sistema, agenda, app)
      assert.equal('area' in getAv.busca, false, 'a lista de avisos é da pessoa, não da área ativa');
      assert.doesNotMatch(porti.urlAvisos({ filtro: 'todos', area: 'trabalho' }), /area=/);

      const marcacoes = () => chamadas.filter((c) => c.caminho === '/api/v1/por-ti/avisos/marcar-lidos').map((c) => c.corpo);
      const pergunta = () => document.querySelector('dialog[open]');

      // um a um, o crítico inclusive
      v.corpo.querySelector('article[data-aviso="c1"]').querySelector('[data-acao="aviso-lido"]').dispatch('click');
      await assentar();
      assert.deepEqual(marcacoes(), [{ ids: ['c1'] }]);
      assert.equal(listaServidor.find((x) => x.id === 'c1').lido, true);

      // "Marcar todos como lidos" pergunta com a contagem; cancelar não manda nada
      const btTodos = v.corpo.querySelector('[data-acao="avisos-lidos"]');
      assert.ok(btTodos, 'botão Marcar todos visível quando há não lidos');
      btTodos.dispatch('click');
      await assentar();
      assert.match(pergunta().textContent, /Marcar 3 avisos como lidos\?/);
      assert.match(pergunta().textContent, /Inclui os de atenção\. Não dá para desfazer\./);
      pergunta().close();
      await assentar();
      assert.equal(marcacoes().length, 1, 'cancelar não manda nada');

      // confirmar zera tudo num pedido só
      v.corpo.querySelector('[data-acao="avisos-lidos"]').dispatch('click');
      await assentar();
      pergunta().querySelector('[data-confirmar]').dispatch('click');
      await assentar(12);
      assert.deepEqual(marcacoes().at(-1), { filtro: 'nao_lidos' });
      assert.equal(marcacoes().length, 2);
      assert.equal(listaServidor.filter((x) => !x.lido).length, 0, 'atenção inclusive');
      assert.equal(v.corpo.querySelectorAll('article.n3a-aviso').length, 0);
      assert.equal(v.corpo.querySelector('[data-acao="avisos-lidos"]'), null, 'sem não lidos o botão some');
    } finally {
      v.raiz.remove();
    }
  });

  /** Servidor de mentira com 60 avisos em 2 páginas; a página seguinte só responde quando o teste solta. */
  function servidorDeDuasPaginas() {
    const agoraS = Math.floor(Date.now() / 1000) - 600;
    const todos = Array.from({ length: 60 }, (_, i) => ({
      id: `p-${String(i + 1).padStart(3, '0')}`, titulo: `Aviso ${i + 1}`, detalhe: '', gravidade: 'info',
      origem_tipo: 'sistema', lido: false, lido_em: null, criado_em: agoraS - i, atualizado_em: agoraS - i,
    }));
    const ctx = { todos, pedidos: [], soltar: null };
    const resp = (corpo) => new Response(JSON.stringify(corpo), { status: 200, headers: { 'content-type': 'application/json' } });
    const contadores = { nao_lidos_total: 60, nao_lidos_rotinas: 0, nao_lidos_criticos: 0, atualizado_em: agoraS };
    globalThis.fetch = async (url) => {
      const u = new URL(String(url), 'http://x');
      if (u.pathname !== '/api/v1/por-ti/avisos') return resp({ ok: true, duvidas: [], envios: [] });
      const cursor = u.searchParams.get('cursor');
      const limite = Number(u.searchParams.get('limite'));
      const filtro = u.searchParams.get('filtro');
      ctx.pedidos.push({ cursor, limite, filtro });
      if (cursor) {
        await new Promise((r) => { ctx.soltar = r; });
        return resp({ ok: true, itens: todos.slice(50), contadores, proximo_cursor: null });
      }
      return resp({ ok: true, itens: todos.slice(0, limite), contadores, proximo_cursor: limite < todos.length ? 'aabb' : null });
    };
    return ctx;
  }

  test('Carregar mais não fica preso quando uma recarga chega no meio: ela espera a página e roda depois', async () => {
    const srv = servidorDeDuasPaginas();
    const v = criarVistaPorTiFalsa();
    v.n3aAvisoDesfazerMs = 0;
    try {
      porti.ligar(v);
      await porti.carregar(v, true);
      await assentar();
      assert.equal(v.n3a.dados.avisos.length, 50);
      assert.equal(v.n3a.avisosCursor, 'aabb');

      const pMais = porti.carregarAvisos(v, { mais: true });
      await assentar();
      assert.ok(v.n3a.avisosMaisSeq > 0, 'página seguinte em voo');
      const btVoando = v.corpo.querySelector('[data-acao="avisos-mais"]');
      assert.equal(btVoando.textContent, 'Carregando…');
      assert.equal(btVoando.disabled, true);
      assert.equal(await porti.carregarAvisos(v, { mais: true }), false, 'segundo clique não dispara outro pedido');

      // a recarga (os 10 s da vista ou o evento por_ti.aviso) chega com a página seguinte ainda em voo
      const primeirasAntes = srv.pedidos.filter((p) => !p.cursor).length;
      await porti.carregar(v, true);
      await assentar();
      assert.equal(srv.pedidos.filter((p) => !p.cursor).length, primeirasAntes, 'a recarga não atropelou a página seguinte');
      assert.equal(v.n3a.avisosRecargaPendente, true);
      assert.ok(v.n3a.avisosMaisSeq > 0);

      srv.soltar();
      assert.equal(await pMais, true);
      await assentar(12);
      assert.equal(v.n3a.avisosMaisSeq, 0, 'a marca de "Carregando…" foi desligada');
      assert.equal(v.n3a.avisosRecargaPendente, false);
      assert.equal(v.n3a.dados.avisos.length, 60, 'a página seguinte entrou na lista');
      const ult = srv.pedidos.at(-1);
      assert.equal(ult.cursor, null, 'a recarga adiada rodou depois da página');
      assert.equal(ult.limite, 60, 'e pediu o que a pessoa já tinha na tela, não só os 50 primeiros');
      assert.equal(v.corpo.querySelector('[data-acao="avisos-mais"]'), null, 'fim da lista: sem botão');
    } finally {
      if (srv.soltar) srv.soltar();
      v.raiz.remove();
    }
  });

  test('Trocar de filtro com a página seguinte em voo descarta a página velha e solta o botão', async () => {
    const srv = servidorDeDuasPaginas();
    const v = criarVistaPorTiFalsa();
    v.n3aAvisoDesfazerMs = 0;
    try {
      porti.ligar(v);
      await porti.carregar(v, true);
      await assentar();
      const pMais = porti.carregarAvisos(v, { mais: true });
      await assentar();
      assert.ok(v.n3a.avisosMaisSeq > 0);

      v.corpo.querySelector('[data-filtro="todos"]').dispatch('click');
      await assentar();
      assert.equal(v.n3a.avisosMaisSeq, 0, 'a troca de filtro desliga a marca na hora');
      assert.equal(v.n3a.filtroAvisos, 'todos');
      assert.equal(srv.pedidos.at(-1).filtro, 'todos');
      assert.equal(v.n3a.dados.avisos.length, 50);

      srv.soltar();
      assert.equal(await pMais, false, 'a página do filtro antigo é descartada');
      await assentar();
      assert.equal(v.n3a.dados.avisos.length, 50, 'a lista do filtro novo não recebe itens do antigo');
      const bt = v.corpo.querySelector('[data-acao="avisos-mais"]');
      assert.equal(bt.textContent, 'Carregar mais avisos');
      assert.ok(!bt.disabled, 'botão solto');
    } finally {
      if (srv.soltar) srv.soltar();
      v.raiz.remove();
    }
  });

  test('Sino: com o contador do servidor conta os não lidos da pessoa, não a página nem o filtro da tela', async () => {
    const lemb = await import(js('lazy/n3a-lembrete.js'));
    const agoraS = Math.floor(Date.now() / 1000) - 600;
    const todos = Array.from({ length: 56 }, (_, i) => ({
      id: `s-${String(i + 1).padStart(3, '0')}`, titulo: `Aviso ${i + 1}`, detalhe: '',
      gravidade: i < 3 ? 'atencao' : 'info', origem_tipo: 'sistema', lido: false, lido_em: null,
      criado_em: agoraS - i, atualizado_em: agoraS - i,
    }));
    const naoLidos = () => todos.filter((a) => !a.lido);
    let comContador = true;
    const contadores = () => ({ nao_lidos_total: naoLidos().length, nao_lidos_rotinas: 0, nao_lidos_criticos: 0, atualizado_em: agoraS });
    const resp = (corpo) => new Response(JSON.stringify(corpo), { status: 200, headers: { 'content-type': 'application/json' } });
    globalThis.fetch = async (url, opc = {}) => {
      const u = new URL(String(url), 'http://x');
      if (u.pathname === '/api/v1/por-ti/avisos/marcar-lidos') {
        const { ids } = JSON.parse(opc.body);
        for (const a of todos) if (ids.includes(a.id)) { a.lido = true; a.lido_em = agoraS; }
        return resp({ ok: true, marcados: ids.length, ...(comContador ? { contadores: contadores() } : {}) });
      }
      if (u.pathname !== '/api/v1/por-ti/avisos') return resp({ ok: true, duvidas: [], envios: [] });
      const filtro = u.searchParams.get('filtro');
      const lista = naoLidos().filter((a) => filtro !== 'precisa_de_ti' || a.gravidade !== 'info');
      const limite = Number(u.searchParams.get('limite'));
      return resp({
        ok: true,
        itens: lista.slice(0, limite),
        ...(comContador ? { contadores: contadores() } : {}),
        proximo_cursor: limite < lista.length ? 'aabb' : null,
      });
    };
    const v = criarVistaPorTiFalsa();
    v.n3aAvisoDesfazerMs = 0;
    let v2 = null;
    try {
      E.estado.orqAvisos = [];
      porti.ligar(v);
      await porti.carregar(v, true);
      await assentar();
      assert.equal(v.n3a.dados.avisos.length, 50, 'só a primeira página na tela');
      assert.equal(E.estado.n3aPorTiAvisos, null, 'com contador do servidor a página carregada não vai para o sino');
      assert.equal(E.estado.n3aPorTi.avisos, 56);
      assert.equal(lemb.contarAvisosSinoUnificado(), 56, 'sino = não lidos da pessoa, como a aba');
      assert.equal(v.abas.get('avisos').cont.textContent, '56');

      v.corpo.querySelector('[data-filtro="precisa_de_ti"]').dispatch('click');
      await assentar();
      assert.equal(v.n3a.dados.avisos.length, 3);
      assert.equal(lemb.contarAvisosSinoUnificado(), 56, 'trocar de filtro não mexe no sino');

      v.corpo.querySelector('article[data-aviso="s-001"]').querySelector('[data-acao="aviso-lido"]').dispatch('click');
      await assentar();
      assert.equal(todos[0].lido, true);
      assert.equal(lemb.contarAvisosSinoUnificado(), 55, 'marcar um como lido desce o sino na hora');
      assert.equal(v.abas.get('avisos').cont.textContent, '55');

      // servidor sem contador: a lista carregada segue indo para o sino, com dedupe por id contra orqAvisos
      comContador = false;
      v2 = criarVistaPorTiFalsa();
      v2.n3aAvisoDesfazerMs = 0;
      porti.ligar(v2);
      await porti.carregar(v2, true);
      await assentar();
      assert.equal(v2.n3a.dados.avisos.length, 50);
      assert.ok(Array.isArray(E.estado.n3aPorTiAvisos), 'sem contador, vai a lista');
      E.estado.orqAvisos = [{ id: 's-010', titulo: 'Aviso 10', lido: false }];
      assert.equal(lemb.contarAvisosSinoUnificado(), 50, 'o mesmo aviso nas duas listas conta uma vez');
    } finally {
      E.estado.orqAvisos = [];
      v.raiz.remove();
      if (v2) v2.raiz.remove();
    }
  });

  test('Troca de filtro com mais de 200 na tela e recarga no meio: a lista nova não herda a do filtro antigo', async () => {
    const agoraS = Math.floor(Date.now() / 1000) - 600;
    // 600 avisos, metade lidos (achado M1 da revisão: buraco de 200 lidos e sem "Carregar mais")
    const todos = Array.from({ length: 600 }, (_, i) => ({
      id: `m-${String(i + 1).padStart(4, '0')}`, titulo: `Aviso ${i + 1}`, detalhe: '', gravidade: 'info', origem_tipo: 'sistema',
      lido: i % 2 === 1, lido_em: i % 2 === 1 ? agoraS : null, criado_em: agoraS - i, atualizado_em: agoraS - i,
    }));
    const ctx = { segurar: false, soltar: [] };
    const resp = (corpo) => new Response(JSON.stringify(corpo), { status: 200, headers: { 'content-type': 'application/json' } });
    globalThis.fetch = async (url) => {
      const u = new URL(String(url), 'http://x');
      if (u.pathname !== '/api/v1/por-ti/avisos') return resp({ ok: true, duvidas: [], envios: [] });
      const filtro = u.searchParams.get('filtro');
      const lista = filtro === 'nao_lidos' ? todos.filter((a) => !a.lido) : todos;
      const ini = Number(u.searchParams.get('cursor') || 0);
      const lim = Number(u.searchParams.get('limite'));
      if (ctx.segurar && filtro === 'todos' && !ini) await new Promise((r) => ctx.soltar.push(r));
      const fim = ini + lim;
      return resp({
        ok: true, itens: lista.slice(ini, fim), proximo_cursor: fim < lista.length ? String(fim) : null,
        contadores: { nao_lidos_total: 300, nao_lidos_rotinas: 0, nao_lidos_criticos: 0, atualizado_em: agoraS },
      });
    };
    const v = criarVistaPorTiFalsa();
    v.n3aAvisoDesfazerMs = 0;
    try {
      porti.ligar(v);
      await porti.carregar(v, true);
      await assentar();
      while (v.n3a.avisosCursor && v.n3a.dados.avisos.length < 300) {
        await porti.carregarAvisos(v, { mais: true });
        await assentar();
      }
      assert.equal(v.n3a.dados.avisos.length, 300, '300 não lidos na tela');

      ctx.segurar = true;
      v.corpo.querySelector('[data-filtro="todos"]').dispatch('click');
      await assentar();
      // a recarga periódica chega com a página 1 do filtro novo ainda em voo
      const pRec = porti.carregar(v, true);
      await assentar();
      ctx.segurar = false;
      for (const r of ctx.soltar.splice(0)) r();
      await pRec;
      await assentar(12);
      const ids = v.n3a.dados.avisos.map((a) => a.id);
      assert.deepEqual(ids, todos.slice(0, ids.length).map((a) => a.id), 'a lista de "Todos" é a do servidor, em ordem e sem buraco');
      assert.ok(ids.length <= 200, `sem cauda herdada do filtro antigo (${ids.length})`);
      assert.ok(v.n3a.avisosCursor, 'há cursor para o resto');
      assert.ok(v.corpo.querySelector('[data-acao="avisos-mais"]'), '"Carregar mais" à vista');
    } finally {
      ctx.segurar = false;
      for (const r of ctx.soltar.splice(0)) r();
      v.raiz.remove();
    }
  });

  test('fundirRecargaAvisos: até 200 carregados a recarga é a lista; acima disso a cauda já carregada fica', () => {
    const item = (n) => ({ id: `f-${String(n).padStart(4, '0')}`, atualizado_em: 100000 - n });
    const lista = (de, ate) => Array.from({ length: ate - de + 1 }, (_, i) => item(de + i));

    // poucos itens: a resposta substitui tudo e o cursor é o do servidor
    assert.deepEqual(porti.fundirRecargaAvisos(lista(1, 80), lista(1, 80), 'c80', 'c-velho'), { avisos: lista(1, 80), cursor: 'c80' });
    assert.deepEqual(porti.fundirRecargaAvisos(lista(1, 80), lista(1, 30), null, 'c-velho'), { avisos: lista(1, 30), cursor: null });

    // 260 carregados, o servidor devolve só os 200 mais recentes (2 novos no topo): os 62 do fim ficam, com o cursor deles
    const frescos = [{ id: 'f-novo-b', atualizado_em: 100002 }, { id: 'f-novo-a', atualizado_em: 100001 }, ...lista(1, 198)];
    const fundida = porti.fundirRecargaAvisos(lista(1, 260), frescos, 'c200', 'c260');
    assert.equal(fundida.avisos.length, 262);
    assert.equal(fundida.cursor, 'c260');
    assert.deepEqual(fundida.avisos.slice(0, 3).map((a) => a.id), ['f-novo-b', 'f-novo-a', 'f-0001']);
    assert.deepEqual(fundida.avisos.slice(199, 202).map((a) => a.id), ['f-0198', 'f-0199', 'f-0200']);
    assert.equal(new Set(fundida.avisos.map((a) => a.id)).size, 262, 'sem item repetido');

    // aviso da cauda que subiu (marcado como lido muda atualizado_em) não aparece duas vezes
    const subiu = [{ id: 'f-0250', atualizado_em: 100005 }, ...lista(1, 199)];
    const f2 = porti.fundirRecargaAvisos(lista(1, 260), subiu, 'c199', 'c260');
    assert.equal(f2.avisos.filter((a) => a.id === 'f-0250').length, 1);
    assert.equal(f2.avisos[0].id, 'f-0250');

    // o servidor ficou sem mais páginas: a lista é só a resposta
    assert.deepEqual(porti.fundirRecargaAvisos(lista(1, 260), lista(1, 120), null, 'c260'), { avisos: lista(1, 120), cursor: null });
  });

  test('ajustarVerMaisAvisos esconde o "Ver mais" quando o detalhe cabe nas 3 linhas e mostra quando corta', () => {
    const cartao = (clientHeight, scrollHeight, acao = 'aviso-expandir') => {
      const bt = { hidden: false, getAttribute: (n) => (n === 'data-acao' ? acao : null) };
      return { det: { clientHeight, scrollHeight, nextElementSibling: bt }, bt };
    };
    const cabe = cartao(59, 59);
    const corta = cartao(59, 117);
    const semLayout = cartao(0, 0);
    const outroBotao = cartao(59, 59, 'aviso-lido');
    const raiz = { querySelectorAll: (sel) => (sel === '.n3a-aviso-det.truncado' ? [cabe.det, corta.det, semLayout.det, outroBotao.det] : []) };
    assert.equal(porti.ajustarVerMaisAvisos(raiz), 2, 'só mede quem tem layout e botão de expandir');
    assert.equal(cabe.bt.hidden, true, 'tela larga: o texto cabe, o botão some');
    assert.equal(corta.bt.hidden, false, 'celular: o texto corta, o botão fica');
    assert.equal(semLayout.bt.hidden, false, 'sem layout vale a conta de detalheEhLongo');
    assert.equal(outroBotao.bt.hidden, false);
    assert.equal(porti.ajustarVerMaisAvisos(null), 0);
  });

  test('Mock n3a-servidor.mjs + paginação com cursor/limite (>50) e filtros no contrato C6', async () => {
    const sim = criarServidorN3a();
    const base = await sim.escutar(0, '127.0.0.1');
    const tok = sim.credenciais.token;
    const v = criarVistaPorTiFalsa();
    v.n3aAvisoDesfazerMs = 0;
    try {
      const agoraS = Math.floor(Date.now() / 1000);
      const seed = [];
      for (let i = 1; i <= 65; i++) {
        seed.push({
          id: `av-${String(i).padStart(3, '0')}`,
          titulo: `Aviso ${i}`,
          detalhe: i === 1 ? 'Detalhe comprido '.repeat(14) : `Detalhe ${i}`,
          gravidade: i === 1 ? 'critico' : i === 2 ? 'atencao' : 'info',
          categoria: 'rotina',
          origem_tipo: i % 2 === 0 ? 'pessoa' : 'rotina',
          rota_destino: `/conversas/s-${i}`,
          criado_em: agoraS - i * 10,
          atualizado_em: agoraS - i * 10,
          lido: i > 60,
        });
      }
      const rSeed = await fetchOrig(`${base}/_n3a/avisos`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ itens: seed }),
      });
      assert.equal(rSeed.status, 200);

      // Conferir contrato real do mock: itens, contadores, proximo_cursor, criado_em numérico em segundos
      const p1 = await (await fetchOrig(`${base}/api/v1/por-ti/avisos?filtro=nao_lidos&limite=50`, { headers: { Authorization: `Bearer ${tok}` } })).json();
      assert.equal(p1.ok, true);
      assert.equal(p1.itens.length, 50);
      assert.equal(typeof p1.itens[0].criado_em, 'number');
      assert.equal(p1.itens[0].rota_destino, '/conversas/s-1');
      assert.equal(p1.itens[0].gravidade, 'critico');
      assert.equal(p1.contadores.nao_lidos_total, 60);
      assert.equal(p1.contadores.nao_lidos_criticos, 1);
      assert.ok(typeof p1.proximo_cursor === 'string' && p1.proximo_cursor.length >= 4);

      // Mesmo contrato do servidor real (c6_avisos.rs): sem `filtro` vale `todos`; com `area` só passa aviso
      // daquela área, e os sem área (todos os deste seed, como segurança/sistema/agenda/app) ficam de fora.
      const pegar = async (busca) => {
        const r = await fetchOrig(`${base}/api/v1/por-ti/avisos${busca}`, { headers: { Authorization: `Bearer ${tok}` } });
        return { status: r.status, corpo: await r.json() };
      };
      const semFiltro = await pegar('?limite=200');
      assert.equal(semFiltro.corpo.itens.length, 65, 'sem filtro: todos, lidos e não lidos');
      const comArea = await pegar('?filtro=todos&area=trabalho');
      assert.equal(comArea.corpo.itens.length, 0, 'com area: aviso sem área não vem');
      assert.equal(comArea.corpo.contadores.nao_lidos_total, 60, 'os contadores seguem da pessoa inteira');
      assert.equal((await pegar('?area=a%20b')).status, 400);
      assert.equal((await pegar('?filtro=qualquer')).status, 400);
      assert.equal((await pegar('?limite=abc')).status, 400);
      assert.equal((await pegar('?cursor=zz')).status, 400);
      const p2 = await pegar(`?filtro=nao_lidos&limite=50&cursor=${p1.proximo_cursor}`);
      assert.equal(p2.corpo.itens.length, 10);
      assert.equal(p2.corpo.proximo_cursor, null);
      assert.equal(new Set([...p1.itens, ...p2.corpo.itens].map((a) => a.id)).size, 60, 'páginas sem item repetido');

      // Agora testa o carregamento e "Carregar mais avisos" via n3a-porti.js contra o servidor simulado
      apiMod.definirToken(tok);
      globalThis.fetch = (u, o = {}) => fetchOrig(String(u).startsWith('/') ? base + u : u, o);
      porti.ligar(v);
      await porti.carregar(v, true);
      await assentar();

      assert.equal(v.n3a.dados.avisos.length, 50, '1ª página carrega 50');
      assert.ok(v.n3a.avisosCursor, 'tem proximo_cursor');
      assert.equal(v.abas.get('avisos').cont.textContent, '60', 'contador da aba vem de contadores.nao_lidos_total');
      const btMais = v.corpo.querySelector('[data-acao="avisos-mais"]');
      assert.ok(btMais, 'botão Carregar mais avisos visível');

      btMais.dispatch('click');
      for (let i = 0; i < 40 && v.n3a.dados.avisos.length < 60; i++) await new Promise((r) => setTimeout(r, 15));
      assert.equal(v.n3a.dados.avisos.length, 60, '2ª página soma os 10 restantes');
      assert.equal(v.n3a.avisosCursor, null, 'fim da lista zera cursor');
      assert.equal(v.corpo.querySelector('[data-acao="avisos-mais"]'), null);

      // Trocar filtro para "precisa_de_ti" consulta servidor com filtro=precisa_de_ti
      v.corpo.querySelector('[data-filtro="precisa_de_ti"]').dispatch('click');
      for (let i = 0; i < 40 && v.n3a.dados.avisos.length !== 2; i++) await new Promise((r) => setTimeout(r, 15));
      assert.deepEqual(v.n3a.dados.avisos.map((a) => a.id), ['av-001', 'av-002']);

      // Trocar filtro para "todos" traz os 50 iniciais (com os lidos depois do cursor)
      v.corpo.querySelector('[data-filtro="todos"]').dispatch('click');
      for (let i = 0; i < 40 && v.n3a.dados.avisos.length !== 50; i++) await new Promise((r) => setTimeout(r, 15));
      assert.ok(v.n3a.avisosCursor, 'todos com 65 itens pagina além dos 50');
    } finally {
      v.raiz.remove();
      apiMod.definirToken(null);
      globalThis.fetch = fetchOrig;
      await sim.fechar();
    }
  });
});

describe('P0-2 · Aviso de versão nova + Recarregar PWA (n3a-pwa.js)', () => {
  beforeEach(() => logarPessoa());

  function criarCascaMenu() {
    const ws = document.createElement('div');
    ws.id = 'workspace';
    const fg = document.createElement('div');
    fg.id = 'faixa-global';
    ws.append(fg);
    const btPessoa = document.createElement('button');
    btPessoa.id = 'bt-pessoa';
    btPessoa.setAttribute('aria-expanded', 'true');
    const menu = document.createElement('div');
    menu.id = 'menu-pessoa';
    const btConta = document.createElement('button');
    btConta.id = 'bt-conta-menu';
    btConta.textContent = 'Conta e preferências';
    const btSair = document.createElement('button');
    btSair.id = 'bt-sair';
    btSair.textContent = 'Sair';
    menu.append(btConta, btSair);
    const sc = document.createElement('script');
    sc.setAttribute('src', '/ativos/1111222233334444/js/main.js');
    document.documentElement.append(sc);
    document.body.append(ws, btPessoa, menu);
    return { ws, fg, btPessoa, menu, btConta, btSair, sc };
  }

  test('fluxo-aberto consulta api.atual(), mostra banner quando versao_ativos muda e recarrega ao clicar', async () => {
    const dom = criarCascaMenu();
    const recOrig = pwa.acoesPagina.recarregar;
    let recargas = 0;
    let versaoServidor = '1111222233334444';
    let consultas = 0;
    pwa.acoesPagina.recarregar = () => { recargas++; };
    globalThis.fetch = async (url) => {
      if (String(url) === '/api/v1/sessao-web/atual') {
        consultas++;
        return new Response(JSON.stringify({ ok: true, versao_ativos: versaoServidor }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } });
    };
    try {
      assert.equal(pwa.versaoPagina(document, 'file:///sem-versao/n3a-pwa.js'), '1111222233334444');
      // 1) Mesma versão em fluxo-aberto -> sem banner
      E.emitir('fluxo-aberto');
      await assentar();
      assert.equal(consultas, 1);
      assert.equal(document.getElementById('faixa-atualizacao'), null);

      // 2) Versão mudou -> mostra banner discreto "O CorpPane foi atualizado" com botão "Recarregar"
      versaoServidor = 'aaaabbbbccccdddd';
      E.emitir('fluxo-aberto');
      await assentar();
      assert.equal(consultas, 2);
      const faixa = document.getElementById('faixa-atualizacao');
      assert.ok(faixa && !faixa.hidden, 'banner aparece');
      assert.match(faixa.textContent, /O CorpPane foi atualizado/);
      assert.equal(faixa.getAttribute('data-versao-nova'), 'aaaabbbbccccdddd');
      const btRec = faixa.querySelector('[data-acao="recarregar-atualizacao"]');
      assert.equal(btRec.textContent, 'Recarregar');
      btRec.dispatch('click');
      assert.equal(recargas, 1, 'clicar em Recarregar recarrega a página');

      // 3) Dispensar esconde para esta versão, mas nova versão posterior reaparece
      faixa.querySelector('[data-acao="dispensar-atualizacao"]').dispatch('click');
      assert.equal(faixa.hidden, true);
      E.emitir('fluxo-aberto');
      await assentar();
      assert.equal(faixa.hidden, true, 'não reaparece para versão já dispensada');
      versaoServidor = '9999888877776666';
      E.emitir('fluxo-aberto');
      await assentar();
      assert.equal(faixa.hidden, false, 'reaparece quando sai outra versão ainda mais nova');

      // 3b) o servidor voltou para a versão desta aba (atualização desfeita): não há o que recarregar
      versaoServidor = '1111222233334444';
      E.emitir('fluxo-aberto');
      await assentar();
      assert.equal(faixa.hidden, true, 'some quando a versão do servidor volta a ser a da página');
      versaoServidor = '9999888877776666';
      E.emitir('fluxo-aberto');
      await assentar();
      assert.equal(faixa.hidden, false);

      // 4) estado-limpo remove o banner
      E.emitir('estado-limpo');
      assert.equal(document.getElementById('faixa-atualizacao'), null);
    } finally {
      pwa.acoesPagina.recarregar = recOrig;
      dom.ws.remove();
      dom.btPessoa.remove();
      dom.menu.remove();
      dom.sc.remove();
    }
  });

  test('modo PWA/celular injeta "Recarregar a página" no #menu-pessoa (antes de Sair); desktop comum não', () => {
    const dom = criarCascaMenu();
    const recOrig = pwa.acoesPagina.recarregar;
    let recargas = 0;
    pwa.acoesPagina.recarregar = () => { recargas++; };
    try {
      const winDesktop = { matchMedia: () => ({ matches: false }) };
      assert.equal(pwa.ehModoAppOuCelular(winDesktop, {}), false);
      assert.equal(pwa.injetarRecarregarMenuPessoa({ doc: document, win: winDesktop, nav: {} }), null);
      assert.equal(document.getElementById('bt-recarregar-menu'), null);

      // PWA standalone
      const winPwa = { matchMedia: (q) => ({ matches: q === '(display-mode: standalone)' }) };
      assert.equal(pwa.ehModoAppOuCelular(winPwa, {}), true);
      const bt = pwa.injetarRecarregarMenuPessoa({ doc: document, win: winPwa, nav: {} });
      assert.ok(bt);
      assert.equal(bt.textContent, 'Recarregar a página');
      assert.equal(bt.getAttribute('role'), 'menuitem');
      const filhos = [...dom.menu.childNodes].map((n) => n.id);
      assert.deepEqual(filhos, ['bt-conta-menu', 'bt-recarregar-menu', 'bt-sair']);
      // Idempotência
      assert.equal(pwa.injetarRecarregarMenuPessoa({ doc: document, win: winPwa, nav: {} }), bt);

      // Clique fecha menu e recarrega
      bt.dispatch('click');
      assert.equal(dom.menu.hidden, true);
      assert.equal(dom.btPessoa.getAttribute('aria-expanded'), 'false');
      assert.equal(recargas, 1);

      // iOS standalone e celular <= 720px também ativam
      assert.equal(pwa.ehModoAppOuCelular(winDesktop, { standalone: true }), true);
      assert.equal(pwa.ehModoAppOuCelular({ matchMedia: (q) => ({ matches: q === '(max-width: 720px)' }) }, {}), true);
    } finally {
      pwa.acoesPagina.recarregar = recOrig;
      dom.ws.remove();
      dom.btPessoa.remove();
      dom.menu.remove();
      dom.sc.remove();
    }
  });
});

describe('P0-4 UI · Ficha do funcionário e esforço persistent (n3b-equipe-ficha.js)', () => {
  beforeEach(() => logarPessoa('administrador'));

  test('ESFORCOS usa o contrato real do servidor (low..max + persistent), sem valores em PT, e preserva desconhecidos', () => {
    assert.deepEqual(
      ficha.ESFORCOS.map(([v]) => v),
      ['', 'low', 'medium', 'high', 'xhigh', 'max', 'persistent'],
    );
    const persist = ficha.ESFORCOS.find(([v]) => v === 'persistent');
    assert.equal(persist[1], 'Persistente');
    for (const errado of ['baixo', 'medio', 'alto']) {
      assert.ok(!ficha.ESFORCOS.some(([v]) => v === errado), `não pode enviar ${errado}`);
    }
    // Normaliza legado PT -> contrato EN sem perder o valor
    assert.equal(ficha.opcoesEsforco('alto').valor, 'high');
    assert.equal(ficha.opcoesEsforco('XHIGH').valor, 'xhigh');
    assert.equal(ficha.opcoesEsforco('persistent').valor, 'persistent');
    // Preserva dinamicamente valor desconhecido vindo do servidor
    const desc = ficha.opcoesEsforco('ultra_2027');
    assert.equal(desc.valor, 'ultra_2027');
    assert.ok(desc.opcoes.some(([v, r]) => v === 'ultra_2027' && r === 'ultra_2027'));
  });

  test('abrirFicha seleciona persistent e desconhecido sem resetar; o PATCH só leva esforço mudado; 400 do esforço marca o campo', async () => {
    const patches = [];
    const VALIDOS = ['low', 'medium', 'high', 'xhigh', 'max', 'persistent'];
    // como o backend P0-R1 (validar_esforco_opcional_equipe): ausente ou "" passa; fora da lista exata, 400
    globalThis.fetch = async (url, opc = {}) => {
      const u = new URL(String(url), 'http://x');
      if (opc.method === 'PATCH') {
        const corpo = JSON.parse(opc.body);
        patches.push({ caminho: u.pathname, corpo });
        const esf = corpo.esforco;
        if ((esf !== undefined && esf !== '' && !VALIDOS.includes(esf)) || u.pathname.endsWith('/dev-recusa')) {
          return new Response(JSON.stringify({ ok: false, erro: { codigo: 'entrada.invalida', mensagem: 'Esforço inválido: use low, medium, high, xhigh, max ou persistent.' } }), { status: 400, headers: { 'content-type': 'application/json' } });
        }
      }
      return new Response(JSON.stringify({ ok: true, itens: [] }), { status: 200, headers: { 'content-type': 'application/json' } });
    };
    const vFake = {
      equipe: { setores: [], projetos: [], funcionarios: [], bruto: { catalogo_modelos: [] } },
      async carregarEquipe() {},
    };

    // 1) Funcionário com esforço persistent vindo do servidor
    const dlg1 = await ficha.abrirFicha(vFake, {
      slug: 'dev-persist',
      nome: 'Dev Persistente',
      cargo: 'Engenharia',
      setorId: '',
      projetoId: '',
      motor: 'claude',
      modelo: 'opus',
      esforco: 'persistent',
      instrucoes: '',
      aparencia: null,
      versao: 'v1',
      bruto: {},
    });
    const sel1 = dlg1.querySelector('select[name="esforco"]');
    assert.equal(sel1.value, 'persistent', 'seleciona persistent ao abrir');
    dlg1.querySelector('[data-acao="salvar-ficha"]').dispatch('click');
    await assentar();
    assert.equal('esforco' in patches[0].corpo, false, 'esforço sem mudança não vai: o servidor mantém o guardado');
    assert.equal(patches[0].corpo.nome, 'Dev Persistente');

    // 2) Funcionário com esforço desconhecido futuro vindo do servidor não perde o valor
    const dlg2 = await ficha.abrirFicha(vFake, {
      slug: 'dev-futuro',
      nome: 'Dev Futuro',
      cargo: 'Pesquisa',
      setorId: '',
      projetoId: '',
      motor: 'claude',
      modelo: 'opus',
      esforco: 'adaptive_deep',
      instrucoes: '',
      aparencia: null,
      versao: 'v2',
      bruto: {},
    });
    const sel2 = dlg2.querySelector('select[name="esforco"]');
    assert.equal(sel2.value, 'adaptive_deep', 'preserva valor desconhecido sem resetar para vazio');
    assert.ok(sel2.querySelectorAll('option').some((o) => o.value === 'adaptive_deep'));
    dlg2.querySelector('[data-acao="salvar-ficha"]').dispatch('click');
    await assentar();
    assert.equal('esforco' in patches[1].corpo, false, 'o desconhecido fica à vista e não vai no PATCH (o servidor daria 400)');
    assert.equal(sel2.getAttribute('aria-invalid'), null, 'salvar o resto da ficha não deu 400');

    // 3) Selecionar xhigh na ficha envia xhigh (nunca "alto")
    const dlg3 = await ficha.abrirFicha(vFake, {
      slug: 'dev-xhigh',
      nome: 'Dev XHigh',
      cargo: 'Revisão',
      setorId: '',
      projetoId: '',
      motor: 'antigravity',
      modelo: 'gemini-4-neon',
      esforco: '',
      instrucoes: '',
      aparencia: null,
      versao: 'v3',
      bruto: {},
    });
    const sel3 = dlg3.querySelector('select[name="esforco"]');
    sel3.value = 'xhigh';
    dlg3.querySelector('[data-acao="salvar-ficha"]').dispatch('click');
    await assentar();
    assert.equal(patches[2].corpo.esforco, 'xhigh');

    // 4) legado em PT vindo do servidor aparece como o valor do contrato e vai, o que o atualiza
    assert.deepEqual(ficha.corpoPatchFicha({ nome: 'x', esforco: 'high' }, 'alto'), { nome: 'x', esforco: 'high' });
    assert.deepEqual(ficha.corpoPatchFicha({ nome: 'x', esforco: 'adaptive_deep' }, 'adaptive_deep'), { nome: 'x' });
    assert.deepEqual(ficha.corpoPatchFicha({ nome: 'x', esforco: '' }, null), { nome: 'x' });

    // 5) se o servidor recusar o esforço (400), o campo fica marcado e a ficha não fecha
    const dlg5 = await ficha.abrirFicha(vFake, {
      slug: 'dev-recusa', nome: 'Dev Recusa', cargo: '', setorId: '', projetoId: '', motor: 'claude', modelo: 'opus',
      esforco: '', instrucoes: '', aparencia: null, versao: 'v5', bruto: {},
    });
    const sel5 = dlg5.querySelector('select[name="esforco"]');
    sel5.value = 'max';
    dlg5.querySelector('[data-acao="salvar-ficha"]').dispatch('click');
    await assentar();
    assert.equal(patches.at(-1).corpo.esforco, 'max');
    assert.equal(sel5.getAttribute('aria-invalid'), 'true', '400 do esforço marca o campo');
    sel5.dispatch('change');
    assert.equal(sel5.getAttribute('aria-invalid'), null, 'trocar o esforço tira a marca');
  });
});

describe('Orçamento Faixa 1 e auditoria estática TW-16/PS-C4', () => {
  test('Faixa 1 <= 152.152 B (0 B acrescido), lazy <= 60 KiB e 0 violações', () => {
    const pac = medirPacote();
    const laz = medirModulosLazy();
    const aud = auditar();
    assert.ok(pac.gzip <= 152152, `Faixa 1 estourada: ${pac.gzip} B > 152152 B`);
    assert.equal(pac.dentro, true);
    assert.equal(laz.dentro, true);
    assert.deepEqual(aud.violacoes, []);
  });
});
