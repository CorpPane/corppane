// Tela /config/agentes + faixa global · redefinição gratuita de limite (banked reset):
// bloco próprio de política (desligado | alerta | chrome_automatico), sem reintroduzir blocoFila,
// selo/botão no cartão da conta, modal com ações via Chrome / confirmação manual / registro,
// e menção na faixa global quando todas as contas esgotam.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';

import { instalarDomFalso } from './dom-falso.mjs';
import { estado, limparEstado, emitir } from '../crates/servico/web/ativos/js/estado.js';
import { PainelAgentes, rotuloRedefinicao } from '../crates/servico/web/ativos/js/lazy/n4t-config-agentes.js';
import { ligarFaixaCota } from '../crates/servico/web/ativos/js/lazy/n4t-faixa-cota.js';

const clicar = (el) => el.dispatch('click');
const assentar = (ms = 30) => new Promise((r) => setTimeout(r, ms));

const AGENTES = [
  { provedor: 'claude', ligado: true, tipos_aceitos: ['login_assinatura', 'chave_api'], regra: 'so_propria' },
  { provedor: 'codex', ligado: true, tipos_aceitos: ['login_assinatura', 'chave_api'], regra: 'so_propria' },
  { provedor: 'antigravity', ligado: true, tipos_aceitos: ['login_assinatura'], regra: 'so_propria' },
];

async function montar({ contas, limites = [], fila = {} }) {
  const des = instalarDomFalso();
  const fetchOrig = globalThis.fetch;
  const chamadas = [];
  limparEstado();
  estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'membro', tipo_ator: 'pessoa' };
  estado.nos = [{ no: 'no-1', nome: 'srv-a', dono: 'ana', estado_conexao: 'conectado' }];
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    const metodo = (init.method || 'GET').toUpperCase();
    const corpo = init.body ? JSON.parse(init.body) : null;
    chamadas.push({ metodo, url: u, corpo });
    const mk = (obj, status = 200) => ({
      ok: status >= 200 && status < 300,
      status,
      headers: new Headers({ 'content-type': 'application/json' }),
      json: async () => obj,
    });
    if (u.includes('/api/v1/config/agentes/contas') && metodo === 'GET') {
      return mk({
        ok: true,
        contas,
        agentes: AGENTES,
        provedores_sem_prova_no_no: [],
        avisos_vigentes: { troca_automatica: 'v1', cobranca: 'v1', risco_time: 'r1' },
        fila: {
          troca_automatica: false,
          retornar_a_primaria: false,
          esperar_no_limite: false,
          estrategia: 'renova_primeiro',
          redefinicao_modo: 'alerta',
          redefinicao_chrome_sessao: '',
          itens: contas.map((c, i) => ({ conta_id: c.conta_id, posicao: i + 1, entra: true })),
          etag: 'et-fila-1',
          ...fila,
        },
      });
    }
    if (u.includes('/api/v1/agentes/limites')) {
      return mk({
        ok: true,
        contas: limites,
        sem_cota_total: false,
        redefinicao_modo: fila.redefinicao_modo || 'alerta',
        redefinicao_elegiveis_qtd: limites.filter((l) => l.redefinicao && l.redefinicao.suportada).length,
      });
    }
    if (u.includes('/api/v1/config/agentes/consumo')) return mk({ linhas: [], total: {} });
    if (u.includes('/redefinicao-limite') && metodo === 'POST') {
      const acao = corpo && corpo.acao;
      return mk({
        ok: true,
        acao,
        conta_id: 'ct-cl-1',
        provedor: 'claude',
        aplicada: acao === 'aplicar' || acao === 'confirmar_manual',
        disponivel: acao === 'verificar' || (acao === 'registrar_disponivel' && (corpo.quantidade || 0) > 0),
        estado: acao === 'aplicar' || acao === 'confirmar_manual' ? 'aplicada' : 'disponivel',
        detalhe: `OK ${acao}`,
        redefinicao: {
          suportada: true,
          suporta_chrome: true,
          url_uso: 'https://claude.ai/settings/usage',
          disponivel: acao === 'verificar' || (acao === 'registrar_disponivel' && (corpo.quantidade || 0) > 0),
          quantidade: acao === 'registrar_disponivel' ? (corpo.quantidade || 0) : (acao === 'verificar' ? 1 : 0),
          ultimo_estado: acao === 'aplicar' || acao === 'confirmar_manual' ? 'aplicada' : 'disponivel',
          ultima_aplicacao_em: acao === 'aplicar' || acao === 'confirmar_manual' ? 1790000000 : null,
        },
      });
    }
    return mk({ ok: true });
  };
  const raiz = document.createElement('div');
  document.body.append(raiz);
  const p = new PainelAgentes({
    aoMudar() {
      const nos = p.render();
      raiz.replaceChildren(...(Array.isArray(nos) ? nos : [nos]).filter(Boolean));
    },
  });
  p.aoMudar();
  await assentar(40);
  p.aoMudar();
  return {
    raiz,
    p,
    chamadas,
    fim() {
      p.zerar();
      raiz.remove();
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    },
  };
}

describe('/config/agentes · Redefinição gratuita de limite', () => {
  test('rotuloRedefinicao resume estados disponíveis, aplicada e impedimentos', () => {
    assert.equal(rotuloRedefinicao({ suportada: false }), '');
    assert.match(rotuloRedefinicao({ suportada: true, disponivel: true, quantidade: 2 }), /2 redefinições gratuitas/);
    assert.match(rotuloRedefinicao({ suportada: true, disponivel: false, ultimo_estado: 'conta_divergente' }), /outra conta/i);
    assert.match(rotuloRedefinicao({ suportada: true, disponivel: false, ultimo_estado: 'bloqueio_antirobo' }), /anti-robô/i);
    assert.match(rotuloRedefinicao({ suportada: true, disponivel: false, ultimo_estado: 'precisa_login' }), /Chrome/i);
  });

  test('blocoRedefinicao permite escolher chrome_automatico com confirmação e salva no PUT /fila sem reintroduzir salvar-fila', async () => {
    const t = await montar({
      contas: [
        { conta_id: 'ct-cl-1', apelido: 'Claude Pro', provedor: 'claude', tipo: 'login_assinatura', escopo_conta: 'pessoal', estado_conta: 'ativa', pode: { manter: true }, etag: 'e1' },
      ],
      limites: [],
    });
    try {
      assert.equal(t.raiz.querySelector('section[aria-label="Ordem de contingência no limite"]'), null, 'não reintroduz blocoFila');
      assert.equal(t.raiz.querySelector('[data-acao="salvar-fila"]'), null, 'não reintroduz botão Salvar ordem');

      const bloco = t.raiz.querySelector('[data-bloco="redefinicao-limite"]');
      assert.ok(bloco, 'bloco próprio de redefinição de limite visível');
      const seg = bloco.querySelector('[data-seg="fila-redefinicao"]');
      assert.ok(seg, 'segmentos de modo de redefinição visíveis');
      assert.equal(seg.querySelector('[data-valor="alerta"]').getAttribute('aria-checked'), 'true', 'padrão é alerta');
      assert.equal(bloco.querySelector('[data-bloco="redefinicao-chrome-sessao"]').hidden, true, 'sessão Chrome oculta em alerta');

      // Clicar em chrome_automatico abre confirmação.
      clicar(seg.querySelector('[data-valor="chrome_automatico"]'));
      await assentar(15);
      const dlgConf = document.body.querySelectorAll('dialog[open]').slice(-1)[0];
      assert.ok(dlgConf, 'diálogo de confirmação do modo automático aberto');
      clicar(dlgConf.querySelector('[data-acao="confirmar-ok"]') || dlgConf.querySelector('button.primario') || dlgConf.querySelector('button.perigo'));
      await assentar(20);

      assert.equal(seg.querySelector('[data-valor="chrome_automatico"]').getAttribute('aria-checked'), 'true');
      const blocoSess = bloco.querySelector('[data-bloco="redefinicao-chrome-sessao"]');
      assert.equal(blocoSess.hidden, false, 'campo de sessão Chrome aparece em chrome_automatico');
      const inpSess = bloco.querySelector('[data-campo="redefinicao-chrome-sessao"]');
      inpSess.value = 'chrome-casa';
      inpSess.dispatch('input');

      clicar(bloco.querySelector('[data-acao="salvar-redefinicao"]'));
      await assentar(30);
      const putFila = t.chamadas.find((c) => c.metodo === 'PUT' && c.url.endsWith('/api/v1/config/agentes/fila'));
      assert.ok(putFila, 'PUT /fila disparado');
      assert.equal(putFila.corpo.redefinicao_modo, 'chrome_automatico');
      assert.equal(putFila.corpo.redefinicao_chrome_sessao, 'chrome-casa');
    } finally {
      t.fim();
    }
  });

  test('cartão de conta Claude exibe selo, modal e aciona verificar/aplicar/manual/registrar; Antigravity esconde botões Chrome', async () => {
    const t = await montar({
      contas: [
        { conta_id: 'ct-cl-1', apelido: 'Claude 1', provedor: 'claude', tipo: 'login_assinatura', escopo_conta: 'pessoal', estado_conta: 'ativa', pode: { manter: true }, etag: 'e1' },
        { conta_id: 'ct-ag-1', apelido: 'AG 1', provedor: 'antigravity', tipo: 'login_assinatura', escopo_conta: 'pessoal', estado_conta: 'ativa', pode: { manter: true }, etag: 'e2' },
        { conta_id: 'ct-api-1', apelido: 'API 1', provedor: 'claude', tipo: 'chave_api', escopo_conta: 'pessoal', estado_conta: 'ativa', pode: { manter: true }, etag: 'e3' },
      ],
      limites: [
        {
          conta_id: 'ct-cl-1',
          grupos: [{ grupo_cota: 'padrao', estado_grupo: 'limitado_5h', livre: false, uso_5h_pct: 100, uso_semanal_pct: 40 }],
          redefinicao: {
            suportada: true,
            suporta_chrome: true,
            url_uso: 'https://claude.ai/settings/usage',
            nota: 'Reset for free em claude.ai/settings/usage',
            disponivel: true,
            quantidade: 1,
            ultimo_estado: 'disponivel',
          },
        },
        {
          conta_id: 'ct-ag-1',
          grupos: [{ grupo_cota: 'gemini', estado_grupo: 'limitado_5h', livre: false, uso_5h_pct: 100, uso_semanal_pct: 10 }],
          redefinicao: {
            suportada: true,
            suporta_chrome: false,
            url_uso: 'https://antigravity.google',
            nota: 'Antigravity ainda não expõe botão web de reset.',
            disponivel: false,
            quantidade: 0,
            ultimo_estado: 'desconhecido',
          },
        },
        {
          conta_id: 'ct-api-1',
          grupos: [],
          redefinicao: { suportada: false, suporta_chrome: false, disponivel: false, quantidade: 0 },
        },
      ],
    });
    try {
      const cardCl = t.raiz.querySelector('[data-conta="ct-cl-1"]');
      assert.ok(cardCl.querySelector('[data-redefinicao-selo="disponivel"]'), 'selo de redefinição disponível no Claude');
      const btCl = cardCl.querySelector('[data-acao="redefinicao-limite"]');
      assert.ok(btCl, 'botão Redefinir limite no cartão Claude');

      // Chave de API não mostra botão de redefinição.
      const cardApi = t.raiz.querySelector('[data-conta="ct-api-1"]');
      assert.equal(cardApi.querySelector('[data-acao="redefinicao-limite"]'), null, 'chave API sem botão de redefinição');

      // Abre modal do Claude e testa Conferir, Aplicar, Confirmar manual e Registrar.
      clicar(btCl);
      await assentar(15);
      const dlg = document.body.querySelectorAll('dialog[open]').slice(-1)[0];
      assert.ok(dlg, 'modal de redefinição aberto');
      const link = dlg.querySelector('[data-acao="redef-abrir-url"]');
      assert.ok(link && link.getAttribute('href') === 'https://claude.ai/settings/usage', 'link HTTPS oficial presente');
      assert.ok(dlg.querySelector('[data-acao="redef-verificar"]'), 'botão Conferir no Chrome');
      assert.ok(dlg.querySelector('[data-acao="redef-aplicar"]'), 'botão Aplicar via Chrome');
      assert.ok(dlg.querySelector('[data-acao="redef-confirmar-manual"]'), 'botão confirmar manual');

      clicar(dlg.querySelector('[data-acao="redef-verificar"]'));
      await assentar(30);
      clicar(dlg.querySelector('[data-acao="redef-aplicar"]'));
      await assentar(30);
      clicar(dlg.querySelector('[data-acao="redef-confirmar-manual"]'));
      await assentar(30);
      clicar(dlg.querySelector('[data-acao="redef-registrar"]'));
      await assentar(30);

      const acoes = t.chamadas
        .filter((c) => c.metodo === 'POST' && c.url.includes('/ct-cl-1/redefinicao-limite'))
        .map((c) => c.corpo.acao);
      assert.deepEqual(acoes, ['verificar', 'aplicar', 'confirmar_manual', 'registrar_disponivel']);
      clicar(dlg.querySelector('[data-acao="dialogo-fechar"]'));

      // Antigravity: sem botões Chrome, mas mantém confirmar_manual.
      const cardAg = t.raiz.querySelector('[data-conta="ct-ag-1"]');
      clicar(cardAg.querySelector('[data-acao="redefinicao-limite"]'));
      await assentar(15);
      const dlgAg = document.body.querySelectorAll('dialog[open]').slice(-1)[0];
      assert.equal(dlgAg.querySelector('[data-acao="redef-verificar"]'), null, 'Antigravity sem Conferir no Chrome');
      assert.equal(dlgAg.querySelector('[data-acao="redef-aplicar"]'), null, 'Antigravity sem Aplicar via Chrome');
      assert.ok(dlgAg.querySelector('[data-acao="redef-confirmar-manual"]'), 'Antigravity mantém confirmar manual');
    } finally {
      t.fim();
    }
  });

  test('faixa global de cota esgotada informa quando há contas elegíveis para redefinição gratuita', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    limparEstado();
    estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'membro', tipo_ator: 'pessoa' };
    const casca = document.createElement('div');
    casca.id = 'casca';
    casca.prepend = (...nos) => casca.append(...nos);
    document.body.append(casca);
    globalThis.fetch = async (url) => {
      if (String(url).includes('/api/v1/agentes/limites')) {
        return {
          ok: true,
          status: 200,
          headers: new Headers({ 'content-type': 'application/json' }),
          json: async () => ({
            ok: true,
            sem_cota_total: true,
            proxima_volta_em: Math.floor(Date.now() / 1000) + 3600,
            redefinicao_modo: 'alerta',
            redefinicao_elegiveis_qtd: 2,
          }),
        };
      }
      return { ok: true, status: 200, headers: new Headers(), json: async () => ({}) };
    };
    try {
      ligarFaixaCota();
      await assentar(40);
      const faixa = document.getElementById('n4t-faixa-cota');
      assert.ok(faixa && !faixa.hidden, 'faixa global visível');
      assert.match(faixa.textContent, /2 contas aceitam redefinição gratuita de limite/i);
    } finally {
      emitir('estado-limpo');
      casca.remove();
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });
});
