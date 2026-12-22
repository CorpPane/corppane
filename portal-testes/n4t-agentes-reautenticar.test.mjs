// Tela /config/agentes · reautenticação por máquina quando a conta está ativa em um nó e sem_login em outro.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';

import { instalarDomFalso } from './dom-falso.mjs';
import { estado, limparEstado } from '../crates/servico/web/ativos/js/estado.js';
import { PainelAgentes } from '../crates/servico/web/ativos/js/lazy/n4t-config-agentes.js';

const clicar = (el) => el.dispatch('click');
const assentar = (ms = 25) => new Promise((r) => setTimeout(r, ms));

const AGENTES = [
  { provedor: 'claude', ligado: true, tipos_aceitos: ['login_assinatura', 'chave_api'], regra: 'so_propria' },
];

async function montar(contas) {
  const des = instalarDomFalso();
  const fetchOrig = globalThis.fetch;
  limparEstado();
  estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
  estado.nos = [
    { no: 'no-vps', nome: 'vps-prod', dono: 'leo', estado_conexao: 'conectado' },
    { no: 'no-pc', nome: 'pc-principal-win', dono: 'leo', estado_conexao: 'conectado' },
    { no: 'no-extra', nome: 'outro-no', dono: 'leo', estado_conexao: 'conectado' },
  ];
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    const metodo = (init.method || 'GET').toUpperCase();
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
        avisos_vigentes: { cobranca: 'v1', risco_time: 'r1' },
      });
    }
    if (u.includes('/api/v1/agentes/limites')) return mk({ contas: [] });
    if (u.includes('/api/v1/config/agentes/regras')) return mk({ regras: [] });
    if (u.includes('/api/v1/config/agentes/consumo')) return mk({ linhas: [], total: {} });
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
    fim() {
      p.zerar();
      raiz.remove();
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    },
  };
}

describe('/config/agentes · reautenticação multi-nó', () => {
  test('conta ativa na VPS e sem_login no PC exibe Reautenticar primário e pré-seleciona o PC', async () => {
    const m = await montar([{
      conta_id: 'ct-wahyahw',
      apelido: 'wahyahw',
      provedor: 'claude',
      tipo: 'login_assinatura',
      escopo_conta: 'pessoal',
      estado_conta: 'ativa',
      pausada: false,
      etag: 'e1',
      perfis: [
        { no_id: 'no-vps', estado_local: 'pronto' },
        { no_id: 'no-pc', estado_local: 'sem_login' },
      ],
      pode: { reautenticar: true, manter: true, pausar: true },
    }]);
    try {
      const card = m.raiz.querySelector('[data-conta="ct-wahyahw"]');
      assert.ok(card, 'cartão da conta deve renderizar');
      const bt = card.querySelector('[data-acao="reautenticar"]');
      assert.ok(bt, 'botão Reautenticar deve aparecer mesmo com estado_conta=ativa quando algum nó está sem_login');
      assert.ok(String(bt.className).includes('primario'), 'deve ter destaque primário quando há perfil com falha');
      clicar(bt);
      await assentar(10);
      const dlg = document.body.querySelectorAll('dialog[open]').slice(-1)[0];
      assert.ok(dlg, 'diálogo de escolha de máquina deve abrir');
      const sel = dlg.querySelector('select');
      assert.ok(sel, 'seletor de máquina deve existir');
      const opcoes = [...sel.querySelectorAll('option')].map((o) => o.value);
      assert.deepEqual(opcoes, ['no-pc', 'no-vps'], 'deve listar só nós com perfil e colocar o nó sem_login primeiro');
      assert.equal(sel.value, 'no-pc', 'nó sem_login deve vir pré-selecionado');
      dlg.close();
    } finally {
      m.fim();
    }
  });

  test('conta ativa com todos os nós prontos ainda permite Reautenticar como ação secundária', async () => {
    const m = await montar([{
      conta_id: 'ct-awjj',
      apelido: 'awjj',
      provedor: 'claude',
      tipo: 'login_assinatura',
      escopo_conta: 'pessoal',
      estado_conta: 'ativa',
      pausada: false,
      etag: 'e2',
      perfis: [
        { no_id: 'no-vps', estado_local: 'pronto' },
        { no_id: 'no-pc', estado_local: 'pronto' },
      ],
      pode: { reautenticar: true, manter: true, pausar: true },
    }]);
    try {
      const card = m.raiz.querySelector('[data-conta="ct-awjj"]');
      assert.ok(card, 'cartão da conta deve renderizar');
      const bt = card.querySelector('[data-acao="reautenticar"]');
      assert.ok(bt, 'botão Reautenticar deve aparecer para trocar OAuth por máquina antes de vencer');
      assert.ok(!String(bt.className).includes('primario'), 'deve ser secundário quando todos os perfis constam prontos');
    } finally {
      m.fim();
    }
  });
});
