// Tela /config/agentes · conta do DeepSeek Harness (agente `deepseek`, n4t-config-agentes.js):
// só chave de API, e a chave é da DeepSeek ou do Lyber (campo `variante` do POST /contas). Mesmo
// estilo de onda3-caixa-config.test.mjs: DOM falso e `fetch` simulado, sem servidor.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';

import { instalarDomFalso } from './dom-falso.mjs';
import { estado, limparEstado } from '../crates/servico/web/ativos/js/estado.js';
import { PainelAgentes } from '../crates/servico/web/ativos/js/lazy/n4t-config-agentes.js';

const clicar = (el) => el.dispatch('click');
const assentar = (ms = 25) => new Promise((r) => setTimeout(r, ms));

const AGENTES = [
  { provedor: 'claude', ligado: true, tipos_aceitos: ['login_assinatura', 'chave_api'], regra: 'so_propria' },
  { provedor: 'opencode', ligado: true, tipos_aceitos: ['login_assinatura', 'chave_api'], regra: 'so_propria' },
  { provedor: 'deepseek', ligado: true, tipos_aceitos: ['chave_api'], regra: 'so_propria' },
];

/** Monta o painel com `fetch` simulado. `fim()` devolve o ambiente ao que era. */
async function montar(contas) {
  const des = instalarDomFalso();
  const fetchOrig = globalThis.fetch;
  const chamadas = [];
  limparEstado();
  estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
  estado.nos = [{ no: 'no-1', nome: 'srv800068', dono: 'leo', estado_conexao: 'conectado' }];
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    const metodo = (init.method || 'GET').toUpperCase();
    const corpo = init.body ? JSON.parse(init.body) : null;
    chamadas.push({ metodo, url: u, corpo });
    const mk = (obj, status = 200) => ({ ok: status >= 200 && status < 300, status, headers: new Headers({ 'content-type': 'application/json' }), json: async () => obj });
    if (u.includes('/api/v1/config/agentes/contas') && metodo === 'GET') {
      return mk({
        ok: true,
        contas,
        agentes: AGENTES,
        provedores_sem_prova_no_no: [],
        avisos_vigentes: { cobranca: 'v1', risco_time: 'r1' },
        fila: { troca_automatica: false, retornar_a_primaria: true, esperar_no_limite: false, estrategia: 'renova_primeiro', itens: contas.map((c, i) => ({ conta_id: c.conta_id, posicao: i + 1, entra: true })), etag: 'f1' },
      });
    }
    if (u.includes('/api/v1/agentes/limites')) return mk({ contas: [] });
    if (u.includes('/api/v1/config/agentes/regras')) return mk({ regras: [] });
    if (u.includes('/api/v1/config/agentes/consumo')) return mk({ linhas: [], total: {} });
    if (u.endsWith('/api/v1/config/agentes/contas') && metodo === 'POST') return mk({ ok: true, conta_id: 'ct-nova' }, 201);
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

/** Abre o diálogo pelo botão rápido do provedor (estado sem contas) e devolve o diálogo. */
async function abrirRapido(raiz, provedor) {
  const bt = [...raiz.querySelectorAll('[data-acao="adicionar-conta-rapido"]')].find((b) => b.getAttribute('data-provedor') === provedor);
  assert.ok(bt, `botão rápido de ${provedor}`);
  clicar(bt);
  await assentar(10);
  const dlg = document.body.querySelectorAll('dialog[open]').slice(-1)[0];
  assert.ok(dlg, 'diálogo aberto');
  return dlg;
}

const postConta = (chamadas) => chamadas.filter((c) => c.metodo === 'POST' && c.url.endsWith('/api/v1/config/agentes/contas'));

/** Digita a chave e confirma (sem caixa de ciência da cobrança por uso). */
async function conectarComChave(dlg, chave) {
  assert.equal(dlg.querySelector('input[aria-label="Estou ciente da cobrança por uso"]'), null, 'sem checkbox de cobrança por uso');
  const inp = dlg.querySelector('input[type="password"]');
  inp.value = chave;
  inp.dispatch('input');
  clicar(dlg.querySelector('[data-acao="dialogo-ok"]'));
  await assentar(30);
}

describe('/config/agentes · DeepSeek Harness', () => {
  test('o DeepSeek só aceita chave de API e pergunta de quem é a chave (DeepSeek ou Lyber)', async () => {
    const t = await montar([]);
    try {
      const dlg = await abrirRapido(t.raiz, 'deepseek');
      const seg = dlg.querySelector('[data-seg="tipo-conta"]');
      assert.equal(seg.querySelector('[data-valor="login_assinatura"]').hidden, true, 'sem assinatura para o deepseek');
      assert.equal(seg.querySelector('[data-valor="chave_api"]').getAttribute('aria-checked'), 'true');

      const bloco = dlg.querySelector('[data-bloco="variante-deepseek"]');
      assert.equal(bloco.hidden, false, 'seletor do DeepSeek à vista');
      assert.equal(dlg.querySelector('[data-bloco="variante"]').hidden, true, 'o seletor do OpenCode fica escondido');
      const sel = bloco.querySelector('select');
      assert.deepEqual([...sel.querySelectorAll('option')].map((o) => o.value), ['deepseek', 'lyber']);
      assert.equal(sel.value, 'deepseek', 'começa na chave da própria DeepSeek');

      // Chave da DeepSeek (padrão).
      await conectarComChave(dlg, 'sk-deepseek-teste-0001');
      const [primeira] = postConta(t.chamadas);
      assert.ok(primeira, 'POST /contas feito');
      assert.equal(primeira.corpo.provedor, 'deepseek');
      assert.equal(primeira.corpo.tipo, 'chave_api');
      assert.equal(primeira.corpo.variante, 'deepseek');
      assert.equal(primeira.corpo.chave.valor, 'sk-deepseek-teste-0001');
      assert.equal(primeira.corpo.escopo_conta, 'pessoal');

      // Chave do Lyber: só a variante muda.
      t.p.aoMudar();
      const dlg2 = await abrirRapido(t.raiz, 'deepseek');
      dlg2.querySelector('[data-bloco="variante-deepseek"]').querySelector('select').value = 'lyber';
      await conectarComChave(dlg2, 'lyber-teste-0002');
      const posts = postConta(t.chamadas);
      assert.equal(posts.length, 2);
      assert.equal(posts[1].corpo.provedor, 'deepseek');
      assert.equal(posts[1].corpo.variante, 'lyber');
      assert.equal(posts[1].corpo.chave.valor, 'lyber-teste-0002');
      assert.equal(posts[1].corpo.cobranca?.ciente, true);

      // Colar chave com prefixo lyber_ seleciona automaticamente a variante lyber sem mexer no select.
      t.p.aoMudar();
      const dlg3 = await abrirRapido(t.raiz, 'deepseek');
      const sel3 = dlg3.querySelector('[data-bloco="variante-deepseek"]').querySelector('select');
      assert.equal(sel3.value, 'deepseek');
      await conectarComChave(dlg3, 'lyber_prepaid_auto_0003');
      assert.equal(sel3.value, 'lyber', 'select alternou automaticamente para lyber');
      const posts3 = postConta(t.chamadas);
      assert.equal(posts3.length, 3);
      assert.equal(posts3[2].corpo.provedor, 'deepseek');
      assert.equal(posts3[2].corpo.variante, 'lyber');
      assert.equal(posts3[2].corpo.chave.valor, 'lyber_prepaid_auto_0003');
    } finally {
      t.fim();
    }
  });

  test('nos outros agentes o seletor do DeepSeek não aparece, e o do OpenCode segue valendo', async () => {
    const t = await montar([]);
    try {
      const dlgClaude = await abrirRapido(t.raiz, 'claude');
      clicar(dlgClaude.querySelector('[data-seg="tipo-conta"]').querySelector('[data-valor="chave_api"]'));
      assert.equal(dlgClaude.querySelector('[data-bloco="chave"]').hidden, false, 'bloco da chave à vista');
      assert.equal(dlgClaude.querySelector('[data-bloco="variante-deepseek"]').hidden, true);
      assert.equal(dlgClaude.querySelector('[data-bloco="variante"]').hidden, true);
      clicar(dlgClaude.querySelector('[data-acao="dialogo-cancelar"]'));

      const dlgOpencode = await abrirRapido(t.raiz, 'opencode');
      clicar(dlgOpencode.querySelector('[data-seg="tipo-conta"]').querySelector('[data-valor="chave_api"]'));
      assert.equal(dlgOpencode.querySelector('[data-bloco="variante"]').hidden, false, 'seletor do OpenCode à vista');
      assert.equal(dlgOpencode.querySelector('[data-bloco="variante-deepseek"]').hidden, true);
      assert.equal(dlgOpencode.querySelector('[data-bloco="variante"]').querySelector('select').value, 'gemini', 'o padrão do OpenCode segue sendo gemini');
      await conectarComChave(dlgOpencode, 'AIza-opencode-teste-0003');
      const [post] = postConta(t.chamadas);
      assert.equal(post.corpo.provedor, 'opencode');
      assert.equal(post.corpo.variante, 'gemini');
    } finally {
      t.fim();
    }
  });

  test('conta do DeepSeek aparece no próprio grupo, com o botão de adicionar já no DeepSeek', async () => {
    const t = await montar([
      {
        conta_id: 'ct-ds',
        apelido: 'DeepSeek 1',
        provedor: 'deepseek',
        tipo: 'chave_api',
        escopo_conta: 'pessoal',
        estado_conta: 'ativa',
        pode: { manter: true, renomear: true, pausar: true, remover: true },
        etag: 'e1',
      },
    ]);
    try {
      const grupo = t.raiz.querySelector('[data-grupo-provedor="deepseek"]');
      assert.ok(grupo, 'grupo do deepseek na lista');
      assert.match(grupo.textContent, /DeepSeek/);
      assert.ok(grupo.querySelector('[data-conta="ct-ds"]'), 'cartão da conta dentro do grupo');
      clicar(grupo.querySelector('[data-acao="adicionar-conta-provedor"]'));
      await assentar(10);
      const dlg = document.body.querySelectorAll('dialog[open]').slice(-1)[0];
      assert.ok(dlg, 'diálogo aberto');
      assert.equal(dlg.querySelector('select[aria-label="Agente"]').value, 'deepseek');
      assert.equal(dlg.querySelector('[data-bloco="variante-deepseek"]').hidden, false);
      assert.equal(t.raiz.querySelector('section[aria-label="Ordem de contingência no limite"]'), null, 'não renderiza o bloco Ordem de contingência no limite');
      assert.equal(t.raiz.querySelector('[data-acao="salvar-fila"]'), null, 'não renderiza botão Salvar ordem');
    } finally {
      t.fim();
    }
  });
});
