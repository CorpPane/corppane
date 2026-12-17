// Diálogo de Nível 3 sem Passkey por configuração (Leo).
// Rodar: node --test portal-testes/n4t-desafio-sem-passkey.test.mjs
// O GET do desafio traz `sessao` em `metodos_aceitos` só quando a ação casa
// `[cadernos.c3_pessoas] nivel3_sem_passkey`: aí o diálogo mostra só um botão comum (Aprovar, Virar
// ou Confirmar) e manda `{metodo:"sessao"}` ao /confirmar. Sem `sessao`, o diálogo é o de sempre.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

import { WEB } from './medir.mjs';
import { instalarDomFalso } from './dom-falso.mjs';

const js = (f) => join(WEB, 'ativos', 'js', f);
const ID = 'd'.repeat(43);
const BASE = '/api/v1/auth/nivel3/desafios';

/** Servidor no formato de `c3_pessoas.rs`: criação, GET com `metodos_aceitos` e /confirmar. */
function servidor(metodos) {
  const pedidos = [];
  const resp = (dados, status = 200) => new Response(JSON.stringify(dados), { status, headers: { 'content-type': 'application/json' } });
  const recusa = (status, codigo) => resp({ ok: false, erro: { codigo, mensagem: codigo } }, status);
  let acaoCriada = '';
  const fetchRust = async (url, opts = {}) => {
    const caminho = new URL(String(url), 'http://x').pathname;
    const corpo = opts.body ? JSON.parse(opts.body) : {};
    pedidos.push({ caminho, corpo, metodo: opts.method || 'GET' });
    if (caminho === BASE) {
      if (Object.keys(corpo).some((k) => k !== 'acao_codigo' && k !== 'alvo')) return recusa(400, 'requisicao.invalida');
      acaoCriada = corpo.acao_codigo;
      return resp({ ok: true, desafio_id: ID, tipo: 'admin_nivel3', acao_codigo: acaoCriada, resumo_canonico: JSON.stringify({ acao: acaoCriada, alvo: corpo.alvo || {} }), expira_em: Math.floor(Date.now() / 1000) + 120 });
    }
    if (caminho === `${BASE}/${ID}` && (opts.method || 'GET') === 'GET') {
      return resp({ ok: true, desafio_id: ID, tipo: 'admin_nivel3', acao_codigo: acaoCriada, acao_hash_sha256: 'a'.repeat(64), resumo_canonico: JSON.stringify({ acao: acaoCriada, alvo: { lote: ['s1', 's2'] } }), expira_em: Math.floor(Date.now() / 1000) + 120, metodos_aceitos: metodos });
    }
    if (caminho === `${BASE}/${ID}/confirmar`) {
      if (Object.keys(corpo).some((k) => !['metodo', 'resposta_webauthn'].includes(k))) return recusa(400, 'requisicao.invalida');
      if (corpo.metodo === 'sessao') {
        if (!metodos.includes('sessao')) return recusa(403, 'auth.metodo_nao_aceito');
        return resp({ ok: true, confirmado: true, desafio_id: ID, tipo: 'admin_nivel3', acao_codigo: acaoCriada, valido_ate: 0 });
      }
      return recusa(403, 'auth.passkey_invalida');
    }
    return recusa(404, 'rota.inexistente');
  };
  return { fetchRust, pedidos };
}

async function comAmbiente(metodos, fn) {
  const { fetchRust, pedidos } = servidor(metodos);
  const fetchOrig = globalThis.fetch;
  globalThis.fetch = fetchRust;
  const des = instalarDomFalso();
  try {
    const mod = await import(pathToFileURL(js('lazy/n4t-desafio.js')).href);
    return await fn({ ...mod, pedidos });
  } finally {
    des();
    globalThis.fetch = fetchOrig;
  }
}
const assentar = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setTimeout(r, 1)); };
const confirmacoes = (pedidos) => pedidos.filter((p) => p.caminho.endsWith('/confirmar')).map((p) => p.corpo);

describe('Nível 3 sem Passkey por configuração (dúvida #2380)', () => {
  test('com "sessao": virar lote mostra só o botão Virar e manda {metodo:"sessao"}', async () => {
    await comAmbiente(['passkey', 'sessao'], async ({ obterDesafio, pedidos }) => {
      const promessa = obterDesafio('admin_nivel3', { acao_codigo: 'agenda.dono_lote', alvo: { lote: ['s1', 's2'] } });
      await assentar();
      const dlg = document.querySelector('dialog');
      assert.ok(dlg, 'diálogo aberto');
      assert.equal(dlg.getAttribute('data-metodos'), 'sessao');
      assert.equal(dlg.querySelector('[data-acao="desafio-passkey"]'), null, 'sem botão de Passkey');
      assert.equal(dlg.querySelector('[data-acao="desafio-senha"]'), null);
      const bt = dlg.querySelector('[data-acao="desafio-sessao"]');
      assert.ok(bt, 'botão comum de confirmar');
      assert.equal(bt.textContent.trim(), 'Virar');
      assert.ok(dlg.textContent.includes('agenda.dono_lote') && dlg.textContent.includes('s2'), 'mostra o resumo do servidor');
      assert.ok(!dlg.textContent.includes('Passkey'), 'o texto não pede Passkey');
      bt.dispatch('click');
      assert.equal(await promessa, ID);
      assert.deepEqual(confirmacoes(pedidos), [{ metodo: 'sessao' }]);
    });
  });

  test('com "sessao": aprovar script e aprovar lote mostram Aprovar', async () => {
    for (const acao of ['agenda.script.aprovar', 'agenda.rotina.aprovar', 'agenda.aprovar_lote']) {
      await comAmbiente(['passkey', 'sessao'], async ({ obterDesafio, pedidos }) => {
        const promessa = obterDesafio('admin_nivel3', { acao_codigo: acao, alvo: { id: 'x' } });
        await assentar();
        const dlg = document.querySelector('dialog');
        const bt = dlg.querySelector('[data-acao="desafio-sessao"]');
        assert.equal(bt.textContent.trim(), 'Aprovar', acao);
        bt.dispatch('click');
        assert.equal(await promessa, ID);
        assert.deepEqual(confirmacoes(pedidos), [{ metodo: 'sessao' }], acao);
      });
    }
  });

  test('rotuloSessao e sessaoAceita: rótulos por ação e só no Nível 3', async () => {
    await comAmbiente([], async ({ rotuloSessao, sessaoAceita, metodosDoDesafio }) => {
      assert.equal(rotuloSessao('agenda.dono_lote'), 'Virar');
      assert.equal(rotuloSessao('agenda.script.aprovar'), 'Aprovar');
      assert.equal(rotuloSessao('agenda.aprovar_lote'), 'Aprovar');
      assert.equal(rotuloSessao('agenda.script.editar'), 'Confirmar');
      assert.equal(rotuloSessao(undefined), 'Confirmar');
      assert.equal(sessaoAceita('admin_nivel3', ['passkey', 'sessao']), true);
      assert.equal(sessaoAceita('admin_nivel3', ['passkey']), false);
      assert.equal(sessaoAceita('admin_nivel3', undefined), false);
      assert.equal(sessaoAceita('titular_reauth', ['passkey', 'sessao']), true, 'aceita no titular quando o servidor anuncia sessao');
      assert.equal(sessaoAceita('titular_reauth', ['passkey']), false, 'recusa no titular quando o servidor não anuncia sessao');
      // O objeto de sempre não muda (o n4t-unidade compara ele inteiro).
      assert.deepEqual(metodosDoDesafio('admin_nivel3', ['passkey', 'sessao']), { passkey: true, senha: false, aparelho: false });
    });
  });

  test('sem "sessao": o diálogo é o de hoje (Passkey, sem botão comum)', async () => {
    await comAmbiente(['passkey'], async ({ obterDesafio, pedidos }) => {
      const promessa = obterDesafio('admin_nivel3', { acao_codigo: 'agenda.dono_lote', alvo: { lote: ['s1'] } });
      await assentar();
      const dlg = document.querySelector('dialog');
      assert.equal(dlg.getAttribute('data-metodos'), 'passkey');
      assert.ok(dlg.querySelector('[data-acao="desafio-passkey"]'), 'Passkey oferecida');
      assert.equal(dlg.querySelector('[data-acao="desafio-sessao"]'), null, 'sem botão comum');
      assert.ok(dlg.textContent.includes('Passkey'), 'texto de sempre');
      dlg.querySelector('[data-acao="desafio-cancelar"]').dispatch('click');
      assert.equal(await promessa, null);
      assert.deepEqual(confirmacoes(pedidos), [], 'nada foi confirmado');
    });
  });
});
