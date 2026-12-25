// Onboarding de pasta padrão vs. pasta existente em Configurações › Áreas,
// guia Primeiros passos (areas + maquinas) e dica de pasta padrão no pareamento de nós.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';

import { instalarDomFalso } from './dom-falso.mjs';
import { estado, limparEstado, ouvir } from '../crates/servico/web/ativos/js/estado.js';
import { VistaConfig } from '../crates/servico/web/ativos/js/lazy/config.js';
import { PRIMEIROS_PASSOS } from '../crates/servico/web/ativos/js/lazy/n4t-config-b.js';
import { VistaNos } from '../crates/servico/web/ativos/js/lazy/nos.js';

const clicar = (el) => el.dispatch('click');
const assentar = (ms = 25) => new Promise((r) => setTimeout(r, ms));

describe('Onboarding · pasta padrão do CorpPane vs. pasta existente', () => {
  test('PRIMEIROS_PASSOS inclui configuração de pasta/Áreas e conexão de máquina (nó)', () => {
    assert.ok(PRIMEIROS_PASSOS.some(([id]) => id === 'areas'), 'passo areas no guia');
    assert.ok(PRIMEIROS_PASSOS.some(([id, , alvo]) => id === 'maquinas' && alvo === 'vista:conexoes'), 'passo maquinas direciona para conexões');
  });

  test('Configurações › Áreas oferece escolher entre pasta padrão do CorpPane e pasta existente', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const chamadas = [];
    limparEstado();
    estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa' };
    estado.areas = [{ id: 'trabalho', nome: 'Trabalho', cor: 'ambar', caminho: '/srv/corppane/areas/trabalho' }];
    estado.areaAtiva = 'trabalho';
    globalThis.fetch = async (url, init = {}) => {
      const u = String(url);
      const metodo = (init.method || 'GET').toUpperCase();
      const corpo = init.body ? JSON.parse(init.body) : null;
      chamadas.push({ metodo, url: u, corpo });
      const mk = (obj, status = 200) => ({ ok: status >= 200 && status < 300, status, headers: new Headers({ 'content-type': 'application/json' }), json: async () => obj });
      if (u.startsWith('/api/v1/areas') && metodo === 'GET') return mk({ ok: true, areas: estado.areas });
      if (u === '/api/v1/areas' && metodo === 'POST') return mk({ ok: true, area: { id: corpo.id, nome: corpo.nome } }, 201);
      return mk({ ok: true });
    };

    const raiz = document.createElement('div');
    document.body.append(raiz);
    const v = new VistaConfig(raiz, {
      aoTrocarArea: () => {},
      aoRecarregarAreas: () => {},
      aoMudarTema: () => {},
      obterPreferenciaTema: () => 'sistema',
      aoMudarAparencia: () => {},
    });
    try {
      v.definirSecao('areas');
      await assentar(40);

      const form = raiz.querySelector('form[aria-label="Nova área de trabalho"]');
      assert.ok(form, 'formulário Nova área presente');

      const btPadrao = form.querySelector('[data-origem-pasta="vazia"]');
      const btExistente = form.querySelector('[data-origem-pasta="pasta_existente"]');
      const blocoExistente = form.querySelector('[data-bloco-pasta-existente="1"]');
      const previa = form.querySelector('[data-previa-pasta-padrao="1"]');
      assert.equal(btPadrao.getAttribute('aria-checked'), 'true', 'começa em Criar pasta padrão');
      assert.equal(btExistente.getAttribute('aria-checked'), 'false');
      assert.equal(Boolean(blocoExistente.hidden), true, 'campo de pasta existente começa oculto');
      assert.equal(Boolean(previa.hidden), false, 'prévia da pasta padrão visível');

      // 1) Criar área usando a pasta padrão do CorpPane
      const inpId = form.querySelector('input[aria-label="Slug da nova área"]');
      const inpNome = form.querySelector('input[aria-label="Nome da nova área"]');
      inpId.value = 'marketing';
      inpId.dispatch('input');
      assert.match(previa.textContent, /\/srv\/corppane\/areas\/marketing/);
      inpNome.value = 'Marketing';
      form.dispatch('submit');
      await assentar(40);

      const posts1 = chamadas.filter((c) => c.metodo === 'POST' && c.url === '/api/v1/areas');
      assert.equal(posts1.length, 1);
      assert.equal(posts1[0].corpo.id, 'marketing');
      assert.equal(posts1[0].corpo.origem, 'vazia');
      assert.equal('caminho' in posts1[0].corpo, false, 'não manda caminho manual no modo pasta padrão');

      // 2) Alternar para "Usar uma pasta que já tenho" exige o caminho e envia origem=pasta_existente
      const form2 = raiz.querySelector('form[aria-label="Nova área de trabalho"]');
      const btExistente2 = form2.querySelector('[data-origem-pasta="pasta_existente"]');
      clicar(btExistente2);
      assert.equal(btExistente2.getAttribute('aria-checked'), 'true');
      assert.equal(form2.querySelector('[data-bloco-pasta-existente="1"]').hidden, false);

      form2.querySelector('input[aria-label="Slug da nova área"]').value = 'loja';
      form2.querySelector('input[aria-label="Nome da nova área"]').value = 'Loja';
      form2.dispatch('submit');
      await assentar(20);
      assert.equal(chamadas.filter((c) => c.metodo === 'POST' && c.url === '/api/v1/areas').length, 1, 'bloqueia envio sem caminho');

      form2.querySelector('[data-campo="pasta-existente-area"]').value = '/srv/corppane/areas/loja-existente';
      form2.dispatch('submit');
      await assentar(40);

      const posts2 = chamadas.filter((c) => c.metodo === 'POST' && c.url === '/api/v1/areas');
      assert.equal(posts2.length, 2);
      assert.equal(posts2[1].corpo.origem, 'pasta_existente');
      assert.equal(posts2[1].corpo.caminho, '/srv/corppane/areas/loja-existente');
    } finally {
      raiz.remove();
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });

  test('Pareamento de máquina informa a pasta padrão e o vínculo automático', () => {
    const des = instalarDomFalso();
    limparEstado();
    estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa' };
    estado.nosSituacao = 'ok';
    estado.nos = [];
    estado.pareamentos = [];
    estado.codigoPareamento = { codigo: 'ABCD-1234', expira_em: new Date(Date.now() + 600000).toISOString(), endereco: 'wss://srv:24283', executavel: 'motor' };
    const raiz = document.createElement('div');
    document.body.append(raiz);
    try {
      const vn = new VistaNos(raiz);
      vn.render();
      const dica = raiz.querySelector('[data-dica-pasta-padrao="1"]');
      assert.ok(dica, 'dica da pasta padrão presente no cartão de pareamento');
      assert.match(dica.textContent, /corppane\/areas\/trabalho/);
      assert.match(dica.textContent, /vinculada automaticamente/i);
    } finally {
      raiz.remove();
      limparEstado();
      des();
    }
  });
});
