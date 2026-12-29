// Regressão #106420: integração real entre n3a-lembrete.js (envolve btCard em .n3a-card-linha)
// e caixa-quadro.js (decorarCardLista usa insertBefore em li.pedido-env) com DOM insertBefore/nextSibling estritos.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { instalarDomFalso } from './dom-falso.mjs';
import { WEB } from './medir.mjs';
import { estado, limparEstado } from '../crates/servico/web/ativos/js/estado.js';
import { VistaCaixa } from '../crates/servico/web/ativos/js/caixa.js';
import { envolverCaixa } from '../crates/servico/web/ativos/js/lazy/n3a-caixa.js';
import { ligarCasca } from '../crates/servico/web/ativos/js/lazy/n3a-lembrete.js';

const assentar = (ms = 30) => new Promise((r) => setTimeout(r, ms));

function instalarInsertBeforeEstrito(el) {
  const protoNo = Object.getPrototypeOf(Object.getPrototypeOf(el));
  const descInsert = Object.getOwnPropertyDescriptor(protoNo, 'insertBefore');
  const descNext = Object.getOwnPropertyDescriptor(protoNo, 'nextSibling');
  Object.defineProperty(protoNo, 'insertBefore', {
    configurable: true,
    writable: true,
    value(novo, ref) {
      if (ref !== null && ref !== undefined) {
        const idx = this.childNodes.indexOf(ref);
        if (idx < 0 || ref.parentNode !== this) {
          throw new DOMException(
            "Failed to execute 'insertBefore' on 'Node': The node before which the new node is to be inserted is not a child of this node.",
            'NotFoundError',
          );
        }
        novo._soltar();
        novo.parentNode = this;
        const idxNovo = this.childNodes.indexOf(ref);
        this.childNodes.splice(idxNovo, 0, novo);
        return novo;
      }
      this.append(novo);
      return novo;
    },
  });
  Object.defineProperty(protoNo, 'nextSibling', {
    configurable: true,
    get() {
      if (!this.parentNode) return null;
      const i = this.parentNode.childNodes.indexOf(this);
      return i >= 0 ? (this.parentNode.childNodes[i + 1] || null) : null;
    },
  });
  return () => {
    if (descInsert) Object.defineProperty(protoNo, 'insertBefore', descInsert);
    else delete protoNo.insertBefore;
    if (descNext) Object.defineProperty(protoNo, 'nextSibling', descNext);
    else delete protoNo.nextSibling;
  };
}

describe('Regressão #106420 · caixa-quadro + n3a-lembrete com insertBefore estrito', () => {
  test('decorarCardLista posiciona slots ao redor de .n3a-card-linha sem lançar NotFoundError', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.startsWith('/api/orq/estado')) {
        return { ok: true, status: 200, headers: new Headers(), json: async () => ({ itens: [], entregas: [], eu: {} }) };
      }
      if (u.startsWith('/api/orq/equipe')) {
        return { ok: true, status: 200, headers: new Headers(), json: async () => ({ funcionarios: [] }) };
      }
      return { ok: true, status: 200, headers: new Headers(), json: async () => ({ ok: true }) };
    };
    const raiz = document.createElement('section');
    const restaurarDom = instalarInsertBeforeEstrito(raiz);

    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', papel: 'dono' };
      estado.areaAtiva = 'trabalho';
      estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: false, arquivada: false }];
      estado.sessoesSituacao = 'ok';
      estado.permissoesSituacao = 'ok';
      estado.nos = [{ no: 'n1', nome: 'corppane', conectada: true }];
      estado.sessoes.set('s-com-mais', {
        sessao: 's-com-mais',
        no: 'n1',
        agente: 'claude',
        funcionario: { slug: 'dev-infra', nome: 'Infra' },
        estado: 'rodando',
        titulo: 'Investigar insertBefore na Caixa',
        pasta: '/srv/trabalho',
        ultima_atividade: new Date().toISOString(),
        equipe: {
          delegados: [
            { sessao: 'd1', slug: 'front-ui', nome: 'Front', agente: 'antigravity', modelo: 'gemini-4-neon', estado: 'trabalhando', assunto: 'Ajustar card', nivel: 1 },
          ],
        },
      });

      ligarCasca();
      envolverCaixa();

      document.body.append(raiz);
      const vc = new VistaCaixa(raiz, { aoRecarregar() {}, aoIrMaquinas() {}, aoParear() {}, aoVerConversas() {} });
      vc.render();
      await vc.n3aP;
      await assentar(40);

      const bt = vc.lista.querySelector('button[data-sessao="s-com-mais"]');
      assert.ok(bt, 'botão da sessão presente');
      const li = bt.closest('.pedido-env');
      assert.ok(li, 'li.pedido-env presente');
      assert.equal(li.classList.contains('n3a-com-mais'), true, 'n3a-lembrete envolveu btCard em .n3a-card-linha');
      assert.equal(li.classList.contains('cx-site-card'), true, 'caixa-quadro decorou o card');
      const linha = bt.parentNode;
      assert.equal(linha.classList.contains('n3a-card-linha'), true, 'btCard está dentro de .n3a-card-linha');
      assert.ok(linha.querySelector('.n3a-conv-mais'), 'botão ⋯ preservado dentro de .n3a-card-linha');

      const classesFilhos = li.children.map((el) => el.className);
      assert.equal(classesFilhos.length, 7);
      assert.match(classesFilhos[0], /\bcx-av-col\b/);
      assert.match(classesFilhos[1], /\bn3a-card-linha\b/);
      assert.match(classesFilhos[2], /\bcx-stepper-slot\b/);
      assert.match(classesFilhos[3], /\bpedido-equipe-slot\b/);
      assert.match(classesFilhos[4], /\bcx-rota-slot\b/);
      assert.match(classesFilhos[5], /\bcaixa-pedido-acoes\b/);
      assert.match(classesFilhos[6], /\bcx-ativ-pe\b/);

      // Re-renderização após atualização não duplica slots nem lança erro
      vc.renderLista();
      assert.equal(li.children.length, 7);

      // Caso sem wrapper (.pedido-env sem .n3a-card-linha) também funciona com insertBefore estrito
      const liDireto = document.createElement('li');
      liDireto.className = 'pedido-env';
      const btDireto = document.createElement('button');
      btDireto.className = 'cartao cartao-sessao pedido';
      btDireto.setAttribute('data-sessao', 's-com-mais');
      const slotDireto = document.createElement('div');
      slotDireto.className = 'pedido-equipe-slot';
      liDireto.append(btDireto, slotDireto);
      vc.lista.append(liDireto);
      vc.caixaQuadro.decorarLista();
      const clsDir = liDireto.children.map((el) => el.className);
      assert.equal(clsDir.length, 7);
      assert.match(clsDir[0], /\bcx-av-col\b/);
      assert.equal(liDireto.children[1], btDireto);
      assert.match(clsDir[2], /\bcx-stepper-slot\b/);
      assert.equal(liDireto.children[3], slotDireto);

      // Caso defensivo: wrapper aninhado 2 níveis ou btCard desconectado do li também não lança
      const liAninhado = document.createElement('li');
      liAninhado.className = 'pedido-env';
      const w1 = document.createElement('div');
      const w2 = document.createElement('div');
      const btAninhado = document.createElement('button');
      btAninhado.className = 'cartao cartao-sessao pedido';
      btAninhado.setAttribute('data-sessao', 's-com-mais');
      w2.append(btAninhado);
      w1.append(w2);
      liAninhado.append(w1);
      vc.lista.append(liAninhado);
      vc.caixaQuadro.decorarLista();
      assert.equal(liAninhado.children[1], w1);
      assert.match(liAninhado.children[0].className, /\bcx-av-col\b/);
      assert.match(liAninhado.children[2].className, /\bcx-stepper-slot\b/);

      raiz.remove();
    } finally {
      restaurarDom();
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });

  test('caixa-quadro.css cobre .n3a-card-linha, .cartao-sessao.pedido interno e .n3a-conv-mais', () => {
    const css = readFileSync(join(WEB, 'ativos', 'css', 'lazy', 'caixa-quadro.css'), 'utf8');
    assert.match(css, /\.pedido-env\.cx-site-card\.n3a-com-mais\s*>\s*\.n3a-card-linha\b/);
    assert.match(css, /\.pedido-env\.cx-site-card\s*>\s*\.n3a-card-linha\s*>\s*\.cartao-sessao\.pedido\b/);
    assert.match(css, /\.pedido-env\.cx-site-card\.n3a-com-mais\s*>\s*\.n3a-card-linha\s*>\s*\.n3a-conv-mais\b/);
  });
});
