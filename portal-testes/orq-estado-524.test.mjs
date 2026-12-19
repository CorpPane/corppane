// Regressão HTTP 524 em GET /api/orq/estado (#104995):
// garante que rajadas de eventos SSE (`orq.atualizado`, `agenda.evento`, `agenda.execucao`,
// `subir.entrega`) sofrem debounce e singleflight em `main.js`, mantendo no máximo 1 requisição
// em voo por aba e agendando no máximo 1 atualização coalescida ao final do voo.
// Rodar: node --test portal-testes/orq-estado-524.test.mjs

import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import { instalarDomFalso } from './dom-falso.mjs';

const estadoMod = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
const mainMod = await import(new URL('../crates/servico/web/ativos/js/main.js', import.meta.url));

const { estado, limparEstado, iniciarTrocaArea } = estadoMod;
const { aplicarGlobal } = mainMod;

const dormir = (ms) => new Promise((r) => setTimeout(r, ms));

function prepararSessaoLogada() {
  const desfazerDom = instalarDomFalso();
  limparEstado();
  estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', capacidades: {} };
  estado.areaAtiva = 'trabalho';
  estado.maiorEventoGlobal = 0;
  return () => {
    limparEstado();
    desfazerDom();
  };
}

describe('Regressão #104995 · Debounce e singleflight de GET /api/orq/estado no portal', () => {
  test('rajada de 25 eventos SSE dispara apenas 1 GET /api/orq/estado', async () => {
    const limpar = prepararSessaoLogada();
    const fetchOrig = globalThis.fetch;
    let chamadas = 0;
    globalThis.fetch = async (url) => {
      if (String(url).startsWith('/api/orq/estado')) chamadas += 1;
      return {
        ok: true,
        status: 200,
        headers: { get: (k) => (String(k).toLowerCase() === 'content-type' ? 'application/json' : null) },
        json: async () => ({ ok: true, duvidas: [], avisos: [], conversas: [], itens: [] }),
        text: async () => '{}',
      };
    };
    try {
      const nomes = ['orq.atualizado', 'agenda.evento', 'agenda.execucao', 'subir.entrega'];
      for (let i = 1; i <= 25; i++) {
        const nome = nomes[i % nomes.length];
        aplicarGlobal(nome, { evento_id: i, nome, dados: { tipo: 'item.criado' } });
      }
      assert.equal(chamadas, 0, 'debounce não deve disparar no mesmo tick');
      await dormir(350);
      assert.equal(chamadas, 1, 'rajada de 25 eventos deve virar exatamente 1 GET /api/orq/estado');
    } finally {
      globalThis.fetch = fetchOrig;
      limpar();
    }
  });

  test('eventos durante voo lento não empilham requisições paralelas e coalescem em 1 nova leitura', async () => {
    const limpar = prepararSessaoLogada();
    const fetchOrig = globalThis.fetch;
    let chamadas = 0;
    let emVoo = 0;
    let maxConcorrente = 0;
    let liberarPrimeiro = null;

    globalThis.fetch = async (url) => {
      if (!String(url).startsWith('/api/orq/estado')) {
        return {
          ok: true,
          status: 200,
          headers: { get: () => 'application/json' },
          json: async () => ({}),
          text: async () => '{}',
        };
      }
      chamadas += 1;
      emVoo += 1;
      maxConcorrente = Math.max(maxConcorrente, emVoo);
      const n = chamadas;
      try {
        if (n === 1) {
          await new Promise((resolve) => { liberarPrimeiro = resolve; });
        }
        return {
          ok: true,
          status: 200,
          headers: { get: (k) => (String(k).toLowerCase() === 'content-type' ? 'application/json' : null) },
          json: async () => ({ ok: true, rodada: n, duvidas: [], avisos: [], conversas: [], itens: [] }),
          text: async () => '{}',
        };
      } finally {
        emVoo -= 1;
      }
    };

    try {
      // Dispara 1º evento e aguarda o 1º GET entrar em voo.
      aplicarGlobal('orq.atualizado', { evento_id: 1, nome: 'orq.atualizado', dados: {} });
      await dormir(320);
      assert.equal(chamadas, 1, '1ª chamada deve ter iniciado');
      assert.equal(emVoo, 1, '1ª chamada deve estar em voo');

      // Enquanto a 1ª está pendente, chegam 15 eventos e o timer de 250 ms vence.
      for (let i = 2; i <= 16; i++) {
        aplicarGlobal('orq.atualizado', { evento_id: i, nome: 'orq.atualizado', dados: {} });
      }
      await dormir(350);
      assert.equal(chamadas, 1, 'não pode disparar 2ª chamada paralela enquanto a 1ª está em voo');
      assert.equal(maxConcorrente, 1, 'máximo de concorrência deve ser 1');

      // Libera a 1ª chamada: deve agendar exatamente 1 nova leitura coalescida.
      liberarPrimeiro();
      await dormir(350);
      assert.equal(chamadas, 2, 'após o fim do 1º voo, deve executar 1 leitura coalescida');
      assert.equal(maxConcorrente, 1, 'nunca pode haver mais de 1 GET /api/orq/estado em voo');
      assert.equal(estado.orqEstado?.rodada, 2, 'estado deve refletir a leitura coalescida');

      // Sem novos eventos, estabiliza em 2 chamadas.
      await dormir(350);
      assert.equal(chamadas, 2);
    } finally {
      if (liberarPrimeiro) liberarPrimeiro();
      globalThis.fetch = fetchOrig;
      limpar();
    }
  });

  test('troca de área durante voo descarta resposta antiga e não dispara refresh da área anterior', async () => {
    const limpar = prepararSessaoLogada();
    const fetchOrig = globalThis.fetch;
    let chamadas = 0;
    let liberarPrimeiro = null;

    globalThis.fetch = async (url) => {
      if (String(url).startsWith('/api/orq/estado')) {
        chamadas += 1;
        await new Promise((resolve) => { liberarPrimeiro = resolve; });
      }
      return {
        ok: true,
        status: 200,
        headers: { get: (k) => (String(k).toLowerCase() === 'content-type' ? 'application/json' : null) },
        json: async () => ({ ok: true, obsoleto: true, duvidas: [], avisos: [] }),
        text: async () => '{}',
      };
    };

    try {
      aplicarGlobal('orq.atualizado', { evento_id: 1, nome: 'orq.atualizado', dados: {} });
      await dormir(320);
      assert.equal(chamadas, 1);

      // Marca pendente na geração 1 e depois troca de área antes de a resposta voltar.
      aplicarGlobal('orq.atualizado', { evento_id: 2, nome: 'orq.atualizado', dados: {} });
      await dormir(300);
      iniciarTrocaArea('outra');
      liberarPrimeiro();
      await dormir(350);

      assert.equal(chamadas, 1, 'não deve re-agendar refresh para a geração/área antiga');
      assert.equal(estado.orqEstado, null, 'resposta obsoleta da área antiga não pode sobrescrever estado');
    } finally {
      if (liberarPrimeiro) liberarPrimeiro();
      globalThis.fetch = fetchOrig;
      limpar();
    }
  });
});
