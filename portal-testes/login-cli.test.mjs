// Leo: login de CLI pendente nas máquinas (faixa, bloco "GitHub nas máquinas" e passo do guia).
// Rodar: node --test portal-testes/login-cli.test.mjs

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';

import { instalarDomFalso, elementos, ElementoFalso } from './dom-falso.mjs';
import {
  pendenciasDosNos, githubDosNos, wranglerDosNos, githubPronto, textoPendencia, textoResultado, blocoGithub, blocoWrangler, ligarFaixaLoginCli, ITEM_PADRAO, ITEM_PADRAO_WRANGLER,
} from '../crates/servico/web/ativos/js/lazy/login-cli.js';
import { feitosDoGuia, PRIMEIROS_PASSOS } from '../crates/servico/web/ativos/js/lazy/n4t-config-b.js';
import { estado, limparEstado, emitir } from '../crates/servico/web/ativos/js/estado.js';
import { definirReconexao } from '../crates/servico/web/ativos/js/api.js';

definirReconexao({ prazoMs: 0 });

const retrato = (clis) => ({ motor: '0.1.0', logins_cli: { conferido_em: 10, clis } });
const NOS = [
  { no: 'no-prod', nome: 'prod', dono: 'leo', estado: 'ativo', estado_conexao: 'conectado',
    ultimo_estado: retrato([{ cli: 'github', estado: 'pendente', motivo: 'git_sem_credencial', conta: 'robo', desde: 5 }]) },
  { no: 'no-pc', maquina: 'pc-casa', dono: 'ana', estado: 'ativo', estado_conexao: 'conectado',
    ultimo_estado: retrato([{ cli: 'github', estado: 'ok', conta: 'ana-gh', desde: 1 }]) },
  { no: 'no-velho', maquina: 'velho', dono: 'leo', estado: 'ativo', estado_conexao: 'conectado', ultimo_estado: { motor: '0.0.9' } },
  { no: 'no-rev', maquina: 'rev', dono: 'leo', estado: 'revogado', estado_conexao: 'revogado',
    ultimo_estado: retrato([{ cli: 'github', estado: 'pendente', motivo: 'sem_login', desde: 1 }]) },
];

function mockFetch(handler) {
  const orig = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    const res = await handler(String(url), init);
    const status = res.status ?? 200;
    const body = res.body ?? {};
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: { get: (k) => (String(k).toLowerCase() === 'content-type' ? 'application/json' : null) },
      json: async () => body,
      text: async () => JSON.stringify(body),
    };
  };
  return () => { globalThis.fetch = orig; };
}

const todos = (raiz) => [...elementos(raiz)];
const comAttr = (raiz, a, v) => todos(raiz).filter((e) => e.getAttribute && e.getAttribute(a) === v);

describe('login de CLI: leitura do retrato das máquinas', () => {
  test('pendências: só máquina ativa com o bloco, motivo e conta', () => {
    const p = pendenciasDosNos(NOS);
    assert.deepEqual(p, [{ no: 'no-prod', nome: 'prod', cli: 'github', motivo: 'git_sem_credencial', conta: 'robo' }]);
    assert.equal(textoPendencia(p[0]), 'Git sem credencial do GitHub no nó prod');
    assert.equal(textoPendencia({ cli: 'github', motivo: 'sem_login', nome: 'x' }), 'Login do GitHub pendente no nó x');
    assert.equal(textoPendencia({ cli: 'github', motivo: 'sem_escopo_repo', nome: 'x' }), 'Token do GitHub sem escopo repo no nó x');
    assert.deepEqual(pendenciasDosNos(null), []);
  });

  test('estado do GitHub por máquina, com motor antigo à parte', () => {
    const g = githubDosNos(NOS);
    assert.deepEqual(g.map((x) => [x.no, x.estado, x.suporta]), [
      ['no-prod', 'pendente', true], ['no-pc', 'ok', true], ['no-velho', 'motor_antigo', false],
    ]);
    assert.equal(githubPronto(NOS), false);
    assert.equal(githubPronto(NOS.slice(1)), true);
    assert.equal(githubPronto([]), false);
  });

  test('texto do resultado do login', () => {
    assert.deepEqual(textoResultado({ feito: true, conta: 'robo' }, 'prod'), { erro: false, texto: 'GitHub ligado em prod como robo.' });
    assert.match(textoResultado({ feito: false, falha: 'token_sem_escopo' }, 'prod').texto, /repo e read:org/);
    assert.match(textoResultado({ feito: false, estado: 'pendente', motivo: 'git_sem_credencial' }, 'prod').texto, /git sem credencial/);
    assert.deepEqual(
      textoResultado({ cli: 'wrangler', feito: true, conta: 'Conta Exemplo' }, 'prod'),
      { erro: false, texto: 'Cloudflare (wrangler) ligado em prod como Conta Exemplo.' },
    );
    assert.match(textoResultado({ cli: 'wrangler', feito: false, falha: 'wrangler_recusou_token' }, 'prod').texto, /Cloudflare recusou/);
    assert.equal(textoResultado(null, 'prod').erro, true);
  });

  test('estado do Wrangler por máquina', () => {
    const nosWrangler = [
      { no: 'no-prod', nome: 'prod', dono: 'leo', estado: 'ativo', estado_conexao: 'conectado',
        ultimo_estado: retrato([{ cli: 'wrangler', estado: 'pendente', motivo: 'sem_login', desde: 5 }]) },
      { no: 'no-pc', maquina: 'pc-casa', dono: 'ana', estado: 'ativo', estado_conexao: 'conectado',
        ultimo_estado: retrato([{ cli: 'wrangler', estado: 'ok', conta: 'Conta Exemplo', desde: 1 }]) },
    ];
    assert.deepEqual(wranglerDosNos(nosWrangler).map((x) => [x.no, x.estado, x.conta]), [
      ['no-prod', 'pendente', ''], ['no-pc', 'ok', 'Conta Exemplo'],
    ]);
  });

  test('passo do GitHub no guia: feito vem do retrato, não do servidor', () => {
    assert.ok(PRIMEIROS_PASSOS.some(([id, , secao]) => id === 'github' && secao === 'agentes'));
    assert.deepEqual(feitosDoGuia(['empresa', 'github'], NOS), ['empresa']);
    assert.deepEqual(feitosDoGuia(['empresa'], NOS.slice(1)), ['empresa', 'github']);
  });
});

describe('login de CLI: tela', () => {
  test('bloco: botão só para dono ou admin, máquina com o bloco e conectada; token nunca no corpo', async () => {
    const des = instalarDomFalso();
    const pedidos = [];
    const rest = mockFetch(async (url, init) => {
      pedidos.push({ url, init });
      if (url.endsWith('/api/v1/nos/no-prod/logins-cli/github')) return { body: { ok: true, cli: 'github', feito: true, estado: 'ok', conta: 'robo' } };
      if (url.endsWith('/api/v1/nos')) return { body: { nos: NOS } };
      return { body: {} };
    });
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', papel: 'membro', tipo_ator: 'pessoa' };
      const sec = blocoGithub({ aoMudar: () => {}, nos: NOS, admin: false });
      document.body.append(sec);
      assert.equal(sec.getAttribute('data-bloco'), 'github-maquinas');
      const botoes = comAttr(sec, 'data-acao', 'entrar-github');
      // Só a prod: a do pc é da Ana e a velha não tem o bloco (motor antigo).
      assert.equal(botoes.length, 1);
      assert.equal(comAttr(sec, 'data-no-github', 'no-velho').length, 1);
      assert.match(sec.textContent, /motor sem conferência/);
      assert.match(sec.textContent, /Não cole o token no chat/);
      const campo = comAttr(sec, 'data-campo', 'item-cofre-github')[0];
      assert.equal(campo.value, ITEM_PADRAO);
      botoes[0].dispatch('click');
      await new Promise((r) => setTimeout(r, 30));
      const post = pedidos.find((p) => p.url.endsWith('/logins-cli/github'));
      assert.ok(post, 'chamou a rota');
      assert.equal(post.init.method, 'POST');
      assert.deepEqual(JSON.parse(post.init.body), { item: 'GITHUB_TOKEN' });
      const admin = blocoGithub({ aoMudar: () => {}, nos: NOS, admin: true });
      assert.equal(comAttr(admin, 'data-acao', 'entrar-github').length, 2);
      const btChaves = comAttr(sec, 'data-acao', 'abrir-chaves-cofre');
      assert.equal(btChaves.length, 1);
      const navs = [];
      const { ouvir } = await import('../crates/servico/web/ativos/js/estado.js');
      const offNav = ouvir('navegar', (d) => navs.push(d));
      try {
        btChaves[0].dispatch('click');
        assert.deepEqual(navs, [{ vista: 'conexoes', subvista: 'chaves' }]);
      } finally {
        offNav();
      }
    } finally {
      rest();
      document.body.replaceChildren();
      des();
    }
  });

  test('faixa: aparece com pendência, some quando o retrato volta ok', () => {
    const des = instalarDomFalso();
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', papel: 'membro', tipo_ator: 'pessoa' };
      estado.nos = NOS;
      // #casca com a faixa de cota: a de login entra logo depois dela.
      const casca = new ElementoFalso('div');
      casca.id = 'casca';
      const cota = new ElementoFalso('div');
      cota.id = 'n4t-faixa-cota';
      casca.append(cota);
      document.body.append(casca);
      ligarFaixaLoginCli();
      const faixa = document.getElementById('n4t-faixa-login-cli');
      assert.ok(faixa);
      assert.equal(faixa.parentNode, casca);
      assert.equal(faixa.hidden, false);
      assert.match(faixa.textContent, /Git sem credencial do GitHub no nó prod/);
      assert.equal(comAttr(faixa, 'data-acao', 'resolver-login-cli').length, 1);
      estado.nos = NOS.slice(1);
      emitir('nos-lista');
      assert.equal(faixa.hidden, true);
    } finally {
      emitir('estado-limpo');
      limparEstado();
      document.body.replaceChildren();
      des();
    }
  });

  test('blocoWrangler: envia item do cofre para /logins-cli/wrangler e faixa mostra texto da Cloudflare', async () => {
    const des = instalarDomFalso();
    const pedidos = [];
    const nosWrangler = [
      { no: 'no-prod', nome: 'prod', dono: 'leo', estado: 'ativo', estado_conexao: 'conectado',
        ultimo_estado: retrato([{ cli: 'wrangler', estado: 'pendente', motivo: 'sem_login', desde: 5 }]) },
    ];
    const rest = mockFetch(async (url, init) => {
      pedidos.push({ url, init });
      if (url.endsWith('/api/v1/nos/no-prod/logins-cli/wrangler')) {
        return { body: { ok: true, cli: 'wrangler', feito: true, estado: 'ok', conta: 'Conta Exemplo' } };
      }
      if (url.endsWith('/api/v1/nos')) return { body: { nos: nosWrangler } };
      return { body: {} };
    });
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', papel: 'membro', tipo_ator: 'pessoa' };
      estado.nos = nosWrangler;
      const casca = new ElementoFalso('div');
      casca.id = 'casca';
      const cota = new ElementoFalso('div');
      cota.id = 'n4t-faixa-cota';
      casca.append(cota);
      document.body.append(casca);
      ligarFaixaLoginCli();
      const faixa = document.getElementById('n4t-faixa-login-cli');
      assert.equal(faixa.hidden, false);
      assert.match(faixa.textContent, /Login do Cloudflare \(wrangler\) pendente no nó prod/);
      assert.match(faixa.textContent, /publicar na Cloudflare/);

      const sec = blocoWrangler({ aoMudar: () => {}, nos: nosWrangler, admin: false });
      document.body.append(sec);
      assert.equal(sec.getAttribute('data-bloco'), 'wrangler-maquinas');
      const campo = comAttr(sec, 'data-campo', 'item-cofre-wrangler')[0];
      assert.equal(campo.value, ITEM_PADRAO_WRANGLER);
      const botoes = comAttr(sec, 'data-acao', 'entrar-wrangler');
      assert.equal(botoes.length, 1);
      botoes[0].dispatch('click');
      await new Promise((r) => setTimeout(r, 30));
      const post = pedidos.find((p) => p.url.endsWith('/logins-cli/wrangler'));
      assert.ok(post, 'chamou a rota do wrangler');
      assert.equal(post.init.method, 'POST');
      assert.deepEqual(JSON.parse(post.init.body), { item: 'CLOUDFLARE_API_TOKEN' });
    } finally {
      emitir('estado-limpo');
      limparEstado();
      rest();
      document.body.replaceChildren();
      des();
    }
  });
});
