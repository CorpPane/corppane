// Botões Terminal / Arquivos / Nova conversa do painel de Servidores ligados ao GerenciadorAbas (W-144, W-149, W-150).
// Execução: node --test portal-testes/servidores-abas.test.mjs

import test from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';

import { WEB } from './medir.mjs';
import { instalarDomFalso, elementos } from './dom-falso.mjs';

const JS = join(WEB, 'ativos', 'js');
const { equal: eq, deepEqual: deq, ok } = assert;
const esp = (ms = 5) => new Promise((r) => setTimeout(r, ms));
const SRV = { id: 'srv_1', nome: 'vps-prod', estado_conexao: 'online', ambiente: 'producao', transporte: 'direto', nivel_permissao: 'operar', usuario_remoto: 'deploy', host: '10.0.0.1' };

function respJson(dados, status = 200) {
  return { ok: status < 400, status, headers: { get: (k) => (k.toLowerCase() === 'content-type' ? 'application/json' : null) }, async json() { return dados; }, async text() { return JSON.stringify(dados); } };
}

test('chave das abas: term-ssh:<servidor>:<terminal> e sftp:<servidor>, recusa chave torta', async () => {
  const A = await import(join(JS, 'lazy', 'servidores-abas.js'));
  deq(A.lerChaveServidor('term-ssh:srv_1:term_9'), { tipo: 'term', servidor_id: 'srv_1', terminal_id: 'term_9' });
  deq(A.lerChaveServidor('term-ssh:srv_1:novo-abc1'), { tipo: 'term', servidor_id: 'srv_1', terminal_id: null });
  deq(A.lerChaveServidor('sftp:srv_1'), { tipo: 'sftp', servidor_id: 'srv_1', terminal_id: null });
  for (const ruim of ['term-ssh:srv_1', 'term-ssh:srv/1:t', 'term-ssh:a:b:c', 'sftp:../x', 'sftp:', 'terminal:terminal', '']) {
    eq(A.lerChaveServidor(ruim), null, ruim);
  }
  ok(A.ehAbaServidor({ chave: 'sftp:srv_1' }) && !A.ehAbaServidor({ chave: 'app:sftp' }));
});

test('Terminal abre aba terminal (Alt+Clique divide), Arquivos abre SFTP, Nova conversa só pré-preenche', async () => {
  const des = instalarDomFalso();
  try {
    const palco = document.createElement('div');
    palco.id = 'palco-abas';
    document.body.append(palco);
    const { GerenciadorAbas } = await import(join(JS, 'abas.js'));
    const A = await import(join(JS, 'lazy', 'servidores-abas.js'));
    const g = new GerenciadorAbas({ ehDesktopLargo: () => true });
    g.abrir({ tipo: 'orq', vista: 'caixa', chave: 'orq:caixa', titulo: 'Caixa' }, { persistir: false });
    const pedidos = [];
    const sessoes = [];
    const d = A.depsAbasServidores({ obterAbas: () => g, aoNovoPedido: (t) => pedidos.push(t), aoNovaSessao: (_el, no) => sessoes.push(no) });

    const t1 = d.aoAbrirTerminal(SRV, {});
    eq(t1.tipo, 'terminal');
    ok(/^term-ssh:srv_1:novo-/.test(t1.chave));
    ok(/vps-prod · PROD/.test(t1.titulo));
    eq(g.paineis.length, 1);
    const t2 = d.aoAbrirTerminal(SRV, { split: true });
    ok(t2.id !== t1.id, 'segundo terminal no mesmo servidor é outra aba');
    eq(g.paineis.length, 2, 'Alt+Clique abre em split');
    ok(g.paineis[1].abas.some((a) => a.id === t2.id));
    const t3 = d.aoAbrirTerminal(SRV, { terminal_id: 'term_9' });
    eq(t3.chave, 'term-ssh:srv_1:term_9', 'terminal ativo da árvore reabre pela chave');
    eq(d.aoAbrirTerminal(SRV, { terminal_id: 'term_9' }).id, t3.id, 'mesma chave foca a aba existente');

    const s1 = d.aoAbrirSftp(SRV, {});
    deq([s1.tipo, s1.chave, s1.slug], ['app', 'sftp:srv_1', 'sftp-srv_1']);
    eq(d.aoAbrirSftp(SRV, {}).id, s1.id, 'SFTP é uma aba por servidor');
    const arq = d.aoAbrirSftp({ no: 'no-a', nome: 'casa' }, { ehNo: true });
    deq([arq.tipo, arq.vista], ['arquivo', 'arquivos'], 'Arquivos de Nó abre a vista Arquivos');

    d.aoNovaConversa(SRV, {});
    deq(pedidos, ['No servidor vps-prod (servidor_id srv_1): ']);
    d.aoNovaConversa({ no: 'no-a', nome: 'casa' }, { ehNo: true });
    deq(sessoes, ['no-a']);

    // persistência: nada além de tipo/chave/título (W-149 #4: nunca saída nem objeto do servidor)
    const arr = JSON.stringify(g.exportarArranjo());
    ok(!arr.includes('10.0.0.1') && !arr.includes('deploy') && !arr.includes('meta'));
    ok(d.aoAbrirTerminal({ id: 'a:b' }, {}) === null, 'id com ":" não vira chave');
  } finally {
    des();
  }
});

test('Corpo das abas: SFTP lista, terminal troca novo-… pelo terminal_id real, fechar destrói, restaurada não reconecta', async () => {
  const des = instalarDomFalso();
  const E = await import(join(JS, 'estado.js'));
  const [fetchOrig, esOrig] = [globalThis.fetch, globalThis.EventSource];
  const urls = [];
  const fontes = [];
  globalThis.EventSource = class {
    constructor(url) { this.url = url; this.readyState = 1; fontes.push(this); }
    addEventListener() {}
    close() { this.fechado = true; this.readyState = 2; }
  };
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    urls.push(`${init.method || 'GET'} ${u}`);
    if (u.includes('/arquivos/listar')) return respJson({ caminho: '/home/deploy', itens: [{ nome: 'app', diretorio: true }] });
    if (u.endsWith('/terminais') && init.method === 'POST') return respJson({ terminal_id: 'term_9', servidor_id: 'srv_1', cols: 80, rows: 24 });
    if (u.includes('/desafio')) return respJson({ desafio_nivel3_id: 'd1' });
    if (u.startsWith('/api/v1/servidores/painel')) return respJson({ nos: [], servidores_ssh: [{ ...SRV, ambiente: 'homologacao' }], capacidades: {}, totais: { total: 1 } });
    return respJson({});
  };
  try {
    E.limparEstado();
    E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
    E.estado.areaAtiva = 'a';
    const palco = document.createElement('div');
    palco.id = 'palco-abas';
    document.body.append(palco);
    const { GerenciadorAbas } = await import(join(JS, 'abas.js'));
    const P = await import(join(JS, 'lazy', 'apps-palco.js'));
    const A = await import(join(JS, 'lazy', 'servidores-abas.js'));
    const montagens = [];
    const g = new GerenciadorAbas({
      ehDesktopLargo: () => true,
      aoMontarDinamico: (aba, box) => montagens.push(P.montarAbaDinamica(aba, box, { abas: g })),
      aoDesmontarDinamico: (id, tipo) => P.desmontarAbaDinamica(id, tipo),
    });
    g.restaurarParaArea('a');
    const homolog = { ...SRV, ambiente: 'homologacao' };
    const d = A.depsAbasServidores({ obterAbas: () => g });

    const s1 = d.aoAbrirSftp(homolog, {});
    await Promise.all(montagens);
    await esp();
    ok(urls.some((u) => u.startsWith('GET /api/v1/servidores/srv_1/arquivos/listar')), 'SFTP lista a pasta ao montar');
    const boxS = g.iframesApp.get(s1.id);
    ok(boxS && [...elementos(boxS)].some((el) => (el.className || '').includes('srv-sftp')), 'corpo é o navegador SFTP, não o palco de apps');

    const t1 = d.aoAbrirTerminal(homolog, {});
    await Promise.all(montagens);
    await esp();
    ok(urls.includes('POST /api/v1/servidores/srv_1/terminais'), 'terminal novo pede PTY');
    eq(t1.chave, 'term-ssh:srv_1:term_9', 'chave passa a ter o terminal_id real');
    ok(fontes.some((f) => f.url.includes('/terminais/term_9/fluxo')));
    eq(A.contarAbasServidor(), 2);

    await g.fechar(t1.id, { forcar: true });
    eq(A.contarAbasServidor(), 1, 'fechar a aba destrói o terminal');
    ok(fontes.every((f) => f.fechado), 'EventSource do terminal fechado');

    P.limparOnda3(true);
    eq(A.contarAbasServidor(), 0, 'sair limpa todas as abas de Servidores');

    // Arranjo restaurado: sem meta, desenha "Reabrir" e não abre PTY sozinho
    const n = urls.length;
    g.aplicarArranjo({ v: 1, paineis: [{ id: 'p1', ativaChave: 'term-ssh:srv_1:term_9', abas: [{ tipo: 'terminal', chave: 'term-ssh:srv_1:term_9', titulo: 'vps-prod' }] }] }, false);
    await Promise.all(montagens);
    await esp();
    eq(urls.slice(n).filter((u) => u.includes('/terminais')).length, 0, 'restaurada não reconecta');
    const aba = g.paineis[0].abas[0];
    const box = g.corposTerm.get(aba.id);
    const bt = [...elementos(box)].find((el) => el.getAttribute && el.getAttribute('data-acao') === 'reabrir-servidor');
    ok(bt, 'botão Reabrir');
    bt.dispatch('click');
    await esp(20);
    ok(urls.slice(n).some((u) => u.startsWith('GET /api/v1/servidores/painel')), 'Reabrir busca o servidor no painel');
    ok(fontes.some((f) => !f.fechado && f.url.includes('/terminais/term_9/fluxo')), 'Reabrir religa o terminal existente');
    eq(urls.slice(n).filter((u) => u === 'POST /api/v1/servidores/srv_1/terminais').length, 0, 'religar não cria PTY nova');
    P.limparOnda3(true);
  } finally {
    globalThis.fetch = fetchOrig;
    if (esOrig === undefined) delete globalThis.EventSource;
    else globalThis.EventSource = esOrig;
    E.limparEstado();
    des();
  }
});

// ---------- R2: A-2 (store fora de Conexões) e A-3 (montagem concorrente) ----------
async function comPalco(fn) {
  const des = instalarDomFalso();
  const E = await import(join(JS, 'estado.js'));
  const { storeServidores } = await import(join(JS, 'lazy', 'servidores-api.js'));
  const [fetchOrig, esOrig] = [globalThis.fetch, globalThis.EventSource];
  const urls = [];
  const fontes = [];
  let atrasar = null;
  globalThis.EventSource = class {
    constructor(url) { this.url = url; this.readyState = 1; fontes.push(this); }
    addEventListener() {}
    close() { this.fechado = true; this.readyState = 2; }
  };
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    urls.push(`${init.method || 'GET'} ${u}`);
    if (u.startsWith('/api/v1/servidores/painel')) {
      if (atrasar) await atrasar;
      return respJson({ nos: [], servidores_ssh: [{ ...SRV, ambiente: 'homologacao' }], capacidades: {}, totais: { total: 1 } });
    }
    return respJson({});
  };
  try {
    E.limparEstado();
    storeServidores.zerar();
    E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
    E.estado.areaAtiva = 'a';
    const palco = document.createElement('div');
    palco.id = 'palco-abas';
    document.body.append(palco);
    const { GerenciadorAbas } = await import(join(JS, 'abas.js'));
    const P = await import(join(JS, 'lazy', 'apps-palco.js'));
    const A = await import(join(JS, 'lazy', 'servidores-abas.js'));
    const montagens = [];
    const g = new GerenciadorAbas({
      ehDesktopLargo: () => true,
      aoMontarDinamico: (aba, box) => montagens.push(P.montarAbaDinamica(aba, box, { abas: g })),
      aoDesmontarDinamico: (id, tipo) => P.desmontarAbaDinamica(id, tipo),
    });
    g.restaurarParaArea('a');
    const restaurar = () => {
      g.aplicarArranjo({ v: 1, paineis: [{ id: 'p1', ativaChave: 'term-ssh:srv_1:term_9', abas: [{ tipo: 'terminal', chave: 'term-ssh:srv_1:term_9', titulo: 'vps-prod' }] }] }, false);
      const aba = g.paineis[0].abas[0];
      const box = g.corposTerm.get(aba.id);
      const bt = [...elementos(box)].find((el) => el.getAttribute && el.getAttribute('data-acao') === 'reabrir-servidor');
      return { aba, box, bt };
    };
    await fn({ E, g, P, A, store: storeServidores, urls, fontes, montagens, restaurar, atrasarCom: (p) => { atrasar = p; } });
  } finally {
    const P = await import(join(JS, 'lazy', 'apps-palco.js'));
    P.limparOnda3(true);
    globalThis.fetch = fetchOrig;
    if (esOrig === undefined) delete globalThis.EventSource;
    else globalThis.EventSource = esOrig;
    E.limparEstado();
    des();
  }
}
const vivas = (fontes) => fontes.filter((f) => !f.fechado).length;

test('R2 A-2: "Reabrir" sem nunca abrir Conexões; sair e troca de área zeram o store', async () => {
  for (const sair of [true, false]) {
    await comPalco(async ({ P, A, store, fontes, montagens, restaurar }) => {
      await Promise.all(montagens);
      const { bt } = restaurar();
      await Promise.all(montagens);
      ok(bt, 'Reabrir desenhado');
      bt.dispatch('click');
      await esp(20);
      eq(store.estado.servidores_ssh.length, 1, 'Reabrir carregou a lista');
      eq(A.contarAbasServidor(), 1);
      P.limparOnda3(sair); // sair (true) ou troca de área (false)
      eq(store.estado.servidores_ssh.length, 0, sair ? 'sair zera a lista' : 'troca de área zera a lista');
      eq(store.estado.totais._carregado, false);
      eq(A.contarAbasServidor(), 0);
      eq(vivas(fontes), 0);
      eq(A.repasseSseAtivo(), false);
    });
  }
});

test('R2 A-3: duplo clique em "Reabrir" abre um terminal só; fechar, sair ou trocar de área não deixa terminal nem ouvinte', async () => {
  for (const fim of ['fechar', 'sair', 'area']) {
    await comPalco(async ({ g, P, A, fontes, montagens, restaurar }) => {
      await Promise.all(montagens);
      const { aba, bt } = restaurar();
      await Promise.all(montagens);
      bt.dispatch('click');
      bt.dispatch('click');
      ok(bt.disabled, 'botão desabilitado enquanto reabre');
      await esp(20);
      eq(fontes.length, 1, 'um fluxo de terminal só');
      eq(A.contarAbasServidor(), 1);
      if (fim === 'fechar') await g.fechar(aba.id, { forcar: true });
      else P.limparOnda3(fim === 'sair');
      eq(A.contarAbasServidor(), 0, fim);
      eq(vivas(fontes), 0, `${fim}: nenhum terminal vivo`);
      eq(A.repasseSseAtivo(), false, `${fim}: nenhum ouvinte SSE`);
    });
  }
});

test('R2 A-3: duas montagens concorrentes da mesma aba destroem a perdedora; limpar zera tudo', async () => {
  await comPalco(async ({ A, fontes }) => {
    const box = document.createElement('div');
    document.body.append(box);
    const aba = { id: 'aba-x', chave: 'term-ssh:srv_1:term_9', tipo: 'terminal', meta: { servidor: { ...SRV, ambiente: 'homologacao' } } };
    const m1 = A.montarAbaServidor(aba, box, {});
    const m2 = A.montarAbaServidor(aba, box, {});
    await Promise.all([m1, m2]);
    await esp(10);
    eq(A.contarAbasServidor(), 1);
    eq(vivas(fontes), 1, 'só a montagem vencedora tem terminal vivo');
    A.limparAbasServidor();
    eq(A.contarAbasServidor(), 0);
    eq(vivas(fontes), 0);
    eq(A.repasseSseAtivo(), false);
  });
});

test('R2 A-3: sair durante a busca do "Reabrir" não monta nada depois', async () => {
  await comPalco(async ({ P, A, fontes, montagens, restaurar, atrasarCom }) => {
    await Promise.all(montagens);
    let soltar;
    atrasarCom(new Promise((r) => { soltar = r; }));
    const { bt } = restaurar();
    await Promise.all(montagens);
    bt.dispatch('click');
    await esp();
    P.limparOnda3(true);
    soltar();
    await esp(20);
    eq(A.contarAbasServidor(), 0);
    eq(fontes.length, 0, 'nenhum terminal aberto depois do sair');
    eq(A.repasseSseAtivo(), false);
  });
});

test('R3 N-6: falha na carga ou na montagem do "Reabrir" reabilita o botão e avisa', async () => {
  for (const onde of ['carga', 'montagem']) {
    await comPalco(async ({ A, store, fontes, montagens, restaurar }) => {
      await Promise.all(montagens);
      const { bt } = restaurar();
      await Promise.all(montagens);
      const cpOrig = store.carregarPainel;
      if (onde === 'carga') store.carregarPainel = async () => { throw new Error('rede'); };
      else {
        // montagem lança (como o import() do pedaço lazy rejeitando): o primeiro createElement depois do clique falha
        const ce = document.createElement;
        document.createElement = function (...a) { document.createElement = ce; throw new Error('pedaço lazy não baixou'); };
      }
      try {
        bt.dispatch('click');
        ok(bt.disabled, 'desabilitado enquanto tenta');
        await esp(20);
        eq(bt.disabled, false, `${onde}: botão volta a funcionar`);
        if (onde === 'carga') eq(A.contarAbasServidor(), 0);
      } finally {
        store.carregarPainel = cpOrig;
      }
      eq(fontes.length, 0);
    });
  }
});
