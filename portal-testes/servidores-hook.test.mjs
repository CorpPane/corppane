// Hook lazy da aba Servidores em Conexões (CADERNO-TELA-SERVIDORES item 4 / C-33 e TS-18).
// Execução: node --test portal-testes/servidores-hook.test.mjs

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, relative } from 'node:path';

import { medirPacote, arquivosIniciais, semComentariosJs, WEB } from './medir.mjs';
import { instalarDomFalso, elementos } from './dom-falso.mjs';

const JS = join(WEB, 'ativos', 'js');
const { equal: eq, deepEqual: deq, ok } = assert;
const esp = (ms = 5) => new Promise((r) => setTimeout(r, ms));

test('C-33 / TS-18: pacote inicial <= 150 KiB e 0 referência a lazy/servidores* fora de lazy/', () => {
  const p = medirPacote(WEB);
  ok(p.dentro, `pacote inicial estourou 150 KiB: ${p.gzip} B`);
  for (const f of arquivosIniciais(WEB).filter((x) => /\.m?js$/.test(x))) {
    ok(!/lazy\/servidores/.test(semComentariosJs(readFileSync(f, 'utf8'))), `${relative(WEB, f)} cita lazy/servidores*`);
  }
  const fonte = readFileSync(join(JS, 'lazy', 'conexoes.js'), 'utf8');
  ok(!/^import[^;]*servidores/m.test(fonte), 'conexoes.js não importa servidores* estaticamente');
  ok(/import\('\.\/servidores-painel\.js'\)/.test(fonte) && /import\('\.\/servidores-modais\.js'\)/.test(fonte));
});

test('Rota /conexoes/servidores e URL canônica da sub-vista', async () => {
  const { rotaAtual } = await import(join(JS, 'main.js'));
  const { rotaSubvistaConexoes, SUBVISTAS_CONEXOES } = await import(join(JS, 'lazy', 'conexoes.js'));
  deq(SUBVISTAS_CONEXOES[0], ['servidores', 'Servidores']);
  eq(rotaSubvistaConexoes('servidores'), '/conexoes/servidores');
  eq(rotaSubvistaConexoes('maquinas'), '/conexoes/servidores', 'Máquinas virou atalho (#3991)');
  eq(rotaSubvistaConexoes('parear'), '/conexoes/servidores/parear');
  ok(!SUBVISTAS_CONEXOES.some(([id]) => id === 'maquinas'), 'sem sub-aba Máquinas');
  const locOrig = globalThis.location;
  try {
    globalThis.location = { pathname: '/conexoes/servidores' };
    deq(rotaAtual(), { vista: 'conexoes', subvista: 'servidores' });
    globalThis.location = { pathname: '/conexoes/maquinas' };
    deq(rotaAtual(), { vista: 'conexoes', subvista: 'maquinas' }, 'alias antigo segue reconhecido (conexoes.js abre Servidores)');
    for (const p of ['/conexoes', '/nos']) {
      globalThis.location = { pathname: p };
      deq(rotaAtual(), { vista: 'conexoes', subvista: 'servidores' }, p);
    }
    globalThis.location = { pathname: '/conexoes/servidores/parear' };
    deq(rotaAtual(), { vista: 'conexoes', subvista: 'parear' });
  } finally {
    if (locOrig === undefined) delete globalThis.location;
    else globalThis.location = locOrig;
  }
});

test('Aba Servidores baixa servidores-painel.js só no 1º uso e recarrega ao voltar', async () => {
  const E = await import(join(JS, 'estado.js'));
  const { VistaConexoes } = await import(join(JS, 'lazy', 'conexoes.js'));
  const soltar = instalarDomFalso();
  const [fetchOrig, siOrig, winOrig] = [globalThis.fetch, globalThis.setInterval, globalThis.window];
  const pedidos = [];
  globalThis.window = { addEventListener() {}, removeEventListener() {} };
  globalThis.fetch = async (url) => {
    pedidos.push(String(url));
    const dados = String(url).startsWith('/api/v1/servidores/painel')
      ? { nos: [], servidores_ssh: [{ id: 'srv_1', nome: 'vps-prod', estado_conexao: 'online', ambiente: 'producao', transporte: 'direto', nivel_permissao: 'operar' }], capacidades: {}, totais: { total: 1, online: 1 } }
      : { pedidos: [] };
    return { ok: true, status: 200, headers: { get: (k) => (k.toLowerCase() === 'content-type' ? 'application/json' : null) }, async json() { return dados; }, async text() { return JSON.stringify(dados); } };
  };
  try {
    E.limparEstado();
    E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
    E.estado.areaAtiva = 'a';
    E.estado.vista = 'conexoes';
    const raiz = document.createElement('div');
    document.body.append(raiz);
    globalThis.setInterval = () => 0; // relógio de pareamento da VistaNos
    let vc;
    try { vc = new VistaConexoes(raiz, {}); } finally { globalThis.setInterval = siOrig; }
    eq(vc.painelSrv, undefined, 'nada de servidores antes de abrir a aba');

    vc.definirSubvista('servidores', true);
    eq(E.estado.subvista.conexoes, 'servidores');
    deq([vc.boxServidores.hidden, vc.boxMaquinas.hidden, vc.boxExtra.hidden, vc.btParear.hidden], [false, true, true, false], 'Parear máquina também em Servidores (#3991)');
    const p1 = vc.painelSrv;
    ok(p1 && typeof p1.then === 'function', 'import() disparado');
    await p1;
    await esp();
    ok(pedidos.some((u) => u.startsWith('/api/v1/servidores/painel')), 'painel carregado ao abrir');
    const textos = [...elementos(vc.boxServidores)].map((el) => el.textContent || '').join(' ');
    ok(/vps-prod/.test(textos), 'cartão do servidor desenhado na aba');

    const n = pedidos.length;
    vc.definirSubvista('parear', true);
    eq(vc.boxServidores.hidden, true);
    vc.definirSubvista('servidores', true);
    eq(vc.painelSrv, p1, 'reabrir não monta de novo');
    await esp();
    ok(pedidos.slice(n).some((u) => u.startsWith('/api/v1/servidores/painel')), 'reabrir recarrega o painel');

    // escondida, a troca de área não busca nada de servidores
    raiz.hidden = true;
    const m = pedidos.length;
    E.emitir('area-trocada');
    await esp();
    eq(pedidos.slice(m).filter((u) => u.includes('/servidores/')).length, 0);
  } finally {
    globalThis.fetch = fetchOrig;
    if (winOrig === undefined) delete globalThis.window;
    else globalThis.window = winOrig;
    E.limparEstado();
    soltar();
  }
});

// ---------- R1: sair, 401, troca de área e CSS versionado ----------
function montarCenario() {
  const fila = []; // respostas de /servidores/painel pendentes, em ordem de pedido
  const pedidos = [];
  const fetchFalso = async (url, init = {}) => {
    const u = String(url);
    pedidos.push(u);
    if (!u.startsWith('/api/v1/servidores/painel')) return respostaJson({ pedidos: [] });
    return new Promise((ok, falha) => {
      const item = { ok, falha, sinal: init.signal };
      if (init.signal) init.signal.addEventListener('abort', () => { const e = new Error('abortado'); e.name = 'AbortError'; falha(e); }, { once: true });
      fila.push(item);
    });
  };
  return { fila, pedidos, fetchFalso };
}
function respostaJson(dados, status = 200) {
  return { ok: status < 400, status, headers: { get: (k) => (k.toLowerCase() === 'content-type' ? 'application/json' : null) }, async json() { return dados; }, async text() { return JSON.stringify(dados); } };
}
const painelCom = (nome) => respostaJson({ nos: [], servidores_ssh: [{ id: `srv_${nome}`, nome, estado_conexao: 'online', ambiente: 'homologacao', transporte: 'direto', nivel_permissao: 'operar' }], capacidades: {} });
const textoDe = (el) => [...elementos(el)].map((x) => x.textContent || '').join(' ');

async function comVista(fn) {
  const E = await import(join(JS, 'estado.js'));
  const { VistaConexoes } = await import(join(JS, 'lazy', 'conexoes.js'));
  const { storeServidores } = await import(join(JS, 'lazy', 'servidores-api.js'));
  const soltar = instalarDomFalso();
  const [fetchOrig, siOrig, winOrig] = [globalThis.fetch, globalThis.setInterval, globalThis.window];
  const c = montarCenario();
  globalThis.window = { addEventListener() {}, removeEventListener() {} };
  globalThis.fetch = c.fetchFalso;
  try {
    E.limparEstado();
    storeServidores.zerar();
    E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
    E.estado.areaAtiva = 'a';
    E.estado.vista = 'conexoes';
    const raiz = document.createElement('div');
    document.body.append(raiz);
    globalThis.setInterval = () => 0;
    let vc;
    try { vc = new VistaConexoes(raiz, {}); } finally { globalThis.setInterval = siOrig; }
    try {
      await fn({ E, vc, raiz, c, store: storeServidores });
    } finally {
      raiz.hidden = true; // os ouvintes da vista ficam no barramento: escondida, ela não reage nos testes seguintes
    }
  } finally {
    globalThis.fetch = fetchOrig;
    if (winOrig === undefined) delete globalThis.window;
    else globalThis.window = winOrig;
    E.limparEstado();
    storeServidores.zerar();
    soltar();
  }
}

test('W-95: sair (estado-limpo) desmonta o painel, limpa a aba e zera o store', async () => {
  await comVista(async ({ E, vc, c, store }) => {
    vc.definirSubvista('servidores', true);
    await vc.painelSrv;
    await esp();
    c.fila.shift().ok(painelCom('vps-prod'));
    await esp();
    ok(/vps-prod/.test(textoDe(vc.boxServidores)));
    E.limparEstado(); // sair e 401 da casca passam por aqui
    eq(vc.painelSrv, null, 'painel desmontado');
    ok(!/vps-prod/.test(textoDe(vc.boxServidores)), 'lista some da aba');
    eq(store.estado.servidores_ssh.length, 0, 'store zerado');
    eq(store.estado.totais._carregado, false);
  });
});

test('W-95: 401 da API de servidores zera o store; resposta pendente de antes do sair é descartada', async () => {
  await comVista(async ({ E, vc, c, store }) => {
    vc.definirSubvista('servidores', true);
    await vc.painelSrv;
    await esp();
    c.fila.shift().ok(painelCom('vps-prod'));
    await esp();
    // 401 numa recarga: on401 da API de servidores zera tudo
    vc.definirSubvista('parear', true);
    vc.definirSubvista('servidores', true);
    await esp();
    c.fila.shift().ok(respostaJson({ erro: { codigo: 'nao_autenticado' } }, 401));
    await esp(10);
    eq(store.estado.servidores_ssh.length, 0, '401 zera o store');
    ok(!/vps-prod/.test(textoDe(vc.boxServidores)), '401 tira a lista da aba');

    // carga pendente quando a sessão acaba: chega depois e não pode voltar a valer
    vc.definirSubvista('parear', true);
    vc.definirSubvista('servidores', true);
    await esp();
    const pendente = c.fila.shift();
    E.limparEstado();
    ok(pendente.sinal && pendente.sinal.aborted, 'sair aborta a carga em curso');
    pendente.ok(painelCom('vps-prod'));
    await esp();
    eq(store.estado.servidores_ssh.length, 0, 'resposta de antes do sair descartada');
  });
});

test('PS-C2: troca de área limpa com a vista escondida (sem buscar) e descarta resposta atrasada da área anterior', async () => {
  await comVista(async ({ E, vc, raiz, c, store }) => {
    vc.definirSubvista('servidores', true);
    await vc.painelSrv;
    await esp();
    c.fila.shift().ok(painelCom('vps-a'));
    await esp();
    ok(/vps-a/.test(textoDe(vc.boxServidores)));

    // escondida: limpa, não busca
    raiz.hidden = true;
    const n = c.pedidos.length;
    E.estado.areaAtiva = 'b';
    E.emitir('area-trocada');
    await esp();
    ok(!/vps-a/.test(textoDe(vc.boxServidores)), 'escondida também limpa');
    eq(store.estado.servidores_ssh.length, 0);
    deq(c.pedidos.slice(n).filter((u) => u.includes('/servidores/')), [], 'L-01: escondida não busca');

    // visível: a carga da área B fica pendente, troca para C, a de B chega depois da de C
    raiz.hidden = false;
    vc.definirSubvista('servidores', true);
    await vc.painelSrv;
    await esp();
    const deB = c.fila.shift();
    E.estado.areaAtiva = 'c';
    E.emitir('area-trocada');
    await vc.painelSrv;
    await esp();
    ok(deB.sinal && deB.sinal.aborted, 'carga da área anterior abortada');
    const deC = c.fila.shift();
    deC.ok(painelCom('vps-c'));
    await esp();
    deB.ok(painelCom('vps-b')); // atrasada
    await esp();
    deq(store.estado.servidores_ssh.map((x) => x.nome), ['vps-c']);
    ok(/vps-c/.test(textoDe(vc.boxServidores)) && !/vps-b|vps-a/.test(textoDe(vc.boxServidores)));
  });
});

test('A-3: CSS da aba pelo caminho versionado (import.meta.url), nunca /ativos/css/… sem versão', async () => {
  const soltar = instalarDomFalso();
  const headOrig = document.head;
  document.head = document.createElement('head'); // o DOM falso não tem <head>
  try {
    const A = await import(join(JS, 'lazy', 'servidores-api.js'));
    A.garantirCssServidores();
    const link = [...elementos(document.head)].find((x) => x.id === 'css-lazy-servidores');
    ok(link);
    const href = link.getAttribute ? link.getAttribute('href') || link.href : link.href;
    eq(href, new URL('../../css/lazy/servidores.css', new URL(`file://${join(JS, 'lazy', 'servidores-api.js')}`)).href);
    ok(!/^\/ativos\/css\//.test(href));
    // no servidor o módulo vem de /ativos/<versao>/js/lazy/ → o CSS sai de /ativos/<versao>/css/lazy/
    eq(new URL('../../css/lazy/servidores.css', 'https://orq.teste/ativos/0a1b2c3d4e5f6a7b/js/lazy/servidores-api.js').pathname, '/ativos/0a1b2c3d4e5f6a7b/css/lazy/servidores.css');
  } finally {
    document.head = headOrig;
    soltar();
  }
});

test('servidor.* do SSE da casca chega ao painel só enquanto Servidores está na tela, sem 2ª conexão (#3963)', async () => {
  const E = await import(join(JS, 'estado.js'));
  const { VistaConexoes } = await import(join(JS, 'lazy', 'conexoes.js'));
  const A = await import(join(JS, 'lazy', 'servidores-abas.js'));
  const { storeServidores } = await import(join(JS, 'lazy', 'servidores-api.js'));
  const soltar = instalarDomFalso();
  const [fetchOrig, siOrig, winOrig, esOrig] = [globalThis.fetch, globalThis.setInterval, globalThis.window, globalThis.EventSource];
  const pedidos = [];
  let fontes = 0;
  globalThis.EventSource = class { constructor() { fontes += 1; } addEventListener() {} close() {} };
  globalThis.window = { addEventListener() {}, removeEventListener() {} };
  globalThis.fetch = async (url) => {
    pedidos.push(String(url));
    const dados = String(url).startsWith('/api/v1/servidores/painel')
      ? { nos: [], servidores_ssh: [{ id: 'srv_1', nome: 'vps-prod', estado_conexao: 'online', ambiente: 'homologacao', transporte: 'direto', nivel_permissao: 'operar' }], capacidades: {} }
      : { pedidos: [] };
    return { ok: true, status: 200, headers: { get: (k) => (k.toLowerCase() === 'content-type' ? 'application/json' : null) }, async json() { return dados; }, async text() { return JSON.stringify(dados); } };
  };
  const srv = () => storeServidores.estado.servidores_ssh.find((x) => x.id === 'srv_1');
  const ev = (nome, dados) => E.emitir('n4t-evento', { nome, dados });
  try {
    E.limparEstado();
    E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
    E.estado.areaAtiva = 'a';
    E.estado.vista = 'conexoes';
    const raiz = document.createElement('div');
    document.body.append(raiz);
    globalThis.setInterval = () => 0;
    let vc;
    try { vc = new VistaConexoes(raiz, {}); } finally { globalThis.setInterval = siOrig; }
    eq(A.repasseSseAtivo(), false, 'nada ouvido antes de montar');

    vc.definirSubvista('servidores', true);
    await vc.painelSrv;
    await esp();
    eq(A.repasseSseAtivo(), true, 'painel na tela ouve');
    ev('servidor.estado', { servidor_id: 'srv_1', estado_conexao: 'degradado', rtt_ms: 42 });
    deq([srv().estado_conexao, srv().rtt_ms], ['degradado', 42], 'evento chega ao store do painel');
    ev('servidor.terminal_aberto', { servidor_id: 'srv_1', terminal_id: 't1', terminais_ativos: 1 });
    eq(storeServidores.estado.totais.terminais_ativos, 1);
    ev('conector.alterado', { servidor_id: 'srv_1' }); // outros nomes não passam
    ev('servidor.inventado', { servidor_id: 'srv_1', estado_conexao: 'offline' });
    eq(srv().estado_conexao, 'degradado');

    vc.definirSubvista('parear', true);
    eq(A.repasseSseAtivo(), false, 'fora da sub-vista o painel solta o barramento');
    ev('servidor.estado', { servidor_id: 'srv_1', estado_conexao: 'offline' });
    eq(srv().estado_conexao, 'degradado', 'escondido não aplica');

    // aba de terminal/SFTP montada segura o repasse mesmo com o painel fora da tela (W-149 chave_alterada <= 2 s)
    const soltarAba = A.assinarRepasseSse();
    eq(A.repasseSseAtivo(), true);
    vc.definirSubvista('servidores', true);
    await esp();
    vc.definirSubvista('parear', true);
    eq(A.repasseSseAtivo(), true, 'painel soltou, aba segue ouvindo');
    soltarAba();
    soltarAba();
    eq(A.repasseSseAtivo(), false, 'soltar duas vezes não desequilibra o contador');

    vc.definirSubvista('servidores', true);
    await esp();
    eq(A.repasseSseAtivo(), true);
    E.emitir('estado-limpo');
    eq(A.repasseSseAtivo(), false, 'sair solta e desmonta');
    eq(vc.painelSrv, null);
    eq(storeServidores.estado.servidores_ssh.length, 0, 'store esvaziado no sair');
    eq(fontes, 0, 'nenhum EventSource novo');
    eq(pedidos.filter((u) => u.includes('fluxo')).length, 0, 'nenhum fetch de fluxo novo');
    raiz.hidden = true;
  } finally {
    globalThis.fetch = fetchOrig;
    if (winOrig === undefined) delete globalThis.window;
    else globalThis.window = winOrig;
    if (esOrig === undefined) delete globalThis.EventSource;
    else globalThis.EventSource = esOrig;
    E.limparEstado();
    soltar();
  }
});

test('#3991: Máquinas e /nos abrem Servidores; pareamento em /conexoes/servidores/parear; Detalhe e Rede do nó; modal leva à tela', async () => {
  const E = await import(join(JS, 'estado.js'));
  const { VistaConexoes } = await import(join(JS, 'lazy', 'conexoes.js'));
  const { storeServidores } = await import(join(JS, 'lazy', 'servidores-api.js'));
  const soltar = instalarDomFalso();
  const [fetchOrig, siOrig, winOrig, histOrig, locOrig] = [globalThis.fetch, globalThis.setInterval, globalThis.window, globalThis.history, globalThis.location];
  const urls = [];
  globalThis.history = { pushState: (_a, _b, u) => urls.push(u), replaceState: (_a, _b, u) => urls.push(u) };
  globalThis.location = { pathname: '/conexoes/maquinas' };
  globalThis.window = { addEventListener() {}, removeEventListener() {} };
  globalThis.fetch = async (url) => {
    const dados = String(url).startsWith('/api/v1/servidores/painel')
      ? { nos: [{ no: 'no-estacao', nome: 'estacao', maquina: 'estacao', dono: 'ana', estado_conexao: 'conectado', tem_ajudante_rede: true }], servidores_ssh: [], capacidades: {} }
      : { pedidos: [] };
    return { ok: true, status: 200, headers: { get: (k) => (k.toLowerCase() === 'content-type' ? 'application/json' : null) }, async json() { return dados; }, async text() { return JSON.stringify(dados); } };
  };
  let raiz;
  try {
    E.limparEstado();
    storeServidores.zerar();
    E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
    E.estado.areaAtiva = 'a';
    E.estado.vista = 'conexoes';
    E.estado.nos = [{ no: 'no-estacao', maquina: 'estacao', dono: 'ana', estado_conexao: 'conectado' }];
    E.estado.nosSituacao = 'ok';
    eq(E.estado.subvista.conexoes, 'servidores', 'padrão de Conexões é Servidores');
    raiz = document.createElement('div');
    document.body.append(raiz);
    globalThis.setInterval = () => 0;
    let vc;
    try { vc = new VistaConexoes(raiz, {}); } finally { globalThis.setInterval = siOrig; }

    vc.definirSubvista('maquinas');
    eq(vc.subvista, 'servidores', 'maquinas é atalho');
    eq(urls.at(-1), '/conexoes/servidores', 'URL canônica trocada');
    eq(vc.abas.get('servidores').getAttribute('aria-selected'), 'true');
    await vc.painelSrv;
    await esp();

    const card = [...elementos(vc.boxServidores)].find((el) => el.getAttribute && el.getAttribute('data-servidor-id') === 'no-estacao');
    ok(card, 'cartão do nó no painel');
    const btDet = [...elementos(card)].find((el) => el.getAttribute && el.getAttribute('data-acao') === 'detalhe-no');
    ok(btDet, 'botão Detalhe no cartão do nó');
    btDet.dispatch('click');
    eq(vc.subvista, 'parear');
    eq(urls.at(-1), '/conexoes/servidores/parear');
    deq([vc.boxMaquinas.hidden, vc.boxServidores.hidden], [false, true], 'tela de pareamento é a VistaNos');
    eq(vc.abas.get('servidores').getAttribute('aria-selected'), 'true', 'Servidores segue marcada na barra');
    ok([...elementos(vc.boxMaquinas)].some((el) => el.getAttribute && el.getAttribute('data-no') === 'no-estacao'), 'cartão completo do nó na VistaNos');

    vc.definirSubvista('servidores', true);
    await esp();
    const card2 = [...elementos(vc.boxServidores)].find((el) => el.getAttribute && el.getAttribute('data-servidor-id') === 'no-estacao');
    const btRede = [...elementos(card2)].find((el) => el.textContent === 'Rede' && el.tagName === 'BUTTON') || [...elementos(card2)].find((el) => /Rede/.test(el.textContent || '') && el.ouvintes && el.ouvintes.click);
    ok(btRede, 'botão Rede');
    btRede.dispatch('click');
    eq(estado_subvista(E), 'rede:no-estacao');
    eq(urls.at(-1), '/conexoes/maquinas/no-estacao/rede', 'rede do nó continua como está');

    // modal Conectar › Parear Nó do Núcleo leva à tela própria, sem repetir a lista
    const M = await import(join(JS, 'lazy', 'servidores-modais.js'));
    let foi = 0;
    M.abrirModalServidor('conectar', null, { abaInicial: 'no', aoIrParear: () => { foi += 1; } });
    const btIr = [...elementos(document.body)].find((el) => el.getAttribute && el.getAttribute('data-acao') === 'ir-parear');
    ok(btIr, 'botão Abrir pareamento no modal');
    btIr.dispatch('click');
    eq(foi, 1);
  } finally {
    if (raiz) raiz.hidden = true;
    globalThis.fetch = fetchOrig;
    globalThis.history = histOrig;
    if (locOrig === undefined) delete globalThis.location; else globalThis.location = locOrig;
    if (winOrig === undefined) delete globalThis.window; else globalThis.window = winOrig;
    E.limparEstado();
    storeServidores.zerar();
    soltar();
  }
});

function estado_subvista(E) { return E.estado.subvista.conexoes; }
