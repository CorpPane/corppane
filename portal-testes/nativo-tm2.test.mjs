// TM-2: nativo.js sob demanda só no Capacitor/Tauri, sem peso no C-33, e política Trusted Types
// "nucleo" criada num lugar só (lazy/tt-nucleo.js).
// Execução: node --test portal-testes/nativo-tm2.test.mjs

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join, relative } from 'node:path';
import { gzipSync } from 'node:zlib';

import { medirPacote, arquivosIniciais, semComentariosJs, WEB } from './medir.mjs';

const JS = join(WEB, 'ativos', 'js');
const LAZY = join(JS, 'lazy');
const RAIZ = join(WEB, '..', '..', '..');
const { equal: eq, deepEqual: deq, ok, rejects } = assert;
const esp = (ms = 5) => new Promise((r) => setTimeout(r, ms));
const gz = (f) => gzipSync(readFileSync(f), { level: 9 }).length;

function ttFalso() {
  const criadas = [];
  return {
    criadas,
    createPolicy(nome, regras) {
      if (criadas.some((c) => c.nome === nome)) throw new TypeError('duplicada'); // CSP sem allow-duplicates
      const p = { nome, createScriptURL: (u) => regras.createScriptURL(u) };
      criadas.push(p);
      return p;
    },
  };
}

test('C-33: nativo*.js e tt-nucleo.js são lazy; o inicial só ganha o guarda Capacitor/Tauri', () => {
  const p = medirPacote(WEB);
  ok(p.dentro, `pacote inicial estourou 150 KiB: ${p.gzip} B`);
  for (const f of arquivosIniciais(WEB).filter((x) => /\.m?js$/.test(x))) {
    const src = semComentariosJs(readFileSync(f, 'utf8'));
    ok(!/tt-nucleo|nativo-(mobile|desktop)/.test(src), `${relative(WEB, f)} cita módulo nativo`);
    const imps = src.match(/import\('\.\/lazy\/nativo\.js'\)/g) || [];
    if (f.endsWith('main.js')) {
      eq(imps.length, 1);
      ok(/if \(window\.Capacitor \|\| window\.__TAURI_INTERNALS__\) await import\('\.\/lazy\/nativo\.js'\)/.test(src), 'import só atrás do guarda');
    } else eq(imps.length, 0, relative(WEB, f));
  }
  // orçamento da casca mobile para nativo.js (empacotar-web.mjs): <= 3 KiB gzip cada peça
  for (const n of ['nativo.js', 'nativo-mobile.js', 'nativo-desktop.js', 'tt-nucleo.js']) ok(gz(join(LAZY, n)) <= 3072, `${n} > 3 KiB gzip`);
});

test('cópias das pontes são byte a byte as das cascas (mobile/ponte e desktop/ponte)', () => {
  deq(readFileSync(join(LAZY, 'nativo-mobile.js')), readFileSync(join(RAIZ, 'mobile', 'ponte', 'nativo-contrato.mjs')));
  deq(readFileSync(join(LAZY, 'nativo-desktop.js')), readFileSync(join(RAIZ, 'desktop', 'ponte', 'nativo-desktop.mjs')));
});

test('createPolicy("nucleo") só em tt-nucleo.js; ninguém chama a política das pontes', () => {
  const todos = [];
  const andar = (d) => { for (const e of readdirSync(d, { withFileTypes: true })) { const c = join(d, e.name); if (e.isDirectory()) andar(c); else if (/\.m?js$/.test(e.name)) todos.push(c); } };
  andar(join(WEB, 'ativos'));
  const COPIAS = new Set([join(LAZY, 'nativo-mobile.js'), join(LAZY, 'nativo-desktop.js')]);
  const criam = todos.filter((f) => !COPIAS.has(f) && /createPolicy\s*\(/.test(semComentariosJs(readFileSync(f, 'utf8'))));
  deq(criam.map((f) => relative(WEB, f)), ['ativos/js/lazy/tt-nucleo.js']);
  for (const f of todos.filter((x) => !COPIAS.has(x))) {
    const src = semComentariosJs(readFileSync(f, 'utf8'));
    ok(!/registrarPoliticaTrustedTypes|instalarPonteNativa/.test(src), `${relative(WEB, f)} chama a política/instalação da ponte`);
  }
});

test('política nucleo: uma criação só (pwa + nativo), web aceita só o SW versionado, casca nativa aceita /ativos/…js', async () => {
  const TT = await import(join(LAZY, 'tt-nucleo.js'));
  const tt = ttFalso();
  const g = { trustedTypes: tt };
  const p1 = TT.politicaNucleo(g);
  eq(TT.politicaNucleo(g), p1);
  eq(tt.criadas.length, 1);
  eq(p1.createScriptURL('/ativos/abc123/js/lazy/n3a-sw.js'), '/ativos/abc123/js/lazy/n3a-sw.js');
  for (const ruim of ['/sw.js', '/sw.js?v=abc123', '/ativos/abc123/js/main.js', '/ativos/js/lazy/n3a-sw.js', '/ativos/abc123/js/lazy/n3a-sw.js?x=1', 'https://x.test/ativos/abc123/js/lazy/n3a-sw.js']) {
    assert.throws(() => p1.createScriptURL(ruim), /recusada/, `web recusa ${ruim}`);
  }

  const gn = { trustedTypes: ttFalso(), __TAURI_INTERNALS__: { invoke: async () => null } };
  const pn = TT.politicaNucleo(gn);
  eq(pn.createScriptURL('/ativos/abc123/js/lazy/nativo.js'), '/ativos/abc123/js/lazy/nativo.js');
  for (const ruim of ['/ativos/../x.js', '/ativos//x.js', '/ativos/%2e%2e/x.js', '/ativos/x.css', '/x.js']) {
    assert.throws(() => pn.createScriptURL(ruim), /recusada/, ruim);
  }
  eq(TT.politicaNucleo({}), null, 'sem Trusted Types: null');
  eq(TT.politicaNucleo({ trustedTypes: { createPolicy() { throw new TypeError('duplicada'); } } }), null);

  // n3a-pwa pede a mesma política (registrar o SW versionado não cria outra)
  const [navO, winO, ttO, locO, polO] = [globalThis.navigator, globalThis.window, globalThis.trustedTypes, globalThis.location, globalThis.nucleoPoliticaTT];
  const regs = [];
  const tg = ttFalso();
  try {
    Object.defineProperty(globalThis, 'navigator', { value: { serviceWorker: { register: async (u) => (regs.push(u), { ok: true }) } }, configurable: true, writable: true });
    globalThis.window = { trustedTypes: tg };
    globalThis.trustedTypes = tg;
    globalThis.location = { protocol: 'https:', hostname: 'x.test' };
    delete globalThis.nucleoPoliticaTT;
    const N = await import(join(LAZY, 'n3a-pwa.js'));
    // o módulo lido do disco não tem versão no caminho: não registra nada (ativo só com versão)
    eq(await N.iniciarPwa(), null);
    eq(regs.length, 0);
    eq(N.urlDoSw('0a1b2c3d4e5f6a7b'), '/ativos/0a1b2c3d4e5f6a7b/js/lazy/n3a-sw.js');
    eq(N.urlDoSw('0a1b2c3d4e5f6a7b'), '/ativos/0a1b2c3d4e5f6a7b/js/lazy/n3a-sw.js');
    eq(tg.criadas.length, 1, 'n3a-pwa usa a política única');
    eq(N.RE_URL_SW, TT.RE_URL_SW, 'a regra do SW é a de tt-nucleo.js');
  } finally {
    Object.defineProperty(globalThis, 'navigator', { value: navO, configurable: true, writable: true });
    if (winO === undefined) delete globalThis.window; else globalThis.window = winO;
    if (ttO === undefined) delete globalThis.trustedTypes; else globalThis.trustedTypes = ttO;
    if (locO === undefined) delete globalThis.location; else globalThis.location = locO;
    if (polO === undefined) delete globalThis.nucleoPoliticaTT; else globalThis.nucleoPoliticaTT = polO;
  }
});

test('iniciarNativo: web não instala; Tauri usa invoke nucleo_*; política criada uma vez', async () => {
  const M = await import(join(LAZY, 'nativo.js'));
  const web = { trustedTypes: ttFalso(), Capacitor: { isNativePlatform: () => false, getPlatform: () => 'web' } };
  eq(await M.iniciarNativo(web), null);
  eq(web.orquestradorNativo, undefined);
  eq(web.trustedTypes.criadas.length, 0, 'na web o nativo.js não cria política');

  const chamadas = [];
  const g = { trustedTypes: ttFalso(), __TAURI_INTERNALS__: { invoke: async (m, a) => (chamadas.push([m, a]), { ok: true }) } };
  const ponte = await M.iniciarNativo(g);
  eq(g.orquestradorNativo, ponte);
  eq(await M.iniciarNativo(g), ponte, 'idempotente');
  eq(ponte.plataforma, 'desktop');
  await ponte.privacidade.definirTelaSegura(true);
  deq(chamadas.at(-1), ['nucleo_privacidade_definir_tela_segura', { ativa: true }]);
  eq(g.trustedTypes.criadas.length, 1);
  assert.throws(() => { g.orquestradorNativo = {}; }, TypeError, 'ponte não se troca por atribuição');
});

test('Capacitor Android: canal orquestradorNativoCanal, uma chamada por vez; eventos pelo plugin', async () => {
  const M = await import(join(LAZY, 'nativo.js'));
  const enviados = [];
  let ouvinte = null;
  const ouvintesPlugin = {};
  const g = {
    trustedTypes: ttFalso(),
    Capacitor: {
      isNativePlatform: () => true,
      getPlatform: () => 'android',
      Plugins: { OrquestradorBridge: { addListener: (e, f) => { ouvintesPlugin[e] = f; return Promise.resolve({ remove() {} }); } } },
    },
    orquestradorNativoCanal: { postMessage: (s) => enviados.push(JSON.parse(s)), addEventListener: (t, f) => { if (t === 'message') ouvinte = f; } },
    open: () => null,
  };
  const ponte = await M.iniciarNativo(g);
  eq(ponte.plataforma, 'android');
  deq(Object.keys(ponte.capacidades).filter((k) => ponte.capacidades[k]).sort(), ['abrir_externo', 'clipboard_sensivel', 'http_nativo', 'tela_segura']);

  // R5-4: a sonda do tipo de casca sai no iniciarNativo, antes de qualquer chamada de tela.
  eq(enviados.length, 1);
  const { id: idS, ...restoS } = enviados[0];
  deq(restoS, { plugin: 'OrquestradorBridge', metodo: 'auth.estadoSessao', args: {} });
  ok(/^[A-Za-z0-9_-]{1,64}$/.test(idS), 'id cabe no RE_ID_CHAMADA do Kotlin');
  const a = ponte.privacidade.definirTelaSegura(true);
  const b = ponte.auth.estadoSessao();
  await esp();
  eq(enviados.length, 1, 'tipo de casca ainda desconhecido: as chamadas esperam a resposta da sonda');
  ouvinte({ data: JSON.stringify({ autenticado: false }) }); // casca antiga: sem ponte_id
  await esp();
  eq(enviados.length, 2);
  deq((({ id, ...r }) => r)(enviados[1]), { plugin: 'OrquestradorBridge', metodo: 'privacidade.definirTelaSegura', args: { ativa: true } });
  ouvinte({ data: JSON.stringify({ ok: true, ativa: true }) });
  deq(await a, { ok: true, ativa: true });
  await esp();
  eq(enviados.length, 3);
  eq(enviados[2].metodo, 'auth.estadoSessao');
  ouvinte({ data: JSON.stringify({ ok: false, erro: 'permissao_negada' }) });
  await rejects(b, /permissao_negada/);

  // evento nativo chega a quem ouviu pela ponte, sem campo sensível
  const recebidos = [];
  ponte.ouvir('push:abrir', (d) => recebidos.push(d));
  ouvintesPlugin['push:abrir']({ rota_destino: '/c/abc', token: 'segredo' });
  deq(recebidos, [{ rota_destino: '/c/abc' }]);
  deq(Object.keys(ouvintesPlugin).sort(), [...M.EVENTOS_NATIVOS].sort());
});

test('Capacitor iOS: orq:ponte:req/resp casados por id', async () => {
  const M = await import(join(LAZY, 'nativo.js'));
  const ouv = {};
  const pedidos = [];
  const g = {
    trustedTypes: ttFalso(),
    Capacitor: { isNativePlatform: () => true, getPlatform: () => 'ios', Plugins: {} },
    CustomEvent: class { constructor(tipo, o) { this.type = tipo; this.detail = o && o.detail; } },
    addEventListener: (t, f) => { ouv[t] = f; },
    dispatchEvent: (ev) => { if (ev.type === 'orq:ponte:req') pedidos.push(ev.detail); return true; },
    open: () => null,
  };
  const ponte = await M.iniciarNativo(g);
  eq(ponte.plataforma, 'ios');
  const a = ponte.privacidade.definirTelaSegura(true);
  const b = ponte.navegacao.abrirExterno('https://exemplo.com.br/x');
  await esp();
  eq(pedidos.length, 2, 'iOS não precisa serializar');
  ok(pedidos[0].id !== pedidos[1].id);
  ouv['orq:ponte:resp']({ detail: { id: pedidos[1].id, ok: true, dados: { ok: true } } });
  ouv['orq:ponte:resp']({ detail: { id: 'outro', ok: true, dados: { ok: 'falso' } } });
  ouv['orq:ponte:resp']({ detail: { id: pedidos[0].id, ok: false, erro: 'sem_janela' } });
  deq(await b, { ok: true });
  await rejects(a, /sem_janela/);
});

// ---------- R4: A-1 pelo id (sondas S1/S2/S3 da R3 como teste) ----------
// Relógio virtual: setTimeout com prazo e clearTimeout que cancela de verdade (nada de função vazia).
function relogio() {
  const stO = globalThis.setTimeout;
  const ctO = globalThis.clearTimeout;
  const pend = new Map();
  let agora = 0;
  let seq = 0;
  globalThis.setTimeout = (fn, ms = 0) => { const id = ++seq; pend.set(id, { fn, em: agora + ms }); return id; };
  globalThis.clearTimeout = (id) => { pend.delete(id); };
  const tick = () => new Promise((r) => setImmediate(r));
  return {
    tick,
    async avancar(ms) {
      const fim = agora + ms;
      for (;;) {
        await tick();
        let prox = null;
        for (const [id, t] of pend) if (t.em <= fim && (!prox || t.em < prox[1].em)) prox = [id, t];
        if (!prox) break;
        pend.delete(prox[0]);
        agora = prox[1].em;
        prox[1].fn();
      }
      agora = fim;
      await tick();
    },
    restaurar() { globalThis.setTimeout = stO; globalThis.clearTimeout = ctO; },
  };
}

async function canalAndroid() {
  const { transporteAndroid } = await import(join(LAZY, 'nativo.js'));
  let ouvinte = null;
  const enviados = [];
  const canal = { postMessage: (m) => enviados.push(JSON.parse(m)), addEventListener: (_n, f) => { ouvinte = f; } };
  const invocar = transporteAndroid({ orquestradorNativoCanal: canal });
  const de = (p) => p.then((r) => r.resposta_de, (e) => `ERRO:${e.message}`);
  // casca nova: responde com ponte_id = id da mensagem i; casca antiga: sem id
  const resp = (i, x) => ouvinte({ data: JSON.stringify({ resposta_de: x, ponte_id: enviados[i].id }) });
  const respSemId = (x) => ouvinte({ data: JSON.stringify({ resposta_de: x }) });
  return { invocar, enviados, de, resp, respSemId, ouvir: (d) => ouvinte({ data: d }) };
}

// Primeira chamada respondida com ponte_id: a casca mostrou que é nova e o transporte passa a várias em voo.
async function cascaNova(rel) {
  const c = await canalAndroid();
  const p0 = c.de(c.invocar('auth.estadoSessao'));
  await rel.tick();
  c.resp(0, 'zero');
  eq(await p0, 'zero');
  return c;
}

test('R4 S1 (casca com id): executorRede fora de ordem — B rápido antes da resposta atrasada de A; cada um recebe a sua', async () => {
  const rel = relogio();
  try {
    const c = await cascaNova(rel);
    const pA = c.de(c.invocar('api.chamar', { rota: '/lenta' }));
    await rel.avancar(15000);
    eq(await pA, 'ERRO:ponte_tempo');
    const pB = c.de(c.invocar('api.chamar', { rota: '/rapida' }));
    await rel.tick();
    eq(c.enviados.length, 3, 'com id, B sai sem esperar a resposta atrasada de A');
    c.resp(2, 'B'); // B rápido, outra thread do pool
    c.resp(1, 'A'); // A atrasada: id expirado, descartada
    eq(await pB, 'B');

    // fora de ordem sem estouro: as duas em voo, B responde antes
    const pC = c.de(c.invocar('api.chamar', { rota: '/c' }));
    const pD = c.de(c.invocar('privacidade.definirTelaSegura', { ativa: true }));
    await rel.tick();
    eq(c.enviados.length, 5, 'várias em voo');
    ok(c.enviados[3].id !== c.enviados[4].id);
    c.resp(4, 'D');
    c.resp(3, 'C');
    eq(await pD, 'D');
    eq(await pC, 'C');
  } finally { rel.restaurar(); }
});

test('R4 S2 (casca com id): chamada que nunca responde não trava o canal', async () => {
  const rel = relogio();
  try {
    const c = await cascaNova(rel);
    const pA = c.de(c.invocar('api.chamar', { rota: '/lenta' }));
    await rel.avancar(15000);
    eq(await pA, 'ERRO:ponte_tempo');
    const res = [];
    for (const x of ['B', 'C', 'D']) {
      const p = c.de(c.invocar('api.chamar'));
      await rel.tick();
      c.resp(c.enviados.length - 1, x);
      res.push(await p);
    }
    eq(res.join(','), 'B,C,D');
  } finally { rel.restaurar(); }
});

test('R4 S3: resposta no limite — chega antes do timer (que é cancelado de verdade) e a seguinte casa certo', async () => {
  const rel = relogio();
  try {
    const c = await cascaNova(rel);
    const pA = c.de(c.invocar('x'));
    await rel.avancar(14999);
    c.resp(1, 'A');
    await rel.avancar(1); // o timer de 15 s foi cancelado: nada dispara
    eq(await pA, 'A');
    const pB = c.de(c.invocar('y'));
    await rel.tick();
    c.resp(2, 'B');
    eq(await pB, 'B');
    // o mesmo no modo sem id (casca antiga)
    const d = await canalAndroid();
    const pX = d.de(d.invocar('x'));
    await rel.avancar(14999);
    d.respSemId('X');
    await rel.avancar(60000);
    eq(await pX, 'X');
  } finally { rel.restaurar(); }
});

test('R4: resposta de id desconhecido, expirado ou sem id (com casca nova) é descartada', async () => {
  const rel = relogio();
  try {
    const c = await cascaNova(rel);
    const pA = c.de(c.invocar('a'));
    await rel.tick();
    c.ouvir(JSON.stringify({ resposta_de: 'intrusa', ponte_id: 'id-que-ninguem-mandou' }));
    c.respSemId('sem-id');
    c.resp(0, 'repetida'); // id já entregue
    c.resp(1, 'A');
    eq(await pA, 'A');
    const pB = c.de(c.invocar('b'));
    await rel.tick();
    c.resp(2, 'B');
    eq(await pB, 'B');
  } finally { rel.restaurar(); }
});

test('R4 casca antiga (sem id), S1: a fila fica presa até a resposta atrasada de A; B nunca recebe a de A', async () => {
  const rel = relogio();
  try {
    const c = await canalAndroid();
    const pA = c.de(c.invocar('api.chamar', { rota: '/lenta' }));
    await rel.avancar(15000);
    eq(await pA, 'ERRO:ponte_tempo');
    const pB = c.de(c.invocar('api.chamar', { rota: '/rapida' }));
    await rel.avancar(5000);
    eq(c.enviados.length, 1, 'B espera: a casca antiga ainda deve a resposta de A');
    c.respSemId('A'); // a resposta lenta de A chega: descartada
    await rel.tick();
    eq(c.enviados.length, 2, 'B sai só depois da resposta de A');
    c.respSemId('B');
    eq(await pB, 'B');
  } finally { rel.restaurar(); }
});

test('R4-1 casca antiga (sem id): resposta depois do teto nunca vai para outra chamada (sem B←A, C←B); o canal trava e volta', async () => {
  const rel = relogio();
  try {
    const c = await canalAndroid();
    const pA = c.de(c.invocar('api.chamar', { rota: '/lenta' }));
    await rel.avancar(15000);
    eq(await pA, 'ERRO:ponte_tempo');
    const pB = c.de(c.invocar('api.chamar', { rota: '/b' }));
    await rel.avancar(44999);
    eq(c.enviados.length, 1, 'antes do teto, nada sai');
    await rel.avancar(1); // teto de 60 s sem a resposta de A
    eq(await pB, 'ERRO:ponte_travada_recarregue', 'B falha com erro claro em vez de sair');
    eq(c.enviados.length, 1, 'B não saiu');
    const pC = c.de(c.invocar('api.chamar', { rota: '/c' }));
    eq(await pC, 'ERRO:ponte_travada_recarregue', 'C falha na hora, sem esperar prazo');
    // o cenário do parecer: no c028e2b..7a05326 a resposta atrasada de A ia para B e a de B para C
    c.respSemId('A'); // chega a resposta órfã de A: descartada, o canal volta
    await rel.tick();
    const pD = c.de(c.invocar('api.chamar', { rota: '/d' }));
    await rel.tick();
    eq(c.enviados.length, 2, 'D sai depois que a órfã chegou');
    eq(c.enviados[1].args.rota, '/d');
    c.respSemId('D');
    eq(await pD, 'D');
    const pE = c.de(c.invocar('e'));
    await rel.tick();
    c.respSemId('E');
    eq(await pE, 'E');
  } finally { rel.restaurar(); }
});

test('R4-1 casca antiga: chamadas já na fila quando o teto passa também falham, e nenhuma recebe resposta alheia', async () => {
  const rel = relogio();
  try {
    const c = await canalAndroid();
    const pA = c.de(c.invocar('a'));
    const pB = c.de(c.invocar('b'));
    const pC = c.de(c.invocar('c'));
    await rel.avancar(60000);
    deq([await pA, await pB, await pC], ['ERRO:ponte_tempo', 'ERRO:ponte_travada_recarregue', 'ERRO:ponte_travada_recarregue']);
    eq(c.enviados.length, 1);
    c.respSemId('A');
    c.respSemId('fantasma'); // sem chamada em voo: descartada
    const pD = c.de(c.invocar('d'));
    await rel.tick();
    c.respSemId('D');
    eq(await pD, 'D');
  } finally { rel.restaurar(); }
});

test('R4-2: ponte_id que ninguém mandou não liga o modo com id (casca antiga segue uma por vez)', async () => {
  const rel = relogio();
  try {
    const c = await canalAndroid();
    const pA = c.de(c.invocar('a'));
    const pB = c.de(c.invocar('b'));
    await rel.tick();
    c.ouvir(JSON.stringify({ resposta_de: 'forjada', ponte_id: 'id-que-ninguem-mandou' }));
    await rel.tick();
    eq(c.enviados.length, 1, 'continua uma por vez');
    c.respSemId('A');
    eq(await pA, 'A', 'a resposta sem id ainda vale para a chamada em voo');
    await rel.tick();
    c.respSemId('B');
    eq(await pB, 'B');
  } finally { rel.restaurar(); }
});

test('R4: chamadas que esperavam na fila passam a várias em voo quando a casca mostra o id', async () => {
  const rel = relogio();
  try {
    const c = await canalAndroid();
    const p0 = c.de(c.invocar('a'));
    const p1 = c.de(c.invocar('b'));
    const p2 = c.de(c.invocar('c'));
    await rel.tick();
    eq(c.enviados.length, 1);
    c.resp(0, 'A');
    await rel.tick();
    eq(c.enviados.length, 3, 'b e c saem juntas');
    c.resp(2, 'C');
    c.resp(1, 'B');
    deq([await p0, await p1, await p2], ['A', 'B', 'C']);
  } finally { rel.restaurar(); }
});

test('R4: o Kotlin devolve ponte_id em toda resposta, responde uma vez só e sempre (Nível 3, rede, shutdownNow)', () => {
  const kt = readFileSync(join(RAIZ, 'mobile/android/app/src/main/java/com/orquestrador/mobile/OrquestradorBridgePlugin.kt'), 'utf8');
  const f = (ini, fim) => kt.slice(kt.indexOf(ini), kt.indexOf(fim, kt.indexOf(ini)));
  const canal = f('fun processarMensagemCanalPrincipal', 'private fun despacharCanal');
  ok(/req\.optString\("id", ""\)\.takeIf \{ RE_ID_CHAMADA\.matches\(it\) \}/.test(canal));
  ok(/put\("ponte_id", idChamada\)/.test(canal));
  ok(/respondeu\.compareAndSet\(false, true\)/.test(canal), 'uma resposta só');
  ok(/despacharCanal\(req, responder\)\s*\}\s*catch \(_: Exception\)/.test(canal), 'exceção no despacho responde');
  // nenhum executorRede.execute cru nos caminhos do canal: tudo por naRede (recusa com resposta)
  const despacho = f('private fun despacharCanal', 'private fun executarHttpAutenticado');
  const n3 = f('fun confirmarNivel3', '/** Sec-W1');
  const app = f('fun abrirAppIsolado', '/** Sec-W8');
  const sair = f('fun sair(', 'fun tratarAparelhoRevogado');
  for (const [nome, tr] of [['despacho', despacho], ['Nível 3', n3], ['abrirAppIsolado', app], ['sair', sair]]) {
    ok(!/executorRede\.execute/.test(tr), `${nome} usa naRede`);
  }
  ok((n3.match(/naRede\(falhar\)/g) || []).length === 2, 'Nível 3: os dois blocos de rede respondem na falha');
  ok(/catch \(_: KeyPermanentlyInvalidatedException\)/.test(n3));
  ok(/catch \(_: KeyPermanentlyInvalidatedException\) \{[\s\S]{0,400}deleteEntry\(ALIAS_CHAVE_NIVEL3\)[\s\S]{0,200}falhar\("chave_invalidada"\)/.test(n3), 'R4-3: apaga a chave invalidada para o próximo Nível 3 recriar');
  ok(/if \(ks\.containsAlias\(alias\)\) return/.test(kt), 'garantirChaveHardware recria quando o alias some');
  ok(/runOnUiThread \{\s*try \{/.test(n3), 'prompt na UI dentro de try');
  ok(/class TarefaRede[\s\S]{0,200}catch \(_: Exception\)[\s\S]{0,40}recusar\("erro_interno"\)/.test(kt));
  ok(/if \(executorRede\.isShutdown\)[\s\S]{0,80}recusar\("casca_encerrada"\)/.test(kt));
  ok(/catch \(_: RejectedExecutionException\)/.test(kt));
  ok(/executorRede\.shutdownNow\(\)\) \(pendente as\? TarefaRede\)\?\.recusar/.test(kt), 'fila do pool recusada no destroy');
  eq((kt.match(/openConnection\(\) as HttpURLConnection/g) || []).length, 3);
  eq((kt.match(/connectTimeout = PRAZO_CONEXAO_MS/g) || []).length, 3);
  eq((kt.match(/readTimeout = PRAZO_LEITURA_MS/g) || []).length, 3);
});

// ---------- R4b: prazo próprio do Nível 3 (120 s) e cancelamento quando o JS desiste ----------
test('R4b Android (casca com id): Nível 3 espera até 120 s; ao desistir manda auth.cancelarNivel3 e o resto segue', async () => {
  const rel = relogio();
  try {
    const c = await cascaNova(rel);
    // biometria de 40 s: passa dos 15 s e ainda entrega
    const p1 = c.de(c.invocar('auth.confirmarNivel3', { desafio_id: 'desafio_ok1' }));
    deq(c.enviados[1].args, { desafio_id: 'desafio_ok1', tentativa: c.enviados[1].id }, 'R5-3: a tentativa é o id da chamada');
    await rel.avancar(40000);
    c.resp(1, 'confirmado');
    eq(await p1, 'confirmado');
    eq(c.enviados.length, 2, 'nada de cancelamento quando a resposta chega no prazo');

    const pA = c.de(c.invocar('auth.confirmarNivel3', { desafio_id: 'desafio_xyz9' }));
    await rel.avancar(119999);
    const pB = c.de(c.invocar('api.chamar', { rota: '/b' }));
    await rel.tick();
    c.resp(3, 'B');
    eq(await pB, 'B', 'outras chamadas seguem enquanto a biometria está aberta');
    await rel.avancar(1);
    eq(await pA, 'ERRO:ponte_tempo');
    const canc = c.enviados[4];
    eq(canc.metodo, 'auth.cancelarNivel3');
    deq(canc.args, { desafio_id: 'desafio_xyz9', tentativa: c.enviados[2].id }, 'R5-3: cancela só a tentativa que desistiu');
    ok(canc.id && canc.id !== c.enviados[2].id, 'cancelamento com id próprio');
    c.resp(4, 'cancelado'); // resposta do cancelamento: casa com ele, ninguém mais recebe
    c.resp(2, 'tarde'); // resposta atrasada do Nível 3: id expirado
    const pC = c.de(c.invocar('x'));
    await rel.tick();
    c.resp(5, 'C');
    eq(await pC, 'C');
    // método comum: 15 s e nenhum cancelamento
    const pD = c.de(c.invocar('api.chamar', { rota: '/d' }));
    await rel.avancar(15000);
    eq(await pD, 'ERRO:ponte_tempo');
    eq(c.enviados.length, 7);
  } finally { rel.restaurar(); }
});

test('R4b Android (casca antiga): Nível 3 com 120 s, sem cancelamento no canal, teto de 165 s trava o canal', async () => {
  const rel = relogio();
  try {
    const c = await canalAndroid();
    const pA = c.de(c.invocar('auth.confirmarNivel3', { desafio_id: 'desafio_xyz9' }));
    await rel.avancar(119999);
    const pB = c.de(c.invocar('api.chamar'));
    await rel.avancar(1);
    eq(await pA, 'ERRO:ponte_tempo');
    eq(c.enviados.length, 1, 'sem id não manda cancelamento (a resposta dele cairia na chamada em voo)');
    await rel.avancar(44999);
    eq(c.enviados.length, 1);
    await rel.avancar(1);
    eq(await pB, 'ERRO:ponte_travada_recarregue', 'teto do Nível 3 (120 s + 45 s): B falha, não sai');
    c.respSemId('confirmado-tarde'); // a confirmação atrasada chega: descartada, o canal volta
    const pC = c.de(c.invocar('api.chamar'));
    await rel.tick();
    eq(c.enviados.length, 2);
    c.respSemId('C');
    eq(await pC, 'C');
  } finally { rel.restaurar(); }
});

test('R4b iOS: Nível 3 espera até 120 s; ao desistir dispara auth.cancelarNivel3; método comum segue com 15 s', async () => {
  const rel = relogio();
  try {
    const { transporteIos } = await import(join(LAZY, 'nativo.js'));
    const ouv = {};
    const pedidos = [];
    const g = {
      CustomEvent: class { constructor(tipo, o) { this.type = tipo; this.detail = o && o.detail; } },
      addEventListener: (t, f) => { ouv[t] = f; },
      dispatchEvent: (ev) => { if (ev.type === 'orq:ponte:req') pedidos.push(ev.detail); return true; },
    };
    const invocar = transporteIos(g);
    const resp = (i, x) => ouv['orq:ponte:resp']({ detail: { id: pedidos[i].id, ok: true, dados: { resposta_de: x } } });
    const de = (p) => p.then((r) => r.resposta_de, (e) => `ERRO:${e.message}`);
    const p1 = de(invocar('auth.confirmarNivel3', { desafio_id: 'desafio_ok1' }));
    await rel.avancar(60000);
    resp(0, 'confirmado');
    eq(await p1, 'confirmado');
    const pA = de(invocar('auth.confirmarNivel3', { desafio_id: 'desafio_xyz9' }));
    await rel.avancar(120000);
    eq(await pA, 'ERRO:ponte_tempo');
    eq(pedidos.length, 3);
    eq(pedidos[2].metodo, 'auth.cancelarNivel3');
    deq(pedidos[1].args, { desafio_id: 'desafio_xyz9', tentativa: pedidos[1].id });
    deq(pedidos[2].args, { desafio_id: 'desafio_xyz9', tentativa: pedidos[1].id }, 'R5-3: cancela só a tentativa que desistiu');
    const pB = de(invocar('api.chamar'));
    await rel.avancar(15000);
    eq(await pB, 'ERRO:ponte_tempo');
    eq(pedidos.length, 4, 'método comum não cancela nada');
  } finally { rel.restaurar(); }
});

test('R4b: Kotlin honra auth.cancelarNivel3 antes do prompt, de assinar e do POST (Swift: Nível 3 só Passkey, #1626)', () => {
  const kt = readFileSync(join(RAIZ, 'mobile/android/app/src/main/java/com/orquestrador/mobile/OrquestradorBridgePlugin.kt'), 'utf8');
  const sw = readFileSync(join(RAIZ, 'mobile/ios/App/App/OrquestradorBridgePlugin.swift'), 'utf8');
  const fatia = (t, ini, fim) => t.slice(t.indexOf(ini), t.indexOf(fim, t.indexOf(ini)));
  // Android
  ok(/"auth\.cancelarNivel3" -> \{\s*val ok = cancelarNivel3\(args\.optString\("desafio_id", ""\), args\.optString\("tentativa", ""\)\)/.test(kt));
  ok(/nivel3Prompts\.remove\(chave\)\?\.let \{ prompt -> activity\?\.runOnUiThread \{ prompt\.cancelAuthentication\(\) \} \}/.test(kt), 'fecha o prompt aberto');
  const n3 = fatia(kt, 'fun confirmarNivel3', '/** Sec-W1');
  eq((n3.match(/if \(cancelado\(\)\) \{\s*desistiu\(\)/g) || []).length, 4, 'antes do prompt (2), antes de assinar e antes do POST');
  ok(n3.indexOf('if (cancelado())', n3.indexOf('onAuthenticationSucceeded')) < n3.indexOf('sig.sign()'), 'confere antes de assinar');
  const blocoPost = n3.indexOf('naRede(falhar) {', n3.indexOf('onAuthenticationSucceeded'));
  ok(blocoPost > 0 && n3.indexOf('if (cancelado())', blocoPost) < n3.indexOf('/confirmar"'), 'confere antes do POST');
  ok(/nivel3Cancelados\.remove\(chave\)\s*nivel3Ativas\.add\(chave\)\s*val callback/.test(n3), 'tentativa nova começa limpa');
  // iOS
  ok(/case "auth\.cancelarNivel3":\s*let ok = cancelarNivel3\(desafioId: \(args\["desafio_id"\] as\? String\) \?\? "", tentativa: \(args\["tentativa"\] as\? String\) \?\? ""\)/.test(sw));
  // : o iPhone não abre prompt nem assina no Nível 3 (só Passkey); o cancelamento não tem o que fechar.
  const s3 = fatia(sw, 'private func confirmarNivel3', 'MARK: - Isolamento');
  ok(/Nivel3Contrato\.respostaSoPasskey\(\)/.test(s3) && !/evaluatePolicy|SecKeyCreateSignature|URLRequest/.test(s3));
  ok(/internal func cancelarNivel3\(desafioId: String, tentativa: String\) -> Bool \{\s*false\s*\}/.test(s3));
});
