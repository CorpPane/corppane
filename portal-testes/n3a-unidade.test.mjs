// Suíte Node do N3-A (conversa avançada, Caixa/Por ti, ditado, espaços, PWA).
// Rodar: node --test portal-testes/n3a-unidade.test.mjs.
// Cobre funções puras dos módulos lazy n3a-*, o service worker numa VM com `self` falso,
// os 24 eventos do contrato rev 7 na Conversa e a auditoria estática (C-8, sala limpa do ditado).

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';

import { instalarDomFalso } from './dom-falso.mjs';
import { WEB, RAIZ } from './medir.mjs';
import { acharSegredos, mascarar, conferirAnexos, paraIsoNoFuso, Paleta, MAX_ANEXOS, MAX_ANEXO_BYTES, FATIA_MAX } from '../crates/servico/web/ativos/js/lazy/n3a-compositor.js';
import { ESTRATEGIAS, ehConvidado, motorAceitaEntrarJa, estrategiaPadrao, etapasDaPergunta, lerEtapa } from '../crates/servico/web/ativos/js/lazy/n3a-conversa.js';
import { escolherMime, extensao, DURACAO_MAX_MS, TAMANHO_MAX, ESTADOS } from '../crates/servico/web/ativos/js/lazy/n3a-ditado.js';
import { limparArranjo, resumoArranjo, podarLocais, MAX_ABAS_RESUMO, VALIDADE_SEM_NOME_MS } from '../crates/servico/web/ativos/js/lazy/n3a-espacos.js';
import { rotaDeVolta, aplicarAparencia } from '../crates/servico/web/ativos/js/lazy/n3a-offline.js';
import { versaoAtivos, caminhoDoSw, RE_URL_SW } from '../crates/servico/web/ativos/js/lazy/n3a-pwa.js';
import { Conversa } from '../crates/servico/web/ativos/js/conversa.js';
import { estado } from '../crates/servico/web/ativos/js/estado.js';
import http from 'node:http';
import { criarServidorN3a } from './n3a-servidor.mjs';
import { ROTAS_WIRE2, conferirResposta } from './n3a-contrato.mjs';

const JS = join(WEB, 'ativos', 'js');
const LAZY = join(JS, 'lazy');
const N3A = readdirSync(LAZY).filter((f) => /^n3a-.*\.js$/.test(f));
const CSS_N3A = readFileSync(join(WEB, 'ativos', 'css', 'lazy', 'n3a.css'), 'utf8');
const SCHEMA = JSON.parse(readFileSync(join(RAIZ, 'docs', 'contrato.schema.json'), 'utf8'));

describe('CONV-24 · detector de segredo', () => {
  const casos = [
    ['sk-ant-api03-' + 'a'.repeat(40), 1],
    ['ghp_' + 'A1b2'.repeat(9), 1],
    ['AKIA' + 'ABCDEFGHIJKLMNOP', 1],
    ['123456789:' + 'AAH' + 'x'.repeat(32), 1],
    ['-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----', 1],
    ['eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U', 1],
    ['texto comum sem nada de chave aqui, só palavras normais e um link https://exemplo.com/a/b', 0],
    ['sha 3f2a9c1d8e7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f', 0],
  ];
  for (const [txt, n] of casos) {
    test(`${n ? 'acha' : 'ignora'}: ${txt.slice(0, 24)}…`, () => {
      assert.equal(acharSegredos(`antes ${txt} depois`).length, n);
    });
  }
  test('KEY=valor e Authorization:Bearer caem no detector', () => {
    assert.equal(acharSegredos('OPENAI_API_KEY=sk-proj-' + 'Z'.repeat(40)).length, 1);
  });
  test('linear em entrada hostil (PEM aberto e 1 MB sem separador)', () => {
    const t0 = performance.now();
    acharSegredos('-----BEGIN '.repeat(20000));
    acharSegredos('a'.repeat(1 << 20));
    acharSegredos('-----BEGIN PRIVATE KEY-----' + 'A'.repeat(200000));
    assert.ok(performance.now() - t0 < 1500, 'detector não degrada');
  });
  test('credencial dentro de URL (usuario:senha@host e TOKEN@host); usuário sozinho não', () => {
    const gh = 'ghp_' + 'A1b2'.repeat(9);
    const t = `git clone https://usuario:${gh}@github.com/x/y.git`;
    const a = acharSegredos(t);
    assert.equal(a.length, 1);
    assert.equal(t.slice(a[0].ini, a[0].fim), gh);
    assert.equal(acharSegredos(`https://${gh}@github.com/a`).length, 1, 'token como usuário');
    const pg = 'postgres://app:s3nhaForte@db:5432/x';
    assert.equal(pg.slice(acharSegredos(pg)[0].ini, acharSegredos(pg)[0].fim), 's3nhaForte');
    assert.equal(acharSegredos('https://ana@exemplo.com/p e mailto:x@y.z').length, 0, 'só usuário não é segredo');
  });
  test('varredura de URL é linear em entrada hostil (cada caso de 1 MB abaixo de 1 s, mesmo com a fila cheia)', () => {
    for (const t of ['a://' + 'b'.repeat(1 << 20), '://a@'.repeat(200000), '://' + 'a:b@'.repeat(250000)]) {
      const t0 = performance.now();
      acharSegredos(t);
      assert.ok(performance.now() - t0 < 1000, `${t.slice(0, 8)}…`);
    }
  });
  test('URL sem @ não volta no texto: "://" e "http://a " repetidos até 1 MB, cada um abaixo de 1 s', () => {
    const casos = ['://'.repeat(350000), 'http://a '.repeat(116600), '://'.repeat(350000) + 'x:y@h'];
    for (const t of casos) {
      const t0 = performance.now();
      const a = acharSegredos(t);
      assert.ok(performance.now() - t0 < 1000, `${t.slice(0, 9)}… (${t.length} B)`);
      assert.ok(Array.isArray(a));
    }
    // a detecção não muda: credencial depois de muitos "://" vazios ainda é achada
    const gh = 'ghp_' + 'A1b2'.repeat(9);
    const t = 'http://a '.repeat(1000) + `https://u:${gh}@github.com/x`;
    const a = acharSegredos(t);
    assert.equal(a.length, 1);
    assert.equal(t.slice(a[0].ini, a[0].fim), gh);
  });
  test('esquema grudado em outro (http://https://usuario:token@host) ainda acha a credencial', () => {
    const gh = 'ghp_' + 'A1b2'.repeat(9);
    for (const t of [`http://https://leo:${gh}@github.com/x`, `a://b://c://leo:${gh}@h`, `x://://leo:${gh}@h`]) {
      const a = acharSegredos(t);
      assert.equal(a.length, 1, t);
      assert.equal(t.slice(a[0].ini, a[0].fim), gh);
    }
  });
  test('mascarar nunca devolve o valor inteiro', () => {
    const v = 'sk-ant-' + 'q'.repeat(30);
    assert.ok(!mascarar(v).includes(v));
    assert.equal(mascarar('curto'), '•••••');
  });
});

describe('Anexos e agendamento', () => {
  test('10 arquivos × 100 MiB, fatia ≤ 8 MiB', () => {
    assert.equal(MAX_ANEXOS, 10);
    assert.equal(MAX_ANEXO_BYTES, 100 * 1024 * 1024);
    assert.ok(FATIA_MAX <= 8 * 1024 * 1024);
    assert.equal(conferirAnexos(0, [{ name: 'a', size: 1 }]), '');
    assert.match(conferirAnexos(9, [{ name: 'a', size: 1 }, { name: 'b', size: 1 }]), /até 10/);
    assert.match(conferirAnexos(0, [{ name: 'g.bin', size: MAX_ANEXO_BYTES + 1 }]), /100 MiB/);
  });
  test('paraIsoNoFuso respeita o fuso da empresa (inclusive horário de verão)', () => {
    assert.equal(paraIsoNoFuso('2026-12-05T09:00', 'America/Sao_Paulo'), '2026-12-05T12:00:00.000Z');
    assert.equal(paraIsoNoFuso('2026-07-01T09:00', 'Europe/Lisbon'), '2026-07-01T08:00:00.000Z');
    assert.equal(paraIsoNoFuso('2026-01-01T09:00', 'Europe/Lisbon'), '2026-01-01T09:00:00.000Z');
    assert.equal(paraIsoNoFuso('lixo', 'UTC'), null);
  });
});

describe('Paleta / e @ (W-80)', () => {
  const p = (valor, pos = valor.length) => new Paleta({ value: valor, selectionStart: pos }, {}, {}).tokenAtual();
  test('"/" no começo ou depois de espaço; "@" depois de espaço', () => {
    assert.deepEqual(p('/rev'), { ini: 0, fim: 4, tipo: '/', prefixo: 'rev' });
    assert.deepEqual(p('olha @arq'), { ini: 5, fim: 9, tipo: '@', prefixo: 'arq' });
    assert.equal(p('http://x'), null, 'barra dentro de URL não abre menu');
    assert.equal(p('email@x'), null, 'arroba colado não abre menu');
    assert.deepEqual(p('linha 1\n/c'), { ini: 8, fim: 10, tipo: '/', prefixo: 'c' });
    assert.equal(p('/abc def'), null, 'depois do espaço fecha');
  });
});

describe('Entrar já / Pôr na fila (CONV-16/17, W-76)', () => {
  const eu = estado.eu;
  test('convidado sempre enfileira; dono com motor que aceita entra já', () => {
    estado.eu = { pessoa: 'ana', tipo_ator: 'pessoa' };
    try {
      const anuncio = { capacidades: { loadSession: true }, prioridades_envio: ['normal', 'entrar_ja'] };
      assert.deepEqual(ESTRATEGIAS, ['entrar_ja', 'enfileirar']);
      assert.equal(motorAceitaEntrarJa({ anuncio }), true);
      assert.equal(motorAceitaEntrarJa({}), false);
      assert.equal(motorAceitaEntrarJa({ anuncio: { capacidades: { loadSession: true } } }), false, 'agentCapabilities sem a prioridade');
      assert.equal(ehConvidado({ info: { dono: 'bia' } }), true);
      assert.equal(estrategiaPadrao({ info: { dono: 'bia', anuncio } }), 'enfileirar');
      assert.equal(estrategiaPadrao({ info: { dono: 'ana', anuncio } }), 'entrar_ja');
      assert.equal(estrategiaPadrao({ info: { dono: 'ana' } }), 'enfileirar', 'motor sem anúncio → fila');
      assert.equal(estrategiaPadrao({ info: { dono: 'ana', anuncio, equipe: { participantes: [1, 2] } } }), 'enfileirar');
    } finally {
      estado.eu = eu;
    }
  });
});

describe('Pergunta estruturada (CONV-50, pergunta.pedida)', () => {
  test('etapas: tipo desconhecido vira texto livre; lote até 20', () => {
    const e = etapasDaPergunta({ titulo: 'Qual?', tipo: 'xpto' });
    assert.equal(e.length, 1);
    assert.equal(e[0].tipo, 'texto_livre');
    assert.equal(etapasDaPergunta({ etapas: Array.from({ length: 30 }, () => ({ tipo: 'numero' })) }).length, 20);
  });
  test('lerEtapa valida obrigatória, múltipla, número com faixa e passo', () => {
    const op = (value, checked) => ({ value, checked });
    const un = etapasDaPergunta({ tipo: 'escolha_unica', opcoes: [{ id: 'a' }, { id: 'b' }] })[0];
    assert.equal(lerEtapa(un, { opcoes: [op('a', false), op('b', false)] }).ok, false);
    assert.deepEqual(lerEtapa(un, { opcoes: [op('a', false), op('b', true)] }), { ok: true, valor: { opcoes: ['b'] } });
    const mu = etapasDaPergunta({ tipo: 'escolha_multipla', obrigatoria: false })[0];
    assert.deepEqual(lerEtapa(mu, { opcoes: [op('x', true), op('y', true)] }).valor, { opcoes: ['x', 'y'] });
    const nu = etapasDaPergunta({ tipo: 'numero', min: 1, max: 10, passo: 0.5 })[0];
    assert.equal(lerEtapa(nu, { texto: { value: '0' } }).ok, false);
    assert.equal(lerEtapa(nu, { texto: { value: '11' } }).ok, false);
    assert.equal(lerEtapa(nu, { texto: { value: '2,25' } }).ok, false);
    assert.deepEqual(lerEtapa(nu, { texto: { value: '2,5' } }), { ok: true, valor: { texto: '2.5' } });
    const li = etapasDaPergunta({ tipo: 'texto_livre', obrigatoria: false })[0];
    assert.deepEqual(lerEtapa(li, { texto: { value: '  ' } }).valor, { pulada: true });
  });
});

describe('Ditado local', () => {
  test('MIME: mp4 do iOS primeiro, depois webm/ogg; extensão certa', () => {
    assert.equal(escolherMime((m) => m.startsWith('audio/mp4')), 'audio/mp4');
    assert.match(escolherMime((m) => m.includes('webm')), /webm/);
    assert.equal(escolherMime(() => false), '');
    assert.equal(extensao('audio/mp4'), 'm4a');
    assert.equal(extensao('audio/ogg;codecs=opus'), 'ogg');
    assert.equal(extensao('audio/webm'), 'webm');
  });
  test('limites e estados do caderno', () => {
    assert.equal(DURACAO_MAX_MS, 600000);
    assert.equal(TAMANHO_MAX, 15 * 1024 * 1024);
    assert.deepEqual(ESTADOS, ['gravando', 'transcrevendo', 'sem_fala_detectada', 'falhou', 'pronto']);
  });
  test('áudio só vai para a própria origem (nada de serviço de fora)', () => {
    const src = readFileSync(join(LAZY, 'n3a-ditado.js'), 'utf8');
    assert.doesNotMatch(src, /https?:\/\//, 'sem URL absoluta');
    assert.match(src, /\/api\/v1\/ditado\/transcrever/);
  });
});

describe('Espaços de trabalho (W-85)', () => {
  const arr = { v: 1, paineis: [{ id: 'p1', abas: [
    { tipo: 'conversa', sessao: 's1', titulo: 'A', chave: 'c:s1' },
    { tipo: 'conversa', titulo: 'vazia', chave: 'c:nova' },
    { tipo: 'navegador', titulo: 'ao vivo', chave: 'n:1' },
    { tipo: 'nova', titulo: '+', chave: 'nova' },
    { tipo: 'arquivo', titulo: 'x.md', chave: 'f:x' },
  ] }] };
  test('não reabre conversa vazia, navegador ao vivo nem aba nova', () => {
    assert.deepEqual(limparArranjo(arr).paineis[0].abas.map((a) => a.chave), ['c:s1', 'f:x']);
    assert.equal(limparArranjo({ v: 2 }), null);
  });
  test('resumo para o servidor: até 40 abas, só tipo/título/chave', () => {
    const muitas = { v: 1, paineis: [{ abas: Array.from({ length: 60 }, (_, i) => ({ tipo: 'arquivo', titulo: `t${i}`, chave: `k${i}`, caminho: '/segredo' })) }] };
    const r = resumoArranjo(muitas);
    assert.equal(r.length, MAX_ABAS_RESUMO);
    assert.deepEqual(Object.keys(r[0]).sort(), ['chave', 'tipo', 'titulo']);
  });
  test('sem nome vence em 14 dias; com nome fica', () => {
    const agora = Date.now();
    const l = podarLocais([{ id: 1, nome: '', aberto_em: agora - VALIDADE_SEM_NOME_MS - 1 }, { id: 2, nome: 'x', aberto_em: 0 }, { id: 3, aberto_em: agora }], agora);
    assert.deepEqual(l.map((e) => e.id), [2, 3]);
  });
});

describe('PWA', () => {
  test('rotaDeVolta da página offline nunca sai da origem', () => {
    assert.equal(rotaDeVolta(encodeURIComponent('/conversas/s1?x=1')), '/conversas/s1?x=1');
    for (const ruim of ['//mal.com', '/\\mal.com', 'https://mal.com', '%E0%A4%A', '/a\u0000b']) assert.equal(rotaDeVolta(ruim), '/caixa', ruim);
  });
  test('versaoAtivos lê o segmento de versão como o Rust serve (/ativos/<16 hex>/)', () => {
    assert.equal(versaoAtivos('https://x/ativos/0a1b2c3d4e5f6a7b/js/lazy/n3a-pwa.js'), '0a1b2c3d4e5f6a7b');
    assert.equal(versaoAtivos('https://x/ativos/v0a1b2c3d/js/lazy/n3a-pwa.js'), 'v0a1b2c3d', 'forma v<hex> do simulado antigo');
    assert.equal(versaoAtivos('https://x/ativos/js/lazy/n3a-pwa.js'), '');
  });
  test('SW no caminho versionado (rodada final G): nunca /sw.js; a política "nucleo" só aceita essa URL', () => {
    assert.equal(caminhoDoSw('0a1b2c3d4e5f6a7b'), '/ativos/0a1b2c3d4e5f6a7b/js/lazy/n3a-sw.js');
    assert.equal(caminhoDoSw(''), '', 'sem versão não registra (ativo só com versão)');
    assert.ok(RE_URL_SW.test(caminhoDoSw('0a1b2c3d4e5f6a7b')));
    assert.ok(RE_URL_SW.test('/ativos/v0a1b2c3d/js/lazy/n3a-sw.js'), 'forma v<hex> do simulado antigo');
    for (const mal of ['/sw.js', '/sw.js?v=0a1b2c3d4e5f6a7b', '/ativos/js/lazy/n3a-sw.js', '/ativos/0a1b2c3d4e5f6a7b/js/lazy/n3a-offline.js',
      '/ativos/0a1b2c3d4e5f6a7b/js/lazy/n3a-sw.js?x=1', '//mal.com/ativos/0a1b2c3d4e5f6a7b/js/lazy/n3a-sw.js',
      'https://mal.com/ativos/0a1b2c3d4e5f6a7b/js/lazy/n3a-sw.js', '/ativos/0a1b2c3d4e5f6a7b/js/lazy/../lazy/n3a-sw.js']) {
      assert.ok(!RE_URL_SW.test(mal), mal);
    }
    const fonte = readFileSync(join(LAZY, 'n3a-pwa.js'), 'utf8');
    assert.match(fonte, /register\(url, \{ scope: '\/'/, 'registra com escopo /');
    assert.doesNotMatch(fonte, /`\/sw\.js/, 'nenhuma URL /sw.js');
  });
  test('manifesto: standalone, ícone maskable, atalhos e share_target POST multipart', () => {
    const m = JSON.parse(readFileSync(join(WEB, 'manifest.webmanifest'), 'utf8'));
    assert.equal(m.display, 'standalone');
    assert.ok(m.icons.some((i) => i.purpose === 'maskable'));
    assert.equal(m.shortcuts.length, 3);
    assert.equal(m.share_target.method, 'POST');
    assert.equal(m.share_target.enctype, 'multipart/form-data');
    assert.equal(m.share_target.action, '/compartilhar/receber');
  });
});

describe('Service worker numa VM', () => {
  const ORIG = 'https://orq.teste';
  let ultimosPre = [];
  function carregarSw(v = '0a1b2c3d4e5f6a7b', janelas = []) {
    const ouvintes = {};
    ultimosPre = [];
    // add como o do navegador (busca e guarda; rejeita não-ok): a versão da base reprova pela regra, não pelo mock (R1 T-1)
    const caches = { abertos: [], async open(n) { this.abertos.push(n); return { match: async () => undefined, put: async (u) => { ultimosPre.push(typeof u === 'string' ? u : u.url); }, add: async (u) => { const x = await fetchSw(u); if (!x || !x.ok) throw new TypeError('add'); ultimosPre.push(typeof u === 'string' ? u : u.url); } }; }, async keys() { return ['orq-casca-velho', 'outra']; }, delete: async () => true };
    const imut = { status: 200, ok: true, type: 'basic', headers: new Headers({ 'cache-control': 'public, max-age=31536000, immutable' }) };
    // install busca o pré-cache (resposta imutável); qualquer outra busca está sem rede
    const fetchSw = async (r) => { if (r && typeof r.url === 'string' && (r.url.startsWith('/ativos/') || r.url === '/manifest.webmanifest')) return imut; throw new Error('offline'); };
    const notificacoes = [];
    const self = {
      location: { href: `${ORIG}/ativos/${v}/js/lazy/n3a-sw.js`, origin: ORIG },
      addEventListener: (n, fn) => { ouvintes[n] = fn; },
      skipWaiting: async () => {},
      clients: { claim: async () => {}, matchAll: async () => janelas, openWindow: async (u) => { self.aberto = u; } },
      registration: { showNotification: async (t, o) => notificacoes.push([t, o]) },
      navigator: {},
    };
    const ctx = vm.createContext({ self, caches, URL, Request: class { constructor(u) { this.url = u; } }, Response, fetch: fetchSw, encodeURIComponent, indexedDB: {}, Promise, Object, Number, console });
    vm.runInContext(readFileSync(join(LAZY, 'n3a-sw.js'), 'utf8'), ctx);
    carregarSw.ultimoCtx = { caches };
    return { ouvintes, notificacoes, self };
  }
  const evFetch = (url, extra = {}) => {
    const ev = { request: { url, method: 'GET', mode: 'cors', ...extra }, resposta: null, respondWith(p) { this.resposta = p; } };
    return ev;
  };
  test('versão vem do caminho do próprio SW; sem caminho versionado cai em "sem-versao"', async () => {
    const ouvintes = {};
    const caches = { abertos: [], async open(n) { this.abertos.push(n); return { add: async () => {} }; } };
    const self = { location: { href: `${ORIG}/sw.js?v=0a1b2c3d4e5f6a7b`, origin: ORIG }, addEventListener: (n, fn) => { ouvintes[n] = fn; }, skipWaiting: async () => {} };
    vm.runInContext(readFileSync(join(LAZY, 'n3a-sw.js'), 'utf8'), vm.createContext({ self, caches, URL, Request: class { constructor(u) { this.url = u; } }, Response, fetch: async () => null, encodeURIComponent, indexedDB: {}, Promise, Object, Number, console }));
    let p;
    ouvintes.install({ waitUntil: (x) => { p = x; } });
    await p;
    assert.deepEqual(caches.abertos, ['orq-casca-sem-versao'], '?v= não conta mais: a versão é o segmento do caminho');
  });
  test('troca de versão: o SW novo assume e apaga os caches orq-* das versões anteriores', async () => {
    const { ouvintes, self } = carregarSw('0a1b2c3d4e5f6a7c');
    const apagados = [];
    let assumiu = false;
    self.clients.claim = async () => { assumiu = true; };
    const ctxCaches = { keys: async () => ['orq-casca-0a1b2c3d4e5f6a7b', 'orq-casca-0a1b2c3d4e5f6a7c', 'outra'], delete: async (k) => { apagados.push(k); return true; } };
    // o SW lê o global "caches" do contexto: troca keys/delete do objeto que ele recebeu
    const { caches } = carregarSw.ultimoCtx;
    Object.assign(caches, ctxCaches);
    let p;
    ouvintes.activate({ waitUntil: (x) => { p = x; } });
    await p;
    assert.deepEqual(apagados, ['orq-casca-0a1b2c3d4e5f6a7b'], 'só o cache da versão velha sai; caches de terceiros ficam');
    assert.ok(assumiu, 'clients.claim: as abas abertas passam ao SW novo');
  });
  test('pré-cache no caminho versionado do Rust (sem "v")', async () => {
    const { ouvintes } = carregarSw();
    const pedidos = [];
    let p;
    // Request falso guarda a URL; o add do cache falso só registra
    ouvintes.install({ waitUntil: (x) => { p = x; } });
    await p;
    pedidos.push(...ultimosPre);
    assert.ok(pedidos.includes('/ativos/0a1b2c3d4e5f6a7b/app.css'), JSON.stringify(pedidos));
    assert.ok(pedidos.includes('/ativos/0a1b2c3d4e5f6a7b/js/lazy/n3a-offline.js'));
    assert.ok(pedidos.includes('/ativos/0a1b2c3d4e5f6a7b/css/lazy/config.css'), 'Aparência #3163 também offline');
  });
  test('nunca intercepta /api, /_ nem fluxo SSE', () => {
    const { ouvintes } = carregarSw();
    for (const u of ['/api/v1/sessoes', '/api/v1/sessoes/s1/fluxo', '/_sim/x', '/api/v1/arquivos/baixar?id=1']) {
      const ev = evFetch(ORIG + u);
      ouvintes.fetch(ev);
      assert.equal(ev.resposta, null, u);
    }
  });
  test('navegação sem rede vira página offline 503 com CSP própria e volta segura', async () => {
    const { ouvintes } = carregarSw();
    const ev = evFetch(`${ORIG}/conversas/s1`, { mode: 'navigate' });
    ouvintes.fetch(ev);
    const r = await ev.resposta;
    assert.equal(r.status, 503);
    assert.match(r.headers.get('content-security-policy'), /script-src 'self'/);
    assert.equal(r.headers.get('cache-control'), 'no-store');
    const html = await r.text();
    assert.match(html, /data-volta="%2Fconversas%2Fs1"/);
    assert.match(html, /\/ativos\/0a1b2c3d4e5f6a7b\/js\/lazy\/n3a-offline\.js/);
    assert.match(html, /\/ativos\/0a1b2c3d4e5f6a7b\/app\.css/);
    assert.match(html, /<link rel="stylesheet" href="\/ativos\/0a1b2c3d4e5f6a7b\/css\/lazy\/config\.css">/, 'paleta da Aparência na página offline');
    assert.doesNotMatch(html, /style=|<script>/, 'sem estilo nem script inline');
  });
  test('push: título neutro por categoria; destino externo cai no padrão', async () => {
    const { ouvintes, notificacoes } = carregarSw();
    let p;
    ouvintes.push({ data: { json: () => ({ cat: 'envio', n: 2, url_destino: '//mal.com/x', texto: 'segredo' }) }, waitUntil: (x) => { p = x; } });
    await p;
    assert.equal(notificacoes[0][0], 'Um envio espera tua confirmação');
    assert.equal(notificacoes[0][1].body, 'Toque para abrir.');
    assert.equal(notificacoes[0][1].data.url, '/por-ti');
    assert.ok(!JSON.stringify(notificacoes).includes('segredo'));
  });
  test('clique na notificação nunca abre fora da origem', async () => {
    const { ouvintes, self } = carregarSw();
    let p;
    ouvintes.notificationclick({ notification: { close() {}, data: { url: 'https://mal.com' } }, waitUntil: (x) => { p = x; } });
    await p;
    assert.equal(self.aberto, '/por-ti');
  });
});

describe('Service worker · cache só de ativo versionado imutável (#3953)', () => {
  const ORIG = 'https://orq.teste';
  const V = '0a1b2c3d4e5f6a7b';
  const cab = (cc) => new Headers({ 'cache-control': cc });
  const resp = (cc = 'public, max-age=31536000, immutable', status = 200) => ({ status, ok: status >= 200 && status < 300, type: 'basic', headers: cab(cc), clone() { return resp(cc, status); } });
  function carregar({ rede = () => resp() } = {}) {
    const ouvintes = {};
    const guardados = new Map();
    const buscas = [];
    const caches = {
      async open() {
        const put = async (r, x) => { guardados.set(typeof r === 'string' ? r : r.url, x); };
        // add() como o do navegador: busca e guarda, rejeita não-ok (sem olhar cache-control)
        return { match: async (r) => guardados.get(typeof r === 'string' ? r : r.url), put, add: async (r) => { const x = await fetch(r); if (!x || !x.ok) throw new TypeError('add'); await put(r, x); } };
      },
      async keys() { return []; },
      delete: async () => true,
    };
    const self = { location: { href: `${ORIG}/ativos/${V}/js/lazy/n3a-sw.js`, origin: ORIG }, addEventListener: (n, fn) => { ouvintes[n] = fn; }, skipWaiting: async () => {}, clients: { claim: async () => {} }, registration: {}, navigator: {} };
    const fetch = async (r) => { const u = typeof r === 'string' ? r : r.url; buscas.push(u); return rede(u); };
    vm.runInContext(readFileSync(join(LAZY, 'n3a-sw.js'), 'utf8'), vm.createContext({ self, caches, URL, Request: class { constructor(u) { this.url = u; } }, Response, fetch, encodeURIComponent, indexedDB: {}, Promise, Object, Number, console }));
    return { ouvintes, guardados, buscas };
  }
  const ev = (caminho, { method = 'GET', mode = 'cors', headers = {} } = {}) => ({ request: { url: ORIG + caminho, method, mode, headers: new Headers(headers) }, resposta: null, respondWith(p) { this.resposta = p; } });

  test('passa direto: Range, Authorization, query, outra versão, sem versão, POST e /_nucleo', () => {
    const { ouvintes } = carregar();
    const casos = [
      ev(`/ativos/${V}/app.css`, { headers: { Range: 'bytes=0-1' } }),
      ev(`/ativos/${V}/app.css`, { headers: { Authorization: 'Bearer x' } }),
      ev(`/ativos/${V}/app.css?x=1`),
      ev('/ativos/ffffffffffffffff/app.css'),
      ev('/ativos/app.css'),
      ev(`/ativos/${V}/app.css`, { method: 'POST' }),
      ev('/_nucleo/ponte/tela'),
      ev('/api/v1/eu'),
    ];
    for (const e of casos) {
      ouvintes.fetch(e);
      assert.equal(e.resposta, null, `${e.request.method} ${e.request.url} ${JSON.stringify([...e.request.headers])}`);
    }
  });

  test('ativo da versão atual: só entra no cache com 200 immutable', async () => {
    const a = carregar();
    const e1 = ev(`/ativos/${V}/js/main.js`);
    a.ouvintes.fetch(e1);
    await e1.resposta;
    await new Promise((r) => setTimeout(r, 0));
    assert.ok(a.guardados.has(`${ORIG}/ativos/${V}/js/main.js`));
    const e2 = ev(`/ativos/${V}/js/main.js`);
    a.ouvintes.fetch(e2);
    await e2.resposta;
    assert.equal(a.buscas.length, 1, 'o 2º pedido sai do cache');

    const dev = carregar({ rede: () => resp('no-cache') });
    const e3 = ev(`/ativos/${V}/js/main.js`);
    dev.ouvintes.fetch(e3);
    await e3.resposta;
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(dev.guardados.size, 0, 'no-cache (--pasta-ativos) não entra');
    const parcial = carregar({ rede: () => resp('public, max-age=31536000, immutable', 206) });
    const e4 = ev(`/ativos/${V}/js/main.js`);
    parcial.ouvintes.fetch(e4);
    await e4.resposta;
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(parcial.guardados.size, 0, '206 não entra');
  });

  test('install: ativo sem immutable fica fora; manifesto entra', async () => {
    const a = carregar({ rede: (u) => (u.endsWith('/app.css') ? resp('no-cache') : u === '/manifest.webmanifest' ? resp('no-cache') : resp()) });
    let p;
    a.ouvintes.install({ waitUntil: (x) => { p = x; } });
    await p;
    assert.ok(!a.guardados.has(`/ativos/${V}/app.css`));
    assert.ok(a.guardados.has(`/ativos/${V}/js/lazy/n3a-offline.js`));
    assert.ok(a.guardados.has('/manifest.webmanifest'));
  });

  test('tela offline: CSP igual à CSP_WEB do web.rs, COOP e Referrer-Policy', async () => {
    const a = carregar({ rede: () => { throw new Error('offline'); } });
    const e = ev('/caixa', { mode: 'navigate' });
    a.ouvintes.fetch(e);
    const r = await e.resposta;
    const webRs = readFileSync(join(RAIZ, 'crates', 'servico', 'src', 'web.rs'), 'utf8');
    const m = /pub const CSP_WEB: &str = "([^"]+)";/.exec(webRs);
    assert.ok(m);
    assert.equal(r.headers.get('content-security-policy'), m[1]);
    assert.equal(r.headers.get('cross-origin-opener-policy'), 'same-origin');
    assert.equal(r.headers.get('referrer-policy'), 'same-origin');
  });
});

describe('Service worker · clique em janela não controlada', () => {
  test('navigate() rejeitado cai no openWindow do caminho interno', async () => {
    const ouvintes = {};
    const focadas = [];
    const janela = { url: 'https://orq.teste/caixa', focus: async () => focadas.push(1), navigate: async () => { throw new TypeError('não controlada'); } };
    const self = {
      location: { href: 'https://orq.teste/ativos/0a1b2c3d4e5f6a7b/js/lazy/n3a-sw.js', origin: 'https://orq.teste' },
      addEventListener: (n, fn) => { ouvintes[n] = fn; },
      clients: { matchAll: async () => [janela], openWindow: async (u) => { self.aberto = u; } },
      registration: {}, navigator: {},
    };
    vm.runInContext(readFileSync(join(LAZY, 'n3a-sw.js'), 'utf8'), vm.createContext({ self, caches: {}, URL, Request: class {}, Response, fetch: async () => null, encodeURIComponent, indexedDB: {}, Promise, Object, Number, console }));
    let p;
    ouvintes.notificationclick({ notification: { close() {}, data: { url: '/por-ti?aba=envios' } }, waitUntil: (x) => { p = x; } });
    await p;
    assert.equal(self.aberto, '/por-ti?aba=envios');
  });
});

describe('Conversa · envio seguro e fila (revisão #2809)', () => {
  test('sem o módulo N3-A o envio não sai (CONV-24 não pode ser pulado)', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const chamadas = [];
    globalThis.fetch = async (u) => { chamadas.push(String(u)); return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } }); };
    try {
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const c = new Conversa('s-sem-mod', raiz, {});
      c.n3aP = Promise.reject(new Error('404 do módulo velho'));
      c.n3aP.catch(() => {});
      c.texto.value = 'use sk-ant-api03-' + 'x'.repeat(40);
      await c.enviar();
      assert.ok(!chamadas.some((u) => /\/mensagens$/.test(u)), 'nada saiu');
      assert.equal(c.erroComp.hidden, false, 'pede para recarregar');
      c.fechar();
      raiz.remove();
    } finally {
      globalThis.fetch = fetchOrig;
      des();
    }
  });
  test('falha do import() não fica guardada (próxima chamada tenta de novo)', () => {
    for (const f of ['conversa.js', 'caixa.js']) {
      const src = readFileSync(join(JS, f), 'utf8');
      assert.match(src, /this\.n3aP = null;/, f);
      assert.match(src, /const prep = await this\.n3aFaz/, `${f}: envio espera o módulo`);
    }
  });
  test('subvistas, plano e faixa de conta sem login são do pacote inicial', () => {
    const src = readFileSync(join(JS, 'conversa.js'), 'utf8');
    assert.match(src, /renderSubvista\(\) \{\n    const fers/);
    assert.match(src, /dialogoPlano\(\) \{\n    const passos/);
    assert.match(src, /A conta do agente precisa de login/);
  });
  test('fila: convidado só mexe no que é seu; "Enviar agora" aparece nos itens permitidos', () => {
    const des = instalarDomFalso();
    const eu0 = estado.eu;
    try {
      estado.eu = { pessoa: 'bia', tipo_ator: 'pessoa' };
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const c = new Conversa('s-fila-n3a', raiz, {});
      c.info.dono = 'ana';
      let id = 0;
      const env = (nome, dados) => ({ evento_id: ++id, sessao: 's-fila-n3a', nome, dados });
      c.aplicar(env('turno.inicio', { turno: 't1', origem: 'pessoa', pedido: { texto: 'x' } }), true);
      c.aplicar(env('fila.mudou', { parada: false, itens: [
        { item: 'f1', posicao: 1, texto: 'da ana', autor: 'ana' },
        { item: 'f2', posicao: 2, texto: 'sem autor' },
        { item: 'f3', posicao: 3, texto: 'meu', meu: true },
      ] }), true);
      c.descarregar();
      const acoes = (i) => c.elFila.querySelector('ul.fila-lista').children[i].querySelectorAll('[data-acao]').map((b) => b.getAttribute('data-acao'));
      assert.deepEqual(acoes(0), [], 'item da dona: convidado não edita nem tira');
      assert.deepEqual(acoes(1), [], 'sem autor nem meu: não é tratado como teu');
      assert.deepEqual(acoes(2), ['editar', 'promover', 'tirar'], 'meu: "Enviar agora" sempre disponível');
      const btProm = c.elFila.querySelector('ul.fila-lista').children[2].querySelector('[data-acao="promover"]');
      assert.equal(btProm.textContent, 'Enviar agora');
      c.fechar();
      raiz.remove();
    } finally {
      estado.eu = eu0;
      des();
    }
  });
  test('"entrar já" de uma vez só não fica preso quando o envio é cancelado', async () => {
    const des = instalarDomFalso();
    try {
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const c = new Conversa('s-uma-vez', raiz, {});
      await c.n3aFaz(() => {});
      c.n3aAnexos = { pendentes: () => true, ids: () => [] };
      c.estrategiaUmaVez = 'entrar_ja';
      assert.equal(await c.n3a.preparar(c, { texto: 'oi' }), null, 'anexo pendente cancela');
      assert.equal(c.estrategiaUmaVez, null);
      c.fechar();
      raiz.remove();
    } finally {
      des();
    }
  });
});

describe('Conversa · 24 eventos do contrato rev 7', () => {
  test('contrato tem os 5 eventos novos e a conversa os conhece', () => {
    const nomes = SCHEMA['x-eventos'] ? Object.keys(SCHEMA['x-eventos']) : [];
    const src = readFileSync(join(JS, 'conversa.js'), 'utf8');
    for (const n of ['sessao.perfil_trocado', 'sessao.segundo_plano', 'pergunta.pedida', 'pergunta.respondida', 'perfil.login']) {
      if (nomes.length) assert.ok(nomes.includes(n), `contrato: ${n}`);
      assert.ok(src.includes(`'${n}'`), `conversa: ${n}`);
    }
  });
  test('pergunta.pedida vira um cartão; respondida fecha o mesmo item (sem duplicar)', async () => {
    const des = instalarDomFalso();
    try {
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const c = new Conversa('s-n3a', raiz, {});
      let id = 0;
      const env = (nome, dados) => ({ evento_id: ++id, sessao: 's-n3a', nome, dados, hora: new Date().toISOString() });
      const perg = { pergunta: 'p1', titulo: 'Qual banco?', tipo: 'escolha_unica', opcoes: [{ id: 'pg', rotulo: 'Postgres' }, { id: 'sq', rotulo: 'SQLite' }], obrigatoria: true };
      c.aplicar(env('pergunta.pedida', perg), false);
      c.aplicar(env('pergunta.pedida', perg), false);
      assert.equal(c.itens.filter((i) => i.tipo === 'n3a' && i.chave === 'perg:p1').length, 1, 'reentrega não duplica');
      c.aplicar(env('pergunta.respondida', { pergunta: 'p1', motivo: 'respondida', opcoes: ['pg'] }), false);
      const it = c.itens.find((i) => i.chave === 'perg:p1');
      assert.equal(it.fim.motivo, 'respondida');
      c.aplicar(env('sessao.segundo_plano', { ativo: true, teto_s: 600, origem: 'agente' }), false);
      assert.equal(c.segundoPlano.ativo, true);
      c.aplicar(env('sessao.perfil_trocado', { perfil_anterior: 'a', perfil_novo: 'b', tipo_novo: 'assinatura', reiniciou_processo: false }), false);
      assert.equal(c.info.perfil, 'b');
      c.aplicar(env('perfil.login', { login: 'l1', perfil: 'b', estado: 'aguardando_pessoa' }), false);
      assert.ok(c.itens.some((i) => i.nome === 'perfil.login'));
      c.aplicar(env('turno.fim', { motivo: 'fim', tokens: { entrada: 10, saida: 5, cache_lida: 100, cache_gravada: 3 } }), false);
      c.renderInicial();
      if (c.n3aP) await c.n3aP;
      c.fechar();
      raiz.remove();
    } finally {
      des();
    }
  });
});

describe('Auditoria estática N3-A (C-8, orçamento lazy)', () => {
  for (const f of N3A) {
    const src = readFileSync(join(LAZY, f), 'utf8');
    test(`${f}: sem innerHTML, .style, eval nem CDN; ≤ 60 KiB gzip`, () => {
      assert.doesNotMatch(src, /\.innerHTML|outerHTML|insertAdjacentHTML|\.style\b(?!sheet)|\beval\(|new Function\(/);
      assert.doesNotMatch(src, /https?:\/\/(?!www\.w3\.org)/, 'sem origem externa');
      assert.ok(gzipSync(src).length <= 60 * 1024);
    });
  }
  test('n3a.css: sem transition: all; campos 16 px no celular; toque ≥ 40 px', () => {
    assert.doesNotMatch(CSS_N3A, /transition:\s*all/);
    assert.match(CSS_N3A, /font-size:\s*16px/);
    assert.match(CSS_N3A, /min-height:\s*40px/);
  });
});

// ---------------------------------------------------------------------------
// N3-A × WIRE-2 (main a95fd11): push, leituras, delta, uploads e mídias contra o contrato
// ---------------------------------------------------------------------------
describe('WIRE-2 · simulado confere as mutações contra o api-v1.schema.json', () => {
  let sim;
  let base;
  let tok;
  const vistas = new Set();
  async function pedir(metodo, modelo, caminho, { corpo, cab = {}, cru, acao = true, validar = true } = {}) {
    const h = { Authorization: `Bearer ${tok}`, ...cab };
    if (acao && !['GET', 'HEAD'].includes(metodo)) h['X-Nucleo-Acao'] = '1';
    let body;
    if (cru !== undefined) body = cru;
    else if (corpo !== undefined) {
      h['Content-Type'] = 'application/json';
      body = JSON.stringify(corpo);
    }
    const r = await fetch(base + caminho, { method: metodo, headers: h, body });
    const tipo = r.headers.get('content-type') || '';
    const json = metodo !== 'HEAD' && /json/.test(tipo) && r.status !== 304 ? await r.json() : (metodo === 'HEAD' ? null : Buffer.from(await r.arrayBuffer()));
    if (validar && modelo) {
      const errs = conferirResposta(metodo, modelo, r.status, json && !Buffer.isBuffer(json) ? json : null);
      assert.deepEqual(errs, [], `${metodo} ${caminho} → ${r.status} ${JSON.stringify(json).slice(0, 200)}`);
      vistas.add(`${metodo} ${modelo}`);
    }
    return { status: r.status, json, headers: r.headers };
  }
  const registro = async () => (await (await fetch(`${base}/_n3a/registro`)).json()).registro;
  const recusadosDesde = async (n) => (await registro()).slice(n).filter((x) => x.recusado);
  const falhas = (b) => fetch(`${base}/_n3a/falhas`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) }).then((r) => r.json());

  test('sobe o simulado', async () => {
    sim = criarServidorN3a();
    base = await sim.escutar(0, '127.0.0.1');
    tok = sim.credenciais.token;
  });

  test('push: vapid, inscrição só web_push com PushSubscription, DELETE 200 → 404, preferências', async () => {
    let r = await pedir('GET', '/api/v1/push/vapid', '/api/v1/push/vapid');
    assert.equal(r.json.ligado, true);
    await falhas({ vapidLigado: false });
    r = await pedir('GET', '/api/v1/push/vapid', '/api/v1/push/vapid');
    assert.deepEqual([r.json.ligado, r.json.chave_publica], [false, null]);
    await falhas({ vapidLigado: true });
    const M = '/api/v1/push/inscricoes';
    const sub = { endpoint: 'https://push.exemplo.invalid/x', keys: { p256dh: 'BP', auth: 'au' } };
    // formato antigo da tela (tipo/endpoint/chaves/aparelho): campo a mais e required
    r = await pedir('POST', M, M, { corpo: { tipo: 'web_push', endpoint: sub.endpoint, chaves: sub.keys, aparelho: 'Chrome' } });
    assert.equal(r.status, 400);
    assert.ok(r.json.erro.detalhes.erros.includes('$: campo a mais "tipo"'), JSON.stringify(r.json));
    assert.ok(r.json.erro.detalhes.erros.includes('$: falta "canal"'));
    r = await pedir('POST', M, M, { corpo: { canal: 'sms', destino: sub } });
    assert.equal(r.status, 400, 'enum');
    r = await pedir('POST', M, M, { corpo: { canal: 'web_push', destino: 42 } });
    assert.equal(r.status, 400, 'tipo (oneOf string|object)');
    r = await pedir('POST', M, M, { corpo: { canal: 'fcm', destino: 'tok' } });
    assert.equal(r.json.erro.codigo, 'push.canal_invalido', 'navegador só web_push');
    r = await pedir('POST', M, M, { corpo: { canal: 'web_push', destino: sub }, acao: false });
    assert.equal(r.status, 403, 'sem X-Nucleo-Acao');
    r = await pedir('POST', M, M, { corpo: { canal: 'web_push', destino: sub } });
    assert.equal(r.status, 201);
    const id = r.json.inscricao_id;
    const D = '/api/v1/push/inscricoes/{id}';
    r = await pedir('DELETE', D, `${M}/${id}`);
    assert.deepEqual([r.status, r.json.removida], [200, true]);
    r = await pedir('DELETE', D, `${M}/${id}`);
    assert.deepEqual([r.status, r.json.erro.codigo], [404, 'push.inscricao_nao_encontrada']);
    const P = '/api/v1/push/preferencias';
    r = await pedir('GET', P, P);
    assert.equal(r.json.duvida, true);
    const prefs = { duvida: true, permissao: false, aviso: true, entrega: true, silencio_inicio_min: 1320, silencio_fim_min: 420, fuso_iana: 'America/Manaus' };
    r = await pedir('PUT', P, P, { corpo: { ...prefs, ok: true } });
    assert.equal(r.status, 400, 'ok não entra no corpo');
    r = await pedir('PUT', P, P, { corpo: { ...prefs, fuso_iana: undefined } });
    assert.equal(r.status, 400, 'fuso_iana required');
    r = await pedir('PUT', P, P, { corpo: { ...prefs, silencio_inicio_min: 1440 } });
    assert.equal(r.status, 400, 'maximum 1439');
    r = await pedir('PUT', P, P, { corpo: { ...prefs, fuso_iana: 'Europe/Lisbon' } });
    assert.equal(r.status, 400, 'fuso fora da lista fechada');
    r = await pedir('PUT', P, P, { corpo: { ...prefs, silencio_fim_min: null } });
    assert.equal(r.json.erro.codigo, 'push_silencio_invalido');
    r = await pedir('PUT', P, P, { corpo: prefs });
    assert.equal(r.status, 200);
    assert.equal(r.json.permissao, false);
    r = await pedir('PUT', P, P, { corpo: { ...prefs, fuso_iana: '-03:00' } });
    assert.equal(r.status, 200, '±HH:MM');
  });

  test('leituras: aviso sem cursor; outros tipos exigem g1:<n>; cursor à frente → 409', async () => {
    const L = '/api/v1/leituras';
    let r = await pedir('POST', L, L, { corpo: { recurso_tipo: 'aviso', recurso_id: 'a2' } });
    assert.equal(r.status, 200);
    r = await pedir('POST', L, L, { corpo: { recurso_tipo: 'sessao', recurso_id: 's1' } });
    assert.deepEqual([r.status, r.json.erro.codigo], [400, 'leitura.cursor_invalido']);
    r = await pedir('POST', L, L, { corpo: { recurso_tipo: 'sessao', recurso_id: 's1', lido_ate: '42' } });
    assert.equal(r.json.erro.codigo, 'leitura.cursor_invalido', 'sem versão');
    const seq = Number((await falhas({})).seq_atual.slice(3));
    r = await pedir('POST', L, L, { corpo: { recurso_tipo: 'sessao', recurso_id: 's1', lido_ate: `g1:${seq + 1000}` } });
    assert.deepEqual([r.status, r.json.erro.codigo], [409, 'leitura.cursor_adiantado']);
    r = await pedir('POST', L, L, { corpo: { recurso_tipo: 'duvida', recurso_id: 'd1', lido_ate: `g1:${seq}`, extra: 1 } });
    assert.equal(r.status, 400, 'campo a mais');
    for (const tipo of ['sessao', 'conversa', 'duvida', 'entrega', 'permissao']) {
      r = await pedir('POST', L, L, { corpo: { recurso_tipo: tipo, recurso_id: `${tipo}-1`, lido_ate: `g1:${seq}` } });
      assert.deepEqual([r.status, r.json.marcado, r.json.lido_ate], [200, true, `g1:${seq}`], tipo);
    }
  });

  test('delta: sem cursor → ressincronizar; desde o cursor só eventos novos, paginado; adiantado e retenção', async () => {
    const D = '/api/v1/sincronizar/delta';
    let r = await pedir('GET', D, D);
    assert.deepEqual([r.json.modo, r.json.motivo], ['ressincronizar', 'cursor_invalido_ou_ausente']);
    const marco = r.json.seq_atual;
    for (const i of [1, 2, 3]) await pedir('POST', '/api/v1/leituras', '/api/v1/leituras', { corpo: { recurso_tipo: 'conversa', recurso_id: `c${i}`, lido_ate: marco } });
    r = await pedir('GET', D, `${D}?desde_seq=${marco}&limite=2`);
    assert.equal(r.json.modo, 'delta');
    assert.deepEqual([r.json.eventos.length, r.json.tem_mais], [2, true]);
    assert.equal(r.json.eventos[0].nome, 'leitura.atualizada');
    r = await pedir('GET', D, `${D}?desde_seq=${r.json.seq_atual}&limite=2`);
    assert.deepEqual([r.json.eventos.length, r.json.tem_mais], [1, false]);
    assert.equal(typeof r.json.contagens_por_ti.nao_lidos_total, 'number');
    assert.ok(r.json.leituras.some((l) => l.recurso_id === 'c3'));
    r = await pedir('GET', D, `${D}?desde_seq=g1:99999999`);
    assert.equal(r.json.motivo, 'cursor_adiantado');
    await falhas({ delta: ['fora_da_retencao'] });
    r = await pedir('GET', D, `${D}?desde_seq=${marco}`);
    assert.equal(r.json.motivo, 'fora_da_retencao');
    r = await pedir('GET', D, `${D}?limite=0`);
    assert.equal(r.status, 400);
  });

  async function patchCru(id, { offset, corpo, cab = {}, semTamanho = false }) {
    return new Promise((ok, falha) => {
      const u = new URL(`${base}/api/v1/uploads/${id}`);
      const h = { Authorization: `Bearer ${tok}`, 'X-Nucleo-Acao': '1', 'Content-Type': 'application/offset+octet-stream', 'Upload-Offset': String(offset), ...cab };
      if (!semTamanho) h['Content-Length'] = String(corpo.length);
      const req = http.request({ host: u.hostname, port: u.port, path: u.pathname, method: 'PATCH', headers: h }, (res) => {
        const partes = [];
        res.on('data', (c) => partes.push(c));
        res.on('end', () => {
          const t = Buffer.concat(partes).toString();
          ok({ status: res.statusCode, json: t ? JSON.parse(t) : null, headers: res.headers });
        });
      });
      req.on('error', falha);
      if (semTamanho) req.setHeader('Transfer-Encoding', 'chunked');
      req.end(corpo);
    });
  }

  test('uploads: corpo do contrato (area_id, não area), PATCH 411/415/409 offset_atual/400/507/404 saiu da área, concluir com midia_id', async () => {
    const U = '/api/v1/uploads';
    let r = await pedir('POST', U, U, { corpo: { destino: 'anexo', tamanho_bytes: 10, mime: 'text/plain', nome: 'a.txt', area: 'trabalho' } });
    assert.equal(r.status, 400, 'area é campo a mais no esquema');
    r = await pedir('POST', U, U, { corpo: { destino: 'pasta', tamanho_bytes: 10, mime: 'text/plain' } });
    assert.equal(r.status, 400, 'enum destino');
    r = await pedir('POST', U, U, { corpo: { destino: 'anexo', tamanho_bytes: 10, mime: 'text/plain', nome: 'a.txt', area_id: 'trabalho' } });
    assert.equal(r.status, 201);
    const id = r.json.upload_id;
    const P = '/api/v1/uploads/{id}';
    const chk = (res, st, cod) => {
      assert.equal(res.status, st, JSON.stringify(res.json));
      if (cod) assert.equal(res.json.erro.codigo, cod);
      assert.deepEqual(conferirResposta('PATCH', P, res.status, res.json), []);
      vistas.add(`PATCH ${P}`);
    };
    chk(await patchCru(id, { offset: 0, corpo: Buffer.from('01234'), semTamanho: true }), 411, 'upload.tamanho_obrigatorio');
    chk(await patchCru(id, { offset: 0, corpo: Buffer.from('01234'), cab: { 'Content-Type': 'application/octet-stream' } }), 415, 'upload.content_type_invalido');
    chk(await patchCru(id, { offset: 0, corpo: Buffer.from('01234'), cab: { 'X-Nucleo-Acao': '0' } }), 403);
    await falhas({ patch: ['tamanho_divergente'] });
    chk(await patchCru(id, { offset: 0, corpo: Buffer.from('01234') }), 400, 'upload.tamanho_divergente');
    await falhas({ patch: ['disco_cheio'] });
    chk(await patchCru(id, { offset: 0, corpo: Buffer.from('01234') }), 507, 'upload.disco_cheio');
    chk(await patchCru(id, { offset: 0, corpo: Buffer.from('01234') }), 204);
    const rep = await patchCru(id, { offset: 0, corpo: Buffer.from('01234') });
    chk(rep, 409, 'upload.offset_divergente');
    assert.equal(rep.json.erro.detalhes.offset_atual, 5, 'fatia repetida diz onde retomar');
    r = await pedir('HEAD', P, `${U}/${id}`);
    assert.equal(r.headers.get('upload-offset'), '5');
    r = await pedir('POST', '/api/v1/uploads/{id}/concluir', `${U}/${id}/concluir`);
    assert.deepEqual([r.status, r.json.erro.codigo, r.json.erro.detalhes.offset_atual], [409, 'upload.incompleto', 5]);
    chk(await patchCru(id, { offset: 5, corpo: Buffer.from('56789') }), 204);
    r = await pedir('POST', '/api/v1/uploads/{id}/concluir', `${U}/${id}/concluir`);
    assert.equal(r.status, 200);
    assert.match(r.json.midia_id, /^[0-9a-f]{32}$/);
    // quem saiu da área no meio: o mesmo 404 upload.nao_encontrado
    r = await pedir('POST', U, U, { corpo: { destino: 'anexo', tamanho_bytes: 10, mime: 'text/plain', area_id: 'area-b' } });
    const id2 = r.json.upload_id;
    await falhas({ patch: ['saiu_da_area'] });
    chk(await patchCru(id2, { offset: 0, corpo: Buffer.from('01234') }), 204);
    chk(await patchCru(id2, { offset: 5, corpo: Buffer.from('56789') }), 404, 'upload.nao_encontrado');
    r = await pedir('HEAD', P, `${U}/${id2}`);
    assert.equal(r.status, 404);
    // conta sem auth_contas: midia_id null
    await falhas({ midiaComConta: false });
    r = await pedir('POST', U, U, { corpo: { destino: 'anexo', tamanho_bytes: 2, mime: 'text/plain' } });
    const id3 = r.json.upload_id;
    chk(await patchCru(id3, { offset: 0, corpo: Buffer.from('ab') }), 204);
    r = await pedir('POST', '/api/v1/uploads/{id}/concluir', `${U}/${id3}/concluir`);
    assert.equal(r.json.midia_id, null);
    await falhas({ midiaComConta: true });
    r = await pedir('DELETE', P, `${U}/${id3}`);
    assert.equal(r.status, 204);
  });

  test('mídias: inline só imagem/áudio/vídeo (svg baixa), Range 206/416, If-None-Match 304, 404 único, 503 com Retry-After', async () => {
    const subir = async (mime, bytes, nome) => {
      let r = await pedir('POST', '/api/v1/uploads', '/api/v1/uploads', { corpo: { destino: 'anexo', tamanho_bytes: bytes.length, mime, nome } });
      const id = r.json.upload_id;
      await patchCru(id, { offset: 0, corpo: bytes });
      r = await pedir('POST', '/api/v1/uploads/{id}/concluir', `/api/v1/uploads/${id}/concluir`);
      return r.json.midia_id;
    };
    const M = '/api/v1/midias/{id}';
    const png = await subir('image/png', Buffer.from('PNGDADOS01'), 'f.png');
    const svg = await subir('image/svg+xml', Buffer.from('<svg/>'), 'f.svg');
    let r = await pedir('GET', M, `/api/v1/midias/${png}`);
    assert.equal(r.status, 200);
    assert.match(r.headers.get('content-disposition'), /^inline/);
    assert.equal(r.headers.get('accept-ranges'), 'bytes');
    const etag = r.headers.get('etag');
    r = await pedir('GET', M, `/api/v1/midias/${svg}`);
    assert.match(r.headers.get('content-disposition'), /^attachment/, 'svg baixa');
    r = await pedir('GET', M, `/api/v1/midias/${png}`, { cab: { Range: 'bytes=0-2' } });
    assert.deepEqual([r.status, r.json.toString(), r.headers.get('content-range')], [206, 'PNG', 'bytes 0-2/10']);
    r = await pedir('GET', M, `/api/v1/midias/${png}`, { cab: { Range: 'bytes=50-60' } });
    assert.equal(r.status, 416);
    r = await pedir('GET', M, `/api/v1/midias/${png}`, { cab: { 'If-None-Match': etag } });
    assert.equal(r.status, 304);
    r = await pedir('HEAD', M, `/api/v1/midias/${png}`);
    assert.equal(r.status, 200);
    const a = await pedir('GET', M, `/api/v1/midias/${'0'.repeat(32)}`);
    const b = await pedir('GET', M, '/api/v1/midias/nao-hex');
    assert.deepEqual([a.status, a.json.erro.codigo], [404, 'midia.nao_encontrada']);
    assert.deepEqual(b.json, a.json, 'o mesmo 404 para inexistente e id inválido');
    await falhas({ midia: ['ocupado'] });
    r = await pedir('GET', M, `/api/v1/midias/${png}`);
    assert.deepEqual([r.status, r.json.erro.codigo, r.headers.get('retry-after')], [503, 'midia.ocupado', '1']);
  });

  test('cobertura: as 14 operações da fatia foram exercidas e conferidas', () => {
    const faltam = ROTAS_WIRE2.map(([m, p]) => `${m} ${p}`).filter((k) => !vistas.has(k));
    assert.deepEqual(faltam, []);
  });

  // ------------------------------------------------------------- telas contra o simulado
  test('telas: subirArquivo retoma do offset_atual, refaz tamanho divergente, para em 507/404 e devolve midia_id', async () => {
    const { subirArquivo, mensagemUpload, buscarMidia, midiaInline } = await import('../crates/servico/web/ativos/js/lazy/n3a-compositor.js');
    const { definirToken } = await import('../crates/servico/web/ativos/js/api.js');
    const fetchOrig = globalThis.fetch;
    globalThis.fetch = (u, o) => fetchOrig(String(u).startsWith('/') ? base + u : u, o);
    definirToken(tok);
    estado.areaAtiva = 'trabalho';
    const n0 = (await registro()).length;
    try {
      const arq = new File([Buffer.alloc(9 * 1024 * 1024 + 3, 7)], 'grande.bin', { type: 'application/octet-stream' });
      await falhas({ patch: ['repetida', 'tamanho_divergente'] });
      const prog = [];
      const r = await subirArquivo(arq, { aoProgresso: (n) => prog.push(n) });
      assert.match(r.id, /^anx-/);
      assert.match(r.midia_id, /^[0-9a-f]{32}$/);
      assert.equal(prog.at(-1), arq.size);
      const reg = (await (await fetchOrig(`${base}/_n3a/registro`)).json()).registro;
      const ini = reg.filter((x) => x.metodo === 'POST' && x.caminho === '/api/v1/uploads').pop();
      assert.equal(ini.corpo.area_id, 'trabalho', 'area_id, como o esquema');
      assert.ok(!('area' in ini.corpo));
      assert.deepEqual(await recusadosDesde(n0), [], 'nada da tela recusado pelo contrato');
      await falhas({ patch: ['disco_cheio'] });
      await assert.rejects(subirArquivo(new File([Buffer.from('xyz')], 'p.txt', { type: 'text/plain' })), (e) => e.status === 507 && /sem espaço em disco/.test(mensagemUpload(e)));
      // : volume acima do teto de ocupação dos uploads diz o que fazer, com o código
      assert.match(mensagemUpload({ status: 507, codigo: 'armazenamento.espaco_insuficiente' }), /cheio demais para receber anexos.*teto de ocupação.*\(armazenamento\.espaco_insuficiente\)$/);
      estado.areaAtiva = 'area-que-sai';
      await falhas({ patch: ['saiu_da_area'] });
      await assert.rejects(subirArquivo(arq), (e) => e.status === 404 && e.codigo === 'upload.nao_encontrado' && /Anexe de novo/.test(mensagemUpload(e)));
      estado.areaAtiva = null;
      // mídia: 503 espera o Retry-After e repete; 404 vira null
      const img = new File([Buffer.from('imagem!')], 'f.png', { type: 'image/png' });
      const ri = await subirArquivo(img);
      await falhas({ midia: ['ocupado'] });
      const esperas = [];
      const blob = await buscarMidia(ri.midia_id, { espera: async (ms) => esperas.push(ms) });
      assert.equal(await blob.text(), 'imagem!');
      assert.deepEqual(esperas, [1000]);
      assert.equal(await buscarMidia('f'.repeat(32)), null);
      assert.equal(await buscarMidia('../x'), null, 'id fora do formato nem sai');
      assert.deepEqual(['image/png', 'audio/ogg', 'video/mp4', 'image/svg+xml', 'application/pdf'].map(midiaInline), [true, true, true, false, false]);
    } finally {
      globalThis.fetch = fetchOrig;
      definirToken(null);
      estado.areaAtiva = null;
    }
  });

  test('telas: push no formato do contrato, ligado:false não oferece, cancelar apaga pelo inscricao_id; preferências', async () => {
    const pwa = await import('../crates/servico/web/ativos/js/lazy/n3a-pwa.js');
    const { definirToken } = await import('../crates/servico/web/ativos/js/api.js');
    const fetchOrig = globalThis.fetch;
    globalThis.fetch = (u, o) => fetchOrig(String(u).startsWith('/') ? base + u : u, o);
    definirToken(tok);
    const guardado = {};
    const armOrig = { ...pwa.armazemPush };
    Object.assign(pwa.armazemPush, { ler: async () => guardado.atual || null, gravar: async (v) => { guardado.atual = v; }, apagar: async () => { delete guardado.atual; } });
    let assinatura = null;
    const reg = { pushManager: {
      subscribe: async () => (assinatura = { endpoint: 'https://push.exemplo.invalid/e1', toJSON: () => ({ endpoint: 'https://push.exemplo.invalid/e1', expirationTime: null, keys: { p256dh: 'BPx', auth: 'aux' } }), unsubscribe: async () => { assinatura = null; } }),
      getSubscription: async () => assinatura,
    } };
    const g = { navigator: globalThis.navigator, window: globalThis.window, Notification: globalThis.Notification };
    Object.defineProperty(globalThis, 'navigator', { value: { serviceWorker: { getRegistration: async () => reg }, userAgent: 'teste' }, configurable: true, writable: true });
    globalThis.window = { PushManager: function PushManager() {} };
    globalThis.Notification = { requestPermission: async () => 'granted' };
    const n0 = (await registro()).length;
    try {
      await falhas({ vapidLigado: false });
      assert.deepEqual(await pwa.estadoPush(), { ligado: false, chave: null });
      await assert.rejects(pwa.assinarPush(), /não estão ligados/);
      await falhas({ vapidLigado: true });
      const v = await pwa.estadoPush();
      assert.equal(v.ligado, true);
      const id = await pwa.assinarPush(v);
      assert.match(id, /^insc-/);
      assert.equal(guardado.atual.inscricao_id, id);
      const regs = (await (await fetchOrig(`${base}/_n3a/registro`)).json()).registro;
      const post = regs.filter((x) => x.caminho === '/api/v1/push/inscricoes').pop();
      assert.deepEqual(Object.keys(post.corpo).sort(), ['canal', 'destino']);
      assert.deepEqual(Object.keys(post.corpo.destino).sort(), ['endpoint', 'keys'], 'sem expirationTime');
      assert.equal(sim.n3a.estado.inscricoes.length, 1);
      await pwa.cancelarPush();
      assert.equal(sim.n3a.estado.inscricoes.length, 0, 'DELETE pelo inscricao_id guardado');
      assert.equal(assinatura, null);
      assert.equal(guardado.atual, undefined);
      // M1: sair com a sessão válida apaga no servidor pelo id em memória e cancela a assinatura
      // pela página, mesmo sem navigator.serviceWorker.controller (Ctrl+Shift+R, 1ª carga)
      const idSair = await pwa.assinarPush(v);
      assert.equal(pwa.inscricaoEmMemoria(), idSair);
      assert.equal(navigator.serviceWorker.controller, undefined, 'sem controller');
      const { emitir } = await import('../crates/servico/web/ativos/js/estado.js');
      emitir('estado-limpo', {});
      for (let i = 0; i < 40 && (sim.n3a.estado.inscricoes.length || assinatura); i++) await new Promise((r) => setTimeout(r, 25));
      assert.equal(sim.n3a.estado.inscricoes.length, 0, 'DELETE no estado-limpo, antes do POST /sair');
      assert.equal(assinatura, null, 'assinatura cancelada pela página');
      assert.equal(pwa.inscricaoEmMemoria(), null);
      // inscrição que o servidor já apagou: 404 não impede de cancelar aqui
      await pwa.assinarPush(v);
      sim.n3a.estado.inscricoes.length = 0;
      await pwa.cancelarPush();
      assert.equal(assinatura, null);
      // preferências: corpo exato, validação local antes do PUT
      const p = await pwa.lerPreferencias();
      assert.equal(p.entrega, true);
      assert.throws(() => pwa.corpoPreferencias({ ...p, silencio_inicio_min: 60, silencio_fim_min: null }), /começo e o fim/);
      assert.throws(() => pwa.corpoPreferencias({ ...p, silencio_inicio_min: 60, silencio_fim_min: 60 }), /diferentes/);
      assert.throws(() => pwa.corpoPreferencias({ ...p, fuso_iana: 'Europe/Lisbon' }), /Fuso/);
      const salvo = await pwa.gravarPreferencias({ ...p, aviso: false, silencio_inicio_min: 1320, silencio_fim_min: 420, fuso_iana: 'America/Rio_Branco', extra: 'x' });
      assert.deepEqual([salvo.aviso, salvo.silencio_inicio_min, salvo.fuso_iana], [false, 1320, 'America/Rio_Branco']);
      assert.ok(pwa.fusoValido('+05:30') && pwa.fusoValido('UTC') && !pwa.fusoValido('America/New_York'));
      assert.match(pwa.fusoDoAparelho(), /^(America\/|UTC|[+-]\d\d:\d\d)/);
      assert.deepEqual(await recusadosDesde(n0), [], 'nada da tela recusado pelo contrato');
    } finally {
      Object.assign(pwa.armazemPush, armOrig);
      Object.defineProperty(globalThis, 'navigator', { value: g.navigator, configurable: true, writable: true });
      globalThis.window = g.window;
      globalThis.Notification = g.Notification;
      globalThis.fetch = fetchOrig;
      definirToken(null);
    }
  });

  test('telas: leituras (sessão pelo cursor do fluxo, Por ti uma vez por item, Caixa "marcar como lida") e delta na volta', async () => {
    const lei = await import('../crates/servico/web/ativos/js/lazy/n3a-leituras.js');
    const pwa = await import('../crates/servico/web/ativos/js/lazy/n3a-pwa.js');
    const conv = await import('../crates/servico/web/ativos/js/lazy/n3a-conversa.js');
    const porti = await import('../crates/servico/web/ativos/js/lazy/n3a-porti.js');
    const { definirToken } = await import('../crates/servico/web/ativos/js/api.js');
    const { marcarSessaoLida, sessaoNaoLida } = await import('../crates/servico/web/ativos/js/estado.js');
    const fetchOrig = globalThis.fetch;
    const leituras = [];
    globalThis.fetch = (u, o) => {
      if (String(u) === '/api/v1/leituras') leituras.push(JSON.parse(o.body));
      return fetchOrig(String(u).startsWith('/') ? base + u : u, o);
    };
    definirToken(tok);
    lei.esquecerLeituras();
    const seq = (await falhas({})).seq_atual;
    const n = Number(seq.slice(3));
    const euOrig = estado.eu;
    estado.eu = { pessoa: 'ana', tipo_ator: 'pessoa' };
    const n0 = (await registro()).length;
    try {
      // mesmo cursor não repete; cursor que anda manda de novo; adiantado é descartado sem erro
      assert.equal(await lei.marcarLeitura('sessao', 's1', seq), true);
      assert.equal(await lei.marcarLeitura('sessao', 's1', seq), false);
      assert.equal(await lei.marcarLeitura('sessao', 's1', `g1:${n + 999}`), false);
      assert.equal(await lei.marcarLeitura('sessao', 's1', 'g1:x'), false, 'cursor fora do formato nem sai');
      assert.equal(await lei.marcarLeitura('aviso', 'a1'), true, 'aviso sem cursor');
      assert.equal(await lei.marcarLeitura('outro', 'x', seq), false);
      // Conversa: só visível, só quando o cursor anda
      const raiz = { isConnected: true, hidden: false, closest: () => null };
      const c = { raiz, sessao: 's-vista', ultimoCursor: seq };
      assert.equal(conv.marcarSessaoVista(c), true);
      assert.equal(conv.marcarSessaoVista(c), false, 'mesmo cursor');
      // A1: cada leitura vira push silencioso; fora de abrir/esconder/sair, no máximo 1 a cada 60 s
      await fetchOrig(`${base}/api/v1/leituras`, { method: 'POST', headers: { Authorization: `Bearer ${tok}`, 'X-Nucleo-Acao': '1', 'Content-Type': 'application/json' }, body: JSON.stringify({ recurso_tipo: 'conversa', recurso_id: 'anda', lido_ate: seq }) });
      const seq2 = (await falhas({})).seq_atual;
      c.ultimoCursor = seq2;
      const t0 = c.n3aLidoEm;
      assert.equal(conv.marcarSessaoVista(c, { agora: t0 + 10000 }), false, 'cursor andou, mas só 10 s depois');
      assert.equal(conv.marcarSessaoVista(c, { agora: t0 + conv.LEITURA_MIN_MS }), true, '60 s depois sai');
      const seq3n = Number(seq2.slice(3));
      c.ultimoCursor = seq; // cursor que não é novo
      c.n3aLidoAte = '';
      c.n3aLidoEm = 0;
      raiz.hidden = true;
      assert.equal(conv.marcarSessaoVista(c), false, 'escondida não marca');
      raiz.hidden = false;
      c.n3aLidoEm = Date.now();
      assert.equal(conv.marcarSessaoVista(c, { motivo: 'esconder' }), true, 'ao esconder a aba sai na hora, sem esperar os 60 s');
      raiz.isConnected = false;
      c.ultimoCursor = seq2;
      assert.equal(conv.marcarSessaoVista(c, { motivo: 'sair' }), true, 'ao fechar a conversa sai mesmo fora da tela');
      assert.equal(conv.marcarSessaoVista(c, { motivo: 'sair' }), false, 'e não repete');
      assert.ok(seq3n >= n);
      assert.doesNotMatch(readFileSync(join(LAZY, 'n3a-conversa.js'), 'utf8'), /setInterval\(/, 'nada de relógio mandando leitura');
      // Por ti: dúvida, entrega e permissão visíveis, uma vez cada
      estado.cursorGlobal = seq;
      const v = {
        raiz: { isConnected: true, hidden: false, closest: () => null },
        subvista: 'tudo',
        n3a: { dados: { duvidas: [{ id: 'd1' }, { id: 'd2', respondida: true }], envios: [{ id: 'e1', situacao: 'pendente' }, { id: 'e2', situacao: 'confirmado' }], avisos: [] } },
        corpo: { querySelectorAll: () => [{ getAttribute: () => 'perm-1' }] },
      };
      assert.equal(porti.marcarVistos(v), 3);
      assert.equal(porti.marcarVistos(v), 3);
      await new Promise((r) => setTimeout(r, 150));
      const doPorTi = leituras.filter((x) => ['duvida', 'entrega', 'permissao'].includes(x.recurso_tipo));
      assert.deepEqual(doPorTi.map((x) => `${x.recurso_tipo}:${x.recurso_id}:${x.lido_ate}`).sort(), [`duvida:d1:${seq}`, `entrega:e1:${seq}`, `permissao:perm-1:${seq}`]);
      // Caixa: "marcar como lida" vira leitura da sessão
      marcarSessaoLida('s-caixa', true);
      marcarSessaoLida('s-caixa', false);
      await new Promise((r) => setTimeout(r, 100));
      assert.ok(leituras.some((x) => x.recurso_tipo === 'sessao' && x.recurso_id === 's-caixa' && x.lido_ate === seq));
      // delta na volta: a leitura feita noutro aparelho tira a marca de não lida, sem eco ao servidor
      marcarSessaoLida('s-outro', true);
      const antes = leituras.length;
      await fetchOrig(`${base}/api/v1/leituras`, { method: 'POST', headers: { Authorization: `Bearer ${tok}`, 'X-Nucleo-Acao': '1', 'Content-Type': 'application/json' }, body: JSON.stringify({ recurso_tipo: 'sessao', recurso_id: 's-outro', lido_ate: seq }) });
      const d = await lei.buscarDelta(seq, { limite: 5 });
      assert.equal(d.modo, 'delta');
      assert.ok(d.eventos.some((e) => e.nome === 'leitura.atualizada' && e.envelope.dados.recurso_id === 's-outro'), 'paginou até achar');
      assert.equal(pwa.aplicarDelta(d), true);
      assert.equal(sessaoNaoLida('s-outro'), false);
      await new Promise((r) => setTimeout(r, 100));
      assert.equal(leituras.length, antes, 'a leitura que veio do delta não volta ao servidor');
      assert.equal(typeof estado.n3aContagens.nao_lidos_total, 'number');
      const sem = await lei.buscarDelta('');
      assert.equal(sem.modo, 'ressincronizar');
      assert.deepEqual(await recusadosDesde(n0), [], 'nada da tela recusado pelo contrato');
    } finally {
      estado.eu = euOrig;
      estado.cursorGlobal = '';
      globalThis.fetch = fetchOrig;
      definirToken(null);
    }
  });

  test('service worker: cat=leitura só acerta o badge e tira as notificações; entrega tem título próprio', async () => {
    const ouvintes = {};
    const mostradas = [];
    const fechadas = [];
    const badges = [];
    const self = {
      location: { href: 'https://orq.teste/ativos/0a1b2c3d4e5f6a7b/js/lazy/n3a-sw.js', origin: 'https://orq.teste' },
      addEventListener: (n, fn) => { ouvintes[n] = fn; },
      clients: { matchAll: async () => [] },
      registration: {
        showNotification: async (t) => mostradas.push(t),
        getNotifications: async () => [{ tag: 'orq-duvida', close: () => fechadas.push('orq-duvida') }],
      },
      navigator: { setAppBadge: async (n) => badges.push(n), clearAppBadge: async () => badges.push(0) },
    };
    const ctx = vm.createContext({ self, caches: {}, URL, Request: class {}, Response, fetch: async () => { throw new Error('x'); }, encodeURIComponent, indexedDB: {}, Promise, Object, Number, console });
    vm.runInContext(readFileSync(join(LAZY, 'n3a-sw.js'), 'utf8'), ctx);
    let p;
    ouvintes.push({ data: { json: () => ({ ref: 'r', cat: 'leitura', n: 2 }) }, waitUntil: (x) => { p = x; } });
    await p;
    assert.deepEqual([mostradas.length, fechadas.length, badges], [0, 0, [2]], 'ainda há pendência: nenhuma notificação sai (B1 #3898)');
    ouvintes.push({ data: { json: () => ({ ref: 'r', cat: 'leitura', n: 0 }) }, waitUntil: (x) => { p = x; } });
    await p;
    assert.deepEqual([mostradas.length, fechadas.length, badges], [0, 1, [2, 0]], 'nada pendente: tira as notificações');
    ouvintes.push({ data: { json: () => ({ ref: 'r', cat: 'entrega', n: 1 }) }, waitUntil: (x) => { p = x; } });
    await p;
    assert.deepEqual(mostradas, ['Um envio espera tua confirmação']);
  });

  test('desce o simulado', async () => {
    await sim.fechar();
  });
});

describe('Anexos · prévia revogada quando o anexo sai da lista (B2 #3898)', () => {
  test('enviado/limpo: render() revoga o blob: de quem não está mais na lista', async () => {
    const des = instalarDomFalso();
    const { Anexos } = await import('../crates/servico/web/ativos/js/lazy/n3a-compositor.js');
    const revOrig = URL.revokeObjectURL;
    const revogadas = [];
    URL.revokeObjectURL = (u) => revogadas.push(u);
    try {
      const lista = [];
      const g = new Anexos(document.createElement('div'), lista, {});
      const a = { nome: 'f.png', tamanho: 3, estado: 'pronto', id: 'anx-1', previa: 'blob:um' };
      const b = { nome: 'g.png', tamanho: 3, estado: 'pronto', id: 'anx-2', previa: 'blob:dois' };
      lista.push(a, b);
      g.comPrevia = new Set([a, b]);
      g.render();
      assert.deepEqual(revogadas, []);
      // a Caixa esvazia no lugar; a Conversa troca o array (renderAnexos) — nos dois casos o render poda
      lista.splice(0, 1);
      g.render();
      assert.deepEqual(revogadas, ['blob:um']);
      g.lista = [];
      g.render();
      assert.deepEqual(revogadas, ['blob:um', 'blob:dois']);
      assert.equal(g.comPrevia.size, 0);
    } finally {
      URL.revokeObjectURL = revOrig;
      des();
    }
  });
});

describe('Página offline · Aparência #3163 como no tema.js (lista fechada)', () => {
  const rodar = (guardado, escuro = false, quebra = false) => {
    const ant = globalThis.localStorage;
    const mapa = new Map(Object.entries(guardado));
    globalThis.localStorage = { getItem: (k) => { if (quebra) throw new Error('privado'); return mapa.has(k) ? mapa.get(k) : null; } };
    const d = {};
    try {
      aplicarAparencia(d, () => ({ matches: escuro }));
    } finally {
      if (ant === undefined) delete globalThis.localStorage;
      else globalThis.localStorage = ant;
    }
    return Object.fromEntries(Object.entries(d).map(([k, v]) => [k, String(v)]));
  };
  test('sem escolha: só o tema (do sistema ou o guardado)', () => {
    assert.deepEqual(rodar({}), { tema: 'claro' });
    assert.deepEqual(rodar({}, true), { tema: 'escuro' });
    assert.deepEqual(rodar({ 'portal.tema': 'claro' }, true), { tema: 'claro' });
    assert.deepEqual(rodar({ 'portal.tema': 'escuro' }, false, true), { tema: 'claro' }, 'navegação privada segue o sistema');
    assert.deepEqual(rodar({ 'portal.aparencia': '{quebrado' }), { tema: 'claro' });
  });
  test('escolha guardada: as quatro chaves; JSON adulterado não põe outro data-* nem troca o tema', () => {
    assert.deepEqual(rodar({ 'portal.tema': 'escuro', 'portal.aparencia': JSON.stringify({ paleta: 'oldschool', matiz: 30, cantos: 'retos', texto: 'grande' }) }),
      { tema: 'escuro', paleta: 'oldschool', matiz: '30', cantos: 'retos', texto: 'grande' });
    const r = rodar({ 'portal.tema': 'escuro', 'portal.aparencia': JSON.stringify({ tema: 'claro', foo: 'x', paleta: 'grade', matiz: 165, cantos: 'retos', texto: 'padrao' }) });
    assert.deepEqual(Object.keys(r).sort(), ['cantos', 'matiz', 'paleta', 'tema', 'texto']);
    assert.equal(r.tema, 'escuro');
  });
});

describe('Anexo do histórico abre o visualizador (delegação, conversa.js intacto)', () => {
  const ID = '0123456789abcdef0123456789abcdef';
  test('selo com midia_id vira botão; sem mídia fica como está; clique abre no anexo certo', async () => {
    const des = instalarDomFalso();
    try {
      const N = await import('../crates/servico/web/ativos/js/lazy/n3a-conversa.js');
      const { h } = await import('../crates/servico/web/ativos/js/dom.js');
      // balão como a Conversa monta: selo de origem (.vez) e um selo por anexo, na ordem
      const selo = (t, cls = 'span.selo') => h(cls, t);
      const el = h('div.balao', 'oi', h('div.balao-meta', selo('origem: rotina', 'span.selo.vez'), selo('foto.jpg'), selo('colado'), selo('aula.mp4')));
      document.body.append(el);
      const it = {
        tipo: 'pedido', el,
        anexos: [
          { tipo: 'texto', nome: 'foto.jpg', mime: 'image/jpeg', tamanho: 2048, midia_id: ID },
          { tipo: 'texto', texto: 'trecho colado' },
          { tipo: 'texto', nome: 'aula.mp4', mime: 'video/mp4', tamanho: 9000, midia_id: ID.replace('0', 'f') },
        ],
      };
      assert.equal(N.marcarAnexosDoPedido(it), 2);
      const selos = el.querySelectorAll('span.selo');
      assert.equal(selos[0].getAttribute('role'), null, 'selo de origem não é anexo');
      assert.equal(selos[1].getAttribute('role'), 'button');
      assert.equal(selos[1].getAttribute('tabindex'), '0');
      assert.equal(selos[1].getAttribute('data-anexo'), '0');
      assert.match(selos[1].getAttribute('aria-label'), /Abrir anexo foto\.jpg/);
      assert.equal(selos[2].getAttribute('role'), null, 'anexo sem mídia não abre');
      assert.equal(selos[3].getAttribute('data-anexo'), '2');
      // anexo que não chegou ao agente: o selo diz isso e continua abrindo para a pessoa
      const el2 = h('div.balao', h('div.balao-meta', selo('planilha.xlsx'), selo('ok.pdf')));
      const it2 = {
        tipo: 'pedido', el: el2,
        anexos: [
          { tipo: 'texto', nome: 'planilha.xlsx', midia_id: ID, entregue: false, motivo: 'no_sem_suporte' },
          { tipo: 'arquivo_na_pasta', nome: 'ok.pdf', midia_id: ID, entregue: true, caminho: '/w/.orq-anexos/s/0a1b2c3d-ok.pdf' },
        ],
      };
      assert.equal(N.marcarAnexosDoPedido(it2), 2);
      N.marcarAnexosDoPedido(it2); // o balão é remarcado a cada atualização: não duplica o aviso
      const s2 = el2.querySelectorAll('span.selo');
      assert.equal(s2[0].getAttribute('data-nao-entregue'), '1');
      assert.match(s2[0].getAttribute('aria-label'), /Não entregue ao agente: o computador/);
      assert.match(s2[0].getAttribute('title'), /^Não entregue ao agente: /);
      assert.equal(s2[0].textContent, 'planilha.xlsx · não entregue ao agente');
      assert.equal(s2[1].getAttribute('data-nao-entregue'), null);
      assert.equal(s2[1].textContent, 'ok.pdf');
      assert.equal(N.motivoNaoEntregue({ entregue: false, motivo: 'qualquer' }), 'a transferência falhou');
      assert.equal(N.motivoNaoEntregue({ entregue: false, motivo: 'sem_espaco' }), 'não há espaço na pasta de trabalho');
      assert.equal(N.motivoNaoEntregue({ entregue: true }), '');
      assert.equal(N.motivoNaoEntregue({}), '');
      // id fora do formato nunca vira URL
      assert.equal(N.marcarAnexosDoPedido({ tipo: 'pedido', el: h('div', h('span.selo', 'x')), anexos: [{ midia_id: '../../sessoes' }] }), 0);
      assert.deepEqual(N.itensDeAnexos([{ midia_id: '../x' }, { midia_id: ID, nome: 'a.png' }]).map((x) => x.url), [`/api/v1/midias/${ID}`]);

      const c = { itens: [it] };
      assert.equal(await N.ativarAnexoDoHistorico(c, selos[2]), null);
      const dlg = await N.ativarAnexoDoHistorico(c, selos[3]);
      assert.ok(dlg, 'abre o visualizador');
      const video = dlg.querySelector('video.vz-video');
      assert.equal(video.getAttribute('src'), `/api/v1/midias/${ID.replace('0', 'f')}`);
      assert.equal(video.getAttribute('preload'), 'metadata');
      assert.match(dlg.querySelector('span.vz-contador').textContent, /2 de 2/);
      dlg.dispatch('keydown', { key: 'ArrowLeft', target: dlg });
      assert.equal(dlg.querySelector('img.vz-img').getAttribute('src'), `/api/v1/midias/${ID}/miniatura?lado=1024`, 'foto pela miniatura');
      dlg.close();
    } finally {
      des();
    }
  });

  test('conversa.js não muda: a ligação é toda do módulo lazy', async () => {
    const { readFileSync } = await import('node:fs');
    const conversa = readFileSync(new URL('../crates/servico/web/ativos/js/conversa.js', import.meta.url), 'utf8');
    assert.doesNotMatch(conversa, /visualizador|anexo-hist|midia_id/);
  });
});

describe('Fiscal de Subidas · botões fiscal-acao chamam /api/orq/subidas/fiscal/executar', () => {
  test('acoesFiscaisDaDuvida e responderDuvidaNaTela disparam /subidas/fiscal/executar e respeitam 409 de pré-condição', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const chamadas = [];
    let statusResp = 200;
    let corpoResp = { ok: true, resumo: 'Entregas #2055 retiradas da fila.' };
    globalThis.fetch = async (url, init = {}) => {
      chamadas.push({ url: String(url), method: init.method || 'GET', body: init.body ? JSON.parse(init.body) : null });
      return {
        ok: statusResp >= 200 && statusResp < 300,
        status: statusResp,
        headers: new Headers({ 'content-type': 'application/json' }),
        json: async () => corpoResp,
        text: async () => JSON.stringify(corpoResp),
      };
    };
    try {
      const M = await import('../crates/servico/web/ativos/js/lazy/n3a-duvida-conversa.js');
      const duv = {
        id: 102729,
        modo: 'fiscal-acao',
        estado: 'aberta',
        opcoes: ['Retirar #2055'],
        dados: JSON.stringify({
          acoes: [{ rotulo: 'Retirar #2055', acao: 'retirar', entregas: [2055], pararConversa: true }],
        }),
      };
      const acoes = M.acoesFiscaisDaDuvida(duv);
      assert.equal(acoes.length, 1);
      assert.equal(acoes[0].acao, 'retirar');
      assert.deepEqual(acoes[0].entregas, [2055]);

      // 1) Clique na opção -> POST /api/orq/subidas/fiscal/executar
      await M.responderDuvidaNaTela(duv, 'Retirar #2055', () => {});
      assert.equal(chamadas.length, 1);
      assert.equal(chamadas[0].url, '/api/orq/subidas/fiscal/executar');
      assert.deepEqual(chamadas[0].body, { acao: 'retirar', entregas: [2055], duvida_id: 102729, parar_conversa: true });
      assert.equal(duv.respondida, true);
      assert.equal(duv.estado, 'entregue');

      // 2) Pré-condição 409 ("outra subida em andamento") NÃO marca a dúvida como respondida
      chamadas.length = 0;
      statusResp = 409;
      corpoResp = { erro: { codigo: 'conflito', mensagem: 'Já tem outra subida de app-mcp em andamento (#2055).' } };
      const duv2 = {
        id: 102730,
        modo: 'fiscal-acao',
        estado: 'aberta',
        opcoes: ['Subir #2134 pela release'],
        dados: JSON.stringify({
          acoes: [{ rotulo: 'Subir #2134 pela release', acao: 'voltar_e_subir_lote', entregas: [2134] }],
        }),
      };
      await M.responderDuvidaNaTela(duv2, 'Subir #2134 pela release', () => {});
      assert.equal(chamadas[0].url, '/api/orq/subidas/fiscal/executar');
      assert.notEqual(duv2.respondida, true, '409 de pré-condição não pode fingir que a dúvida foi respondida');
      assert.equal(duv2.estado, 'aberta');

      // 3) Texto livre em dúvida fiscal-acao envia jeito: 'pedido'
      chamadas.length = 0;
      statusResp = 200;
      corpoResp = { ok: true };
      await M.responderDuvidaNaTela(duv2, 'Espera até amanhã', () => {});
      assert.equal(chamadas[0].url, '/api/orq/duvidas/102730/responder');
      assert.deepEqual(chamadas[0].body, { resposta: 'Espera até amanhã', jeito: 'pedido' });
      assert.equal(duv2.respondida, true);
    } finally {
      globalThis.fetch = fetchOrig;
      des();
    }
  });
});
