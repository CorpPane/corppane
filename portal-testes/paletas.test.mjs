// Paletas com nome próprio: arquivos gerados, contraste AA, estados distinguíveis (também nas
// simulações de daltonismo), id gravado preservado, carga antes da primeira pintura e nada no pacote inicial.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';

import { WEB, RAIZ, medirPacote, arquivosIniciais, arquivosLazy } from './medir.mjs';
import { extrairTokens } from './cor.mjs';
import * as G from '../scripts/gerar-paletas.mjs';

const ATIVOS = join(WEB, 'ativos');
const ler = (...p) => readFileSync(join(ATIVOS, ...p), 'utf8');
const config = () => import(new URL('../crates/servico/web/ativos/js/lazy/config.js', import.meta.url));

function rodarTema(guardado) {
  const dataset = {};
  const links = [];
  const mapa = new Map(Object.entries(guardado));
  runInNewContext(ler('js', 'tema.js'), {
    localStorage: { getItem: (k) => (mapa.has(k) ? mapa.get(k) : null) },
    matchMedia: () => ({ matches: false }),
    JSON,
    document: {
      // como o DOMStringMap do navegador: o que se grava vira texto
      documentElement: { dataset: new Proxy(dataset, { set: (o, k, v) => { o[k] = String(v); return true; } }) },
      currentScript: { src: 'http://x/ativos/v9/js/tema.js' },
      head: { append: (el) => { links.push(el); } },
      createElement: (tag) => ({ tag }),
    },
    Object,
  });
  return { dataset, links: links.map((l) => new URL(l.href).pathname), brutos: links };
}

describe('Paletas com nome próprio (#3641)', () => {
  test('cada css/lazy/paleta-<id>.css confere com scripts/gerar-paletas.mjs e não sobra arquivo sem receita', () => {
    for (const p of G.PALETAS) assert.equal(readFileSync(G.caminhoPaleta(p.id), 'utf8'), G.gerarCss(p), `${p.id}: rode node scripts/gerar-paletas.mjs`);
    const arquivos = readdirSync(G.PASTA_CSS).filter((f) => /^paleta-.*\.css$/.test(f)).sort();
    assert.deepEqual(arquivos, G.PALETAS.map((p) => `paleta-${p.id}.css`).sort());
    assert.ok(G.PALETAS.length >= 6 && G.PALETAS.length + 2 <= 10, '8 a 10 paletas contando Grade e Old School');
  });

  test('toda paleta nova passa no AA: texto de corpo, estados e foco, em cada tema', () => {
    for (const p of G.PALETAS) {
      const t = G.tokensDe(p);
      for (const tema of p.soEscura ? ['escuro'] : ['claro', 'escuro']) {
        const r = G.relatorio(t[tema], p.minimos);
        assert.deepEqual(r.falhas.map((f) => `${f.frente} sobre ${f.fundo}: ${f.razao}`), [], `${p.id} ${tema}`);
        assert.equal(r.pares.length, G.PARES.length);
        assert.ok(r.corpo.razao >= 4.5 && r.estadoTexto.razao >= 4.5 && r.estadoSinal.razao >= 3 && r.foco.razao >= 3, `${p.id} ${tema}`);
      }
    }
    const c = G.PALETAS.find((p) => p.id === 'contraste');
    for (const tema of ['claro', 'escuro']) {
      const r = G.relatorio(G.tokensDe(c)[tema], c.minimos);
      assert.ok(r.corpo.razao >= 7 && r.estadoTexto.razao >= 7 && r.estadoSinal.razao >= 4.5, `alto contraste ${tema}: 7:1 no texto e 4,5:1 nos sinais`);
    }
  });

  test('o CSS publicado é o que se mede: os valores do arquivo passam nos mesmos pares e cabem no sRGB', () => {
    for (const p of G.PALETAS) {
      const texto = readFileSync(G.caminhoPaleta(p.id), 'utf8');
      const blocos = [...texto.matchAll(/\{([^}]*)\}/g)].map((m) => Object.fromEntries(
        m[1].split(';').map((l) => l.trim()).filter((l) => l.startsWith('--') && !/^--(sombra|veu)/.test(l)).map((l) => [l.slice(0, l.indexOf(':')), l.slice(l.indexOf(':') + 1).trim()]),
      ));
      // a só escura traz, depois do bloco de tokens, as regras do tema escuro repetidas
      const deTokens = blocos.filter((b) => '--fundo' in b);
      assert.equal(deTokens.length, p.soEscura ? 1 : 2, p.id);
      for (const tokens of deTokens) {
        assert.equal(Object.keys(tokens).length, 35, `${p.id}: os 35 tokens de cor`);
        assert.equal(G.relatorio(tokens, p.minimos).falhas.length, 0, p.id);
        for (const v of Object.values(tokens)) assert.match(v, /^oklch\(\d(\.\d+)? \d(\.\d+)? \d+(\.\d+)?\)$/, `${p.id}: ${v}`);
      }
      assert.match(texto, /color-scheme: dark;/);
      assert.doesNotMatch(texto, /url\(|@import|!important/i);
    }
  });

  test('os mesmos tokens de cor do app.css em toda paleta (nenhum fica herdado de outra)', () => {
    const base = Object.keys(extrairTokens(ler('app.css')).claro.tokens).filter((k) => !/^--(sombra|veu)/.test(k)).sort();
    for (const p of G.PALETAS) {
      const t = G.tokensDe(p);
      assert.deepEqual(Object.keys(t.claro).sort(), base, p.id);
      assert.deepEqual(Object.keys(t.escuro).sort(), base, p.id);
    }
  });

  test('estados distinguíveis entre si em cada paleta: visão comum, protanopia, deuteranopia e tritanopia', () => {
    for (const p of G.PALETAS) {
      const t = G.tokensDe(p);
      for (const tema of p.soEscura ? ['escuro'] : ['claro', 'escuro']) {
        const r = G.relatorio(t[tema], p.minimos);
        for (const [visao, m] of Object.entries(r.visoes)) {
          assert.ok(m.d >= G.DELTA_MINIMO, `${p.id} ${tema} ${visao}: ${m.par} com ΔE ${m.d} (mínimo ${G.DELTA_MINIMO})`);
        }
      }
    }
    // a conta separa o que deve separar: vermelho e verde de mesma luminância somem na deuteranopia
    assert.ok(G.distancia('oklch(0.6 0.15 30)', 'oklch(0.6 0.15 140)') > 0.2);
    assert.ok(G.distancia('oklch(0.6 0.15 30)', 'oklch(0.6 0.15 140)', 'deuteranopia') < 0.09);
    assert.equal(G.distancia('#336699', '#336699', 'protanopia'), 0);
  });

  test('a tela lista as mesmas paletas do gerador, com Old School no lugar do nome antigo', async () => {
    const E = await config();
    assert.deepEqual(E.PALETAS.slice(0, 2).map(([id, nome]) => [id, nome]), [['grade', 'Grade (padrão)'], ['oldschool', 'Old School']]);
    assert.deepEqual(E.PALETAS.slice(2).map(([id, nome, apoio, so]) => [id, nome, apoio, !!so]), G.PALETAS.map((p) => [p.id, p.nome, p.apoio, !!p.soEscura]));
    assert.ok(E.PALETAS.length >= 8 && E.PALETAS.length <= 10);
    for (const [id, nome, apoio] of E.PALETAS) {
      assert.match(id, /^[a-z]+$/, 'id só com letras minúsculas (é o que o tema.js aceita)');
      assert.doesNotMatch(`${nome} ${apoio}`, new RegExp(`${['rato', 'eira'].join('')}|n[úu]cleo|orquestrador`, 'i'), `${id}: nome sem citar a plataforma`);
    }
  });

  test('escolha antiga migra sem tabela de nomes: paleta guardada fora da lista, sem versão, vira oldschool', async () => {
    const E = await config();
    // o id antigo não é escrito em lugar nenhum do código: o teste monta um valor qualquer de antes
    const antigo = ['classica', 'x'].join('-');
    const guardado = { paleta: antigo, matiz: 268, cantos: 'retos', texto: 'grande' };
    assert.deepEqual(E.migrarAparencia(guardado), { ...guardado, paleta: 'oldschool' });
    assert.deepEqual(E.normalizarAparencia(E.migrarAparencia(guardado)), { paleta: 'oldschool', matiz: 268, cantos: 'retos', texto: 'grande' });
    // Grade antiga continua Grade; o que já está na versão de hoje não é mexido (id torto cai no padrão)
    assert.equal(E.migrarAparencia({ paleta: 'grade', matiz: 30 }).paleta, 'grade');
    assert.equal(E.migrarAparencia({ matiz: 30 }).paleta, undefined);
    assert.equal(E.normalizarAparencia(E.migrarAparencia({ paleta: 'neon', v: E.VERSAO_APARENCIA })).paleta, 'grade');
    assert.equal(E.migrarAparencia(null), null);
    for (const id of ['matrix', 'sepia', 'oldschool']) assert.equal(E.normalizarAparencia(E.migrarAparencia({ paleta: id })).paleta, id);

    // ler regrava no formato de hoje, com a versão; o que se grava daqui em diante leva a versão
    const { salvarPref, lerPref, removerPref } = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
    const mem = new Map();
    const antes = globalThis.localStorage;
    globalThis.localStorage = { getItem: (k) => (mem.has(k) ? mem.get(k) : null), setItem: (k, v) => mem.set(k, String(v)), removeItem: (k) => mem.delete(k) };
    try {
      salvarPref('portal.aparencia', JSON.stringify(guardado));
      assert.deepEqual(E.lerAparencia(), { paleta: 'oldschool', matiz: 268, cantos: 'retos', texto: 'grande' });
      assert.deepEqual(JSON.parse(lerPref('portal.aparencia')), { paleta: 'oldschool', matiz: 268, cantos: 'retos', texto: 'grande', v: E.VERSAO_APARENCIA });
      assert.equal(E.definirAparencia({ paleta: 'matrix' }).paleta, 'matrix');
      assert.equal(JSON.parse(lerPref('portal.aparencia')).v, E.VERSAO_APARENCIA);
      E.definirAparencia({ ...E.APARENCIA_PADRAO });
      assert.equal(lerPref('portal.aparencia'), null, 'tudo no padrão apaga a chave');
    } finally {
      removerPref('portal.aparencia');
      globalThis.localStorage = antes;
    }

    // antes da pintura: com o valor antigo no <html>, a Grade não vale e nenhum arquivo é pedido: ficam os tokens do app.css
    const r = rodarTema({ 'portal.aparencia': JSON.stringify(guardado) });
    assert.equal(r.dataset.paleta, antigo);
    assert.deepEqual(r.links, ['/ativos/v9/css/lazy/config.css'], 'Old School mora no app.css: nenhum arquivo a mais');
    const css = ler('css', 'lazy', 'config.css');
    assert.match(css, /:root:not\(\[data-paleta\]\),\n:root\[data-paleta="grade"\] \{/);
    assert.match(css, /:root:not\(\[data-paleta\]\)\[data-tema="escuro"\],\n:root\[data-paleta="grade"\]\[data-tema="escuro"\] \{/);
    assert.doesNotMatch(css, /:not\(\[data-paleta="/, 'a Grade só vale sem paleta ou com `grade`');
  });

  test('o nome da plataforma não aparece como paleta, estilo ou id em nenhum arquivo da web nem nos geradores', () => {
    const nome = ['rato', 'eira'].join('');
    const re = new RegExp(nome, 'i');
    const arquivos = [...arquivosIniciais(), ...arquivosLazy()].filter((f) => /\.(css|js|html)$/.test(f));
    arquivos.push(join(RAIZ, 'scripts', 'gerar-paletas.mjs'), join(RAIZ, 'scripts', 'gerar-aparencia.mjs'), join(RAIZ, 'scripts', 'conferir-paleta-origem.mjs'));
    const achados = [];
    for (const f of arquivos) {
      readFileSync(f, 'utf8').split('\n').forEach((l, i) => {
        if (re.test(l) && /paleta|palette|estilo|tema|token|amostra|cl[áa]ssic/i.test(l)) achados.push(`${f}:${i + 1}`);
      });
    }
    assert.deepEqual(achados, []);
    for (const f of ['css/lazy/config.css', 'js/lazy/config.js', 'js/tema.js', 'app.css']) assert.doesNotMatch(ler(...f.split('/')), re, f);
  });

  test('conferidor de origem: acusa valor igual, aceita valor próprio e a Old School não repete a tabela anterior', async () => {
    const C = await import(new URL('../scripts/conferir-paleta-origem.mjs', import.meta.url));
    assert.equal(C.normalizar('#ABC'), '#aabbcc');
    assert.equal(C.normalizar('rgb(51, 102, 153)'), '#336699');
    assert.equal(C.normalizar('rgba(30, 28, 20, 0.060)'), 'rgba(30,28,20,0.06)');
    assert.equal(C.normalizar('rgb(30 28 20 / 6%)'), 'rgba(30,28,20,0.06)');
    const app = ':root {\n  --fundo: #336699;\n  --sombra-cartao: 0 0 0 1px rgba(1, 2, 3, 0.5), 0 1px 3px rgba(1, 2, 3, 0.1);\n}\n:root[data-tema="escuro"] {\n  --fundo: #010203;\n}\n.x { color: #336699; }\n';
    const igual = C.conferir({ origem: '--a: #336699; --b: RGB(1,2,3);', appCss: app });
    assert.deepEqual(igual.achados.map((a) => [a.linha, a.token, a.valor]), [[2, '--fundo', '#336699'], [6, '--fundo', '#010203']]);
    assert.equal(C.conferir({ origem: '--a: #336699;', appCss: app, aceitar: ['#369'] }).achados.length, 0);
    assert.equal(C.conferir({ origem: '--a: #33669a; --b: #020203;', appCss: app }).achados.length, 0);
    const sombra = C.conferir({ origem: '--sombra-x: 0 0 0 1px rgba(1,2,3,.5), 0 1px 3px rgba(1,2,3,.1);', appCss: app });
    assert.ok(sombra.achados.some((a) => a.tipo === 'sombra' && a.token === '--sombra-cartao'));
    assert.equal(C.tokensPadrao(ler('app.css')).length, 76, 'os 38 tokens de cada tema');
    const fonteC = readFileSync(new URL('../scripts/conferir-paleta-origem.mjs', import.meta.url), 'utf8').replace(/^\/\/.*$/gm, '');
    assert.doesNotMatch(fonteC, /#[0-9a-f]{6}\b|rgba?\(\s*\d/i, 'o conferidor não embute tabela nenhuma');
  });

  test('tema.js liga a paleta guardada antes da primeira pintura, depois do config.css, e só ela', () => {
    for (const p of G.PALETAS) {
      const r = rodarTema({ 'portal.tema': 'escuro', 'portal.aparencia': JSON.stringify({ paleta: p.id, matiz: 268, cantos: 'retos', texto: 'padrao', v: 2 }) });
      assert.deepEqual(r.links, ['/ativos/v9/css/lazy/config.css', `/ativos/v9/css/lazy/paleta-${p.id}.css`], p.id);
      assert.deepEqual(r.brutos.map((l) => [l.blocking, l.rel]), [['render', 'stylesheet'], ['render', 'stylesheet']]);
      assert.deepEqual(Object.keys(r.brutos[1]).slice(1, 3), ['blocking', 'rel'], 'blocking antes de o link começar a carregar');
    }
    const um = ['/ativos/v9/css/lazy/config.css'];
    assert.deepEqual(rodarTema({}).links, um, 'sem escolha');
    assert.deepEqual(rodarTema({ 'portal.aparencia': JSON.stringify({ matiz: 30 }) }).links, um, 'escolha sem paleta');
    assert.deepEqual(rodarTema({ 'portal.aparencia': JSON.stringify({ paleta: 'grade', v: 2 }) }).links, um);
    assert.deepEqual(rodarTema({ 'portal.aparencia': JSON.stringify({ paleta: 'oldschool', v: 2 }) }).links, um);
    assert.deepEqual(rodarTema({ 'portal.aparencia': JSON.stringify({ paleta: 'matrix' }) }).links, um, 'sem a versão de hoje não pede arquivo');
    assert.deepEqual(rodarTema({ 'portal.aparencia': JSON.stringify({ matiz: 30, v: 2 }) }).links, um, 'versão de hoje sem paleta não pede arquivo');
    for (const torto of ['../../x', 'matrix/../y', 'a.b', 'Matrix', 'a b', '', 'matrix?x', 'paleta-1', 12, null, ['matrix'], { a: 1 }]) {
      const r = rodarTema({ 'portal.aparencia': JSON.stringify({ paleta: torto, v: 2 }) });
      assert.ok(r.links.every((l) => /^\/ativos\/v9\/css\/lazy\/(config|paleta-[a-z]+)\.css$/.test(l)), `valor torto não sai da pasta: ${JSON.stringify(torto)} → ${r.links}`);
      // o navegador guarda o valor como texto: só uma palavra em minúsculas pede arquivo
      if (!/^[a-z]+$/.test(String(torto))) assert.deepEqual(r.links, um, JSON.stringify(torto));
    }
  });

  test('ligarPaleta: um link por paleta nova, nenhum para as duas fixas nem para id de fora da lista', async () => {
    const E = await config();
    const feitos = [];
    const doc = {
      head: { append: (l) => feitos.push(l) },
      createElement: () => ({}),
      querySelector: (sel) => feitos.find((l) => sel.includes(new URL(l.href).pathname.split('/').pop())) || null,
    };
    const base = 'http://x/ativos/v9/js/lazy/config.js';
    assert.equal(E.ligarPaleta('grade', doc, base), null);
    assert.equal(E.ligarPaleta('oldschool', doc, base), null);
    assert.equal(E.ligarPaleta('../x', doc, base), null);
    assert.equal(E.ligarPaleta('neon', doc, base), null);
    assert.equal(E.ligarPaleta('matrix', doc, 'file:///x/config.js'), null, 'fora do navegador não liga nada');
    const l = E.ligarPaleta('matrix', doc, base);
    assert.deepEqual({ rel: l.rel, href: l.href }, { rel: 'stylesheet', href: 'http://x/ativos/v9/css/lazy/paleta-matrix.css' });
    assert.equal(E.ligarPaleta('matrix', doc, base), l, 'segunda chamada devolve o mesmo link');
    assert.equal(feitos.length, 1);
  });

  test('só escura com o tema claro: as regras presas ao tema escuro são repetidas no seletor da paleta', () => {
    const app = ler('app.css');
    const escuras = [...app.matchAll(/^:root\[data-tema="escuro"\] (\.(?:area-cor|appic-p)[^{]*)\{([^}]*)\}/gm)];
    assert.ok(escuras.length >= 11, 'cores de área e ícones de app do tema escuro no app.css');
    for (const p of G.PALETAS.filter((x) => x.soEscura)) {
      const css = readFileSync(G.caminhoPaleta(p.id), 'utf8');
      for (const m of escuras) {
        const regra = `:root[data-paleta="${p.id}"] ${m[1].trim()} { ${m[2].trim().replace(/;$/, '')}; }`;
        assert.ok(css.includes(regra), `${p.id}: falta ${regra}`);
      }
      assert.match(css, new RegExp(`:root\\[data-paleta="${p.id}"\\]\\[data-tema\\] \\{ --ansi-0:`), 'tabela ANSI do escuro');
      assert.ok(css.includes(`:root[data-paleta="${p.id}"] :is(.func-ceu, .ficha-palco).pal-ouro`), 'cenários da Equipe');
      assert.doesNotMatch(css, /data-tema="escuro"/, 'nada na paleta só escura depende do tema');
    }
    for (const p of G.PALETAS.filter((x) => !x.soEscura)) assert.doesNotMatch(readFileSync(G.caminhoPaleta(p.id), 'utf8'), /area-cor|appic-p|--ansi/);
  });

  test('página sem conexão liga o arquivo da paleta escolhida pela mesma regra do tema.js', async () => {
    const { aplicarAparencia } = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-offline.js', import.meta.url));
    const antes = globalThis.localStorage;
    const rodar = (guardado) => {
      const links = [];
      const d = {};
      globalThis.localStorage = { getItem: (k) => (k === 'portal.aparencia' && guardado ? JSON.stringify(guardado) : null) };
      aplicarAparencia(d, () => ({ matches: false }), { head: { append: (l) => links.push(l) }, createElement: () => ({}) }, 'http://x/ativos/v9/js/lazy/n3a-offline.js');
      return { d, links: links.map((l) => `${l.rel} ${new URL(l.href).pathname}`) };
    };
    try {
      assert.deepEqual(rodar({ paleta: 'sepia', matiz: 268, cantos: 'retos', texto: 'padrao', v: 2 }).links, ['stylesheet /ativos/v9/css/lazy/paleta-sepia.css']);
      assert.equal(rodar({ paleta: 'matrix', v: 2 }).d.paleta, 'matrix');
      for (const g of [null, { paleta: 'grade', v: 2 }, { paleta: 'oldschool', v: 2 }, { paleta: 'matrix' }, { paleta: '../x', v: 2 }, { paleta: 'a.b', v: 2 }, { matiz: 30, v: 2 }]) {
        assert.deepEqual(rodar(g).links, [], JSON.stringify(g));
      }
    } finally {
      globalThis.localStorage = antes;
    }
    // o service worker guarda qualquer ativo versionado que a casca pediu: o arquivo da paleta entra por aí
    assert.match(ler('js', 'lazy', 'n3a-sw.js'), /if \(versionado && imutavel\(resp\)\) c\.put\(req, resp\.clone\(\)\)/);
  });

  test('peso: nenhuma paleta nova no pacote inicial e cada arquivo pequeno', () => {
    const iniciais = arquivosIniciais().map((f) => f.replace(/\\/g, '/'));
    assert.ok(iniciais.every((f) => !/paleta-/.test(f)));
    for (const f of iniciais.filter((x) => /\.(css|js|html)$/.test(x))) {
      const t = readFileSync(f, 'utf8');
      for (const p of G.PALETAS) assert.ok(!t.includes(`paleta="${p.id}"`) && !t.includes(`paleta-${p.id}`), `${f} cita a paleta ${p.id}`);
    }
    for (const p of G.PALETAS) assert.ok(readFileSync(G.caminhoPaleta(p.id)).length < 6144, `${p.id} abaixo de 6 KiB bruto`);
    assert.ok(medirPacote().dentro, 'pacote inicial dentro do teto C-33');
  });
});
