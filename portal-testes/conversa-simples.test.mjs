// Leo · Vista Simplificada da conversa: rótulos, agrupamento, resumo da faixa,
// o que pede atenção, a preferência da vista e o peso (0 B na Faixa 1 além da chave).
// A marcação no DOM (faixa, esconder, teclado, turno rodando) é conferida no Chromium:
// portal-testes/conversa-simples-playwright.mjs.
// Rodar: node --test portal-testes/conversa-simples.test.mjs

import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { instalarDomFalso } from './dom-falso.mjs';
import { medirPacote, medirModulosLazy } from './medir.mjs';

const WEB = fileURLToPath(new URL('../crates/servico/web/', import.meta.url));

const desfazerDom = instalarDomFalso();
const simples = await import(new URL('../crates/servico/web/ativos/js/lazy/conversa-simples.js', import.meta.url));
const topo = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-topo-conversa.js', import.meta.url));
const estadoMod = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
test.after(() => desfazerDom());

function localStorageFalso() {
  const ant = globalThis.localStorage;
  const m = new Map();
  globalThis.localStorage = {
    getItem: (k) => (m.has(k) ? m.get(k) : null),
    setItem: (k, v) => { m.set(String(k), String(v)); },
    removeItem: (k) => { m.delete(String(k)); },
    clear: () => m.clear(),
    key: (i) => [...m.keys()][i] ?? null,
    get length() { return m.size; },
  };
  return () => {
    if (ant === undefined) delete globalThis.localStorage;
    else globalThis.localStorage = ant;
  };
}

const cmd = (titulo, estado = 'concluida') => ({ tipo: 'executar', titulo, estado, locais: [] });
const ler = (caminho, estado = 'concluida') => ({ tipo: 'ler', titulo: `Ler ${caminho}`, estado, locais: [{ caminho }] });
const editar = (caminho) => ({
  tipo: 'editar', titulo: `Editar ${caminho}`, estado: 'concluida', locais: [{ caminho }],
  conteudo: [{ tipo: 'mudanca', mudanca: { caminho, linhas_postas: 1, linhas_tiradas: 0, trechos: [] } }],
});

describe('rótulos curtos das ações', () => {
  test('comando: "Rodou" com o comando em código; "Terminal" provisório vira texto', () => {
    const [g] = simples.agruparAcoes([cmd('npm test')], false);
    assert.equal(g.texto, 'Rodou');
    assert.equal(g.codigo, 'npm test');
    const [p] = simples.agruparAcoes([cmd('Terminal', 'pendente')], true);
    assert.equal(p.texto, 'Preparando um comando');
    assert.equal(p.codigo, '');
    const [q] = simples.agruparAcoes([cmd('Terminal', 'pendente')], false);
    assert.equal(q.texto, 'Rodou um comando', 'turno encerrado: pendente que ficou conta como feito');
  });

  test('edições seguidas viram "Editou N arquivos" (arquivos distintos); diff conta como edição', () => {
    const gs = simples.agruparAcoes([editar('src/a.js'), editar('src/b.js'), editar('src/a.js'), editar('src/c.js')], false);
    assert.equal(gs.length, 1);
    assert.equal(gs[0].texto, 'Editou 3 arquivos');
    assert.equal(gs[0].n, 4);
    const um = simples.agruparAcoes([{ tipo: 'outro', titulo: 'x', estado: 'concluida', conteudo: [{ tipo: 'mudanca', mudanca: { caminho: 'a/b/c.rs' } }] }], false);
    assert.equal(um[0].texto, 'Editou');
    assert.equal(um[0].codigo, 'c.rs');
  });

  test('leitura solta mostra o nome do arquivo; tipos diferentes não se juntam', () => {
    const gs = simples.agruparAcoes([ler('src/x/y.js'), cmd('ls'), ler('a.md'), ler('b.md')], false);
    assert.deepEqual(gs.map((g) => [g.texto, g.codigo]), [['Leu', 'y.js'], ['Rodou', 'ls'], ['Leu 2 arquivos', '']]);
  });

  test('ação em curso usa o gerúndio', () => {
    const gs = simples.agruparAcoes([ler('a.md'), ler('b.md', 'rodando')], true);
    assert.equal(gs[gs.length - 1].texto, 'Lendo 2 arquivos');
    assert.equal(gs[gs.length - 1].rodando, true);
  });
});

describe('resumo da faixa', () => {
  test('turno encerrado: últimos grupos e "+N" com o resto', () => {
    const dados = [cmd('npm test'), ler('a'), ler('b'), ler('c'), editar('a'), editar('b'), editar('c'), cmd('npm test -- soma')];
    const r = simples.resumoTurno(dados, { rodando: false });
    assert.equal(r.total, 8);
    assert.equal(r.grupos.length, simples.GRUPOS_NA_FAIXA);
    assert.deepEqual(r.grupos.map((g) => g.texto), ['Editou 3 arquivos', 'Rodou']);
    assert.equal(r.fora, 4);
    assert.equal(r.foraEstreito, 7, 'no celular só o último grupo aparece');
  });

  test('turno rodando: só a ação atual, com spinner; raciocínio mais novo vira "Pensando"', () => {
    const r = simples.resumoTurno([ler('a'), cmd('npm ci'), cmd('npm test', 'rodando')], { rodando: true });
    assert.equal(r.rodando, true);
    assert.equal(r.grupos.length, 1);
    assert.equal(r.grupos[0].texto, 'Rodando');
    assert.equal(r.grupos[0].codigo, 'npm test');
    assert.equal(r.fora, 2);
    const p = simples.resumoTurno([ler('a')], { rodando: true, pensandoAgora: true });
    assert.equal(p.grupos[0].texto, 'Pensando');
    assert.equal(p.fora, 1);
  });

  test('turno só com raciocínio', () => {
    assert.equal(simples.resumoTurno([], { rodando: false, raciocinios: 1 }).grupos[0].texto, 'Raciocínio');
    assert.equal(simples.resumoTurno([], { rodando: true }).grupos[0].texto, 'Pensando');
  });

  test('formatarDuracao, segmentos e contagem de concluidas/falhas', () => {
    assert.equal(simples.formatarDuracao(NaN), '');
    assert.equal(simples.formatarDuracao(400), '');
    assert.equal(simples.formatarDuracao(25000), '25s');
    assert.equal(simples.formatarDuracao(72000), '1m 12s');
    assert.equal(simples.formatarDuracao(120000), '2m');

    const r1 = simples.resumoTurno(
      [cmd('a', 'concluida'), cmd('b', 'falhou'), cmd('c', 'rodando')],
      { rodando: true, duracaoMs: 14000 },
    );
    assert.equal(r1.falhas, 1);
    assert.equal(r1.concluidas, 1);
    assert.equal(r1.duracao, '14s');
    assert.deepEqual(r1.segmentos, ['ok', 'falhou', 'rodando']);

    const muitos = Array.from({ length: 24 }, (_, i) => cmd(`c${i}`, i === 13 ? 'falhou' : 'concluida'));
    const r2 = simples.resumoTurno(muitos, { rodando: false, duracaoMs: 65000 });
    assert.equal(r2.segmentos.length, 10);
    assert.ok(r2.segmentos.includes('falhou'), 'amostragem preserva falhas');
    assert.equal(r2.duracao, '1m 5s');
  });
});

describe('turnos e atenção', () => {
  test('turnosDe junta ferramentas e raciocínios por turno, herdando o do pedido', () => {
    const itens = [
      { tipo: 'pedido', turno: 't1', hora: '2026-12-17T10:00:00Z' },
      { tipo: 'raciocinio', turno: 't1' },
      { tipo: 'ferramenta', dados: cmd('a') }, // sem turno no envelope: herda t1
      { tipo: 'prosa', turno: 't1' },
      { tipo: 'divisor', turno: 't1', hora: '2026-12-17T10:00:28Z' },
      { tipo: 'pedido', turno: 't2' },
      { tipo: 'ferramenta', turno: 't2', dados: cmd('b') },
      { tipo: 'permissao', turno: 't2' },
    ];
    const t = simples.turnosDe(itens);
    assert.deepEqual([...t.keys()], ['t1', 't2']);
    assert.equal(t.get('t1').itens.length, 2);
    assert.equal(t.get('t1').raciocinios, 1);
    assert.equal(t.get('t1').fimMs - t.get('t1').inicioMs, 28000);
    assert.equal(t.get('t2').dados.length, 1);
  });

  test('marcar renderiza barra segmentada sem atributo style', () => {
    const lt = document.createElement('div');
    const el1 = document.createElement('div');
    const el2 = document.createElement('div');
    lt.append(el1, el2);
    el1.before = (no) => {
      no.parentNode = lt;
      const idx = lt.childNodes.indexOf(el1);
      lt.childNodes.splice(idx, 0, no);
    };
    const c = {
      lt,
      turnoAtivo: null,
      itens: [
        { tipo: 'pedido', turno: 't1', hora: '2026-12-17T10:00:00Z' },
        { tipo: 'ferramenta', turno: 't1', dados: cmd('npm test'), el: el1 },
        { tipo: 'ferramenta', turno: 't1', dados: ler('src/a.js'), el: el2 },
        { tipo: 'divisor', turno: 't1', hora: '2026-12-17T10:00:25Z' },
      ],
    };
    simples.ligarSimples(c);
    const faixa = lt.querySelector('.cs-faixa');
    assert.ok(faixa);
    assert.equal(faixa.querySelectorAll('.cs-seg').length, 2);
    assert.equal(faixa.querySelector('.cs-dur').textContent, '25s');
    assert.equal(faixa.querySelector('.cs-cont-seg').textContent, '2 de 2');
    assert.equal(faixa.querySelectorAll('[style]').length, 0);
  });

  test('falha e alerta renderizado pedem atenção; o resto não', () => {
    assert.equal(simples.pedeAtencao({ tipo: 'ferramenta', dados: { estado: 'falhou' } }), true);
    assert.equal(simples.pedeAtencao({ tipo: 'ferramenta', dados: { estado: 'concluida' } }), false);
    const comAlerta = { tipo: 'ferramenta', dados: { estado: 'concluida' }, el: { querySelector: (s) => (s === '.perm-nota.alerta' ? {} : null) } };
    assert.equal(simples.pedeAtencao(comAlerta), true);
    assert.equal(simples.pedeAtencao({ tipo: 'raciocinio' }), false);
  });
});

describe('preferência da vista', () => {
  test('padrão é a Simplificada, num ponto só', () => {
    const volta = localStorageFalso();
    try {
      assert.equal(topo.VISTA_PADRAO, 'simples');
      assert.equal(topo.lerVistaConversa(), 'simples');
    } finally { volta(); }
  });

  test('grava em portal.vistaConversa (chave permitida), avisa as conversas e sobrevive ao sair', () => {
    const volta = localStorageFalso();
    try {
      assert.equal(estadoMod.chavePrefPermitida('portal.vistaConversa'), true);
      const vistos = [];
      const sair = estadoMod.ouvir('vista-conversa', (v) => vistos.push(v));
      topo.gravarVistaConversa('detalhada');
      assert.equal(localStorage.getItem('portal.vistaConversa'), 'detalhada');
      assert.equal(topo.lerVistaConversa(), 'detalhada');
      topo.gravarVistaConversa('qualquer');
      assert.equal(topo.lerVistaConversa(), 'simples');
      sair();
      assert.deepEqual(vistos, ['detalhada', 'simples']);
      estadoMod.limparArmazenamentoSessao();
      assert.equal(localStorage.getItem('portal.vistaConversa'), 'simples', 'preferência visual fica no sair');
      localStorage.setItem('portal.vistaConversa', 'lixo');
      assert.equal(topo.lerVistaConversa(), 'simples');
    } finally { volta(); }
  });
});

describe('peso', () => {
  test('código da vista fica no lazy; Faixa 1 não importa conversa-simples', () => {
    const p = medirPacote(WEB);
    assert.ok(!p.arquivos.some((a) => /conversa-simples/.test(a.arquivo)), 'conversa-simples fora do pacote inicial');
    const lazy = medirModulosLazy(WEB).arquivos.find((a) => /lazy\/conversa-simples\.js$/.test(a.arquivo));
    assert.ok(lazy && lazy.dentro, 'módulo lazy dentro do teto individual');
    const conversa = readFileSync(join(WEB, 'ativos', 'js', 'conversa.js'), 'utf8');
    assert.ok(!/conversa-simples/.test(conversa), 'conversa.js (Faixa 1) não referencia o módulo');
  });

  test('CSS sem estilo inline nem !important; textos >= 13px', () => {
    const css = readFileSync(join(WEB, 'ativos', 'css', 'lazy', 'conversa-simples.css'), 'utf8');
    assert.ok(!/!important/.test(css));
    for (const m of css.matchAll(/font-size:\s*(\d+)px/g)) assert.ok(Number(m[1]) >= 13);
    const js = readFileSync(join(WEB, 'ativos', 'js', 'lazy', 'conversa-simples.js'), 'utf8');
    assert.ok(!/\.style\b|innerHTML|insertAdjacentHTML/.test(js), 'CSP C-8 / Trusted Types');
  });
});
