// Guarda dos símbolos dos agentes (Leo): todo id de PROVEDORES_CONHECIDOS e de
// dados/agentes.toml tem símbolo próprio; id desconhecido dá o genérico e nunca quebra; o módulo
// fica fora do pacote inicial; a opção (B) só usa símbolo com origem registrada em PROVENANCE.md.
// Rodar: node --test portal-testes/simbolos-agentes.test.mjs

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { pathToFileURL } from 'node:url';

import { RAIZ, WEB, arquivosIniciais, arquivosLazy, medirModulosLazy, ORCAMENTO_LAZY_KIB } from './medir.mjs';
import { instalarDomFalso, elementos } from './dom-falso.mjs';

const REL = 'ativos/js/lazy/simbolos-agentes.js';
const CAMINHO = join(WEB, REL);
const FONTE = readFileSync(CAMINHO, 'utf8');
const M = await import(pathToFileURL(CAMINHO).href);

function provedoresDoCatalogo() {
  const rs = readFileSync(join(RAIZ, 'crates', 'servico', 'src', 'agentes_catalogo.rs'), 'utf8');
  const bloco = rs.match(/PROVEDORES_CONHECIDOS:\s*&\[&str\]\s*=\s*&\[([\s\S]*?)\];/);
  assert.ok(bloco, 'PROVEDORES_CONHECIDOS não achado em agentes_catalogo.rs');
  return [...bloco[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
}

function idsDaTabela() {
  const t = readFileSync(join(RAIZ, 'dados', 'agentes.toml'), 'utf8');
  return [...t.matchAll(/\[\[agente\]\][^[]*?\nid\s*=\s*"([^"]+)"/g)].map((m) => m[1]);
}

describe('símbolos dos agentes (#3772)', () => {
  test('todo id de PROVEDORES_CONHECIDOS e de dados/agentes.toml tem símbolo oficial e o próprio de reserva', () => {
    const ids = [...new Set([...provedoresDoCatalogo(), ...idsDaTabela(), 'deepseek'])];
    assert.ok(ids.length >= 7, `ids lidos: ${ids.join(', ')}`);
    for (const id of ids) {
      assert.equal(M.idDoAgente(id), id, `${id}: idDoAgente`);
      assert.ok(Array.isArray(M.GLIFOS[id]) && M.GLIFOS[id].length, `${id}: sem glifo em GLIFOS`);
      assert.ok(M.NOMES[id], `${id}: sem nome acessível em NOMES`);
      assert.deepEqual(M.desenhoDe(id), ['oficial', id]);
      assert.deepEqual(M.desenhoDe(id, 'proprio'), ['proprio', id]);
    }
  });

  test('id desconhecido, vazio ou estranho dá o genérico e nunca lança', () => {
    for (const v of ['mistral', 'xyz', '<script>', '   ', null, undefined, 42, {}, 'claud']) {
      const [fonte, id] = M.desenhoDe(v);
      assert.equal(fonte, 'proprio');
      assert.equal(id, M.GENERICO, `${String(v)}`);
    }
    assert.ok(M.GLIFOS[M.GENERICO]);
    assert.equal(M.idDoAgente(''), '');
    assert.equal(M.nomeDoAgente(''), 'Agente');
    assert.equal(M.nomeDoAgente('mistral'), 'mistral');
  });

  test('fornecedor, executável e versão caem no id do catálogo', () => {
    const casos = { anthropic: 'claude', 'Claude 0.112.0': 'claude', 'claude-agent-acp': 'claude', openai: 'codex', 'codex · gpt-5': 'codex', xai: 'grok', google: 'gemini', 'opencode-ai': 'opencode', ANTIGRAVITY: 'antigravity', 'deepseek-chat': 'deepseek' };
    for (const [v, id] of Object.entries(casos)) assert.equal(M.idDoAgente(v), id, v);
  });

  test('SVG por createElementNS, currentColor, 16–20 px, com nome acessível', () => {
    const tirar = instalarDomFalso();
    try {
      for (const id of [...Object.keys(M.NOMES), 'desconhecido-qualquer']) {
        const svg = M.simboloAgente(id);
        assert.equal(svg.tagName.toLowerCase(), 'svg');
        assert.equal(svg.getAttribute('role'), 'img');
        assert.equal(svg.getAttribute('aria-label'), M.nomeDoAgente(id));
        assert.equal(svg.getAttribute('width'), '16');
        const filhos = [...elementos(svg)];
        assert.equal(filhos[0].tagName.toLowerCase(), 'title');
        assert.equal(filhos[0].textContent, M.nomeDoAgente(id));
        const desenho = filhos.slice(1);
        assert.ok(desenho.length);
        for (const n of desenho) {
          const cor = n.getAttribute('stroke') === 'currentColor' || n.getAttribute('fill') === 'currentColor';
          assert.ok(cor, `${id}: ${n.tagName} sem currentColor`);
          for (const a of ['stroke', 'fill']) {
            const v = n.getAttribute(a);
            assert.ok(v == null || v === 'none' || v === 'currentColor', `${id}: ${a}=${v} (cor fixa)`);
          }
        }
      }
      assert.equal(M.simboloAgente('claude', { tamanho: 64 }).getAttribute('width'), '20');
      assert.equal(M.simboloAgente('claude', { tamanho: 4 }).getAttribute('width'), '16');
      const par = M.comSimbolo('codex', 'codex');
      assert.equal(par.className, 'sim-ag-par');
      assert.equal(par.textContent.endsWith('codex'), true);
      assert.equal([...elementos(M.comSimbolo('', 'sem agente'))].length, 0, 'sem id: só o texto');
    } finally {
      tirar();
    }
  });

  test('sem innerHTML, sem style= e sem endereço de fora no módulo e no CSS', () => {
    const css = readFileSync(join(WEB, 'ativos', 'css', 'lazy', 'simbolos-agentes.css'), 'utf8');
    const semComentario = (t) => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
    for (const [nome, src] of [['js', semComentario(FONTE)], ['css', semComentario(css)]]) {
      assert.doesNotMatch(src, /innerHTML|outerHTML|insertAdjacentHTML|\.style\b|'style'|"style"/, nome);
      assert.doesNotMatch(src.replace('http://www.w3.org/2000/svg', ''), /https?:\/\//, `${nome}: endereço externo`);
    }
    // Só o Claude leva cor própria (Leo, o tom da marca); o resto herda currentColor.
    const semClaude = semComentario(css).replace(/^[^{\n]*\[data-sim-agente="claude"\]\[data-sim-fonte="oficial"\][^{]*\{[^}]*\}/gm, '');
    assert.doesNotMatch(semClaude, /#[0-9a-f]{3,8}\b|rgb\(|hsl\(/i, 'CSS sem cor fixa fora do Claude');
    assert.match(css, /\[data-sim-agente="claude"\]\[data-sim-fonte="oficial"\] \{ color: #d97757; \}/);
  });

  test('o módulo não entra no pacote inicial e nenhum arquivo inicial o importa', () => {
    const iniciais = arquivosIniciais().map((f) => relative(WEB, f).replace(/\\/g, '/'));
    assert.ok(!iniciais.includes(REL), 'simbolos-agentes.js no pacote inicial');
    assert.ok(!iniciais.some((f) => f.includes('simbolos-agentes')));
    for (const f of arquivosIniciais()) {
      assert.doesNotMatch(readFileSync(f, 'utf8'), /simbolos-agentes/, `${relative(WEB, f)} cita o módulo lazy`);
    }
    assert.ok(arquivosLazy().some((f) => f.endsWith('simbolos-agentes.js')));
    const lazy = medirModulosLazy().arquivos.find((m) => m.arquivo === REL);
    assert.ok(lazy && lazy.gzip <= ORCAMENTO_LAZY_KIB * 1024);
  });

  test('opção (B), padrão desde #5827: todo id tem símbolo oficial com origem em PROVENANCE.md', () => {
    assert.equal(M.ESTILO_PADRAO, 'oficial');
    for (const id of Object.keys(M.NOMES)) {
      assert.ok(M.OFICIAIS[id], `${id}: sem símbolo oficial`);
      assert.deepEqual(M.desenhoDe(id), ['oficial', id], `${id}: padrão é o oficial`);
      assert.deepEqual(M.desenhoDe(id, 'proprio'), ['proprio', id], `${id}: (A) segue de reserva`);
      assert.equal(M.OFICIAIS[id].viewBox, '0 0 24 24');
      for (const d of M.OFICIAIS[id].caminhos) assert.match(d, /^[MmLlHhVvCcSsQqTtAaZz0-9., e-]+$/, `${id}: path só com comandos`);
    }
    assert.deepEqual(M.desenhoDe('desconhecido-qualquer'), ['proprio', M.GENERICO], 'desconhecido: genérico próprio');
    const tirar = instalarDomFalso();
    try {
      const svg = M.simboloAgente('claude');
      assert.equal(svg.getAttribute('data-sim-fonte'), 'oficial');
      const p = [...elementos(svg)].find((n) => n.tagName.toLowerCase() === 'path');
      assert.equal(p.getAttribute('fill'), 'currentColor');
      assert.equal(p.getAttribute('fill-rule'), 'evenodd');
    } finally {
      tirar();
    }
    const prov = readFileSync(join(RAIZ, 'PROVENANCE.md'), 'utf8');
    assert.match(prov, /Símbolos dos agentes/);
    for (const id of Object.keys(M.OFICIAIS)) {
      assert.ok(M.NOMES[id], `${id}: oficial sem id conhecido`);
      assert.match(prov, new RegExp(`simbolos-agentes[^\\n]*\\b${id}\\b[^\\n]*licen`, 'i'), `${id}: sem origem e licença em PROVENANCE.md`);
    }
    for (const id of Object.keys(M.NOMES)) {
      const [fonte, gid] = M.desenhoDe(id, 'oficial');
      if (!M.OFICIAIS[id]) assert.deepEqual([fonte, gid], ['proprio', id], `${id}: sem fonte licenciada cai em (A)`);
    }
  });

  test('decorarAlvo envolve .cs-meta .agente-nome em span.cs-motor e insere .esp-id antes', () => {
    const tirar = instalarDomFalso();
    const bt = document.createElement('button');
    const proto = Object.getPrototypeOf(Object.getPrototypeOf(bt));
    const adicionados = [];
    const definir = (chave, desc) => {
      if (!Object.getOwnPropertyDescriptor(proto, chave)) {
        Object.defineProperty(proto, chave, { ...desc, configurable: true });
        adicionados.push(chave);
      }
    };
    definir('parentElement', {
      get() {
        return this.parentNode && this.parentNode.tagName ? this.parentNode : null;
      },
    });
    definir('previousSibling', {
      get() {
        const p = this.parentNode;
        if (!p || !Array.isArray(p.childNodes)) return null;
        const i = p.childNodes.indexOf(this);
        return i > 0 ? p.childNodes[i - 1] : null;
      },
    });
    definir('nextSibling', {
      get() {
        const p = this.parentNode;
        if (!p || !Array.isArray(p.childNodes)) return null;
        const i = p.childNodes.indexOf(this);
        return i >= 0 && i + 1 < p.childNodes.length ? p.childNodes[i + 1] : null;
      },
    });
    definir('before', {
      value(...nos) {
        const p = this.parentNode;
        if (!p || !Array.isArray(p.childNodes)) return;
        const novos = nos.map((n) => (typeof n === 'string' ? { textContent: n, parentNode: p } : n));
        for (const n of novos) {
          if (n.parentNode && Array.isArray(n.parentNode.childNodes)) {
            const j = n.parentNode.childNodes.indexOf(n);
            if (j >= 0) n.parentNode.childNodes.splice(j, 1);
          }
          n.parentNode = p;
        }
        const idx = p.childNodes.indexOf(this);
        if (idx >= 0) p.childNodes.splice(idx, 0, ...novos);
      },
    });
    try {
      bt.className = 'cartao cartao-sessao';
      bt.setAttribute('data-sessao', 'ses-meta-1');
      const meta = document.createElement('div');
      meta.className = 'cs-meta';
      const ag = document.createElement('span');
      ag.className = 'agente-nome';
      ag.textContent = 'Opus';
      ag.matches = (sel) => sel === '.cs-meta .agente-nome';
      ag.closest = (sel) => (sel === '.cs-meta' ? meta : sel.includes('data-sessao') ? bt : null);
      meta.append(ag);
      bt.append(meta);
      document.body.append(bt);

      const sessoes = new Map([[
        'ses-meta-1',
        { sessao: 'ses-meta-1', agente: 'claude', modelo: 'opus', funcionario: { slug: 'dev-nota', nome: 'Dev Nota' } },
      ]]);
      M.decorarAlvo(ag, sessoes);

      const motor = meta.querySelector('.cs-motor');
      assert.ok(motor, 'esperava wrapper span.cs-motor em .cs-meta');
      assert.equal(ag.parentNode, motor);
      assert.ok(motor.querySelector('svg.sim-ag'), 'esperava svg.sim-ag dentro de span.cs-motor');
      const esp = meta.querySelector('.esp-id[data-sim-esp="1"]');
      assert.ok(esp, 'esperava .esp-id inserido em .cs-meta');
      assert.ok(meta.childNodes.indexOf(esp) >= 0);
      assert.ok(meta.childNodes.indexOf(esp) < meta.childNodes.indexOf(motor));
    } finally {
      for (const k of adicionados) delete proto[k];
      tirar();
    }
  });
});
