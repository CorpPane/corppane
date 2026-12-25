// #105534 · Paleta "@" do compositor (Caixa e Conversa): arquivos pelas rotas da árvore da área.
// A tela pedia GET /api/v1/arquivos/citaveis, que nunca existiu no servidor: o 404
// `recurso.nao_encontrado` ("Rota desconhecida.") virava auto-correção a cada "@" na Caixa. Aqui o
// fetch falso responde esse mesmo 404 a toda rota fora da lista, como o servidor no ar, e os pedidos
// passam pelo `chamar` real com o gancho do auto-erro (`aoErroApi`) ligado.
// Rodar pela fila: node scripts/suite-gate.mjs --nome <x> --prioridade rapido --prazo-min 15 --
//   node --test --test-reporter=tap portal-testes/paleta-arroba-arquivos.test.mjs

import test, { describe, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { instalarDomFalso } from './dom-falso.mjs';

const desfazerDom = instalarDomFalso();
const apiMod = await import(new URL('../crates/servico/web/ativos/js/api.js', import.meta.url));
const estadoMod = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
const comp = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-compositor.js', import.meta.url));
test.after(() => desfazerDom());

const { estado } = estadoMod;
const RAIZ = join(fileURLToPath(new URL('.', import.meta.url)), '..');
const fetchOrig = globalThis.fetch;
const json = (corpo, status = 200) => new Response(JSON.stringify(corpo), { status, headers: { 'content-type': 'application/json' } });
const ROTA_DESCONHECIDA = { ok: false, erro: { codigo: 'recurso.nao_encontrado', mensagem: 'Rota desconhecida.', pode_repetir: false } };

const ITENS_RAIZ = [
  { nome: 'docs', caminho: 'docs', tipo: 'pasta', trancado: false },
  { nome: 'README.md', caminho: 'README.md', tipo: 'arquivo', trancado: false },
  { nome: '.secrets', caminho: '.secrets', tipo: 'pasta', trancado: true },
  { nome: 'deploy.pem', caminho: 'deploy.pem', tipo: 'arquivo', trancado: true },
];
const ITENS_AREA = [
  ...ITENS_RAIZ,
  { nome: 'guia.md', caminho: 'docs/guia.md', tipo: 'arquivo', trancado: false },
  { nome: 'guia-rapido.md', caminho: 'docs/guia-rapido.md', tipo: 'arquivo', trancado: false },
  { nome: 'guia.js', caminho: 'src/app/guia.js', tipo: 'arquivo', trancado: false },
  { nome: 'minha-guia.txt', caminho: 'src/minha-guia.txt', tipo: 'arquivo', trancado: false },
  { nome: 'guia.pem', caminho: 'chaves/guia.pem', tipo: 'arquivo', trancado: true },
];

/** Servidor falso: só as rotas dadas existem; o resto é o 404 do servidor no ar. */
function servidorFalso(rotas) {
  const pedidos = [];
  const f = async (url, init = {}) => {
    const u = new URL(String(url), 'http://x');
    const metodo = (init.method || 'GET').toUpperCase();
    pedidos.push({ metodo, caminho: u.pathname, u });
    if (init.signal && init.signal.aborted) throw new DOMException('Aborted', 'AbortError');
    const fn = rotas[`${metodo} ${u.pathname}`];
    if (!fn) return json(ROTA_DESCONHECIDA, 404);
    const r = typeof fn === 'function' ? await fn(u) : fn;
    return r instanceof Response ? r : json(r);
  };
  f.pedidos = pedidos;
  f.de = (fim) => pedidos.filter((p) => p.caminho.endsWith(fim));
  return f;
}

/** Busca como a do servidor (arquivos/buscar): `q` de 1 a 120, `limite` de 1 a 200, sem trancar nada. */
function buscarComo(itens, { truncado = false } = {}) {
  return (u) => {
    const q = (u.searchParams.get('q') || '').trim();
    const limite = Number(u.searchParams.get('limite'));
    if (!q || q.length > 120 || !(limite >= 1 && limite <= 200)) {
      return json({ ok: false, erro: { codigo: 'pedido.invalido', mensagem: 'Parâmetro q deve ter de 1 a 120 caracteres.', pode_repetir: false } }, 400);
    }
    const t = q.toLowerCase();
    return { ok: true, itens: itens.filter((i) => i.caminho.toLowerCase().includes(t)).slice(0, limite), truncado };
  };
}

const rotasBase = (extra = {}) => ({
  'GET /api/v1/areas/trabalho/arquivos/arvore': { ok: true, area: 'trabalho', caminho: '', itens: ITENS_RAIZ, total: 4, truncado: false, proximo_cursor: null },
  'GET /api/v1/areas/trabalho/arquivos/buscar': buscarComo(ITENS_AREA),
  'GET /api/v1/equipe/agentes': { ok: true, agentes: [{ id: 'revisor', nome: 'Revisor de código' }] },
  'GET /api/v1/publicados': { ok: true, publicados: [] },
  ...extra,
});

function novaPaleta(valor) {
  const ta = document.createElement('textarea');
  ta.dispatchEvent = () => true; // o DOM falso não tem eventos de verdade (inserirNoCursor avisa 'input')
  const menu = document.createElement('ul');
  menu.hidden = true;
  const pal = new comp.Paleta(ta, menu, { comandos: () => [], prefixoId: 't-arroba' });
  const digitar = (v) => {
    ta.value = v;
    ta.selectionStart = v.length;
    ta.selectionEnd = v.length;
  };
  digitar(valor);
  return { pal, ta, menu, digitar };
}

const opcoes = (menu, grupo) => [...menu.querySelectorAll('[role="option"]')]
  .filter((li) => !grupo || li.getAttribute('data-grupo') === grupo)
  .map((li) => li._item.rotulo);

let errosApi = [];
beforeEach(() => {
  estadoMod.limparEstado();
  estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa', papel: 'administrador', escopo_acesso: 'completo', capacidades: { arquivos_vps: true } };
  estado.areaAtiva = 'trabalho';
  estado.areas = [
    { id: 'trabalho', nome: 'Trabalho', arquivada: false },
    { id: 'pessoal2', nome: 'Pessoal', arquivada: false },
  ];
  errosApi = [];
  apiMod.aoErroApi((info) => errosApi.push(`${info.metodo} ${info.caminho} → ${info.status}`));
});
afterEach(() => {
  apiMod.aoErroApi(null);
  globalThis.fetch = fetchOrig;
  estadoMod.limparEstado();
});

describe('Paleta "@" · arquivos da área pelas rotas que existem (#105534)', () => {
  test('contrato: o compositor só chama /api/v1 declarado em crates/servico/src e nenhum ativo web pede /api/v1/arquivos/citaveis', () => {
    const rotas = new Set();
    const andar = (dir, cada) => {
      for (const ent of readdirSync(dir, { withFileTypes: true })) {
        const p = join(dir, ent.name);
        if (ent.isDirectory()) andar(p, cada);
        else cada(p, ent.name);
      }
    };
    andar(join(RAIZ, 'crates/servico/src'), (p, nome) => {
      if (!nome.endsWith('.rs')) return;
      for (const m of readFileSync(p, 'utf8').matchAll(/"(\/api\/v1\/[^"]+)"/g)) rotas.add(m[1].replace(/\{[^}]+\}/g, '{}'));
    });
    assert.ok(rotas.size > 300, `poucas rotas lidas das tabelas ROTAS (${rotas.size})`);

    const src = readFileSync(join(RAIZ, 'crates/servico/web/ativos/js/lazy/n3a-compositor.js'), 'utf8');
    const chamadas = [...src.matchAll(/[`'"](\/api\/v1\/[^`'"?\s]+)[`'"?]/g)].map((m) => m[1]);
    assert.ok(chamadas.length >= 8, 'esperava as rotas /api/v1/* do compositor');
    for (const rota of chamadas) {
      const norm = rota.replace(/\$\{[^}]+\}/g, '{}');
      assert.ok(rotas.has(norm), `rota ${rota} (normalizada ${norm}) não existe nas tabelas de rotas de crates/servico/src`);
    }
    // as duas rotas da árvore que o "@" usa pelo api.js (api.arquivosArvore / api.arquivosBuscar)
    for (const r of ['/api/v1/areas/{}/arquivos/arvore', '/api/v1/areas/{}/arquivos/buscar']) assert.ok(rotas.has(r), r);

    const achados = [];
    andar(join(RAIZ, 'crates/servico/web'), (p, nome) => {
      if (/\.(js|mjs|html)$/.test(nome) && readFileSync(p, 'utf8').includes('/api/v1/arquivos/citaveis')) achados.push(p);
    });
    assert.deepEqual(achados, [], 'nenhum ativo web deve pedir /api/v1/arquivos/citaveis (rota que o servidor não tem)');
  });

  test('"@" sozinho lista a raiz por arquivos/arvore (pasta com "/", sem trancados), uma vez por área, sem erro de API', async () => {
    const f = servidorFalso(rotasBase());
    globalThis.fetch = f;
    const { pal, menu, digitar } = novaPaleta('olha @');
    await pal.atualizar();
    assert.equal(menu.hidden, false);
    assert.deepEqual(opcoes(menu, 'arquivos'), ['@README.md', '@docs/']);
    assert.deepEqual(opcoes(menu, 'colegas'), ['@revisor']);
    const arv = f.de('/arquivos/arvore');
    assert.equal(arv.length, 1);
    assert.equal(arv[0].u.searchParams.get('profundidade'), '1');
    assert.equal(arv[0].u.searchParams.get('limite'), '200');
    assert.equal(arv[0].u.searchParams.has('caminho'), false, 'raiz da área');

    // 1 letra filtra a raiz já carregada (trecho do caminho, como a busca do servidor), nome que começa
    // pela letra primeiro, sem busca nem árvore de novo
    digitar('olha @d');
    await pal.atualizar();
    assert.deepEqual(opcoes(menu, 'arquivos'), ['@docs/', '@README.md']);
    assert.equal(f.de('/arquivos/arvore').length, 1);
    assert.equal(f.de('/arquivos/buscar').length, 0);

    assert.equal(f.pedidos.filter((p) => p.caminho.includes('citaveis')).length, 0);
    assert.deepEqual(errosApi, [], 'nenhum pedido da paleta "@" pode dar erro (o 404 virava auto-correção)');
  });

  test('2+ letras buscam na área inteira por arquivos/buscar (q, limite 200), ordenam e reaproveitam resultado completo', async () => {
    const f = servidorFalso(rotasBase());
    globalThis.fetch = f;
    const { pal, ta, menu, digitar } = novaPaleta('@gu');
    await pal.atualizar();
    const busca = f.de('/arquivos/buscar');
    assert.equal(busca.length, 1);
    assert.equal(busca[0].u.searchParams.get('q'), 'gu');
    assert.equal(busca[0].u.searchParams.get('limite'), '200');
    // nome começando pelo termo primeiro, depois os mais rasos; trancado (chaves/guia.pem) fora
    assert.deepEqual(opcoes(menu, 'arquivos'), ['@docs/guia-rapido.md', '@docs/guia.md', '@src/app/guia.js', '@src/minha-guia.txt']);

    // resultado completo (truncado: false) de "gu" responde por "gui" e "guia-r" sem pedido novo
    digitar('@gui');
    await pal.atualizar();
    digitar('@guia-r');
    await pal.atualizar();
    assert.deepEqual(opcoes(menu, 'arquivos'), ['@docs/guia-rapido.md']);
    assert.equal(f.de('/arquivos/buscar').length, 1);
    assert.equal(f.de('/arquivos/arvore').length, 0, 'com 2+ letras a raiz não é pedida');

    // escolher insere a citação no rascunho
    const li = [...menu.querySelectorAll('[role="option"]')].find((x) => x._item.rotulo === '@docs/guia-rapido.md');
    pal.escolher(li);
    assert.equal(menu.hidden, true);
    assert.equal(ta.value, '@docs/guia-rapido.md ');
    assert.deepEqual(errosApi, []);
  });

  test('colegas aparecem na hora; os arquivos da busca entram quando ela chega', async () => {
    let soltar = null;
    const f = servidorFalso(rotasBase({
      'GET /api/v1/areas/trabalho/arquivos/buscar': (u) => new Promise((ok) => { soltar = () => ok(buscarComo(ITENS_AREA)(u)); }),
    }));
    globalThis.fetch = f;
    const { pal, menu } = novaPaleta('@re');
    const pend = pal.atualizar();
    await new Promise((ok) => setTimeout(ok, 30)); // antes da espera entre teclas acabar
    assert.equal(menu.hidden, false, 'a paleta abre com os colegas sem esperar a busca de arquivos');
    assert.deepEqual(opcoes(menu, 'colegas'), ['@revisor']);
    assert.deepEqual(opcoes(menu, 'arquivos'), []);
    while (!soltar) await new Promise((ok) => setTimeout(ok, 20));
    soltar();
    await pend;
    assert.deepEqual(opcoes(menu, 'arquivos'), ['@README.md']);
    assert.deepEqual(opcoes(menu, 'colegas'), ['@revisor']);
    assert.deepEqual(errosApi, []);
  });

  test('resultado truncado não responde por termo maior: pede de novo', async () => {
    const f = servidorFalso(rotasBase({ 'GET /api/v1/areas/trabalho/arquivos/buscar': buscarComo(ITENS_AREA, { truncado: true }) }));
    globalThis.fetch = f;
    const { pal, digitar } = novaPaleta('@gu');
    await pal.atualizar();
    digitar('@gui');
    await pal.atualizar();
    assert.deepEqual(f.de('/arquivos/buscar').map((p) => p.u.searchParams.get('q')), ['gu', 'gui']);
    assert.deepEqual(errosApi, []);
  });

  test('digitação rápida: só a última tecla busca (espera entre teclas) e fechar a paleta na espera não reabre nem busca', async () => {
    const f = servidorFalso(rotasBase());
    globalThis.fetch = f;
    const { pal, menu, digitar } = novaPaleta('@gu');
    const p1 = pal.atualizar();
    digitar('@gui');
    const p2 = pal.atualizar();
    digitar('@guia');
    const p3 = pal.atualizar();
    await Promise.all([p1, p2, p3]);
    assert.deepEqual(f.de('/arquivos/buscar').map((p) => p.u.searchParams.get('q')), ['guia']);
    assert.equal(menu.hidden, false);

    const b = novaPaleta('@do');
    const pend = b.pal.atualizar();
    b.pal.fechar(); // Esc ou mensagem enviada durante a espera
    await pend;
    assert.equal(b.menu.hidden, true, 'resposta atrasada não reabre a paleta fechada');
    assert.deepEqual(f.de('/arquivos/buscar').map((p) => p.u.searchParams.get('q')), ['guia'], 'nem chega a buscar');
    assert.deepEqual(errosApi, []);
  });

  test('sem acesso a arquivos (capacidade desligada, so_apps, área arquivada ou desconhecida, sem login): nenhum pedido de arquivos, colegas seguem', async () => {
    const casos = [
      ['arquivos_vps desligado', () => { estado.eu.capacidades = { arquivos_vps: false }; }],
      ['escopo so_apps', () => { estado.eu.escopo_acesso = 'so_apps'; }],
      ['área arquivada', () => { estado.areas = [{ id: 'trabalho', nome: 'Trabalho', arquivada: true }]; }],
      ['área ativa fora da lista', () => { estado.areaAtiva = 'sumida'; }],
    ];
    for (const [nome, preparar] of casos) {
      const f = servidorFalso(rotasBase());
      globalThis.fetch = f;
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa', papel: 'administrador', escopo_acesso: 'completo', capacidades: { arquivos_vps: true } };
      estado.areaAtiva = 'trabalho';
      estado.areas = [{ id: 'trabalho', nome: 'Trabalho', arquivada: false }];
      preparar();
      const { pal, menu } = novaPaleta('@re');
      await pal.atualizar();
      assert.equal(f.pedidos.filter((p) => p.caminho.includes('/arquivos/')).length, 0, `${nome}: não pede arquivos`);
      assert.deepEqual(opcoes(menu, 'colegas'), ['@revisor'], `${nome}: colegas seguem`);
    }
    // sem pessoa (W-95): a paleta não pede arquivos
    const f = servidorFalso(rotasBase());
    globalThis.fetch = f;
    estado.eu = null;
    const { pal } = novaPaleta('@');
    await pal.gruposArroba('');
    assert.equal(f.pedidos.filter((p) => p.caminho.includes('/arquivos/')).length, 0);
    assert.deepEqual(errosApi, []);
  });

  test('troca de área consulta a raiz da nova área; zerar() limpa o cache e fecha a paleta', async () => {
    const f = servidorFalso(rotasBase({
      'GET /api/v1/areas/pessoal2/arquivos/arvore': { ok: true, area: 'pessoal2', caminho: '', itens: [{ nome: 'notas.md', caminho: 'notas.md', tipo: 'arquivo', trancado: false }], total: 1, truncado: false, proximo_cursor: null },
    }));
    globalThis.fetch = f;
    const { pal, menu } = novaPaleta('@');
    await pal.atualizar();
    assert.deepEqual(opcoes(menu, 'arquivos'), ['@README.md', '@docs/']);
    estado.areaAtiva = 'pessoal2';
    estadoMod.emitir('area-trocada', { area: 'pessoal2' });
    await pal.atualizar();
    assert.deepEqual(opcoes(menu, 'arquivos'), ['@notas.md']);
    assert.deepEqual(f.de('/arquivos/arvore').map((p) => p.caminho), [
      '/api/v1/areas/trabalho/arquivos/arvore',
      '/api/v1/areas/pessoal2/arquivos/arvore',
    ]);
    pal.zerar();
    assert.equal(pal.citaveis, null);
    assert.equal(menu.hidden, true);
    assert.deepEqual(errosApi, []);
  });
});
