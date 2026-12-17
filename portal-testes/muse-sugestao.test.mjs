// Testes unitários da detecção automática de Meta Muse AI e sugestão 1-clique do agente @muse:
// - 0 bytes na Faixa 1, módulo lazy/muse-sugestao.js <= 60 KiB, 0 violações TW-16/PS-C4;
// - detecção de URL muse.ai, menções no chat (@muse / muse / muse.ai), agente já existente;
// - regras de exibição (deveSugerirAgenteMuse), persistência de dispensa e consulta silenciosa;
// - criação 1-clique enviando POST /api/v1/equipe/funcionarios { modelo_agente: 'muse' } + Idempotency-Key;
// - renderização segura do banner sem .style ou innerHTML e clique nos botões.
// Execução: node --test portal-testes/muse-sugestao.test.mjs

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, relative } from 'node:path';

import { medirPacote, medirModulosLazy, auditar, arquivosIniciais, semComentariosJs, WEB } from './medir.mjs';
import { instalarDomFalso } from './dom-falso.mjs';
import {
  CHAVE_DISPENSAR_MUSE,
  ehUrlMuse,
  textoMencionaMuse,
  temAgenteMuse,
  sessaoDetectaMuse,
  deveSugerirAgenteMuse,
  sugestaoMuseDispensada,
  dispensarSugestaoMuse,
  consultarDisponibilidadeMuse,
  criarAgenteMuse,
  renderBannerSugestaoMuse,
} from '../crates/servico/web/ativos/js/lazy/muse-sugestao.js';
import { estado, emitir } from '../crates/servico/web/ativos/js/estado.js';
import { PainelNavegadores } from '../crates/servico/web/ativos/js/lazy/n4t-conexoes.js';

const { equal: eq, deepEqual: deq, ok } = assert;

test('Orçamento C-33: Faixa 1 <= 150 KiB sem import de muse-sugestao, lazy <= 60 KiB e 0 violações CSP/TW-16', () => {
  const p = medirPacote(WEB);
  ok(p.dentro, `Faixa 1 estourou 150 KiB: ${p.gzipKiB.toFixed(2)} KiB`);
  for (const f of arquivosIniciais(WEB).filter((x) => /\.m?js$/.test(x))) {
    ok(!/muse-sugestao/.test(semComentariosJs(readFileSync(f, 'utf8'))), `${relative(WEB, f)} não pode importar lazy/muse-sugestao`);
  }
  const lazy = medirModulosLazy(WEB);
  ok(lazy.dentro, 'algum módulo lazy estourou 60 KiB');
  const modMuse = lazy.arquivos.find((a) => a.arquivo === 'ativos/js/lazy/muse-sugestao.js');
  ok(modMuse && modMuse.dentro, 'muse-sugestao.js existe e cabe no teto');
  const aud = auditar(WEB);
  eq(aud.violacoes.length, 0, `violações TW-16/PS-C4: ${JSON.stringify(aud.violacoes)}`);
});

test('Helpers puros: ehUrlMuse, textoMencionaMuse, temAgenteMuse, sessaoDetectaMuse e deveSugerirAgenteMuse', () => {
  eq(ehUrlMuse('https://muse.ai/'), true);
  eq(ehUrlMuse('https://app.muse.ai/c/thread-1'), true);
  eq(ehUrlMuse('http://muse.ai/'), false);
  eq(ehUrlMuse('https://notmuse.ai/'), false);

  eq(textoMencionaMuse('Pede para a Muse pesquisar isso'), true);
  eq(textoMencionaMuse('@muse envia esse prompt'), true);
  eq(textoMencionaMuse('abre muse.ai agora'), true);
  eq(textoMencionaMuse('Fui ao museum ontem'), false);

  eq(temAgenteMuse([{ slug: 'dev' }, { slug: 'muse', ativo: true }]), true);
  eq(temAgenteMuse([{ slug: 'muse', ativo: false }]), false);
  eq(temAgenteMuse([{ id: 'muse' }]), true);
  eq(temAgenteMuse([]), false);

  eq(sessaoDetectaMuse({ muse_detectado: true }), true);
  eq(sessaoDetectaMuse({ muse_detectado: false, aba_ativa_url: 'https://muse.ai/c/abc' }), true);
  eq(sessaoDetectaMuse({ muse_detectado: false, aba_ativa_url: 'https://exemplo.com' }), false);

  // Regra deveSugerirAgenteMuse
  eq(deveSugerirAgenteMuse({ museDetectado: true, temMuse: false, dispensado: false, podeCriar: true }), true);
  eq(deveSugerirAgenteMuse({ mencaoNoTexto: true, chromeConectado: true, temMuse: false, dispensado: false, podeCriar: true }), true);
  eq(deveSugerirAgenteMuse({ mencaoNoTexto: true, chromeConectado: false, temMuse: false, dispensado: false, podeCriar: true }), false);
  eq(deveSugerirAgenteMuse({ museDetectado: true, temMuse: true, dispensado: false, podeCriar: true }), false);
  eq(deveSugerirAgenteMuse({ museDetectado: true, temMuse: false, dispensado: true, podeCriar: true }), false);
  eq(deveSugerirAgenteMuse({ museDetectado: true, temMuse: false, dispensado: false, podeCriar: false }), false);
});

test('Persistência de dispensa, consultarDisponibilidadeMuse silencioso e criarAgenteMuse com modelo_agente', async () => {
  const mem = new Map();
  const storage = {
    getItem: (k) => (mem.has(k) ? mem.get(k) : null),
    setItem: (k, v) => { mem.set(k, String(v)); },
  };
  eq(sugestaoMuseDispensada(storage), false);
  eq(dispensarSugestaoMuse(storage), true);
  eq(mem.get(CHAVE_DISPENSAR_MUSE), '1');
  eq(sugestaoMuseDispensada(storage), true);

  const okDisp = await consultarDisponibilidadeMuse({
    chamarFn: async (url) => {
      eq(url, '/api/v1/conexoes/navegadores/extensao/disponibilidade');
      return { status: 200, dados: { ok: true, disponivel: true, sessao: { id: 1, muse_detectado: true } } };
    },
  });
  eq(okDisp.disponivel, true);
  eq(okDisp.museDetectado, true);

  const errDisp = await consultarDisponibilidadeMuse({
    chamarFn: async () => { throw new Error('503'); },
  });
  deq(errDisp, { ok: false, disponivel: false, museDetectado: false, sessao: null, erro: true });

  const envios = [];
  const resCriar = await criarAgenteMuse({
    chamarFn: async (url, opcoes) => {
      envios.push({ url, opcoes });
      return { status: 201, dados: { ok: true, criado: true, funcionario: { id: 9, slug: 'muse', nome: 'Operador Meta Muse AI' } } };
    },
    novaChaveFn: () => 'w-muse-chave-teste-1234',
  });
  eq(resCriar.ok, true);
  eq(resCriar.criado, true);
  eq(resCriar.funcionario.slug, 'muse');
  deq(envios, [{
    url: '/api/v1/equipe/funcionarios',
    opcoes: { metodo: 'POST', corpo: { modelo_agente: 'muse' }, chave: 'w-muse-chave-teste-1234' },
  }]);
});

test('renderBannerSugestaoMuse monta banner acessível sem .style/innerHTML e dispara ações de criar/dispensar', async () => {
  const soltar = instalarDomFalso();
  try {
    emitir('estado-limpo');
    document.head = document.createElement('head');
    document.documentElement.append(document.head);
    let criouCom = null;
    let dispensou = false;
    const banner = renderBannerSugestaoMuse({
      contexto: 'caixa',
      porMencao: false,
      aoCriar: async ({ chave }) => { criouCom = chave; },
      aoDispensar: () => { dispensou = true; },
    });
    document.body.append(banner);
    eq(banner.getAttribute('data-sugestao-muse'), '1');
    eq(banner.getAttribute('data-contexto'), 'caixa');
    ok(banner.textContent.includes('Meta Muse AI detectada no Chrome'));
    ok(document.getElementById('css-n3b-base'), 'garante link CSS base N3-B');

    const btCriar = banner.querySelector('button[data-acao="criar-agente-muse"]');
    const btDisp = banner.querySelector('button[data-acao="dispensar-sugestao-muse"]');
    ok(btCriar && btDisp);
    btCriar.dispatch('click');
    await new Promise((r) => setTimeout(r, 15));
    ok(typeof criouCom === 'string' && criouCom.length >= 16);

    btDisp.dispatch('click');
    eq(dispensou, true);
    eq(sugestaoMuseDispensada(), true);
    emitir('estado-limpo');
    eq(sugestaoMuseDispensada(), false);
  } finally {
    emitir('estado-limpo');
    soltar();
  }
});

test('PainelNavegadores: selo Muse AI e banner aparecem somente quando muse_detectado=true', () => {
  const soltar = instalarDomFalso();
  const euAntes = estado.eu;
  try {
    emitir('estado-limpo');
    estado.eu = { tipo_ator: 'pessoa', perfil: 'admin' };
    document.head = document.createElement('head');
    document.documentElement.append(document.head);
    const p = new PainelNavegadores({ aoMudar: () => {} });

    const semMuse = p.blocoExtensao({
      sessoes: [{ id: 1, nome: 'Chrome A', navegador: 'Chrome', estado: 'ativo', modo: 'todas', abas_total: 2, muse_detectado: false }],
    }, false);
    const wrapSem = document.createElement('div');
    wrapSem.append(...semMuse.flat().filter(Boolean));
    eq(wrapSem.querySelector('[data-sugestao-muse="1"]'), null);
    eq(wrapSem.textContent.includes('Muse AI'), false);

    const comMuse = p.blocoExtensao({
      sessoes: [{ id: 2, nome: 'Chrome B', navegador: 'Chrome', estado: 'ativo', modo: 'todas', abas_total: 5, muse_detectado: true }],
    }, true);
    const wrapCom = document.createElement('div');
    wrapCom.append(...comMuse.flat().filter(Boolean));
    ok(wrapCom.querySelector('[data-sugestao-muse="1"]'), 'exibe banner de criação @muse quando muse_detectado=true');
    ok(wrapCom.textContent.includes('Muse AI'), 'exibe selo Muse AI no cartão da extensão');
  } finally {
    estado.eu = euAntes;
    soltar();
  }
});
