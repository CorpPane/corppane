// Testes unitários: itens de menu e sub-abas como links <a href="/..."> para abrir em nova guia.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { instalarDomFalso } from './dom-falso.mjs';
import { WEB } from './medir.mjs';
import { estado, chaveAbasArea, salvarPref } from '../crates/servico/web/ativos/js/estado.js';
import { GerenciadorAbas } from '../crates/servico/web/ativos/js/abas.js';
import { VistaPorTi } from '../crates/servico/web/ativos/js/lazy/vista-porti.js';
import { VistaConexoes } from '../crates/servico/web/ativos/js/lazy/conexoes.js';
import { VistaConfig } from '../crates/servico/web/ativos/js/lazy/config.js';
import { VistaApps } from '../crates/servico/web/ativos/js/lazy/apps-ext.js';
import { construirMenuBotaoRail } from '../crates/servico/web/ativos/js/lazy/menuContexto.js';

const INDEX_HTML = readFileSync(join(WEB, 'index.html'), 'utf8');

describe('Menu lateral e mobile: links <a href> reais para abrir em nova guia', () => {
  test('index.html usa <a href="/..."> nos itens de navegação do rail, rodapé e mobile', () => {
    const esperados = [
      ['aba-caixa', '/caixa'],
      ['aba-ideias', '/ideias'],
      ['aba-porti', '/por-ti'],
      ['aba-subir', '/subir'],
      ['aba-equipe', '/equipe'],
      ['aba-agenda', '/agenda'],
      ['aba-conversas', '/conversas'],
      ['aba-conhecimento', '/conhecimento'],
      ['aba-arquivos', '/arquivos'],
      ['aba-navegador', '/navegador'],
      ['aba-terminal', '/terminal'],
      ['aba-apps', '/apps'],
      ['aba-publicados', '/apps/publicados'],
      ['aba-conexoes', '/conexoes/servidores'],
      ['aba-config', '/config/conta'],
      ['bt-rail-mais-apps', '/apps'],
      ['bt-conta-menu', '/config/conta'],
      ['bt-sino', '/por-ti/avisos'],
      ['mob-nav-caixa', '/caixa'],
      ['mob-nav-porti', '/por-ti'],
      ['mob-nav-conversas', '/conversas'],
    ];
    for (const [id, href] of esperados) {
      const re = new RegExp(`<a\\b[^>]*id="${id}"[^>]*href="${href.replace('/', '\\/')}"`, 'i');
      assert.match(INDEX_HTML, re, `${id} deve ser <a href="${href}">`);
    }
  });

  test('sub-abas de Conexões, Configurações, Apps e Por ti são <a href> e respeitam Ctrl/Cmd/Shift/botão do meio', () => {
    const des = instalarDomFalso();
    try {
      const rCx = document.createElement('div');
      const vCx = new VistaConexoes(rCx);
      const abaChaves = rCx.querySelector('a.sub-aba[data-subvista="chaves"]');
      assert.ok(abaChaves, 'Conexões › Chaves deve ser <a.sub-aba>');
      assert.equal(abaChaves.getAttribute('href'), '/conexoes/chaves');

      let prevenidoMod = false;
      abaChaves.dispatch('click', { button: 0, ctrlKey: true, preventDefault() { prevenidoMod = true; } });
      assert.equal(prevenidoMod, false, 'Ctrl+Clique deve deixar o navegador abrir nova guia');
      assert.equal(vCx.subvista, 'servidores', 'Ctrl+Clique não deve trocar a sub-aba na guia atual');

      let prevenidoNormal = false;
      abaChaves.dispatch('click', { button: 0, preventDefault() { prevenidoNormal = true; } });
      assert.equal(prevenidoNormal, true, 'Clique simples deve navegar via SPA');
      assert.equal(vCx.subvista, 'chaves');

      const rCfg = document.createElement('div');
      const vCfg = new VistaConfig(rCfg);
      const abaAtu = rCfg.querySelector('a.cfg-aba[data-config="atualizacoes"]');
      assert.ok(abaAtu, 'Configurações › Atualizações deve ser <a.cfg-aba>');
      assert.equal(abaAtu.getAttribute('href'), '/config/atualizacoes');
      let cfgMod = false;
      abaAtu.dispatch('click', { button: 1, preventDefault() { cfgMod = true; } });
      assert.equal(cfgMod, false, 'Botão do meio em Configurações deve abrir nova guia');

      const rApps = document.createElement('div');
      const vApps = new VistaApps(rApps);
      const abaBib = rApps.querySelector('a.sub-aba[data-subvista="biblioteca"]');
      assert.ok(abaBib, 'Apps › Biblioteca deve ser <a.sub-aba>');
      assert.equal(abaBib.getAttribute('href'), '/apps/biblioteca');
      assert.equal(vApps.subvista, 'apps');

      const rPt = document.createElement('div');
      const vPt = new VistaPorTi(rPt, { aoRecarregar: () => {} });
      const abaAv = rPt.querySelector('a.sub-aba[data-subvista="avisos"]');
      assert.ok(abaAv, 'Por ti › Avisos deve ser <a.sub-aba>');
      assert.equal(abaAv.getAttribute('href'), '/por-ti/avisos');
      assert.equal(vPt.subvista, 'tudo');
    } finally {
      des();
    }
  });

  test('restaurarParaArea foca /caixa (explicita) e sub-rotas ao abrir em nova guia mesmo com outra aba salva', () => {
    const des = instalarDomFalso();
    const store = new Map();
    const lsDesc = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
    Object.defineProperty(globalThis, 'localStorage', {
      configurable: true,
      value: {
        getItem: (k) => (store.has(k) ? store.get(k) : null),
        setItem: (k, v) => store.set(k, String(v)),
        removeItem: (k) => store.delete(k),
      },
    });
    try {
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      estado.areaAtiva = 'trabalho';
      salvarPref(chaveAbasArea('leo', 'trabalho'), JSON.stringify({
        v: 1,
        splitDir: null,
        splitPct: '50',
        paineis: [{
          id: 'p1',
          recolhido: false,
          ativaChave: 'app:config',
          abas: [
            { tipo: 'orq', vista: 'caixa', chave: 'orq:caixa', titulo: 'Caixa' },
            { tipo: 'app', vista: 'config', subvista: 'conta', chave: 'app:config', titulo: 'Configurações' },
          ],
        }],
      }));

      const palco = document.createElement('div');
      const ativadas = [];
      const abas = new GerenciadorAbas({
        raiz: palco,
        aoAtivar: (aba) => ativadas.push({ vista: aba.vista, subvista: aba.subvista || null }),
        obterElementoVista: () => document.createElement('div'),
        ehDesktopLargo: () => true,
      });

      // 1) Abrir "/" (sem explicita) preserva a última aba salva (config)
      abas.restaurarParaArea('trabalho', { vista: 'caixa' });
      assert.equal(abas.abaAtiva().vista, 'config');

      // 2) Abrir "/caixa" em nova guia (explicita: true) foca Caixa
      abas.restaurarParaArea('trabalho', { vista: 'caixa', explicita: true });
      assert.equal(abas.abaAtiva().vista, 'caixa');

      // 3) Abrir "/conexoes/chaves" em nova guia foca Conexões na sub-aba chaves
      abas.restaurarParaArea('trabalho', { vista: 'conexoes', subvista: 'chaves' });
      assert.equal(abas.abaAtiva().vista, 'conexoes');
      assert.equal(abas.abaAtiva().subvista, 'chaves');
      assert.deepEqual(ativadas[ativadas.length - 1], { vista: 'conexoes', subvista: 'chaves' });
    } finally {
      if (lsDesc) Object.defineProperty(globalThis, 'localStorage', lsDesc);
      else delete globalThis.localStorage;
      des();
    }
  });

  test('menuContexto usa rota explícita do sino (/por-ti/avisos) para abrir em nova aba', () => {
    const spec = construirMenuBotaoRail(
      { tipo: 'vista', vista: 'porti', rotulo: 'Avisos', rota: '/por-ti/avisos' },
      { ehDesktopLargo: () => true, rotaDaVista: () => '/por-ti' },
    );
    assert.equal(spec.subtitulo, '/por-ti/avisos');
    assert.ok(spec.itens.some((i) => i.id === 'abrir-vista-janela'));
  });
});
