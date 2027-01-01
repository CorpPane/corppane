// Testes unitários Onda 3 — Conversa, Áudio unificado, Dúvidas 409, Sub-abas reais e Browser ao vivo.
// Rodar: node --test portal-testes/onda3-conversa-audio.test.mjs

import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { instalarDomFalso } from './dom-falso.mjs';
import { medirPacote, medirModulosLazy } from './medir.mjs';

const WEB = fileURLToPath(new URL('../crates/servico/web/', import.meta.url));
const ATIVOS = join(WEB, 'ativos');

const desfazerDom = instalarDomFalso();
const domMod = await import(new URL('../crates/servico/web/ativos/js/dom.js', import.meta.url));
const estadoMod = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
const apiMod = await import(new URL('../crates/servico/web/ativos/js/api.js', import.meta.url));
const duvConvMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-duvida-conversa.js', import.meta.url));
const ditadoMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-ditado.js', import.meta.url));
const browserMod = await import(new URL('../crates/servico/web/ativos/js/lazy/browser-cartao.js', import.meta.url));
const simplesMod = await import(new URL('../crates/servico/web/ativos/js/lazy/conversa-simples.js', import.meta.url));
const subabasMod = await import(new URL('../crates/servico/web/ativos/js/lazy/conversa-subabas.js', import.meta.url));
const vistasMod = {
  ...(await import(new URL('../crates/servico/web/ativos/js/vistas.js', import.meta.url))),
  ...(await import(new URL('../crates/servico/web/ativos/js/lazy/vista-porti.js', import.meta.url))),
};
const portiMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-porti.js', import.meta.url));
test.after(() => desfazerDom());

const lerAtivo = (rel) => readFileSync(join(ATIVOS, rel), 'utf8');

describe('1. Ícones SVG e unificação de áudio', () => {
  test('dom.js expõe ícones microfone e altoFalante com paths SVG válidos', () => {
    for (const nome of ['microfone', 'altoFalante']) {
      const svg = domMod.icone(nome, nome);
      assert.equal(svg.tagName, 'SVG');
      assert.equal(svg.getAttribute('class'), 'icone-svg');
      assert.ok(svg.children.length >= 2, `${nome} precisa de múltiplos paths`);
      for (const p of svg.children) {
        assert.equal(p.tagName, 'PATH');
        assert.ok(p.getAttribute('d').startsWith('M'), `${nome} tem path válido`);
      }
    }
  });

  test('ligarAudioNoCampo usa microfone e oculta botão secundário concorrente', () => {
    const campo = domMod.h('textarea');
    const painel = domMod.h('div', { hidden: true });
    const { btMic, btArquivo, inputArquivo, ctl } = ditadoMod.ligarAudioNoCampo({ campo, painel, recuperar: false });
    assert.ok(btMic.querySelector('svg'), 'btMic tem SVG');
    assert.equal(btMic.getAttribute('data-acao'), 'ditar');
    assert.equal(btArquivo.hidden, true, 'btArquivo não concorre visualmente ao lado do microfone');
    assert.equal(inputArquivo.getAttribute('type'), 'file');
    assert.equal(typeof ctl.alternar, 'function');
  });

  test('módulos de conversa e dúvidas usam microfone/altoFalante sem duplicar botões', () => {
    const n3aConv = lerAtivo('js/lazy/n3a-conversa.js');
    assert.match(n3aConv, /btDitar\s*=\s*botao\([^)]*icone:\s*'microfone'/);
    assert.doesNotMatch(n3aConv, /n3aFerr\s*=\s*h\([^)]*btEnviarAudio/, 'btEnviarAudio removido da barra');

    const duvConv = lerAtivo('js/lazy/n3a-duvida-conversa.js');
    assert.match(duvConv, /botao\('Ouvir'[^)]*icone:\s*'altoFalante'/);
    assert.doesNotMatch(duvConv, /duv-acoes[^)]*btArquivo/, 'sem btArquivo ao lado do microfone');

    const vistas = lerAtivo('js/lazy/vista-porti.js');
    assert.match(vistas, /btAudio\s*=\s*botao\([^)]*icone:\s*'microfone'/);
    assert.match(vistas, /botao\('Ouvir'[^)]*icone:\s*'altoFalante'/);
    assert.match(vistas, /duvida-audio-arquivo[^)]*hidden:\s*true|hidden:\s*true[^)]*duvida-audio-arquivo/);

    const porti = lerAtivo('js/lazy/n3a-porti.js');
    assert.match(porti, /botao\('Ouvir'[^)]*icone:\s*'altoFalante'/);
    assert.doesNotMatch(porti, /duv-acoes[^)]*btArquivo/, 'Por ti sem btArquivo concorrente');
  });
});

describe('2. CSS: gasto-chip e sino sem sobreposição', () => {
  test('app.css protege .gasto-chip, .agora-meta, .pedido-meta, #bt-sino e .sino-cont', () => {
    const css = lerAtivo('app.css');
    assert.match(css, /\.gasto-chip\s*\{[^}]*max-width:\s*100%[^}]*overflow:\s*hidden/s);
    assert.match(css, /\.agora-meta\s*\{[^}]*min-width:\s*0[^}]*overflow:\s*hidden/s);
    assert.match(css, /\.pedido-meta\s*\{[^}]*min-width:\s*0[^}]*overflow:\s*hidden/s);
    assert.match(css, /#bt-sino\s*\{[^}]*margin-right:\s*4px/s);
    assert.match(css, /\.sino-cont\s*\{[^}]*top:\s*-2px;\s*right:\s*-2px[^}]*background:\s*var\(--campo\);\s*color:\s*var\(--texto-2\);[^}]*font-weight:\s*700/s);
  });
});

describe('3. Tratamento de HTTP 409 em dúvidas', () => {
  test('responderDuvidaNaTela trata 409 como dúvida já respondida, emite eventos e limpa pendência', async () => {
    const d = { id: 77, conversa_id: 's1', pergunta: 'Continuar?', estado: 'aberta', respondida: false };
    estadoMod.estado.orqDuvidas = [d];
    estadoMod.respostaDuvida.clear();

    let orqEmitido = 0;
    let contEmitido = 0;
    let refez = 0;
    const off1 = estadoMod.ouvir('orq-estado', () => { orqEmitido++; });
    const off2 = estadoMod.ouvir('contador', () => { contEmitido++; });

    const orig = apiMod.api.orqResponderDuvida;
    apiMod.api.orqResponderDuvida = async () => {
      throw new apiMod.ErroApi(409, { codigo: 'duvida.ja_resolvida', mensagem: 'Essa dúvida já foi resolvida.' });
    };
    try {
      await duvConvMod.responderDuvidaNaTela(d, 'Sim', () => { refez++; });
      assert.equal(d.respondida, true);
      assert.equal(d.estado, 'respondida');
      assert.equal(estadoMod.duvidaAberta(d), false);
      assert.equal(orqEmitido, 1);
      assert.equal(contEmitido, 1);
      assert.equal(refez, 2, 'refaz antes (eco) e depois do 409');
    } finally {
      apiMod.api.orqResponderDuvida = orig;
      off1();
      off2();
      estadoMod.respostaDuvida.delete(String(d.id));
    }
  });

  test('n3a-porti.js trata 409 nos dois fluxos de resposta de dúvida', () => {
    const porti = lerAtivo('js/lazy/n3a-porti.js');
    const ocorrencias = porti.match(/e\.status\s*===\s*409/g) || [];
    assert.ok(ocorrencias.length >= 2, 'os dois catchs de resposta em n3a-porti.js tratam 409');
    assert.match(porti, /Dúvida já respondida\./);
  });
});

describe('4. Remoção de placeholders "Etapa N3" e sub-abas reais', () => {
  test('conversa.js e conversa-subabas.js não contêm "Etapa N3" nem "Onda N"', () => {
    for (const rel of ['js/conversa.js', 'js/lazy/conversa-subabas.js']) {
      const src = lerAtivo(rel);
      assert.doesNotMatch(src, /Etapa N3/i, `${rel} sem Etapa N3`);
      assert.doesNotMatch(src, /\bOnda \d/i, `${rel} sem Onda N`);
    }
    const convSrc = lerAtivo('js/conversa.js');
    assert.match(convSrc, /renderFerramenta\(null,\s*it,\s*\{\s*sessao:\s*this\.sessao\s*\}\)/);
    assert.match(convSrc, /import\(['"]\.\/lazy\/conversa-subabas\.js['"]\)/);
  });

  test('subaba terminal monta terminal interativo real e comandos da conversa; subaba pasta lista arquivos via API', async () => {
    estadoMod.estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
    estadoMod.estado.areaAtiva = 'trabalho';
    estadoMod.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', caminho: '/srv/proj' }];

    const fetchAntes = globalThis.fetch;
    const urls = [];
    const okJson = (obj) => ({
      ok: true,
      status: 200,
      headers: { get: (k) => (String(k).toLowerCase() === 'content-type' ? 'application/json' : '') },
      json: async () => obj,
    });
    globalThis.fetch = async (url) => {
      const s = String(url);
      urls.push(s);
      if (s.includes('/arquivos/arvore')) {
        return okJson({
          ok: true,
          itens: [
            { nome: 'src', caminho: 'app/src', tipo: 'pasta' },
            { nome: 'README.md', caminho: 'app/README.md', tipo: 'arquivo', tamanho: 120 },
          ],
        });
      }
      if (s.includes('/arquivos/texto')) {
        return okJson({ ok: true, conteudo: '# Olá\nTexto de teste' });
      }
      if (s.includes('/terminal')) {
        return okJson({ ok: true, sessao_id: 'term-1', estado: 'ativo', cols: 80, rows: 24 });
      }
      return okJson({ ok: true });
    };

    try {
      const painel = domMod.h('div');
      const conv = {
        sessao: 'ses-1',
        info: { area: 'trabalho', pasta: '/srv/proj/app' },
        itens: [
          { tipo: 'ferramenta', dados: { chamada: 'c1', tipo: 'executar', titulo: 'npm test', estado: 'concluida', locais: [] } },
          { tipo: 'ferramenta', dados: { chamada: 'c2', tipo: 'ler', titulo: 'Ler README.md', estado: 'concluida', locais: [{ caminho: 'README.md' }] } },
        ],
      };

      const ctlTerm = subabasMod.montarSubvistaConversa('terminal', conv, painel);
      assert.ok(painel.querySelector('.term-aba'), 'subaba terminal monta AbaTerminal real');
      assert.match(painel.textContent, /npm test/);
      assert.doesNotMatch(painel.textContent, /Etapa N3/i);
      ctlTerm.destruir();

      const ctlPasta = subabasMod.montarSubvistaConversa('pasta', conv, painel);
      await new Promise((r) => setTimeout(r, 20));
      assert.ok(urls.some((u) => u.includes('/arquivos/arvore')), 'buscou árvore real da pasta');
      assert.match(painel.textContent, /README\.md/);
      const btArq = painel.querySelector('[data-caminho-arvore="app/README.md"]');
      assert.ok(btArq, 'item da árvore clicável');
      btArq.dispatch('click');
      await new Promise((r) => setTimeout(r, 20));
      assert.ok(urls.some((u) => u.includes('/arquivos/texto')), 'carregou prévia via api.arquivosTexto');
      assert.match(painel.textContent, /Texto de teste/);
      ctlPasta.destruir();
    } finally {
      globalThis.fetch = fetchAntes;
    }
  });
});

describe('5. Cartão visual de Browser ao vivo e CSP C-8', () => {
  test('ehFerramentaNavegador detecta ferramentas de browser/Obscura sem falso positivo em edição de arquivo', () => {
    assert.equal(browserMod.ehFerramentaNavegador({ tipo: 'outro', titulo: 'mcp__obscura__browser_navigate', url: 'https://exemplo.invalid' }), true);
    assert.equal(browserMod.ehFerramentaNavegador({ tipo: 'baixar', titulo: 'browser_screenshot', estado: 'concluida' }), true);
    assert.equal(browserMod.ehFerramentaNavegador({ tipo: 'navegador', titulo: 'Navegando' }), true);
    assert.equal(browserMod.ehFerramentaNavegador({ tipo: 'editar', titulo: 'Editar browser-cartao.js', conteudo: [{ tipo: 'mudanca', mudanca: { caminho: 'browser-cartao.js' } }] }), false);
    assert.equal(browserMod.ehFerramentaNavegador({ tipo: 'executar', titulo: 'node --test' }), false);
  });

  test('renderCartaoBrowser monta cartão minimalista seguro (sem .style/innerHTML), valida imagem e emite abrir-navegador', () => {
    const imgB64 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=';
    const item = {
      tipo: 'ferramenta',
      dados: {
        chamada: 'br-1',
        tipo: 'outro',
        titulo: 'mcp__obscura__navegar',
        url: 'https://exemplo.invalid/ofertas',
        estado: 'concluida',
        conteudo: [{ tipo: 'imagem', mime: 'image/png', dados_b64: imgB64 }],
      },
      env: {},
    };
    const el = browserMod.renderCartaoBrowser(null, item, { sessao: 's1', area: 'trabalho' });
    assert.equal(el.tagName, 'ARTICLE');
    assert.ok(el.classList.contains('browser-cartao'));
    const selo = el.querySelector('.browser-cartao-selo');
    assert.ok(selo && selo.querySelector('svg'), 'selo com globo SVG');
    assert.equal(el.querySelector('.browser-cartao-titulo').textContent, 'Browser');
    assert.match(el.querySelector('.browser-cartao-sub').textContent, /exemplo\.invalid/);
    const img = el.querySelector('img.browser-cartao-img');
    assert.ok(img);
    assert.equal(img.getAttribute('src'), `data:image/png;base64,${imgB64}`);
    assert.equal(el.querySelectorAll('[style]').length, 0);

    // Rejeita SVG data URI e javascript:
    assert.equal(browserMod.validarSrcImagemBrowser('data:image/svg+xml;base64,PHN2Zz4='), null);
    assert.equal(browserMod.validarSrcImagemBrowser('javascript:alert(1)'), null);

    let recebido = null;
    const off = estadoMod.ouvir('abrir-navegador', (ev) => { recebido = ev; });
    try {
      const bt = el.querySelector('[data-acao="abrir-navegador"]');
      assert.equal(bt.textContent, 'Abrir navegador');
      bt.dispatch('click');
      assert.deepEqual(recebido, { sessao: 's1', area: 'trabalho', url: 'https://exemplo.invalid/ofertas', chamada: 'br-1' });
    } finally {
      off();
    }
  });

  test('conversa-simples.js::pedeAtencao preserva visibilidade do cartão de Browser', () => {
    assert.equal(simplesMod.pedeAtencao({
      tipo: 'ferramenta',
      dados: { chamada: 'br-2', tipo: 'outro', titulo: 'mcp__obscura__snapshot', estado: 'concluida' },
    }), true);
    assert.equal(simplesMod.pedeAtencao({
      tipo: 'ferramenta',
      dados: { chamada: 'rd-1', tipo: 'ler', titulo: 'Ler x.js', estado: 'concluida' },
    }), false);
  });

  test('todos os arquivos alterados respeitam CSP C-8 e limites de peso (Faixa 1 <= 150 KiB, lazy <= 60 KiB)', () => {
    for (const rel of [
      'js/dom.js', 'js/conversa.js', 'js/vistas.js',
      'js/lazy/conversa-subabas.js', 'js/lazy/browser-cartao.js',
      'js/lazy/n3a-conversa.js', 'js/lazy/conversa-simples.js',
      'js/lazy/n3a-ditado.js', 'js/lazy/n3a-duvida-conversa.js', 'js/lazy/n3a-porti.js',
    ]) {
      const srcSemCom = lerAtivo(rel)
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .replace(/^\s*\/\/.*$/gm, '');
      assert.doesNotMatch(srcSemCom, /\.style\b|innerHTML|outerHTML|insertAdjacentHTML|\beval\s*\(|new\s+Function\b/, `${rel} conforme CSP C-8`);
    }
    const cssBrowser = lerAtivo('css/lazy/browser-cartao.css');
    assert.doesNotMatch(cssBrowser, /!important/);

    const faixa1 = medirPacote(WEB);
    assert.ok(faixa1.dentro, `Faixa 1 dentro do teto: ${faixa1.gzipKiB.toFixed(2)} KiB / ${faixa1.orcamentoKiB} KiB`);
    const lazy = medirModulosLazy(WEB);
    const fora = lazy.arquivos.filter((x) => !x.dentro);
    assert.equal(fora.length, 0, `Todos os lazy <= 60 KiB: ${fora.map((x) => `${x.arquivo} (${x.gzipKiB.toFixed(2)} KiB)`).join(', ')}`);
  });
});

describe('6. Por ti: rascunho preservado, descarte otimista, dúvidas antigas e botão Concluir', () => {
  const okJson = (obj) => ({
    ok: true,
    status: 200,
    headers: { get: (k) => (String(k).toLowerCase() === 'content-type' ? 'application/json' : '') },
    json: async () => obj,
  });

  function prepararPorTi() {
    estadoMod.estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
    estadoMod.estado.areaAtiva = 'trabalho';
    estadoMod.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: false, arquivada: false }];
    estadoMod.estado.permissoes.clear();
    estadoMod.estado.permissoesSituacao = 'ok';
    estadoMod.estado.sessoes.clear();
    estadoMod.estado.orqDuvidas = [];
    estadoMod.estado.orqAvisos = [];
    estadoMod.estado.orqEstado = null;
    vistasMod.rascunhosDuvida.clear();
    vistasMod.duvidasDescartadas.clear();
    const raiz = domMod.h('section');
    document.body.append(raiz);
    const v = new vistasMod.VistaPorTi(raiz, { aoRecarregar: () => {} });
    return { raiz, v, limparDom: () => raiz.remove() };
  }

  test('preserva rascunho, nó DOM, foco e seleção durante re-renders na aba Por ti', () => {
    const { raiz, v, limparDom } = prepararPorTi();
    try {
      estadoMod.estado.orqDuvidas = [
        { id: 101, pergunta: 'Qual porta usar?', estado: 'aberta', opcoes: ['3000', '8080'] },
      ];
      v.render();
      const inputAntes = raiz.querySelector('[data-duvida="101"]').querySelector('input.campo');
      assert.ok(inputAntes);
      let selIni = 0;
      let selFim = 0;
      inputAntes.setSelectionRange = (a, b) => { selIni = a; selFim = b; };
      inputAntes.focus();
      inputAntes.value = 'usar porta 8080';
      inputAntes.selectionStart = 4;
      inputAntes.selectionEnd = 10;
      inputAntes.dispatch('input');
      assert.equal(vistasMod.rascunhosDuvida.get('101'), 'usar porta 8080');

      // Simula tick SSE alterando o texto/timestamp da dúvida enquanto o usuário digita
      estadoMod.estado.orqDuvidas = [
        { id: 101, pergunta: 'Qual porta usar? (atualizado)', estado: 'aberta', opcoes: ['3000', '8080'] },
      ];
      v.render();

      const inputDepois = raiz.querySelector('[data-duvida="101"]').querySelector('input.campo');
      assert.equal(inputDepois, inputAntes, 'preservou o mesmo nó <input> focado');
      assert.equal(inputDepois.value, 'usar porta 8080');
      assert.equal(document.activeElement, inputDepois, 'manteve o foco após replaceChildren');
      assert.deepEqual([selIni, selFim], [4, 10], 'restaurou a seleção');
    } finally {
      limparDom();
    }
  });

  test('descarte otimista remove cartão e decrementa contador imediatamente, com fallback 404 para v1 e rollback em erro 500', async () => {
    const { raiz, v, limparDom } = prepararPorTi();
    const fetchAntes = globalThis.fetch;
    try {
      estadoMod.estado.orqDuvidas = [
        { id: 201, pergunta: 'Dúvida A', estado: 'aberta' },
        { id: 202, pergunta: 'Dúvida B', estado: 'aberta' },
      ];
      v.render();
      assert.equal(v.chipsEls.get('duvidas').cont.textContent, '2');

      // Caso 1: /api/orq dá 404 -> fallback /api/v1/por-ti/duvidas/201/descartar (200)
      const chamadas = [];
      let liberarFetch;
      let avisarFetch;
      const pFetch = new Promise((r) => { avisarFetch = r; });
      globalThis.fetch = (url) => {
        chamadas.push(String(url));
        if (String(url).includes('/api/orq/duvidas/201/descartar')) {
          return new Promise((res) => {
            liberarFetch = () => res(okJson({ ok: false, erro: { codigo: 'nao_encontrado' } }));
            avisarFetch();
          }).then((r) => ({ ...r, ok: false, status: 404 }));
        }
        return Promise.resolve(okJson({ ok: true }));
      };

      const btDesc = raiz.querySelector('[data-duvida="201"]').querySelector('[data-acao="duvida-descartar"]');
      btDesc.dispatch('click');
      // Otimista: já sumiu antes da resposta do servidor
      assert.equal(raiz.querySelector('[data-duvida="201"]'), null, 'cartão removido imediatamente');
      assert.equal(v.chipsEls.get('duvidas').cont.textContent, '1', 'contador decrementado no ato');

      await pFetch;
      liberarFetch();
      await new Promise((r) => setTimeout(r, 25));
      assert.ok(chamadas.some((u) => u.includes('/api/orq/duvidas/201/descartar')));
      assert.ok(chamadas.some((u) => u.includes('/api/v1/por-ti/duvidas/201/descartar')));
      assert.equal(raiz.querySelector('[data-duvida="201"]'), null);

      // Caso 2: erro 500 restaura o cartão
      globalThis.fetch = async () => ({
        ok: false,
        status: 500,
        headers: { get: (k) => (String(k).toLowerCase() === 'content-type' ? 'application/json' : '') },
        json: async () => ({ ok: false, erro: { codigo: 'interno', mensagem: 'Erro interno' } }),
      });
      const btDesc2 = raiz.querySelector('[data-duvida="202"]').querySelector('[data-acao="duvida-descartar"]');
      btDesc2.dispatch('click');
      assert.equal(raiz.querySelector('[data-duvida="202"]'), null, 'sumiu otimisticamente');
      await new Promise((r) => setTimeout(r, 25));
      assert.ok(raiz.querySelector('[data-duvida="202"]'), 'restaurado após falha 500');
      assert.equal(v.chipsEls.get('duvidas').cont.textContent, '1');
    } finally {
      globalThis.fetch = fetchAntes;
      limparDom();
    }
  });

  test('dúvidas antigas/respondidas exibem botão Apagar em vistas.js e n3a-porti.js; Esperando teu ok exibe Concluir', async () => {
    const { raiz, v, limparDom } = prepararPorTi();
    const fetchAntes = globalThis.fetch;
    const posts = [];
    globalThis.fetch = async (url, opts = {}) => {
      const s = String(url);
      if (String(opts.method || 'GET').toUpperCase() === 'POST') posts.push(s);
      if (s.includes('/api/v1/por-ti/duvidas')) {
        return okJson({
          ok: true,
          duvidas: [
            { id: 'v1-antiga', pergunta: 'Já respondida antes', respondida: true, estado: 'respondida' },
            { id: 'v1-aberta', pergunta: 'Aberta v1', respondida: false, estado: 'aberta' },
          ],
        });
      }
      if (s.includes('/api/v1/por-ti/avisos')) return okJson({ ok: true, avisos: [] });
      if (s.includes('/api/v1/por-ti/envios')) return okJson({ ok: true, envios: [] });
      return okJson({ ok: true });
    };

    try {
      // Dúvida antiga no cartaoDuvida base de vistas.js
      const liAntiga = v.cartaoDuvida({ id: 301, pergunta: 'Antiga', respondida: true, estado: 'respondida' });
      const btApagarBase = liAntiga.querySelector('[data-acao="duvida-descartar"]');
      assert.ok(btApagarBase, 'cartão base exibe botão em dúvida antiga');
      assert.equal(btApagarBase.textContent, 'Apagar');

      // Liga n3a-porti e simula seção Esperando teu ok + dúvida antiga na lista n3a-duvida
      estadoMod.estado.sessoes.set('ses-uuid-1', { sessao: 'ses-uuid-1', titulo: 'Tarefa X', agente: 'dev', orq: { esperando_ok: true } });
      estadoMod.estado.sessoes.set('ses-uuid-2', { sessao: 'ses-uuid-2', titulo: 'Tarefa Y', agente: 'dev', orq: { esperando_ok: true, conversa_id: 42 } });

      portiMod.ligar(v);
      await new Promise((r) => setTimeout(r, 30));

      // Verifica botão Concluir na seção Esperando teu ok
      const btsConcluir = raiz.querySelectorAll('[data-acao="ok-concluir"]');
      assert.equal(btsConcluir.length, 2, 'ambos itens de Esperando teu ok têm botão Concluir');

      // Clica Concluir no item com conversa_id numérico (42)
      btsConcluir[1].dispatch('click');
      assert.equal(raiz.querySelector('[data-esperando-ok-item="ses:ses-uuid-2"]'), null, 'item concluído removido otimisticamente');
      await new Promise((r) => setTimeout(r, 20));
      assert.ok(posts.some((u) => u.includes('/api/orq/conversas/42/concluir')), 'chamou /api/orq/conversas/42/concluir');

      // Clica Concluir no item apenas com UUID de sessão
      const btUuid = raiz.querySelector('[data-esperando-ok-item="ses:ses-uuid-1"]').querySelector('[data-acao="ok-concluir"]');
      btUuid.dispatch('click');
      assert.equal(raiz.querySelector('[data-esperando-ok-item="ses:ses-uuid-1"]'), null, 'item UUID removido otimisticamente');
      await new Promise((r) => setTimeout(r, 20));
      assert.ok(posts.some((u) => u.includes('/api/v1/sessoes/ses-uuid-1/concluir')), 'chamou /api/v1/sessoes/ses-uuid-1/concluir');

      // Confirma que o fonte de n3a-porti.js tem botão Apagar/Descartar também nas dúvidas antigas
      const portiFonte = lerAtivo('js/lazy/n3a-porti.js');
      assert.match(portiFonte, /antigaOuRespondida \? 'Apagar' : 'Descartar'/);
      assert.match(portiFonte, /antigaOuRespondida && btDescartar/);
    } finally {
      globalThis.fetch = fetchAntes;
      limparDom();
    }
  });
});
