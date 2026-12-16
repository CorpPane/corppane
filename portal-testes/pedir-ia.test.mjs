// Testes unitários da ação "Pedir pra IA" (Leo):
// capacidades desligadas, alertas M-73 (terminal, navegador, arquivos, rascunho de app, listas)
// e blocos de erro/recurso indisponível. Garante sanitização M-73, zero envio automático e
// ausência do botão em perfis somente leitura / só-apps.

import test from 'node:test';
import assert from 'node:assert/strict';
import { instalarDomFalso } from './dom-falso.mjs';

const js = (p) => new URL(`../crates/servico/web/ativos/js/${p}`, import.meta.url);

function montarCompositorCaixa() {
  const sec = document.createElement('section');
  sec.id = 'vista-caixa';
  const ta = document.createElement('textarea');
  ta.className = 'compor-texto campo';
  ta.id = 'compor-texto';
  let inputs = 0;
  let focado = false;
  ta.addEventListener('input', () => { inputs += 1; });
  ta.focus = () => { focado = true; };
  sec.append(ta);
  document.body.append(sec);
  return { sec, ta, stats: () => ({ inputs, focado }) };
}

test('pedir-ia: sanitiza caracteres ocultos M-73 (nunca cru no compositor)', async () => {
  const { textoLimpoParaPedido } = await import(js('lazy/pedir-ia.js'));
  const { contarOcultos } = await import(js('revelar.js'));

  const sujo = 'URL https://ex.org/a\u202eb\u200bc\u0007d\u{E0001}e';
  const limpo = textoLimpoParaPedido(sujo);
  assert.equal(contarOcultos(limpo), 0, 'nenhum caractere oculto cru sobrevive');
  assert.match(limpo, /\[U\+202E\]/);
  assert.match(limpo, /\[U\+200B\]/);
  assert.match(limpo, /\[U\+0007\]/);
  assert.match(limpo, /\[U\+E0001\]/);

  const longo = textoLimpoParaPedido('a'.repeat(300), 40);
  assert.equal(longo.length, 40);
  assert.ok(longo.endsWith('…'));
});

test('pedir-ia: VistaAreaRoteiro desligada (navegador/terminal/arquivos) abre Caixa preenchida sem enviar', async () => {
  const des = instalarDomFalso();
  try {
    const { estado, limparEstado, ouvir } = await import(js('estado.js'));
    const { VistaAreaRoteiro } = await import(js('lazy/areas.js'));
    const { contarOcultos } = await import(js('revelar.js'));

    limparEstado();
    estado.eu = {
      pessoa: 'leo',
      nome: 'Leo',
      papel: 'administrador',
      tipo_ator: 'pessoa',
      capacidades: { navegador_interno: false, terminal: false, arquivos_vps: false },
    };
    estado.areas = [{ id: 'trabalho', nome: 'Trabalho', papel: 'administrador' }];
    estado.areaAtiva = 'trabalho';

    const comp = montarCompositorCaixa();
    const navs = [];
    const desOuvir = ouvir('navegar', (e) => navs.push(e));

    try {
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const vn = new VistaAreaRoteiro(raiz, 'navegador');
      vn.render();

      const bt = raiz.querySelector('[data-pedir-ia="area-navegador-desligada"]');
      assert.ok(bt, 'botão Pedir pra IA aparece quando navegador interno está desligado');
      assert.equal(bt.getAttribute('data-acao'), 'pedir-ia');
      assert.match(bt.textContent, /Pedir pra IA/);

      bt.dispatch('click');
      assert.equal(navs.length, 1);
      assert.equal(navs[0].vista, 'caixa');
      assert.match(comp.ta.value, /Navegador interno/);
      assert.match(comp.ta.value, /servico\.toml, seção \[navegador\]/);
      assert.match(comp.ta.value, /Trabalho \(trabalho\)/);
      assert.equal(contarOcultos(comp.ta.value), 0);
      assert.equal(comp.stats().inputs, 1, 'disparou evento input no compositor');
      assert.equal(comp.stats().focado, true, 'focou o compositor para revisão humana');

      // Quando a capacidade está ligada, o botão de recurso desligado não aparece
      estado.eu.capacidades.navegador_interno = true;
      vn.render();
      assert.equal(raiz.querySelector('[data-acao="pedir-ia"]'), null);
      assert.ok(raiz.querySelector('[data-acao="abrir-real"]'));

      // Em área somente leitura, o botão não aparece mesmo desligado
      estado.eu.capacidades.navegador_interno = false;
      estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: true }];
      vn.render();
      assert.equal(raiz.querySelector('[data-acao="pedir-ia"]'), null);
      raiz.remove();
    } finally {
      desOuvir();
      comp.sec.remove();
      limparEstado();
    }
  } finally {
    des();
  }
});

test('pedir-ia: Terminal (Alerta M-73 + erro) e Navegador (Alerta M-73 + erro) preenchem Caixa sanitizada', async () => {
  const des = instalarDomFalso();
  try {
    const { estado, limparEstado, ouvir } = await import(js('estado.js'));
    const { AbaTerminal } = await import(js('lazy/terminal-aba.js'));
    const { AbaNavegador } = await import(js('lazy/navegador-aba.js'));
    const { contarOcultos } = await import(js('revelar.js'));
    const { definirReconexao } = await import(js('api.js'));

    limparEstado();
    estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
    estado.areas = [{ id: 'trabalho', nome: 'Trabalho', papel: 'administrador' }];
    estado.areaAtiva = 'trabalho';

    const comp = montarCompositorCaixa();
    const navs = [];
    const desOuvir = ouvir('navegar', (e) => navs.push(e));

    try {
      // 1) Terminal: Alerta M-73 com 3 caracteres ocultos
      const rTerm = document.createElement('div');
      document.body.append(rTerm);
      const origFetch = globalThis.fetch;
      const ctlTeste = new AbortController();
      definirReconexao({ recuoMs: [10], jitter: 0, prazoMs: 50 });
      globalThis.fetch = async (_u, o) => {
        if (o?.signal?.aborted || ctlTeste.signal.aborted) throw new DOMException('Aborted', 'AbortError');
        return {
          ok: false,
          status: 503,
          headers: { get: () => 'application/json' },
          json: async () => ({ erro: { codigo: 'term.off', mensagem: 'off' } }),
          text: async () => '{"erro":{"codigo":"term.off","mensagem":"off"}}',
        };
      };
      try {
        const term = new AbaTerminal({ id: 'term-1', area: 'trabalho' }, rTerm, 'trabalho');
        term.acrescentarSaida('abc\u202e\u200b\u0007def\n');
        assert.equal(term.faixaM73.hidden, false);
        const btTermM73 = term.faixaM73.querySelector('[data-pedir-ia="terminal-m73"]');
        assert.ok(btTermM73, 'faixa M-73 do terminal tem botão Pedir pra IA');
        btTermM73.dispatch('click');
        assert.equal(navs.at(-1).vista, 'caixa');
        assert.match(comp.ta.value, /Alerta M-73/);
        assert.match(comp.ta.value, /3 caractere\(s\) oculto\(s\) na saída do terminal/);
        assert.equal(contarOcultos(comp.ta.value), 0, 'prompt de M-73 não injeta ocultos crus');

        // Terminal: erro fatal
        term.definirEstado('encerrado', 'Sem permissão para acessar este terminal.');
        const btTermErr = term.faixaEstado.querySelector('[data-pedir-ia="terminal-erro"]');
        assert.ok(btTermErr, 'faixa de erro do terminal tem botão Pedir pra IA');
        btTermErr.dispatch('click');
        assert.match(comp.ta.value, /Terminal/);
        assert.match(comp.ta.value, /Sem permissão/);
        term.destruir();
        rTerm.remove();

        // 2) Navegador: Alerta M-73 na URL + estado de erro
        const rNav = document.createElement('div');
        document.body.append(rNav);
        const nav = new AbaNavegador({ id: 'nav-1', area: 'trabalho' }, rNav, 'trabalho');
        nav.urlAtual = 'https://exemplo.org/doc-\u202eteste';
        nav.atualizarFaixas();
        assert.equal(nav.faixaM73.hidden, false);
        const btNavM73 = nav.faixaM73.querySelector('[data-pedir-ia="navegador-m73"]');
        assert.ok(btNavM73, 'faixa M-73 do navegador tem botão Pedir pra IA');
        btNavM73.dispatch('click');
        assert.match(comp.ta.value, /Alerta M-73/);
        assert.match(comp.ta.value, /\[U\+202E\]/, 'URL com bidi entra sanitizada como [U+202E]');
        assert.equal(contarOcultos(comp.ta.value), 0);

        nav.definirEstado('erro', { message: 'Falha ao iniciar perfil', codigo: 'nav.erro', status: 503 });
        const btNavErr = nav.overlayEstado.querySelector('[data-pedir-ia="navegador-erro"]');
        assert.ok(btNavErr, 'card de erro do navegador tem botão Pedir pra IA');
        btNavErr.dispatch('click');
        assert.match(comp.ta.value, /Navegador interno/);
        assert.match(comp.ta.value, /nav\.erro/);
        nav.destruir();
        rNav.remove();
      } finally {
        ctlTeste.abort();
        definirReconexao();
        globalThis.fetch = origFetch;
      }
    } finally {
      desOuvir();
      comp.sec.remove();
      limparEstado();
    }
  } finally {
    des();
  }
});

test('pedir-ia: blocoErroN3b, faixaOcultos, blocoErroN4, botaoForaDeOnda e renderFaixaRascunhoApp', async () => {
  const des = instalarDomFalso();
  try {
    const { estado, limparEstado } = await import(js('estado.js'));
    const { ErroApi } = await import(js('api.js'));
    const { blocoErroN3b, faixaOcultos, T } = await import(js('lazy/n3b-base.js'));
    const { blocoErroN4, botaoForaDeOnda, MOTIVO_AJUDANTE, MOTIVO_EM_BREVE } = await import(js('lazy/n4t-comum.js'));
    const { renderFaixaRascunhoApp } = await import(js('lazy/apps-palco.js'));

    limparEstado();
    estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
    estado.areas = [{ id: 'trabalho', nome: 'Trabalho', papel: 'administrador' }];
    estado.areaAtiva = 'trabalho';

    const comp = montarCompositorCaixa();

    try {
      // blocoErroN3b
      const err3 = blocoErroN3b(new ErroApi(503, { mensagem: 'Falhou', codigo: 'no.offline' }), () => {}, 'carregar fila');
      const b3 = err3.querySelector('[data-pedir-ia="erro-n3b"]');
      assert.ok(b3);
      b3.dispatch('click');
      assert.match(comp.ta.value, /carregar fila/);
      assert.match(comp.ta.value, /HTTP 503/);
      assert.match(comp.ta.value, /no\.offline/);

      // faixaOcultos
      const cont = document.createElement('div');
      cont.append(T('nome\u202esuspeito'));
      const fx = faixaOcultos(cont, 'nas memórias');
      assert.ok(fx);
      const bFx = fx.querySelector('[data-pedir-ia="m73-conteudo"]');
      assert.ok(bFx);
      bFx.dispatch('click');
      assert.match(comp.ta.value, /nas memórias/);

      // blocoErroN4
      const err4 = blocoErroN4(new ErroApi(501, { mensagem: 'Indisponível', codigo: 'sem.rota' }), () => {});
      const b4 = err4.querySelector('[data-pedir-ia="erro-n4"]');
      assert.ok(b4);
      b4.dispatch('click');
      assert.match(comp.ta.value, /HTTP 501/);
      assert.match(comp.ta.value, /sem\.rota/);

      // botaoForaDeOnda: com Pedir pra IA para serviço desligado, sem para Em breve
      const wAjud = botaoForaDeOnda('Publicar', { acao: 'publicar-app', nome: 'app_publicar', motivo: MOTIVO_AJUDANTE });
      const bDes = wAjud.querySelector('[data-fora-de-onda="app_publicar"]');
      const bIaAjud = wAjud.querySelector('[data-pedir-ia="app_publicar"]');
      assert.ok(bDes && bDes.disabled);
      assert.ok(bIaAjud, 'ação travada por ajudante desligado tem Pedir pra IA');
      bIaAjud.dispatch('click');
      assert.match(comp.ta.value, /Publicar/);
      assert.match(comp.ta.value, /ajudante do sistema/);

      const wBreve = botaoForaDeOnda('Exportar tudo', { acao: 'exportar-tudo', nome: 'instalacao_exportar', motivo: MOTIVO_EM_BREVE });
      assert.equal(wBreve.querySelector('[data-acao="pedir-ia"]'), null, 'Em breve não gera Pedir pra IA');

      // renderFaixaRascunhoApp com M-73
      const elRasc = document.createElement('div');
      renderFaixaRascunhoApp(elRasc, { app_nome: 'Achados', texto: 'oferta\u200b123' }, () => {});
      const bRasc = elRasc.querySelector('[data-pedir-ia="app-rascunho-m73"]');
      assert.ok(bRasc, 'rascunho de app com M-73 tem Pedir pra IA');
      bRasc.dispatch('click');
      assert.match(comp.ta.value, /Achados/);
    } finally {
      comp.sec.remove();
      limparEstado();
    }
  } finally {
    des();
  }
});
