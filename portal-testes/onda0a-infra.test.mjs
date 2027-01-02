// Testes unitários · Onda 0A (Fundação JS, Descompressão Faixa 1, SSE/DOM & Bugs P0)
// Cobre: dom-patch.js, motion.js, api.js Proxy lazy + remoção de 8 métodos mortos,
// orq-delta.js granularidade `mudou: Set`, e todas as 10 correções P0 de SSE/DOM e setInterval.
// Rodar: node --test portal-testes/onda0a-infra.test.mjs

import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { instalarDomFalso } from './dom-falso.mjs';
import { medirPacote, medirModulosLazy, auditar, WEB, ORCAMENTO_LAZY_KIB } from './medir.mjs';

const js = (rel) => new URL(`../crates/servico/web/ativos/js/${rel}`, import.meta.url);
const { definirReconexao } = await import(js('api.js'));
definirReconexao({ prazoMs: 0 });

function comInsertBefore(el) {
  el.insertBefore = (n, ref) => {
    n._soltar();
    n.parentNode = el;
    const i = ref ? el.childNodes.indexOf(ref) : -1;
    if (i < 0) el.childNodes.push(n);
    else el.childNodes.splice(i, 0, n);
    return n;
  };
  return el;
}

describe('Onda 0A · Orçamento Faixa 1 <= 135 KiB gz e higiene de código morto', () => {
  test('Faixa 1 <= 135 KiB gz, 0 violações TW-16/PS-C4, lazy <= 60 KiB e mortos removidos', () => {
    const pac = medirPacote();
    assert.ok(pac.gzip <= 135 * 1024, `Faixa 1 ${pac.gzip} B (${(pac.gzip / 1024).toFixed(2)} KiB) deve ser <= 135 KiB gz`);
    const laz = medirModulosLazy();
    for (const m of laz.arquivos) {
      assert.ok(m.gzip <= ORCAMENTO_LAZY_KIB * 1024, `${m.caminho} excede 60 KiB gz`);
    }
    const aud = auditar();
    assert.equal(aud.violacoes.length, 0, `0 violações TW-16/PS-C4: ${JSON.stringify(aud.violacoes)}`);

    for (const morto of [
      'ativos/js/lazy/cotas-mostrador.js',
      'ativos/css/lazy/cotas-mostrador.css',
      'ativos/js/lazy/escritorio-vivo.js',
      'ativos/css/lazy/escritorio-vivo.css',
      'ativos/js/painelLateral.js',
      'ativos/js/ferramenta.js',
      'ativos/js/formatar.js',
    ]) {
      assert.equal(existsSync(join(WEB, morto)), false, `${morto} não deve existir`);
    }
    assert.equal(existsSync(join(WEB, 'ativos/js/lazy/servidores-arvore.js')), true, 'servidores-arvore.js preservado para Onda 1');
  });
});

describe('Onda 0A · dom-patch.js (reconciliação keyed, selects, slots e <details>)', () => {
  test('reconciliarLista preserva nó focado e reordena com insertBefore sem recriar', async () => {
    const des = instalarDomFalso();
    try {
      const { reconciliarLista, esquecerContainer } = await import(js('lazy/dom-patch.js'));
      const ul = comInsertBefore(document.createElement('ul'));
      document.body.append(ul);
      let criados = 0;
      const criar = (it) => {
        criados++;
        const li = document.createElement('li');
        li.setAttribute('data-id', it.id);
        li.textContent = it.nome;
        return li;
      };
      const atualizar = (el, it) => { el.textContent = it.nome; };

      reconciliarLista(ul, [{ id: 'a', nome: 'A1' }, { id: 'b', nome: 'B1' }], (x) => x.id, criar, atualizar);
      assert.equal(criados, 2);
      const liB = ul.children[1];
      liB.focus();
      assert.equal(document.activeElement, liB);

      reconciliarLista(ul, [{ id: 'c', nome: 'C1' }, { id: 'b', nome: 'B2' }], (x) => x.id, criar, atualizar);
      assert.equal(criados, 3, 'só criou c; b foi reutilizado');
      assert.equal(ul.children[1], liB, 'mesmo nó DOM para b');
      assert.equal(liB.textContent, 'B2');
      assert.equal(document.activeElement, liB, 'foco preservado no nó reutilizado');

      esquecerContainer(ul);
      ul.remove();
    } finally {
      des();
    }
  });

  test('sincronizarSelect, atualizarSlot e capturarDetalhesAbertos/restaurarDetalhesAbertos', async () => {
    const des = instalarDomFalso();
    try {
      const { sincronizarSelect, atualizarSlot, capturarDetalhesAbertos, restaurarDetalhesAbertos } = await import(js('lazy/dom-patch.js'));
      const sel = document.createElement('select');
      const m1 = sincronizarSelect(sel, [['a', 'Alfa'], ['b', 'Beta']], 'b');
      assert.equal(m1, true);
      const optB = sel.children[1];
      assert.equal(sel.value, 'b');
      const m2 = sincronizarSelect(sel, [['a', 'Alfa'], ['b', 'Beta']], 'b');
      assert.equal(m2, false, 'opções iguais: não recria');
      assert.equal(sel.children[1], optB);

      const slot = document.createElement('div');
      let montagens = 0;
      atualizarSlot(slot, 'v1', () => { montagens++; slot.textContent = '1'; });
      atualizarSlot(slot, 'v1', () => { montagens++; slot.textContent = '2'; });
      assert.equal(montagens, 1);
      atualizarSlot(slot, 'v2', () => { montagens++; slot.textContent = '2'; });
      assert.equal(montagens, 2);

      const host = document.createElement('div');
      const d1 = document.createElement('details');
      d1.setAttribute('data-colega-resp', 'col-1');
      d1.open = true;
      const d2 = document.createElement('details');
      d2.setAttribute('data-colega-resp', 'col-2');
      d2.open = false;
      host.append(d1, d2);
      const ab = capturarDetalhesAbertos(host);
      assert.equal(ab.size, 1);

      const d1Novo = document.createElement('details');
      d1Novo.setAttribute('data-colega-resp', 'col-1');
      const d2Novo = document.createElement('details');
      d2Novo.setAttribute('data-colega-resp', 'col-2');
      host.replaceChildren(d1Novo, d2Novo);
      restaurarDetalhesAbertos(host, ab);
      assert.equal(Boolean(d1Novo.open), true);
      assert.equal(Boolean(d2Novo.open), false);
    } finally {
      des();
    }
  });
});

describe('Onda 0A · motion.js (WAAPI, CSP, reduced-motion e dom-falso)', () => {
  test('respeita prefers-reduced-motion, degrada sem el.animate e usa WAAPI quando disponível', async () => {
    const des = instalarDomFalso();
    const mmOrig = globalThis.matchMedia;
    try {
      const M = await import(js('lazy/motion.js'));
      const el = document.createElement('div');
      document.body.append(el);

      // Sem animate (dom-falso): retorna null / chama remover sem quebrar
      globalThis.matchMedia = () => ({ matches: false });
      assert.equal(M.reduzido(), false);
      assert.equal(M.animarEntrada(el), null);
      let removido = false;
      M.animarSaida(el, () => { removido = true; });
      assert.equal(removido, true);
      assert.equal(M.pulsoPop(el), null);

      // Com animate mockado: dispara WAAPI sem tocar em element.style
      const chamadas = [];
      el.animate = (kf, op) => {
        chamadas.push({ kf, op });
        return { finished: Promise.resolve(), cancel() {} };
      };
      M.animarEntrada(el);
      M.pulsoPop(el);
      assert.equal(chamadas.length, 2);

      // Com reduced-motion: pula animação WAAPI
      globalThis.matchMedia = () => ({ matches: true });
      assert.equal(M.reduzido(), true);
      assert.equal(M.animarEntrada(el), null);
      assert.equal(chamadas.length, 2, 'não anima sob prefers-reduced-motion');

      let trocou = 0;
      await M.trocarVistaSuave(() => { trocou++; });
      assert.equal(trocou, 1);
      el.remove();
    } finally {
      globalThis.matchMedia = mmOrig;
      des();
    }
  });
});

describe('Onda 0A · api.js Proxy lazy e remoção dos 8 métodos mortos', () => {
  test('carrega api-lazy sob demanda, permite mock/restore sem recursão e exclui 8 métodos mortos', async () => {
    const apiMod = await import(js('api.js'));
    const lazyMod = await import(js('lazy/api-lazy.js'));
    const { api } = apiMod;

    // 4 helpers de URL continuam síncronos na Faixa 1
    assert.equal(typeof api.urlArquivoConteudo('trabalho', 'README.md'), 'string');
    assert.match(api.urlArquivoPrevia('trabalho', 'a.png'), /\/arquivos\/previa\?/);

    // 8 métodos mortos removidos de api-lazy
    for (const morto of [
      'appsFixados', 'orqReabrirDuvida', 'orqGasto', 'orqEventos',
      'orqWebhookEntregas', 'orqConectores', 'orqChromeSessoes', 'orqNuvemChaves',
    ]) {
      assert.equal(morto in lazyMod.apiLazy, false, `${morto} não deve existir em api-lazy.js`);
      await assert.rejects(() => api[morto](), TypeError, `api.${morto} deve falhar como inexistente`);
    }

    // Mock e restauração antes do lazy carregar não causa recursão
    const fetchOrig = globalThis.fetch;
    try {
      const orig = api.orqResponderDuvida;
      let mockChamado = 0;
      api.orqResponderDuvida = async () => { mockChamado++; return { status: 200, dados: { ok: true } }; };
      await api.orqResponderDuvida('1', { resposta: 'ok' });
      assert.equal(mockChamado, 1);
      api.orqResponderDuvida = orig;

      let urlChamada = '';
      globalThis.fetch = async (url) => {
        urlChamada = String(url);
        return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } });
      };
      await api.orqResponderDuvida('42', { resposta: 'sim' });
      assert.match(urlChamada, /\/api\/orq\/duvidas\/42\/responder$/);
    } finally {
      globalThis.fetch = fetchOrig;
    }
  });
});

describe('Onda 0A · orq-delta.js granularidade mudou: Set', () => {
  test('devolve Set completo na 1ª carga, vazio em 304/sem_mudancas e exato no delta', async () => {
    const fetchOrig = globalThis.fetch;
    try {
      const D = await import(js('lazy/orq-delta.js'));
      D.esquecerEstados();

      const p1 = D.guardarPrimeira('/api/orq/estado?area=t', {
        status: 200,
        etag: 'W/"v1"',
        dados: { versao: 'v1', agora: 1, duvidas: [{ id: 1, pergunta: 'A' }], entregas: [{ id: 10 }] },
      });
      assert.ok(p1.mudou instanceof Set);
      assert.equal(p1.mudou.has('duvidas'), true);
      assert.equal(p1.mudou.has('entregas'), true);

      globalThis.fetch = async () => new Response(null, { status: 304 });
      const p304 = await D.lerEstado('/api/orq/estado?area=t');
      assert.equal(p304.dados, p1.dados, '304 preserva referência');
      assert.equal(p304.mudou.size, 0, '304: nada mudou');

      globalThis.fetch = async () => new Response(JSON.stringify({
        delta: true, base_versao: 'v1', versao: 'v2', agora: 2,
        secoes: { resumo: { n: 2 } },
        colecoes: { duvidas: { alterados: [{ id: 2, pergunta: 'B' }], removidos: [] } },
      }), { status: 200, headers: { 'content-type': 'application/json' } });
      const p2 = await D.lerEstado('/api/orq/estado?area=t');
      assert.deepEqual([...p2.mudou].sort(), ['duvidas', 'resumo']);
      assert.equal(p2.mudou.has('entregas'), false);
    } finally {
      globalThis.fetch = fetchOrig;
    }
  });
});

describe('Onda 0A · Correções P0 de SSE/DOM e timers', () => {
  test('PainelLateral preserva foco e nó <input.lat-busca> durante SSE', async () => {
    const des = instalarDomFalso();
    try {
      const E = await import(js('estado.js'));
      const { PainelLateral } = await import(js('lazy/painelLateral.js'));
      E.limparEstado();
      E.estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      const casca = document.createElement('div'); casca.id = 'casca';
      const el = document.createElement('aside'); el.id = 'painel-lat';
      const corpo = document.createElement('div'); corpo.id = 'lat-corpo';
      el.append(corpo); casca.append(el); document.body.append(casca);

      E.estado.sessoes.set('s1', { sessao: 's1', titulo: 'Deploy API', estado: 'rodando', ultima_atividade: '2027-01-01T00:00:00Z' });
      const pl = new PainelLateral({});
      pl.definirModo('conversas');
      const inp = corpo.querySelector('input.lat-busca');
      assert.ok(inp);
      inp.focus();
      inp.value = 'dep';
      assert.equal(document.activeElement, inp);

      // Rajada SSE altera sessões e dispara render()
      E.estado.sessoes.set('s2', { sessao: 's2', titulo: 'Deploy Web', estado: 'livre', ultima_atividade: '2027-01-01T00:01:00Z' });
      E.emitir('sessao', E.estado.sessoes.get('s2'));
      E.emitir('sessoes-lista');
      assert.equal(corpo.querySelector('input.lat-busca'), inp, 'mesmo elemento <input.lat-busca>');
      assert.equal(document.activeElement, inp, 'foco nunca se perde no SSE');
      assert.equal(inp.value, 'dep', 'valor digitado preservado');
      casca.remove();
    } finally {
      des();
    }
  });

  test('formatar.js faz patch incremental por bloco sem recriar blocos anteriores no streaming', async () => {
    const des = instalarDomFalso();
    try {
      const F = await import(js('lazy/formatar.js'));
      const alvo = document.createElement('div');
      F.renderizar(alvo, 'Primeiro parágrafo.\n\nSegundo em curso');
      assert.equal(alvo.children.length, 2);
      const p1 = alvo.children[0];
      const p2 = alvo.children[1];
      const txtP2 = p2.firstChild;

      F.renderizar(alvo, 'Primeiro parágrafo.\n\nSegundo em curso com mais tokens');
      assert.equal(alvo.children[0], p1, 'bloco anterior intocado');
      assert.equal(alvo.children[1], p2, 'parágrafo em streaming mantido');
      assert.equal(p2.firstChild, txtP2, 'nó de texto cresceu in-place');
      assert.equal(p2.textContent, 'Segundo em curso com mais tokens');

      F.renderizar(alvo, 'Primeiro parágrafo.\n\nSegundo em curso com mais tokens\n\n```js\nconst a = 1;\n```');
      assert.equal(alvo.children[0], p1);
      assert.equal(alvo.children[1], p2);
      assert.equal(alvo.children.length, 3);
      const codeBlock = alvo.children[2];
      const codeEl = codeBlock.querySelector('code');
      F.renderizar(alvo, 'Primeiro parágrafo.\n\nSegundo em curso com mais tokens\n\n```js\nconst a = 1;\nconst b = 2;\n```');
      assert.equal(alvo.children[2], codeBlock, 'bloco de código preservado durante streaming');
      assert.equal(codeEl.textContent, 'const a = 1;\nconst b = 2;');
    } finally {
      des();
    }
  });

  test('ferramenta.js preserva <summary> e foco ao atualizar <details.trilha>', async () => {
    const des = instalarDomFalso();
    try {
      const { renderFerramenta } = await import(js('lazy/ferramenta.js'));
      const it = { dados: { chamada: 'c1', tipo: 'ler', titulo: 'Lendo app.js', estado: 'em_andamento', conteudo: [] } };
      const det = renderFerramenta(null, it, { sessao: 's1' });
      document.body.append(det);
      const sum = det.querySelector('summary');
      sum.focus();
      det.open = true;

      it.dados = { chamada: 'c1', tipo: 'ler', titulo: 'Leu app.js', estado: 'concluido', conteudo: [{ tipo: 'texto', texto: 'ok' }] };
      const det2 = renderFerramenta(det, it, { sessao: 's1' });
      assert.equal(det2, det, 'mesmo <details>');
      assert.equal(det.querySelector('summary'), sum, 'mesmo <summary>');
      assert.equal(document.activeElement, sum, 'foco no <summary> preservado');
      assert.equal(det.open, true);
      det.remove();
    } finally {
      des();
    }
  });

  test('conversa.js: evento `uso` não destrói aba mudanças nem recria <select> de ajustes', async () => {
    const des = instalarDomFalso();
    try {
      const E = await import(js('estado.js'));
      const { Conversa } = await import(js('conversa.js'));
      await import(js('lazy/ferramenta.js'));
      E.limparEstado();
      E.estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-uso', raiz, {});
      c.info.anuncio = {
        modos: [{ id: 'auto', nome: 'Auto' }, { id: 'manual', nome: 'Manual' }],
        opcoes: [
          { categoria: 'model', valores: [{ valor: 'sonnet', nome: 'Sonnet' }, { valor: 'opus', nome: 'Opus' }], atual: 'sonnet' },
        ],
      };
      c.info.modo = { id: 'auto' };
      c.info.modelo = 'sonnet';
      c.atualizarCabecalho();
      const optModelo = c.selModelo.children[0];
      assert.ok(optModelo);

      c.aplicar({ evento_id: 1, sessao: 's-uso', nome: 'ferramenta', dados: { chamada: 'ed1', tipo: 'editar', titulo: 'Editar x.js', estado: 'concluido', conteudo: [{ tipo: 'texto', texto: 'ok' }] } }, false);
      c.trocarSubvista('mudancas');
      await new Promise((r) => setTimeout(r, 20));
      c.renderSubvista();
      const listaAntes = c.painelSub.querySelector('.lista');
      assert.ok(listaAntes);

      // Evento `uso` ao vivo
      c.aplicar({ evento_id: 2, sessao: 's-uso', nome: 'uso', dados: { contexto_usado: 5000, janela: 200000 } }, true);
      c.descarregar();
      assert.equal(c.selModelo.children[0], optModelo, '<option> do select não recriada em `uso`');
      assert.equal(c.painelSub.querySelector('.lista'), listaAntes, 'aba mudanças não destruída em `uso`');
      assert.equal(c.btUso.hidden, false);

      c.fechar();
      raiz.remove();
    } finally {
      des();
    }
  });

  test('orq-equipe.js preserva foco de <input.func-busca> no SSE e ignora delta irrelevante', async () => {
    const des = instalarDomFalso();
    try {
      const E = await import(js('estado.js'));
      const { VistaEquipe } = await import(js('lazy/orq-equipe.js'));
      E.limparEstado();
      E.estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };
      const raiz = document.createElement('section');
      document.body.append(raiz);

      const ve = new VistaEquipe(raiz);
      ve.equipeSituacao = 'ok';
      ve.equipe = {
        bruto: {},
        funcionarios: [
          { bruto: { slug: 'dev', nome: 'Dev', cargo: 'Backend' }, id: 1, slug: 'dev', nome: 'Dev', cargo: 'Backend', setorId: '', projetoId: '', motor: 'claude', modelo: 'sonnet', conversas: 1, ativo: true },
        ],
        setores: [], projetos: [], benchmarks: [], memorias: [], disputas: [], trocas: [], config: {}, versoesDisponiveis: [], propostas: 0, trocasEsperandoVaga: 0,
      };
      ve.render();
      const inp = raiz.querySelector('input.func-busca');
      assert.ok(inp);
      inp.focus();
      inp.value = 'dev';
      ve.filtros.busca = 'dev';

      // SSE que redesenha funcionários não destrói o input
      ve.render();
      assert.equal(raiz.querySelector('input.func-busca'), inp);
      assert.equal(document.activeElement, inp, 'foco preservado em <input.func-busca>');

      // Delta orq-estado irrelevante (só 'entregas') não agenda render
      ve.tmr = null;
      const dadosIrr = { entregas: [] };
      Object.defineProperty(dadosIrr, 'mudou', { value: new Set(['entregas']), enumerable: false });
      E.emitir('orq-estado', dadosIrr);
      assert.equal(ve.tmr, null, 'delta irrelevante não agenda render');

      raiz.remove();
    } finally {
      des();
    }
  });

  test('caixa-quadro.js preserva <details.cx-colega-resp> aberto e evita recriar slots inalterados', async () => {
    const des = instalarDomFalso();
    try {
      const E = await import(js('estado.js'));
      const { VistaCaixa } = await import(js('caixa.js'));
      const { ligarCaixaQuadro } = await import(js('lazy/caixa-quadro.js'));
      E.limparEstado();
      E.estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      E.estado.sessoesSituacao = 'ok';
      E.estado.sessoes.set('s-q', {
        sessao: 's-q',
        titulo: 'Tarefa multi',
        estado: 'rodando',
        agente: 'claude',
        ultima_atividade: '2027-01-01T00:00:00Z',
        equipe: {
          delegados: [
            { sessao: 'col-1', slug: 'front', nome: 'Front', estado: 'concluido', agora_faz: 'Pronto com 100% pass', assunto: 'CSS' },
            { sessao: 'col-2', slug: 'infra', nome: 'Infra', estado: 'trabalhando', assunto: 'JS' },
          ],
        },
      });

      const raiz = document.createElement('section');
      document.body.append(raiz);
      const vc = new VistaCaixa(raiz, {});
      vc.equipesExpandidas = new Set(['s-q']);
      vc.renderLista();
      const q = ligarCaixaQuadro(vc);
      q.decorarLista();

      const det = raiz.querySelector('details.cx-colega-resp');
      assert.ok(det);
      det.open = true;
      const stepperChildAntes = raiz.querySelector('.cx-stepper-slot').firstChild;
      const acaoBtAntes = raiz.querySelector('.caixa-pedido-acoes button');

      // Re-decora sem mudar dados -> slots ficam intactos
      q.decorarLista();
      assert.equal(raiz.querySelector('.cx-stepper-slot').firstChild, stepperChildAntes, 'stepper inalterado não recriado');
      assert.equal(raiz.querySelector('.caixa-pedido-acoes button'), acaoBtAntes, 'ações inalteradas não recriadas');

      // Muda o 2º colega (força reconstrução do card de colegas) -> <details> do 1º colega continua aberto!
      E.estado.sessoes.get('s-q').equipe.delegados[1].estado = 'concluido';
      q.decorarLista();
      const detDepois = raiz.querySelector('details.cx-colega-resp[data-colega-resp="col-1"]');
      assert.ok(detDepois);
      assert.equal(detDepois.open, true, '<details.cx-colega-resp> preservado aberto após SSE');

      raiz.remove();
    } finally {
      des();
    }
  });

  test('orq-agenda.js preserva <details> aberto entre renders', async () => {
    const des = instalarDomFalso();
    try {
      const E = await import(js('estado.js'));
      const { VistaAgenda } = await import(js('lazy/orq-agenda.js'));
      E.limparEstado();
      E.estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const va = new VistaAgenda(raiz);
      va.situacao.tarefas = 'ok';
      va.dados.tarefas = { tarefas: [], concluidas: [] };
      va.renderTarefas = () => {
        const d = document.createElement('details');
        const s = document.createElement('summary');
        s.textContent = 'Histórico de execuções';
        d.append(s);
        return d;
      };
      va.render();
      const det = raiz.querySelector('details');
      det.open = true;
      va.render();
      assert.equal(raiz.querySelector('details').open, true, '<details> da Agenda preservado aberto');
      raiz.remove();
    } finally {
      des();
    }
  });

  test('avatar.js não liga loop 12fps para dormindo/livre/esperando_permissao; só para trabalhando', async () => {
    const des = instalarDomFalso();
    const ioOrig = globalThis.IntersectionObserver;
    const mmOrig = globalThis.matchMedia;
    try {
      globalThis.IntersectionObserver = undefined;
      globalThis.matchMedia = () => ({ matches: false });
      const A = await import(js('avatar.js'));
      const av1 = A.criarAvatar('a-dorm', 'dormindo', 'p');
      const av2 = A.criarAvatar('a-liv', 'livre', 'p');
      const av3 = A.criarAvatar('a-esp', 'esperando_permissao', 'p');
      document.body.append(av1, av2, av3);
      assert.equal(A.estatisticasAvatares().loop, false, 'estados parados nunca ligam setInterval(84)');

      A.definirEstadoAvatar(av2, 'rodando');
      assert.equal(A.estatisticasAvatares().loop, true, 'trabalhando liga o loop');
      A.definirEstadoAvatar(av2, 'livre');
      assert.equal(A.estatisticasAvatares().loop, false, 'voltar para livre para o loop');
      av1.remove(); av2.remove(); av3.remove();
    } finally {
      globalThis.IntersectionObserver = ioOrig;
      globalThis.matchMedia = mmOrig;
      des();
    }
  });

  test('permissao.js para setInterval(1000) quando não há permissões pendentes', async () => {
    const des = instalarDomFalso();
    try {
      const E = await import(js('estado.js'));
      const P = await import(js('permissao.js'));
      E.limparEstado();
      const reg = E.registrarPermissao({
        pedido: 'p-o0a',
        sessao: 's1',
        titulo: 'Rodar teste',
        vence_em: new Date(Date.now() + 60_000).toISOString(),
        opcoes: [{ opcao: 'sim', tipo: 'permitir_uma_vez', nome: 'Permitir' }],
      });
      const card = P.criarCartaoPermissao(reg, 'conversa');
      document.body.append(card);
      assert.equal(P.relogioPermissaoAtivo(), true, 'relógio ativo enquanto pendente');

      E.encerrarPermissao('p-o0a', 'respondida', { opcao: 'sim', tipo_opcao: 'permitir_uma_vez' });
      assert.equal(P.relogioPermissaoAtivo(), false, 'relógio parado assim que não há pendentes');
      card.remove();
    } finally {
      des();
    }
  });

  test('nos.js: sem setInterval no construtor, limpar no ocultar/destruir e preserva <details.n3b-hist7>', async () => {
    const des = instalarDomFalso();
    try {
      const E = await import(js('estado.js'));
      const { VistaNos } = await import(js('lazy/nos.js'));
      E.limparEstado();
      E.estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };
      E.estado.nosSituacao = 'ok';
      E.estado.nos = [{ no: 'no-1', dono: 'leo', estado_conexao: 'conectado', ultimo_estado: { agentes: [] } }];

      const raiz = document.createElement('section');
      document.body.append(raiz);
      const vn = new VistaNos(raiz, {});
      assert.equal(vn.tiqueId, null, 'sem setInterval ao construir sem código de pareamento');

      vn.render();
      const hist = raiz.querySelector('details.n3b-hist7');
      assert.ok(hist);
      hist.open = true;

      // SSE nos-lista re-renderiza e preserva o mesmo <details.n3b-hist7> aberto
      E.emitir('nos-lista');
      assert.equal(raiz.querySelector('details.n3b-hist7'), hist, 'mesmo <details.n3b-hist7>');
      assert.equal(hist.open, true, '<details.n3b-hist7> segue aberto');

      // Com código de pareamento ativo: inicia timer e para em ocultar() / destruir()
      E.estado.codigoPareamento = { codigo: 'ABCD-1234', expira_em: new Date(Date.now() + 120_000).toISOString(), endereco: 'x', executavel: 'motor' };
      vn.render();
      assert.notEqual(vn.tiqueId, null, 'timer ativo durante pareamento');
      vn.ocultar();
      assert.equal(vn.tiqueId, null, 'ocultar() para timer');
      vn.render();
      assert.notEqual(vn.tiqueId, null);
      vn.destruir();
      assert.equal(vn.tiqueId, null, 'destruir() para timer');
      raiz.remove();
    } finally {
      des();
    }
  });
});
