// Testes da Onda 3B — Polimento Final (#inicial, #acesso, n4t-desafio, abas, Mesa do Chefe mobile, startViewTransition).
// Execução: node --test --test-force-exit portal-testes/onda3-polimento.test.mjs

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { instalarDomFalso } from './dom-falso.mjs';
import { medirPacote, auditar } from './medir.mjs';

const RAIZ = join(dirname(fileURLToPath(import.meta.url)), '..');
const WEB = join(RAIZ, 'crates', 'servico', 'web');
const JS = (rel) => pathToFileURL(join(WEB, 'ativos', 'js', rel)).href;
const lerWeb = (rel) => readFileSync(join(WEB, rel), 'utf8');
const assentar = async (n = 20) => { for (let i = 0; i < n; i++) await new Promise((r) => setTimeout(r, 1)); };

function clicar(el) {
  assert.ok(el, 'elemento para clicar deve existir');
  el.dispatch('click');
}

describe('Onda 3B · 1. #inicial e #acesso', () => {
  test('#inicial: 100dvh, respiração CSS cp-brilho e "Carregando…" via animation-delay 1.5s', () => {
    const html = lerWeb('index.html');
    const css = lerWeb('ativos/app.css');
    assert.match(html, /id="inicial"[\s\S]*?marca-simbolo[\s\S]*?class="inicial-txt"[^>]*>Carregando…</);
    assert.match(css, /\.inicial\s*\{[^}]*min-height:\s*100dvh/);
    assert.match(css, /@keyframes\s+cp-brilho\b/);
    assert.match(css, /\.inicial\s+\.marca-simbolo\s*\{[^}]*animation:\s*cp-brilho/);
    assert.match(css, /\.inicial-txt\s*\{[^}]*opacity:\s*0;[^}]*animation:\s*cp-txt-tarde[^;]*1\.5s\s+forwards/);
    assert.match(css, /@media\s*\(prefers-reduced-motion:\s*reduce\)[\s\S]*?\.inicial\s+\.marca-simbolo,\s*\.inicial-txt\s*\{\s*animation:\s*none\s*!important;\s*opacity:\s*1;\s*\}/);
    // Zero setTimeout/setInterval no #inicial em main.js
    const main = lerWeb('ativos/js/main.js');
    assert.doesNotMatch(main, /set(Timeout|Interval)\([^)]*inicial-txt/);
  });

  test('#acesso: título "Entrar no CorpPane", subtítulo 1 linha, olho na senha, "Acesso técnico" recolhido e aria-busy', () => {
    const main = lerWeb('ativos/js/main.js');
    const css = lerWeb('ativos/app.css');
    const tw = readFileSync(join(RAIZ, 'portal-testes', 'tw-playwright.mjs'), 'utf8');
    assert.doesNotMatch(main, /Acesso requerido/);
    assert.match(main, /`Entrar no \$\{PRODUTO\}`/);
    assert.match(main, /Entre para acompanhar pedidos, permissões e máquinas\./);
    assert.match(main, /'data-acao': 'acesso-olho'/);
    assert.match(main, /rotuloAria: 'Mostrar senha'/);
    assert.match(main, /'aria-pressed': 'false'/);
    assert.match(main, /details\.acesso-tec[\s\S]*?'Acesso técnico'/);
    assert.match(main, /btEntrar\.setAttribute\('aria-busy', 'true'\)/);
    assert.match(main, /btEntrar\.removeAttribute\('aria-busy'\)/);
    assert.match(css, /\.acesso-campo-senha/);
    assert.match(css, /\.acesso-olho/);
    assert.match(tw, /hasText: 'Entrar no CorpPane'/);
  });

  test('#acesso e troca de tema (startViewTransition) funcionam em DOM falso sem quebrar Ctrl+K', () => {
    const main = lerWeb('ativos/js/main.js');
    assert.match(main, /function trocarVistaSuave\(fn\)/);
    assert.match(main, /prefers-reduced-motion: reduce/);
    assert.match(main, /typeof document\.startViewTransition === 'function'/);
    assert.match(main, /trocarVistaSuave\(\(\) => aplicarTema\(pref\)\)/);
    // Ctrl+K (abrirBusca) não passa por startViewTransition (0ms)
    const trechoBusca = main.slice(main.indexOf('async function abrirBusca('), main.indexOf('function fecharPopMaquinas('));
    assert.doesNotMatch(trechoBusca, /startViewTransition|trocarVistaSuave/);
  });

  test('execução real em DOM falso: trocarVistaSuave, olho da senha, Acesso técnico e aria-busy', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const mmOrig = globalThis.matchMedia;
    const lsOrig = globalThis.localStorage;
    const winOrig = globalThis.window;
    const locOrig = globalThis.location;
    const histOrig = globalThis.history;
    const store = new Map();
    globalThis.localStorage = {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => store.set(String(k), String(v)),
      removeItem: (k) => store.delete(k),
    };
    globalThis.location = { pathname: '/', search: '', hash: '', origin: 'http://localhost' };
    globalThis.history = { pushState() {}, replaceState() {} };
    globalThis.window = { addEventListener() {}, removeEventListener() {}, location: globalThis.location, history: globalThis.history };
    let reduzido = false;
    let vtChamadas = 0;
    globalThis.matchMedia = (q) => ({
      matches: q.includes('reduced-motion') ? reduzido : false,
      addEventListener() {},
    });
    globalThis.document.startViewTransition = (fn) => {
      vtChamadas++;
      fn();
      return { finished: Promise.resolve() };
    };
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes('/api/v1/sessao-web/atual') || u.includes('/api/v1/eu')) {
        return new Response(JSON.stringify({ ok: false, erro: { codigo: 'acesso.requerido', mensagem: 'Acesso requerido.' } }), { status: 401, headers: { 'content-type': 'application/json' } });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } });
    };
    try {
      const ids = [
        'inicial', 'acesso', 'casca', 'bt-tema-claro', 'bt-tema-escuro', 'bt-tema-sistema',
        'bt-tema-rapido', 'palco', 'conversa', 'divisor-chat', 'palco-abas', 'vista-caixa',
        'bt-busca', 'bt-nos-topo', 'pop-maquinas', 'marca', 'bt-pessoa', 'menu-pessoa',
        'bt-conta-menu', 'bt-sair', 'nos-longo', 'nos-curto', 'led-nos', 'folha-abas',
        'bt-rail-recolher', 'bt-area', 'menu-area', 'area-cor', 'area-nome', 'area-sinal',
        'mob-area-cor', 'mob-area-nome', 'bt-mob-menu', 'rail', 'rail-veu', 'bt-mob-abas',
        'mob-abas-cont', 'bt-mob-nova', 'mob-nav-mesa', 'folha-mais', 'folha-abas-veu',
      ];
      for (const id of ids) {
        const el = document.createElement(id === 'bt-tema-rapido' ? 'button' : 'div');
        el.id = id;
        if (id === 'pop-maquinas' || id === 'menu-pessoa' || id === 'acesso' || id === 'casca') el.hidden = true;
        document.body.append(el);
      }
      const stOrig = globalThis.setTimeout;
      globalThis.setTimeout = () => 0;
      try {
        await import(`${JS('main.js')}?o3b=${Date.now()}`);
      } finally {
        globalThis.setTimeout = stOrig;
      }
      await assentar(30);

      const acesso = document.getElementById('acesso');
      assert.equal(acesso.hidden, false, '#acesso visível após 401');
      assert.equal(acesso.querySelector('h1').textContent, 'Entrar no CorpPane');
      assert.equal(Boolean(acesso.querySelector('details.acesso-tec').open), false, 'Acesso técnico recolhido');
      assert.equal(acesso.querySelector('summary').textContent, 'Acesso técnico');

      const senha = acesso.querySelector('input[name="senha"]');
      const olho = acesso.querySelector('[data-acao="acesso-olho"]');
      assert.equal(senha.getAttribute('type'), 'password');
      assert.equal(olho.getAttribute('aria-pressed'), 'false');
      assert.equal(olho.getAttribute('aria-label'), 'Mostrar senha');
      clicar(olho);
      assert.equal(senha.type, 'text');
      assert.equal(senha.getAttribute('type'), 'text');
      assert.equal(olho.getAttribute('aria-pressed'), 'true');
      assert.equal(olho.getAttribute('aria-label'), 'Ocultar senha');
      clicar(olho);
      assert.equal(senha.type, 'password');
      assert.equal(senha.getAttribute('type'), 'password');

      // aria-busy="true" imediato no submit de Entrar
      const formConta = acesso.querySelector('form[aria-label="Entrar com conta"]');
      const btEntrar = formConta.querySelector('button[type="submit"]');
      formConta.dispatch('submit');
      assert.equal(btEntrar.getAttribute('aria-busy'), 'true', 'aria-busy imediato ao submeter');
      await assentar(20);
      assert.equal(btEntrar.getAttribute('aria-busy'), null, 'aria-busy removido após retorno');

      // Troca de tema usa startViewTransition quando !reduced-motion
      vtChamadas = 0;
      clicar(document.getElementById('bt-tema-escuro'));
      assert.equal(vtChamadas, 1, 'startViewTransition chamado ao trocar tema');
      assert.equal(document.documentElement.getAttribute('data-tema'), 'escuro');

      // Respeita prefers-reduced-motion: reduce
      reduzido = true;
      clicar(document.getElementById('bt-tema-claro'));
      assert.equal(vtChamadas, 1, 'não chama startViewTransition com reduced-motion');
      assert.equal(document.documentElement.getAttribute('data-tema'), 'claro');

      // Fallback se startViewTransition lançar erro
      reduzido = false;
      document.startViewTransition = () => { throw new Error('falha VT'); };
      clicar(document.getElementById('bt-tema-escuro'));
      assert.equal(document.documentElement.getAttribute('data-tema'), 'escuro', 'tema aplica mesmo se startViewTransition falhar');
    } finally {
      globalThis.fetch = fetchOrig;
      globalThis.matchMedia = mmOrig;
      globalThis.localStorage = lsOrig;
      if (winOrig === undefined) delete globalThis.window; else globalThis.window = winOrig;
      if (locOrig === undefined) delete globalThis.location; else globalThis.location = locOrig;
      if (histOrig === undefined) delete globalThis.history; else globalThis.history = histOrig;
      des();
    }
  });
});

describe('Onda 3B · 2. n4t-desafio.js', () => {
  const BASE = '/api/v1/auth/nivel3/desafios';
  const ID = 'd'.repeat(43);

  function criarFetch(metodos, aoConfirmar) {
    const resp = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { 'content-type': 'application/json' } });
    return async (url, opts = {}) => {
      const p = new URL(String(url), 'http://x').pathname;
      const corpo = opts.body ? JSON.parse(opts.body) : {};
      if (p === BASE && opts.method === 'POST') {
        return resp({ ok: true, desafio_id: ID, tipo: 'admin_nivel3', acao_codigo: corpo.acao_codigo, resumo_canonico: JSON.stringify({ acao: corpo.acao_codigo, alvo: corpo.alvo }), expira_em: Math.floor(Date.now() / 1000) + 120 });
      }
      if (p === `${BASE}/${ID}`) {
        return resp({ ok: true, desafio_id: ID, tipo: 'admin_nivel3', acao_codigo: 'servidor.remover', resumo_canonico: JSON.stringify({ acao: 'servidor.remover', alvo: { alvo: 'sp-01', operacao: 'servidor.remover' } }), expira_em: Math.floor(Date.now() / 1000) + 120, metodos_aceitos: metodos });
      }
      if (p === `${BASE}/${ID}/confirmar`) return aoConfirmar(corpo, resp);
      return resp({ ok: false }, 404);
    };
  }

  test('resumo humano no topo, <details.n4t-des-tec> recolhido, foco automático e estados de cerimônia', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const navOrig = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
    let resolverCred;
    let btNaCerimonia = null;
    try {
      globalThis.fetch = criarFetch(['passkey'], (corpo, resp) => {
        if (!corpo.resposta_webauthn) {
          return resp({ ok: true, opcoes_webauthn: { challenge: 'YWJj', rpId: 'localhost', timeoutMs: 60000, allowCredentialIds: [] } });
        }
        return resp({ ok: true, confirmado: true, desafio_id: ID });
      });
      Object.defineProperty(globalThis, 'navigator', {
        configurable: true,
        value: {
          credentials: {
            get: () => new Promise((r) => { resolverCred = r; }),
          },
        },
      });
      const { obterDesafio } = await import(JS('lazy/n4t-desafio.js'));
      const prom = obterDesafio('admin_nivel3', { acao_codigo: 'servidor.remover', alvo: { alvo: 'sp-01', operacao: 'servidor.remover' } });
      await assentar();

      const dlg = document.querySelector('dialog');
      assert.ok(dlg, 'diálogo aberto');
      const resumo = dlg.querySelector('.n4t-des-resumo');
      assert.ok(resumo, 'resumo humano no topo');
      assert.match(resumo.textContent, /servidor\.remover/);
      assert.match(resumo.textContent, /sp-01/);

      const det = dlg.querySelector('details.n4t-des-tec');
      assert.ok(det, 'details técnico presente');
      assert.equal(Boolean(det.open), false, 'recolhido por padrão');
      assert.equal(det.querySelector('summary').textContent, 'Ver resumo técnico');
      assert.ok(det.querySelector('dl.n4t-resumo-acao'), '<dl> técnico dentro de <details>');

      const btPk = dlg.querySelector('[data-acao="desafio-passkey"]');
      assert.equal(document.activeElement, btPk, 'foco automático no botão Passkey');

      clicar(btPk);
      await assentar();
      btNaCerimonia = btPk;
      assert.equal(btNaCerimonia.getAttribute('aria-busy'), 'true');
      assert.equal(btNaCerimonia.textContent, 'Aguardando Passkey…');
      assert.equal(btNaCerimonia.disabled, true);

      const enc = (s) => Buffer.from(s).toString('base64url');
      resolverCred({ rawId: Buffer.from('c1'), response: { clientDataJSON: Buffer.from('{}'), authenticatorData: Buffer.from('a'), signature: Buffer.from('s') } });
      assert.equal(await prom, ID);
      assert.equal(btPk.getAttribute('aria-busy'), null);
      assert.equal(btPk.textContent, 'Confirmar com Passkey');
      void enc;
    } finally {
      globalThis.fetch = fetchOrig;
      if (navOrig) Object.defineProperty(globalThis, 'navigator', navOrig);
      else delete globalThis.navigator;
      des();
    }
  });

  test('modo sessao: foca botão primário e exibe "Verificando…" com aria-busy', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    let resolverPost;
    try {
      globalThis.fetch = criarFetch(['passkey', 'sessao'], () => new Promise((r) => { resolverPost = r; }));
      const { obterDesafio } = await import(JS('lazy/n4t-desafio.js'));
      const prom = obterDesafio('admin_nivel3', { acao_codigo: 'agenda.dono_lote', alvo: { lote: ['s1'] } });
      await assentar();

      const dlg = document.querySelector('dialog');
      const bt = dlg.querySelector('[data-acao="desafio-sessao"]');
      assert.equal(document.activeElement, bt, 'foco automático no botão sessao');
      clicar(bt);
      assert.equal(bt.getAttribute('aria-busy'), 'true');
      assert.equal(bt.textContent, 'Verificando…');
      resolverPost(new Response(JSON.stringify({ ok: true, confirmado: true, desafio_id: ID }), { status: 200, headers: { 'content-type': 'application/json' } }));
      assert.equal(await prom, ID);
    } finally {
      globalThis.fetch = fetchOrig;
      des();
    }
  });
});

describe('Onda 3B · 3. Abas sem stub de conversa acoplada', () => {
  test('foca #conversa diretamente sem criar/renderizar card stub', async () => {
    const src = lerWeb('ativos/js/abas.js');
    assert.doesNotMatch(src, /Conversa aberta no painel lateral acoplado\./);

    const des = instalarDomFalso();
    try {
      const E = await import(JS('estado.js'));
      const { GerenciadorAbas } = await import(JS('abas.js'));
      E.limparEstado();
      E.estado.sessaoAberta = 's-acoplada';

      const palco = document.createElement('div');
      palco.id = 'palco-abas';
      const dep = document.createElement('div');
      dep.id = 'vistas-deposito';
      const vistaCaixa = document.createElement('div');
      vistaCaixa.id = 'vista-caixa';
      dep.append(vistaCaixa);
      const convEl = document.createElement('section');
      convEl.id = 'conversa';
      convEl.hidden = false;
      const comp = document.createElement('textarea');
      convEl.append(comp);
      document.body.append(palco, dep, convEl);

      const abas = new GerenciadorAbas({
        ehDesktopLargo: () => true,
        obterElementoVista: (v) => (v === 'caixa' ? vistaCaixa : null),
      });
      const abaCaixa = abas.abrir({ tipo: 'orq', vista: 'caixa', chave: 'orq:caixa', titulo: 'Caixa' }, { persistir: false });

      // 1) abrir conversa já acoplada foca #conversa sem criar aba stub
      const resAbrir = abas.abrir({ tipo: 'conversa', sessao: 's-acoplada', chave: 'conversa:s-acoplada', titulo: 'Chat' }, { persistir: false });
      assert.equal(resAbrir, null, 'não cria aba stub duplicada');
      assert.equal(document.activeElement, comp, 'foco foi para textarea de #conversa');
      assert.equal(abas.paineis[0].abas.length, 1);

      // 2) se uma aba de conversa veio de estado salvo, clicar/ativar foca #conversa sem trocar Caixa por stub
      const abaConvSalva = { id: 'aba-salva', chave: 'conversa:s-acoplada', tipo: 'conversa', sessao: 's-acoplada', titulo: 'Salva', suja: false };
      abas.paineis[0].abas.push(abaConvSalva);
      document.body.focus();
      abas.ativar(abaConvSalva.id, 'p1', false);
      assert.equal(abas.paineis[0].ativaId, abaCaixa.id, 'mantém vista real ativa sem card stub');
      assert.equal(document.activeElement, comp, 'foco direto em #conversa');

      // 3) montarCorpoAba nunca gera stub
      const corpo = abas.montarCorpoAba(abaConvSalva);
      assert.doesNotMatch(corpo.textContent, /Conversa aberta no painel lateral acoplado/);
    } finally {
      des();
    }
  });
});

describe('Onda 3B · 4. Mesa do Chefe mobile <= 720px', () => {
  test('CSS recolhe ajustes no topo, troca ações da fila por menu ⋯, alvos >= 44px e fontes >= 13px', () => {
    const css = lerWeb('ativos/css/lazy/mesa-chefe.css');
    const semComent = css.replace(/\/\*[\s\S]*?\*\//g, '');
    assert.match(semComent, /@media\s*\(max-width:\s*720px\)/);
    assert.match(semComent, /\.mc-bt-ajustes\s*\{[^}]*display:\s*none/);
    assert.match(semComent, /\.mc-cab-acoes\[data-aberto="1"\]\s*\{\s*display:\s*flex;/);
    assert.match(semComent, /\.mc-fila-menu-wrap\s*\{[^}]*display:\s*none/);
    assert.match(semComent, /\.mc-fila-mais\s*\{[^}]*min-width:\s*44px;[^}]*min-height:\s*44px/);
    assert.match(semComent, /\.mc-fila-menu-bt\s*\{[^}]*min-width:\s*44px;[^}]*min-height:\s*44px/);
    assert.doesNotMatch(semComent, /font-size:\s*(?:[0-9]|1[0-2])(?:\.\d+)?px\b/, 'nenhuma fonte literal < 13px');
    assert.doesNotMatch(semComent, /transition\s*:\s*[^;]*\ball\b/, 'sem transition: all');
  });

  test('botão Ajustes e menu ⋯ (Mover topo / Adiar / Descartar dúvida) funcionam e fecham com Escape', async () => {
    const des = instalarDomFalso();
    try {
      const E = await import(JS('estado.js'));
      const { ControladorMesaChefe } = await import(JS('lazy/mesa-chefe.js'));
      E.limparEstado();
      E.estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
      E.estado.areaAtiva = 'trabalho';
      E.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', papel: 'administrador' }];

      const ctrl = new ControladorMesaChefe({
        doc: document,
        g: globalThis,
        ignorarPrefs: true,
        isolarOrdem: true,
        confirmarMs: 0,
        carregarDadosFn: async () => ({
          duvidasV1: [
            { id: 1, titulo: 'D1', pergunta: 'P1?', conversa_id: 1, criada_em: 2000 },
            { id: 2, titulo: 'D2', pergunta: 'P2?', conversa_id: 2, criada_em: 1000 },
          ],
          orqEstado: { duvidas: [], conversas: [], entregas: [] },
          sessoes: new Map(),
          funcionarios: [],
          enviosV1: [],
        }),
        falarFn: async () => {},
        despacharFn: async () => 'ok',
      });
      ctrl.maosLivres = false;
      ctrl.abrir();
      await assentar(20);

      const btAj = ctrl.elRaiz.querySelector('[data-acao="mc-ajustes"]');
      const painelAj = ctrl.elRaiz.querySelector('[id="mc-ajustes-painel"]');
      const btFechar = ctrl.elRaiz.querySelector('[data-acao="mc-fechar"]');
      assert.ok(btAj && painelAj && btFechar);
      assert.match(btFechar.textContent, /Fechar/);
      assert.equal(btAj.getAttribute('aria-expanded'), 'false');
      assert.equal(painelAj.getAttribute('data-aberto'), '0');

      clicar(btAj);
      assert.equal(ctrl.ajustesAbertos, true);
      assert.equal(ctrl.elRaiz.querySelector('[data-acao="mc-ajustes"]').getAttribute('aria-expanded'), 'true');
      assert.equal(ctrl.elRaiz.querySelector('[id="mc-ajustes-painel"]').getAttribute('data-aberto'), '1');

      // Escape fecha ajustes antes de fechar a Mesa
      ctrl.tratarTecla({ key: 'Escape', preventDefault() {}, target: document.body });
      assert.equal(ctrl.aberto, true);
      assert.equal(ctrl.ajustesAbertos, false);

      // Menu ⋯ da linha da fila (adiar / descartar)
      const btMais1 = ctrl.elRaiz.querySelectorAll('[data-acao="mc-item-mais"]')[0];
      assert.ok(btMais1);
      clicar(btMais1);
      assert.equal(ctrl.menuFilaAberto, 'duvida:1');
      assert.ok(ctrl.elRaiz.querySelector('[data-acao="mc-menu-adiar"]'));
      assert.ok(ctrl.elRaiz.querySelector('[data-acao="mc-menu-descartar"]'));

      // Adiar via menu ⋯ move duvida:1 para o fim
      clicar(ctrl.elRaiz.querySelector('[data-acao="mc-menu-adiar"]'));
      assert.deepEqual(ctrl.itens.map((x) => x.chave), ['duvida:2', 'duvida:1']);

      // Descartar via menu ⋯ abre confirmação segura
      const btMaisD1 = ctrl.elRaiz.querySelectorAll('[data-acao="mc-item-mais"]').find((b) => b.getAttribute('data-fila-alvo') === 'duvida:1');
      clicar(btMaisD1);
      clicar(ctrl.elRaiz.querySelector('[data-acao="mc-menu-descartar"]'));
      assert.equal(ctrl.confirmacao.interpretacao.acao, 'descartar_duvida');
      assert.equal(ctrl.confirmacao.itemAlvo.chave, 'duvida:1');
      ctrl.fechar({ silencioso: true });
    } finally {
      des();
    }
  });
});

describe('Onda 3B · 5. Orçamento Faixa 1 e Auditoria TW-16/PS-C4', () => {
  test('Faixa 1 <= 138 KiB gz e 0 violações estáticas', () => {
    const pacote = medirPacote();
    assert.ok(pacote.gzipKiB <= 138, `Faixa 1 deve ficar <= 138 KiB gz (atual: ${pacote.gzipKiB.toFixed(2)} KiB)`);
    const aud = auditar();
    assert.equal(aud.violacoes.length, 0, `0 violações TW-16/PS-C4: ${JSON.stringify(aud.violacoes)}`);
  });
});
