// Onda 3A — Telas Técnicas (Conexões, Arquivos VPS & Visualizador, Navegador, Terminal Local & SFTP).
// Cobre os contratos estruturais e comportamentais exigidos pela revisão UX/UI.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { instalarDomFalso } from './dom-falso.mjs';

const RAIZ = join(dirname(fileURLToPath(import.meta.url)), '..');
const ATIVOS = join(RAIZ, 'crates', 'servico', 'web', 'ativos');
const JS = join(ATIVOS, 'js');
const CSS = join(ATIVOS, 'css', 'lazy');

const lerCss = (nome) => readFileSync(join(CSS, nome), 'utf8');
const lerJsLazy = (nome) => readFileSync(join(JS, 'lazy', nome), 'utf8');
const esp = (ms = 8) => new Promise((r) => setTimeout(r, ms));

function todos(el) {
  const out = [];
  const pilha = [el];
  while (pilha.length) {
    const n = pilha.shift();
    if (!n) continue;
    out.push(n);
    const filhos = n.childNodes || n.children || [];
    for (let i = 0; i < filhos.length; i++) pilha.push(filhos[i]);
  }
  return out;
}

function respostaJson(dados, status = 200) {
  const txt = JSON.stringify(dados);
  return {
    ok: status < 400,
    status,
    headers: { get: (k) => (String(k).toLowerCase() === 'content-type' ? 'application/json' : null) },
    async json() { return dados; },
    async text() { return txt; },
  };
}

function respostaTexto(corpo, ct = 'text/plain; charset=utf-8', extras = {}) {
  return {
    ok: true,
    status: 200,
    headers: { get: (k) => {
      const kl = String(k).toLowerCase();
      if (kl === 'content-type') return ct;
      return extras[kl] || null;
    } },
    async text() { return corpo; },
    async json() { return JSON.parse(corpo); },
  };
}

function comAmbiente(fn) {
  const soltar = instalarDomFalso();
  const fetchOrig = globalThis.fetch;
  const winOrig = globalThis.window;
  const navOrig = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const siOrig = globalThis.setInterval;
  globalThis.window = {
    addEventListener() {},
    removeEventListener() {},
    matchMedia: () => ({ matches: false, addEventListener() {}, removeEventListener() {} }),
  };
  globalThis.setInterval = () => 0;
  const fim = () => {
    globalThis.fetch = fetchOrig;
    globalThis.setInterval = siOrig;
    if (winOrig === undefined) delete globalThis.window;
    else globalThis.window = winOrig;
    if (navOrig) Object.defineProperty(globalThis, 'navigator', navOrig);
    soltar();
  };
  return Promise.resolve().then(fn).finally(fim);
}

// ---------- 1. CONEXÕES ----------

test('Conexões: GRUPOS_CONEXOES, trilho + select mobile sincronizados e CTA único + Conectar', async () => {
  const E = await import(join(JS, 'estado.js'));
  const { SUBVISTAS_CONEXOES, GRUPOS_CONEXOES, VistaConexoes } = await import(join(JS, 'lazy', 'conexoes.js'));

  assert.equal(GRUPOS_CONEXOES.length, 4);
  assert.deepEqual(GRUPOS_CONEXOES.map((g) => g.rotulo), ['Máquinas', 'Rede & Web', 'Apps & Cofre', 'Compute']);
  const achados = GRUPOS_CONEXOES.flatMap((g) => g.itens);
  assert.deepEqual([...achados].sort(), SUBVISTAS_CONEXOES.map((x) => x[0]).sort());

  await comAmbiente(async () => {
    E.limparEstado();
    E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
    E.estado.areaAtiva = 'a';
    E.estado.vista = 'conexoes';
    globalThis.fetch = async (u) => {
      if (String(u).startsWith('/api/v1/servidores/painel')) {
        return respostaJson({ nos: [], servidores_ssh: [], capacidades: {}, totais: { total: 0, online: 0 } });
      }
      return respostaJson({ pedidos: [] });
    };
    const raiz = document.createElement('div');
    document.body.append(raiz);
    const vc = new VistaConexoes(raiz, {});
    try {
      const trilho = raiz.querySelector('.cx-trilho');
      const sel = raiz.querySelector('.cx-subvista-sel');
      assert.ok(trilho, 'trilho horizontal existe');
      assert.ok(sel, 'select mobile existe');
      assert.equal(sel.querySelectorAll('optgroup').length, 4, '4 optgroups no select mobile');
      assert.equal(trilho.querySelectorAll('a.sub-aba').length, SUBVISTAS_CONEXOES.length, 'links sub-aba preservados');

      // CTA único primário no cabeçalho (btParear é secundário/fantasma).
      const primarios = vc.cabAcoes.querySelectorAll('button').filter((b) => (b.className || '').includes('primario'));
      assert.equal(primarios.length, 1, 'exatamente 1 botão primário');
      assert.equal(primarios[0].getAttribute('data-acao'), 'conectar-rapido');
      assert.ok(!(vc.btParear.className || '').includes('primario'), 'btParear não compete como primário');

      // Menu rápido + Conectar abre com 6 opções e fecha com Escape.
      vc.alternarMenuConectar();
      assert.equal(vc.menuConectar.hidden, false);
      assert.equal(vc.btConectar.getAttribute('aria-expanded'), 'true');
      assert.equal(vc.menuConectar.querySelectorAll('button').length, 6);
      vc.fecharMenuConectar();
      assert.equal(vc.menuConectar.hidden, true);

      // Sync bidirecional trilho <-> select + contadores.
      vc.definirSubvista('proxies', true);
      assert.equal(sel.value, 'proxies');
      vc.contadores = { conectores: 3 };
      vc.contadorColab = 2;
      vc.pintarContadores();
      assert.match(vc.optsSel.get('conectores').textContent, /\(3\)/);
      assert.match(vc.optsSel.get('colab').textContent, /\(2\)/);

      // Quando Servidores está embutido, Conectar servidor não é primário.
      vc.definirSubvista('servidores', true);
      await vc.painelSrv;
      await esp();
      const btSrvPrim = vc.boxServidores.querySelectorAll('button').filter((b) => (b.className || '').includes('primario') && /Conectar servidor/i.test(b.textContent || ''));
      assert.equal(btSrvPrim.length, 0, 'Conectar servidor embutido não compete como primário');
    } finally {
      raiz.hidden = true;
      vc.limparServidores();
      E.limparEstado();
    }
  });
});

test('Conexões: cards enxutos em Nós, Computadores, Proxies, Colab e fonte única da Extensão Chrome', async () => {
  const E = await import(join(JS, 'estado.js'));
  const { VistaNos } = await import(join(JS, 'lazy', 'nos.js'));
  const { PainelComputadores } = await import(join(JS, 'lazy', 'n4t-computadores.js'));
  const { montarPainelProxies } = await import(join(JS, 'lazy', 'proxies-painel.js'));
  const { montarPainelColab } = await import(join(JS, 'lazy', 'colab-painel.js'));

  const fonteConexoes = lerJsLazy('n4t-conexoes.js');
  assert.match(fonteConexoes, /import\s*\{[^}]*baixarPacoteExtensao[^}]*abrirPareamentoExtensao[^}]*\}\s*from\s*['"]\.\/n4t-computadores\.js['"]/, 'fonte única da Extensão Chrome');

  // CSS limpo (sem hex, sem transition: all, sem fonte < 13px).
  for (const arq of ['conexoes.css', 'colab.css', 'proxies.css']) {
    const css = lerCss(arq);
    assert.equal(/#[0-9a-f]{3,8}\b/i.test(css), false, `${arq} sem hex`);
    const semComent = css.replace(/\/\*[\s\S]*?\*\//g, '');
    assert.equal(/transition\s*:\s*all\b/i.test(semComent), false, `${arq} sem transition: all`);
    for (const m of semComent.matchAll(/font-size\s*:\s*([0-9.]+)px/gi)) {
      assert.ok(parseFloat(m[1]) >= 13, `${arq} font-size ${m[1]}px < 13px`);
    }
  }

  await comAmbiente(async () => {
    E.limparEstado();
    E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
    E.estado.areaAtiva = 'a';
    E.estado.nosSituacao = 'ok';
    E.estado.nos = [{ no: 'no-1', apelido: 'Casa', dono: 'ana', estado_conexao: 'conectado', plataforma: 'linux', versao_motor: '1.0', ultimo_sinal_em: new Date().toISOString() }];

    // Nós: card compacto com menu ⋯ + <details> Detalhes.
    const rxNos = document.createElement('div');
    document.body.append(rxNos);
    const vn = new VistaNos(rxNos, { embutida: true });
    vn.render();
    assert.ok(rxNos.querySelector('.cx-mais-menu'), 'VistaNos tem menu ⋯');
    assert.ok(rxNos.querySelector('.cx-detalhes'), 'VistaNos recolhe detalhes em <details>');
    if (vn.tiqueId) clearInterval(vn.tiqueId);

    // Computadores: guias recolhidas quando há nós conectados; abertas quando vazio.
    globalThis.fetch = async (u) => {
      const s = String(u);
      if (s.includes('/api/v1/conexoes/computadores')) {
        return respostaJson({ nos: [], navegadores: [] });
      }
      if (s.includes('/api/v1/conexoes/proxies')) {
        return respostaJson({
          itens: [
            { id: 'p1', nome: 'BR 1', esquema: 'http', host: '1.2.3.4', porta: 8080, pais: 'BR', tipo: 'residencial', estado: 'ativo', usos: [] },
            { id: 'p2', nome: 'US 2', esquema: 'socks5', host: '5.6.7.8', porta: 1080, pais: 'US', tipo: 'datacenter', estado: 'ativo', usos: [] },
          ],
          proxies: [
            { id: 'p1', nome: 'BR 1', esquema: 'http', host: '1.2.3.4', porta: 8080, pais: 'BR', tipo: 'residencial', estado: 'ativo', usos: [] },
            { id: 'p2', nome: 'US 2', esquema: 'socks5', host: '5.6.7.8', porta: 1080, pais: 'US', tipo: 'datacenter', estado: 'ativo', usos: [] },
          ],
          provedores: [{ id: 'ps', nome: 'ProxySeller' }],
        });
      }
      if (s.includes('/api/v1/conexoes/colab')) {
        return respostaJson({
          disponivel_no_servidor: true,
          cli_versao: '1.0',
          politica: { rodizio_automatico: true },
          contas: [{ id: 'c1', apelido: 'Principal', perfil_slug: 'main', estado: 'ativa', cu_saldo: 120, cu_taxa_hora: 2 }],
          sessoes_ativas: [],
          execucoes_recentes: [
            { id: 'e1', estado: 'rodando', acelerador: 'T4', conta_id: 'c1', iniciado_em: new Date().toISOString() },
            { id: 'e2', estado: 'falhou', acelerador: 'A100', conta_id: 'c1', iniciado_em: new Date().toISOString(), erro: 'OOM' },
            { id: 'e3', estado: 'concluida', acelerador: 'T4', conta_id: 'c1', iniciado_em: new Date().toISOString() },
          ],
          padroes: [],
        });
      }
      return respostaJson({});
    };

    const pc = new PainelComputadores({});
    pc.rec.dados = { resumo_desktop: { nos: [] } };
    pc.rec.estado = 'ok';
    pc.rec.carregado = true;
    const elCompVazio = pc.secaoGuia(false);
    assert.equal(elCompVazio.querySelector('.n4t-comp-guia-det'), null, 'guia aberta sem nós conectados');
    const elCompCheio = pc.secaoGuia(true);
    const guiaDet = elCompCheio.querySelector('.n4t-comp-guia-det');
    assert.ok(guiaDet && !guiaDet.open, 'guia recolhida em <details> quando há nós');
    const cardComp = pc.secaoComputadores({ nos: [{ id: 'd1', no: 'd1', nome: 'PC Leo', online: true, estado: 'online', ultimo_contato: new Date().toISOString() }] }, Date.now());
    assert.ok(cardComp.querySelector('.n4t-comp-detalhes'), 'metadados do nó recolhidos em <details>');

    // Proxies: filtros aparecem com >= 2 itens; card compacto com menu ⋯ + <details>.
    const rxPx = document.createElement('div');
    document.body.append(rxPx);
    const instPx = montarPainelProxies(rxPx);
    await instPx.recarregar();
    await esp();
    assert.ok(rxPx.querySelector('.px-filtro-busca'), 'barra de filtros visível com 2 proxies');
    assert.ok(rxPx.querySelector('.px-mais-menu'), 'card proxy tem menu ⋯');
    assert.ok(rxPx.querySelector('.px-detalhes'), 'card proxy recolhe detalhes');
    instPx.destruir();

    // Colab: card compacto (1 ação primária + ⋯ + <details>) e chips de filtro em Execuções recentes.
    const rxClb = document.createElement('div');
    document.body.append(rxClb);
    const instClb = montarPainelColab(rxClb, {});
    await instClb.recarregar();
    await esp();
    const cardClb = rxClb.querySelector('.clb-conta');
    assert.ok(cardClb, 'card colab renderizado');
    assert.equal(cardClb.querySelector('.clb-acoes').querySelectorAll('button').filter((b) => (b.className || '').includes('primario')).length, 1);
    assert.ok(cardClb.querySelector('.clb-mais-menu'), 'card colab tem menu ⋯');
    assert.ok(cardClb.querySelector('.clb-detalhes'), 'card colab recolhe detalhes');
    const chipsExec = rxClb.querySelectorAll('button').filter((b) => String(b.getAttribute('data-acao') || '').startsWith('colab-filtro-'));
    assert.equal(chipsExec.length, 3, 'chips Todas/Ativas/Erros em Execuções recentes');
    instClb.destruir();
    E.limparEstado();
  });
});

// ---------- 2. ARQUIVOS VPS & VISUALIZADOR ----------

test('Arquivos VPS: patch incremental preserva <video>/<iframe>/código ao abrir menu ⋯ ou clicar linha', async () => {
  const E = await import(join(JS, 'estado.js'));
  const { VisualizadorArquivo } = await import(join(JS, 'lazy', 'arquivos-vis.js'));

  const cssArq = lerCss('arquivos.css');
  for (const cls of ['.vis-cod-wrap', '.vis-cod-grade', '.vis-cod-linha', '.vis-cod-txt']) {
    const re = new RegExp(`^\\s*\\${cls}\\s*\\{`, 'm');
    assert.equal(re.test(cssArq), false, `arquivos.css não deve duplicar ${cls}`);
  }
  assert.equal(/^\s*\.vis-cod-num\s*\{/m.test(cssArq.replace(/@media[\s\S]*?\n\}/g, '')), false, 'arquivos.css não duplica .vis-cod-num fora de @media');

  await comAmbiente(async () => {
    E.limparEstado();
    E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
    E.estado.areaAtiva = 'a';

    // Vídeo: <video> sobrevive ao toggle de menu ⋯.
    const rxVid = document.createElement('div');
    document.body.append(rxVid);
    const vv = new VisualizadorArquivo(rxVid, { area: 'a', caminho: 'clip.mp4', nome: 'clip.mp4' });
    vv.carregando = false;
    vv.tipo = 'video';
    vv.render();
    const vidAntes = rxVid.querySelector('video');
    assert.ok(vidAntes, '<video> criado');
    vv.alternarMenu();
    assert.equal(vv.menuAberto, true);
    assert.strictEqual(rxVid.querySelector('video'), vidAntes, 'menu ⋯ NÃO destrói <video>');
    vv.fecharMenu();
    assert.strictEqual(rxVid.querySelector('video'), vidAntes, 'fechar menu NÃO destrói <video>');
    vv.destruir();

    // HTML preview: <iframe> sobrevive ao toggle de menu ⋯.
    const rxHtml = document.createElement('div');
    document.body.append(rxHtml);
    const vh = new VisualizadorArquivo(rxHtml, { area: 'a', caminho: 'demo.html', nome: 'demo.html' });
    vh.carregando = false;
    vh.tipo = 'html';
    vh.modo = 'previa';
    vh.render();
    const ifrAntes = rxHtml.querySelector('iframe');
    assert.ok(ifrAntes, '<iframe> criado');
    vh.alternarMenu();
    assert.strictEqual(rxHtml.querySelector('iframe'), ifrAntes, 'menu ⋯ NÃO destrói <iframe>');
    vh.fecharMenu();
    vh.destruir();

    // Código: menu ⋯ e seleção de linha NÃO recriam .vis-cod-grade.
    const rxCod = document.createElement('div');
    document.body.append(rxCod);
    const vc = new VisualizadorArquivo(rxCod, { area: 'a', caminho: 'app.js', nome: 'app.js' });
    vc.carregando = false;
    vc.tipo = 'texto';
    vc.modo = 'codigo';
    vc.conteudoDisco = 'const a = 1;\nconst b = 2;\nconst c = 3;\n';
    vc.metaTexto = { tamanho: vc.conteudoDisco.length, somente_leitura: false };
    vc.render();
    const gradeAntes = rxCod.querySelector('.vis-cod-grade');
    assert.ok(gradeAntes, '.vis-cod-grade criado');
    vc.alternarMenu();
    assert.strictEqual(rxCod.querySelector('.vis-cod-grade'), gradeAntes, 'menu ⋯ NÃO re-tokeniza código');
    const btL2 = rxCod.querySelectorAll('.vis-cod-num').find((b) => (b.textContent || '').trim() === '2');
    assert.ok(btL2, 'botão linha 2 encontrado');
    btL2.dispatch('click');
    assert.strictEqual(rxCod.querySelector('.vis-cod-grade'), gradeAntes, 'clicar linha NÃO re-tokeniza código');
    assert.equal(vc.faixaLinha && vc.faixaLinha.inicio, 2);
    vc.fecharMenu();
    vc.destruir();
    E.limparEstado();
  });
});

test('Arquivos VPS: virtualização > 600 linhas, busca no arquivo inteiro, M-73 global e editor L:C + Tab', async () => {
  const E = await import(join(JS, 'estado.js'));
  const { LIMIAR_VIRTUAL_LINHAS, JANELA_VIRTUAL_LINHAS, calcularJanelaVirtual } = await import(join(JS, 'lazy', 'realce-codigo.js'));
  const { VisualizadorArquivo } = await import(join(JS, 'lazy', 'arquivos-vis.js'));

  assert.equal(LIMIAR_VIRTUAL_LINHAS, 600);
  assert.equal(JANELA_VIRTUAL_LINHAS, 200);
  assert.deepEqual(calcularJanelaVirtual(-50, 1000, 200), { ini: 0, fim: 200, total: 1000, virtual: true });
  assert.deepEqual(calcularJanelaVirtual(950, 1000, 200), { ini: 800, fim: 1000, total: 1000, virtual: true });

  await comAmbiente(async () => {
    E.limparEstado();
    E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
    E.estado.areaAtiva = 'a';

    const linhas = Array.from({ length: 1000 }, (_, i) => {
      if (i === 750) return 'const ALVO_DISTANTE = 42;\u200B';
      return `const linha_${i + 1} = ${i + 1};`;
    });
    const rx = document.createElement('div');
    document.body.append(rx);
    const v = new VisualizadorArquivo(rx, { area: 'a', caminho: 'grande.js', nome: 'grande.js' });
    v.carregando = false;
    v.tipo = 'texto';
    v.modo = 'codigo';
    v.conteudoDisco = linhas.join('\n');
    v.metaTexto = { tamanho: v.conteudoDisco.length, somente_leitura: false };
    v.render();

    const wrap = rx.querySelector('.vis-cod-wrap');
    assert.equal(wrap.getAttribute('data-virtual'), '1', 'arquivo de 1000 linhas virtualiza');
    assert.equal(rx.querySelectorAll('.vis-cod-linha').length, 200, 'renderiza janela de 200 linhas');
    const bar = rx.querySelector('.vis-cod-janela-bar');
    assert.ok(bar && !bar.hidden, 'barra de navegação de janela visível');
    assert.ok(rx.querySelector('.arq-faixa-m73') || todos(rx).some((el) => /oculto/i.test(el.textContent || '')), 'M-73 detecta caractere oculto além da linha 600');

    // Avançar janela.
    const btProx = bar.querySelectorAll('button').find((b) => /Próximas/i.test(b.textContent || ''));
    assert.ok(btProx, 'botão Próximas presente');
    btProx.dispatch('click');
    assert.equal(Number(wrap.getAttribute('data-janela-ini')), 201);

    // Buscar termo distante pula janela automaticamente.
    const inpBusca = rx.querySelector('.cod-busca-inp');
    assert.ok(inpBusca, 'campo de busca presente');
    inpBusca.value = 'ALVO_DISTANTE';
    inpBusca.dispatch('input');
    assert.ok(Number(wrap.getAttribute('data-janela-ini')) <= 751 && Number(wrap.getAttribute('data-janela-fim')) >= 751, 'busca pula janela até linha 751');

    // Mostrar todas desativa virtualização.
    const btTodas = bar.querySelectorAll('button').find((b) => /Mostrar todas/i.test(b.textContent || ''));
    assert.ok(btTodas, 'botão Mostrar todas presente');
    btTodas.dispatch('click');
    assert.equal(rx.querySelectorAll('.vis-cod-linha').length, 1000, 'Mostrar todas renderiza 1000 linhas');

    // Editor: indicador L:C e Tab / Shift+Tab.
    v.modo = 'editar';
    v.rascunho = 'um\ndois';
    v.conteudoDisco = 'um\ndois';
    v.render();
    const pos = rx.querySelector('[data-editor-pos="1"]');
    const ta = rx.querySelector('textarea');
    assert.ok(pos && ta, 'editor tem indicador L:C e textarea');
    ta.selectionStart = 5;
    ta.selectionEnd = 5;
    ta.setSelectionRange = (s, e) => { ta.selectionStart = s; ta.selectionEnd = e; };
    ta.dispatch('keyup');
    assert.equal(pos.textContent, 'L2:C3');
    ta.selectionStart = 3;
    ta.selectionEnd = 3;
    ta.dispatch('keydown', { key: 'Tab', shiftKey: false, preventDefault() {} });
    assert.equal(ta.value, 'um\n  dois');
    ta.dispatch('keydown', { key: 'Tab', shiftKey: true, preventDefault() {} });
    assert.equal(ta.value, 'um\ndois');

    v.destruir();
    E.limparEstado();
  });
});

test('Árvore VPS (teclado ↑/↓/→/← + menu contexto) e Visualizador modal (Copiar Markdown + swipe único)', async () => {
  const E = await import(join(JS, 'estado.js'));
  const { ArvoreVps } = await import(join(JS, 'lazy', 'arvore-vps.js'));
  const { abrirVisualizador } = await import(join(JS, 'lazy', 'visualizador.js'));

  const fonteViz = lerJsLazy('visualizador.js');
  const ocorrenciasSwipe = (fonteViz.match(/let swipeInicio = null;/g) || []).length;
  assert.equal(ocorrenciasSwipe, 1, 'swipe registrado uma única vez (não dentro de ir())');

  await comAmbiente(async () => {
    E.limparEstado();
    E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
    E.estado.areaAtiva = 'a';
    const rx = document.createElement('div');
    document.body.append(rx);
    const arv = new ArvoreVps(rx, { area: 'a', aoAbrirArquivo() {} });
    arv.estadoRaiz = 'ok';
    arv.cachePastas.set('', {
      itens: [
        { caminho: 'docs', nome: 'docs', tipo: 'pasta' },
        { caminho: 'readme.md', nome: 'readme.md', tipo: 'arquivo' },
      ],
      truncado: false,
      total: 2,
    });
    arv.cachePastas.set('docs', {
      itens: [{ caminho: 'docs/guia.md', nome: 'guia.md', tipo: 'arquivo' }],
      truncado: false,
      total: 1,
    });
    arv.expandidas.add('docs');
    arv.render();
    const bts = rx.querySelectorAll('button').filter((b) => (b.className || '').includes('arvore-item'));
    assert.ok(bts.length >= 3, 'itens da árvore renderizados');
    let focado = null;
    for (const b of bts) b.focus = () => { focado = b; };
    bts[0].dispatch('keydown', { key: 'ArrowRight', preventDefault() {} });
    assert.strictEqual(focado, bts[1], 'ArrowRight em pasta aberta entra no filho');
    bts[1].dispatch('keydown', { key: 'ArrowLeft', preventDefault() {} });
    assert.strictEqual(focado, bts[0], 'ArrowLeft em filho volta para a pasta pai');
    bts[0].dispatch('keydown', { key: 'End', preventDefault() {} });
    assert.strictEqual(focado, bts[bts.length - 1], 'End foca último item');
    bts[bts.length - 1].dispatch('keydown', { key: 'Home', preventDefault() {} });
    assert.strictEqual(focado, bts[0], 'Home foca primeiro item');

    // Menu de contexto da árvore: Escape fecha e devolve foco à origem.
    let focoOrigem = false;
    const origem = { focus: () => { focoOrigem = true; }, getBoundingClientRect: () => ({ left: 10, bottom: 20 }) };
    const liItem = rx.querySelector('li') || rx;
    arv.abrirMenuContexto({ caminho: 'readme.md', nome: 'readme.md', tipo: 'arquivo' }, liItem, origem);
    const menu = document.body.querySelector('.arvore-ctx-menu') || rx.querySelector('.arvore-ctx-menu');
    assert.ok(menu, 'menu contexto aberto');
    menu.dispatch('keydown', { key: 'Escape', preventDefault() {} });
    assert.equal(focoOrigem, true, 'Escape devolve foco para botão de origem');
    arv.destruir();

    // Visualizador modal: Copiar Markdown + swipe horizontal >= 56 px.
    const dlgMd = abrirVisualizador([
      {
        nome: 'notas.md',
        tipo: 'markdown',
        lerTexto: async () => ({ texto: '# Oi', eof: true, etag: '1' }),
      },
      {
        nome: 'foto.png',
        tipo: 'imagem',
        url: 'https://exemplo.teste/foto.png',
      },
    ], 0);
    await esp(15);
    const btMd = todos(dlgMd).find((el) => el.getAttribute && el.getAttribute('data-acao') === 'vz-copiar');
    assert.ok(btMd && /Copiar Markdown/i.test(btMd.textContent || ''), 'botão Copiar Markdown presente');
    const palco = dlgMd.querySelector('.vz-palco');
    palco.dispatch('pointerdown', { pointerType: 'touch', clientX: 200, clientY: 100 });
    palco.dispatch('pointerup', { pointerType: 'touch', clientX: 100, clientY: 105 });
    await esp();
    assert.match(dlgMd.querySelector('.vz-contador').textContent, /2\s+de\s+2/, 'swipe esquerdo avança item');
    dlgMd.close();
  });
});

// ---------- 3. NAVEGADOR ----------

test('Navegador: barra única mobile (menu-mais) e clique direito com coordenadas reais + long-press', async () => {
  const E = await import(join(JS, 'estado.js'));
  const { AbaNavegador } = await import(join(JS, 'lazy', 'navegador-aba.js'));

  const cssNav = lerCss('navegador.css');
  assert.match(cssNav, /@media\s*\(\s*max-width\s*:\s*720px\s*\)[\s\S]*\.nav-controles/, 'navegador.css colapsa controles no mobile');
  assert.equal(/document\.querySelector\(\s*['"]dialog\[open\]['"]\s*\)\?\.close/.test(lerJsLazy('navegador-aba.js')), false, 'fallback copy fecha ref própria dlg');

  await comAmbiente(async () => {
    E.limparEstado();
    E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
    E.estado.areaAtiva = 'a';
    const rx = document.createElement('div');
    document.body.append(rx);
    const nav = new AbaNavegador({ id: 'nav-1' }, rx, 'a', {});
    nav.modo = 'assumir';
    nav.abaRemotaId = 'rem-1';
    nav.viewW = 1000;
    nav.viewH = 800;
    nav.canvas.getBoundingClientRect = () => ({ left: 0, top: 0, width: 1000, height: 800 });

    const enviados = [];
    nav.filaEntrada.enfileirar = (ev) => enviados.push(ev);

    // Toggle menu ⋯ mobile.
    assert.equal(nav.el.getAttribute('data-nav-menu-aberto'), '0');
    const btMais = rx.querySelector('[data-nav-acao="menu-mais"]');
    assert.ok(btMais, 'botão menu-mais existe');
    btMais.dispatch('click');
    assert.equal(nav.el.getAttribute('data-nav-menu-aberto'), '1');
    btMais.dispatch('click');
    assert.equal(nav.el.getAttribute('data-nav-menu-aberto'), '0');

    // Clique direito armado usa coordenada real do próximo pointerdown (não 500,400).
    nav.definirCliqueDireitoArmado(true);
    assert.equal(nav.canvas.getAttribute('data-clique-dir'), '1');
    nav.canvas.dispatch('pointerdown', { pointerType: 'touch', clientX: 180, clientY: 220, preventDefault() {} });
    const evsDir = enviados.filter((e) => e.tipo === 'mouse' && e.botao === 'direito');
    assert.equal(evsDir.length, 2, 'pressionar + soltar direito enviados');
    assert.equal(evsDir[0].x, 180);
    assert.equal(evsDir[0].y, 220);
    assert.equal(nav.cliqueDireitoArmado, false, 'desarma após disparo');

    // Long-press touch de 500ms dispara clique direito no ponto real e cancela ao mover > 10px.
    enviados.length = 0;
    nav.canvas.dispatch('pointerdown', { pointerType: 'touch', clientX: 300, clientY: 400 });
    nav.canvas.dispatch('pointermove', { pointerType: 'touch', clientX: 340, clientY: 400 });
    await esp(540);
    assert.equal(enviados.filter((e) => e.tipo === 'mouse' && e.botao === 'direito').length, 0, 'arrasto > 10px cancela long-press');

    enviados.length = 0;
    nav.canvas.dispatch('pointerdown', { pointerType: 'touch', clientX: 250, clientY: 310 });
    await esp(540);
    const lp = enviados.filter((e) => e.tipo === 'mouse' && e.botao === 'direito');
    assert.equal(lp.length, 2, 'long-press 500ms dispara clique direito');
    assert.equal(lp[0].x, 250);
    assert.equal(lp[0].y, 310);

    nav.destruir();
    E.limparEstado();
  });
});

// ---------- 4. TERMINAL LOCAL & SFTP ----------

test('Terminal Local: confirmarColagemSegura, Ir ao fim, Ctrl sticky e medição real de célula', async () => {
  const E = await import(join(JS, 'estado.js'));
  const { converterTeclaCtrl, colagemExigeConfirmacao, AbaTerminal } = await import(join(JS, 'lazy', 'terminal-aba.js'));

  assert.equal(converterTeclaCtrl('c'), '\x03');
  assert.equal(converterTeclaCtrl('L'), '\x0c');
  assert.equal(colagemExigeConfirmacao('ls -la'), false);
  assert.equal(colagemExigeConfirmacao('echo 1\necho 2'), true);
  assert.equal(colagemExigeConfirmacao('sudo apt update'), true);
  assert.equal(colagemExigeConfirmacao('rm -rf /tmp/x'), true);
  assert.equal(colagemExigeConfirmacao('echo ok', 1), true);

  await comAmbiente(async () => {
    E.limparEstado();
    E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
    E.estado.areaAtiva = 'a';
    const rx = document.createElement('div');
    document.body.append(rx);
    const term = new AbaTerminal({ id: 'term-1' }, rx, 'a', {});
    term.estado = 'ativo';
    term.sessaoId = 's1';
    const enviado = [];
    term.enviarDados = async (t) => { enviado.push(t); return true; };

    // Colagem segura: cancelada não envia; confirmada envia.
    const promCancel = term.colarSeguro('rm -rf /tmp/teste');
    await esp();
    const dlgC = document.body.querySelectorAll('dialog[open]').at(-1);
    assert.ok(dlgC, 'diálogo de colagem segura aberto');
    dlgC.querySelectorAll('button').find((b) => /Cancelar/i.test(b.textContent || '')).dispatch('click');
    assert.equal(await promCancel, false);
    assert.deepEqual(enviado, []);

    const promOk = term.colarSeguro('sudo ls');
    await esp();
    const dlgO = document.body.querySelectorAll('dialog[open]').at(-1);
    dlgO.querySelector('[data-confirmar]').dispatch('click');
    assert.equal(await promOk, true);
    assert.deepEqual(enviado, ['sudo ls']);

    // Ir ao fim + trava de auto-scroll.
    term.saida.scrollHeight = 1000;
    term.saida.clientHeight = 300;
    term.saida.scrollTop = 100;
    term.saida.dispatch('scroll');
    const btIrFim = rx.querySelector('[data-term-acao="ir-fim"]');
    assert.ok(btIrFim && !btIrFim.hidden, 'pílula Ir ao fim aparece ao rolar pra cima');
    btIrFim.dispatch('click');
    assert.equal(term.saida.scrollTop, 1000);
    assert.equal(btIrFim.hidden, true);

    // Ctrl sticky na barra mobile converte próxima tecla e desarma.
    const btCtrl = rx.querySelector('[data-tecla-ctrl="1"]');
    assert.ok(btCtrl, 'botão Ctrl sticky existe');
    btCtrl.dispatch('click');
    assert.equal(btCtrl.getAttribute('aria-pressed'), 'true');
    enviado.length = 0;
    term.campoEntrada.value = 'c';
    term.campoEntrada.dispatch('input');
    assert.deepEqual(enviado, ['\x03']);
    assert.equal(btCtrl.getAttribute('aria-pressed'), 'false');

    // Medição real de célula sem estilo inline.
    term.palco.getBoundingClientRect = () => ({ width: 828, height: 504 });
    term.sondaCelula.getBoundingClientRect = () => ({ width: 100, height: 20 });
    assert.deepEqual(term.calcularColsRows(), { cols: 80, rows: 24 });

    term.destruir();
    E.limparEstado();
  });
});

test('SFTP: colunas data-col, 1 ação primária + menu ⋯ e cards 2 linhas em <= 720 px', async () => {
  const { montarNavegadorSftp } = await import(join(JS, 'lazy', 'servidores-sftp.js'));
  const cssSrv = lerCss('servidores.css');
  assert.match(cssSrv, /@media\s*\(\s*max-width\s*:\s*720px\s*\)[\s\S]*\.srv-sftp-tabela/, 'CSS SFTP mobile presente');
  assert.match(cssSrv, /min-height\s*:\s*44px/, 'alvo >= 44px no mobile SFTP');

  await comAmbiente(async () => {
    const E = await import(join(JS, 'estado.js'));
    E.limparEstado();
    E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
    E.estado.areaAtiva = 'a';
    const rx = document.createElement('div');
    document.body.append(rx);
    const sftp = montarNavegadorSftp(rx, {
      servidor: { id: 'srv_1', nome: 'vps', estado_conexao: 'online', permissao_efetiva: 'operar' },
      api: {
        urlBaixarArquivo: () => '/api/v1/servidores/srv_1/sftp/baixar?caminho=%2Fsrv',
        listarArquivos: async () => ({
          dados: {
            caminho: '/srv',
            proximo_cursor: '',
            itens: [{ nome: 'app.log', tipo: 'arquivo', permissoes: '0644', tamanho: 1024, modificado_em: new Date().toISOString() }],
          },
        }),
      },
    });
    if (sftp && typeof sftp.carregar === 'function') await sftp.carregar('/srv');
    await esp(20);
    const tbody = rx.querySelector('tbody');
    const tr = tbody && tbody.querySelector('tr');
    assert.ok(tr, 'linha SFTP renderizada');
    for (const col of ['nome', 'perm', 'tam', 'mod', 'acoes']) {
      assert.ok(tr.querySelector(`[data-col="${col}"]`), `data-col="${col}" presente`);
    }
    assert.ok(tr.querySelector('.srv-mais'), 'ações secundárias recolhidas em menu ⋯');
    if (sftp && typeof sftp.destruir === 'function') sftp.destruir();
    E.limparEstado();
  });
});
