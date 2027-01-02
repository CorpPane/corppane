// Testes unitários da Onda 1A — Núcleo Diário (Casca & Mobile, Caixa, Por ti, Conversas).
// Execução: node --test --test-force-exit portal-testes/onda1-nucleo.test.mjs

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { instalarDomFalso } from './dom-falso.mjs';

const RAIZ = join(dirname(fileURLToPath(import.meta.url)), '..');
const WEB = join(RAIZ, 'crates', 'servico', 'web');
const JS = (rel) => new URL(`../crates/servico/web/ativos/js/${rel}`, import.meta.url).href;
const lerWeb = (rel) => readFileSync(join(WEB, rel), 'utf8');

function clicar(el) {
  assert.ok(el, 'elemento para clicar deve existir');
  el.dispatch('click');
}

describe('Onda 1A · 1. Casca & Mobile', () => {
  test('1 sino unificado (bt-sino usa contador neutro), hambúrguer em bt-mob-menu e Mais na barra mobile', () => {
    const html = lerWeb('index.html');
    assert.match(html, /id="bt-mob-menu"[\s\S]*?mob-menu-ico/, 'bt-mob-menu tem ícone de menu/hambúrguer');
    assert.match(html, /id="bt-sino"[^>]*href="\/por-ti\/avisos"/, 'bt-sino mantém link /por-ti/avisos');
    assert.match(html, /class="contador-aba sino-cont" id="contador-sino"/, 'contador-sino não compete com contador-vez amarelo de Por ti');
    assert.match(html, /id="mob-nav-mesa"[\s\S]*?<span>Mais<\/span>/, 'barra mobile evoluiu Mesa -> Mais');
    assert.match(html, /id="folha-mais"/, 'folha-mais existe no DOM');
  });

  test('dialogos.js: toasts com limite de 3, fechar, pausa no hover e saída suave .saindo 160ms', async () => {
    const des = instalarDomFalso();
    try {
      const caixa = document.createElement('div');
      caixa.id = 'avisos';
      document.body.append(caixa);
      const { avisar } = await import(JS('dialogos.js'));
      avisar('Um');
      avisar('Dois');
      avisar('Três');
      const quarto = avisar('Quatro');
      assert.equal(caixa.children.length, 3, 'limite máximo de 3 toasts empilhados');
      assert.ok(quarto.querySelector('[data-acao="fechar-aviso"]'), 'botão fechar presente');
      clicar(quarto.querySelector('[data-acao="fechar-aviso"]'));
      assert.ok(quarto.classList.contains('saindo'), 'classe .saindo aplicada antes de remover');
      assert.ok(quarto.isConnected, 'não remove seco antes dos 160ms');
      await new Promise((r) => setTimeout(r, 190));
      assert.equal(quarto.isConnected, false, 'removido após transição .saindo');
    } finally {
      des();
    }
  });

  test('atalhos-folha.js: lista atalhos principais e abre sheet Mais mobile', async () => {
    const des = instalarDomFalso();
    try {
      const folha = document.createElement('aside');
      folha.id = 'folha-mais';
      folha.hidden = true;
      const veu = document.createElement('div');
      veu.id = 'folha-abas-veu';
      veu.hidden = true;
      const bt = document.createElement('button');
      bt.id = 'mob-nav-mesa';
      document.body.append(veu, folha, bt);

      const m = await import(JS('lazy/atalhos-folha.js'));
      const teclas = m.ATALHOS_CATALOGO.map((x) => x[0]).join(' ');
      for (const k of ['Ctrl+K', 'Ctrl+B', 'Ctrl+\\', 'Alt+T', 'Alt+\\', 'Ctrl+1..9', 'j / k', '?']) {
        assert.ok(teclas.includes(k), `atalho ${k} presente`);
      }
      const navegou = [];
      m.abrirFolhaMaisMobile({ aoNavegar: (v) => navegou.push(v), aoAlternarPainelLat: () => {}, aoAtalhos: () => {} });
      assert.equal(folha.hidden, false);
      clicar(folha.querySelector('[data-mais-item="subir"]'));
      assert.deepEqual(navegou, ['subir']);
    } finally {
      des();
    }
  });

  test('main.js: importa lazy/atalhos-folha.js e trata atalho ? fora de campos', () => {
    const main = lerWeb('ativos/js/main.js');
    assert.match(main, /import\('\.\/lazy\/atalhos-folha\.js'\)/);
    assert.match(main, /e\.key === '\?'/);
  });
});

describe('Onda 1A · 2. Caixa', () => {
  test('resumoAjustesRoteador retorna forma curta "Roteador: JEV · Auto" e preserva detalhe completo', async () => {
    const { normalizarOpcoesRoteador, resumoAjustesRoteador } = await import(JS('lazy/caixa-orq.js'));
    const ops = normalizarOpcoesRoteador(null);
    const r = resumoAjustesRoteador({
      eu: { modelo: 'jev', esforco: 'low', considerar_abertas: false, entrega_servidor: true, permissao: 'auto' },
      roteador: { ligado: true },
    }, ops);
    assert.equal(r.texto, 'Roteador: JEV · Auto');
    assert.match(r.detalhe, /só as do orquestrador/);
    assert.match(r.detalhe, /entrega sem a janela/);
  });

  test('caixa-quadro.js: barra fina 5 passos sem rótulos e abas de 1 raia no mobile <= 430px', () => {
    const js = lerWeb('ativos/js/lazy/caixa-quadro.js');
    const css = lerWeb('ativos/css/lazy/caixa-quadro.css');
    assert.match(js, /quadro-prog-seg/);
    assert.match(js, /quadro-raias-abas/);
    assert.match(js, /data-acao': 'quadro-mais'/);
    assert.match(css, /@media \(max-width: 430px\)/);
    assert.match(css, /\.quadro-raia:not\(\[data-ativa="1"\]\)/);
  });

  test('caixa-orq.js: descartarItem usa saída animada e toast Desfazer (5s) sem POST imediato', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    try {
      const caixaAvisos = document.createElement('div');
      caixaAvisos.id = 'avisos';
      document.body.append(caixaAvisos);
      const { estado, limparEstado } = await import(JS('estado.js'));
      const { VistaCaixa } = await import(JS('caixa.js'));
      const { ligarCaixaOrq } = await import(JS('lazy/caixa-orq.js'));
      limparEstado();
      const origExec = VistaCaixa.prototype.n3aFaz;
      VistaCaixa.prototype.n3aFaz = function (fn) {
        if (!this.caixaOrq) ligarCaixaOrq(this, { prepararBase: async (_v, c) => c, enviadoBase: () => {} });
        return Promise.resolve(fn({}));
      };
      let descartou = 0;
      estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.areaAtiva = 'trabalho';
      estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: false, arquivada: false }];
      estado.nos = [];
      globalThis.fetch = async (url) => {
        const u = String(url);
        if (u.includes('/descartar')) descartou++;
        const body = u.includes('/api/orq/estado')
          ? { eu: { modelo: 'jev', permissao: 'auto' }, roteador: { ligado: true }, itens: [{ id: 901, estado: 'erro', texto: 'Falha teste', erro: 'boom' }] }
          : u.includes('/api/orq/equipe')
            ? { funcionarios: [{ id: 1, slug: 'dev', nome: 'Dev', ativo: true }] }
            : {};
        return { ok: true, status: 200, headers: new Headers({ 'content-type': 'application/json' }), json: async () => body };
      };
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const vc = new VistaCaixa(raiz, { aoRecarregar() {}, aoIrMaquinas() {}, aoParear() {}, aoVerConversas() {} });
      vc.render();
      ligarCaixaOrq(vc, { prepararBase: async (_v, c) => c, enviadoBase: () => {} });
      await vc.caixaOrq.carregarDados(true);
      assert.equal(vc.btOpcoes.getAttribute('data-auto-chip'), '1', 'chip @auto ativo no modo roteado');

      vc.caixaOrq.descartarItem(901);
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(descartou, 0, 'não envia POST antes da janela de Desfazer');
      assert.equal(vc.caixaOrq.elementos.listaItens.querySelector('[data-orq-item="901"]'), null, 'removido otimisticamente');
      const btDesf = caixaAvisos.querySelector('[data-acao="aviso-acao"]');
      assert.ok(btDesf && btDesf.textContent === 'Desfazer', 'toast exibe botão Desfazer');
      clicar(btDesf);
      assert.equal(descartou, 0, 'Desfazer cancela descarte');
      assert.ok(vc.caixaOrq.elementos.listaItens.querySelector('[data-orq-item="901"]'), 'item restaurado após Desfazer');
      vc.caixaOrq.zerar();
      VistaCaixa.prototype.n3aFaz = origExec;
    } finally {
      globalThis.fetch = fetchOrig;
      des();
    }
  });
});

describe('Onda 1A · 3. Por ti', () => {
  test('n3a-porti.js fatiado <= 28 KiB gz com submódulos alcançáveis', () => {
    const gz = gzipSync(readFileSync(join(WEB, 'ativos/js/lazy/n3a-porti.js')), { level: 9 }).length;
    assert.ok(gz <= 28 * 1024, `n3a-porti.js deve ser <= 28 KiB gz (atual: ${(gz / 1024).toFixed(2)} KiB)`);
    const src = lerWeb('ativos/js/lazy/n3a-porti.js');
    assert.match(src, /\.\/n3a-porti-avisos\.js/);
    assert.match(src, /\.\/n3a-porti-acoes\.js/);
  });

  test('VistaPorTi: 4 grupos primários (Ações, Paradas, Avisos, Histórico) + subfiltros em chips', async () => {
    const des = instalarDomFalso();
    try {
      const { VistaPorTi } = await import(JS('lazy/vista-porti.js'));
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const vp = new VistaPorTi(raiz, { aoRecarregar: () => {} });
      const tabs = raiz.querySelector('.sub-abas.porti-abas').querySelectorAll('.sub-aba');
      assert.equal(tabs.length, 4, 'exatamente 4 sub-abas primárias');
      assert.deepEqual(tabs.map((t) => t.getAttribute('data-subvista')), ['tudo', 'paradas', 'avisos', 'respondidas']);
      const subfiltros = raiz.querySelector('.porti-subfiltros');
      assert.ok(subfiltros.querySelector('[data-subvista-chip="permissoes"]'));
      assert.ok(subfiltros.querySelector('[data-subvista-chip="entregaveis"]'));
      vp.definirSubvista('envios');
      assert.equal(vp.abas.get('respondidas').bt.getAttribute('aria-selected'), 'true', 'envios pertence ao grupo Histórico');
      assert.ok(subfiltros.querySelector('[data-subvista-chip="envios"]'));
    } finally {
      des();
    }
  });

  test('permissao.js: details recolhido por padrão e open automático em fora_da_pasta ou caractere invisível (S-24)', async () => {
    const des = instalarDomFalso();
    try {
      const { criarCartaoPermissao } = await import(JS('permissao.js'));
      const { limparEstado } = await import(JS('estado.js'));
      limparEstado();
      const base = {
        pedido: 'p1', sessao: 's1', no: 'n1', turno: 't1', chamada: 'c1', tipo_ferramenta: 'shell',
        titulo: 'Rodar build', conteudo_cru: 'echo linha1\necho linha2\necho linha3',
        caminhos: [], fora_da_pasta: false, opcoes: [], vence_em: new Date(Date.now() + 60000).toISOString(),
        sinais_texto: [], mascarado: false,
      };
      const regComum = { p: base, situacao: 'pendente', recusadas: new Set() };
      const cardComum = criarCartaoPermissao(regComum, 'porti');
      assert.equal(Boolean(cardComum.querySelector('details.cru-det').open), false, 'recolhido por padrão');
      assert.ok(cardComum.querySelector('pre.cru-preview'), 'preview de 2 linhas visível');

      const regFora = { p: { ...base, pedido: 'p2', fora_da_pasta: true }, situacao: 'pendente', recusadas: new Set() };
      const cardFora = criarCartaoPermissao(regFora, 'porti');
      assert.equal(Boolean(cardFora.querySelector('details.cru-det').open), true, 'open quando fora_da_pasta === true');

      const regInv = { p: { ...base, pedido: 'p3', conteudo_cru: 'echo \u200Boi' }, situacao: 'pendente', recusadas: new Set() };
      const cardInv = criarCartaoPermissao(regInv, 'porti');
      assert.equal(Boolean(cardInv.querySelector('details.cru-det').open), true, 'open quando há caractere invisível revelado');
    } finally {
      des();
    }
  });

  test('n3a-porti-avisos.js: Marcar como lido usa saída animada e Desfazer 5s', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    try {
      const caixaAvisos = document.createElement('div');
      caixaAvisos.id = 'avisos';
      document.body.append(caixaAvisos);
      const { estado, limparEstado } = await import(JS('estado.js'));
      const { VistaPorTi } = await import(JS('lazy/vista-porti.js'));
      const porti = await import(JS('lazy/n3a-porti.js'));
      limparEstado();
      estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.areaAtiva = 'trabalho';
      estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: false, arquivada: false }];
      let posts = 0;
      globalThis.fetch = async (url, init = {}) => {
        const u = String(url);
        if ((init.method || 'GET').toUpperCase() === 'POST' && u.includes('/marcar-lidos')) posts++;
        const body = u.includes('/avisos')
          ? { ok: true, itens: [{ id: 'av-1', titulo: 'Alerta teste', detalhe: 'ok', gravidade: 'info', lido: false, criado_em: Math.floor(Date.now() / 1000) }], contadores: { nao_lidos_total: 1 } }
          : { ok: true, duvidas: [], envios: [], itens: [] };
        return { ok: true, status: 200, headers: new Headers({ 'content-type': 'application/json' }), json: async () => body };
      };
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const vp = new VistaPorTi(raiz, { aoRecarregar: () => Promise.resolve() });
      porti.ligar(vp);
      await porti.carregar(vp, true);
      vp.definirSubvista('avisos');
      const btLido = raiz.querySelector('[data-aviso="av-1"]').querySelector('[data-acao="aviso-lido"]');
      clicar(btLido);
      assert.equal(posts, 0, 'não envia POST antes da janela de Desfazer');
      const btDesf = caixaAvisos.querySelector('[data-acao="aviso-acao"]');
      assert.ok(btDesf && btDesf.textContent === 'Desfazer', 'toast exibe botão Desfazer');
      clicar(btDesf);
      assert.equal(posts, 0, 'Desfazer cancela marcação');
      assert.ok(raiz.querySelector('[data-aviso="av-1"]'), 'aviso restaurado após Desfazer');
      for (const it of [...(vp.n3a.desfazeres || [])]) it.cancelar(false);
      raiz.remove();
    } finally {
      globalThis.fetch = fetchOrig;
      des();
    }
  });
});

describe('Onda 1A · 4. Conversas & Conversa Aberta', () => {
  test('n3a-topo-conversa.js: DOM único sem n3a-cab-ident-bar e sem :has/order no CSS mobile', () => {
    const js = lerWeb('ativos/js/lazy/n3a-topo-conversa.js');
    const celCss = lerWeb('ativos/css/lazy/n3a-celular.css');
    const topoCss = lerWeb('ativos/css/lazy/n3a-topo.css');
    assert.doesNotMatch(js, /n3a-cab-ident-bar/, 'duplicação n3a-cab-ident-bar eliminada');
    assert.doesNotMatch(celCss, /order:\s*-/, 'sem order negativo em n3a-celular.css');
    assert.doesNotMatch(celCss, /:has\(/, 'sem :has frágil em n3a-celular.css');
    assert.doesNotMatch(topoCss, /:has\(/, 'sem :has frágil em n3a-topo.css');
  });

  test('n3a-conversa-folha.js: focus trap Tab/Shift+Tab e swipe-down', () => {
    const src = lerWeb('ativos/js/lazy/n3a-conversa-folha.js');
    assert.match(src, /e\.key === 'Tab'/);
    assert.match(src, /pointermove/);
    assert.match(src, /animarSaida/);
  });

  test('n3a-identidade-conversa.js: botão copiar aplica data-copiado="1" por 1,5s', () => {
    const src = lerWeb('ativos/js/lazy/n3a-identidade-conversa.js');
    assert.match(src, /data-copiado',\s*'1'/);
    assert.match(src, /M5 13l4 4L19 7/);
    assert.match(src, /1500/);
  });

  test('novaSessao.js: 3 campos principais + <details> Opções avançadas recolhido', () => {
    const src = lerWeb('ativos/js/lazy/novaSessao.js');
    assert.match(src, /details\.ns-avancadas/);
    assert.match(src, /Opções avançadas/);
  });

  test('VistaConversas: modo lista densa padrão com toggle Lista | Grade e filtros unificados com Caixa', async () => {
    const des = instalarDomFalso();
    try {
      const { VistaConversas } = await import(JS('lazy/vista-conversas.js'));
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const vc = new VistaConversas(raiz, { aoRecarregar: () => {}, aoNova: () => {} });
      assert.equal(vc.lista.getAttribute('data-modo-conversas'), 'lista', 'lista densa por padrão');
      assert.deepEqual([...vc.chips.keys()], ['todos', 'aberto', 'rodando', 'porti', 'parou', 'concluidos']);
      clicar(vc.btModoGrade);
      assert.equal(vc.lista.getAttribute('data-modo-conversas'), 'grade', 'alterna para Grade');
      vc.definirSubvista('ativas');
      assert.equal(vc.filtro, 'aberto', 'alias ativas -> aberto');
    } finally {
      des();
    }
  });
});
