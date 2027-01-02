// Testes unitários · CorpPane 0.17.1 Frente D (P0 + P1 + P2 leves)
// Cobre #6 (Esperando ok), #7 (Acesso total herdado), #8b (fix F5 arquivo fechado),
// #5 (Texto do chat 4 níveis), #2 (Lembrar… + gesto mobile + Com lembrete + SSE + sino),
// #3 (Topo compacto desktop), #1 (Narrador Web Speech), #4 (Aparência padrão da empresa).
// Rodar: node --test portal-testes/corppane-0171-ui.test.mjs

import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { instalarDomFalso } from './dom-falso.mjs';
import { medirPacote, medirModulosLazy, auditar, ORCAMENTO_LAZY_KIB } from './medir.mjs';

const WEB = fileURLToPath(new URL('../crates/servico/web/', import.meta.url));
const JS = join(WEB, 'ativos', 'js');
const CSS_LAZY = join(WEB, 'ativos', 'css', 'lazy');

const estadoMod = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
const convMod = await import(new URL('../crates/servico/web/ativos/js/conversa.js', import.meta.url));
const vistasBase = await import(new URL('../crates/servico/web/ativos/js/vistas.js', import.meta.url));
const vistaPortiMod = await import(new URL('../crates/servico/web/ativos/js/lazy/vista-porti.js', import.meta.url));
const vistaConvMod = await import(new URL('../crates/servico/web/ativos/js/lazy/vista-conversas.js', import.meta.url));
const vistasMod = { ...vistasBase, ...vistaPortiMod, ...vistaConvMod };
const caixaMod = await import(new URL('../crates/servico/web/ativos/js/caixa.js', import.meta.url));
const panelLatMod = await import(new URL('../crates/servico/web/ativos/js/lazy/painelLateral.js', import.meta.url));
const sidebarMod = await import(new URL('../crates/servico/web/ativos/js/sidebar.js', import.meta.url));
const sseMod = await import(new URL('../crates/servico/web/ativos/js/sse.js', import.meta.url));

const textoChatMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-texto-chat.js', import.meta.url));
const configMod = await import(new URL('../crates/servico/web/ativos/js/lazy/config.js', import.meta.url));
const configBMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n4t-config-b.js', import.meta.url));
const lembMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-lembrete.js', import.meta.url));
const portiN3a = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-porti.js', import.meta.url));
const menuCtxMod = await import(new URL('../crates/servico/web/ativos/js/lazy/menuContexto.js', import.meta.url));
const topoMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-topo-conversa.js', import.meta.url));
const folhaMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-conversa-folha.js', import.meta.url));
const narrMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-narrador.js', import.meta.url));

const { estado, limparEstado, emitir } = estadoMod;
const { Conversa } = convMod;

const clicar = (el) => el.dispatch('click');

function montarDom() {
  const desOrig = instalarDomFalso();
  return () => {
    if (typeof document !== 'undefined' && document.body) document.body.replaceChildren();
    desOrig();
  };
}

function instalarStorage() {
  const m = new Map();
  const ant = globalThis.localStorage;
  globalThis.localStorage = {
    getItem: (k) => (m.has(k) ? m.get(k) : null),
    setItem: (k, v) => { m.set(String(k), String(v)); },
    removeItem: (k) => { m.delete(String(k)); },
    clear: () => m.clear(),
  };
  return () => {
    if (ant === undefined) delete globalThis.localStorage;
    else globalThis.localStorage = ant;
  };
}

function mockFetch(handler) {
  const orig = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    const res = await handler(String(url), init);
    const status = res.status ?? 200;
    const body = res.body ?? {};
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: { get: (k) => (String(k).toLowerCase() === 'content-type' ? 'application/json' : null) },
      json: async () => body,
      text: async () => JSON.stringify(body),
    };
  };
  return () => { globalThis.fetch = orig; };
}

// ---------------------------------------------------------------------------
// 0. Orçamento Faixa 1 (<= baseline 152143 B gz9), higiene TW-16/PS-C4 e Bricolage
// Teto subido de 151852/571232 para 152143/571979 B (gz9/bruto) em 19/12/2026: aceito o aumento
// da #2018 (main.js e api.js tratam módulo lazy desatualizado antes de os módulos carregarem).
// Decidido na dúvida #102458. Daqui para a frente a trava volta a ser 0 B de crescimento.
// ---------------------------------------------------------------------------
describe('0. Trava Faixa 1 <= 0 B, módulos lazy, TW-16/PS-C4 e Bricolage', () => {
  test('Faixa 1 não cresce vs baseline 1cb63565 (<= 152143 B gz9 e <= 571979 B bruto) e 0 violações', () => {
    const p = medirPacote(WEB);
    assert.ok(p.gzip <= 152143, `Faixa 1 cresceu em gzip9: ${p.gzip} B > 152143 B`);
    assert.ok(p.bruto <= 571979, `Faixa 1 cresceu em bruto: ${p.bruto} B > 571979 B`);
    const mainGz6 = gzipSync(readFileSync(join(JS, 'main.js')), { level: 6 }).length;
    assert.ok(mainGz6 <= 21022, `main.js cresceu em gzip6: ${mainGz6} B > 21022 B`);

    const lz = medirModulosLazy(WEB);
    assert.equal(lz.dentro, true, 'algum módulo lazy estourou 60 KiB');
    for (const a of lz.arquivos) {
      assert.ok(a.gzip <= ORCAMENTO_LAZY_KIB * 1024, `${a.arquivo}: ${a.gzip} B`);
    }
    const aud = auditar(WEB);
    assert.deepEqual(aud.violacoes, [], `violações TW-16/PS-C4: ${JSON.stringify(aud.violacoes)}`);
  });

  test('Bricolage Grotesque segue preservada em --f-titulo', () => {
    const appCss = readFileSync(join(WEB, 'ativos', 'app.css'), 'utf8');
    const cfgCss = readFileSync(join(CSS_LAZY, 'config.css'), 'utf8');
    assert.match(appCss, /--f-titulo:\s*['"]Bricolage Grotesque['"]/);
    assert.doesNotMatch(cfgCss, /--f-titulo:\s*(?!['"]Bricolage)/);
  });
});

// ---------------------------------------------------------------------------
// 1. P0 (#6) — Filha esperando ok não some
// ---------------------------------------------------------------------------
describe('1. P0 (#6) · Esperando ok em Por ti, listas (veto Concluídas) e badge da mãe', () => {
  test('Leo #5834: motivo `duvida` vira "Esperando ok · Dúvida" (não "Aprovação")', () => {
    assert.equal(lembMod.rotuloEsperandoOk('duvida'), 'Esperando ok · Dúvida');
    assert.equal(lembMod.rotuloEsperandoOk('aprovacao'), 'Esperando ok · Aprovação');
    assert.equal(lembMod.rotuloEsperandoOk(''), 'Esperando ok');
  });

  test('coletarEsperandoOk reúne entregas pronta/falhou + sessões esperando_ok e deduplica contra envios', () => {
    const itens = portiN3a.coletarEsperandoOk({
      orqEstado: {
        entregas: [
          { id: 801, estado: 'pronta', produto: 'corppane', branch: 'feat/ui', muda: 'Frente D', sessao: 's-ent-1' },
          { id: 802, estado: 'falhou', produto: 'painel', resultado: 'preflight falhou' },
          { id: 803, estado: 'pronta', produto: 'dup-envio', sessao: 's-env-dup' },
          { id: 804, estado: 'no_ar', produto: 'ja-no-ar' },
        ],
      },
      sessoes: [
        { sessao: 's-ent-1', titulo: 'Subida UI', estado: 'fechada', orq: { esperando_ok: true, motivo_espera: 'subir' } },
        { sessao: 's-filha-ok', titulo: 'Revisar copy', agente: 'front-ui', estado: 'fechada', orq: { esperando_ok: true, motivo_espera: 'aprovacao', mae_titulo: 'Lançamento' } },
        { sessao: 's-sit-esp', titulo: 'Publicar banner', estado: 'fechada', orq: { situacao: 'esperando', motivo_espera: 'publicar' } },
        { sessao: 's-env-dup', titulo: 'Duplicada envio', estado: 'fechada', orq: { esperando_ok: true } },
      ],
      enviosPendentes: [
        { id: 'env-1', entrega_id: 803, sessao: 's-env-dup', situacao: 'pendente' },
      ],
    });
    const chaves = itens.map((x) => x.chave);
    assert.deepEqual(chaves, ['ent:801', 'ent:802', 'ses:s-filha-ok', 'ses:s-sit-esp']);
    assert.equal(itens[0].sessao, 's-ent-1');
    assert.equal(itens[1].tom, 'erro');
    assert.equal(itens[2].selo, 'Esperando ok · Aprovação');
    assert.equal(itens[3].selo, 'Esperando ok · Publicar');
  });

  test('Por ti › Tudo exibe seção "Esperando teu ok" com botões Abrir conversa + Ver em Subir e texto M-73', async () => {
    const des = montarDom();
    const rest = mockFetch(async () => ({ status: 200, body: { duvidas: [], avisos: [], envios: [] } }));
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.orqEstado = {
        entregas: [{ id: 901, estado: 'pronta', produto: 'app-x', muda: 'Pronta \u202eoculta', sessao: 's-ent-901' }],
      };
      estado.sessoes.set('s-ent-901', { sessao: 's-ent-901', titulo: 'Entrega app-x', estado: 'fechada', orq: { esperando_ok: true, motivo_espera: 'subir' } });
      estado.sessoes.set('s-ok-2', { sessao: 's-ok-2', titulo: 'Aprovar texto', estado: 'fechada', orq: { esperando_ok: true, motivo_espera: 'aprovacao' } });

      const raiz = document.createElement('section');
      document.body.append(raiz);
      const v = new vistasMod.VistaPorTi(raiz, { aoRecarregar: () => {} });
      portiN3a.ligar(v);
      v.render();
      await new Promise((r) => setTimeout(r, 20));

      const sec = raiz.querySelector('[data-secao-porti="esperando-ok"]');
      assert.ok(sec, 'seção Esperando teu ok renderizada em Por ti › Tudo');
      assert.equal(sec.querySelector('h2').textContent, 'Esperando teu ok');
      assert.equal(sec.querySelectorAll('.n3a-ok-card').length, 2);
      const btAbrir = sec.querySelector('[data-abrir-sessao="s-ent-901"]');
      assert.ok(btAbrir && btAbrir.getAttribute('data-acao') === 'ok-abrir-conversa');
      assert.ok(sec.querySelector('[data-acao="ok-ver-subir"]'));
      assert.equal(raiz.querySelector('.vazio'), null, 'estado vazio da base removido quando há itens');
      // M-73: bidi U+202E revelado
      assert.match(sec.textContent, /U\+202E/);
    } finally {
      limparEstado();
      await new Promise((r) => setTimeout(r, 15));
      rest();
      des();
    }
  });

  test('Wrappers lazy em PainelLateral, Conversas e Caixa põem esperando_ok em atenção e vetam de Concluídas', () => {
    const des = montarDom();
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.sessoesSituacao = 'ok';
      lembMod.ligarCasca();

      estado.sessoes.set('s-ok', {
        sessao: 's-ok', titulo: 'Filha esperando ok', estado: 'fechada', agente: 'claude',
        orq: { esperando_ok: true, motivo_espera: 'subir' }, ultima_atividade: new Date().toISOString(),
      });
      estado.sessoes.set('s-fim', {
        sessao: 's-fim', titulo: 'Realmente concluída', estado: 'fechada', agente: 'claude',
        ultima_atividade: new Date().toISOString(),
      });

      // PainelLateral lê #painel-lat e #lat-corpo do document
      const lat = document.createElement('aside');
      lat.id = 'painel-lat';
      const corpoLat = document.createElement('div');
      corpoLat.id = 'lat-corpo';
      lat.append(corpoLat);
      document.body.append(lat);
      const pl = new panelLatMod.PainelLateral({ aoAbrirSessao: () => {} });
      pl.modo = 'conversas';
      pl.render();
      const grpEsp = corpoLat.querySelector('[data-grupo="esperando"]');
      assert.ok(grpEsp, 'grupo Esperando por ti presente');
      const btOkLat = grpEsp.querySelector('[data-sessao="s-ok"]');
      assert.ok(btOkLat && btOkLat.getAttribute('data-esperando-ok') === '1', 's-ok entra em Esperando por ti');
      assert.match(grpEsp.textContent, /Esperando ok/);

      // VistaConversas: vetada de Concluídas e incluída em Ativas
      const rConv = document.createElement('section');
      document.body.append(rConv);
      const vc = new vistasMod.VistaConversas(rConv, { aoAbrir: () => {}, aoNova: () => {}, aoRecarregar: () => {} });
      vc.filtro = 'concluidas';
      vc.render();
      assert.equal(rConv.querySelector('[data-sessao="s-ok"]'), null, 's-ok vetada de Concluídas em Conversas');
      assert.ok(rConv.querySelector('[data-sessao="s-fim"]'), 's-fim permanece em Concluídas');

      vc.filtro = 'ativas';
      vc.render();
      const btOkConv = rConv.querySelector('[data-sessao="s-ok"]');
      assert.ok(btOkConv && btOkConv.getAttribute('data-esperando-ok') === '1', 's-ok aparece em Ativas com selo');

      // VistaCaixa: vetada de Concluídos e aparece em Por ti
      const rCaixa = document.createElement('section');
      document.body.append(rCaixa);
      const vx = new caixaMod.VistaCaixa(rCaixa, { aoAbrirSessao: () => {}, aoEnviar: () => {}, aoRecarregar: () => {} });
      vx.filtro = 'concluidos';
      vx.renderLista();
      assert.equal(rCaixa.querySelector('[data-sessao="s-ok"]'), null, 's-ok vetada de Concluídos na Caixa');
      vx.filtro = 'porti';
      vx.renderLista();
      const btOkCaixa = rCaixa.querySelector('[data-sessao="s-ok"]');
      assert.ok(btOkCaixa && btOkCaixa.getAttribute('data-esperando-ok') === '1', 's-ok aparece em Por ti na Caixa');
    } finally {
      limparEstado();
      des();
    }
  });

  test('Badge da equipe na conversa mãe reflete r.esperando ("1 esperando" em --vez) sem quebrar +N / N!', () => {
    const des = montarDom();
    try {
      limparEstado();
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-mae', raiz, {});
      c.info.equipe = {
        delegados: [{ sessao: 's-f1', slug: 'front-ui', estado: 'esperando' }],
      };
      c.atualizarEquipe(true);
      const alterou = folhaMod.atualizarBadgeEquipeEsperando(c);
      assert.equal(alterou, true);
      assert.equal(c.elEquipeBadge.hidden, false);
      assert.equal(c.elEquipeBadge.textContent, '1 esperando');
      assert.ok(c.elEquipeBadge.className.includes('vez'), 'usa classe .vez (--vez)');

      // Com 1 trabalhando, mantém +1 (não sobrescreve)
      c.info.equipe = {
        delegados: [
          { sessao: 's-f1', slug: 'front-ui', estado: 'esperando' },
          { sessao: 's-f2', slug: 'dev-infra', estado: 'trabalhando' },
        ],
      };
      c.atualizarEquipe(true);
      assert.equal(folhaMod.atualizarBadgeEquipeEsperando(c), false);
      assert.equal(c.elEquipeBadge.textContent, '+1');
      c.fechar();
    } finally {
      des();
    }
  });
});

// ---------------------------------------------------------------------------
// 2. P0/P1 (#7) — Selo de acesso total herdado
// ---------------------------------------------------------------------------
describe('2. P0/P1 (#7) · Selo de acesso total herdado (topo, folha e delegado)', () => {
  test('criarSeloAcessoTotal aplica M-73, link clicável para a mãe e mini-selo no delegado', () => {
    const des = montarDom();
    try {
      limparEstado();
      let abriuMae = '';
      const selo = topoMod.criarSeloAcessoTotal({
        modo: { classe: 'sem_permissao' },
        modoHerdadoDe: { sessao: 's-mae-1', slug: 'coordena', titulo: 'Sprint \u200b0.17' },
        aoAbrirMae: (sid) => { abriuMae = sid; },
      });
      assert.ok(selo);
      assert.equal(selo.tagName, 'BUTTON');
      assert.equal(selo.getAttribute('data-acesso-total'), '1');
      assert.equal(selo.getAttribute('data-abrir-sessao'), 's-mae-1');
      assert.match(selo.textContent, /Acesso total · herdado de @coordena \(Sprint /);
      assert.match(selo.textContent, /U\+200B/, 'caractere oculto revelado via M-73');
      clicar(selo);
      assert.equal(abriuMae, 's-mae-1');

      // Delegado com modo_classe: 'sem_permissao' recebe mini-selo "Acesso total"
      const card = folhaMod.criarCartaoDelegadoRico({
        sessao: 's-f9', slug: 'dev-infra', nome: 'Infra', estado: 'trabalhando',
        modo_classe: 'sem_permissao', modo_herdado: true,
      });
      const mini = card.querySelector('.n3a-acesso-mini');
      assert.ok(mini && mini.getAttribute('data-acesso-total') === '1', 'mini-selo Acesso total presente no cartão do delegado');
      assert.match(mini.textContent, /Acesso total/);

      // Em modo normal, não renderiza selo
      assert.equal(topoMod.criarSeloAcessoTotal({ modo: { classe: 'pergunta_sempre' } }), null);
    } finally {
      des();
    }
  });

  test('Folha da conversa filha mostra selo de acesso total herdado em .n3a-folha-cab', async () => {
    const des = montarDom();
    const rest = mockFetch(async () => ({ status: 200, body: { sessao: 's-f-total', estado: 'livre', modo: { classe: 'sem_permissao' }, modo_herdado_de: { sessao: 's-mae-t', slug: 'coordena', titulo: 'Ordem principal' } } }));
    try {
      limparEstado();
      estado.sessoes.set('s-f-total', {
        sessao: 's-f-total',
        estado: 'livre',
        modo: { classe: 'sem_permissao' },
        modo_herdado_de: { sessao: 's-mae-t', slug: 'coordena', titulo: 'Ordem principal' },
      });
      const mae = {
        sessao: 's-mae-t',
        tituloTexto: () => 'Ordem principal',
        info: {
          equipe: {
            delegados: [{ sessao: 's-f-total', slug: 'front-ui', estado: 'esperando', modo_classe: 'sem_permissao', modo_herdado: true }],
          },
        },
        o: {},
      };
      const f = folhaMod.abrirFolhaFilha({ sessao: 's-f-total', mae });
      const cab = f.el.querySelector('.n3a-folha-cab');
      const selo = cab && cab.querySelector('[data-acesso-total="1"]');
      assert.ok(selo, 'selo de acesso total na .n3a-folha-cab');
      assert.match(selo.textContent, /Acesso total · herdado de @coordena \(Ordem principal\)/);
      folhaMod.fecharFolhaFilha({ restaurarFoco: false });
      await new Promise((r) => setTimeout(r, 15));
    } finally {
      rest();
      des();
    }
  });
});

// ---------------------------------------------------------------------------
// 3. P1 (#8b) — Fix arquivo fechado na Mesa reabrindo no F5
// ---------------------------------------------------------------------------
describe('3. P1 (#8b) · Fechar arquivo na Mesa limpa URL para não reabrir no F5', () => {
  test('main.js deduplica ehFoco e chama atualizarUrl(push) quando !v && ehFoco', () => {
    const src = readFileSync(join(JS, 'main.js'), 'utf8');
    const ini = src.indexOf('function ativarVistaNaAba(');
    assert.ok(ini > 0, 'ativarVistaNaAba encontrada em main.js');
    const bloco = src.slice(ini, ini + 950);
    const ocorrencias = bloco.match(/const ehFoco = /g) || [];
    assert.equal(ocorrencias.length, 1, 'const ehFoco deduplicado em ativarVistaNaAba');
    assert.match(bloco, /if \(!v\) \{\s*if \(ehFoco\) atualizarUrl\(push\);\s*return;\s*\}/, 'atualizarUrl(push) chamado ao voltar para vista vazia/nova');
  });
});

// ---------------------------------------------------------------------------
// 4. P1 (#5) — Tamanho do texto do chat em 4 níveis no #menu-pessoa
// ---------------------------------------------------------------------------
describe('4. P1 (#5) · Texto do chat em 4 níveis (P | M | G | GG) no #menu-pessoa', () => {
  test('CSS gerado define --t-chat nos 4 degraus desktop/mobile e aplica em .balao/.prosa/.raciocinio-texto/.codigo-bloco pre', () => {
    const css = readFileSync(join(CSS_LAZY, 'config.css'), 'utf8');
    assert.match(css, /:root\[data-texto-chat="pp"\]\s*\{\s*--t-chat:\s*13px;\s*\}/);
    assert.match(css, /:root\[data-texto-chat="p"\]\s*\{\s*--t-chat:\s*14px;\s*\}/);
    assert.match(css, /:root\[data-texto-chat="m"\]\s*\{\s*--t-chat:\s*16px;\s*\}/);
    assert.match(css, /:root\[data-texto-chat="g"\]\s*\{\s*--t-chat:\s*18px;\s*\}/);
    assert.match(css, /@media \(max-width: 720px\)[\s\S]*:root\[data-texto-chat="g"\]\s*\{\s*--t-chat:\s*19px;\s*\}/);
    assert.match(css, /:is\(\.balao, \.prosa, \.raciocinio-texto, \.codigo-bloco pre\)\s*\{\s*font-size:\s*var\(--t-chat\);/);
  });

  test('injetarControleMenuPessoa injeta 4 botões (P|M|G|GG), atualiza data-texto-chat e preserva portal.aparencia', () => {
    const des = montarDom();
    const restSt = instalarStorage();
    try {
      limparEstado();
      const menu = document.createElement('div');
      menu.id = 'menu-pessoa';
      document.body.append(menu);
      configMod.definirAparencia({ paleta: 'noturno', matiz: 268, cantos: 'retos', texto: 'padrao' });

      const wrap = textoChatMod.injetarControleMenuPessoa(menu);
      assert.ok(wrap, 'controle injetado no #menu-pessoa');
      const bts = menu.querySelectorAll('button[data-texto-chat-op]');
      assert.equal(bts.length, 4);
      assert.deepEqual([...bts].map((b) => b.textContent), ['P', 'M', 'G', 'GG']);

      // Seleciona GG ('g')
      clicar(bts[3]);
      assert.equal(document.documentElement.getAttribute('data-texto-chat'), 'g');
      assert.equal(bts[3].getAttribute('aria-pressed'), 'true');
      assert.equal(bts[1].getAttribute('aria-pressed'), 'false');
      assert.equal(textoChatMod.lerTextoChat(), 'g');

      // lerAparencia continua intacto com as 4 chaves originais e paleta preservada
      const ap = configMod.lerAparencia();
      assert.deepEqual(ap, { paleta: 'noturno', matiz: 268, cantos: 'retos', texto: 'padrao' });
    } finally {
      restSt();
      des();
    }
  });
});

// ---------------------------------------------------------------------------
// 5. P1 (#2) — "Lembrar…" + gesto mobile + grupo Com lembrete + SSE + sino
// ---------------------------------------------------------------------------
describe('5. P1 (#2) · Lembretes de conversa, gesto mobile, SSE sessao.lembrete e sino unificado', () => {
  test('construirMenuSessao inclui item "Lembrar…" quando usuário escreve', () => {
    limparEstado();
    estado.eu = { pessoa: 'leo', papel: 'admin', tipo_ator: 'pessoa' };
    estado.sessoes.set('s-l1', { sessao: 's-l1', titulo: 'Negociação', estado: 'livre' });
    const spec = menuCtxMod.construirMenuSessao('s-l1', {});
    const it = spec.itens.find((x) => x.id === 'lembrar-conversa');
    assert.ok(it, 'item lembrar-conversa presente');
    assert.equal(it.rotulo, 'Lembrar…');
    assert.equal(it.icone, 'relogio');
  });

  test('calcularPresetsLembrete gera os 5 presets corretos no fuso America/Sao_Paulo', () => {
    // Quarta-feira 2026-12-09 10:00 America/Sao_Paulo = 13:00 UTC
    const base = Date.UTC(2026, 11, 9, 13, 0, 0);
    const presets = lembMod.calcularPresetsLembrete(base, 'America/Sao_Paulo');
    assert.equal(presets.length, 5);
    assert.deepEqual(presets.map((p) => p.id), ['mais1h', 'hoje18', 'amanha9', 'segunda9', 'personalizado']);
    assert.equal(presets[0].rotulo, '+1h');
    assert.equal(presets[1].rotulo, 'Hoje 18h');
    assert.equal(presets[2].rotulo, 'Amanhã 9h');
    assert.equal(presets[3].rotulo, 'Segunda 9h');
    assert.equal(presets[4].rotulo, 'Escolher dia e hora');
    assert.equal(presets[1].quando, '2026-12-09T21:00:00.000Z');
    assert.equal(presets[2].quando, '2026-12-10T12:00:00.000Z');
    assert.equal(presets[3].quando, '2026-12-14T12:00:00.000Z');
  });

  test('abrirDialogoLembrete cria sem texto (POST), edita (PATCH) e cancela (DELETE)', async () => {
    const des = montarDom();
    const chamadas = [];
    const rest = mockFetch(async (url, init) => {
      const m = init.method || 'GET';
      const corpo = init.body ? JSON.parse(init.body) : null;
      chamadas.push({ metodo: m, url, corpo });
      if (m === 'GET' && url.endsWith('/lembretes')) return { status: 200, body: { lembretes: [] } };
      if (m === 'POST' && url.endsWith('/lembretes')) {
        return { status: 201, body: { ok: true, lembrete: { id: 'lemb-77', quando: corpo.quando, texto: corpo.texto, sem_texto: !corpo.texto } } };
      }
      if (m === 'PATCH') return { status: 200, body: { ok: true, lembrete: { id: 'lemb-77', quando: corpo.quando, texto: corpo.texto } } };
      if (m === 'DELETE') return { status: 200, body: { ok: true } };
      return { status: 200, body: {} };
    });
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.sessoes.set('s-l2', { sessao: 's-l2', titulo: 'Cobrar fornecedor', estado: 'livre' });

      const dlg = await lembMod.abrirDialogoLembrete('s-l2', { fuso: 'America/Sao_Paulo' });
      assert.ok(dlg);
      clicar(dlg.querySelector('[data-acao="lembrete-salvar"]'));
      await new Promise((r) => setTimeout(r, 20));
      const post = chamadas.find((c) => c.metodo === 'POST');
      assert.ok(post, 'POST /lembretes enviado');
      assert.equal(post.corpo.texto, '');
      assert.equal(estado.sessoes.get('s-l2').orq.lembrete.id, 'lemb-77');
      assert.equal(estado.sessoes.get('s-l2').orq.lembrete.sem_texto, true);

      // Reabrir, editar (PATCH) e cancelar (DELETE)
      const dlg2 = await lembMod.abrirDialogoLembrete('s-l2', { fuso: 'America/Sao_Paulo' });
      clicar(dlg2.querySelector('[data-acao="lembrete-editar"]'));
      dlg2.querySelector('[data-lembrete-texto]').value = 'Conferir status do PR';
      dlg2.querySelector('[data-lembrete-quando]').value = '2027-01-15T10:30';
      clicar(dlg2.querySelector('[data-acao="lembrete-salvar"]'));
      await new Promise((r) => setTimeout(r, 20));
      const patch = chamadas.find((c) => c.metodo === 'PATCH');
      assert.ok(patch, 'PATCH /lembretes/{lid} enviado');
      assert.equal(patch.corpo.texto, 'Conferir status do PR');

      const dlg3 = await lembMod.abrirDialogoLembrete('s-l2', { fuso: 'America/Sao_Paulo' });
      clicar(dlg3.querySelector('[data-acao="lembrete-cancelar"]'));
      await new Promise((r) => setTimeout(r, 20));
      const del = chamadas.find((c) => c.metodo === 'DELETE');
      assert.ok(del, 'DELETE /lembretes/{lid} enviado');
      assert.equal(estado.sessoes.get('s-l2').orq.lembrete, null);
      dlg3.close();
    } finally {
      limparEstado();
      rest();
      des();
    }
  });

  test('PainelLateral mostra grupo "Com lembrete", SSE sessao.lembrete limpa lembrete e sino não duplica contagem', () => {
    const des = montarDom();
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };
      lembMod.ligarCasca();
      estado.sessoes.set('s-com-lemb', {
        sessao: 's-com-lemb', titulo: 'Voltar amanhã', estado: 'livre', agente: 'claude',
        orq: { lembrete: { id: 'l1', quando: '2026-12-10T12:00:00.000Z', sem_texto: true } },
      });
      const lat = document.createElement('aside');
      lat.id = 'painel-lat';
      const corpoLat = document.createElement('div');
      corpoLat.id = 'lat-corpo';
      lat.append(corpoLat);
      document.body.append(lat);
      const pl = new panelLatMod.PainelLateral({ aoAbrirSessao: () => {} });
      pl.modo = 'conversas';
      pl.render();
      const grpLemb = corpoLat.querySelector('[data-grupo="lembrete"]');
      assert.ok(grpLemb, 'grupo Com lembrete renderizado');
      assert.ok(grpLemb.querySelector('[data-sessao="s-com-lemb"]'));
      assert.ok(grpLemb.querySelector('[data-acao="conv-opcoes"]'), 'botão ⋯ presente na linha');

      // SSE sessao.lembrete dispara e deduplica
      const ok1 = lembMod.tratarEventoLembrete({ sessao: 's-com-lemb', lembrado_em: 1796904000000, titulo: 'Voltar amanhã' });
      const ok2 = lembMod.tratarEventoLembrete({ sessao: 's-com-lemb', lembrado_em: 1796904000000, titulo: 'Voltar amanhã' });
      assert.equal(ok1, true);
      assert.equal(ok2, false, 'evento repetido deduplicado');
      assert.equal(estado.sessoes.get('s-com-lemb').orq.lembrete, null);
      assert.equal(estado.sessoes.get('s-com-lemb').orq.lembrado_em, 1796904000000);

      // Sino unificado sem duplicar entre orqAvisos e n3aPorTiAvisos
      estado.orqAvisos = [
        { id: 'av-1', titulo: 'Aviso A', lido: false },
        { id: 'av-2', titulo: 'Aviso B', lido: true },
      ];
      estado.n3aPorTiAvisos = [
        { id: 'av-1', titulo: 'Aviso A', lido: false },
        { id: 'av-3', titulo: 'Aviso C', lido: false },
      ];
      assert.equal(lembMod.contarAvisosSinoUnificado(), 2, 'deduplica av-1 e soma av-3 = 2');
    } finally {
      limparEstado();
      des();
    }
  });
});

// ---------------------------------------------------------------------------
// 6. P1 (#3) — Topo da conversa compacto numa linha no desktop
// ---------------------------------------------------------------------------
describe('6. P1 (#3) · Topo compacto desktop (Aberta por + pasta + Ligadas + Arquivos, sem Compartilhar)', () => {
  test('atualizarTopoConversa renderiza Aberta por, pasta, Ligadas com esperando e Arquivos sem botão Compartilhar', () => {
    const des = montarDom();
    try {
      limparEstado();
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-topo-1', raiz, {});
      c.info = {
        ...c.info,
        pasta: '/srv/projetos/exemplo',
        orq: { origem: { tipo: 'conversa', id: 's-mae-x', titulo: 'Ordem mãe', slug: 'coordena' } },
        equipe: {
          delegados: [
            { sessao: 's-d1', slug: 'front-ui', estado: 'esperando' },
            { sessao: 's-d2', slug: 'dev-infra', estado: 'trabalhando' },
          ],
        },
        modo: { classe: 'sem_permissao' },
        modo_herdado_de: { sessao: 's-mae-x', slug: 'coordena', titulo: 'Ordem mãe' },
      };
      topoMod.ligarTopoConversa(c);
      topoMod.atualizarTopoConversa(c);

      const bar = raiz.querySelector('[data-n3a-topo="1"]');
      assert.ok(bar && !bar.hidden, 'barra compacta montada');
      assert.match(bar.querySelector('[data-acao="topo-origem"]').textContent, /Aberta por @coordena · Ordem mãe/);
      assert.ok(bar.querySelector('[data-acao="topo-pasta"]'));
      assert.match(bar.querySelector('[data-acao="topo-ligadas"]').textContent, /Ligadas: 2/);
      assert.match(bar.querySelector('[data-acao="topo-ligadas"]').textContent, /1 esperando/);
      assert.ok(bar.querySelector('[data-acao="topo-arquivos"]'));
      assert.doesNotMatch(bar.textContent, /Compartilhar/i, 'nenhum botão Compartilhar morto');

      // Clicar em pasta troca subvista para 'pasta'
      clicar(bar.querySelector('[data-acao="topo-pasta"]'));
      assert.equal(c.subvista, 'pasta');

      // CSS protege mobile <= 620px e oculta .conv-mae-slot duplicado em >= 621px
      const css = readFileSync(join(CSS_LAZY, 'n3a-topo.css'), 'utf8');
      assert.match(css, /@container conversa \(min-width: 621px\)/);
      assert.match(css, /@container conversa \(max-width: 620px\)/);
      assert.match(css, /\.conv-mae-slot\s*\{\s*display:\s*none;/);
      c.fechar();
    } finally {
      des();
    }
  });

  test('#5704: topo mostra aviso discreto quando o agente não tem a classe pedida', () => {
    const des = montarDom();
    try {
      limparEstado();
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-topo-5704', raiz, {});
      c.info = {
        ...c.info,
        agente: 'antigravity',
        modo: { classe: 'automatico' },
        modo_rebaixado: {
          agente: 'antigravity',
          pedida: 'sem_permissao',
          efetiva: 'automatico',
          aviso: "modo automático: este agente não tem 'sem permissão'",
        },
      };
      topoMod.ligarTopoConversa(c);
      topoMod.atualizarTopoConversa(c);
      const bar = raiz.querySelector('[data-n3a-topo="1"]');
      const aviso = bar.querySelector('[data-modo-rebaixado]');
      assert.ok(aviso, 'aviso de rebaixamento no topo');
      assert.equal(aviso.getAttribute('data-modo-rebaixado'), 'automatico');
      assert.match(aviso.textContent, /modo automático: este agente não tem 'sem permissão'/);
      assert.equal(bar.querySelector('[data-acesso-total]'), null, 'sem selo de acesso total');

      // Modo trocado depois (a classe atual não é mais a rebaixada): o aviso some.
      c.info = { ...c.info, modo: { classe: 'pergunta_sempre' } };
      topoMod.atualizarTopoConversa(c);
      assert.equal(bar.querySelector('[data-modo-rebaixado]'), null, 'aviso some quando o modo muda');
      c.fechar();
    } finally {
      des();
    }
  });
});

// ---------------------------------------------------------------------------
// 7. P2 leve (#1) — Narrador Fase 1 só no navegador (Web Speech API)
// ---------------------------------------------------------------------------
describe('7. P2 leve (#1) · Narrador Web Speech (fatiamento, voz pt-BR local, zero TTS servidor)', () => {
  test('extrairTextoFalavel limpa .codigo-bloco, fatiarFrases fatia <= 220 chars e escolherVozPtBr prefere localService', () => {
    const des = montarDom();
    try {
      const prosa = document.createElement('div');
      prosa.className = 'prosa';
      const p1 = document.createElement('p');
      p1.textContent = 'Implementação concluída com sucesso.';
      const blocoCod = document.createElement('div');
      blocoCod.className = 'codigo-bloco';
      const pre = document.createElement('pre');
      pre.textContent = 'const segredo = 42; console.log(segredo);';
      blocoCod.append(pre);
      const p2 = document.createElement('p');
      p2.textContent = 'Agora vamos rodar os testes finais.';
      prosa.append(p1, blocoCod, p2);

      const limpo = narrMod.extrairTextoFalavel(prosa);
      assert.match(limpo, /Implementação concluída/);
      assert.match(limpo, /rodar os testes finais/);
      assert.doesNotMatch(limpo, /const segredo/, '.codigo-bloco removido');

      const textoLongo = 'Primeira frase curta. ' + 'Esta é uma frase muito longa com várias cláusulas, detalhes técnicos importantes, validações de layout e regras de acessibilidade, que precisa ser fatiada com cuidado para nunca disparar o limite de quinze segundos do navegador Chrome em conversas extensas.';
      const fatias = narrMod.fatiarFrases(textoLongo, 120);
      assert.ok(fatias.length >= 3, `esperava >= 3 fatias, veio ${fatias.length}`);
      for (const f of fatias) assert.ok(f.length <= 120, `fatia estourou 120 chars: ${f.length}`);

      const voz = narrMod.escolherVozPtBr([
        { lang: 'en-US', localService: true, name: 'EN' },
        { lang: 'pt-BR', localService: true, name: 'Microsoft Maria Desktop' },
        { lang: 'pt-BR', localService: false, name: 'Google PT-BR Cloud' },
        { lang: 'pt-BR', localService: true, name: 'Luciana Local' },
      ]);
      assert.equal(voz.name, 'Google PT-BR Cloud');
      const vozFallback = narrMod.escolherVozPtBr([
        { lang: 'pt-BR', localService: false, name: 'Desconhecida Remota' },
        { lang: 'pt-BR', localService: true, name: 'Voz Local' },
      ]);
      assert.equal(vozFallback.name, 'Voz Local');
    } finally {
      des();
    }
  });

  test('ligarNarrador injeta botão no turno + Ler tudo no menu, fala síncrono sem fetch e para em estado-limpo/area-trocada', () => {
    const des = montarDom();
    let fetchChamadas = 0;
    const restFetch = mockFetch(async () => { fetchChamadas++; return { status: 200, body: {} }; });
    const faladas = [];
    let canceladas = 0;
    let pausadas = 0;
    const fakeG = {
      SpeechSynthesisUtterance: class FakeUtt {
        constructor(t) { this.text = t; this.lang = ''; this.rate = 1; this.voice = null; }
      },
      speechSynthesis: {
        paused: false,
        getVoices: () => [{ lang: 'pt-BR', localService: true, name: 'Voz Local' }],
        speak: (u) => { faladas.push(u); },
        cancel: () => { canceladas++; },
        pause: () => { fakeG.speechSynthesis.paused = true; pausadas++; },
        resume: () => { fakeG.speechSynthesis.paused = false; },
      },
    };
    try {
      limparEstado();
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-nar-1', raiz, {});
      const turno = document.createElement('div');
      turno.className = 'turno-agente';
      const corpo = document.createElement('div');
      corpo.className = 'turno-corpo';
      const prosa = document.createElement('div');
      prosa.className = 'prosa';
      const p = document.createElement('p');
      p.textContent = 'Primeira frase. Segunda frase.';
      prosa.append(p);
      corpo.append(prosa);
      turno.append(corpo);
      c.lt.append(turno);

      narrMod.ligarNarrador(c, fakeG);
      const btTurno = turno.querySelector('button[data-acao="narrar-turno"]');
      assert.ok(btTurno, 'botão alto-falante injetado no rodapé do turno');
      const btMenuLer = c.menu.querySelector('button[data-acao="narrar-tudo"]');
      assert.ok(btMenuLer, 'item Ler tudo injetado no menu ⋯');

      // Clique síncrono inicia fala sem await e sem fetch
      clicar(btTurno);
      assert.equal(faladas.length, 1, 'speak chamado sincronamente no clique');
      assert.equal(faladas[0].text, 'Primeira frase.');
      assert.equal(faladas[0].voice.name, 'Voz Local');
      assert.equal(btTurno.getAttribute('aria-pressed'), 'true');
      assert.equal(c.n3aNarrador.bar.hidden, false);
      assert.equal(c.n3aNarrador.bar.getAttribute('role'), 'region');

      // Cicla velocidade no botão único
      clicar(c.n3aNarrador.btVel);
      assert.equal(c.n3aNarrador.btVel.textContent, '1,25×');
      assert.equal(faladas[faladas.length - 1].rate, 1.25);

      // Pausar / pular
      clicar(c.n3aNarrador.btPausar);
      assert.equal(pausadas, 1);
      assert.equal(c.n3aNarrador.btPausar.getAttribute('aria-pressed'), 'true');
      clicar(c.n3aNarrador.btPular);
      assert.equal(faladas[faladas.length - 1].text, 'Segunda frase.');

      // Parada limpa em area-trocada e estado-limpo
      emitir('area-trocada');
      assert.equal(narrMod.estadoNarrador().ativo, false);
      assert.equal(c.n3aNarrador.bar.hidden, true);
      assert.equal(btTurno.getAttribute('aria-pressed'), 'false');

      // Ler tudo pelo menu e parar em estado-limpo
      clicar(btMenuLer);
      assert.equal(narrMod.estadoNarrador().ativo, true);
      emitir('estado-limpo');
      assert.equal(narrMod.estadoNarrador().ativo, false);
      assert.ok(canceladas >= 2);
      assert.equal(fetchChamadas, 0, 'zero chamadas de TTS ao servidor');
      c.fechar();
    } finally {
      narrMod.pararNarrador();
      restFetch();
      des();
    }
  });
});

// ---------------------------------------------------------------------------
// 8. P2 leve (#4) — Aparência padrão da empresa no login
// ---------------------------------------------------------------------------
describe('8. P2 leve (#4) · Aparência padrão da empresa (admin + tela #acesso + Seguir padrão)', { concurrency: 1 }, () => {
  test('aplicarPadraoEmpresaSeSemPreferencia aplica GET /api/v1/publico/aparencia sem preferência e respeita preferência pessoal', async () => {
    const des = montarDom();
    const restSt = instalarStorage();
    const rest = mockFetch(async (url) => {
      if (url.endsWith('/api/v1/publico/aparencia')) {
        return { status: 200, body: { ok: true, paleta: 'solar', matiz: null, versao: 3 } };
      }
      return { status: 200, body: {} };
    });
    try {
      limparEstado();
      estado.aparenciaEmpresa = null;
      const emp = await configMod.aplicarPadraoEmpresaSeSemPreferencia({ forcar: true });
      assert.equal(emp.paleta, 'solar');
      assert.equal(document.documentElement.getAttribute('data-paleta'), 'solar');
      assert.equal(document.documentElement.getAttribute('data-matiz'), null);

      // Usuário escolhe preferência pessoal e depois volta a seguir padrão da empresa (preservando textoChat)
      textoChatMod.aplicarTextoChat('g', { salvar: true });
      configMod.definirAparencia({ paleta: 'lavanda', matiz: 268, cantos: 'arredondados', texto: 'padrao' });
      assert.equal(configMod.temPreferenciaPessoalAparencia(), true);
      assert.equal(document.documentElement.getAttribute('data-paleta'), 'lavanda');

      // Nova busca pública NÃO sobrescreve preferência pessoal
      await configMod.aplicarPadraoEmpresaSeSemPreferencia({ forcar: true });
      assert.equal(document.documentElement.getAttribute('data-paleta'), 'lavanda');

      // "Seguir padrão da empresa" limpa preferência pessoal, volta pra 'solar' e mantém textoChat='g'
      configMod.seguirPadraoEmpresa();
      assert.equal(configMod.temPreferenciaPessoalAparencia(), false);
      assert.equal(document.documentElement.getAttribute('data-paleta'), 'solar');
      assert.equal(textoChatMod.lerTextoChat(), 'g');
    } finally {
      rest();
      restSt();
      des();
    }
  });

  test('PainelEmpresa exibe "Aparência padrão da empresa" só para admin (10 paletas, sem cor hex, sem upload de fonte)', async () => {
    const des = montarDom();
    const restSt = instalarStorage();
    const puts = [];
    const rest = mockFetch(async (url, init) => {
      const m = init.method || 'GET';
      if (url.endsWith('/api/v1/config/empresa')) return { status: 200, body: { nome: 'Acme', fuso: 'America/Sao_Paulo', idioma: 'pt-BR', primeiro_dia: 'domingo', projetos: [], primeiros_passos: { feitos: [] }, etag: 'e1' } };
      if (url.endsWith('/api/v1/config/aparencia') && m === 'GET') return { status: 200, body: { ok: true, paleta: 'grade', matiz: 210, versao: 2 } };
      if (url.endsWith('/api/v1/config/aparencia') && m === 'PUT') {
        const b = JSON.parse(init.body);
        puts.push(b);
        return { status: 200, body: { ok: true, paleta: b.paleta, matiz: b.matiz ?? null, versao: 3 } };
      }
      if (url.endsWith('/api/v1/publico/aparencia')) return { status: 200, body: { ok: true, paleta: 'noturno', matiz: null, versao: 3 } };
      return { status: 200, body: {} };
    });
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };
      const pAdmin = new configBMod.PainelEmpresa({ aoMudar: () => {}, aoIrSecao: () => {} });
      pAdmin.render();
      await new Promise((r) => setTimeout(r, 30));
      pAdmin.render();
      await new Promise((r) => setTimeout(r, 30));
      const montarRes = (el, r) => {
        const lista = Array.isArray(r) ? r.flat(Infinity).filter(Boolean) : [r].filter(Boolean);
        el.replaceChildren(...lista);
      };
      const wrap = document.createElement('div');
      montarRes(wrap, pAdmin.render());
      document.body.append(wrap);

      const sec = wrap.querySelector('[data-aparencia-empresa="ok"]');
      assert.ok(sec, 'seção Aparência padrão da empresa visível para admin');
      assert.equal(sec.querySelectorAll('button[data-empresa-paleta]').length, 10, 'exatamente as 10 paletas verificadas');
      assert.equal(sec.querySelector('input[type="color"]'), null, 'sem seletor hex arbitrário');
      assert.equal(sec.querySelector('input[type="file"]'), null, 'sem upload de fonte');
      assert.match(sec.textContent, /Bricolage Grotesque/);

      // Troca para noturno, re-renderiza e salva (matiz não enviada fora de grade)
      clicar(sec.querySelector('button[data-empresa-paleta="noturno"]'));
      montarRes(wrap, pAdmin.render());
      const sec2 = wrap.querySelector('[data-aparencia-empresa="ok"]');
      clicar(sec2.querySelector('[data-acao="salvar-aparencia-empresa"]'));
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(puts.length, 1);
      assert.deepEqual(puts[0], { paleta: 'noturno' });

      // Não-admin não vê a seção
      estado.eu = { pessoa: 'bia', papel: 'membro', tipo_ator: 'pessoa' };
      const pMembro = new configBMod.PainelEmpresa({ aoMudar: () => {}, aoIrSecao: () => {} });
      pMembro.render();
      await new Promise((r) => setTimeout(r, 30));
      const wrapM = document.createElement('div');
      montarRes(wrapM, pMembro.render());
      assert.equal(wrapM.querySelector('[data-aparencia-empresa="ok"]'), null, 'não-admin não vê aparência padrão da empresa');
    } finally {
      limparEstado();
      rest();
      restSt();
      des();
    }
  });
});

// ---------------------------------------------------------------------------
// 9. R2-UI · Correções (#3 SSE ao vivo, #4 esperando_ok:false, #5 lembrado_em/nao_lida, #6 cache)
// ---------------------------------------------------------------------------
function montarBadgesSidebar() {
  const wrap = document.createElement('div');
  for (const id of ['contador-sino', 'contador-porti', 'mob-cont-porti', 'contador-caixa', 'contador-subir']) {
    const sp = document.createElement('span');
    sp.id = id;
    sp.hidden = true;
    sp.textContent = '0';
    wrap.append(sp);
  }
  const abaPorti = document.createElement('button');
  abaPorti.id = 'aba-porti';
  wrap.append(abaPorti);
  document.body.append(wrap);
  const sb = new sidebarMod.Sidebar();
  return {
    sb,
    cPorti: document.getElementById('contador-porti'),
    mPorti: document.getElementById('mob-cont-porti'),
    cCaixa: document.getElementById('contador-caixa'),
    abaPorti,
  };
}

function alimentarSse(evento, payload) {
  const an = new sseMod.AnalisadorSSE(() => {});
  const json = typeof payload === 'string' ? payload : JSON.stringify(payload);
  an.alimentar(`event: ${evento}\ndata: ${json}\n\n`);
}

describe('9. R2-UI · Correções revisão #5215 (#3 SSE ao vivo, #4 esperando_ok:false, #5 lembrado_em/nao_lida, #6 cache)', { concurrency: 1 }, () => {
  test('#3 SSE sessao.situacao (payload plano no topo de dados) atualiza s.orq, Por ti, listas, topo e contadores ao vivo', async () => {
    const des = montarDom();
    const rest = mockFetch(async () => ({ status: 200, body: { duvidas: [], avisos: [], envios: [] } }));
    try {
      limparEstado();
      estado.eu = { pessoa: 'ana', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.sessoesSituacao = 'ok';
      estado.permissoesSituacao = 'ok';
      lembMod.ligarCasca();

      estado.sessoes.set('s-sse-sit', {
        sessao: 's-sse-sit',
        titulo: 'Filha aguardando subida',
        estado: 'fechada',
        agente: 'front-ui',
        ultima_atividade: '2026-12-10T15:00:00.000Z',
      });

      const { sb, cPorti, mPorti, cCaixa } = montarBadgesSidebar();
      const lat = document.createElement('aside');
      lat.id = 'painel-lat';
      const corpoLat = document.createElement('div');
      corpoLat.id = 'lat-corpo';
      lat.append(corpoLat);
      document.body.append(lat);
      const pl = new panelLatMod.PainelLateral({ aoAbrirSessao: () => {} });
      pl.modo = 'conversas';
      pl.render();

      const rConv = document.createElement('section');
      document.body.append(rConv);
      const vc = new vistasMod.VistaConversas(rConv, { aoAbrir: () => {}, aoNova: () => {}, aoRecarregar: () => {} });
      vc.filtro = 'concluidas';
      vc.render();

      const rPorti = document.createElement('section');
      document.body.append(rPorti);
      const vp = new vistasMod.VistaPorTi(rPorti, { aoRecarregar: () => {} });
      portiN3a.ligar(vp);
      vp.render();
      await new Promise((r) => setTimeout(r, 20));

      const rOpen = document.createElement('section');
      document.body.append(rOpen);
      const c = new Conversa('s-sse-sit', rOpen, {});
      topoMod.ligarTopoConversa(c);
      sb.atualizarBadges();

      assert.equal(cPorti.hidden, true, 'antes do SSE, contador Por ti está zerado/oculto');
      assert.equal(cCaixa.hidden, true, 'antes do SSE, contador Caixa está zerado/oculto');
      assert.equal(rPorti.querySelector('[data-secao-porti="esperando-ok"]'), null, 'antes do SSE, Por ti não tem Esperando ok');
      assert.ok(rConv.querySelector('[data-sessao="s-sse-sit"]'), 'antes do SSE, s-sse-sit está em Concluídas');

      // Backend real: event: sessao.situacao sem env.sessao e sem dados.orq (campos planos em dados)
      alimentarSse('sessao.situacao', {
        nome: 'sessao.situacao',
        dados: {
          sessao: 's-sse-sit',
          conversa_id: 515,
          situacao: 'esperando',
          resumo: 'Branch pronto para subir',
          espera: 'Aprovar subida',
          situacao_em: 1796905000000,
          esperando_ok: true,
          motivo_espera: 'subir',
        },
        hora: '2026-12-10T16:00:00.000Z',
      });

      const s = estado.sessoes.get('s-sse-sit');
      assert.equal(s.orq.conversa_id, 515);
      assert.equal(s.orq.situacao, 'esperando');
      assert.equal(s.orq.resumo, 'Branch pronto para subir');
      assert.equal(s.orq.espera, 'Aprovar subida');
      assert.equal(s.orq.situacao_em, 1796905000000);
      assert.equal(s.orq.esperando_ok, true);
      assert.equal(s.orq.motivo_espera, 'subir');
      assert.equal(c.info.orq.esperando_ok, true, 'Conversa aberta recebeu s.orq ao vivo');

      const secOk = rPorti.querySelector('[data-secao-porti="esperando-ok"]');
      assert.ok(secOk && secOk.querySelector('[data-esperando-ok-item="ses:s-sse-sit"]'), 'Por ti › Tudo exibe cartão Esperando teu ok ao vivo');
      assert.equal(cPorti.hidden, false);
      assert.equal(cPorti.textContent, '1', '#contador-porti atualizado ao vivo');
      assert.equal(mPorti.textContent, '1', '#mob-cont-porti atualizado ao vivo');
      assert.equal(cCaixa.hidden, false);
      assert.equal(cCaixa.textContent, '1', '#contador-caixa atualizado ao vivo');
      const grpEsp = corpoLat.querySelector('[data-grupo="esperando"]');
      const itemLat = grpEsp && grpEsp.querySelector('[data-sessao="s-sse-sit"]');
      assert.ok(itemLat && itemLat.getAttribute('data-esperando-ok') === '1', 'PainelLateral moveu para Esperando por ti ao vivo');
      assert.equal(rConv.querySelector('[data-sessao="s-sse-sit"]'), null, 'Conversas vetou de Concluídas ao vivo');

      c.fechar();
    } finally {
      limparEstado();
      await new Promise((r) => setTimeout(r, 15));
      rest();
      des();
    }
  });

  test('#3 SSE sessao.aberta com modo_herdado_de exibe selo ao vivo e troca manual limpa modo_herdado_de no topo e na folha', async () => {
    const des = montarDom();
    const rest = mockFetch(async () => ({ status: 200, body: { sessao: 's-sse-modo', estado: 'livre', modo: { id: 'padrao', classe: 'pergunta_sempre' } } }));
    try {
      limparEstado();
      estado.eu = { pessoa: 'ana', papel: 'administrador', tipo_ator: 'pessoa' };
      lembMod.ligarCasca();

      estado.sessoes.set('s-sse-modo', {
        sessao: 's-sse-modo',
        titulo: 'Filha modo ao vivo',
        estado: 'livre',
        agente: 'claude',
        pasta: '/srv/projetos/exemplo',
        modo: { id: 'padrao', classe: 'pergunta_sempre' },
      });

      const rConv = document.createElement('section');
      document.body.append(rConv);
      const c = new Conversa('s-sse-modo', rConv, {});
      topoMod.ligarTopoConversa(c);

      const mae = {
        sessao: 's-mae-sse',
        tituloTexto: () => 'Sprint 0.17.1',
        info: {
          equipe: {
            delegados: [{ sessao: 's-sse-modo', slug: 'front-ui', estado: 'trabalhando', modo_classe: 'pergunta_sempre', modo_herdado: false }],
          },
        },
        o: {},
      };
      const f = folhaMod.abrirFolhaFilha({ sessao: 's-sse-modo', mae });
      await new Promise((r) => setTimeout(r, 20));

      const topoBar = rConv.querySelector('[data-n3a-topo="1"]');
      const folhaCab = f.el.querySelector('.n3a-folha-cab');
      assert.equal(topoBar.querySelector('[data-acesso-total="1"]'), null, 'sem selo antes do sessao.aberta');
      assert.equal(folhaCab.querySelector('[data-acesso-total="1"]'), null, 'folha sem selo antes do sessao.aberta');

      // SSE sessao.aberta trazendo modo sem_permissao + modo_herdado_de
      alimentarSse('sessao.aberta', {
        evento_id: 21,
        nome: 'sessao.aberta',
        sessao: 's-sse-modo',
        dados: {
          agente: 'claude',
          modo: { id: 'bypass', nome: 'Acesso total', classe: 'sem_permissao' },
          modo_herdado_de: { sessao: 's-mae-sse', slug: 'coordena', titulo: 'Sprint 0.17.1' },
        },
      });

      const s1 = estado.sessoes.get('s-sse-modo');
      assert.equal(s1.modo.classe, 'sem_permissao');
      assert.equal(s1.modo_herdado_de.sessao, 's-mae-sse');
      const seloTopo1 = topoBar.querySelector('[data-acesso-total="1"]');
      const seloFolha1 = folhaCab.querySelector('[data-acesso-total="1"]');
      assert.ok(seloTopo1, 'topo exibe selo de acesso total herdado ao vivo');
      assert.match(seloTopo1.textContent, /Acesso total · herdado de @coordena \(Sprint 0\.17\.1\)/);
      assert.ok(seloFolha1, 'folha exibe selo de acesso total herdado ao vivo');
      assert.match(seloFolha1.textContent, /Acesso total · herdado de @coordena \(Sprint 0\.17\.1\)/);

      // Troca manual via SSE sessao.info com modo sem_permissao SEM modo_herdado_de limpa herança mantendo selo manual
      mae.info.equipe.delegados[0].modo_herdado = true;
      alimentarSse('sessao.info', {
        evento_id: 22,
        nome: 'sessao.info',
        sessao: 's-sse-modo',
        dados: {
          modo: { id: 'bypass', nome: 'Acesso total', classe: 'sem_permissao' },
          quem_mudou: 'servidor',
        },
      });

      assert.equal(estado.sessoes.get('s-sse-modo').modo_herdado_de, null, 'troca manual limpou s.modo_herdado_de');
      assert.equal(c.info.modo_herdado_de, null, 'troca manual limpou c.info.modo_herdado_de');
      const seloTopo2 = topoBar.querySelector('[data-acesso-total="1"]');
      const seloFolha2 = folhaCab.querySelector('[data-acesso-total="1"]');
      assert.ok(seloTopo2 && seloTopo2.textContent.trim() === 'Acesso total', `topo sem texto herdado: "${seloTopo2 && seloTopo2.textContent}"`);
      assert.ok(seloFolha2 && seloFolha2.textContent.trim() === 'Acesso total', `folha sem texto herdado: "${seloFolha2 && seloFolha2.textContent}"`);

      // Troca manual via SSE sessao.info para pergunta_sempre remove selo no topo e na folha
      alimentarSse('sessao.info', {
        evento_id: 23,
        nome: 'sessao.info',
        sessao: 's-sse-modo',
        dados: {
          modo: { id: 'padrao', nome: 'Pergunta sempre', classe: 'pergunta_sempre' },
          quem_mudou: 'servidor',
        },
      });
      assert.equal(estado.sessoes.get('s-sse-modo').modo_herdado_de, null);
      assert.equal(topoBar.querySelector('[data-acesso-total="1"]'), null, 'topo removeu selo ao trocar para pergunta_sempre');
      assert.equal(folhaCab.querySelector('[data-acesso-total="1"]'), null, 'folha removeu selo ao trocar para pergunta_sempre');

      folhaMod.fecharFolhaFilha({ restaurarFoco: false });
      c.fechar();
    } finally {
      limparEstado();
      await new Promise((r) => setTimeout(r, 15));
      rest();
      des();
    }
  });

  test('#4 Conversa com orq { situacao: "esperando", esperando_ok: false } NÃO entra em Por ti, NÃO ganha selo e NÃO infla contadores', async () => {
    const des = montarDom();
    const rest = mockFetch(async () => ({ status: 200, body: { duvidas: [], avisos: [], envios: [] } }));
    try {
      limparEstado();
      estado.eu = { pessoa: 'ana', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.sessoesSituacao = 'ok';
      estado.permissoesSituacao = 'ok';
      lembMod.ligarCasca();

      const sesColega = {
        sessao: 's-esp-colega',
        titulo: 'Aguardando @dev-infra',
        estado: 'fechada',
        agente: 'front-ui',
        ultima_atividade: '2026-12-10T15:30:00.000Z',
        orq: { situacao: 'esperando', esperando_ok: false, espera: 'Aguardando colega @dev-infra' },
      };
      estado.sessoes.set('s-esp-colega', sesColega);

      assert.equal(lembMod.orqEsperandoOk(sesColega.orq), false);
      assert.equal(lembMod.sessaoEsperandoOk(sesColega), false);
      assert.deepEqual(
        portiN3a.coletarEsperandoOk({ orqEstado: { entregas: [] }, sessoes: [sesColega], enviosPendentes: [] }),
        [],
        'coletarEsperandoOk ignora esperando_ok: false',
      );

      const { sb, cPorti, mPorti, cCaixa } = montarBadgesSidebar();
      const lat = document.createElement('aside');
      lat.id = 'painel-lat';
      const corpoLat = document.createElement('div');
      corpoLat.id = 'lat-corpo';
      lat.append(corpoLat);
      document.body.append(lat);
      const pl = new panelLatMod.PainelLateral({ aoAbrirSessao: () => {} });
      pl.modo = 'conversas';
      pl.render();

      const rConv = document.createElement('section');
      document.body.append(rConv);
      const vc = new vistasMod.VistaConversas(rConv, { aoAbrir: () => {}, aoNova: () => {}, aoRecarregar: () => {} });
      vc.filtro = 'concluidas';
      vc.render();

      const rCaixa = document.createElement('section');
      document.body.append(rCaixa);
      const vx = new caixaMod.VistaCaixa(rCaixa, { aoAbrirSessao: () => {}, aoEnviar: () => {}, aoRecarregar: () => {} });
      vx.filtro = 'porti';
      vx.renderLista();

      const rPorti = document.createElement('section');
      document.body.append(rPorti);
      const vp = new vistasMod.VistaPorTi(rPorti, { aoRecarregar: () => {} });
      portiN3a.ligar(vp);
      vp.render();
      await new Promise((r) => setTimeout(r, 20));
      sb.atualizarBadges();

      assert.equal(rPorti.querySelector('[data-secao-porti="esperando-ok"]'), null, 'Por ti NÃO cria seção Esperando teu ok');
      assert.equal(vp.abas.get('tudo').cont.textContent, '0', 'aba Tudo em Por ti continua 0');
      assert.equal(cPorti.hidden, true, '#contador-porti não inflado');
      assert.equal(cPorti.textContent, '0');
      assert.equal(mPorti.hidden, true, '#mob-cont-porti não inflado');
      assert.equal(cCaixa.hidden, true, '#contador-caixa não inflado');
      assert.equal(cCaixa.textContent, '0');
      assert.equal(corpoLat.querySelector('[data-grupo="esperando"]'), null, 'PainelLateral NÃO põe em Esperando por ti');
      assert.equal(corpoLat.querySelector('[data-esperando-ok="1"]'), null, 'PainelLateral NÃO aplica selo Esperando ok');
      assert.ok(rConv.querySelector('[data-sessao="s-esp-colega"]'), 'Conversas mantém em Concluídas');
      assert.equal(rConv.querySelector('[data-esperando-ok="1"]'), null, 'Conversas NÃO aplica selo Esperando ok');
      assert.equal(rCaixa.querySelector('[data-sessao="s-esp-colega"]'), null, 'Caixa › Por ti NÃO inclui esperando_ok: false');
    } finally {
      limparEstado();
      await new Promise((r) => setTimeout(r, 15));
      rest();
      des();
    }
  });

  test('#5 Lembrete disparado (F5 via GET /sessoes e ao vivo via SSE sessao.lembrete) sobe conversa antiga ao topo e aplica .nao-lida', () => {
    const des = montarDom();
    const restSt = instalarStorage();
    try {
      limparEstado();
      estado.eu = { pessoa: 'ana', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.sessoesSituacao = 'ok';
      lembMod.ligarCasca();

      // Cenário F5: conversasNaoLidas local vazio; servidor devolveu orq.lembrado_em recente + nao_lida: true em conversa antiga
      const tsLembF5 = Date.parse('2026-12-10T16:00:00.000Z');
      estado.sessoes.set('s-fixada', {
        sessao: 's-fixada', titulo: 'Fixada antiga', estado: 'livre', agente: 'claude',
        ultima_atividade: '2026-11-01T10:00:00.000Z',
      });
      estado.sessoes.set('s-nova', {
        sessao: 's-nova', titulo: 'Conversa mais nova', estado: 'livre', agente: 'claude',
        ultima_atividade: '2026-12-10T15:00:00.000Z',
      });
      estado.sessoes.set('s-antiga-f5', {
        sessao: 's-antiga-f5', titulo: 'Antiga lembrada no F5', estado: 'livre', agente: 'claude',
        ultima_atividade: '2026-11-20T10:00:00.000Z',
        nao_lida: true,
        orq: { lembrete: null, lembrado_em: tsLembF5, nao_lida: true },
      });
      estado.sessoes.set('s-antiga-sse', {
        sessao: 's-antiga-sse', titulo: 'Antiga lembrada via SSE', estado: 'livre', agente: 'claude',
        ultima_atividade: '2026-11-10T10:00:00.000Z',
        orq: { lembrete: { id: 'l-sse', quando: '2026-12-10T17:00:00.000Z', sem_texto: true } },
      });
      estadoMod.alternarFixarSessao('s-fixada');

      const lat = document.createElement('aside');
      lat.id = 'painel-lat';
      const corpoLat = document.createElement('div');
      corpoLat.id = 'lat-corpo';
      lat.append(corpoLat);
      document.body.append(lat);
      const pl = new panelLatMod.PainelLateral({ aoAbrirSessao: () => {} });
      pl.modo = 'conversas';
      pl.render();

      const rConv = document.createElement('section');
      document.body.append(rConv);
      const vc = new vistasMod.VistaConversas(rConv, { aoAbrir: () => {}, aoNova: () => {}, aoRecarregar: () => {} });
      vc.render(); // filtro padrão 'todas'

      const rCaixa = document.createElement('section');
      document.body.append(rCaixa);
      const vx = new caixaMod.VistaCaixa(rCaixa, { aoAbrirSessao: () => {}, aoEnviar: () => {}, aoRecarregar: () => {} });
      vx.renderLista(); // filtro padrão 'todos'

      const idsEm = (root) => [...root.querySelectorAll('[data-sessao]')].map((el) => el.getAttribute('data-sessao'));
      assert.deepEqual(idsEm(rConv), ['s-fixada', 's-antiga-f5', 's-nova', 's-antiga-sse'], 'Conversas (F5): fixada primeiro, depois antiga com lembrado_em acima da mais nova');
      assert.deepEqual(idsEm(rCaixa), ['s-fixada', 's-antiga-f5', 's-nova', 's-antiga-sse'], 'Caixa (F5): fixada primeiro, depois antiga com lembrado_em acima da mais nova');
      assert.deepEqual(idsEm(corpoLat.querySelector('[data-grupo="recentes"]')), ['s-antiga-f5', 's-nova'], 'PainelLateral Recentes (F5): antiga com lembrado_em sobe ao topo');

      assert.ok(rConv.querySelector('[data-sessao="s-antiga-f5"]').classList.contains('nao-lida'), 'Conversas aplica .nao-lida após F5');
      assert.ok(rCaixa.querySelector('[data-sessao="s-antiga-f5"]').classList.contains('nao-lida'), 'Caixa aplica .nao-lida após F5');
      const btLatF5 = corpoLat.querySelector('[data-sessao="s-antiga-f5"]');
      assert.ok(btLatF5.classList.contains('nao-lida') && btLatF5.querySelector('.conv-nao-lida'), 'PainelLateral aplica .nao-lida e ponto após F5');

      // Agora dispara SSE sessao.lembrete ao vivo para s-antiga-sse (não está aberta em foco)
      const tsLembSse = Date.parse('2026-12-10T17:00:00.000Z');
      alimentarSse('sessao.lembrete', {
        nome: 'sessao.lembrete',
        dados: {
          sessao: 's-antiga-sse',
          conversa_id: 777,
          lembrado_em: tsLembSse,
          titulo: 'Antiga lembrada via SSE',
        },
        hora: '2026-12-10T17:00:00.000Z',
      });

      const sSse = estado.sessoes.get('s-antiga-sse');
      assert.equal(sSse.orq.lembrete, null);
      assert.equal(sSse.orq.lembrado_em, tsLembSse);
      assert.equal(sSse.orq.nao_lida, true);
      assert.equal(sSse.nao_lida, true);
      assert.equal(estadoMod.sessaoNaoLida('s-antiga-sse'), true, 'marcarSessaoLida(sid, true) acionado fora de foco');

      assert.deepEqual(idsEm(rConv), ['s-fixada', 's-antiga-sse', 's-antiga-f5', 's-nova'], 'Conversas (SSE): conversa lembrada sobe ao topo');
      assert.deepEqual(idsEm(rCaixa), ['s-fixada', 's-antiga-sse', 's-antiga-f5', 's-nova'], 'Caixa (SSE): conversa lembrada sobe ao topo');
      assert.deepEqual(idsEm(corpoLat.querySelector('[data-grupo="recentes"]')), ['s-antiga-sse', 's-antiga-f5', 's-nova'], 'PainelLateral Recentes (SSE): conversa lembrada sobe ao topo');
      assert.ok(rConv.querySelector('[data-sessao="s-antiga-sse"]').classList.contains('nao-lida'));
      assert.ok(rCaixa.querySelector('[data-sessao="s-antiga-sse"]').classList.contains('nao-lida'));
      assert.ok(corpoLat.querySelector('[data-sessao="s-antiga-sse"]').classList.contains('nao-lida'));

      // Sessão aberta em foco NÃO é marcada como não lida ao disparar lembrete
      estado.sessoes.set('s-em-foco', {
        sessao: 's-em-foco', titulo: 'Aberta agora', estado: 'livre', agente: 'claude',
        ultima_atividade: '2026-11-05T10:00:00.000Z',
      });
      estado.sessaoAberta = 's-em-foco';
      lembMod.tratarEventoLembrete({ sessao: 's-em-foco', lembrado_em: Date.parse('2026-12-10T18:00:00.000Z'), titulo: 'Aberta agora' });
      assert.equal(estadoMod.sessaoNaoLida('s-em-foco'), false, 'sessão aberta em foco não vira não lida');
      assert.notEqual(estado.sessoes.get('s-em-foco').nao_lida, true);
    } finally {
      limparEstado();
      restSt();
      des();
    }
  });

  test('#5b Menu de contexto e abertura persistem leitura no servidor (POST /api/v1/leituras) quando nao_lida vem só do servidor após F5', async () => {
    const des = montarDom();
    const restSt = instalarStorage();
    const chamadas = [];
    const rest = mockFetch(async (url, init) => {
      chamadas.push({ url, metodo: init?.method || 'GET', corpo: init?.body ? JSON.parse(init.body) : null });
      return { status: 200, body: { ok: true, marcado: true } };
    });
    try {
      limparEstado();
      estado.eu = { pessoa: 'ana', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.cursorGlobal = 'g1:7';
      lembMod.ligarCasca();

      // Simula F5: sessão veio com nao_lida=true do servidor, ausente do Set local (localStorage)
      estado.sessoes.set('s-srv-nl', {
        sessao: 's-srv-nl',
        titulo: 'Lembrada no servidor',
        estado: 'livre',
        agente: 'claude',
        nao_lida: true,
        orq: { lembrado_em: Date.parse('2026-12-10T16:00:00.000Z'), nao_lida: true },
      });
      assert.equal(estadoMod.sessaoNaoLida('s-srv-nl'), false, 'não está no Set local');

      let chamouAlternarFallback = false;
      const spec = menuCtxMod.construirMenuSessao('s-srv-nl', {
        alternarNaoLida: () => { chamouAlternarFallback = true; },
      });
      const itemLida = spec.itens.find((i) => i && i.id === 'alternar-lida');
      assert.ok(itemLida, 'item alternar-lida presente');
      assert.equal(itemLida.rotulo, 'Marcar como lida', 'rótulo reflete nao_lida vindo do servidor');
      assert.equal(itemLida.ativo, true);

      // Clicar em "Marcar como lida" limpa servidor + dispara POST /api/v1/leituras sem marcar no Set local
      itemLida.acao();
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(chamouAlternarFallback, false, 'não inverte para não lida via fallback local');
      assert.equal(estadoMod.sessaoNaoLida('s-srv-nl'), false);
      assert.equal(estado.sessoes.get('s-srv-nl').nao_lida, false);
      assert.equal(estado.sessoes.get('s-srv-nl').orq.nao_lida, false);
      const post1 = chamadas.find((c) => c.url.endsWith('/api/v1/leituras') && c.corpo?.recurso_id === 's-srv-nl');
      assert.ok(post1, 'enviou POST /api/v1/leituras ao marcar como lida');
      assert.equal(post1.corpo.recurso_tipo, 'sessao');
      assert.equal(post1.corpo.lido_ate, 'g1:7');

      // Mesmo cursor (g1:7) após novo lembrete + abertura de sessão força novo POST /api/v1/leituras
      chamadas.length = 0;
      estado.sessoes.get('s-srv-nl').nao_lida = true;
      estado.sessoes.get('s-srv-nl').orq.nao_lida = true;
      estadoMod.emitir('sessao-aberta', 's-srv-nl');
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(estado.sessoes.get('s-srv-nl').nao_lida, false);
      assert.equal(estado.sessoes.get('s-srv-nl').orq.nao_lida, false);
      const post2 = chamadas.find((c) => c.url.endsWith('/api/v1/leituras') && c.corpo?.recurso_id === 's-srv-nl');
      assert.ok(post2, 'abrir sessão força POST /api/v1/leituras mesmo com cursor igual');
    } finally {
      limparEstado();
      rest();
      restSt();
      des();
    }
  });

  test('#6 fetch("/api/v1/publico/aparencia") usa cache: "no-cache" para aproveitar ETag + 304', async () => {
    const des = montarDom();
    const restSt = instalarStorage();
    const chamadas = [];
    const rest = mockFetch(async (url, init) => {
      chamadas.push({ url, init });
      return { status: 200, body: { ok: true, paleta: 'noturno', matiz: null, versao: 4 } };
    });
    try {
      limparEstado();
      estado.aparenciaEmpresa = null;
      await configMod.aplicarPadraoEmpresaSeSemPreferencia({ forcar: true });
      const ch = chamadas.find((c) => c.url.endsWith('/api/v1/publico/aparencia'));
      assert.ok(ch, 'chamou /api/v1/publico/aparencia');
      assert.equal(ch.init.cache, 'no-cache', 'usa cache: "no-cache" em vez de "no-store"');
      assert.equal(ch.init.credentials, 'same-origin');
      assert.equal(ch.init.headers.Accept, 'application/json');
    } finally {
      limparEstado();
      rest();
      restSt();
      des();
    }
  });
});
