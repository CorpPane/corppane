// Testes unitários · CorpPane Frente C (P1 UX/UI multi-agente + Verificar conta + quick-wins P2)
// e R2: conta.estado pelo fluxo global com cartão único, estado durável da
// verificação pela conta da conversa (contrato), flush do Desfazer no desmonte e caminho curto
// só para arquivo.
// Rodar via fila: node /srv/exemplo/areas/trabalho/scripts/a fila de testes.mjs -- node --test portal-testes/corppane-p1-p2-ui.test.mjs

import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { instalarDomFalso } from './dom-falso.mjs';
import { medirPacote, medirModulosLazy, auditar, ORCAMENTO_LAZY_KIB } from './medir.mjs';
import { criarServidorN3a } from './n3a-servidor.mjs';
import { conferirCorpo, conferirResposta } from './n3a-contrato.mjs';

const WEB = fileURLToPath(new URL('../crates/servico/web/', import.meta.url));
const JS = join(WEB, 'ativos', 'js');
const LAZY = join(JS, 'lazy');

const estadoMod = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
const convMod = await import(new URL('../crates/servico/web/ativos/js/conversa.js', import.meta.url));
const maMod = await import(new URL('../crates/servico/web/ativos/js/multiAgente.js', import.meta.url));
const permMod = await import(new URL('../crates/servico/web/ativos/js/permissao.js', import.meta.url));
const vistasMod = {
  ...(await import(new URL('../crates/servico/web/ativos/js/vistas.js', import.meta.url))),
  ...(await import(new URL('../crates/servico/web/ativos/js/lazy/vista-porti.js', import.meta.url))),
};
const n3aConv = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-conversa.js', import.meta.url));
const folhaMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-conversa-folha.js', import.meta.url));
const portiN3a = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-porti.js', import.meta.url));
const mdMod = await import(new URL('../crates/servico/web/ativos/js/lazy/markdown-doc.js', import.meta.url));
const visMod = await import(new URL('../crates/servico/web/ativos/js/lazy/arquivos-vis.js', import.meta.url));
// main.js só chama iniciar() com `document` e #casca na página: aqui entra só pelo aplicarGlobal
const { aplicarGlobal } = await import(new URL('../crates/servico/web/ativos/js/main.js', import.meta.url));

const { estado, limparEstado, ouvir, emitir, registrarPermissao } = estadoMod;
const { Conversa } = convMod;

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

describe('Orçamento Faixa 1, módulos lazy e auditoria estática TW-16/PS-C4', () => {
  test('Faixa 1 <= 152.373 B gzip, todos lazy <= 60 KiB e 0 violações', () => {
    const p = medirPacote(WEB);
    assert.ok(p.gzip <= 152373, `Faixa 1 estourou: ${p.gzip} B > 152.373 B`);
    const lz = medirModulosLazy(WEB);
    assert.equal(lz.dentro, true, 'algum módulo lazy passou de 60 KiB');
    for (const a of lz.arquivos) {
      assert.ok(a.gzip <= ORCAMENTO_LAZY_KIB * 1024, `${a.arquivo}: ${a.gzip} B`);
    }
    const aud = auditar(WEB);
    assert.deepEqual(aud.violacoes, [], `violações TW-16/PS-C4: ${JSON.stringify(aud.violacoes)}`);
  });

  test('CSS da folha mobile tem 100dvh, z-index > 60 e safe-area-inset-bottom', () => {
    const css = readFileSync(join(WEB, 'ativos', 'css', 'lazy', 'n3a-conversa-folha.css'), 'utf8');
    assert.match(css, /@media\s*\(max-width:\s*1279px\)/);
    assert.match(css, /height:\s*100dvh/);
    assert.match(css, /z-index:\s*7[0-9]/);
    assert.match(css, /safe-area-inset-bottom/);
  });

  test('CSS da pílula da equipe mora com o da conversa (n3a.css), não com o da folha, que só carrega com a faixa aberta', () => {
    // A pílula do cabeçalho é botão (alvo de toque >= 36 px) com a equipe recolhida também: sem a regra
    // que solta a altura da linha do topo no celular, título e estado ficam cortados em 360-430 px.
    const conversa = readFileSync(join(WEB, 'ativos', 'css', 'lazy', 'n3a.css'), 'utf8');
    const folha = readFileSync(join(WEB, 'ativos', 'css', 'lazy', 'n3a-conversa-folha.css'), 'utf8');
    assert.match(conversa, /@container conversa \(max-width: 620px\) \{\s*\.conv-linha:has\(button\.ma-cab-badge:not\(\[hidden\]\)\) \{[^}]*height:\s*auto;[^}]*min-height:\s*48px;/);
    assert.match(conversa, /button\.ma-cab-badge \{[^}]*min-height:\s*28px;/);
    assert.match(conversa, /@media \(max-width: 720px\), \(pointer: coarse\) \{\s*button\.ma-cab-badge \{[^}]*min-height:\s*36px;/);
    assert.doesNotMatch(folha, /ma-cab-badge/);
    // o CSS da conversa é o que o módulo lazy liga em toda conversa (ligar → garantirCss)
    const lazy = readFileSync(join(WEB, 'ativos', 'js', 'lazy', 'n3a-compositor.js'), 'utf8');
    assert.match(lazy, /css\/lazy\/n3a\.css/);
  });
});

describe('1 e 2. P1 · Folha filha por cima + equipe recolhida + progresso estruturado + travada', () => {
  test('equipe nasce recolhida, pílula do topo abre/recolhe e normaliza estado travada + campos Frente B', () => {
    const des = instalarDomFalso();
    try {
      limparEstado();
      const eqBruta = {
        mae: null,
        delegados: [
          {
            sessao: 's-f1', slug: 'dev-infra', nome: 'Infra', tipo: 'repasse', papel: 'delegado',
            estado: 'trabalhando', plano_passo: 2, plano_total: 5, plano_titulo: 'Aplicar migração',
            agora_faz: 'Rodando testes de integração em /srv/exemplo/areas/trabalho', cobrancas: 0,
            mae_titulo: 'Entrega CorpPane P1',
          },
          {
            sessao: 's-f2', slug: 'rev-codigo', nome: 'Revisor', tipo: 'revisao', papel: 'revisor',
            estado: 'travada', plano_passo: 1, plano_total: 3, plano_titulo: 'Aguardando aprovação',
            agora_faz: 'Esperando decisão do humano', cobrancas: 2,
            mae_titulo: 'Entrega CorpPane P1',
          },
        ],
      };
      const eq = maMod.normalizarEquipe(eqBruta);
      assert.equal(eq.delegados[1].estado, 'travada');
      assert.equal(eq.resumo.travadas, 1);
      assert.equal(eq.delegados[0].plano_passo, 2);
      assert.equal(eq.delegados[0].plano_total, 5);
      assert.equal(eq.delegados[0].plano_titulo, 'Aplicar migração');
      assert.equal(eq.delegados[0].mae_titulo, 'Entrega CorpPane P1');
      assert.equal(eq.delegados[1].cobrancas, 2);

      // Pílula de resumo quando só tem travada
      const soTrav = maMod.normalizarEquipe({ delegados: [eqBruta.delegados[1]] });
      assert.equal(maMod.estadoDominante(soTrav), 'travada');
      assert.equal(maMod.pilulaResumoEquipe(soTrav.resumo).tom, 'erro');
      assert.match(maMod.pilulaResumoEquipe(soTrav.resumo).texto, /1 travada/);
      assert.equal(maMod.indicadorCabecalhoEquipe(soTrav.resumo).texto, '1!');

      estado.sessoes.set('s-mae', { sessao: 's-mae', titulo: 'Entrega CorpPane P1', agente: 'claude', estado: 'rodando', equipe: eqBruta });
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-mae', raiz, {});

      assert.equal(c.modoEquipe, 'recolhida');
      assert.equal(c.elEquipeBadge.tagName, 'BUTTON');
      assert.equal(c.elEquipeBadge.getAttribute('aria-expanded'), 'false');

      // Clicar na pílula do topo abre a faixa
      c.elEquipeBadge.dispatch('click');
      assert.equal(c.modoEquipe, 'padrao');
      assert.equal(c.elEquipeBadge.getAttribute('aria-expanded'), 'true');

      // Cartões ricos renderizam progresso "2 de 5 · Aplicar migração", agora_faz, travada e cobrancas
      const ok = folhaMod.enriquecerFaixaEquipe(c, eqBruta);
      assert.equal(ok, true);
      const cards = raiz.querySelectorAll('.n3a-eq-card');
      assert.equal(cards.length, 2);
      assert.match(cards[0].textContent, /2 de 5 · Aplicar migração/);
      assert.match(cards[0].textContent, /Rodando testes de integração/);
      assert.equal(cards[1].getAttribute('data-ma-estado'), 'travada');
      assert.match(cards[1].textContent, /Travada/);
      assert.match(cards[1].textContent, /2 cobranças/);

      // Degradação graciosa quando campos opcionais estão ausentes
      const cardMin = folhaMod.criarCartaoDelegadoRico(maMod.normalizarEquipe({
        delegados: [{ sessao: 's-min', slug: 'min', estado: 'concluido', assunto: 'Só assunto' }],
      }).delegados[0]);
      assert.equal(cardMin.querySelector('.n3a-eq-prog'), null);
      assert.match(cardMin.textContent, /Só assunto/);

      // Clicar novamente na pílula recolhe
      c.elEquipeBadge.dispatch('click');
      assert.equal(c.modoEquipe, 'recolhida');
      assert.equal(c.elEquipeBadge.getAttribute('aria-expanded'), 'false');

      c.fechar();
      raiz.remove();
    } finally {
      limparEstado();
      des();
    }
  });

  test('folha filha abre por cima preservando principal e scroll, rascunho, Próxima que pede e Cmd/Ctrl+clique em aba', async () => {
    const des = instalarDomFalso();
    const restFetch = mockFetch(async (url) => {
      if (url.includes('/eventos')) return { body: { eventos: [], mais: false, seq_atual: 'g1:1' } };
      return { body: { ok: true, sessao: { sessao: 's-f1', titulo: 'Filha 1', agente: 'claude', estado: 'esperando_permissao' } } };
    });
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      const eqBruta = {
        mae: null,
        delegados: [
          { sessao: 's-f1', slug: 'dev-a', estado: 'esperando', mae_titulo: 'Coordenação Principal' },
          { sessao: 's-f2', slug: 'dev-b', estado: 'travada', mae_titulo: 'Coordenação Principal' },
          { sessao: 's-f3', slug: 'dev-c', estado: 'trabalhando', mae_titulo: 'Coordenação Principal' },
        ],
      };
      estado.sessoes.set('s-mae', { sessao: 's-mae', titulo: 'Coordenação Principal', agente: 'claude', estado: 'rodando', equipe: eqBruta });
      estado.sessoes.set('s-f1', { sessao: 's-f1', titulo: 'Filha 1', agente: 'claude', estado: 'esperando_permissao' });
      estado.sessoes.set('s-f2', { sessao: 's-f2', titulo: 'Filha 2', agente: 'claude', estado: 'erro' });

      const raizMae = document.createElement('section');
      raizMae.id = 'conversa';
      document.body.append(raizMae);
      const mae = new Conversa('s-mae', raizMae, {});
      mae.lt.scrollTop = 345;

      // Cmd/Ctrl+clique abre direto em aba sem abrir folha
      const eventosAba = [];
      const desl = ouvir('abrir-sessao', (e) => eventosAba.push(e));
      folhaMod.abrirFolhaFilha({ sessao: 's-f1', mae, evento: { ctrlKey: true } });
      assert.equal(folhaMod.folhaFilhaAberta(), null);
      assert.equal(eventosAba.length, 1);
      assert.equal(eventosAba[0].emAba, true);
      assert.equal(eventosAba[0].sessao, 's-f1');

      // Clique normal abre a folha por cima preservando principal e scrollTop
      const folha = folhaMod.abrirFolhaFilha({ sessao: 's-f1', mae });
      assert.ok(folha && folha.el.isConnected);
      assert.equal(raizMae.isConnected, true, 'principal segue montada');
      assert.equal(mae.lt.scrollTop, 345, 'scroll da principal preservado');
      assert.match(folha.btOrigem.textContent, /de Coordenação Principal/);

      // Guarda rascunho da filha s-f1
      folha.instancia.texto.value = 'rascunho importante s-f1';
      folha.instancia.texto.dispatch('input');
      assert.equal(folhaMod.lerRascunhoFolha('s-f1'), 'rascunho importante s-f1');

      // Botão "Próxima que pede" pula para s-f2 (travada), pulando s-f3 (trabalhando)
      assert.equal(folha.btProxima.disabled, false);
      folha.btProxima.dispatch('click');
      assert.equal(folha.sessaoId, 's-f2');
      // Volta pra s-f1 via "Próxima que pede" e confirma rascunho restaurado!
      folha.btProxima.dispatch('click');
      assert.equal(folha.sessaoId, 's-f1');
      assert.equal(folha.instancia.texto.value, 'rascunho importante s-f1');

      // Promover pra aba (⤢) fecha a folha e emite abrir-sessao com emAba: true
      folha.btPromover.dispatch('click');
      assert.equal(folhaMod.folhaFilhaAberta(), null);
      assert.equal(eventosAba.length, 2);
      assert.equal(eventosAba[1].emAba, true);
      assert.equal(eventosAba[1].sessao, 's-f1');

      desl();
      mae.fechar();
      raizMae.remove();
    } finally {
      restFetch();
      folhaMod.fecharFolhaFilha({ restaurarFoco: false });
      folhaMod.limparRascunhosFolha();
      limparEstado();
      des();
    }
  });
});

describe('3. P1 · Cartão "Verificar a conta ↗" direto na conversa (TC10-24 / EP12-04)', () => {
  test('urlVerificacaoSegura aplica allowlist estrita e abrirUrlVerificacao prefere ponte nativa', async () => {
    assert.equal(n3aConv.urlVerificacaoSegura('https://accounts.google.com/o/oauth2/auth', 'accounts.google.com'), 'https://accounts.google.com/o/oauth2/auth');
    assert.equal(n3aConv.urlVerificacaoSegura('http://accounts.google.com/x', 'accounts.google.com'), null, 'bloqueia http');
    assert.equal(n3aConv.urlVerificacaoSegura('https://evil.com/x', 'accounts.google.com'), null, 'bloqueia host divergente');
    assert.equal(n3aConv.urlVerificacaoSegura('https://user:pass@accounts.google.com/x', 'accounts.google.com'), null, 'bloqueia credenciais na URL');
    assert.equal(n3aConv.urlVerificacaoSegura('javascript:alert(1)', 'accounts.google.com'), null, 'bloqueia javascript:');

    // Ponte nativa mobile
    const abertosNativo = [];
    await n3aConv.abrirUrlVerificacao('https://accounts.google.com/verify', {
      orquestradorNativo: {
        capacidades: { abrir_externo: true },
        navegacao: { abrirExterno: async (u) => abertosNativo.push(u) },
      },
    });
    assert.deepEqual(abertosNativo, ['https://accounts.google.com/verify']);

    // Fallback web/desktop
    const abertosWeb = [];
    await n3aConv.abrirUrlVerificacao('https://accounts.google.com/verify', {
      open: (u, tgt, feat) => abertosWeb.push([u, tgt, feat]),
    });
    assert.deepEqual(abertosWeb, [['https://accounts.google.com/verify', '_blank', 'noopener,noreferrer']]);
  });

  test('conta.estado verificacao_pendente exibe trio, ignora url_verificacao no SSE e chama POST /verificacao e /verificacao-concluida', async () => {
    const des = instalarDomFalso();
    const chamadas = [];
    const abertos = [];
    const origOpen = globalThis.open;
    globalThis.open = (u, t, f) => abertos.push([u, t, f]);
    const restFetch = mockFetch(async (url, init) => {
      chamadas.push({ url, method: init.method || 'GET', body: init.body });
      if (url.endsWith('/verificacao')) {
        return {
          body: {
            ok: true,
            conta_id: 'ct_123',
            host_verificacao: 'claude.ai',
            url_verificacao: 'https://claude.ai/verify?step=1',
          },
        };
      }
      if (url.endsWith('/verificacao-concluida')) {
        return { body: { ok: true } };
      }
      return { body: { ok: true, sessao: { sessao: 's-verif', estado: 'livre' } } };
    });

    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-verif', raiz, {});
      const it = {
        tipo: 'n3a',
        nome: 'conta.estado',
        d: {
          verificacao_pendente: true,
          conta_id: 'ct_123',
          host_verificacao: 'claude.ai',
          // Mesmo se vier injetado no SSE, nunca deve ser usado (TC10-24 / EP12-04)
          url_verificacao: 'https://evil-sse.example/phish',
        },
        el: document.createElement('div'),
      };
      raiz.append(it.el);

      n3aConv.item(c, it);
      const btVerif = it.el.querySelector('[data-acao="verificar-conta"]');
      const btJa = it.el.querySelector('[data-acao="verificacao-concluida"]');
      const btOutra = it.el.querySelector('[data-acao="continuar-outra"]');
      assert.ok(btVerif && btVerif.textContent.includes('Verificar a conta ↗'));
      assert.ok(btJa && btJa.textContent.includes('Já verifiquei'));
      assert.ok(btOutra && btOutra.textContent.includes('Continuar com outra'));

      // Clique em Verificar a conta ↗ chama POST /verificacao e abre a URL validada (nunca a do SSE)
      btVerif.dispatch('click');
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(chamadas.length, 1);
      assert.equal(chamadas[0].method, 'POST');
      assert.match(chamadas[0].url, /\/api\/v1\/config\/agentes\/contas\/ct_123\/verificacao$/);
      assert.deepEqual(abertos, [['https://claude.ai/verify?step=1', '_blank', 'noopener,noreferrer']]);

      // Clique em Já verifiquei chama POST /verificacao-concluida
      btJa.dispatch('click');
      await new Promise((r) => setTimeout(r, 20));
      assert.ok(chamadas.some((x) => x.method === 'POST' && /\/verificacao-concluida$/.test(x.url)));

      c.fechar();
      raiz.remove();
    } finally {
      globalThis.open = origOpen;
      restFetch();
      limparEstado();
      des();
    }
  });
});

describe('4. P2 · "Desfazer" de 3 s em dúvidas/perguntas de clique único (NUNCA em permissao.js)', () => {
  test('dúvida de clique único inicia contagem de 3 s, Desfazer cancela sem POST e sem desfazer envia POST', async () => {
    const des = instalarDomFalso();
    const posts = [];
    const restFetch = mockFetch(async (url, init) => {
      if ((init.method || 'GET') === 'POST') posts.push({ url, body: init.body });
      return { body: { ok: true, duvidas: [], avisos: [], envios: [] } };
    });

    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      assert.equal(n3aConv.DESFAZER_MS, 3000);

      const rp = document.createElement('div');
      document.body.append(rp);
      const v = new vistasMod.VistaPorTi(rp, { aoRecarregar() {} });
      v.n3aDesfazerMs = 60;
      portiN3a.ligar(v);
      await new Promise((r) => setTimeout(r, 20));
      v.n3a.em = Date.now();
      v.n3a.dados.duvidas = [{ id: 'duv-1', titulo: 'Qual ambiente?', opcoes: [{ id: 'prod', rotulo: 'Produção' }, { id: 'stg', rotulo: 'Homolog' }] }];
      v.n3a.situacao.duvidas = 'ok';
      v.definirSubvista('duvidas');

      const cardDuv = rp.querySelector('[data-duvida-n3a="duv-1"]');
      assert.ok(cardDuv);
      const btOp = cardDuv.querySelector('button[data-opcao="prod"]');
      assert.ok(btOp);
      btOp.dispatch('click');

      // Imediatamente após o clique: ZERO POST enviado, botão Desfazer visível
      assert.equal(posts.length, 0, 'POST não sai antes da janela de Desfazer');
      const btDesf = cardDuv.querySelector('[data-acao="desfazer-resposta"]');
      assert.ok(btDesf, 'botão Desfazer visível');

      // Clica em Desfazer antes de vencer -> ZERO POST
      btDesf.dispatch('click');
      await new Promise((r) => setTimeout(r, 90));
      assert.equal(posts.length, 0, 'Desfazer cancelou o POST');

      // Clica novamente e deixa vencer -> envia o POST
      cardDuv.querySelector('button[data-opcao="stg"]').dispatch('click');
      assert.equal(posts.length, 0);
      await new Promise((r) => setTimeout(r, 100));
      assert.equal(posts.length, 1);
      assert.match(posts[0].url, /\/api\/v1\/por-ti\/duvidas\/duv-1\/responder$/);
      rp.remove();
    } finally {
      restFetch();
      limparEstado();
      des();
    }
  });

  test('Por ti › Dúvidas permite clicar em Abrir conversa tanto em /api/v1 (via conversa_id) quanto em /api/orq', async () => {
    const des = instalarDomFalso();
    const aberturas = [];
    const desligar = ouvir('abrir-sessao', (p) => aberturas.push(p));
    const restFetch = mockFetch(async () => ({ body: { ok: true, duvidas: [], avisos: [], envios: [] } }));
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      estado.permissoesSituacao = 'ok';
      estado.sessoes.set('sess-uuid-42', { sessao: 'sess-uuid-42', orq: { conversa_id: 42 } });
      estado.orqDuvidas = [
        { id: 901, conversa_id: 42, pergunta: 'Subir agora?', estado: 'aberta', opcoes: [] },
      ];

      const rp = document.createElement('div');
      document.body.append(rp);
      const v = new vistasMod.VistaPorTi(rp, { aoRecarregar() {} });
      portiN3a.ligar(v);
      await new Promise((r) => setTimeout(r, 20));
      v.n3a.em = Date.now();
      v.n3a.dados.duvidas = [
        { id: 'duv-42', titulo: 'Dúvida núcleo sem sessao direta', conversa_id: 42, sessao: null, opcoes: [] },
      ];
      v.n3a.situacao.duvidas = 'ok';
      v.definirSubvista('duvidas');

      const cardOrq = rp.querySelector('[data-duvida="901"]');
      assert.ok(cardOrq, 'cartão de dúvida /api/orq renderizado');
      const btOrq = cardOrq.querySelector('.perm-cab')?.querySelector('button[data-abrir-sessao="sess-uuid-42"]');
      assert.ok(btOrq, 'dúvida /api/orq exibe botão Abrir chat no cabeçalho resolvido via conversa_id');
      btOrq.dispatch('click');

      const cardN3a = rp.querySelector('[data-duvida-n3a="duv-42"]');
      assert.ok(cardN3a, 'cartão de dúvida /api/v1 renderizado');
      const btN3a = cardN3a.querySelector('.perm-cab')?.querySelector('button[data-abrir-sessao="sess-uuid-42"]');
      assert.ok(btN3a, 'dúvida /api/v1 sem d.sessao exibe botão Abrir chat no cabeçalho resolvido via conversa_id');
      btN3a.dispatch('click');

      // Envios também exibe Abrir chat no cabeçalho quando possui conversa_id/sessao
      v.n3a.dados.envios = [
        { id: 'env-42', titulo: 'Enviar email', canal: 'email', destino: 'a@b.c', previa: 'oi', conversa_id: 42, situacao: 'pendente' },
      ];
      v.n3a.situacao.envios = 'ok';
      v.definirSubvista('envios');
      const cardEnv = rp.querySelector('[data-envio="env-42"]');
      assert.ok(cardEnv, 'cartão de envio renderizado');
      const btEnv = cardEnv.querySelector('.perm-cab')?.querySelector('button[data-abrir-sessao="sess-uuid-42"]');
      assert.ok(btEnv, 'envio exibe botão Abrir chat no cabeçalho resolvido via conversa_id');
      btEnv.dispatch('click');

      // Cartão /api/orq já em cache atualiza o botão Abrir chat quando estado.sessoes chega depois
      estado.orqDuvidas.push({ id: 902, conversa_id: 99, pergunta: 'Chegou antes da sessão?', estado: 'aberta', opcoes: [] });
      v.definirSubvista('duvidas');
      const cardAntes = rp.querySelector('[data-duvida="902"]');
      assert.ok(cardAntes.querySelector('.perm-cab')?.querySelector('button[data-abrir-sessao="99"]'), 'fallback inicial por conversa_id');
      estado.sessoes.set('sess-uuid-99', { sessao: 'sess-uuid-99', orq: { conversa_id: 99 } });
      v.render();
      const btDepois = rp.querySelector('[data-duvida="902"]')?.querySelector('.perm-cab')?.querySelector('button[data-abrir-sessao="sess-uuid-99"]');
      assert.ok(btDepois, 'cartão em cache atualiza Abrir chat para UUID real assim que a sessão carrega');
      btDepois.dispatch('click');

      assert.equal(aberturas.length, 4);
      assert.equal(aberturas[0].sessao, 'sess-uuid-42');
      assert.equal(aberturas[1].sessao, 'sess-uuid-42');
      assert.equal(aberturas[2].sessao, 'sess-uuid-42');
      assert.equal(aberturas[3].sessao, 'sess-uuid-99');
      rp.remove();
    } finally {
      desligar();
      restFetch();
      limparEstado();
      des();
    }
  });

  test('Por ti › Dúvidas: dúvida de rotina (sem conversa) tem Abrir chat, que leva o caso a uma conversa e abre o chat do pedido (#105498)', async () => {
    const des = instalarDomFalso();
    const aberturas = [];
    const desligar = ouvir('abrir-sessao', (p) => aberturas.push(p));
    const posts = [];
    const itemPorDuvida = { 950: 7001, 951: 7002 };
    const restFetch = mockFetch(async (url, init) => {
      const m = /\/api\/orq\/duvidas\/(\d+)\/responder$/.exec(url);
      if ((init.method || 'GET') === 'POST' && m) {
        posts.push({ url, corpo: JSON.parse(init.body) });
        return { body: { ok: true, executor: false, item: itemPorDuvida[m[1]], respondida_em: 1 } };
      }
      return { body: { ok: true, duvidas: [], avisos: [], envios: [] } };
    });
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      estado.permissoesSituacao = 'ok';
      estado.sessoes.set('sess-uuid-42', { sessao: 'sess-uuid-42', orq: { conversa_id: 42 } });
      const suporte = { origem: 'suporte-nota-plantao', modo: 'executar', livre: '', titulo: 'Suporte · caso de exemplo', pergunta: 'Clique em «Mandar o rascunho como está» para enviar agora, ou escreva/dite abaixo o ajuste para o @suporte-nota.' };
      estado.orqDuvidas = [
        { id: 950, conversa_id: 0, estado: 'aberta', opcoes: '["Mandar o rascunho como está"]', ...suporte },
        { id: 901, conversa_id: 42, pergunta: 'Subir agora?', estado: 'aberta', opcoes: [] },
      ];

      const rp = document.createElement('div');
      document.body.append(rp);
      const v = new vistasMod.VistaPorTi(rp, { aoRecarregar() {} });
      portiN3a.ligar(v);
      await new Promise((r) => setTimeout(r, 20));
      v.n3a.em = Date.now();
      v.n3a.dados.duvidas = [
        { id: '951', conversa_id: null, sessao: null, opcoes: ['Mandar o rascunho como está'], pode_responder: true, ...suporte },
        { id: '952', conversa_id: null, sessao: null, opcoes: [], pode_responder: false, ...suporte },
      ];
      v.n3a.situacao.duvidas = 'ok';
      v.definirSubvista('duvidas');

      // as duas listas: a de /api/orq (vistas.js) e a do núcleo (/api/v1), cada uma com o botão no cabeçalho
      const cardOrq = rp.querySelector('[data-duvida="950"]');
      assert.ok(cardOrq, 'cartão de dúvida de rotina /api/orq renderizado');
      const btOrq = cardOrq.querySelector('.perm-cab')?.querySelector('button[data-abrir-chat-rotina="950"]');
      assert.ok(btOrq, 'dúvida de rotina /api/orq exibe Abrir chat no cabeçalho');
      assert.equal(btOrq.textContent.trim(), 'Abrir chat');
      assert.equal(cardOrq.querySelector('button[data-abrir-sessao]'), null, 'sem conversa, não aponta para sessão nenhuma');
      const btN3a = rp.querySelector('[data-duvida-n3a="951"]')?.querySelector('.perm-cab')?.querySelector('button[data-abrir-chat-rotina="951"]');
      assert.ok(btN3a, 'dúvida de rotina /api/v1 exibe Abrir chat no cabeçalho');
      assert.equal(rp.querySelector('[data-duvida-n3a="952"]')?.querySelector('button[data-abrir-chat-rotina]'), null, 'quem não pode responder não leva o caso a uma conversa');
      // a de conversa continua abrindo a conversa dela
      assert.ok(rp.querySelector('[data-duvida="901"]')?.querySelector('.perm-cab')?.querySelector('button[data-abrir-sessao="sess-uuid-42"]'));
      assert.equal(rp.querySelector('[data-duvida="901"]')?.querySelector('button[data-abrir-chat-rotina]'), null);

      // o que a pessoa escreveu no campo vai como instrução, pelo caminho do pedido (nunca o executor da rotina)
      const campoOrq = cardOrq.querySelector('.duv-acoes')?.querySelector('input.campo');
      assert.ok(campoOrq);
      campoOrq.value = 'Confere a conta dele antes de responder';
      btOrq.dispatch('click');
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(posts.length, 1);
      assert.match(posts[0].url, /\/api\/orq\/duvidas\/950\/responder$/);
      assert.deepEqual(posts[0].corpo, { resposta: 'Confere a conta dele antes de responder', jeito: 'pedido' });
      assert.equal(rp.querySelector('[data-duvida="950"]'), null, 'a dúvida virou pedido e sai da lista');
      assert.equal(aberturas.length, 0, 'o chat só abre quando o pedido chega a uma conversa');

      // o roteador entregou o pedido: o estado novo traz a conversa, e o chat abre
      estado.orqEstado = { itens: [{ id: 7001, conversa_id: 55, estado: 'entregue' }], conversas: [{ id: 55, sessao: 'sess-55' }] };
      emitir('orq-estado', estado.orqEstado);
      assert.deepEqual(aberturas.map((a) => a.sessao), ['sess-55']);
      emitir('orq-estado', estado.orqEstado);
      assert.equal(aberturas.length, 1, 'abre uma vez só');

      // sem nada escrito vai o pedido de resumo, que não autoriza mandar nada para fora
      rp.querySelector('[data-duvida-n3a="951"]').querySelector('button[data-abrir-chat-rotina="951"]').dispatch('click');
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(posts.length, 2);
      assert.deepEqual(posts[1].corpo, { resposta: portiN3a.TEXTO_CHAT_ROTINA, jeito: 'pedido' });
      assert.match(portiN3a.TEXTO_CHAT_ROTINA, /Não mande nada para fora/);
      assert.equal(rp.querySelector('[data-duvida-n3a="951"]'), null);
      // a sessão chega pela lista de sessões (orq.conversa_id) antes da conversa no estado
      estado.orqEstado.itens.push({ id: 7002, conversa_id: 56, estado: 'entregue' });
      estado.sessoes.set('sess-56', { sessao: 'sess-56', orq: { conversa_id: 56 } });
      emitir('sessao', estado.sessoes.get('sess-56'));
      assert.deepEqual(aberturas.map((a) => a.sessao), ['sess-55', 'sess-56']);
      rp.remove();
    } finally {
      desligar();
      restFetch();
      limparEstado();
      des();
    }
  });

  test('seguirPedidoAteOChat: só abre com o Por ti na tela, para no prazo e na troca de área; sessaoDoPedido não inventa sessão', async () => {
    const des = instalarDomFalso();
    const aberturas = [];
    const desligar = ouvir('abrir-sessao', (p) => aberturas.push(p));
    try {
      limparEstado();
      const estadoOrq = { itens: [{ id: 1, conversa_id: 10 }, { id: 2, conversa_id: null }, { id: 3, conversa_id: 30 }], conversas: [{ id: 10, sessao: 's-10' }, { id: 30, sessao: null }] };
      assert.equal(portiN3a.sessaoDoPedido(1, estadoOrq, []), 's-10');
      assert.equal(portiN3a.sessaoDoPedido('1', estadoOrq, []), 's-10');
      assert.equal(portiN3a.sessaoDoPedido(2, estadoOrq, []), '', 'pedido ainda sem conversa');
      assert.equal(portiN3a.sessaoDoPedido(3, estadoOrq, []), '', 'conversa ainda sem sessão: nada de abrir o número da conversa');
      assert.equal(portiN3a.sessaoDoPedido(3, estadoOrq, [{ sessao: 's-30', orq: { conversa_id: 30 } }]), 's-30');
      assert.equal(portiN3a.sessaoDoPedido(9, estadoOrq, []), '');
      assert.equal(portiN3a.sessaoDoPedido(1, null, []), '');

      const rp = document.createElement('div');
      document.body.append(rp);
      const v = { raiz: rp };

      // fora do Por ti: não tira a pessoa de onde ela está
      rp.hidden = true;
      portiN3a.seguirPedidoAteOChat(v, 1, 5000);
      estado.orqEstado = estadoOrq;
      emitir('orq-estado', estadoOrq);
      assert.equal(aberturas.length, 0);
      rp.hidden = false;
      emitir('orq-estado', estadoOrq);
      assert.equal(aberturas.length, 0, 'o seguimento terminou com o aviso; não abre depois');

      // passado o prazo, para de seguir
      estado.orqEstado = { itens: [], conversas: [] };
      portiN3a.seguirPedidoAteOChat(v, 4, 20);
      await new Promise((r) => setTimeout(r, 40));
      estado.orqEstado = { itens: [{ id: 4, conversa_id: 40 }], conversas: [{ id: 40, sessao: 's-40' }] };
      emitir('orq-estado', estado.orqEstado);
      assert.equal(aberturas.length, 0, 'depois do prazo não abre');

      // troca de área: para de seguir
      estado.orqEstado = { itens: [], conversas: [] };
      portiN3a.seguirPedidoAteOChat(v, 5, 5000);
      emitir('area-trocada');
      estado.orqEstado = { itens: [{ id: 5, conversa_id: 50 }], conversas: [{ id: 50, sessao: 's-50' }] };
      emitir('orq-estado', estado.orqEstado);
      assert.equal(aberturas.length, 0, 'depois da troca de área não abre');

      // na tela e dentro do prazo: abre
      const parar = portiN3a.seguirPedidoAteOChat(v, 6, 5000);
      estado.orqEstado = { itens: [{ id: 6, conversa_id: 60 }], conversas: [{ id: 60, sessao: 's-60' }] };
      emitir('orq-estado', estado.orqEstado);
      assert.deepEqual(aberturas.map((a) => a.sessao), ['s-60']);
      parar();

      // SSE item.entregue (n4t-evento / orq.atualizado) abre direto sem esperar novo GET /api/orq/estado
      estado.orqEstado = { itens: [], conversas: [] };
      const pararSse = portiN3a.seguirPedidoAteOChat(v, 7, 5000, 0);
      emitir('n4t-evento', { nome: 'orq.atualizado', dados: { tipo: 'item.entregue', detalhe: { item_id: 7, conversa_id: 70, sessao: 's-70-sse' } } });
      assert.deepEqual(aberturas.map((a) => a.sessao), ['s-60', 's-70-sse']);
      pararSse();

      // fallback por sonda (/api/orq/estado) abre mesmo quando SSE não entrega orq.atualizado
      let sondas = 0;
      const restPoll = mockFetch(async (url) => {
        if (url.startsWith('/api/orq/estado')) {
          sondas += 1;
          return { body: { itens: [{ id: 8, conversa_id: 80, estado: 'entregue' }], conversas: [{ id: 80, sessao: 's-80-poll' }] } };
        }
        return { body: { ok: true } };
      });
      try {
        estado.orqEstado = { itens: [], conversas: [] };
        const pararPoll = portiN3a.seguirPedidoAteOChat(v, 8, 5000, 15);
        await new Promise((r) => setTimeout(r, 60));
        assert.ok(sondas >= 1, 'sonda consultou /api/orq/estado quando SSE não chegou');
        assert.deepEqual(aberturas.map((a) => a.sessao), ['s-60', 's-70-sse', 's-80-poll']);
        pararPoll();
      } finally {
        restPoll();
      }

      // item.erro definitivo encerra o seguimento sem ficar esperando 2 min
      estado.orqEstado = { itens: [], conversas: [] };
      const pararErro = portiN3a.seguirPedidoAteOChat(v, 9, 5000, 0);
      emitir('n4t-evento', { nome: 'orq.atualizado', dados: { tipo: 'item.erro', detalhe: { item_id: 9, erro: 'sem conta', passageiro: false } } });
      emitir('n4t-evento', { nome: 'orq.atualizado', dados: { tipo: 'item.entregue', detalhe: { item_id: 9, conversa_id: 90, sessao: 's-90' } } });
      assert.deepEqual(aberturas.map((a) => a.sessao), ['s-60', 's-70-sse', 's-80-poll']);
      pararErro();

      rp.remove();
    } finally {
      desligar();
      limparEstado();
      des();
    }
  });

  test('SEGURANÇA: cartão de permissão (permissao.js) NUNCA usa Desfazer otimista e envia POST imediatamente', async () => {
    const des = instalarDomFalso();
    const posts = [];
    const restFetch = mockFetch(async (url, init) => {
      if ((init.method || 'GET') === 'POST') posts.push({ url, body: init.body });
      return { body: { situacao: 'aceita' } };
    });
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      const reg = registrarPermissao({
        pedido: 'perm-sec-1',
        sessao: 's-1',
        turno: 't-1',
        resumo: 'r-1',
        titulo: 'Executar comando',
        conteudo_cru: 'rm -rf /tmp/x',
        opcoes: [{ opcao: 'op1', tipo: 'permitir_uma_vez', nome: 'Permitir uma vez' }],
      });
      const card = permMod.criarCartaoPermissao(reg, 'conversa');
      document.body.append(card);
      card.querySelector('button[data-opcao="op1"]').dispatch('click');
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(card.querySelector('[data-acao="desfazer-resposta"]'), null, 'sem botão Desfazer em permissão');
      assert.equal(posts.length, 1, 'permissão dispara POST imediatamente');
      assert.match(posts[0].url, /\/api\/v1\/permissoes\/perm-sec-1\/responder$/);
      card.remove();
    } finally {
      restFetch();
      limparEstado();
      des();
    }
  });
});

describe('5. P2 · Caminho de arquivo curto na prosa (M-73 / W-15 intactos)', () => {
  test('encurta caminhos longos na prosa, desambigua colisões, copia completo e NUNCA toca permissão/diff/pre', () => {
    const des = instalarDomFalso();
    const copiados = [];
    const origNav = globalThis.navigator;
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      value: { clipboard: { writeText: async (t) => copiados.push(t) } },
    });
    try {
      limparEstado();
      const raiz = document.createElement('div');
      const prosa = document.createElement('div');
      prosa.className = 'prosa';
      const c1 = document.createElement('code');
      c1.textContent = '/srv/exemplo/areas/trabalho/crates/servico/web/ativos/js/lazy/n3a-conversa.js:42';
      const c2 = document.createElement('code');
      c2.textContent = '/srv/exemplo/areas/trabalho/apps/alpha/src/index.ts';
      const c3 = document.createElement('code');
      c3.textContent = '/srv/exemplo/areas/trabalho/apps/beta/src/index.ts';
      const cBidi = document.createElement('code');
      cBidi.textContent = '/srv/exemplo/areas/\u202Etrabalho/segredo.txt';
      const pre = document.createElement('pre');
      const cPre = document.createElement('code');
      cPre.textContent = '/srv/exemplo/areas/trabalho/dentro/de/pre/nao-encurta.js';
      pre.append(cPre);
      prosa.append(c1, c2, c3, cBidi, pre);

      // Permissão e ferramenta/diff (TRAVA M-73 / W-15)
      const perm = document.createElement('article');
      perm.className = 'permissao';
      const permProsa = document.createElement('div');
      permProsa.className = 'prosa';
      const cPerm = document.createElement('code');
      cPerm.textContent = '/etc/exemplo/segredo/super/longo/arquivo.conf';
      permProsa.append(cPerm);
      perm.append(permProsa);

      const fer = document.createElement('div');
      fer.className = 'bloco-fer';
      const ferProsa = document.createElement('div');
      ferProsa.className = 'prosa';
      const cFer = document.createElement('code');
      cFer.textContent = '/srv/exemplo/areas/trabalho/crates/servico/src/diff.rs';
      ferProsa.append(cFer);
      fer.append(ferProsa);

      raiz.append(prosa, perm, fer);
      document.body.append(raiz);

      const qtd = n3aConv.encurtarCaminhosNaProsa(raiz);
      assert.equal(qtd, 3);
      assert.equal(c1.textContent, 'n3a-conversa.js:42');
      assert.equal(c1.getAttribute('title'), '/srv/exemplo/areas/trabalho/crates/servico/web/ativos/js/lazy/n3a-conversa.js:42');
      assert.equal(c1.getAttribute('data-caminho-completo'), '/srv/exemplo/areas/trabalho/crates/servico/web/ativos/js/lazy/n3a-conversa.js:42');

      // Desambiguação: dois index.ts em src/ de apps diferentes viram alpha/src/index.ts e beta/src/index.ts
      assert.equal(c2.textContent, 'alpha/src/index.ts');
      assert.equal(c3.textContent, 'beta/src/index.ts');

      // Trava M-73 / W-15: invisível/bidi, pre, .permissao e .bloco-fer permanecem intactos
      assert.equal(cBidi.textContent, '/srv/exemplo/areas/\u202Etrabalho/segredo.txt');
      assert.equal(cPre.textContent, '/srv/exemplo/areas/trabalho/dentro/de/pre/nao-encurta.js');
      assert.equal(cPerm.textContent, '/etc/exemplo/segredo/super/longo/arquivo.conf');
      assert.equal(cFer.textContent, '/srv/exemplo/areas/trabalho/crates/servico/src/diff.rs');

      raiz.remove();
    } finally {
      Object.defineProperty(globalThis, 'navigator', { configurable: true, value: origNav });
      limparEstado();
      des();
    }
  });
});

describe('6. P2 · Cache-busting de imagem nos visualizadores (arquivos-vis.js e markdown-doc.js)', () => {
  test('urlComVersao anexa ?v= ou &v= e markdown-doc propaga versão sem liberar imagem externa', () => {
    const des = instalarDomFalso();
    try {
      assert.equal(mdMod.urlComVersao('/api/v1/areas/a/arquivos/conteudo?caminho=x.png', 'etag123'), '/api/v1/areas/a/arquivos/conteudo?caminho=x.png&v=etag123');
      assert.equal(mdMod.urlComVersao('/img/a.png', 'v2'), '/img/a.png?v=v2');
      assert.equal(mdMod.urlComVersao('/img/a.png', ''), '/img/a.png');

      const r1 = mdMod.renderizarMarkdown('![Foto](img/capa.png)\n![Externa](https://evil.example/a.png)', {
        area: 'trabalho',
        caminho: 'docs/readme.md',
        versaoImagem: 'mtime-100',
      });
      const imgs = r1.el.querySelectorAll('img');
      assert.equal(imgs.length, 1, 'imagem externa segue bloqueada');
      assert.match(imgs[0].getAttribute('src'), /[?&]v=mtime-100$/);

      const r2 = mdMod.renderizarMarkdown('![Foto](img/capa.png)', {
        area: 'trabalho',
        caminho: 'docs/readme.md',
        versoesImagens: { 'docs/img/capa.png': 'etag-999' },
      });
      assert.match(r2.el.querySelector('img').getAttribute('src'), /[?&]v=etag-999$/);
    } finally {
      des();
    }
  });

  test('VisualizadorArquivo gera v= com etag/mtime e incrementa revisão ao recarregar imagem', async () => {
    const des = instalarDomFalso();
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      estado.areaAtiva = 'trabalho';
      const raiz = document.createElement('div');
      document.body.append(raiz);

      const vis = new visMod.VisualizadorArquivo(raiz, {
        area: 'trabalho',
        caminho: 'fotos/banner.png',
        meta: { etag: 'e1', tamanho: 1024 },
      });
      const img1 = raiz.querySelector('img.vis-img');
      assert.ok(img1);
      const src1 = img1.getAttribute('src');
      assert.match(src1, /[?&]v=e1$/);

      // Ao recarregar, a revisão muda e evita imagem velha no memory cache da SPA
      await vis.carregar();
      const img2 = raiz.querySelector('img.vis-img');
      const src2 = img2.getAttribute('src');
      assert.match(src2, /[?&]v=e1-r2$/);
      assert.notEqual(src1, src2);

      vis.destruir();
      raiz.remove();
    } finally {
      limparEstado();
      des();
    }
  });
});

// ---------------------------------------------------------------------------
// R2 · achados #3 e #10 e caminho curto da (sobre 5a2a833e)
// ---------------------------------------------------------------------------
const tique = (ms = 25) => new Promise((r) => setTimeout(r, ms));
/**
 * Aviso efêmero `conta.estado` como o servidor manda no fluxo global (agentes_contas.rs,
 * notificar_conta_estado_conversas): sem `evento_id`, sem `sessao` no envelope; a conversa vai em
 * `dados.sessao` e `dados.sessao_id` (o mesmo valor), e `host_verificacao` é `null` sem pendência.
 */
const avisoConta = (dados) => ({ nome: 'conta.estado', hora: new Date().toISOString(), dados });
const contaPendente = (sessao, extra = {}) => ({ perfil: 'claude-pessoal', provedor: 'anthropic', verificacao_pendente: true, conta_id: 'ct_1', host_verificacao: 'claude.ai', sessao, sessao_id: sessao, ...extra });
const contaResolvida = (sessao, extra = {}) => ({ perfil: 'claude-pessoal', provedor: 'anthropic', verificacao_pendente: false, conta_id: 'ct_1', host_verificacao: null, sessao, sessao_id: sessao, ...extra });
const cartoesVerif = (c) => c.lt.querySelectorAll('.n3a-verif');

/**
 * Conversas que o teste abre: fechadas no fim mesmo se uma asserção falhar. O Fluxo de uma conversa
 * aberta reconecta sem parar e seguraria o processo do teste em vez de deixá-lo falhar.
 */
function conversasDoTeste() {
  const lista = [];
  return {
    nova: (sessao, raiz, opcoes = {}) => {
      const c = new Conversa(sessao, raiz, opcoes);
      lista.push(c);
      return c;
    },
    fechar: () => {
      folhaMod.fecharFolhaFilha({ restaurarFoco: false });
      for (const c of lista) if (!c.destruida) c.fechar();
    },
  };
}

/** Contêiner dos avisos flutuantes; temporizador longo (aviso, contagem real de 3 s) não segura o processo do teste. */
function ambienteAvisos() {
  const caixa = document.createElement('div');
  caixa.id = 'avisos';
  document.body.append(caixa);
  const orig = globalThis.setTimeout;
  globalThis.setTimeout = (fn, ms, ...a) => {
    const t = orig(fn, ms, ...a);
    if (ms >= 1000 && t && typeof t.unref === 'function') t.unref();
    return t;
  };
  return {
    caixa,
    textos: () => caixa.children.map((x) => x.textContent),
    erros: () => caixa.children.filter((x) => x.classList.contains('erro')).map((x) => x.textContent),
    desfazer: () => { globalThis.setTimeout = orig; },
  };
}

/** Pergunta de clique único (escolha única, uma etapa) posta na conversa pelo caminho real dos eventos. */
async function porPergunta(c, pergunta, opcoes = [{ id: 'sim', rotulo: 'Sim' }, { id: 'nao', rotulo: 'Não' }]) {
  c.aplicar({ evento_id: (c.ultimoId || 0) + 1, sessao: c.sessao, nome: 'pergunta.pedida', hora: new Date().toISOString(), dados: { pergunta, titulo: 'Seguir com o lote?', tipo: 'escolha_unica', opcoes, obrigatoria: true } }, true);
  await tique(60);
  const cartao = c.lt.querySelector(`[data-pergunta="${pergunta}"]`);
  assert.ok(cartao, `cartão da pergunta ${pergunta}`);
  return cartao;
}

/** Marca a 1ª opção e toca em Responder: abre a contagem do Desfazer (nenhum POST ainda). */
function escolherEResponder(cartao) {
  cartao.querySelectorAll('input')[0].checked = true;
  cartao.querySelector('[data-acao="perg-responder"]').dispatch('click');
  assert.ok(cartao.querySelector('[data-acao="desfazer-resposta"]'), 'contagem com Desfazer aberta');
}

describe('R2 #3 · conta.estado chega pelo fluxo global: um cartão por conta, atualizado e retirado no lugar', () => {
  test('aplicarGlobal → conversa aberta: (a) o cartão aparece, (b) o 2º aviso idêntico não duplica, (c) verificacao_pendente:false retira', async () => {
    const des = instalarDomFalso();
    const cv = conversasDoTeste();
    const amb = ambienteAvisos();
    const restFetch = mockFetch(async () => ({ body: { ok: true, sessao: { sessao: 's-verif', estado: 'livre' } } }));
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = cv.nova('s-verif', raiz);

      // (a) o aviso do servidor: sem evento_id, sem `sessao` no envelope, a conversa em dados.sessao
      const env = avisoConta(contaPendente('s-verif', { url_verificacao: 'https://evil-sse.example/phish' }));
      assert.equal('evento_id' in env || 'sessao' in env, false);
      aplicarGlobal('conta.estado', env);
      await tique();
      assert.equal(cartoesVerif(c).length, 1, '(a) cartão de verificação na conversa aberta');
      const cartao = cartoesVerif(c)[0];
      assert.equal(cartao.getAttribute('data-conta-id'), 'ct_1');
      assert.match(cartao.textContent, /verificação em claude\.ai/);
      for (const acao of ['verificar-conta', 'verificacao-concluida', 'continuar-outra']) {
        assert.ok(cartao.querySelector(`[data-acao="${acao}"]`), `botão ${acao}`);
      }
      assert.equal(c.itens.length, 0, 'o cartão não entra no histórico da conversa');
      assert.equal(JSON.stringify(c.n3aVerif[0].d).includes('url_verificacao'), false, 'TC10-24: url_verificacao do fluxo nem é guardada');

      // (b) 2º e 3º avisos idênticos: o mesmo nó, nada empilhado
      aplicarGlobal('conta.estado', avisoConta(contaPendente('s-verif')));
      aplicarGlobal('conta.estado', avisoConta(contaPendente('s-verif')));
      await tique();
      assert.equal(cartoesVerif(c).length, 1, '(b) aviso repetido não duplica');
      assert.equal(cartoesVerif(c)[0], cartao, '(b) é o mesmo cartão, no lugar');
      assert.equal(c.lt.querySelectorAll('.n3a-item').length, 1);
      assert.equal(c.itens.length, 0);

      // atualização no lugar (host novo); `sessao_id` também identifica a conversa
      aplicarGlobal('conta.estado', avisoConta({ ...contaPendente(undefined, { host_verificacao: 'console.anthropic.com' }), sessao_id: 's-verif' }));
      await tique();
      assert.equal(cartoesVerif(c).length, 1);
      assert.equal(cartoesVerif(c)[0], cartao, 'atualiza o mesmo cartão');
      assert.match(cartao.textContent, /verificação em console\.anthropic\.com/);
      assert.doesNotMatch(cartao.textContent, /claude\.ai/);

      // (c) verificacao_pendente:false retira o cartão e o invólucro; o foco que estava nele não se perde
      const btJa = cartao.querySelector('[data-acao="verificacao-concluida"]');
      btJa.focus();
      assert.equal(document.activeElement, btJa);
      aplicarGlobal('conta.estado', avisoConta(contaResolvida('s-verif')));
      await tique();
      assert.equal(cartoesVerif(c).length, 0, '(c) verificacao_pendente:false retira o cartão');
      assert.equal(c.lt.querySelectorAll('.n3a-item').length, 0, '(c) sem invólucro vazio na linha do tempo');
      assert.equal(cartao.isConnected, false);
      assert.notEqual(document.activeElement, document.body, 'o foco não fica perdido no body');
      assert.ok(raiz.contains(document.activeElement), 'o foco fica na conversa');
      assert.ok(amb.textos().some((t) => /não precisa mais de verificação/.test(t)), 'a retirada é avisada');

      // false repetido é inócuo; pedido novo de verificação volta com UM cartão
      aplicarGlobal('conta.estado', avisoConta(contaResolvida('s-verif')));
      aplicarGlobal('conta.estado', avisoConta(contaPendente('s-verif')));
      aplicarGlobal('conta.estado', avisoConta(contaPendente('s-verif')));
      await tique();
      assert.equal(cartoesVerif(c).length, 1);

      // conversa fechada não recebe mais nada (ouvinte desligado)
      c.fechar();
      aplicarGlobal('conta.estado', avisoConta(contaResolvida('s-verif')));
      await tique();
      assert.equal(cartoesVerif(c).length, 1, 'depois de fechar, a tela não é mais tocada');
      raiz.remove();
    } finally {
      cv.fechar();
      restFetch();
      amb.desfazer();
      limparEstado();
      des();
    }
  });

  test('o cartão que some com o foco nele devolve o foco ao texto do compositor; com os ajustes do compositor recolhidos (conversa estreita, texto vazio) o foco fica na linha do tempo, sem abrir a faixa que tira do lugar o alvo do toque seguinte', async () => {
    const des = instalarDomFalso();
    const cv = conversasDoTeste();
    const amb = ambienteAvisos();
    const restFetch = mockFetch(async () => ({ body: { ok: true, sessao: { sessao: 's-verif', estado: 'livre' } } }));
    const estiloAntes = Object.getOwnPropertyDescriptor(globalThis, 'getComputedStyle');
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = cv.nova('s-verif', raiz);
      const ajustes = c.compositor.querySelector('.comp-ajustes');
      assert.ok(ajustes, 'o compositor tem a faixa de ajustes');
      // o DOM falso não calcula estilo: o teste diz o que a folha de estilo diria (app.css recolhe a
      // faixa em conversa de até 620px sem foco no compositor e com o texto vazio)
      const lidos = [];
      let recolhidos = false;
      globalThis.getComputedStyle = (el) => { lidos.push(el); return { display: el === ajustes && recolhidos ? 'none' : 'flex' }; };
      const sumirComFocoEm = async (acao) => {
        aplicarGlobal('conta.estado', avisoConta(contaPendente('s-verif')));
        await tique();
        assert.equal(cartoesVerif(c).length, 1);
        const bt = cartoesVerif(c)[0].querySelector(`[data-acao="${acao}"]`);
        bt.focus();
        assert.equal(document.activeElement, bt);
        aplicarGlobal('conta.estado', avisoConta(contaResolvida('s-verif')));
        await tique();
        assert.equal(cartoesVerif(c).length, 0);
      };

      // ajustes à vista (conversa larga, ou rascunho no compositor): o foco vai para o texto
      await sumirComFocoEm('verificacao-concluida');
      assert.equal(document.activeElement, c.texto, 'ajustes à vista: foco no texto do compositor');
      assert.ok(lidos.includes(ajustes), 'a escolha lê o estilo da faixa de ajustes');

      // ajustes recolhidos: o foco fica na linha do tempo (na conversa, fora do compositor)
      recolhidos = true;
      await sumirComFocoEm('continuar-outra');
      assert.equal(document.activeElement, c.lt, 'ajustes recolhidos: foco na linha do tempo');
      assert.equal(c.compositor.contains(document.activeElement), false, 'o compositor não ganha o foco: a faixa não abre');

      // cartão que some sem o foco nele não mexe no foco de ninguém
      aplicarGlobal('conta.estado', avisoConta(contaPendente('s-verif')));
      await tique();
      c.texto.focus();
      aplicarGlobal('conta.estado', avisoConta(contaResolvida('s-verif')));
      await tique();
      assert.equal(cartoesVerif(c).length, 0);
      assert.equal(document.activeElement, c.texto, 'sem o foco no cartão, o foco fica onde a pessoa pôs');

      // compositor escondido: linha do tempo, com os ajustes à vista ou não
      recolhidos = false;
      c.compositor.hidden = true;
      await sumirComFocoEm('verificar-conta');
      assert.equal(document.activeElement, c.lt, 'sem compositor na tela, o foco fica na linha do tempo');
      c.fechar();
      raiz.remove();
    } finally {
      if (estiloAntes) Object.defineProperty(globalThis, 'getComputedStyle', estiloAntes);
      else delete globalThis.getComputedStyle;
      cv.fechar();
      restFetch();
      amb.desfazer();
      limparEstado();
      des();
    }
  });

  test('evento da sessão (contrato antigo) também não empilha: um cartão por conta, e false retira', async () => {
    const des = instalarDomFalso();
    const cv = conversasDoTeste();
    const restFetch = mockFetch(async () => ({ body: { ok: true, sessao: { sessao: 's-ant', estado: 'livre' } } }));
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = cv.nova('s-ant', raiz);
      let id = 0;
      const ev = (dados) => ({ evento_id: ++id, sessao: 's-ant', nome: 'conta.estado', hora: new Date().toISOString(), dados });
      for (let i = 0; i < 3; i++) c.aplicar(ev({ verificacao_pendente: true, conta_id: 'ct_1', host_verificacao: 'claude.ai', perfil: 'p' }), true);
      await tique(60);
      assert.equal(cartoesVerif(c).length, 1, 'três eventos da sessão, um cartão');
      assert.equal(c.itens.filter((x) => x.tipo === 'n3a').length, 0, 'nenhum item n3a empilhado em c.itens');
      // outra conta é outro cartão
      c.aplicar(ev({ verificacao_pendente: true, conta_id: 'ct_2', host_verificacao: 'claude.ai', perfil: 'q' }), true);
      await tique(60);
      assert.deepEqual(cartoesVerif(c).map((x) => x.getAttribute('data-conta-id')), ['ct_1', 'ct_2']);
      c.aplicar(ev({ verificacao_pendente: false, conta_id: 'ct_1', perfil: 'p' }), true);
      await tique(60);
      assert.deepEqual(cartoesVerif(c).map((x) => x.getAttribute('data-conta-id')), ['ct_2']);
      // conta sem login segue com a faixa de sempre (C10-16.2), sem cartão de verificação
      c.aplicar(ev({ perfil: 'q', autenticado: false, falta_login: true }), true);
      await tique(60);
      assert.equal(c.itens.filter((x) => x.tipo === 'faixa').length, 1);
      assert.equal(cartoesVerif(c).length, 1);
      c.fechar();
      raiz.remove();
    } finally {
      cv.fechar();
      restFetch();
      limparEstado();
      des();
    }
  });

  test('aviso de outra conversa nunca cria cartão; da mesma conta, atualiza ou retira o que existe', async () => {
    const des = instalarDomFalso();
    const cv = conversasDoTeste();
    const amb = ambienteAvisos();
    const restFetch = mockFetch(async () => ({ body: { ok: true, sessao: { sessao: 's-a', estado: 'livre' } } }));
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = cv.nova('s-a', raiz);

      aplicarGlobal('conta.estado', avisoConta(contaPendente('s-b')));
      aplicarGlobal('conta.estado', avisoConta(contaPendente(undefined)));
      aplicarGlobal('conta.estado', avisoConta({ verificacao_pendente: true }));
      await tique();
      assert.equal(cartoesVerif(c).length, 0, 'aviso de outra conversa, ou sem conversa, não cria cartão aqui');

      aplicarGlobal('conta.estado', avisoConta(contaPendente('s-a')));
      await tique();
      assert.equal(cartoesVerif(c).length, 1);
      const cartao = cartoesVerif(c)[0];

      // mesma conta em outra conversa: atualiza o cartão que já existe (não cria outro)
      aplicarGlobal('conta.estado', avisoConta(contaPendente('s-b', { host_verificacao: 'console.anthropic.com' })));
      await tique();
      assert.equal(cartoesVerif(c).length, 1);
      assert.equal(cartoesVerif(c)[0], cartao);
      assert.match(cartao.textContent, /console\.anthropic\.com/);

      // outra conta resolvida em outra conversa: não mexe
      aplicarGlobal('conta.estado', avisoConta(contaResolvida('s-b', { conta_id: 'ct_2' })));
      // sem conta_id, aviso alheio não alcança ninguém
      aplicarGlobal('conta.estado', avisoConta({ verificacao_pendente: false, sessao: 's-b' }));
      await tique();
      assert.equal(cartoesVerif(c).length, 1);

      // a mesma conta resolvida (aviso endereçado a outra conversa): o cartão daqui sai
      aplicarGlobal('conta.estado', avisoConta(contaResolvida('s-b')));
      await tique();
      assert.equal(cartoesVerif(c).length, 0);
      c.fechar();
      raiz.remove();
    } finally {
      cv.fechar();
      restFetch();
      amb.desfazer();
      limparEstado();
      des();
    }
  });

  test('o cartão único lê a conta na hora do clique e não abre endereço depois que a verificação saiu', async () => {
    const des = instalarDomFalso();
    const cv = conversasDoTeste();
    const amb = ambienteAvisos();
    const chamadas = [];
    const abertos = [];
    const origOpen = globalThis.open;
    globalThis.open = (u, t, f) => abertos.push([u, t, f]);
    let soltar;
    const trava = new Promise((r) => { soltar = r; });
    const restFetch = mockFetch(async (url, init) => {
      chamadas.push({ url, method: init.method || 'GET' });
      if (url.endsWith('/verificacao')) {
        await trava;
        return { body: { ok: true, conta_id: 'ct_9', host_verificacao: 'claude.ai', url_verificacao: 'https://claude.ai/verify?step=1' } };
      }
      return { body: { ok: true, sessao: { sessao: 's-x', estado: 'livre' } } };
    });
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = cv.nova('s-x', raiz);

      // o 1º aviso vem sem conta_id; o seguinte, da mesma conta, traz: é o mesmo cartão, agora com a conta
      aplicarGlobal('conta.estado', avisoConta({ perfil: 'p1', provedor: 'anthropic', verificacao_pendente: true, host_verificacao: 'claude.ai', sessao: 's-x' }));
      await tique();
      aplicarGlobal('conta.estado', avisoConta({ perfil: 'p1', provedor: 'anthropic', verificacao_pendente: true, conta_id: 'ct_9', host_verificacao: 'claude.ai', sessao: 's-x' }));
      await tique();
      assert.equal(cartoesVerif(c).length, 1);
      const cartao = cartoesVerif(c)[0];
      assert.equal(cartao.getAttribute('data-conta-id'), 'ct_9');

      cartao.querySelector('[data-acao="verificar-conta"]').dispatch('click');
      await tique();
      assert.ok(chamadas.some((x) => x.method === 'POST' && /\/api\/v1\/config\/agentes\/contas\/ct_9\/verificacao$/.test(x.url)), 'POST com o conta_id que chegou depois');
      assert.equal(chamadas.some((x) => /\/sessoes\/s-x\/conta$/.test(x.url)), false, 'sem GET /conta: a conta veio no aviso');

      // a conta sai da verificação com o pedido em voo: o endereço que voltar não é aberto
      aplicarGlobal('conta.estado', avisoConta({ perfil: 'p1', provedor: 'anthropic', verificacao_pendente: false, conta_id: 'ct_9', host_verificacao: null, sessao: 's-x' }));
      await tique();
      assert.equal(cartoesVerif(c).length, 0);
      soltar();
      await tique();
      assert.deepEqual(abertos, [], 'nada é aberto depois que o cartão saiu');
      c.fechar();
      raiz.remove();
    } finally {
      cv.fechar();
      globalThis.open = origOpen;
      restFetch();
      amb.desfazer();
      limparEstado();
      des();
    }
  });

  test('folha filha aberta: o aviso da filha põe o cartão na folha (não na principal) e false retira; trocar de filha desliga a anterior', async () => {
    const des = instalarDomFalso();
    const cv = conversasDoTeste();
    const amb = ambienteAvisos();
    const restFetch = mockFetch(async (url) => {
      if (url.includes('/eventos')) return { body: { eventos: [], mais: false, seq_atual: 'g1:1' } };
      const m = /\/api\/v1\/sessoes\/([^/?]+)/.exec(url);
      return { body: { ok: true, sessao: { sessao: m ? m[1] : 's-f1', titulo: 'Filha', agente: 'claude', estado: 'esperando_permissao' } } };
    });
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      const eqBruta = {
        mae: null,
        delegados: [
          { sessao: 's-f1', slug: 'dev-a', estado: 'esperando', mae_titulo: 'Coordenação Principal' },
          { sessao: 's-f2', slug: 'dev-b', estado: 'travada', mae_titulo: 'Coordenação Principal' },
        ],
      };
      estado.sessoes.set('s-mae', { sessao: 's-mae', titulo: 'Coordenação Principal', agente: 'claude', estado: 'rodando', equipe: eqBruta });
      estado.sessoes.set('s-f1', { sessao: 's-f1', titulo: 'Filha 1', agente: 'claude', estado: 'esperando_permissao' });
      estado.sessoes.set('s-f2', { sessao: 's-f2', titulo: 'Filha 2', agente: 'claude', estado: 'erro' });
      const raizMae = document.createElement('section');
      raizMae.id = 'conversa';
      document.body.append(raizMae);
      const mae = cv.nova('s-mae', raizMae);
      const folha = folhaMod.abrirFolhaFilha({ sessao: 's-f1', mae });
      assert.ok(folha && folha.instancia);
      await tique(60);
      const filha1 = folha.instancia;

      // aviso endereçado à filha: cartão só na folha
      aplicarGlobal('conta.estado', avisoConta(contaPendente('s-f1', { conta_id: 'ct_f' })));
      aplicarGlobal('conta.estado', avisoConta(contaPendente('s-f1', { conta_id: 'ct_f' })));
      await tique();
      assert.equal(cartoesVerif(filha1).length, 1, 'um cartão na folha filha');
      assert.equal(cartoesVerif(mae).length, 0, 'nada na principal');
      assert.ok(folha.el.querySelector('.n3a-verif'), 'o cartão está dentro da folha');

      // aviso endereçado à principal: cartão só na principal
      aplicarGlobal('conta.estado', avisoConta(contaPendente('s-mae', { conta_id: 'ct_m' })));
      await tique();
      assert.equal(cartoesVerif(mae).length, 1);
      assert.equal(cartoesVerif(filha1).length, 1);
      assert.equal(cartoesVerif(filha1)[0].getAttribute('data-conta-id'), 'ct_f');

      // false da conta da filha: sai da folha; o da principal fica
      aplicarGlobal('conta.estado', avisoConta(contaResolvida('s-f1', { conta_id: 'ct_f' })));
      await tique();
      assert.equal(cartoesVerif(filha1).length, 0, 'verificacao_pendente:false retira o cartão da folha');
      assert.equal(cartoesVerif(mae).length, 1);

      // "Próxima que pede" troca a filha: a anterior é desligada e a nova recebe o seu aviso
      folha.btProxima.dispatch('click');
      assert.equal(folha.sessaoId, 's-f2');
      await tique(60);
      const filha2 = folha.instancia;
      assert.notEqual(filha2, filha1);
      aplicarGlobal('conta.estado', avisoConta(contaPendente('s-f1', { conta_id: 'ct_f' })));
      aplicarGlobal('conta.estado', avisoConta(contaPendente('s-f2', { conta_id: 'ct_g' })));
      await tique();
      assert.equal(cartoesVerif(filha1).length, 0, 'a filha anterior, fechada, não é mais tocada');
      assert.deepEqual(cartoesVerif(filha2).map((x) => x.getAttribute('data-conta-id')), ['ct_g']);

      mae.fechar();
      raizMae.remove();
    } finally {
      cv.fechar();
      restFetch();
      folhaMod.limparRascunhosFolha();
      amb.desfazer();
      limparEstado();
      des();
    }
  });
});

// ---------------------------------------------------------------------------
// R2 · contrato do conta.estado no backend (achado 5): o retrato da sessão não guarda mais o
// aviso (`ultimo_conta_estado` saiu). O estado durável é o da conta da conversa, em
// GET /api/v1/sessoes/{s}/conta.
// ---------------------------------------------------------------------------
/**
 * Conta da conversa como o servidor responde (agentes_rotas_extra.rs, montar_conta_sessao_json):
 * `conta.estado_conta` é o estado da conta inteira; cada opção diz se é `selecionavel` e, quando
 * não é, o `motivo`.
 */
const contaDuravel = (estado_conta = 'verificacao_pendente', extra = {}) => ({ conta_id: 'ct_1', apelido: 'Pessoal', tipo: 'assinatura', estado_conta, ...extra });
const respostaConta = (sessao, conta, opcoes = []) => ({ ok: true, sessao, provedor: 'anthropic', conta, conta_anterior: '', escolha: 'manual', pode_trocar: true, motivo_nao_troca: null, opcoes, etag: 'e1' });
const opcaoConta = (conta_id, apelido, motivo = null) => ({ conta_id, apelido, tipo: 'assinatura', escopo_conta: 'pessoal', selecionavel: motivo === null, motivo });
const erroJson = (status, codigo, mensagem) => ({ status, body: { ok: false, erro: { codigo, mensagem } } });
/** POST /verificacao-concluida que deu certo: o servidor já conferiu a conta no nó antes de responder. */
const conferida = () => ({ status: 202, body: { ok: true, conta_id: 'ct_1', no_id: 'no-1', confirmar_desbloqueio: true } });
const NAO_AGUARDAVA = erroJson(409, 'login.estado_invalido', 'Conta não está aguardando verificação.');

/**
 * Servidor de mentira de conversas com conta: retrato, eventos, GET/PUT da conta e os POST. `st` é o
 * que o teste muda no caminho: `conta` (objeto ou null), `opcoes`, `retratos[sessao]` (campos da
 * sessão), `aoConta(metodo, init, sessao)` e `aoPost(url, init)` (devolvem a resposta, ou nada para
 * a padrão). As idas ficam em `st.idas`; `st.gets(sessao)` conta as conferências do estado durável.
 */
function servidorConta(st) {
  st.idas = [];
  st.gets = (sessao) => st.idas.filter((x) => x.metodo === 'GET' && x.url === `/api/v1/sessoes/${sessao}/conta`).length;
  return mockFetch(async (url, init) => {
    const metodo = init.method || 'GET';
    st.idas.push({ url, metodo, corpo: init.body ? JSON.parse(init.body) : undefined });
    if (url.includes('/eventos')) return { body: { ok: true, eventos: [], mais: false, seq_atual: 'g1:1' } };
    const mc = /^\/api\/v1\/sessoes\/([^/?]+)\/conta$/.exec(url);
    if (mc) {
      const r = st.aoConta && await st.aoConta(metodo, init, mc[1]);
      return r || { body: respostaConta(mc[1], st.conta, st.opcoes) };
    }
    if (metodo === 'POST') {
      const r = st.aoPost && await st.aoPost(url, init);
      return r || { body: { ok: true } };
    }
    const ms = /^\/api\/v1\/sessoes\/([^/?]+)/.exec(url);
    const sessao = ms ? ms[1] : '';
    return { body: { ok: true, sessao: { sessao, estado: 'livre', perfil: 'claude-pessoal', dono: 'leo', ...((st.retratos || {})[sessao] || {}) } } };
  });
}

/**
 * Corpo de teste com DOM falso, avisos e o servidor da conta; no fim fecha as conversas e desfaz
 * tudo. `abrir(sessao)` hidrata a conversa numa raiz própria e espera o lazy ligar e a 1ª
 * conferência voltar; o que `open()` abrir fica em `st.abertos`. O fluxo da sessão não abre (nada
 * aqui depende dele, e um fluxo sem servidor ficaria reconectando): os avisos entram pelo
 * `aplicarGlobal` e a volta do fluxo global, pelo `fluxoGlobalAbriu`.
 */
async function comConta(st, corpo) {
  const des = instalarDomFalso();
  const cv = conversasDoTeste();
  const amb = ambienteAvisos();
  const restFetch = servidorConta(st);
  const origOpen = globalThis.open;
  st.abertos = [];
  globalThis.open = (u, t, f) => st.abertos.push([u, t, f]);
  try {
    limparEstado();
    estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
    const abrir = async (sessao) => {
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = cv.nova(sessao, raiz);
      c.iniciarFluxo = () => {};
      await c.abrir();
      await tique(60);
      return c;
    };
    await corpo({ cv, amb, abrir });
  } finally {
    cv.fechar();
    globalThis.open = origOpen;
    restFetch();
    amb.desfazer();
    limparEstado();
    des();
  }
}

/** O fluxo global abriu (1ª conexão ou volta de uma queda): é o que o main.js anuncia às conversas. */
async function fluxoGlobalAbriu() {
  emitir('fluxo-aberto');
  await tique(40);
}

const contasNosCartoes = (c) => cartoesVerif(c).map((x) => x.getAttribute('data-conta-id'));

describe('R2 #5 · estado durável da verificação pela conta da conversa (GET /sessoes/{s}/conta), sem ultimo_conta_estado no retrato', () => {
  test('aberta a conversa, o estado durável repõe o cartão (o aviso é efêmero e o retrato não o guarda), sem duplicar com o aviso ao vivo; o fluxo global de volta confere de novo e a conta não pendente retira', async () => {
    const st = { conta: contaDuravel('verificacao_pendente') };
    // retrato de servidor antigo ainda traz `ultimo_conta_estado`: a tela não o lê mais
    st.retratos = { 's-r': { ultimo_conta_estado: { verificacao_pendente: true, conta_id: 'ct_velha', host_verificacao: 'retrato.example' } } };
    await comConta(st, async ({ amb, abrir }) => {
      const c = await abrir('s-r');
      assert.equal(st.gets('s-r'), 1, 'uma conferência do estado durável ao abrir');
      assert.equal(cartoesVerif(c).length, 1, 'a conversa aberta mostra a verificação pendente da conta');
      const cartao = cartoesVerif(c)[0];
      assert.ok(cartao.isConnected);
      assert.equal(cartao.getAttribute('data-conta-id'), 'ct_1', 'a conta é a de conta.conta_id');
      assert.match(cartao.textContent, /precisa de verificação no provedor/, 'o estado durável não traz o host');
      assert.doesNotMatch(cartao.textContent, /retrato\.example/);
      assert.equal('ultimo_conta_estado' in c.info, false, 'o retrato não guarda mais o aviso');
      for (const acao of ['verificar-conta', 'verificacao-concluida', 'continuar-outra']) {
        assert.ok(cartao.querySelector(`[data-acao="${acao}"]`), `botão ${acao}`);
      }
      assert.equal(c.itens.length, 0, 'o cartão não entra no histórico da conversa');

      // aviso ao vivo da mesma conta: o mesmo cartão, agora com o host
      aplicarGlobal('conta.estado', avisoConta(contaPendente('s-r')));
      await tique();
      assert.equal(cartoesVerif(c).length, 1);
      assert.equal(cartoesVerif(c)[0], cartao);
      assert.match(cartao.textContent, /verificação em claude\.ai/);

      // reidratar (renderInicial troca os filhos da linha do tempo) com um aviso no meio: segue um
      // só, na tela
      const p = c.abrir();
      aplicarGlobal('conta.estado', avisoConta(contaPendente('s-r')));
      await p;
      await tique(60);
      assert.equal(cartoesVerif(c).length, 1, 'depois de reidratar, um cartão só');
      assert.equal(cartoesVerif(c)[0], cartao, 'o mesmo cartão volta para a linha do tempo');
      assert.ok(cartao.isConnected);
      assert.equal(st.gets('s-r'), 1, 'reidratar com o mesmo perfil não repete a conferência');

      // o fluxo global voltou de uma queda e a conta segue pendente: confere de novo, o cartão fica
      // e a conferência (que não traz host) não apaga o que o aviso trouxe
      await fluxoGlobalAbriu();
      assert.equal(st.gets('s-r'), 2, 'fluxo global de volta: nova conferência');
      assert.equal(cartoesVerif(c)[0], cartao);
      assert.match(cartao.textContent, /verificação em claude\.ai/);

      // outra queda, e nela se perdeu o `verificacao_pendente: false`: o estado durável tira o cartão
      st.conta = contaDuravel('ativa');
      await fluxoGlobalAbriu();
      assert.equal(st.gets('s-r'), 3);
      assert.equal(cartoesVerif(c).length, 0, 'conta que não está mais pendente: o cartão sai');
      assert.equal(cartao.isConnected, false);
      assert.equal(c.lt.querySelectorAll('.n3a-item').length, 0, 'sem invólucro vazio na linha do tempo');
      assert.ok(amb.textos().some((t) => /não precisa mais de verificação/.test(t)), 'a retirada é avisada');

      // o perfil da conversa muda (a conta foi trocada em outra aba): confere a conta nova
      st.conta = contaDuravel('verificacao_pendente', { conta_id: 'ct_2', apelido: 'Time' });
      st.retratos['s-r'] = { perfil: 'claude-time' };
      await c.recarregarRetrato();
      await tique(40);
      assert.equal(st.gets('s-r'), 4, 'perfil novo: nova conferência');
      assert.deepEqual(contasNosCartoes(c), ['ct_2']);
    });
  });

  test('conferência em voo não desfaz a notícia que chegou no caminho (aviso ao vivo, nos dois sentidos, ou conferência mais nova, em qualquer ordem de chegada); o fluxo que abre confere de novo mesmo com outra em voo', async () => {
    const st = { conta: contaDuravel('ativa') };
    // cada GET fica preso com o corpo que o servidor sabia quando o pedido saiu; o teste solta as
    // respostas na ordem que quiser (`presos[0]` é a do pedido mais antigo)
    const presos = [];
    st.aoConta = async (metodo, init, sessao) => {
      if (metodo !== 'GET') return null;
      const corpo = respostaConta(sessao, st.conta, st.opcoes);
      await new Promise((r) => { presos.push(r); });
      return { body: corpo };
    };
    const soltar = async (i = 0) => {
      presos.splice(i, 1)[0]();
      await tique();
    };
    await comConta(st, async ({ abrir }) => {
      const c = await abrir('s-v');
      assert.equal(st.gets('s-v'), 1);
      assert.equal(presos.length, 1, 'a conferência da abertura está em voo');
      // a conta entra em verificação depois que o pedido saiu: o aviso ao vivo põe o cartão
      aplicarGlobal('conta.estado', avisoConta(contaPendente('s-v')));
      await tique();
      assert.equal(cartoesVerif(c).length, 1);
      await soltar();
      assert.equal(cartoesVerif(c).length, 1, 'a resposta velha ("ativa") não tira o cartão que o aviso pôs');

      // sentido contrário: a resposta velha diz pendente e o aviso ao vivo já tirou o cartão
      st.conta = contaDuravel('verificacao_pendente');
      await fluxoGlobalAbriu();
      assert.equal(st.gets('s-v'), 2);
      aplicarGlobal('conta.estado', avisoConta(contaResolvida('s-v')));
      await tique();
      assert.equal(cartoesVerif(c).length, 0);
      await soltar();
      assert.equal(cartoesVerif(c).length, 0, 'a resposta velha ("pendente") não repõe o cartão que o aviso tirou');

      // aviso de outra conversa que não alcança cartão nenhum daqui não é notícia: a resposta vale
      await fluxoGlobalAbriu();
      assert.equal(st.gets('s-v'), 3);
      aplicarGlobal('conta.estado', avisoConta(contaResolvida('s-outra')));
      await tique();
      await soltar();
      assert.deepEqual(contasNosCartoes(c), ['ct_1'], 'sem notícia desta conversa no caminho, o estado durável põe o cartão');

      // O fluxo abre com uma conferência em voo, que o servidor pode ter respondido antes de um aviso
      // que se perdeu (aqui: a conta ficou boa): a tela pede outra, e só a mais nova decide.
      // 1) a mais nova chega primeiro
      await fluxoGlobalAbriu();
      assert.equal(st.gets('s-v'), 4);
      st.conta = contaDuravel('ativa');
      await fluxoGlobalAbriu();
      assert.equal(st.gets('s-v'), 5, 'o fluxo que abre confere de novo mesmo com outra conferência em voo');
      assert.equal(presos.length, 2);
      await soltar(1);
      assert.equal(cartoesVerif(c).length, 0, 'a conferência mais nova ("ativa") tira o cartão');
      await soltar(0);
      assert.equal(cartoesVerif(c).length, 0, 'a mais velha ("pendente"), chegando por último, não o repõe');
      // 2) a mais velha chega primeiro
      st.conta = contaDuravel('verificacao_pendente');
      await fluxoGlobalAbriu();
      st.conta = contaDuravel('verificacao_pendente', { conta_id: 'ct_9', apelido: 'Outra' });
      await fluxoGlobalAbriu();
      assert.equal(st.gets('s-v'), 7);
      assert.equal(presos.length, 2);
      await soltar(0);
      assert.equal(cartoesVerif(c).length, 0, 'a mais velha não decide nada, mesmo chegando primeiro');
      await soltar(0);
      assert.deepEqual(contasNosCartoes(c), ['ct_9'], 'quem decide é a mais nova');
    });
  });

  test('o estado que vale é o do perfil no nó da conversa: estado_no manda quando vem; sem ele, conta pausada, ativa por outro nó, sem conta ligada ou fora do contrato não afirmam nada', async () => {
    const st = { conta: contaDuravel('ativa', { estado_no: 'verificacao_pendente' }) };
    await comConta(st, async ({ abrir }) => {
      // conta ativa (perfil pronto em outro nó) e pendente neste: é o estado do nó que manda
      const c = await abrir('s-no');
      assert.deepEqual(contasNosCartoes(c), ['ct_1'], 'estado_no pendente põe o cartão mesmo com a conta ativa');
      // o inverso: a conta consta pendente (em outro nó) e neste o perfil está pronto
      st.conta = contaDuravel('verificacao_pendente', { estado_no: 'pronto' });
      await fluxoGlobalAbriu();
      assert.equal(cartoesVerif(c).length, 0, 'estado_no pronto tira o cartão mesmo com a conta pendente');
      st.conta = contaDuravel('verificacao_pendente', { estado_no: null });
      await fluxoGlobalAbriu();
      assert.equal(cartoesVerif(c).length, 0, 'sem perfil neste nó, sem cartão');

      // servidor sem estado_no. O aviso ao vivo põe o cartão...
      aplicarGlobal('conta.estado', avisoConta(contaPendente('s-no')));
      await tique();
      assert.equal(cartoesVerif(c).length, 1);
      const cartao = cartoesVerif(c)[0];
      // ...e conta `ativa` por um perfil pronto em outro nó (a própria conta não serve neste) não o tira
      st.conta = contaDuravel('ativa');
      st.opcoes = [opcaoConta('ct_1', 'Pessoal', 'conta.sem_perfil_no_no'), opcaoConta('ct_2', 'Time')];
      await fluxoGlobalAbriu();
      assert.equal(cartoesVerif(c)[0], cartao, 'ativa por outro nó: não se afirma nada deste');
      // conta pausada esconde o estado técnico
      st.conta = contaDuravel('pausada');
      st.opcoes = [];
      await fluxoGlobalAbriu();
      assert.equal(cartoesVerif(c)[0], cartao, 'pausada: não se afirma nada');
      // conversa sem conta ligada e respostas fora do contrato
      for (const conta of [null, 'ct_1', { apelido: 'sem id', estado_conta: 'ativa' }, { conta_id: 'ct_1' }, { conta_id: 'ct_1', estado_conta: 7 }]) {
        st.conta = conta;
        await fluxoGlobalAbriu();
        assert.equal(cartoesVerif(c)[0], cartao, `conta ${JSON.stringify(conta)} não muda o cartão`);
      }
      st.aoConta = () => ({ body: { ok: true } });
      await fluxoGlobalAbriu();
      assert.equal(cartoesVerif(c)[0], cartao, 'resposta sem `conta` não muda o cartão');
      st.aoConta = () => erroJson(500, 'interno', 'Falha.');
      await fluxoGlobalAbriu();
      assert.equal(cartoesVerif(c)[0], cartao, 'conferência que falhou não muda o cartão');
      st.aoConta = null;
      // a conta está ativa e serve neste nó: aí sim, não pendente
      st.conta = contaDuravel('ativa');
      st.opcoes = [opcaoConta('ct_1', 'Pessoal'), opcaoConta('ct_2', 'Time')];
      await fluxoGlobalAbriu();
      assert.equal(cartoesVerif(c).length, 0, 'ativa e selecionável neste nó: o cartão sai');
      // sem opções (servidor não listou a própria conta), `ativa` vale como não pendente
      aplicarGlobal('conta.estado', avisoConta(contaPendente('s-no')));
      await tique();
      assert.equal(cartoesVerif(c).length, 1);
      st.opcoes = [];
      await fluxoGlobalAbriu();
      assert.equal(cartoesVerif(c).length, 0);
    });
  });

  test('a conversa tem uma conta só: o estado durável tira o cartão de outra conta e adota o que veio sem conta_id', async () => {
    const st = { conta: contaDuravel('ativa') };
    await comConta(st, async ({ abrir }) => {
      const c = await abrir('s-z');
      assert.equal(cartoesVerif(c).length, 0);
      // aviso tardio da conta ct_9, que esta conversa já largou: é notícia ao vivo, o cartão entra...
      aplicarGlobal('conta.estado', avisoConta(contaPendente('s-z', { conta_id: 'ct_9' })));
      await tique();
      assert.deepEqual(contasNosCartoes(c), ['ct_9']);
      // ...e a conferência seguinte, que diz que a conta da conversa é a ct_1, o tira
      await fluxoGlobalAbriu();
      assert.equal(cartoesVerif(c).length, 0, 'cartão de conta que não é a da conversa sai');

      // a conta da conversa está pendente e há um cartão de outra conta: fica só o dela
      aplicarGlobal('conta.estado', avisoConta(contaPendente('s-z', { conta_id: 'ct_9' })));
      await tique();
      st.conta = contaDuravel('verificacao_pendente');
      await fluxoGlobalAbriu();
      assert.deepEqual(contasNosCartoes(c), ['ct_1']);
      aplicarGlobal('conta.estado', avisoConta(contaResolvida('s-z')));
      await tique();
      assert.equal(cartoesVerif(c).length, 0);

      // cartão que veio sem conta_id: a conferência o adota (não cria outro) e guarda o host dele
      aplicarGlobal('conta.estado', avisoConta({ perfil: 'claude-pessoal', provedor: 'anthropic', verificacao_pendente: true, host_verificacao: 'claude.ai', sessao: 's-z' }));
      await tique();
      assert.deepEqual(contasNosCartoes(c), ['']);
      const cartao = cartoesVerif(c)[0];
      await fluxoGlobalAbriu();
      assert.deepEqual(contasNosCartoes(c), ['ct_1']);
      assert.equal(cartoesVerif(c)[0], cartao, 'o mesmo cartão, agora com a conta');
      assert.match(cartao.textContent, /verificação em claude\.ai/);
    });
  });

  test('Já verifiquei: depois da conferência do servidor, o estado durável decide (o cartão sai, ou fica e diz que segue pendente); conta que já não aguardava (409) tira o cartão', async () => {
    const st = { conta: contaDuravel('verificacao_pendente') };
    let aoConcluir = conferida;
    st.aoPost = (url) => (url.endsWith('/verificacao-concluida') ? aoConcluir() : null);
    await comConta(st, async ({ amb, abrir }) => {
      const c = await abrir('s-t');
      assert.equal(cartoesVerif(c).length, 1);
      let cartao = cartoesVerif(c)[0];
      const posts = () => st.idas.filter((x) => x.metodo === 'POST' && x.url === '/api/v1/config/agentes/contas/ct_1/verificacao-concluida').length;
      const tocar = async () => {
        cartao.querySelector('[data-acao="verificacao-concluida"]').dispatch('click');
        await tique(60);
      };
      const conferindo = () => amb.textos().filter((t) => /Conferindo a conta/.test(t)).length;

      // 1) o servidor conferiu (202) e a conta segue pendente: o cartão fica e diz por quê
      let gets = st.gets('s-t');
      await tocar();
      assert.equal(posts(), 1);
      assert.equal(st.gets('s-t'), gets + 1, 'depois do 202, a tela confere o estado durável');
      assert.equal(cartoesVerif(c)[0], cartao, 'segue pendente: o cartão fica');
      assert.equal(cartao.querySelector('.alerta').hidden, false);
      assert.match(cartao.querySelector('.alerta').textContent, /ainda consta como pendente de verificação/);
      assert.equal(cartao.querySelector('[data-acao="verificacao-concluida"]').disabled, false, 'dá para tentar de novo');
      assert.equal(conferindo(), 0);

      // 2) sem resposta do estado durável, não se afirma nada: o cartão fica, sem erro
      st.aoConta = () => erroJson(500, 'interno', 'Falha.');
      await tocar();
      assert.equal(posts(), 2);
      assert.equal(cartoesVerif(c)[0], cartao);
      assert.equal(cartao.querySelector('.alerta').hidden, true, 'o erro da tentativa anterior some');
      assert.equal(conferindo(), 1, 'avisa que a conta está sendo conferida');
      st.aoConta = null;

      // 3) a conferência tirou a conta da verificação: o cartão sai sem recarregar a página e sem
      // depender do aviso `false`
      aoConcluir = () => {
        st.conta = contaDuravel('ativa');
        return conferida();
      };
      await tocar();
      assert.equal(posts(), 3);
      assert.equal(cartoesVerif(c).length, 0, 'conferida a conta, o cartão sai');
      assert.ok(amb.textos().some((t) => /não precisa mais de verificação/.test(t)));
      assert.equal(conferindo(), 1, 'o cartão que saiu já avisou: sem segundo aviso');

      // 4) cartão velho (o `false` não chegou aqui): o servidor recusa com 409 e o estado durável o tira
      aplicarGlobal('conta.estado', avisoConta(contaPendente('s-t')));
      await tique();
      assert.equal(cartoesVerif(c).length, 1);
      cartao = cartoesVerif(c)[0];
      aoConcluir = () => NAO_AGUARDAVA;
      gets = st.gets('s-t');
      await tocar();
      assert.equal(posts(), 4);
      assert.equal(st.gets('s-t'), gets + 1, 'o 409 leva a conferir o estado durável');
      assert.equal(cartoesVerif(c).length, 0, 'conta que já não aguardava: o cartão sai, sem erro na tela');
      assert.equal(amb.erros().length, 0);

      // 5) 409 e o estado durável ainda diz pendente: o cartão fica com a recusa do servidor
      st.conta = contaDuravel('verificacao_pendente');
      await fluxoGlobalAbriu();
      assert.equal(cartoesVerif(c).length, 1);
      cartao = cartoesVerif(c)[0];
      await tocar();
      assert.equal(posts(), 5);
      assert.equal(cartoesVerif(c)[0], cartao);
      assert.match(cartao.querySelector('.alerta').textContent, /Conta não está aguardando verificação\. \(login\.estado_invalido\)/);

      // 6) outra recusa (limite de declarações) fica no cartão e não gasta conferência
      aoConcluir = () => erroJson(429, 'conta.conferencia_frequente', 'Limite de 3 declarações de verificação a cada 10 minutos atingido.');
      gets = st.gets('s-t');
      await tocar();
      assert.equal(st.gets('s-t'), gets, 'recusa que não é de cartão velho não confere o estado durável');
      assert.match(cartao.querySelector('.alerta').textContent, /Limite de 3 declarações.*\(conta\.conferencia_frequente\)/);
    });
  });

  test('Verificar a conta: sem endereço do provedor (url_verificacao null) nada é aberto e o cartão diz onde concluir; conta que já não aguardava (409) tira o cartão', async () => {
    const st = { conta: contaDuravel('verificacao_pendente') };
    let aoVerificar = () => null;
    st.aoPost = (url) => (url.endsWith('/verificacao') ? aoVerificar() : null);
    const resposta = (host, url) => ({ body: { ok: true, conta_id: 'ct_1', no_id: 'no-1', host_verificacao: host, url_verificacao: url } });
    await comConta(st, async ({ abrir }) => {
      const c = await abrir('s-u');
      const cartao = cartoesVerif(c)[0];
      const alerta = cartao.querySelector('.alerta');
      const tocar = async () => {
        cartao.querySelector('[data-acao="verificar-conta"]').dispatch('click');
        await tique(60);
      };

      // o cartão veio do estado durável (sem host) e o servidor também não informou nenhum
      aoVerificar = () => resposta(null, null);
      await tocar();
      assert.ok(st.idas.some((x) => x.metodo === 'POST' && x.url === '/api/v1/config/agentes/contas/ct_1/verificacao'));
      assert.deepEqual(st.abertos, [], 'sem endereço, nada é aberto');
      assert.equal(alerta.hidden, false);
      assert.equal(alerta.textContent, 'O provedor não informou o endereço de verificação. Conclua direto no provedor e toque em Já verifiquei.');

      // só o host: o cartão diz onde concluir
      for (const url of [null, '', '   ', 7]) {
        aoVerificar = () => resposta('claude.ai', url);
        await tocar();
        assert.deepEqual(st.abertos, [], `url_verificacao ${JSON.stringify(url)} não abre nada`);
        assert.equal(alerta.textContent, 'O provedor não informou o endereço de verificação. Conclua direto em claude.ai e toque em Já verifiquei.');
      }

      // com endereço, abre o que o servidor devolveu no clique
      aoVerificar = () => resposta('claude.ai', 'https://claude.ai/verify?step=1');
      await tocar();
      assert.deepEqual(st.abertos, [['https://claude.ai/verify?step=1', '_blank', 'noopener,noreferrer']]);
      assert.equal(alerta.hidden, true);

      // cartão velho: o servidor recusa com 409 e o estado durável o tira, sem abrir nada
      st.conta = contaDuravel('ativa');
      aoVerificar = () => NAO_AGUARDAVA;
      await tocar();
      assert.equal(cartoesVerif(c).length, 0, 'conta que já não aguardava: o cartão sai');
      assert.equal(st.abertos.length, 1);
    });
  });

  test('Continuar com outra: o diálogo respeita selecionavel/motivo do servidor e começa em outra conta que dá; trocada a conta, o cartão da que saiu some e a conta nova é conferida', async () => {
    const st = {
      conta: contaDuravel('verificacao_pendente'),
      opcoes: [
        opcaoConta('ct_1', 'Pessoal', 'conta.indisponivel'),
        opcaoConta('ct_3', 'Reserva', 'conta.pausada'),
        opcaoConta('ct_4', 'Antiga', 'conta.login_vencido'),
        opcaoConta('ct_5', 'Do escritório', 'conta.sem_perfil_no_no'),
        opcaoConta('ct_6', 'Sem motivo conhecido', 'conta.motivo_novo'),
        opcaoConta('ct_8', 'Motivo estranho', 'constructor'),
        opcaoConta('ct_2', 'Time'),
      ],
    };
    st.aoConta = (metodo, init, sessao) => {
      // `st.semTroca` (quando existe): a conversa não troca de conta agora, com esse motivo_nao_troca
      if (metodo === 'GET') return 'semTroca' in st ? { body: { ...respostaConta(sessao, st.conta, st.opcoes), pode_trocar: false, motivo_nao_troca: st.semTroca } } : null;
      const b = JSON.parse(init.body);
      st.conta = contaDuravel('ativa', { conta_id: b.conta_id, apelido: 'Time' });
      st.retratos = { 's-w': { perfil: 'claude-time' } };
      return { body: { ok: true, sessao: 's-w', provedor: 'anthropic', conta: st.conta, etag: 'e2' } };
    };
    await comConta(st, async ({ amb, abrir }) => {
      const c = await abrir('s-w');
      assert.deepEqual(contasNosCartoes(c), ['ct_1']);
      cartoesVerif(c)[0].querySelector('[data-acao="continuar-outra"]').dispatch('click');
      await tique(60);
      const dlg = document.querySelectorAll('dialog').at(-1);
      assert.ok(dlg, 'diálogo da conta aberto');
      const sel = dlg.querySelector('select');
      assert.deepEqual(dlg.querySelectorAll('option').map((o) => [o.value, !!o.disabled, o.textContent]), [
        ['ct_1', true, 'Pessoal (indisponível)'],
        ['ct_3', true, 'Reserva (pausada)'],
        ['ct_4', true, 'Antiga (login vencido)'],
        ['ct_5', true, 'Do escritório (sem login nesta máquina)'],
        ['ct_6', true, 'Sem motivo conhecido (indisponível)'],
        ['ct_8', true, 'Motivo estranho (indisponível)'],
        ['ct_2', false, 'Time'],
      ]);
      assert.equal(sel.value, 'ct_2', 'começa na conta que dá, não na primeira da lista (a que está em verificação)');
      assert.equal(!!sel.disabled, false);
      const btTrocar = dlg.querySelector('[data-acao="conta-trocar"]');
      assert.equal(btTrocar.disabled, false);
      const gets = st.gets('s-w');
      btTrocar.dispatch('click');
      await tique(80);
      const put = st.idas.find((x) => x.metodo === 'PUT');
      assert.ok(put, 'PUT /sessoes/{s}/conta');
      assert.equal(put.url, '/api/v1/sessoes/s-w/conta');
      assert.deepEqual(put.corpo, { conta_id: 'ct_2', etag_base: 'e1' });
      assert.equal(cartoesVerif(c).length, 0, 'trocada a conta, o cartão da conta que saiu some');
      assert.ok(amb.textos().some((t) => /Conta trocada para Time/.test(t)));
      assert.ok(st.gets('s-w') > gets, 'o perfil da conversa mudou: a conta nova é conferida');
      assert.equal(cartoesVerif(c).length, 0, 'a conta nova está ativa: sem cartão');

      // conta atual boa e outra boa: a atual aparece marcada e fora da escolha (continuar com ela
      // não é troca), e o diálogo começa na OUTRA
      const abrirDialogo = async () => {
        const antes = document.querySelectorAll('dialog').at(-1);
        await n3aConv.dialogoConta(c);
        const d = document.querySelectorAll('dialog').at(-1);
        assert.notEqual(d, antes, 'um diálogo novo a cada abertura');
        return d;
      };
      const semSaida = (d) => [!!d.querySelector('select').disabled, d.querySelector('[data-acao="conta-trocar"]').disabled, d.querySelector('[data-motivo="1"]').textContent];
      st.opcoes = [opcaoConta('ct_2', 'Time'), opcaoConta('ct_7', 'Reserva boa')];
      const dlg2 = await abrirDialogo();
      assert.deepEqual(dlg2.querySelectorAll('option').map((o) => [o.value, !!o.disabled, o.textContent]), [
        ['ct_2', true, 'Time (atual)'],
        ['ct_7', false, 'Reserva boa'],
      ]);
      assert.equal(dlg2.querySelector('select').value, 'ct_7', 'Continuar com outra começa em outra conta, não na atual');
      assert.equal(dlg2.querySelector('[data-acao="conta-trocar"]').disabled, false);
      assert.equal(dlg2.querySelector('[data-motivo="1"]'), null);

      // nenhuma conta dá: o seletor e o Trocar ficam desligados, com o motivo
      const SEM_OUTRA = 'Nenhuma outra conta anthropic disponível nesta máquina.';
      st.opcoes = [opcaoConta('ct_2', 'Time', 'conta.indisponivel'), opcaoConta('ct_3', 'Reserva', 'conta.pausada')];
      assert.deepEqual(semSaida(await abrirDialogo()), [true, true, SEM_OUTRA]);
      // só a atual dá: também não há para onde trocar
      st.opcoes = [opcaoConta('ct_2', 'Time'), opcaoConta('ct_3', 'Reserva', 'conta.pausada')];
      assert.deepEqual(semSaida(await abrirDialogo()), [true, true, SEM_OUTRA]);
      st.opcoes = [];
      assert.deepEqual(semSaida(await abrirDialogo()), [true, true, SEM_OUTRA]);

      // a conversa não troca agora: o código do servidor (motivo_nao_troca) vira frase, e código que
      // a tela não conhece não é mostrado cru
      st.opcoes = [opcaoConta('ct_2', 'Time'), opcaoConta('ct_7', 'Reserva boa')];
      for (const [codigo, frase] of [
        ['em_turno', 'Espere o turno terminar para trocar a conta (a troca no meio do turno é recusada).'],
        ['sessao_fechada', 'A conversa está fechada: a conta dela não muda mais.'],
        ['motivo_novo', 'A troca não está disponível para esta conversa.'],
        ['constructor', 'A troca não está disponível para esta conversa.'],
        [null, 'A troca não está disponível para esta conversa.'],
      ]) {
        st.semTroca = codigo;
        assert.deepEqual(semSaida(await abrirDialogo()), [true, true, frase], `motivo_nao_troca ${codigo}`);
      }
      delete st.semTroca;
    });
  });

  test('a conferência é de quem recebe o aviso e age no cartão (convidado, credencial de serviço, conversa fechada ou sem retrato não pedem) e uma recusa 403 não se repete na mesma conversa', async () => {
    const st = { conta: contaDuravel('verificacao_pendente') };
    st.retratos = { 's-conv': { dono: 'bia' }, 's-fech': { estado: 'fechada' } };
    st.aoConta = (metodo, init, sessao) => (sessao === 's-neg' ? erroJson(403, 'acesso.proibido', 'Conta de usuário não encontrada.') : null);
    await comConta(st, async ({ cv, amb, abrir }) => {
      // 403: uma ida só, mesmo com o fluxo indo e voltando (cada recusa é linha de auditoria no servidor)
      const neg = await abrir('s-neg');
      assert.equal(st.gets('s-neg'), 1);
      await fluxoGlobalAbriu();
      await fluxoGlobalAbriu();
      assert.equal(st.gets('s-neg'), 1, 'recusa 403 não se repete');
      assert.equal(cartoesVerif(neg).length, 0);
      // o aviso ao vivo segue valendo para ela, e Já verifiquei não insiste na conferência recusada
      aplicarGlobal('conta.estado', avisoConta(contaPendente('s-neg')));
      await tique();
      assert.equal(cartoesVerif(neg).length, 1);
      cartoesVerif(neg)[0].querySelector('[data-acao="verificacao-concluida"]').dispatch('click');
      await tique(60);
      assert.equal(st.gets('s-neg'), 1);
      assert.ok(amb.textos().some((t) => /Conferindo a conta/.test(t)));

      // a recusa é da conversa que a recebeu: outra conversa da mesma pessoa confere normalmente
      const boa = await abrir('s-ok');
      assert.equal(st.gets('s-ok'), 1);
      assert.equal(cartoesVerif(boa).length, 1);

      // convidado (a conversa é de outra pessoa) não recebe o aviso nem age no cartão: não pede
      const conv = await abrir('s-conv');
      await fluxoGlobalAbriu();
      assert.equal(st.gets('s-conv'), 0, 'convidado não confere');
      assert.equal(cartoesVerif(conv).length, 0);

      // conversa fechada não pede; reaberta, confere
      const fech = await abrir('s-fech');
      await fluxoGlobalAbriu();
      assert.equal(st.gets('s-fech'), 0, 'conversa fechada não confere');
      st.retratos['s-fech'] = { estado: 'livre' };
      await fech.recarregarRetrato();
      await tique(40);
      assert.equal(st.gets('s-fech'), 1, 'reaberta a conversa, confere');
      assert.equal(cartoesVerif(fech).length, 1);

      // conversa sem retrato (só construída): nada sai antes de saber de quem ela é
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const nua = cv.nova('s-nua', raiz);
      await nua.n3aFaz(() => {});
      await fluxoGlobalAbriu();
      assert.equal(st.gets('s-nua'), 0, 'sem retrato, sem conferência');

      // credencial de serviço e conta "só apps" não leem contas de agente (o servidor recusaria com
      // auditoria): não pedem (por último: vale para a página toda)
      const idasConta = () => st.idas.filter((x) => /\/conta$/.test(x.url)).length;
      const antes = idasConta();
      estado.eu = { pessoa: 'leo', tipo_ator: 'token' };
      await abrir('s-tok');
      await fluxoGlobalAbriu();
      assert.equal(idasConta(), antes, 'credencial de serviço não confere em conversa nenhuma');
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa', escopo_acesso: 'so_apps' };
      await abrir('s-apps');
      await fluxoGlobalAbriu();
      assert.equal(idasConta(), antes, 'conta "só apps" não confere em conversa nenhuma');
      // de volta a pessoa com acesso completo, a conversa já aberta confere na volta do fluxo
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
      await fluxoGlobalAbriu();
      assert.ok(idasConta() > antes);
    });
  });

  test('main.js anuncia fluxo-aberto a cada abertura do fluxo global (o aviso efêmero não volta na retomada)', () => {
    const fonte = readFileSync(join(JS, 'main.js'), 'utf8');
    const ini = fonte.indexOf('function iniciarFluxoGlobal()');
    assert.ok(ini > 0);
    const corpo = fonte.slice(ini, fonte.indexOf('\n}\n', ini));
    assert.match(corpo, /aoEstado: \(st\) => \{[^}]*if \(st === 'aberto'\) emitir\('fluxo-aberto'\);[^}]*\}/);
    // quem ouve é o lazy da conversa, que confere a cada abertura (mesmo com outra conferência em voo)
    const lazy = readFileSync(join(LAZY, 'n3a-conversa.js'), 'utf8');
    assert.match(lazy, /ouvir\('fluxo-aberto', \(\) => \{\s*conferirVerificacao\(c\);\s*\}\)/);
    // e o retrato da sessão não é mais lido para isto em lugar nenhum da tela
    for (const arq of ['conversa.js', 'main.js', 'estado.js', join('lazy', 'n3a-conversa.js')]) {
      assert.equal(readFileSync(join(JS, arq), 'utf8').includes('ultimo_conta_estado'), false, `${arq} não lê ultimo_conta_estado`);
    }
  });

  test('o simulado N3a (o do Playwright) responde a conta da conversa como o servidor: no api-v1.schema.json, e em turno ou fechada a conversa não troca (GET diz o motivo, PUT em turno dá 409 conta.troca_em_turno)', async () => {
    const R = '/api/v1/sessoes/{sessao}/conta';
    const sim = criarServidorN3a();
    const base = await sim.escutar(0, '127.0.0.1');
    const ir = async (metodo, sessao, corpo) => {
      const r = await fetch(`${base}/api/v1/sessoes/${sessao}/conta`, {
        method: metodo,
        headers: { Authorization: `Bearer ${sim.credenciais.token}`, ...(corpo ? { 'Content-Type': 'application/json', 'X-Nucleo-Acao': '1' } : {}) },
        body: corpo ? JSON.stringify(corpo) : undefined,
      });
      const json = await r.json();
      if (corpo) assert.deepEqual(conferirCorpo(metodo, R, corpo), [], 'o corpo do PUT está no esquema');
      assert.deepEqual(conferirResposta(metodo, R, r.status, json), [], `${metodo} ${sessao} → ${r.status} ${JSON.stringify(json).slice(0, 200)}`);
      return { status: r.status, json };
    };
    const troca = (j) => [j.pode_trocar, j.motivo_nao_troca];
    try {
      const ses = sim.mundo.sessoes.get('s-login');
      assert.equal(ses.estado, 'livre');
      // a conta entra em verificação sem aviso: o estado durável e a opção dela dizem; as outras seguem dando
      sim.mundo.avisarContaEstado(ses, { verificacao_pendente: true, conta_id: 'ct_sim' }, { calado: true });
      const livre = (await ir('GET', 's-login')).json;
      assert.deepEqual(troca(livre), [true, null], 'fora de turno a conversa troca');
      assert.deepEqual([livre.conta.conta_id, livre.conta.estado_conta], ['ct_sim', 'verificacao_pendente']);
      assert.deepEqual(livre.opcoes.map((o) => [o.conta_id, o.selecionavel, o.motivo]), [['c-pessoal', true, null], ['c-time', true, null], ['ct_sim', false, 'conta.indisponivel']]);

      // em turno: o GET diz que não troca e por quê, e o PUT é recusado sem mexer na conta nem no etag
      for (const st of ['rodando', 'esperando_permissao']) {
        sim.mundo.mudarEstado(ses, st);
        assert.deepEqual(troca((await ir('GET', 's-login')).json), [false, 'em_turno'], st);
        const r = await ir('PUT', 's-login', { conta_id: 'c-pessoal', etag_base: livre.etag });
        assert.deepEqual([r.status, r.json.erro.codigo], [409, 'conta.troca_em_turno'], st);
      }
      const ainda = (await ir('GET', 's-login')).json;
      assert.deepEqual([ainda.conta.conta_id, ainda.etag], ['ct_sim', livre.etag], 'a troca recusada não mudou nada');

      // turno terminado: a troca vale e a resposta é a conta da conversa relida, já na conta nova
      sim.mundo.mudarEstado(ses, 'livre');
      const feita = await ir('PUT', 's-login', { conta_id: 'c-pessoal', etag_base: livre.etag });
      assert.equal(feita.status, 200);
      assert.deepEqual([feita.json.conta.conta_id, feita.json.conta.estado_conta, feita.json.conta_anterior, feita.json.etag !== livre.etag], ['c-pessoal', 'ativa', 'ct_sim', true]);
      assert.deepEqual(troca(feita.json), [true, null]);
      assert.equal((await ir('GET', 's-login')).json.conta.conta_id, 'c-pessoal', 'a leitura seguinte traz a conta nova');
      // a conta em verificação não é destino de troca
      const velha = await ir('PUT', 's-login', { conta_id: 'ct_sim', etag_base: feita.json.etag });
      assert.equal(velha.status, 422);

      // conversa fechada: não troca mais
      assert.equal(sim.mundo.sessoes.get('s-antiga').estado, 'fechada');
      assert.deepEqual(troca((await ir('GET', 's-antiga')).json), [false, 'sessao_fechada']);
    } finally {
      await sim.fechar();
    }
  });
});

describe('R2 #10 · Desfazer de 3 s não perde a resposta no desmonte (flush do POST)', () => {
  const montar = (sessao, posts, resposta) => mockFetch(async (url, init) => {
    if ((init.method || 'GET') === 'POST') {
      posts.push({ url, corpo: init.body ? JSON.parse(init.body) : null, em: Date.now() });
      if (resposta) return resposta(url);
      return { body: { ok: true, situacao: 'respondida' } };
    }
    if (url.includes('/eventos')) return { body: { ok: true, eventos: [], mais: false, seq_atual: 'g1:1' } };
    const m = /\/api\/v1\/sessoes\/([^/?]+)/.exec(url);
    return { body: { ok: true, sessao: { sessao: m ? m[1] : sessao, estado: 'livre' } } };
  });

  test('fechar a conversa em < 3 s com a contagem aberta dispara o POST na hora (não espera o relógio, não repete) e avisa', async () => {
    const des = instalarDomFalso();
    const cv = conversasDoTeste();
    const amb = ambienteAvisos();
    const posts = [];
    const restFetch = montar('s-q', posts);
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = cv.nova('s-q', raiz);
      assert.equal(n3aConv.DESFAZER_MS, 3000);
      assert.equal(c.n3aDesfazerMs, undefined, 'a contagem é a de produção: 3 s');
      const cartao = await porPergunta(c, 'q1');
      const t0 = Date.now();
      escolherEResponder(cartao);
      assert.equal(posts.length, 0, 'com a contagem aberta, nenhum POST');

      c.fechar();
      await tique();
      assert.equal(posts.length, 1, 'o desmonte dispara o POST pendente');
      assert.match(posts[0].url, /\/api\/v1\/sessoes\/s-q\/perguntas\/q1\/responder$/);
      assert.deepEqual(posts[0].corpo.opcoes, ['sim']);
      assert.equal(posts[0].corpo.origem_entrada, 'app');
      assert.ok(posts[0].em - t0 < 1000, `POST saiu em ${posts[0].em - t0} ms, bem antes dos 3 s`);
      assert.ok(amb.textos().some((t) => t === 'Resposta "Sim" enviada.'), `aviso do envio: ${JSON.stringify(amb.textos())}`);
      raiz.remove();
    } finally {
      cv.fechar();
      restFetch();
      amb.desfazer();
      limparEstado();
      des();
    }
  });

  test('o relógio da contagem não manda de novo depois do flush; Desfazer explícito não manda nada no desmonte', async () => {
    const des = instalarDomFalso();
    const cv = conversasDoTeste();
    const amb = ambienteAvisos();
    const posts = [];
    const restFetch = montar('s-q2', posts);
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = cv.nova('s-q2', raiz);
      c.n3aDesfazerMs = 150;
      const cartao = await porPergunta(c, 'q2');
      escolherEResponder(cartao);
      c.fechar();
      await tique(30);
      assert.equal(posts.length, 1, 'flush no desmonte');
      await tique(250);
      assert.equal(posts.length, 1, 'o relógio foi parado: um POST só');

      // Desfazer explícito: a pessoa cancelou, o desmonte não manda nada
      const raiz2 = document.createElement('section');
      document.body.append(raiz2);
      const c2 = cv.nova('s-q3', raiz2);
      c2.n3aDesfazerMs = 150;
      const cartao2 = await porPergunta(c2, 'q3');
      escolherEResponder(cartao2);
      cartao2.querySelector('[data-acao="desfazer-resposta"]').dispatch('click');
      c2.fechar();
      await tique(250);
      assert.equal(posts.length, 1, 'Desfazer explícito: nenhum POST da q3');
      assert.equal(posts.some((p) => /\/perguntas\/q3\//.test(p.url)), false);
      raiz.remove();
      raiz2.remove();
    } finally {
      cv.fechar();
      restFetch();
      amb.desfazer();
      limparEstado();
      des();
    }
  });

  test('sair e 401 (fecham a conversa e limpam o estado no mesmo passo) não mandam POST com a sessão que acabou', async () => {
    const des = instalarDomFalso();
    const cv = conversasDoTeste();
    const amb = ambienteAvisos();
    const posts = [];
    const restFetch = montar('s-q4', posts);
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = cv.nova('s-q4', raiz);
      c.n3aDesfazerMs = 150;
      const cartao = await porPergunta(c, 'q4');
      escolherEResponder(cartao);
      // mesma ordem de main.js encerrarSessaoNaTela(): fecharSessao() e limparEstado() em seguida
      c.fechar();
      limparEstado();
      await tique(250);
      assert.equal(posts.length, 0, 'sem pessoa logada, a resposta pendente é descartada, não enviada');
      raiz.remove();
    } finally {
      cv.fechar();
      restFetch();
      amb.desfazer();
      limparEstado();
      des();
    }
  });

  test('folha filha: trocar de filha (Próxima que pede) e fechar a folha em < 3 s disparam o POST da filha que saiu', async () => {
    const des = instalarDomFalso();
    const cv = conversasDoTeste();
    const amb = ambienteAvisos();
    const posts = [];
    const restFetch = montar('s-f1', posts);
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      const eqBruta = {
        mae: null,
        delegados: [
          { sessao: 's-f1', slug: 'dev-a', estado: 'esperando', mae_titulo: 'Coordenação Principal' },
          { sessao: 's-f2', slug: 'dev-b', estado: 'travada', mae_titulo: 'Coordenação Principal' },
        ],
      };
      estado.sessoes.set('s-mae', { sessao: 's-mae', titulo: 'Coordenação Principal', agente: 'claude', estado: 'rodando', equipe: eqBruta });
      estado.sessoes.set('s-f1', { sessao: 's-f1', titulo: 'Filha 1', agente: 'claude', estado: 'livre' });
      estado.sessoes.set('s-f2', { sessao: 's-f2', titulo: 'Filha 2', agente: 'claude', estado: 'livre' });
      const raizMae = document.createElement('section');
      raizMae.id = 'conversa';
      document.body.append(raizMae);
      const mae = cv.nova('s-mae', raizMae);
      const folha = folhaMod.abrirFolhaFilha({ sessao: 's-f1', mae });
      await tique(60);

      // 1) troca de filha com a contagem aberta (n3a-conversa-folha.js, montarConversaNaFolha)
      const cartao1 = await porPergunta(folha.instancia, 'q-f1');
      const t0 = Date.now();
      escolherEResponder(cartao1);
      assert.equal(posts.length, 0);
      folha.btProxima.dispatch('click');
      assert.equal(folha.sessaoId, 's-f2');
      await tique();
      assert.equal(posts.length, 1, 'trocar de filha dispara o POST pendente da filha anterior');
      assert.match(posts[0].url, /\/api\/v1\/sessoes\/s-f1\/perguntas\/q-f1\/responder$/);
      assert.ok(posts[0].em - t0 < 1000, 'na hora, sem esperar os 3 s');

      // 2) fechar a folha com a contagem aberta (fecharFolhaFilha)
      await tique(60);
      const cartao2 = await porPergunta(folha.instancia, 'q-f2');
      escolherEResponder(cartao2);
      assert.equal(posts.length, 1);
      folhaMod.fecharFolhaFilha({ restaurarFoco: false });
      await tique();
      assert.equal(posts.length, 2, 'fechar a folha dispara o POST pendente');
      assert.match(posts[1].url, /\/api\/v1\/sessoes\/s-f2\/perguntas\/q-f2\/responder$/);
      assert.deepEqual(posts[1].corpo.opcoes, ['sim']);
      assert.equal(amb.textos().filter((t) => t === 'Resposta "Sim" enviada.').length, 2);

      mae.fechar();
      raizMae.remove();
    } finally {
      cv.fechar();
      restFetch();
      folhaMod.limparRascunhosFolha();
      amb.desfazer();
      limparEstado();
      des();
    }
  });

  test('se o envio do desmonte falha, a pessoa é avisada (a resposta não some calada)', async () => {
    const des = instalarDomFalso();
    const cv = conversasDoTeste();
    const amb = ambienteAvisos();
    const posts = [];
    const restFetch = montar('s-q5', posts, () => ({ status: 503, body: { ok: false, erro: { codigo: 'no_desconectado', mensagem: 'Nó fora do ar.' } } }));
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = cv.nova('s-q5', raiz);
      const cartao = await porPergunta(c, 'q5');
      escolherEResponder(cartao);
      c.fechar();
      await tique();
      assert.equal(posts.length, 1);
      const erros = amb.erros();
      assert.equal(erros.length, 1, `um aviso de erro: ${JSON.stringify(amb.textos())}`);
      assert.match(erros[0], /^A resposta "Sim" não foi enviada\. /);
      assert.match(erros[0], /no_desconectado/);
      assert.equal(amb.textos().some((t) => /enviada\.$/.test(t) && !/não foi/.test(t)), false, 'sem aviso de sucesso');
      raiz.remove();
    } finally {
      cv.fechar();
      restFetch();
      amb.desfazer();
      limparEstado();
      des();
    }
  });

  test('criarContagemDesfazer: confirmar() dispara já e uma vez só; cancelar() depois não desfaz nem repete', async () => {
    const des = instalarDomFalso();
    const cv = conversasDoTeste();
    try {
      const cont = document.createElement('div');
      document.body.append(cont);
      let enviados = 0;
      let desfeitos = 0;
      const k = n3aConv.criarContagemDesfazer({ rotulo: 'Sim', duracaoMs: 80, cont, aoConfirmar: () => { enviados++; }, aoDesfazer: () => { desfeitos++; } });
      assert.equal(typeof k.confirmar, 'function');
      assert.ok(cont.querySelector('[data-acao="desfazer-resposta"]'));
      k.confirmar();
      assert.equal(enviados, 1);
      assert.equal(cont.hidden, true);
      assert.equal(cont.querySelector('[data-acao="desfazer-resposta"]'), null);
      k.confirmar();
      k.cancelar(true);
      await tique(140);
      assert.equal(enviados, 1, 'o relógio não manda de novo');
      assert.equal(desfeitos, 0);

      // cancelar primeiro: confirmar() depois não envia
      const k2 = n3aConv.criarContagemDesfazer({ rotulo: 'Não', duracaoMs: 80, cont, aoConfirmar: () => { enviados++; }, aoDesfazer: () => { desfeitos++; } });
      k2.cancelar(true);
      k2.confirmar();
      await tique(140);
      assert.equal(enviados, 1);
      assert.equal(desfeitos, 1);
      cont.remove();
    } finally {
      cv.fechar();
      des();
    }
  });
});

describe('R2 · Caminho curto na prosa não encurta rota HTTP/API', () => {
  test('ehCaminhoLongo: rota de API, URL, marcador de rota e curinga ficam inteiros; arquivo de verdade encurta', () => {
    const fica = [
      '/api/v1/sessoes/{id}/equipe',
      '/api/v1/config/agentes',
      '/api/v1/arquivos/baixar/relatorio.pdf',
      '/api/v1/sessoes/s-123/perguntas/p-9/responder',
      'https://exemplo.com/blog/artigo/index.html',
      'http://127.0.0.1:20520/api/v1/paginas.json',
      '//cdn.exemplo.com/biblioteca/app.min.js',
      '/v1/usuarios/{id}/avatar/foto.png',
      '/v1/usuarios/:id/avatar/foto.png',
      '/usuarios/<id>/arquivos/nota.txt',
      '/v2/contas/config/agentes',
      'crates/servico/web/**/*.js',
      '/painel/relatorios/vendas?formato=csv',
      '/srv/exemplo/areas/trabalho/crates/servico',
    ];
    for (const t of fica) assert.equal(n3aConv.ehCaminhoLongo(t), false, `não é arquivo: ${t}`);
    const encurta = [
      '/srv/exemplo/areas/trabalho/crates/servico/src/equipe.rs',
      '/srv/exemplo/areas/trabalho/crates/servico/src/equipe.rs:120:4',
      '/srv/exemplo/areas/trabalho/crates/servico/src/equipe.rs#L10-L20',
      'crates/servico/web/ativos/js/lazy/n3a-conversa.js',
      './portal-testes/servidor-simulado/mundo.mjs',
      '/srv/exemplo/areas/trabalho/Makefile',
      'projetos/orquestrador-nucleo/docker/Dockerfile',
      '/srv/exemplo/areas/trabalho/projetos/nucleo/Cargo.lock',
      '/srv/exemplo/areas/trabalho/.gitignore',
      'apps/central/src/app/[slug]/page.tsx',
      'C:\\wt\\nucleo\\crates\\servico\\src\\equipe.rs',
    ];
    for (const t of encurta) assert.equal(n3aConv.ehCaminhoLongo(t), true, `é arquivo: ${t}`);
  });

  test('na prosa: /api/v1/sessoes/{id}/equipe e /api/v1/config/agentes intactos; .../crates/servico/src/equipe.rs encurta', () => {
    const des = instalarDomFalso();
    const cv = conversasDoTeste();
    try {
      limparEstado();
      const raiz = document.createElement('div');
      const prosa = document.createElement('div');
      prosa.className = 'prosa';
      const cod = (t) => {
        const el = document.createElement('code');
        el.textContent = t;
        prosa.append(el);
        return el;
      };
      const rota1 = cod('/api/v1/sessoes/{id}/equipe');
      const rota2 = cod('/api/v1/config/agentes');
      const rota3 = cod('https://exemplo.com/api/v1/config/agentes.json');
      const arq = cod('/srv/exemplo/areas/trabalho/crates/servico/src/equipe.rs');
      raiz.append(prosa);
      document.body.append(raiz);

      assert.equal(n3aConv.encurtarCaminhosNaProsa(raiz), 1, 'só o arquivo é encurtado');
      for (const [el, t] of [[rota1, '/api/v1/sessoes/{id}/equipe'], [rota2, '/api/v1/config/agentes'], [rota3, 'https://exemplo.com/api/v1/config/agentes.json']]) {
        assert.equal(el.textContent, t, `rota intacta: ${t}`);
        assert.equal(el.classList.contains('n3a-cam-curto'), false);
        for (const at of ['data-caminho-completo', 'title', 'role', 'tabindex', 'aria-label']) assert.equal(el.hasAttribute(at), false, `${t} sem ${at}`);
      }
      assert.equal(arq.textContent, 'equipe.rs');
      assert.equal(arq.getAttribute('title'), '/srv/exemplo/areas/trabalho/crates/servico/src/equipe.rs');
      assert.equal(arq.getAttribute('data-caminho-completo'), '/srv/exemplo/areas/trabalho/crates/servico/src/equipe.rs');
      assert.ok(arq.classList.contains('n3a-cam-curto'));

      // segunda passada (o observador roda de novo a cada mudança): nada muda e nada é regravado.
      // : `classList.add` com a classe presente regrava `class` e realimentava o MutationObserver
      // de `ligarCaminhosCurtos` sem fim (a aba congelava); a passada repetida não pode tocar no elemento.
      const toques = [];
      const addOrig = arq.classList.add.bind(arq.classList);
      const setOrig = arq.setAttribute.bind(arq);
      arq.classList.add = (...xs) => { toques.push(['class', ...xs]); return addOrig(...xs); };
      arq.setAttribute = (n, v) => { toques.push([n, v]); return setOrig(n, v); };
      assert.equal(n3aConv.encurtarCaminhosNaProsa(raiz), 0);
      assert.deepEqual(toques, [], 'a segunda passada não regrava atributos do caminho já encurtado');
      arq.classList.add = addOrig;
      arq.setAttribute = setOrig;
      assert.equal(rota1.textContent, '/api/v1/sessoes/{id}/equipe');
      assert.equal(arq.textContent, 'equipe.rs');
      raiz.remove();
    } finally {
      cv.fechar();
      limparEstado();
      des();
    }
  });
});
