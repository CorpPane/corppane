// Testes unitários e de integração (DOM falso) da troca inline de agente/modelo (Fase 1 + Fase 2).
// Rodar via fila de testes: node --test portal-testes/troca-inline-agente.test.mjs

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { instalarDomFalso } from './dom-falso.mjs';
import { WEB, medirModulosLazy, auditar, ORCAMENTO_LAZY_KIB } from './medir.mjs';

const RAIZ_WEB = fileURLToPath(new URL('../crates/servico/web/', import.meta.url));
const JS = (rel) => new URL(`../crates/servico/web/ativos/js/${rel}`, import.meta.url).href;

const respostaJson = (status, corpo) => ({
  ok: status >= 200 && status < 300,
  status,
  headers: { get: (k) => (k.toLowerCase() === 'content-type' ? 'application/json' : null) },
  async json() { return corpo; },
});

const CATALOGO_BASE = {
  ok: true,
  thread_id: 77,
  sessao_ativa: 's-claude-1',
  agente_atual: 'claude',
  modelo_atual: 'claude-opus-5-6',
  esforco_atual: 'high',
  modo_canonico: 'aceita_edicoes',
  modo_efetivo: 'aceita_edicoes',
  rebaixou_modo: false,
  em_turno: false,
  segundo_plano_ativo: false,
  troca_pendente: null,
  provedores: [
    {
      agente: 'claude',
      nome: 'Claude',
      instalado: true,
      disponivel: true,
      motivo_indisponivel: '',
      retoma_sessao: false,
      sessao_hibernada: '',
      conta_padrao_id: 'c-claude-1',
      conta_apelido: 'Leo Pro',
      modos_suportados: ['somente_leitura', 'pergunta_sempre', 'aceita_edicoes', 'sem_permissao'],
      modelos: [
        { valor: 'claude-opus-5-6', nome: 'Opus 5.6', esforcos: ['low', 'medium', 'high'], esforco_padrao: 'high' },
        { valor: 'claude-sonnet-5-5', nome: 'Sonnet 5.5', esforcos: ['medium', 'high'], esforco_padrao: 'medium' },
        { valor: 'claude-haiku-5', nome: 'Haiku 5', esforcos: ['low'], esforco_padrao: 'low' },
      ],
    },
    {
      agente: 'antigravity',
      nome: 'Antigravity',
      instalado: true,
      disponivel: true,
      motivo_indisponivel: '',
      retoma_sessao: false,
      sessao_hibernada: '',
      conta_padrao_id: 'c-ag-1',
      conta_apelido: 'Google Ultra',
      modos_suportados: ['aceita_edicoes', 'sem_permissao'],
      modelos: [
        { valor: 'gemini-helium', nome: 'Gemini Helium', esforcos: ['high', 'xhigh'], esforco_padrao: 'xhigh' },
        { valor: 'gemini-pro', nome: 'Gemini Pro', esforcos: ['medium', 'high'], esforco_padrao: 'high' },
        { valor: 'gemini-flash', nome: 'Gemini Flash', esforcos: ['low', 'medium'], esforco_padrao: 'medium' },
      ],
    },
    {
      agente: 'opencode',
      nome: 'opencode',
      instalado: true,
      disponivel: true,
      motivo_indisponivel: '',
      retoma_sessao: false,
      sessao_hibernada: '',
      conta_padrao_id: 'c-oc-1',
      conta_apelido: '',
      modos_suportados: ['somente_leitura', 'pergunta_sempre', 'sem_permissao'],
      modelos: [
        { valor: 'glm-5', nome: 'GLM 5', esforcos: [], esforco_padrao: '' },
        { valor: 'qwen-3-coder', nome: 'Qwen 3 Coder', esforcos: [], esforco_padrao: '' },
        { valor: 'deepseek-r2', nome: 'DeepSeek R2', esforcos: [], esforco_padrao: '' },
      ],
    },
    {
      agente: 'codex',
      nome: 'Codex',
      instalado: false,
      disponivel: false,
      motivo_indisponivel: 'não instalado no nó',
      retoma_sessao: false,
      sessao_hibernada: '',
      conta_padrao_id: '',
      conta_apelido: '',
      modos_suportados: ['pergunta_sempre', 'aceita_edicoes', 'sem_permissao'],
      modelos: [{ valor: 'gpt-5-codex', nome: 'GPT-5 Codex', esforcos: ['high'], esforco_padrao: 'high' }],
    },
  ],
};

function clonar(x) {
  return JSON.parse(JSON.stringify(x));
}

async function montarConversa(handlerFetch, infoInicial = {}) {
  const { Conversa } = await import(JS('conversa.js'));
  const { estado } = await import(JS('estado.js'));
  const n3a = await import(JS('lazy/n3a-conversa.js'));
  const troca = await import(JS('lazy/n3a-troca-agente.js'));

  estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
  estado.areaAtiva = 'trabalho';
  estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: false }];
  estado.sessoes.clear();
  estado.sessaoAberta = infoInicial.sessao || 's-claude-1';

  const fetchAnt = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => handlerFetch(String(url), init);

  const raiz = document.createElement('main');
  raiz.className = 'painel-conversa';
  document.body.append(raiz);

  const sessaoId = infoInicial.sessao || 's-claude-1';
  estado.sessoes.set(sessaoId, {
    sessao: sessaoId,
    titulo: 'Teste troca inline',
    agente: 'claude',
    modelo: 'claude-opus-5-6',
    esforco: 'high',
    estado: 'livre',
    dono: 'leo',
    modo: { id: 'acceptEdits', classe: 'aceita_edicoes' },
    anuncio: {
      modos: [
        { id: 'default', nome: 'Pergunta sempre', classe: 'pergunta_sempre' },
        { id: 'acceptEdits', nome: 'Aceita edições', classe: 'aceita_edicoes' },
        { id: 'bypassPermissions', nome: 'Acesso total', classe: 'sem_permissao' },
      ],
      opcoes: [
        { categoria: 'model', atual: 'claude-opus-5-6', valores: [{ valor: 'claude-opus-5-6', nome: 'Opus 5.6' }] },
        { categoria: 'thought_level', atual: 'high', valores: [{ valor: 'medium', nome: 'Médio' }, { valor: 'high', nome: 'Alto' }] },
      ],
    },
    ...infoInicial,
  });

  const c = new Conversa(sessaoId, raiz);
  let fluxosParados = 0;
  let fluxosIniciados = [];
  c.fluxo = { parar() { fluxosParados += 1; } };
  c.iniciarFluxo = () => {
    fluxosIniciados.push({ sessao: c.sessao, ultimoId: c.ultimoId, ultimoCursor: c.ultimoCursor });
    c.fluxo = { parar() { fluxosParados += 1; } };
  };
  c.recarregarRetrato = async () => {};
  n3a.ligar(c);
  await new Promise((r) => setTimeout(r, 25));

  return {
    c,
    estado,
    troca,
    fluxos: () => ({ parados: fluxosParados, iniciados: fluxosIniciados }),
    restaurar: () => {
      c.fechar();
      globalThis.fetch = fetchAnt;
    },
  };
}

test('auditoria estática TW-16/PS-C4, orçamento lazy <= 60 KiB e zero menção a "orçamento" na UI', () => {
  const aud = auditar(WEB);
  assert.equal(aud.violacoes.length, 0, `violações: ${JSON.stringify(aud.violacoes)}`);

  const lazy = medirModulosLazy(WEB);
  const modJs = lazy.arquivos.find((a) => a.arquivo === 'ativos/js/lazy/n3a-troca-agente.js');
  const modCss = lazy.arquivos.find((a) => a.arquivo === 'ativos/css/lazy/n3a-troca-agente.css');
  assert.ok(modJs && modJs.dentro, 'n3a-troca-agente.js dentro de 60 KiB');
  assert.ok(modCss && modCss.dentro, 'n3a-troca-agente.css dentro de 60 KiB');
  assert.ok(modJs.gzip <= ORCAMENTO_LAZY_KIB * 1024);
  assert.ok(modCss.gzip <= ORCAMENTO_LAZY_KIB * 1024);

  const srcJs = readFileSync(join(RAIZ_WEB, 'ativos/js/lazy/n3a-troca-agente.js'), 'utf8');
  assert.doesNotMatch(srcJs, /setInterval\(/, 'sem setInterval');
  assert.doesNotMatch(srcJs, /orçamento|orcamento/i, 'sem menção a orçamento na UI');
});

test('avaliarCompatibilidadeModo respeita ClasseModo real (planejamento < pergunta_sempre < aceita_edicoes < automatico <= sem_permissao)', async () => {
  const { avaliarCompatibilidadeModo, rotuloModeloCurto, ORDEM_MODOS } = await import(JS('lazy/n3a-troca-agente.js'));

  assert.deepEqual(ORDEM_MODOS, ['planejamento', 'pergunta_sempre', 'aceita_edicoes', 'automatico', 'sem_permissao']);

  const opencode = { modos_suportados: ['planejamento', 'pergunta_sempre', 'sem_permissao'] };
  const antigravity = { modos_suportados: ['aceita_edicoes', 'automatico', 'sem_permissao'] };
  const gemini = { modos_suportados: ['planejamento', 'pergunta_sempre', 'aceita_edicoes', 'sem_permissao'] };

  assert.equal(avaliarCompatibilidadeModo('aceita_edicoes', antigravity).situacao, 'igual');
  assert.equal(avaliarCompatibilidadeModo('automatico', antigravity).situacao, 'igual');

  // Cenário real da revisão #2738: automatico -> gemini (sem automatico) deve rebaixar para aceita_edicoes
  const rebAuto = avaliarCompatibilidadeModo('automatico', gemini);
  assert.equal(rebAuto.situacao, 'rebaixa');
  assert.equal(rebAuto.efetivo, 'aceita_edicoes');
  assert.match(rebAuto.aviso, /Aceita edições.*Automático/i);

  // Cenário real: planejamento -> antigravity (sem planejamento) deve bloquear fail-closed (C12-20)
  const bloqPlan = avaliarCompatibilidadeModo('planejamento', antigravity);
  assert.equal(bloqPlan.situacao, 'bloqueado');
  assert.equal(bloqPlan.efetivo, '');

  const reb = avaliarCompatibilidadeModo('aceita_edicoes', opencode);
  assert.equal(reb.situacao, 'rebaixa');
  assert.equal(reb.efetivo, 'pergunta_sempre');
  assert.match(reb.aviso, /volta para/i);

  const bloq = avaliarCompatibilidadeModo('pergunta_sempre', antigravity);
  assert.equal(bloq.situacao, 'bloqueado');
  assert.equal(bloq.efetivo, '');

  assert.equal(rotuloModeloCurto('claude', 'claude-opus-5-6', CATALOGO_BASE.provedores), 'Opus 5.6');
  assert.equal(rotuloModeloCurto('claude', 'desconhecido', CATALOGO_BASE.provedores), 'desconhecido');
});

test('degradação graciosa: se /agentes responde 404, mantém <select> nativo intacto', async () => {
  const limparDom = instalarDomFalso();
  const { c, restaurar } = await montarConversa(() => respostaJson(404, { ok: false, erro: { codigo: 'nao_encontrado' } }));
  try {
    assert.equal(c.n3aTroca.suportado, false);
    assert.equal(c.n3aTroca.btSeletor.hidden, true);
    assert.equal(c.selModelo.hidden, false, 'select nativo preservado no 404');
  } finally {
    restaurar();
    limparDom();
  }
});

test('troca ociosa inline: preserva mensagens e rascunho, religa SSE, evita divisor duplicado e suprime fechada antiga', async () => {
  const limparDom = instalarDomFalso();
  const pedidos = [];
  const cat = clonar(CATALOGO_BASE);
  const { c, estado, fluxos, restaurar } = await montarConversa((url, init) => {
    pedidos.push({ url, metodo: init.method || 'GET', body: init.body ? JSON.parse(init.body) : null, headers: init.headers || {} });
    if (url.endsWith('/agentes')) return respostaJson(200, cat);
    if (url.endsWith('/trocar-agente') && init.method === 'POST') {
      return respostaJson(200, {
        ok: true,
        resultado: {
          situacao: 'trocada',
          thread_id: 77,
          sessao_anterior: 's-claude-1',
          sessao_ativa: 's-ag-2',
          agente: 'antigravity',
          modelo: 'gemini-helium',
          esforco: 'xhigh',
          modo_canonico: 'aceita_edicoes',
          modo_efetivo: 'aceita_edicoes',
          rebaixou_modo: false,
          retomou_sessao: false,
          motivo_fallback: '',
          handoff_tokens: 3420,
          epoca_troca: 1,
        },
      });
    }
    return respostaJson(200, { ok: true, eventos: [] });
  });
  try {
    // Pré-popula mensagem e rascunho no compositor
    c.aplicar({ evento_id: 1, sessao: 's-claude-1', turno: 't1', nome: 'turno.inicio', dados: { turno: 't1', origem: 'pessoa', pedido: { texto: 'Pedido inicial preservado' } } }, true);
    c.texto.value = 'Rascunho que não pode sumir';
    const itensAntes = c.itens.length;

    assert.equal(c.n3aTroca.suportado, true);
    assert.equal(c.selModelo.hidden, true, 'select nativo substituído pelo gatilho minimalista');
    assert.equal(c.n3aTroca.btSeletor.hidden, false);
    assert.match(c.n3aTroca.btSeletor.textContent, /Opus 5\.6/);

    // Abre popover: > 8 opções mostra campo de busca
    c.n3aTroca.btSeletor.dispatch('click');
    assert.equal(c.n3aTroca.aberto, true);
    assert.ok(c.n3aTroca.pop.querySelector('.n3a-troca-busca'), 'busca aparece quando total > 8');

    // Seleciona Gemini Helium
    const btHelium = c.n3aTroca.pop.querySelectorAll('.n3a-troca-op').find((b) => b.getAttribute('data-modelo') === 'gemini-helium');
    assert.ok(btHelium);
    btHelium.dispatch('click');
    await new Promise((r) => setTimeout(r, 30));

    const post = pedidos.find((p) => p.metodo === 'POST' && p.url.includes('/trocar-agente'));
    assert.ok(post, 'POST /trocar-agente disparado');
    assert.equal(post.headers['X-Nucleo-Acao'], '1');
    assert.ok(post.headers['Idempotency-Key']);
    assert.equal(post.body.agente, 'antigravity');
    assert.equal(post.body.modelo, 'gemini-helium');
    assert.equal('orcamento_tokens' in post.body, false, 'sem campo de orçamento no payload');

    // Sessão trocou inline sem perder mensagens nem rascunho
    assert.equal(c.sessao, 's-ag-2');
    assert.equal(estado.sessaoAberta, 's-ag-2');
    assert.equal(c.texto.value, 'Rascunho que não pode sumir');
    assert.equal(c.itens.length, itensAntes + 1, 'inseriu 1 divisor mantendo mensagens anteriores');
    assert.equal(fluxos().parados, 1);
    assert.equal(fluxos().iniciados.length, 1);
    assert.equal(fluxos().iniciados[0].sessao, 's-ag-2');
    assert.equal(fluxos().iniciados[0].ultimoId, 1, 'cursor monotônico da thread preservado (nunca zera para 0)');
    assert.equal(fluxos().iniciados[0].ultimoCursor, 'g1:1');

    // Evento SSE duplicado com mesma epoca_troca não duplica divisor, mas enriquece o resumo/camadas do handoff
    c.aplicar({
      evento_id: 2,
      sessao: 's-ag-2',
      nome: 'thread.troca_aplicada',
      dados: {
        epoca_troca: 1,
        de: { sessao: 's-claude-1', agente: 'claude', modelo: 'claude-opus-5-6' },
        para: { sessao: 's-ag-2', agente: 'antigravity', modelo: 'gemini-helium' },
        motivo: 'manual',
        retomou_sessao: false,
        handoff: { tipo: 'nova', tokens: 3420, resumo_curto: 'Resumo enriquecido via SSE', camadas: ['P0: pedido inicial'] },
      },
    }, true);
    assert.equal(c.itens.length, itensAntes + 1, 'idempotência HTTP + SSE evita divisor duplicado');
    const divEnr = c.porChave.get('troca:ep:1');
    assert.equal(divEnr.d.handoff.resumo_curto, 'Resumo enriquecido via SSE', 'SSE enriqueceu divisor criado pelo HTTP 200');

    // Evento atrasado de fechamento da sessão antiga não coloca o compositor em modo leitura
    c.aplicar({ evento_id: 99, sessao: 's-claude-1', nome: 'sessao.estado', dados: { estado: 'fechada' } }, true);
    assert.equal(c.info.estado, 'livre');
    assert.equal(c.compositor.hidden, false);
  } finally {
    restaurar();
    limparDom();
  }
});

test('turno ativo: enfileira (202), permite Trocar agora (interromper) e Cancelar (DELETE)', async () => {
  const limparDom = instalarDomFalso();
  const chamadas = [];
  const cat = clonar(CATALOGO_BASE);
  cat.em_turno = true;

  const { c, restaurar } = await montarConversa((url, init) => {
    const body = init.body ? JSON.parse(init.body) : null;
    chamadas.push({ url, metodo: init.method || 'GET', body });
    if (url.endsWith('/agentes')) return respostaJson(200, cat);
    if (url.endsWith('/trocar-agente') && init.method === 'POST') {
      if (body && body.quando === 'interromper') {
        return respostaJson(200, {
          ok: true,
          resultado: {
            situacao: 'trocada',
            sessao_anterior: 's-claude-1',
            sessao_ativa: 's-oc-3',
            agente: 'opencode',
            modelo: 'glm-5',
            modo_canonico: 'aceita_edicoes',
            modo_efetivo: 'pergunta_sempre',
            rebaixou_modo: true,
            retomou_sessao: false,
            epoca_troca: 2,
          },
        });
      }
      return respostaJson(202, {
        ok: true,
        resultado: {
          situacao: 'enfileirada',
          troca_pendente: { agente: 'opencode', modelo: 'glm-5', epoca_base: 0 },
        },
      });
    }
    if (url.endsWith('/trocar-agente') && init.method === 'DELETE') {
      return respostaJson(200, { ok: true, resultado: { cancelada: true } });
    }
    return respostaJson(200, { ok: true });
  }, { estado: 'rodando' });

  try {
    c.n3aTroca.btSeletor.dispatch('click');
    const btGlm = c.n3aTroca.pop.querySelectorAll('.n3a-troca-op').find((b) => b.getAttribute('data-modelo') === 'glm-5');
    btGlm.dispatch('click');
    await new Promise((r) => setTimeout(r, 25));

    assert.equal(c.n3aTroca.faixaPendente.hidden, false);
    assert.match(c.n3aTroca.faixaPendente.textContent, /Troca ao fim do turno/);
    assert.match(c.n3aTroca.faixaPendente.textContent, /GLM 5/);

    // Cancelar via DELETE
    const btCanc = c.n3aTroca.faixaPendente.querySelector('[data-acao="troca-cancelar"]');
    btCanc.dispatch('click');
    await new Promise((r) => setTimeout(r, 25));
    assert.ok(chamadas.some((x) => x.metodo === 'DELETE' && x.url.includes('/trocar-agente')));
    assert.equal(c.n3aTroca.faixaPendente.hidden, true);

    // Enfileira de novo e clica em "Trocar agora"
    c.n3aTroca.btSeletor.dispatch('click');
    const btGlm2 = c.n3aTroca.pop.querySelectorAll('.n3a-troca-op').find((b) => b.getAttribute('data-modelo') === 'glm-5');
    btGlm2.dispatch('click');
    await new Promise((r) => setTimeout(r, 25));
    const btAgora = c.n3aTroca.faixaPendente.querySelector('[data-acao="troca-interromper"]');
    btAgora.dispatch('click');
    await new Promise((r) => setTimeout(r, 25));

    assert.ok(chamadas.some((x) => x.metodo === 'POST' && x.body && x.body.quando === 'interromper'));
    assert.equal(c.sessao, 's-oc-3');
    assert.equal(c.n3aTroca.faixaPendente.hidden, true);
    assert.equal(c.n3aTroca.notaModo.hidden, false, 'nota discreta de modo rebaixado visível');
    assert.match(c.n3aTroca.notaModo.textContent, /efetivo:/);
  } finally {
    restaurar();
    limparDom();
  }
});

test('conflito 409 troca.segundo_plano_ativo: oferece Aguardar e Parar comando e trocar', async () => {
  const limparDom = instalarDomFalso();
  const corpos = [];
  const cat = clonar(CATALOGO_BASE);
  let tentativa = 0;

  const { c, restaurar } = await montarConversa((url, init) => {
    const body = init.body ? JSON.parse(init.body) : null;
    if (url.endsWith('/agentes')) return respostaJson(200, cat);
    if (url.endsWith('/trocar-agente') && init.method === 'POST') {
      corpos.push(body);
      tentativa += 1;
      if (tentativa === 1) {
        return respostaJson(409, {
          ok: false,
          erro: {
            codigo: 'troca.segundo_plano_ativo',
            mensagem: 'Há processos em segundo plano ativos.',
            detalhes: { comandos: [{ id: 'p1', comando: 'cargo test --workspace' }] },
          },
        });
      }
      return respostaJson(200, {
        ok: true,
        resultado: {
          situacao: 'trocada',
          sessao_anterior: 's-claude-1',
          sessao_ativa: 's-ag-9',
          agente: 'antigravity',
          modelo: 'gemini-helium',
          modo_canonico: 'aceita_edicoes',
          modo_efetivo: 'aceita_edicoes',
          rebaixou_modo: false,
          epoca_troca: 3,
        },
      });
    }
    return respostaJson(200, { ok: true });
  });

  try {
    c.n3aTroca.btSeletor.dispatch('click');
    const btHelium = c.n3aTroca.pop.querySelectorAll('.n3a-troca-op').find((b) => b.getAttribute('data-modelo') === 'gemini-helium');
    btHelium.dispatch('click');
    await new Promise((r) => setTimeout(r, 25));

    assert.equal(c.n3aTroca.faixa2p.hidden, false);
    assert.match(c.n3aTroca.faixa2p.textContent, /cargo test --workspace/);
    const btParar = c.n3aTroca.faixa2p.querySelector('[data-acao="troca-2p-parar"]');
    btParar.dispatch('click');
    await new Promise((r) => setTimeout(r, 25));

    assert.equal(corpos.length, 2);
    assert.equal(corpos[1].parar_segundo_plano, true);
    assert.equal(c.sessao, 's-ag-9');
    assert.equal(c.n3aTroca.faixa2p.hidden, true);
  } finally {
    restaurar();
    limparDom();
  }
});

test('revisão #2738: retorno sem ultimo_evento_id preserva cursor SSE, paginação > 2500 reidrata divisores e GerenciadorAbas sincroniza aba', async () => {
  const limparDom = instalarDomFalso();
  const cat = clonar(CATALOGO_BASE);
  cat.sessao_ativa = 's-ag-2';
  cat.agente_atual = 'antigravity';
  cat.modelo_atual = 'gemini-helium';
  cat.provedores[0].retoma_sessao = true;
  cat.provedores[0].sessao_hibernada = 's-claude-1';

  const paginasPedidas = [];
  const { c, troca, fluxos, restaurar } = await montarConversa((url) => {
    if (url.endsWith('/agentes')) return respostaJson(200, cat);
    if (url.includes('/eventos')) {
      const m = /desde_evento=(\d+)/.exec(url);
      const desde = m ? Number(m[1]) : 0;
      paginasPedidas.push(desde);
      if (desde === 0) {
        return respostaJson(200, {
          ok: true,
          seq_atual: 'g1:2500',
          mais: true,
          eventos: [{ evento_id: 2500, hora: '2026-12-31T14:50:00Z', sessao: 's-claude-1', nome: 'turno.fim', dados: { turno: 't2500' } }],
        });
      }
      return respostaJson(200, {
        ok: true,
        seq_atual: 'g1:2610',
        mais: false,
        eventos: [
          {
            evento_id: 2605,
            hora: '2026-12-31T15:05:00Z',
            sessao: 's-ag-2',
            nome: 'thread.troca_aplicada',
            dados: {
              epoca_troca: 1,
              de: { sessao: 's-claude-1', agente: 'claude', modelo: 'claude-opus-5-6' },
              para: { sessao: 's-ag-2', agente: 'antigravity', modelo: 'gemini-helium' },
              motivo: 'manual',
              retomou_sessao: false,
              handoff: { tipo: 'nova', resumo_curto: 'Resumo \u202eSeguro', camadas: ['Pedido inicial', '2 arquivos modificados'] },
            },
          },
        ],
      });
    }
    return respostaJson(200, { ok: true });
  }, { sessao: 's-ag-2', agente: 'antigravity', modelo: 'gemini-helium' });

  const { GerenciadorAbas } = await import(JS('abas.js'));
  const fechadas = [];
  const abas = new GerenciadorAbas({ aoFecharConversa: (sid) => fechadas.push(sid) });
  const abaConv = abas.abrir({ tipo: 'conversa', sessao: 's-ag-2', chave: 'conversa:s-ag-2', titulo: 'Thread' }, { focar: true, persistir: false });

  try {
    await new Promise((r) => setTimeout(r, 40));
    // 1) Paginação > 2500 eventos reidratou o divisor da página 2
    assert.deepEqual(paginasPedidas, [0, 2500], 'reidratarDivisoresHistoricos paginou dados.mais');
    const divHist = c.itens.find((it) => it.nome === 'thread.troca_aplicada');
    assert.ok(divHist, 'divisor após evento 2500 reidratado');
    troca.renderItemTroca(c, divHist);
    assert.match(divHist.el.textContent, /Trocou para Antigravity/);
    assert.ok(divHist.el.querySelector('.u-oculto'), 'caractere bidi mascarado por revelarEm');
    assert.equal(c.ultimoId, 2610);
    assert.equal(c.ultimoCursor, 'g1:2610');

    // 2) Volta para Claude SEM ultimo_evento_id no payload: cursor NÃO zera (evita replay/duplicação!)
    troca.aplicarTrocaNaConversa(c, {
      epoca_troca: 2,
      de: { sessao: 's-ag-2', agente: 'antigravity', modelo: 'gemini-helium' },
      para: { sessao: 's-claude-1', agente: 'claude', modelo: 'claude-opus-5-6' },
      retomou_sessao: true,
      modo_canonico: 'aceita_edicoes',
      modo_efetivo: 'aceita_edicoes',
      rebaixou_modo: false,
      handoff: { tipo: 'delta', resumo_curto: 'Delta da volta', camadas: ['1 decisão fechada'] },
    }, { aoVivo: true, origem: 'http' });

    const ultFluxo = fluxos().iniciados[fluxos().iniciados.length - 1];
    assert.equal(ultFluxo.sessao, 's-claude-1');
    assert.equal(ultFluxo.ultimoId, 2610, 'cursor mantido em 2610 ao voltar sem ultimo_evento_id');
    assert.equal(ultFluxo.ultimoCursor, 'g1:2610');

    // 3) GerenciadorAbas sincronizou aba.sessao e aba.chave para s-claude-1; fechar X fecha a sessão ativa
    assert.equal(abaConv.sessao, 's-claude-1');
    assert.equal(abaConv.chave, 'conversa:s-claude-1');
    assert.ok(abas.encontrarPorChave('conversa:s-claude-1'));
    assert.equal(abas.encontrarPorChave('conversa:s-ag-2'), null);
    await abas.fechar(abaConv.id, { forcar: true });
    assert.deepEqual(fechadas, ['s-claude-1'], 'fechar aba no X fecha a sessão nova após troca inline');

    const divVolta = c.itens.find((it) => it.chave === 'troca:ep:2');
    assert.ok(divVolta);
    const elVolta = c.montarItem(divVolta);
    troca.renderItemTroca(c, divVolta);
    assert.match(elVolta.textContent, /sessão retomada/);
    assert.match(elVolta.textContent, /Contexto transferido \(delta\)/);
    assert.equal(c.n3aTroca.notaModo.hidden, true, 'modo canônico restaurado ao voltar');
  } finally {
    restaurar();
    limparDom();
  }
});

test('fix /modo: provedor atual sem modelos fica marcado atual (não envia POST vazio) e troca no mesmo agente preserva esforço', async () => {
  const limparDom = instalarDomFalso();
  const posts = [];
  const cat = clonar(CATALOGO_BASE);
  cat.agente_atual = 'antigravity';
  cat.modelo_atual = 'gemini-helium';
  cat.esforco_atual = 'xhigh';
  // Simula provedor sem modelos descobertos (`modelos: []`) sendo o agente atual
  const catVazio = clonar(cat);
  catVazio.provedores.find((p) => p.agente === 'antigravity').modelos = [];

  const { c: cVazio, restaurar: restVazio } = await montarConversa((url, init) => {
    if (init.method === 'POST' && url.includes('/trocar-agente')) {
      posts.push(JSON.parse(init.body));
      return respostaJson(200, { ok: true, resultado: { situacao: 'trocada' } });
    }
    if (url.endsWith('/agentes')) return respostaJson(200, catVazio);
    return respostaJson(200, { ok: true, eventos: [] });
  }, { sessao: 's-ag-vazio', agente: 'antigravity', modelo: 'gemini-helium', esforco: 'xhigh' });

  try {
    cVazio.n3aTroca.btSeletor.dispatch('click');
    const btAgy = cVazio.n3aTroca.pop.querySelector('.n3a-troca-op[data-agente="antigravity"]');
    assert.ok(btAgy, 'opção genérica renderizada');
    assert.equal(btAgy.getAttribute('aria-selected'), 'true', 'provedor atual sem modelos deve vir marcado como atual');
    btAgy.dispatch('click');
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(posts.length, 0, 'clicar no provedor atual sem modelos só fecha o popover e não envia POST vazio');
    assert.equal(cVazio.n3aTroca.aberto, false);
  } finally {
    restVazio();
    limparDom();
  }

  // Troca de modelo no mesmo agente preserva esforço atual suportado (`xhigh`), sem rebaixar para `esforco_padrao`
  const limparDom2 = instalarDomFalso();
  const postsMesmo = [];
  const catMesmo = clonar(cat);
  catMesmo.provedores.find((p) => p.agente === 'antigravity').modelos = [
    { valor: 'gemini-helium', nome: 'Gemini Helium', esforcos: ['low', 'medium', 'high', 'xhigh'], esforco_padrao: 'high' },
    { valor: 'gemini-4-neon', nome: 'Gemini Neon', esforcos: ['low', 'medium', 'high', 'xhigh'], esforco_padrao: 'high' },
  ];
  const { c: cMesmo, restaurar: restMesmo } = await montarConversa((url, init) => {
    if (init.method === 'POST' && url.includes('/trocar-agente')) {
      const body = JSON.parse(init.body);
      postsMesmo.push(body);
      return respostaJson(200, {
        ok: true,
        resultado: {
          situacao: 'trocada',
          sessao_anterior: 's-ag-1',
          sessao_ativa: 's-ag-1',
          agente: 'antigravity',
          modelo: body.modelo,
          esforco: body.esforco || 'xhigh',
        },
      });
    }
    if (url.endsWith('/agentes')) return respostaJson(200, catMesmo);
    return respostaJson(200, { ok: true, eventos: [] });
  }, { sessao: 's-ag-1', agente: 'antigravity', modelo: 'gemini-helium', esforco: 'xhigh' });

  try {
    cMesmo.n3aTroca.btSeletor.dispatch('click');
    const btNeon = cMesmo.n3aTroca.pop.querySelector('.n3a-troca-op[data-modelo="gemini-4-neon"]');
    assert.ok(btNeon);
    btNeon.dispatch('click');
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(postsMesmo.length, 1);
    assert.equal(postsMesmo[0].modelo, 'gemini-4-neon');
    assert.equal(postsMesmo[0].esforco, undefined, 'não sobrescreve esforço xhigh ao trocar modelo no mesmo agente');

    // conversa.js definir() ignora valor vazio "" do placeholder sem disparar PATCH
    const patches = [];
    const fetchAntes = globalThis.fetch;
    globalThis.fetch = async (u, init = {}) => {
      if (init.method === 'PATCH') patches.push({ u, body: init.body });
      return fetchAntes(u, init);
    };
    cMesmo.selModo.setAttribute('data-atual', 'default');
    cMesmo.selModo.value = '';
    await cMesmo.definir('modo', cMesmo.selModo);
    globalThis.fetch = fetchAntes;
    assert.equal(patches.length, 0, 'definir() com valor vazio não dispara PATCH');
    assert.equal(cMesmo.selModo.value, 'default', 'reverte para valor anterior');
  } finally {
    restMesmo();
    limparDom2();
  }
});
