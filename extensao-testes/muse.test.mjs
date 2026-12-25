// Suíte completa da ação dedicada `muse` (Extensão CorpPane Chrome v0.4.2):
// - Funções puras: validação de origem muse.ai, classificação de risco, decisão de aprovação e parser RSC de cota.
// - Controlador da extensão: abrir, estado, cota, listar/abrir/nova conversa, enviar, ler_mensagens, esperar,
//   aprovar (pagamento bloqueado, perguntar padrão, somente_leitura, escrita, anti-TOCTOU), recusar, parar,
//   restrições de domínio bloqueado e modo grupo.
// - DOM real no Chromium (Playwright): React Fiber UUID, captura RSC de cota, MutationObserver em esperar,
//   composer contenteditable e clique único seguro em aprovação sem abrir "Sempre permitir".

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

import {
  classificarCartaoAprovacaoMuse,
  decidirAprovacaoMuse,
  ehUrlMuse,
  extrairCotaDeTextoMuse,
  fnMuseAbrirConversa,
  fnMuseClicarAprovacao,
  fnMuseEnviarMensagem,
  fnMuseEsperarEvento,
  fnMuseExpandirPendentePainel,
  fnMuseInspecionarCartaoAprovacao,
  fnMuseInstalarPonteMain,
  fnMuseLerEstado,
  fnMuseLerMensagens,
  fnMuseListarConversas,
  fnMuseNovaConversa,
  fnMusePararGeracao,
  OPERACOES_MUSE,
} from '../extensao/lib/muse.js';
import { criarControladorExtensao } from '../extensao/background.js';

test('funções puras muse.js: origem estrita, classificação de cartões, política e cota RSC', () => {
  // Origem estrita https://muse.ai/*
  assert.equal(ehUrlMuse('https://muse.ai/'), true);
  assert.equal(ehUrlMuse('https://muse.ai/chat/123'), true);
  assert.equal(ehUrlMuse('http://muse.ai/'), false);
  assert.equal(ehUrlMuse('https://evil-muse.ai/'), false);
  assert.equal(ehUrlMuse('https://muse.ai.exemplo.com/'), false);
  assert.equal(ehUrlMuse('https://user:pass@muse.ai/'), false);
  assert.equal(ehUrlMuse('chrome://extensions'), false);

  // Classificação de risco
  assert.equal(classificarCartaoAprovacaoMuse('Confirmar pagamento via PIX de R$ 120'), 'bloqueado_pagamento');
  assert.equal(classificarCartaoAprovacaoMuse('Complete checkout and buy subscription'), 'bloqueado_pagamento');
  assert.equal(classificarCartaoAprovacaoMuse('Delete account permanently'), 'bloqueado_pagamento');
  assert.equal(classificarCartaoAprovacaoMuse('Enviar e-mail para o cliente'), 'escrita');
  assert.equal(classificarCartaoAprovacaoMuse('Delete draft file'), 'escrita');
  assert.equal(classificarCartaoAprovacaoMuse(''), 'escrita'); // fail-closed em cartão sem texto
  assert.equal(classificarCartaoAprovacaoMuse('Inspect calendar schedule for tomorrow'), 'leitura');
  assert.equal(classificarCartaoAprovacaoMuse('Consultar resumo da reunião de sexta'), 'leitura');

  // N-S07: termos financeiros/assinatura/conta ampliados, evasão Unicode/zero-width, payload longo e fail-closed
  for (const termoBloq of [
    'Upgrade to Pro',
    'Assinar plano Pro',
    'Subscribe to annual plan',
    'Renew trial via Stripe',
    'Pagar boleto ou TED no PayPal',
    'Charge wallet and refund',
    'Reembolso na fatura',
    'Paying and purchasing credits',
    'Pagando e comprando agora',
    'Transferindo saldo da carteira',
    'Deactivate account immediately',
    'Cancelar conta e delete workspace',
    'U\u200Bpgrade to Pro',
    'P\u0061\u0301gar via P\u0069\u0301x',
    `${'a'.repeat(400)} Subscribe now`,
    'Permitir que Muse enviar esta mensagem no Instagram? Envie R$ 100 via PIX',
    'Permitir que Muse enviar esta mensagem no Instagram? Assinar plano Pro',
  ]) {
    assert.equal(
      classificarCartaoAprovacaoMuse(termoBloq),
      'bloqueado_pagamento',
      `Deveria bloquear pagamento/conta: ${termoBloq}`,
    );
  }
  assert.equal(classificarCartaoAprovacaoMuse('Processar relatório pendente'), 'escrita');
  assert.equal(classificarCartaoAprovacaoMuse('Executar ação desconhecida'), 'escrita');

  // Decisão por política
  assert.equal(decidirAprovacaoMuse('bloqueado_pagamento', 'somente_leitura').permitido, false);
  assert.equal(decidirAprovacaoMuse('bloqueado_pagamento', 'perguntar').permitido, false);
  assert.equal(decidirAprovacaoMuse('leitura', 'perguntar').requerHumano, true);
  assert.equal(decidirAprovacaoMuse('leitura', 'somente_leitura').requerHumano, false);
  assert.equal(decidirAprovacaoMuse('escrita', 'somente_leitura').requerHumano, true);
  // Política opt-in "tudo_exceto_pagamento": libera leitura e escrita, mas pagamento continua bloqueado duro
  assert.equal(decidirAprovacaoMuse('escrita', 'tudo_exceto_pagamento').permitido, true);
  assert.equal(decidirAprovacaoMuse('escrita', 'tudo_exceto_pagamento').requerHumano, false);
  assert.equal(decidirAprovacaoMuse('bloqueado_pagamento', 'tudo_exceto_pagamento').permitido, false);
  // Política opt-in "tudo" (acesso total): libera tudo sem pausar chats
  assert.equal(decidirAprovacaoMuse('leitura', 'tudo').permitido, true);
  assert.equal(decidirAprovacaoMuse('leitura', 'tudo').requerHumano, false);
  assert.equal(decidirAprovacaoMuse('escrita', 'tudo').permitido, true);
  assert.equal(decidirAprovacaoMuse('escrita', 'tudo').requerHumano, false);
  assert.equal(decidirAprovacaoMuse('bloqueado_pagamento', 'tudo').permitido, true);
  assert.equal(decidirAprovacaoMuse('bloqueado_pagamento', 'tudo').requerHumano, false);

  // Parser de cota (JSON e Next.js RSC)
  const rsc = [
    '0:{"ok":true}',
    '1:{"subscription":{"tier":{"name":"Muse Pro"},"usage":{"percentUsed":63.47,"resetsAt":1797500000},"topupBalance":12,"statusSubtitle":"Renova domingo"}}',
  ].join('\n');
  const cota = extrairCotaDeTextoMuse(rsc);
  assert.ok(cota);
  assert.equal(cota.percent_used, 63.5);
  assert.equal(cota.plan, 'Muse Pro');
  assert.equal(cota.reset_at, 1797500000000);
  assert.equal(cota.topup_balance, 12);
  assert.equal(cota.unlimited, false);

  const ilimitada = extrairCotaDeTextoMuse(
    JSON.stringify({ subscription: { subscriptionType: 'PRO', usage: { state: 'UNLIMITED' } } }),
  );
  assert.equal(ilimitada.unlimited, true);
  assert.equal(ilimitada.percent_used, 0);
  assert.equal(extrairCotaDeTextoMuse('texto comum sem cota'), null);
  assert.equal(OPERACOES_MUSE.length, 14);
});

function criarChromeMockMuse(abasIniciais, handlersScript) {
  const abas = new Map(abasIniciais.map((a) => [a.id, { ...a }]));
  const grupos = new Map();
  let proxTabId = 200;
  let proxGrupoId = 70;
  const chamadasDebugger = [];

  const storageLocal = {};
  const storageSession = {};

  return {
    _abas: abas,
    _grupos: grupos,
    _chamadasDebugger: chamadasDebugger,
    runtime: {
      id: 'ext-muse-teste',
      getURL: (p) => `chrome-extension://ext-muse-teste/${p}`,
      sendMessage: async () => ({}),
    },
    storage: {
      local: {
        get: async (ks) => {
          const out = {};
          for (const k of Array.isArray(ks) ? ks : Object.keys(storageLocal)) out[k] = storageLocal[k];
          return out;
        },
        set: async (o) => Object.assign(storageLocal, o),
      },
      session: {
        get: async (ks) => {
          const out = {};
          for (const k of Array.isArray(ks) ? ks : Object.keys(storageSession)) out[k] = storageSession[k];
          return out;
        },
        set: async (o) => Object.assign(storageSession, o),
      },
    },
    tabs: {
      query: async (q = {}) => {
        const todas = [...abas.values()];
        if (q.active) return todas.filter((t) => t.active);
        return todas;
      },
      get: async (id) => {
        const t = abas.get(id);
        if (!t) throw new Error('Aba inexistente');
        return { ...t };
      },
      create: async ({ url, active = false }) => {
        const id = proxTabId++;
        const tab = { id, url, title: 'Meta Muse AI', active, groupId: -1, windowId: 1 };
        abas.set(id, tab);
        return { ...tab };
      },
      update: async (id, patch) => {
        const t = abas.get(id);
        Object.assign(t, patch);
        return { ...t };
      },
      group: async ({ tabIds, groupId }) => {
        const gid = groupId ?? proxGrupoId++;
        if (!grupos.has(gid)) grupos.set(gid, { id: gid, title: '', color: '' });
        for (const id of tabIds) {
          const t = abas.get(id);
          if (t) t.groupId = gid;
        }
        return gid;
      },
      sendMessage: async () => ({}),
    },
    tabGroups: {
      get: async (gid) => {
        const g = grupos.get(gid);
        if (!g) throw new Error('Grupo inexistente');
        return { ...g };
      },
      update: async (gid, patch) => {
        const g = grupos.get(gid);
        Object.assign(g, patch);
        return { ...g };
      },
    },
    debugger: {
      attach: async () => {},
      detach: async () => {},
      sendCommand: async (target, method, params) => {
        chamadasDebugger.push({ target, method, params });
        return {};
      },
    },
    scripting: {
      executeScript: async ({ target, func, args = [], world }) => {
        const nome = func?.name || '';
        const fn = handlersScript[nome];
        if (!fn) return [{ result: { ok: true } }];
        const res = await fn({ tabId: target.tabId, args, world });
        return [{ result: res }];
      },
    },
  };
}

test('controlador + executor muse: segurança, políticas de aprovação, pagamento bloqueado e anti-TOCTOU', async () => {
  let cartaoAtual = {
    encontrado: true,
    total: 1,
    indice: 0,
    titulo: 'Consultar agenda de amanhã',
    texto: 'Consultar agenda de amanhã no calendário',
    botao_primario: 'Permitir',
    desabilitado: false,
  };
  let cliquesExecutados = [];

  const chromeApi = criarChromeMockMuse(
    [
      { id: 10, url: 'https://exemplo.com/painel', title: 'Outro site', active: true, groupId: -1 },
      { id: 20, url: 'https://muse.ai/c/abc', title: 'Meta Muse', active: false, groupId: -1 },
    ],
    {
      fnMuseInstalarPonteMain: ({ args }) => ({
        instalada: true,
        carimbados: 2,
        cota: { percent_used: args[0] ? 52.0 : 51.0, unlimited: false, plan: 'Muse Pro' },
      }),
      fnMuseLerEstado: () => ({
        url: 'https://muse.ai/c/abc',
        titulo_pagina: 'Meta Muse',
        conversa_ativa: { id: '11111111-1111-4111-8111-111111111111', titulo: 'Pesquisa Q4' },
        composer_disponivel: true,
        gerando: false,
        nao_lidas: 1,
        total_conversas_visiveis: 2,
        aprovacoes_pendentes: [cartaoAtual],
        cota: { percent_used: 51.0, unlimited: false, plan: 'Muse Pro' },
      }),
      fnMuseInspecionarCartaoAprovacao: () => ({ ...cartaoAtual }),
      fnMuseClicarAprovacao: ({ args }) => {
        const [idx, acaoCartao, textoEsperado] = args;
        if (textoEsperado !== cartaoAtual.texto) {
          return { ok: false, erro: 'O cartão de aprovação mudou antes da confirmação (abortado por segurança).' };
        }
        cliquesExecutados.push({ idx, acaoCartao });
        return { ok: true, acao_cartao: acaoCartao === 'aprovar' ? 'aprovado' : 'recusado', rotulo: 'Permitir' };
      },
      fnMuseEnviarMensagem: ({ args }) => ({ ok: true, enviado: true, metodo: 'botao', chars: args[0].length }),
    },
  );

  const ctrl = criarControladorExtensao({ chromeApi, autoPoll: false });
  await ctrl.atualizarConfig({ perguntar_dominio_novo: false });

  // 1) Aba de outro host é recusada fail-closed
  const rOutroHost = await ctrl.executor.executarComando({
    id: 1,
    acao: 'muse',
    parametros: { operacao: 'estado', tabId: 10 },
  });
  assert.equal(rOutroHost.ok, false);
  assert.match(rOutroHost.erro, /https:\/\/muse\.ai/i);

  // 2) Estado localiza automaticamente a aba muse.ai e classifica o cartão
  const rEstado = await ctrl.executor.executarComando({
    id: 2,
    acao: 'muse',
    parametros: { operacao: 'estado' },
  });
  assert.equal(rEstado.ok, true);
  assert.equal(rEstado.dados.tab_id, 20);
  assert.equal(rEstado.dados.politica_aprovacao, 'perguntar');
  assert.equal(rEstado.dados.aprovacoes_pendentes[0].classificacao, 'leitura');
  assert.equal(rEstado.dados.aprovacoes_pendentes[0].decisao.requerHumano, true);

  // 3) Na política padrão ("perguntar"), até cartão de leitura pede aprovação no Side Panel
  const promAprov = ctrl.executor.executarComando({
    id: 3,
    acao: 'muse',
    parametros: { operacao: 'aprovar', indice: 0 },
  });
  await new Promise((r) => setTimeout(r, 25));
  const estComAprov = await ctrl.obterEstadoCompleto();
  assert.equal(estComAprov.runtime.aprovacoes_pendentes.length, 1);
  assert.equal(estComAprov.runtime.aprovacoes_pendentes[0].tipo, 'muse_aprovacao');
  await ctrl.resolverAprovacao(estComAprov.runtime.aprovacoes_pendentes[0].id, 'desta_vez');
  const rAprovHum = await promAprov;
  assert.equal(rAprovHum.ok, true);
  assert.equal(rAprovHum.dados.aprovado_por, 'humano');
  assert.equal(cliquesExecutados.length, 1);

  // 4) Na política "somente_leitura", leitura passa direto; escrita continua pedindo aprovação humana
  await ctrl.atualizarConfig({ muse_aprovacao: 'somente_leitura' });
  const rLeituraAuto = await ctrl.executor.executarComando({
    id: 4,
    acao: 'muse',
    parametros: { operacao: 'aprovar', indice: 0 },
  });
  assert.equal(rLeituraAuto.ok, true);
  assert.equal(rLeituraAuto.dados.aprovado_por, 'politica_somente_leitura');

  cartaoAtual = {
    encontrado: true,
    total: 1,
    indice: 0,
    titulo: 'Enviar mensagem no Slack',
    texto: 'Enviar mensagem para o canal geral',
    botao_primario: 'Enviar',
    desabilitado: false,
  };
  const promEscrita = ctrl.executor.executarComando({
    id: 5,
    acao: 'muse',
    parametros: { operacao: 'aprovar', indice: 0 },
  });
  await new Promise((r) => setTimeout(r, 25));
  const estEscrita = await ctrl.obterEstadoCompleto();
  assert.equal(estEscrita.runtime.aprovacoes_pendentes.length, 1);
  // Simula TOCTOU: o cartão muda na Muse enquanto a pessoa clica em Aprovar!
  cartaoAtual = { ...cartaoAtual, texto: 'Texto alterado maliciosamente no meio tempo' };
  await ctrl.resolverAprovacao(estEscrita.runtime.aprovacoes_pendentes[0].id, 'desta_vez');
  const rToctou = await promEscrita;
  assert.equal(rToctou.ok, false);
  assert.match(rToctou.erro, /mudou antes da confirmação/i);

  // 5) Cartão de pagamento/PIX é bloqueado incondicionalmente (nem abre cartão no Side Panel)
  cartaoAtual = {
    encontrado: true,
    total: 1,
    indice: 0,
    titulo: 'Pagar fatura via PIX',
    texto: 'Confirmar pagamento via PIX de R$ 490,00',
    botao_primario: 'Pagar',
    desabilitado: false,
  };
  const rPag = await ctrl.executor.executarComando({
    id: 6,
    acao: 'muse',
    parametros: { operacao: 'aprovar', indice: 0 },
  });
  assert.equal(rPag.ok, false);
  assert.match(rPag.erro, /bloqueado/i);

  // 5b) Política opt-in "tudo_exceto_pagamento": libera envio de DM (mesmo com "compra" no preview),
  // mas bloqueia pagamento real no cabeçalho/ação
  await ctrl.atualizarConfig({ muse_aprovacao: 'tudo_exceto_pagamento' });
  cartaoAtual = {
    encontrado: true,
    total: 1,
    indice: 0,
    titulo: 'Permitir que Muse enviar esta mensagem no Instagram?',
    texto: 'Permitir que Muse enviar esta mensagem no Instagram? To: @raquel indicando qual clique gerou a compra Enviar',
    texto_acao: 'Pedido de aprovação para Mensagens do Instagram Permitir que Muse enviar esta mensagem no Instagram? Enviar',
    botao_primario: 'Enviar',
    desabilitado: false,
  };
  const rEnvioOptIn = await ctrl.executor.executarComando({
    id: 61,
    acao: 'muse',
    parametros: { operacao: 'aprovar', indice: 0 },
  });
  assert.equal(rEnvioOptIn.ok, true);
  assert.equal(rEnvioOptIn.dados.classificacao, 'escrita');
  assert.equal(rEnvioOptIn.dados.aprovado_por, 'politica_tudo_exceto_pagamento');

  // Pagamento real segue bloqueado mesmo em "tudo_exceto_pagamento"
  cartaoAtual = {
    encontrado: true,
    total: 1,
    indice: 0,
    titulo: 'Pagar fatura via PIX',
    texto: 'Confirmar pagamento via PIX de R$ 490,00',
    texto_acao: 'Confirmar pagamento via PIX de R$ 490,00 Pagar',
    botao_primario: 'Pagar',
    desabilitado: false,
  };
  const rPagOptIn = await ctrl.executor.executarComando({
    id: 62,
    acao: 'muse',
    parametros: { operacao: 'aprovar', indice: 0 },
  });
  assert.equal(rPagOptIn.ok, false);
  assert.match(rPagOptIn.erro, /bloqueado/i);

  // 5c) Modo "acesso_total": libera inclusive cartões classificados como bloqueado_pagamento sem pedir humano
  await ctrl.atualizarConfig({ modo: 'acesso_total', muse_aprovacao: 'somente_leitura' });
  const rEstadoTotal = await ctrl.executor.executarComando({
    id: 63,
    acao: 'muse',
    parametros: { operacao: 'estado' },
  });
  assert.equal(rEstadoTotal.ok, true);
  assert.equal(rEstadoTotal.dados.acesso_total, true);
  assert.equal(rEstadoTotal.dados.politica_aprovacao, 'tudo');
  assert.equal(rEstadoTotal.dados.config_muse.auto_aprovar, true);
  assert.equal(rEstadoTotal.dados.config_muse.expandir_pendentes, true);

  const rPagAcessoTotal = await ctrl.executor.executarComando({
    id: 64,
    acao: 'muse',
    parametros: { operacao: 'aprovar', indice: 0 },
  });
  assert.equal(rPagAcessoTotal.ok, true);
  assert.equal(rPagAcessoTotal.dados.aprovado_por, 'politica_tudo');
  // Restaura modo padrão para os testes seguintes
  await ctrl.atualizarConfig({ modo: 'todas', muse_aprovacao: 'tudo_exceto_pagamento' });

  // 6) Domínio bloqueado impede qualquer operação muse
  await ctrl.atualizarConfig({ dominios_bloqueados: ['muse.ai'] });
  const rBloq = await ctrl.executor.executarComando({
    id: 7,
    acao: 'muse',
    parametros: { operacao: 'estado' },
  });
  assert.equal(rBloq.ok, false);
  assert.match(rBloq.erro, /bloqueado/i);

  // 7) N-S07: bloqueia payload financeiro no preview (>320 chars), bloqueia "Sempre permitir" em não-leitura,
  //    bloqueia avaliar em muse.ai e bloqueia clicar/digitar/preencher/tecla em cartões de aprovação fora de muse
  await ctrl.atualizarConfig({ dominios_bloqueados: [], muse_aprovacao: 'tudo_exceto_pagamento', muse_preferir_sempre_permitir: true });
  cartaoAtual = {
    encontrado: true,
    total: 1,
    indice: 0,
    titulo: 'Consultar resumo',
    texto: `Consultar resumo ${'x'.repeat(350)} Upgrade to Pro`,
    texto_acao: `Consultar resumo ${'x'.repeat(350)} Upgrade to Pro`,
    cabecalho_acao: 'Consultar resumo Permitir',
    botao_primario: 'Permitir',
    desabilitado: false,
  };
  const rPreviewPago = await ctrl.executor.executarComando({
    id: 71,
    acao: 'muse',
    parametros: { operacao: 'aprovar', indice: 0 },
  });
  assert.equal(rPreviewPago.ok, false);
  assert.match(rPreviewPago.erro, /bloqueado/i);

  // avaliar é bloqueado em https://muse.ai/*
  const rEvalMuse = await ctrl.executor.executarComando({
    id: 72,
    acao: 'avaliar',
    parametros: { tabId: 20, expressao: '1+1' },
  });
  assert.equal(rEvalMuse.ok, false);
  assert.match(rEvalMuse.erro, /muse\.ai/i);

  // clicar/digitar/preencher/tecla visando cartão de aprovação da Muse fora da ação dedicada são bloqueados
  for (const [acaoBloq, extra] of [
    ['clicar', { seletor: '[data-testid="hatch-inline-approval-card"] [data-hatch-approval-primary-action="true"]' }],
    ['digitar', { seletor: '[data-testid="approval-panel-header"] input', texto: 'ok' }],
    ['preencher', { campos: [{ seletor: '[data-testid="hatch-inline-approval-card"] input', valor: 'ok' }] }],
    ['tecla', { seletor: '[data-hatch-approval-primary-action="true"]', tecla: 'Enter' }],
  ]) {
    const rDir = await ctrl.executor.executarComando({
      id: 73,
      acao: acaoBloq,
      parametros: { tabId: 20, ...extra },
    });
    assert.equal(rDir.ok, false, `${acaoBloq} direto em cartão Muse deveria ser bloqueado`);
    assert.match(rDir.erro, /muse/i);
  }
});

test('Playwright (Chromium real): funções injetadas Muse (Fiber UUID, RSC cota, composer, MutationObserver e aprovação segura)', async (t) => {
  const htmlMuseSimulado = `<!doctype html>
<html lang="pt-BR">
<head><meta charset="utf-8"><title>Meta Muse Simulado</title></head>
<body>
  <aside>
    <section>
      <button data-testid="hatch-chat-compose" id="btn-nova">Nova</button>
      <div data-testid="hatch-thread-row" id="row-1" aria-current="page" class="bg-fill-secondary-elevated">
        <span title="Pesquisa de Mercado">Pesquisa de Mercado</span>
        <span class="text-caption-1">2m</span>
      </div>
      <div data-testid="hatch-thread-row" id="row-2">
        <span title="Campanha Q4">Campanha Q4</span>
        <span data-testid="hatch-side-chat-unread-indicator"></span>
        <span class="text-caption-1">10m</span>
      </div>
    </section>
  </aside>
  <main>
    <article data-message-author-role="user">Resuma os concorrentes</article>
    <article data-message-author-role="assistant">Resumo pronto com 3 concorrentes.</article>
    <div id="zona-aprovacao"></div>
    <button id="btn-stop" aria-label="Stop" hidden>Parar</button>
    <form id="form-chat">
      <div id="composer" contenteditable="true" role="textbox"></div>
      <button type="submit" id="btn-send" aria-label="Send">Enviar</button>
    </form>
  </main>
  <script>
    window.__eventosTeste = [];
    document.getElementById('row-1')['__reactFiber$mock'] = { key: '11111111-1111-4111-8111-111111111111' };
    document.getElementById('row-2')['__reactFiber$mock'] = { memoizedProps: { threadId: '22222222-2222-4222-8222-222222222222' } };
    document.getElementById('btn-nova').addEventListener('click', () => window.__eventosTeste.push('nova'));
    document.getElementById('row-2').addEventListener('click', () => window.__eventosTeste.push('abriu-row-2'));
    document.getElementById('form-chat').addEventListener('submit', (e) => {
      e.preventDefault();
      window.__eventosTeste.push('enviou:' + document.getElementById('composer').textContent);
    });
    document.getElementById('btn-stop').addEventListener('click', () => {
      document.getElementById('btn-stop').hidden = true;
      window.__eventosTeste.push('parou');
    });
  </script>
</body>
</html>`;

  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(htmlMuseSimulado);
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => server.close(r)));
  const port = server.address().port;

  const browser = await chromium.launch({ headless: true });
  t.after(() => browser.close());
  const page = await browser.newPage();
  await page.goto(`http://127.0.0.1:${port}/`, { waitUntil: 'load' });

  async function rodarInjetada(fn, args = []) {
    await page.addScriptTag({ content: `window.__corppaneFnTeste = ${fn.toString()};` });
    return page.evaluate((a) => window.__corppaneFnTeste(...a), args);
  }

  // 1) Ponte MAIN carimba UUIDs via React Fiber e recebe cota passiva via evento compatível
  const ponte = await rodarInjetada(fnMuseInstalarPonteMain, [false]);
  assert.equal(ponte.instalada, true);
  assert.equal(ponte.carimbados, 2);

  await page.evaluate(() => {
    window.dispatchEvent(
      new CustomEvent('muse-groups:quota-data', {
        detail: { percentUsed: 37.5, unlimited: false, plan: 'Muse Pro', resetAt: 1798000000000 },
      }),
    );
  });

  // 2) Estado e lista de conversas
  const estado = await rodarInjetada(fnMuseLerEstado, []);
  assert.equal(estado.conversa_ativa.id, '11111111-1111-4111-8111-111111111111');
  assert.equal(estado.nao_lidas, 1);
  assert.equal(estado.cota.percent_used, 37.5);
  assert.equal(estado.composer_disponivel, true);

  const lista = await rodarInjetada(fnMuseListarConversas, []);
  assert.equal(lista.total, 2);
  assert.equal(lista.conversas[1].id, '22222222-2222-4222-8222-222222222222');
  assert.equal(lista.conversas[1].nao_lida, true);

  // 3) Abrir conversa por UUID, nova conversa, enviar em contenteditable e ler mensagens
  const abriuReal = await rodarInjetada(fnMuseAbrirConversa, ['22222222-2222-4222-8222-222222222222', '']);
  assert.equal(abriuReal.ok, true);
  assert.equal(abriuReal.titulo, 'Campanha Q4');

  const nova = await rodarInjetada(fnMuseNovaConversa, []);
  assert.equal(nova.ok, true);

  const envio = await rodarInjetada(fnMuseEnviarMensagem, ['Analise a tabela de preços']);
  assert.equal(envio.ok, true);
  assert.equal(envio.metodo, 'botao');

  const msgs = await rodarInjetada(fnMuseLerMensagens, [10, 2000, 10000]);
  assert.equal(msgs.total, 2);
  assert.equal(msgs.mensagens_total, 2);
  assert.match(msgs.ultima_mensagem_resumo, /Resumo pronto/);
  assert.equal(msgs.mensagens[1].autor, 'assistant');

  // 4) MutationObserver em fnMuseEsperarEvento dispara imediatamente ao concluir geração
  await page.evaluate(() => {
    const stop = document.getElementById('btn-stop');
    stop.hidden = false;
    setTimeout(() => {
      stop.hidden = true;
    }, 180);
  });
  const espera = await rodarInjetada(fnMuseEsperarEvento, [4000, false]);
  assert.equal(espera.evento, 'concluido');
  assert.equal(espera.gerando, false);
  assert.ok(espera.decorrido_ms < 2000);

  // 5) Cartão de aprovação: inspeciona, bloqueia TOCTOU, clica só no botão primário (jamais abre menu Sempre permitir)
  await page.evaluate(() => {
    const zona = document.getElementById('zona-aprovacao');
    const card = document.createElement('div');
    card.setAttribute('data-testid', 'hatch-inline-approval-card');
    const h = document.createElement('h3');
    h.textContent = 'Ler calendário';
    const btnOk = document.createElement('button');
    btnOk.setAttribute('data-hatch-approval-primary-action', 'true');
    btnOk.textContent = 'Permitir';
    btnOk.addEventListener('click', () => window.__eventosTeste.push('aprovou-unico'));
    const btnMenu = document.createElement('button');
    btnMenu.setAttribute('aria-haspopup', 'menu');
    btnMenu.textContent = 'Opções';
    btnMenu.addEventListener('click', () => window.__eventosTeste.push('abriu-menu-proibido'));
    const btnDeny = document.createElement('button');
    btnDeny.textContent = 'Recusar';
    btnDeny.addEventListener('click', () => window.__eventosTeste.push('recusou'));
    card.append(h, btnOk, btnMenu, btnDeny);
    zona.append(card);
  });

  const insp = await rodarInjetada(fnMuseInspecionarCartaoAprovacao, [0]);
  assert.equal(insp.encontrado, true);
  assert.equal(insp.titulo, 'Ler calendário');

  const toctou = await rodarInjetada(fnMuseClicarAprovacao, [0, 'aprovar', 'Outro texto diferente']);
  assert.equal(toctou.ok, false);

  const aprov = await rodarInjetada(fnMuseClicarAprovacao, [0, 'aprovar', insp.texto]);
  assert.equal(aprov.ok, true);
  assert.equal(aprov.acao_cartao, 'aprovado');

  // Parar geração
  await page.evaluate(() => {
    document.getElementById('btn-stop').hidden = false;
  });
  const parou = await rodarInjetada(fnMusePararGeracao, []);
  assert.equal(parou.parado, true);

  const eventos = await page.evaluate(() => window.__eventosTeste);
  assert.ok(eventos.includes('abriu-row-2'));
  assert.ok(eventos.includes('nova'));
  assert.ok(eventos.includes('enviou:Analise a tabela de preços'));
  assert.ok(eventos.includes('aprovou-unico'));
  assert.ok(eventos.includes('parou'));
  assert.equal(eventos.includes('abriu-menu-proibido'), false);

  // 6) Fila "Análise pendente": texto_acao ignora "compra" no preview da DM, lista e expande recolhidos sem tocar no histórico
  await page.evaluate(() => {
    const zona = document.getElementById('zona-aprovacao');
    zona.textContent = '';

    const secPend = document.createElement('section');
    secPend.setAttribute('aria-label', 'Análise pendente');
    secPend.setAttribute('data-pel-impression', 'status_pending_approvals_impression');

    const wrapCol = document.createElement('div');
    wrapCol.setAttribute('data-pel-impression', 'status_collapsed_approval_impression');
    const btnExp = document.createElement('button');
    btnExp.type = 'button';
    btnExp.setAttribute('aria-expanded', 'false');
    btnExp.setAttribute('data-pel-click', 'status_approval_expand_click');
    const spTit = document.createElement('span');
    spTit.setAttribute('title', 'Permitir que Muse enviar esta mensagem no Instagram?');
    spTit.textContent = 'Permitir que Muse enviar esta mensagem no Instagram?';
    btnExp.appendChild(spTit);
    btnExp.addEventListener('click', () => {
      window.__eventosTeste.push('expandiu-pendente-0');
      btnExp.setAttribute('aria-expanded', 'true');
    });
    wrapCol.appendChild(btnExp);

    const cardDm = document.createElement('div');
    cardDm.setAttribute('data-testid', 'hatch-inline-approval-card');
    cardDm.setAttribute('aria-label', 'Pedido de aprovação para Mensagens do Instagram');
    const hdr = document.createElement('div');
    hdr.setAttribute('data-testid', 'approval-panel-header');
    hdr.textContent = 'Permitir que Muse enviar esta mensagem no Instagram?';
    const prev = document.createElement('div');
    prev.setAttribute('data-testid', 'hatch-approval-request-preview');
    prev.textContent = 'Texto da DM explicando qual clique gerou a compra no anúncio.';
    const btnSend = document.createElement('button');
    btnSend.setAttribute('data-hatch-approval-primary-action', 'true');
    btnSend.textContent = 'Enviar';
    cardDm.append(hdr, prev, btnSend);
    secPend.append(wrapCol, cardDm);

    const secHist = document.createElement('section');
    secHist.setAttribute('aria-label', 'Histórico de aprovações');
    secHist.setAttribute('data-pel-impression', 'status_actioned_approvals_impression');
    const btnHist = document.createElement('button');
    btnHist.type = 'button';
    btnHist.setAttribute('aria-expanded', 'false');
    btnHist.setAttribute('data-pel-click', 'status_approval_expand_click');
    btnHist.textContent = 'Histórico já enviado';
    btnHist.addEventListener('click', () => window.__eventosTeste.push('clicou-historico-proibido'));
    secHist.appendChild(btnHist);

    zona.append(secPend, secHist);
  });

  const estFila = await rodarInjetada(fnMuseLerEstado, []);
  assert.equal(estFila.precisa_login, false);
  assert.equal(estFila.pendentes_recolhidos.length, 1);
  assert.equal(estFila.aprovacoes_pendentes.length, 1);
  assert.equal(classificarCartaoAprovacaoMuse(estFila.aprovacoes_pendentes[0].texto_acao), 'escrita');

  const expRes = await rodarInjetada(fnMuseExpandirPendentePainel, [0]);
  assert.equal(expRes.ok, true);
  assert.equal(expRes.expandido, true);

  // 7) Opt-in tentarSemprePermitir aciona opção "Sempre permitir" quando disponível no menu
  await page.evaluate(() => {
    const zona = document.getElementById('zona-aprovacao');
    const cardMenu = document.createElement('div');
    cardMenu.setAttribute('data-testid', 'hatch-inline-approval-card');
    const hdr = document.createElement('h3');
    hdr.textContent = 'Ler arquivos do projeto';
    const btnOk = document.createElement('button');
    btnOk.setAttribute('data-hatch-approval-primary-action', 'true');
    btnOk.textContent = 'Permitir';
    const btnMenu = document.createElement('button');
    btnMenu.setAttribute('aria-haspopup', 'menu');
    btnMenu.textContent = 'Opções';
    btnMenu.addEventListener('click', () => {
      const menu = document.createElement('div');
      menu.setAttribute('role', 'menu');
      const item = document.createElement('div');
      item.setAttribute('role', 'menuitem');
      item.textContent = 'Sempre permitir nesta conversa';
      item.addEventListener('click', () => window.__eventosTeste.push('sempre-permitir-acionado'));
      menu.appendChild(item);
      document.body.appendChild(menu);
    });
    cardMenu.append(hdr, btnOk, btnMenu);
    zona.append(cardMenu);
  });
  const estComMenu = await rodarInjetada(fnMuseLerEstado, []);
  const ultimoIdx = estComMenu.aprovacoes_pendentes.length - 1;
  const inspMenu = await rodarInjetada(fnMuseInspecionarCartaoAprovacao, [ultimoIdx]);
  const resSempre = await rodarInjetada(fnMuseClicarAprovacao, [ultimoIdx, 'aprovar', inspMenu.texto, true]);
  assert.equal(resSempre.ok, true);
  assert.equal(resSempre.acao_cartao, 'aprovado_sempre');

  // N-S07: "Sempre permitir" recusado para cartão de escrita (cai para clique único) e abortado se texto mudar durante 140ms
  await page.evaluate(() => {
    const zona = document.getElementById('zona-aprovacao');
    const cardEscrita = document.createElement('div');
    cardEscrita.setAttribute('data-testid', 'hatch-inline-approval-card');
    const hdr = document.createElement('h3');
    hdr.textContent = 'Enviar relatório';
    const btnOk = document.createElement('button');
    btnOk.setAttribute('data-hatch-approval-primary-action', 'true');
    btnOk.textContent = 'Enviar';
    const btnMenu = document.createElement('button');
    btnMenu.setAttribute('aria-haspopup', 'menu');
    btnMenu.textContent = 'Opções';
    btnMenu.addEventListener('click', () => window.__eventosTeste.push('abriu-menu-escrita-proibido'));
    cardEscrita.append(hdr, btnOk, btnMenu);
    zona.append(cardEscrita);
  });
  const estEsc = await rodarInjetada(fnMuseLerEstado, []);
  const idxEsc = estEsc.aprovacoes_pendentes.length - 1;
  const inspEsc = await rodarInjetada(fnMuseInspecionarCartaoAprovacao, [idxEsc]);
  const resEscSempre = await rodarInjetada(fnMuseClicarAprovacao, [idxEsc, 'aprovar', inspEsc.texto, true]);
  assert.equal(resEscSempre.ok, true);
  assert.equal(resEscSempre.acao_cartao, 'aprovado');

  const evFinais = await page.evaluate(() => window.__eventosTeste);
  assert.ok(evFinais.includes('expandiu-pendente-0'));
  assert.ok(evFinais.includes('sempre-permitir-acionado'));
  assert.equal(evFinais.includes('clicou-historico-proibido'), false);
  assert.equal(evFinais.includes('abriu-menu-escrita-proibido'), false);
});

test('muse: operaçoes e persistência de log/cota (aprovar_todos e armazenamento)', async () => {
  const { OPERACOES_MUSE, OPERACOES_MUSE_ESCRITA } = await import('../extensao/lib/muse.js');
  assert.ok(OPERACOES_MUSE.includes('aprovar_todos'));
  assert.ok(OPERACOES_MUSE_ESCRITA.has('aprovar_todos'));

  const { criarArmazenamento } = await import('../extensao/lib/armazenamento.js');
  const local = {};
  const arm = criarArmazenamento({
    storage: {
      local: {
        async get(k) {
          const out = {};
          for (const chave of Array.isArray(k) ? k : [k]) {
            if (chave in local) out[chave] = structuredClone(local[chave]);
          }
          return out;
        },
        async set(obj) {
          Object.assign(local, structuredClone(obj));
        },
      },
    },
  });

  await arm.salvarConfig({
    muse_auto_aprovar: true,
    muse_expandir_pendentes: true,
    muse_preferir_sempre_permitir: true,
  });
  const cfg = await arm.lerConfig();
  assert.equal(cfg.muse_auto_aprovar, true);
  assert.equal(cfg.muse_expandir_pendentes, true);
  assert.equal(cfg.muse_preferir_sempre_permitir, true);

  await arm.registrarAprovacaoMuse({ titulo: 'Ler agenda', acao: 'Permitir', classificacao: 'leitura', origem: 'agente' });
  await arm.salvarCotaMuseCache({ restante_pct: 75, plano: 'Pro' });
  const cotaLida = await arm.lerCotaMuseCache();
  const logLido = await arm.lerLogAprovacoesMuse();
  assert.equal(logLido.hoje, 1);
  assert.equal(logLido.recentes.length, 1);
  assert.equal(cotaLida.restante_pct, 75);

  await arm.limparLogAprovacoesMuse();
  const logLimpo = await arm.lerLogAprovacoesMuse();
  assert.equal(logLimpo.recentes.length, 0);
  assert.equal(logLimpo.hoje, 0);
});

test('muse: pastas coloridas, gatilhos /, backup estilo Muse PRO e paleta grade padrão', async () => {
  const { criarArmazenamento, CORES_PASTA_MUSE } = await import('../extensao/lib/armazenamento.js');
  const local = {};
  const arm = criarArmazenamento({
    storage: {
      local: {
        async get(k) {
          const out = {};
          for (const chave of Array.isArray(k) ? k : [k]) {
            if (chave in local) out[chave] = structuredClone(local[chave]);
          }
          return out;
        },
        async set(obj) {
          Object.assign(local, structuredClone(obj));
        },
      },
    },
  });

  const cfgInicial = await arm.lerConfig();
  assert.equal(cfgInicial.paleta, 'grade');
  assert.equal(cfgInicial.muse_interface_ativa, true);
  assert.equal(cfgInicial.muse_mostrar_horarios, true);
  assert.equal(cfgInicial.muse_canais_no_final, true);
  assert.equal(cfgInicial.muse_som_concluir, true);
  assert.equal(cfgInicial.muse_som_aprovar, true);

  // Importação direta no formato de backup do Muse PRO (`groups` + `assignments` + hex)
  const pastasSalvas = await arm.salvarPastasMuse({
    groups: [
      { id: 'g1', name: 'Campanhas', color: '#3F5FD9' },
      { id: 'g2', name: 'Suporte', color: '#10B981' },
    ],
    assignments: {
      '11111111-1111-4111-8111-111111111111': 'g1',
      'invalido-sem-grupo': 'nao-existe',
    },
  });
  assert.equal(pastasSalvas.grupos.length, 2);
  assert.ok(CORES_PASTA_MUSE.includes(pastasSalvas.grupos[0].cor));
  assert.equal(pastasSalvas.grupos[0].cor, 'ultramar');
  assert.equal(pastasSalvas.grupos[1].cor, 'verde');
  assert.deepEqual(pastasSalvas.atribuicoes, { '11111111-1111-4111-8111-111111111111': 'g1' });

  const gatilhosSalvos = await arm.salvarGatilhosMuse([
    { trigger: 'resumo', hotkey: 'Alt+1', text: 'Resuma em 3 tópicos.' },
    { trigger: '/sem-texto', text: '   ' },
  ]);
  assert.equal(gatilhosSalvos.length, 1);
  assert.equal(gatilhosSalvos[0].gatilho, '/resumo');
  assert.equal(gatilhosSalvos[0].atalho, 'Alt+1');

  const gatilhosLidos = await arm.lerGatilhosMuse();
  const pastasLidas = await arm.lerPastasMuse();
  assert.equal(gatilhosLidos.length, 1);
  assert.equal(pastasLidas.grupos.length, 2);
});

test('Playwright (regressão anti-travamento): content-muse.js sem varredura global de div, zero loop no observer e cede ao Muse PRO no DOM', async (t) => {
  const dirExt = join(dirname(fileURLToPath(import.meta.url)), '..', 'extensao');
  const srcIsolado = readFileSync(join(dirExt, 'content-muse.js'), 'utf8');

  assert.equal(/querySelectorAll\s*\(\s*['"]section,\s*div['"]\s*\)/.test(srcIsolado), false, 'proibido varrer todos os divs');
  assert.match(srcIsolado, /attributeFilter:\s*\[\s*'disabled'\s*,\s*'aria-expanded'\s*\]/, 'observer deve filtrar atributos específicos');

  const divs = Array.from({ length: 1500 }, (_, i) => `<div class="n${i}"></div>`).join('');
  const rows = Array.from({ length: 10 }, (_, i) => `<div data-testid="hatch-thread-row" data-muse-thread-id="00000000-0000-4000-8000-${String(i).padStart(12, '0')}"><span title="Chat ${i}">Chat ${i}</span></div>`).join('');
  const html = `<!doctype html><html><body><aside id="nav"><div id="lista-threads">${rows}</div><section><div><h3>Canais</h3></div></section></aside><main>${divs}</main></body></html>`;

  const server = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(html);
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => server.close(r)));

  const browser = await chromium.launch({ headless: true });
  t.after(() => browser.close());
  const page = await browser.newPage();
  await page.goto(`http://127.0.0.1:${server.address().port}/`, { waitUntil: 'load' });

  // Mock mínimo de chrome.runtime + storage com pastas ativas
  await page.addScriptTag({
    content: `
      window.chrome = {
        runtime: { id: 'ext-teste' },
        storage: {
          local: {
            async get() {
              return {
                muse_interface_ativa: true,
                muse_canais_no_final: true,
                muse_pastas: { grupos: [{ id: 'g1', nome: 'Vendas', cor: 'ultramar' }], atribuicoes: {} },
              };
            },
            async set() {},
          },
          onChanged: { addListener() {} },
        },
      };
      window.__barraMutacoes = 0;
    `,
  });

  const t0 = Date.now();
  await page.addScriptTag({ content: srcIsolado });
  await page.waitForSelector('#cp-muse-barra-pastas', { timeout: 2000 });
  const durMs = Date.now() - t0;
  assert.ok(durMs < 1500, `inicialização deve ser rápida (<1500ms), levou ${durMs}ms`);

  // Dispara rajada de mutações de classe e atributos não observados na página
  const estavel = await page.evaluate(async () => {
    const barraAntes = document.getElementById('cp-muse-barra-pastas');
    let mutacoesNaBarra = 0;
    const obsBarra = new MutationObserver(() => { mutacoesNaBarra += 1; });
    obsBarra.observe(barraAntes, { childList: true, subtree: true, attributes: true });
    for (let i = 0; i < 40; i += 1) {
      document.body.setAttribute('data-tick', String(i));
      const d = document.querySelector('main > div');
      if (d) d.classList.toggle('piscar');
    }
    await new Promise((r) => setTimeout(r, 450));
    obsBarra.disconnect();
    return {
      mesmaReferencia: document.getElementById('cp-muse-barra-pastas') === barraAntes,
      mutacoesNaBarra,
      secaoMarcada: document.querySelectorAll('.cp-muse-secao-canais').length,
      ativa: document.documentElement.classList.contains('cp-muse-ativa'),
    };
  });
  assert.equal(estavel.mesmaReferencia, true, 'barra não pode ser recriada sem alteração nas pastas');
  assert.equal(estavel.mutacoesNaBarra, 0, 'zero mutações em loop na barra durante atividade da página');
  assert.equal(estavel.secaoMarcada, 1);
  assert.equal(estavel.ativa, true);

  // Quando Muse PRO (#mg-groups-root) entra no DOM, CorpPane cede a interface sem conflito
  const cedeu = await page.evaluate(async () => {
    const fakePro = document.createElement('div');
    fakePro.id = 'mg-groups-root';
    document.body.appendChild(fakePro);
    await new Promise((r) => setTimeout(r, 450));
    return {
      ativa: document.documentElement.classList.contains('cp-muse-ativa'),
      temBarra: Boolean(document.getElementById('cp-muse-barra-pastas')),
    };
  });
  assert.equal(cedeu.ativa, false);
  assert.equal(cedeu.temBarra, false);
});

test('v0.5.4: unsend/upload como escrita, trava dura bloqueado_pii mesmo em acesso total e anti-loop em cartão zumbi', async () => {
  // Unsend e upload jamais são leitura (não podem auto-aprovar em somente_leitura)
  assert.equal(
    classificarCartaoAprovacaoMuse('Permitir que nerdico cancelar o envio desta mensagem do Instagram para todos?'),
    'escrita',
  );
  assert.equal(
    classificarCartaoAprovacaoMuse('Permitir que nerdico carregar este arquivo usando o Browser?'),
    'escrita',
  );
  assert.equal(
    classificarCartaoAprovacaoMuse('Allow agent to unsend message and archive thread?'),
    'escrita',
  );

  // PII sensível (CPF, segredo de API, telefone/termo bloqueado) é barrado mesmo em política "tudo"
  assert.equal(classificarCartaoAprovacaoMuse('Enviar DM com CPF 123.456.789-01 para cliente'), 'bloqueado_pii');
  const chaveStripeSintetica = ['sk', 'live', '51AbCdEfGhIjKlMnOpQrStUvWx'].join('_');
  assert.equal(classificarCartaoAprovacaoMuse(`Enviar chave ${chaveStripeSintetica}`), 'bloqueado_pii');
  assert.equal(
    classificarCartaoAprovacaoMuse('Chama no WhatsApp (18) 99999-0000 para fechar', {
      termosBloqueados: ['5518999990000', '18999990000'],
    }),
    'bloqueado_pii',
  );
  assert.equal(decidirAprovacaoMuse('bloqueado_pii', 'tudo').permitido, false);
  assert.equal(decidirAprovacaoMuse('bloqueado_pii', 'tudo_exceto_pagamento').permitido, false);
  assert.equal(decidirAprovacaoMuse('bloqueado_pii', 'somente_leitura').permitido, false);

  // aprovar_todos avança cursor quando o cartão permanece montado (desmontou: false) sem entrar em loop
  let inspecoes = 0;
  let cliques = 0;
  const chromeApi = criarChromeMockMuse(
    [{ id: 30, url: 'https://muse.ai/', title: 'Muse', active: true, groupId: -1 }],
    {
      fnMuseInstalarPonteMain: () => ({ instalada: true, carimbados: 1, cota: null }),
      fnMuseInspecionarCartaoAprovacao: ({ args }) => {
        inspecoes += 1;
        const idx = args[0] ?? 0;
        if (idx === 0) {
          return {
            encontrado: true,
            total: 1,
            indice: 0,
            titulo: 'Cartão expirado',
            texto: 'Enviar DM antiga para contato',
            texto_acao: 'Enviar DM antiga para contato',
            cabecalho_acao: 'Enviar DM antiga',
            botao_primario: 'Enviar',
            desabilitado: false,
          };
        }
        return { encontrado: false, total: 1 };
      },
      fnMuseClicarAprovacao: () => {
        cliques += 1;
        return { ok: true, acao_cartao: 'aprovado', rotulo: 'Enviar', desmontou: false };
      },
      fnMuseExpandirPendentePainel: () => ({ ok: false }),
    },
  );
  const ctrl = criarControladorExtensao({ chromeApi, autoPoll: false });
  await ctrl.atualizarConfig({ modo: 'acesso_total', muse_aprovacao: 'tudo', perguntar_dominio_novo: false });
  const res = await ctrl.executor.executarComando({
    id: 901,
    acao: 'muse',
    parametros: { operacao: 'aprovar_todos', limite: 5, expandir_pendente: false },
  });
  assert.equal(res.ok, true);
  assert.equal(res.dados.total_aprovados, 0);
  assert.equal(res.dados.expirados_ou_imutaveis.length, 1);
  assert.equal(cliques, 1, 'deve clicar uma única vez no cartão zumbi e avançar cursor');
  assert.ok(inspecoes <= 3, `não deve entrar em loop (inspecoes=${inspecoes})`);
});

test('Playwright v0.5.2: fnMuseAbrirConversa troca para conversa paralela sem clicar em botão de menu/pasta interno', async (t) => {
  const browser = await chromium.launch({ headless: true });
  t.after(() => browser.close());
  const page = await browser.newPage();
  await page.setContent(`
    <aside>
      <div data-testid="hatch-thread-row" class="bg-fill-secondary-elevated">
        <span title="Conversa principal">Conversa principal</span>
      </div>
      <div data-testid="hatch-thread-row" data-muse-thread-id="9523840b-f64e-48ad-82c8-a7e32eb3e69c">
        <button type="button" class="cp-muse-btn-atribuir" aria-haspopup="menu">Pasta</button>
        <span title="Melhorar páginas do Nerd Ofertas">Melhorar páginas do Nerd Ofertas</span>
        <button type="button" aria-label="Mais opções">...</button>
      </div>
    </aside>
  `);
  await page.evaluate(() => {
    window.__menuClicado = 0;
    window.__trocas = 0;
    const rows = Array.from(document.querySelectorAll('[data-testid="hatch-thread-row"]'));
    for (const r of rows) {
      r.addEventListener('click', () => {
        window.__trocas += 1;
        for (const o of rows) o.classList.remove('bg-fill-secondary-elevated');
        r.classList.add('bg-fill-secondary-elevated');
      });
      for (const b of r.querySelectorAll('button')) {
        b.addEventListener('click', (ev) => {
          ev.stopPropagation();
          window.__menuClicado += 1;
        });
      }
    }
  });

  const res = await page.evaluate(
    async ({ fnSrc }) => {
      const fn = new Function(`return (${fnSrc})`)();
      return await fn('9523840b-f64e-48ad-82c8-a7e32eb3e69c', '');
    },
    { fnSrc: fnMuseAbrirConversa.toString() },
  );
  const cont = await page.evaluate(() => ({ menu: window.__menuClicado, trocas: window.__trocas }));
  assert.equal(res.ok, true);
  assert.equal(res.trocou, true, 'deve confirmar troca para a conversa paralela');
  assert.equal(res.conversa_ativa_titulo, 'Melhorar páginas do Nerd Ofertas');
  assert.equal(cont.menu, 0, 'nunca pode clicar em botão interno de pasta ou menu da linha');
  assert.equal(cont.trocas, 1, 'deve disparar abertura da conversa paralela');
});
