// Adaptador dedicado para controle da Meta Muse AI (https://muse.ai/*) na Extensão CorpPane Chrome v0.4.3.
// - Opera estritamente na origem https://muse.ai (fail-closed em qualquer outro host).
// - Ponte MAIN sob demanda para UUID de threads via React Fiber e captura passiva de cota RSC.
// - Watcher por MutationObserver (operacao: "esperar") para evitar polling contínuo de turnos.
// - Trava dupla em cartões de aprovação: bloqueio duro para pagamento/compra/conta no cabeçalho/ação
//   (sem falso-positivo no corpo do preview), política configurável no Side Panel
//   ("perguntar" padrão | "somente_leitura" | "tudo_exceto_pagamento"), suporte à fila recolhida
//   "Análise pendente" (sem tocar no histórico), clique de uso único e verificação anti-TOCTOU.
// - Regras C7-29.4: zero sinks DOM, zero estilos inline, zero eval, zero domínios privados.

export const HOST_MUSE = 'muse.ai';
export const URL_MUSE_INICIAL = 'https://muse.ai/';

export const POLITICAS_APROVACAO_MUSE = Object.freeze([
  'perguntar',
  'somente_leitura',
  'tudo_exceto_pagamento',
]);

export const OPERACOES_MUSE = Object.freeze([
  'estado',
  'abrir',
  'listar_conversas',
  'abrir_conversa',
  'nova_conversa',
  'enviar',
  'ler_mensagens',
  'esperar',
  'expandir_pendente',
  'aprovar',
  'aprovar_todos',
  'recusar',
  'parar',
  'cota',
]);

export const OPERACOES_MUSE_ESCRITA = Object.freeze(
  new Set([
    'abrir',
    'abrir_conversa',
    'nova_conversa',
    'enviar',
    'aprovar',
    'aprovar_todos',
    'recusar',
    'parar',
  ]),
);

export const LIMITES_MUSE = Object.freeze({
  maxTextoEnvio: 16_000,
  maxMensagens: 60,
  padraoMensagens: 20,
  maxCharsMensagem: 4_000,
  maxCharsTotalMensagens: 32_000,
  minEsperaMs: 1_000,
  maxEsperaMs: 25_000,
  padraoEsperaMs: 15_000,
});

const RE_BLOQUEIO_PAGAMENTO =
  /\b(?:checkout|payment|purchase|buy|pay|billing|invoice|wire|subscription|credit\s+card|debit\s+card|pagar|pagamento|compra|comprar|cart[aã]o|pix|cobrar|cobran[cç]a|fatura|transferir|transfer[eê]ncia|assinatura|delete\s+account|excluir\s+conta|apagar\s+conta|close\s+account|encerrar\s+conta)\b/i;

const RE_ACAO_ESCRITA =
  /\b(?:delete|remove|send|post|publish|submit|create|update|edit|write|save|deploy|merge|push|install|exec|execute|run|shell|bash|grant|invite|share|upload|modify|revoke|excluir|apagar|remover|enviar|publicar|postar|editar|alterar|criar|atualizar|gravar|salvar|convidar|compartilhar|conceder|revogar|executar|rodar)\b/i;

/** Confere estritamente se a URL pertence à origem https://muse.ai. */
export function ehUrlMuse(urlCru) {
  if (typeof urlCru !== 'string' || !urlCru.trim()) return false;
  try {
    const u = new URL(urlCru.trim());
    if (u.protocol !== 'https:') return false;
    if (u.username || u.password) return false;
    return u.hostname.toLowerCase() === HOST_MUSE;
  } catch {
    return false;
  }
}

/** Valida e normaliza a sub-operação de `muse`. */
export function normalizarOperacaoMuse(cru) {
  const op = String(cru || '').trim().toLowerCase();
  return OPERACOES_MUSE.includes(op) ? op : '';
}

/** Normaliza a política de aprovação de cartões da Muse AI (padrão seguro: "perguntar"). */
export function normalizarPoliticaAprovacaoMuse(cru) {
  return POLITICAS_APROVACAO_MUSE.includes(cru) ? cru : 'perguntar';
}

/**
 * Classifica o texto de um cartão de aprovação da Meta Muse AI:
 * - `bloqueado_pagamento`: compra/pagamento/PIX/cobrança/exclusão de conta (sempre bloqueado);
 * - `escrita`: ações de mutação, envio, publicação, execução ou texto insuficiente (fail-closed);
 * - `leitura`: apenas inspeção/leitura sem termos sensíveis.
 */
export function classificarCartaoAprovacaoMuse(textoCru) {
  const texto = String(textoCru || '').replace(/\s+/g, ' ').trim();
  if (RE_BLOQUEIO_PAGAMENTO.test(texto)) return 'bloqueado_pagamento';
  if (texto.length < 3) return 'escrita';
  if (RE_ACAO_ESCRITA.test(texto)) return 'escrita';
  return 'leitura';
}

/** Decide se um cartão classificado pode prosseguir direto, pede aprovação humana ou é bloqueado. */
export function decidirAprovacaoMuse(classificacao, politicaCru) {
  const politica = normalizarPoliticaAprovacaoMuse(politicaCru);
  if (classificacao === 'bloqueado_pagamento') {
    return {
      permitido: false,
      requerHumano: false,
      motivo:
        'Cartão de pagamento, compra ou alteração destrutiva de conta é bloqueado para automação na Meta Muse AI. Use a ação ajuda para intervenção humana.',
    };
  }
  if (politica === 'somente_leitura' && classificacao === 'leitura') {
    return {
      permitido: true,
      requerHumano: false,
      motivo: 'Cartão somente leitura liberado pela política configurada.',
    };
  }
  if (politica === 'tudo_exceto_pagamento' && (classificacao === 'leitura' || classificacao === 'escrita')) {
    return {
      permitido: true,
      requerHumano: false,
      motivo: 'Cartão liberado pela política opt-in (tudo exceto pagamentos/compras/exclusão de conta).',
    };
  }
  return {
    permitido: true,
    requerHumano: true,
    motivo: 'Requer aprovação humana no Side Panel antes de aprovar este cartão na Meta Muse AI.',
  };
}

/**
 * Normaliza um objeto de cota capturado da sessão RSC da Muse AI.
 * Retorna `null` se não houver dados válidos de uso ou plano ilimitado.
 */
export function extrairCotaDeTextoMuse(texto) {
  if (typeof texto !== 'string' || texto.length < 20 || texto.length > 350_000) return null;
  if (!texto.includes('percentUsed') && !texto.includes('subscription') && !texto.includes('quotaStatus')) {
    return null;
  }

  const analisarObjeto = (obj) => {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null;
    const sub = obj.subscription && typeof obj.subscription === 'object' ? obj.subscription : obj;
    if (!sub || typeof sub !== 'object' || !sub.usage || typeof sub.usage !== 'object') return null;

    const u = sub.usage;
    const pct = typeof u.percentUsed === 'number' && Number.isFinite(u.percentUsed) ? u.percentUsed : null;
    const ilimitado = /^(?:UNLIMITED|UNMETERED)$/i.test(String(u.state || u.quotaStatus || ''));
    if (pct === null && !ilimitado) return null;

    let resetEm = null;
    if (typeof u.resetsAt === 'number' && Number.isFinite(u.resetsAt) && u.resetsAt > 0) {
      resetEm = u.resetsAt > 1e12 ? Math.round(u.resetsAt) : Math.round(u.resetsAt * 1000);
    }

    const plano =
      (sub.tier && typeof sub.tier.name === 'string' && sub.tier.name.trim()) ||
      (typeof sub.usageRowLabel === 'string' && sub.usageRowLabel.replace(/\s+plan$/i, '').trim()) ||
      (sub.subscriptionType === 'FREE' ? 'Muse Free' : 'Meta Muse');

    const saldoExtra =
      typeof sub.topupBalance === 'number' && Number.isFinite(sub.topupBalance) ? sub.topupBalance : null;

    return {
      percent_used: ilimitado ? 0 : Math.max(0, Math.min(100, Math.round(pct * 10) / 10)),
      unlimited: ilimitado,
      reset_at: resetEm,
      plan: String(plano).slice(0, 80),
      topup_balance: saldoExtra,
      status_subtitle: typeof sub.statusSubtitle === 'string' ? sub.statusSubtitle.slice(0, 160) : '',
      captured_at: Date.now(),
    };
  };

  const limpo = texto.trim();
  if (limpo.startsWith('{')) {
    try {
      const achado = analisarObjeto(JSON.parse(limpo));
      if (achado) return achado;
    } catch {
      // tenta linhas RSC abaixo
    }
  }

  for (const linha of limpo.split(/\r?\n/)) {
    const idx = linha.indexOf(':');
    if (idx <= 0) continue;
    const prefixo = linha.slice(0, idx);
    if (!/^\d+$/.test(prefixo)) continue;
    const corpo = linha.slice(idx + 1).trim();
    if (!corpo.startsWith('{')) continue;
    try {
      const achado = analisarObjeto(JSON.parse(corpo));
      if (achado) return achado;
    } catch {
      // ignora linhas não JSON
    }
  }
  return null;
}

// ============================================================================
// Funções estáticas autocontidas para injeção via chrome.scripting.executeScript
// ============================================================================

/**
 * Instalada sob demanda em `world: 'MAIN'` exclusivamente em `https://muse.ai/*`.
 * - Carimba UUID real de cada conversa via `__reactFiber` em `data-muse-thread-id`.
 * - Intercepta passivamente respostas RSC/JSON para capturar a cota semanal.
 * - Convive com outras extensões de organização de barra lateral sem sobrescrever seus dados.
 */
export function fnMuseInstalarPonteMain(forcarAtualizacaoCota = false) {
  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const CHAVE_PONTE = '__corppaneMusePonteV1';
  const ATTR_COTA = 'corppaneMuseCota';

  function extrairUuidFiber(row) {
    const chaveFiber = Object.keys(row).find((k) => k.startsWith('__reactFiber'));
    if (!chaveFiber) return null;
    let fib = row[chaveFiber];
    for (let i = 0; i < 28 && fib; i += 1) {
      if (typeof fib.key === 'string' && UUID_RE.test(fib.key)) return fib.key;
      const props = fib.memoizedProps;
      if (props && typeof props === 'object') {
        for (const campo of ['threadId', 'chatId', 'conversationId', 'id']) {
          const v = props[campo];
          if (typeof v === 'string' && UUID_RE.test(v)) return v;
        }
        if (props.thread && typeof props.thread.id === 'string' && UUID_RE.test(props.thread.id)) {
          return props.thread.id;
        }
      }
      fib = fib.return;
    }
    return null;
  }

  function carimbarTodosIds() {
    const linhas = document.querySelectorAll('[data-testid="hatch-thread-row"]');
    let carimbados = 0;
    for (const row of linhas) {
      if (!row.dataset.museThreadId) {
        const id = extrairUuidFiber(row);
        if (id) row.dataset.museThreadId = id;
      }
      if (row.dataset.museThreadId) carimbados += 1;
    }
    return carimbados;
  }

  function lerCabecalho(headers, nome) {
    if (!headers) return '';
    const alvo = nome.toLowerCase();
    if (headers instanceof Headers) return headers.get(nome) || '';
    if (Array.isArray(headers)) {
      for (const par of headers) {
        if (Array.isArray(par) && String(par[0]).toLowerCase() === alvo && par[1]) return String(par[1]);
      }
      return '';
    }
    if (typeof headers === 'object') {
      for (const [k, v] of Object.entries(headers)) {
        if (k.toLowerCase() === alvo && v) return String(v);
      }
    }
    return '';
  }

  function parsearCota(texto) {
    if (typeof texto !== 'string' || texto.length < 20 || texto.length > 350_000) return null;
    if (!texto.includes('percentUsed') && !texto.includes('subscription') && !texto.includes('quotaStatus')) {
      return null;
    }
    const extrair = (obj) => {
      if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null;
      const sub = obj.subscription && typeof obj.subscription === 'object' ? obj.subscription : obj;
      if (!sub || typeof sub !== 'object' || !sub.usage || typeof sub.usage !== 'object') return null;
      const u = sub.usage;
      const pct = typeof u.percentUsed === 'number' && Number.isFinite(u.percentUsed) ? u.percentUsed : null;
      const ilimitado = /^(?:UNLIMITED|UNMETERED)$/i.test(String(u.state || u.quotaStatus || ''));
      if (pct === null && !ilimitado) return null;
      let resetEm = null;
      if (typeof u.resetsAt === 'number' && Number.isFinite(u.resetsAt) && u.resetsAt > 0) {
        resetEm = u.resetsAt > 1e12 ? Math.round(u.resetsAt) : Math.round(u.resetsAt * 1000);
      }
      const plano =
        (sub.tier && typeof sub.tier.name === 'string' && sub.tier.name.trim()) ||
        (typeof sub.usageRowLabel === 'string' && sub.usageRowLabel.replace(/\s+plan$/i, '').trim()) ||
        (sub.subscriptionType === 'FREE' ? 'Muse Free' : 'Meta Muse');
      const saldoExtra =
        typeof sub.topupBalance === 'number' && Number.isFinite(sub.topupBalance) ? sub.topupBalance : null;
      return {
        percent_used: ilimitado ? 0 : Math.max(0, Math.min(100, Math.round(pct * 10) / 10)),
        unlimited: ilimitado,
        reset_at: resetEm,
        plan: String(plano).slice(0, 80),
        topup_balance: saldoExtra,
        status_subtitle: typeof sub.statusSubtitle === 'string' ? sub.statusSubtitle.slice(0, 160) : '',
        captured_at: Date.now(),
      };
    };

    const limpo = texto.trim();
    if (limpo.startsWith('{')) {
      try {
        const res = extrair(JSON.parse(limpo));
        if (res) return res;
      } catch {
        // segue para formato RSC
      }
    }
    for (const linha of limpo.split(/\r?\n/)) {
      const idx = linha.indexOf(':');
      if (idx <= 0 || !/^\d+$/.test(linha.slice(0, idx))) continue;
      const corpo = linha.slice(idx + 1).trim();
      if (!corpo.startsWith('{')) continue;
      try {
        const res = extrair(JSON.parse(corpo));
        if (res) return res;
      } catch {
        // ignora
      }
    }
    return null;
  }

  function gravarCota(cota) {
    if (!cota || typeof cota !== 'object') return;
    const normalizada = {
      percent_used:
        typeof cota.percent_used === 'number'
          ? cota.percent_used
          : typeof cota.percentUsed === 'number'
            ? cota.percentUsed
            : 0,
      unlimited: Boolean(cota.unlimited),
      reset_at: cota.reset_at ?? cota.resetAt ?? null,
      plan: String(cota.plan || 'Meta Muse').slice(0, 80),
      topup_balance: cota.topup_balance ?? cota.topupBalance ?? null,
      status_subtitle: String(cota.status_subtitle ?? cota.statusSubtitle ?? '').slice(0, 160),
      captured_at: Number(cota.captured_at ?? cota.capturedAt ?? Date.now()),
    };
    const estado = window[CHAVE_PONTE];
    if (estado) estado.cota = normalizada;
    try {
      document.documentElement.dataset[ATTR_COTA] = JSON.stringify(normalizada);
    } catch {
      // ignora erro de serialização
    }
  }

  if (!window[CHAVE_PONTE]) {
    const cabecalhos = { actionId: '', routerStateTree: '', deploymentId: '' };
    const origFetch = typeof window.fetch === 'function' ? window.fetch.bind(window) : null;

    async function atualizarCotaAgora() {
      if (!origFetch || !cabecalhos.actionId || !cabecalhos.routerStateTree) return null;
      try {
        const headers = {
          accept: 'text/x-component',
          'content-type': 'text/plain;charset=UTF-8',
          'next-action': cabecalhos.actionId,
          'next-router-state-tree': cabecalhos.routerStateTree,
        };
        if (cabecalhos.deploymentId) headers['x-deployment-id'] = cabecalhos.deploymentId;
        const resp = await origFetch('https://muse.ai/', {
          method: 'POST',
          credentials: 'include',
          headers,
          body: '[{"includeAgreement":false}]',
        });
        if (!resp.ok) return null;
        const cota = parsearCota(await resp.text());
        if (cota) gravarCota(cota);
        return cota;
      } catch {
        return null;
      }
    }

    const estadoPonte = {
      instalada: true,
      cota: null,
      cabecalhos,
      carimbarTodosIds,
      atualizarCotaAgora,
    };
    window[CHAVE_PONTE] = estadoPonte;

    if (origFetch) {
      const fetchAnterior = window.fetch;
      window.fetch = function (...args) {
        try {
          const req = args[0];
          const init = args[1];
          const urlStr = typeof req === 'string' ? req : req?.url || '';
          if (urlStr.startsWith('/') || urlStr.startsWith('https://muse.ai')) {
            const h = init?.headers || (req instanceof Request ? req.headers : null);
            const actionId = lerCabecalho(h, 'next-action');
            const routerTree = lerCabecalho(h, 'next-router-state-tree');
            const depId = lerCabecalho(h, 'x-deployment-id');
            if (routerTree) cabecalhos.routerStateTree = routerTree;
            if (depId) cabecalhos.deploymentId = depId;
            const bodyStr = typeof init?.body === 'string' ? init.body : '';
            if (actionId && /includeAgreement/i.test(bodyStr)) cabecalhos.actionId = actionId;
          }
        } catch {
          // nunca interfere no tráfego da página
        }

        const promessa = fetchAnterior.apply(this, args);
        promessa
          .then((res) => {
            try {
              if (!res || !res.ok) return;
              const u = res.url || '';
              if (!u.startsWith('https://muse.ai')) return;
              const ct = res.headers?.get?.('content-type') || '';
              if (!ct.includes('text/x-component') && !ct.includes('application/json')) return;
              res
                .clone()
                .text()
                .then((txt) => {
                  const cota = parsearCota(txt);
                  if (cota) gravarCota(cota);
                })
                .catch(() => {});
            } catch {
              // ignora
            }
          })
          .catch(() => {});
        return promessa;
      };
    }

    window.addEventListener('corppane-muse:carimbar', () => {
      carimbarTodosIds();
    });
    // Convivência passiva com extensão de organização de pastas (se instalada na mesma aba).
    window.addEventListener('muse-groups:quota-data', (ev) => {
      if (ev?.detail) gravarCota(ev.detail);
    });
    window.dispatchEvent(new CustomEvent('muse-groups:request-cached-quota'));
  }

  const ponte = window[CHAVE_PONTE];
  const totalCarimbados = ponte.carimbarTodosIds();
  if (forcarAtualizacaoCota && typeof ponte.atualizarCotaAgora === 'function') {
    return ponte.atualizarCotaAgora().then((cota) => ({
      instalada: true,
      carimbados: totalCarimbados,
      cota: cota || ponte.cota || null,
    }));
  }
  return {
    instalada: true,
    carimbados: totalCarimbados,
    cota: ponte.cota || null,
  };
}

/** Lê estado instantâneo da aba Meta Muse AI (`world: 'ISOLATED'`). */
export function fnMuseLerEstado() {
  window.dispatchEvent(new CustomEvent('corppane-muse:carimbar'));

  const visivel = (el) => {
    if (!el || !el.isConnected) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };

  const stopBtn = document.querySelector(
    'button[aria-label*="Stop" i], button[aria-label*="Parar" i], [data-testid*="stop" i]',
  );
  const gerando = Boolean(stopBtn && visivel(stopBtn));
  const naoLidas = document.querySelectorAll('[data-testid="hatch-side-chat-unread-indicator"]').length;

  let conversaAtiva = null;
  const rows = Array.from(document.querySelectorAll('[data-testid="hatch-thread-row"]'));
  for (const row of rows) {
    const cls = String(row.className || '');
    const ativa =
      /(?:^|\s)bg-fill-secondary-elevated(?:\/|\s|$)/.test(cls) ||
      row.getAttribute('aria-current') === 'page';
    if (ativa) {
      const spanTit = row.querySelector('span[title]');
      const titulo = String(spanTit?.getAttribute('title') || spanTit?.textContent || row.textContent || '')
        .trim()
        .slice(0, 200);
      conversaAtiva = {
        id: String(row.dataset.museThreadId || ''),
        titulo,
      };
      break;
    }
  }

  const extrairTextoAcaoCartao = (card, primario) => {
    const partes = [];
    const aria = card.getAttribute('aria-label');
    if (aria) partes.push(aria);
    const cabecalho = card.querySelector('[data-testid="approval-panel-header"]');
    if (cabecalho) {
      partes.push(cabecalho.textContent || '');
    } else {
      const clone = card.cloneNode(true);
      clone.querySelectorAll('[data-testid="hatch-approval-request-preview"]').forEach((el) => el.remove());
      partes.push(clone.textContent || '');
    }
    if (primario?.textContent) partes.push(primario.textContent);
    return partes.join(' ').replace(/\s+/g, ' ').trim().slice(0, 320);
  };

  const cartoes = Array.from(
    document.querySelectorAll(
      '[data-testid="hatch-inline-approval-card"]:not([data-hatch-background-approval-surface="true"])',
    ),
  )
    .filter((c) => visivel(c))
    .slice(0, 12)
    .map((card, indice) => {
      const primario = card.querySelector('[data-hatch-approval-primary-action="true"]');
      const titulo = String(
        card.querySelector('[data-testid="approval-panel-header"], h1, h2, h3, h4, strong, p')?.textContent || '',
      )
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 160);
      const texto = String(card.textContent || '')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 600);
      const textoAcao = extrairTextoAcaoCartao(card, primario);
      return {
        indice,
        titulo: titulo || 'Solicitação na Meta Muse AI',
        texto,
        texto_acao: textoAcao || texto,
        botao_primario: String(primario?.textContent || '').trim().slice(0, 80),
        desabilitado: Boolean(!primario || primario.disabled),
        tem_menu_sempre: Boolean(card.querySelector('[aria-haspopup="menu"]')),
      };
    });

  // Itens recolhidos exclusivamente dentro da seção "Análise pendente" (nunca toca no histórico já concluído)
  const pendentesRecolhidos = Array.from(
    document.querySelectorAll(
      'section[data-pel-impression="status_pending_approvals_impression"] [data-pel-impression="status_collapsed_approval_impression"] button[data-pel-click="status_approval_expand_click"][aria-expanded="false"]',
    ),
  )
    .filter((b) => visivel(b) && !b.disabled)
    .slice(0, 20)
    .map((btn, indice) => {
      const titEl = btn.querySelector('[title]');
      const titulo = String(titEl?.getAttribute('title') || titEl?.textContent || btn.textContent || '')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 160);
      const resumo = String(btn.textContent || '')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 320);
      return {
        indice,
        titulo: titulo || 'Pendência recolhida na Meta Muse AI',
        resumo,
        texto_acao: titulo || resumo,
      };
    });

  let cota = null;
  const brutoCota = document.documentElement?.dataset?.corppaneMuseCota;
  if (brutoCota) {
    try {
      cota = JSON.parse(brutoCota);
    } catch {
      cota = null;
    }
  }

  const composer =
    document.querySelector('textarea:not([readonly])') ||
    document.querySelector('[contenteditable="true"][role="textbox"]') ||
    document.querySelector('[contenteditable="true"]');
  const composerDisponivel = Boolean(composer && visivel(composer));

  const botoesAuth = Array.from(document.querySelectorAll('button, a')).some(
    (el) =>
      visivel(el) &&
      /\b(?:sign\s*in|log\s*in|continue\s+with|entrar|fazer\s+login|conectar\s+conta)\b/i.test(
        String(el.textContent || el.getAttribute('aria-label') || ''),
      ),
  );
  const temInputSenha = Array.from(document.querySelectorAll('input[type="password"]')).some((el) => visivel(el));
  const pathLogin = /^\/(?:login|signin|auth|oauth)\b/i.test(String(location.pathname || ''));
  const precisaLogin = !composerDisponivel && rows.length === 0 && (pathLogin || temInputSenha || botoesAuth);

  const raizMain = document.querySelector('main, [role="main"]') || document.body;
  const seletoresMsg = [
    '[data-testid="hatch-message"]',
    '[data-testid*="message-row" i]',
    '[data-testid*="chat-message" i]',
    '[data-message-author-role]',
    'article',
    '[role="article"]',
  ];
  let nosMsg = [];
  for (const sel of seletoresMsg) {
    const encontrados = Array.from(raizMain.querySelectorAll(sel)).filter((n) => visivel(n));
    if (encontrados.length > 0) {
      nosMsg = encontrados;
      break;
    }
  }
  const ultimaMsg = nosMsg.length > 0 ? nosMsg[nosMsg.length - 1] : null;
  const ultimaMensagemResumo = ultimaMsg
    ? String(ultimaMsg.innerText || ultimaMsg.textContent || '')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 400)
    : '';

  return {
    url: String(location.href || '').slice(0, 2048),
    titulo_pagina: String(document.title || '').slice(0, 200),
    conversa_ativa: conversaAtiva,
    composer_disponivel: composerDisponivel,
    precisa_login: precisaLogin,
    gerando,
    nao_lidas: naoLidas,
    total_conversas_visiveis: rows.length,
    mensagens_total: nosMsg.length,
    ultima_mensagem_resumo: ultimaMensagemResumo,
    aprovacoes_pendentes: cartoes,
    pendentes_recolhidos: pendentesRecolhidos,
    cota,
  };
}

/** Lista threads paralelas e canais da barra lateral da Muse AI (`world: 'ISOLATED'`). */
export function fnMuseListarConversas() {
  window.dispatchEvent(new CustomEvent('corppane-muse:carimbar'));
  const rows = Array.from(document.querySelectorAll('[data-testid="hatch-thread-row"]')).slice(0, 150);
  const conversas = rows.map((row, indice) => {
    const spanTit = row.querySelector('span[title]');
    const titulo = String(spanTit?.getAttribute('title') || spanTit?.textContent || row.textContent || '')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 200);
    const tempo = String(row.querySelector('.text-caption-1')?.textContent || '').trim().slice(0, 40);
    const cls = String(row.className || '');
    const ativa =
      /(?:^|\s)bg-fill-secondary-elevated(?:\/|\s|$)/.test(cls) ||
      row.getAttribute('aria-current') === 'page';
    const naoLida = Boolean(row.querySelector('[data-testid="hatch-side-chat-unread-indicator"]'));
    const canal = Boolean(row.querySelector('[data-testid="hatch-thread-channel-leading-icon"]'));
    return {
      indice,
      id: String(row.dataset.museThreadId || ''),
      titulo,
      pasta: String(row.dataset.corppaneFolder || '').trim().slice(0, 80),
      tempo,
      ativa,
      nao_lida: naoLida,
      canal,
    };
  });
  return { total: conversas.length, conversas };
}

/** Abre uma conversa da barra lateral por UUID (`data-muse-thread-id`) ou título (`world: 'ISOLATED'`). */
export function fnMuseAbrirConversa(conversaId, tituloAlvo) {
  window.dispatchEvent(new CustomEvent('corppane-muse:carimbar'));
  const idBusca = String(conversaId || '').trim().toLowerCase();
  const titBusca = String(tituloAlvo || '').trim().toLowerCase();
  if (!idBusca && !titBusca) {
    return { ok: false, erro: 'Informe conversa_id ou titulo para abrir uma conversa na Muse AI.' };
  }

  const rows = Array.from(document.querySelectorAll('[data-testid="hatch-thread-row"]'));
  let alvo = null;
  let parcial = null;
  for (const row of rows) {
    const id = String(row.dataset.museThreadId || '').trim().toLowerCase();
    const spanTit = row.querySelector('span[title]');
    const tit = String(spanTit?.getAttribute('title') || spanTit?.textContent || row.textContent || '')
      .replace(/\s+/g, ' ')
      .trim();
    const titLower = tit.toLowerCase();

    if (idBusca && id && id === idBusca) {
      alvo = { row, id: row.dataset.museThreadId || '', titulo: tit };
      break;
    }
    if (titBusca && titLower === titBusca) {
      alvo = { row, id: row.dataset.museThreadId || '', titulo: tit };
      break;
    }
    if (!parcial && titBusca && titLower.includes(titBusca)) {
      parcial = { row, id: row.dataset.museThreadId || '', titulo: tit };
    }
  }

  const escolhido = alvo || parcial;
  if (!escolhido) {
    return { ok: false, erro: 'Conversa não encontrada na barra lateral da Meta Muse AI.' };
  }
  if (typeof escolhido.row.scrollIntoView === 'function') {
    escolhido.row.scrollIntoView({ block: 'center', behavior: 'instant' });
  }
  const clicavel = escolhido.row.querySelector('a, button') || escolhido.row;
  if (typeof clicavel.click === 'function') clicavel.click();
  else clicavel.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));

  return {
    ok: true,
    id: escolhido.id,
    titulo: escolhido.titulo.slice(0, 200),
  };
}

/** Inicia nova conversa paralela na Muse AI (`world: 'ISOLATED'`). */
export function fnMuseNovaConversa() {
  const btn =
    document.querySelector('[data-testid="hatch-chat-compose"]') ||
    document.querySelector('button[aria-label*="New chat" i], button[aria-label*="Nova conversa" i]');
  if (!btn) {
    return { ok: false, erro: 'Botão de nova conversa não encontrado na Meta Muse AI.' };
  }
  if (typeof btn.click === 'function') btn.click();
  else btn.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
  return { ok: true, iniciada: true };
}

/** Preenche o composer da Muse AI (textarea ou contenteditable) e envia a mensagem (`world: 'ISOLATED'`). */
export function fnMuseEnviarMensagem(texto) {
  const mensagem = String(texto || '');
  if (!mensagem.trim()) {
    return { ok: false, erro: 'Texto vazio para envio na Meta Muse AI.' };
  }

  const visivel = (el) => {
    if (!el || !el.isConnected) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };

  const candidatos = [
    ...document.querySelectorAll('textarea:not([readonly]):not([disabled])'),
    ...document.querySelectorAll('[contenteditable="true"][role="textbox"]'),
    ...document.querySelectorAll('[contenteditable="true"]'),
  ];
  const composer = candidatos.find((el) => visivel(el)) || candidatos[0];
  if (!composer) {
    return { ok: false, erro: 'Campo de mensagem da Meta Muse AI não encontrado.' };
  }

  composer.focus();
  if (composer.tagName === 'TEXTAREA' || composer.tagName === 'INPUT') {
    const proto =
      composer.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
    if (setter) setter.call(composer, mensagem);
    else composer.value = mensagem;
    composer.dispatchEvent(new Event('input', { bubbles: true }));
    composer.dispatchEvent(new Event('change', { bubbles: true }));
  } else {
    const sel = window.getSelection();
    const range = document.createRange();
    range.selectNodeContents(composer);
    sel?.removeAllRanges();
    sel?.addRange(range);
    const inserido = typeof document.execCommand === 'function' && document.execCommand('insertText', false, mensagem);
    if (!inserido) {
      composer.textContent = mensagem;
      composer.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText', data: mensagem }));
    }
  }

  const form = composer.closest('form');
  const escopoBusca = form || composer.parentElement?.parentElement || document;
  const seletoresEnvio = [
    'button[type="submit"]:not([disabled])',
    '[data-testid*="send" i]:not([disabled])',
    'button[aria-label*="Send" i]:not([disabled])',
    'button[aria-label*="Enviar" i]:not([disabled])',
  ];
  let btnEnvio = null;
  for (const sel of seletoresEnvio) {
    const achado = escopoBusca.querySelector(sel);
    if (achado && visivel(achado)) {
      btnEnvio = achado;
      break;
    }
  }

  if (btnEnvio) {
    btnEnvio.click();
    return { ok: true, enviado: true, metodo: 'botao', chars: mensagem.length };
  }

  composer.dispatchEvent(
    new KeyboardEvent('keydown', { key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true, cancelable: true }),
  );
  composer.dispatchEvent(
    new KeyboardEvent('keyup', { key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true }),
  );
  return { ok: true, enviado: true, metodo: 'enter', chars: mensagem.length };
}

/** Lê as mensagens recentes da conversa aberta na Meta Muse AI (`world: 'ISOLATED'`). */
export function fnMuseLerMensagens(limite, maxCharsMsg, maxCharsTotal) {
  window.dispatchEvent(new CustomEvent('corppane-muse:carimbar'));
  const maxItens = Math.min(60, Math.max(1, Number(limite) || 20));
  const tetoMsg = Math.min(8_000, Math.max(200, Number(maxCharsMsg) || 4_000));
  const tetoTotal = Math.min(48_000, Math.max(1_000, Number(maxCharsTotal) || 32_000));

  const visivel = (el) => {
    if (!el || !el.isConnected) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };

  const raiz = document.querySelector('main, [role="main"]') || document.body;
  const seletoresMsg = [
    '[data-testid="hatch-message"]',
    '[data-testid*="message-row" i]',
    '[data-testid*="chat-message" i]',
    '[data-message-author-role]',
    'article',
    '[role="article"]',
  ];

  let nos = [];
  for (const sel of seletoresMsg) {
    const encontrados = Array.from(raiz.querySelectorAll(sel)).filter((n) => visivel(n));
    if (encontrados.length > 0) {
      nos = encontrados;
      break;
    }
  }

  const mensagens = [];
  let acumulado = 0;
  let truncado = false;

  if (nos.length > 0) {
    const fatia = nos.slice(-maxItens);
    for (let i = 0; i < fatia.length; i += 1) {
      const no = fatia[i];
      const autor = String(
        no.getAttribute('data-message-author-role') ||
          no.getAttribute('data-author') ||
          no.getAttribute('data-role') ||
          '',
      )
        .trim()
        .slice(0, 40);
      let texto = String(no.innerText || no.textContent || '').trim();
      if (!texto) continue;
      if (texto.length > tetoMsg) {
        texto = `${texto.slice(0, tetoMsg)}…`;
        truncado = true;
      }
      if (acumulado + texto.length > tetoTotal) {
        const restante = Math.max(0, tetoTotal - acumulado);
        if (restante > 80) {
          mensagens.push({ indice: i, autor: autor || 'desconhecido', texto: `${texto.slice(0, restante)}…` });
        }
        truncado = true;
        break;
      }
      acumulado += texto.length;
      mensagens.push({ indice: i, autor: autor || 'desconhecido', texto });
    }
  } else {
    // Fallback limpo: texto visível do container principal sem barra lateral.
    const textoCru = String(raiz?.innerText || '').trim();
    if (textoCru) {
      const cortado = textoCru.length > tetoTotal;
      const corpo = cortado ? textoCru.slice(-tetoTotal) : textoCru;
      if (cortado) truncado = true;
      mensagens.push({ indice: 0, autor: 'pagina', texto: corpo });
    }
  }

  const stopBtn = document.querySelector(
    'button[aria-label*="Stop" i], button[aria-label*="Parar" i], [data-testid*="stop" i]',
  );
  const gerando = Boolean(stopBtn && visivel(stopBtn));
  const aprovacoes = document.querySelectorAll(
    '[data-testid="hatch-inline-approval-card"]:not([data-hatch-background-approval-surface="true"])',
  ).length;
  const pendentesRecolhidos = Array.from(
    document.querySelectorAll(
      'section[data-pel-impression="status_pending_approvals_impression"] [data-pel-impression="status_collapsed_approval_impression"] button[data-pel-click="status_approval_expand_click"][aria-expanded="false"]',
    ),
  ).filter((b) => visivel(b) && !b.disabled).length;

  let conversaAtiva = null;
  for (const row of document.querySelectorAll('[data-testid="hatch-thread-row"]')) {
    const cls = String(row.className || '');
    if (
      /(?:^|\s)bg-fill-secondary-elevated(?:\/|\s|$)/.test(cls) ||
      row.getAttribute('aria-current') === 'page'
    ) {
      const spanTit = row.querySelector('span[title]');
      conversaAtiva = {
        id: String(row.dataset.museThreadId || ''),
        titulo: String(spanTit?.getAttribute('title') || spanTit?.textContent || row.textContent || '')
          .trim()
          .slice(0, 200),
      };
      break;
    }
  }

  const ultimaMsg = mensagens.length ? mensagens[mensagens.length - 1] : null;
  const ultimaMensagemResumo = ultimaMsg
    ? String(ultimaMsg.texto || '').replace(/\s+/g, ' ').trim().slice(0, 220)
    : '';

  return {
    total: mensagens.length,
    mensagens_total: mensagens.length,
    ultima_mensagem_resumo: ultimaMensagemResumo,
    truncado,
    gerando,
    conversa_ativa: conversaAtiva,
    aprovacoes_pendentes: aprovacoes,
    pendentes_recolhidos: pendentesRecolhidos,
    mensagens,
  };
}

/**
 * Aguarda via `MutationObserver` por conclusão da resposta, cartão de aprovação ou nova não-lida,
 * encerrando imediatamente assim que o evento acontece (`world: 'ISOLATED'`).
 */
export function fnMuseEsperarEvento(timeoutMs, observarNaoLida = false) {
  const limiteMs = Math.min(25_000, Math.max(1_000, Number(timeoutMs) || 15_000));
  const inicio = Date.now();

  const visivel = (el) => {
    if (!el || !el.isConnected) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };

  const lerSinal = () => {
    const stopBtn = document.querySelector(
      'button[aria-label*="Stop" i], button[aria-label*="Parar" i], [data-testid*="stop" i]',
    );
    const gerando = Boolean(stopBtn && visivel(stopBtn));
    const cartoes = Array.from(
      document.querySelectorAll(
        '[data-testid="hatch-inline-approval-card"]:not([data-hatch-background-approval-surface="true"])',
      ),
    ).filter((c) => visivel(c));
    const pendentesRecolhidos = Array.from(
      document.querySelectorAll(
        'section[data-pel-impression="status_pending_approvals_impression"] [data-pel-impression="status_collapsed_approval_impression"] button[data-pel-click="status_approval_expand_click"][aria-expanded="false"]',
      ),
    ).filter((b) => visivel(b) && !b.disabled);
    const naoLidas = document.querySelectorAll('[data-testid="hatch-side-chat-unread-indicator"]').length;
    return { gerando, aprovacoes: cartoes.length + pendentesRecolhidos.length, naoLidas };
  };

  const inicial = lerSinal();
  if (inicial.aprovacoes > 0) {
    return Promise.resolve({
      evento: 'aprovacao_pendente',
      gerando: inicial.gerando,
      aprovacoes_pendentes: inicial.aprovacoes,
      nao_lidas: inicial.naoLidas,
      decorrido_ms: 0,
    });
  }

  return new Promise((resolve) => {
    let encerrado = false;
    let viuGerando = inicial.gerando;
    let timerConclusao = null;
    let timerGeral = null;
    let timerChecagem = null;
    let obs = null;

    const finalizar = (evento, sinal) => {
      if (encerrado) return;
      encerrado = true;
      if (timerConclusao) clearTimeout(timerConclusao);
      if (timerGeral) clearTimeout(timerGeral);
      if (timerChecagem) clearInterval(timerChecagem);
      if (obs) obs.disconnect();
      resolve({
        evento,
        gerando: sinal.gerando,
        aprovacoes_pendentes: sinal.aprovacoes,
        nao_lidas: sinal.naoLidas,
        decorrido_ms: Date.now() - inicio,
      });
    };

    const avaliar = () => {
      if (encerrado) return;
      const atual = lerSinal();
      if (atual.aprovacoes > 0) {
        finalizar('aprovacao_pendente', atual);
        return;
      }
      if (observarNaoLida && atual.naoLidas > inicial.naoLidas) {
        finalizar('nova_nao_lida', atual);
        return;
      }
      if (atual.gerando) {
        viuGerando = true;
        if (timerConclusao) {
          clearTimeout(timerConclusao);
          timerConclusao = null;
        }
        return;
      }
      if (viuGerando && !atual.gerando) {
        if (!timerConclusao) {
          timerConclusao = setTimeout(() => {
            const conf = lerSinal();
            if (!conf.gerando) finalizar('concluido', conf);
          }, 350);
        }
      }
    };

    obs = new MutationObserver(() => avaliar());
    if (document.body) {
      obs.observe(document.body, { childList: true, subtree: true, attributes: true });
    }
    timerChecagem = setInterval(avaliar, 600);
    timerGeral = setTimeout(() => {
      const fim = lerSinal();
      finalizar(fim.gerando ? 'em_andamento' : viuGerando ? 'concluido' : 'ocioso', fim);
    }, limiteMs);
  });
}

/** Expande um item recolhido estritamente na seção "Análise pendente" (`world: 'ISOLATED'`). */
export function fnMuseExpandirPendentePainel(indiceAlvo = 0) {
  const visivel = (el) => {
    if (!el || !el.isConnected) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  const botoes = Array.from(
    document.querySelectorAll(
      'section[data-pel-impression="status_pending_approvals_impression"] [data-pel-impression="status_collapsed_approval_impression"] button[data-pel-click="status_approval_expand_click"][aria-expanded="false"]',
    ),
  ).filter((b) => visivel(b) && !b.disabled);

  const idx = Number.isInteger(indiceAlvo) && indiceAlvo >= 0 ? indiceAlvo : 0;
  const alvo = botoes[idx];
  if (!alvo) {
    return { ok: false, expandido: false, total_recolhidos: botoes.length, erro: 'Nenhuma pendência recolhida na fila Análise pendente.' };
  }
  const titEl = alvo.querySelector('[title]');
  const titulo = String(titEl?.getAttribute('title') || titEl?.textContent || alvo.textContent || '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 160);
  alvo.click();
  return {
    ok: true,
    expandido: true,
    indice: idx,
    titulo: titulo || 'Pendência na Meta Muse AI',
    total_recolhidos_antes: botoes.length,
  };
}

/** Inspeciona um cartão de aprovação antes de qualquer clique (`world: 'ISOLATED'`). */
export function fnMuseInspecionarCartaoAprovacao(indiceAlvo = 0) {
  const visivel = (el) => {
    if (!el || !el.isConnected) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  const cartoes = Array.from(
    document.querySelectorAll(
      '[data-testid="hatch-inline-approval-card"]:not([data-hatch-background-approval-surface="true"])',
    ),
  ).filter((c) => visivel(c));

  const idx = Number.isInteger(indiceAlvo) && indiceAlvo >= 0 ? indiceAlvo : 0;
  const card = cartoes[idx];
  if (!card) {
    return { encontrado: false, total: cartoes.length };
  }
  const primario = card.querySelector('[data-hatch-approval-primary-action="true"]');
  const titulo = String(
    card.querySelector('[data-testid="approval-panel-header"], h1, h2, h3, h4, strong, p')?.textContent || '',
  )
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 160);
  const texto = String(card.textContent || '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 600);
  const partesAcao = [];
  const aria = card.getAttribute('aria-label');
  if (aria) partesAcao.push(aria);
  const cabecalho = card.querySelector('[data-testid="approval-panel-header"]');
  if (cabecalho) {
    partesAcao.push(cabecalho.textContent || '');
  } else {
    const clone = card.cloneNode(true);
    clone.querySelectorAll('[data-testid="hatch-approval-request-preview"]').forEach((el) => el.remove());
    partesAcao.push(clone.textContent || '');
  }
  if (primario?.textContent) partesAcao.push(primario.textContent);
  const textoAcao = partesAcao.join(' ').replace(/\s+/g, ' ').trim().slice(0, 320);

  return {
    encontrado: true,
    total: cartoes.length,
    indice: idx,
    titulo: titulo || 'Solicitação na Meta Muse AI',
    texto,
    texto_acao: textoAcao || texto,
    botao_primario: String(primario?.textContent || '').trim().slice(0, 80),
    desabilitado: Boolean(!primario || primario.disabled),
  };
}

/**
 * Executa clique de aprovação ou recusa no cartão, conferindo anti-TOCTOU contra `textoEsperado`.
 * Por padrão aciona apenas o botão primário de uso único; `tentarSemprePermitir` (opt-in explícito)
 * tenta o item "Sempre permitir" do dropdown do cartão com fallback seguro para o botão primário.
 */
export async function fnMuseClicarAprovacao(indiceAlvo, modoAcao, textoEsperado, tentarSemprePermitir = false) {
  const visivel = (el) => {
    if (!el || !el.isConnected) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  const cartoes = Array.from(
    document.querySelectorAll(
      '[data-testid="hatch-inline-approval-card"]:not([data-hatch-background-approval-surface="true"])',
    ),
  ).filter((c) => visivel(c));

  const idx = Number.isInteger(indiceAlvo) && indiceAlvo >= 0 ? indiceAlvo : 0;
  const card = cartoes[idx];
  if (!card) {
    return { ok: false, erro: 'Cartão de aprovação não está mais visível na Meta Muse AI.' };
  }

  const textoAtual = String(card.textContent || '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 600);
  if (textoEsperado && textoAtual !== textoEsperado) {
    return {
      ok: false,
      erro: 'O cartão de aprovação mudou antes da confirmação (abortado por segurança).',
    };
  }

  if (modoAcao === 'aprovar') {
    if (tentarSemprePermitir === true) {
      const gatilhoMenu = card.querySelector('[aria-haspopup="menu"]');
      if (gatilhoMenu && visivel(gatilhoMenu) && !gatilhoMenu.disabled) {
        gatilhoMenu.dispatchEvent(
          new PointerEvent('pointerdown', { bubbles: true, button: 0, pointerType: 'mouse' }),
        );
        gatilhoMenu.click();
        await new Promise((r) => setTimeout(r, 140));
        const reSempre = /always\s+allow|sempre\s+permitir|permitir\s+sempre/i;
        const itemSempre = Array.from(document.querySelectorAll('[role="menuitem"]')).find((el) =>
          reSempre.test(String(el.textContent || '')),
        );
        if (itemSempre && visivel(itemSempre)) {
          itemSempre.click();
          return {
            ok: true,
            acao_cartao: 'aprovado_sempre',
            rotulo: String(itemSempre.textContent || 'Sempre permitir').trim().slice(0, 80),
          };
        }
        document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
        await new Promise((r) => setTimeout(r, 60));
      }
    }
    const primario = card.querySelector('[data-hatch-approval-primary-action="true"]');
    if (!primario || primario.disabled || !visivel(primario)) {
      return { ok: false, erro: 'Botão primário de aprovação indisponível neste cartão.' };
    }
    primario.click();
    return {
      ok: true,
      acao_cartao: 'aprovado',
      rotulo: String(primario.textContent || 'Permitir').trim().slice(0, 80),
    };
  }

  const botoes = Array.from(card.querySelectorAll('button:not([disabled])')).filter((b) => visivel(b));
  const reRecusar = /\b(?:deny|decline|reject|cancel|dismiss|recusar|negar|rejeitar|cancelar|bloquear)\b/i;
  const btnRecusar =
    botoes.find((b) => reRecusar.test(String(b.textContent || b.getAttribute('aria-label') || ''))) ||
    botoes.find(
      (b) =>
        b.getAttribute('data-hatch-approval-primary-action') !== 'true' &&
        b.getAttribute('aria-haspopup') !== 'menu',
    );
  if (!btnRecusar) {
    return { ok: false, erro: 'Botão de recusa não encontrado neste cartão da Meta Muse AI.' };
  }
  btnRecusar.click();
  return {
    ok: true,
    acao_cartao: 'recusado',
    rotulo: String(btnRecusar.textContent || 'Recusar').trim().slice(0, 80),
  };
}

/** Interrompe a geração em andamento na Meta Muse AI (`world: 'ISOLATED'`). */
export function fnMusePararGeracao() {
  const visivel = (el) => {
    if (!el || !el.isConnected) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  const stopBtn = document.querySelector(
    'button[aria-label*="Stop" i], button[aria-label*="Parar" i], [data-testid*="stop" i]',
  );
  if (!stopBtn || !visivel(stopBtn) || stopBtn.disabled) {
    return { ok: true, parado: false, motivo: 'Nenhuma geração em andamento na Meta Muse AI.' };
  }
  stopBtn.click();
  return { ok: true, parado: true };
}
