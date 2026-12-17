// Ponte passiva MAIN em https://muse.ai/* (document_start).
// Carimba UUID real das threads via React Fiber e captura cota semanal das respostas RSC.
// Idempotente (__corppaneMusePonteV1) e compatível com extensões de organização na mesma aba.

(() => {
  'use strict';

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
        // segue para linhas RSC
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
        // ignora linhas não JSON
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
      window.dispatchEvent(new CustomEvent('corppane-muse:cota-atualizada', { detail: normalizada }));
    } catch {
      // ignora erro de serialização
    }
  }

  if (window[CHAVE_PONTE]) return;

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

  window[CHAVE_PONTE] = {
    instalada: true,
    cota: null,
    cabecalhos,
    carimbarTodosIds,
    atualizarCotaAgora,
  };

  if (origFetch) {
    const fetchAnterior = window.fetch;
    window.fetch = function (...args) {
      let ehPostCota = false;
      let ehAcaoNext = false;
      let urlReq = '';
      try {
        const req = args[0];
        const init = args[1];
        urlReq = typeof req === 'string' ? req : req?.url || '';
        if (urlReq.startsWith('/') || urlReq.startsWith('https://muse.ai')) {
          const h = init?.headers || (req instanceof Request ? req.headers : null);
          const actionId = lerCabecalho(h, 'next-action');
          const routerTree = lerCabecalho(h, 'next-router-state-tree');
          const depId = lerCabecalho(h, 'x-deployment-id');
          if (routerTree) cabecalhos.routerStateTree = routerTree;
          if (depId) cabecalhos.deploymentId = depId;
          const bodyStr = typeof init?.body === 'string' ? init.body : '';
          ehAcaoNext = Boolean(actionId);
          ehPostCota = Boolean(actionId && /includeAgreement/i.test(bodyStr));
          if (ehPostCota) cabecalhos.actionId = actionId;
        }
      } catch {
        // nunca interfere no tráfego da página
      }

      const promessa = fetchAnterior.apply(this, args);
      promessa
        .then((res) => {
          try {
            if (!res || !res.ok) return;
            const u = res.url || urlReq || '';
            if (!u.startsWith('https://muse.ai')) return;
            if (window.__museGroupsBridgeLoaded && !ehPostCota) return;
            const ct = res.headers?.get?.('content-type') || '';
            if (ct.includes('text/event-stream')) return;
            const len = Number(res.headers?.get?.('content-length') || '0');
            if (Number.isFinite(len) && len > 350_000) return;

            const ehRsc = ct.includes('text/x-component');
            const ehJson = ct.includes('application/json');
            if (!ehRsc && !ehJson) return;
            if (/\/stream\b/i.test(u)) return;
            if (ehRsc && !ehPostCota && !ehAcaoNext && u !== 'https://muse.ai/' && u !== 'https://muse.ai') {
              return;
            }
            if (ehRsc && !ehPostCota && /\/chat|\/message/i.test(u)) return;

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
  window.addEventListener('muse-groups:quota-data', (ev) => {
    if (ev?.detail) gravarCota(ev.detail);
  });
  window.dispatchEvent(new CustomEvent('muse-groups:request-cached-quota'));
})();
