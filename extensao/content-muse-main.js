// Ponte passiva MAIN em https://muse.ai/* (document_start).
// Carimba UUID real das threads via React Fiber e captura cota semanal via:
// - window.fetch (RSC e JSON de uso/cota/perfil/billing/credits)
// - XMLHttpRequest.prototype.open/send
// - window.__NEXT_DATA__ e self.__next_f (App Router flight payloads)
// - Fallback seguro do DOM visível e re-extração imediata sob demanda (ORQ_MUSE_EXTRAIR_AGORA).
// Idempotente (__corppaneMusePonteV1) e compatível com extensões de organização na mesma aba.

(() => {
  'use strict';

  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const CHAVE_PONTE = '__corppaneMusePonteV1';
  const ATTR_COTA = 'corppaneMuseCota';
  const RE_ORIGEM_MUSE = /^https:\/\/(?:[^/]+\.)?muse\.ai(?:\/|:|$)/i;
  const RE_API_COTA_URL = /(?:usage|quota|credit|credits|billing|subscription|plan|profile|account|user|limits|me\b)/i;
  const RE_CHAVE_SENSIVEL = /^(?:password|senha|secret|segredo|token|cookie|cookies|authorization|api_?key|session|messages|mensagens|threads|history)$/i;
  const RE_CTX_COTA = /(?:quota|usage|credit|credits|billing|subscription|plan|tier|allowance|reset|cota|uso|limite)/i;
  const RE_SEGREDO_DOM = /(?:orqchrome:|bearer\s+[a-z0-9._-]{8,}|cookie|token|password|secret|@)/i;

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
    if (typeof Headers !== 'undefined' && headers instanceof Headers) return headers.get(nome) || '';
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

  function resolverUrlMuse(urlCru) {
    const bruto = String(urlCru || '').trim();
    if (!bruto) return '';
    if (bruto.startsWith('/')) {
      const origem = typeof location !== 'undefined' && location.origin && location.origin !== 'null'
        ? location.origin
        : 'https://muse.ai';
      return `${origem}${bruto}`;
    }
    return bruto;
  }

  function lerNumeroFinito(valor) {
    if (typeof valor === 'number' && Number.isFinite(valor)) return valor;
    if (typeof valor === 'string' && valor.trim()) {
      const limpo = valor.trim().replace(/,/g, '.');
      if (/^-?\d+(?:\.\d+)?$/.test(limpo)) {
        const n = Number(limpo);
        if (Number.isFinite(n)) return n;
      }
    }
    return null;
  }

  function parsearResetEmMs(valor) {
    if (typeof valor === 'number' && Number.isFinite(valor) && valor > 0) {
      return valor > 1e12 ? Math.round(valor) : Math.round(valor * 1000);
    }
    if (typeof valor === 'string' && valor.trim()) {
      const bruto = valor.trim();
      if (/^\d{10,13}$/.test(bruto)) {
        const num = Number(bruto);
        return num > 1e12 ? Math.round(num) : Math.round(num * 1000);
      }
      const ms = Date.parse(bruto);
      if (Number.isFinite(ms) && ms > 0) return Math.round(ms);
    }
    return null;
  }

  function normalizarCota(cota, fontePadrao = '') {
    if (!cota || typeof cota !== 'object' || Array.isArray(cota)) return null;
    const ilimitado = Boolean(
      cota.unlimited === true ||
        cota.isUnlimited === true ||
        /^(?:UNLIMITED|UNMETERED)$/i.test(String(cota.state || cota.quotaStatus || '')),
    );
    let usado = lerNumeroFinito(cota.used ?? cota.creditsUsed ?? cota.credits_used);
    const limite = lerNumeroFinito(cota.limit ?? cota.quota ?? cota.creditLimit ?? cota.credit_limit ?? cota.total);
    let restante = lerNumeroFinito(
      cota.remaining ?? cota.creditsRemaining ?? cota.credits_remaining ?? cota.remainingCredits,
    );
    let pct = lerNumeroFinito(
      cota.percent_used ?? cota.percentUsed ?? cota.usado_pct ?? cota.usagePercent ?? cota.usage_percent,
    );
    const pctRest = lerNumeroFinito(
      cota.restante_pct ?? cota.percentRemaining ?? cota.percent_remaining ?? cota.remainingPercent,
    );
    if (pct === null && pctRest !== null) {
      pct = 100 - Math.max(0, Math.min(100, pctRest));
    }
    if (pct === null && limite !== null && limite > 0) {
      if (usado !== null) pct = (usado / limite) * 100;
      else if (restante !== null) pct = ((limite - restante) / limite) * 100;
    }
    if (usado === null && limite !== null && restante !== null) usado = Math.max(0, limite - restante);
    if (restante === null && limite !== null && usado !== null) restante = Math.max(0, limite - usado);
    if (pct === null && !ilimitado) return null;

    const resetEm = parsearResetEmMs(
      cota.reset_at ?? cota.resetAt ?? cota.resetsAt ?? cota.resets_at ?? cota.reinicia_em,
    );
    const plano =
      (typeof cota.plan === 'string' && cota.plan.trim()) ||
      (typeof cota.plano === 'string' && cota.plano.trim()) ||
      'Meta Muse';
    const saldoExtra = lerNumeroFinito(cota.topup_balance ?? cota.topupBalance);
    const subtitulo = typeof (cota.status_subtitle ?? cota.statusSubtitle) === 'string'
      ? String(cota.status_subtitle ?? cota.statusSubtitle).slice(0, 160)
      : '';
    const capturadoEm = lerNumeroFinito(cota.captured_at ?? cota.capturedAt);
    const fonte = String(cota.source || fontePadrao || '').trim().slice(0, 32);

    const out = {
      percent_used: ilimitado ? 0 : Math.max(0, Math.min(100, Math.round(pct * 10) / 10)),
      unlimited: ilimitado,
      reset_at: resetEm,
      plan: String(plano).slice(0, 80),
      topup_balance: saldoExtra,
      status_subtitle: subtitulo,
      captured_at: capturadoEm && capturadoEm > 0 ? Math.round(capturadoEm) : Date.now(),
    };
    if (usado !== null && usado >= 0) out.used = Math.round(usado * 100) / 100;
    if (restante !== null && restante >= 0) out.remaining = Math.round(restante * 100) / 100;
    if (limite !== null && limite > 0) out.limit = Math.round(limite * 100) / 100;
    if (fonte) out.source = fonte;
    return out;
  }

  function extrairPlanoDeObj(obj) {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return '';
    if (obj.tier && typeof obj.tier === 'object' && typeof obj.tier.name === 'string' && obj.tier.name.trim()) {
      return obj.tier.name.trim();
    }
    if (typeof obj.tier === 'string' && obj.tier.trim()) return obj.tier.trim();
    if (obj.plan && typeof obj.plan === 'object' && typeof obj.plan.name === 'string' && obj.plan.name.trim()) {
      return obj.plan.name.trim();
    }
    for (const k of ['planName', 'plan_name', 'tierName', 'tier_name', 'plan', 'plano']) {
      if (typeof obj[k] === 'string' && obj[k].trim()) return obj[k].trim();
    }
    if (typeof obj.usageRowLabel === 'string' && obj.usageRowLabel.trim()) {
      return obj.usageRowLabel.replace(/\s+plan$/i, '').trim();
    }
    if (obj.subscriptionType === 'FREE') return 'Muse Free';
    return '';
  }

  function extrairResetDeObj(obj) {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null;
    for (const k of [
      'resetsAt',
      'resetAt',
      'reset_at',
      'resets_at',
      'nextReset',
      'next_reset',
      'periodEnd',
      'period_end',
      'renewsAt',
      'renews_at',
      'resetDate',
      'reset_date',
      'reinicia_em',
    ]) {
      const r = parsearResetEmMs(obj[k]);
      if (r !== null) return r;
    }
    return null;
  }

  function extrairCotaDeObjeto(raiz, fontePadrao = '') {
    if (!raiz || typeof raiz !== 'object') return null;
    const visitados = new Set();
    const fila = [
      { val: raiz, prof: 0, chave: '', ctx: { plan: '', reset_at: null, topup_balance: null, status_subtitle: '' } },
    ];
    let nosVisitados = 0;
    let melhor = null;

    while (fila.length > 0 && nosVisitados < 2500) {
      const { val, prof, chave, ctx } = fila.shift();
      if (!val || typeof val !== 'object' || visitados.has(val)) continue;
      visitados.add(val);
      nosVisitados += 1;

      if (Array.isArray(val)) {
        if (prof < 14) {
          for (let i = 0; i < val.length && i < 300; i += 1) {
            if (val[i] && typeof val[i] === 'object') {
              fila.push({ val: val[i], prof: prof + 1, chave, ctx });
            }
          }
        }
        continue;
      }

      const planLocal = extrairPlanoDeObj(val);
      const resetLocal = extrairResetDeObj(val);
      const topupLocal = lerNumeroFinito(val.topupBalance ?? val.topup_balance);
      const subLocal =
        typeof (val.statusSubtitle ?? val.status_subtitle) === 'string'
          ? String(val.statusSubtitle ?? val.status_subtitle)
          : '';
      const proxCtx = {
        plan: planLocal || ctx.plan,
        reset_at: resetLocal ?? ctx.reset_at,
        topup_balance: topupLocal ?? ctx.topup_balance,
        status_subtitle: subLocal || ctx.status_subtitle,
      };

      const sub = val.subscription && typeof val.subscription === 'object' && !Array.isArray(val.subscription)
        ? val.subscription
        : val;
      const u = sub.usage && typeof sub.usage === 'object' && !Array.isArray(sub.usage) ? sub.usage : val;
      const temContextoCota =
        RE_CTX_COTA.test(chave) ||
        Object.keys(val).some((k) => RE_CTX_COTA.test(k)) ||
        (sub !== val && Boolean(sub.usage));

      let pctUsed = null;
      for (const src of [u, sub, val]) {
        for (const k of [
          'percentUsed',
          'percent_used',
          'usado_pct',
          'usagePercent',
          'usage_percent',
          'usedPercent',
          'used_percent',
          'pctUsed',
          'pct_used',
        ]) {
          const v = lerNumeroFinito(src?.[k]);
          if (v !== null) {
            pctUsed = v;
            break;
          }
        }
        if (pctUsed !== null) break;
      }

      let pctRem = null;
      for (const src of [u, sub, val]) {
        for (const k of [
          'percentRemaining',
          'percent_remaining',
          'remainingPercent',
          'remaining_percent',
          'restante_pct',
        ]) {
          const v = lerNumeroFinito(src?.[k]);
          if (v !== null) {
            pctRem = v;
            break;
          }
        }
        if (pctRem !== null) break;
      }

      let used = null;
      const chavesUsed = temContextoCota
        ? ['used', 'creditsUsed', 'credits_used', 'usageCount', 'usage_count', 'consumed', 'spent', 'currentUsage', 'current_usage', 'current']
        : ['creditsUsed', 'credits_used', 'usageCount', 'usage_count', 'currentUsage', 'current_usage'];
      for (const src of [u, val]) {
        for (const k of chavesUsed) {
          const v = lerNumeroFinito(src?.[k]);
          if (v !== null && v >= 0) {
            used = v;
            break;
          }
        }
        if (used !== null) break;
      }

      let remaining = null;
      const chavesRem = temContextoCota
        ? ['remaining', 'creditsRemaining', 'credits_remaining', 'remainingCredits', 'remaining_credits', 'availableCredits', 'creditsLeft', 'available', 'left', 'balance']
        : ['creditsRemaining', 'credits_remaining', 'remainingCredits', 'remaining_credits', 'availableCredits', 'creditsLeft'];
      for (const src of [u, val]) {
        for (const k of chavesRem) {
          const v = lerNumeroFinito(src?.[k]);
          if (v !== null && v >= 0) {
            remaining = v;
            break;
          }
        }
        if (remaining !== null) break;
      }

      let limit = null;
      const chavesLimit = temContextoCota
        ? ['creditLimit', 'credit_limit', 'totalCredits', 'total_credits', 'monthlyLimit', 'weeklyLimit', 'quotaLimit', 'maxCredits', 'allowance', 'limit', 'quota', 'max', 'total']
        : ['creditLimit', 'credit_limit', 'totalCredits', 'total_credits', 'monthlyLimit', 'weeklyLimit', 'quotaLimit', 'maxCredits', 'allowance'];
      for (const src of [u, val]) {
        for (const k of chavesLimit) {
          const v = lerNumeroFinito(src?.[k]);
          if (v !== null && v > 0) {
            limit = v;
            break;
          }
        }
        if (limit !== null) break;
      }

      const ilimitado = Boolean(
        u?.unlimited === true ||
          u?.isUnlimited === true ||
          val.unlimited === true ||
          val.isUnlimited === true ||
          /^(?:UNLIMITED|UNMETERED)$/i.test(String(u?.state || u?.quotaStatus || val.state || val.quotaStatus || '')),
      );

      if (
        pctUsed !== null ||
        pctRem !== null ||
        ilimitado ||
        (limit !== null && (used !== null || remaining !== null) && temContextoCota)
      ) {
        const planCand = extrairPlanoDeObj(sub) || extrairPlanoDeObj(val) || extrairPlanoDeObj(u) || proxCtx.plan;
        const resetCand = extrairResetDeObj(u) ?? extrairResetDeObj(sub) ?? extrairResetDeObj(val) ?? proxCtx.reset_at;
        const topupCand =
          lerNumeroFinito(sub.topupBalance ?? sub.topup_balance ?? val.topupBalance ?? val.topup_balance) ??
          proxCtx.topup_balance;
        const subCand =
          (typeof sub.statusSubtitle === 'string' && sub.statusSubtitle) ||
          (typeof val.statusSubtitle === 'string' && val.statusSubtitle) ||
          (typeof val.status_subtitle === 'string' && val.status_subtitle) ||
          proxCtx.status_subtitle;

        const cand = normalizarCota(
          {
            percent_used: pctUsed,
            percentRemaining: pctRem,
            used,
            remaining,
            limit,
            unlimited: ilimitado,
            reset_at: resetCand,
            plan: planCand || 'Meta Muse',
            topup_balance: topupCand,
            status_subtitle: subCand,
          },
          fontePadrao,
        );
        if (cand) {
          let pontuacao = 0;
          if (sub !== val && sub.usage && typeof u.percentUsed === 'number') pontuacao += 10;
          if (pctUsed !== null) pontuacao += 5;
          if (pctRem !== null) pontuacao += 4;
          if (ilimitado) pontuacao += 4;
          if (used !== null && limit !== null) pontuacao += 3;
          if (remaining !== null) pontuacao += 2;
          if (resetCand !== null) pontuacao += 2;
          if (planCand) pontuacao += 2;
          if (topupCand !== null) pontuacao += 1;
          if (!melhor || pontuacao > melhor.pontuacao) {
            melhor = { cota: cand, pontuacao };
          }
        }
      }

      if (prof < 14) {
        for (const [k, filho] of Object.entries(val)) {
          if (RE_CHAVE_SENSIVEL.test(k)) continue;
          if (filho && typeof filho === 'object') {
            fila.push({ val: filho, prof: prof + 1, chave: k, ctx: proxCtx });
          }
        }
      }
    }

    return melhor ? melhor.cota : null;
  }

  function parsearCota(texto, fontePadrao = '') {
    if (typeof texto !== 'string' || texto.length < 10 || texto.length > 600_000) return null;
    if (
      !/(?:percentUsed|percent_used|percentRemaining|percent_remaining|usagePercent|usedPercent|subscription|quotaStatus|creditsUsed|creditsRemaining|credits_used|credits_remaining|creditLimit|credit_limit|totalCredits|resetsAt|resetAt|reset_at|unlimited|UNLIMITED|UNMETERED|topupBalance)/i.test(
        texto,
      )
    ) {
      return null;
    }

    const limpo = texto.trim();
    if (limpo.startsWith('{') || limpo.startsWith('[')) {
      try {
        const res = extrairCotaDeObjeto(JSON.parse(limpo), fontePadrao);
        if (res) return res;
      } catch {
        // segue para linhas RSC
      }
    }
    for (const linha of limpo.split(/\r?\n/)) {
      const idx = linha.indexOf(':');
      if (idx <= 0 || !/^[0-9a-f]+$/i.test(linha.slice(0, idx).trim())) continue;
      let corpo = linha.slice(idx + 1).trim();
      if (!corpo.startsWith('{') && !corpo.startsWith('[')) {
        const pos = corpo.search(/[\[{]/);
        if (pos < 0 || pos > 6) continue;
        corpo = corpo.slice(pos);
      }
      try {
        const res = extrairCotaDeObjeto(JSON.parse(corpo), fontePadrao);
        if (res) return res;
      } catch {
        // ignora linhas não JSON
      }
    }
    return null;
  }

  function extrairCotaNextJs() {
    try {
      if (window.__NEXT_DATA__ && typeof window.__NEXT_DATA__ === 'object') {
        const nd = extrairCotaDeObjeto(window.__NEXT_DATA__, 'next_data');
        if (nd) return nd;
      }
    } catch {
      // ignora
    }

    try {
      const nextF = window.__next_f || (typeof self !== 'undefined' ? self.__next_f : null);
      if (Array.isArray(nextF)) {
        const acum = [];
        for (const item of nextF) {
          if (typeof item === 'string') {
            const c = parsearCota(item, 'next_f');
            if (c) return c;
            acum.push(item);
          } else if (Array.isArray(item)) {
            for (const p of item) {
              if (typeof p === 'string') {
                const c = parsearCota(p, 'next_f');
                if (c) return c;
                acum.push(p);
              } else if (p && typeof p === 'object') {
                const c = extrairCotaDeObjeto(p, 'next_f');
                if (c) return c;
              }
            }
          } else if (item && typeof item === 'object') {
            const c = extrairCotaDeObjeto(item, 'next_f');
            if (c) return c;
          }
        }
        if (acum.length > 0) {
          const comb = parsearCota(acum.join('\n').slice(0, 500_000), 'next_f');
          if (comb) return comb;
        }
      }
    } catch {
      // ignora
    }

    try {
      const scripts = document.querySelectorAll ? document.querySelectorAll('script:not([src])') : [];
      for (const sc of Array.from(scripts).slice(0, 60)) {
        const txt = sc.textContent || '';
        if (txt.length < 15 || txt.length > 600_000) continue;
        if (!/(?:__next_f|__NEXT_DATA__|percentUsed|quotaStatus|creditsRemaining|creditsUsed|resetsAt|subscription)/i.test(txt)) {
          continue;
        }
        const direto = parsearCota(txt, 'next_f');
        if (direto) return direto;

        const pushRe = /__next_f[^;]{0,80}\.push\(\s*\[\s*\d+\s*,\s*("(?:\\.|[^"\\])*")\s*\]\s*\)/g;
        let m;
        const partes = [];
        while ((m = pushRe.exec(txt)) !== null) {
          try {
            const decodificado = JSON.parse(m[1]);
            if (typeof decodificado === 'string') {
              const achado = parsearCota(decodificado, 'next_f');
              if (achado) return achado;
              partes.push(decodificado);
            }
          } catch {
            // ignora literal malformado
          }
        }
        if (partes.length > 0) {
          const comb = parsearCota(partes.join('\n').slice(0, 500_000), 'next_f');
          if (comb) return comb;
        }
      }
    } catch {
      // ignora
    }
    return null;
  }

  function extrairCotaDoDom() {
    try {
      const sanitizarLabel = (txt, max = 80) => {
        const limpo = String(txt || '').replace(/\s+/g, ' ').trim();
        if (!limpo || RE_SEGREDO_DOM.test(limpo)) return '';
        return limpo.slice(0, max);
      };
      const extrairPlanoTexto = (txt) => {
        const m = /\b(Muse\s+(?:Free|Pro|Plus|Team|Enterprise|Max)|Meta\s+Muse(?:\s+(?:Pro|Free|Plus))?|(?:Free|Pro|Plus|Team|Enterprise)\s+plan|Plano\s+(?:Free|Gratuito|Pro|Plus|Team|Enterprise))\b/i.exec(
          String(txt || ''),
        );
        return m ? sanitizarLabel(m[1].replace(/\s+plan$/i, ''), 80) : '';
      };
      const extrairResetTexto = (txt) => {
        const m = /\b((?:resets?|renews?|renova)\s+(?:in|on|em|at)\s+[^\n.;]{2,40})/i.exec(String(txt || ''));
        return m ? sanitizarLabel(m[1], 120) : '';
      };
      const parsearNum = (s) => {
        const n = Number(String(s || '').replace(/\s+/g, '').replace(',', '.'));
        return Number.isFinite(n) ? n : null;
      };
      const analisarLinhas = (textoCru, contexto = '') => {
        const linhas = String(textoCru || '')
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l.length >= 3 && l.length <= 160 && !RE_SEGREDO_DOM.test(l));
        let plano = extrairPlanoTexto(contexto) || extrairPlanoTexto(textoCru);
        let reset = extrairResetTexto(contexto) || extrairResetTexto(textoCru);
        for (const linha of linhas) {
          if (!plano) plano = extrairPlanoTexto(linha);
          if (!reset) reset = extrairResetTexto(linha);

          const mUsado = /(\d+(?:[.,]\d+)?)\s*%\s*(?:used|usado|usados|utilizado|of\s+(?:weekly|monthly|daily)?\s*limit|do\s+limite)/i.exec(
            linha,
          );
          if (mUsado) {
            const v = parsearNum(mUsado[1]);
            if (v !== null && v >= 0 && v <= 100) {
              return normalizarCota({ percent_used: v, plan: plano || 'Meta Muse', status_subtitle: reset }, 'dom');
            }
          }
          const mRest = /(\d+(?:[.,]\d+)?)\s*%\s*(?:remaining|restante|restantes|left|livre|dispon[ií]vel)/i.exec(linha);
          if (mRest) {
            const v = parsearNum(mRest[1]);
            if (v !== null && v >= 0 && v <= 100) {
              return normalizarCota(
                { percent_used: 100 - v, plan: plano || 'Meta Muse', status_subtitle: reset },
                'dom',
              );
            }
          }
          const mLabelPct = /(?:usage|uso|quota|cota|credits?|cr[eé]ditos?|limit|limite)\D{0,28}(\d+(?:[.,]\d+)?)\s*%/i.exec(linha);
          if (mLabelPct) {
            const v = parsearNum(mLabelPct[1]);
            if (v !== null && v >= 0 && v <= 100) {
              const ehRest = /\b(?:remaining|restante|left|livre|dispon[ií]vel)\b/i.test(linha);
              return normalizarCota(
                { percent_used: ehRest ? 100 - v : v, plan: plano || 'Meta Muse', status_subtitle: reset },
                'dom',
              );
            }
          }
          const mFrac = /(\d+(?:[.,]\d+)?)\s*(?:\/|of|de)\s*(\d+(?:[.,]\d+)?)\s*(?:credits?|cr[eé]ditos?|messages?|mensagens?|prompts?|requests?)/i.exec(
            linha,
          ) ||
            /(?:usage|uso|quota|cota|credits?|cr[eé]ditos?)\D{0,24}(\d+(?:[.,]\d+)?)\s*(?:\/|of|de)\s*(\d+(?:[.,]\d+)?)/i.exec(
              linha,
            );
          if (mFrac) {
            const u = parsearNum(mFrac[1]);
            const l = parsearNum(mFrac[2]);
            if (u !== null && l !== null && l > 0 && u >= 0 && u <= l * 2) {
              return normalizarCota(
                { used: u, limit: l, remaining: Math.max(0, l - u), plan: plano || 'Meta Muse', status_subtitle: reset },
                'dom',
              );
            }
          }
          if (/(?:quota|cota|usage|uso|credits?|cr[eé]ditos?|plan|plano)/i.test(linha) && /\b(?:unlimited|ilimitad[oa])\b/i.test(linha)) {
            return normalizarCota(
              { unlimited: true, percent_used: 0, plan: plano || 'Meta Muse', status_subtitle: reset },
              'dom',
            );
          }
        }
        return null;
      };

      const seletores =
        '[data-testid*="quota" i], [data-testid*="usage" i], [data-testid*="credit" i], [data-testid*="billing" i], [data-testid*="plan" i], [aria-label*="quota" i], [aria-label*="usage" i], [aria-label*="credit" i], [role="progressbar"], progress';
      for (const el of Array.from(document.querySelectorAll(seletores)).slice(0, 40)) {
        const aria = el.getAttribute?.('aria-label') || '';
        const pai = el.parentElement?.textContent || '';
        const comb = [aria, el.textContent || '', pai].filter(Boolean).join('\n').slice(0, 800);
        const isProg =
          el.tagName === 'PROGRESS' || el.getAttribute?.('role') === 'progressbar' || el.hasAttribute?.('aria-valuenow');
        if (isProg && /(?:quota|cota|usage|uso|credit|cr[eé]dito|limit|limite)/i.test(comb)) {
          const v = parsearNum(el.getAttribute?.('aria-valuenow') ?? el.value);
          const max = parsearNum(el.getAttribute?.('aria-valuemax') ?? el.max ?? 100) || 100;
          if (v !== null && max > 0 && v >= 0) {
            const pct = (v / max) * 100;
            const ehRest = /\b(?:remaining|restante|left|livre)\b/i.test(comb);
            return normalizarCota(
              {
                percent_used: ehRest ? 100 - pct : pct,
                plan: extrairPlanoTexto(comb) || 'Meta Muse',
                status_subtitle: extrairResetTexto(comb),
              },
              'dom',
            );
          }
        }
        const achado = analisarLinhas(comb, pai);
        if (achado) return achado;
      }

      for (const contSel of ['aside', 'nav', 'header']) {
        for (const el of Array.from(document.querySelectorAll(contSel)).slice(0, 6)) {
          const achado = analisarLinhas(String(el.innerText || el.textContent || '').slice(0, 6000));
          if (achado) return achado;
        }
      }

      const corpo = String(document.body?.innerText || document.body?.textContent || '').slice(0, 40_000);
      if (corpo) return analisarLinhas(corpo);
    } catch {
      // ignora
    }
    return null;
  }

  function gravarCota(cota, fontePadrao = '') {
    const normalizada = normalizarCota(cota, fontePadrao);
    if (!normalizada) return null;
    const estado = window[CHAVE_PONTE];
    if (estado) estado.cota = normalizada;
    try {
      document.documentElement.dataset[ATTR_COTA] = JSON.stringify(normalizada);
      window.dispatchEvent(new CustomEvent('corppane-muse:cota-atualizada', { detail: normalizada }));
    } catch {
      // ignora erro de serialização
    }
    return normalizada;
  }

  const ponteAnterior = window[CHAVE_PONTE];
  if (ponteAnterior?.versaoPonte === 2) return;

  const cabecalhos = {
    actionId: String(ponteAnterior?.cabecalhos?.actionId || ''),
    routerStateTree: String(ponteAnterior?.cabecalhos?.routerStateTree || ''),
    deploymentId: String(ponteAnterior?.cabecalhos?.deploymentId || ''),
  };
  const cotaAnterior = ponteAnterior?.cota ? normalizarCota(ponteAnterior.cota) : null;
  const origFetch = typeof window.fetch === 'function' ? window.fetch.bind(window) : null;

  function parsearHtmlNextF(html) {
    if (typeof html !== 'string' || !html) return null;
    const fatia = html.length > 600_000 ? html.slice(0, 600_000) : html;
    const rePush = /__next_f\.push\(\[\d+,\s*("(?:\\.|[^"\\])*")\]\)/g;
    let m;
    while ((m = rePush.exec(fatia)) !== null) {
      try {
        const dec = JSON.parse(m[1]);
        if (typeof dec === 'string') {
          const achada = parsearCota(dec, 'next_f');
          if (achada) return achada;
        }
      } catch {
        // ignora chunk malformado
      }
    }
    return parsearCota(fatia, 'next_f');
  }

  async function buscarCotaHtmlHome() {
    if (!origFetch) return null;
    const origem = typeof location !== 'undefined' ? String(location.origin || '') : '';
    if (!/^https:\/\/(?:[^/]+\.)?muse\.ai$/i.test(origem)) return null;
    try {
      const resp = await Promise.race([
        origFetch(`${origem}/`, {
          method: 'GET',
          credentials: 'include',
          headers: { accept: 'text/html,application/xhtml+xml' },
        }),
        new Promise((r) => setTimeout(() => r(null), 1200)),
      ]);
      if (!resp || !resp.ok) return null;
      const html = await Promise.race([
        resp.text(),
        new Promise((r) => setTimeout(() => r(''), 1200)),
      ]);
      if (typeof html !== 'string' || !html) return null;
      return parsearHtmlNextF(html);
    } catch {
      return null;
    }
  }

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
      const cota = parsearCota(await resp.text(), 'rsc');
      if (cota) return gravarCota(cota);
      return null;
    } catch {
      return null;
    }
  }

  async function extrairCotaCompleta() {
    const estado = window[CHAVE_PONTE];
    const fresca = await Promise.race([
      atualizarCotaAgora(),
      new Promise((r) => setTimeout(() => r(null), 1000)),
    ]);
    if (fresca) return fresca;

    const nextCota = extrairCotaNextJs();
    if (nextCota) return gravarCota(nextCota);

    if (estado?.cota && estado.cota.source !== 'dom') {
      const cacheNorm = normalizarCota(estado.cota);
      if (cacheNorm) return gravarCota(cacheNorm);
    }

    const rawDataset = document.documentElement?.dataset?.[ATTR_COTA];
    if (rawDataset) {
      try {
        const parsed = normalizarCota(JSON.parse(rawDataset));
        if (parsed && parsed.source !== 'dom') return gravarCota(parsed);
      } catch {
        // ignora
      }
    }

    const domCota = extrairCotaDoDom();
    if (domCota) return gravarCota(domCota);

    const htmlCota = await buscarCotaHtmlHome();
    if (htmlCota) return gravarCota(htmlCota, 'next_f');

    if (estado?.cota) return normalizarCota(estado.cota);
    return null;
  }

  window[CHAVE_PONTE] = {
    instalada: true,
    versaoPonte: 2,
    cota: cotaAnterior,
    cabecalhos,
    carimbarTodosIds,
    atualizarCotaAgora,
    extrairCotaCompleta,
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
        const urlResolvida = resolverUrlMuse(urlReq);
        if (RE_ORIGEM_MUSE.test(urlResolvida)) {
          const h = init?.headers || (typeof Request !== 'undefined' && req instanceof Request ? req.headers : null);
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
            const u = resolverUrlMuse(res.url || urlReq || '');
            if (!RE_ORIGEM_MUSE.test(u)) return;
            const ct = String(res.headers?.get?.('content-type') || '').toLowerCase();
            if (ct.includes('text/event-stream')) return;
            const len = Number(res.headers?.get?.('content-length') || '0');
            if (Number.isFinite(len) && len > 600_000) return;

            const ehRsc = ct.includes('text/x-component');
            const ehJson = ct.includes('application/json') || ct.includes('+json');
            const ehUrlCota = RE_API_COTA_URL.test(u);
            if (!ehRsc && !ehJson && !ehUrlCota) return;
            if (/\/stream\b/i.test(u)) return;
            if (window.__museGroupsBridgeLoaded && !ehPostCota && !ehUrlCota) return;
            if (ehRsc && !ehPostCota && !ehAcaoNext && !ehUrlCota && !/^https:\/\/(?:[^/]+\.)?muse\.ai\/?$/i.test(u)) {
              return;
            }
            if (ehRsc && !ehPostCota && /\/chat|\/message/i.test(u)) return;

            res
              .clone()
              .text()
              .then((txt) => {
                const cota = parsearCota(txt, ehRsc ? 'rsc' : 'fetch');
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

  // Interceptação complementar de XMLHttpRequest para APIs JSON de uso/cota/perfil/billing/credits
  if (typeof XMLHttpRequest !== 'undefined' && XMLHttpRequest.prototype) {
    const xhrMeta = new WeakMap();
    const origOpen = XMLHttpRequest.prototype.open;
    const origSend = XMLHttpRequest.prototype.send;

    XMLHttpRequest.prototype.open = function (method, url, ...resto) {
      try {
        xhrMeta.set(this, {
          url: resolverUrlMuse(url),
          ouvinteInstalado: xhrMeta.get(this)?.ouvinteInstalado || false,
        });
      } catch {
        // nunca interfere no tráfego da página
      }
      return origOpen.call(this, method, url, ...resto);
    };

    XMLHttpRequest.prototype.send = function (...args) {
      try {
        const meta = xhrMeta.get(this) || { url: '', ouvinteInstalado: false };
        if (!meta.ouvinteInstalado && typeof this.addEventListener === 'function') {
          meta.ouvinteInstalado = true;
          xhrMeta.set(this, meta);
          this.addEventListener('load', () => {
            try {
              if (this.status < 200 || this.status >= 300) return;
              const info = xhrMeta.get(this);
              const u = resolverUrlMuse(this.responseURL || info?.url || '');
              if (!RE_ORIGEM_MUSE.test(u)) return;
              const ct = String(this.getResponseHeader?.('content-type') || '').toLowerCase();
              const ehJson =
                this.responseType === 'json' ||
                ct.includes('application/json') ||
                ct.includes('+json') ||
                ct.includes('text/x-component');
              if (!ehJson && !RE_API_COTA_URL.test(u)) return;

              let cota = null;
              if (this.responseType === 'json' && this.response && typeof this.response === 'object') {
                cota = extrairCotaDeObjeto(this.response, 'xhr');
              } else if (typeof this.responseText === 'string') {
                cota = parsearCota(this.responseText, 'xhr');
              }
              if (cota) gravarCota(cota);
            } catch {
              // ignora
            }
          });
        }
      } catch {
        // nunca interfere no tráfego da página
      }
      return origSend.apply(this, args);
    };
  }

  window.addEventListener('message', (ev) => {
    try {
      if (ev.source !== window || !ev.data || typeof ev.data !== 'object') return;
      if (ev.data.tipo !== 'ORQ_MUSE_EXTRAIR_AGORA') return;
      const requestId = ev.data.requestId || null;
      const origemDestino =
        typeof window.location !== 'undefined' && window.location.origin && window.location.origin !== 'null'
          ? window.location.origin
          : '*';
      extrairCotaCompleta()
        .then((cota) => {
          window.postMessage(
            {
              tipo: 'ORQ_MUSE_COTA_EXTRAIDA',
              requestId,
              ok: Boolean(cota),
              cota: cota || null,
            },
            origemDestino,
          );
        })
        .catch(() => {
          window.postMessage(
            {
              tipo: 'ORQ_MUSE_COTA_EXTRAIDA',
              requestId,
              ok: false,
              cota: null,
            },
            origemDestino,
          );
        });
    } catch {
      // ignora
    }
  });

  window.addEventListener('corppane-muse:carimbar', () => {
    carimbarTodosIds();
  });
  window.addEventListener('muse-groups:quota-data', (ev) => {
    if (ev?.detail) gravarCota(ev.detail);
  });
  window.dispatchEvent(new CustomEvent('muse-groups:request-cached-quota'));

  const executarVarreduraPassivaInicial = () => {
    const cota = extrairCotaNextJs();
    if (cota) gravarCota(cota);
  };
  if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', executarVarreduraPassivaInicial, { once: true });
    } else {
      setTimeout(executarVarreduraPassivaInicial, 0);
    }
  }
})();
