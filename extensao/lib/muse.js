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
  'tudo',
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

const RE_TERMOS_FINANCEIROS_DUROS =
  /(?:\b(?:checkout|payment|payments|pay|paying|paid|purchase|purchases|purchasing|buy|buying|billing|invoice|invoices|wire|subscription|subscriptions|subscribe|subscribing|assinar|assinando|assinatura|upgrade|upgrading|renew|renewal|renewing|renovar|renovacao|trial|plan|plano|stripe|paypal|boleto|ted|pix|wallet|carteira|charge|charging|charged|cobrar|cobranca|cobrando|refund|reembolso|reembolsar|credit\s+card|debit\s+card|cartao(?:\s+de\s+(?:credito|debito))?|pagar|pagando|pagamento|comprar|comprando|fatura|transferir|transferindo|transferencia|(?:delete|deactivate|terminate|remove|cancel|close)\s+(?:my\s+|the\s+|this\s+|your\s+)?(?:account|workspace|org|organization)|(?:excluir|apagar|desativar|cancelar|remover|encerrar)\s+(?:a\s+|esta\s+|minha\s+|sua\s+)?(?:conta|workspace|organizacao))\b|(?:r\$|\$|€|£)\s*\d|\b\d+(?:[.,]\d+)?\s*(?:usd|brl|reais)\b|\busd\b)/i;

const RE_BLOQUEIO_PAGAMENTO = new RegExp(
  `${RE_TERMOS_FINANCEIROS_DUROS.source}|\\bcompra\\b`,
  'i',
);

const RE_CABECALHO_DM_SOCIAL =
  /(?:mensagens\s+do\s+instagram|instagram\s+messages|enviar\s+(?:esta\s+|uma\s+)?mensagem\s+no\s+(?:instagram|whatsapp|telegram)|send\s+(?:this\s+|a\s+)?(?:dm|message)\s+(?:on|via|in)\s+(?:instagram|whatsapp|telegram))/i;

const RE_PII_SENSIVEL =
  /(?:\b\d{3}\.\d{3}\.\d{3}-\d{2}\b|\bcpf\s*[:#-]?\s*\d{11}\b|-----BEGIN\s+[A-Z0-9 ]*PRIVATE\s+KEY-----|\bsk_(?:live|test)_[a-z0-9]{16,}\b|\bsk-ant-[a-z0-9_-]{16,}\b|\bgh[pousr]_[a-zA-Z0-9]{20,}\b|\bAIza[0-9A-Za-z_-]{30,}\b)/i;

const RE_ACAO_ESCRITA =
  /\b(?:delete|remove|unsend|cancel|send|post|publish|submit|create|update|edit|write|save|deploy|merge|push|install|exec|execute|run|shell|bash|grant|invite|share|upload|modify|revoke|reply|comment|forward|archive|mute|block|follow|unfollow|like|react|excluir|apagar|remover|cancelar|desfazer|anular|recolher|enviar|envio|publicar|postar|editar|alterar|criar|atualizar|gravar|salvar|convidar|compartilhar|conceder|revogar|executar|rodar|carregar|anexar|responder|comentar|encaminhar|arquivar|silenciar|bloquear|seguir|curtir|reagir)\b/i;

const RE_ACAO_LEITURA =
  /\b(?:read|list|get|view|search|inspect|check|query|find|fetch|show|ler|listar|ver|buscar|consultar|inspecionar|verificar|pesquisar|resumir)\b/i;

function normalizarTextoClassificacaoMuse(textoCru) {
  return String(textoCru || '')
    .normalize('NFKD')
    .replace(/[\u0300-\u036f\u200B-\u200D\uFEFF]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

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

/** Verifica se o texto contém PII sensível (CPF, chave/token) ou termo explicitamente bloqueado. */
export function contemPiiSensivelMuse(textoCru, termosBloqueados = []) {
  const texto = normalizarTextoClassificacaoMuse(textoCru);
  if (!texto) return false;
  if (RE_PII_SENSIVEL.test(texto)) return true;
  if (Array.isArray(termosBloqueados) && termosBloqueados.length > 0) {
    const lower = texto.toLowerCase();
    const digitos = texto.replace(/\D+/g, '');
    for (const termoCru of termosBloqueados) {
      const termo = normalizarTextoClassificacaoMuse(termoCru).toLowerCase();
      if (termo.length < 4) continue;
      if (lower.includes(termo)) return true;
      const termoDigitos = termo.replace(/\D+/g, '');
      if (termoDigitos.length >= 8 && digitos.includes(termoDigitos)) return true;
    }
  }
  return false;
}

/**
 * Classifica o texto de um cartão de aprovação da Meta Muse AI (fail-closed `'escrita'` por padrão):
 * - `bloqueado_pii`: CPF, chave privada/token de API ou termo sensível bloqueado (barrado inclusive em acesso total);
 * - `bloqueado_pagamento`: compra/pagamento/assinatura/upgrade/PIX/cobrança/exclusão de conta;
 * - `escrita`: ações de mutação, envio, cancelamento de envio (unsend), upload, publicação, execução ou sem verbo de leitura explícito;
 * - `leitura`: exclusivamente allowlist de verbos de leitura sem termos de escrita, pagamento ou PII.
 */
export function classificarCartaoAprovacaoMuse(textoCru, opts = {}) {
  const texto = normalizarTextoClassificacaoMuse(textoCru);
  const cabecalho = normalizarTextoClassificacaoMuse(opts?.cabecalho || '');
  if (contemPiiSensivelMuse(texto, opts?.termosBloqueados)) {
    return 'bloqueado_pii';
  }
  if (RE_BLOQUEIO_PAGAMENTO.test(texto)) {
    const cabecalhoSocial = cabecalho || texto.slice(0, 140);
    const ehDmSocialSemFinanceiroDuro =
      RE_CABECALHO_DM_SOCIAL.test(cabecalhoSocial) &&
      !RE_BLOQUEIO_PAGAMENTO.test(cabecalho) &&
      !RE_TERMOS_FINANCEIROS_DUROS.test(texto);
    if (!ehDmSocialSemFinanceiroDuro) {
      return 'bloqueado_pagamento';
    }
    return 'escrita';
  }
  if (texto.length < 3 || RE_ACAO_ESCRITA.test(texto)) return 'escrita';
  if (RE_ACAO_LEITURA.test(texto)) return 'leitura';
  return 'escrita';
}

/** Decide se um cartão classificado pode prosseguir direto, pede aprovação humana ou é bloqueado. */
export function decidirAprovacaoMuse(classificacao, politicaCru) {
  const politica = normalizarPoliticaAprovacaoMuse(politicaCru);
  if (classificacao === 'bloqueado_pii') {
    return {
      permitido: false,
      requerHumano: false,
      motivo:
        'Cartão contém dado sensível/PII ou segredo (CPF, token/chave privada ou termo bloqueado) e é barrado mesmo em acesso total. Use a ação ajuda para revisão humana.',
    };
  }
  if (politica === 'tudo') {
    return {
      permitido: true,
      requerHumano: false,
      motivo: 'Cartão liberado pela política de acesso total na Meta Muse AI.',
    };
  }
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

/**
 * Normaliza e sanitiza um objeto de cota da Muse AI (nunca inclui segredos, cookies ou tokens).
 */
export function normalizarCotaMuse(cota, fontePadrao = '') {
  if (!cota || typeof cota !== 'object' || Array.isArray(cota)) return null;

  const ilimitado = Boolean(
    cota.unlimited === true ||
      cota.isUnlimited === true ||
      /^(?:UNLIMITED|UNMETERED)$/i.test(String(cota.state || cota.quotaStatus || '')),
  );

  let usado = lerNumeroFinito(cota.used ?? cota.creditsUsed ?? cota.credits_used);
  let limite = lerNumeroFinito(cota.limit ?? cota.quota ?? cota.creditLimit ?? cota.credit_limit ?? cota.total);
  let restante = lerNumeroFinito(
    cota.remaining ?? cota.creditsRemaining ?? cota.credits_remaining ?? cota.remainingCredits,
  );
  let pct = lerNumeroFinito(
    cota.percent_used ?? cota.percentUsed ?? cota.usado_pct ?? cota.usagePercent ?? cota.usage_percent,
  );

  const pctRestante = lerNumeroFinito(
    cota.restante_pct ?? cota.percentRemaining ?? cota.percent_remaining ?? cota.remainingPercent,
  );
  if (pct === null && pctRestante !== null) {
    pct = 100 - Math.max(0, Math.min(100, pctRestante));
  }
  if (pct === null && limite !== null && limite > 0) {
    if (usado !== null) pct = (usado / limite) * 100;
    else if (restante !== null) pct = ((limite - restante) / limite) * 100;
  }
  if (usado === null && limite !== null && restante !== null) {
    usado = Math.max(0, limite - restante);
  }
  if (restante === null && limite !== null && usado !== null) {
    restante = Math.max(0, limite - usado);
  }

  if (pct === null && !ilimitado) return null;

  const resetEm = parsearResetEmMs(cota.reset_at ?? cota.resetAt ?? cota.resetsAt ?? cota.resets_at ?? cota.reinicia_em);
  const planoBruto =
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
    plan: String(planoBruto).slice(0, 80),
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

/**
 * Varredura recursiva genérica de JSON para localizar cota/uso/créditos/plano/reset
 * sem quebrar no primeiro campo nem confundir paginação comum.
 */
export function extrairCotaDeObjetoMuse(raiz, opts = {}) {
  if (!raiz || typeof raiz !== 'object') return null;

  const RE_CHAVE_SENSIVEL = /^(?:password|senha|secret|segredo|token|cookie|cookies|authorization|api_?key|session|messages|mensagens|threads|history)$/i;
  const RE_CTX_COTA = /(?:quota|usage|credit|credits|billing|subscription|plan|tier|allowance|reset|cota|uso|limite)/i;

  const extrairPlanoDeObj = (obj) => {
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
  };

  const extrairResetDeObj = (obj) => {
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
  };

  const extrairCamposLocais = (obj, chaveCaminho, ctx) => {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null;

    const sub = obj.subscription && typeof obj.subscription === 'object' && !Array.isArray(obj.subscription)
      ? obj.subscription
      : obj;
    const u = sub.usage && typeof sub.usage === 'object' && !Array.isArray(sub.usage) ? sub.usage : obj;

    const temContextoCota =
      RE_CTX_COTA.test(chaveCaminho) ||
      Object.keys(obj).some((k) => RE_CTX_COTA.test(k)) ||
      (sub !== obj && Boolean(sub.usage));

    let pctUsed = null;
    for (const fonte of [u, sub, obj]) {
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
        const v = lerNumeroFinito(fonte?.[k]);
        if (v !== null) {
          pctUsed = v;
          break;
        }
      }
      if (pctUsed !== null) break;
    }

    let pctRem = null;
    for (const fonte of [u, sub, obj]) {
      for (const k of [
        'percentRemaining',
        'percent_remaining',
        'remainingPercent',
        'remaining_percent',
        'restante_pct',
      ]) {
        const v = lerNumeroFinito(fonte?.[k]);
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
    for (const fonte of [u, obj]) {
      for (const k of chavesUsed) {
        const v = lerNumeroFinito(fonte?.[k]);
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
    for (const fonte of [u, obj]) {
      for (const k of chavesRem) {
        const v = lerNumeroFinito(fonte?.[k]);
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
    for (const fonte of [u, obj]) {
      for (const k of chavesLimit) {
        const v = lerNumeroFinito(fonte?.[k]);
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
        obj.unlimited === true ||
        obj.isUnlimited === true ||
        /^(?:UNLIMITED|UNMETERED)$/i.test(String(u?.state || u?.quotaStatus || obj.state || obj.quotaStatus || '')),
    );

    const sinalForte =
      pctUsed !== null ||
      pctRem !== null ||
      ilimitado ||
      (limit !== null && (used !== null || remaining !== null) && temContextoCota);

    if (!sinalForte) return null;

    const resetAt = extrairResetDeObj(u) ?? extrairResetDeObj(sub) ?? extrairResetDeObj(obj) ?? ctx.reset_at ?? null;
    const plan = extrairPlanoDeObj(sub) || extrairPlanoDeObj(obj) || extrairPlanoDeObj(u) || ctx.plan || '';
    const topup =
      lerNumeroFinito(sub.topupBalance ?? sub.topup_balance ?? obj.topupBalance ?? obj.topup_balance) ??
      ctx.topup_balance ??
      null;
    const subtitle =
      (typeof sub.statusSubtitle === 'string' && sub.statusSubtitle) ||
      (typeof obj.statusSubtitle === 'string' && obj.statusSubtitle) ||
      (typeof obj.status_subtitle === 'string' && obj.status_subtitle) ||
      ctx.status_subtitle ||
      '';

    const cota = normalizarCotaMuse(
      {
        percent_used: pctUsed,
        percentRemaining: pctRem,
        used,
        remaining,
        limit,
        unlimited: ilimitado,
        reset_at: resetAt,
        plan: plan || 'Meta Muse',
        topup_balance: topup,
        status_subtitle: subtitle,
      },
      opts.source || '',
    );
    if (!cota) return null;

    let pontuacao = 0;
    if (sub !== obj && sub.usage && typeof u.percentUsed === 'number') pontuacao += 10;
    if (pctUsed !== null) pontuacao += 5;
    if (pctRem !== null) pontuacao += 4;
    if (ilimitado) pontuacao += 4;
    if (used !== null && limit !== null) pontuacao += 3;
    if (remaining !== null) pontuacao += 2;
    if (resetAt !== null) pontuacao += 2;
    if (plan) pontuacao += 2;
    if (topup !== null) pontuacao += 1;

    return { cota, pontuacao };
  };

  const visitados = new Set();
  const fila = [{ val: raiz, prof: 0, chave: '', ctx: { plan: '', reset_at: null, topup_balance: null, status_subtitle: '' } }];
  let nosVisitados = 0;
  let melhor = null;

  while (fila.length > 0 && nosVisitados < 2500) {
    const { val, prof, chave, ctx } = fila.shift();
    if (!val || typeof val !== 'object') continue;
    if (visitados.has(val)) continue;
    visitados.add(val);
    nosVisitados += 1;

    if (Array.isArray(val)) {
      if (prof < 14) {
        for (let i = 0; i < val.length && i < 300; i += 1) {
          const item = val[i];
          if (item && typeof item === 'object') {
            fila.push({ val: item, prof: prof + 1, chave, ctx });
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

    const candidato = extrairCamposLocais(val, chave, proxCtx);
    if (candidato && (!melhor || candidato.pontuacao > melhor.pontuacao)) {
      melhor = candidato;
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

/**
 * Normaliza um objeto de cota capturado da sessão RSC/JSON/Flight da Muse AI.
 * Retorna `null` se não houver dados válidos de uso ou plano ilimitado.
 */
export function extrairCotaDeTextoMuse(texto, opts = {}) {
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
      const achado = extrairCotaDeObjetoMuse(JSON.parse(limpo), opts);
      if (achado) return achado;
    } catch {
      // tenta linhas RSC abaixo
    }
  }

  for (const linha of limpo.split(/\r?\n/)) {
    const idx = linha.indexOf(':');
    if (idx <= 0) continue;
    const prefixo = linha.slice(0, idx).trim();
    if (!/^[0-9a-f]+$/i.test(prefixo)) continue;
    let corpo = linha.slice(idx + 1).trim();
    if (!corpo.startsWith('{') && !corpo.startsWith('[')) {
      const posObj = corpo.search(/[\[{]/);
      if (posObj < 0 || posObj > 6) continue;
      corpo = corpo.slice(posObj);
    }
    try {
      const achado = extrairCotaDeObjetoMuse(JSON.parse(corpo), opts);
      if (achado) return achado;
    } catch {
      // ignora linhas não JSON
    }
  }
  return null;
}

/**
 * Extrai cota de payloads Next.js App Router (`self.__next_f`) e textos de scripts inline.
 */
export function extrairCotaDeNextFlightMuse(nextF, scriptsTextos = []) {
  const analisarChunkString = (str) => {
    if (typeof str !== 'string' || str.length < 10) return null;
    const direto = extrairCotaDeTextoMuse(str, { source: 'next_f' });
    if (direto) return direto;
    return null;
  };

  if (Array.isArray(nextF)) {
    const acum = [];
    for (const item of nextF) {
      if (typeof item === 'string') {
        const achado = analisarChunkString(item);
        if (achado) return achado;
        acum.push(item);
      } else if (Array.isArray(item)) {
        for (const parte of item) {
          if (typeof parte === 'string') {
            const achado = analisarChunkString(parte);
            if (achado) return achado;
            acum.push(parte);
          } else if (parte && typeof parte === 'object') {
            const achadoObj = extrairCotaDeObjetoMuse(parte, { source: 'next_f' });
            if (achadoObj) return achadoObj;
          }
        }
      } else if (item && typeof item === 'object') {
        const achadoObj = extrairCotaDeObjetoMuse(item, { source: 'next_f' });
        if (achadoObj) return achadoObj;
      }
    }
    if (acum.length > 0) {
      const combinado = analisarChunkString(acum.join('\n').slice(0, 500_000));
      if (combinado) return combinado;
    }
  }

  for (const scriptTxt of Array.isArray(scriptsTextos) ? scriptsTextos : []) {
    if (typeof scriptTxt !== 'string' || scriptTxt.length < 15 || scriptTxt.length > 600_000) continue;
    const direto = extrairCotaDeTextoMuse(scriptTxt, { source: 'next_f' });
    if (direto) return direto;

    const pushRe = /__next_f[^;]{0,80}\.push\(\s*\[\s*\d+\s*,\s*("(?:\\.|[^"\\])*")\s*\]\s*\)/g;
    let m;
    const partes = [];
    while ((m = pushRe.exec(scriptTxt)) !== null) {
      try {
        const decodificado = JSON.parse(m[1]);
        if (typeof decodificado === 'string') {
          const achado = analisarChunkString(decodificado);
          if (achado) return achado;
          partes.push(decodificado);
        }
      } catch {
        // ignora literal malformado
      }
    }
    if (partes.length > 0) {
      const combinado = analisarChunkString(partes.join('\n').slice(0, 500_000));
      if (combinado) return combinado;
    }
  }

  return null;
}

/**
 * Fallback seguro de extração no DOM visível (somente números e rótulos estruturados de cota).
 * Nunca acessa cookies, inputs, tokens ou conteúdo privado.
 */
export function extrairCotaDoDomMuse(doc) {
  if (!doc || typeof doc !== 'object') return null;

  const RE_SEGREDO = /(?:orqchrome:|bearer\s+[a-z0-9._-]{8,}|cookie|token|password|secret|@)/i;
  const sanitizarLabel = (txt, max = 80) => {
    const limpo = String(txt || '').replace(/\s+/g, ' ').trim();
    if (!limpo || RE_SEGREDO.test(limpo)) return '';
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

  const parsearNumero = (s) => {
    const n = Number(String(s || '').replace(/\s+/g, '').replace(',', '.'));
    return Number.isFinite(n) ? n : null;
  };

  const analisarTextoEstrutura = (textoCru, contexto = '') => {
    const linhas = String(textoCru || '')
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length >= 3 && l.length <= 160 && !RE_SEGREDO.test(l));

    let planoAchado = extrairPlanoTexto(contexto) || extrairPlanoTexto(textoCru);
    let resetAchado = extrairResetTexto(contexto) || extrairResetTexto(textoCru);

    for (const linha of linhas) {
      if (!planoAchado) planoAchado = extrairPlanoTexto(linha);
      if (!resetAchado) resetAchado = extrairResetTexto(linha);

      const mPctUsado = /(\d+(?:[.,]\d+)?)\s*%\s*(?:used|usado|usados|utilizado|of\s+(?:weekly|monthly|daily)?\s*limit|do\s+limite)/i.exec(
        linha,
      );
      if (mPctUsado) {
        const val = parsearNumero(mPctUsado[1]);
        if (val !== null && val >= 0 && val <= 100) {
          return normalizarCotaMuse(
            { percent_used: val, plan: planoAchado || 'Meta Muse', status_subtitle: resetAchado },
            'dom',
          );
        }
      }

      const mPctRest = /(\d+(?:[.,]\d+)?)\s*%\s*(?:remaining|restante|restantes|left|livre|dispon[ií]vel)/i.exec(linha);
      if (mPctRest) {
        const val = parsearNumero(mPctRest[1]);
        if (val !== null && val >= 0 && val <= 100) {
          return normalizarCotaMuse(
            { percent_used: 100 - val, plan: planoAchado || 'Meta Muse', status_subtitle: resetAchado },
            'dom',
          );
        }
      }

      const mLabelPct = /(?:usage|uso|quota|cota|credits?|cr[eé]ditos?|limit|limite)\D{0,28}(\d+(?:[.,]\d+)?)\s*%/i.exec(linha);
      if (mLabelPct) {
        const val = parsearNumero(mLabelPct[1]);
        if (val !== null && val >= 0 && val <= 100) {
          const ehRestante = /\b(?:remaining|restante|left|livre|dispon[ií]vel)\b/i.test(linha);
          return normalizarCotaMuse(
            {
              percent_used: ehRestante ? 100 - val : val,
              plan: planoAchado || 'Meta Muse',
              status_subtitle: resetAchado,
            },
            'dom',
          );
        }
      }

      const mFracao = /(\d+(?:[.,]\d+)?)\s*(?:\/|of|de)\s*(\d+(?:[.,]\d+)?)\s*(?:credits?|cr[eé]ditos?|messages?|mensagens?|prompts?|requests?)/i.exec(
        linha,
      ) ||
        /(?:usage|uso|quota|cota|credits?|cr[eé]ditos?)\D{0,24}(\d+(?:[.,]\d+)?)\s*(?:\/|of|de)\s*(\d+(?:[.,]\d+)?)/i.exec(
          linha,
        );
      if (mFracao) {
        const usado = parsearNumero(mFracao[1]);
        const limite = parsearNumero(mFracao[2]);
        if (usado !== null && limite !== null && limite > 0 && usado >= 0 && usado <= limite * 2) {
          return normalizarCotaMuse(
            {
              used: usado,
              limit: limite,
              remaining: Math.max(0, limite - usado),
              plan: planoAchado || 'Meta Muse',
              status_subtitle: resetAchado,
            },
            'dom',
          );
        }
      }

      if (/(?:quota|cota|usage|uso|credits?|cr[eé]ditos?|plan|plano)/i.test(linha) && /\b(?:unlimited|ilimitad[oa])\b/i.test(linha)) {
        return normalizarCotaMuse(
          { unlimited: true, percent_used: 0, plan: planoAchado || 'Meta Muse', status_subtitle: resetAchado },
          'dom',
        );
      }
    }
    return null;
  };

  if (typeof doc.querySelectorAll === 'function') {
    const seletores =
      '[data-testid*="quota" i], [data-testid*="usage" i], [data-testid*="credit" i], [data-testid*="billing" i], [data-testid*="plan" i], [aria-label*="quota" i], [aria-label*="usage" i], [aria-label*="credit" i], [role="progressbar"], progress';
    const elementos = Array.from(doc.querySelectorAll(seletores)).slice(0, 40);
    for (const el of elementos) {
      const aria = el.getAttribute?.('aria-label') || '';
      const paiTxt = el.parentElement?.textContent || '';
      const textoEl = el.textContent || '';
      const combinado = [aria, textoEl, paiTxt].filter(Boolean).join('\n').slice(0, 800);

      const isProgress =
        el.tagName === 'PROGRESS' || el.getAttribute?.('role') === 'progressbar' || el.hasAttribute?.('aria-valuenow');
      if (isProgress && /(?:quota|cota|usage|uso|credit|cr[eé]dito|limit|limite)/i.test(combinado)) {
        const val = parsearNumero(el.getAttribute?.('aria-valuenow') ?? el.value);
        const max = parsearNumero(el.getAttribute?.('aria-valuemax') ?? el.max ?? 100) || 100;
        if (val !== null && max > 0 && val >= 0) {
          const pct = (val / max) * 100;
          const ehRestante = /\b(?:remaining|restante|left|livre)\b/i.test(combinado);
          return normalizarCotaMuse(
            {
              percent_used: ehRestante ? 100 - pct : pct,
              plan: extrairPlanoTexto(combinado) || 'Meta Muse',
              status_subtitle: extrairResetTexto(combinado),
            },
            'dom',
          );
        }
      }

      const achadoEl = analisarTextoEstrutura(combinado, paiTxt);
      if (achadoEl) return achadoEl;
    }

    for (const contSel of ['aside', 'nav', 'header']) {
      for (const el of Array.from(doc.querySelectorAll(contSel)).slice(0, 6)) {
        const achado = analisarTextoEstrutura(String(el.innerText || el.textContent || '').slice(0, 6000));
        if (achado) return achado;
      }
    }
  }

  const corpoTxt = String(doc.body?.innerText || doc.body?.textContent || '').slice(0, 40_000);
  if (corpoTxt) {
    return analisarTextoEstrutura(corpoTxt);
  }
  return null;
}

// ============================================================================
// Funções estáticas autocontidas para injeção via chrome.scripting.executeScript
// ============================================================================

/**
 * Função autocontida injetada em `world: 'MAIN'` como fallback quando `tabs.sendMessage`
 * falha (ex.: aba aberta antes da recarga da extensão). Extrai cota de cache, Next.js
 * (`__NEXT_DATA__`, `__next_f`) ou DOM visível com segurança.
 */
export function fnMuseExtrairCotaMain() {
  const CHAVE_PONTE = '__corppaneMusePonteV1';
  const ATTR_COTA = 'corppaneMuseCota';
  const RE_CHAVE_SENSIVEL = /^(?:password|senha|secret|segredo|token|cookie|cookies|authorization|api_?key|session|messages|mensagens|threads|history)$/i;
  const RE_CTX_COTA = /(?:quota|usage|credit|credits|billing|subscription|plan|tier|allowance|reset|cota|uso|limite)/i;

  function lerNum(v) {
    if (typeof v === 'number' && Number.isFinite(v)) return v;
    if (typeof v === 'string' && /^-?\d+(?:[.,]\d+)?$/.test(v.trim())) {
      const n = Number(v.trim().replace(',', '.'));
      if (Number.isFinite(n)) return n;
    }
    return null;
  }

  function parsearReset(v) {
    if (typeof v === 'number' && Number.isFinite(v) && v > 0) {
      return v > 1e12 ? Math.round(v) : Math.round(v * 1000);
    }
    if (typeof v === 'string' && v.trim()) {
      const b = v.trim();
      if (/^\d{10,13}$/.test(b)) {
        const n = Number(b);
        return n > 1e12 ? Math.round(n) : Math.round(n * 1000);
      }
      const ms = Date.parse(b);
      if (Number.isFinite(ms) && ms > 0) return Math.round(ms);
    }
    return null;
  }

  function normalizar(c, fonte) {
    if (!c || typeof c !== 'object' || Array.isArray(c)) return null;
    const ilimitado = Boolean(
      c.unlimited === true ||
        c.isUnlimited === true ||
        /^(?:UNLIMITED|UNMETERED)$/i.test(String(c.state || c.quotaStatus || '')),
    );
    let usado = lerNum(c.used ?? c.creditsUsed ?? c.credits_used);
    const limite = lerNum(c.limit ?? c.quota ?? c.creditLimit ?? c.credit_limit ?? c.total);
    let restante = lerNum(c.remaining ?? c.creditsRemaining ?? c.credits_remaining ?? c.remainingCredits);
    let pct = lerNum(c.percent_used ?? c.percentUsed ?? c.usado_pct ?? c.usagePercent ?? c.usage_percent);
    const pctRest = lerNum(c.restante_pct ?? c.percentRemaining ?? c.percent_remaining ?? c.remainingPercent);
    if (pct === null && pctRest !== null) pct = 100 - Math.max(0, Math.min(100, pctRest));
    if (pct === null && limite !== null && limite > 0) {
      if (usado !== null) pct = (usado / limite) * 100;
      else if (restante !== null) pct = ((limite - restante) / limite) * 100;
    }
    if (usado === null && limite !== null && restante !== null) usado = Math.max(0, limite - restante);
    if (restante === null && limite !== null && usado !== null) restante = Math.max(0, limite - usado);
    if (pct === null && !ilimitado) return null;
    const out = {
      percent_used: ilimitado ? 0 : Math.max(0, Math.min(100, Math.round(pct * 10) / 10)),
      unlimited: ilimitado,
      reset_at: parsearReset(c.reset_at ?? c.resetAt ?? c.resetsAt ?? c.resets_at),
      plan: String(c.plan || c.plano || 'Meta Muse').slice(0, 80),
      topup_balance: lerNum(c.topup_balance ?? c.topupBalance),
      status_subtitle: typeof (c.status_subtitle ?? c.statusSubtitle) === 'string'
        ? String(c.status_subtitle ?? c.statusSubtitle).slice(0, 160)
        : '',
      captured_at: Number(c.captured_at ?? c.capturedAt ?? Date.now()),
    };
    if (usado !== null && usado >= 0) out.used = Math.round(usado * 100) / 100;
    if (restante !== null && restante >= 0) out.remaining = Math.round(restante * 100) / 100;
    if (limite !== null && limite > 0) out.limit = Math.round(limite * 100) / 100;
    if (c.source || fonte) out.source = String(c.source || fonte).slice(0, 32);
    return out;
  }

  function varrerObjeto(raiz, fonte) {
    if (!raiz || typeof raiz !== 'object') return null;
    const visitados = new Set();
    const fila = [{ val: raiz, prof: 0, chave: '', plan: '', reset: null }];
    let nos = 0;
    let melhor = null;
    while (fila.length > 0 && nos < 2000) {
      const { val, prof, chave, plan, reset } = fila.shift();
      if (!val || typeof val !== 'object' || visitados.has(val)) continue;
      visitados.add(val);
      nos += 1;
      if (Array.isArray(val)) {
        if (prof < 14) {
          for (let i = 0; i < val.length && i < 250; i += 1) {
            if (val[i] && typeof val[i] === 'object') fila.push({ val: val[i], prof: prof + 1, chave, plan, reset });
          }
        }
        continue;
      }
      const sub = val.subscription && typeof val.subscription === 'object' && !Array.isArray(val.subscription)
        ? val.subscription
        : val;
      const u = sub.usage && typeof sub.usage === 'object' && !Array.isArray(sub.usage) ? sub.usage : val;
      const planLocal =
        (sub.tier && typeof sub.tier.name === 'string' && sub.tier.name.trim()) ||
        (typeof sub.usageRowLabel === 'string' && sub.usageRowLabel.replace(/\s+plan$/i, '').trim()) ||
        (typeof val.plan === 'string' && val.plan.trim()) ||
        (typeof val.planName === 'string' && val.planName.trim()) ||
        plan;
      const resetLocal =
        parsearReset(u.resetsAt ?? u.resetAt ?? u.reset_at ?? val.resetsAt ?? val.resetAt ?? val.reset_at) ?? reset;
      const temCtx = RE_CTX_COTA.test(chave) || Object.keys(val).some((k) => RE_CTX_COTA.test(k)) || sub !== val;
      const pctUsed = lerNum(u.percentUsed ?? u.percent_used ?? val.percentUsed ?? val.percent_used ?? val.usagePercent);
      const pctRem = lerNum(u.percentRemaining ?? u.percent_remaining ?? val.percentRemaining);
      const used = temCtx ? lerNum(u.used ?? val.used ?? val.creditsUsed ?? val.credits_used) : lerNum(val.creditsUsed ?? val.credits_used);
      const rem = temCtx ? lerNum(u.remaining ?? val.remaining ?? val.creditsRemaining ?? val.credits_remaining) : lerNum(val.creditsRemaining ?? val.credits_remaining);
      const lim = temCtx ? lerNum(u.limit ?? val.limit ?? val.quota ?? val.creditLimit ?? val.credit_limit ?? val.total) : lerNum(val.creditLimit ?? val.credit_limit ?? val.totalCredits);
      const ilim = Boolean(u.unlimited === true || val.unlimited === true || /^(?:UNLIMITED|UNMETERED)$/i.test(String(u.state || u.quotaStatus || '')));

      if (pctUsed !== null || pctRem !== null || ilim || (lim !== null && lim > 0 && (used !== null || rem !== null) && temCtx)) {
        const cand = normalizar(
          {
            percentUsed: pctUsed,
            percentRemaining: pctRem,
            used,
            remaining: rem,
            limit: lim,
            unlimited: ilim,
            reset_at: resetLocal,
            plan: planLocal || (sub.subscriptionType === 'FREE' ? 'Muse Free' : 'Meta Muse'),
            topupBalance: lerNum(sub.topupBalance ?? val.topupBalance),
            statusSubtitle: sub.statusSubtitle ?? val.statusSubtitle,
          },
          fonte,
        );
        if (cand) {
          const score = (sub !== val ? 10 : 0) + (pctUsed !== null ? 5 : 0) + (resetLocal ? 2 : 0) + (planLocal ? 2 : 0);
          if (!melhor || score > melhor.score) melhor = { cota: cand, score };
        }
      }
      if (prof < 14) {
        for (const [k, filho] of Object.entries(val)) {
          if (!RE_CHAVE_SENSIVEL.test(k) && filho && typeof filho === 'object') {
            fila.push({ val: filho, prof: prof + 1, chave: k, plan: planLocal, reset: resetLocal });
          }
        }
      }
    }
    return melhor ? melhor.cota : null;
  }

  function parsearTexto(txt, fonte) {
    if (typeof txt !== 'string' || txt.length < 10 || txt.length > 600_000) return null;
    const l = txt.trim();
    if (l.startsWith('{') || l.startsWith('[')) {
      try {
        const r = varrerObjeto(JSON.parse(l), fonte);
        if (r) return r;
      } catch {
        // segue para linhas RSC
      }
    }
    for (const linha of l.split(/\r?\n/)) {
      const idx = linha.indexOf(':');
      if (idx <= 0 || !/^[0-9a-f]+$/i.test(linha.slice(0, idx).trim())) continue;
      let corpo = linha.slice(idx + 1).trim();
      if (!corpo.startsWith('{') && !corpo.startsWith('[')) {
        const p = corpo.search(/[\[{]/);
        if (p < 0 || p > 6) continue;
        corpo = corpo.slice(p);
      }
      try {
        const r = varrerObjeto(JSON.parse(corpo), fonte);
        if (r) return r;
      } catch {
        // ignora
      }
    }
    return null;
  }

  async function executar() {
    const ponte = window[CHAVE_PONTE];
    if (ponte && typeof ponte.extrairCotaCompleta === 'function') {
      try {
        const completa = await Promise.race([
          ponte.extrairCotaCompleta(),
          new Promise((r) => setTimeout(() => r(null), 1400)),
        ]);
        const norm = normalizar(completa, completa?.source || 'rsc');
        if (norm) return norm;
      } catch {
        // segue para os demais caminhos
      }
    }
    if (ponte && typeof ponte.atualizarCotaAgora === 'function') {
      try {
        const fresca = await Promise.race([
          ponte.atualizarCotaAgora(),
          new Promise((r) => setTimeout(() => r(null), 1200)),
        ]);
        const norm = normalizar(fresca, 'rsc');
        if (norm) return norm;
      } catch {
        // segue
      }
    }

    if (window.__NEXT_DATA__) {
      const nd = varrerObjeto(window.__NEXT_DATA__, 'next_data');
      if (nd) return nd;
    }

    if (Array.isArray(self.__next_f)) {
      for (const item of self.__next_f) {
        if (typeof item === 'string') {
          const r = parsearTexto(item, 'next_f');
          if (r) return r;
        } else if (Array.isArray(item)) {
          for (const p of item) {
            if (typeof p === 'string') {
              const r = parsearTexto(p, 'next_f');
              if (r) return r;
            } else if (p && typeof p === 'object') {
              const r = varrerObjeto(p, 'next_f');
              if (r) return r;
            }
          }
        }
      }
    }

    for (const sc of Array.from(document.querySelectorAll('script:not([src])')).slice(0, 60)) {
      const t = sc.textContent || '';
      if (!/(?:__next_f|__NEXT_DATA__|percentUsed|quotaStatus|creditsRemaining|creditsUsed|resetsAt|subscription)/i.test(t)) continue;
      const rDireto = parsearTexto(t, 'next_f');
      if (rDireto) return rDireto;
      const rePush = /__next_f\.push\(\s*\[\s*\d+\s*,\s*("(?:\\.|[^"\\])*")\s*\]\s*\)/g;
      let m;
      while ((m = rePush.exec(t)) !== null) {
        try {
          const dec = JSON.parse(m[1]);
          if (typeof dec === 'string') {
            const r = parsearTexto(dec, 'next_f');
            if (r) return r;
          }
        } catch {
          // ignora
        }
      }
    }

    if (ponte?.cota) {
      const c = normalizar(ponte.cota, 'cache');
      if (c) return c;
    }

    const rawDataset = document.documentElement?.dataset?.[ATTR_COTA];
    if (rawDataset) {
      try {
        const c = normalizar(JSON.parse(rawDataset), 'cache');
        if (c) return c;
      } catch {
        // ignora
      }
    }

    // Fallback DOM visível seguro
    const RE_SEGREDO = /(?:orqchrome:|bearer\s+[a-z0-9._-]{8,}|cookie|token|password|secret|@)/i;
    const linhas = String(document.body?.innerText || '')
      .slice(0, 40_000)
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length >= 3 && l.length <= 160 && !RE_SEGREDO.test(l));
    for (const linha of linhas) {
      const mUsado = /(\d+(?:[.,]\d+)?)\s*%\s*(?:used|usado|usados|utilizado|of\s+(?:weekly|monthly|daily)?\s*limit|do\s+limite)/i.exec(linha);
      if (mUsado) return normalizar({ percent_used: Number(mUsado[1].replace(',', '.')) }, 'dom');
      const mRest = /(\d+(?:[.,]\d+)?)\s*%\s*(?:remaining|restante|restantes|left|livre|dispon[ií]vel)/i.exec(linha);
      if (mRest) return normalizar({ percent_used: 100 - Number(mRest[1].replace(',', '.')) }, 'dom');
      const mFrac = /(\d+(?:[.,]\d+)?)\s*(?:\/|of|de)\s*(\d+(?:[.,]\d+)?)\s*(?:credits?|cr[eé]ditos?|messages?|mensagens?|prompts?|requests?)/i.exec(linha);
      if (mFrac) return normalizar({ used: Number(mFrac[1].replace(',', '.')), limit: Number(mFrac[2].replace(',', '.')) }, 'dom');
    }

    // Fallback final: leitura GET same-origin da home muse.ai para extrair __next_f atualizado
    const origem = typeof location !== 'undefined' ? String(location.origin || '') : '';
    if (typeof window.fetch === 'function' && /^https:\/\/(?:[^/]+\.)?muse\.ai$/i.test(origem)) {
      try {
        const resp = await Promise.race([
          window.fetch(`${origem}/`, {
            method: 'GET',
            credentials: 'include',
            headers: { accept: 'text/html,application/xhtml+xml' },
          }),
          new Promise((r) => setTimeout(() => r(null), 1200)),
        ]);
        if (resp && resp.ok) {
          const html = await Promise.race([
            resp.text(),
            new Promise((r) => setTimeout(() => r(''), 1200)),
          ]);
          const fatia = typeof html === 'string' && html.length > 600_000 ? html.slice(0, 600_000) : String(html || '');
          const rePush = /__next_f\.push\(\[\d+,\s*("(?:\\.|[^"\\])*")\]\)/g;
          let m;
          while ((m = rePush.exec(fatia)) !== null) {
            try {
              const dec = JSON.parse(m[1]);
              if (typeof dec === 'string') {
                const r = parsearTexto(dec, 'next_f');
                if (r) return r;
              }
            } catch {
              // ignora chunk inválido
            }
          }
          const rDireto = parsearTexto(fatia, 'next_f');
          if (rDireto) return rDireto;
        }
      } catch {
        // falha silenciosa
      }
    }
    return null;
  }

  return executar().then((cota) => {
    const semCapturaInicial = !window[CHAVE_PONTE]?.cabecalhos?.actionId;
    if (cota) {
      if (window[CHAVE_PONTE]) window[CHAVE_PONTE].cota = cota;
      try {
        document.documentElement.dataset[ATTR_COTA] = JSON.stringify(cota);
      } catch {
        // ignora
      }
    }
    return { ok: Boolean(cota), cota: cota || null, sem_captura_inicial: semCapturaInicial };
  });
}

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
      versaoPonte: 1,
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
  if (forcarAtualizacaoCota) {
    const fnCota =
      typeof ponte.extrairCotaCompleta === 'function'
        ? () => ponte.extrairCotaCompleta()
        : typeof ponte.atualizarCotaAgora === 'function'
          ? () => ponte.atualizarCotaAgora()
          : null;
    if (fnCota) {
      return fnCota().then((cota) => ({
        instalada: true,
        carimbados: totalCarimbados,
        cota: cota || ponte.cota || null,
      }));
    }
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

  const extrairCabecalhoAcaoCartao = (card, primario) => {
    const partes = [];
    const aria = card.getAttribute('aria-label');
    if (aria) partes.push(aria);
    const cabecalho = card.querySelector('[data-testid="approval-panel-header"]');
    if (cabecalho) {
      partes.push(cabecalho.textContent || '');
    } else {
      const h = card.querySelector('h1, h2, h3, h4, strong');
      if (h) partes.push(h.textContent || '');
    }
    if (primario?.textContent) partes.push(primario.textContent);
    return partes.join(' ').replace(/\s+/g, ' ').trim();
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
      const texto = String(card.textContent || '').replace(/\s+/g, ' ').trim();
      const aria = String(card.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim();
      const textoAcao = [aria, texto].filter(Boolean).join(' ').replace(/\s+/g, ' ').trim();
      const cabecalhoAcao = extrairCabecalhoAcaoCartao(card, primario);
      return {
        indice,
        titulo: titulo || 'Solicitação na Meta Muse AI',
        texto,
        texto_acao: textoAcao || texto,
        cabecalho_acao: cabecalhoAcao || titulo,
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
export async function fnMuseAbrirConversa(conversaId, tituloAlvo) {
  window.dispatchEvent(new CustomEvent('corppane-muse:carimbar'));
  const norm = (s) =>
    String(s || '')
      .normalize('NFKD')
      .replace(/[\u0300-\u036f\u200B-\u200D\uFEFF]/g, '')
      .replace(/\s+/g, ' ')
      .trim()
      .toLowerCase();
  const idBusca = String(conversaId || '').trim().toLowerCase();
  const titBusca = norm(tituloAlvo);
  if (!idBusca && !titBusca) {
    return { ok: false, erro: 'Informe conversa_id ou titulo para abrir uma conversa na Muse AI.' };
  }

  const lerAtiva = () => {
    const rowsAtuais = Array.from(document.querySelectorAll('[data-testid="hatch-thread-row"]'));
    const ativaRow = rowsAtuais.find((r) => {
      const cls = String(r.className || '');
      return (
        /(?:^|\s)bg-fill-secondary-elevated(?:\/|\s|$)/.test(cls) ||
        r.getAttribute('aria-current') === 'page' ||
        r.getAttribute('aria-selected') === 'true' ||
        r.getAttribute('data-active') === 'true' ||
        Boolean(r.querySelector('[aria-current="page"], [aria-selected="true"]'))
      );
    });
    if (!ativaRow) return { id: '', titulo: '' };
    const span = ativaRow.querySelector('span[title]');
    return {
      id: String(ativaRow.dataset.museThreadId || '').trim(),
      titulo: String(span?.getAttribute('title') || span?.textContent || ativaRow.textContent || '')
        .replace(/\s+/g, ' ')
        .trim(),
    };
  };

  const dispararCliqueSeguro = (el) => {
    if (!el) return;
    const rect = typeof el.getBoundingClientRect === 'function' ? el.getBoundingClientRect() : null;
    const opts = {
      bubbles: true,
      cancelable: true,
      button: 0,
      buttons: 1,
      ...(rect ? { clientX: rect.left + rect.width / 2, clientY: rect.top + rect.height / 2 } : {}),
    };
    if (typeof PointerEvent === 'function') {
      el.dispatchEvent(new PointerEvent('pointerdown', { ...opts, pointerType: 'mouse' }));
    }
    el.dispatchEvent(new MouseEvent('mousedown', opts));
    if (typeof PointerEvent === 'function') {
      el.dispatchEvent(new PointerEvent('pointerup', { ...opts, pointerType: 'mouse' }));
    }
    el.dispatchEvent(new MouseEvent('mouseup', opts));
    if (typeof el.click === 'function') el.click();
    else el.dispatchEvent(new MouseEvent('click', opts));
  };

  const rows = Array.from(document.querySelectorAll('[data-testid="hatch-thread-row"]'));
  let alvo = null;
  let parcial = null;
  for (const row of rows) {
    const id = String(row.dataset.museThreadId || '').trim().toLowerCase();
    const spanTit = row.querySelector('span[title]');
    const tit = String(spanTit?.getAttribute('title') || spanTit?.textContent || row.textContent || '')
      .replace(/\s+/g, ' ')
      .trim();
    const titNorm = norm(tit);

    if (idBusca && id && id === idBusca) {
      alvo = { row, id: row.dataset.museThreadId || '', titulo: tit };
      break;
    }
    if (titBusca && titNorm === titBusca) {
      alvo = { row, id: row.dataset.museThreadId || '', titulo: tit };
      break;
    }
    if (!parcial && titBusca && titNorm.includes(titBusca)) {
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
  const urlAntes = String(location.href || '');
  // Nunca clicar em botões auxiliares internos da linha (menu "...", atribuir pasta etc.):
  // priorizar link real <a href>, depois o span[title] da conversa, ou a própria linha.
  const linkReal = escolhido.row.querySelector('a[href]');
  const spanTitulo = escolhido.row.querySelector('span[title]');
  const clicavel = linkReal || spanTitulo || escolhido.row;
  dispararCliqueSeguro(clicavel);

  const checarTroca = () => {
    const ativa = lerAtiva();
    const mesmoId = Boolean(escolhido.id && ativa.id && ativa.id.toLowerCase() === escolhido.id.toLowerCase());
    const mesmoTit = Boolean(escolhido.titulo && ativa.titulo && norm(ativa.titulo) === norm(escolhido.titulo));
    const urlMudou = String(location.href || '') !== urlAntes;
    return { ativa, trocou: mesmoId || mesmoTit || urlMudou };
  };

  let estadoTroca = checarTroca();
  for (let i = 0; i < 6 && !estadoTroca.trocou; i += 1) {
    if (i === 3 && clicavel !== escolhido.row) {
      dispararCliqueSeguro(escolhido.row);
    }
    await new Promise((r) => setTimeout(r, 55));
    estadoTroca = checarTroca();
  }

  return {
    ok: true,
    id: escolhido.id,
    titulo: escolhido.titulo.slice(0, 200),
    trocou: estadoTroca.trocou,
    conversa_ativa_titulo: estadoTroca.ativa.titulo.slice(0, 200),
  };
}

/** Inicia nova conversa paralela na Muse AI (`world: 'ISOLATED'`). */
export function fnMuseNovaConversa() {
  const btn =
    document.querySelector('[data-testid="hatch-chat-compose"]') ||
    document.querySelector(
      'button[aria-label*="New chat" i], button[aria-label*="Nova conversa" i], button[aria-label*="Conversa paralela" i], button[aria-label*="Parallel" i], button[aria-label*="Side chat" i]',
    );
  if (!btn) {
    return { ok: false, erro: 'Botão de nova conversa não encontrado na Meta Muse AI.' };
  }
  if (typeof btn.scrollIntoView === 'function') {
    btn.scrollIntoView({ block: 'center', behavior: 'instant' });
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
  const texto = String(card.textContent || '').replace(/\s+/g, ' ').trim();
  const partesCab = [];
  const aria = card.getAttribute('aria-label');
  if (aria) partesCab.push(aria);
  const cabecalho = card.querySelector('[data-testid="approval-panel-header"]');
  if (cabecalho) {
    partesCab.push(cabecalho.textContent || '');
  } else {
    const h = card.querySelector('h1, h2, h3, h4, strong');
    if (h) partesCab.push(h.textContent || '');
  }
  if (primario?.textContent) partesCab.push(primario.textContent);
  const cabecalhoAcao = partesCab.join(' ').replace(/\s+/g, ' ').trim();
  const textoAcao = [aria, texto].filter(Boolean).join(' ').replace(/\s+/g, ' ').trim();

  return {
    encontrado: true,
    total: cartoes.length,
    indice: idx,
    titulo: titulo || 'Solicitação na Meta Muse AI',
    texto,
    texto_acao: textoAcao || texto,
    cabecalho_acao: cabecalhoAcao || titulo,
    botao_primario: String(primario?.textContent || '').trim().slice(0, 80),
    desabilitado: Boolean(!primario || primario.disabled),
  };
}

/**
 * Executa clique de aprovação ou recusa no cartão, conferindo anti-TOCTOU contra `textoEsperado`.
 * Por padrão aciona apenas o botão primário de uso único; `tentarSemprePermitir` (opt-in explícito)
 * só é permitido em cartões `'leitura'` e revalida o cartão após a abertura do menu.
 */
export async function fnMuseClicarAprovacao(indiceAlvo, modoAcao, textoEsperado, tentarSemprePermitir = false) {
  const visivel = (el) => {
    if (!el || !el.isConnected) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  const ehTextoSomenteLeitura = (bruto) => {
    const norm = String(bruto || '')
      .normalize('NFKD')
      .replace(/[\u0300-\u036f\u200B-\u200D\uFEFF]/g, '')
      .replace(/\s+/g, ' ')
      .trim();
    if (norm.length < 3) return false;
    const rePii =
      /(?:\b\d{3}\.\d{3}\.\d{3}-\d{2}\b|\bcpf\s*[:#-]?\s*\d{11}\b|-----BEGIN\s+[A-Z0-9 ]*PRIVATE\s+KEY-----|\bsk_(?:live|test)_[a-z0-9]{16,}\b|\bsk-ant-[a-z0-9_-]{16,}\b|\bgh[pousr]_[a-zA-Z0-9]{20,}\b|\bAIza[0-9A-Za-z_-]{30,}\b)/i;
    const reBloq =
      /(?:\b(?:checkout|payment|payments|pay|paying|paid|purchase|purchases|purchasing|buy|buying|billing|invoice|invoices|wire|subscription|subscriptions|subscribe|subscribing|assinar|assinando|assinatura|upgrade|upgrading|renew|renewal|renewing|renovar|renovacao|trial|plan|plano|stripe|paypal|boleto|ted|pix|wallet|carteira|charge|charging|charged|cobrar|cobranca|cobrando|refund|reembolso|reembolsar|credit\s+card|debit\s+card|cartao(?:\s+de\s+(?:credito|debito))?|pagar|pagando|pagamento|compra|comprar|comprando|fatura|transferir|transferindo|transferencia|(?:delete|deactivate|terminate|remove|cancel|close)\s+(?:my\s+|the\s+|this\s+|your\s+)?(?:account|workspace|org|organization)|(?:excluir|apagar|desativar|cancelar|remover|encerrar)\s+(?:a\s+|esta\s+|minha\s+|sua\s+)?(?:conta|workspace|organizacao))\b|(?:r\$|\$|€|£)\s*\d|\b\d+(?:[.,]\d+)?\s*(?:usd|brl|reais)\b|\busd\b)/i;
    const reEsc =
      /\b(?:delete|remove|unsend|cancel|send|post|publish|submit|create|update|edit|write|save|deploy|merge|push|install|exec|execute|run|shell|bash|grant|invite|share|upload|modify|revoke|reply|comment|forward|archive|mute|block|follow|unfollow|like|react|excluir|apagar|remover|cancelar|desfazer|anular|recolher|enviar|envio|publicar|postar|editar|alterar|criar|atualizar|gravar|salvar|convidar|compartilhar|conceder|revogar|executar|rodar|carregar|anexar|responder|comentar|encaminhar|arquivar|silenciar|bloquear|seguir|curtir|reagir)\b/i;
    const reLei =
      /\b(?:read|list|get|view|search|inspect|check|query|find|fetch|show|ler|listar|ver|buscar|consultar|inspecionar|verificar|pesquisar|resumir)\b/i;
    if (rePii.test(norm) || reBloq.test(norm) || reEsc.test(norm)) return false;
    return reLei.test(norm);
  };
  const confirmarDesmontagem = async (btnClicado) => {
    for (let i = 0; i < 6; i += 1) {
      await new Promise((r) => setTimeout(r, 70));
      if (!card.isConnected || !visivel(card)) return true;
      if (btnClicado && (!btnClicado.isConnected || btnClicado.disabled)) return true;
      const txtPos = String(card.textContent || '').replace(/\s+/g, ' ').trim();
      if (txtPos !== textoAtual) return true;
    }
    return false;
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

  const textoAtual = String(card.textContent || '').replace(/\s+/g, ' ').trim();
  const esperadoNorm = textoEsperado ? String(textoEsperado).replace(/\s+/g, ' ').trim() : '';
  if (esperadoNorm && textoAtual !== esperadoNorm) {
    return {
      ok: false,
      erro: 'O cartão de aprovação mudou antes da confirmação (abortado por segurança).',
    };
  }

  if (modoAcao === 'aprovar') {
    if (tentarSemprePermitir === true && ehTextoSomenteLeitura(textoAtual)) {
      const gatilhoMenu = card.querySelector('[aria-haspopup="menu"]');
      if (gatilhoMenu && visivel(gatilhoMenu) && !gatilhoMenu.disabled) {
        gatilhoMenu.dispatchEvent(
          new PointerEvent('pointerdown', { bubbles: true, button: 0, pointerType: 'mouse' }),
        );
        gatilhoMenu.click();
        await new Promise((r) => setTimeout(r, 140));
        const textoApos = String(card.textContent || '').replace(/\s+/g, ' ').trim();
        if (!card.isConnected || textoApos !== (esperadoNorm || textoAtual)) {
          document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
          return {
            ok: false,
            erro: 'O cartão de aprovação mudou antes da confirmação (abortado por segurança).',
          };
        }
        const reSempre = /always\s+allow|sempre\s+permitir|permitir\s+sempre/i;
        const itemSempre = Array.from(document.querySelectorAll('[role="menuitem"]')).find((el) =>
          reSempre.test(String(el.textContent || '')),
        );
        if (itemSempre && visivel(itemSempre)) {
          itemSempre.click();
          const desmontou = await confirmarDesmontagem(itemSempre);
          return {
            ok: true,
            acao_cartao: 'aprovado_sempre',
            rotulo: String(itemSempre.textContent || 'Sempre permitir').trim().slice(0, 80),
            desmontou,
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
    const desmontou = await confirmarDesmontagem(primario);
    return {
      ok: true,
      acao_cartao: 'aprovado',
      rotulo: String(primario.textContent || 'Permitir').trim().slice(0, 80),
      desmontou,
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
  const desmontou = await confirmarDesmontagem(btnRecusar);
  return {
    ok: true,
    acao_cartao: 'recusado',
    rotulo: String(btnRecusar.textContent || 'Recusar').trim().slice(0, 80),
    desmontou,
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
