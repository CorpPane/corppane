// Content script ISOLATED exclusivo de https://muse.ai/* (CorpPane Chrome v0.4.4).
// - Persiste cota semanal capturada pela ponte MAIN em chrome.storage.local (`muse_cota_cache`).
// - Motor de auto-aprovação opt-in em segundo plano (`muse_auto_aprovar`), respeitando
//   bloqueio duro de pagamentos/compras/exclusão de conta, política (`somente_leitura` |
//   `tudo_exceto_pagamento`), drenagem opcional de "Análise pendente" e "Sempre permitir".
// - Regras C7-29.4: zero sinks DOM, zero estilos inline, zero eval, zero mensagens de aba para SW.

(() => {
  'use strict';
  if (window.__corppaneMuseIsoladoV1) return;
  window.__corppaneMuseIsoladoV1 = true;

  const CHAVE_COTA = 'muse_cota_cache';
  const CHAVE_LOG = 'muse_aprovacoes_log';
  const CHAVES_CONFIG = [
    'pausada',
    'dominios_bloqueados',
    'muse_aprovacao',
    'muse_auto_aprovar',
    'muse_expandir_pendentes',
    'muse_preferir_sempre_permitir',
  ];

  const SELETOR_CARTAO =
    '[data-testid="hatch-inline-approval-card"]:not([data-hatch-background-approval-surface="true"])';
  const SELETOR_PRIMARIO = '[data-hatch-approval-primary-action="true"]';
  const SELETOR_PENDENTES_SECAO = 'section[data-pel-impression="status_pending_approvals_impression"]';
  const SELETOR_PENDENTE_RECOLHIDO =
    '[data-pel-impression="status_collapsed_approval_impression"] button[data-pel-click="status_approval_expand_click"][aria-expanded="false"]';

  const RE_BLOQUEIO_PAGAMENTO =
    /\b(?:checkout|payment|purchase|buy|pay|billing|invoice|wire|subscription|credit\s+card|debit\s+card|pagar|pagamento|compra|comprar|cart[aã]o|pix|cobrar|cobran[cç]a|fatura|transferir|transfer[eê]ncia|assinatura|delete\s+account|excluir\s+conta|apagar\s+conta|close\s+account|encerrar\s+conta)\b/i;
  const RE_ACAO_ESCRITA =
    /\b(?:delete|remove|send|post|publish|submit|create|update|edit|write|save|deploy|merge|push|install|exec|execute|run|shell|bash|grant|invite|share|upload|modify|revoke|excluir|apagar|remover|enviar|publicar|postar|editar|alterar|criar|atualizar|gravar|salvar|convidar|compartilhar|conceder|revogar|executar|rodar)\b/i;
  const RE_SEMPRE_PERMITIR = /always\s+allow|sempre\s+permitir|permitir\s+sempre/i;

  let prefs = {
    pausada: false,
    bloqueada: false,
    politica: 'perguntar',
    autoAprovar: false,
    expandirPendentes: false,
    preferirSemprePermitir: false,
  };

  const cartoesTratados = new WeakSet();
  const pendentesTentados = new WeakMap();
  let escaneando = false;
  let timerDebounce = null;
  let filaEscritaLog = Promise.resolve();

  function contextoValido() {
    try {
      return Boolean(chrome?.runtime?.id && chrome?.storage?.local);
    } catch {
      return false;
    }
  }

  function visivel(el) {
    if (!el || !el.isConnected) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  }

  function classificarTexto(textoCru) {
    const texto = String(textoCru || '').replace(/\s+/g, ' ').trim();
    if (RE_BLOQUEIO_PAGAMENTO.test(texto)) return 'bloqueado_pagamento';
    if (texto.length < 3 || RE_ACAO_ESCRITA.test(texto)) return 'escrita';
    return 'leitura';
  }

  function podeAutoAprovar(classificacao) {
    if (classificacao === 'bloqueado_pagamento') return false;
    if (prefs.politica === 'somente_leitura') return classificacao === 'leitura';
    if (prefs.politica === 'tudo_exceto_pagamento') {
      return classificacao === 'leitura' || classificacao === 'escrita';
    }
    return false;
  }

  function textoAcaoDoCartao(card, primario) {
    const partes = [];
    const aria = card.getAttribute('aria-label');
    if (aria) partes.push(aria);
    const cab = card.querySelector('[data-testid="approval-panel-header"]');
    if (cab) {
      partes.push(cab.textContent || '');
    } else {
      const clone = card.cloneNode(true);
      clone.querySelectorAll('[data-testid="hatch-approval-request-preview"]').forEach((el) => el.remove());
      partes.push(clone.textContent || '');
    }
    if (primario?.textContent) partes.push(primario.textContent);
    return partes.join(' ').replace(/\s+/g, ' ').trim().slice(0, 320);
  }

  function registrarAprovacaoNoStorage(titulo, acao, classificacao) {
    if (!contextoValido()) return Promise.resolve();
    filaEscritaLog = filaEscritaLog
      .then(async () => {
        const diaHoje = new Date().toISOString().slice(0, 10);
        const res = await chrome.storage.local.get([CHAVE_LOG]);
        const prev = res?.[CHAVE_LOG] && typeof res[CHAVE_LOG] === 'object' ? res[CHAVE_LOG] : {};
        const hojeBase = prev.data_dia === diaHoje && Number.isFinite(Number(prev.hoje)) ? Number(prev.hoje) : 0;
        const recentes = Array.isArray(prev.recentes) ? [...prev.recentes] : [];
        recentes.unshift({
          em: Date.now(),
          titulo: String(titulo || 'Solicitação na Meta Muse AI').slice(0, 96),
          acao: String(acao || 'Permitir').slice(0, 40),
          classificacao: String(classificacao || 'leitura').slice(0, 32),
          origem: 'auto',
        });
        await chrome.storage.local.set({
          [CHAVE_LOG]: {
            data_dia: diaHoje,
            hoje: hojeBase + 1,
            recentes: recentes.slice(0, 30),
          },
        });
      })
      .catch(() => {});
    return filaEscritaLog;
  }

  function salvarCotaCache(cota) {
    if (!contextoValido() || !cota || typeof cota !== 'object') return;
    chrome.storage.local.set({ [CHAVE_COTA]: cota }).catch(() => {});
  }

  async function carregarPreferencias() {
    if (!contextoValido()) return;
    try {
      const st = await chrome.storage.local.get(CHAVES_CONFIG);
      const bloqueados = Array.isArray(st.dominios_bloqueados) ? st.dominios_bloqueados : [];
      const museBloq = bloqueados.some((d) => {
        const dom = String(d || '').trim().toLowerCase();
        return dom === 'muse.ai' || 'muse.ai'.endsWith(`.${dom}`);
      });
      const pol =
        st.muse_aprovacao === 'somente_leitura' || st.muse_aprovacao === 'tudo_exceto_pagamento'
          ? st.muse_aprovacao
          : 'perguntar';
      prefs = {
        pausada: Boolean(st.pausada),
        bloqueada: museBloq,
        politica: pol,
        autoAprovar: Boolean(st.muse_auto_aprovar),
        expandirPendentes: Boolean(st.muse_expandir_pendentes),
        preferirSemprePermitir: Boolean(st.muse_preferir_sempre_permitir),
      };
    } catch {
      // ignora erro de leitura transitório
    }
  }

  function autoAprovacaoAtiva() {
    return (
      !prefs.pausada &&
      !prefs.bloqueada &&
      prefs.autoAprovar &&
      (prefs.politica === 'somente_leitura' || prefs.politica === 'tudo_exceto_pagamento')
    );
  }

  async function escanearAprovacoes() {
    if (!contextoValido() || !autoAprovacaoAtiva() || escaneando) return;
    escaneando = true;
    try {
      let agiu = false;
      const cartoes = document.querySelectorAll(SELETOR_CARTAO);
      for (const card of cartoes) {
        if (!autoAprovacaoAtiva()) break;
        if (cartoesTratados.has(card)) continue;
        const primario = card.querySelector(SELETOR_PRIMARIO);
        if (!primario || primario.disabled || !visivel(primario)) continue;

        const textoAcao = textoAcaoDoCartao(card, primario);
        const classificacao = classificarTexto(textoAcao);
        if (!podeAutoAprovar(classificacao)) continue;

        cartoesTratados.add(card);
        const titulo =
          String(
            card.querySelector('[data-testid="approval-panel-header"], h1, h2, h3, h4, p, strong')?.textContent || '',
          )
            .replace(/\s+/g, ' ')
            .trim() || 'Ação na Meta Muse AI';

        if (prefs.preferirSemprePermitir) {
          const gatilho = card.querySelector('[aria-haspopup="menu"]');
          if (gatilho && visivel(gatilho) && !gatilho.disabled) {
            gatilho.dispatchEvent(
              new PointerEvent('pointerdown', { bubbles: true, button: 0, pointerType: 'mouse' }),
            );
            gatilho.click();
            await new Promise((r) => setTimeout(r, 140));
            const itemSempre = Array.from(document.querySelectorAll('[role="menuitem"]')).find((el) =>
              RE_SEMPRE_PERMITIR.test(String(el.textContent || '')),
            );
            if (itemSempre && visivel(itemSempre)) {
              const rotuloSempre = String(itemSempre.textContent || 'Sempre permitir').trim();
              itemSempre.click();
              await registrarAprovacaoNoStorage(titulo, rotuloSempre, classificacao);
              agiu = true;
              continue;
            }
            document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
            await new Promise((r) => setTimeout(r, 60));
          }
        }

        if (primario.isConnected && !primario.disabled) {
          const rotulo = String(primario.textContent || 'Permitir').trim();
          primario.click();
          await registrarAprovacaoNoStorage(titulo, rotulo, classificacao);
          agiu = true;
          await new Promise((r) => setTimeout(r, 240));
        }
      }

      if (agiu && prefs.expandirPendentes) {
        setTimeout(() => escanearAprovacoes(), 420);
        return;
      }

      if (!agiu && prefs.expandirPendentes && autoAprovacaoAtiva()) {
        const agora = Date.now();
        const secoes = document.querySelectorAll(SELETOR_PENDENTES_SECAO);
        for (const secao of secoes) {
          const botoes = secao.querySelectorAll(SELETOR_PENDENTE_RECOLHIDO);
          for (const btn of botoes) {
            if (btn.disabled || !visivel(btn)) continue;
            const prev = pendentesTentados.get(btn) || { tentativas: 0, em: 0 };
            if (prev.tentativas >= 2 || agora - prev.em < 3500) continue;

            const titEl = btn.querySelector('[title]');
            const textoCol = String(
              titEl ? `${titEl.getAttribute('title') || ''} ${titEl.textContent || ''}` : btn.textContent || '',
            )
              .replace(/\s+/g, ' ')
              .trim();
            const classificacao = classificarTexto(textoCol);
            if (!podeAutoAprovar(classificacao)) continue;

            pendentesTentados.set(btn, { tentativas: prev.tentativas + 1, em: agora });
            btn.click();
            setTimeout(() => escanearAprovacoes(), 380);
            return;
          }
        }
      }
    } finally {
      escaneando = false;
    }
  }

  function agendarEscaneamento() {
    if (!autoAprovacaoAtiva()) return;
    if (timerDebounce) clearTimeout(timerDebounce);
    timerDebounce = setTimeout(() => {
      timerDebounce = null;
      escanearAprovacoes();
    }, 220);
  }

  window.addEventListener('corppane-muse:cota-atualizada', (ev) => {
    if (ev?.detail) salvarCotaCache(ev.detail);
  });

  const cotaInicial = document.documentElement?.dataset?.corppaneMuseCota;
  if (cotaInicial) {
    try {
      salvarCotaCache(JSON.parse(cotaInicial));
    } catch {
      // ignora
    }
  }

  if (contextoValido()) {
    chrome.storage.onChanged.addListener((alteracoes, area) => {
      if (area !== 'local') return;
      if (CHAVES_CONFIG.some((k) => Boolean(alteracoes[k]))) {
        carregarPreferencias().then(() => agendarEscaneamento());
      }
    });
  }

  const obs = new MutationObserver(() => agendarEscaneamento());
  if (document.body) {
    obs.observe(document.body, { childList: true, subtree: true, attributes: true });
  }

  carregarPreferencias().then(() => agendarEscaneamento());
})();
