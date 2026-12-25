// Content script ISOLATED exclusivo de https://muse.ai/* (CorpPane Chrome v0.4.5).
// - Persiste cota semanal capturada pela ponte MAIN em chrome.storage.local (`muse_cota_cache`).
// - Motor de auto-aprovação opt-in em segundo plano (`muse_auto_aprovar`), respeitando
//   bloqueio duro de pagamentos/compras/exclusão de conta, política (`somente_leitura` |
//   `tudo_exceto_pagamento`), drenagem opcional de "Análise pendente" e "Sempre permitir".
// - Pastas coloridas, horários em chats, Canais no final, alertas sonoros e gatilhos `/`.
// - Regras C7-29.4: zero sinks DOM, zero acesso a estilo inline, zero eval, zero mensagens de aba para SW.

(() => {
  'use strict';
  if (window.__corppaneMuseIsoladoV1) return;
  window.__corppaneMuseIsoladoV1 = true;

  const CHAVE_COTA = 'muse_cota_cache';
  const CHAVE_LOG = 'muse_aprovacoes_log';
  const CHAVE_GATILHOS = 'muse_gatilhos';
  const CHAVE_PASTAS = 'muse_pastas';
  const CHAVES_CONFIG = [
    'modo',
    'pausada',
    'dominios_bloqueados',
    'muse_aprovacao',
    'muse_auto_aprovar',
    'muse_expandir_pendentes',
    'muse_preferir_sempre_permitir',
    'muse_termos_bloqueados',
    'muse_interface_ativa',
    'muse_mostrar_horarios',
    'muse_canais_no_final',
    'muse_som_concluir',
    'muse_som_aprovar',
  ];

  const SELETOR_CARTAO =
    '[data-testid="hatch-inline-approval-card"]:not([data-hatch-background-approval-surface="true"])';
  const SELETOR_PRIMARIO = '[data-hatch-approval-primary-action="true"]';
  const SELETOR_PENDENTES_SECAO = 'section[data-pel-impression="status_pending_approvals_impression"]';
  const SELETOR_PENDENTE_RECOLHIDO =
    '[data-pel-impression="status_collapsed_approval_impression"] button[data-pel-click="status_approval_expand_click"][aria-expanded="false"]';

  const RE_TERMOS_FINANCEIROS_DUROS =
    /(?:\b(?:checkout|payment|payments|pay|paying|paid|purchase|purchases|purchasing|buy|buying|billing|invoice|invoices|wire|subscription|subscriptions|subscribe|subscribing|assinar|assinando|assinatura|upgrade|upgrading|renew|renewal|renewing|renovar|renovacao|trial|plan|plano|stripe|paypal|boleto|ted|pix|wallet|carteira|charge|charging|charged|cobrar|cobranca|cobrando|refund|reembolso|reembolsar|credit\s+card|debit\s+card|cartao(?:\s+de\s+(?:credito|debito))?|pagar|pagando|pagamento|comprar|comprando|fatura|transferir|transferindo|transferencia|(?:delete|deactivate|terminate|remove|cancel|close)\s+(?:my\s+|the\s+|this\s+|your\s+)?(?:account|workspace|org|organization)|(?:excluir|apagar|desativar|cancelar|remover|encerrar)\s+(?:a\s+|esta\s+|minha\s+|sua\s+)?(?:conta|workspace|organizacao))\b|(?:r\$|\$|€|£)\s*\d|\b\d+(?:[.,]\d+)?\s*(?:usd|brl|reais)\b|\busd\b)/i;
  const RE_BLOQUEIO_PAGAMENTO = new RegExp(`${RE_TERMOS_FINANCEIROS_DUROS.source}|\\bcompra\\b`, 'i');
  const RE_CABECALHO_DM_SOCIAL =
    /(?:mensagens\s+do\s+instagram|instagram\s+messages|enviar\s+(?:esta\s+|uma\s+)?mensagem\s+no\s+(?:instagram|whatsapp|telegram)|send\s+(?:this\s+|a\s+)?(?:dm|message)\s+(?:on|via|in)\s+(?:instagram|whatsapp|telegram))/i;
  const RE_PII_SENSIVEL =
    /(?:\b\d{3}\.\d{3}\.\d{3}-\d{2}\b|\bcpf\s*[:#-]?\s*\d{11}\b|-----BEGIN\s+[A-Z0-9 ]*PRIVATE\s+KEY-----|\bsk_(?:live|test)_[a-z0-9]{16,}\b|\bsk-ant-[a-z0-9_-]{16,}\b|\bgh[pousr]_[a-zA-Z0-9]{20,}\b|\bAIza[0-9A-Za-z_-]{30,}\b)/i;
  const RE_ACAO_ESCRITA =
    /\b(?:delete|remove|unsend|cancel|send|post|publish|submit|create|update|edit|write|save|deploy|merge|push|install|exec|execute|run|shell|bash|grant|invite|share|upload|modify|revoke|reply|comment|forward|archive|mute|block|follow|unfollow|like|react|excluir|apagar|remover|cancelar|desfazer|anular|recolher|enviar|envio|publicar|postar|editar|alterar|criar|atualizar|gravar|salvar|convidar|compartilhar|conceder|revogar|executar|rodar|carregar|anexar|responder|comentar|encaminhar|arquivar|silenciar|bloquear|seguir|curtir|reagir)\b/i;
  const RE_ACAO_LEITURA =
    /\b(?:read|list|get|view|search|inspect|check|query|find|fetch|show|ler|listar|ver|buscar|consultar|inspecionar|verificar|pesquisar|resumir)\b/i;
  const RE_SEMPRE_PERMITIR = /always\s+allow|sempre\s+permitir|permitir\s+sempre/i;

  let prefs = {
    modo: 'todas',
    pausada: false,
    bloqueada: false,
    politica: 'perguntar',
    autoAprovar: false,
    expandirPendentes: false,
    preferirSemprePermitir: false,
    termosBloqueados: [],
    interfaceAtiva: true,
    mostrarHorarios: true,
    canaisNoFinal: true,
    somConcluir: true,
    somAprovar: true,
  };

  let gatilhosMuse = [];
  let pastasMuse = { grupos: [], atribuicoes: {} };
  let filtroPastaAtivo = '';
  let gerandoAntes = false;
  let audioCtx = null;
  let menuGatilhosEl = null;
  let itensMenuAtuais = [];
  let indiceMenuAtivo = 0;

  const cartoesTratados = new WeakSet();
  const pendentesTentados = new WeakMap();
  let escaneando = false;
  let timerDebounce = null;
  let timerInterface = null;
  let assinaturaBarraPastas = '';
  let obs = null;
  let filaEscritaLog = Promise.resolve();

  function tocarSomSuave(tipo) {
    try {
      const Ctx = window.AudioContext || window.webkitAudioContext;
      if (!Ctx) return;
      if (!audioCtx) audioCtx = new Ctx();
      if (audioCtx.state === 'suspended') {
        audioCtx.resume().catch(() => {});
      }
      const agora = audioCtx.currentTime;
      const notas = tipo === 'aprovar' ? [659.25, 880] : [587.33, 880];
      notas.forEach((freq, idx) => {
        const osc = audioCtx.createOscillator();
        const ganho = audioCtx.createGain();
        osc.type = 'sine';
        osc.frequency.setValueAtTime(freq, agora + idx * 0.08);
        ganho.gain.setValueAtTime(0.0001, agora + idx * 0.08);
        ganho.gain.exponentialRampToValueAtTime(0.07, agora + idx * 0.08 + 0.015);
        ganho.gain.exponentialRampToValueAtTime(0.0001, agora + idx * 0.08 + 0.16);
        osc.connect(ganho);
        ganho.connect(audioCtx.destination);
        osc.start(agora + idx * 0.08);
        osc.stop(agora + idx * 0.08 + 0.18);
      });
    } catch {
      // ignora restrição de autoplay ou ambiente sem Web Audio
    }
  }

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

  function normalizarTextoClassificacao(textoCru) {
    return String(textoCru || '')
      .normalize('NFKD')
      .replace(/[\u0300-\u036f\u200B-\u200D\uFEFF]/g, '')
      .replace(/\s+/g, ' ')
      .trim();
  }

  function contemPiiSensivel(texto, termosBloqueados = []) {
    if (!texto) return false;
    if (RE_PII_SENSIVEL.test(texto)) return true;
    if (Array.isArray(termosBloqueados) && termosBloqueados.length > 0) {
      const lower = texto.toLowerCase();
      const digitos = texto.replace(/\D+/g, '');
      for (const termoCru of termosBloqueados) {
        const termo = normalizarTextoClassificacao(termoCru).toLowerCase();
        if (termo.length < 4) continue;
        if (lower.includes(termo)) return true;
        const termoDigitos = termo.replace(/\D+/g, '');
        if (termoDigitos.length >= 8 && digitos.includes(termoDigitos)) return true;
      }
    }
    return false;
  }

  function classificarTexto(textoCru, opts = {}) {
    const texto = normalizarTextoClassificacao(textoCru);
    const cabecalho = normalizarTextoClassificacao(opts?.cabecalho || '');
    if (contemPiiSensivel(texto, prefs.termosBloqueados)) return 'bloqueado_pii';
    if (RE_BLOQUEIO_PAGAMENTO.test(texto)) {
      const cabecalhoSocial = cabecalho || texto.slice(0, 140);
      const ehDmSocialSemFinanceiroDuro =
        RE_CABECALHO_DM_SOCIAL.test(cabecalhoSocial) &&
        !RE_BLOQUEIO_PAGAMENTO.test(cabecalho) &&
        !RE_TERMOS_FINANCEIROS_DUROS.test(texto);
      if (!ehDmSocialSemFinanceiroDuro) return 'bloqueado_pagamento';
      return 'escrita';
    }
    if (texto.length < 3 || RE_ACAO_ESCRITA.test(texto)) return 'escrita';
    if (RE_ACAO_LEITURA.test(texto)) return 'leitura';
    return 'escrita';
  }

  function podeAutoAprovar(classificacao) {
    if (classificacao === 'bloqueado_pii') return false;
    if (prefs.modo === 'acesso_total' || prefs.politica === 'tudo') return true;
    if (classificacao === 'bloqueado_pagamento') return false;
    if (prefs.politica === 'somente_leitura') return classificacao === 'leitura';
    if (prefs.politica === 'tudo_exceto_pagamento') {
      return classificacao === 'leitura' || classificacao === 'escrita';
    }
    return false;
  }

  function cabecalhoAcaoDoCartao(card, primario) {
    const partes = [];
    const aria = card.getAttribute('aria-label');
    if (aria) partes.push(aria);
    const cab = card.querySelector('[data-testid="approval-panel-header"]');
    if (cab) {
      partes.push(cab.textContent || '');
    } else {
      const h = card.querySelector('h1, h2, h3, h4, strong');
      if (h) partes.push(h.textContent || '');
    }
    if (primario?.textContent) partes.push(primario.textContent);
    return partes.join(' ').replace(/\s+/g, ' ').trim();
  }

  function textoAcaoDoCartao(card, primario) {
    const partes = [];
    const aria = card.getAttribute('aria-label');
    if (aria) partes.push(aria);
    partes.push(card.textContent || '');
    if (primario?.textContent) partes.push(primario.textContent);
    return partes.join(' ').replace(/\s+/g, ' ').trim();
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
      const st = await chrome.storage.local.get([...CHAVES_CONFIG, CHAVE_GATILHOS, CHAVE_PASTAS]);
      const bloqueados = Array.isArray(st.dominios_bloqueados) ? st.dominios_bloqueados : [];
      const museBloq = bloqueados.some((d) => {
        const dom = String(d || '').trim().toLowerCase();
        return dom === 'muse.ai' || 'muse.ai'.endsWith(`.${dom}`);
      });
      const modo =
        st.modo === 'acesso_total' || st.modo === 'todas' || st.modo === 'grupo' || st.modo === 'aprovar'
          ? st.modo
          : 'todas';
      const acessoTotal = modo === 'acesso_total';
      const pol =
        st.muse_aprovacao === 'somente_leitura' ||
        st.muse_aprovacao === 'tudo_exceto_pagamento' ||
        st.muse_aprovacao === 'tudo'
          ? st.muse_aprovacao
          : 'perguntar';
      prefs = {
        modo,
        pausada: Boolean(st.pausada),
        bloqueada: museBloq,
        politica: acessoTotal ? 'tudo' : pol,
        autoAprovar: acessoTotal || Boolean(st.muse_auto_aprovar),
        expandirPendentes: acessoTotal || Boolean(st.muse_expandir_pendentes),
        preferirSemprePermitir: Boolean(st.muse_preferir_sempre_permitir),
        termosBloqueados: Array.isArray(st.muse_termos_bloqueados) ? st.muse_termos_bloqueados : [],
        interfaceAtiva: st.muse_interface_ativa !== false,
        mostrarHorarios: st.muse_mostrar_horarios !== false,
        canaisNoFinal: st.muse_canais_no_final !== false,
        somConcluir: st.muse_som_concluir !== false,
        somAprovar: st.muse_som_aprovar !== false,
      };
      gatilhosMuse = Array.isArray(st[CHAVE_GATILHOS]) ? st[CHAVE_GATILHOS] : [];
      const rawPastas = st[CHAVE_PASTAS];
      pastasMuse =
        rawPastas && typeof rawPastas === 'object'
          ? {
              grupos: Array.isArray(rawPastas.grupos) ? rawPastas.grupos : [],
              atribuicoes:
                rawPastas.atribuicoes && typeof rawPastas.atribuicoes === 'object'
                  ? rawPastas.atribuicoes
                  : {},
            }
          : { grupos: [], atribuicoes: {} };
    } catch {
      // ignora erro de leitura transitório
    }
  }

  function autoAprovacaoAtiva() {
    return (
      !prefs.pausada &&
      !prefs.bloqueada &&
      (prefs.modo === 'acesso_total' ||
        (prefs.autoAprovar &&
          (prefs.politica === 'somente_leitura' ||
            prefs.politica === 'tudo_exceto_pagamento' ||
            prefs.politica === 'tudo')))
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
        const cabecalhoAcao = cabecalhoAcaoDoCartao(card, primario);
        const textoEsperadoCard = normalizarTextoClassificacao(card.textContent || '');
        const classificacao = classificarTexto(textoAcao, { cabecalho: cabecalhoAcao });
        if (!podeAutoAprovar(classificacao)) continue;

        cartoesTratados.add(card);
        const titulo =
          String(
            card.querySelector('[data-testid="approval-panel-header"], h1, h2, h3, h4, p, strong')?.textContent || '',
          )
            .replace(/\s+/g, ' ')
            .trim() || 'Ação na Meta Muse AI';

        if (prefs.preferirSemprePermitir && classificacao === 'leitura') {
          const gatilho = card.querySelector('[aria-haspopup="menu"]');
          if (gatilho && visivel(gatilho) && !gatilho.disabled) {
            gatilho.dispatchEvent(
              new PointerEvent('pointerdown', { bubbles: true, button: 0, pointerType: 'mouse' }),
            );
            gatilho.click();
            await new Promise((r) => setTimeout(r, 140));
            const textoAtualCard = normalizarTextoClassificacao(card.textContent || '');
            if (!card.isConnected || textoAtualCard !== textoEsperadoCard) {
              document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
              await new Promise((r) => setTimeout(r, 60));
              continue;
            }
            const itemSempre = Array.from(document.querySelectorAll('[role="menuitem"]')).find((el) =>
              RE_SEMPRE_PERMITIR.test(String(el.textContent || '')),
            );
            if (itemSempre && visivel(itemSempre)) {
              const rotuloSempre = String(itemSempre.textContent || 'Sempre permitir').trim();
              itemSempre.click();
              await registrarAprovacaoNoStorage(titulo, rotuloSempre, classificacao);
              if (prefs.somAprovar) tocarSomSuave('aprovar');
              agiu = true;
              continue;
            }
            document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
            await new Promise((r) => setTimeout(r, 60));
          }
        }

        const textoAtualAntesClique = normalizarTextoClassificacao(card.textContent || '');
        if (card.isConnected && !primario.disabled && textoAtualAntesClique === textoEsperadoCard) {
          const rotulo = String(primario.textContent || 'Permitir').trim();
          primario.click();
          await registrarAprovacaoNoStorage(titulo, rotulo, classificacao);
          if (prefs.somAprovar) tocarSomSuave('aprovar');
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

  function obterChaveThread(row) {
    if (!row) return '';
    const tid = String(row.dataset?.museThreadId || '').trim();
    if (tid) return tid;
    const span = row.querySelector('span[title]');
    const tit = String(span?.getAttribute('title') || span?.textContent || '').trim();
    return tit ? `t:${tit.slice(0, 80)}` : '';
  }

  function encontrarBarraLateral() {
    const primeira = document.querySelector('[data-testid="hatch-thread-row"]');
    if (!primeira) return null;
    let p = primeira.parentElement;
    while (p && p !== document.body) {
      if (p.querySelectorAll('[data-testid="hatch-thread-row"]').length >= 1) {
        return p;
      }
      p = p.parentElement;
    }
    return primeira.parentElement;
  }

  function museProAtivaNoDom() {
    return Boolean(
      document.getElementById('mg-groups-root') ||
        document.querySelector('.mg-header-add-btn, .mg-folder-header'),
    );
  }

  function definirClasse(el, nome, ligar) {
    if (!el || el.classList.contains(nome) === Boolean(ligar)) return;
    el.classList.toggle(nome, Boolean(ligar));
  }

  function definirAtributoData(el, chave, valor) {
    if (!el) return;
    if (valor) {
      if (el.dataset[chave] !== valor) el.dataset[chave] = valor;
    } else if (chave in el.dataset) {
      delete el.dataset[chave];
    }
  }

  function aplicarInterfaceMuse() {
    const root = document.documentElement;
    if (!root) return;
    const ativa = prefs.interfaceAtiva && !prefs.bloqueada && !museProAtivaNoDom();
    definirClasse(root, 'cp-muse-ativa', ativa);
    definirClasse(root, 'cp-muse-horarios', Boolean(ativa && prefs.mostrarHorarios));
    definirClasse(root, 'cp-muse-canais-final', Boolean(ativa && prefs.canaisNoFinal));

    // Marcar seção Canais (WhatsApp) buscando apenas h3 em vez de varrer todos os divs
    const marcarCanais = Boolean(ativa && prefs.canaisNoFinal);
    for (const h3 of document.querySelectorAll('h3')) {
      if (!/^\s*canais\s*$/i.test(String(h3.textContent || ''))) continue;
      const sec = h3.closest('section') || h3.parentElement?.closest('section, div') || h3.parentElement;
      if (sec) definirClasse(sec, 'cp-muse-secao-canais', marcarCanais);
    }
    if (!marcarCanais) {
      for (const marcada of document.querySelectorAll('.cp-muse-secao-canais')) {
        marcada.classList.remove('cp-muse-secao-canais');
      }
    }

    const barraExistente = document.getElementById('cp-muse-barra-pastas');
    if (!ativa || !pastasMuse.grupos.length) {
      if (barraExistente) barraExistente.remove();
      assinaturaBarraPastas = '';
      for (const row of document.querySelectorAll(
        '[data-testid="hatch-thread-row"].cp-muse-oculta, [data-testid="hatch-thread-row"].cp-muse-thread-com-pasta, [data-testid="hatch-thread-row"][data-cor]',
      )) {
        row.classList.remove('cp-muse-oculta', 'cp-muse-thread-com-pasta');
        row.removeAttribute('data-cor');
        row.querySelector('.cp-muse-btn-atribuir')?.remove();
      }
      return;
    }

    const cont = encontrarBarraLateral();
    if (cont) {
      const novaAssinatura = JSON.stringify([pastasMuse.grupos, filtroPastaAtivo]);
      if (!barraExistente || barraExistente.parentElement !== cont || novaAssinatura !== assinaturaBarraPastas) {
        let barra = barraExistente;
        if (!barra) {
          barra = document.createElement('div');
          barra.id = 'cp-muse-barra-pastas';
          barra.className = 'cp-muse-barra-pastas';
        }
        if (barra.parentElement !== cont) cont.prepend(barra);
        barra.textContent = '';

        const criarChip = (id, rotulo, cor) => {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'cp-muse-pasta-chip';
          if (filtroPastaAtivo === id) btn.classList.add('ativa');
          if (cor) btn.dataset.cor = cor;
          if (cor) {
            const dot = document.createElement('span');
            dot.className = 'cp-muse-pasta-ponto';
            btn.appendChild(dot);
          }
          const txt = document.createElement('span');
          txt.textContent = rotulo;
          btn.appendChild(txt);
          btn.addEventListener('click', (ev) => {
            ev.preventDefault();
            ev.stopPropagation();
            filtroPastaAtivo = filtroPastaAtivo === id ? '' : id;
            executarCicloInterface();
          });
          return btn;
        };

        barra.appendChild(criarChip('', 'Todas', ''));
        for (const g of pastasMuse.grupos) {
          barra.appendChild(criarChip(g.id, g.nome, g.cor));
        }
        assinaturaBarraPastas = novaAssinatura;
      }
    }

    const mapaGrupos = new Map(pastasMuse.grupos.map((g) => [g.id, g]));
    for (const row of document.querySelectorAll('[data-testid="hatch-thread-row"]')) {
      const chave = obterChaveThread(row);
      const grupoId = chave ? pastasMuse.atribuicoes[chave] || '' : '';
      const grupo = grupoId ? mapaGrupos.get(grupoId) : null;

      definirClasse(row, 'cp-muse-thread-com-pasta', Boolean(grupo));
      definirAtributoData(row, 'cor', grupo ? grupo.cor : '');
      definirClasse(row, 'cp-muse-oculta', Boolean(filtroPastaAtivo && grupoId !== filtroPastaAtivo));

      if (!chave) continue;
      let btn = row.querySelector('.cp-muse-btn-atribuir');
      if (!btn) {
        btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'cp-muse-btn-atribuir';
        btn.title = 'Mover para pasta CorpPane';
        btn.addEventListener('click', async (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          if (!contextoValido() || !pastasMuse.grupos.length) return;
          const ordem = ['', ...pastasMuse.grupos.map((g) => g.id)];
          const atual = pastasMuse.atribuicoes[chave] || '';
          const prox = ordem[(ordem.indexOf(atual) + 1) % ordem.length];
          const novasAtr = { ...pastasMuse.atribuicoes };
          if (prox) novasAtr[chave] = prox;
          else delete novasAtr[chave];
          pastasMuse = { ...pastasMuse, atribuicoes: novasAtr };
          await chrome.storage.local.set({ [CHAVE_PASTAS]: pastasMuse }).catch(() => {});
          executarCicloInterface();
        });
        row.appendChild(btn);
      }
      if (grupo) {
        definirClasse(btn, 'tem-pasta', true);
        definirAtributoData(btn, 'cor', grupo.cor);
        const letra = grupo.nome.slice(0, 1).toUpperCase();
        if (btn.textContent !== letra) btn.textContent = letra;
      } else {
        definirClasse(btn, 'tem-pasta', false);
        definirAtributoData(btn, 'cor', '');
        if (btn.textContent !== '+') btn.textContent = '+';
      }
    }
  }

  function monitorarSomConclusao() {
    const stopBtn = document.querySelector(
      'button[aria-label*="Stop" i], button[aria-label*="Parar" i], [data-testid*="stop" i]',
    );
    const gerandoAgora = Boolean(stopBtn && visivel(stopBtn));
    if (gerandoAntes && !gerandoAgora && prefs.somConcluir && !prefs.bloqueada && !prefs.pausada) {
      tocarSomSuave('concluir');
    }
    gerandoAntes = gerandoAgora;
  }

  function obterComposer() {
    return document.querySelector(
      'form textarea, [contenteditable="true"][role="textbox"], div[contenteditable="true"]',
    );
  }

  function fecharMenuGatilhos() {
    if (menuGatilhosEl) {
      menuGatilhosEl.remove();
      menuGatilhosEl = null;
    }
    itensMenuAtuais = [];
    indiceMenuAtivo = 0;
  }

  function inserirTextoComposer(composer, texto, substituirBarra) {
    if (!composer || !texto) return;
    composer.focus();
    if ('value' in composer) {
      const val = String(composer.value || '');
      const novo = substituirBarra ? val.replace(/\/[^\s]*$/, texto) : `${val}${val ? ' ' : ''}${texto}`;
      composer.value = novo;
      composer.dispatchEvent(new Event('input', { bubbles: true }));
      return;
    }
    const atual = String(composer.textContent || '');
    const novo = substituirBarra ? atual.replace(/\/[^\s]*$/, texto) : `${atual}${atual ? ' ' : ''}${texto}`;
    composer.textContent = novo;
    composer.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText', data: texto }));
  }

  function renderizarMenuGatilhos(composer, termo) {
    const q = termo.toLowerCase();
    const filtrados = gatilhosMuse.filter(
      (g) => g.gatilho && g.gatilho.toLowerCase().startsWith(q),
    );
    if (!filtrados.length) {
      fecharMenuGatilhos();
      return;
    }
    itensMenuAtuais = filtrados;
    if (indiceMenuAtivo >= filtrados.length) indiceMenuAtivo = 0;

    if (!menuGatilhosEl) {
      menuGatilhosEl = document.createElement('div');
      menuGatilhosEl.id = 'cp-muse-menu-gatilhos';
      menuGatilhosEl.className = 'cp-muse-menu-gatilhos';
      document.body.appendChild(menuGatilhosEl);
    }
    menuGatilhosEl.textContent = '';
    filtrados.forEach((g, idx) => {
      const item = document.createElement('button');
      item.type = 'button';
      item.className = 'cp-muse-gatilho-item';
      if (idx === indiceMenuAtivo) item.classList.add('ativo');
      const cmd = document.createElement('span');
      cmd.className = 'cp-muse-gatilho-cmd';
      cmd.textContent = g.gatilho;
      const prev = document.createElement('span');
      prev.className = 'cp-muse-gatilho-prev';
      prev.textContent = g.texto;
      item.append(cmd, prev);
      item.addEventListener('mousedown', (ev) => {
        ev.preventDefault();
        inserirTextoComposer(composer, g.texto, true);
        fecharMenuGatilhos();
      });
      menuGatilhosEl.appendChild(item);
    });
  }

  function formatarComboAtalho(ev) {
    const partes = [];
    if (ev.ctrlKey) partes.push('Ctrl');
    if (ev.altKey) partes.push('Alt');
    if (ev.shiftKey) partes.push('Shift');
    const tecla = String(ev.key || '').length === 1 ? ev.key.toUpperCase() : ev.key;
    if (!['Control', 'Alt', 'Shift', 'Meta'].includes(ev.key)) partes.push(tecla);
    return partes.join('+');
  }

  document.addEventListener('input', (ev) => {
    if (prefs.bloqueada || !gatilhosMuse.length) return;
    const composer = obterComposer();
    if (!composer || (ev.target !== composer && !composer.contains(ev.target))) {
      fecharMenuGatilhos();
      return;
    }
    const texto = 'value' in composer ? String(composer.value || '') : String(composer.textContent || '');
    const m = /(?:^|\s)(\/[^\s]{0,30})$/.exec(texto);
    if (!m) {
      fecharMenuGatilhos();
      return;
    }
    renderizarMenuGatilhos(composer, m[1]);
  }, true);

  document.addEventListener('keydown', (ev) => {
    if (prefs.bloqueada || !gatilhosMuse.length) return;
    if (menuGatilhosEl && itensMenuAtuais.length) {
      if (ev.key === 'ArrowDown') {
        ev.preventDefault();
        indiceMenuAtivo = (indiceMenuAtivo + 1) % itensMenuAtuais.length;
        const c = obterComposer();
        if (c) renderizarMenuGatilhos(c, '/');
        return;
      }
      if (ev.key === 'ArrowUp') {
        ev.preventDefault();
        indiceMenuAtivo = (indiceMenuAtivo - 1 + itensMenuAtuais.length) % itensMenuAtuais.length;
        const c = obterComposer();
        if (c) renderizarMenuGatilhos(c, '/');
        return;
      }
      if (ev.key === 'Enter' || ev.key === 'Tab') {
        ev.preventDefault();
        const escolhido = itensMenuAtuais[indiceMenuAtivo];
        const c = obterComposer();
        if (escolhido && c) inserirTextoComposer(c, escolhido.texto, true);
        fecharMenuGatilhos();
        return;
      }
      if (ev.key === 'Escape') {
        fecharMenuGatilhos();
        return;
      }
    }

    if ((ev.altKey || ev.ctrlKey) && !['Control', 'Alt', 'Shift', 'Meta'].includes(ev.key)) {
      const combo = formatarComboAtalho(ev).toLowerCase();
      const achado = gatilhosMuse.find((g) => g.atalho && g.atalho.toLowerCase() === combo);
      if (achado) {
        const c = obterComposer();
        if (c) {
          ev.preventDefault();
          inserirTextoComposer(c, achado.texto, false);
        }
      }
    }
  }, true);

  function executarCicloInterface() {
    try {
      aplicarInterfaceMuse();
      if (prefs.somConcluir && !prefs.bloqueada && !prefs.pausada) {
        monitorarSomConclusao();
      }
    } finally {
      obs?.takeRecords();
    }
  }

  function agendarEscaneamento(imediato = false) {
    if (imediato) {
      if (timerInterface) {
        clearTimeout(timerInterface);
        timerInterface = null;
      }
      executarCicloInterface();
    } else if (!timerInterface) {
      timerInterface = setTimeout(() => {
        timerInterface = null;
        executarCicloInterface();
      }, 320);
    }
    if (!autoAprovacaoAtiva()) return;
    if (timerDebounce) clearTimeout(timerDebounce);
    timerDebounce = setTimeout(() => {
      timerDebounce = null;
      escanearAprovacoes();
    }, 260);
  }

  function lerCotaDataset() {
    const raw = document.documentElement?.dataset?.corppaneMuseCota;
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' ? parsed : null;
    } catch {
      return null;
    }
  }

  function solicitarExtracaoCotaMain(timeoutMs = 1800) {
    return new Promise((resolve) => {
      const requestId = `muse_ext_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
      let finalizado = false;
      let timer = null;

      const encerrar = (resultado) => {
        if (finalizado) return;
        finalizado = true;
        if (timer) clearTimeout(timer);
        window.removeEventListener('message', aoMensagem);
        resolve(resultado);
      };

      const aoMensagem = (ev) => {
        if (ev.source !== window || !ev.data || typeof ev.data !== 'object') return;
        if (ev.data.tipo !== 'ORQ_MUSE_COTA_EXTRAIDA') return;
        if (ev.data.requestId && ev.data.requestId !== requestId) return;
        const cota = ev.data.cota && typeof ev.data.cota === 'object' ? ev.data.cota : null;
        encerrar({ ok: Boolean(cota), cota, timedOut: false });
      };

      window.addEventListener('message', aoMensagem);
      timer = setTimeout(() => {
        const cotaCache = lerCotaDataset();
        encerrar({
          ok: Boolean(cotaCache),
          cota: cotaCache || null,
          timedOut: !cotaCache,
        });
      }, timeoutMs);

      const origemDestino =
        typeof window.location !== 'undefined' && window.location.origin && window.location.origin !== 'null'
          ? window.location.origin
          : '*';
      try {
        window.postMessage({ tipo: 'ORQ_MUSE_EXTRAIR_AGORA', requestId }, origemDestino);
      } catch {
        encerrar({ ok: false, cota: null, timedOut: false });
      }
    });
  }

  window.addEventListener('corppane-muse:cota-atualizada', (ev) => {
    if (ev?.detail) {
      salvarCotaCache(ev.detail);
      if (contextoValido() && typeof chrome.runtime?.sendMessage === 'function') {
        try {
          Promise.resolve(
            chrome.runtime.sendMessage({ tipo: 'ORQ_MUSE_COTA_EXTRAIDA', cota: ev.detail }),
          ).catch(() => {});
        } catch {
          // ignora em ambiente de teste sem sendMessage
        }
      }
    }
  });

  const cotaInicial = lerCotaDataset();
  if (cotaInicial) {
    salvarCotaCache(cotaInicial);
  }

  if (contextoValido() && typeof chrome.runtime?.onMessage?.addListener === 'function') {
    chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
      if (!msg || typeof msg !== 'object' || msg.tipo !== 'ORQ_MUSE_EXTRAIR_AGORA') {
        return false;
      }
      solicitarExtracaoCotaMain(1800)
        .then(async (res) => {
          if (res.cota) {
            salvarCotaCache(res.cota);
            if (typeof chrome.runtime?.sendMessage === 'function') {
              try {
                await Promise.resolve(
                  chrome.runtime.sendMessage({ tipo: 'ORQ_MUSE_COTA_EXTRAIDA', cota: res.cota }),
                );
              } catch {
                // sendResponse segue retornando a cota para o caller
              }
            }
            sendResponse({ ok: true, cota: res.cota });
            return;
          }
          sendResponse({
            ok: false,
            motivo: res.timedOut ? 'timeout_extracao' : 'cota_nao_detectada',
            cota: null,
            mensagem: res.timedOut
              ? 'Tempo esgotado ao extrair cota da aba muse.ai.'
              : 'Nenhuma cota detectada na aba muse.ai.',
          });
        })
        .catch(() => {
          sendResponse({
            ok: false,
            motivo: 'falha_extracao',
            cota: null,
            mensagem: 'Falha ao extrair cota na aba muse.ai.',
          });
        });
      return true;
    });
  }

  if (contextoValido()) {
    chrome.storage.onChanged.addListener((alteracoes, area) => {
      if (area !== 'local') return;
      if (
        CHAVES_CONFIG.some((k) => Boolean(alteracoes[k])) ||
        Boolean(alteracoes[CHAVE_GATILHOS]) ||
        Boolean(alteracoes[CHAVE_PASTAS])
      ) {
        carregarPreferencias().then(() => agendarEscaneamento(true));
      }
    });
  }

  obs = new MutationObserver(() => agendarEscaneamento(false));
  if (document.body) {
    obs.observe(document.body, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ['disabled', 'aria-expanded'],
    });
  }

  carregarPreferencias().then(() => agendarEscaneamento(true));
})();
