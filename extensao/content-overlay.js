// Overlay discreto injetado nas abas controladas pelo Orquestrador (C7-20.3 / C7-29.4 / v0.5.8).
// - Shadow DOM fechado (`mode: 'closed'`) com fonte sans-serif explícita em .dock (evita armadilha all:initial no Chromium).
// - Construção 100% segura por createElement/textContent e classes/atributos CSS (zero sinks DOM/JS).
// - Pausar e Parar sempre disponíveis na aba (exigindo event.isTrusted === true); Retomar existe somente no Side Panel.
// - No estado de ajuda humana (`estado === 'ajuda'` e `acao === 'ajuda'`), expande automaticamente para exibir
//   a instrução completa do que a pessoa precisa fazer e oferece botão "Já fiz" (também exigindo isTrusted).
// - Ocultado automaticamente via atributo [data-oculto-captura="1"] durante print/capturar.

(() => {
  if (globalThis.__ORQ_OVERLAY_V3_CARREGADO__) return;
  globalThis.__ORQ_OVERLAY_V3_CARREGADO__ = true;

  const ID_HOST = 'orquestrador-chrome-overlay-v3';
  // Nome visível: cópia de PRODUTO (lib/produto.js); script clássico não importa módulo.
  const PRODUTO = 'CorpPane';
  const CSS_OVERLAY = `
    :host {
      all: initial;
      position: fixed;
      left: 50%;
      bottom: 14px;
      transform: translateX(-50%);
      z-index: 2147483645;
      pointer-events: none;
      max-width: calc(100vw - 16px);
    }
    :host([data-oculto-captura="1"]),
    :host([hidden]) {
      display: none !important;
    }
    .dock {
      pointer-events: auto;
      display: flex;
      align-items: center;
      gap: 10px;
      width: max-content;
      max-width: min(560px, calc(100vw - 24px));
      padding: 9px 12px;
      border-radius: 12px;
      background: #161411;
      color: #ecebe8;
      border: 1px solid #43413c;
      box-shadow: 0 10px 28px rgba(0, 0, 0, 0.38);
      font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      font-size: 13px;
      line-height: 1.38;
      box-sizing: border-box;
    }
    .dock[data-estado="ajuda"] {
      align-items: flex-start;
      max-width: min(660px, calc(100vw - 24px));
      padding: 12px 14px;
      border-width: 1.5px;
      border-color: #f6d419;
      background: #18150f;
      box-shadow: 0 14px 36px rgba(0, 0, 0, 0.52);
    }
    .dock[data-estado="erro"] {
      border-color: #df2e40;
    }
    .dock[data-estado="pausado"] {
      border-color: #7d7a74;
    }
    .dock[data-recolhido="1"] .detalhes {
      display: none;
    }
    .sinal {
      display: inline-flex;
      align-items: flex-end;
      gap: 2px;
      width: 14px;
      height: 14px;
      margin-top: 2px;
      flex: none;
    }
    .sinal i {
      display: block;
      width: 3px;
      height: 100%;
      border-radius: 1px;
      background: #f6d419;
      transform-origin: bottom;
      transform: scaleY(0.35);
    }
    .dock[data-estado="executando"] .sinal i {
      animation: orqBarras 840ms ease-in-out infinite;
    }
    .dock[data-estado="executando"] .sinal i:nth-child(2) { animation-delay: 140ms; }
    .dock[data-estado="executando"] .sinal i:nth-child(3) { animation-delay: 280ms; }
    .dock[data-estado="ajuda"] .sinal i { background: #f6d419; transform: scaleY(0.95); }
    .dock[data-estado="pausado"] .sinal i { background: #a5a4a2; transform: scaleY(0.45); }
    .dock[data-estado="concluido"] .sinal i { background: #29c090; transform: scaleY(0.75); }
    .dock[data-estado="erro"] .sinal i { background: #df2e40; transform: scaleY(0.85); }
    @keyframes orqBarras {
      0%, 100% { transform: scaleY(0.32); }
      50% { transform: scaleY(1); }
    }
    .detalhes {
      min-width: 0;
      flex: 1;
      display: grid;
      gap: 3px;
    }
    .cabecalho {
      display: flex;
      align-items: center;
      gap: 7px;
      min-width: 0;
    }
    .selo {
      display: none;
      flex: none;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      padding: 2px 6px;
      border-radius: 5px;
      background: #f6d419;
      color: #161411;
      line-height: 1.25;
    }
    .dock[data-estado="ajuda"] .selo {
      display: inline-block;
    }
    .titulo {
      font-size: 13px;
      font-weight: 600;
      color: #ecebe8;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .subtitulo {
      font-size: 13px;
      color: #e4e2dd;
      display: -webkit-box;
      -webkit-box-orient: vertical;
      -webkit-line-clamp: 2;
      overflow: hidden;
      word-break: break-word;
    }
    .dock[data-estado="ajuda"] .subtitulo {
      display: block;
      -webkit-line-clamp: unset;
      white-space: pre-wrap;
      word-break: break-word;
      max-height: 160px;
      overflow-y: auto;
      font-size: 13.5px;
      font-weight: 500;
      color: #ffffff;
      line-height: 1.45;
      padding-top: 2px;
    }
    .dock[data-estado="erro"] .subtitulo {
      color: #ffb8be;
    }
    .detalhe-extra {
      font-size: 12px;
      color: #b7b4ae;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .dock[data-estado="ajuda"] .detalhe-extra {
      white-space: normal;
      color: #f6df6e;
      padding-top: 2px;
    }
    .detalhe-extra[hidden] {
      display: none;
    }
    .trilha {
      font-size: 11.5px;
      color: #9e9b95;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .trilha[hidden] {
      display: none;
    }
    .acoes {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      flex: none;
    }
    button {
      font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      font-size: 13px;
      font-weight: 500;
      line-height: 1;
      min-height: 36px;
      padding: 0 10px;
      border-radius: 8px;
      border: 1px solid #43413c;
      background: #161411;
      color: #ecebe8;
      cursor: pointer;
      white-space: nowrap;
      transition: background-color 160ms cubic-bezier(0.22, 1, 0.36, 1), border-color 160ms cubic-bezier(0.22, 1, 0.36, 1);
    }
    button[hidden] {
      display: none;
    }
    button:hover:not(:disabled) {
      background: #23201b;
    }
    button:disabled {
      opacity: 0.5;
      cursor: not-allowed;
    }
    button:focus-visible {
      outline: 2px solid #f6d419;
      outline-offset: 2px;
    }
    button.parar {
      border-color: #773736;
      color: #ff6b78;
    }
    button.parar:hover:not(:disabled) {
      background: #461f1f;
    }
    button.confirmar {
      border-color: #f6d419;
      background: #f6d419;
      color: #161411;
      font-weight: 700;
    }
    button.confirmar:hover:not(:disabled) {
      background: #ffe047;
    }
    @media (max-width: 520px) {
      :host {
        bottom: 10px;
        max-width: calc(100vw - 12px);
      }
      .dock,
      .dock[data-estado="ajuda"] {
        width: calc(100vw - 16px);
        max-width: calc(100vw - 16px);
        flex-wrap: wrap;
        gap: 8px;
      }
      .acoes {
        width: 100%;
        justify-content: flex-end;
        flex-wrap: wrap;
      }
    }
    @media (prefers-reduced-motion: reduce) {
      .dock[data-estado="executando"] .sinal i {
        animation: none;
        transform: scaleY(0.75);
      }
      .dock[data-estado="executando"] .sinal i:nth-child(2) { transform: scaleY(1); }
    }
  `;

  let host = null;
  let dock = null;
  let seloEl = null;
  let tituloEl = null;
  let subtituloEl = null;
  let detalheEl = null;
  let trilhaEl = null;
  let btnPausar = null;
  let btnRecolher = null;
  let btnPronto = null;
  let pausado = false;
  let recolhido = false;
  let ajudaAtiva = false;

  function garantirMontagem() {
    if (host && host.isConnected) return;
    const existente = document.getElementById(ID_HOST);
    if (existente) existente.remove();
    host = document.createElement('div');
    host.id = ID_HOST;
    const shadow = host.attachShadow({ mode: 'closed' });

    const estilo = document.createElement('style');
    estilo.textContent = CSS_OVERLAY;
    shadow.append(estilo);

    dock = document.createElement('div');
    dock.className = 'dock';
    dock.setAttribute('role', 'status');
    dock.setAttribute('aria-live', 'polite');
    dock.setAttribute('data-estado', 'executando');

    const sinal = document.createElement('span');
    sinal.className = 'sinal';
    sinal.setAttribute('aria-hidden', 'true');
    for (let i = 0; i < 3; i++) sinal.append(document.createElement('i'));

    const detalhes = document.createElement('div');
    detalhes.className = 'detalhes';

    const cabecalho = document.createElement('div');
    cabecalho.className = 'cabecalho';

    seloEl = document.createElement('span');
    seloEl.className = 'selo';
    seloEl.textContent = 'Sua vez';

    tituloEl = document.createElement('div');
    tituloEl.className = 'titulo';
    tituloEl.textContent = `${PRODUTO} nesta aba`;

    cabecalho.append(seloEl, tituloEl);

    subtituloEl = document.createElement('div');
    subtituloEl.className = 'subtitulo';
    subtituloEl.textContent = 'Aguardando próximo passo';

    detalheEl = document.createElement('div');
    detalheEl.className = 'detalhe-extra';
    detalheEl.hidden = true;

    trilhaEl = document.createElement('div');
    trilhaEl.className = 'trilha';
    trilhaEl.hidden = true;

    detalhes.append(cabecalho, subtituloEl, detalheEl, trilhaEl);

    const acoes = document.createElement('div');
    acoes.className = 'acoes';

    // Ordem preservada: [0] Pausar, [1] Parar, [2] Ocultar, [3] Já fiz (apenas em ajuda).
    // Retomar continua existindo SOMENTE no Side Panel.
    btnPausar = document.createElement('button');
    btnPausar.type = 'button';
    btnPausar.textContent = 'Pausar';
    btnPausar.addEventListener('click', (ev) => {
      if (!ev.isTrusted || pausado) return;
      chrome.runtime?.sendMessage?.({ tipo: 'ORQ_PAUSAR' })?.catch?.(() => {});
    });

    const btnParar = document.createElement('button');
    btnParar.type = 'button';
    btnParar.className = 'parar';
    btnParar.textContent = 'Parar';
    btnParar.addEventListener('click', (ev) => {
      if (!ev.isTrusted) return;
      chrome.runtime?.sendMessage?.({ tipo: 'ORQ_PARAR' })?.catch?.(() => {});
    });

    btnRecolher = document.createElement('button');
    btnRecolher.type = 'button';
    btnRecolher.setAttribute('aria-label', 'Recolher aviso');
    btnRecolher.textContent = 'Ocultar';
    btnRecolher.addEventListener('click', (ev) => {
      if (!ev.isTrusted) return;
      recolhido = !recolhido;
      dock.setAttribute('data-recolhido', recolhido ? '1' : '0');
      btnRecolher.textContent = recolhido ? 'Ver' : 'Ocultar';
    });

    btnPronto = document.createElement('button');
    btnPronto.type = 'button';
    btnPronto.className = 'confirmar';
    btnPronto.textContent = 'Já fiz';
    btnPronto.hidden = true;
    btnPronto.addEventListener('click', (ev) => {
      if (!ev.isTrusted || !ajudaAtiva) return;
      btnPronto.disabled = true;
      chrome.runtime?.sendMessage?.({ tipo: 'ORQ_LIMPAR_AJUDA' })?.catch?.(() => {});
    });

    acoes.append(btnPausar, btnParar, btnRecolher, btnPronto);
    dock.append(sinal, detalhes, acoes);
    shadow.append(dock);
    (document.body || document.documentElement).append(host);
  }

  function atualizar(msg) {
    garantirMontagem();
    const estado = String(msg.estado || 'executando');
    const acao = String(msg.acao || '');
    const ehAprovacao = estado === 'ajuda' && acao === 'aprovacao';
    pausado = estado === 'pausado';
    ajudaAtiva = estado === 'ajuda' && !ehAprovacao;

    dock.setAttribute('data-estado', estado);
    dock.setAttribute('aria-live', estado === 'ajuda' ? 'assertive' : 'polite');
    btnPausar.textContent = pausado ? 'Pausado' : 'Pausar';
    btnPausar.disabled = pausado;

    btnPronto.hidden = !ajudaAtiva;
    btnPronto.disabled = !ajudaAtiva;

    // Nunca deixar a pessoa perder um pedido de ajuda porque tinha ocultado antes.
    if (estado === 'ajuda' && recolhido) {
      recolhido = false;
      dock.setAttribute('data-recolhido', '0');
      btnRecolher.textContent = 'Ocultar';
    }

    const tituloMsg = typeof msg.titulo === 'string' && msg.titulo.trim() ? msg.titulo.trim() : '';
    const detalheMsg = typeof msg.detalhe === 'string' && msg.detalhe.trim() ? msg.detalhe.trim() : '';
    const passos = Array.isArray(msg.passos)
      ? msg.passos.map((p) => String(p || '').trim()).filter(Boolean).slice(-3)
      : [];

    if (estado === 'ajuda') {
      seloEl.textContent = ehAprovacao ? 'Aprovação' : 'Sua vez';
      tituloEl.textContent =
        tituloMsg || (ehAprovacao ? 'Aprovação necessária' : 'Sua ação é necessária nesta aba');
      subtituloEl.textContent = String(
        msg.contexto || (ehAprovacao ? 'Abra o painel lateral do CorpPane para aprovar.' : 'Conclua a etapa na página e clique em "Já fiz".'),
      );
      const orientacao =
        detalheMsg ||
        (ehAprovacao
          ? `Clique no ícone ${PRODUTO} (painel lateral) para aprovar ou negar.`
          : 'Quando concluir, clique em "Já fiz" aqui ou no painel lateral.');
      detalheEl.textContent = orientacao;
      detalheEl.hidden = false;
      trilhaEl.hidden = true;
      trilhaEl.textContent = '';
    } else if (estado === 'pausado') {
      tituloEl.textContent = tituloMsg || `${PRODUTO} pausado`;
      subtituloEl.textContent = `Retome pelo painel lateral do ${PRODUTO}.`;
      detalheEl.hidden = true;
      detalheEl.textContent = '';
      trilhaEl.hidden = true;
      trilhaEl.textContent = '';
    } else if (estado === 'erro') {
      tituloEl.textContent = tituloMsg || `${PRODUTO} · Falha na ação`;
      subtituloEl.textContent = String(msg.contexto || 'Não foi possível concluir a ação.');
      if (detalheMsg) {
        detalheEl.textContent = detalheMsg;
        detalheEl.hidden = false;
      } else {
        detalheEl.hidden = true;
        detalheEl.textContent = '';
      }
      trilhaEl.hidden = true;
      trilhaEl.textContent = '';
    } else if (estado === 'concluido') {
      tituloEl.textContent = tituloMsg || `${PRODUTO} pronto`;
      subtituloEl.textContent = String(msg.contexto || 'Ação concluída nesta aba.');
      if (detalheMsg) {
        detalheEl.textContent = detalheMsg;
        detalheEl.hidden = false;
      } else {
        detalheEl.hidden = true;
        detalheEl.textContent = '';
      }
      if (passos.length >= 2) {
        trilhaEl.textContent = `Feito: ${passos.join(' → ')}`;
        trilhaEl.hidden = false;
      } else {
        trilhaEl.hidden = true;
        trilhaEl.textContent = '';
      }
    } else {
      const fallbackAcao = acao ? `Executando ${acao}...` : 'Executando ação na aba...';
      tituloEl.textContent = tituloMsg || `${PRODUTO} atuando`;
      subtituloEl.textContent = String(msg.contexto || fallbackAcao);
      if (detalheMsg) {
        detalheEl.textContent = detalheMsg;
        detalheEl.hidden = false;
      } else {
        detalheEl.hidden = true;
        detalheEl.textContent = '';
      }
      if (passos.length >= 2) {
        trilhaEl.textContent = `Passos: ${passos.join(' → ')}`;
        trilhaEl.hidden = false;
      } else {
        trilhaEl.hidden = true;
        trilhaEl.textContent = '';
      }
    }
  }

  function ocultarCaptura(oculto) {
    if (!host) return;
    if (oculto) host.setAttribute('data-oculto-captura', '1');
    else host.removeAttribute('data-oculto-captura');
  }

  function remover() {
    if (host) {
      host.remove();
      host = null;
      dock = null;
    }
    const rem = document.getElementById(ID_HOST);
    if (rem) rem.remove();
  }

  chrome.runtime?.onMessage?.addListener((msg, _sender, sendResponse) => {
    if (!msg || typeof msg !== 'object') return false;
    if (msg.tipo === 'ORQ_OVERLAY_ATUALIZAR') {
      atualizar(msg);
      sendResponse?.({ ok: true });
      return false;
    }
    if (msg.tipo === 'ORQ_OVERLAY_OCULTAR_CAPTURA') {
      ocultarCaptura(Boolean(msg.oculto));
      sendResponse?.({ ok: true });
      return false;
    }
    if (msg.tipo === 'ORQ_OVERLAY_REMOVER') {
      remover();
      sendResponse?.({ ok: true });
      return false;
    }
    return false;
  });
})();
