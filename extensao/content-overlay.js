// Overlay discreto injetado nas abas controladas pelo Orquestrador (C7-20.3 / C7-29.4).
// - Shadow DOM fechado (`mode: 'closed'`) com fonte sans-serif explícita em .dock (evita armadilha all:initial no Chromium).
// - Construção 100% segura por createElement/textContent e classes/atributos CSS (zero sinks DOM/JS).
// - Apenas Pausar e Parar disponíveis na aba (exigindo event.isTrusted === true); Retomar existe somente no Side Panel.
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
      max-width: min(520px, calc(100vw - 24px));
      padding: 8px 12px;
      border-radius: 12px;
      background: #161411;
      color: #ecebe8;
      border: 1px solid #43413c;
      box-shadow: 0 10px 28px rgba(0, 0, 0, 0.36);
      font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      font-size: 13px;
      line-height: 1.35;
      box-sizing: border-box;
    }
    .dock[data-estado="ajuda"] {
      border-color: #f6d419;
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
    .dock[data-estado="pausado"] .sinal i { background: #a5a4a2; transform: scaleY(0.45); }
    .dock[data-estado="concluido"] .sinal i { background: #29c090; transform: scaleY(0.75); }
    @keyframes orqBarras {
      0%, 100% { transform: scaleY(0.32); }
      50% { transform: scaleY(1); }
    }
    .detalhes {
      min-width: 0;
      flex: 1;
      display: grid;
      gap: 2px;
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
      color: #cfcdcb;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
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
    button:hover:not(:disabled) {
      background: #151410;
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
      color: #df2e40;
    }
    button.parar:hover:not(:disabled) {
      background: #461f1f;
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
  let tituloEl = null;
  let subtituloEl = null;
  let btnPausar = null;
  let btnRecolher = null;
  let pausado = false;
  let recolhido = false;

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

    tituloEl = document.createElement('div');
    tituloEl.className = 'titulo';
    tituloEl.textContent = `${PRODUTO} nesta aba`;

    subtituloEl = document.createElement('div');
    subtituloEl.className = 'subtitulo';
    subtituloEl.textContent = 'Aguardando próximo passo';

    detalhes.append(tituloEl, subtituloEl);

    const acoes = document.createElement('div');
    acoes.className = 'acoes';

    // Apenas Pausar e Parar existem no overlay; Retomar exige ação explícita no Side Panel.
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

    acoes.append(btnPausar, btnParar, btnRecolher);
    dock.append(sinal, detalhes, acoes);
    shadow.append(dock);
    (document.body || document.documentElement).append(host);
  }

  function atualizar(msg) {
    garantirMontagem();
    const estado = String(msg.estado || 'executando');
    pausado = estado === 'pausado';
    dock.setAttribute('data-estado', estado);
    btnPausar.textContent = pausado ? 'Pausado' : 'Pausar';
    btnPausar.disabled = pausado;

    if (estado === 'ajuda') {
      tituloEl.textContent = 'Sua ajuda é necessária';
      subtituloEl.textContent = String(msg.contexto || 'Conclua a etapa na página e avise no painel.');
    } else if (estado === 'pausado') {
      tituloEl.textContent = `${PRODUTO} pausado`;
      subtituloEl.textContent = `Retome pelo painel lateral do ${PRODUTO}.`;
    } else if (estado === 'concluido') {
      tituloEl.textContent = `${PRODUTO} pronto`;
      subtituloEl.textContent = String(msg.contexto || 'Ação concluída nesta aba.');
    } else {
      const acao = msg.acao ? `Ação: ${msg.acao}` : 'Executando';
      tituloEl.textContent = `${PRODUTO} atuando`;
      subtituloEl.textContent = String(msg.contexto || acao);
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
