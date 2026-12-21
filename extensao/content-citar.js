// Modo "citar trecho da página", injetado sob gesto da pessoa no quadro principal da aba
// ativa, em mundo isolado: não usa nem altera o JS da página.
// - Um único nó novo na página (host com Shadow DOM fechado), removido ao sair do modo.
// - Realce por atributos SVG (x/y/width/height) e CSS estático do shadow; zero estilo dinâmico.
// - A camada transparente recebe ponteiro e clique, então a página não aciona o que foi escolhido.
// - O HTML do trecho é reconstruído nó a nó por lista de permitidos (nada copiado cru da página).
// - Só aceita comandos da própria extensão; o resultado volta ao SW com o nonce de uso único.

(() => {
  if (globalThis.__CORPPANE_CITAR_V1__) return;

  // Nome visível: cópia de PRODUTO (lib/produto.js); script clássico não importa módulo.
  const PRODUTO = 'CorpPane';
  const ID_HOST = 'corppane-citar-v1';

  const LIM = Object.freeze({
    TEXTO_CHARS: 3_000,
    HTML_BYTES: 12 * 1024,
    RESERVA_FECHAMENTO: 640,
    SELETOR_CHARS: 512,
    TITULO_CHARS: 240,
    URL_CHARS: 2_048,
    ATRIBUTO_CHARS: 512,
    PROFUNDIDADE: 32,
    NOS: 4_000,
    PRAZO_MS: 3 * 60 * 1000,
  });

  // ---------- saneamento ----------

  const DESCARTAR = new Set([
    'script', 'style', 'noscript', 'template', 'iframe', 'frame', 'frameset', 'object', 'embed',
    'applet', 'link', 'meta', 'base', 'portal', 'slot', 'head', 'title',
  ]);
  const SO_A_TAG = new Set(['svg', 'math', 'canvas', 'video', 'audio', 'picture', 'textarea']);
  const SEM_FECHAMENTO = new Set(['area', 'br', 'col', 'hr', 'img', 'input', 'source', 'track', 'wbr']);
  const ATRIBUTOS_OK = new Set([
    'id', 'class', 'href', 'src', 'alt', 'title', 'name', 'type', 'role', 'lang', 'dir',
    'colspan', 'rowspan', 'for', 'placeholder', 'width', 'height',
  ]);
  const ATRIBUTOS_URL = new Set(['href', 'src']);
  const NOME_PARAM_SEGREDO =
    /(?:token|secret|passw|senha|signature|credential|api_?key|session|^sig$|^key$|^auth|^code$|^sid$|^jwt$|^x-amz-|^x-goog-)/i;

  const codificador = new TextEncoder();
  const bytes = (s) => codificador.encode(s).length;

  function cortarUtf8(s, max) {
    if (bytes(s) <= max) return s;
    let lo = 0;
    let hi = s.length;
    while (lo < hi) {
      const meio = Math.ceil((lo + hi) / 2);
      if (bytes(s.slice(0, meio)) <= max) lo = meio;
      else hi = meio - 1;
    }
    const c = s.charCodeAt(lo - 1);
    return s.slice(0, c >= 0xd800 && c <= 0xdbff ? lo - 1 : lo);
  }

  function pareceSegredo(v) {
    const s = String(v || '');
    if (/^[0-9a-f]{32,}$/i.test(s)) return true;
    if (s.length < 24 || !/^[A-Za-z0-9_\-+/=.%~]+$/.test(s)) return false;
    let classes = 0;
    if (/[a-z]/.test(s)) classes++;
    if (/[A-Z]/.test(s)) classes++;
    if (/[0-9]/.test(s)) classes++;
    return classes >= 3;
  }

  function luhn(digitos) {
    let soma = 0;
    let dobra = false;
    for (let i = digitos.length - 1; i >= 0; i--) {
      let d = digitos.charCodeAt(i) - 48;
      if (dobra) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      soma += d;
      dobra = !dobra;
    }
    return soma % 10 === 0;
  }

  /** Troca números com cara de cartão (13 a 19 dígitos que passam no Luhn). */
  function textoSemCartao(s) {
    return String(s || '').replace(/\b(?:\d[ -]?){12,18}\d\b/g, (m) => {
      const d = m.replace(/\D/g, '');
      return d.length >= 13 && d.length <= 19 && luhn(d) ? '[número removido]' : m;
    });
  }

  /** URL limpa: só http/https/mailto, sem usuário/senha e sem parâmetros com cara de segredo. */
  function sanearUrl(cru, base) {
    let u;
    try {
      u = new URL(String(cru || '').trim(), base || undefined);
    } catch {
      return null;
    }
    if (u.protocol === 'mailto:') return u.href.slice(0, LIM.URL_CHARS);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    u.username = '';
    u.password = '';
    if (u.search) {
      const remover = [];
      for (const nome of new Set(u.searchParams.keys())) {
        if (NOME_PARAM_SEGREDO.test(nome) || u.searchParams.getAll(nome).some(pareceSegredo)) remover.push(nome);
      }
      for (const nome of remover) u.searchParams.delete(nome);
    }
    if (u.hash) {
      const corpo = u.hash.slice(1);
      if (corpo.includes('=') || pareceSegredo(corpo)) u.hash = '';
    }
    return u.href.slice(0, LIM.URL_CHARS);
  }

  const escaparTexto = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const escaparAtributo = (s) => escaparTexto(s).replace(/"/g, '&quot;');

  function atributosSaneados(el) {
    let out = '';
    for (const a of Array.from(el.attributes || [])) {
      const nome = String(a.name || '').toLowerCase();
      if (!(ATRIBUTOS_OK.has(nome) || /^aria-[a-z-]{1,40}$/.test(nome))) continue;
      let v = String(a.value || '');
      if (ATRIBUTOS_URL.has(nome)) {
        v = sanearUrl(v, document.baseURI);
        if (!v) continue;
      } else {
        v = textoSemCartao(v);
      }
      out += ` ${nome}="${escaparAtributo(v.slice(0, LIM.ATRIBUTO_CHARS))}"`;
    }
    return out;
  }

  /** Reconstrói o HTML do elemento por lista de permitidos, com teto de bytes UTF-8. */
  function serializarSaneado(raiz, maxBytes = LIM.HTML_BYTES) {
    const partes = [];
    let total = 0;
    let cortado = false;
    let nos = 0;
    const limiteAbertura = Math.max(0, maxBytes - LIM.RESERVA_FECHAMENTO);
    const por = (s) => {
      partes.push(s);
      total += bytes(s);
    };

    function visitar(no, prof) {
      if (cortado) return;
      if (++nos > LIM.NOS) {
        cortado = true;
        return;
      }
      if (no.nodeType === 3) {
        const t = escaparTexto(textoSemCartao(no.data));
        if (!t) return;
        if (total + bytes(t) <= limiteAbertura) {
          por(t);
        } else {
          const resto = limiteAbertura - total;
          if (resto > 0) por(cortarUtf8(t, resto).replace(/&[a-z#0-9]*$/i, ''));
          cortado = true;
        }
        return;
      }
      if (no.nodeType !== 1) return;
      const tag = String(no.localName || '').toLowerCase();
      if (!/^[a-z][a-z0-9-]{0,31}$/.test(tag) || DESCARTAR.has(tag)) return;
      if (tag === 'input' && /^(?:password|hidden)$/i.test(no.getAttribute('type') || '')) return;
      const abre = `<${tag}${atributosSaneados(no)}>`;
      if (total + bytes(abre) > limiteAbertura) {
        cortado = true;
        return;
      }
      por(abre);
      if (SEM_FECHAMENTO.has(tag)) return;
      if (!SO_A_TAG.has(tag)) {
        if (prof >= LIM.PROFUNDIDADE) {
          if (no.firstChild) cortado = true;
        } else {
          for (const filho of Array.from(no.childNodes)) {
            visitar(filho, prof + 1);
            if (cortado) break;
          }
        }
      }
      por(`</${tag}>`);
    }

    visitar(raiz, 0);
    let html = partes.join('');
    if (bytes(html) > maxBytes) {
      html = cortarUtf8(html, maxBytes);
      cortado = true;
    }
    return { html, bytes: bytes(html), cortado };
  }

  // ---------- seletor e texto ----------

  const escaparCss = (s) => (globalThis.CSS && CSS.escape ? CSS.escape(s) : String(s).replace(/[^a-zA-Z0-9_-]/g, '\\$&'));

  function idEstavel(id) {
    return Boolean(id) && id.length <= 64 && !/\d{4,}/.test(id) && !/[0-9a-f]{8,}/i.test(id) && !/^:/.test(id);
  }

  function unico(sel, el) {
    try {
      const achados = document.querySelectorAll(sel);
      return achados.length === 1 && (!el || achados[0] === el);
    } catch {
      return false;
    }
  }

  function parteNth(n) {
    const tag = n.localName;
    const pai = n.parentElement;
    if (!pai) return tag;
    const irmaos = Array.from(pai.children).filter((c) => c.localName === tag);
    return irmaos.length > 1 ? `${tag}:nth-of-type(${irmaos.indexOf(n) + 1})` : tag;
  }

  function caminho(el, maxNiveis) {
    const partes = [];
    let n = el;
    let niveis = 0;
    while (n && n.nodeType === 1 && n !== document.documentElement && niveis < maxNiveis) {
      if (n !== el && idEstavel(n.id) && unico(`#${escaparCss(n.id)}`)) {
        partes.unshift(`#${escaparCss(n.id)}`);
        break;
      }
      if (n === document.body) {
        partes.unshift('body');
        break;
      }
      partes.unshift(parteNth(n));
      n = n.parentElement;
      niveis++;
    }
    return partes.join(' > ');
  }

  function seletorEstavel(el) {
    if (idEstavel(el.id)) {
      const s = `#${escaparCss(el.id)}`;
      if (unico(s, el)) return s;
    }
    for (const attr of ['data-testid', 'data-test', 'data-qa']) {
      const v = el.getAttribute(attr);
      if (v && v.length <= 80 && !pareceSegredo(v)) {
        const s = `${el.localName}[${attr}="${escaparCss(v)}"]`;
        if (unico(s, el)) return s;
      }
    }
    let s = caminho(el, 12);
    if (!unico(s, el)) s = caminho(el, 1_000);
    return s.slice(0, LIM.SELETOR_CHARS);
  }

  function textoVisivel(el) {
    if (el.localName === 'iframe' || el.localName === 'frame') return { texto: '[quadro incorporado]', cortado: false };
    const bruto = String(el.innerText ?? el.textContent ?? '')
      .replace(/[ \t ]+/g, ' ')
      .replace(/ *\n */g, '\n')
      .replace(/\n{3,}/g, '\n\n')
      .trim();
    const limpo = textoSemCartao(bruto);
    return { texto: limpo.slice(0, LIM.TEXTO_CHARS), cortado: limpo.length > LIM.TEXTO_CHARS };
  }

  function medirRetangulo(el) {
    try {
      const r = el.getBoundingClientRect();
      if (!r || !Number.isFinite(r.width) || !Number.isFinite(r.height)) return null;
      const vw = Math.max(1, Math.round(window.innerWidth || 1));
      const vh = Math.max(1, Math.round(window.innerHeight || 1));
      const x = Math.max(0, Math.min(vw, Math.round(r.left)));
      const y = Math.max(0, Math.min(vh, Math.round(r.top)));
      const dir = Math.max(0, Math.min(vw, Math.round(r.right)));
      const baixo = Math.max(0, Math.min(vh, Math.round(r.bottom)));
      const width = Math.max(0, dir - x);
      const height = Math.max(0, baixo - y);
      if (width < 4 || height < 4) return null;
      const dpr = Number.isFinite(window.devicePixelRatio) && window.devicePixelRatio > 0 ? window.devicePixelRatio : 1;
      return { x, y, width, height, dpr, vw, vh };
    } catch {
      return null;
    }
  }

  function capturar(el) {
    const t = textoVisivel(el);
    const h = serializarSaneado(el, LIM.HTML_BYTES);
    return {
      tipo: 'elemento',
      seletor: seletorEstavel(el),
      url: sanearUrl(location.href) || '',
      titulo: String(document.title || '').trim().slice(0, LIM.TITULO_CHARS),
      tag: String(el.localName || '').slice(0, 32),
      texto: t.texto,
      texto_cortado: t.cortado,
      html: h.html,
      html_bytes: h.bytes,
      html_cortado: h.cortado,
      rect: medirRetangulo(el),
    };
  }

  // ---------- modo de seleção ----------

  const SVG_NS = 'http://www.w3.org/2000/svg';
  const CSS_SELECAO = `
    :host {
      all: initial;
      position: fixed;
      top: 0;
      left: 0;
      width: 0;
      height: 0;
      z-index: 2147483646;
    }
    .camada {
      position: fixed;
      inset: 0;
      cursor: crosshair;
      background: transparent;
      z-index: 2147483646;
    }
    svg {
      position: fixed;
      inset: 0;
      width: 100vw;
      height: 100vh;
      pointer-events: none;
      overflow: visible;
      z-index: 2147483646;
    }
    .realce {
      fill: rgba(246, 212, 25, 0.16);
      stroke: #f6d419;
      stroke-width: 2;
    }
    .etiqueta-fundo {
      fill: #161411;
    }
    .etiqueta {
      fill: #ecebe8;
      font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
      font-size: 12px;
    }
    .barra {
      position: fixed;
      left: 50%;
      bottom: 14px;
      transform: translateX(-50%);
      z-index: 2147483647;
      display: flex;
      align-items: center;
      gap: 10px;
      max-width: min(560px, calc(100vw - 24px));
      padding: 8px 12px;
      border-radius: 12px;
      background: #161411;
      color: #ecebe8;
      border: 1px solid #f6d419;
      box-shadow: 0 10px 28px rgba(0, 0, 0, 0.36);
      font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      font-size: 13px;
      line-height: 1.35;
      box-sizing: border-box;
    }
    .barra-texto {
      display: grid;
      gap: 2px;
      min-width: 0;
    }
    .barra-titulo {
      font-weight: 600;
    }
    .barra-dica {
      color: #cfcdcb;
    }
    button {
      font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      font-size: 13px;
      font-weight: 500;
      min-height: 36px;
      padding: 0 10px;
      border-radius: 8px;
      border: 1px solid #43413c;
      background: #161411;
      color: #ecebe8;
      cursor: pointer;
      white-space: nowrap;
    }
    button:focus-visible {
      outline: 2px solid #f6d419;
      outline-offset: 2px;
    }
  `;

  let sessao = null;

  function enviarAoSw(msg) {
    try {
      if (typeof chrome !== 'undefined' && chrome.runtime?.id) {
        chrome.runtime.sendMessage(msg)?.catch?.(() => {});
      }
    } catch {
      // extensão recarregada: não há a quem avisar
    }
  }

  function rotuloDe(el) {
    let r = el.localName;
    if (idEstavel(el.id)) r += `#${el.id}`;
    else if (typeof el.className === 'string' && el.className.trim()) r += `.${el.className.trim().split(/\s+/)[0]}`;
    return r.slice(0, 60);
  }

  function desenhar() {
    if (!sessao) return;
    const { alvo, rect, fundo, etiqueta } = sessao;
    if (!alvo || !alvo.isConnected) {
      rect.setAttribute('width', '0');
      rect.setAttribute('height', '0');
      fundo.setAttribute('width', '0');
      etiqueta.textContent = '';
      return;
    }
    const r = alvo.getBoundingClientRect();
    rect.setAttribute('x', String(Math.round(r.left)));
    rect.setAttribute('y', String(Math.round(r.top)));
    rect.setAttribute('width', String(Math.max(0, Math.round(r.width))));
    rect.setAttribute('height', String(Math.max(0, Math.round(r.height))));
    etiqueta.textContent = `${rotuloDe(alvo)} · ${Math.round(r.width)}×${Math.round(r.height)}`;
    const yEtiqueta = r.top >= 22 ? r.top - 20 : Math.min(r.bottom + 2, window.innerHeight - 20);
    const xEtiqueta = Math.max(0, Math.min(r.left, window.innerWidth - 40));
    let largura = 120;
    try {
      largura = Math.ceil(etiqueta.getComputedTextLength()) + 12;
    } catch {
      // sem layout (documento oculto)
    }
    fundo.setAttribute('x', String(Math.round(xEtiqueta)));
    fundo.setAttribute('y', String(Math.round(yEtiqueta)));
    fundo.setAttribute('width', String(largura));
    fundo.setAttribute('height', '18');
    etiqueta.setAttribute('x', String(Math.round(xEtiqueta) + 6));
    etiqueta.setAttribute('y', String(Math.round(yEtiqueta) + 13));
  }

  function elementoNoPonto(x, y) {
    if (!sessao) return null;
    for (const el of document.elementsFromPoint(x, y)) {
      if (el === sessao.host || el === document.documentElement) continue;
      return el;
    }
    return null;
  }

  function escolher(el) {
    if (!sessao || !el || el === sessao.alvo) return;
    sessao.alvo = el;
    sessao.descida = [];
    desenhar();
  }

  function subir() {
    if (!sessao?.alvo) return false;
    const pai = sessao.alvo.parentElement;
    if (!pai || pai === document.documentElement || sessao.alvo === document.body) return false;
    sessao.descida.push(sessao.alvo);
    sessao.alvo = pai;
    desenhar();
    return true;
  }

  function descer() {
    if (!sessao?.alvo) return false;
    let prox = sessao.descida.pop() || null;
    if (!prox || !prox.isConnected || prox.parentElement !== sessao.alvo) {
      sessao.descida = [];
      prox = Array.from(sessao.alvo.children).find((c) => !DESCARTAR.has(c.localName)) || null;
    }
    if (!prox) return false;
    sessao.alvo = prox;
    desenhar();
    return true;
  }

  function encerrar() {
    if (!sessao) return false;
    const s = sessao;
    sessao = null;
    clearTimeout(s.timer);
    for (const [alvo, tipo, fn, opc] of s.ouvintes) alvo.removeEventListener(tipo, fn, opc);
    s.host.remove();
    return true;
  }

  function confirmar() {
    if (!sessao?.alvo || !sessao.alvo.isConnected) return { ok: false, codigo: 'sem_alvo' };
    const { nonce, aoTerminar } = sessao;
    const citacao = capturar(sessao.alvo);
    encerrar();
    const msg = { tipo: 'ORQ_CITACAO_RESULTADO', nonce, citacao };
    if (aoTerminar) {
      aoTerminar(msg);
    } else if (typeof requestAnimationFrame === 'function') {
      // Aguarda 1 quadro após remover o overlay para o print recortado sair limpo.
      requestAnimationFrame(() => requestAnimationFrame(() => enviarAoSw(msg)));
    } else {
      enviarAoSw(msg);
    }
    return { ok: true };
  }

  function cancelar(motivo = 'cancelado') {
    if (!sessao) return { ok: false, codigo: 'sem_selecao' };
    const { nonce, aoTerminar } = sessao;
    encerrar();
    const msg = { tipo: 'ORQ_CITACAO_CANCELADA', nonce, motivo };
    if (aoTerminar) aoTerminar(msg);
    else enviarAoSw(msg);
    return { ok: true };
  }

  function comando(c) {
    if (!sessao) return { ok: false, codigo: 'sem_selecao' };
    if (c === 'pai') return { ok: subir() };
    if (c === 'filho') return { ok: descer() };
    if (c === 'confirmar') return confirmar();
    if (c === 'cancelar') return cancelar('cancelado');
    return { ok: false, codigo: 'comando_desconhecido' };
  }

  function montar() {
    const host = document.createElement('div');
    host.id = ID_HOST;
    const shadow = host.attachShadow({ mode: 'closed' });
    const estilo = document.createElement('style');
    estilo.textContent = CSS_SELECAO;

    const camada = document.createElement('div');
    camada.className = 'camada';

    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('aria-hidden', 'true');
    const rect = document.createElementNS(SVG_NS, 'rect');
    rect.setAttribute('class', 'realce');
    rect.setAttribute('rx', '2');
    const fundo = document.createElementNS(SVG_NS, 'rect');
    fundo.setAttribute('class', 'etiqueta-fundo');
    fundo.setAttribute('rx', '4');
    const etiqueta = document.createElementNS(SVG_NS, 'text');
    etiqueta.setAttribute('class', 'etiqueta');
    svg.append(rect, fundo, etiqueta);

    const barra = document.createElement('div');
    barra.className = 'barra';
    barra.setAttribute('role', 'status');
    const textoBarra = document.createElement('div');
    textoBarra.className = 'barra-texto';
    const titulo = document.createElement('div');
    titulo.className = 'barra-titulo';
    titulo.textContent = `${PRODUTO}: escolha o trecho para citar`;
    const dica = document.createElement('div');
    dica.className = 'barra-dica';
    dica.textContent = 'Clique para citar · ↑ de fora · ↓ de dentro · Enter cita · Esc cancela';
    textoBarra.append(titulo, dica);
    const btnCancelar = document.createElement('button');
    btnCancelar.type = 'button';
    btnCancelar.textContent = 'Cancelar';
    btnCancelar.addEventListener('click', (ev) => {
      if (!ev.isTrusted) return;
      ev.stopPropagation();
      cancelar('cancelado');
    });
    barra.append(textoBarra, btnCancelar);

    shadow.append(estilo, camada, svg, barra);
    return { host, shadow, camada, barra, btnCancelar, rect, fundo, etiqueta };
  }

  /**
   * Abre o modo de seleção. `aoTerminar` só existe para teste sem extensão; na extensão o
   * resultado vai ao SW por `chrome.runtime.sendMessage` com o nonce.
   */
  function iniciar({ nonce, prazoMs = LIM.PRAZO_MS, aoTerminar = null } = {}) {
    const tipo = String(document.contentType || 'text/html').toLowerCase();
    if (tipo !== 'text/html' && tipo !== 'application/xhtml+xml') {
      return { ok: false, codigo: 'pagina_restrita' };
    }
    if (typeof nonce !== 'string' || !/^[0-9a-f]{16,64}$/.test(nonce)) {
      return { ok: false, codigo: 'nonce_invalido' };
    }
    if (sessao) encerrar();
    const m = montar();
    const ouvintes = [];
    const ouvir = (alvo, tipoEv, fn, opc) => {
      alvo.addEventListener(tipoEv, fn, opc);
      ouvintes.push([alvo, tipoEv, fn, opc]);
    };
    sessao = { nonce, aoTerminar, alvo: null, descida: [], ouvintes, timer: null, ...m };

    const engolir = (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
    };
    ouvir(m.camada, 'pointermove', (ev) => {
      if (!ev.isTrusted) return;
      escolher(elementoNoPonto(ev.clientX, ev.clientY));
    });
    for (const t of ['pointerdown', 'pointerup', 'mousedown', 'mouseup', 'auxclick', 'dblclick', 'contextmenu']) {
      ouvir(m.camada, t, engolir);
    }
    ouvir(m.camada, 'click', (ev) => {
      engolir(ev);
      if (!ev.isTrusted) return;
      escolher(elementoNoPonto(ev.clientX, ev.clientY));
      confirmar();
    });
    ouvir(m.barra, 'pointerdown', (ev) => ev.stopPropagation());
    ouvir(
      window,
      'keydown',
      (ev) => {
        if (!ev.isTrusted || !sessao) return;
        let feito = true;
        if (ev.key === 'Escape') cancelar('cancelado');
        else if (ev.key === 'ArrowUp') subir();
        else if (ev.key === 'ArrowDown') descer();
        else if (ev.key === 'Enter' && m.shadow.activeElement !== m.btnCancelar) confirmar();
        else feito = false;
        if (feito) {
          ev.preventDefault();
          ev.stopImmediatePropagation();
        }
      },
      true,
    );
    ouvir(window, 'scroll', desenhar, { capture: true, passive: true });
    ouvir(window, 'resize', desenhar, { passive: true });
    ouvir(window, 'pagehide', () => cancelar('pagina_saiu'));

    const prazo = Number(prazoMs);
    sessao.timer = setTimeout(() => cancelar('prazo'), Number.isFinite(prazo) && prazo > 0 ? Math.min(prazo, LIM.PRAZO_MS) : LIM.PRAZO_MS);

    (document.documentElement || document.body).append(m.host);
    return { ok: true };
  }

  globalThis.__CORPPANE_CITAR_V1__ = Object.freeze({
    iniciar,
    comando,
    encerrar,
    capturar,
    seletorEstavel,
    serializarSaneado,
    sanearUrl,
    textoSemCartao,
    ativo: () => Boolean(sessao),
  });

  if (typeof chrome !== 'undefined' && chrome.runtime?.onMessage) {
    chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
      if (!msg || typeof msg !== 'object') return false;
      // Só a própria extensão (SW ou painel), nunca outra aba.
      if (!sender || sender.id !== chrome.runtime.id || sender.tab) return false;
      if (msg.tipo === 'ORQ_CITAR_INICIAR') {
        sendResponse(iniciar({ nonce: msg.nonce, prazoMs: msg.prazo_ms }));
        return false;
      }
      if (msg.tipo === 'ORQ_CITAR_COMANDO') {
        sendResponse(comando(String(msg.comando || '')));
        return false;
      }
      return false;
    });
  }
})();
