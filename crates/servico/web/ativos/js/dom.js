// Construção segura de DOM (W-11, C-27, PS-C4): só createElement / textContent /
// atributos explícitos. Nenhuma API que interprete texto como marcação.

const SVG_NS = 'http://www.w3.org/2000/svg';
const ATTRS_PROIBIDOS = new Set(['style', 'srcdoc', 'innerhtml', 'outerhtml']);

/**
 * h('div.classe1.classe2', { atributo: valor, on: { click() {} } }, ...filhos)
 * Filhos: Node, texto (vira nó de texto), número, array, null/false (ignorados).
 */
export function h(seletor, attrs, ...filhos) {
  const [tag, ...classes] = seletor.split('.');
  const el = document.createElement(tag || 'div');
  if (classes.length) el.className = classes.join(' ');
  if (attrs && (typeof attrs !== 'object' || attrs instanceof Node || Array.isArray(attrs))) {
    filhos.unshift(attrs);
    attrs = null;
  }
  if (attrs) aplicarAtributos(el, attrs);
  anexar(el, filhos);
  return el;
}

function aplicarAtributos(el, attrs) {
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    const kl = k.toLowerCase();
    if (k === 'on') {
      for (const [ev, fn] of Object.entries(v)) el.addEventListener(ev, fn);
    } else if (k === 'classe') {
      el.className = el.className ? `${el.className} ${v}` : v;
    } else if (k === 'texto') {
      el.textContent = String(v);
    } else if (k === 'value' || k === 'checked' || k === 'disabled' || k === 'hidden' || k === 'open' || k === 'selected') {
      el[k] = v;
    } else if (ATTRS_PROIBIDOS.has(kl) || kl.startsWith('on')) {
      // proibido por W-11 / C-8 / PS-C4: nunca aplicado
      continue;
    } else {
      el.setAttribute(k, v === true ? '' : String(v));
    }
  }
}

export function anexar(el, filhos) {
  for (const f of filhos) {
    if (f === null || f === undefined || f === false || f === true) continue;
    if (Array.isArray(f)) anexar(el, f);
    else if (typeof f === 'string' || typeof f === 'number') el.append(document.createTextNode(String(f)));
    else el.append(f);
  }
  return el;
}

export function texto(t) {
  return document.createTextNode(t === null || t === undefined ? '' : String(t));
}

export function limpar(el, ...filhos) {
  el.replaceChildren();
  anexar(el, filhos);
  return el;
}

export function $(sel, raiz = document) {
  return raiz.querySelector(sel);
}

// Ícones estáticos do próprio código (nunca SVG vindo de dados, C-27).
const ICONES = {
  lupa: ['M11 4a7 7 0 1 0 0 14a7 7 0 0 0 0-14z', 'M20 20l-4-4'],
  sol: ['M12 8a4 4 0 1 0 0 8a4 4 0 0 0 0-8z', 'M12 2v2', 'M12 20v2', 'M4.9 4.9l1.4 1.4', 'M17.7 17.7l1.4 1.4', 'M2 12h2', 'M20 12h2', 'M4.9 19.1l1.4-1.4', 'M17.7 6.3l1.4-1.4'],
  lua: ['M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z'],
  voltar: ['M15 5l-7 7l7 7'],
  fechar: ['M6 6l12 12', 'M18 6L6 18'],
  foco: ['M4 9V4h5', 'M20 9V4h-5', 'M4 15v5h5', 'M20 15v5h-5'],
  mais: ['M5 12h.01', 'M12 12h.01', 'M19 12h.01'],
  anexar: ['M20 11.5l-8.2 8.2a5 5 0 0 1-7.1-7.1l8.5-8.5a3.3 3.3 0 0 1 4.7 4.7l-8.5 8.5a1.7 1.7 0 0 1-2.4-2.4l7.8-7.8'],
  enviar: ['M12 19V5', 'M6 11l6-6l6 6'],
  parar: ['M7 7h10v10H7z'],
  copiar: ['M9 9h10v10H9z', 'M5 15V5h10'],
  nos: ['M5 5h14v6H5z', 'M5 13h14v6H5z', 'M8 8h.01', 'M8 16h.01'],
  novo: ['M12 5v14', 'M5 12h14'],
  relogio: ['M12 4a8 8 0 1 0 0 16a8 8 0 0 0 0-16z', 'M12 8v4l3 2'],
  pasta: ['M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z'],
  terminal: ['M4 6h16v12H4z', 'M8 10l2.5 2L8 14', 'M12.5 14H16'],
  dif: ['M6 4h9l3 3v13H6z', 'M10 11h4', 'M12 9v4', 'M10 16h4'],
  chevron: ['M9 6l6 6l-6 6'],
  chevronBaixo: ['M6 9l6 6l6-6'],
  menu: ['M4 7h16', 'M4 12h16', 'M4 17h16'],
  recolher: ['M4 5h16v14H4z', 'M9 5v14', 'M15 9l-3 3 3 3'],
  caixa: ['M4 4h16v16H4z', 'M4 13h5l2 3h2l2-3h5'],
  ideias: ['M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9z', 'M18.5 15.5l.8 2.2 2.2.8-2.2.8-.8 2.2-.8-2.2-2.2-.8 2.2-.8z'],
  porti: ['M12 3a7 7 0 0 0-7 7v4l-2 2h18l-2-2v-4a7 7 0 0 0-7-7z', 'M9.5 19a2.5 2.5 0 0 0 5 0'],
  subir: ['M12 16V4', 'M7 9l5-5 5 5', 'M5 20h14'],
  equipe: ['M9 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7z', 'M3 20a6 6 0 0 1 12 0', 'M16.5 11a2.5 2.5 0 1 0 0-5', 'M17 14a4.5 4.5 0 0 1 4 4.5'],
  agenda: ['M5 6h14v14H5z', 'M8 3v4', 'M16 3v4', 'M5 10h14'],
  conversas: ['M4 5h16v11H9l-5 4z'],
  livro: ['M5 4.5h10a2.5 2.5 0 0 1 2.5 2.5V20H7.5A2.5 2.5 0 0 1 5 17.5z', 'M9 9h5', 'M9 13h4'],
  globo: ['M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z', 'M3 12h18', 'M12 3a13 13 0 0 1 0 18', 'M12 3a13 13 0 0 0 0 18'],
  apps: ['M4 4h6.5v6.5H4z', 'M13.5 4H20v6.5h-6.5z', 'M4 13.5h6.5V20H4z', 'M13.5 13.5H20V20h-6.5z'],
  camadas: ['M4 7h12v12H4z', 'M8 4h11v11'],
  dividir: ['M4 5h16v14H4z', 'M12 5v14'],
  dividirV: ['M4 5h16v14H4z', 'M4 12h16'],
  mesa: ['M3 5h18v14H3z', 'M9 5v14'],
  externo: ['M14 5h5v5', 'M10 14L19 5', 'M18 13v6H5V6h6'],
  recarregar: ['M20 11a8 8 0 1 0-2.3 5.7', 'M20 5v6h-6'],
  arquivo: ['M6 3h9l4 4v14H6z', 'M14 3v5h5'],
  pastaAberta: ['M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v1H5l-2 9z', 'M5 10h16l-2 9H3z'],
  novaPasta: ['M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z', 'M12 10v6', 'M9 13h6'],
  novoArquivo: ['M6 3h9l4 4v14H6z', 'M14 3v5h5', 'M12 11v6', 'M9 14h6'],
  imagem: ['M4 5h16v14H4z', 'M8.5 10a1.5 1.5 0 1 0 0-3a1.5 1.5 0 0 0 0 3z', 'M4 17l5-5 4 4 3-3 4 4'],
  video: ['M4 6h12v12H4z', 'M16 10l4-2v8l-4-2z'],
  audio: ['M9 18a2 2 0 1 0 0-4a2 2 0 0 0 0 4z', 'M17 16a2 2 0 1 0 0-4a2 2 0 0 0 0 4z', 'M11 16V6l8-2v10'],
  microfone: ['M9 5a3 3 0 0 1 6 0v6a3 3 0 0 1-6 0z', 'M5 11a7 7 0 0 0 14 0', 'M12 18v4', 'M8 22h8'],
  altoFalante: ['M11 5L6 9H3v6h3l5 4z', 'M15.5 8.5a5 5 0 0 1 0 7', 'M18.5 5.5a9 9 0 0 1 0 13'],
  codigo: ['M8 9l-4 3 4 3', 'M16 9l4 3-4 3', 'M13.5 6l-3 12'],
  tabela: ['M4 5h16v14H4z', 'M4 10h16', 'M4 15h16', 'M10 5v14'],
  cadeado: ['M6 11h12v9H6z', 'M8 11V8a4 4 0 0 1 8 0v3'],
  baixar: ['M12 4v12', 'M7 11l5 5 5-5', 'M5 20h14'],
  editar: ['M4 20h4l10.5-10.5-4-4L4 16z', 'M13.5 6.5l4 4'],
  salvar: ['M5 4h11l3 3v13H5z', 'M8 4v5h7V4', 'M8 20v-6h8v6'],
  lixeira: ['M5 7h14', 'M9 7V4h6v3', 'M7 7l1 13h8l1-13'],
  historico: ['M4 12a8 8 0 1 0 2.3-5.6', 'M4 5v5h5', 'M12 8v4l3 2'],
  webhook: ['M10 13a4 4 0 1 1 5.6-3.6', 'M14 11a4 4 0 1 1-5.6 3.6'],
  fixar: ['M12 17v5', 'M9 4h6l-1 5 3 3H7l3-3-1-5z'],
  link: ['M10 13a5 5 0 0 0 7.1 0l2.1-2.1a5 5 0 0 0-7.1-7.1L10.8 5', 'M14 11a5 5 0 0 0-7.1 0L4.8 13.1a5 5 0 0 0 7.1 7.1l1.3-1.3'],
  olho: ['M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6S2 12 2 12z', 'M12 9.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5z'],
  config: ['M12 9a3 3 0 1 0 0 6a3 3 0 0 0 0-6z', 'M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3a1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1-1.5a1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8a1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1a1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3h.1a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5a1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8v.1a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z'],
};

export function icone(nome, rotulo) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', '18');
  svg.setAttribute('height', '18');
  svg.setAttribute('class', 'icone-svg');
  if (rotulo) {
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', rotulo);
  } else {
    svg.setAttribute('aria-hidden', 'true');
  }
  for (const d of ICONES[nome] || []) {
    const p = document.createElementNS(SVG_NS, 'path');
    p.setAttribute('d', d);
    svg.append(p);
  }
  return svg;
}

/** Botão padrão do sistema visual. */
export function botao(rotulo, opcoes = {}, aoClicar) {
  const { classe = '', icone: ic, rotuloAria, tipo = 'button', ...resto } = opcoes;
  const b = h(`button.botao${classe ? '.' + classe.split(' ').join('.') : ''}`, { type: tipo, 'aria-label': rotuloAria, ...resto });
  if (ic) b.append(icone(ic));
  if (rotulo) b.append(document.createTextNode(rotulo));
  if (aoClicar) b.addEventListener('click', aoClicar);
  return b;
}
