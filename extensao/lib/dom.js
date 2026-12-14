// Construção segura de DOM (C7-20.2 / C7-29.4): exclusivamente createElement, textContent e
// atributos explícitos. Zero sinks de HTML, zero atributos inline de estilo ou evento.

const SVG_NS = 'http://www.w3.org/2000/svg';
const ATTRS_BLOQUEADOS = new Set(['srcdoc', 'style']);

export function h(seletor, attrs, ...filhos) {
  const [tag, ...classes] = seletor.split('.');
  const el = document.createElement(tag || 'div');
  if (classes.length) el.className = classes.join(' ');
  if (attrs && (typeof attrs !== 'object' || attrs instanceof Node || Array.isArray(attrs))) {
    filhos.unshift(attrs);
    attrs = null;
  }
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      const kl = k.toLowerCase();
      if (k === 'on') {
        for (const [ev, fn] of Object.entries(v)) el.addEventListener(ev, fn);
      } else if (k === 'classe') {
        el.className = el.className ? `${el.className} ${v}` : String(v);
      } else if (k === 'texto') {
        el.textContent = String(v);
      } else if (
        k === 'value' ||
        k === 'checked' ||
        k === 'disabled' ||
        k === 'hidden' ||
        k === 'open' ||
        k === 'selected'
      ) {
        el[k] = v;
      } else if (ATTRS_BLOQUEADOS.has(kl) || kl.startsWith('on')) {
        continue;
      } else {
        el.setAttribute(k, v === true ? '' : String(v));
      }
    }
  }
  anexar(el, filhos);
  return el;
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

export function limpar(el, ...filhos) {
  el.replaceChildren();
  anexar(el, filhos);
  return el;
}

const ICONES_PATH = {
  sol: ['M12 8a4 4 0 1 0 0 8a4 4 0 0 0 0-8z', 'M12 2v2', 'M12 20v2', 'M4.9 4.9l1.4 1.4', 'M17.7 17.7l1.4 1.4', 'M2 12h2', 'M20 12h2', 'M4.9 19.1l1.4-1.4', 'M17.7 6.3l1.4-1.4'],
  lua: ['M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z'],
  pausa: ['M9 6v12', 'M15 6v12'],
  retomar: ['M8 5l11 7l-11 7z'],
  parar: ['M7 7h10v10H7z'],
  enviar: ['M12 19V5', 'M6 11l6-6l6 6'],
  atualizar: ['M20 11a8 8 0 1 0-2.3 5.7', 'M20 5v6h-6'],
  fechar: ['M6 6l12 12', 'M18 6L6 18'],
  check: ['M5 13l4 4L19 7'],
  alerta: ['M12 9v4', 'M12 17h.01', 'M10.3 4.3L2.8 17.5a2 2 0 0 0 1.7 3h15a2 2 0 0 0 1.7-3L13.7 4.3a2 2 0 0 0-3.4 0z'],
  camadas: ['M4 7h12v12H4z', 'M8 4h11v11'],
  lixeira: ['M5 7h14', 'M9 7V5h6v2', 'M7 7l1 12h8l1-12'],
  mais: ['M12 5v14', 'M5 12h14'],
  sair: ['M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4', 'M16 17l5-5l-5-5', 'M21 12H9'],
};

export function icone(nome, rotulo = '') {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('class', 'icone-svg');
  if (rotulo) {
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', rotulo);
  } else {
    svg.setAttribute('aria-hidden', 'true');
  }
  for (const d of ICONES_PATH[nome] || []) {
    const p = document.createElementNS(SVG_NS, 'path');
    p.setAttribute('d', d);
    svg.append(p);
  }
  return svg;
}
