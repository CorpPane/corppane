// Reconciliação incremental de DOM (keyed) 100% compatível com CSP C-8 / Trusted Types (PS-C4)
// e com dom-falso.mjs (sem depender de innerHTML nem de style inline).

const mapasLista = new WeakMap();
const assinSelect = new WeakMap();
const assinSlot = new WeakMap();

/**
 * Reconcilia os filhos diretos de `pai` contra `itens` preservando nós existentes pela chave.
 * Nós cuja chave permanece nunca saem do DOM quando já estão na posição correta — preservam foco,
 * hover, <details open>, seleção de texto, scroll interno e transições CSS.
 */
export function reconciliarLista(pai, itens, chaveFn, criarFn, atualizarFn) {
  if (!pai) return [];
  const lista = Array.isArray(itens) ? itens : [];
  let mapa = mapasLista.get(pai);
  if (!mapa) {
    mapa = new Map();
    mapasLista.set(pai, mapa);
  }

  const ativas = new Set();
  const nos = [];
  for (let i = 0; i < lista.length; i++) {
    const item = lista[i];
    const chave = String(chaveFn(item, i));
    let el = mapa.get(chave);
    if (!el) {
      el = criarFn(item, i);
      if (!el) continue;
      mapa.set(chave, el);
    }
    if (atualizarFn) atualizarFn(el, item, i);
    ativas.add(chave);
    nos.push(el);
  }

  for (const [k, el] of mapa) {
    if (!ativas.has(k)) {
      mapa.delete(k);
      if (el && el.parentNode === pai) el.remove();
    }
  }

  const manter = new Set(nos);
  if (typeof pai.insertBefore === 'function') {
    for (const c of [...pai.childNodes]) {
      if (!manter.has(c)) c.remove();
    }
    let cursor = pai.firstChild;
    for (const no of nos) {
      if (cursor === no) {
        cursor = cursor.nextSibling;
      } else {
        pai.insertBefore(no, cursor || null);
      }
    }
    return nos;
  }

  // Caminho compatível com dom-falso.mjs (sem insertBefore): preserva nós intactos em
  // atualizações, remoções e acréscimos no fim; só recorre a replaceChildren em reordenações.
  for (const c of [...pai.childNodes]) {
    if (!manter.has(c)) c.remove();
  }
  const atuais = pai.childNodes;
  let mesmoPrefixo = atuais.length <= nos.length;
  if (mesmoPrefixo) {
    for (let i = 0; i < atuais.length; i++) {
      if (atuais[i] !== nos[i]) {
        mesmoPrefixo = false;
        break;
      }
    }
  }
  if (mesmoPrefixo) {
    if (nos.length > atuais.length) pai.append(...nos.slice(atuais.length));
  } else {
    pai.replaceChildren(...nos);
  }
  return nos;
}

/**
 * Sincroniza as <option> de um <select> apenas quando a assinatura das opções muda.
 * Evita fechar dropdowns abertos durante eventos SSE.
 */
export function sincronizarSelect(sel, opcoes, valor) {
  if (!sel) return false;
  const lista = (Array.isArray(opcoes) ? opcoes : []).map((o) => (
    Array.isArray(o) ? { valor: String(o[0] ?? ''), nome: String(o[1] ?? o[0] ?? '') }
      : { valor: String(o?.valor ?? ''), nome: String(o?.nome ?? o?.valor ?? '') }
  ));
  const assin = lista.map((o) => `${o.valor}\x00${o.nome}`).join('\x01');
  let reconstruiu = false;
  if (assinSelect.get(sel) !== assin || sel.childNodes.length !== lista.length) {
    assinSelect.set(sel, assin);
    const frag = document.createDocumentFragment();
    for (const o of lista) {
      const opt = document.createElement('option');
      opt.value = o.valor;
      opt.textContent = o.nome;
      frag.append(opt);
    }
    sel.replaceChildren(frag);
    reconstruiu = true;
  }
  const alvo = valor === undefined || valor === null ? '' : String(valor);
  const temAlvo = lista.some((o) => o.valor === alvo);
  const efetivo = temAlvo ? alvo : (lista[0] ? lista[0].valor : '');
  if (sel.value !== efetivo) sel.value = efetivo;
  return reconstruiu;
}

/**
 * Executa `fn(el)` apenas quando `assinatura` muda em relação à última pintura deste slot.
 * Impede reconstrução de subárvores idênticas (preserva spinners, hover, foco e <details>).
 */
export function atualizarSlot(el, assinatura, fn) {
  if (!el) return false;
  if (assinSlot.get(el) === assinatura) return false;
  assinSlot.set(el, assinatura);
  fn(el);
  return true;
}

/** Limpa o cache interno de assinatura/lista de um container (ex.: troca de área ou reset). */
export function esquecerContainer(el) {
  if (!el) return;
  mapasLista.delete(el);
  assinSelect.delete(el);
  assinSlot.delete(el);
}

function chaveDetalhePadrao(d, idx) {
  const atr = d.getAttribute('data-detalhe-chave') || d.getAttribute('data-c6-detalhe') || d.getAttribute('data-colega-resp') || d.getAttribute('data-no-hist');
  if (atr) return `a:${atr}`;
  const anc = typeof d.closest === 'function'
    ? d.closest('[data-tarefa-id], [data-agendado-id], [data-rotina-id], [data-fonte-slug], [data-regra-id], [data-chave-id], [data-entrega-id], [data-no], [data-sessao]')
    : null;
  let idAnc = '';
  if (anc) {
    for (const k of ['data-tarefa-id', 'data-agendado-id', 'data-rotina-id', 'data-fonte-slug', 'data-regra-id', 'data-chave-id', 'data-entrega-id', 'data-no', 'data-sessao']) {
      const v = anc.getAttribute(k);
      if (v) { idAnc = `${k}=${v}`; break; }
    }
  }
  const sum = d.querySelector ? d.querySelector('summary') : null;
  const cls = d.className || '';
  return `${idAnc}|${cls}|${sum ? sum.textContent.trim().slice(0, 80) : idx}`;
}

/** Captura o conjunto de chaves dos <details> abertos dentro de `raiz`. */
export function capturarDetalhesAbertos(raiz, chaveFn = chaveDetalhePadrao) {
  const abertos = new Set();
  if (!raiz || typeof raiz.querySelectorAll !== 'function') return abertos;
  const todos = raiz.querySelectorAll('details');
  for (let i = 0; i < todos.length; i++) {
    const d = todos[i];
    if (d.open === true || d.hasAttribute('open')) abertos.add(chaveFn(d, i));
  }
  return abertos;
}

/** Reabre os <details> em `raiz` cujas chaves constam em `abertos`. */
export function restaurarDetalhesAbertos(raiz, abertos, chaveFn = chaveDetalhePadrao) {
  if (!raiz || !abertos || !abertos.size || typeof raiz.querySelectorAll !== 'function') return;
  const todos = raiz.querySelectorAll('details');
  for (let i = 0; i < todos.length; i++) {
    const d = todos[i];
    if (abertos.has(chaveFn(d, i))) {
      d.open = true;
      d.setAttribute('open', '');
    }
  }
}
