// Helpers de micro-animação via WAAPI (Web Animations API) 100% compatíveis com:
// - CSP estrita (`style-src 'self'` — zero `element.style`, zero `setProperty`, zero `setAttribute('style')`);
// - Trusted Types (`nucleo`);
// - iOS 16+ / Android 26+ / WebView2 (sem depender de @starting-style nem interpolate-size);
// - dom-falso.mjs (feature-check obrigatório de `el.animate`);
// - prefers-reduced-motion: reduce.

export const CURVA_DESLIZA = 'cubic-bezier(0.22, 1, 0.36, 1)';
export const CURVA_DRAWER = 'cubic-bezier(0.32, 0.72, 0, 1)';

const animAtivas = new WeakMap();

/** Verdadeiro quando o sistema pede movimento reduzido. */
export function reduzido() {
  return typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches;
}

function cancelarAnterior(el) {
  const prev = animAtivas.get(el);
  if (prev) {
    animAtivas.delete(el);
    try { prev.cancel(); } catch { /* noop */ }
  }
}

function rodarWaapi(el, quadros, opcoes) {
  if (!el || reduzido() || typeof el.animate !== 'function') return null;
  cancelarAnterior(el);
  let anim = null;
  try {
    anim = el.animate(quadros, opcoes);
  } catch {
    return null;
  }
  if (!anim) return null;
  animAtivas.set(el, anim);
  const limpar = () => {
    if (animAtivas.get(el) === anim) animAtivas.delete(el);
  };
  if (anim.finished && typeof anim.finished.then === 'function') {
    anim.finished.then(limpar, limpar);
  }
  return anim;
}

export function cancelarAnimacao(el) {
  cancelarAnterior(el);
}

/** Anima entrada leve GPU-only (opacity + translateY) sem bloquear pointer-events. */
export function animarEntrada(el, opcoes = {}) {
  const { duracao = 180, deslocamentoY = 6, curva = CURVA_DESLIZA } = opcoes;
  return rodarWaapi(
    el,
    [
      { opacity: 0, transform: `translateY(${deslocamentoY}px)` },
      { opacity: 1, transform: 'none' },
    ],
    { duration: duracao, easing: curva },
  );
}

/**
 * Anima saída GPU-only e executa `remover` (boolean ou callback) ao concluir.
 * Idempotente: se o elemento reentrar (`animarEntrada` cancelar a animação), `remover` não dispara.
 */
export function animarSaida(el, remover = true, opcoes = {}) {
  if (!el) return Promise.resolve(false);
  const finalizar = () => {
    if (typeof remover === 'function') remover(el);
    else if (remover && el.isConnected) el.remove();
    return true;
  };
  const { duracao = 140, escala = 0.97, curva = CURVA_DESLIZA } = opcoes;
  const anim = rodarWaapi(
    el,
    [
      { opacity: 1, transform: 'scale(1)' },
      { opacity: 0, transform: `scale(${escala})` },
    ],
    { duration: duracao, easing: curva, fill: 'forwards' },
  );
  if (!anim || !anim.finished || typeof anim.finished.then !== 'function') {
    return Promise.resolve(finalizar());
  }
  return anim.finished.then(
    () => {
      const r = finalizar();
      try { anim.cancel(); } catch { /* noop */ }
      return r;
    },
    () => false,
  );
}

/**
 * FLIP via WAAPI (sem tocar em element.style): mede posições antes de `acao()`,
 * executa `acao()`, mede depois e anima deslocamentos reais (> 0.5 px) via `el.animate`.
 */
export function animarFlip(pai, acao, opcoes = {}) {
  if (typeof acao !== 'function') return undefined;
  const { seletor = null, duracao = 220, curva = CURVA_DESLIZA } = opcoes;
  const podeMedir = !reduzido()
    && pai
    && typeof pai.querySelectorAll === 'function';
  const obterItens = () => (seletor ? [...pai.querySelectorAll(seletor)] : [...(pai.children || [])]);
  const antes = new Map();
  if (podeMedir) {
    for (const el of obterItens()) {
      if (typeof el.getBoundingClientRect === 'function') {
        antes.set(el, el.getBoundingClientRect());
      }
    }
  }

  const aplicar = () => {
    if (!podeMedir || !antes.size) return;
    for (const el of obterItens()) {
      const r0 = antes.get(el);
      if (!r0 || typeof el.getBoundingClientRect !== 'function' || typeof el.animate !== 'function') continue;
      const r1 = el.getBoundingClientRect();
      const dx = r0.left - r1.left;
      const dy = r0.top - r1.top;
      if (Math.abs(dx) < 0.5 && Math.abs(dy) < 0.5) continue;
      rodarWaapi(
        el,
        [
          { transform: `translate(${dx}px, ${dy}px)` },
          { transform: 'none' },
        ],
        { duration: duracao, easing: curva },
      );
    }
  };

  const res = acao();
  if (res && typeof res.then === 'function') {
    return res.then((v) => { aplicar(); return v; });
  }
  aplicar();
  return res;
}

/** Micro-feedback tátil (ex.: Copiar → ✓, item fixado/salvo). */
export function pulsoPop(el, opcoes = {}) {
  const { duracao = 140, escala = 0.96, curva = CURVA_DESLIZA } = opcoes;
  return rodarWaapi(
    el,
    [
      { transform: 'scale(1)' },
      { transform: `scale(${escala})`, offset: 0.45 },
      { transform: 'scale(1)' },
    ],
    { duration: duracao, easing: curva },
  );
}

/** Progressive enhancement opcional com View Transitions API (respeita reduced-motion e iOS 16–17). */
export function trocarVistaSuave(fn) {
  if (typeof fn !== 'function') return undefined;
  if (!reduzido() && typeof document !== 'undefined' && typeof document.startViewTransition === 'function') {
    try {
      return document.startViewTransition(() => fn());
    } catch { /* fallback imediato */ }
  }
  return fn();
}
