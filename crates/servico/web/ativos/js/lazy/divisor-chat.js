// Divisor arrastável do painel de chat (ajustes da, c643334), fora do pacote
// inicial: o main.js só aplica a largura salva na 1ª pintura e carrega isto depois.
import { lerPref, salvarPref, removerPref } from '../estado.js';

export const CHAT_LARG_MIN = 25;
export const CHAT_LARG_MAX = 90;
export const CHAT_LARG_PADRAO = 68;
export const DIVISOR_LARG_PX = 8;

export function validarLarguraChat(valor) {
  if (valor === null || valor === undefined) return null;
  const s = String(valor).trim();
  if (!/^\d+$/.test(s)) return null;
  const n = Number(s);
  if (!Number.isInteger(n) || n < CHAT_LARG_MIN || n > CHAT_LARG_MAX) return null;
  return n;
}

export function limitarLarguraChat(n) {
  if (!Number.isFinite(n)) return CHAT_LARG_PADRAO;
  return Math.max(CHAT_LARG_MIN, Math.min(CHAT_LARG_MAX, Math.round(n)));
}

// C-F7: o app.css prende a coluna do chat entre 340 px e `100% - 268px` (coluna
// mínima de 260 px + divisor de 8 px). Em 1280–1920 px, 90% não cabe: o painel parava em
// ~79–81% e o `aria-valuenow` anunciava 90. A faixa efetiva, em %, vem da largura do palco.
const CHAT_MIN_PX = 340;
const COLUNA_MIN_PX = 260;

export function faixaEfetivaChat(larguraPalco) {
  if (!Number.isFinite(larguraPalco) || larguraPalco <= 0) {
    return { min: CHAT_LARG_MIN, max: CHAT_LARG_MAX };
  }
  const maxPx = larguraPalco - COLUNA_MIN_PX - DIVISOR_LARG_PX;
  const max = Math.floor((maxPx / larguraPalco) * 100);
  const min = Math.ceil((CHAT_MIN_PX / larguraPalco) * 100);
  const lo = Math.max(CHAT_LARG_MIN, Math.min(min, CHAT_LARG_MAX));
  const hi = Math.max(lo, Math.min(CHAT_LARG_MAX, max));
  return { min: lo, max: hi };
}

export function calcularLarguraChatPx(clientX, rectPalco, divisorPx = DIVISOR_LARG_PX) {
  if (!Number.isFinite(clientX) || !rectPalco || !(rectPalco.width > 0)) return null;
  const largChatPx = rectPalco.right - clientX - divisorPx / 2;
  return limitarLarguraChat((largChatPx / rectPalco.width) * 100);
}

function lerLarguraChatSalva() {
  return validarLarguraChat(lerPref('portal.chatLarg'));
}

function salvarLarguraChat(pct) {
  salvarPref('portal.chatLarg', String(pct));
}

function limparLarguraChatSalva() {
  removerPref('portal.chatLarg');
}

export function montarDivisorChat({ palco, divisor, conversaEl, ehLargo = () => true } = {}) {
  if (!palco || !divisor) return null;
  let arrastando = null;

  const ativo = () => ehLargo() && palco.classList.contains('com-conversa') && !palco.classList.contains('foco');

  const larguraAtual = () => {
    const attr = validarLarguraChat(palco.getAttribute('data-chat-larg'));
    if (attr !== null) {
      // R2 B-14: depois de encolher a janela, o atributo pode estar acima do que o CSS
      // deixa; o anunciado (e a base das setas) é a largura efetiva.
      const f = faixaEfetivaChat(
        typeof palco.getBoundingClientRect === 'function' ? palco.getBoundingClientRect().width : NaN,
      );
      return Math.max(f.min, Math.min(f.max, attr));
    }
    if (typeof palco.getBoundingClientRect === 'function' && conversaEl && typeof conversaEl.getBoundingClientRect === 'function') {
      const rp = palco.getBoundingClientRect();
      const rc = conversaEl.getBoundingClientRect();
      if (rp && rp.width > 0 && rc && rc.width > 0) return limitarLarguraChat((rc.width / rp.width) * 100);
    }
    return CHAT_LARG_PADRAO;
  };

  const faixa = () => {
    const r = typeof palco.getBoundingClientRect === 'function' ? palco.getBoundingClientRect() : null;
    return faixaEfetivaChat(r ? r.width : NaN);
  };

  const aplicar = (pct, salvar = true) => {
    const f = faixa();
    const v = Math.max(f.min, Math.min(f.max, limitarLarguraChat(pct)));
    palco.setAttribute('data-chat-larg', String(v));
    divisor.setAttribute('aria-valuenow', String(v));
    if (salvar) salvarLarguraChat(v);
    return v;
  };

  const restaurar = (salvar = true) => {
    palco.removeAttribute('data-chat-larg');
    if (salvar) limparLarguraChatSalva();
    const atual = larguraAtual();
    divisor.setAttribute('aria-valuenow', String(atual));
    return atual;
  };

  const aoMover = (e) => {
    if (!arrastando) return;
    if (e.pointerId !== undefined && arrastando.pointerId !== undefined && e.pointerId !== arrastando.pointerId) return;
    if (typeof palco.getBoundingClientRect !== 'function') return;
    const pct = calcularLarguraChatPx(e.clientX, palco.getBoundingClientRect());
    if (pct === null) return;
    if (String(pct) !== palco.getAttribute('data-chat-larg')) aplicar(pct, true);
  };

  const encerrarArraste = (e) => {
    if (!arrastando) return;
    if (e && e.pointerId !== undefined && arrastando.pointerId !== undefined && e.pointerId !== arrastando.pointerId) return;
    const atual = arrastando;
    arrastando = null;
    divisor.classList.remove('arrastando');
    if (document.body) document.body.classList.remove('arrastando-divisor');
    if (atual.escutaJanela && typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
      window.removeEventListener('pointermove', aoMover);
      window.removeEventListener('pointerup', encerrarArraste);
      window.removeEventListener('pointercancel', encerrarArraste);
    }
    if (atual.capturado && atual.pointerId !== undefined && typeof divisor.releasePointerCapture === 'function') {
      try {
        if (!divisor.hasPointerCapture || divisor.hasPointerCapture(atual.pointerId)) divisor.releasePointerCapture(atual.pointerId);
      } catch { /* ignora */ }
    }
  };

  const sincronizar = () => {
    const visivel = ativo();
    divisor.hidden = !visivel;
    if (!visivel) encerrarArraste();
    divisor.setAttribute('aria-valuemin', String(CHAT_LARG_MIN));
    divisor.setAttribute('aria-valuemax', String(CHAT_LARG_MAX));
    divisor.setAttribute('aria-valuenow', String(larguraAtual()));
    return visivel;
  };

  const aoBaixar = (e) => {
    if (e.pointerType === 'mouse' && e.button !== 0) return;
    if (!ativo()) return;
    if (typeof e.preventDefault === 'function') e.preventDefault();
    let capturado = false;
    if (e.pointerId !== undefined && typeof divisor.setPointerCapture === 'function') {
      try { divisor.setPointerCapture(e.pointerId); capturado = true; } catch { capturado = false; }
    }
    const escutaJanela = !capturado && typeof window !== 'undefined' && typeof window.addEventListener === 'function';
    arrastando = { pointerId: e.pointerId, capturado, escutaJanela };
    divisor.classList.add('arrastando');
    if (document.body) document.body.classList.add('arrastando-divisor');
    if (escutaJanela) {
      window.addEventListener('pointermove', aoMover);
      window.addEventListener('pointerup', encerrarArraste);
      window.addEventListener('pointercancel', encerrarArraste);
    }
  };

  const aoDuploClique = (e) => {
    if (!ativo()) return;
    if (typeof e.preventDefault === 'function') e.preventDefault();
    restaurar(true);
  };

  const aoTecla = (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    if (!ativo()) return;
    const passo = e.shiftKey ? 5 : 2;
    if (e.key === 'ArrowLeft') { e.preventDefault(); aplicar(larguraAtual() + passo, true); }
    else if (e.key === 'ArrowRight') { e.preventDefault(); aplicar(larguraAtual() - passo, true); }
    else if (e.key === 'Home') { e.preventDefault(); aplicar(faixa().min, true); }
    else if (e.key === 'End') { e.preventDefault(); aplicar(faixa().max, true); }
    else if (e.key === 'Enter' || e.key === '0') { e.preventDefault(); restaurar(true); }
  };

  const aoPerderFoco = () => encerrarArraste();

  // : aria-valuenow reflete a proporção real ao focar e ao redimensionar a janela.
  const atualizarValorAtual = () => {
    if (!ativo()) return;
    divisor.setAttribute('aria-valuenow', String(larguraAtual()));
  };

  let rafResize = 0;
  const aoRedimensionar = () => {
    if (!ativo() || rafResize) return;
    if (typeof requestAnimationFrame === 'function') {
      rafResize = requestAnimationFrame(() => {
        rafResize = 0;
        atualizarValorAtual();
      });
    } else {
      atualizarValorAtual();
    }
  };

  divisor.addEventListener('pointerdown', aoBaixar);
  divisor.addEventListener('pointermove', aoMover);
  divisor.addEventListener('pointerup', encerrarArraste);
  divisor.addEventListener('pointercancel', encerrarArraste);
  divisor.addEventListener('lostpointercapture', encerrarArraste);
  divisor.addEventListener('dblclick', aoDuploClique);
  divisor.addEventListener('keydown', aoTecla);
  divisor.addEventListener('focus', atualizarValorAtual);
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('blur', aoPerderFoco);
    window.addEventListener('resize', aoRedimensionar);
  }

  const salva = lerLarguraChatSalva();
  if (salva !== null) aplicar(salva, false);
  sincronizar();

  return {
    aplicar,
    restaurar,
    sincronizar,
    encerrarArraste,
    larguraAtual,
    desmontar: () => {
      encerrarArraste();
      if (rafResize) {
        if (typeof cancelAnimationFrame === 'function') cancelAnimationFrame(rafResize);
        rafResize = 0;
      }
      if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
        window.removeEventListener('blur', aoPerderFoco);
        window.removeEventListener('resize', aoRedimensionar);
      }
    },
  };
}
