// N3-A · página offline (W-100): "Tentar agora" e nova tentativa a cada 15 s; quando a rede
// volta, retoma a rota original (sempre caminho interno da mesma origem).
// Sem estilo inline: estados por atributo data-estado.

export const INTERVALO_MS = 15000;

/**
 * Tema e Aparência como no tema.js: o tema guardado (ou o do sistema) e, de `portal.aparencia`,
 * só as quatro chaves conhecidas (lista fechada). Os valores ficam com o CSS (css/lazy/config.css).
 * Paleta com arquivo próprio: liga o css/lazy/paleta-<id>.css pela mesma regra do tema.js; o
 * service worker já o tem guardado, porque a casca o pede em toda carga enquanto a paleta está escolhida.
 */
export function aplicarAparencia(d = document.documentElement.dataset, mm = globalThis.matchMedia, doc = globalThis.document, base = import.meta.url) {
  let v;
  d.tema = mm && mm('(prefers-color-scheme:dark)').matches ? 'escuro' : 'claro';
  try {
    d.tema = localStorage.getItem('portal.tema') || d.tema;
    ({ paleta: d.paleta, matiz: d.matiz, cantos: d.cantos, texto: d.texto, v } = JSON.parse(localStorage.getItem('portal.aparencia')));
  } catch {
    // sem escolha guardada, JSON quebrado ou navegação privada: fica o padrão
  }
  if (doc && doc.head && v === 2 && /^(?!(grade|oldschool|undefined)$)[a-z]+$/.test(d.paleta) && /^https?:/.test(base)) {
    const k = doc.createElement('link');
    k.rel = 'stylesheet';
    k.href = new URL(`../../css/lazy/paleta-${d.paleta}.css`, base).href;
    doc.head.append(k);
  }
}

export function rotaDeVolta(bruto) {
  let v = '/caixa';
  try {
    v = decodeURIComponent(String(bruto || ''));
  } catch {
    return '/caixa';
  }
  if (!v.startsWith('/') || v.startsWith('//') || v.startsWith('/\\') || /[\u0000-\u001f]/.test(v)) return '/caixa';
  return v;
}

async function online() {
  try {
    const r = await fetch('/saude', { cache: 'no-store', credentials: 'same-origin' });
    return r.ok;
  } catch {
    return false;
  }
}

function iniciar() {
  const main = document.querySelector('main.n3a-offline');
  if (!main) return;
  const volta = rotaDeVolta(main.getAttribute('data-volta'));
  const estado = document.getElementById('off-estado');
  const bt = document.getElementById('off-tentar');
  let restante = INTERVALO_MS / 1000;
  const tentar = async () => {
    main.setAttribute('data-estado', 'tentando');
    estado.textContent = 'Tentando conectar…';
    bt.disabled = true;
    if (await online()) {
      estado.textContent = 'Conexão de volta. Abrindo…';
      location.replace(volta);
      return;
    }
    bt.disabled = false;
    main.setAttribute('data-estado', 'offline');
    restante = INTERVALO_MS / 1000;
    estado.textContent = `Ainda sem conexão. Nova tentativa em ${restante} s.`;
  };
  bt.addEventListener('click', tentar);
  setInterval(() => {
    restante -= 1;
    if (restante <= 0) tentar();
    else if (main.getAttribute('data-estado') !== 'tentando') estado.textContent = `Sem conexão. Nova tentativa em ${restante} s.`;
  }, 1000);
  window.addEventListener('online', tentar);
}

if (typeof document !== 'undefined') {
  aplicarAparencia();
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', iniciar);
  else iniciar();
}
