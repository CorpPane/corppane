// Avatar autoral 16x16 em <canvas> e indicador .ag-ativo de 3 barrinhas (C7-20.2).
// Zero estilos inline, zero dependências externas, compatível com prefers-reduced-motion.

export const PALETAS_AVATAR = Object.freeze({
  ouro: { corpo: '#f59e0b', luz: '#fde68a', sombra: '#b45309', bochecha: '#fb7185', ceuClaro: ['#fef3c7', '#fde68a'], ceuEscuro: ['#2b2110', '#1c150a'] },
  roxo: { corpo: '#8b5cf6', luz: '#ddd6fe', sombra: '#5b21b6', bochecha: '#f472b6', ceuClaro: ['#ede9fe', '#ddd6fe'], ceuEscuro: ['#1e1535', '#130d24'] },
  esmeralda: { corpo: '#10b981', luz: '#a7f3d0', sombra: '#047857', bochecha: '#fb7185', ceuClaro: ['#d1fae5', '#a7f3d0'], ceuEscuro: ['#0d281e', '#071a13'] },
  ciano: { corpo: '#0ea5e9', luz: '#bae6fd', sombra: '#0369a1', bochecha: '#fb7185', ceuClaro: ['#e0f2fe', '#bae6fd'], ceuEscuro: ['#0d2233', '#071522'] },
  laranja: { corpo: '#f97316', luz: '#fed7aa', sombra: '#c2410c', bochecha: '#fb7185', ceuClaro: ['#ffedd5', '#fed7aa'], ceuEscuro: ['#2e180b', '#1d0f06'] },
  magenta: { corpo: '#ec4899', luz: '#fbcfe8', sombra: '#9d174d', bochecha: '#fda4af', ceuClaro: ['#fce7f3', '#fbcfe8'], ceuEscuro: ['#2e1222', '#1c0b15'] },
  ardosia: { corpo: '#64748b', luz: '#cbd5e1', sombra: '#334155', bochecha: '#fda4af', ceuClaro: ['#e2e8f0', '#cbd5e1'], ceuEscuro: ['#1b222c', '#11161d'] },
  azul: { corpo: '#2563eb', luz: '#bfdbfe', sombra: '#1d4ed8', bochecha: '#fb7185', ceuClaro: ['#dbeafe', '#bfdbfe'], ceuEscuro: ['#101d36', '#0a1224'] },
});

const CHAVES = Object.keys(PALETAS_AVATAR);

export function fnv1a32(texto) {
  let h = 0x811c9dc5;
  const bytes = new TextEncoder().encode(String(texto || ''));
  for (const b of bytes) {
    h ^= b;
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

export function aparenciaAvatar(id) {
  const chave = String(id || 'orquestrador').toLowerCase();
  if (chave === 'orquestrador') {
    return { paleta: 'ouro', coroa: true, semente: fnv1a32(chave) };
  }
  const h = fnv1a32(chave);
  return {
    paleta: CHAVES[h % CHAVES.length],
    coroa: false,
    semente: h,
  };
}

/** Desenha o personagem pixel-art na grade lógica 16x16 dentro do <canvas>. */
export function desenharAvatar16(ctx, ap, { escuro = false, ativo = false, quadro = 0 } = {}) {
  const lado = Math.max(16, Math.round(ctx.canvas?.width || 16));
  const u = lado / 16;
  const pal = PALETAS_AVATAR[ap.paleta] || PALETAS_AVATAR.ouro;
  const ceu = escuro ? pal.ceuEscuro : pal.ceuClaro;
  const p = (x, y, cw, ch, cor) => {
    ctx.fillStyle = cor;
    ctx.fillRect(
      Math.round(x * u),
      Math.round(y * u),
      Math.max(1, Math.round(cw * u)),
      Math.max(1, Math.round(ch * u)),
    );
  };

  ctx.save();
  ctx.imageSmoothingEnabled = false;
  ctx.clearRect(0, 0, lado, lado);

  // Céu em 2 faixas
  p(0, 0, 16, 10, ceu[0]);
  p(0, 10, 16, 6, ceu[1]);

  if (escuro) {
    p(2, 2, 1, 1, 'rgba(255,255,255,0.75)');
    p(13, 3, 1, 1, 'rgba(253,230,138,0.7)');
  } else {
    p(2, 2, 3, 1, 'rgba(255,255,255,0.55)');
    p(11, 3, 3, 1, 'rgba(255,255,255,0.45)');
  }

  const dy = ativo && (quadro % 2 === 1) ? -0.5 : 0;
  const y0 = 4.7 + dy;

  // Sombra
  p(4, 14.3, 8, 1, escuro ? 'rgba(0,0,0,0.45)' : 'rgba(30,28,20,0.14)');

  // Coroa dourada para o ícone principal
  if (ap.coroa) {
    p(4.6, y0 - 2.1, 6.8, 2.2, '#f6d419');
    p(4.6, y0 - 3.0, 1.4, 1.1, '#f6d419');
    p(7.3, y0 - 3.3, 1.5, 1.4, '#f6d419');
    p(10.0, y0 - 3.0, 1.4, 1.1, '#f6d419');
    p(7.6, y0 - 1.5, 0.9, 0.9, '#ef4444');
  }

  // Corpo arredondado pixel-art
  p(4, y0, 8, 1, pal.luz);
  p(3, y0 + 1, 10, 7.2, pal.corpo);
  p(4, y0 + 1, 8, 1, pal.luz);
  p(3, y0 + 7.2, 10, 1.3, pal.sombra);
  p(4, y0 + 8.5, 2.2, 1.2, pal.sombra);
  p(9.8, y0 + 8.5, 2.2, 1.2, pal.sombra);
  p(2.2, y0 + 3, 1, 2.8, pal.corpo);
  p(12.8, y0 + 3, 1, 2.8, pal.corpo);

  // Visor, bochechas, olhos e sorriso
  p(4.2, y0 + 2.4, 7.6, 4.4, '#ffffff');
  p(4.3, y0 + 5.4, 1.3, 0.9, pal.bochecha);
  p(10.4, y0 + 5.4, 1.3, 0.9, pal.bochecha);

  const lx = ativo ? (quadro % 2 === 0 ? 0.35 : -0.35) : 0;
  p(5.6 + lx, y0 + 3.4, 1.7, 1.9, '#18181b');
  p(5.8 + lx, y0 + 3.6, 0.6, 0.6, '#ffffff');
  p(9.0 + lx, y0 + 3.4, 1.7, 1.9, '#18181b');
  p(9.2 + lx, y0 + 3.6, 0.6, 0.6, '#ffffff');
  p(7.1, y0 + 5.7, 1.8, 0.6, '#18181b');

  ctx.restore();
}

/** Cria o elemento <canvas> 16x16 (escalado nitidamente por CSS). */
export function criarCanvasAvatar(id, { tamanho = 'm', escuro = false, ativo = false, rotulo = '' } = {}) {
  const canvas = document.createElement('canvas');
  canvas.width = 32;
  canvas.height = 32;
  canvas.className = `av-canvas av-${tamanho}`;
  if (rotulo) {
    canvas.setAttribute('role', 'img');
    canvas.setAttribute('aria-label', rotulo);
  } else {
    canvas.setAttribute('aria-hidden', 'true');
  }
  const ap = aparenciaAvatar(id);
  const ctx = canvas.getContext?.('2d', { alpha: false });
  if (ctx) {
    desenharAvatar16(ctx, ap, { escuro, ativo, quadro: 0 });
  }
  canvas._avatarAp = ap;
  return canvas;
}

export function repintarCanvasAvatar(canvas, { escuro = false, ativo = false, quadro = 0 } = {}) {
  const ctx = canvas?.getContext?.('2d', { alpha: false });
  if (!ctx || !canvas._avatarAp) return;
  desenharAvatar16(ctx, canvas._avatarAp, { escuro, ativo, quadro });
}

/**
 * Cria o indicador `.ag-ativo` de exatamente 3 barrinhas em CSS puro (C7-20.2).
 * Ativo anima verticalmente com transform: scaleY; inativo fica recolhido/estático.
 */
export function criarIndicadorAtivo({ ativo = false, rotulo = 'Agente em atividade' } = {}) {
  const span = document.createElement('span');
  span.className = ativo ? 'ag-ativo em-curso' : 'ag-ativo';
  span.setAttribute('role', 'img');
  span.setAttribute('aria-label', ativo ? rotulo : 'Aguardando');
  for (let i = 0; i < 3; i++) {
    span.append(document.createElement('i'));
  }
  return span;
}
