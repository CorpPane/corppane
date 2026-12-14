// Avatar autoral 16x16 em <canvas> e indicador .ag-ativo de 3 barrinhas (C7-20.2).
// Mesmo personagem do portal (a telinha de mesa de cantos cortados), em versão compacta.
// Zero estilos inline, zero dependências externas, compatível com prefers-reduced-motion.

// Subconjunto das paletas do portal (fórmula OKLCH própria; ver ativos/js/avatar.js).
export const PALETAS_AVATAR = Object.freeze({
  ouro: { corpo: '#cf910a', luz: '#fbdcad', sombra: '#785305', bochecha: '#bec16f', ceuClaro: ['#fbf1e2', '#f5e4c9'], ceuEscuro: ['#261c0c', '#191105'] },
  roxo: { corpo: '#aa88ef', luz: '#e5dbfe', sombra: '#634b90', bochecha: '#e1a2db', ceuClaro: ['#f4f0ff', '#e9e1fe'], ceuEscuro: ['#201b2b', '#14101d'] },
  esmeralda: { corpo: '#15ba81', luz: '#b8f0d3', sombra: '#036c49', bochecha: '#5bd0ce', ceuClaro: ['#e6f7ee', '#d0efde'], ceuEscuro: ['#0f2319', '#07160f'] },
  ciano: { corpo: '#0eaedd', luz: '#bbeafe', sombra: '#066480', bochecha: '#90bcfe', ceuClaro: ['#e4f6fe', '#cbecfb'], ceuEscuro: ['#0b212a', '#05151c'] },
  laranja: { corpo: '#e77f3e', luz: '#fed8c4', sombra: '#8a4517', bochecha: '#dcb469', ceuClaro: ['#feefe7', '#fddfcf'], ceuEscuro: ['#2a1a10', '#1c0f08'] },
  magenta: { corpo: '#e074af', luz: '#ffd3e8', sombra: '#863e66', bochecha: '#f79f9f', ceuClaro: ['#ffedf5', '#fcdceb'], ceuEscuro: ['#291821', '#1b0e15'] },
  ardosia: { corpo: '#8fa1b2', luz: '#dae2eb', sombra: '#505c68', bochecha: '#adb3fd', ceuClaro: ['#edf3fa', '#dce8f3'], ceuEscuro: ['#181f25', '#0e1318'] },
  azul: { corpo: '#729afb', luz: '#d4e1fe', sombra: '#3d5798', bochecha: '#c2acf5', ceuClaro: ['#edf3fe', '#dce6fe'], ceuEscuro: ['#171e2d', '#0d121e'] },
});

const CHAVES = Object.keys(PALETAS_AVATAR);
/** Identificador do agente principal do painel (o único com coroa). */
const PRINCIPAL = 'orquestrador';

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
  const chave = String(id || PRINCIPAL).toLowerCase();
  if (chave === PRINCIPAL) {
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
  const fundo = escuro ? pal.ceuEscuro : pal.ceuClaro;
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

  // Parede e tampo de mesa
  p(0, 0, 16, 16, fundo[0]);
  p(0, 13.4, 16, 2.6, fundo[1]);
  if (escuro) {
    p(1, 1, 2, 2, 'rgba(255,250,235,0.5)');
    p(2, 1, 1, 1, fundo[0]);
  } else {
    p(12, 0, 1, 13.4, 'rgba(255,255,255,0.4)');
  }

  const dy = ativo && (quadro % 2 === 1) ? -0.5 : 0;
  const x0 = 3;
  const y0 = 3.4 + dy;

  // Pé de monitor e base
  p(7.2, y0 + 8.6, 1.6, 1.6, pal.sombra);
  p(5.2, 13.2, 5.6, 0.9, pal.sombra);

  // Moldura de cantos cortados
  p(x0 + 1, y0, 8, 1, pal.corpo);
  p(x0, y0 + 1, 10, 7, pal.corpo);
  p(x0 + 1, y0 + 8, 8, 0.8, pal.sombra);
  p(x0, y0 + 7, 10, 1, pal.sombra);
  p(x0 + 0.5, y0 + 1, 0.8, 5, pal.luz);
  p(x0 + 9, y0 + 2, 0.6, 0.6, pal.bochecha);

  // Tela escura, olhos acesos e boca em acento
  p(x0 + 1.8, y0 + 1.6, 6.4, 5, pal.sombra);
  p(x0 + 7, y0 + 1.6, 1.2, 0.6, 'rgba(255,255,255,0.22)');
  const lx = ativo ? (quadro % 2 === 0 ? 0.6 : -0.6) : 0;
  p(x0 + 2.8 + lx, y0 + 2.6, 1.5, 1.6, pal.luz);
  p(x0 + 5.6 + lx, y0 + 2.6, 1.5, 1.6, pal.luz);
  p(x0 + 3.7 + lx, y0 + 2.6, 0.6, 0.6, '#ffffff');
  p(x0 + 6.5 + lx, y0 + 2.6, 0.6, 0.6, '#ffffff');
  p(x0 + 4.2, y0 + 5.2, 1.8, 0.5, pal.bochecha);

  // Coroa de quatro dentes do agente principal
  if (ap.coroa) {
    p(x0 + 1.5, y0 - 1.1, 7, 1.2, '#dbbc33');
    for (let i = 0; i < 4; i++) p(x0 + 1.5 + i * 2, y0 - 2.1, 1, 1, '#dbbc33');
    p(x0 + 1.5, y0 - 0.3, 7, 0.4, '#ac7d1b');
  }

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
