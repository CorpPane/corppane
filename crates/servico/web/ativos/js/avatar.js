// Avatares vivos 16×16 em <canvas> (W-6) e indicador .ag-ativo (W-7): uma telinha de mesa de
// cantos cortados, olhos acesos na tela escura e pé de monitor. Loop único a ~12 fps (84 ms),
// cache de quadro mestre por (chave | px), zero estilos inline (W-11, C-8).
// Paletas: fórmula OKLCH própria (matiz por chave; L e C fixos por papel), convertida para hex.
export const PALETAS = {
  ouro: { corpo: '#cf910a', luz: '#fbdcad', sombra: '#785305', bochecha: '#bec16f', ceuClaro: ['#fbf1e2', '#f5e4c9'], ceuEscuro: ['#261c0c', '#191105'] },
  magenta: { corpo: '#e074af', luz: '#ffd3e8', sombra: '#863e66', bochecha: '#f79f9f', ceuClaro: ['#ffedf5', '#fcdceb'], ceuEscuro: ['#291821', '#1b0e15'] },
  esmeralda: { corpo: '#15ba81', luz: '#b8f0d3', sombra: '#036c49', bochecha: '#5bd0ce', ceuClaro: ['#e6f7ee', '#d0efde'], ceuEscuro: ['#0f2319', '#07160f'] },
  roxo: { corpo: '#aa88ef', luz: '#e5dbfe', sombra: '#634b90', bochecha: '#e1a2db', ceuClaro: ['#f4f0ff', '#e9e1fe'], ceuEscuro: ['#201b2b', '#14101d'] },
  ciano: { corpo: '#0eaedd', luz: '#bbeafe', sombra: '#066480', bochecha: '#90bcfe', ceuClaro: ['#e4f6fe', '#cbecfb'], ceuEscuro: ['#0b212a', '#05151c'] },
  menta: { corpo: '#0fb7a4', luz: '#b6efe4', sombra: '#036a5e', bochecha: '#5ecce4', ceuClaro: ['#e6f7f3', '#cfeee8'], ceuEscuro: ['#0e221f', '#071613'] },
  laranja: { corpo: '#e77f3e', luz: '#fed8c4', sombra: '#8a4517', bochecha: '#dcb469', ceuClaro: ['#feefe7', '#fddfcf'], ceuEscuro: ['#2a1a10', '#1c0f08'] },
  violeta: { corpo: '#c27fdd', luz: '#f2d5ff', sombra: '#724584', bochecha: '#ed9fc6', ceuClaro: ['#f8eefd', '#f1dff9'], ceuEscuro: ['#241928', '#170f1b'] },
  ardosia: { corpo: '#8fa1b2', luz: '#dae2eb', sombra: '#505c68', bochecha: '#adb3fd', ceuClaro: ['#edf3fa', '#dce8f3'], ceuEscuro: ['#181f25', '#0e1318'] },
  coral: { corpo: '#ed7473', luz: '#ffd6d4', sombra: '#8e3e3e', bochecha: '#f0a879', ceuClaro: ['#ffeeed', '#ffdddb'], ceuEscuro: ['#2c1817', '#1d0e0d'] },
  azul: { corpo: '#729afb', luz: '#d4e1fe', sombra: '#3d5798', bochecha: '#c2acf5', ceuClaro: ['#edf3fe', '#dce6fe'], ceuEscuro: ['#171e2d', '#0d121e'] },
  lavanda: { corpo: '#9995dd', luz: '#dedeff', sombra: '#575484', bochecha: '#d7a5e6', ceuClaro: ['#f1f1fd', '#e4e4f9'], ceuEscuro: ['#1d1d28', '#12121b'] },
};
export const CHAVES_PALETA = Object.keys(PALETAS);
export const OLHOS = ['redondo', 'brilho', 'focado', 'feliz', 'pixel'];
export const ACESSORIOS = ['nenhum', 'coroa', 'boina', 'viseira', 'oculos', 'cartola', 'bone', 'aviador', 'antena', 'headset', 'estrela', 'raio'];

/** Presets genéricos por papel (W-6). Nenhum nome de projeto, equipe ou conta. */
export const PRESETS = {
  coordenador: { paleta: 'roxo', olhos: 'brilho', acessorio: 'coroa' },
  frontend: { paleta: 'magenta', olhos: 'feliz', acessorio: 'boina' },
  revisor: { paleta: 'ardosia', olhos: 'focado', acessorio: 'oculos' },
  pesquisa: { paleta: 'ciano', olhos: 'redondo', acessorio: 'antena' },
  dev: { paleta: 'esmeralda', olhos: 'pixel', acessorio: 'bone' },
  infra: { paleta: 'laranja', olhos: 'focado', acessorio: 'viseira' },
  midia: { paleta: 'coral', olhos: 'brilho', acessorio: 'estrela' },
  suporte: { paleta: 'menta', olhos: 'feliz', acessorio: 'headset' },
  operador: { paleta: 'azul', olhos: 'redondo', acessorio: 'aviador' },
  curador: { paleta: 'lavanda', olhos: 'brilho', acessorio: 'cartola' },
  release: { paleta: 'ouro', olhos: 'pixel', acessorio: 'raio' },
};

/** FNV-1a de 32 bits sobre os bytes UTF-8 do identificador. */
export function fnv1a32(texto) {
  let h = 0x811c9dc5;
  const bytes = new TextEncoder().encode(String(texto));
  for (const b of bytes) {
    h ^= b;
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

/** Aparência determinística: preset por papel, senão hash FNV-1a. */
export function aparencia(id) {
  const chave = String(id || '').toLowerCase();
  if (Object.prototype.hasOwnProperty.call(PRESETS, chave)) return { ...PRESETS[chave], semente: fnv1a32(chave) };
  const h = fnv1a32(chave);
  return {
    paleta: CHAVES_PALETA[h % 12],
    olhos: OLHOS[(h >>> 8) % 5],
    acessorio: ACESSORIOS[(h >>> 16) % 12],
    semente: h,
  };
}

/** Estado da sessão → estado do avatar (W-6). */
export function estadoAvatar(estadoSessao) {
  switch (estadoSessao) {
    case 'rodando': return 'trabalhando';
    case 'esperando_permissao':
    case 'parada_no_limite':
    case 'erro': return 'esperando';
    case 'livre': return 'pronto';
    case 'dormindo':
    case 'fechada': return 'dormindo';
    default: return 'pronto';
  }
}

// ---------- Desenho 16×16 em escala real (u = px / 16) ----------

function temaEscuro() {
  return typeof document !== 'undefined' && document.documentElement.getAttribute('data-tema') === 'escuro';
}

const AC = {
  ouro: '#dbbc33', ouroEsc: '#ac7d1b', vinho: '#a13957', vinhoClaro: '#c75372', verde: '#3d8e53', verdeEsc: '#225a31',
  tinta: '#212730', tinta2: '#303845', laranja: '#e06c34', laranjaEsc: '#93431b', lente: '#74cde1', cinza: '#6c7680',
  rubi: '#d33b39', claro: '#f7e785', raio: '#eddb49',
};

export function desenhar(ctx, ap, estado, quadro, escuro, px) {
  const lado = Math.max(16, Math.round(px || (ctx.canvas && ctx.canvas.width) || 16));
  const u = lado / 16;
  const p = (x, y, cw, ch, cor) => {
    ctx.fillStyle = cor;
    ctx.fillRect(
      Math.round(x * u),
      Math.round(y * u),
      Math.max(1, Math.round(cw * u)),
      Math.max(1, Math.round(ch * u)),
    );
  };
  const pal = PALETAS[ap.paleta] || PALETAS.roxo;
  const fundo = escuro ? pal.ceuEscuro : pal.ceuClaro;
  const t = quadro * 0.084;
  const fase = (ap.semente % 97) * 0.13;

  ctx.save();
  ctx.clearRect(0, 0, lado, lado);

  // 1) Fundo: parede lisa e tampo de mesa embaixo
  p(0, 0, 16, 16, fundo[0]);
  p(0, 13.4, 16, 2.6, fundo[1]);
  if (escuro) {
    // lua em quarto no canto e um ponto que acende e apaga
    p(1, 1, 2, 2, 'rgba(255,250,235,0.5)');
    p(2, 1, 1, 1, fundo[0]);
    p(14, 5, 1, 1, Math.sin(t * 1.9 + fase) > 0 ? 'rgba(255,250,235,0.6)' : 'rgba(255,250,235,0.15)');
  } else {
    // dois fachos de luz verticais que andam devagar pela parede
    const f = Math.floor((t * 0.3 + (ap.semente % 16)) % 19) - 2;
    p(f, 0, 1, 13.4, 'rgba(255,255,255,0.4)');
    p(((f + 7) % 19) - 2, 0, 1, 13.4, 'rgba(255,255,255,0.25)');
  }

  // 2) Balanço lateral em degrau (a tela "inclina" um pixel)
  let dx = 0;
  let dy = 0;
  if (estado === 'trabalhando') dy = Math.sin(t * 8 + fase) > 0.3 ? -0.6 : 0;
  else if (estado === 'esperando') dx = Math.sin(t * 2.6 + fase) > 0.55 ? 0.5 : 0;
  else if (estado === 'pronto') dy = Math.sin(t * 1.6 + fase) > 0.75 ? -0.3 : 0;
  const x0 = 3 + dx;
  const y0 = 3.4 + dy;

  // 3) Pé de monitor e base no tampo
  p(7.2 + dx, y0 + 8.6, 1.6, 1.6, pal.sombra);
  p(5.2, 13.2, 5.6, 0.9, pal.sombra);
  p(4.6, 14.1, 6.8, 0.6, escuro ? 'rgba(0,0,0,0.4)' : 'rgba(40,36,28,0.12)');

  // 4) Moldura de cantos cortados (octógono pixelado)
  p(x0 + 1, y0, 8, 1, pal.corpo);
  p(x0, y0 + 1, 10, 7, pal.corpo);
  p(x0 + 1, y0 + 8, 8, 0.8, pal.sombra);
  p(x0, y0 + 7, 10, 1, pal.sombra);
  p(x0 + 0.5, y0 + 1, 0.8, 5, pal.luz); // filete de luz na borda esquerda
  p(x0 + 9, y0 + 2, 0.6, 0.6, pal.bochecha); // led de energia

  // 5) Tela escura com reflexo
  const tela = estado === 'dormindo' ? pal.ceuEscuro[1] : pal.sombra;
  p(x0 + 1.8, y0 + 1.6, 6.4, 5, tela);
  p(x0 + 7, y0 + 1.6, 1.2, 0.6, 'rgba(255,255,255,0.22)');
  if (estado === 'trabalhando') {
    // linha de varredura descendo pela tela
    p(x0 + 1.8, y0 + 1.6 + (quadro % 5), 6.4, 0.6, 'rgba(255,255,255,0.13)');
  }

  // 6) Olhos acesos na cor clara da paleta
  const brilho = pal.luz;
  const cicloPiscar = (t * 0.8 + fase) % 5;
  const piscando = estado !== 'dormindo' && cicloPiscar > 4.75;
  let lx = 0;
  if (estado === 'trabalhando') lx = Math.sin(t * 6 + fase) > 0 ? 0.6 : -0.6;
  else if (estado === 'pronto') {
    const olhar = Math.sin(t * 0.6 + fase);
    lx = olhar > 0.8 ? 0.6 : olhar < -0.8 ? -0.6 : 0;
  }
  const ex1 = x0 + 2.8 + lx;
  const ex2 = x0 + 5.6 + lx;
  const ey = y0 + 2.6 + (estado === 'esperando' ? -0.4 : 0);

  if (estado === 'dormindo') {
    p(ex1, ey + 1.2, 1.6, 0.5, brilho);
    p(ex2, ey + 1.2, 1.6, 0.5, brilho);
    // quadradinhos subindo ao lado da tela
    const s = (t * 0.9 + fase) % 3;
    p(13.4, 5 - s, 0.9, 0.9, escuro ? 'rgba(255,255,255,0.5)' : pal.sombra);
    p(14.4, 3.4 - s, 0.7, 0.7, escuro ? 'rgba(255,255,255,0.3)' : pal.corpo);
  } else if (piscando) {
    p(ex1, ey + 0.8, 1.6, 0.4, brilho);
    p(ex2, ey + 0.8, 1.6, 0.4, brilho);
  } else if (ap.olhos === 'feliz') {
    for (const ex of [ex1, ex2]) {
      p(ex + 0.5, ey + 0.2, 0.6, 0.6, brilho);
      p(ex, ey + 0.8, 0.6, 0.6, brilho);
      p(ex + 1, ey + 0.8, 0.6, 0.6, brilho);
    }
  } else if (ap.olhos === 'focado') {
    p(ex1, ey + 0.6, 1.8, 0.7, brilho);
    p(ex2, ey + 0.6, 1.8, 0.7, brilho);
  } else if (ap.olhos === 'pixel') {
    p(ex1 + 0.4, ey + 0.4, 0.9, 0.9, brilho);
    p(ex2 + 0.4, ey + 0.4, 0.9, 0.9, brilho);
  } else {
    p(ex1, ey, 1.5, 1.6, brilho);
    p(ex2, ey, 1.5, 1.6, brilho);
    if (ap.olhos === 'brilho') {
      p(ex1 + 0.9, ey, 0.6, 0.6, '#ffffff');
      p(ex2 + 0.9, ey, 0.6, 0.6, '#ffffff');
    }
  }

  // Boca: traço curto em acento; "o" ao esperar; nada ao dormir
  if (estado === 'esperando') p(x0 + 4.6, y0 + 5, 0.9, 0.9, pal.bochecha);
  else if (estado !== 'dormindo') p(x0 + 4.2, y0 + 5.2, 1.8, 0.5, pal.bochecha);

  // Esperando: ponto de exclamação piscando à direita
  if (estado === 'esperando' && Math.sin(t * 4 + fase) > -0.3) {
    p(14, 3.2, 0.9, 2.2, pal.sombra);
    p(14, 6, 0.9, 0.9, pal.sombra);
  }

  // 7) Acessório (acompanha a moldura)
  acessorio(p, ap.acessorio, x0, y0, t, fase, estado, pal);
  ctx.restore();
}

function acessorio(p, tipo, x0, y0, t, fase, estado, pal) {
  switch (tipo) {
    case 'coroa':
      p(x0 + 1.5, y0 - 1.1, 7, 1.2, AC.ouro);
      for (let i = 0; i < 4; i++) p(x0 + 1.5 + i * 2, y0 - 2.1, 1, 1, AC.ouro);
      p(x0 + 1.5, y0 - 0.3, 7, 0.4, AC.ouroEsc);
      break;
    case 'boina':
      p(x0 - 0.6, y0 - 0.9, 7.4, 1.2, AC.vinho);
      p(x0 + 0.6, y0 - 1.8, 5, 1, AC.vinhoClaro);
      p(x0 + 4.4, y0 - 2.5, 0.8, 0.8, AC.vinho);
      break;
    case 'viseira':
      p(x0, y0 - 0.2, 10, 1, AC.verde);
      p(x0 + 8.4, y0 + 0.4, 3.4, 0.7, AC.verdeEsc);
      break;
    case 'oculos':
      p(x0 + 5.2, y0 + 2, 2.6, 0.5, AC.ouro);
      p(x0 + 5.2, y0 + 4.4, 2.6, 0.5, AC.ouro);
      p(x0 + 5.2, y0 + 2, 0.5, 2.9, AC.ouro);
      p(x0 + 7.3, y0 + 2, 0.5, 2.9, AC.ouro);
      p(x0 + 7.6, y0 + 4.8, 0.5, 2.6, AC.ouroEsc);
      break;
    case 'cartola':
      p(x0 + 3, y0 - 0.8, 7, 0.9, AC.tinta);
      p(x0 + 4, y0 - 3.4, 5, 2.7, AC.tinta2);
      p(x0 + 4, y0 - 3.4, 0.6, 2.7, AC.cinza);
      p(x0 + 4, y0 - 1.6, 5, 0.6, pal.bochecha);
      break;
    case 'bone':
      p(x0 + 1.5, y0 - 1.4, 7, 1.5, AC.laranja);
      p(x0 - 1.4, y0 - 0.2, 3.4, 0.8, AC.laranjaEsc);
      p(x0 + 4.6, y0 - 1.9, 0.9, 0.6, AC.laranjaEsc);
      break;
    case 'aviador':
      p(x0, y0 + 0.2, 10, 0.6, AC.tinta2);
      p(x0 + 1.4, y0 - 1, 2.8, 1.8, AC.lente);
      p(x0 + 5.8, y0 - 1, 2.8, 1.8, AC.lente);
      p(x0 + 4.2, y0 - 0.4, 1.6, 0.5, AC.tinta2);
      break;
    case 'antena': {
      const ponta = estado === 'trabalhando' && Math.sin(t * 9) > 0 ? AC.claro : pal.bochecha;
      p(x0 + 2, y0 - 1.8, 0.7, 1.9, AC.cinza);
      p(x0 + 7.3, y0 - 1.8, 0.7, 1.9, AC.cinza);
      p(x0 + 1.3, y0 - 2.8, 1.2, 1.1, ponta);
      p(x0 + 7.6, y0 - 2.8, 1.2, 1.1, ponta);
      break;
    }
    case 'headset':
      p(x0 + 0.6, y0 - 0.9, 8.8, 0.8, AC.tinta2);
      p(x0 - 1.2, y0 + 1.2, 1.6, 3.2, AC.tinta);
      p(x0 - 0.6, y0 + 4.4, 3.4, 0.6, AC.cinza);
      p(x0 + 2.6, y0 + 4.2, 0.9, 0.9, AC.rubi);
      break;
    case 'estrela': {
      const c = Math.sin(t * 4 + fase) > 0 ? AC.claro : AC.ouro;
      p(13.4, 0.6, 1, 3, c);
      p(12.4, 1.4, 3, 1, c);
      p(12.8, 2.6, 0.6, 0.6, c);
      p(14.4, 2.6, 0.6, 0.6, c);
      break;
    }
    case 'raio': {
      const c = Math.sin(t * 6 + fase) > 0 ? AC.claro : AC.raio;
      p(1.8, 0.4, 1.2, 1.4, c);
      p(1, 1.8, 2, 0.8, c);
      p(1.6, 2.6, 1, 1.4, c);
      break;
    }
    default:
      break;
  }
}

// ---------- Loop compartilhado (~12 fps) ----------
// W-6 / W-28 / TW-15: o loop repinta SÓ os avatares que estão na tela agora.
// - `visiveis` é mantido por um IntersectionObserver compartilhado (sem ele,
//   ex. em Node, todo avatar conta como visível);
// - pausa com document.hidden, com `prefers-reduced-motion: reduce` e quando
//   nenhum avatar está visível; ancestral [hidden] também não é repintado;
// - o 1º quadro é pintado na criação (TW-3) e nunca fica em branco; ao entrar
//   em vista, só um avatar de geração defasada (tema/preferência) é repintado
//   na hora. Os demais esperam o próximo tique (sem rajada na rolagem);
// - cada pintura copia o quadro mestre em escala real (px × px) em cache (drawImage).

const vivos = new Set(); // todos os avatares criados (até ficarem desconectados)
const visiveis = new Set(); // só os que estão na tela
let timer = null;
let quadro = 0;
let geracao = 0; // muda a cada troca de tema/preferência: força repintura ao entrar em vista
let io = null;
let mqReduzido = null;
let ultimaFaxina = 0;
const FAXINA_MS = 2000;

function movimentoReduzido() {
  if (!mqReduzido && typeof matchMedia === 'function') mqReduzido = matchMedia('(prefers-reduced-motion: reduce)');
  return !!(mqReduzido && mqReduzido.matches);
}

function documentoOculto() {
  return typeof document !== 'undefined' && document.hidden === true;
}

function oculto(el) {
  return !el.isConnected || !!el.closest('[hidden]');
}

function quadroAtual() {
  return movimentoReduzido() ? 0 : quadro;
}

// ---------- Cache de quadro mestre por tamanho em pixels (TW-15) ----------
// Os retângulos de um quadro são desenhados uma vez num <canvas> mestre px×px
// por (paleta, olhos, acessório, fase da semente, deslocamento dos fachos de luz, estado, px).
// Os avatares iguais copiam esse quadro 1:1 com drawImage (imageSmoothingEnabled = false),
// preservando 100% a nitidez pixel-art arredondada em u = px / 16 com desenhosMestre === 1.

const mestres = new Map();
let mestresQuadro = -1;
let mestresEscuro = null;
const MAX_MESTRES = 96;
let desenhosMestre = 0;

function chaveMestre(ap, estado, px) {
  return `${ap.paleta}|${ap.olhos}|${ap.acessorio}|${ap.semente % 97}|${ap.semente % 16}|${estado}|${px}`;
}

function mestre(ap, estado, q, escuro, px) {
  if (q !== mestresQuadro || escuro !== mestresEscuro) {
    mestres.clear();
    mestresQuadro = q;
    mestresEscuro = escuro;
  }
  const lado = Math.max(16, Math.round(px || 16));
  const chave = chaveMestre(ap, estado, lado);
  let m = mestres.get(chave);
  if (m !== undefined) return m;
  m = null;
  const cv = document.createElement('canvas');
  cv.width = lado;
  cv.height = lado;
  const ctx = cv.getContext && cv.getContext('2d', { alpha: false });
  if (ctx && typeof ctx.drawImage === 'function') {
    ctx.imageSmoothingEnabled = false;
    desenhar(ctx, ap, estado, q, escuro, lado);
    desenhosMestre++;
    m = cv;
  }
  if (mestres.size >= MAX_MESTRES) mestres.clear();
  mestres.set(chave, m);
  return m;
}

function pintar(av, q) {
  av.quadro = q;
  av.geracao = geracao;
  const ctx = av.ctx;
  if (!ctx) return;
  const escuro = temaEscuro();
  const lado = Math.max(16, av.canvas.width || 16);
  ctx.imageSmoothingEnabled = false;
  const m = typeof ctx.drawImage === 'function' ? mestre(av.ap, av.estado, q, escuro, lado) : null;
  if (m) {
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.drawImage(m, 0, 0, av.canvas.width, av.canvas.height);
    return;
  }
  // sem drawImage (ambiente mínimo): desenha direto na escala real em pixels
  ctx.setTransform(1, 0, 0, 1, 0, 0);
  desenhar(ctx, av.ap, av.estado, q, escuro, lado);
}

function observador() {
  if (io || typeof IntersectionObserver !== 'function') return io;
  io = new IntersectionObserver((entradas) => {
    for (const e of entradas) {
      const av = e.target._avRef;
      if (!av) continue;
      av.visivel = !!e.isIntersecting;
      if (!av.visivel) {
        visiveis.delete(av);
        continue;
      }
      visiveis.add(av);
      // TW-15: durante a rolagem não há rajada de pinturas síncronas. Já
      // pintado nesta geração, o avatar mostra o último quadro e o próximo
      // tique (84 ms) o atualiza. Geração defasada (tema ou preferência
      // mudou): repinta já, copiando do quadro mestre.
      if (av.geracao !== geracao) pintar(av, av.estatico ? 0 : quadroAtual());
    }
    if (temAnimadoVisivel()) garantirLoop();
    else if (!visiveis.size) pararLoop();
  });
  return io;
}

function temAnimadoVisivel() {
  for (const av of visiveis) {
    if (!av.estatico && av.canvas.isConnected && !oculto(av.canvas)) return true;
  }
  return false;
}

/** Tira do loop avatares desconectados há mais de FAXINA_MS. */
function faxina(agora) {
  if (agora - ultimaFaxina < FAXINA_MS) return;
  ultimaFaxina = agora;
  for (const av of vivos) {
    if (av.canvas.isConnected || av.criadoEm + FAXINA_MS > agora) continue;
    vivos.delete(av);
    visiveis.delete(av);
    av.solto = true;
    if (io) io.unobserve(av.canvas);
  }
}

// ---------- Pausa durante a rolagem (TW-15, rodada 005) ----------
let pausaAte = 0;
const PAUSA_MAX_MS = 1000;

/** Adia os tiques do loop de avatares por `ms` milissegundos (só estende, nunca encurta). */
export function pausarAvataresPor(ms) {
  if (!Number.isFinite(ms) || ms <= 0) return;
  const ate = Date.now() + Math.min(ms, PAUSA_MAX_MS);
  if (ate > pausaAte) pausaAte = ate;
}

function tique() {
  if (typeof document === 'undefined' || documentoOculto() || movimentoReduzido() || !visiveis.size) {
    pararLoop();
    return;
  }
  if (Date.now() < pausaAte) return; // rolagem ativa: o quadro atual fica
  quadro++;
  let pintados = 0;
  for (const av of visiveis) {
    if (!av.canvas.isConnected) {
      visiveis.delete(av);
      av.visivel = false;
      continue;
    }
    if (av.estatico || oculto(av.canvas)) continue; // estático ou sob [hidden]: 0 repaint
    pintar(av, quadro);
    pintados++;
  }
  faxina(Date.now());
  // Nenhum avatar animado visível de verdade: o loop para (0% CPU ocioso).
  if (!visiveis.size || !pintados) pararLoop();
}

function garantirLoop() {
  if (timer || movimentoReduzido() || documentoOculto() || !temAnimadoVisivel()) return;
  timer = setInterval(tique, 84);
}
function pararLoop() {
  if (timer) clearInterval(timer);
  timer = null;
}

/**
 * Troca de tema ou de preferência de movimento: repinta já os visíveis; os
 * fora da tela ficam marcados como defasados e são repintados ao entrar em vista.
 */
export function repintarTodos() {
  geracao++;
  const q = quadroAtual();
  for (const av of io ? visiveis : vivos) pintar(av, av.estatico ? 0 : q);
  if (movimentoReduzido() || documentoOculto() || !temAnimadoVisivel()) pararLoop();
  else garantirLoop();
}

/** Diagnóstico do loop (testes e depuração): nenhum dado de pessoa. */
export function estatisticasAvatares() {
  let animadosVisiveis = 0;
  for (const av of visiveis) if (!av.estatico && av.canvas.isConnected && !oculto(av.canvas)) animadosVisiveis++;
  return { vivos: vivos.size, visiveis: visiveis.size, animadosVisiveis, loop: !!timer, quadro, observador: !!io, mestres: mestres.size, desenhosMestre, pausado: Date.now() < pausaAte };
}

if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) pararLoop();
    else repintarTodos();
  });
}

const TAMANHOS = { xs: 16, pp: 20, p: 24, m: 32, g: 64 };

function registrar(av) {
  av.solto = false;
  vivos.add(av);
  const obs = observador();
  if (obs) {
    av.canvas._avRef = av;
    obs.observe(av.canvas); // a visibilidade chega pelo callback
  } else {
    av.visivel = true;
    visiveis.add(av);
  }
}

/**
 * Cria um avatar: <span class="av-casulo av-tam-m pal-… est-…"><canvas class="av av-m">…</span>.
 * O 1º quadro é pintado imediatamente (W-6). Com `{ animar: false }`, fica estático (0 repaint no loop).
 */
export function criarAvatar(id, estadoSessao, tamanho = 'm', rotulo, opcoes = {}) {
  const tam = Object.prototype.hasOwnProperty.call(TAMANHOS, tamanho) ? tamanho : 'm';
  const css = TAMANHOS[tam];
  const dpr = Math.min(2, Math.max(1, Math.round((typeof devicePixelRatio === 'number' ? devicePixelRatio : 1) * 2) / 2));
  const canvas = document.createElement('canvas');
  canvas.width = Math.round(css * dpr);
  canvas.height = Math.round(css * dpr);
  canvas.className = `av av-${tam}`;
  canvas.setAttribute('aria-hidden', 'true');
  const casulo = document.createElement('span');
  const ap = aparencia(id);
  casulo.className = `av-casulo av-tam-${tam} pal-${ap.paleta}`;
  if (rotulo) {
    casulo.setAttribute('role', 'img');
    casulo.setAttribute('aria-label', rotulo);
  }
  casulo.append(canvas);
  // alpha: false — o fundo cobre os 16×16 inteiros; sem composição alpha (TW-15)
  const ctx = canvas.getContext ? canvas.getContext('2d', { alpha: false }) : null;
  if (ctx) ctx.imageSmoothingEnabled = false;
  const estatico = !!(opcoes && opcoes.animar === false);
  const semSelo = !!(opcoes && opcoes.semSelo === true);
  const av = { canvas, ctx, ap, tamanho: tam, estado: 'pronto', estatico, semSelo, visivel: false, criadoEm: Date.now(), quadro: -1, geracao: -1 };
  casulo._av = av;
  registrar(av);
  definirEstadoAvatar(casulo, estadoSessao, opcoes);
  if (!av.estatico) garantirLoop();
  return casulo;
}

/**
 * Atualiza classes de estado/paleta no .av-casulo, o indicador .ag-ativo
 * (órbita 3×3 de 8 pontos em trabalhando) ou a bolinha .ag-presenca nos demais estados.
 */
export function definirEstadoAvatar(casulo, estadoSessao, opcoes) {
  const av = casulo && casulo._av;
  if (!av) return;
  if (opcoes && typeof opcoes.animar === 'boolean') av.estatico = !opcoes.animar;
  if (opcoes && typeof opcoes.semSelo === 'boolean') av.semSelo = opcoes.semSelo;
  if (av.solto) {
    // reaproveitado depois da faxina: volta para o loop
    av.criadoEm = Date.now();
    registrar(av);
  }
  av.estado = estadoAvatar(estadoSessao);
  const classeBase = `av-casulo av-tam-${av.tamanho} pal-${av.ap.paleta} est-${av.estado}${av.estatico ? ' av-estatico' : ''}`;
  casulo.className = classeBase;
  let ind = casulo.querySelector('.ag-ativo');
  let pres = casulo.querySelector('.ag-presenca');
  if (av.semSelo) {
    if (ind) ind.remove();
    if (pres) pres.remove();
  } else if (av.estado === 'trabalhando') {
    if (pres) pres.remove();
    if (!ind) {
      ind = indicadorAtivo(av.ap.paleta);
      casulo.append(ind);
    }
  } else {
    if (ind) ind.remove();
    if (!pres) {
      pres = document.createElement('span');
      pres.setAttribute('aria-hidden', 'true');
      casulo.append(pres);
    }
    pres.className = `ag-presenca est-${av.estado}`;
  }
  pintar(av, av.estatico ? 0 : quadroAtual());
  if (!av.estatico && av.visivel) garantirLoop();
  else if (av.estatico && !temAnimadoVisivel()) pararLoop();
}

/** Indicador de atividade: órbita 3×3 de 8 pontos em CSS puro (W-7). */
export function indicadorAtivo(paleta = 'marca') {
  const s = document.createElement('span');
  s.className = `ag-ativo pal-${paleta}`;
  s.setAttribute('role', 'img');
  s.setAttribute('aria-label', 'Trabalhando');
  for (let i = 0; i < 8; i++) s.append(document.createElement('i'));
  return s;
}
