// Avatares vivos 16×16 em <canvas> (W-6) e indicador .ag-ativo (W-7).
// Desenho autoral 16×16 em escala real (u = px / 16), loop único a ~12 fps (84 ms),
// cache de quadro mestre por (chave | px), zero estilos inline (W-11, C-8).
export const PALETAS = {
  ouro: { corpo: '#f59e0b', luz: '#fde68a', sombra: '#b45309', bochecha: '#fb7185', ceuClaro: ['#fef3c7', '#fde68a'], ceuEscuro: ['#2b2110', '#1c150a'] },
  magenta: { corpo: '#ec4899', luz: '#fbcfe8', sombra: '#9d174d', bochecha: '#fda4af', ceuClaro: ['#fce7f3', '#fbcfe8'], ceuEscuro: ['#2e1222', '#1c0b15'] },
  esmeralda: { corpo: '#10b981', luz: '#a7f3d0', sombra: '#047857', bochecha: '#fb7185', ceuClaro: ['#d1fae5', '#a7f3d0'], ceuEscuro: ['#0d281e', '#071a13'] },
  roxo: { corpo: '#8b5cf6', luz: '#ddd6fe', sombra: '#5b21b6', bochecha: '#f472b6', ceuClaro: ['#ede9fe', '#ddd6fe'], ceuEscuro: ['#1e1535', '#130d24'] },
  ciano: { corpo: '#0ea5e9', luz: '#bae6fd', sombra: '#0369a1', bochecha: '#fb7185', ceuClaro: ['#e0f2fe', '#bae6fd'], ceuEscuro: ['#0d2233', '#071522'] },
  menta: { corpo: '#14b8a6', luz: '#99f6e4', sombra: '#0f766e', bochecha: '#fda4af', ceuClaro: ['#ccfbf1', '#99f6e4'], ceuEscuro: ['#0d2624', '#071917'] },
  laranja: { corpo: '#f97316', luz: '#fed7aa', sombra: '#c2410c', bochecha: '#fb7185', ceuClaro: ['#ffedd5', '#fed7aa'], ceuEscuro: ['#2e180b', '#1d0f06'] },
  violeta: { corpo: '#a855f7', luz: '#e9d5ff', sombra: '#6b21a8', bochecha: '#f472b6', ceuClaro: ['#f3e8ff', '#e9d5ff'], ceuEscuro: ['#231233', '#160b21'] },
  ardosia: { corpo: '#64748b', luz: '#cbd5e1', sombra: '#334155', bochecha: '#fda4af', ceuClaro: ['#e2e8f0', '#cbd5e1'], ceuEscuro: ['#1b222c', '#11161d'] },
  coral: { corpo: '#f43f5e', luz: '#fecdd3', sombra: '#be123c', bochecha: '#fda4af', ceuClaro: ['#ffe4e6', '#fecdd3'], ceuEscuro: ['#301018', '#1f090f'] },
  azul: { corpo: '#2563eb', luz: '#bfdbfe', sombra: '#1d4ed8', bochecha: '#fb7185', ceuClaro: ['#dbeafe', '#bfdbfe'], ceuEscuro: ['#101d36', '#0a1224'] },
  lavanda: { corpo: '#7c3aed', luz: '#c4b5fd', sombra: '#4c1d95', bochecha: '#f9a8d4', ceuClaro: ['#ede9fe', '#ddd6fe'], ceuEscuro: ['#1b1330', '#110b20'] },
};
export const CHAVES_PALETA = Object.keys(PALETAS);
export const OLHOS = ['redondo', 'brilho', 'focado', 'feliz', 'pixel'];
export const ACESSORIOS = ['nenhum', 'coroa', 'boina', 'viseira', 'oculos', 'cartola', 'bone', 'aviador', 'antena', 'headset', 'estrela', 'raio'];

export const PRESETS = {
  coordenador: { paleta: 'ouro', olhos: 'brilho', acessorio: 'coroa' },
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

export function fnv1a32(texto) {
  let h = 0x811c9dc5;
  const bytes = new TextEncoder().encode(String(texto));
  for (const b of bytes) {
    h ^= b;
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

const ALIASES_PRESET = {
  chefe: 'coordenador',
};

const REGRAS_PAPEL = [
  ['coordenador', /^(?:chefe|coord(?:enador)?|ceo|diretor|gerente|lider|lead)$/],
  ['infra', /^(?:infra|devops|sre|servidor(?:es)?|cloud|rede|redes|banco|db|sec|seguranca|latencia)$/],
  ['frontend', /^(?:front(?:end)?|ui|ux|design(?:er)?|css|layout|visual)$/],
  ['revisor', /^(?:rev(?:isor|isao)?|qa|audit(?:or)?|fiscal|vigia|test(?:e|es|er)?)$/],
  ['suporte', /^(?:suporte|support|atend(?:imento|ente)?|ajuda|helpdesk|sac|cx)$/],
  ['pesquisa', /^(?:pesquis(?:a|ador|adora)?|radar|seo|dados|analista|analytics|busca|intel)$/],
  ['midia', /^(?:midia|media|ads|anuncio(?:s)?|marketing|mkt|growth|social|video|conteudo|copy|meme|reels)$/],
  ['release', /^(?:release|deploy|subida(?:s)?|publica(?:cao|r)?|ci|cd)$/],
  ['curador', /^(?:curador(?:ia)?|catalog(?:o)?|produto(?:s)?|cupom|cupons|oferta(?:s)?|preco(?:s)?)$/],
  ['operador', /^(?:operador|operacao|ops|rotina(?:s)?|admin|automacao)$/],
  ['dev', /^(?:dev|back(?:end)?|api|eng(?:enheiro)?|cod(?:igo|e)?|fullstack|mobile|bot|rust)$/],
];

/** Infere um dos 11 papéis genéricos a partir de tokens de slug/nome/cargo (sem termos internos). */
export function inferirPapelAvatar(texto) {
  const norm = String(texto || '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .trim()
    .replace(/^@+/, '')
    .toLowerCase();
  if (!norm) return '';
  if (Object.prototype.hasOwnProperty.call(ALIASES_PRESET, norm)) return ALIASES_PRESET[norm];
  if (Object.prototype.hasOwnProperty.call(PRESETS, norm)) return norm;
  const tokens = norm.split(/[^a-z0-9]+/).filter(Boolean);
  if (!tokens.length) return '';
  for (const [papel, re] of REGRAS_PAPEL) {
    if (tokens.some((t) => re.test(t))) return papel;
  }
  return '';
}

export function aparencia(id, contexto = '') {
  const chave = String(id || '').trim().replace(/^@+/, '').toLowerCase();
  const alvo = inferirPapelAvatar(chave) || (contexto ? inferirPapelAvatar(contexto) : '');
  if (alvo && Object.prototype.hasOwnProperty.call(PRESETS, alvo)) {
    return { ...PRESETS[alvo], semente: fnv1a32(chave) };
  }
  const h = fnv1a32(chave);
  return {
    paleta: CHAVES_PALETA[h % 12],
    olhos: OLHOS[(h >>> 8) % 5],
    acessorio: ACESSORIOS[(h >>> 16) % 12],
    semente: h,
  };
}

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

function temaEscuro() {
  return typeof document !== 'undefined' && document.documentElement.getAttribute('data-tema') === 'escuro';
}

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
  const ceu = escuro ? pal.ceuEscuro : pal.ceuClaro;
  const t = quadro * 0.084;
  const fase = (ap.semente % 97) * 0.13;

  ctx.save();
  ctx.clearRect(0, 0, lado, lado);

  p(0, 0, 16, 10, ceu[0]);
  p(0, 10, 16, 6, ceu[1]);

  if (escuro) {
    const s1 = Math.sin(t * 2.1 + fase) > -0.2;
    const s2 = Math.cos(t * 1.7 + fase * 2) > 0;
    p(2, 2, 1, 1, s1 ? 'rgba(255,255,255,0.75)' : 'rgba(255,255,255,0.2)');
    p(13, 3, 1, 1, s2 ? 'rgba(255,255,255,0.7)' : 'rgba(255,255,255,0.2)');
    p(12, 1, 1, 1, 'rgba(255,255,255,0.35)');
  } else {
    const drift = Math.floor((t * 0.35 + (ap.semente % 16)) % 18) - 2;
    ctx.fillStyle = 'rgba(255,255,255,0.55)';
    ctx.fillRect(Math.round(drift * u), Math.round(2 * u), Math.round(4 * u), Math.round(1.5 * u));
    ctx.fillRect(Math.round((((drift + 9) % 18) - 2) * u), Math.round(4 * u), Math.round(3 * u), Math.round(1 * u));
  }

  let dy = 0;
  if (estado === 'trabalhando') dy = Math.sin(t * 9 + fase) > 0.25 ? -0.75 : 0;
  else if (estado === 'esperando') dy = Math.sin(t * 3 + fase) > 0.6 ? -0.35 : 0;
  else if (estado === 'pronto') dy = Math.sin(t * 1.8 + fase) > 0.7 ? -0.25 : 0;

  p(4, 14.3, 8, 1, escuro ? 'rgba(0,0,0,0.45)' : 'rgba(30,28,20,0.14)');

  const y0 = 4.7 + dy;
  p(4, y0, 8, 1, pal.luz);                // topo iluminado
  p(3, y0 + 1, 10, 7.2, pal.corpo);       // corpo principal
  p(4, y0 + 1, 8, 1, pal.luz);            // brilho superior
  p(3, y0 + 7.2, 10, 1.3, pal.sombra);    // base sombreada
  p(4, y0 + 8.5, 2.2, 1.2, pal.sombra);   // pezinho esq
  p(9.8, y0 + 8.5, 2.2, 1.2, pal.sombra); // pezinho dir

  p(2.2, y0 + 3, 1, 2.8, pal.corpo);
  p(12.8, y0 + 3, 1, 2.8, pal.corpo);

  p(4.2, y0 + 2.4, 7.6, 4.4, escuro ? 'rgba(255,255,255,0.92)' : '#ffffff');
  p(4.3, y0 + 5.4, 1.3, 0.9, pal.bochecha);
  p(10.4, y0 + 5.4, 1.3, 0.9, pal.bochecha);

  const cicloPiscar = (t * 0.9 + fase) % 4.3;
  const piscando = estado !== 'dormindo' && cicloPiscar > 4.08;
  let lx = 0;
  let ly = 0;
  if (estado === 'esperando') {
    ly = -0.45;
  } else if (estado === 'trabalhando') {
    lx = Math.sin(t * 7 + fase) > 0 ? 0.5 : -0.5;
    ly = 0.2;
  } else if (estado === 'pronto') {
    const look = Math.sin(t * 0.7 + fase);
    lx = look > 0.75 ? 0.45 : look < -0.75 ? -0.45 : 0;
  }

  const olhoCor = '#18181b';
  const ex1 = 5.6 + lx;
  const ex2 = 9.0 + lx;
  const ey = y0 + 3.4 + ly;

  if (estado === 'dormindo') {

    p(5.4, y0 + 4.3, 2, 0.7, olhoCor);
    p(8.8, y0 + 4.3, 2, 0.7, olhoCor);

    const zf = (t * 1.1 + fase) % 2;
    const zy = 2.6 - zf * 1.1;
    const zCor = escuro ? '#e5e7eb' : pal.sombra;
    p(12.2, zy, 2.2, 0.6, zCor);
    p(13.2, zy + 0.6, 0.7, 0.6, zCor);
    p(12.2, zy + 1.2, 2.2, 0.6, zCor);
  } else if (piscando) {
    p(ex1, ey + 0.8, 1.7, 0.6, olhoCor);
    p(ex2, ey + 0.8, 1.7, 0.6, olhoCor);
  } else if (ap.olhos === 'feliz') {

    p(ex1 + 0.4, ey, 1, 0.6, olhoCor);
    p(ex1, ey + 0.6, 0.6, 0.8, olhoCor);
    p(ex1 + 1.2, ey + 0.6, 0.6, 0.8, olhoCor);
    p(ex2 + 0.4, ey, 1, 0.6, olhoCor);
    p(ex2, ey + 0.6, 0.6, 0.8, olhoCor);
    p(ex2 + 1.2, ey + 0.6, 0.6, 0.8, olhoCor);
  } else if (ap.olhos === 'focado') {
    p(ex1, ey + 0.4, 1.8, 1.3, olhoCor);
    p(ex2, ey + 0.4, 1.8, 1.3, olhoCor);
    p(ex1 - 0.1, ey - 0.1, 1.9, 0.5, pal.sombra);
    p(ex2, ey - 0.1, 1.9, 0.5, pal.sombra);
  } else if (ap.olhos === 'brilho') {
    p(ex1, ey, 1.7, 1.9, olhoCor);
    p(ex1 + 0.2, ey + 0.2, 0.6, 0.6, '#ffffff');
    p(ex2, ey, 1.7, 1.9, olhoCor);
    p(ex2 + 0.2, ey + 0.2, 0.6, 0.6, '#ffffff');
  } else {

    p(ex1, ey + 0.1, 1.5, 1.7, olhoCor);
    p(ex2, ey + 0.1, 1.5, 1.7, olhoCor);
  }

  if (estado === 'esperando') {
    p(7.5, y0 + 5.5, 1.1, 1.0, olhoCor);
  } else if (estado !== 'dormindo') {
    p(7.1, y0 + 5.7, 1.8, 0.6, olhoCor);
  }

  acessorio(p, ap.acessorio, y0, t, fase, estado);
  ctx.restore();
}

function acessorio(p, tipo, y0, t, fase, estado) {
  switch (tipo) {
    case 'coroa':
      p(4.6, y0 - 2.1, 6.8, 2.2, '#facc15');
      p(4.6, y0 - 3.0, 1.4, 1.1, '#facc15');
      p(7.3, y0 - 3.3, 1.5, 1.4, '#facc15');
      p(10.0, y0 - 3.0, 1.4, 1.1, '#facc15');
      p(7.6, y0 - 1.5, 0.9, 0.9, '#ef4444');
      break;
    case 'boina':
      p(3.4, y0 - 1.6, 9.2, 1.9, '#be185d');
      p(4.4, y0 - 2.5, 6.8, 1.2, '#db2777');
      p(7.5, y0 - 3.2, 1.0, 0.9, '#9d174d');
      break;
    case 'viseira':
      p(3.5, y0 + 2.5, 9.0, 2.2, 'rgba(16, 185, 129, 0.35)');
      p(3.5, y0 + 2.2, 9.0, 0.6, '#047857');
      p(4.8, y0 - 1.2, 6.4, 1.3, '#059669');
      break;
    case 'oculos':
      p(4.3, y0 + 2.9, 3.1, 2.5, 'rgba(14,165,233,0.18)');
      p(8.6, y0 + 2.9, 3.1, 2.5, 'rgba(14,165,233,0.18)');
      p(4.1, y0 + 2.7, 3.5, 0.5, '#1e293b');
      p(4.1, y0 + 5.2, 3.5, 0.5, '#1e293b');
      p(8.4, y0 + 2.7, 3.5, 0.5, '#1e293b');
      p(8.4, y0 + 5.2, 3.5, 0.5, '#1e293b');
      p(7.5, y0 + 3.6, 1.0, 0.5, '#1e293b');
      break;
    case 'cartola':
      p(3.4, y0 - 0.8, 9.2, 1.0, '#1e293b');
      p(5.0, y0 - 3.6, 6.0, 2.9, '#0f172a');
      p(5.0, y0 - 1.5, 6.0, 0.7, '#10b981');
      break;
    case 'bone':
      p(4.0, y0 - 1.8, 8.0, 2.0, '#ea580c');
      p(9.0, y0 - 0.6, 4.6, 0.9, '#9a3412');
      break;
    case 'aviador':
      p(3.8, y0 - 1.3, 8.4, 1.5, '#4c1d95');
      p(4.4, y0 - 1.1, 2.8, 1.2, '#38bdf8');
      p(8.8, y0 - 1.1, 2.8, 1.2, '#38bdf8');
      break;
    case 'antena': {
      p(7.6, y0 - 2.6, 0.9, 2.7, '#475569');
      const aceso = estado === 'trabalhando' ? (Math.sin(t * 10) > 0 ? '#fde047' : '#38bdf8') : '#38bdf8';
      p(7.0, y0 - 3.6, 2.1, 1.4, aceso);
      break;
    }
    case 'headset':
      p(3.0, y0 - 1.1, 10.0, 1.0, '#334155');
      p(2.0, y0 + 2.4, 1.4, 3.2, '#1e293b');
      p(12.6, y0 + 2.4, 1.4, 3.2, '#1e293b');
      p(10.0, y0 + 5.4, 3.0, 0.6, '#475569');
      p(9.2, y0 + 5.2, 1.0, 1.0, '#a855f7');
      break;
    case 'estrela': {
      const br = Math.sin(t * 4 + fase) > 0 ? '#fde047' : '#facc15';
      p(7.3, y0 - 3.4, 1.4, 3.2, br);
      p(6.4, y0 - 2.4, 3.2, 1.2, br);
      break;
    }
    case 'raio': {
      const br = Math.sin(t * 6 + fase) > 0 ? '#fef08a' : '#facc15';
      p(7.6, y0 - 3.4, 1.8, 1.2, br);
      p(6.8, y0 - 2.3, 2.2, 1.0, br);
      p(7.4, y0 - 1.4, 1.6, 1.3, br);
      break;
    }
    default:
      break;
  }
}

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

const mestres = new Map();
const MAX_MESTRES = 96;
let desenhosMestre = 0;

function chaveMestre(ap, estado, px) {
  return `${ap.paleta}|${ap.olhos}|${ap.acessorio}|${ap.semente % 97}|${ap.semente % 16}|${estado}|${px}`;
}

function liberarCanvasGpu(cv) {
  if (!cv) return;
  try {
    cv.width = 0;
    cv.height = 0;
  } catch { /* ignorado em ambientes sem setter */ }
}

function restaurarCanvasGpu(av) {
  if (!av || !av.canvas) return;
  const dim = Math.max(16, Math.round(av.dim || TAMANHOS[av.tamanho] || 32));
  if (av.canvas.width !== dim || av.canvas.height !== dim) {
    av.canvas.width = dim;
    av.canvas.height = dim;
  }
  if (!av.ctx && av.canvas.getContext) {
    av.ctx = av.canvas.getContext('2d', { alpha: false });
  }
  if (av.ctx) av.ctx.imageSmoothingEnabled = false;
}

function mestre(ap, estado, q, escuro, px) {
  const lado = Math.max(16, Math.round(px || 16));
  const chave = chaveMestre(ap, estado, lado);
  const existente = mestres.get(chave);
  if (existente !== undefined) {
    if (!existente) return null;
    const redim = existente.cv.width !== lado || existente.cv.height !== lado;
    if (redim) {
      existente.cv.width = lado;
      existente.cv.height = lado;
    }
    if (redim || existente.q !== q || existente.escuro !== escuro) {
      existente.ctx.imageSmoothingEnabled = false;
      desenhar(existente.ctx, ap, estado, q, escuro, lado);
      desenhosMestre++;
      existente.q = q;
      existente.escuro = escuro;
    }
    return existente.cv;
  }
  const cv = document.createElement('canvas');
  cv.width = lado;
  cv.height = lado;
  const ctx = cv.getContext && cv.getContext('2d', { alpha: false });
  let entrada = null;
  if (ctx && typeof ctx.drawImage === 'function') {
    ctx.imageSmoothingEnabled = false;
    desenhar(ctx, ap, estado, q, escuro, lado);
    desenhosMestre++;
    entrada = { cv, ctx, q, escuro };
  }
  if (mestres.size >= MAX_MESTRES) {
    const primeira = mestres.keys().next().value;
    if (primeira !== undefined) {
      const velha = mestres.get(primeira);
      mestres.delete(primeira);
      if (velha && velha.cv) liberarCanvasGpu(velha.cv);
    }
  }
  mestres.set(chave, entrada);
  return entrada ? entrada.cv : null;
}

function pintar(av, q) {
  av.quadro = q;
  av.geracao = geracao;
  restaurarCanvasGpu(av);
  const ctx = av.ctx;
  if (!ctx) return;
  const escuro = temaEscuro();
  const lado = Math.max(16, av.canvas.width || av.dim || 16);
  ctx.imageSmoothingEnabled = false;
  const m = typeof ctx.drawImage === 'function' ? mestre(av.ap, av.estado, q, escuro, lado) : null;
  if (m) {
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.drawImage(m, 0, 0, av.canvas.width, av.canvas.height);
    return;
  }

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

      if (av.geracao !== geracao) pintar(av, precisaAnimar(av) ? quadroAtual() : 0);
    }
    if (temAnimadoVisivel()) garantirLoop();
    else pararLoop();
  });
  return io;
}

const precisaAnimar = (av) => !av.estatico && av.estado === 'trabalhando';

function podarVisiveis() {
  for (const av of visiveis) {
    if (av.canvas.isConnected) av.conectadoJa = true;
    else if (av.conectadoJa) {
      visiveis.delete(av);
      av.visivel = false;
    }
  }
}

function temAnimadoVisivel() {
  podarVisiveis();
  for (const av of visiveis) {
    if (precisaAnimar(av) && !oculto(av.canvas)) return true;
  }
  return false;
}

function faxina(agora) {
  if (agora - ultimaFaxina < FAXINA_MS) return;
  ultimaFaxina = agora;
  for (const av of vivos) {
    if (av.canvas.isConnected || av.criadoEm + FAXINA_MS > agora) continue;
    vivos.delete(av);
    visiveis.delete(av);
    av.solto = true;
    if (io) io.unobserve(av.canvas);
    liberarCanvasGpu(av.canvas);
  }
}

let pausaAte = 0;
const PAUSA_MAX_MS = 1000;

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
    if (!precisaAnimar(av) || oculto(av.canvas)) continue; // parado, estático ou sob [hidden]: 0 repaint
    pintar(av, quadro);
    pintados++;
  }
  faxina(Date.now());

  if (!visiveis.size || !pintados) pararLoop();
}

function garantirLoop() {
  if (timer || movimentoReduzido() || documentoOculto() || !temAnimadoVisivel()) return;
  timer = setInterval(tique, 84);
  if (timer && typeof timer.unref === 'function') timer.unref();
}
function pararLoop() {
  if (timer) clearInterval(timer);
  timer = null;
}

export function repintarTodos() {
  geracao++;
  const q = quadroAtual();
  for (const av of io ? visiveis : vivos) pintar(av, precisaAnimar(av) ? q : 0);
  if (movimentoReduzido() || documentoOculto() || !temAnimadoVisivel()) pararLoop();
  else garantirLoop();
}

export function estatisticasAvatares() {
  podarVisiveis();
  let animadosVisiveis = 0;
  for (const av of visiveis) if (precisaAnimar(av) && !oculto(av.canvas)) animadosVisiveis++;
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

export function criarAvatar(id, estadoSessao, tamanho = 'm', rotulo, opcoes = {}) {
  const tam = Object.prototype.hasOwnProperty.call(TAMANHOS, tamanho) ? tamanho : 'm';
  const css = TAMANHOS[tam];
  const dpr = Math.min(2, Math.max(1, Math.round((typeof devicePixelRatio === 'number' ? devicePixelRatio : 1) * 2) / 2));
  const dim = Math.round(css * dpr);
  const canvas = document.createElement('canvas');
  canvas.width = dim;
  canvas.height = dim;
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

  const ctx = canvas.getContext ? canvas.getContext('2d', { alpha: false }) : null;
  if (ctx) ctx.imageSmoothingEnabled = false;
  const estatico = !!(opcoes && opcoes.animar === false);
  const semSelo = !!(opcoes && opcoes.semSelo === true);
  const av = { canvas, ctx, ap, tamanho: tam, dim, estado: 'pronto', estatico, semSelo, visivel: false, conectadoJa: false, criadoEm: Date.now(), quadro: -1, geracao: -1 };
  if (typeof canvas.addEventListener === 'function') {
    canvas.addEventListener('contextrestored', () => pintar(av, precisaAnimar(av) ? quadroAtual() : 0));
  }
  casulo._av = av;
  registrar(av);
  definirEstadoAvatar(casulo, estadoSessao, opcoes);
  if (precisaAnimar(av)) garantirLoop();
  return casulo;
}

export function definirEstadoAvatar(casulo, estadoSessao, opcoes) {
  const av = casulo && casulo._av;
  if (!av) return;
  if (opcoes && typeof opcoes.animar === 'boolean') av.estatico = !opcoes.animar;
  if (opcoes && typeof opcoes.semSelo === 'boolean') av.semSelo = opcoes.semSelo;
  if (av.solto || !av.canvas.width || !av.canvas.height) {
    restaurarCanvasGpu(av);
    if (av.solto) {
      av.criadoEm = Date.now();
      registrar(av);
    }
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
  if (!io && av.canvas.isConnected) {
    av.conectadoJa = true;
    av.visivel = true;
    visiveis.add(av);
  }
  pintar(av, precisaAnimar(av) ? quadroAtual() : 0);
  if (precisaAnimar(av) && av.visivel) garantirLoop();
  else if (!temAnimadoVisivel()) pararLoop();
}

export function reviverAvataresEm(raiz) {
  if (!raiz || typeof raiz.querySelectorAll !== 'function') return;
  for (const casulo of raiz.querySelectorAll('.av-casulo')) {
    const av = casulo && casulo._av;
    if (!av) continue;
    if (av.solto || !av.canvas.width || !av.canvas.height) {
      restaurarCanvasGpu(av);
      if (av.solto) {
        av.criadoEm = Date.now();
        registrar(av);
      }
      pintar(av, precisaAnimar(av) ? quadroAtual() : 0);
      if (precisaAnimar(av) && av.visivel) garantirLoop();
    }
  }
}

export function indicadorAtivo(paleta = 'marca') {
  const s = document.createElement('span');
  s.className = `ag-ativo pal-${paleta}`;
  s.setAttribute('role', 'img');
  s.setAttribute('aria-label', 'Trabalhando');
  for (let i = 0; i < 8; i++) s.append(document.createElement('i'));
  return s;
}
