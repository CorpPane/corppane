// Palco 3D interativo da Mesa do Chefe (100% lazy, 0 B na Faixa 1, zero dependências externas).
// Um único <canvas> reutilizado durante toda a sessão (zero alocação de superfície GPU por quadro),
// zero estilo inline (CSP C-8 / TW-16), pausa automática em document.hidden e destruição limpa.
// Mostra o escritório do Chefe em 3D com a fila de agentes no corredor, caminhada até a mesa,
// animação de fala/escuta/confirmação sincronizada com TTS/VAD, câmera orbital (arrastar/zoom)
// e clique direto nos agentes ou no microfone da mesa.

import { h, botao } from '../dom.js';
import { PALETAS, aparencia, inferirPapelAvatar } from '../avatar.js';
import { txt } from '../util.js';

export const PRESETS_CAMERA = Object.freeze({
  chefe: { rotulo: 'Chefe', yaw: 0.28, pitch: 0.44, dist: 7.7 },
  fila: { rotulo: 'Fila', yaw: 0.68, pitch: 0.38, dist: 8.6 },
  topo: { rotulo: 'Topo', yaw: 0.14, pitch: 0.8, dist: 8.4 },
});

const LARG_LOGICA = 920;
const ALT_LOGICA = 430;
const DURACAO_SAIDA_MS = 1650;

function limitar(v, min, max) {
  return Math.max(min, Math.min(max, v));
}

function temaEscuro(doc) {
  return Boolean(doc && doc.documentElement && doc.documentElement.getAttribute('data-tema') === 'escuro');
}

function reduzirMovimento(g) {
  try {
    return Boolean(g && typeof g.matchMedia === 'function' && g.matchMedia('(prefers-reduced-motion: reduce)').matches);
  } catch {
    return false;
  }
}

/** Converte cor hexadecimal `#rrggbb` para `[r, g, b]`. */
function hexParaRgb(hex) {
  const s = String(hex || '#64748b').replace('#', '');
  if (s.length !== 6) return [100, 116, 139];
  const n = parseInt(s, 16);
  if (!Number.isFinite(n)) return [100, 116, 139];
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

/** Aplica iluminação direcional simples sobre cor hex, devolvendo `rgb(...)`. */
function sombrear(hex, fator) {
  const [r, g, b] = hexParaRgb(hex);
  const f = limitar(fator, 0.25, 1.35);
  return `rgb(${Math.min(255, Math.round(r * f))},${Math.min(255, Math.round(g * f))},${Math.min(255, Math.round(b * f))})`;
}

/**
 * Projeta ponto 3D `[x, y, z]` em coordenadas de tela 2D usando câmera orbital em torno de `cam.alvo`.
 * Retorna `{ sx, sy, depth, escala }` ou `null` se atrás do plano próximo.
 */
export function projetarPonto(x, y, z, cam, larg, alt) {
  const dx = x - cam.alvo[0];
  const dy = y - cam.alvo[1];
  const dz = z - cam.alvo[2];

  const cy = Math.cos(cam.yaw);
  const sy = Math.sin(cam.yaw);
  const cp = Math.cos(cam.pitch);
  const sp = Math.sin(cam.pitch);

  // Rotação horizontal (yaw) seguida de inclinação vertical (pitch)
  const rx = dx * cy - dz * sy;
  const rz0 = dx * sy + dz * cy;
  const ry = dy * cp - rz0 * sp;
  const rz = dy * sp + rz0 * cp;

  const depth = cam.dist - rz;
  if (depth < 0.6) return null;
  const fov = Math.min(larg, alt) * 1.18;
  const escala = fov / depth;
  return {
    sx: larg * 0.5 + rx * escala,
    sy: alt * 0.55 - ry * escala,
    depth,
    escala,
  };
}

const POSICOES_CORREDOR = [
  { x: 1.85, z: -1.75, rotY: -0.38 },
  { x: -1.95, z: -2.15, rotY: 0.38 },
  { x: 2.75, z: -3.25, rotY: -0.42 },
  { x: -2.85, z: -3.65, rotY: 0.42 },
  { x: 1.35, z: -4.45, rotY: -0.22 },
  { x: -1.45, z: -4.95, rotY: 0.22 },
  { x: 2.45, z: -6.15, rotY: -0.3 },
];

function posFilaDestino(indice) {
  if (indice <= 0) return { x: 0, z: -0.45, rotY: 0 };
  const idx = Math.min(indice - 1, POSICOES_CORREDOR.length - 1);
  return POSICOES_CORREDOR[idx];
}

function rotuloAgente3d(item) {
  if (!item) return 'Agente';
  return txt(item.etiqueta || item.nome, 'Agente');
}

function resolverAparencia3d(it) {
  const chaveBase = txt(it && (it.slug || it.nome));
  const ctx = `${txt(it && it.nome)} ${txt(it && it.cargo)}`.trim();
  const ap = aparencia(chaveBase, ctx);
  const papel = inferirPapelAvatar(chaveBase) || inferirPapelAvatar(ctx) || '';
  return { chaveAp: `${chaveBase}|${ctx}`, ap, papel };
}

function rotLocal(lx, ly, lz, rotY, ox, oy, oz) {
  const c = Math.cos(rotY);
  const s = Math.sin(rotY);
  return [
    ox + lx * c + lz * s,
    oy + ly,
    oz - lx * s + lz * c,
  ];
}

function adicionarCaixa(poligonos, centro, tam, rotY, corHex, cam, larg, alt, { brilhoExtra = 0, contorno = null } = {}) {
  const [cx, cy, cz] = centro;
  const [hx, hy, hz] = [tam[0] * 0.5, tam[1] * 0.5, tam[2] * 0.5];
  const cantos = [
    [-hx, -hy, -hz], [hx, -hy, -hz], [hx, hy, -hz], [-hx, hy, -hz],
    [-hx, -hy, hz], [hx, -hy, hz], [hx, hy, hz], [-hx, hy, hz],
  ].map(([lx, ly, lz]) => {
    const [wx, wy, wz] = rotLocal(lx, ly, lz, rotY, cx, cy, cz);
    return projetarPonto(wx, wy, wz, cam, larg, alt);
  });
  if (cantos.some((p) => !p)) return;

  // 6 faces com fator de luz simples (topo mais claro, frente média, laterais sombreadas)
  const faces = [
    { idx: [4, 5, 6, 7], luz: 0.98 + brilhoExtra }, // frente (+z)
    { idx: [1, 0, 3, 2], luz: 0.72 + brilhoExtra }, // trás (-z)
    { idx: [3, 2, 6, 7], luz: 1.14 + brilhoExtra }, // topo (+y)
    { idx: [0, 4, 7, 3], luz: 0.84 + brilhoExtra }, // esq (-x)
    { idx: [5, 1, 2, 6], luz: 0.78 + brilhoExtra }, // dir (+x)
  ];

  for (const f of faces) {
    const pts = f.idx.map((i) => cantos[i]);
    // Back-face culling em espaço de tela (winding anti-horário/horário consistente)
    const ax = pts[1].sx - pts[0].sx;
    const ay = pts[1].sy - pts[0].sy;
    const bx = pts[2].sx - pts[0].sx;
    const by = pts[2].sy - pts[0].sy;
    if (ax * by - ay * bx >= 0) continue;
    const depth = (pts[0].depth + pts[1].depth + pts[2].depth + pts[3].depth) * 0.25;
    poligonos.push({
      pts,
      depth,
      cor: sombrear(corHex, f.luz),
      contorno,
    });
  }
}

function adicionarPlano(poligonos, vertices3d, cor, cam, larg, alt, contorno = null) {
  const pts = vertices3d.map(([x, y, z]) => projetarPonto(x, y, z, cam, larg, alt));
  if (pts.some((p) => !p)) return;
  const depth = pts.reduce((a, p) => a + p.depth, 0) / pts.length;
  poligonos.push({ pts, depth, cor, contorno });
}

function desenharPoligonos(ctx, poligonos) {
  poligonos.sort((a, b) => b.depth - a.depth);
  for (const p of poligonos) {
    ctx.beginPath();
    ctx.moveTo(p.pts[0].sx, p.pts[0].sy);
    for (let i = 1; i < p.pts.length; i++) ctx.lineTo(p.pts[i].sx, p.pts[i].sy);
    ctx.closePath();
    ctx.fillStyle = p.cor;
    ctx.fill();
    if (p.contorno) {
      ctx.strokeStyle = p.contorno;
      ctx.lineWidth = 1;
      ctx.stroke();
    }
  }
}

function desenharRetanguloArredondado(ctx, x, y, w, hRet, r) {
  const rr = Math.min(r, w * 0.5, hRet * 0.5);
  ctx.beginPath();
  ctx.moveTo(x + rr, y);
  ctx.lineTo(x + w - rr, y);
  ctx.quadraticCurveTo(x + w, y, x + w, y + rr);
  ctx.lineTo(x + w, y + hRet - rr);
  ctx.quadraticCurveTo(x + w, y + hRet, x + w - rr, y + hRet);
  ctx.lineTo(x + rr, y + hRet);
  ctx.quadraticCurveTo(x, y + hRet, x, y + hRet - rr);
  ctx.lineTo(x, y + rr);
  ctx.quadraticCurveTo(x, y, x + rr, y);
  ctx.closePath();
}

function quebrarLinhasCurtas(texto, maxChars = 30, maxLinhas = 2) {
  const palavras = String(texto || '').trim().split(/\s+/).filter(Boolean);
  if (!palavras.length) return [];
  const linhas = [];
  let atual = '';
  for (const p of palavras) {
    const prox = atual ? `${atual} ${p}` : p;
    if (prox.length <= maxChars) {
      atual = prox;
    } else {
      if (atual) linhas.push(atual);
      atual = p.length > maxChars ? `${p.slice(0, maxChars - 1)}…` : p;
      if (linhas.length >= maxLinhas) break;
    }
  }
  if (atual && linhas.length < maxLinhas) linhas.push(atual);
  if (linhas.length === maxLinhas && palavras.join(' ').length > linhas.join(' ').length + 2) {
    const ult = linhas[maxLinhas - 1];
    linhas[maxLinhas - 1] = ult.length >= maxChars ? `${ult.slice(0, maxChars - 1)}…` : `${ult}…`;
  }
  return linhas;
}

/**
 * Palco 3D interativo da Mesa do Chefe.
 * Mantém um único `<canvas>` e estado interpolado entre atualizações de fila/fase.
 */
export class PalcoMesa3D {
  constructor(opcoes = {}) {
    this.doc = opcoes.doc || (typeof document !== 'undefined' ? document : null);
    this.g = opcoes.g || globalThis;
    this.aoSelecionarItem = opcoes.aoSelecionarItem || (() => {});
    this.aoClicarAtivo = opcoes.aoClicarAtivo || (() => {});
    this.aoClicarMic = opcoes.aoClicarMic || (() => {});

    this.camera = {
      yaw: PRESETS_CAMERA.chefe.yaw,
      pitch: PRESETS_CAMERA.chefe.pitch,
      dist: PRESETS_CAMERA.chefe.dist,
      yawAlvo: PRESETS_CAMERA.chefe.yaw,
      pitchAlvo: PRESETS_CAMERA.chefe.pitch,
      distAlvo: PRESETS_CAMERA.chefe.dist,
      alvo: [0, 0.92, -0.35],
    };
    this.presetAtivo = 'chefe';

    this.itens = [];
    this.chaveAtual = '';
    this.fase = 'ocioso';
    this.micNivel = 0;
    this.confirmarProgresso = 0;

    // Estado contínuo de cada agente em cena (preserva posição durante caminhada e saída)
    this.atores = new Map();
    this.hitboxes = [];
    this.micHitbox = null;
    this.hoverChave = '';
    this.hoverMic = false;

    this.arrastando = false;
    this.arrastoInicio = null;
    this.arrastoMoveu = false;

    this.destruido = false;
    this.rafId = null;
    this.ultimoQuadroMs = 0;
    this.tempo = 0;

    this.el = null;
    this.canvas = null;
    this.ctx = opcoes.ctx || null;
    this.elLegenda = null;
    this.botoesPreset = new Map();

    this.onVisibilidade = () => this.sincronizarLoop();
    this.construirDom();
  }

  construirDom() {
    if (!this.doc) return;
    this.canvas = h('canvas.mc-3d-canvas', {
      width: String(LARG_LOGICA),
      height: String(ALT_LOGICA),
      role: 'img',
      'aria-label': 'Palco 3D interativo da Mesa do Chefe com fila de agentes',
      tabindex: '0',
    });
    if (!this.ctx && typeof this.canvas.getContext === 'function') {
      const c2d = this.canvas.getContext('2d');
      if (c2d && typeof c2d.fillRect === 'function' && typeof c2d.beginPath === 'function') {
        this.ctx = c2d;
      }
    }

    this.elLegenda = h('div.mc-3d-legenda', { role: 'status', 'aria-live': 'polite' },
      'Arraste para girar a câmera · Clique em um agente na fila para chamá-lo à mesa');

    const btsCam = Object.entries(PRESETS_CAMERA).map(([id, cfg]) => {
      const bt = botao(cfg.rotulo, {
        classe: 'fantasma pequeno mc-3d-bt',
        'data-acao': `mc-3d-cam-${id}`,
        'aria-pressed': id === this.presetAtivo ? 'true' : 'false',
      }, () => this.definirPreset(id));
      this.botoesPreset.set(id, bt);
      return bt;
    });

    const btZoomMenos = botao('−', {
      classe: 'fantasma pequeno mc-3d-bt',
      'data-acao': 'mc-3d-zoom-out',
      rotuloAria: 'Afastar câmera 3D',
      title: 'Afastar câmera',
    }, () => this.ajustarZoom(1.1));
    const btZoomMais = botao('+', {
      classe: 'fantasma pequeno mc-3d-bt',
      'data-acao': 'mc-3d-zoom-in',
      rotuloAria: 'Aproximar câmera 3D',
      title: 'Aproximar câmera',
    }, () => this.ajustarZoom(-1.1));

    const barra = h('div.mc-3d-barra',
      h('span.mc-3d-selo', 'Escritório 3D'),
      h('div.mc-3d-controles', ...btsCam, btZoomMenos, btZoomMais),
    );

    this.el = h('section.cartao.mc-3d-wrap', {
      'aria-label': 'Visualização 3D da Mesa do Chefe',
      'data-mc-3d': '1',
    },
    barra,
    h('div.mc-3d-palco', this.canvas),
    this.elLegenda);

    this.ligarEventosCanvas();
    if (typeof this.doc.addEventListener === 'function') {
      this.doc.addEventListener('visibilitychange', this.onVisibilidade);
    }
    this.renderizarQuadro(0.016);
    this.sincronizarLoop();
  }

  definirPreset(id) {
    const p = PRESETS_CAMERA[id];
    if (!p) return;
    this.presetAtivo = id;
    this.camera.yawAlvo = p.yaw;
    this.camera.pitchAlvo = p.pitch;
    this.camera.distAlvo = p.dist;
    for (const [k, bt] of this.botoesPreset) {
      bt.setAttribute('aria-pressed', k === id ? 'true' : 'false');
    }
    this.renderizarQuadro(0.016);
  }

  ajustarZoom(delta) {
    this.camera.distAlvo = limitar(this.camera.distAlvo + delta, 4.6, 11.4);
    this.renderizarQuadro(0.016);
  }

  pontoNoCanvas(ev) {
    if (!this.canvas || typeof this.canvas.getBoundingClientRect !== 'function') {
      return { x: Number(ev && ev.offsetX) || 0, y: Number(ev && ev.offsetY) || 0 };
    }
    const r = this.canvas.getBoundingClientRect();
    const w = r.width || LARG_LOGICA;
    const hR = r.height || ALT_LOGICA;
    return {
      x: ((ev.clientX - r.left) / w) * LARG_LOGICA,
      y: ((ev.clientY - r.top) / hR) * ALT_LOGICA,
    };
  }

  testarAcerto(px, py) {
    // Primeiro verifica microfone na mesa (frente)
    if (this.micHitbox) {
      const m = this.micHitbox;
      const d = Math.hypot(px - m.cx, py - m.cy);
      if (d <= m.raio) return { tipo: 'mic' };
    }
    // Hitboxes ordenadas do mais próximo para o mais distante da câmera
    const ordenadas = [...this.hitboxes].sort((a, b) => a.depth - b.depth);
    for (const hb of ordenadas) {
      if (px >= hb.x0 && px <= hb.x1 && py >= hb.y0 && py <= hb.y1) {
        return { tipo: 'agente', chave: hb.chave, item: hb.item };
      }
    }
    return null;
  }

  ligarEventosCanvas() {
    if (!this.canvas || typeof this.canvas.addEventListener !== 'function') return;

    this.canvas.addEventListener('pointerdown', (e) => {
      this.arrastando = true;
      this.arrastoMoveu = false;
      this.arrastoInicio = { x: e.clientX || 0, y: e.clientY || 0, yaw: this.camera.yawAlvo, pitch: this.camera.pitchAlvo };
      this.el.classList.add('mc-3d-arrastando');
      if (typeof this.canvas.setPointerCapture === 'function' && e.pointerId !== undefined) {
        try { this.canvas.setPointerCapture(e.pointerId); } catch { /* ignora */ }
      }
    });

    this.canvas.addEventListener('pointermove', (e) => {
      if (this.arrastando && this.arrastoInicio) {
        const dx = (e.clientX || 0) - this.arrastoInicio.x;
        const dy = (e.clientY || 0) - this.arrastoInicio.y;
        if (Math.abs(dx) > 5 || Math.abs(dy) > 5) this.arrastoMoveu = true;
        this.camera.yawAlvo = limitar(this.arrastoInicio.yaw - dx * 0.0065, -1.15, 1.15);
        this.camera.pitchAlvo = limitar(this.arrastoInicio.pitch + dy * 0.005, 0.16, 0.92);
        return;
      }
      const pt = this.pontoNoCanvas(e);
      const acerto = this.testarAcerto(pt.x, pt.y);
      const novoHover = acerto && acerto.tipo === 'agente' ? acerto.chave : '';
      const novoMic = Boolean(acerto && acerto.tipo === 'mic');
      if (novoHover !== this.hoverChave || novoMic !== this.hoverMic) {
        this.hoverChave = novoHover;
        this.hoverMic = novoMic;
        this.el.classList.toggle('mc-3d-alvo', Boolean(novoHover || novoMic));
        this.atualizarLegenda(acerto);
      }
    });

    const soltar = (e) => {
      const estavaArrastando = this.arrastando;
      const moveu = this.arrastoMoveu;
      this.arrastando = false;
      this.arrastoInicio = null;
      this.el.classList.remove('mc-3d-arrastando');
      if (estavaArrastando && !moveu && e) {
        const pt = this.pontoNoCanvas(e);
        this.processarClique(pt.x, pt.y);
      }
    };
    this.canvas.addEventListener('pointerup', soltar);
    this.canvas.addEventListener('pointercancel', () => soltar(null));
    this.canvas.addEventListener('pointerleave', () => {
      if (!this.arrastando && (this.hoverChave || this.hoverMic)) {
        this.hoverChave = '';
        this.hoverMic = false;
        this.el.classList.remove('mc-3d-alvo');
        this.atualizarLegenda(null);
      }
    });

    this.canvas.addEventListener('wheel', (e) => {
      if (typeof e.preventDefault === 'function') e.preventDefault();
      const d = (Number(e.deltaY) || 0) > 0 ? 0.55 : -0.55;
      this.ajustarZoom(d);
    }, { passive: false });

    this.canvas.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowLeft') { this.camera.yawAlvo = limitar(this.camera.yawAlvo - 0.16, -1.15, 1.15); e.preventDefault(); }
      else if (e.key === 'ArrowRight') { this.camera.yawAlvo = limitar(this.camera.yawAlvo + 0.16, -1.15, 1.15); e.preventDefault(); }
      else if (e.key === 'ArrowUp') { this.camera.pitchAlvo = limitar(this.camera.pitchAlvo + 0.08, 0.16, 0.92); e.preventDefault(); }
      else if (e.key === 'ArrowDown') { this.camera.pitchAlvo = limitar(this.camera.pitchAlvo - 0.08, 0.16, 0.92); e.preventDefault(); }
      else if (e.key === '+' || e.key === '=') { this.ajustarZoom(-0.6); e.preventDefault(); }
      else if (e.key === '-') { this.ajustarZoom(0.6); e.preventDefault(); }
    });
  }

  processarClique(px, py) {
    const acerto = this.testarAcerto(px, py);
    if (!acerto) return false;
    if (acerto.tipo === 'mic') {
      this.aoClicarMic();
      return true;
    }
    if (acerto.tipo === 'agente') {
      if (acerto.chave === this.chaveAtual) this.aoClicarAtivo(acerto.chave);
      else this.aoSelecionarItem(acerto.chave);
      return true;
    }
    return false;
  }

  atualizarLegenda(acerto) {
    if (!this.elLegenda) return;
    if (acerto && acerto.tipo === 'mic') {
      this.elLegenda.textContent = this.fase === 'escutando'
        ? 'Microfone ativo · Clique para encerrar e transcrever agora'
        : 'Microfone da Mesa · Clique para falar ou interromper o agente';
      return;
    }
    if (acerto && acerto.tipo === 'agente' && acerto.item) {
      const it = acerto.item;
      const tipoTxt = it.tipo === 'duvida' ? 'Dúvida' : it.tipo === 'concluido' ? 'Concluído' : 'Aviso';
      const acao = it.chave === this.chaveAtual ? 'Clique para ouvir novamente' : 'Clique para chamar à mesa';
      const quem = rotuloAgente3d(it);
      this.elLegenda.textContent = `${quem} (${tipoTxt}): ${txt(it.titulo).slice(0, 72)} · ${acao}`;
      return;
    }
    const atual = this.itens.find((x) => x.chave === this.chaveAtual) || this.itens[0];
    if (!atual) {
      this.elLegenda.textContent = 'Mesa livre · Clique no microfone 3D ou fale para mandar um pedido à Caixa';
    } else {
      const quem = rotuloAgente3d(atual);
      this.elLegenda.textContent = `${quem} na mesa (${this.itens.length} na fila) · Arraste para girar ou clique em outro agente`;
    }
  }

  atualizarEstado({ itens = [], chaveAtual = '', fase = 'ocioso', micNivel = 0, confirmarProgresso = 0 } = {}) {
    if (this.destruido) return;
    const lista = Array.isArray(itens) ? itens : [];
    const agora = Date.now();
    const novasChaves = new Set(lista.map((it) => it.chave));

    // Marca agentes que saíram da fila para caminharem até a saída com selo ✓
    for (const [k, ator] of this.atores) {
      if (!novasChaves.has(k) && !ator.saindo) {
        ator.saindo = true;
        ator.saidaEm = agora;
        ator.tx = 4.9;
        ator.tz = -1.1;
        ator.tRotY = Math.PI * 0.45;
      }
    }

    // Ordena fila colocando `chaveAtual` no índice 0 (em frente à mesa do Chefe)
    const ordenados = [];
    const atualObj = lista.find((it) => it.chave === chaveAtual) || lista[0] || null;
    if (atualObj) ordenados.push(atualObj);
    for (const it of lista) {
      if (!atualObj || it.chave !== atualObj.chave) ordenados.push(it);
    }

    const visiveis = ordenados.slice(0, 8);
    const chavesVisiveis = new Set(visiveis.map((it) => it.chave));

    // Remove da cena agentes que foram empurrados além da 8ª posição (mas continuam na fila)
    for (const [k, ator] of [...this.atores]) {
      if (novasChaves.has(k) && !chavesVisiveis.has(k) && !ator.saindo) {
        this.atores.delete(k);
      }
    }

    visiveis.forEach((it, idx) => {
      const dest = posFilaDestino(idx);
      const { chaveAp, ap, papel } = resolverAparencia3d(it);
      const ex = this.atores.get(it.chave);
      if (ex) {
        ex.item = it;
        if (ex.chaveAp !== chaveAp) {
          ex.chaveAp = chaveAp;
          ex.ap = ap;
          ex.papel = papel;
        }
        ex.indiceFila = idx;
        ex.saindo = false;
        ex.tx = dest.x;
        ex.tz = dest.z;
        ex.tRotY = dest.rotY;
      } else {
        const entrada = posFilaDestino(Math.min(idx + 1, 7));
        this.atores.set(it.chave, {
          chave: it.chave,
          chaveAp,
          item: it,
          ap,
          papel,
          indiceFila: idx,
          x: idx === 0 && this.atores.size === 0 ? dest.x : entrada.x,
          z: idx === 0 && this.atores.size === 0 ? dest.z - 1.2 : Math.max(-7.8, entrada.z - 0.65),
          rotY: dest.rotY,
          tx: dest.x,
          tz: dest.z,
          tRotY: dest.rotY,
          andando: true,
          saindo: false,
          saidaEm: 0,
        });
      }
    });

    this.itens = lista;
    this.chaveAtual = atualObj ? atualObj.chave : '';
    this.fase = fase;
    this.micNivel = limitar(Number(micNivel) || 0, 0, 1);
    this.confirmarProgresso = limitar(Number(confirmarProgresso) || 0, 0, 1);
    if (!this.hoverChave && !this.hoverMic) this.atualizarLegenda(null);
    this.renderizarQuadro(0.016);
    this.sincronizarLoop();
  }

  atualizarAudio({ micNivel = 0, confirmarProgresso = 0 } = {}) {
    this.micNivel = limitar(Number(micNivel) || 0, 0, 1);
    this.confirmarProgresso = limitar(Number(confirmarProgresso) || 0, 0, 1);
  }

  sincronizarLoop() {
    if (this.destruido) return;
    const oculto = Boolean(this.doc && this.doc.hidden === true);
    const raf = this.g && typeof this.g.requestAnimationFrame === 'function' ? this.g.requestAnimationFrame.bind(this.g) : null;
    if (oculto || !raf || !this.ctx) {
      this.pararLoop();
      return;
    }
    if (this.rafId !== null) return;
    this.ultimoQuadroMs = Date.now();
    const passo = () => {
      this.rafId = null;
      if (this.destruido || (this.doc && this.doc.hidden === true)) return;
      const agora = Date.now();
      const dt = limitar((agora - this.ultimoQuadroMs) / 1000, 0.008, 0.08);
      this.ultimoQuadroMs = agora;
      this.renderizarQuadro(dt);
      this.rafId = raf(passo);
    };
    this.rafId = raf(passo);
  }

  pararLoop() {
    if (this.rafId !== null && this.g && typeof this.g.cancelAnimationFrame === 'function') {
      this.g.cancelAnimationFrame(this.rafId);
    }
    this.rafId = null;
  }

  /** Avança física/interpolação dos agentes e da câmera em `dt` segundos. */
  avancarSimulacao(dt) {
    const reduzido = reduzirMovimento(this.g);
    this.tempo += reduzido ? dt * 0.2 : dt;
    const kCam = reduzido ? 1 : Math.min(1, dt * 8.5);
    this.camera.yaw += (this.camera.yawAlvo - this.camera.yaw) * kCam;
    this.camera.pitch += (this.camera.pitchAlvo - this.camera.pitch) * kCam;
    this.camera.dist += (this.camera.distAlvo - this.camera.dist) * kCam;

    const agora = Date.now();
    const vel = reduzido ? 14 : 2.9;
    for (const [k, ator] of [...this.atores]) {
      if (ator.saindo && agora - ator.saidaEm > DURACAO_SAIDA_MS) {
        this.atores.delete(k);
        continue;
      }
      const dx = ator.tx - ator.x;
      const dz = ator.tz - ator.z;
      const dist = Math.hypot(dx, dz);
      if (dist > 0.03) {
        const passo = Math.min(dist, vel * dt);
        ator.x += (dx / dist) * passo;
        ator.z += (dz / dist) * passo;
        ator.andando = true;
        const angMov = Math.atan2(dx, dz);
        ator.rotY += (angMov - ator.rotY) * Math.min(1, dt * 10);
      } else {
        ator.x = ator.tx;
        ator.z = ator.tz;
        ator.andando = false;
        ator.rotY += (ator.tRotY - ator.rotY) * Math.min(1, dt * 8);
      }
    }
  }

  renderizarQuadro(dt = 0.016) {
    this.avancarSimulacao(dt);
    const ctx = this.ctx;
    if (!ctx) return;

    const W = LARG_LOGICA;
    const H = ALT_LOGICA;
    const escuro = temaEscuro(this.doc);
    const cam = this.camera;
    const pols = [];

    // 1) Fundo do escritório com gradiente sutil
    if (typeof ctx.createLinearGradient === 'function') {
      const grad = ctx.createLinearGradient(0, 0, 0, H);
      if (escuro) {
        grad.addColorStop(0, '#0f172a');
        grad.addColorStop(1, '#1e293b');
      } else {
        grad.addColorStop(0, '#e2e8f0');
        grad.addColorStop(1, '#f8fafc');
      }
      ctx.fillStyle = grad;
    } else {
      ctx.fillStyle = escuro ? '#0f172a' : '#f1f5f9';
    }
    ctx.fillRect(0, 0, W, H);

    // 2) Chão do escritório + tapete do corredor
    const corChao = escuro ? '#162033' : '#dde3ec';
    const corLinha = escuro ? 'rgba(148,163,184,0.12)' : 'rgba(71,85,105,0.12)';
    adicionarPlano(pols, [[-5.6, 0, -8.6], [5.6, 0, -8.6], [5.6, 0, 2.8], [-5.6, 0, 2.8]], corChao, cam, W, H, corLinha);

    // Tapete executivo ligando o corredor à Mesa do Chefe
    const corTapete = escuro ? '#1e3a5f' : '#cbd5e1';
    const corBordaTap = escuro ? '#3b82f6' : '#64748b';
    adicionarPlano(pols, [[-1.5, 0.01, -8.3], [1.5, 0.01, -8.3], [1.5, 0.01, 0.6], [-1.5, 0.01, 0.6]], corTapete, cam, W, H, corBordaTap);

    // Parede de fundo e portal do corredor (bem atrás do último agente em z = -6.95)
    adicionarCaixa(pols, [-3.7, 1.85, -8.5], [3.8, 3.7, 0.25], 0, escuro ? '#1e293b' : '#e2e8f0', cam, W, H);
    adicionarCaixa(pols, [3.7, 1.85, -8.5], [3.8, 3.7, 0.25], 0, escuro ? '#1e293b' : '#e2e8f0', cam, W, H);
    adicionarCaixa(pols, [0, 3.2, -8.5], [3.6, 1.0, 0.28], 0, escuro ? '#334155' : '#cbd5e1', cam, W, H);

    // 3) Mesa do Chefe (madeira + pés + monitores + placa + microfone 3D)
    const corMadeira = escuro ? '#7c4a24' : '#9a5b2b';
    const corBaseMesa = escuro ? '#334155' : '#475569';
    // Tampo da mesa
    adicionarCaixa(pols, [0, 0.92, 1.35], [3.9, 0.14, 1.35], 0, corMadeira, cam, W, H, { contorno: escuro ? '#451a03' : '#78350f' });
    // Painel frontal da mesa
    adicionarCaixa(pols, [0, 0.45, 0.78], [3.5, 0.82, 0.1], 0, corBaseMesa, cam, W, H);
    // Pés laterais
    adicionarCaixa(pols, [-1.72, 0.44, 1.35], [0.18, 0.86, 1.15], 0, corBaseMesa, cam, W, H);
    adicionarCaixa(pols, [1.72, 0.44, 1.35], [0.18, 0.86, 1.15], 0, corBaseMesa, cam, W, H);
    // Monitor esquerdo e direito na mesa
    const corTela = this.fase === 'falando' ? '#38bdf8' : this.fase === 'escutando' ? '#10b981' : '#6366f1';
    adicionarCaixa(pols, [-0.95, 1.36, 1.48], [0.95, 0.56, 0.08], 0.24, '#1e293b', cam, W, H);
    adicionarCaixa(pols, [-0.95, 1.36, 1.43], [0.84, 0.46, 0.03], 0.24, corTela, cam, W, H, { brilhoExtra: 0.2 });
    adicionarCaixa(pols, [0.95, 1.36, 1.48], [0.95, 0.56, 0.08], -0.24, '#1e293b', cam, W, H);
    adicionarCaixa(pols, [0.95, 1.36, 1.43], [0.84, 0.46, 0.03], -0.24, corTela, cam, W, H, { brilhoExtra: 0.2 });
    // Plaquinha dourada "CHEFE" no centro-frente da mesa (entre os monitores, sem sobrepor)
    adicionarCaixa(pols, [0, 1.04, 1.78], [0.68, 0.14, 0.1], 0, '#d97706', cam, W, H, { brilhoExtra: 0.14 });
    // Base do microfone no centro da mesa (livre da projeção do agente ativo)
    const corMic = this.fase === 'escutando' ? '#10b981' : this.fase === 'falando' ? '#3b82f6' : '#64748b';
    adicionarCaixa(pols, [0, 1.03, 0.92], [0.24, 0.08, 0.24], 0, '#1e293b', cam, W, H);
    adicionarCaixa(pols, [0, 1.24, 0.92], [0.06, 0.34, 0.06], 0, '#475569', cam, W, H);
    adicionarCaixa(pols, [0, 1.46, 0.92], [0.18, 0.24, 0.18], 0, corMic, cam, W, H, { brilhoExtra: this.fase === 'escutando' ? 0.25 : 0.05 });

    // 4) Agentes 3D articulados (ativo na mesa + fila no corredor + saindo)
    const sobreposicoes = [];
    const novasHitboxes = [];

    for (const ator of this.atores.values()) {
      const pal = PALETAS[ator.ap.paleta] || PALETAS.roxo;
      const ehAtivo = ator.chave === this.chaveAtual && !ator.saindo;
      const falando = ehAtivo && this.fase === 'falando' && !ator.andando;
      const ouvindo = ehAtivo && this.fase === 'escutando' && !ator.andando;
      const confirmando = ehAtivo && (this.fase === 'confirmando' || this.fase === 'enviando');

      const faseSeed = (ator.ap.semente % 31) * 0.37;
      const tPasso = this.tempo * (ator.andando ? 11 : falando ? 7 : 2.2) + faseSeed;
      const balancoY = ator.andando
        ? Math.abs(Math.sin(tPasso)) * 0.12
        : falando
          ? Math.abs(Math.sin(tPasso * 1.4)) * 0.06
          : Math.sin(tPasso) * 0.02;
      const pernaOsc = ator.andando ? Math.sin(tPasso) * 0.16 : 0;
      const bracoEsqY = falando ? Math.sin(tPasso * 1.6) * 0.16 : (ator.saindo ? 0.32 + Math.sin(this.tempo * 12) * 0.1 : 0);
      const bracoDirY = falando ? Math.cos(tPasso * 1.4) * 0.14 : 0;
      const inclinaZ = ouvindo ? 0.08 : 0;

      const x = ator.x;
      const z = ator.z + inclinaZ;
      const rY = ator.rotY;

      // Sombra no chão
      adicionarPlano(pols, [
        [x - 0.38, 0.02, z - 0.34], [x + 0.38, 0.02, z - 0.34],
        [x + 0.38, 0.02, z + 0.34], [x - 0.38, 0.02, z + 0.34],
      ], escuro ? 'rgba(0,0,0,0.45)' : 'rgba(15,23,42,0.18)', cam, W, H);

      // Pernas
      const [plx, ply, plz] = rotLocal(-0.15, 0.22, pernaOsc, rY, x, balancoY * 0.4, z);
      const [prx, pry, prz] = rotLocal(0.15, 0.22, -pernaOsc, rY, x, balancoY * 0.4, z);
      adicionarCaixa(pols, [plx, ply, plz], [0.18, 0.44, 0.2], rY, pal.sombra, cam, W, H);
      adicionarCaixa(pols, [prx, pry, prz], [0.18, 0.44, 0.2], rY, pal.sombra, cam, W, H);

      // Tronco (corpo principal na cor da paleta do agente)
      adicionarCaixa(pols, [x, 0.82 + balancoY, z], [0.58, 0.72, 0.38], rY, pal.corpo, cam, W, H, {
        brilhoExtra: this.hoverChave === ator.chave ? 0.18 : 0,
      });

      // Braços articulados
      const [bex, bey, bez] = rotLocal(-0.4, 0.82 + bracoEsqY, -pernaOsc * 0.7, rY, x, balancoY, z);
      const [bdx, bdy, bdz] = rotLocal(0.4, 0.82 + bracoDirY, pernaOsc * 0.7, rY, x, balancoY, z);
      adicionarCaixa(pols, [bex, bey, bez], [0.16, 0.54, 0.18], rY, pal.corpo, cam, W, H);
      adicionarCaixa(pols, [bdx, bdy, bdz], [0.16, 0.54, 0.18], rY, pal.corpo, cam, W, H);

      // Uniforme, crachá e item na mão conforme o papel do agente
      this.adicionarDetalheCorpo3d(pols, ator.papel, ator.ap.acessorio, x, balancoY, z, rY, bracoDirY, pernaOsc, cam, W, H);

      // Cabeça + visor facial branco
      const cabY = 1.48 + balancoY + (confirmando ? Math.sin(this.tempo * 10) * 0.05 : 0);
      adicionarCaixa(pols, [x, cabY, z], [0.64, 0.56, 0.56], rY, pal.corpo, cam, W, H, {
        brilhoExtra: this.hoverChave === ator.chave ? 0.18 : 0.05,
      });
      const [fx, fy, fz] = rotLocal(0, cabY - 0.02, 0.29, rY, x, 0, z);
      adicionarCaixa(pols, [fx, fy, fz], [0.48, 0.34, 0.04], rY, '#f8fafc', cam, W, H, { brilhoExtra: 0.1 });

      // Acessório 3D no topo da cabeça/rosto conforme aparencia(slug)
      this.adicionarAcessorio3d(pols, ator.ap.acessorio, x, cabY, z, rY, cam, W, H, falando);

      // Projeção para hitbox, olhos/boca animada e balão de fala 2D
      const centroCab = projetarPonto(x, cabY, z, cam, W, H);
      const rostoFrente = projetarPonto(fx, fy, fz + 0.03, cam, W, H);
      const pe = projetarPonto(x, 0.04, z, cam, W, H);
      const topo = projetarPonto(x, cabY + 0.56, z, cam, W, H);
      if (centroCab && pe && topo) {
        const largHb = Math.max(36, centroCab.escala * 0.85);
        if (!ator.saindo) {
          novasHitboxes.push({
            chave: ator.chave,
            item: ator.item,
            depth: centroCab.depth,
            x0: centroCab.sx - largHb * 0.55,
            x1: centroCab.sx + largHb * 0.55,
            y0: topo.sy - 8,
            y1: pe.sy + 6,
          });
        }
        sobreposicoes.push({
          ator,
          pal,
          ehAtivo,
          falando,
          ouvindo,
          confirmando,
          centroCab,
          rostoFrente,
          pe,
          topo,
        });
      }
    }

    // Desenha toda a geometria 3D ordenada por profundidade
    desenharPoligonos(ctx, pols);

    // 5) Anéis de destaque no chão, rostos animados, ondas de voz e balão de fala
    const micProj = projetarPonto(0, 1.46, 0.92, cam, W, H);
    if (micProj) {
      const raioBase = Math.max(14, micProj.escala * 0.2);
      this.micHitbox = { cx: micProj.sx, cy: micProj.sy, raio: raioBase + 10 };
      if (this.fase === 'escutando') {
        const pulso = 1 + this.micNivel * 1.4 + Math.sin(this.tempo * 8) * 0.18;
        ctx.save();
        ctx.strokeStyle = 'rgba(16, 185, 129, 0.72)';
        ctx.lineWidth = 3;
        ctx.beginPath();
        ctx.arc(micProj.sx, micProj.sy, raioBase * pulso, 0, Math.PI * 2);
        ctx.stroke();
        ctx.strokeStyle = 'rgba(16, 185, 129, 0.35)';
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.arc(micProj.sx, micProj.sy, raioBase * (pulso + 0.55), 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
      } else if (this.fase === 'confirmando' && this.confirmarProgresso > 0) {
        ctx.save();
        ctx.strokeStyle = '#f59e0b';
        ctx.lineWidth = 4;
        ctx.beginPath();
        ctx.arc(micProj.sx, micProj.sy, raioBase * 1.35, -Math.PI * 0.5, -Math.PI * 0.5 + Math.PI * 2 * this.confirmarProgresso);
        ctx.stroke();
        ctx.restore();
      } else if (this.hoverMic) {
        ctx.save();
        ctx.strokeStyle = 'rgba(59, 130, 246, 0.8)';
        ctx.lineWidth = 2.5;
        ctx.beginPath();
        ctx.arc(micProj.sx, micProj.sy, raioBase * 1.25, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
      }
    }

    sobreposicoes.sort((a, b) => b.centroCab.depth - a.centroCab.depth);
    for (const s of sobreposicoes) {
      this.desenharDetalhesAgente2d(ctx, s, escuro, W);
    }

    // Placa "CHEFE" legível sobre a mesa
    const placaProj = projetarPonto(0, 1.06, 1.84, cam, W, H);
    if (placaProj && placaProj.escala > 45) {
      ctx.save();
      ctx.font = `700 ${Math.max(9, Math.round(placaProj.escala * 0.085))}px sans-serif`;
      ctx.fillStyle = '#fffbeb';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText('CHEFE', placaProj.sx, placaProj.sy);
      ctx.restore();
    }

    // Indicador de fila excedente no portal do corredor quando há > 8 itens
    if (this.itens.length > 8) {
      const portalProj = projetarPonto(0, 2.35, -8.2, cam, W, H);
      if (portalProj) {
        const extraTxt = `+${this.itens.length - 8} na fila`;
        ctx.save();
        ctx.font = '600 11px sans-serif';
        const mw = Math.max(66, ctx.measureText(extraTxt).width + 18);
        const bx = limitar(portalProj.sx - mw * 0.5, 10, W - mw - 10);
        const by = limitar(portalProj.sy - 11, 8, H - 30);
        desenharRetanguloArredondado(ctx, bx, by, mw, 22, 8);
        ctx.fillStyle = escuro ? 'rgba(15,23,42,0.88)' : 'rgba(255,255,255,0.92)';
        ctx.fill();
        ctx.strokeStyle = escuro ? '#475569' : '#94a3b8';
        ctx.lineWidth = 1;
        ctx.stroke();
        ctx.fillStyle = escuro ? '#e2e8f0' : '#334155';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(extraTxt, bx + mw * 0.5, by + 11);
        ctx.restore();
      }
    }

    // Aviso sutil se a fila está vazia
    if (!this.itens.length && micProj) {
      ctx.save();
      ctx.font = '600 14px sans-serif';
      const msg = 'Mesa livre · Clique no microfone para falar com a Caixa';
      const mw = ctx.measureText(msg).width + 24;
      const bx = limitar(micProj.sx - mw * 0.5, 14, W - mw - 14);
      const by = Math.max(16, micProj.sy - 72);
      desenharRetanguloArredondado(ctx, bx, by, mw, 32, 10);
      ctx.fillStyle = escuro ? 'rgba(15,23,42,0.88)' : 'rgba(255,255,255,0.92)';
      ctx.fill();
      ctx.strokeStyle = escuro ? '#334155' : '#cbd5e1';
      ctx.lineWidth = 1;
      ctx.stroke();
      ctx.fillStyle = escuro ? '#e2e8f0' : '#0f172a';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(msg, bx + mw * 0.5, by + 16);
      ctx.restore();
    }

    this.hitboxes = novasHitboxes;
  }

  adicionarDetalheCorpo3d(pols, papel, acessorio, x, balancoY, z, rY, bracoDirY, pernaOsc, cam, W, H) {
    const p = papel || (
      acessorio === 'coroa' ? 'coordenador'
        : acessorio === 'viseira' ? 'infra'
          : acessorio === 'boina' ? 'frontend'
            : acessorio === 'oculos' ? 'revisor'
              : acessorio === 'antena' ? 'pesquisa'
                : acessorio === 'headset' ? 'suporte'
                  : acessorio === 'estrela' ? 'midia'
                    : acessorio === 'cartola' ? 'curador'
                      : acessorio === 'raio' ? 'release'
                        : acessorio === 'bone' ? 'dev'
                          : acessorio === 'aviador' ? 'operador'
                            : ''
    );
    const yPeito = 0.86 + balancoY;
    const yMao = 0.72 + balancoY + bracoDirY;
    const zMao = 0.28 + pernaOsc * 0.55;

    switch (p) {
      case 'coordenador':
        // Colarinho branco + gravata rubi de chefia
        adicionarCaixa(pols, rotLocal(0, yPeito + 0.22, 0.2, rY, x, 0, z), [0.28, 0.1, 0.04], rY, '#ffffff', cam, W, H, { brilhoExtra: 0.1 });
        adicionarCaixa(pols, rotLocal(0, yPeito + 0.03, 0.21, rY, x, 0, z), [0.1, 0.34, 0.04], rY, '#dc2626', cam, W, H, { brilhoExtra: 0.1 });
        break;
      case 'infra':
        // Faixa refletiva técnica no tronco + mini rack/servidor com LED verde na mão
        adicionarCaixa(pols, rotLocal(0, yPeito - 0.08, 0.2, rY, x, 0, z), [0.6, 0.09, 0.04], rY, '#bef264', cam, W, H, { brilhoExtra: 0.18 });
        adicionarCaixa(pols, rotLocal(0.42, yMao, zMao, rY, x, 0, z), [0.22, 0.28, 0.16], rY, '#1e293b', cam, W, H);
        adicionarCaixa(pols, rotLocal(0.42, yMao + 0.06, zMao + 0.09, rY, x, 0, z), [0.14, 0.05, 0.02], rY, '#22c55e', cam, W, H, { brilhoExtra: 0.28 });
        break;
      case 'frontend':
        // Paleta / placa de cores UI na mão direita
        adicionarCaixa(pols, rotLocal(0.44, yMao, zMao, rY, x, 0, z), [0.26, 0.22, 0.05], rY, '#f8fafc', cam, W, H, { brilhoExtra: 0.1 });
        adicionarCaixa(pols, rotLocal(0.38, yMao + 0.04, zMao + 0.03, rY, x, 0, z), [0.07, 0.07, 0.02], rY, '#ec4899', cam, W, H, { brilhoExtra: 0.2 });
        adicionarCaixa(pols, rotLocal(0.48, yMao + 0.04, zMao + 0.03, rY, x, 0, z), [0.07, 0.07, 0.02], rY, '#38bdf8', cam, W, H, { brilhoExtra: 0.2 });
        adicionarCaixa(pols, rotLocal(0.43, yMao - 0.05, zMao + 0.03, rY, x, 0, z), [0.07, 0.07, 0.02], rY, '#facc15', cam, W, H, { brilhoExtra: 0.2 });
        break;
      case 'revisor':
        // Prancheta de revisão com selo verde na mão
        adicionarCaixa(pols, rotLocal(0.44, yMao, zMao, rY, x, 0, z), [0.24, 0.3, 0.04], rY, '#e2e8f0', cam, W, H, { brilhoExtra: 0.08 });
        adicionarCaixa(pols, rotLocal(0.44, yMao + 0.14, zMao + 0.02, rY, x, 0, z), [0.12, 0.05, 0.04], rY, '#475569', cam, W, H);
        adicionarCaixa(pols, rotLocal(0.44, yMao - 0.02, zMao + 0.03, rY, x, 0, z), [0.12, 0.08, 0.02], rY, '#10b981', cam, W, H, { brilhoExtra: 0.22 });
        break;
      case 'pesquisa':
        // Tablet / radar ciano brilhante na mão
        adicionarCaixa(pols, rotLocal(0.44, yMao, zMao, rY, x, 0, z), [0.24, 0.28, 0.05], rY, '#0f172a', cam, W, H);
        adicionarCaixa(pols, rotLocal(0.44, yMao, zMao + 0.03, rY, x, 0, z), [0.18, 0.2, 0.02], rY, '#38bdf8', cam, W, H, { brilhoExtra: 0.26 });
        break;
      case 'suporte':
        // Crachá de atendimento no peito
        adicionarCaixa(pols, rotLocal(-0.12, yPeito + 0.08, 0.2, rY, x, 0, z), [0.2, 0.16, 0.04], rY, '#ffffff', cam, W, H, { brilhoExtra: 0.12 });
        adicionarCaixa(pols, rotLocal(-0.12, yPeito + 0.08, 0.22, rY, x, 0, z), [0.12, 0.05, 0.02], rY, '#14b8a6', cam, W, H, { brilhoExtra: 0.18 });
        break;
      case 'midia':
        // Megafone / placa de campanha coral + destaque dourado
        adicionarCaixa(pols, rotLocal(0.44, yMao + 0.02, zMao, rY, x, 0, z), [0.16, 0.16, 0.26], rY, '#f8fafc', cam, W, H, { brilhoExtra: 0.1 });
        adicionarCaixa(pols, rotLocal(0.44, yMao + 0.02, zMao + 0.14, rY, x, 0, z), [0.22, 0.22, 0.06], rY, '#facc15', cam, W, H, { brilhoExtra: 0.22 });
        break;
      case 'curador':
        // Gravata borboleta esmeralda + caixa de catálogo na mão
        adicionarCaixa(pols, rotLocal(0, yPeito + 0.18, 0.2, rY, x, 0, z), [0.22, 0.09, 0.04], rY, '#10b981', cam, W, H, { brilhoExtra: 0.15 });
        adicionarCaixa(pols, rotLocal(0.44, yMao, zMao, rY, x, 0, z), [0.22, 0.22, 0.18], rY, '#f59e0b', cam, W, H, { brilhoExtra: 0.12 });
        break;
      case 'release':
        // Maleta de deploy com faixa dourada
        adicionarCaixa(pols, rotLocal(0.44, yMao - 0.06, zMao, rY, x, 0, z), [0.26, 0.2, 0.12], rY, '#1e293b', cam, W, H);
        adicionarCaixa(pols, rotLocal(0.44, yMao - 0.06, zMao + 0.07, rY, x, 0, z), [0.22, 0.05, 0.02], rY, '#facc15', cam, W, H, { brilhoExtra: 0.24 });
        break;
      case 'dev':
        // Notebook com tela verde terminal na mão
        adicionarCaixa(pols, rotLocal(0.42, yMao - 0.04, zMao, rY, x, 0, z), [0.28, 0.05, 0.22], rY, '#334155', cam, W, H);
        adicionarCaixa(pols, rotLocal(0.42, yMao + 0.08, zMao - 0.08, rY, x, 0, z), [0.26, 0.2, 0.04], rY, '#0f172a', cam, W, H);
        adicionarCaixa(pols, rotLocal(0.42, yMao + 0.08, zMao - 0.05, rY, x, 0, z), [0.2, 0.14, 0.02], rY, '#34d399', cam, W, H, { brilhoExtra: 0.24 });
        break;
      case 'operador':
        // Rádio comunicador na mão + faixa operacional no peito
        adicionarCaixa(pols, rotLocal(0, yPeito + 0.04, 0.2, rY, x, 0, z), [0.58, 0.08, 0.04], rY, '#38bdf8', cam, W, H, { brilhoExtra: 0.18 });
        adicionarCaixa(pols, rotLocal(0.42, yMao, zMao, rY, x, 0, z), [0.12, 0.24, 0.1], rY, '#1e293b', cam, W, H);
        adicionarCaixa(pols, rotLocal(0.42, yMao + 0.18, zMao, rY, x, 0, z), [0.04, 0.14, 0.04], rY, '#64748b', cam, W, H);
        break;
      default:
        break;
    }
  }

  adicionarAcessorio3d(pols, tipo, x, cabY, z, rY, cam, W, H, falando = false) {
    switch (tipo) {
      case 'coroa':
        adicionarCaixa(pols, [x, cabY + 0.35, z], [0.5, 0.16, 0.5], rY, '#facc15', cam, W, H, { brilhoExtra: 0.16 });
        adicionarCaixa(pols, rotLocal(-0.17, cabY + 0.47, 0.14, rY, x, 0, z), [0.11, 0.1, 0.11], rY, '#facc15', cam, W, H, { brilhoExtra: 0.18 });
        adicionarCaixa(pols, rotLocal(0, cabY + 0.5, 0.14, rY, x, 0, z), [0.12, 0.14, 0.12], rY, '#facc15', cam, W, H, { brilhoExtra: 0.2 });
        adicionarCaixa(pols, rotLocal(0.17, cabY + 0.47, 0.14, rY, x, 0, z), [0.11, 0.1, 0.11], rY, '#facc15', cam, W, H, { brilhoExtra: 0.18 });
        adicionarCaixa(pols, rotLocal(0, cabY + 0.36, 0.26, rY, x, 0, z), [0.09, 0.09, 0.04], rY, '#ef4444', cam, W, H, { brilhoExtra: 0.2 });
        break;
      case 'viseira':
        // Capacete técnico verde-esmeralda + viseira frontal acima dos olhos
        adicionarCaixa(pols, [x, cabY + 0.33, z], [0.68, 0.16, 0.62], rY, '#059669', cam, W, H, { brilhoExtra: 0.12 });
        adicionarCaixa(pols, rotLocal(0, cabY + 0.18, 0.33, rY, x, 0, z), [0.58, 0.08, 0.14], rY, '#10b981', cam, W, H, { brilhoExtra: 0.22 });
        adicionarCaixa(pols, rotLocal(0, cabY + 0.24, 0.35, rY, x, 0, z), [0.62, 0.05, 0.16], rY, '#047857', cam, W, H);
        break;
      case 'oculos':
        // Armação escura + lentes azuladas na frente do rosto
        adicionarCaixa(pols, rotLocal(-0.14, cabY + 0.02, 0.33, rY, x, 0, z), [0.22, 0.16, 0.04], rY, '#1e293b', cam, W, H);
        adicionarCaixa(pols, rotLocal(0.14, cabY + 0.02, 0.33, rY, x, 0, z), [0.22, 0.16, 0.04], rY, '#1e293b', cam, W, H);
        adicionarCaixa(pols, rotLocal(-0.14, cabY + 0.02, 0.35, rY, x, 0, z), [0.16, 0.1, 0.02], rY, '#38bdf8', cam, W, H, { brilhoExtra: 0.24 });
        adicionarCaixa(pols, rotLocal(0.14, cabY + 0.02, 0.35, rY, x, 0, z), [0.16, 0.1, 0.02], rY, '#38bdf8', cam, W, H, { brilhoExtra: 0.24 });
        adicionarCaixa(pols, rotLocal(0, cabY + 0.04, 0.33, rY, x, 0, z), [0.08, 0.04, 0.04], rY, '#1e293b', cam, W, H);
        break;
      case 'aviador':
        // Faixa roxa escura + lentes aviador ciano no topo da testa
        adicionarCaixa(pols, [x, cabY + 0.28, z], [0.68, 0.12, 0.62], rY, '#4c1d95', cam, W, H);
        adicionarCaixa(pols, rotLocal(-0.14, cabY + 0.28, 0.32, rY, x, 0, z), [0.2, 0.12, 0.06], rY, '#38bdf8', cam, W, H, { brilhoExtra: 0.24 });
        adicionarCaixa(pols, rotLocal(0.14, cabY + 0.28, 0.32, rY, x, 0, z), [0.2, 0.12, 0.06], rY, '#38bdf8', cam, W, H, { brilhoExtra: 0.24 });
        break;
      case 'cartola':
        adicionarCaixa(pols, [x, cabY + 0.32, z], [0.76, 0.08, 0.76], rY, '#1e293b', cam, W, H);
        adicionarCaixa(pols, [x, cabY + 0.54, z], [0.46, 0.38, 0.46], rY, '#0f172a', cam, W, H);
        adicionarCaixa(pols, [x, cabY + 0.4, z], [0.48, 0.08, 0.48], rY, '#10b981', cam, W, H, { brilhoExtra: 0.18 });
        break;
      case 'bone':
        adicionarCaixa(pols, [x, cabY + 0.34, z], [0.64, 0.16, 0.6], rY, '#ea580c', cam, W, H);
        adicionarCaixa(pols, rotLocal(0, cabY + 0.28, 0.36, rY, x, 0, z), [0.5, 0.06, 0.28], rY, '#9a3412', cam, W, H);
        break;
      case 'boina':
        adicionarCaixa(pols, [x, cabY + 0.34, z], [0.74, 0.14, 0.7], rY, '#db2777', cam, W, H, { brilhoExtra: 0.08 });
        adicionarCaixa(pols, [x, cabY + 0.44, z], [0.12, 0.1, 0.12], rY, '#9d174d', cam, W, H);
        break;
      case 'antena': {
        const corPonta = falando && Math.sin(this.tempo * 10) > 0 ? '#fde047' : '#38bdf8';
        adicionarCaixa(pols, [x, cabY + 0.44, z], [0.07, 0.32, 0.07], rY, '#475569', cam, W, H);
        adicionarCaixa(pols, [x, cabY + 0.64, z], [0.18, 0.16, 0.18], rY, corPonta, cam, W, H, { brilhoExtra: 0.28 });
        break;
      }
      case 'headset':
        adicionarCaixa(pols, [x, cabY + 0.33, z], [0.72, 0.08, 0.14], rY, '#334155', cam, W, H);
        adicionarCaixa(pols, rotLocal(-0.36, cabY, 0, rY, x, 0, z), [0.1, 0.26, 0.22], rY, '#1e293b', cam, W, H);
        adicionarCaixa(pols, rotLocal(0.36, cabY, 0, rY, x, 0, z), [0.1, 0.26, 0.22], rY, '#1e293b', cam, W, H);
        adicionarCaixa(pols, rotLocal(0.28, cabY - 0.14, 0.22, rY, x, 0, z), [0.22, 0.05, 0.06], rY, '#475569', cam, W, H);
        adicionarCaixa(pols, rotLocal(0.16, cabY - 0.14, 0.28, rY, x, 0, z), [0.09, 0.09, 0.09], rY, '#a855f7', cam, W, H, { brilhoExtra: 0.22 });
        break;
      case 'estrela':
        adicionarCaixa(pols, [x, cabY + 0.46, z], [0.14, 0.34, 0.12], rY, '#facc15', cam, W, H, { brilhoExtra: 0.24 });
        adicionarCaixa(pols, [x, cabY + 0.46, z], [0.34, 0.14, 0.12], rY, '#fde047', cam, W, H, { brilhoExtra: 0.24 });
        break;
      case 'raio':
        adicionarCaixa(pols, rotLocal(0.04, cabY + 0.56, 0, rY, x, 0, z), [0.16, 0.12, 0.1], rY, '#fef08a', cam, W, H, { brilhoExtra: 0.26 });
        adicionarCaixa(pols, rotLocal(-0.04, cabY + 0.46, 0, rY, x, 0, z), [0.2, 0.1, 0.1], rY, '#facc15', cam, W, H, { brilhoExtra: 0.24 });
        adicionarCaixa(pols, rotLocal(0.03, cabY + 0.36, 0, rY, x, 0, z), [0.14, 0.12, 0.1], rY, '#f59e0b', cam, W, H, { brilhoExtra: 0.22 });
        break;
      default:
        break;
    }
  }

  desenharDetalhesAgente2d(ctx, s, escuro, W) {
    const { ator, pal, ehAtivo, falando, ouvindo, centroCab, rostoFrente, pe, topo } = s;

    // Aro no chão para ativo ou hover
    if ((ehAtivo || this.hoverChave === ator.chave) && pe) {
      ctx.save();
      const rx = Math.max(16, pe.escala * 0.48);
      const ry = rx * 0.42;
      ctx.strokeStyle = ehAtivo ? (ouvindo ? '#10b981' : '#3b82f6') : pal.corpo;
      ctx.lineWidth = ehAtivo ? 3 : 2;
      ctx.beginPath();
      ctx.ellipse(pe.sx, pe.sy, rx, ry, 0, 0, Math.PI * 2);
      ctx.stroke();
      ctx.restore();
    }

    // Olhos estilizados por perfil + bochechas + boca animada na face projetada
    if (rostoFrente && Math.cos(ator.rotY - this.camera.yaw) > -0.25) {
      const sc = rostoFrente.escala;
      const dxOlho = sc * 0.1;
      const rOlho = Math.max(1.8, sc * 0.032);
      const yOlho = rostoFrente.sy - sc * 0.03;
      const piscando = ((this.tempo * 0.9 + (ator.ap.semente % 13)) % 4.1) > 3.92;
      ctx.save();
      // Bochechas sutis combinando com a paleta do avatar 2D
      ctx.fillStyle = pal.bochecha || '#fb7185';
      ctx.fillRect(rostoFrente.sx - dxOlho * 1.65, rostoFrente.sy + sc * 0.03, Math.max(2, sc * 0.045), Math.max(1.5, sc * 0.025));
      ctx.fillRect(rostoFrente.sx + dxOlho * 1.2, rostoFrente.sy + sc * 0.03, Math.max(2, sc * 0.045), Math.max(1.5, sc * 0.025));

      ctx.fillStyle = '#0f172a';
      if (piscando) {
        ctx.fillRect(rostoFrente.sx - dxOlho - rOlho, yOlho, rOlho * 2, 1.5);
        ctx.fillRect(rostoFrente.sx + dxOlho - rOlho, yOlho, rOlho * 2, 1.5);
      } else if (ator.ap.olhos === 'feliz') {
        ctx.strokeStyle = '#0f172a';
        ctx.lineWidth = Math.max(1.5, rOlho * 0.6);
        ctx.beginPath();
        ctx.arc(rostoFrente.sx - dxOlho, yOlho + rOlho * 0.3, rOlho, Math.PI, Math.PI * 2);
        ctx.stroke();
        ctx.beginPath();
        ctx.arc(rostoFrente.sx + dxOlho, yOlho + rOlho * 0.3, rOlho, Math.PI, Math.PI * 2);
        ctx.stroke();
      } else if (ator.ap.olhos === 'pixel') {
        ctx.fillRect(rostoFrente.sx - dxOlho - rOlho, yOlho - rOlho, rOlho * 2, rOlho * 2);
        ctx.fillRect(rostoFrente.sx + dxOlho - rOlho, yOlho - rOlho, rOlho * 2, rOlho * 2);
      } else {
        ctx.beginPath();
        ctx.arc(rostoFrente.sx - dxOlho, yOlho, rOlho, 0, Math.PI * 2);
        ctx.arc(rostoFrente.sx + dxOlho, yOlho, rOlho, 0, Math.PI * 2);
        ctx.fill();
        if (ator.ap.olhos === 'brilho') {
          ctx.fillStyle = '#ffffff';
          ctx.fillRect(rostoFrente.sx - dxOlho - rOlho * 0.4, yOlho - rOlho * 0.45, Math.max(1, rOlho * 0.55), Math.max(1, rOlho * 0.55));
          ctx.fillRect(rostoFrente.sx + dxOlho - rOlho * 0.4, yOlho - rOlho * 0.45, Math.max(1, rOlho * 0.55), Math.max(1, rOlho * 0.55));
          ctx.fillStyle = '#0f172a';
        } else if (ator.ap.olhos === 'focado') {
          ctx.fillStyle = pal.sombra;
          ctx.fillRect(rostoFrente.sx - dxOlho - rOlho * 1.1, yOlho - rOlho * 1.3, rOlho * 2.2, Math.max(1.5, rOlho * 0.55));
          ctx.fillRect(rostoFrente.sx + dxOlho - rOlho * 1.1, yOlho - rOlho * 1.3, rOlho * 2.2, Math.max(1.5, rOlho * 0.55));
          ctx.fillStyle = '#0f172a';
        }
      }
      // Boca abre e fecha ritmicamente enquanto fala
      const bocaY = rostoFrente.sy + sc * 0.07;
      if (falando) {
        const abertura = Math.max(2.2, sc * (0.025 + Math.abs(Math.sin(this.tempo * 13)) * 0.045));
        ctx.beginPath();
        ctx.ellipse(rostoFrente.sx, bocaY, Math.max(3, sc * 0.065), abertura, 0, 0, Math.PI * 2);
        ctx.fill();
      } else {
        ctx.fillRect(rostoFrente.sx - sc * 0.055, bocaY, sc * 0.11, Math.max(1.5, sc * 0.022));
      }
      ctx.restore();
    }

    // Ondas sonoras ao redor da cabeça quando falando
    if (falando && centroCab) {
      ctx.save();
      for (let i = 0; i < 2; i++) {
        const p = (this.tempo * 1.4 + i * 0.5) % 1;
        const r = Math.max(14, centroCab.escala * (0.35 + p * 0.55));
        ctx.strokeStyle = `rgba(59, 130, 246, ${(1 - p) * 0.65})`;
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.arc(centroCab.sx, centroCab.sy, r, -Math.PI * 0.75, -Math.PI * 0.25);
        ctx.stroke();
      }
      ctx.restore();
    }

    // Etiqueta de nome / balão de fala / selo de saída ✓
    if (ator.saindo && topo) {
      ctx.save();
      ctx.fillStyle = '#10b981';
      ctx.beginPath();
      ctx.arc(topo.sx, topo.sy - 14, 13, 0, Math.PI * 2);
      ctx.fill();
      ctx.fillStyle = '#ffffff';
      ctx.font = '700 14px sans-serif';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText('✓', topo.sx, topo.sy - 13);
      ctx.restore();
      return;
    }

    if (ehAtivo && topo) {
      const linhas = quebrarLinhasCurtas(
        falando ? (ator.item.corpo || ator.item.titulo) : ator.item.titulo,
        34,
        2,
      );
      const rot = rotuloAgente3d(ator.item);
      const cabNome = `${rot}${falando ? ' · falando…' : ouvindo ? ' · ouvindo você' : ''}`;
      ctx.save();
      ctx.font = '700 12px sans-serif';
      let largBalao = ctx.measureText(cabNome).width;
      ctx.font = '500 12px sans-serif';
      for (const l of linhas) largBalao = Math.max(largBalao, ctx.measureText(l).width);
      largBalao = Math.min(285, Math.max(140, largBalao + 24));
      const altBalao = 26 + linhas.length * 16;
      const bx = limitar(topo.sx - largBalao * 0.5, 10, W - largBalao - 10);
      const by = Math.max(8, topo.sy - altBalao - 14);

      desenharRetanguloArredondado(ctx, bx, by, largBalao, altBalao, 10);
      ctx.fillStyle = escuro ? 'rgba(15,23,42,0.92)' : 'rgba(255,255,255,0.96)';
      ctx.fill();
      ctx.strokeStyle = falando ? '#3b82f6' : ouvindo ? '#10b981' : (escuro ? '#475569' : '#cbd5e1');
      ctx.lineWidth = 1.6;
      ctx.stroke();

      ctx.fillStyle = falando ? '#3b82f6' : ouvindo ? '#10b981' : pal.corpo;
      ctx.font = '700 12px sans-serif';
      ctx.textAlign = 'left';
      ctx.textBaseline = 'top';
      ctx.fillText(cabNome.slice(0, 36), bx + 11, by + 7);

      ctx.fillStyle = escuro ? '#e2e8f0' : '#1e293b';
      ctx.font = '500 12px sans-serif';
      linhas.forEach((l, i) => {
        ctx.fillText(l, bx + 11, by + 23 + i * 16);
      });
      ctx.restore();
    } else if (topo) {
      // Pill compacta para agentes esperando na fila
      const nomeCurto = rotuloAgente3d(ator.item).slice(0, 20);
      ctx.save();
      ctx.font = '600 11px sans-serif';
      const wPill = Math.max(44, ctx.measureText(nomeCurto).width + 16);
      const px = limitar(topo.sx - wPill * 0.5, 6, W - wPill - 6);
      const py = Math.max(6, topo.sy - 22);
      desenharRetanguloArredondado(ctx, px, py, wPill, 20, 8);
      ctx.fillStyle = this.hoverChave === ator.chave
        ? pal.corpo
        : (escuro ? 'rgba(15,23,42,0.82)' : 'rgba(255,255,255,0.88)');
      ctx.fill();
      ctx.strokeStyle = pal.corpo;
      ctx.lineWidth = 1.2;
      ctx.stroke();
      ctx.fillStyle = this.hoverChave === ator.chave ? '#ffffff' : (escuro ? '#f1f5f9' : '#0f172a');
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(nomeCurto, px + wPill * 0.5, py + 10);
      ctx.restore();
    }
  }

  destruir() {
    if (this.destruido) return;
    this.destruido = true;
    this.pararLoop();
    if (this.doc && typeof this.doc.removeEventListener === 'function') {
      this.doc.removeEventListener('visibilitychange', this.onVisibilidade);
    }
    if (this.canvas) {
      try {
        this.canvas.width = 0;
        this.canvas.height = 0;
      } catch { /* ambiente sem setter */ }
    }
    this.atores.clear();
    this.hitboxes = [];
    this.micHitbox = null;
    this.ctx = null;
    this.canvas = null;
    this.el = null;
  }
}

export function criarPalcoMesa3D(opcoes = {}) {
  return new PalcoMesa3D(opcoes);
}
