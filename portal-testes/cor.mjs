// Conversão de cores CSS (OKLCH, hex #rgb/#rrggbb e rgb/rgba opacos) → sRGB linear
// e contraste WCAG 2.1 (W-2, TW-2).
// Fórmulas da CSS Color Module Level 4 (https://www.w3.org/TR/css-color-4/) e
// definição de luminância relativa / razão de contraste do WCAG 2.1
// (https://www.w3.org/TR/WCAG21/).

function srgbParaLinear(canal8) {
  const x = Math.min(255, Math.max(0, canal8)) / 255;
  return x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4;
}

function exigirOpaco(alphaStr, pct, texto) {
  if (alphaStr === undefined) return;
  const a = pct === '%' ? Number(alphaStr) / 100 : Number(alphaStr);
  if (!Number.isFinite(a) || a < 1) {
    throw new Error(`cor com alpha < 1 não suportada para contraste WCAG: ${texto}`);
  }
}

export function oklchParaSrgb(L, C, H) {
  const h = (H * Math.PI) / 180;
  const a = C * Math.cos(h);
  const b = C * Math.sin(h);
  const l_ = L + 0.3963377774 * a + 0.2158037573 * b;
  const m_ = L - 0.1055613458 * a - 0.0638541728 * b;
  const s_ = L - 0.0894841775 * a - 1.291485548 * b;
  const l = l_ ** 3;
  const m = m_ ** 3;
  const s = s_ ** 3;
  const r = 4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s;
  const g = -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s;
  const bl = -0.0041960863 * l - 0.7034186147 * m + 1.707614701 * s;
  return [r, g, bl].map((v) => Math.min(1, Math.max(0, v)));
}

export function luminancia([r, g, b]) {
  // entrada já linear
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

export function contraste(c1, c2) {
  const l1 = luminancia(c1);
  const l2 = luminancia(c2);
  const [a, b] = l1 > l2 ? [l1, l2] : [l2, l1];
  return (a + 0.05) / (b + 0.05);
}

/** Lê "oklch(L C H)" opaco (H pode ser var(--matiz)) e devolve sRGB linear. */
export function lerOklch(texto, matiz = 285) {
  const m = /^oklch\(\s*([\d.]+)\s+([\d.]+)\s+(var\(--matiz\)|[\d.]+)(?:\s*\/\s*([\d.]+)(%?))?\s*\)$/.exec(texto.trim());
  if (!m) throw new Error(`cor OKLCH inválida: ${texto}`);
  exigirOpaco(m[4], m[5], texto);
  const H = m[3] === 'var(--matiz)' ? matiz : Number(m[3]);
  return oklchParaSrgb(Number(m[1]), Number(m[2]), H);
}

/** Lê cor CSS opaca (hex #rgb/#rrggbb, rgb/rgba(...) ou oklch(...)) e devolve sRGB linear. Recusa alpha < 1. */
export function lerCor(texto, matiz = 285) {
  const s = String(texto || '').trim();
  if (/^oklch\(/i.test(s)) return lerOklch(s, matiz);
  const mh = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(s);
  if (mh) {
    const h = mh[1].length === 3 ? mh[1].replace(/(.)/g, '$1$1') : mh[1];
    return [0, 2, 4].map((i) => srgbParaLinear(parseInt(h.slice(i, i + 2), 16)));
  }
  const mr = /^rgba?\(\s*([\d.]+)\s*[,\s]\s*([\d.]+)\s*[,\s]\s*([\d.]+)(?:\s*[,/]\s*([\d.]+)(%?))?\s*\)$/i.exec(s);
  if (mr) {
    exigirOpaco(mr[4], mr[5], texto);
    return [Number(mr[1]), Number(mr[2]), Number(mr[3])].map(srgbParaLinear);
  }
  throw new Error(`cor CSS inválida: ${texto}`);
}

/** Extrai os blocos de tokens de :root e :root[data-tema="escuro"] do CSS. */
export function extrairTokens(css) {
  const blocos = {};
  const re = /(:root(?:\[data-tema="escuro"\])?)\s*\{([^}]*)\}/g;
  let m;
  while ((m = re.exec(css))) {
    const nome = m[1] === ':root' ? 'claro' : 'escuro';
    if (blocos[nome]) continue; // só o primeiro bloco de cada (o de tokens)
    const tokens = {};
    for (const linha of m[2].split(';')) {
      const i = linha.indexOf(':');
      if (i < 0) continue;
      const k = linha.slice(0, i).trim();
      if (!k.startsWith('--')) continue;
      tokens[k] = linha.slice(i + 1).trim();
    }
    blocos[nome] = { tokens, corpo: m[2] };
  }
  return blocos;
}

/**
 * Pares de W-2 avaliados. `tipo`:
 *  - "texto": ≥ 4,5:1 (texto normal)
 *  - "grafico": ≥ 3,0:1 (contorno funcional / indicador obrigatório)
 * As superfícies são as previstas no uso de cada token (tabela de W-1).
 */
export const PARES_W2 = [
  // 1. Texto sobre superfície
  ...['--texto', '--texto-2', '--apagado'].flatMap((t) =>
    ['--fundo', '--painel', '--campo', '--realce'].map((s) => ({ frente: t, fundo: s, tipo: 'texto' })),
  ),
  ...['--texto', '--texto-2'].flatMap((t) =>
    ['--marca-suave', '--vez-suave', '--ok-suave', '--erro-suave', '--dif-mais', '--dif-menos'].map((s) => ({ frente: t, fundo: s, tipo: 'texto' })),
  ),
  { frente: '--texto', fundo: '--dif-mais-forte', tipo: 'texto' },
  { frente: '--texto', fundo: '--dif-menos-forte', tipo: 'texto' },
  { frente: '--apagado', fundo: '--marca-suave', tipo: 'texto' },
  ...['--fundo', '--painel', '--campo', '--marca-suave'].map((s) => ({ frente: '--marca-texto', fundo: s, tipo: 'texto' })),
  { frente: '--marca-sobre', fundo: '--marca', tipo: 'texto' },
  { frente: '--marca-sobre', fundo: '--marca-forte', tipo: 'texto' },
  { frente: '--vez-sobre', fundo: '--vez', tipo: 'texto' },
  ...['--vez-suave', '--painel', '--fundo', '--campo'].map((s) => ({ frente: '--vez-texto', fundo: s, tipo: 'texto' })),
  ...['--ok-suave', '--painel', '--fundo', '--campo', '--dif-mais'].map((s) => ({ frente: '--ok-texto', fundo: s, tipo: 'texto' })),
  ...['--erro-suave', '--painel', '--fundo', '--campo', '--dif-menos'].map((s) => ({ frente: '--erro-texto', fundo: s, tipo: 'texto' })),
  // 2. Contornos funcionais e indicadores gráficos obrigatórios
  ...['--fundo', '--painel', '--campo'].map((s) => ({ frente: '--linha-campo', fundo: s, tipo: 'grafico' })),
  ...['--fundo', '--painel', '--campo'].map((s) => ({ frente: '--marca', fundo: s, tipo: 'grafico' })),
  ...['--fundo', '--painel', '--campo', '--marca-suave'].map((s) => ({ frente: '--foco', fundo: s, tipo: 'grafico' })),
  ...['--fundo', '--painel', '--campo', '--vez-suave'].map((s) => ({ frente: '--vez-led', fundo: s, tipo: 'grafico' })),
  ...['--fundo', '--painel', '--campo', '--ok-suave'].map((s) => ({ frente: '--ok', fundo: s, tipo: 'grafico' })),
  ...['--fundo', '--painel', '--campo', '--erro-suave'].map((s) => ({ frente: '--erro', fundo: s, tipo: 'grafico' })),
];

export function avaliarPares(tokens, matiz = 285) {
  return PARES_W2.map((p) => {
    const r = contraste(lerCor(tokens[p.frente], matiz), lerCor(tokens[p.fundo], matiz));
    const minimo = p.tipo === 'texto' ? 4.5 : 3.0;
    return { ...p, razao: Math.round(r * 100) / 100, minimo, ok: r >= minimo };
  });
}
