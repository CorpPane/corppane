#!/usr/bin/env node
// Paletas com nome próprio (07/12/2026). Cada paleta é um arquivo
// `css/lazy/paleta-<id>.css`, fora do pacote inicial (C-33): o tema.js liga só o da paleta guardada,
// com `blocking=render`, antes da primeira pintura; a tela de Aparência liga os outros ao abrir.
//
// A Grade continua no css/lazy/config.css (scripts/gerar-aparencia.mjs). A Old School é a paleta do
// pacote inicial: este script escreve os tokens dela nos dois primeiros blocos do app.css.
//
//   node scripts/gerar-paletas.mjs            # reescreve os css/lazy/paleta-*.css e os tokens do app.css
//   node scripts/gerar-paletas.mjs --conferir # sai 1 se algum arquivo não bate com a receita
//   node scripts/gerar-paletas.mjs --tabela   # contraste e daltonismo de cada paleta, em Markdown
//
// Cada receita parte de valores OKLCH escolhidos à mão; `fechar()` tira a cor do que não cabe no
// sRGB e empurra a luminância do par que ainda não passa, até todos os pares do W-2 (cor.mjs) e os
// pares de estado desta paleta passarem. O que sai no CSS é o valor já ajustado, e é ele que se mede.

import { readFileSync, writeFileSync, existsSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { PARES_W2, contraste, lerCor, extrairTokens } from '../portal-testes/cor.mjs';

const RAIZ = join(dirname(fileURLToPath(import.meta.url)), '..');
export const PASTA_CSS = join(RAIZ, 'crates', 'servico', 'web', 'ativos', 'css', 'lazy');
export const caminhoPaleta = (id) => join(PASTA_CSS, `paleta-${id}.css`);

/** Pares a mais, além do W-2: o sinal dos selos de estado (multiAgente) sobre a cor do estado. */
export const PARES_ESTADO = ['--vez-led', '--ok', '--erro'].map((f) => ({ frente: '--marca-sobre', fundo: f, tipo: 'grafico' }));
export const PARES = [...PARES_W2, ...PARES_ESTADO];
/** Tokens que pintam cada estado: trabalhando, esperando, concluída e erro (sinal e texto). */
export const ESTADOS = [
  ['trabalhando', '--marca', '--marca-texto'],
  ['esperando', '--vez-led', '--vez-texto'],
  ['concluída', '--ok', '--ok-texto'],
  ['erro', '--erro', '--erro-texto'],
];
/** Menor distância (ΔE no OKLab) aceita entre dois sinais de estado, na visão comum e nas três simulações. */
export const DELTA_MINIMO = 0.08;

// ---------- cor ----------

function oklchLinear(L, C, H) {
  const h = (H * Math.PI) / 180;
  const a = C * Math.cos(h);
  const b = C * Math.sin(h);
  const l = (L + 0.3963377774 * a + 0.2158037573 * b) ** 3;
  const m = (L - 0.1055613458 * a - 0.0638541728 * b) ** 3;
  const s = (L - 0.0894841775 * a - 1.291485548 * b) ** 3;
  return [
    4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s,
    -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s,
    -0.0041960863 * l - 0.7034186147 * m + 1.707614701 * s,
  ];
}
const cabe = (rgb) => rgb.every((v) => v >= -0.0005 && v <= 1.0005);

/** Baixa a croma até a cor caber no sRGB (o navegador faria o mesmo por conta própria). */
function noGamut([L, C, H]) {
  let c = C;
  while (c > 0 && !cabe(oklchLinear(L, c, H))) c = Math.max(0, +(c - 0.004).toFixed(3));
  return [L, c, H];
}
const r3 = (n) => +n.toFixed(3);
const css = ([L, C, H]) => `oklch(${r3(L)} ${r3(C)} ${r3(H)})`;
/** A mesma cor em `#rrggbb` (a paleta do pacote inicial fica em hex, que é mais curto). */
const hex = ([L, C, H]) => `#${oklchLinear(L, C, H).map((v) => {
  const x = Math.min(1, Math.max(0, v));
  return Math.round(255 * (x <= 0.0031308 ? 12.92 * x : 1.055 * x ** (1 / 2.4) - 0.055)).toString(16).padStart(2, '0');
}).join('')}`;

function linearParaOklab([r, g, b]) {
  const l = Math.cbrt(0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b);
  const m = Math.cbrt(0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b);
  const s = Math.cbrt(0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b);
  return [
    0.2104542553 * l + 0.793617785 * m - 0.0040720468 * s,
    1.9779984951 * l - 2.428592205 * m + 0.4505937099 * s,
    0.0259040371 * l + 0.7827717662 * m - 0.808675766 * s,
  ];
}

/**
 * Simulação de daltonismo: matrizes de Machado, Oliveira e Fernandes (2009), severidade 1,0,
 * aplicadas no sRGB linear. https://www.inf.ufrgs.br/~oliveira/pubs_files/CVD_Simulation/CVD_Simulation.html
 */
export const VISOES = {
  comum: [[1, 0, 0], [0, 1, 0], [0, 0, 1]],
  protanopia: [[0.152286, 1.052583, -0.204868], [0.114503, 0.786281, 0.099216], [-0.003882, -0.048116, 1.051998]],
  deuteranopia: [[0.367322, 0.860646, -0.227968], [0.280085, 0.672501, 0.047413], [-0.01182, 0.04294, 0.968881]],
  tritanopia: [[1.255528, -0.076749, -0.178779], [-0.078411, 0.930809, 0.147602], [0.004733, 0.691367, 0.3039]],
};
const aplicarVisao = (m, rgb) => m.map((l) => Math.min(1, Math.max(0, l[0] * rgb[0] + l[1] * rgb[1] + l[2] * rgb[2])));
export function distancia(corA, corB, visao = 'comum') {
  const a = linearParaOklab(aplicarVisao(VISOES[visao], lerCor(corA)));
  const b = linearParaOklab(aplicarVisao(VISOES[visao], lerCor(corB)));
  return Math.hypot(a[0] - b[0], a[1] - b[1], a[2] - b[2]);
}

// ---------- receitas ----------

/** Base clara: `n` é o neutro (matiz, croma), `m` a marca (L, croma, matiz). */
function claro({ n = [250, 0.006], m = [0.46, 0.17, 255], fundo = 0.968, painel = 0.995, hv = 72, hok = 164, her = 25, texto = 0.21 }) {
  const [hn, cn] = n;
  const [lm, cm, hm] = m;
  return {
    '--fundo': [fundo, cn, hn], '--painel': [painel, cn * 0.5, hn], '--campo': [fundo - 0.016, cn * 1.15, hn], '--realce': [fundo - 0.036, cn * 1.3, hn],
    '--linha': [fundo - 0.072, cn * 1.4, hn], '--linha-botao': [fundo - 0.13, cn * 1.7, hn], '--linha-campo': [0.58, cn * 2 + 0.006, hn],
    '--texto': [texto, cn * 2 + 0.008, hn], '--texto-2': [texto + 0.16, cn * 2 + 0.008, hn], '--apagado': [texto + 0.27, cn * 2 + 0.006, hn],
    '--marca': [lm, cm, hm], '--marca-forte': [lm - 0.06, cm * 0.95, hm], '--marca-sobre': [0.99, 0, hm],
    '--marca-texto': [lm - 0.02, cm * 0.95, hm], '--marca-suave': [fundo - 0.02, Math.max(cm * 0.16, cn * 2.2), hm], '--marca-linha': [0.8, cm * 0.42, hm],
    '--vez': [0.83, 0.15, hv + 6], '--vez-sobre': [0.24, 0.05, hv], '--vez-led': [0.66, 0.14, hv], '--vez-texto': [0.46, 0.1, hv - 4],
    '--vez-suave': [fundo - 0.016, 0.045, hv + 14], '--vez-linha': [0.8, 0.1, hv + 4],
    '--ok': [0.51, 0.13, hok], '--ok-texto': [0.42, 0.1, hok], '--ok-suave': [fundo - 0.016, 0.04, hok], '--ok-linha': [0.85, 0.07, hok],
    '--erro': [0.41, 0.17, her], '--erro-texto': [0.4, 0.16, her], '--erro-suave': [fundo - 0.016, 0.03, her], '--erro-linha': [0.85, 0.06, her],
    '--dif-mais': [fundo - 0.022, 0.05, hok], '--dif-mais-forte': [0.88, 0.09, hok], '--dif-menos': [fundo - 0.022, 0.035, her], '--dif-menos-forte': [0.88, 0.075, her],
    '--foco': [lm, cm, hm],
  };
}

/** Base escura: `t` é o texto (L, croma, matiz); a marca é clara, com o texto do botão escuro. */
function escuro({ n = [250, 0.012], m = [0.78, 0.13, 255], t = null, fundo = 0.15, hv = 82, hok = 166, her = 22 }) {
  const [hn, cn] = n;
  const [lm, cm, hm] = m;
  const [lt, ct, ht] = t || [0.94, cn * 0.6, hn];
  return {
    '--fundo': [fundo, cn, hn], '--painel': [fundo + 0.055, cn * 1.2, hn], '--campo': [fundo + 0.028, cn * 1.1, hn], '--realce': [fundo + 0.105, cn * 1.4, hn],
    '--linha': [fundo + 0.15, cn * 1.4, hn], '--linha-botao': [fundo + 0.21, cn * 1.5, hn], '--linha-campo': [0.58, cn * 1.6, hn],
    '--texto': [lt, ct, ht], '--texto-2': [lt - 0.09, ct * 0.9, ht], '--apagado': [lt - 0.22, ct * 0.7, ht],
    '--marca': [lm, cm, hm], '--marca-forte': [lm - 0.07, cm, hm], '--marca-sobre': [0.16, Math.min(cm, 0.03), hm],
    '--marca-texto': [Math.max(lm, 0.8), cm * 0.8, hm], '--marca-suave': [fundo + 0.13, Math.max(cm * 0.3, cn), hm], '--marca-linha': [0.44, cm * 0.55, hm],
    '--vez': [0.83, 0.15, hv], '--vez-sobre': [0.24, 0.05, hv], '--vez-led': [0.85, 0.15, hv], '--vez-texto': [0.87, 0.12, hv + 4],
    '--vez-suave': [fundo + 0.13, 0.05, hv], '--vez-linha': [0.46, 0.09, hv],
    '--ok': [0.72, 0.14, hok], '--ok-texto': [0.83, 0.12, hok], '--ok-suave': [fundo + 0.12, 0.05, hok], '--ok-linha': [0.42, 0.08, hok],
    '--erro': [0.59, 0.21, her], '--erro-texto': [0.8, 0.12, her], '--erro-suave': [fundo + 0.13, 0.06, her], '--erro-linha': [0.42, 0.09, her],
    '--dif-mais': [fundo + 0.11, 0.055, hok], '--dif-mais-forte': [fundo + 0.21, 0.09, hok], '--dif-menos': [fundo + 0.11, 0.06, her], '--dif-menos-forte': [fundo + 0.21, 0.1, her],
    '--foco': [Math.max(lm, 0.8), cm * 0.8, hm],
  };
}

const SOMBRAS_ESCURAS = {
  '--sombra-flutua': '0 0 0 1px rgba(255, 255, 255, 0.08), 0 12px 32px rgba(0, 0, 0, 0.55)',
  '--sombra-cartao': '0 0 0 1px rgba(255, 255, 255, 0.06), 0 1px 3px rgba(0, 0, 0, 0.38)',
  '--veu': 'rgba(0, 0, 0, 0.6)',
};

/**
 * As oito paletas novas. `minimos` troca os pisos do W-2 (4,5 texto e 3 gráfico) por pisos mais
 * altos; `soEscura` vale nos dois temas com os mesmos tokens.
 */
export const PALETAS = [
  {
    id: 'matrix', nome: 'Matrix', apoio: 'Verde de fósforo sobre preto', soEscura: true,
    escuro: { ...escuro({ n: [150, 0.02], m: [0.86, 0.22, 143], t: [0.87, 0.16, 146], fundo: 0.12, hv: 62, hok: 238, her: 18 }),
      '--vez-led': [0.74, 0.16, 58], '--vez': [0.76, 0.16, 58], '--ok': [0.7, 0.13, 238], '--ok-texto': [0.82, 0.09, 238], '--erro': [0.58, 0.22, 18] },
  },
  {
    id: 'ambar', nome: 'Âmbar', apoio: 'Terminal de fósforo âmbar', soEscura: true,
    escuro: { ...escuro({ n: [65, 0.014], m: [0.87, 0.15, 84], t: [0.86, 0.13, 78], fundo: 0.13, hv: 215, hok: 150, her: 22 }),
      '--vez': [0.8, 0.11, 215], '--vez-led': [0.78, 0.12, 215], '--vez-texto': [0.85, 0.09, 215], '--ok': [0.7, 0.17, 150], '--erro': [0.58, 0.22, 22] },
  },
  {
    id: 'contraste', nome: 'Alto contraste', apoio: 'Preto, branco e bordas fortes', minimos: { texto: 7, grafico: 4.5 },
    claro: { ...claro({ n: [265, 0], m: [0.3, 0.19, 265], fundo: 1, painel: 1, texto: 0, hok: 200 }),
      '--campo': [0.975, 0, 265], '--realce': [0.95, 0, 265], '--linha': [0.6, 0, 265], '--linha-botao': [0.45, 0, 265], '--linha-campo': [0.3, 0, 265],
      '--texto-2': [0.2, 0, 265], '--apagado': [0.33, 0, 265], '--vez-led': [0.56, 0.13, 75], '--ok': [0.45, 0.1, 200], '--erro': [0.36, 0.15, 25] },
    escuro: { ...escuro({ n: [265, 0], m: [0.92, 0.09, 215], t: [1, 0, 265], fundo: 0, hv: 85, hok: 195, her: 20 }),
      '--painel': [0.13, 0, 265], '--campo': [0.1, 0, 265], '--realce': [0.2, 0, 265], '--linha': [0.55, 0, 265], '--linha-botao': [0.68, 0, 265], '--linha-campo': [0.8, 0, 265],
      '--texto-2': [0.93, 0, 265], '--apagado': [0.84, 0, 265], '--vez-led': [0.88, 0.16, 88], '--ok': [0.74, 0.12, 195], '--erro': [0.62, 0.22, 20] },
  },
  {
    id: 'neutro', nome: 'Neutro', apoio: 'Cinza sem cor de marca',
    claro: claro({ n: [250, 0], m: [0.2, 0, 250], fundo: 0.965, painel: 0.995 }),
    escuro: escuro({ n: [250, 0], m: [0.93, 0, 250], fundo: 0.16 }),
  },
  {
    id: 'noturno', nome: 'Noturno', apoio: 'Azul de céu à noite',
    claro: claro({ n: [250, 0.014], m: [0.4, 0.16, 256], fundo: 0.962, painel: 0.99 }),
    escuro: escuro({ n: [258, 0.035], m: [0.85, 0.1, 236], t: [0.93, 0.02, 250], fundo: 0.17 }),
  },
  {
    id: 'solar', nome: 'Solar', apoio: 'Creme quente e azul petróleo',
    claro: claro({ n: [92, 0.028], m: [0.38, 0.1, 238], fundo: 0.958, painel: 0.982 }),
    escuro: escuro({ n: [218, 0.035], m: [0.87, 0.08, 225], t: [0.91, 0.03, 95], fundo: 0.2 }),
  },
  {
    id: 'sepia', nome: 'Sépia', apoio: 'Papel envelhecido e tinta azul',
    claro: claro({ n: [78, 0.034], m: [0.39, 0.1, 250], fundo: 0.94, painel: 0.966, texto: 0.24 }),
    escuro: escuro({ n: [62, 0.02], m: [0.86, 0.08, 242], t: [0.9, 0.035, 80], fundo: 0.17 }),
  },
  {
    id: 'lavanda', nome: 'Lavanda', apoio: 'Violeta suave',
    claro: claro({ n: [296, 0.014], m: [0.47, 0.17, 298], fundo: 0.965, painel: 0.993 }),
    escuro: escuro({ n: [296, 0.028], m: [0.8, 0.12, 300], t: [0.94, 0.015, 296], fundo: 0.16 }),
  },
];

/**
 * Old School: a paleta do pacote inicial (app.css), grafite e amarelo. Valores desta entrega
 * : derivados dos papéis de cada token e fechados pela mesma conta de contraste.
 */
export const OLD_SCHOOL = {
  id: 'oldschool', nome: 'Old School', apoio: 'Grafite e amarelo',
  claro: { ...claro({ n: [84, 0.007], m: [0.25, 0.008, 84], fundo: 0.944, painel: 0.992, texto: 0.23, hv: 74 }),
    '--marca-sobre': [0.986, 0.006, 96], '--marca-texto': [0.46, 0.1, 86], '--marca-suave': [0.957, 0.062, 99], '--marca-linha': [0.868, 0.112, 96],
    '--vez': [0.872, 0.176, 97], '--vez-sobre': [0.21, 0.04, 96], '--vez-linha': [0.862, 0.118, 94], '--foco': [0.5, 0.108, 88] },
  escuro: { ...escuro({ n: [84, 0.006], m: [0.925, 0.012, 90], fundo: 0.165, hv: 84 }),
    '--marca-sobre': [0.185, 0.006, 84], '--marca-texto': [0.872, 0.176, 97], '--marca-suave': [0.285, 0.05, 97], '--marca-linha': [0.45, 0.085, 96],
    '--vez': [0.872, 0.176, 97], '--vez-sobre': [0.21, 0.04, 96], '--foco': [0.872, 0.176, 97] },
};
const SOMBRAS_OLD_SCHOOL = {
  claro: {
    '--sombra-flutua': '0 0 0 1px rgba(28, 26, 22, 0.07), 0 12px 28px rgba(28, 26, 22, 0.14)',
    '--sombra-cartao': '0 0 0 1px rgba(28, 26, 22, 0.05), 0 1px 2px rgba(28, 26, 22, 0.07)',
    '--veu': 'rgba(20, 19, 16, 0.42)',
  },
  escuro: {
    '--sombra-flutua': '0 0 0 1px rgba(255, 255, 255, 0.08), 0 14px 36px rgba(0, 0, 0, 0.54)',
    '--sombra-cartao': '0 0 0 1px rgba(255, 255, 255, 0.06), 0 1px 2px rgba(0, 0, 0, 0.34)',
    '--veu': 'rgba(0, 0, 0, 0.62)',
  },
};
export const CAMINHO_APP_CSS = join(PASTA_CSS, '..', '..', 'app.css');
const SEL_OLD = { claro: ':root {', escuro: ':root[data-tema="escuro"] {' };

/** Tokens da Old School em hex, com as sombras: é o que vai nos dois primeiros blocos do app.css. */
export function tokensOldSchool() {
  return Object.fromEntries(['claro', 'escuro'].map((t) => [t, { ...fechar(OLD_SCHOOL[t], {}, hex), ...SOMBRAS_OLD_SCHOOL[t] }]));
}

/** Reescreve só o valor de cada token nos dois blocos (a ordem e o resto do arquivo ficam). */
export function aplicarOldSchool(texto) {
  const t = tokensOldSchool();
  let saida = texto;
  for (const tema of ['claro', 'escuro']) {
    const i = saida.indexOf(SEL_OLD[tema]);
    const f = saida.indexOf('}', i);
    if (i < 0 || f < 0) throw new Error(`bloco ${tema} da paleta não encontrado no app.css`);
    let corpo = saida.slice(i, f);
    for (const [k, v] of Object.entries(t[tema])) {
      const re = new RegExp(`(\\n\\s*${k}:)[^;]*;`);
      if (!re.test(corpo)) throw new Error(`token ${k} fora do bloco ${tema} do app.css`);
      corpo = corpo.replace(re, `$1 ${v};`);
    }
    saida = saida.slice(0, i) + corpo + saida.slice(f);
  }
  return saida;
}

// ---------- ajuste e medição ----------

function lumi(tokens, k) {
  const [r, g, b] = lerCor(css(noGamut(tokens[k])));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function medirPares(tokens, minimos = {}) {
  const piso = { texto: 4.5, grafico: 3, ...minimos };
  return PARES.map((p) => {
    const r = contraste(lerCor(tokens[p.frente]), lerCor(tokens[p.fundo]));
    return { ...p, razao: Math.round(r * 100) / 100, minimo: piso[p.tipo], ok: r >= piso[p.tipo] };
  });
}

/** Tira do gamut e empurra a luminância de quem ainda não passa (a frente; o fundo se ela já bateu no limite). */
export function fechar(bruto, minimos = {}, formato = css) {
  const t = Object.fromEntries(Object.entries(bruto).map(([k, v]) => [k, noGamut(v.map(r3))]));
  const texto = () => Object.fromEntries(Object.entries(t).map(([k, v]) => [k, formato(v)]));
  for (let i = 0; i < 4000; i += 1) {
    const ruim = medirPares(texto(), minimos).find((p) => !p.ok);
    if (!ruim) return texto();
    const sobe = lumi(t, ruim.frente) >= lumi(t, ruim.fundo);
    const fr = t[ruim.frente];
    const preso = sobe ? fr[0] >= 1 : fr[0] <= 0;
    const alvo = preso ? ruim.fundo : ruim.frente;
    const passo = (sobe ? 0.005 : -0.005) * (preso ? -1 : 1);
    const [L, C, H] = t[alvo];
    t[alvo] = noGamut([r3(Math.min(1, Math.max(0, L + passo))), C, H]);
  }
  throw new Error('paleta não fecha no contraste: reveja a receita');
}

/** Tokens finais de cada tema de uma paleta (`claro` e `escuro`; a só escura repete o escuro). */
export function tokensDe(p) {
  const e = fechar(p.escuro, p.minimos);
  return { claro: p.soEscura ? e : fechar(p.claro, p.minimos), escuro: e };
}

export function relatorio(tokens, minimos = {}) {
  const pares = medirPares(tokens, minimos);
  const pior = (f) => pares.filter(f).reduce((a, b) => (b.razao < a.razao ? b : a));
  const corpo = pior((p) => p.tipo === 'texto' && ['--texto', '--texto-2', '--apagado'].includes(p.frente));
  const estadoTexto = pior((p) => p.tipo === 'texto' && /^--(marca|vez|ok|erro)-(texto|sobre)$/.test(p.frente));
  const estadoSinal = pior((p) => p.tipo === 'grafico' && /^--(marca|vez-led|ok|erro)$/.test(p.frente));
  const foco = pior((p) => p.frente === '--foco');
  const visoes = {};
  for (const v of Object.keys(VISOES)) {
    let menor = { d: Infinity };
    for (let i = 0; i < ESTADOS.length; i += 1) {
      for (let j = i + 1; j < ESTADOS.length; j += 1) {
        const d = distancia(tokens[ESTADOS[i][1]], tokens[ESTADOS[j][1]], v);
        if (d < menor.d) menor = { d: Math.round(d * 1000) / 1000, par: `${ESTADOS[i][0]} × ${ESTADOS[j][0]}` };
      }
    }
    visoes[v] = menor;
  }
  return { pares, falhas: pares.filter((p) => !p.ok), corpo, estadoTexto, estadoSinal, foco, visoes };
}

// ---------- CSS ----------

function bloco(seletor, esquema, tokens, extras = {}) {
  const linhas = [`  color-scheme: ${esquema};`, ...Object.entries({ ...tokens, ...extras }).map(([k, v]) => `  ${k}: ${v};`)];
  return `${seletor} {\n${linhas.join('\n')}\n}`;
}

/**
 * Regras do tema escuro que não são token (cores de área, ícones de app, cenários da Equipe, tabela
 * ANSI): no app.css e nos CSS sob demanda elas dependem de `data-tema="escuro"`. A paleta só escura
 * vale também com o tema "claro", então repete essas regras no próprio seletor, com a mesma
 * especificidade. São lidas dos arquivos na hora de gerar: se uma delas mudar, `--conferir` acusa.
 */
export function regrasDoEscuro(id) {
  const ativos = join(PASTA_CSS, '..', '..');
  const fontes = ['app.css', ...readdirSync(PASTA_CSS).filter((f) => f.endsWith('.css') && !/^(paleta-|config\.css$)/.test(f)).sort().map((f) => join('css', 'lazy', f))];
  const saida = [];
  for (const f of fontes) {
    const texto = readFileSync(join(ativos, f), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
    for (const m of texto.matchAll(/:root\[data-tema="escuro"\]([^{}]*)\{([^}]*)\}/g)) {
      const resto = m[1].trim();
      // lista de seletores (vírgula fora de parênteses) não entra: só o primeiro teria o prefixo
      if (resto.replace(/\([^()]*\)/g, '').includes(',')) throw new Error(`regra do tema escuro com lista de seletores em ${f}: ${resto}`);
      const corpo = m[2].split(';').map((l) => l.trim()).filter(Boolean);
      // os tokens da paleta e o color-scheme já estão no bloco da própria paleta
      if (!resto && corpo.some((l) => /^(--fundo|color-scheme)\s*:/.test(l))) continue;
      saida.push(`:root[data-paleta="${id}"]${resto ? ` ${resto}` : '[data-tema]'} { ${corpo.join('; ')}; }`);
    }
  }
  return saida;
}

/**
 * CSS de uma paleta. Os mesmos tokens valem no `<html>` e na amostra da tela de Aparência
 * (`[data-amostra-paleta]`), que assim mostra a cor de uma paleta que não está aplicada.
 * Vem depois do css/lazy/config.css e empata com ele na especificidade, então ganha da Grade.
 */
export function gerarCss(p) {
  const t = tokensDe(p);
  const r = `:root[data-paleta="${p.id}"]`;
  const a = `[data-amostra-paleta="${p.id}"]`;
  const cab = `/* Paleta ${p.nome} · gerado por scripts/gerar-paletas.mjs, não editar à mão */`;
  if (p.soEscura) {
    return `${cab}\n${bloco(`${r},\n${r}[data-tema],\n${a}`, 'dark', t.escuro, SOMBRAS_ESCURAS)}\n/* regras do tema escuro que valem também com o tema claro (lidas do app.css e dos CSS sob demanda) */\n${regrasDoEscuro(p.id).join('\n')}\n`;
  }
  return `${cab}\n${bloco(`${r},\n${a}`, 'light', t.claro)}\n${bloco(`${r}[data-tema="escuro"],\n:root[data-tema="escuro"] ${a}`, 'dark', t.escuro)}\n`;
}

const f2 = (n) => n.toFixed(2).replace('.', ',');
const f3 = (n) => n.toFixed(3).replace('.', ',');

/** Tabela em Markdown: as oito novas e, só para comparar, as duas que já existiam. */
export function tabela() {
  const linhas = [
    '| Paleta | Tema | Texto de corpo (pior par) | Texto dos estados | Sinal dos estados | Foco | Estados: menor ΔE comum | protanopia | deuteranopia | tritanopia | Pares abaixo do piso |',
    '|---|---|---|---|---|---|---|---|---|---|---|',
  ];
  const linha = (nome, tema, tokens, minimos) => {
    const r = relatorio(tokens, minimos);
    const v = (k) => `${f3(r.visoes[k].d)} (${r.visoes[k].par})`;
    linhas.push(`| ${nome} | ${tema} | ${f2(r.corpo.razao)} | ${f2(r.estadoTexto.razao)} | ${f2(r.estadoSinal.razao)} | ${f2(r.foco.razao)} | ${v('comum')} | ${v('protanopia')} | ${v('deuteranopia')} | ${v('tritanopia')} | ${r.falhas.length} de ${r.pares.length} |`);
  };
  for (const p of PALETAS) {
    const t = tokensDe(p);
    if (!p.soEscura) linha(p.nome, 'claro', t.claro, p.minimos);
    linha(p.nome, p.soEscura ? 'só escura' : 'escuro', t.escuro, p.minimos);
  }
  const antigo = extrairTokens(readFileSync(CAMINHO_APP_CSS, 'utf8'));
  const cor = (o) => Object.fromEntries(Object.entries(o).filter(([k]) => !/^--(sombra|veu)/.test(k)));
  linha('Old School (app.css)', 'claro', cor(antigo.claro.tokens));
  linha('Old School (app.css)', 'escuro', cor(antigo.escuro.tokens));
  return linhas.join('\n');
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  if (process.argv.includes('--tabela')) {
    console.log(tabela());
  } else {
    const conferir = process.argv.includes('--conferir');
    let fora = 0;
    for (const p of PALETAS) {
      const novo = gerarCss(p);
      const arq = caminhoPaleta(p.id);
      if (existsSync(arq) && readFileSync(arq, 'utf8') === novo) continue;
      fora += 1;
      if (!conferir) writeFileSync(arq, novo);
    }
    const app = readFileSync(CAMINHO_APP_CSS, 'utf8');
    const appNovo = aplicarOldSchool(app);
    if (appNovo !== app) {
      fora += 1;
      if (!conferir) writeFileSync(CAMINHO_APP_CSS, appNovo);
    }
    const sobra = readdirSync(PASTA_CSS).filter((f) => /^paleta-.*\.css$/.test(f) && !PALETAS.some((p) => f === `paleta-${p.id}.css`));
    if (conferir && (fora || sobra.length)) {
      console.error(`paletas fora da receita (${fora}) ou arquivo sem receita (${sobra.join(', ') || 'nenhum'}): rode node scripts/gerar-paletas.mjs`);
      process.exit(1);
    }
    console.log(`paletas conferem com a receita (${PALETAS.length} arquivos e a Old School do app.css${fora ? `, ${fora} regravados` : ''})`);
  }
}
