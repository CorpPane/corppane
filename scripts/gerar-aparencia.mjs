#!/usr/bin/env node
// Aparência configurável do portal (05/12/2026): paleta Grade (tokens OKLCH com
// uma matiz só pra marca, a mesma da demonstração grade-ui) ao lado da paleta Old School do app.css,
// matiz da marca em passos de 5°, cantos e tamanho do texto.
//
// O portal não aceita estilo inline (W-11, C-8, CSP `style-src 'self'`): cada escolha vira um
// atributo no <html> (`data-paleta`, `data-matiz`, `data-cantos`, `data-texto`) e este script
// escreve as regras fixas de cada valor no fim do `css/lazy/config.css`, entre os marcadores abaixo.
// Nada disso vai no pacote inicial (C-33): o tema.js só copia `portal.aparencia` para o <html> e,
// se houver escolha guardada, liga este CSS (caminho tirado do próprio `src` do tema.js, porque o
// servidor só serve `/ativos/<versão>/…`) com `blocking=render` antes da primeira pintura.
//
//   node scripts/gerar-aparencia.mjs            # reescreve o bloco no css/lazy/config.css
//   node scripts/gerar-aparencia.mjs --conferir # sai 1 se o CSS não bate com a receita
//
// A luminância da marca no escuro muda com a matiz (`--marca-le`): é a do meio da faixa em que
// todos os pares W-2 passam (texto branco no botão ≥ 4,5:1 e botão contra o painel ≥ 3:1).
// O teste `unidade.test.mjs` refaz a conta pra cada matiz e cada tema.

import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { avaliarPares } from '../portal-testes/cor.mjs';
import { tokensOldSchool } from './gerar-paletas.mjs';

const RAIZ = join(dirname(fileURLToPath(import.meta.url)), '..');
export const CAMINHO_CSS_CONFIG = join(RAIZ, 'crates', 'servico', 'web', 'ativos', 'css', 'lazy', 'config.css');
export const INICIO = '/* >>> Aparência · gerado por scripts/gerar-aparencia.mjs, não editar à mão */';
export const FIM = '/* <<< Aparência */';

/**
 * Padrão Grade (opção (a) da): o tema.js liga este CSS em toda carga e a Grade vale para o
 * `<html>` sem paleta guardada ou com `grade`. Qualquer outro valor fica com os tokens do app.css
 * (a Old School) ou com o css/lazy/paleta-<id>.css da paleta. Os dois seletores têm a mesma
 * especificidade do `:root[data-tema="escuro"]` do app.css e vêm depois dele, então ganham.
 */
export const SEL_GRADE = [':root:not([data-paleta])', ':root[data-paleta="grade"]'];
const selGrade = (sufixo = '') => SEL_GRADE.map((x) => x + sufixo).join(',\n');
export const PASSO_MATIZ = 5;
export const MATIZ_PADRAO = 285;
/** Atalhos da tela (iguais aos de lazy/config.js); a régua cobre o resto do círculo. */
export const MATIZES_NOMEADAS = [
  [285, 'Violeta'],
  [268, 'Ultramar'],
  [245, 'Índigo'],
  [230, 'Cobalto'],
  [200, 'Petróleo'],
  [165, 'Esmeralda'],
  [315, 'Ameixa'],
  [350, 'Framboesa'],
  [30, 'Tijolo'],
];
/** Toda matiz aceita: a régua de 5 em 5 mais os atalhos (a Ultramar da Grade é 268). */
export const MATIZES = [...new Set([...Array.from({ length: 360 / PASSO_MATIZ }, (_, i) => i * PASSO_MATIZ), ...MATIZES_NOMEADAS.map(([h]) => h)])].sort((a, b) => a - b);
const C_MARCA_ESCURO = 0.19;
const HV = 72;
const HOK = 152;
const HER = 27;

const o = (l, c, h) => `oklch(${l} ${c} ${h})`;
const M = 'var(--matiz)';

/** Receita dos 35 tokens de cor; `H` é número (pra medir) ou `var(--matiz)` (pro CSS). */
export function receita(H, LE) {
  const le = typeof LE === 'number' ? +(LE).toFixed(3) : 'var(--marca-le)';
  const leForte = typeof LE === 'number' ? +(LE - 0.05).toFixed(3) : 'calc(var(--marca-le) - 0.05)';
  return {
    claro: {
      '--fundo': o(0.972, 0.007, H), '--painel': o(1, 0, H), '--campo': o(0.957, 0.009, H), '--realce': o(0.938, 0.013, H),
      '--linha': o(0.905, 0.013, H), '--linha-botao': o(0.845, 0.018, H), '--linha-campo': o(0.6, 0.022, H),
      '--texto': o(0.215, 0.03, H), '--texto-2': o(0.38, 0.026, H), '--apagado': o(0.5, 0.022, H),
      '--marca': o(0.47, 0.21, H), '--marca-forte': o(0.41, 0.2, H), '--marca-sobre': o(1, 0, H),
      '--marca-texto': o(0.45, 0.2, H), '--marca-suave': o(0.955, 0.026, H), '--marca-linha': o(0.83, 0.075, H),
      '--vez': o(0.82, 0.15, HV), '--vez-sobre': o(0.25, 0.05, HV), '--vez-led': o(0.6, 0.15, 60), '--vez-texto': o(0.48, 0.11, 62),
      '--vez-suave': o(0.96, 0.042, 86), '--vez-linha': o(0.82, 0.105, HV),
      '--ok': o(0.6, 0.16, HOK), '--ok-texto': o(0.44, 0.12, HOK), '--ok-suave': o(0.957, 0.04, HOK), '--ok-linha': o(0.84, 0.085, HOK),
      '--erro': o(0.58, 0.2, HER), '--erro-texto': o(0.47, 0.18, HER), '--erro-suave': o(0.958, 0.024, HER), '--erro-linha': o(0.84, 0.068, HER),
      '--dif-mais': o(0.95, 0.05, HOK), '--dif-mais-forte': o(0.88, 0.1, HOK), '--dif-menos': o(0.95, 0.03, HER), '--dif-menos-forte': o(0.88, 0.07, HER),
      '--foco': o(0.47, 0.21, H),
    },
    escuro: {
      '--fundo': o(0.155, 0.014, H), '--painel': o(0.212, 0.018, H), '--campo': o(0.182, 0.016, H), '--realce': o(0.268, 0.022, H),
      '--linha': o(0.305, 0.022, H), '--linha-botao': o(0.38, 0.024, H), '--linha-campo': o(0.55, 0.024, H),
      '--texto': o(0.955, 0.008, H), '--texto-2': o(0.85, 0.016, H), '--apagado': o(0.71, 0.02, H),
      '--marca': o(le, C_MARCA_ESCURO, H), '--marca-forte': o(leForte, C_MARCA_ESCURO, H), '--marca-sobre': o(1, 0, H),
      '--marca-texto': o(0.8, 0.11, H), '--marca-suave': o(0.285, 0.065, H), '--marca-linha': o(0.43, 0.11, H),
      '--vez': o(0.83, 0.15, HV), '--vez-sobre': o(0.25, 0.05, HV), '--vez-led': o(0.83, 0.15, HV), '--vez-texto': o(0.85, 0.13, 82),
      '--vez-suave': o(0.285, 0.05, HV), '--vez-linha': o(0.47, 0.09, HV),
      '--ok': o(0.72, 0.17, HOK), '--ok-texto': o(0.83, 0.14, HOK), '--ok-suave': o(0.275, 0.05, HOK), '--ok-linha': o(0.42, 0.09, HOK),
      '--erro': o(0.66, 0.2, HER), '--erro-texto': o(0.8, 0.12, HER), '--erro-suave': o(0.285, 0.06, HER), '--erro-linha': o(0.45, 0.11, HER),
      '--dif-mais': o(0.265, 0.055, HOK), '--dif-mais-forte': o(0.36, 0.09, HOK), '--dif-menos': o(0.265, 0.06, HER), '--dif-menos-forte': o(0.36, 0.1, HER),
      '--foco': o(0.8, 0.11, H),
    },
  };
}

function passaTudo(H, LE) {
  const r = receita(H, LE);
  return ['claro', 'escuro'].every((t) => avaliarPares(r[t]).every((x) => x.ok));
}

/**
 * Luminância da marca no escuro: 0,535 + 0,04·cos(H). Ajustada pra caber, com folga ≥ 0,017, na
 * faixa em que todos os pares W-2 passam em cada grau inteiro (o teste refaz a conta).
 */
export const LE_BASE = 0.535;
export const LE_AMPLITUDE = 0.04;
export function luminanciaMarcaEscuro(H) {
  return LE_BASE + LE_AMPLITUDE * Math.cos((H * Math.PI) / 180);
}

function bloco(seletor, props) {
  return `${seletor} {\n${Object.entries(props).map(([k, v]) => `  ${k}: ${v};`).join('\n')}\n}`;
}

export const TEXTO_CHAT_DEGRAUS = Object.freeze([
  ['pp', 'P', 13, 14],
  ['p', 'M', 14, 15],
  ['m', 'G', 16, 17],
  ['g', 'GG', 18, 19],
]);

export function gerarBloco() {
  const OLD = tokensOldSchool();
  const r = receita(M);
  const LE = Object.fromEntries(MATIZES_NOMEADAS.map(([h]) => [h, +luminanciaMarcaEscuro(h).toFixed(3)]));
  const sombrasClaro = {
    '--sombra-flutua': '0 1px 2px oklch(0.2 0.03 var(--matiz) / 0.06), 0 12px 32px -6px oklch(0.2 0.03 var(--matiz) / 0.18)',
    '--sombra-cartao': '0 1px 2px oklch(0.2 0.03 var(--matiz) / 0.045)',
    '--veu': 'oklch(0.2 0.03 var(--matiz) / 0.38)',
  };
  const sombrasEscuro = {
    '--sombra-flutua': '0 1px 2px oklch(0 0 0 / 0.4), 0 16px 40px -8px oklch(0 0 0 / 0.6)',
    '--sombra-cartao': '0 1px 2px oklch(0 0 0 / 0.25)',
    '--veu': 'oklch(0.08 0.02 var(--matiz) / 0.62)',
  };
  const partes = [
    INICIO,
    bloco(selGrade(), { '--matiz': MATIZ_PADRAO, '--marca-le': `calc(${LE_BASE} + ${LE_AMPLITUDE} * cos(var(--matiz) * 1deg))`, ...r.claro, ...sombrasClaro }),
    bloco(selGrade('[data-tema="escuro"]'), { ...r.escuro, ...sombrasEscuro }),
    ...MATIZES.map((h) => `:root[data-matiz="${h}"]{--matiz:${h}}`),
    ':root[data-cantos="retos"] { --raio-1: 4px; --raio-2: 8px; --raio-3: 12px; }',
    ':root[data-texto="grande"] { --t-h1: 28px; --t-h2: 18px; --t-corpo: 15px; --t-apoio: 14px; }',
    ...TEXTO_CHAT_DEGRAUS.map(([id, , desk]) => `:root[data-texto-chat="${id}"] { --t-chat: ${desk}px; }`),
    ':root[data-texto-chat] :is(.balao, .prosa, .raciocinio-texto, .codigo-bloco pre) { font-size: var(--t-chat); }',
    '@media (max-width: 720px) {\n'
      + '  :root[data-texto="grande"] { --t-h1: 25px; --t-corpo: 16px; --t-apoio: 15px; }\n'
      + TEXTO_CHAT_DEGRAUS.map(([id, , , mob]) => `  :root[data-texto-chat="${id}"] { --t-chat: ${mob}px; }`).join('\n')
      + '\n}',
    // Amostras dos atalhos na tela de Aparência.
    ...MATIZES_NOMEADAS.map(([h]) => `.amostra-matiz[data-amostra="${h}"] { background: ${o(0.47, 0.2, h)}; }`),
    ...MATIZES_NOMEADAS.map(([h]) => `:root[data-tema="escuro"] .amostra-matiz[data-amostra="${h}"] { background: ${o(LE[h], C_MARCA_ESCURO, h)}; }`),
    `.amostra-matiz[data-amostra="oldschool"] { background: ${OLD.claro['--vez']}; box-shadow: inset 0 0 0 6px ${OLD.claro['--marca']}; }`,
    FIM,
  ];
  return partes.join('\n');
}

export function aplicar(css, novo) {
  const i = css.indexOf(INICIO);
  const f = css.indexOf(FIM);
  if (i < 0 && f < 0) return `${css.replace(/\s*$/, '')}\n\n${novo}\n`;
  if (i < 0 || f < i) throw new Error('marcadores do bloco de Aparência fora de ordem no css/lazy/config.css');
  return css.slice(0, i) + novo + css.slice(f + FIM.length);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const css = readFileSync(CAMINHO_CSS_CONFIG, 'utf8');
  const novo = aplicar(css, gerarBloco());
  if (novo !== css && process.argv.includes('--conferir')) {
    console.error(`${CAMINHO_CSS_CONFIG} fora da receita: rode node scripts/gerar-aparencia.mjs`);
    process.exit(1);
  }
  if (novo !== css) writeFileSync(CAMINHO_CSS_CONFIG, novo);
  console.log('CSS confere com a receita de Aparência');
}
