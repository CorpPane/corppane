// Consumo nativo N3-B (absorve o app Consumo, D13). Lugar: Configurações › Agentes e consumo
// (/config/agentes, N4 W-69); quem monta é a Config (frente N4-telas) com montarConsumo(raiz, opcoes):
// Limites por conta (janelas 5 h e semanal por grupo, <progress> + medidores SVG), tokens em
// 7/30/90 dias com evolução diária interativa, rosca de distribuição e composição de cache,
// conversas/tarefas que mais gastaram e aba Time (escopo instalação, só admin).
// Rotas existentes: GET /api/v1/agentes/limites, GET /api/v1/config/agentes/consumo e
// GET /api/orq/gasto. Zero segredos, zero innerHTML, zero element.style (CSP C-8 / Trusted Types).

import { estado, ouvir, sinalAreaAtual, vistaVisivel, souAdmin } from '../estado.js';
import { textoGastoCurto, tokensCurto, dolar, rotuloAgenteModelo, pctSemana, pctSemanaDe } from '../util.js';
import { comSimbolo } from './simbolos-agentes.js';
import {
  garantirCss, ler, listaDe, num, quando, T, pegar, qs, enc, segmentado, barra, faixaUso,
  avatarDe, abrirConversa, blocoErroN3b, carregando, h, botao, limpar, txt,
} from './n3b-base.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

function svgEl(tag, attrs = {}, ...filhos) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v !== undefined && v !== null) el.setAttribute(k, String(v));
  }
  for (const f of filhos.flat()) {
    if (f === null || f === undefined || f === false) continue;
    el.append(typeof f === 'string' ? document.createTextNode(f) : f);
  }
  return el;
}

/** Leo: o modelo curto ("hydrogen", "Opus 5.5") ao lado do símbolo; o id inteiro na dica. */
function rotuloCurto(agente, modelo) {
  const r = rotuloAgenteModelo(agente, modelo);
  return h('span', r.dica ? { title: r.dica, 'aria-label': r.dica } : {}, r.texto);
}

export const ABAS_CONSUMO = [['limites', 'Limites'], ['tokens', 'Tokens'], ['conversas', 'Conversas'], ['time', 'Time']];
export const JANELAS = [['7', '7 dias'], ['30', '30 dias'], ['90', '90 dias']];
export const AGRUPAR = [['modelo', 'Por modelo'], ['origem', 'Por origem'], ['conta', 'Por conta'], ['provedor', 'Por agente'], ['funcionario', 'Por funcionário']];
export const METRICAS_DIA = [['usd', 'US$'], ['tokens', 'Tokens'], ['turnos', 'Chamadas']];

const ROTULO_ORIGEM = { chat: 'Chat', rotina: 'Rotina', script: 'Script', subchat: 'Subchat' };
const rotuloOrigem = (o) => ROTULO_ORIGEM[txt(o).toLowerCase()] || T(o, '—');
const rotuloOrigemTexto = (o) => ROTULO_ORIGEM[txt(o).toLowerCase()] || txt(o, '—');

/** Período YYYY-MM-DD (UTC) dos últimos N dias, como a rota pede. */
export function periodo(dias, agora = Date.now()) {
  const d = (ms) => new Date(ms).toISOString().slice(0, 10);
  return { de: d(agora - (Number(dias) - 1) * 86400000), ate: d(agora) };
}

export function custoTotal(custos, total = null) {
  if (total && num(total.custo_estimado_micros) > 0) return num(total.custo_estimado_micros) / 1e6;
  if (total && num(total.custo_usd) > 0) return num(total.custo_usd);
  const usd = listaDe({ c: custos }, 'c').find((c) => txt(c.moeda).toUpperCase() === 'USD');
  if (usd && num(usd.custo_micros) > 0) return num(usd.custo_micros) / 1e6;
  return null;
}

const custoLinhaUsd = (l) => {
  if (!l || typeof l !== 'object') return null;
  if (num(l.custo_estimado_micros) > 0) return num(l.custo_estimado_micros) / 1e6;
  if (num(l.custo_usd) > 0) return num(l.custo_usd);
  if (num(l.custo_micros) > 0) return num(l.custo_micros) / 1e6;
  return null;
};

const somaTok = (x) => {
  if (!x || typeof x !== 'object') return 0;
  const soma = num(x.tokens_entrada) + num(x.tokens_saida) + num(x.tokens_cache_gravada) + num(x.tokens_cache_lida);
  return soma > 0 ? soma : num(x.tokens_total);
};

/** Taxa de acerto de cache: cache_lida / (entrada + cache_lida + cache_gravada) em % inteiro. */
export function taxaCachePct(x) {
  if (!x || typeof x !== 'object') return null;
  const cl = num(x.tokens_cache_lida);
  const cg = num(x.tokens_cache_gravada);
  const ent = num(x.tokens_entrada);
  const den = ent + cl + cg;
  if (den <= 0) return null;
  return Math.min(100, Math.max(0, Math.round((cl * 100) / den)));
}

/** Formata `YYYY-MM-DD` como `DD/MM` curto para eixo X dos gráficos. */
export function rotuloDiaCurto(ymd) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(txt(ymd).trim());
  return m ? `${m[3]}/${m[2]}` : txt(ymd);
}

function tetoEscalaBonito(maxVal) {
  if (!Number.isFinite(maxVal) || maxVal <= 0) return 1;
  const exp = Math.floor(Math.log10(maxVal));
  const base = 10 ** exp;
  const frac = maxVal / base;
  const passo = frac <= 1 ? 1 : frac <= 1.5 ? 1.5 : frac <= 2 ? 2 : frac <= 2.5 ? 2.5 : frac <= 5 ? 5 : 10;
  return passo * base;
}

function fmtEixo(v, metrica) {
  if (v <= 0) return '0';
  if (metrica === 'usd') {
    if (v >= 100) return `US$ ${Math.round(v)}`;
    if (v >= 10) return `US$ ${v.toFixed(0)}`;
    return `US$ ${v.toFixed(2).replace('.', ',')}`;
  }
  if (metrica === 'tokens') return tokensCurto(v);
  return v >= 1000 ? `${(v / 1000).toFixed(1).replace('.', ',')} mil` : String(Math.round(v));
}

function pontoArco(cx, cy, r, angGraus) {
  const rad = ((angGraus - 90) * Math.PI) / 180;
  return [cx + r * Math.cos(rad), cy + r * Math.sin(rad)];
}

function caminhoArco(cx, cy, r, ini, fim) {
  const delta = Math.min(359.95, Math.max(0.1, fim - ini));
  const [x0, y0] = pontoArco(cx, cy, r, ini);
  const [x1, y1] = pontoArco(cx, cy, r, ini + delta);
  const grande = delta > 180 ? 1 : 0;
  return `M${x0.toFixed(2)},${y0.toFixed(2)} A${r},${r} 0 ${grande} 1 ${x1.toFixed(2)},${y1.toFixed(2)}`;
}

/** Medidor circular SVG (0..100%) para cartões de resumo e limites. */
export function anelUsoSvg(pct, { rotulo = '', classe = '', textoCentro = '' } = {}) {
  const p = Math.min(100, Math.max(0, Math.round(num(pct))));
  const tom = classe || faixaUso(p);
  const svg = svgEl('svg', {
    viewBox: '0 0 64 64',
    class: 'n3b-cons-anel',
    role: 'img',
    'aria-label': rotulo || `${p}%`,
  },
    svgEl('circle', { cx: 32, cy: 32, r: 25, class: 'n3b-cons-anel-trilha' }),
    p > 0 ? svgEl('path', {
      d: caminhoArco(32, 32, 25, 0, (p / 100) * 360),
      class: `n3b-cons-anel-arco${tom && tom !== 'normal' ? ` ${tom}` : ''}`,
    }) : null,
    svgEl('text', { x: 32, y: 36, class: 'n3b-cons-anel-txt' }, textoCentro || `${p}%`));
  return svg;
}

/** Barra empilhada proporcional SVG (4 faixas de tokens: entrada, saída, cache escrito, cache lido). */
export function barraComposicaoTokens(tot) {
  const ent = num(tot && tot.tokens_entrada);
  const sai = num(tot && tot.tokens_saida);
  const cg = num(tot && tot.tokens_cache_gravada);
  const cl = num(tot && tot.tokens_cache_lida);
  const total = ent + sai + cg + cl;
  if (total <= 0) return null;
  const W = 400;
  const partes = [
    ['in', 'Entrada', ent],
    ['out', 'Saída', sai],
    ['cg', 'Cache escrito', cg],
    ['cl', 'Cache lido', cl],
  ].filter(([, , v]) => v > 0);
  let x = 0;
  const rects = [];
  for (let i = 0; i < partes.length; i++) {
    const [id, rot, v] = partes[i];
    const w = i === partes.length - 1 ? Math.max(0, W - x) : (v / total) * W;
    const pct = Math.round((v * 100) / total);
    rects.push(svgEl('rect', {
      x: x.toFixed(2),
      y: 0,
      width: Math.max(1.5, w).toFixed(2),
      height: 12,
      class: `n3b-comp-seg n3b-comp-${id}`,
    }, svgEl('title', {}, `${rot}: ${tokensCurto(v)} (${pct}%)`)));
    x += w;
  }
  const hit = taxaCachePct(tot);
  return h('div.n3b-cons-comp', { 'data-grafico': 'composicao-tokens' },
    h('div.n3b-cons-comp-cab',
      h('strong', 'Composição dos tokens'),
      hit != null ? h('span.selo.ok', `Cache hit ${hit}%`) : null),
    svgEl('svg', {
      viewBox: `0 0 ${W} 12`,
      preserveAspectRatio: 'none',
      class: 'n3b-cons-comp-svg',
      role: 'img',
      'aria-label': `Composição de ${tokensCurto(total)} tokens`,
    }, rects),
    h('div.n3b-cons-comp-leg', partes.map(([id, rot, v]) => {
      const pct = ((v * 100) / total).toFixed(1).replace('.', ',');
      return h('span.n3b-cons-leg-item',
        h(`i.n3b-dot.n3b-comp-${id}`, { 'aria-hidden': 'true' }),
        h('span', rot),
        h('strong.num', tokensCurto(v)),
        h('span.apoio', `(${pct}%)`));
    })));
}

/** Gráfico SVG interativo da evolução diária (US$, Tokens empilhados por cache, ou Chamadas). */
export function graficoDiarioSvg(porDiaAsc, { metrica = 'usd', aoFocar = null } = {}) {
  const dias = Array.isArray(porDiaAsc) ? porDiaAsc : [];
  if (!dias.length) return null;
  const W = 680;
  const H = 216;
  const padL = 62;
  const padR = 16;
  const padT = 16;
  const padB = 30;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const valDe = (d) => {
    if (metrica === 'usd') return custoLinhaUsd(d) || 0;
    if (metrica === 'turnos') return num(d.turnos);
    return somaTok(d);
  };

  const vals = dias.map(valDe);
  const maxBruto = Math.max(0, ...vals);
  const teto = tetoEscalaBonito(maxBruto || 1);
  const media = vals.reduce((a, b) => a + b, 0) / vals.length;
  const idxPico = vals.reduce((best, v, i) => (v > vals[best] ? i : best), 0);

  const yDe = (v) => padT + plotH - (Math.min(v, teto) / teto) * plotH;
  const passoX = plotW / dias.length;
  const largBarra = Math.max(3, Math.min(34, passoX * 0.68));
  const passoRot = Math.max(1, Math.ceil(dias.length / 9));

  const svg = svgEl('svg', {
    viewBox: `0 0 ${W} ${H}`,
    class: 'n3b-cons-svg-dia',
    role: 'img',
    'aria-label': `Evolução diária (${metrica}) em ${dias.length} dia${dias.length > 1 ? 's' : ''}`,
  });

  // Grades horizontais e eixo Y
  for (let i = 0; i <= 3; i++) {
    const v = (teto * i) / 3;
    const y = yDe(v);
    svg.append(svgEl('line', {
      x1: padL,
      x2: W - padR,
      y1: y.toFixed(1),
      y2: y.toFixed(1),
      class: i === 0 ? 'n3b-g-eixo' : 'n3b-g-grade',
    }));
    svg.append(svgEl('text', {
      x: padL - 8,
      y: (y + 3.5).toFixed(1),
      class: 'n3b-g-ytxt',
    }, fmtEixo(v, metrica)));
  }

  // Linha de média do período
  if (dias.length >= 2 && media > 0) {
    const ym = yDe(media);
    svg.append(svgEl('line', {
      x1: padL,
      x2: W - padR,
      y1: ym.toFixed(1),
      y2: ym.toFixed(1),
      class: 'n3b-g-media',
    }));
  }

  // Barras por dia (em tokens: empilhadas Entrada+Saída / Cache escrito / Cache lido)
  const pontosLinha = [];
  const gruposCol = [];
  for (let i = 0; i < dias.length; i++) {
    const d = dias[i];
    const v = vals[i];
    const cx = padL + passoX * (i + 0.5);
    const bx = cx - largBarra / 2;
    const by = yDe(v);
    const bh = Math.max(v > 0 ? 2 : 0, padT + plotH - by);
    pontosLinha.push([cx, by]);

    const tokD = somaTok(d);
    const usdD = custoLinhaUsd(d);
    const hitD = taxaCachePct(d);
    const dica = [
      txt(d.dia),
      usdD != null ? (dolar(usdD) || 'US$ 0,00') : null,
      `${tokensCurto(tokD)} tok`,
      `${num(d.turnos)} chamadas`,
      hitD != null ? `cache ${hitD}%` : null,
    ].filter(Boolean).join(' · ');

    const gCol = svgEl('g', {
      class: `n3b-g-col${i === idxPico && v > 0 ? ' pico' : ''}`,
      tabindex: '0',
      'data-dia-barra': txt(d.dia),
      'aria-label': dica,
    }, svgEl('title', {}, dica));

    if (metrica === 'tokens' && v > 0) {
      const baseTok = num(d.tokens_entrada) + num(d.tokens_saida);
      const cgTok = num(d.tokens_cache_gravada);
      const clTok = num(d.tokens_cache_lida);
      const segs = [
        ['base', baseTok],
        ['cg', cgTok],
        ['cl', clTok],
      ].filter(([, sv]) => sv > 0);
      let topoAtual = padT + plotH;
      for (const [cls, sv] of segs) {
        const sh = Math.max(1.5, (sv / teto) * plotH);
        const sy = Math.max(padT, topoAtual - sh);
        gCol.append(svgEl('rect', {
          x: bx.toFixed(1),
          y: sy.toFixed(1),
          width: largBarra.toFixed(1),
          height: Math.max(1, topoAtual - sy).toFixed(1),
          rx: 1.5,
          class: `n3b-g-barra n3b-g-barra-${cls}`,
        }));
        topoAtual = sy;
      }
    } else if (bh > 0) {
      gCol.append(svgEl('rect', {
        x: bx.toFixed(1),
        y: by.toFixed(1),
        width: largBarra.toFixed(1),
        height: bh.toFixed(1),
        rx: 2.5,
        class: `n3b-g-barra n3b-g-barra-${metrica}`,
      }));
    }

    // Área de toque/hover invisível em toda a altura da coluna
    gCol.append(svgEl('rect', {
      x: (padL + passoX * i).toFixed(1),
      y: padT,
      width: passoX.toFixed(1),
      height: plotH,
      class: 'n3b-g-hit',
    }));

    const ativar = () => {
      for (const c of gruposCol) c.classList.toggle('ativo', c === gCol);
      if (typeof aoFocar === 'function') aoFocar(d, i);
    };
    gCol.addEventListener('mouseenter', ativar);
    gCol.addEventListener('focus', ativar);
    gCol.addEventListener('click', ativar);
    gruposCol.push(gCol);
    svg.append(gCol);

    if (i % passoRot === 0 || i === dias.length - 1) {
      svg.append(svgEl('text', {
        x: cx.toFixed(1),
        y: H - 9,
        class: 'n3b-g-xtxt',
      }, rotuloDiaCurto(d.dia)));
    }
  }

  // Linha suave de tendência em US$ e Chamadas
  if (metrica !== 'tokens' && pontosLinha.length >= 3 && maxBruto > 0) {
    const dLinha = pontosLinha.map(([px, py], i) => `${i ? 'L' : 'M'}${px.toFixed(1)},${py.toFixed(1)}`).join(' ');
    svg.append(svgEl('path', { d: dLinha, class: 'n3b-g-tendencia' }));
    const [pxP, pyP] = pontosLinha[idxPico];
    svg.append(svgEl('circle', { cx: pxP.toFixed(1), cy: pyP.toFixed(1), r: 3.5, class: 'n3b-g-pico-pt' }));
  }

  return svg;
}

/** Gráfico de rosca (donut SVG) + legenda interativa para distribuição por agrupamento. */
export function graficoDonutSvg(itens, { titulo = 'Distribuição', centroValor = '', centroSub = '', usarUsd = false } = {}) {
  const validos = (Array.isArray(itens) ? itens : []).filter((it) => it && it.valor > 0);
  if (!validos.length) return null;
  const total = validos.reduce((s, it) => s + it.valor, 0);
  if (total <= 0) return null;

  const ordenados = validos.slice().sort((a, b) => b.valor - a.valor);
  const fatias = ordenados.slice(0, 5);
  if (ordenados.length > 5) {
    const resto = ordenados.slice(5);
    fatias.push({
      id: '__outros__',
      rotuloTexto: `Outros (${resto.length})`,
      rotuloNo: h('span', `Outros (${resto.length})`),
      valor: resto.reduce((s, x) => s + x.valor, 0),
      usd: resto.reduce((s, x) => s + (x.usd || 0), 0),
      tokens: resto.reduce((s, x) => s + (x.tokens || 0), 0),
    });
  }

  const svg = svgEl('svg', {
    viewBox: '0 0 180 180',
    class: 'n3b-cons-donut-svg',
    role: 'img',
    'aria-label': `${titulo}: ${fatias.length} fatias`,
  });
  svg.append(svgEl('circle', { cx: 90, cy: 90, r: 64, class: 'n3b-donut-trilha' }));

  const txtVal = svgEl('text', { x: 90, y: 88, class: 'n3b-donut-val' }, centroValor || (usarUsd ? (dolar(total) || 'US$ 0') : tokensCurto(total)));
  const txtSub = svgEl('text', { x: 90, y: 105, class: 'n3b-donut-sub' }, centroSub || (usarUsd ? 'no período' : 'tokens'));
  svg.append(txtVal, txtSub);

  const nosFatia = [];
  const nosLeg = [];
  let ang = 0;

  const destacar = (idx) => {
    for (let j = 0; j < nosFatia.length; j++) {
      const a = idx === j;
      nosFatia[j].classList.toggle('ativo', a);
      if (nosLeg[j]) nosLeg[j].classList.toggle('ativo', a);
    }
    if (idx >= 0 && fatias[idx]) {
      const f = fatias[idx];
      const pct = Math.round((f.valor * 100) / total);
      txtVal.textContent = usarUsd ? (dolar(f.valor) || 'US$ 0,00') : tokensCurto(f.valor);
      txtSub.textContent = `${pct}% · ${txt(f.rotuloTexto).slice(0, 18)}`;
    } else {
      txtVal.textContent = centroValor || (usarUsd ? (dolar(total) || 'US$ 0') : tokensCurto(total));
      txtSub.textContent = centroSub || (usarUsd ? 'no período' : 'tokens');
    }
  };

  for (let i = 0; i < fatias.length; i++) {
    const f = fatias[i];
    const frac = f.valor / total;
    const span = Math.max(1.5, frac * 360);
    const gap = fatias.length > 1 ? Math.min(2.2, span * 0.25) : 0;
    const pct = ((f.valor * 100) / total).toFixed(1).replace('.', ',');
    const p = svgEl('path', {
      d: caminhoArco(90, 90, 64, ang + gap / 2, ang + span - gap / 2),
      class: `n3b-donut-fatia n3b-cor-${i}`,
      tabindex: '0',
      'data-fatia': txt(f.id),
    }, svgEl('title', {}, `${f.rotuloTexto}: ${usarUsd ? (dolar(f.valor) || 'US$ 0,00') : tokensCurto(f.valor)} (${pct}%)`));
    const idx = i;
    p.addEventListener('mouseenter', () => destacar(idx));
    p.addEventListener('focus', () => destacar(idx));
    p.addEventListener('mouseleave', () => destacar(-1));
    p.addEventListener('blur', () => destacar(-1));
    nosFatia.push(p);
    svg.append(p);
    ang += span;

    const li = h('div.n3b-donut-leg-item', { tabindex: '0', 'data-fatia': txt(f.id) },
      h(`i.n3b-dot.n3b-cor-${i}`, { 'aria-hidden': 'true' }),
      h('span.n3b-donut-leg-nome', f.rotuloNo || txt(f.rotuloTexto)),
      h('span.n3b-donut-leg-num.num', usarUsd ? (dolar(f.valor) || 'US$ 0,00') : tokensCurto(f.valor)),
      h('span.n3b-donut-leg-pct.num', `${pct}%`));
    li.addEventListener('mouseenter', () => destacar(idx));
    li.addEventListener('focus', () => destacar(idx));
    li.addEventListener('mouseleave', () => destacar(-1));
    li.addEventListener('blur', () => destacar(-1));
    nosLeg.push(li);
  }

  return h('div.cartao.n3b-cartao.n3b-cons-card-graf', { 'data-grafico': 'distribuicao' },
    h('div.n3b-cartao-cab', h('strong', titulo), h('span.apoio', usarUsd ? 'por custo (US$)' : 'por tokens')),
    h('div.n3b-cons-donut-wrap',
      svg,
      h('div.n3b-donut-leg', nosLeg)));
}

/** Mini gráfico de barras SVG para histórico de semanas anteriores em Limites. */
export function graficoSemanasSvg(semanas) {
  const lista = (Array.isArray(semanas) ? semanas : []).slice().reverse();
  if (!lista.length) return null;
  const W = 360;
  const H = 84;
  const padL = 28;
  const padR = 8;
  const padT = 10;
  const padB = 22;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const passoX = plotW / lista.length;
  const larg = Math.max(8, Math.min(28, passoX * 0.62));
  const yDe = (pct) => padT + plotH - (Math.min(100, Math.max(0, pct)) / 100) * plotH;

  const svg = svgEl('svg', {
    viewBox: `0 0 ${W} ${H}`,
    class: 'n3b-cons-svg-sem',
    role: 'img',
    'aria-label': `Pico semanal nas últimas ${lista.length} semanas`,
  });
  svg.append(svgEl('line', { x1: padL, x2: W - padR, y1: yDe(80).toFixed(1), y2: yDe(80).toFixed(1), class: 'n3b-g-media' }));
  svg.append(svgEl('line', { x1: padL, x2: W - padR, y1: (padT + plotH).toFixed(1), y2: (padT + plotH).toFixed(1), class: 'n3b-g-eixo' }));
  svg.append(svgEl('text', { x: padL - 4, y: (yDe(80) + 3).toFixed(1), class: 'n3b-g-ytxt' }, '80%'));

  for (let i = 0; i < lista.length; i++) {
    const s = lista[i];
    const pico = Math.round(num(s.pico_uso_pct));
    const cx = padL + passoX * (i + 0.5);
    const by = yDe(pico);
    const bh = Math.max(2, padT + plotH - by);
    const tom = faixaUso(pico);
    const totTok = num(s.tokens_entrada) + num(s.tokens_saida);
    svg.append(svgEl('rect', {
      x: (cx - larg / 2).toFixed(1),
      y: by.toFixed(1),
      width: larg.toFixed(1),
      height: bh.toFixed(1),
      rx: 2,
      class: `n3b-g-barra n3b-g-sem-${tom}`,
    }, svgEl('title', {}, `${txt(s.grupo_cota)} · pico ${pico}%${totTok > 0 ? ` · ${tokensCurto(totTok)} tok` : ''}`)));
    svg.append(svgEl('text', { x: cx.toFixed(1), y: H - 6, class: 'n3b-g-xtxt' }, `${pico}%`));
  }
  return svg;
}

/** Barra horizontal SVG limpa (zero element.style) para rankings visuais em Conversas/Tarefas. */
function barraRankSvg(pct, classe = 'n3b-cor-0') {
  const p = Math.min(100, Math.max(1.5, num(pct)));
  return svgEl('svg', {
    viewBox: '0 0 100 8',
    preserveAspectRatio: 'none',
    class: 'n3b-rank-svg',
    'aria-hidden': 'true',
  },
    svgEl('rect', { x: 0, y: 0, width: 100, height: 8, rx: 4, class: 'n3b-rank-trilha' }),
    svgEl('rect', { x: 0, y: 0, width: p.toFixed(1), height: 8, rx: 4, class: `n3b-rank-fill ${classe}` }));
}

/** : o `gasto` sem a régua, para o texto curto não repetir o `%` que já tem coluna própria. */
const semRegua = (g) => (g && g.semanal_20x ? { ...g, semanal_20x: null } : g);
/** Bloco "% da semana de uma conta 20x" (equivalente, mesma régua para qualquer conta); some sem base. */
const blocoSemana20x = (p) => (p ? h('div.n3b-num.n3b-cons-kpi', { 'data-semana-20x': '1' }, h('strong.num', p), h('span.apoio', 'da semana de uma conta 20x (equivalente)')) : null);

const pctGrupo = (g, janela) => num(janela === '5h' ? g.uso_5h_pct : g.uso_semanal_pct);

export class VistaConsumo {
  constructor(raiz, opcoes = {}) {
    this.raiz = raiz;
    this.opcoes = opcoes && typeof opcoes === 'object' ? opcoes : {};
    this.aba = 'limites';
    this.janela = '7';
    this.agrupar = 'modelo';
    this.metricaDia = 'usd';
    this.dados = {};
    this.sit = {};
    garantirCss('consumo');
    const abas = ABAS_CONSUMO.filter(([id]) => id !== 'time' || souAdmin());
    const seg = segmentado('Partes do Consumo', abas, this.aba, (id) => this.definirSubvista(id));
    this.abas = { el: seg, marcar: (id) => { for (const b of seg.children) b.setAttribute('aria-checked', b.getAttribute('data-valor') === id ? 'true' : 'false'); } };
    this.corpo = h('div.n3b-corpo');
    limpar(raiz, h('div.n3b-vista.n3b-consumo',
      h('p.apoio.n3b-intro', 'Quanto cada conta de agente ainda tem nas janelas de 5 h e semanal, e onde os tokens e o gasto foram concentrados.'),
      h('div.n3b-barra', seg, botao('Atualizar consumo', { classe: 'pequeno fantasma', icone: 'recarregar' }, () => this.carregar(true))),
      this.corpo));
    const zerar = () => { this.fecharGavetaConversa(); this.dados = {}; this.sit = {}; limpar(this.corpo); if (vistaVisivel(this.raiz)) this.render(); };
    ouvir('area-trocada', zerar);
    ouvir('estado-limpo', () => { this.fecharGavetaConversa(); this.dados = {}; this.sit = {}; limpar(this.corpo); });
  }

  definirSubvista(id) {
    this.fecharGavetaConversa();
    if (!ABAS_CONSUMO.some(([x]) => x === id) || (id === 'time' && !souAdmin())) id = 'limites';
    this.aba = id;
    this.abas.marcar(id);
    this.render();
  }

  chave() {
    if (this.aba === 'limites') return 'limites';
    if (this.aba === 'conversas') return 'conversas';
    return `${this.aba}:${this.janela}:${this.agrupar}`;
  }

  async carregar(forcar = false) {
    if (!estado.eu) return;
    const k = this.chave();
    if (!forcar && (this.sit[k] === 'ok' || this.sit[k] === 'carregando')) return;
    this.sit[k] = 'carregando';
    this.render();
    const ger = estado.geracaoArea;
    try {
      let r;
      if (this.aba === 'limites') r = await pegar(`/api/v1/agentes/limites${qs({ escopo: 'minhas', incluir_esperas: '1' })}`, sinalAreaAtual());
      else if (this.aba === 'conversas') r = await pegar(`/api/orq/gasto${qs({ area: estado.areaAtiva })}`, sinalAreaAtual());
      else r = await pegar(`/api/v1/config/agentes/consumo${qs({ ...periodo(this.janela), agrupar: this.agrupar, escopo: this.aba === 'time' ? 'instalacao' : 'minha' })}`, sinalAreaAtual());
      if (ger !== estado.geracaoArea) return;
      this.dados[k] = r.dados || {};
      this.sit[k] = 'ok';
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      this.dados[k] = e;
      this.sit[k] = 'erro';
    }
    this.render();
  }

  render() {
    const k = this.chave();
    if (!this.sit[k]) { this.carregar(); return; }
    if (this.sit[k] === 'carregando') { limpar(this.corpo, carregando(3)); return; }
    if (this.sit[k] === 'erro') { limpar(this.corpo, blocoErroN3b(this.dados[k], () => this.carregar(true), 'ver o consumo')); return; }
    const d = this.dados[k];
    if (this.aba === 'limites') limpar(this.corpo, this.renderLimites(d));
    else if (this.aba === 'conversas') limpar(this.corpo, this.renderConversas(d));
    else limpar(this.corpo, this.renderTokens(d));
  }

  renderLimites(d) {
    const contas = listaDe(d, 'contas');
    const resumo = listaDe(d, 'resumo_por_grupo');
    const resumoPorProv = [];
    const mapaProv = new Map();
    for (const g of resumo) {
      const p = txt(g.provedor, 'outro');
      let ent = mapaProv.get(p);
      if (!ent) {
        ent = { provedor: p, grupos: [] };
        mapaProv.set(p, ent);
        resumoPorProv.push(ent);
      }
      ent.grupos.push(g);
    }
    const esperas = num(d.esperas_ativas_qtd);
    if (!contas.length) {
      return h('div.n3b-vazio', h('h2', 'Nenhuma conta de agente ligada'), h('p.apoio', 'Ligue uma conta de agente pra ver os limites aqui.'),
        typeof this.opcoes.aoLigarConta === 'function' ? botao('Ligar uma conta', { classe: 'pequeno' }, () => this.opcoes.aoLigarConta()) : null);
    }

    // KPIs consolidados de capacidade
    let totalGrupos = 0;
    let gruposLivres = 0;
    let somaUsoSem = 0;
    let qtdSem = 0;
    for (const c of contas) {
      for (const g of listaDe(c, 'grupos')) {
        totalGrupos += 1;
        if (g.livre !== false) gruposLivres += 1;
        if (g.uso_semanal_pct != null) {
          somaUsoSem += num(g.uso_semanal_pct);
          qtdSem += 1;
        }
      }
    }
    const mediaUsoSem = qtdSem > 0 ? Math.round(somaUsoSem / qtdSem) : 0;
    const livresPct = totalGrupos > 0 ? Math.round((gruposLivres * 100) / totalGrupos) : 100;

    return h('div.n3b-corpo',
      h('div.n3b-cons-kpis',
        h('div.cartao.n3b-cons-kpi-card',
          anelUsoSvg(livresPct, {
            rotulo: `${gruposLivres} de ${totalGrupos} cotas livres`,
            classe: livresPct === 0 ? 'critico' : livresPct < 50 ? 'atencao' : 'ok',
            textoCentro: `${gruposLivres}/${totalGrupos}`,
          }),
          h('div.n3b-cons-kpi-info',
            h('span.n3b-cons-kpi-rot', 'Cotas livres'),
            h('strong.num', `${livresPct}%`),
            h('span.apoio', `${contas.length} conta${contas.length > 1 ? 's' : ''} monitorada${contas.length > 1 ? 's' : ''}`))),
        h('div.cartao.n3b-cons-kpi-card',
          anelUsoSvg(mediaUsoSem, { rotulo: `Uso semanal médio ${mediaUsoSem}%` }),
          h('div.n3b-cons-kpi-info',
            h('span.n3b-cons-kpi-rot', 'Uso semanal médio'),
            h('strong.num', `${mediaUsoSem}%`),
            h('span.apoio', `${Math.max(0, 100 - mediaUsoSem)}% de folga média`))),
        h('div.cartao.n3b-cons-kpi-card',
          h('div.n3b-cons-kpi-info',
            h('span.n3b-cons-kpi-rot', 'Fila por cota'),
            h('strong.num', String(esperas)),
            h('span.apoio', esperas > 0 ? 'aguardando renovação' : 'nenhum pedido barrado')))),
      resumoPorProv.length ? h('div.n3b-grade.n3b-cons-resumo', resumoPorProv.map((pr) => h('div.cartao.n3b-cartao',
        { 'data-grupo': pr.grupos.map((g) => `${txt(g.provedor)}:${txt(g.grupo_cota)}`).join(',') },
        h('div.n3b-cartao-cab', comSimbolo(pr.provedor, h('strong', pr.provedor))),
        h('div.n3b-cons-grupos', pr.grupos.map((g) => {
          const liv = num(g.contas_livres);
          const tot = num(g.contas_total);
          const menor = g.menor_uso_pct != null ? Math.round(num(g.menor_uso_pct)) : null;
          return h('div.n3b-cons-grupo.n3b-cons-grupo-res',
            { 'data-grupo': `${txt(g.provedor)}:${txt(g.grupo_cota)}` },
            h('div.n3b-cons-grupo-res-l',
              h('strong', txt(g.grupo_cota)),
              h('span.apoio', `${liv}/${tot} livres${menor != null ? ` · menor uso ${menor}%` : ''}`),
              liv === 0 && g.proxima_volta_em ? h('span.apoio', `próxima volta ${quando(g.proxima_volta_em)}`) : null));
        }))))) : null,
      esperas ? h('div.n3b-faixa.vez', `${esperas} pedido${esperas > 1 ? 's' : ''} esperando a cota voltar.`) : null,
      h('div.n3b-lista', contas.map((c) => {
        const sems = listaDe(c, 'semanas_anteriores');
        const gruposConta = listaDe(c, 'grupos');
        return h('article.cartao.n3b-cartao.n3b-cons-conta', { 'data-conta': txt(c.conta_id) },
          h('div.n3b-cartao-cab',
            h('strong', T(ler(c, 'apelido', 'conta_id'))),
            comSimbolo(txt(c.provedor), h('span.selo', txt(c.provedor))),
            h('span.selo', txt(c.escopo) === 'time' ? 'do time' : 'pessoal'),
            txt(c.estado_conta) && txt(c.estado_conta) !== 'ativa' ? h('span.selo.erro', txt(c.estado_conta).replace(/_/g, ' ')) : null),
          gruposConta.length ? h('div.n3b-cons-grupos', gruposConta.map((g) => {
            const dest = txt(g.destaque_sobra);
            const sobraAtual = g.sobra_atual_pct != null ? Math.round(num(g.sobra_atual_pct)) : null;
            const sobraPrev = g.sobra_prevista_pct != null ? Math.round(num(g.sobra_prevista_pct)) : null;
            const ritmo = g.ritmo_pct != null ? Math.round(num(g.ritmo_pct)) : null;
            const ritmoTom = ritmo == null ? '' : ritmo >= 115 ? '.erro' : ritmo >= 95 ? '.aviso' : '.ok';
            return h('div.n3b-cons-grupo', { 'data-grupo': txt(g.grupo_cota), 'data-destaque-sobra': dest || undefined },
              h('div.n3b-meta', h('strong', txt(g.grupo_cota)), g.livre === false ? h('span.selo.erro', 'no limite') : h('span.selo.ok', 'livre'),
                g.volta_efetiva_em ? h('span', `volta ${quando(g.volta_efetiva_em)}`) : null,
                ritmo != null ? h(`span.selo${ritmoTom}`, `ritmo ${ritmo}%`) : null,
                dest === 'agora' && sobraAtual != null ? h('span.selo.aviso', `renova em 24 h com ${sobraAtual}% sem usar`) : null,
                dest === 'logo' && sobraAtual != null ? h('span.selo', `renova em 72 h com ${sobraAtual}% sem usar`) : null),
              ...[['5h', 'Janela de 5 h', g.volta_5h_em], ['semanal', 'Semana', g.volta_semanal_em]].map(([j, rot, volta]) => {
                const p = pctGrupo(g, j);
                return h('div.n3b-cons-barra',
                  h('span.n3b-cons-rot', rot),
                  barra(p, 100, `${rot}: ${Math.round(p)}% usado`, faixaUso(p) === 'normal' ? '' : faixaUso(p)),
                  h('span.num', `${Math.round(p)}%`),
                  volta ? h('span.apoio', `zera ${quando(volta)}`) : null);
              }),
              (g.volta_semanal_em && (g.previsao_fim_em || sobraAtual != null))
                ? h('details.n3b-cons-det',
                  h('summary.apoio', 'Previsão e sobra'),
                  h('div.n3b-meta',
                    h('span.apoio', g.previsao_fim_em ? `Previsão de fim: ${quando(g.previsao_fim_em)}` : 'Previsão: não acaba antes'),
                    sobraAtual != null ? h('span.apoio', sobraPrev != null ? `Sobra na renovação: ${sobraAtual}% agora (${sobraPrev}% prevista)` : `Sobra na renovação: ${sobraAtual}%`) : null))
                : null);
          })) : null,
          sems.length ? h('details.n3b-cons-semanas',
            h('summary.apoio', `Semanas anteriores (${sems.length})`),
            graficoSemanasSvg(sems),
            h('div.n3b-lista-compacta', sems.map((s) => {
              const totTok = num(s.tokens_entrada) + num(s.tokens_saida);
              return h('div.n3b-meta',
                h('span', txt(s.grupo_cota)),
                h('span.apoio', `até ${quando(s.semana_fim)}`),
                h('span.num', `pico ${Math.round(num(s.pico_uso_pct))}%`),
                totTok > 0 ? h('span.apoio', `${tokensCurto(totTok)} tokens`) : null);
            }))) : null);
      })),
      d.atualizado_em ? h('p.apoio', `Medido ${quando(d.atualizado_em)}.`) : null);
  }

  renderTokens(d) {
    const linhas = listaDe(d, 'linhas');
    const porDiaAsc = listaDe(d, 'por_dia').slice().sort((a, b) => txt(a.dia).localeCompare(txt(b.dia)));
    const porDia = porDiaAsc.slice().reverse();
    const t = d.total || {};
    const custoApi = custoTotal(d.custos);
    const custo = custoTotal(d.custos, t);
    const totTok = somaTok(t);
    const hitTotal = taxaCachePct(t);
    const mediaDiaUsd = custo != null && porDiaAsc.length > 0 ? custo / porDiaAsc.length : null;
    const tokPorChamada = num(t.turnos) > 0 ? Math.round(totTok / num(t.turnos)) : 0;
    const maxDiaUsd = Math.max(0, ...porDia.map((x) => custoLinhaUsd(x) || 0));
    const maxDiaTok = Math.max(0, ...porDia.map((x) => somaTok(x)));

    // Se a métrica escolhida é US$ mas nenhum dia tem custo, mostra Tokens por padrão na visual
    const metricaEf = this.metricaDia === 'usd' && maxDiaUsd <= 0 && maxDiaTok > 0 ? 'tokens' : this.metricaDia;

    // Cartão interativo de evolução diária
    let cardDiario = null;
    if (porDiaAsc.length) {
      const ultimoDia = porDiaAsc[porDiaAsc.length - 1];
      const elInspetor = h('div.n3b-cons-inspetor');
      const atualizarInspetor = (dia) => {
        const tokD = somaTok(dia);
        const usdD = custoLinhaUsd(dia);
        const hitD = taxaCachePct(dia);
        limpar(elInspetor,
          h('strong.mono', txt(dia.dia)),
          usdD != null ? h('span.selo', dolar(usdD) || 'US$ 0,00') : null,
          h('span.apoio', `${tokensCurto(tokD)} tokens`),
          h('span.apoio', `${num(dia.turnos)} chamadas`),
          hitD != null ? h('span.apoio', `cache ${hitD}%`) : null);
      };
      atualizarInspetor(ultimoDia);
      const segMet = segmentado('Métrica do gráfico diário', METRICAS_DIA, metricaEf, (m) => {
        this.metricaDia = m;
        this.render();
      });
      const svgDia = graficoDiarioSvg(porDiaAsc, { metrica: metricaEf, aoFocar: atualizarInspetor });
      const legDia = metricaEf === 'tokens'
        ? h('div.n3b-cons-comp-leg',
          h('span.n3b-cons-leg-item', h('i.n3b-dot.n3b-g-barra-base', { 'aria-hidden': 'true' }), h('span', 'Entrada + saída')),
          h('span.n3b-cons-leg-item', h('i.n3b-dot.n3b-g-barra-cg', { 'aria-hidden': 'true' }), h('span', 'Cache escrito')),
          h('span.n3b-cons-leg-item', h('i.n3b-dot.n3b-g-barra-cl', { 'aria-hidden': 'true' }), h('span', 'Cache lido')),
          porDiaAsc.length >= 2 ? h('span.n3b-cons-leg-item.apoio', '--- Média do período') : null)
        : (porDiaAsc.length >= 2 ? h('div.n3b-cons-comp-leg', h('span.n3b-cons-leg-item.apoio', '--- Média do período · ponto destaca o pico')) : null);

      cardDiario = h('section.cartao.n3b-cartao.n3b-cons-card-graf', { 'data-grafico': 'evolucao-diaria' },
        h('div.n3b-cartao-cab',
          h('strong', 'Evolução diária'),
          segMet),
        elInspetor,
        svgDia,
        legDia);
    }

    // Donut de distribuição + composição de tokens
    const rotuloGrupo = (AGRUPAR.find(([id]) => id === this.agrupar) || [, ''])[1];
    const usarUsdDonut = linhas.some((l) => (custoLinhaUsd(l) || 0) > 0);
    const itensDonut = linhas.map((l) => {
      const ch = txt(l.chave);
      const usdL = custoLinhaUsd(l) || 0;
      const tokL = somaTok(l);
      const rotTxt = this.agrupar === 'funcionario' && ch
        ? `@${ch.replace(/^@/, '')}`
        : this.agrupar === 'origem'
          ? rotuloOrigemTexto(ch)
          : txt(ch, '—');
      const rotNo = this.agrupar === 'funcionario' && ch
        ? h('span.n3b-chip', avatarDe(ch, 'livre', 'pp'), h('span.mono', `@${ch.replace(/^@/, '')}`))
        : this.agrupar === 'provedor' && ch
          ? comSimbolo(ch, T(ch))
          : this.agrupar === 'origem'
            ? rotuloOrigem(ch)
            : T(ch, '—');
      return { id: ch, rotuloTexto: rotTxt, rotuloNo: rotNo, valor: usarUsdDonut ? usdL : tokL, usd: usdL, tokens: tokL };
    });
    const cardDonut = graficoDonutSvg(itensDonut, {
      titulo: `Distribuição · ${rotuloGrupo}`,
      centroValor: usarUsdDonut && custo != null ? (dolar(custo) || 'US$ 0,00') : tokensCurto(totTok),
      centroSub: `${this.janela} dias`,
      usarUsd: usarUsdDonut,
    });
    const compBloco = barraComposicaoTokens(t);

    return h('div.n3b-corpo',
      h('div.n3b-barra',
        segmentado('Janela', JANELAS, this.janela, (j) => { this.janela = j; this.render(); }),
        segmentado('Agrupar', AGRUPAR, this.agrupar, (a) => { this.agrupar = a; this.render(); })),
      h('div.n3b-resumo-scripts.n3b-cons-tot',
        custo != null ? h('div.n3b-num.n3b-cons-kpi',
          h('strong.num', dolar(custo) || 'US$ 0,00'),
          h('span.apoio', custoApi != null ? 'custo (chave de API)' : 'valor estimado (API)'),
          mediaDiaUsd != null ? h('span.n3b-cons-sub', `${dolar(mediaDiaUsd) || 'US$ 0,00'}/dia`) : null) : null,
        custo != null && d.semanal_20x && num(d.semanal_20x.usd) > 0 ? blocoSemana20x(pctSemana((custo / num(d.semanal_20x.usd)) * 100)) : null,
        h('div.n3b-num.n3b-cons-kpi',
          h('strong.num', tokensCurto(totTok)),
          h('span.apoio', 'tokens'),
          tokPorChamada > 0 ? h('span.n3b-cons-sub', `${tokensCurto(tokPorChamada)}/chamada`) : null),
        hitTotal != null ? h('div.n3b-num.n3b-cons-kpi',
          h('strong.num', `${hitTotal}%`),
          h('span.apoio', 'cache hit')) : null,
        h('div.n3b-num.n3b-cons-kpi', h('strong.num', String(num(t.turnos))), h('span.apoio', 'chamadas')),
        h('p.apoio.n3b-resumo-frase', `${txt(d.de)} a ${txt(d.ate)} (UTC)${this.aba === 'time' ? ' · toda a instalação' : ' · só tuas'}`)),
      (cardDiario || cardDonut) ? h('div.n3b-cons-graficos',
        cardDiario,
        cardDonut) : null,
      compBloco ? h('div.cartao.n3b-cartao', compBloco) : null,
      linhas.length ? h('div.n3b-tabela-wrap.n3b-cons-tab-wrap', h('table.n3b-tabela.n3b-cons-tab-cards',
        h('thead', h('tr',
          h('th', rotuloGrupo.replace('Por ', '')),
          h('th.num', 'Tokens'),
          h('th.num', 'Cache escrito'),
          h('th.num', 'Cache lido'),
          h('th.num', 'Chamadas'),
          h('th.num', 'US$'),
          h('th.n3b-col-autor', 'Participação'),
          h('th.num', 'Conversas'))),
        h('tbody', linhas.map((l) => {
          const tok = somaTok(l);
          const ch = txt(l.chave);
          const usdL = custoLinhaUsd(l);
          const celChave = this.agrupar === 'funcionario' && ch
            ? h('span.n3b-chip', avatarDe(ch, 'livre', 'pp'), h('span.mono', `@${ch.replace(/^@/, '')}`))
            : this.agrupar === 'provedor' && ch
              ? comSimbolo(ch, T(ch))
              : this.agrupar === 'origem'
                ? rotuloOrigem(ch)
                : T(ch, '—');
          return h('tr', { 'data-chave': ch },
            h('td.n3b-td-princ', { 'data-label': rotuloGrupo.replace('Por ', '') }, celChave),
            h('td.num', { 'data-label': 'Tokens' }, tokensCurto(tok)),
            h('td.num', { 'data-label': 'Cache escrito' }, tokensCurto(num(l.tokens_cache_gravada))),
            h('td.num', { 'data-label': 'Cache lido' }, tokensCurto(num(l.tokens_cache_lida))),
            h('td.num', { 'data-label': 'Chamadas' }, String(num(l.turnos))),
            h('td.num', { 'data-label': 'US$' }, usdL != null ? (dolar(usdL) || 'US$ 0,00') : '—'),
            h('td.n3b-col-autor', { 'data-label': 'Participação' }, barra(num(l.participacao_pct), 100, `${num(l.participacao_pct)}%`)),
            h('td.num', { 'data-label': 'Conversas' }, String(num(l.sessoes))));
        })))) : h('div.n3b-vazio', h('h2', 'Sem consumo nesta janela'), h('p.apoio', 'Nenhum turno de agente registrado no período.')),
      porDia.length ? h('details.cartao.n3b-cartao.n3b-cons-det',
        h('summary', `Por dia (${porDia.length})`),
        h('div.n3b-tabela-wrap.n3b-cons-tab-wrap', h('table.n3b-tabela.n3b-cons-tab-cards',
          h('thead', h('tr',
            h('th', 'Dia'),
            h('th.num', 'Tokens'),
            h('th.num', 'Cache escrito'),
            h('th.num', 'Cache lido'),
            h('th.num', 'Chamadas'),
            h('th.n3b-col-autor', 'Volume'),
            h('th.num', 'US$'))),
          h('tbody', porDia.map((dia) => {
            const tokD = somaTok(dia);
            const usdD = custoLinhaUsd(dia);
            const relDia = maxDiaUsd > 0 && usdD != null
              ? Math.round((usdD * 100) / maxDiaUsd)
              : maxDiaTok > 0
                ? Math.round((tokD * 100) / maxDiaTok)
                : 0;
            return h('tr', { 'data-dia': txt(dia.dia) },
              h('td.mono.n3b-td-princ', { 'data-label': 'Dia' }, txt(dia.dia)),
              h('td.num', { 'data-label': 'Tokens' }, tokensCurto(tokD)),
              h('td.num', { 'data-label': 'Cache escrito' }, tokensCurto(num(dia.tokens_cache_gravada))),
              h('td.num', { 'data-label': 'Cache lido' }, tokensCurto(num(dia.tokens_cache_lida))),
              h('td.num', { 'data-label': 'Chamadas' }, String(num(dia.turnos))),
              h('td.n3b-col-autor', { 'data-label': 'Volume' }, barra(relDia, 100, `${relDia}%`)),
              h('td.num', { 'data-label': 'US$' }, usdD != null ? (dolar(usdD) || 'US$ 0,00') : '—'));
          }))))) : null);
  }

  abrirGavetaConversa(p, base) {
    this.fecharGavetaConversa();
    const origem = typeof document !== 'undefined' ? document.activeElement : null;
    const g = p.gasto || {};
    const usd = num(g.custo_usd) > 0 ? num(g.custo_usd) : (num(g.custo_micros) > 0 ? num(g.custo_micros) / 1e6 : null);
    const pct20x = base ? pctSemanaDe(g, base) : null;
    const modelos = listaDe(p, 'por_modelo');
    const comp = barraComposicaoTokens(g);
    const fechar = () => this.fecharGavetaConversa();
    const fundo = h('div.n3b-cons-gaveta-fundo', { 'data-gaveta-conversa': txt(p.sessao) });
    fundo.addEventListener('click', (ev) => { if (ev.target === fundo) fechar(); });
    const painel = h('aside.n3b-cons-gaveta', { role: 'dialog', 'aria-modal': 'true', tabindex: '-1', 'aria-label': `Detalhe de ${txt(p.titulo, `conversa #${txt(p.sessao)}`)}` },
      h('div.n3b-cartao-cab',
        h('strong', txt(p.titulo, `conversa #${txt(p.sessao)}`)),
        botao('Fechar', { classe: 'pequeno fantasma', 'data-acao': 'fechar-gaveta' }, fechar)),
      h('div.n3b-meta',
        comSimbolo(txt(p.agente), rotuloCurto(p.agente, p.modelo)),
        p.origem ? h('span.selo', rotuloOrigem(p.origem)) : null,
        num(p.delegados_sessoes) > 0 ? h('span.apoio', `+${num(p.delegados_sessoes)} subchat${num(p.delegados_sessoes) > 1 ? 's' : ''}`) : null),
      h('div.n3b-resumo-scripts.n3b-cons-gaveta-nums',
        usd != null ? h('div.n3b-num', h('strong.num', dolar(usd) || 'US$ 0,00'), h('span.apoio', txt(g.origem_custo) === 'informado' ? 'custo informado' : 'valor estimado (API)')) : null,
        pct20x ? h('div.n3b-num', h('strong.num', pct20x), h('span.apoio', 'da semana 20x')) : null,
        h('div.n3b-num', h('strong.num', String(num(g.turnos))), h('span.apoio', 'chamadas')),
        h('div.n3b-num', h('strong.num', tokensCurto(num(g.tokens_entrada))), h('span.apoio', 'entrada')),
        h('div.n3b-num', h('strong.num', tokensCurto(num(g.tokens_saida))), h('span.apoio', 'saída')),
        h('div.n3b-num', h('strong.num', tokensCurto(num(g.tokens_cache_gravada))), h('span.apoio', 'cache escrito')),
        h('div.n3b-num', h('strong.num', tokensCurto(num(g.tokens_cache_lida))), h('span.apoio', 'cache lido')),
        h('div.n3b-num', h('strong.num', tokensCurto(num(g.tokens_total))), h('span.apoio', 'total de tokens'))),
      comp,
      modelos.length ? h('section.n3b-sec',
        h('h3', 'Por modelo'),
        h('ul.orq-mini-lista', modelos.map((m) => h('li', h('span.mono', txt(m.modelo)), h('span', textoGastoCurto(m) || '—'))))) : null,
      h('div.n3b-barra',
        botao('Abrir no chat', { classe: 'pequeno' }, () => { fechar(); abrirConversa(p.sessao); }),
        botao('Fechar', { classe: 'pequeno fantasma' }, fechar)));
    const focaveis = () => {
      const saida = [];
      for (const tag of ['button', 'a', 'input', 'select', 'textarea', '[tabindex]']) {
        for (const el of painel.querySelectorAll(tag)) {
          if (el.disabled || el.hidden || el.getAttribute('tabindex') === '-1') continue;
          if (tag === 'a' && !el.hasAttribute('href')) continue;
          if (!saida.includes(el)) saida.push(el);
        }
      }
      return saida;
    };
    const onKey = (ev) => {
      if (ev.key === 'Escape') {
        ev.preventDefault();
        fechar();
        return;
      }
      if (ev.key !== 'Tab') return;
      const lista = focaveis();
      if (!lista.length) {
        ev.preventDefault();
        if (typeof painel.focus === 'function') painel.focus();
        return;
      }
      const primeiro = lista[0];
      const ultimo = lista[lista.length - 1];
      const ativo = typeof document !== 'undefined' ? document.activeElement : null;
      if (ev.shiftKey) {
        if (ativo === primeiro || !painel.contains(ativo)) {
          ev.preventDefault();
          ultimo.focus();
        }
      } else if (ativo === ultimo || !painel.contains(ativo)) {
        ev.preventDefault();
        primeiro.focus();
      }
    };
    if (typeof addEventListener === 'function') addEventListener('keydown', onKey);
    fundo.append(painel);
    this.raiz.append(fundo);
    this._gaveta = { fundo, onKey, origem };
    const ini = focaveis()[0] || painel;
    if (ini && typeof ini.focus === 'function') ini.focus();
  }

  fecharGavetaConversa() {
    if (!this._gaveta) return;
    const { fundo, onKey, origem } = this._gaveta;
    if (typeof removeEventListener === 'function') removeEventListener('keydown', onKey);
    if (fundo && fundo.parentNode) fundo.remove();
    this._gaveta = null;
    if (origem && origem.isConnected && typeof origem.focus === 'function') origem.focus();
  }

  renderConversas(d) {
    const todosPedidos = listaDe(d, 'por_pedido')
      .slice()
      .sort((a, b) => (num(b.gasto && b.gasto.custo_micros) - num(a.gasto && a.gasto.custo_micros))
        || (num(b.gasto && b.gasto.tokens_total) - num(a.gasto && a.gasto.tokens_total)));
    const pedidos = todosPedidos.slice(0, 25);
    const modelos = listaDe(d, 'por_modelo');
    const tarefas = listaDe(d, 'por_tarefa').slice(0, 8);
    const base = d.semanal_20x && num(d.semanal_20x.usd) > 0 ? d.semanal_20x : null;
    const temBase = Boolean(base);
    const hitArea = taxaCachePct(d.total);

    // Gráfico de rosca por modelo nesta área
    const usarUsdMod = modelos.some((m) => (custoLinhaUsd(m) || 0) > 0);
    const cardModelos = modelos.length ? graficoDonutSvg(modelos.map((m) => ({
      id: txt(m.modelo),
      rotuloTexto: txt(m.modelo, '—'),
      rotuloNo: comSimbolo(txt(m.agente), rotuloCurto(m.agente, m.modelo)),
      valor: usarUsdMod ? (custoLinhaUsd(m) || 0) : somaTok(m),
      usd: custoLinhaUsd(m) || 0,
      tokens: somaTok(m),
    })), {
      titulo: 'Por modelo na área',
      centroSub: `${modelos.length} modelo${modelos.length > 1 ? 's' : ''}`,
      usarUsd: usarUsdMod,
    }) : null;

    // Ranking unificado clicável (sem duplicar top 8 e tabela abaixo)
    const usarUsdConv = pedidos.some((p) => (custoLinhaUsd(p.gasto) || 0) > 0);
    const maxConv = Math.max(1, ...pedidos.map((p) => (usarUsdConv ? (custoLinhaUsd(p.gasto) || 0) : somaTok(p.gasto))));

    // Ranking visual de tarefas (quando a API trouxer por_tarefa)
    const usarUsdTar = tarefas.some((t) => (custoLinhaUsd(t.gasto) || 0) > 0);
    const maxTar = Math.max(1, ...tarefas.map((t) => (usarUsdTar ? (custoLinhaUsd(t.gasto) || 0) : somaTok(t.gasto))));
    const cardTarefas = tarefas.length ? h('section.cartao.n3b-cartao.n3b-cons-card-graf', { 'data-grafico': 'top-tarefas' },
      h('div.n3b-cartao-cab', h('strong', 'Tarefas que mais gastaram'), h('span.apoio', `${tarefas.length} tarefa${tarefas.length > 1 ? 's' : ''}`)),
      h('div.n3b-rank-lista', tarefas.map((tar, idx) => {
        const g = tar.gasto || {};
        const val = usarUsdTar ? (custoLinhaUsd(g) || 0) : somaTok(g);
        const pct = (val * 100) / maxTar;
        return h('div.n3b-rank-item.estatico',
          h('div.n3b-rank-topo',
            h('span.n3b-rank-tit', txt(tar.titulo, txt(tar.tarefa_id))),
            h('span.n3b-rank-val.num', textoGastoCurto(semRegua(g)) || '—')),
          barraRankSvg(pct, `n3b-cor-${idx % 6}`));
      }))) : null;

    return h('div.n3b-corpo',
      h('div.n3b-resumo-scripts.n3b-cons-tot',
        h('div.n3b-num.n3b-cons-kpi', h('strong.num', textoGastoCurto(semRegua(d.total)) || '0 tok'), h('span.apoio', 'nesta área')),
        blocoSemana20x(pctSemanaDe(d.total, d.semanal_20x || (d.total && d.total.semanal_20x))),
        todosPedidos.length ? h('div.n3b-num.n3b-cons-kpi', h('strong.num', String(todosPedidos.length)), h('span.apoio', 'conversas')) : null,
        hitArea != null ? h('div.n3b-num.n3b-cons-kpi', h('strong.num', `${hitArea}%`), h('span.apoio', 'cache hit')) : null),
      (cardModelos || cardTarefas) ? h('div.n3b-cons-graficos', cardModelos, cardTarefas) : null,
      h('section.n3b-sec', { 'data-grafico': 'top-conversas' },
        h('div.n3b-cartao-cab', h('h2', 'Conversas que mais gastaram'), h('span.apoio', 'clique para inspecionar')),
        pedidos.length ? h('div.n3b-tabela-wrap.n3b-cons-tab-wrap', h('table.n3b-tabela.n3b-cons-tab-cards',
          h('thead', h('tr', h('th', 'Conversa'), h('th.n3b-col-autor', 'Agente'), h('th.num', 'Gasto'),
            temBase ? h('th.num', { title: 'Custo ÷ semana de uma conta Claude Max 20x (equivalente, mesma régua para qualquer conta)' }, 'Semana 20x') : null)),
          h('tbody', pedidos.map((p, idx) => {
            const val = usarUsdConv ? (custoLinhaUsd(p.gasto) || 0) : somaTok(p.gasto);
            const pct = (val * 100) / maxConv;
            const btn = h('button.n3b-link-conv', { type: 'button', 'data-abrir-gaveta': txt(p.sessao), 'data-rank-sessao': txt(p.sessao) }, txt(p.titulo, `conversa #${txt(p.sessao)}`));
            btn.addEventListener('click', () => this.abrirGavetaConversa(p, base));
            return h('tr', { 'data-sessao': txt(p.sessao) },
              h('td.n3b-td-princ', { 'data-label': 'Conversa' },
                h('div.n3b-cons-conv-cel',
                  h('div.n3b-cons-conv-tit', btn, p.origem && p.origem !== 'chat' ? h('span.selo.n3b-cons-orig', rotuloOrigem(p.origem)) : null),
                  barraRankSvg(pct, `n3b-cor-${idx % 6}`))),
              h('td.n3b-col-autor', { 'data-label': 'Agente' }, comSimbolo(txt(p.agente), rotuloCurto(p.agente, p.modelo))),
              h('td.num', { 'data-label': 'Gasto' }, textoGastoCurto(semRegua(p.gasto)) || '—'),
              temBase ? h('td.num', { 'data-label': 'Semana 20x', 'data-semana-20x': '1' }, pctSemanaDe(p.gasto, base) || '—') : null);
          })))) : h('p.apoio', 'Nenhuma conversa com gasto registrado nesta área.')));
  }
}

export { enc };

/**
 * Monta o Consumo dentro de `raiz` (a seção da Config, N4 W-69) e já carrega a aba pedida.
 * opcoes: { aba: 'limites'|'tokens'|'conversas'|'time', aoLigarConta: () => void }.
 * Devolve o controle: { render(), definirSubvista(aba), carregar(forcar) }.
 */
export function montarConsumo(raiz, opcoes = {}) {
  const v = new VistaConsumo(raiz, opcoes);
  v.definirSubvista(opcoes && opcoes.aba ? opcoes.aba : 'limites');
  return v;
}
