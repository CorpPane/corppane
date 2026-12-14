// Máquinas N3-B (absorve o Monitor VPS, D13; destino Conexões › Máquinas): histórico de 7 dias
// de CPU, RAM, disco e rede por máquina, em SVG (createElementNS + atributos; zero style).
// Rota que falta: GET /api/v1/nos/{no}/metricas?janela=7d (ROTAS-FALTANDO-N3B.md).

import { garantirCss, listaDe, num, paraMs, pegar, enc, ehFaltando, h, limpar, txt } from './n3b-base.js';

const SVG = 'http://www.w3.org/2000/svg';
const s = (tag, attrs = {}) => {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null) el.setAttribute(k, String(v));
  return el;
};

export const SERIES = [
  ['cpu', 'CPU', ['cpu_pct', 'cpu'], '%'],
  ['ram', 'RAM', ['ram_pct', 'memoria_pct', 'ram'], '%'],
  ['disco', 'Disco', ['disco_pct', 'disco'], '%'],
  ['rede', 'Rede', ['rede_bps', 'rede'], 'B/s'],
];

/** Normaliza pontos ({em, cpu_pct, ...}) e soma rx+tx da rede quando vier separado. */
export function pontosDe(dados) {
  return listaDe(dados, 'pontos', 'amostras', 'metricas').map((p) => {
    const o = { em: paraMs(p.em ?? p.quando ?? p.ts) };
    for (const [id, , chaves] of SERIES) {
      const k = chaves.find((c) => p[c] != null);
      o[id] = k ? num(p[k]) : null;
    }
    if (o.rede == null && (p.rede_rx_bps != null || p.rede_tx_bps != null)) o.rede = num(p.rede_rx_bps) + num(p.rede_tx_bps);
    return o;
  }).filter((p) => Number.isFinite(p.em)).sort((a, b) => a.em - b.em);
}

export function resumoSerie(pts, id) {
  const v = pts.map((p) => p[id]).filter((x) => x != null && Number.isFinite(x));
  if (!v.length) return null;
  return { min: Math.min(...v), max: Math.max(...v), media: v.reduce((a, b) => a + b, 0) / v.length, atual: v[v.length - 1] };
}

const fmt = (v, un) => (un === '%' ? `${Math.round(v)}%` : v >= 1e6 ? `${(v / 1e6).toFixed(1)} MB/s` : v >= 1e3 ? `${(v / 1e3).toFixed(0)} kB/s` : `${Math.round(v)} B/s`);

/** Linha da série em SVG 300×64 com faixa de 80% marcada nas séries em porcentagem. */
export function grafico(pts, id, rot, un) {
  const W = 300;
  const H = 64;
  const v = pts.filter((p) => p[id] != null);
  const r = resumoSerie(pts, id);
  const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, class: 'n3b-spark', role: 'img', 'aria-label': r ? `${rot} em 7 dias: média ${fmt(r.media, un)}, pico ${fmt(r.max, un)}` : `${rot}: sem dados` });
  if (v.length > 1) {
    const t0 = v[0].em;
    const t1 = v[v.length - 1].em || t0 + 1;
    const max = un === '%' ? 100 : Math.max(1, r.max);
    const x = (t) => Math.round(((t - t0) / (t1 - t0 || 1)) * W);
    const y = (val) => Math.round(H - 2 - (Math.min(val, max) / max) * (H - 4));
    if (un === '%') svg.append(s('line', { x1: 0, x2: W, y1: y(80), y2: y(80), class: 'n3b-spark-limite' }));
    const d = v.map((p, i) => `${i ? 'L' : 'M'}${x(p.em)},${y(p[id])}`).join(' ');
    svg.append(s('path', { d: `${d} L${W},${H} L0,${H} Z`, class: 'n3b-spark-area' }));
    svg.append(s('path', { d, class: `n3b-spark-linha${un === '%' && r.max >= 95 ? ' critico' : un === '%' && r.max >= 80 ? ' atencao' : ''}` }));
  }
  return h('figure.n3b-metrica', { 'data-serie': id },
    h('figcaption', h('strong', rot), r ? h('span.apoio', `agora ${fmt(r.atual, un)} · média ${fmt(r.media, un)} · pico ${fmt(r.max, un)}`) : h('span.apoio', 'sem dados')),
    svg);
}

/** Bloco recolhível "Últimos 7 dias" no cartão da máquina; busca só ao abrir. */
export function historico7d(no) {
  garantirCss('maquinas');
  const corpo = h('div.n3b-metricas', h('p.apoio', 'Carregando…'));
  const d = h('details.n3b-hist7', { 'data-no-hist': txt(no.no) }, h('summary', 'Últimos 7 dias'), corpo);
  let feito = false;
  d.addEventListener('toggle', async () => {
    if (!d.open || feito) return;
    feito = true;
    try {
      const { dados } = await pegar(`/api/v1/nos/${enc(no.no)}/metricas?janela=7d`);
      const pts = pontosDe(dados);
      limpar(corpo, ...(pts.length ? SERIES.map(([id, rot, , un]) => grafico(pts, id, rot, un)) : [h('p.apoio', 'Sem amostras nos últimos 7 dias.')]));
    } catch (e) {
      feito = false;
      limpar(corpo, h('p.apoio', ehFaltando(e) ? 'O histórico de 7 dias ainda não está ligado neste servidor.' : `Não deu pra ler o histórico: ${txt(e && e.message)}`));
    }
  });
  return d;
}
