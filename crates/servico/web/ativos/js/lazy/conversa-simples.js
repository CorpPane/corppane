// Leo · Vista Simplificada da conversa (0 B na Faixa 1; carregado só nessa vista).
// A trilha de ferramentas (details.trilha, .bloco-fer) e o details.raciocinio saem do fluxo
// e, no lugar, cada turno ganha uma faixa compacta com as últimas ações e "+N ações". A faixa
// expande ali mesmo: os itens do turno voltam, na posição e no formato da vista Detalhada.
// O que pede atenção (ferramenta que falhou, alerta de sinais_texto) nunca se esconde;
// permissão, dúvida, erro e avisos nem entram na conta (são outros itens da conversa).
// Sem gancho na Faixa 1: um MutationObserver na linha do tempo refaz a marcação antes da
// pintura (microtarefa), então item novo já nasce escondido e a faixa não pula.
// CSP C-8 / Trusted Types: só h(), createElementNS, textContent e revelarEm; zero estilo inline.

import { h, limpar, icone } from '../dom.js';
import { revelarEm } from '../revelar.js';
import { tipoVisual } from '../ferramenta.js';
import { txt } from '../util.js';
import { ehFerramentaNavegador } from './browser-cartao.js';

/** Quantos grupos de ação a faixa mostra (o resto vira "+N ações"). */
export const GRUPOS_NA_FAIXA = 2;

const VERBOS = {
  executar: ['Rodou', 'Rodando'],
  editar: ['Editou', 'Editando'],
  ler: ['Leu', 'Lendo'],
  buscar: ['Buscou', 'Buscando'],
  baixar: ['Baixou', 'Baixando'],
  mover: ['Moveu', 'Movendo'],
  apagar: ['Apagou', 'Apagando'],
  pensar: ['Pensou', 'Pensando'],
  trocar_modo: ['Trocou o modo', 'Trocando o modo'],
  outro: ['Usou', 'Usando'],
};
// Tipos que juntam chamadas seguidas num rótulo só ("Editou 3 arquivos").
const PLURAL = { editar: 'arquivos', ler: 'arquivos', buscar: 'buscas', baixar: 'arquivos', mover: 'arquivos', apagar: 'arquivos' };

export function garantirCssSimples() {
  if (typeof document === 'undefined' || document.getElementById('css-lazy-conversa-simples')) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = h('link', {
    id: 'css-lazy-conversa-simples',
    rel: 'stylesheet',
    href: new URL('../../css/lazy/conversa-simples.css', import.meta.url).href,
  });
  if (document.head) document.head.append(link);
}

function nomeCurto(caminho) {
  const s = txt(caminho).trim();
  const partes = s.split(/[\\/]+/).filter(Boolean);
  return partes.length ? partes[partes.length - 1] : s;
}

/** Tipo "de rótulo" de uma chamada: o do motor, com diff contado como edição. */
export function tipoAcao(d) {
  if (!d || typeof d !== 'object') return 'outro';
  if (tipoVisual(d) === 'diff') return 'editar';
  if (d.tipo === 'executar' || tipoVisual(d) === 'terminal') return 'executar';
  return Object.hasOwn(VERBOS, d.tipo) ? d.tipo : 'outro';
}

/** Arquivo (ou alvo) da chamada: o do diff, senão o primeiro local. */
export function alvoAcao(d) {
  const blocos = Array.isArray(d && d.conteudo) ? d.conteudo : [];
  const mud = blocos.find((b) => b && b.tipo === 'mudanca' && b.mudanca && b.mudanca.caminho);
  if (mud) return txt(mud.mudanca.caminho);
  const loc = Array.isArray(d && d.locais) ? d.locais.find((l) => l && l.caminho) : null;
  return loc ? txt(loc.caminho) : '';
}

/**
 * Agrupa as chamadas de um turno em ações legíveis, na ordem em que aconteceram.
 * Cada grupo: { tipo, n, alvos, texto, codigo, rodando } (texto = verbo e resto, codigo = trecho mono).
 */
export function agruparAcoes(dados, turnoRodando = true) {
  const grupos = [];
  // turno encerrado: chamada que ficou "pendente" (o motor não fechou) conta como feita
  const emCurso = (d) => turnoRodando && d && (d.estado === 'rodando' || d.estado === 'pendente');
  for (const d of dados) {
    const tipo = tipoAcao(d);
    const ult = grupos[grupos.length - 1];
    const alvo = alvoAcao(d);
    if (ult && ult.tipo === tipo && PLURAL[tipo] && !ult.rodando) {
      ult.n++;
      if (alvo) ult.alvos.add(alvo);
      ult.ultimo = d;
      ult.rodando = emCurso(d);
      continue;
    }
    grupos.push({ tipo, n: 1, alvos: new Set(alvo ? [alvo] : []), ultimo: d, rodando: emCurso(d) });
  }
  return grupos.map(rotularGrupo);
}

function rotularGrupo(g) {
  const [feito, fazendo] = VERBOS[g.tipo] || VERBOS.outro;
  const verbo = g.rodando ? fazendo : feito;
  const d = g.ultimo || {};
  const titulo = txt(d.titulo).trim();
  let texto = verbo;
  let codigo = '';
  if (g.tipo === 'executar') {
    // "Terminal" é o título provisório do motor antes do comando chegar
    if (!titulo || titulo === 'Terminal') texto = g.rodando ? 'Preparando um comando' : 'Rodou um comando';
    else codigo = titulo;
  } else if (g.n > 1 && PLURAL[g.tipo]) {
    const qtd = g.alvos.size > 1 ? g.alvos.size : g.n;
    texto = qtd > 1 ? `${verbo} ${qtd} ${PLURAL[g.tipo]}` : verbo;
    if (qtd <= 1) codigo = nomeCurto([...g.alvos][0] || titulo);
  } else if (g.tipo === 'pensar' || g.tipo === 'trocar_modo') {
    texto = verbo;
  } else {
    const alvo = [...g.alvos][0];
    codigo = alvo ? nomeCurto(alvo) : '';
    if (!codigo && titulo) texto = g.tipo === 'outro' ? titulo : `${verbo} ${titulo}`;
  }
  return { tipo: g.tipo, n: g.n, texto, codigo, rodando: g.rodando };
}

/** Formata duração em ms para exibição compacta ("25s", "1m 12s"). */
export function formatarDuracao(ms) {
  if (!Number.isFinite(ms) || ms < 1000) return '';
  const seg = Math.round(ms / 1000);
  if (seg < 60) return `${seg}s`;
  const min = Math.floor(seg / 60);
  const resto = seg % 60;
  return resto ? `${min}m ${resto}s` : `${min}m`;
}

function segmentarChamadas(dados, rodando) {
  const n = Array.isArray(dados) ? dados.length : 0;
  if (!n) return [];
  const estadoItem = (d) => {
    const est = d && d.estado;
    if (est === 'falhou') return 'falhou';
    if (rodando && (est === 'rodando' || est === 'pendente')) return 'rodando';
    if (est === 'concluida' || !rodando) return 'ok';
    return 'pendente';
  };
  if (n <= 10) return dados.map(estadoItem);
  const prio = { falhou: 3, rodando: 2, pendente: 1, ok: 0 };
  const segs = [];
  for (let i = 0; i < 10; i++) {
    const ini = Math.floor((i * n) / 10);
    const fim = Math.max(ini + 1, Math.floor(((i + 1) * n) / 10));
    let melhor = 'ok';
    for (let j = ini; j < fim && j < n; j++) {
      const e = estadoItem(dados[j]);
      if (prio[e] > prio[melhor]) melhor = e;
    }
    segs.push(melhor);
  }
  return segs;
}

/**
 * Resumo de um turno para a faixa: os últimos grupos e quantas ações ficaram de fora.
 * `rodando`: o turno está ativo; aí a ação atual vai à frente com spinner.
 */
export function resumoTurno(dados, { rodando = false, raciocinios = 0, pensandoAgora = false, duracaoMs = NaN } = {}) {
  const lista = Array.isArray(dados) ? dados : [];
  const grupos = agruparAcoes(lista, rodando);
  const total = lista.length;
  const falhas = lista.filter((d) => d && d.estado === 'falhou').length;
  const concluidas = rodando
    ? lista.filter((d) => d && d.estado === 'concluida').length
    : Math.max(0, total - falhas);
  const duracao = formatarDuracao(duracaoMs);
  const segmentos = segmentarChamadas(lista, rodando);
  if (!grupos.length) {
    const texto = rodando ? 'Pensando' : raciocinios ? 'Raciocínio' : 'Sem ações';
    return {
      total,
      grupos: [{ tipo: 'pensar', n: 0, texto, codigo: '', rodando }],
      fora: 0,
      foraEstreito: 0,
      rodando,
      falhas,
      concluidas,
      duracao,
      segmentos,
    };
  }
  let mostrar;
  if (rodando) {
    // ação atual: a que está em curso, senão a última (ou "Pensando" se o raciocínio é o mais novo)
    const atual = pensandoAgora
      ? { tipo: 'pensar', n: 0, texto: 'Pensando', codigo: '', rodando: true }
      : { ...grupos[grupos.length - 1], rodando: true };
    mostrar = [atual];
  } else {
    mostrar = grupos.slice(-GRUPOS_NA_FAIXA);
  }
  const contadas = mostrar.reduce((a, g) => a + (g.n || 0), 0);
  // no celular só o último grupo aparece: o "+N" de lá conta também os outros mostrados
  const ult = mostrar[mostrar.length - 1];
  return {
    total,
    grupos: mostrar,
    fora: Math.max(0, total - contadas),
    foraEstreito: Math.max(0, total - (ult.n || 0)),
    rodando,
    falhas,
    concluidas,
    duracao,
    segmentos,
  };
}

/** Item que pede atenção e fica visível mesmo com a faixa recolhida. */
export function pedeAtencao(it) {
  if (!it || it.tipo !== 'ferramenta') return false;
  const d = it.dados || {};
  if (d.estado === 'falhou') return true;
  if (ehFerramentaNavegador(d)) return true;
  if (it.el && it.el.classList && it.el.classList.contains('browser-cartao')) return true;
  // o alerta já renderizado (sinais_texto que contam, caracteres invisíveis revelados)
  return Boolean(it.el && typeof it.el.querySelector === 'function' && (it.el.querySelector('.perm-nota.alerta') || it.el.querySelector('.browser-cartao')));
}

function textoMais(n) {
  return n === 1 ? '+1 ação' : `+${n} ações`;
}

function montarFaixa(c, turno) {
  const bt = h('button.cs-faixa-bt', { type: 'button', 'aria-expanded': 'false' });
  const el = h('div.cs-faixa', { 'data-cs-turno': turno }, bt);
  bt.addEventListener('click', () => alternarTurno(c, turno));
  return { el, bt, assin: '' };
}

function desenharFaixa(f, resumo, aberto) {
  const assin = JSON.stringify([resumo, aberto]);
  if (assin === f.assin) return;
  f.assin = assin;
  const ico = resumo.rodando
    ? h('span.cs-spin', { 'aria-hidden': 'true' })
    : h('span.cs-ico', icone(aberto ? 'chevronBaixo' : 'chevron'));
  const acoes = h('span.cs-acoes');
  const partesAria = [];
  for (const g of resumo.grupos) {
    const sp = h('span.cs-acao');
    revelarEm(sp, g.texto);
    if (g.codigo) {
      sp.append(' ');
      const cod = h('code.cs-cod');
      revelarEm(cod, g.codigo);
      sp.append(cod);
    }
    if (g.rodando) sp.append('…');
    acoes.append(sp);
    partesAria.push(`${g.texto}${g.codigo ? ' ' + g.codigo : ''}${g.rodando ? '…' : ''}`);
  }
  const dur = resumo.duracao ? h('span.cs-dur', resumo.duracao) : null;
  const mais = resumo.fora > 0 ? h('span.cs-mais.cs-largo', textoMais(resumo.fora)) : null;
  const maisEstreito = resumo.foraEstreito > 0 ? h('span.cs-mais.cs-estreito', textoMais(resumo.foraEstreito)) : null;
  const rotAcao = aberto ? 'Recolher' : 'Ver tudo';
  const linha = h('span.cs-linha', ico, acoes, dur, mais, maisEstreito, h('span.cs-ver', rotAcao));
  let progLinha = null;
  if (resumo.total >= 2 && Array.isArray(resumo.segmentos) && resumo.segmentos.length) {
    const barraSeg = h('span.cs-barra-seg', { 'aria-hidden': 'true' },
      resumo.segmentos.map((st) => h(`span.cs-seg.cs-seg-${st}`)),
    );
    const contTexto = resumo.falhas > 0
      ? `${resumo.concluidas}/${resumo.total} · ${resumo.falhas} ${resumo.falhas === 1 ? 'falha' : 'falhas'}`
      : `${resumo.concluidas} de ${resumo.total}`;
    progLinha = h('span.cs-prog-linha', barraSeg, h('span.cs-cont-seg', contTexto));
  }
  limpar(f.bt, linha, progLinha);
  f.bt.setAttribute('aria-expanded', aberto ? 'true' : 'false');
  const n = resumo.total;
  const quantas = n === 1 ? '1 ação' : `${n} ações`;
  f.bt.setAttribute('aria-label', `${resumo.rodando ? 'Trabalhando: ' : ''}${partesAria.join(', ')}${resumo.duracao ? `, ${resumo.duracao}` : ''}${resumo.fora ? `, ${textoMais(resumo.fora)}` : ''}. ${rotAcao} (${quantas} neste turno)`);
  f.el.classList.toggle('cs-rodando', resumo.rodando);
  f.el.classList.toggle('cs-expandida', aberto);
}

/** Abre ou recolhe a trilha de um turno (fica lembrado enquanto a conversa está aberta). */
export function alternarTurno(c, turno) {
  if (!c || !c.cs) return false;
  const aberto = !c.cs.abertos.has(turno);
  if (aberto) c.cs.abertos.add(turno);
  else c.cs.abertos.delete(turno);
  marcar(c);
  return aberto;
}

/** Turnos da conversa com as chamadas e raciocínios de cada um, na ordem. */
export function turnosDe(itens) {
  const turnos = new Map();
  const horas = new Map();
  let atual = '';
  const obterHora = (t) => {
    let hInfo = horas.get(t);
    if (!hInfo) {
      hInfo = { inicioMs: NaN, fimMs: NaN };
      horas.set(t, hInfo);
    }
    return hInfo;
  };
  for (const it of itens) {
    if (!it) continue;
    if (it.tipo === 'pedido') {
      if (it.turno) atual = String(it.turno);
      const t = it.turno ? String(it.turno) : atual;
      const ms = Date.parse(it.hora);
      if (Number.isFinite(ms)) obterHora(t).inicioMs = ms;
      continue;
    }
    if (it.tipo === 'divisor') {
      const t = it.turno ? String(it.turno) : atual;
      const ms = Date.parse(it.hora);
      if (Number.isFinite(ms)) {
        obterHora(t).fimMs = ms;
        const g = turnos.get(t);
        if (g) g.fimMs = ms;
      }
      continue;
    }
    if (it.tipo !== 'ferramenta' && it.tipo !== 'raciocinio') continue;
    const t = it.turno ? String(it.turno) : atual;
    let g = turnos.get(t);
    if (!g) {
      const hInfo = obterHora(t);
      g = { turno: t, itens: [], dados: [], raciocinios: 0, inicioMs: hInfo.inicioMs, fimMs: hInfo.fimMs };
      turnos.set(t, g);
    }
    g.itens.push(it);
    if (it.tipo === 'ferramenta') g.dados.push(it.dados || {});
    else g.raciocinios++;
  }
  return turnos;
}

/** Refaz a marcação da linha do tempo: esconde a trilha, põe e atualiza as faixas. */
export function marcar(c) {
  if (!c || !c.cs || !c.lt) return;
  const lt = c.lt;
  lt.classList.add('cs-simples');
  const turnos = turnosDe(c.itens || []);
  const vivos = new Set();
  for (const g of turnos.values()) {
    const aberto = c.cs.abertos.has(g.turno);
    let primeiro = null;
    for (const it of g.itens) {
      const el = it.el;
      if (!el || !el.classList) continue;
      const atencao = pedeAtencao(it);
      el.classList.toggle('cs-oculto', !aberto && !atencao);
      el.classList.toggle('cs-aberto', aberto);
      if (!primeiro && el.parentNode === lt) primeiro = el;
    }
    let f = c.cs.faixas.get(g.turno);
    if (!primeiro) {
      if (f) f.el.remove();
      continue;
    }
    if (!f) {
      f = montarFaixa(c, g.turno);
      c.cs.faixas.set(g.turno, f);
    }
    vivos.add(g.turno);
    if (f.el.nextSibling !== primeiro && typeof primeiro.before === 'function') primeiro.before(f.el);
    const rodando = Boolean(c.turnoAtivo) && String(c.turnoAtivo) === g.turno;
    const ultimo = g.itens[g.itens.length - 1];
    const pensandoAgora = rodando && ultimo && ultimo.tipo === 'raciocinio';
    const duracaoMs = Number.isFinite(g.inicioMs) && Number.isFinite(g.fimMs) && g.fimMs >= g.inicioMs
      ? g.fimMs - g.inicioMs
      : NaN;
    desenharFaixa(f, resumoTurno(g.dados, { rodando, raciocinios: g.raciocinios, pensandoAgora, duracaoMs }), aberto);
  }
  for (const [t, f] of c.cs.faixas) {
    if (!vivos.has(t)) {
      f.el.remove();
      c.cs.faixas.delete(t);
    }
  }
}

/** Liga a vista Simplificada numa conversa (idempotente). */
export function ligarSimples(c) {
  if (!c || !c.lt) return false;
  garantirCssSimples();
  if (c.cs) {
    marcar(c);
    return true;
  }
  c.cs = { faixas: new Map(), abertos: new Set(), mo: null };
  if (typeof MutationObserver === 'function') {
    const mo = new MutationObserver(() => {
      if (!c.cs || c.destruida) return;
      marcar(c);
      mo.takeRecords(); // as mudanças da própria marcação não refazem a marcação
    });
    mo.observe(c.lt, { childList: true, subtree: true });
    c.cs.mo = mo;
    if (Array.isArray(c.desligar)) c.desligar.push(() => mo.disconnect());
  }
  marcar(c);
  if (c.cs.mo) c.cs.mo.takeRecords();
  return true;
}

/** Volta à vista Detalhada: tira faixas e marcações; a linha do tempo fica como sempre foi. */
export function desligarSimples(c) {
  if (!c || !c.cs) return false;
  if (c.cs.mo) c.cs.mo.disconnect();
  for (const f of c.cs.faixas.values()) f.el.remove();
  for (const it of c.itens || []) {
    if (it && it.el && it.el.classList) {
      it.el.classList.remove('cs-oculto');
      it.el.classList.remove('cs-aberto');
    }
  }
  if (c.lt) c.lt.classList.remove('cs-simples');
  c.cs = null;
  return true;
}
