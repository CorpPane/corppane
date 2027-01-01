// Cartões de eventos do turno e troca de conta na linha do tempo da conversa.
// Carregado sob demanda via n3a-conversa.js (0 B no pacote inicial).
// CSP C-8 / Trusted Types: só h(), createElementNS e textContent; zero HTML cru, zero estilo inline.

import { h, limpar } from '../dom.js';
import { chamar, enc } from '../api.js';
import {
  ROTULO_FIM, txt, horaCurta, modeloCurto, nomeAgente,
  tokensResumo, dolarTurno, custoAproximado, pctSemana,
} from '../util.js';
import { simboloAgente, nomeDoAgente, garantirCssSimbolos } from './simbolos-agentes.js';
import { rotuloModeloCurto } from './n3a-troca-agente.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

const ICONES_TURNO = Object.freeze({
  recusa: [
    'M12 3l8 4v5c0 4.6-3.2 7.8-8 9-4.8-1.2-8-4.4-8-9V7l8-4z',
    'M9.5 9.5l5 5',
    'M14.5 9.5l-5 5',
  ],
  limite: [
    'M12 3.5l9 16H3l9-16z',
    'M12 9.5v4.2',
    'M12 16.5h.01',
  ],
  seta: [
    'M5 12h14',
    'M13 6l6 6-6 6',
  ],
  troca: [
    'M7 7h11l-3-3',
    'M17 17H6l3 3',
  ],
});

const SUBTITULOS_DIVISOR = Object.freeze({
  recusa: 'O modelo interrompeu a resposta neste turno. Reformule o pedido ou troque o modelo abaixo.',
  limite_de_tokens: 'A resposta atingiu o teto de saída deste turno. Peça para continuar ou reduza o escopo.',
  limite_de_passos: 'O agente atingiu o limite de etapas do turno. Revise o progresso e peça para prosseguir.',
});

export function garantirCssEventosTurno() {
  if (typeof document === 'undefined' || document.getElementById('css-lazy-n3a-eventos-turno')) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = h('link', {
    id: 'css-lazy-n3a-eventos-turno',
    rel: 'stylesheet',
    href: new URL('../../css/lazy/n3a-eventos-turno.css', import.meta.url).href,
  });
  if (document.head) document.head.append(link);
}

function iconeSvg(nome, tamanho = 15, classe = 'n3a-ev-svg') {
  const caminhos = ICONES_TURNO[nome];
  if (!caminhos || typeof document === 'undefined') return h('span', { 'aria-hidden': 'true' });
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', String(tamanho));
  svg.setAttribute('height', String(tamanho));
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('class', classe);
  for (const d of caminhos) {
    const p = document.createElementNS(SVG_NS, 'path');
    p.setAttribute('d', d);
    svg.append(p);
  }
  return svg;
}

function simboloSeguro(agente, tamanho = 15) {
  try {
    return simboloAgente(agente, { tamanho });
  } catch {
    return h('span.n3a-ev-ico-fallback', { 'aria-hidden': 'true' });
  }
}

/**
 * Formata um identificador de perfil (`c10-ct_d1018250660fcf595c275146`) em rótulo legível,
 * priorizando o apelido vindo do servidor ou do mapa local de contas da conversa.
 */
export function formatarRotuloPerfil(perfil, rotuloExplicito = '', mapaContas = null) {
  const bruto = txt(perfil).trim();
  const explicito = txt(rotuloExplicito).trim();
  if (explicito) return { texto: explicito, dica: bruto || explicito, tecnico: false };

  const semPref = bruto.replace(/^c10-/, '');
  if (mapaContas && typeof mapaContas === 'object') {
    const ap = (bruto && mapaContas[bruto]) || (semPref && mapaContas[semPref]);
    if (typeof ap === 'string' && ap.trim()) {
      return { texto: ap.trim(), dica: bruto || ap.trim(), tecnico: false };
    }
  }
  if (!bruto) return { texto: '—', dica: '', tecnico: false };

  // IDs técnicos como `c10-ct_d1018250660fcf595c275146` viram `Conta d101…5146` com ID inteiro no tooltip.
  const m = semPref.match(/^(?:ct[_-])?([0-9a-f]{12,})$/i);
  if (m) {
    const hex = m[1];
    return { texto: `Conta ${hex.slice(0, 4)}…${hex.slice(-4)}`, dica: bruto, tecnico: true };
  }
  if (/^c10-/.test(bruto) && semPref.length > 16) {
    return { texto: `${semPref.slice(0, 8)}…${semPref.slice(-4)}`, dica: bruto, tecnico: true };
  }
  return { texto: semPref || bruto, dica: bruto, tecnico: false };
}

function resolverModeloRotulo(agente, modelo, provedores = []) {
  const ag = txt(agente).trim();
  const mod = txt(modelo).trim();
  if (mod) {
    const viaProvs = Array.isArray(provedores) && provedores.length
      ? rotuloModeloCurto(ag, mod, provedores)
      : '';
    if (viaProvs && viaProvs !== mod) return viaProvs;
    return modeloCurto(ag, mod) || mod;
  }
  return '';
}

/**
 * Monta o modelo de dados puro de um cartão `sessao.perfil_trocado` (testável sem DOM).
 */
export function descreverPerfilTrocado(d, info = {}, provedores = [], mapaContas = null, hora = '') {
  const dd = d && typeof d === 'object' ? d : {};
  const inf = info && typeof info === 'object' ? info : {};
  const agente = txt(dd.agente || inf.agente).trim();
  const modelo = txt(dd.modelo || inf.modelo).trim();
  const provedorNome = agente ? (nomeDoAgente(agente) || nomeAgente(agente)) : '';
  const modeloRotulo = resolverModeloRotulo(agente, modelo, provedores);
  const de = formatarRotuloPerfil(dd.perfil_anterior, dd.perfil_anterior_rotulo, mapaContas);
  const para = formatarRotuloPerfil(dd.perfil_novo, dd.perfil_novo_rotulo, mapaContas);

  let estadoNota = 'Histórico mantido nesta conversa';
  let estadoTipo = 'preservado';
  if (dd.sessao_acp_renovada === true) {
    estadoNota = dd.reiniciou_processo === true
      ? 'Agente reiniciou em nova sessão · contexto preservado'
      : 'Nova sessão interna · contexto preservado';
    estadoTipo = 'renovada';
  } else if (dd.reiniciou_processo === true) {
    estadoNota = 'Agente reiniciou · histórico mantido';
    estadoTipo = 'reiniciou';
  }

  return {
    agente,
    provedorNome,
    modelo,
    modeloRotulo,
    modeloDica: [provedorNome || agente, modelo].filter(Boolean).join(' · '),
    de,
    para,
    estadoNota,
    estadoTipo,
    hora: hora ? horaCurta(hora) : '',
    horaIso: txt(hora).trim(),
    faltaApelido: de.tecnico || para.tecnico,
  };
}

/**
 * Monta o modelo de dados puro de um divisor especial (`recusa`, `limite_de_tokens`, `limite_de_passos`).
 */
export function descreverDivisorEspecial(it, info = {}, custoTurno = null, provedores = []) {
  const item = it && typeof it === 'object' ? it : {};
  const inf = info && typeof info === 'object' ? info : {};
  const ct = custoTurno && typeof custoTurno === 'object' ? custoTurno : null;
  const motivo = txt(item.motivo).trim() || 'recusa';
  const variante = motivo === 'recusa' ? 'recusa' : 'limite';

  const agente = txt((ct && ct.agente) || inf.agente).trim();
  const modelo = txt((ct && ct.modelo) || inf.modelo).trim();
  const provedorNome = agente ? (nomeDoAgente(agente) || nomeAgente(agente)) : '';
  const modeloRotulo = resolverModeloRotulo(agente, modelo, provedores) || provedorNome;

  const titulo = (Object.hasOwn(ROTULO_FIM, motivo) && ROTULO_FIM[motivo]) || 'Turno interrompido';
  const subtitulo = SUBTITULOS_DIVISOR[motivo] || '';

  const metaPartes = [];
  if (Number.isFinite(item.tokens)) {
    metaPartes.push(`${tokensResumo(item.tokens)} tokens`);
  } else if (ct && Number.isFinite(Number(ct.tokens_total)) && Number(ct.tokens_total) > 0) {
    metaPartes.push(`${tokensResumo(Number(ct.tokens_total))} tokens`);
  }
  if (ct) {
    const orig = txt(ct.origem_custo);
    const usd = Number.isFinite(Number(ct.custo_usd))
      ? Number(ct.custo_usd)
      : Number.isFinite(Number(ct.custo_micros))
        ? Number(ct.custo_micros) / 1e6
        : NaN;
    if (orig === 'indisponivel') {
      metaPartes.push('sem preço');
    } else if (
      Number.isFinite(usd)
      && (usd > 0 || orig === 'informado' || orig === 'estimado' || orig === 'misto' || orig === 'parcial')
    ) {
      metaPartes.push(dolarTurno(usd, { aproximado: custoAproximado(orig) }));
      const pct = pctSemana(ct.pct_semana_20x);
      if (pct) metaPartes.push(`${pct} da semana (20x)`);
    }
  }
  const horaFmt = item.hora ? horaCurta(item.hora) : '';

  return {
    motivo,
    variante,
    agente,
    provedorNome,
    modelo,
    modeloRotulo,
    modeloDica: [provedorNome || agente, modelo].filter(Boolean).join(' · '),
    titulo,
    subtitulo,
    metaPartes,
    hora: horaFmt,
    horaIso: txt(item.hora).trim(),
  };
}

function obterProvedores(c) {
  return (c && c.n3aTroca && c.n3aTroca.dados && c.n3aTroca.dados.provedores) || [];
}

function extrairMapaContas(resp) {
  const mapa = {};
  const d = resp && resp.dados;
  if (!d || typeof d !== 'object') return mapa;
  const lista = [];
  if (d.conta && typeof d.conta === 'object') lista.push(d.conta);
  if (Array.isArray(d.opcoes)) lista.push(...d.opcoes);
  if (Array.isArray(d.contas)) lista.push(...d.contas);
  if (Array.isArray(d.disponiveis)) lista.push(...d.disponiveis);
  for (const ct of lista) {
    if (!ct || typeof ct !== 'object') continue;
    const ap = txt(ct.apelido).trim();
    if (!ap) continue;
    const cid = txt(ct.conta_id || ct.id).trim();
    const perf = txt(ct.perfil_nome || ct.perfil).trim();
    if (cid) {
      mapa[cid] = ap;
      mapa[`c10-${cid}`] = ap;
    }
    if (perf) mapa[perf] = ap;
  }
  return mapa;
}

function garantirMapaContas(c, aoAtualizar) {
  if (!c || !c.sessao || typeof chamar !== 'function') return;
  if (c._mapaContasCarregado) return;
  if (!c._promMapaContas) {
    c._promMapaContas = chamar(`/api/v1/sessoes/${enc(c.sessao)}/conta`)
      .then((resp) => {
        c._mapaContas = { ...(c._mapaContas || {}), ...extrairMapaContas(resp) };
        c._mapaContasCarregado = true;
        return c._mapaContas;
      })
      .catch(() => {
        c._mapaContasCarregado = true;
        return c._mapaContas || {};
      });
  }
  c._promMapaContas.then(() => {
    if (!c.destruida && typeof aoAtualizar === 'function') aoAtualizar();
  });
}

function montarPillModelo(agente, modeloRotulo, modeloDica, incluirIcone = true) {
  if (!modeloRotulo && !agente) return null;
  const rotulo = modeloRotulo || nomeDoAgente(agente);
  return h(
    'span.n3a-ev-mod-pill',
    { title: modeloDica || rotulo },
    incluirIcone && agente ? simboloSeguro(agente, 13) : null,
    h('span.n3a-ev-mod-txt', rotulo),
  );
}

/** Renderiza `sessao.perfil_trocado` como cartão estruturado com ícone do provedor, modelo e chips de conta. */
export function renderPerfilTrocado(c, it) {
  if (!it || !it.el) return;
  garantirCssEventosTurno();
  garantirCssSimbolos();

  const provs = obterProvedores(c);
  const desc = descreverPerfilTrocado(it.d, c && c.info, provs, c && c._mapaContas, it.hora);

  const cab = h(
    'div.n3a-ev-cab',
    h(
      'span.n3a-ev-ico.n3a-ev-ico-troca',
      { 'aria-hidden': 'true' },
      desc.agente ? simboloSeguro(desc.agente, 15) : iconeSvg('troca', 15),
    ),
    h('span.n3a-ev-tit', 'Conta trocada'),
    montarPillModelo(desc.agente, desc.modeloRotulo, desc.modeloDica, false),
    desc.hora ? h('time.n3a-ev-hora', { datetime: desc.horaIso || undefined }, desc.hora) : null,
  );

  const fluxo = h(
    'div.n3a-ev-fluxo',
    h(
      'span.n3a-ev-conta.n3a-ev-conta-de',
      { title: desc.de.dica || undefined },
      desc.de.texto,
    ),
    h('span.n3a-ev-seta', { 'aria-hidden': 'true' }, iconeSvg('seta', 14, 'n3a-ev-svg')),
    h(
      'span.n3a-ev-conta.n3a-ev-conta-para',
      { title: desc.para.dica || undefined },
      desc.para.texto,
    ),
  );

  const rodape = h(
    'div.n3a-ev-rodape',
    h('span.n3a-ev-ponto', { 'aria-hidden': 'true' }),
    h('span.n3a-ev-nota', desc.estadoNota),
  );

  limpar(
    it.el,
    h(
      'div.n3a-ev-cartao.n3a-ev-troca-conta',
      {
        role: 'note',
        'data-evento': 'perfil-trocado',
        'data-estado-troca': desc.estadoTipo,
        'data-agente': desc.agente || undefined,
      },
      cab,
      fluxo,
      rodape,
    ),
  );

  if (desc.faltaApelido && c && !c._mapaContasCarregado) {
    garantirMapaContas(c, () => {
      if (it.el && it.el.isConnected) renderPerfilTrocado(c, it);
    });
  }
}

/** Renderiza `turno.fim` especial (`recusa`, `limite_de_tokens`, `limite_de_passos`) como cartão de aviso. */
export function renderDivisorTurnoEspecial(c, it) {
  if (!it || !it.el) return;
  garantirCssEventosTurno();
  garantirCssSimbolos();

  const mapa = c && c.info && c.info.gasto && c.info.gasto.por_turno;
  const custoTurno = it.turno && mapa && Object.hasOwn(mapa, it.turno) ? mapa[it.turno] : null;
  const provs = obterProvedores(c);
  const desc = descreverDivisorEspecial(it, c && c.info, custoTurno, provs);

  it.el.classList.add('divisor-cartao');
  it.el.setAttribute('role', desc.variante === 'recusa' ? 'alert' : 'status');

  const cab = h(
    'div.n3a-ev-cab',
    h(
      `span.n3a-ev-ico.n3a-ev-ico-${desc.variante}`,
      { 'aria-hidden': 'true' },
      iconeSvg(desc.variante, 15),
    ),
    h('span.n3a-ev-tit', desc.titulo),
    montarPillModelo(desc.agente, desc.modeloRotulo, desc.modeloDica, true),
    desc.hora ? h('time.n3a-ev-hora', { datetime: desc.horaIso || undefined }, desc.hora) : null,
  );

  const filhos = [cab];
  if (desc.subtitulo) {
    filhos.push(h('p.n3a-ev-sub', desc.subtitulo));
  }
  if (desc.metaPartes.length) {
    filhos.push(
      h(
        'div.n3a-ev-rodape',
        h('span.n3a-ev-meta', desc.metaPartes.join(' · ')),
      ),
    );
  }

  limpar(
    it.el,
    h(
      `div.n3a-ev-cartao.n3a-ev-${desc.variante}`,
      {
        'data-evento': 'divisor-especial',
        'data-motivo': desc.motivo,
        'data-agente': desc.agente || undefined,
      },
      filhos,
    ),
  );
}
