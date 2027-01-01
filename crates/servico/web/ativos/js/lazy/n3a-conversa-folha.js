// P1 · Folha/modal de conversa filha por cima da principal + cartões ricos de delegados.
// Carregado sob demanda (Faixa 2, 0 B na Faixa 1).
// DOM 100% seguro (W-11, C-8, TW-16, PS-C4): só h(), textContent e revelarEm; sem estilo inline.

import { h, botao, limpar } from '../dom.js';
import { estado, emitir, ouvir, pendentesDaSessao } from '../estado.js';
import { Conversa } from '../conversa.js';
import {
  normalizarEquipe, criarAvatarMultiAgente, rotuloParticipante, ROTULO_ESTADO_MULTI,
  ROTULO_PARECER, tooltipParticipante, substituirPreservandoFoco,
} from '../multiAgente.js';
import { revelarEm } from '../revelar.js';
import { txt } from '../util.js';
import { criarSeloAcessoTotal } from './n3a-topo-conversa.js';
import { simboloAgente, garantirCssSimbolos } from './simbolos-agentes.js';
import { animarSaida } from './motion.js';

const LIMITE_VISIVEL = 4;

/** Rascunhos guardados por `${area}:${sessao}` (limpos em estado-limpo e area-trocada). */
const rascunhos = new Map();
let folhaAtual = null;
let rascunhoPromovido = null;
let ouvintesGlobais = false;

export function garantirCssFolha() {
  if (typeof document === 'undefined' || document.getElementById('css-lazy-n3a-folha')) return;
  const link = h('link', {
    id: 'css-lazy-n3a-folha',
    rel: 'stylesheet',
    href: new URL('../../css/lazy/n3a-conversa-folha.css', import.meta.url).href,
  });
  if (document.head) document.head.append(link);
}

const chaveRasc = (sessaoId) => `${estado.areaAtiva || ''}:${sessaoId}`;

export function salvarRascunhoFolha(sessaoId, texto) {
  if (!sessaoId) return;
  const k = chaveRasc(sessaoId);
  if (texto && String(texto).length > 0) rascunhos.set(k, String(texto));
  else rascunhos.delete(k);
}

export function lerRascunhoFolha(sessaoId) {
  return sessaoId ? (rascunhos.get(chaveRasc(sessaoId)) || '') : '';
}

export function limparRascunhosFolha() {
  rascunhos.clear();
  rascunhoPromovido = null;
}

function garantirOuvintesGlobais() {
  if (ouvintesGlobais) return;
  ouvintesGlobais = true;
  ouvir('estado-limpo', () => {
    fecharFolhaFilha({ restaurarFoco: false });
    limparRascunhosFolha();
  });
  ouvir('area-trocada', () => {
    fecharFolhaFilha({ restaurarFoco: false });
    limparRascunhosFolha();
  });
  ouvir('sessao', () => {
    if (folhaAtual) atualizarBarraFolha();
  });
  ouvir('permissao', () => {
    if (folhaAtual) atualizarBarraFolha();
  });
  ouvir('sessao-aberta', (id) => {
    if (!rascunhoPromovido || rascunhoPromovido.sessao !== id) return;
    const texto = rascunhoPromovido.texto;
    rascunhoPromovido = null;
    if (!texto || typeof document === 'undefined') return;
    const ta = document.querySelector('#conversa .comp-texto');
    if (ta && !ta.value) ta.value = texto;
  });
}

/** Formata progresso estruturado do delegado: "2 de 5 · passo atual" (degrada graciosamente). */
export function formatarProgressoDelegado(d) {
  if (!d || typeof d !== 'object') return null;
  const passo = Number(d.plano_passo);
  const total = Number(d.plano_total);
  const titulo = txt(d.plano_titulo).trim();
  if (!Number.isFinite(passo) || !Number.isFinite(total) || passo <= 0 || total <= 0) {
    return titulo ? { passo: 0, total: 0, texto: titulo } : null;
  }
  const p = Math.min(Math.floor(passo), Math.floor(total));
  const t = Math.floor(total);
  return {
    passo: p,
    total: t,
    texto: titulo ? `${p} de ${t} · ${titulo}` : `${p} de ${t}`,
  };
}

/** Um delegado precisa de decisão humana agora? */
export function delegadoPrecisaDecisao(d) {
  if (!d || typeof d !== 'object' || d.superada || !d.sessao) return false;
  if (d.estado === 'esperando' || d.estado === 'travada' || d.estado === 'erro') return true;
  return pendentesDaSessao(d.sessao).length > 0;
}

/** Próximo delegado aguardando decisão (round-robin após `sessaoAtual`). */
export function proximaFilhaQuePede(delegados, sessaoAtual) {
  const lista = (Array.isArray(delegados) ? delegados : []).filter((d) => d && d.sessao);
  const pedem = lista.filter(delegadoPrecisaDecisao);
  if (!pedem.length) return { proxima: null, total: 0 };
  const outras = pedem.filter((d) => d.sessao !== sessaoAtual);
  if (!outras.length) return { proxima: null, total: 0 };
  const idxAtual = lista.findIndex((d) => d.sessao === sessaoAtual);
  if (idxAtual >= 0) {
    for (let i = 1; i <= lista.length; i++) {
      const cand = lista[(idxAtual + i) % lista.length];
      if (cand.sessao !== sessaoAtual && delegadoPrecisaDecisao(cand)) {
        return { proxima: cand, total: outras.length };
      }
    }
  }
  return { proxima: outras[0], total: outras.length };
}

/**
 * P0 (#6): reflete `r.esperando` no badge da equipe da conversa mãe (`1 esperando` em `--vez`)
 * quando não há delegados trabalhando nem com erro/travada (preserva `+N` e `N!`).
 */
export function atualizarBadgeEquipeEsperando(c) {
  if (!c || !c.elEquipeBadge || !c.info || !c.info.equipe) return false;
  const eq = normalizarEquipe(c.info.equipe);
  const r = eq.resumo;
  if (!r || !r.total) return false;
  const prob = (r.erros || 0) + (r.travadas || 0);
  if ((r.trabalhando || 0) === 0 && prob === 0 && (r.esperando || 0) > 0) {
    const n = r.esperando;
    c.elEquipeBadge.hidden = false;
    c.elEquipeBadge.className = 'selo ma-cab-badge vez';
    c.elEquipeBadge.textContent = `${n} esperando`;
    const rot = `${n} ${n === 1 ? 'delegado esperando' : 'delegados esperando'}. Abrir ou recolher equipe`;
    c.elEquipeBadge.setAttribute('aria-label', rot);
    c.elEquipeBadge.setAttribute('title', rot);
    c.elEquipeBadge.setAttribute('aria-expanded', c.modoEquipe !== 'recolhida' ? 'true' : 'false');
    return true;
  }
  return false;
}

function modoDoDelegado(d) {
  if (!d || typeof d !== 'object') return '';
  if (typeof d.modo_classe === 'string' && d.modo_classe) return d.modo_classe;
  if (d.modo && typeof d.modo.classe === 'string' && d.modo.classe) return d.modo.classe;
  const s = d.sessao ? estado.sessoes.get(d.sessao) : null;
  if (s && s.modo && typeof s.modo.classe === 'string') return s.modo.classe;
  return '';
}

function mesclarCamposExtrasDelegados(delegadosNorm, equipeBruta) {
  const brutos = equipeBruta && Array.isArray(equipeBruta.delegados) ? equipeBruta.delegados : [];
  if (!brutos.length) return delegadosNorm;
  const porSessao = new Map();
  const porTroca = new Map();
  for (const b of brutos) {
    if (!b || typeof b !== 'object') continue;
    if (b.sessao) porSessao.set(String(b.sessao), b);
    if (b.troca_id !== undefined && b.troca_id !== null) porTroca.set(String(b.troca_id), b);
  }
  return delegadosNorm.map((d) => {
    const b = (d.sessao && porSessao.get(String(d.sessao))) || (d.troca_id !== null && porTroca.get(String(d.troca_id))) || null;
    if (!b) return d;
    return {
      ...d,
      modo_classe: typeof b.modo_classe === 'string' ? b.modo_classe : (b.modo && b.modo.classe) || d.modo_classe || '',
      modo_herdado: b.modo_herdado === true || d.modo_herdado === true,
    };
  });
}

function delegadosDaMae(mae) {
  if (!mae || !mae.info || !mae.info.equipe) return [];
  return mesclarCamposExtrasDelegados(normalizarEquipe(mae.info.equipe).delegados, mae.info.equipe);
}

function tituloPrincipal(mae, delegado) {
  const deDel = delegado && txt(delegado.mae_titulo).trim();
  if (deDel) return deDel;
  if (mae && typeof mae.tituloTexto === 'function') {
    const t = txt(mae.tituloTexto()).trim();
    if (t) return t;
  }
  const eq = mae && mae.info && mae.info.equipe && mae.info.equipe.mae;
  if (eq && txt(eq.titulo).trim()) return txt(eq.titulo).trim();
  return 'principal';
}

function atualizarBarraFolha() {
  const f = folhaAtual;
  if (!f) return;
  const dels = delegadosDaMae(f.mae);
  const delAtual = dels.find((d) => d.sessao === f.sessaoId) || f.delegado;
  const titMae = tituloPrincipal(f.mae, delAtual);
  limpar(f.elOrigemTxt);
  revelarEm(f.elOrigemTxt, `de ${titMae}`);
  f.btOrigem.setAttribute('aria-label', `Voltar para ${titMae}`);
  f.btOrigem.setAttribute('title', `Voltar para a conversa principal: ${titMae}`);

  const { proxima, total } = proximaFilhaQuePede(dels, f.sessaoId);
  f.proxima = proxima;
  f.btProxima.disabled = !proxima;
  f.btProxima.setAttribute('data-tem-proxima', proxima ? 'true' : 'false');
  f.btProxima.textContent = total > 1 ? `Próxima que pede (${total})` : 'Próxima que pede';
  f.btProxima.setAttribute('title', proxima
    ? `Ir para ${rotuloParticipante(proxima)} (${ROTULO_ESTADO_MULTI[proxima.estado] || proxima.estado})`
    : 'Nenhuma outra conversa filha aguardando decisão');

  // Selo de acesso total herdado na barra da folha (#7)
  if (f.elAcessoSlot) {
    const sesEst = estado.sessoes.get(f.sessaoId) || null;
    const infoFilha = f.instancia && f.instancia.info ? f.instancia.info : null;
    const modo = (infoFilha && infoFilha.modo) || (sesEst && sesEst.modo) || (modoDoDelegado(delAtual) ? { classe: modoDoDelegado(delAtual) } : null);
    let herdado = (infoFilha && infoFilha.modo_herdado_de) || (sesEst && sesEst.modo_herdado_de) || null;
    if (!herdado && delAtual && delAtual.modo_herdado && f.mae && f.mae.sessao) {
      herdado = { sessao: f.mae.sessao, titulo: titMae };
    }
    const selo = criarSeloAcessoTotal({
      modo,
      modoHerdadoDe: herdado,
      aoAbrirMae: (sid) => {
        if (f.mae && f.mae.sessao === sid) fecharFolhaFilha({ restaurarFoco: true });
        else {
          fecharFolhaFilha({ restaurarFoco: false });
          emitir('abrir-sessao', { sessao: sid });
        }
      },
    });
    f.elAcessoSlot.hidden = !selo;
    limpar(f.elAcessoSlot, selo);
  }
}

function montarConversaNaFolha(sessaoId, delegado) {
  const f = folhaAtual;
  if (!f) return;
  if (f.instancia) {
    if (f.instancia.texto) salvarRascunhoFolha(f.sessaoId, f.instancia.texto.value);
    f.instancia.fechar();
    f.instancia = null;
  }
  f.sessaoId = sessaoId;
  f.delegado = delegado || delegadosDaMae(f.mae).find((d) => d.sessao === sessaoId) || null;
  f.el.setAttribute('data-sessao-filha', sessaoId);

  const painel = h('section.painel-conversa.cvp', { 'aria-label': 'Conversa filha' });
  limpar(f.corpo, painel);
  const ao401 = f.mae && f.mae.o && f.mae.o.ao401;
  const inst = new Conversa(sessaoId, painel, {
    aoFechar: () => fecharFolhaFilha({ restaurarFoco: true }),
    ao401,
    emFolha: true,
  });
  const rasc = lerRascunhoFolha(sessaoId);
  if (rasc && inst.texto) inst.texto.value = rasc;
  if (inst.texto) {
    inst.texto.addEventListener('input', () => salvarRascunhoFolha(sessaoId, inst.texto.value));
  }
  f.instancia = inst;
  inst.abrir();
  atualizarBarraFolha();
}

export function folhaFilhaAberta() {
  return folhaAtual;
}

export function fecharFolhaFilha({ restaurarFoco = true } = {}) {
  const f = folhaAtual;
  if (!f) return false;
  folhaAtual = null;
  if (f.instancia) {
    if (f.instancia.texto) salvarRascunhoFolha(f.sessaoId, f.instancia.texto.value);
    f.instancia.fechar();
    f.instancia = null;
  }
  if (f.aoTecla && typeof document !== 'undefined') {
    document.removeEventListener('keydown', f.aoTecla, true);
  }
  if (f.veu) f.veu.remove();
  if (f.el) f.el.remove();
  if (restaurarFoco && f.origem && f.origem.isConnected && typeof f.origem.focus === 'function') {
    try { f.origem.focus({ preventScroll: true }); } catch { f.origem.focus(); }
  }
  return true;
}

/**
 * Abre a conversa filha por cima da principal sem desmontar #conversa nem alterar seu scroll.
 * Desktop (>=1280px): modal largo com botão ⤢ para promover pra aba.
 * Mobile (<1280px): sheet full-screen (100dvh, z-index > 60, safe-area-inset-bottom).
 */
export function abrirFolhaFilha({ sessao, mae, delegado = null, origem = null, evento = null } = {}) {
  if (!sessao) return null;
  // Cmd/Ctrl+clique no chip do delegado abre direto em aba sem desmontar a principal.
  if (evento && (evento.metaKey || evento.ctrlKey)) {
    emitir('abrir-sessao', { sessao, origem, emAba: true });
    return null;
  }
  garantirCssFolha();
  garantirOuvintesGlobais();

  if (folhaAtual) {
    folhaAtual.mae = mae || folhaAtual.mae;
    if (origem) folhaAtual.origem = origem;
    montarConversaNaFolha(sessao, delegado);
    return folhaAtual;
  }

  const veu = h('div.n3a-folha-veu', { 'data-folha-veu': '1' });
  veu.addEventListener('click', () => fecharFolhaFilha({ restaurarFoco: true }));

  const elOrigemTxt = h('span.n3a-folha-origem-txt');
  const btOrigem = h('button.n3a-folha-origem', {
    type: 'button',
    'data-acao': 'folha-voltar-mae',
  }, h('span', { 'aria-hidden': 'true' }, '←'), elOrigemTxt);
  btOrigem.addEventListener('click', () => fecharFolhaFilha({ restaurarFoco: true }));

  const btProxima = botao('Próxima que pede', {
    classe: 'pequeno n3a-folha-proxima',
    'data-acao': 'folha-proxima-pede',
    'data-tem-proxima': 'false',
  }, () => {
    if (folhaAtual && folhaAtual.proxima) {
      montarConversaNaFolha(folhaAtual.proxima.sessao, folhaAtual.proxima);
    }
  });

  const btPromover = botao('⤢ Abrir em aba', {
    classe: 'fantasma pequeno n3a-folha-promover',
    'data-acao': 'folha-promover-aba',
    rotuloAria: 'Abrir conversa em aba',
    title: 'Promover esta conversa para uma aba',
  }, () => {
    if (!folhaAtual) return;
    const id = folhaAtual.sessaoId;
    const texto = folhaAtual.instancia && folhaAtual.instancia.texto ? folhaAtual.instancia.texto.value : lerRascunhoFolha(id);
    salvarRascunhoFolha(id, texto);
    if (texto) rascunhoPromovido = { sessao: id, texto };
    fecharFolhaFilha({ restaurarFoco: false });
    emitir('abrir-sessao', { sessao: id, emAba: true });
  });

  const btFechar = botao('', {
    classe: 'fantasma icone',
    icone: 'fechar',
    rotuloAria: 'Fechar folha da conversa filha',
    'data-acao': 'folha-fechar',
  }, () => fecharFolhaFilha({ restaurarFoco: true }));

  const elAcessoSlot = h('div.n3a-folha-acesso', { hidden: true });
  const cab = h('header.n3a-folha-cab',
    btOrigem,
    elAcessoSlot,
    h('div.n3a-folha-acoes', btProxima, btPromover, btFechar),
  );
  const corpo = h('div.n3a-folha-corpo');
  const el = h('section.n3a-folha', {
    id: 'folha-conversa-filha',
    role: 'dialog',
    'aria-modal': 'true',
    'aria-label': 'Conversa filha',
    'data-sessao-filha': sessao,
  }, cab, corpo);

  const aoTecla = (e) => {
    if (!folhaAtual) return;
    if (e.key === 'Tab') {
      const focaveis = [...el.querySelectorAll('a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), summary, [tabindex]:not([tabindex="-1"])')]
        .filter((n) => n && !n.hidden && (!n.closest || !n.closest('[hidden]')));
      if (!focaveis.length) return;
      const prim = focaveis[0];
      const ult = focaveis[focaveis.length - 1];
      const ativo = typeof document !== 'undefined' ? document.activeElement : null;
      if (e.shiftKey && (ativo === prim || !el.contains(ativo))) {
        e.preventDefault();
        if (typeof ult.focus === 'function') ult.focus();
      } else if (!e.shiftKey && (ativo === ult || !el.contains(ativo))) {
        e.preventDefault();
        if (typeof prim.focus === 'function') prim.focus();
      }
      return;
    }
    if (e.key !== 'Escape') return;
    if (typeof document !== 'undefined' && document.querySelector('dialog[open]')) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    fecharFolhaFilha({ restaurarFoco: true });
  };
  if (typeof cab.addEventListener === 'function') {
    let sy = 0; let sx = 0; let swiping = false;
    cab.addEventListener('pointerdown', (e) => {
      sx = e.clientX || 0; sy = e.clientY || 0; swiping = true;
    });
    cab.addEventListener('pointermove', (e) => {
      if (!swiping || !folhaAtual) return;
      const dy = (e.clientY || 0) - sy;
      const dx = (e.clientX || 0) - sx;
      if (dy > 70 && dy > Math.abs(dx) * 1.4) {
        swiping = false;
        animarSaida(el, () => fecharFolhaFilha({ restaurarFoco: true }), { duracao: 150 });
      }
    });
    const fimSwipe = () => { swiping = false; };
    cab.addEventListener('pointerup', fimSwipe);
    cab.addEventListener('pointercancel', fimSwipe);
  }
  if (typeof document !== 'undefined') {
    document.addEventListener('keydown', aoTecla, true);
    document.body.append(veu, el);
  }

  folhaAtual = {
    el, veu, corpo, mae, origem: origem || (typeof document !== 'undefined' ? document.activeElement : null),
    sessaoId: sessao, delegado, instancia: null, proxima: null,
    btOrigem, elOrigemTxt, elAcessoSlot, btProxima, btPromover, btFechar, aoTecla,
  };
  montarConversaNaFolha(sessao, delegado);
  if (typeof btFechar.focus === 'function') {
    try { btFechar.focus({ preventScroll: true }); } catch { btFechar.focus(); }
  }
  return folhaAtual;
}

// ---------------------------------------------------------------------------
// P1 · Cartões ricos de delegados (progresso estruturado + agora_faz + travada)
// ---------------------------------------------------------------------------
export function criarCartaoDelegadoRico(d, { animar = true, mae = null, aoAbrir = null } = {}) {
  garantirCssFolha();
  const estCls = d.superada ? 'superada' : d.estado;
  const estRot = d.superada
    ? 'Tentativa anterior'
    : (d.estado === 'concluido' && d.parecer ? ROTULO_PARECER[d.parecer] : (ROTULO_ESTADO_MULTI[d.estado] || d.estado));
  const parCls = d.estado === 'concluido' && d.parecer ? `.ma-par-${d.parecer}` : '';

  const rotulo = rotuloParticipante(d);
  const nomeEl = h('span.n3a-eq-nome');
  revelarEm(nomeEl, `${d.nivel >= 2 ? '↳ ' : ''}${rotulo}`);

  if (d.agente) garantirCssSimbolos();
  const simEl = d.agente
    ? h('span.n3a-eq-sim', { 'aria-hidden': 'true' }, simboloAgente(d.agente, { tamanho: 16 }))
    : null;

  const cobr = Number(d.cobrancas) > 0
    ? h('span.n3a-eq-cobr', `${Math.floor(Number(d.cobrancas))} ${Math.floor(Number(d.cobrancas)) === 1 ? 'cobrança' : 'cobranças'}`)
    : null;

  const seloAcesso = modoDoDelegado(d) === 'sem_permissao'
    ? criarSeloAcessoTotal({ modoClasse: 'sem_permissao', mini: true })
    : null;

  const topo = h('div.n3a-eq-topo',
    criarAvatarMultiAgente(d, { tamanho: 'pp', animar: animar && !d.superada }),
    simEl,
    nomeEl,
    seloAcesso,
    cobr,
    h(`span.n3a-eq-selo.ma-est-${estCls}${parCls}`, estRot),
  );

  const prog = formatarProgressoDelegado(d);
  let elProg = null;
  if (prog) {
    const txtProg = h('span.n3a-eq-prog-txt');
    revelarEm(txtProg, prog.texto);
    elProg = h('div.n3a-eq-prog',
      prog.total > 0 ? h('progress', { max: String(prog.total), value: String(prog.passo), 'aria-label': `Progresso ${prog.passo} de ${prog.total}` }) : null,
      txtProg,
    );
  }

  const agoraTxt = txt(d.agora_faz).trim();
  const assuntoTxt = txt(d.assunto).trim();
  const linhaViva = agoraTxt || (assuntoTxt && assuntoTxt !== rotulo ? assuntoTxt : '');
  let elAgora = null;
  if (linhaViva) {
    elAgora = h('div.n3a-eq-agora', { 'data-agora-faz': d.agora_faz ? '1' : '0' });
    revelarEm(elAgora, linhaViva);
  }

  const attrs = {
    'data-ma-estado': estCls,
    'data-ma-papel': d.papel || 'delegado',
    title: tooltipParticipante(d),
  };

  if (d.sessao) {
    const bt = h(`button.n3a-eq-card.ma-est-${estCls}${parCls}`, {
      type: 'button',
      'data-abrir-sessao': d.sessao,
      'aria-label': `${rotuloParticipante(d)}, ${estRot}${prog ? `, ${prog.texto}` : ''}${linhaViva ? `: ${linhaViva}` : ''}. Abrir conversa`,
      ...attrs,
    }, topo, elProg, elAgora);
    bt.addEventListener('click', (e) => {
      e.stopPropagation();
      if (aoAbrir) aoAbrir(d.sessao, bt, e, d);
      else abrirFolhaFilha({ sessao: d.sessao, mae, delegado: d, origem: bt, evento: e });
    });
    return bt;
  }

  return h(`div.n3a-eq-card.n3a-eq-fixo.ma-est-${estCls}${parCls}`, attrs, topo, elProg, elAgora);
}

/**
 * Aprimora a faixa de equipe dentro de `Conversa` quando aberta (`padrao` ou `expandida`),
 * substituindo os chips simples pelos cartões ricos com progresso estruturado, `agora_faz` e `travada`.
 */
export function enriquecerFaixaEquipe(c, equipeBruta) {
  if (!c || !c.elFaixaEquipe || c.elFaixaEquipe.hidden || c.modoEquipe === 'recolhida') return false;
  const painel = c.elFaixaEquipe.querySelector('.ma-equipe-painel');
  if (!painel) return false;
  garantirCssFolha();
  const eqBruta = equipeBruta || (c.info && c.info.equipe);
  const eq = normalizarEquipe(eqBruta);
  eq.delegados = mesclarCamposExtrasDelegados(eq.delegados, eqBruta);
  atualizarBadgeEquipeEsperando(c);
  if (!eq.delegados.length && !eq.superadas.length) return false;

  const animar = (c.info.estado || 'livre') !== 'fechada';
  const aoAbrir = (id, origem, ev, del) => abrirFolhaFilha({ sessao: id, mae: c, delegado: del, origem, evento: ev });
  const focoReserva = [c.btFechar, c.btVoltar, c.btMenu, c.texto];

  if (c.modoEquipe === 'padrao') {
    const alvo = painel.querySelector('.ma-equipe-padrao');
    if (!alvo) return false;
    const ocultos = Math.max(0, eq.delegados.length - LIMITE_VISIVEL);
    const grade = h('div.n3a-eq-grade', eq.delegados.slice(0, LIMITE_VISIVEL).map((d) => criarCartaoDelegadoRico(d, { animar, mae: c, aoAbrir })));
    const btMais = ocultos > 0 || eq.superadas.length > 0
      ? botao(ocultos > 0 ? `+${ocultos} mais` : `Anteriores (${eq.superadas.length})`, { classe: 'pequeno ma-chip-mais', 'data-acao': 'equipe-mais' }, () => {
        c.modoEquipe = 'expandida';
        estado.modoEquipeSessao.set(c.sessao, 'expandida');
        c.atualizarEquipe(true);
      })
      : null;
    substituirPreservandoFoco(alvo, [grade, btMais], focoReserva);
    return true;
  }

  const rol = painel.querySelector('.ma-equipe-rolagem');
  if (!rol) return false;
  const blocos = [];
  if (eq.delegados.length) {
    blocos.push(h('div.n3a-eq-grade', eq.delegados.map((d) => criarCartaoDelegadoRico(d, { animar, mae: c, aoAbrir }))));
  }
  if (eq.superadas.length) {
    blocos.push(h('div.ma-superadas',
      h('div.ma-superadas-tit', 'Tentativas anteriores'),
      h('div.n3a-eq-grade', eq.superadas.map((d) => criarCartaoDelegadoRico(d, { animar: false, mae: c, aoAbrir }))),
    ));
  }
  substituirPreservandoFoco(rol, blocos, focoReserva);
  return true;
}
