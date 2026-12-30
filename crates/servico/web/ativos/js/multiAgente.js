// Primitivas visuais e modelo multi-agente (6 estados, 4 papéis, superada, 0% CPU estático).
// DOM 100% seguro (W-11, C-8, TW-16): sem estilos inline e sem montagem HTML por texto.

import { h, botao } from './dom.js';
import { criarAvatar, indicadorAtivo } from './avatar.js';
import { txt, modeloCurto } from './util.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

export const ESTADOS_MULTI = ['trabalhando', 'enfileirado', 'esperando', 'concluido', 'erro', 'parou'];
export const PAPEIS_MULTI = ['principal', 'delegado', 'revisor', 'subchat'];
export const PRIORIDADE_ESTADO = { trabalhando: 0, erro: 1, travada: 1, esperando: 2, enfileirado: 3, parou: 4, concluido: 5 };
export const ROTULO_ESTADO_MULTI = { trabalhando: 'Trabalhando', enfileirado: 'Na fila', esperando: 'Esperando', concluido: 'Concluído', erro: 'Erro', travada: 'Travada', parou: 'Parou' };
export const ROTULO_PAPEL = { principal: 'Principal', delegado: 'Delegado', revisor: 'Revisor', subchat: 'Subchat' };
export const ROTULO_PARECER = { aprovado: 'Aprovado', ajustes: 'Ajustes', bloqueado: 'Bloqueado' };

const LIMITE_VISIVEL = 4;
const ALIAS_ESTADO = {
  trabalhando: 'trabalhando', rodando: 'trabalhando', enfileirado: 'enfileirado', enfileirada: 'enfileirado',
  esperando: 'esperando', esperando_permissao: 'esperando', concluido: 'concluido', concluida: 'concluido',
  respondida: 'concluido', devolvida: 'concluido', erro: 'erro', travada: 'travada', travado: 'travada',
  parou: 'parou', parada: 'parou', parado: 'parou', parada_no_limite: 'parou', bloqueada: 'parou',
};
const CHAVE_CONT = { trabalhando: 'trabalhando', enfileirado: 'enfileirados', esperando: 'esperando', concluido: 'concluidos', erro: 'erros', travada: 'travadas', parou: 'parados' };
const ESTADO_CANVAS = { trabalhando: 'rodando', esperando: 'esperando_permissao', enfileirado: 'esperando_permissao', erro: 'esperando_permissao', travada: 'esperando_permissao', concluido: 'livre', parou: 'dormindo' };

export const normalizarEstadoMulti = (v) => ALIAS_ESTADO[String(v || '').trim().toLowerCase()] || 'parou';
export const normalizarParecer = (v) => { const p = String(v || '').trim().toLowerCase(); return ROTULO_PARECER[p] ? p : ''; };
export function normalizarPapel(papel, tipo) {
  const p = String(papel || '').trim().toLowerCase();
  const t = String(tipo || '').trim().toLowerCase();
  return p === 'principal' || t === 'principal' ? 'principal' : p === 'revisor' || t === 'revisao' ? 'revisor' : p === 'subchat' || t === 'subchat' ? 'subchat' : 'delegado';
}
export function estadoSessaoParaMulti(s) {
  if (!s || typeof s !== 'object') return 'parou';
  if (s.estado === 'rodando') return 'trabalhando';
  if (s.estado === 'erro') return 'erro';
  if (s.estado === 'esperando_permissao') return 'esperando';
  if (s.estado === 'parada_no_limite' || s.interrompida) return 'parou';
  if (s.estado === 'fechada') return 'concluido';
  if (s.estado === 'livre' || s.estado === 'dormindo') return Number(s.itens_na_fila) > 0 ? 'enfileirado' : 'concluido';
  return 'parou';
}

export const estadoMultiAnimado = (est) => est === 'trabalhando' || est === 'enfileirado' || est === 'esperando';
export const avatarUsaLoop = (est, superada, animar = true) => animar !== false && !superada && (est === 'trabalhando' || est === 'esperando');

const limparSlug = (v) => String(v || '').trim().replace(/^@+/, '').toLowerCase();
const truncar = (s, max) => { const t = String(s || '').trim(); return t.length <= max ? t : `${t.slice(0, Math.max(1, max - 1))}…`; };
const numInt = (v) => (Number.isFinite(Number(v)) && Number(v) >= 0 ? Math.floor(Number(v)) : 0);
const ts = (d) => Date.parse(d.atualizado_em || d.criado_em) || 0;

const PROVEDORES_AGENTE = new Set(['antigravity', 'claude', 'codex', 'grok', 'opencode', 'deepseek', 'gemini']);
const ehNomeProvedor = (nome, agente) => {
  const n = String(nome || '').trim().toLowerCase();
  if (!n) return true;
  const a = String(agente || '').trim().toLowerCase();
  return (Boolean(a) && n === a) || PROVEDORES_AGENTE.has(n);
};

export const chaveAvatarParticipante = (d) => (d && typeof d === 'object' ? limparSlug(d.slug) || txt(d.agente).trim() || txt(d.sessao).trim() || 'agente' : 'agente');
export function rotuloParticipante(d) {
  if (!d || typeof d !== 'object') return 'Agente';
  const slug = limparSlug(d.slug);
  if (slug) return `@${slug}`;
  const nome = txt(d.nome).trim();
  if (nome && !ehNomeProvedor(nome, d.agente)) return nome;
  const assunto = txt(d.assunto).trim();
  if (assunto) return truncar(assunto, 40);
  return nome || txt(d.agente).trim() || (d.sessao ? (d.papel === 'subchat' ? `sub ${d.sessao.slice(0, 10)}` : d.sessao.slice(0, 12)) : 'Agente');
}
export function rotuloMae(mae) {
  if (!mae || typeof mae !== 'object') return '';
  const slug = limparSlug(mae.slug);
  if (slug) return `@${slug}`;
  const nome = txt(mae.nome).trim();
  if (nome && !ehNomeProvedor(nome, mae.agente)) return nome;
  const tit = txt(mae.titulo).trim();
  if (tit) return truncar(tit, 36);
  return nome || txt(mae.agente).trim() || txt(mae.sessao).trim();
}

function compararDelegados(a, b) {
  return (PRIORIDADE_ESTADO[a.estado] ?? 4) - (PRIORIDADE_ESTADO[b.estado] ?? 4)
    || ts(b) - ts(a)
    || a.nivel - b.nivel
    || String(a.slug || a.nome || '').localeCompare(String(b.slug || b.nome || ''));
}

export function normalizarEquipe(bruta) {
  const zero = { total: 0, trabalhando: 0, enfileirados: 0, esperando: 0, concluidos: 0, parados: 0, erros: 0 };
  if (!bruta || typeof bruta !== 'object') return { mae: null, delegados: [], superadas: [], resumo: zero };
  const mb = bruta.mae && typeof bruta.mae === 'object' && typeof bruta.mae.sessao === 'string' ? bruta.mae : null;
  const mae = mb ? { sessao: mb.sessao, titulo: txt(mb.titulo).trim(), agente: txt(mb.agente).trim(), slug: limparSlug(mb.slug) || null, nome: txt(mb.nome).trim() || rotuloMae(mb) } : null;
  const delegados = [];
  const superadas = [];
  for (const it of Array.isArray(bruta.delegados) ? bruta.delegados : []) {
    if (!it || typeof it !== 'object') continue;
    const tipo = txt(it.tipo, 'repasse').trim().toLowerCase() || 'repasse';
    const slug = limparSlug(it.slug) || null;
    const d = {
      troca_id: typeof it.troca_id === 'string' ? it.troca_id : null, tipo,
      papel: normalizarPapel(it.papel, tipo), sessao: typeof it.sessao === 'string' && it.sessao ? it.sessao : null,
      slug, nome: txt(it.nome).trim() || (slug ? `@${slug}` : txt(it.agente, 'Agente')),
      estado: normalizarEstadoMulti(it.estado), superada: it.superada === true, parecer: normalizarParecer(it.parecer),
      assunto: txt(it.assunto).trim(), modelo: txt(it.modelo).trim(), agente: txt(it.agente).trim(),
      nivel: Math.max(1, numInt(it.nivel) || 1), criado_em: txt(it.criado_em),
      fim_em: typeof it.fim_em === 'string' ? it.fim_em : null, atualizado_em: txt(it.atualizado_em || it.criado_em),
    };
    for (const k of ['plano_passo', 'plano_total', 'plano_titulo', 'agora_faz', 'cobrancas', 'mae_titulo']) {
      if (it[k] !== undefined && it[k] !== null && it[k] !== '') d[k] = it[k];
    }
    (d.superada ? superadas : delegados).push(d);
  }
  delegados.sort(compararDelegados);
  superadas.sort((a, b) => ts(b) - ts(a));
  const calc = { ...zero };
  for (const d of delegados) {
    calc.total++;
    const ch = CHAVE_CONT[d.estado] || 'parados';
    calc[ch] = (calc[ch] || 0) + 1;
  }
  const rb = bruta.resumo && typeof bruta.resumo === 'object' ? bruta.resumo : null;
  const resumo = rb && numInt(rb.total) > calc.total
    ? { ...Object.fromEntries(Object.keys(zero).map((k) => [k, numInt(rb[k])])), ...(numInt(rb.travadas) ? { travadas: numInt(rb.travadas) } : {}) }
    : calc;
  return { mae, delegados, superadas, resumo };
}

export const temEquipe = (eq) => !!(eq && (eq.mae || eq.delegados.length || eq.superadas.length));

export function estadoDominante(eq) {
  const r = eq && eq.resumo;
  if (!r) return 'concluido';
  if (r.trabalhando > 0) return 'trabalhando';
  if (r.erros > 0) return 'erro';
  if (r.travadas > 0) return 'travada';
  if (r.esperando > 0) return 'esperando';
  if (r.enfileirados > 0) return 'enfileirado';
  if (r.parados > 0) return 'parou';
  return 'concluido';
}

export function pilulaResumoEquipe(r) {
  if (!r || !r.total) return null;
  const t = r.total;
  const del = t === 1 ? 'delegado' : 'delegados';
  const f = (n, s, p, c, tom) => ({ texto: `${n} ${n === 1 ? s : p} · ${t} ${del}`, compacto: `${n} ${c} · ${t}`, tom });
  if (r.trabalhando > 0) return f(r.trabalhando, 'trabalhando', 'trabalhando', 'ativos', 'ok');
  if (r.erros > 0) return f(r.erros, 'erro', 'erros', 'erro', 'erro');
  if (r.travadas > 0) return f(r.travadas, 'travada', 'travadas', 'trav.', 'erro');
  if (r.esperando > 0) return f(r.esperando, 'esperando', 'esperando', 'esp.', 'vez');
  if (r.enfileirados > 0) return f(r.enfileirados, 'na fila', 'na fila', 'fila', 'vez');
  if (r.parados > 0) return f(r.parados, 'parado', 'parados', 'par.', 'vez');
  return { texto: `${t} ${del} · ${t === 1 ? 'concluído' : 'concluídos'}`, compacto: `${t} ok`, tom: 'neutro' };
}

export function indicadorCabecalhoEquipe(r) {
  if (!r || !r.total) return null;
  if (r.trabalhando > 0) return { texto: `+${r.trabalhando}`, tom: 'ok', rotulo: `${r.trabalhando} ${r.trabalhando === 1 ? 'delegado trabalhando' : 'delegados trabalhando'}` };
  const prob = (r.erros || 0) + (r.travadas || 0);
  if (prob > 0) return { texto: `${prob}!`, tom: 'erro', rotulo: `${prob} ${prob === 1 ? 'delegado com problema' : 'delegados com problema'}` };
  return null;
}

export function tooltipParticipante(d) {
  const quem = d.nome && d.slug ? `${d.nome} (@${d.slug})` : rotuloParticipante(d);
  const est = d.superada ? 'Tentativa anterior' : (d.estado === 'concluido' && d.parecer ? ROTULO_PARECER[d.parecer] : ROTULO_ESTADO_MULTI[d.estado]);
  const linhas = [`${quem} · ${ROTULO_PAPEL[d.papel] || 'Delegado'} · ${est}`];
  if (d.assunto && d.assunto !== quem) linhas.push(truncar(d.assunto, 84));
  if (d.sessao) linhas.push('Clique para abrir conversa');
  else if (d.modelo) linhas.push(truncar(modeloCurto(d.agente, d.modelo), 60));
  return linhas.slice(0, 3).join('\n');
}

export const assinaturaEquipe = (b) => {
  if (!b) return '';
  try { return JSON.stringify(b); } catch { return ''; }
};

export function participantePrincipal(s) {
  const f = s && s.funcionario;
  const slug = f ? limparSlug(txt(f.slug || f)) || null : null;
  const nome = txt(f && f.nome) || (slug ? `@${slug}` : txt(s && s.agente, 'Agente'));
  return {
    troca_id: null, tipo: 'principal', papel: 'principal',
    sessao: (s && s.sessao) || null, slug,
    nome, estado: estadoSessaoParaMulti(s),
    superada: false, parecer: '', assunto: txt(s && s.titulo),
    modelo: txt(s && s.modelo), agente: txt(s && s.agente), nivel: 0,
  };
}

const PAR_ACAO_FOCO = {
  'equipe-mais': ['equipe-menos', 'equipe-recolher', 'equipe-mais'],
  'equipe-menos': ['equipe-mais', 'equipe-recolher', 'equipe-menos'],
  'equipe-recolher': ['equipe-expandir', 'equipe-recolher'],
  'equipe-expandir': ['equipe-recolher', 'equipe-expandir'],
  'pedido-equipe-mais': ['pedido-equipe-menos', 'pedido-equipe-mais'],
  'pedido-equipe-menos': ['pedido-equipe-mais', 'pedido-equipe-menos'],
};

function focarSemRolar(el) {
  if (!el || typeof el.focus !== 'function' || el.hidden || el.disabled) return false;
  try { el.focus({ preventScroll: true }); } catch { el.focus(); }
  const doc = el.ownerDocument || (typeof document !== 'undefined' ? document : null);
  return !doc || doc.activeElement === el;
}

export function substituirPreservandoFoco(cont, conteudo, fallbackEl = null) {
  if (!cont) return;
  const doc = cont.ownerDocument || (typeof document !== 'undefined' ? document : null);
  const ativo = doc && doc.activeElement;
  const tinhaFoco = !!(ativo && ativo !== doc.body && typeof cont.contains === 'function' && cont.contains(ativo));
  let acao = null;
  let abrir = null;
  let sessao = null;
  let classe = '';
  let indice = 0;
  if (tinhaFoco) {
    const alvo = (typeof ativo.closest === 'function' && ativo.closest('button, [data-acao], [data-abrir-sessao], [data-sessao]')) || ativo;
    acao = alvo.getAttribute ? alvo.getAttribute('data-acao') : null;
    abrir = alvo.getAttribute ? alvo.getAttribute('data-abrir-sessao') : null;
    sessao = alvo.getAttribute ? alvo.getAttribute('data-sessao') : null;
    classe = typeof alvo.className === 'string' ? alvo.className : '';
    const bts = typeof cont.querySelectorAll === 'function' ? [...cont.querySelectorAll('button')] : [];
    const pos = bts.indexOf(alvo);
    if (pos >= 0) indice = pos;
  }

  const itens = conteudo == null ? [] : (Array.isArray(conteudo) ? conteudo.filter(Boolean) : [conteudo]);
  cont.replaceChildren(...itens);

  if (!tinhaFoco) return;
  const bts = typeof cont.querySelectorAll === 'function' ? [...cont.querySelectorAll('button')] : [];
  let destino = null;
  if (abrir) {
    const iguais = bts.filter((b) => b.getAttribute && b.getAttribute('data-abrir-sessao') === abrir);
    destino = iguais.find((b) => b.className === classe) || iguais[0] || null;
  }
  if (!destino && sessao) {
    destino = bts.find((b) => b.getAttribute && b.getAttribute('data-sessao') === sessao) || null;
  }
  if (!destino && acao) {
    const candidatos = PAR_ACAO_FOCO[acao] || [acao];
    for (const c of candidatos) {
      destino = bts.find((b) => b.getAttribute && b.getAttribute('data-acao') === c) || null;
      if (destino) break;
    }
  }
  if (!destino && bts.length) {
    destino = bts[Math.min(indice, bts.length - 1)];
  }
  if (focarSemRolar(destino)) return;
  const reservas = Array.isArray(fallbackEl) ? fallbackEl : [fallbackEl];
  for (const cand of reservas) {
    if (focarSemRolar(cand)) return;
  }
}

function svgMicro(caminhos) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 12 12');
  svg.setAttribute('width', '12');
  svg.setAttribute('height', '12');
  svg.setAttribute('class', 'ma-ico');
  svg.setAttribute('aria-hidden', 'true');
  for (const d of caminhos) {
    const p = document.createElementNS(SVG_NS, 'path');
    p.setAttribute('d', d);
    svg.append(p);
  }
  return svg;
}

const CAM_X = ['M3.5 3.5L8.5 8.5', 'M8.5 3.5L3.5 8.5'];
const CAM_OK = ['M3 6.2L5.2 8.4L9.2 3.8'];
const CAM_REL = ['M6 3.2V6.2L8.4 6.2'];

function criarMicroSelo(d, animar, paleta) {
  if (d.superada) return null;
  if (d.estado === 'trabalhando') {
    const ind = indicadorAtivo(paleta);
    if (!animar) ind.classList.add('ma-estatico');
    return ind;
  }
  if (d.estado === 'enfileirado') return h(`span.ma-selo.ma-selo-enfileirado${animar ? '' : '.ma-estatico'}`, { 'aria-hidden': 'true' }, h('i'), h('i'), h('i'));
  if (d.estado === 'esperando') return h(`span.ma-selo.ma-selo-esperando${animar ? '' : '.ma-estatico'}`, { 'aria-hidden': 'true' }, svgMicro(CAM_REL));
  if (d.estado === 'concluido') {
    const par = d.parecer || 'ok';
    return h(`span.ma-selo.ma-selo-concluido.ma-par-${par}`, { 'aria-hidden': 'true' }, svgMicro(par === 'bloqueado' ? CAM_X : CAM_OK));
  }
  if (d.estado === 'erro' || d.estado === 'travada') return h('span.ma-selo.ma-selo-erro', { 'aria-hidden': 'true' }, svgMicro(CAM_X));
  return h('span.ma-selo.ma-selo-parou', { 'aria-hidden': 'true' }, h('span.ma-stop-sq'));
}

const criarMiniAvatar = (d, animar, aoAbrir) => {
  const av = criarAvatarMultiAgente(d, { tamanho: 'p', animar });
  return d.sessao
    ? btAbrir('button.ma-mini-av', { 'data-ma-estado': d.estado, title: tooltipParticipante(d), 'aria-label': `Abrir ${rotuloParticipante(d)} (${ROTULO_ESTADO_MULTI[d.estado] || d.estado})` }, [av], d.sessao, aoAbrir)
    : h('span.ma-mini-av-fixo', { title: tooltipParticipante(d) }, av);
};

export function criarAvatarMultiAgente(d, { tamanho = 'p', animar = true, recorte = false } = {}) {
  const usaLoop = avatarUsaLoop(d.estado, d.superada, animar);
  const casulo = criarAvatar(chaveAvatarParticipante(d), d.superada ? 'dormindo' : (ESTADO_CANVAS[d.estado] || 'dormindo'), tamanho, undefined, { animar: usaLoop, semSelo: true });
  const estCls = d.superada ? 'superada' : d.estado;
  casulo.classList.add('ma-av', `ma-est-${estCls}`, `ma-papel-${d.papel || 'delegado'}`);
  if (d.estado === 'concluido' && d.parecer) casulo.classList.add(`ma-par-${d.parecer}`);
  if (!animar || d.superada || !estadoMultiAnimado(d.estado)) {
    casulo.classList.add('ma-estatico');
    casulo.classList.remove('est-trabalhando');
  }
  if (recorte) casulo.classList.add('ma-recorte');
  const selo = criarMicroSelo(d, animar, (casulo._av && casulo._av.ap && casulo._av.ap.paleta) || 'marca');
  if (selo) casulo.append(selo);
  return casulo;
}

export function criarConectorDelegacao(estadoDom, animar = true) {
  const ativo = animar && (estadoDom === 'trabalhando' || estadoDom === 'enfileirado');
  return h(`span.ma-conector.ma-est-${estadoDom}${ativo ? '.ma-anim' : '.ma-estatico'}`, { 'aria-hidden': 'true' }, h('i'), h('i'), h('i'));
}

export function criarPilulaResumo(resumo) {
  const r = pilulaResumoEquipe(resumo);
  if (!r) return null;
  return h(`span.selo.ma-resumo${r.tom === 'neutro' ? '' : `.${r.tom}`}`, { 'data-ma-resumo': r.tom },
    h('span.ma-res-longo', r.texto),
    h('span.ma-res-curto', r.compacto),
  );
}

const btAbrir = (sel, attrs, filhos, id, aoAbrir) => {
  const bt = h(sel, { type: 'button', 'data-abrir-sessao': id, ...attrs }, ...filhos);
  bt.addEventListener('click', (e) => {
    e.stopPropagation();
    if (aoAbrir) aoAbrir(id, bt, e);
  });
  return bt;
};

export function criarChipMae(mae, { modo = 'curto', aoAbrir } = {}) {
  if (!mae || !mae.sessao) return null;
  const quem = rotuloMae(mae);
  const dica = [`Conversa mãe: ${mae.nome || quem}`, mae.titulo ? truncar(mae.titulo, 80) : '', 'Clique para abrir conversa'].filter(Boolean).slice(0, 3).join('\n');
  const filhos = [h('span.ma-seta', { 'aria-hidden': 'true' }, '←')];
  if (modo === 'chat') {
    const av = criarAvatar(chaveAvatarParticipante(mae), 'livre', 'xs', undefined, { animar: false, semSelo: true });
    av.classList.add('ma-av', 'ma-estatico');
    filhos.push(av, h('span.ma-mae-txt', `Delegada por ${quem}`), mae.titulo ? h('span.ma-mae-tit', ` · ${truncar(mae.titulo, 44)}`) : null);
  } else {
    filhos.push(h('span.ma-mae-txt', quem));
  }
  return btAbrir(`button.ma-chip-mae${modo === 'chat' ? '.ma-chip-mae-chat' : ''}`, {
    'data-ma-mae': mae.sessao, title: dica,
    'aria-label': `Abrir conversa mãe ${quem}${mae.titulo ? `: ${mae.titulo}` : ''}`,
  }, filhos, mae.sessao, aoAbrir);
}

export function criarChipParticipante(d, { tamanhoAvatar = 'pp', animar = true, mostrarAssunto = false, aoAbrir } = {}) {
  const estCls = d.superada ? 'superada' : d.estado;
  const estTxt = d.superada ? 'anterior' : (d.estado === 'concluido' && d.parecer ? d.parecer : (ROTULO_ESTADO_MULTI[d.estado] || d.estado).toLowerCase());
  const parCls = d.estado === 'concluido' && d.parecer ? `.ma-par-${d.parecer}` : '';
  const filhos = [
    criarAvatarMultiAgente(d, { tamanho: tamanhoAvatar, animar: animar && !d.superada }),
    h('span.ma-chip-nome', `${d.nivel >= 2 ? '↳ ' : ''}${rotuloParticipante(d)}`),
    h(`span.ma-chip-est.ma-est-${estCls}${parCls}`, estTxt),
    mostrarAssunto && d.assunto ? h('span.ma-chip-ass', `· ${truncar(d.assunto, 28)}`) : null,
  ];
  const baseAttrs = { 'data-ma-estado': estCls, 'data-ma-papel': d.papel, title: tooltipParticipante(d) };
  if (d.sessao) {
    return btAbrir(`button.ma-chip.ma-est-${estCls}${parCls}`, {
      ...baseAttrs,
      'aria-label': `${rotuloParticipante(d)}, ${estTxt}${d.assunto ? `: ${d.assunto}` : ''}. Abrir conversa`,
    }, filhos, d.sessao, aoAbrir);
  }
  return h(`span.ma-chip.ma-chip-fixo.ma-est-${estCls}${parCls}`, baseAttrs, ...filhos);
}

export function criarPilhaAvatares(principal, delegados, { max = LIMITE_VISIVEL, tamanho = 'p', animar = true, clicavel = true, aoAbrir, sessaoOverflow, totalReal } = {}) {
  const itens = principal ? [principal, ...(delegados || [])] : [...(delegados || [])];
  const vis = itens.slice(0, max);
  const total = Number.isFinite(totalReal) ? Math.max(totalReal, itens.length) : itens.length;
  const sobra = Math.max(0, total - vis.length);
  const cont = h(`div.ma-pilha${clicavel ? '.ma-pilha-clicavel' : '.ma-pilha-mini'}`, { 'data-ma-pilha': String(total) });

  for (const p of vis) {
    const av = criarAvatarMultiAgente(p, { tamanho, animar, recorte: true });
    if (clicavel && p.sessao) {
      cont.append(btAbrir('button.ma-pilha-bt', {
        'data-ma-estado': p.superada ? 'superada' : p.estado,
        title: tooltipParticipante(p),
        'aria-label': `Abrir conversa de ${rotuloParticipante(p)} (${ROTULO_ESTADO_MULTI[p.estado] || p.estado})`,
      }, [av], p.sessao, aoAbrir));
    } else {
      cont.append(h('span.ma-pilha-item', { title: tooltipParticipante(p) }, av));
    }
  }
  if (sobra > 0) {
    cont.append(clicavel && sessaoOverflow
      ? btAbrir('button.ma-pilha-mais', { title: `Ver todos os ${total} agentes na conversa`, 'aria-label': `Mais ${sobra} agentes` }, [`+${sobra}`], sessaoOverflow, aoAbrir)
      : h('span.ma-pilha-mais', { 'aria-hidden': 'true' }, `+${sobra}`));
  }
  return cont;
}

function montarBlocoExpandido(equipe, { animar, mostrarAssunto, aoAbrir }) {
  const corpo = h('div.ma-equipe-rolagem');
  if (equipe.delegados.length) {
    corpo.append(h('div.ma-equipe-chips', equipe.delegados.map((d) => criarChipParticipante(d, { animar, mostrarAssunto, aoAbrir }))));
  }
  if (equipe.superadas.length) {
    corpo.append(h('div.ma-superadas',
      h('div.ma-superadas-tit', 'Tentativas anteriores'),
      h('div.ma-equipe-chips', equipe.superadas.map((d) => criarChipParticipante(d, { animar: false, mostrarAssunto, aoAbrir }))),
    ));
  }
  return corpo;
}

export function criarFaixaConversaCard(s, equipe, { animar = true, aoAbrir } = {}) {
  if (!temEquipe(equipe)) return null;
  const faixa = h(`div.ma-card-faixa${animar ? '' : '.ma-estatico'}`, { 'data-ma-faixa': 'conversa' });
  if (equipe.mae) faixa.append(criarChipMae(equipe.mae, { modo: 'curto', aoAbrir }));
  if (equipe.delegados.length) {
    const vis = equipe.delegados.slice(0, LIMITE_VISIVEL);
    const sobra = Math.max(0, equipe.resumo.total - vis.length);
    const avs = h('div.ma-mini-avs', { 'aria-label': 'Agentes delegados' },
      vis.map((d) => criarMiniAvatar(d, animar, aoAbrir)),
      sobra > 0 ? btAbrir('button.ma-mais-av', { title: `Mais ${sobra} delegados. Abrir conversa`, 'aria-label': `Mais ${sobra} delegados` }, [`+${sobra}`], s.sessao, aoAbrir) : null,
    );
    faixa.append(h('div.ma-deleg-linha', criarConectorDelegacao(estadoDominante(equipe), animar), avs, criarPilulaResumo(equipe.resumo)));
  }
  return faixa;
}

export function criarFaixaEquipePainel(equipe, { modo = 'padrao', animar = true, aoMudarModo, aoAbrir } = {}) {
  if (!equipe || (!equipe.delegados.length && !equipe.superadas.length)) return null;
  const raiz = h(`section.ma-equipe-painel.ma-modo-${modo}${animar ? '' : '.ma-estatico'}`, { 'aria-label': 'Equipe da conversa', 'data-ma-modo': modo });

  if (modo === 'recolhida') {
    raiz.append(h('div.ma-equipe-cab',
      h('span.ma-equipe-tit', 'Equipe'),
      equipe.delegados.length ? criarPilhaAvatares(null, equipe.delegados, { max: 4, tamanho: 'pp', animar, clicavel: false, totalReal: equipe.resumo.total }) : null,
      criarPilulaResumo(equipe.resumo),
      botao('Expandir', { classe: 'fantasma pequeno ma-acao-btn', 'data-acao': 'equipe-expandir' }, () => aoMudarModo && aoMudarModo('padrao')),
    ));
    return raiz;
  }

  raiz.append(h('div.ma-equipe-cab',
    h('span.ma-equipe-tit', 'Equipe'),
    criarPilulaResumo(equipe.resumo),
    h('div.ma-equipe-acoes',
      modo === 'expandida' ? botao('Mostrar menos', { classe: 'fantasma pequeno ma-acao-btn', 'data-acao': 'equipe-menos' }, () => aoMudarModo && aoMudarModo('padrao')) : null,
      botao('Recolher', { classe: 'fantasma pequeno ma-acao-btn', 'data-acao': 'equipe-recolher' }, () => aoMudarModo && aoMudarModo('recolhida')),
    ),
  ));

  if (modo === 'padrao') {
    const ocultos = Math.max(0, equipe.delegados.length - LIMITE_VISIVEL);
    raiz.append(h('div.ma-equipe-chips.ma-equipe-padrao',
      equipe.delegados.slice(0, LIMITE_VISIVEL).map((d) => criarChipParticipante(d, { animar, mostrarAssunto: true, aoAbrir })),
      ocultos > 0 || equipe.superadas.length > 0
        ? botao(ocultos > 0 ? `+${ocultos} mais` : `Anteriores (${equipe.superadas.length})`, { classe: 'pequeno ma-chip-mais', 'data-acao': 'equipe-mais' }, () => aoMudarModo && aoMudarModo('expandida'))
        : null,
    ));
    return raiz;
  }

  raiz.append(montarBlocoExpandido(equipe, { animar, mostrarAssunto: true, aoAbrir }));
  return raiz;
}

export function criarFaixaPedidoCaixa(equipe, { expandido = false, animar = true, aoAlternarExpandir, aoAbrir } = {}) {
  if (!temEquipe(equipe)) return null;
  const faixa = h(`div.ma-pedido-faixa${animar ? '' : '.ma-estatico'}`, { 'data-ma-faixa': 'pedido' });
  if (equipe.mae) faixa.append(criarChipMae(equipe.mae, { modo: 'curto', aoAbrir }));
  if (!equipe.delegados.length && !equipe.superadas.length) return faixa;

  const pref = equipe.resumo.trabalhando > 0
    ? h('span.ma-pedido-pref', animar ? indicadorAtivo('esmeralda') : null, 'Trabalhando:')
    : h('span.ma-pedido-pref', 'Equipe:');
  const con = criarConectorDelegacao(estadoDominante(equipe), animar);

  if (!expandido) {
    const ocultos = Math.max(0, equipe.delegados.length - LIMITE_VISIVEL);
    faixa.append(h('div.ma-equipe-chips', pref, con,
      equipe.delegados.slice(0, LIMITE_VISIVEL).map((d) => criarChipParticipante(d, { animar, mostrarAssunto: false, aoAbrir })),
      ocultos > 0 || equipe.superadas.length > 0
        ? botao(ocultos > 0 ? `+${ocultos} mais` : `Anteriores (${equipe.superadas.length})`, { classe: 'pequeno ma-chip-mais', 'data-acao': 'pedido-equipe-mais' }, (e) => { e.stopPropagation(); aoAlternarExpandir && aoAlternarExpandir(true); })
        : null,
    ));
    return faixa;
  }

  faixa.append(
    h('div.ma-pedido-exp-cab', pref, con, criarPilulaResumo(equipe.resumo),
      botao('Mostrar menos', { classe: 'fantasma pequeno ma-acao-btn', 'data-acao': 'pedido-equipe-menos' }, (e) => { e.stopPropagation(); aoAlternarExpandir && aoAlternarExpandir(false); })),
    montarBlocoExpandido(equipe, { animar, mostrarAssunto: false, aoAbrir }),
  );
  return faixa;
}

const mapaSess = (s) => (s instanceof Map ? s : new Map((Array.isArray(s) ? s : []).filter((x) => x?.sessao).map((x) => [x.sessao, x])));

export function resolverRaizSessaoId(id, sessoes) {
  const m = mapaSess(sessoes);
  let c = id;
  for (let i = 0, v = new Set(); i < 8 && c && !v.has(c); i++) {
    v.add(c);
    const s = m.get(c);
    const n = s && ((m.has(s.substituida_por) && s.substituida_por) || (m.has(s.equipe?.mae?.sessao) && s.equipe.mae.sessao));
    if (n && n !== c && !v.has(n)) c = n;
    else break;
  }
  return c || id;
}

export const ehFilhaAgrupada = (s, sessoes) => Boolean(s?.sessao && resolverRaizSessaoId(s.sessao, sessoes) !== s.sessao);
export const filhasDoGrupo = (r, sessoes) => (r?.sessao ? [...mapaSess(sessoes).values()].filter((s) => s?.sessao && s.sessao !== r.sessao && resolverRaizSessaoId(s.sessao, sessoes) === r.sessao) : []);

export function resumoGrupoSessao(r, sessoes, pFn) {
  const m = mapaSess(sessoes);
  const eq = normalizarEquipe(r?.equipe);
  const p = (id) => (pFn && id ? +pFn(id) || 0 : 0);
  let pendentes = r ? p(r.sessao) : 0;
  let rodando = r?.estado === 'rodando';
  let esperandoPermissao = Boolean(r && (r.estado === 'esperando_permissao' || pendentes > 0));
  let ultimaAtividade = Date.parse(r?.ultima_atividade) || 0;
  const v = new Set(r?.sessao ? [r.sessao] : []);
  const ver = (f) => {
    if (!f?.sessao || v.has(f.sessao)) return;
    v.add(f.sessao);
    ultimaAtividade = Math.max(ultimaAtividade, Date.parse(f.ultima_atividade) || 0);
    const np = p(f.sessao);
    pendentes += np;
    esperandoPermissao ||= f.estado === 'esperando_permissao' || np > 0;
    rodando ||= f.estado === 'rodando';
  };
  for (const d of eq.delegados) {
    ultimaAtividade = Math.max(ultimaAtividade, Date.parse(d.atualizado_em || d.criado_em) || 0);
    if (m.has(d.sessao)) ver(m.get(d.sessao));
    else { const np = p(d.sessao); pendentes += np; rodando ||= d.estado === 'trabalhando'; esperandoPermissao ||= np > 0; }
  }
  for (const s of filhasDoGrupo(r, m)) ver(s);
  const ativo = rodando || esperandoPermissao;
  return { ativo, estado: esperandoPermissao ? 'esperando_permissao' : rodando ? 'rodando' : r?.estado || 'livre', rodando, esperandoPermissao, pendentes, ultimaAtividade, totalAgentes: 1 + Math.max(eq.resumo.total, v.size - 1) };
}

export const ativasPorRaiz = (sessoes, pFn) => {
  const m = mapaSess(sessoes);
  return [...m.values()].filter((s) => s && !ehFilhaAgrupada(s, m)).map((s) => [s, resumoGrupoSessao(s, m, pFn)]).filter(([, g]) => g.ativo).sort(([, a], [, b]) => (b.esperandoPermissao - a.esperandoPermissao) || (b.ultimaAtividade - a.ultimaAtividade));
};

export const casaGrupo = (s, sessoes, { quem, busca, textoBuscaFn } = {}) => {
  const fs = (quem || busca) ? filhasDoGrupo(s, sessoes) : [];
  if (quem && txt(s.agente) !== quem && !normalizarEquipe(s.equipe).delegados.some((d) => txt(d.agente) === quem) && !fs.some((f) => txt(f.agente) === quem)) return false;
  return !busca || !textoBuscaFn || textoBuscaFn(s).includes(busca) || fs.some((f) => textoBuscaFn(f).includes(busca));
};
