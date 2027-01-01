// Utilitários compartilhados pelas vistas (Conversas e Por ti moram em lazy/).

import { h, limpar } from './dom.js';
import { criarAvatar } from './avatar.js';
import { estado, emitir, sessaoFixada } from './estado.js';
import { txt, rotuloAgenteModelo } from './util.js';

export function esqueleto(n = 3, alto = false) {
  return h('div.esqueleto', { 'aria-busy': 'true', 'aria-label': 'Carregando' },
    Array.from({ length: n }, () => h(`div.esqueleto-item${alto ? '.alto' : ''}`)));
}

export const LIMITES_CONTA = { pessoaMax: 128, senhaMin: 12, senhaMax: 128 };
export function camposConta() {
  const L = LIMITES_CONTA;
  return {
    pessoa: h('input.campo', { name: 'pessoa', autocomplete: 'username', required: true, maxlength: String(L.pessoaMax), autocapitalize: 'none', spellcheck: 'false' }),
    senha: h('input.campo', { name: 'senha', type: 'password', autocomplete: 'current-password', required: true, minlength: String(L.senhaMin), maxlength: String(L.senhaMax) }),
  };
}

export const rascunhosDuvida = new Map();
export const duvidasDescartadas = new Set();

export function descartarDuvidaOtimista(d, o = {}) {
  if (!d || d.id == null) return;
  const id = String(d.id);
  duvidasDescartadas.add(id);
  rascunhosDuvida.delete(id);
  o.aoMudar?.();
  emitir('contador');
  return import('./lazy/n3a-duvida-conversa.js').then((m) => m.descartarDuvidaNaTela(d, o, duvidasDescartadas, rascunhosDuvida));
}

export function opcoesDaDuvida(v) {
  let lista = v;
  if (typeof v === 'string') {
    try {
      lista = JSON.parse(v);
    } catch {
      lista = [];
    }
  }
  if (!Array.isArray(lista)) return [];
  return lista
    .map((x) => (typeof x === 'string' ? x : x && typeof x === 'object' ? txt(x.rotulo || x.texto || x.nome) : ''))
    .filter((x) => typeof x === 'string' && x.trim())
    .slice(0, 8);
}

export function estadoVazio(id, titulo, frase, acao) {
  return h('div.vazio', criarAvatar(id, 'dormindo', 'g'), h('h2', titulo), h('p', frase), acao || null);
}

export function rotularEspecialista(el, s) {
  const f = s && s.funcionario;
  const sl = f ? txt(f.slug || f).trim().replace(/^@+/, '') : '';
  const nm = f ? txt(f.nome).trim() : '';
  const r = nm || (sl ? `@${sl}` : '');
  el.hidden = !r;
  if (!r) {
    el._assinEsp = '';
    return '';
  }
  const sub = sl && nm && nm.toLowerCase() !== sl.toLowerCase() ? `@${sl}` : '';
  const tit = f.cargo ? `${r} · ${f.cargo}` : r;
  const assin = `${r}\0${sub}\0${tit}`;
  if (el._assinEsp !== assin) {
    el._assinEsp = assin;
    limpar(el, h('span.esp-nome', r), sub ? h('span.esp-slug.mono', sub) : null);
    el.setAttribute('title', tit);
  }
  return r;
}

export function normalizarBusca(v) {
  return txt(v)
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase();
}

export function textoBusca(s) {
  const eq = s && s.equipe && typeof s.equipe === 'object' ? s.equipe : null;
  const f = s && s.funcionario;
  const extras = f ? [f.nome, f.slug, f.cargo] : [];
  if (eq && eq.mae) extras.push(eq.mae.slug, eq.mae.nome);
  if (eq && Array.isArray(eq.delegados)) {
    for (const d of eq.delegados) if (d) extras.push(d.slug, d.nome, d.assunto, d.sessao, d.agente);
  }
  const itensOrq = estado && estado.orqEstado && Array.isArray(estado.orqEstado.itens) ? estado.orqEstado.itens : null;
  if (itensOrq && s) {
    const sid = txt(s.sessao);
    const cid = s.conversa_id != null ? String(s.conversa_id) : '';
    for (const it of itensOrq) {
      if (!it) continue;
      if ((sid && txt(it.sessao) === sid) || (cid && it.conversa_id != null && String(it.conversa_id) === cid)) {
        extras.push(it.texto, it.quem, it.funcionario_slug, it.funcionario_nome, it.conversa_titulo, it.erro, it.motivo);
      }
    }
  }
  return normalizarBusca([s.titulo, s.pasta, s.agente, s.sessao, s.no, s.modelo, s.conversa_id, ...extras].map((x) => txt(x)).join(' '));
}

export function ordenarSessoes(lista) {
  return [...lista].sort((a, b) => {
    const fa = sessaoFixada(a && a.sessao) ? 1 : 0;
    const fb = sessaoFixada(b && b.sessao) ? 1 : 0;
    if (fa !== fb) return fb - fa;
    return (Date.parse(b.ultima_atividade) || 0) - (Date.parse(a.ultima_atividade) || 0);
  });
}

export function mesmosFilhos(pai, nos) {
  const atuais = pai.childNodes;
  if (atuais.length !== nos.length) return false;
  for (let i = 0; i < nos.length; i++) if (atuais[i] !== nos[i]) return false;
  return true;
}

export function cartaoDaOrigem(origem, raiz = document) {
  const el = origem && typeof origem.closest === 'function' ? origem.closest('[data-sessao]') : null;
  const id = el && el.getAttribute('data-sessao');
  if (!id) return null;
  let reserva = null;
  for (const c of raiz.querySelectorAll('.cartao-sessao[data-sessao]')) {
    if (c.getAttribute('data-sessao') !== id || !c.isConnected) continue;
    if (!c.closest || !c.closest('[hidden]')) return c;
    if (!reserva) reserva = c;
  }
  return reserva;
}

export function rotularAgente(el, s) {
  const r = rotuloAgenteModelo(s.agente, s.modelo);
  if (el.textContent !== r.texto) el.textContent = r.texto;
  for (const a of ['title', 'aria-label']) if (r.dica) el.setAttribute(a, r.dica); else el.removeAttribute(a);
  return el;
}
