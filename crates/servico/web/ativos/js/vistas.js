// Vistas Conversas e Por ti.

import { h, botao, limpar } from './dom.js';
import { criarAvatar, definirEstadoAvatar, reviverAvataresEm } from './avatar.js';
import { normalizarEquipe, temEquipe, assinaturaEquipe, criarFaixaConversaCard, substituirPreservandoFoco } from './multiAgente.js';
import { estado, ouvir, emitir, atualizarSessao, pendente, pendentesDaSessao, sessaoParada, sessaoFixada, sessaoNaoLida, podeEscrever, horaIso, duvidaAberta, nomeMaquina, rotuloNo } from './estado.js';
import { api, chamar, enc, novaChave, mensagemAmigavel } from './api.js';
import { criarCartaoPermissao } from './permissao.js';
import { blocoErro } from './conversa.js';
import { avisar } from './dialogos.js';
import { revelarEm } from './revelar.js';
import { ROTULO_ESTADO, txt, tempoRelativo, resumoPasta, textoGastoCurto, dicaGasto, rotuloAgenteModelo } from './util.js';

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

let duvMod = null;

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

const FILTROS_CONVERSAS = [
  ['ativas', 'Ativas', (s) => ['rodando', 'livre', 'esperando_permissao', 'dormindo'].includes(s.estado)],
  ['paradas', 'Paradas', (s) => sessaoParada(s)],
  ['concluidas', 'Concluídas', (s) => s.estado === 'fechada'],
  ['todas', 'Todas', () => true],
];

const SUBVISTAS_PORTI = [
  ['tudo', 'Tudo'],
  ['permissoes', 'Permissões'],
  ['duvidas', 'Dúvidas'],
  ['paradas', 'Paradas'],
  ['avisos', 'Avisos'],
  ['respondidas', 'Respondidas'],
];

export function rotularEspecialista(el, s) {
  const f = s && s.funcionario;
  const sl = f ? txt(f.slug || f).trim().replace(/^@+/, '') : '';
  const nm = f ? txt(f.nome).trim() : '';
  const r = nm || (sl ? `@${sl}` : '');
  el.hidden = !r;
  if (!r) return '';
  const sub = sl && nm && nm.toLowerCase() !== sl.toLowerCase() ? `@${sl}` : '';
  limpar(el, h('span.esp-nome', r), sub ? h('span.esp-slug.mono', sub) : null);
  el.setAttribute('title', f.cargo ? `${r} · ${f.cargo}` : r);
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
  el.textContent = r.texto;
  for (const a of ['title', 'aria-label']) if (r.dica) el.setAttribute(a, r.dica); else el.removeAttribute(a);
  return el;
}

export class VistaConversas {
  constructor(raiz, { aoRecarregar, aoNova }) {
    this.raiz = raiz;
    this.filtro = 'todas';
    this.no = '';
    this.agente = '';
    this.busca = '';
    this.cartoes = new Map();
    this.aoRecarregar = aoRecarregar;
    this.aoNova = aoNova;

    this.campoBusca = h('input.campo', { type: 'search', placeholder: 'Buscar por título, pasta, agente ou identificador', 'aria-label': 'Buscar conversas' });
    this.campoBusca.addEventListener('input', () => {
      this.busca = this.campoBusca.value.trim().toLowerCase();
      this.render();
    });
    this.selAgente = h('select.campo', { 'aria-label': 'Filtrar por agente' });
    this.selAgente.addEventListener('change', () => {
      this.agente = this.selAgente.value;
      this.render();
    });
    this.selNo = h('select.campo', { 'aria-label': 'Filtrar por máquina' });
    this.selNo.addEventListener('change', () => {
      this.no = this.selNo.value;
      this.render();
    });

    this.chips = new Map();
    const barraAbas = h('div.sub-abas', { role: 'tablist', 'aria-label': 'Estado das conversas' },
      FILTROS_CONVERSAS.map(([id, rot]) => {
        const cont = h('span.sub-cont', '0');
        const b = h('button.sub-aba', {
          type: 'button',
          role: 'tab',
          'aria-selected': id === this.filtro ? 'true' : 'false',
          'data-filtro': id,
        }, rot, ' ', cont);
        b.addEventListener('click', () => this.definirSubvista(id));
        this.chips.set(id, { bt: b, cont });
        return b;
      }),
    );

    this.lista = h('ul.lista.grade', { 'aria-label': 'Conversas' });
    this.corpo = h('div');
    this.btNova = botao('Nova conversa', { classe: 'primario', icone: 'novo', 'data-acao': 'nova-sessao' }, (e) => this.aoNova(e.currentTarget));
    limpar(raiz,
      h('div.vista-cab', h('h1', 'Conversas'), this.btNova),
      h('div.caixa-barra', barraAbas, h('div.filtros', { role: 'group', 'aria-label': 'Filtros' }, this.selAgente, this.selNo, this.campoBusca)),
      this.corpo,
    );
    ouvir('sessao', () => this.agendar());
    ouvir('sessoes-lista', () => this.render());
    ouvir('sessao-aberta', () => this.marcarAberta());
    ouvir('nos-lista', () => this.render());
    ouvir('contador', () => this.agendar());
    ouvir('areas-lista', () => this.render());
    ouvir('sessao-prefs', () => this.render());
    ouvir('estado-limpo', () => {
      clearTimeout(this.ag);
      this.ag = null;
      this.cartoes.clear();
      this.busca = '';
      this.no = '';
      this.agente = '';
      this.campoBusca.value = '';
      this.selAgente.replaceChildren();
      this.selNo.replaceChildren();
      this.lista.replaceChildren();
      limpar(this.corpo);
    });
  }

  agendar() {
    if (this.ag) return;
    this.ag = setTimeout(() => {
      this.ag = null;
      this.render();
    }, 50);
  }

  definirSubvista(id) {
    if (!this.chips.has(id)) id = 'todas';
    this.filtro = id;
    estado.subvista.conversas = id;
    for (const [k, obj] of this.chips) obj.bt.setAttribute('aria-selected', k === id ? 'true' : 'false');
    this.render();
  }

  definirBusca(t) {
    this.campoBusca.value = t;
    this.busca = t.trim().toLowerCase();
    this.render();
  }

  filtrarPorAgente(ag) {
    this.agente = ag || '';
    this.selAgente.value = this.agente;
    this.render();
  }

  render() {
    this.btNova.hidden = !podeEscrever();
    const nos = new Set([...estado.sessoes.values()].map((s) => s.no).filter(Boolean));
    for (const n of estado.nos) if (n && n.no) nos.add(n.no);
    const noAtual = this.no;
    limpar(this.selNo, h('option', { value: '' }, 'Onde: todas as máquinas'), [...nos].sort().map((n) => {
      const info = estado.nos.find((x) => x.no === n);
      return h('option', { value: n }, rotuloNo(info) ? `${rotuloNo(info)} (${n})` : n);
    }));
    this.selNo.value = nos.has(noAtual) ? noAtual : '';

    const agentes = new Set([...estado.sessoes.values()].map((s) => s.agente).filter(Boolean));
    const agAtual = this.agente;
    limpar(this.selAgente, h('option', { value: '' }, 'Quem: todos'), [...agentes].sort().map((a) => h('option', { value: a }, txt(a))));
    this.selAgente.value = agentes.has(agAtual) ? agAtual : '';

    const ordenar = typeof this._ordenarSessoes === 'function' ? this._ordenarSessoes : ordenarSessoes;
    const predMapa = this._predicadosConversas || null;
    const todas = ordenar([...estado.sessoes.values()]);
    for (const [id, , fnBase] of FILTROS_CONVERSAS) {
      const fn = (predMapa && predMapa[id]) || fnBase;
      const obj = this.chips.get(id);
      if (obj) obj.cont.textContent = String(todas.filter(fn).length);
    }

    if (estado.sessoesSituacao === 'carregando') {
      limpar(this.corpo, esqueleto(4));
      return;
    }
    if (estado.sessoesSituacao === 'erro') {
      limpar(this.corpo, blocoErro(estado.sessoesErro, () => this.aoRecarregar()));
      return;
    }
    if (!todas.length) {
      limpar(this.corpo, estadoVazio('sessoes-vazio', 'Nenhuma conversa ainda', 'Abra uma conversa em uma máquina conectada para trabalhar com um agente.',
        podeEscrever() ? botao('Nova conversa', { classe: 'primario', icone: 'novo' }, (e) => this.aoNova(e.currentTarget)) : null));
      return;
    }
    const fBase = FILTROS_CONVERSAS.find((x) => x[0] === this.filtro)[2];
    const f = (predMapa && predMapa[this.filtro]) || fBase;
    const vis = todas.filter((s) => f(s) && (!this.no || s.no === this.no) && (!this.agente || txt(s.agente) === this.agente) && (!this.busca || textoBusca(s).includes(this.busca)));
    if (!vis.length) {
      limpar(this.corpo, h('div.vazio', h('h2', 'Nada encontrado'), h('p', 'Nenhuma conversa combina com esses filtros.')));
      return;
    }
    const fatia = this._fatiar ? this._fatiar(vis) : vis.slice(0, 24);
    const ids = new Set(fatia.map((s) => s.sessao));
    for (const [id] of this.cartoes) if (!estado.sessoes.has(id)) this.cartoes.delete(id);
    const itens = fatia.map((s) => this.cartao(s).li);
    if (this.lista.parentNode !== this.corpo) limpar(this.corpo, this.lista);
    if (!mesmosFilhos(this.lista, itens)) this.lista.replaceChildren(...itens);
    for (const [id, c] of this.cartoes) if (!ids.has(id)) c.li.remove();
    this.marcarAberta();
  }

  cartao(s) {
    let c = this.cartoes.get(s.sessao);
    if (!c) {
      const av = criarAvatar((s.funcionario && s.funcionario.slug) || txt(s.agente) || s.sessao, s.estado, 'm', undefined, { animar: s.estado === 'rodando' });
      const tit = h('span.cs-titulo');
      const hora = h('time.cs-hora');
      const led = h('span.led', { 'aria-hidden': 'true' });
      const est = h('span.cs-estado');
      const no = h('span');
      const ag = h('span.agente-nome');
      const pasta = h('span.mono');
      const gasto = h('span.gasto-chip.mono.num', { hidden: true, 'data-gasto-sessao': s.sessao });
      const pend = h('span.contador-vez', { hidden: true });
      const bt = h('button.cartao.cartao-sessao', { type: 'button', 'data-sessao': s.sessao },
        av, tit, hora,
        h('div.cs-meta', h('span', led, est, pend), ag, no, pasta, gasto));
      bt.addEventListener('click', () => emitir('abrir-sessao', { sessao: s.sessao, origem: bt }));
      const faixaSlot = h('div.cs-equipe-slot', { hidden: true });
      const li = h('li.cs-env', bt, faixaSlot);
      c = { li, env: li, bt, faixaSlot, eqAssin: '', av, tit, hora, led, est, no, ag, pasta, gasto, pend };
      this.cartoes.set(s.sessao, c);
    }
    const st = s.estado || 'livre';
    const animar = st === 'rodando' && this.filtro !== 'concluidas';
    c.tit.textContent = txt(s.titulo) || resumoPasta(s.pasta) || s.sessao;
    c.hora.textContent = tempoRelativo(s.ultima_atividade);
    if (s.ultima_atividade) c.hora.setAttribute('datetime', s.ultima_atividade);
    c.led.className = `led estado-${st}`;
    c.est.textContent = ROTULO_ESTADO[st] || txt(st);
    c.no.textContent = s.no ? nomeMaquina(s.no) : '';
    rotularAgente(c.ag, s);
    c.pasta.textContent = resumoPasta(s.pasta);
    const gastoTxt = textoGastoCurto(s.gasto);
    c.gasto.hidden = !gastoTxt;
    c.gasto.textContent = gastoTxt;
    if (gastoTxt) c.gasto.setAttribute('title', dicaGasto(s.gasto));
    else c.gasto.removeAttribute('title');
    const np = pendentesDaSessao(s.sessao).length;
    c.pend.hidden = !np;
    c.pend.textContent = String(np);
    c.pend.setAttribute('aria-label', `${np} permissões pendentes`);
    const vez = st === 'esperando_permissao' || st === 'parada_no_limite';
    const err = st === 'erro';
    c.bt.classList.toggle('vez', vez);
    c.bt.classList.toggle('erro', err);
    c.bt.classList.toggle('fixada', sessaoFixada(s.sessao));
    c.bt.classList.toggle('nao-lida', sessaoNaoLida(s.sessao));
    c.bt.setAttribute('aria-label', `${c.tit.textContent} · ${c.est.textContent}${s.no ? ` · ${nomeMaquina(s.no)}` : ''}${gastoTxt ? ` · ${gastoTxt}` : ''}`);
    definirEstadoAvatar(c.av, st, { animar });

    const eq = normalizarEquipe(s.equipe);
    if (temEquipe(eq)) {
      c.env.classList.add('cartao', 'cs-com-equipe');
      c.env.classList.toggle('vez', vez);
      c.env.classList.toggle('erro', err);
      c.bt.classList.remove('cartao');
      c.bt.classList.add('cs-principal');
      c.faixaSlot.hidden = false;
      const assin = `${assinaturaEquipe(s.equipe)}|${animar ? 1 : 0}`;
      if (assin !== c.eqAssin) {
        c.eqAssin = assin;
        substituirPreservandoFoco(c.faixaSlot, criarFaixaConversaCard(s, eq, {
          animar,
          aoAbrir: (id, origem) => emitir('abrir-sessao', { sessao: id, origem }),
        }), c.bt);
      } else {
        reviverAvataresEm(c.faixaSlot);
      }
    } else {
      c.env.classList.remove('cartao', 'cs-com-equipe', 'vez', 'erro');
      c.bt.classList.add('cartao');
      c.bt.classList.remove('cs-principal');
      if (c.eqAssin) {
        c.eqAssin = '';
        substituirPreservandoFoco(c.faixaSlot, null, c.bt);
      }
      c.faixaSlot.hidden = true;
    }
    return c;
  }

  marcarAberta() {
    for (const [id, c] of this.cartoes) {
      const ab = id === estado.sessaoAberta;
      c.bt.classList.toggle('aberta', ab);
      c.env.classList.toggle('aberta', ab && c.env.classList.contains('cs-com-equipe'));
      if (ab) c.bt.setAttribute('aria-current', 'true');
      else c.bt.removeAttribute('aria-current');
    }
  }
}

export { VistaConversas as VistaSessoes };

export class VistaPorTi {
  constructor(raiz, { aoRecarregar }) {
    this.raiz = raiz;
    this.aoRecarregar = aoRecarregar;
    this.subvista = 'tudo';
    this.cartoes = new Map();
    this.duvEls = new Map();
    this.corpo = h('div');
    this.lista = h('ul.lista', { 'aria-label': 'Itens esperando por ti' });

    this.abas = new Map();
    const barraAbas = h('div.sub-abas', { role: 'tablist', 'aria-label': 'Sub-vistas de Por ti' },
      SUBVISTAS_PORTI.map(([id, rot]) => {
        const cont = h('span.sub-cont', '0');
        const b = h('a.sub-aba', {
          href: id === 'tudo' ? '/por-ti' : `/por-ti/${id}`,
          role: 'tab',
          'aria-selected': id === this.subvista ? 'true' : 'false',
          'data-subvista': id,
        }, rot, ' ', cont);
        b.addEventListener('click', (e) => {
          if (e && (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey)) return;
          if (e) e.preventDefault();
          this.definirSubvista(id);
        });
        this.abas.set(id, { bt: b, cont });
        return b;
      }),
    );

    limpar(raiz, h('div.vista-cab', h('h1', 'Por ti')), barraAbas, this.corpo);
    ouvir('estado-limpo', () => {
      clearTimeout(this.ag);
      this.ag = null;
      this.cartoes.clear();
      this.duvEls.clear();
      rascunhosDuvida.clear();
      duvidasDescartadas.clear();
      this.lista.replaceChildren();
      limpar(this.corpo);
      for (const [, o] of this.abas) o.cont.textContent = '0';
    });
    ouvir('area-trocada', () => {
      this.cartoes.clear();
      this.duvEls.clear();
      this.lista.replaceChildren();
    });
    for (const e of ['areas-lista', 'permissoes-lista', 'sessoes-lista', 'orq-estado']) ouvir(e, () => this.fora());
    ouvir('permissao', (reg) => {
      if (!this.cartoes.has(reg.p.pedido) && pendente(reg)) this.agendar();
      else if (reg.situacao !== 'pendente') this.agendar();
    });
    ouvir('sessao', () => this.agendar());
  }

  fora() {
    this.render();
  }

  atualizar() {
    return this.aoRecarregar();
  }

  definirSubvista(id) {
    if (!SUBVISTAS_PORTI.some((x) => x[0] === id)) id = 'tudo';
    this.subvista = id;
    estado.subvista.porti = id;
    for (const [k, obj] of this.abas) obj.bt.setAttribute('aria-selected', k === id ? 'true' : 'false');
    this.render();
  }

  cartaoDuvida(d) {
    const id = d.id;
    const k = String(id);
    const ops = opcoesDaDuvida(d.opcoes);
    const eco = duvMod?.ecoRespostaDuvida(d);
    const antiga = !!(d.respondida || (d.estado && d.estado !== 'aberta'));
    const escreve = podeEscrever() && !eco && !antiga;
    const assin = JSON.stringify([id, d.pergunta, d.texto, d.titulo, d.opcoes, d.estado, d.respondida, !!eco, escreve]);
    const ant = this.duvEls.get(k);
    const focado = typeof document !== 'undefined' && document.activeElement && ant?.el?.contains?.(document.activeElement);
    const emDesf = Boolean(ant?.el?.querySelector?.('[data-desfazer-ativo="1"]'));
    if (ant && (focado || emDesf || ant.assin === assin)) {
      if (!focado && rascunhosDuvida.has(k)) ant.campo.value = rascunhosDuvida.get(k);
      return ant.el;
    }
    const perg = txt(d.pergunta || d.texto || d.titulo, 'Dúvida sem descrição');
    const pEl = h('div.duv-pergunta');
    if (this.enriquecerDuvida) this.enriquecerDuvida(pEl, perg);
    else revelarEm(pEl, perg);
    const campo = h('input.campo', { type: 'text', placeholder: 'Responder diretamente…', 'aria-label': `Resposta para dúvida #${id}` });
    if (rascunhosDuvida.has(k)) campo.value = rascunhosDuvida.get(k);
    campo.addEventListener('input', () => rascunhosDuvida.set(k, campo.value));
    const elAudio = h('div.n3a-ditado', { hidden: true, role: 'status', 'aria-live': 'polite' });
    const ctlRef = { ctl: null };
    const inArq = h('input', { type: 'file', accept: 'audio/*', hidden: true });
    const audio = (arquivo) => import('./lazy/n3a-duvida-conversa.js').then((m) => (duvMod = m).acionarAudioDuvida({ ctlRef, campo, botao: btAudio, painel: elAudio, inArq, arquivo, chave: k, rascunhos: rascunhosDuvida }));
    const btAudio = botao('', { classe: 'fantasma icone', icone: 'microfone', rotuloAria: 'Responder por voz ou áudio', 'data-acao': 'duvida-audio' }, () => audio());
    inArq.addEventListener('change', () => { const f = inArq.files?.[0]; inArq.value = ''; if (f) audio(f); });
    const btArq = botao('', { classe: 'fantasma icone', icone: 'anexar', hidden: true, 'data-acao': 'duvida-audio-arquivo' }, () => inArq.click());
    const enviar = (t, acao = false) => import('./lazy/n3a-duvida-conversa.js').then(async (m) => {
      await (duvMod = m).responderDuvidaNaTela(d, String(t ?? campo.value).trim(), () => this.render(), { executarAcao: acao });
      if (d.respondida) { rascunhosDuvida.delete(k); this.duvEls.delete(k); }
    });
    const btDesc = botao(antiga ? 'Apagar' : 'Descartar', { classe: 'fantasma pequeno', 'data-acao': 'duvida-descartar' }, () => descartarDuvidaOtimista(d, { aoMudar: () => { this.duvEls.delete(k); this.render(); } }));
    const li = h('li.porti-item', h('article.cartao.permissao.duvida', { 'data-duvida': k },
      h('div.perm-cab', criarAvatar(txt(d.agente || d.funcionario, 'coordenador'), 'esperando_permissao', 'm', undefined, { animar: false }),
        h('div.perm-id', h('div.perm-titulo', `Dúvida #${id}`),
          h('div.perm-sessao', d.funcionario ? h('span.agente-nome', txt(d.funcionario)) : null, d.area || d.area_trabalho ? h('span.selo', txt(d.area || d.area_trabalho)) : null, d.criado_em ? h('span.apoio', tempoRelativo(horaIso(d.criado_em))) : null)),
        botao('Ouvir', { classe: 'fantasma pequeno', icone: 'altoFalante', 'data-acao': 'ouvir-duvida' }, () => import('./lazy/n3a-narrador.js').then((m) => m.ouvirTexto(perg)))),
      pEl, eco,
      escreve && ops.length ? h('div.perm-opcoes', ops.map((op) => botao(op, { classe: 'pequeno' }, () => enviar(op, true)))) : null,
      escreve || eco || antiga ? null : h('div.perm-nota', { 'data-somente-leitura': '1' }, 'Somente leitura nesta área: quem responde é quem opera a área.'),
      escreve ? elAudio : null,
      escreve ? h('div.acoes.duv-acoes', campo, btAudio, btArq, inArq, botao('Responder', { classe: 'primario pequeno' }, () => enviar()), btDesc) : (!eco && podeEscrever() ? h('div.acoes', btDesc) : null),
    ));
    this.duvEls.set(k, { el: li, campo, assin });
    return li;
  }

  agendar() {
    if (this.ag) return;
    this.ag = setTimeout(() => {
      this.ag = null;
      this.fora();
    }, 30);
  }

  cartaoParada(s) {
    const st = s.estado || 'erro';
    const ag = txt(s.agente) || s.sessao;
    const gastoTxt = textoGastoCurto(s.gasto);
    return h('li.porti-item', h('article.cartao.porti-parada', { 'data-sessao': s.sessao },
      h('div.perm-cab',
        criarAvatar(ag, st, 'm', undefined, { animar: st === 'rodando' }),
        h('div.perm-id',
          h('div.perm-sessao',
            h('strong', txt(s.titulo) || resumoPasta(s.pasta) || s.sessao),
            h('span.agente-nome', txt(s.agente, 'Agente')),
            s.no ? h('span', nomeMaquina(s.no)) : null,
          ),
          h('div.perm-sessao',
            h(`span.selo${st === 'erro' ? '.erro' : '.vez'}`, s.interrompida && st !== 'erro' && st !== 'parada_no_limite' ? 'Interrompida' : (ROTULO_ESTADO[st] || txt(st))),
            s.pasta ? h('span.mono', resumoPasta(s.pasta)) : null,
            gastoTxt ? h('span.gasto-chip.mono.num', { title: dicaGasto(s.gasto) }, gastoTxt) : null,
            s.ultima_atividade ? h('span.apoio', tempoRelativo(s.ultima_atividade)) : null,
          ),
        ),
      ),
      h('div.acoes',
        botao('Abrir conversa', { classe: 'primario pequeno', 'data-abrir-sessao': s.sessao }, (e) => emitir('abrir-sessao', { sessao: s.sessao, origem: e.currentTarget })),
        podeEscrever() ? botao('Retentar', { classe: 'pequeno', 'data-acao': 'retentar-sessao', 'data-retentar-sessao': s.sessao }, async (e) => {
          const bt = e.currentTarget;
          bt.disabled = true;
          try {
            const resp = await api.soltarFila(s.sessao);
            const itens = Number((resp && resp.resultado && resp.resultado.itens) ?? (resp && resp.itens) ?? 0);
            if (itens === 0 && (s.interrompida || s.estado === 'erro')) {
              await chamar(`/api/v1/sessoes/${enc(s.sessao)}/mensagens`, {
                metodo: 'POST',
                corpo: { texto: 'Continue de onde parou.' },
                chave: novaChave(),
              });
              atualizarSessao(s.sessao, { estado: 'rodando', interrompida: false, ultima_atividade: new Date().toISOString() });
            } else {
              atualizarSessao(s.sessao, { interrompida: false });
            }
            avisar('Retomada enviada.');
          } catch (err) { avisar(mensagemAmigavel(err), true); } finally { bt.disabled = false; }
        }) : null),
    ));
  }

  render() {
    const doc = typeof document !== 'undefined' ? document : null;
    const f = doc && doc.activeElement && this.corpo?.contains?.(doc.activeElement) ? doc.activeElement : null;
    const s0 = f?.selectionStart ?? null;
    const s1 = f?.selectionEnd ?? null;
    try { this._renderConteudo(); } finally {
      if (f?.isConnected && doc.activeElement !== f && f.focus) {
        f.focus({ preventScroll: true });
        if (s0 !== null && s1 !== null && f.setSelectionRange) try { f.setSelectionRange(s0, s1); } catch {}
      }
    }
  }

  _renderConteudo() {
    const perms = [...estado.permissoes.values()];
    const pendentes = perms.filter((r) => pendente(r) || (this.subvista !== 'respondidas' && this.cartoes.has(r.p.pedido)));
    pendentes.sort((a, b) => {
      const pa = pendente(a) ? 0 : 1;
      const pb = pendente(b) ? 0 : 1;
      if (pa !== pb) return pa - pb;
      return (Date.parse(a.p.vence_em) || Infinity) - (Date.parse(b.p.vence_em) || Infinity);
    });
    const soPendentes = perms.filter(pendente);
    const paradas = ordenarSessoes([...estado.sessoes.values()].filter(sessaoParada));
    const duvidas = (Array.isArray(estado.orqDuvidas) ? estado.orqDuvidas : [])
      .filter((d) => duvidaAberta(d) && !duvidasDescartadas.has(String(d.id)));
    const avisos = Array.isArray(estado.orqAvisos) ? estado.orqAvisos : [];
    const respondidas = perms.filter((r) => !pendente(r)).sort((a, b) => (Date.parse(b.decididaEm) || 0) - (Date.parse(a.decididaEm) || 0));

    const conts = {
      tudo: soPendentes.length + paradas.length + duvidas.length,
      permissoes: soPendentes.length,
      duvidas: duvidas.length,
      paradas: paradas.length,
      avisos: avisos.filter((x) => x && !x.lido).length,
      respondidas: respondidas.length,
    };
    for (const [k, obj] of this.abas) obj.cont.textContent = String(conts[k] || 0);

    if (estado.permissoesSituacao === 'carregando' && !estado.permissoes.size) {
      limpar(this.corpo, esqueleto(2, true));
      return;
    }
    if (estado.permissoesSituacao === 'erro' && !estado.permissoes.size) {
      limpar(this.corpo, blocoErro(estado.permissoesErro, () => this.aoRecarregar()));
      return;
    }

    const vazio = (id, t, f) => limpar(this.corpo, estadoVazio(id, t, f));
    if (this.subvista === 'duvidas') return duvidas.length ? limpar(this.corpo, h('ul.lista', { 'aria-label': 'Dúvidas abertas' }, duvidas.map((d) => this.cartaoDuvida(d)))) : vazio('porti-duvidas', 'Nenhuma dúvida esperando por ti', 'Perguntas enviadas pelos funcionários via orq_perguntar (/api/orq/estado) aparecem aqui para decisão humana.');
    if (this.subvista === 'avisos') return avisos.length ? limpar(this.corpo, h('ul.lista', { 'aria-label': 'Avisos do sistema' }, avisos.map((a) => { const sp = h('strong'); revelarEm(sp, txt(a.titulo || a.mensagem, 'Aviso')); return h('li.porti-item', h('article.cartao', sp, a.detalhe ? h('p.apoio', txt(a.detalhe)) : null)); }))) : vazio('porti-avisos', 'Nenhum aviso novo', 'Alertas operacionais, falhas de rotina e avisos de outras áreas aparecem aqui.');
    if (this.subvista === 'paradas') return paradas.length ? limpar(this.corpo, h('ul.lista', { 'aria-label': 'Conversas paradas' }, paradas.map((s) => this.cartaoParada(s)))) : vazio('porti-paradas', 'Nenhuma conversa parada', 'Conversas com erro, interrompidas ou paradas no limite aparecem aqui.');
    if (this.subvista === 'respondidas') return respondidas.length ? limpar(this.corpo, h('ul.lista', { 'aria-label': 'Permissões respondidas' }, respondidas.map((r) => h('li.porti-item', criarCartaoPermissao(r, 'porti'))))) : vazio('porti-resp', 'Nenhuma decisão registrada ainda', 'As permissões decididas nesta sessão aparecem aqui para consulta rápida.');

    const mostrarExtras = this.subvista === 'tudo';
    const temPendente = pendentes.some(pendente);
    const partes = [];
    if (!temPendente && (!mostrarExtras || (!paradas.length && !duvidas.length))) {
      partes.push(estadoVazio('porti-vazio', 'Nada esperando por ti agora', 'Quando um agente pedir permissão ou abrir uma dúvida, o pedido aparece aqui com tudo o que você precisa para decidir.'));
    }
    const itens = [];
    for (const r of pendentes) {
      let c = this.cartoes.get(r.p.pedido);
      if (!c) {
        c = h('li.porti-item', criarCartaoPermissao(r, 'porti'));
        this.cartoes.set(r.p.pedido, c);
      }
      itens.push(c);
    }
    if (mostrarExtras) {
      for (const d of duvidas) itens.push(this.cartaoDuvida(d));
      for (const s of paradas) itens.push(this.cartaoParada(s));
    }
    if (itens.length) {
      this.lista.replaceChildren(...itens);
      partes.push(this.lista);
    }
    limpar(this.corpo, ...partes);
  }

  podar() {
    for (const [pedido, el] of this.cartoes) {
      const r = estado.permissoes.get(pedido);
      if (!r || !pendente(r)) {
        this.cartoes.delete(pedido);
        el.remove();
      }
    }
  }
}
