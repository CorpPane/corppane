// Vista Conversas (carregada sob demanda em Faixa 2, C-33 / PS-C4).
// Rótulos de filtro unificados com a Caixa + modo lista densa 1-linha por padrão com toggle Lista | Grade.

import { h, botao, limpar } from '../dom.js';
import { criarAvatar, definirEstadoAvatar, reviverAvataresEm } from '../avatar.js';
import { normalizarEquipe, temEquipe, assinaturaEquipe, criarFaixaConversaCard, substituirPreservandoFoco } from '../multiAgente.js';
import {
  estado, ouvir, emitir, pendentesDaSessao, sessaoParada, sessaoFixada, sessaoNaoLida, podeEscrever,
  nomeMaquina, rotuloNo, lerPref, salvarPref,
} from '../estado.js';
import { blocoErro } from '../conversa.js';
import { ROTULO_ESTADO, txt, tempoRelativo, resumoPasta, textoGastoCurto, dicaGasto } from '../util.js';
import { esqueleto, estadoVazio, textoBusca, ordenarSessoes, mesmosFilhos, rotularAgente } from '../vistas.js';
import { sincronizarSelect } from './dom-patch.js';

const FILTROS_CONVERSAS = [
  ['todos', 'Todos', () => true],
  ['aberto', 'Em aberto', (s) => ['rodando', 'livre', 'esperando_permissao', 'dormindo'].includes(s.estado)],
  ['rodando', 'Rodando', (s) => s.estado === 'rodando'],
  ['porti', 'Por ti', (s) => s.estado === 'esperando_permissao' || pendentesDaSessao(s.sessao).length > 0],
  ['parou', 'Parou ou erro', (s) => sessaoParada(s)],
  ['concluidos', 'Concluídos', (s) => s.estado === 'fechada'],
];

const ALIAS_FILTRO = {
  todas: 'todos',
  ativas: 'aberto',
  paradas: 'parou',
  concluidas: 'concluidos',
};

const CHAVE_MODO_CONVERSAS = 'portal.conversasModo';

export class VistaConversas {
  constructor(raiz, { aoRecarregar, aoNova }) {
    this.raiz = raiz;
    this.filtro = 'todos';
    this.modoLista = lerPref(CHAVE_MODO_CONVERSAS) === 'grade' ? 'grade' : 'lista';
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

    this.btModoLista = h('button.sub-aba', { type: 'button', 'aria-pressed': this.modoLista === 'lista' ? 'true' : 'false', 'data-acao': 'conversas-modo', 'data-modo': 'lista' }, 'Lista');
    this.btModoGrade = h('button.sub-aba', { type: 'button', 'aria-pressed': this.modoLista === 'grade' ? 'true' : 'false', 'data-acao': 'conversas-modo', 'data-modo': 'grade' }, 'Grade');
    this.btModoLista.addEventListener('click', () => this.definirModoLista('lista'));
    this.btModoGrade.addEventListener('click', () => this.definirModoLista('grade'));
    const toggleModo = h('div.conv-modo-toggle', { role: 'group', 'aria-label': 'Exibição da lista' }, this.btModoLista, this.btModoGrade);

    this.lista = h(`ul.lista${this.modoLista === 'grade' ? '.grade' : '.conv-lista-densa'}`, {
      'aria-label': 'Conversas',
      'data-modo-conversas': this.modoLista,
    });
    this.corpo = h('div');
    this.btNova = botao('Nova conversa', { classe: 'primario', icone: 'novo', 'data-acao': 'nova-sessao' }, (e) => this.aoNova(e.currentTarget));
    const cab = h('div.vista-cab', h('h1', 'Conversas'), toggleModo, this.btNova);
    const portiRaiz = typeof document !== 'undefined' ? document.getElementById('vista-porti') : null;
    if (portiRaiz && portiRaiz.querySelector && portiRaiz.querySelector('[data-acao="limpar-chats"]')) {
      const btLimpar = botao('Limpar chats antigos', { classe: 'fantasma pequeno', 'data-acao': 'limpar-chats' }, async () => {
        const m = await import('./orq-conversas.js');
        m.abrirLimpezaChats({ aoConcluir: () => this.aoRecarregar && this.aoRecarregar() });
      });
      const atualizarLimpar = () => {
        const pessoa = Boolean(estado.eu && estado.eu.tipo_ator === 'pessoa');
        btLimpar.hidden = !(pessoa && podeEscrever());
      };
      atualizarLimpar();
      ouvir('areas-lista', atualizarLimpar);
      ouvir('area-trocada', atualizarLimpar);
      if (typeof cab.insertBefore === 'function') cab.insertBefore(btLimpar, this.btNova);
      else cab.append(btLimpar);
    }
    limpar(raiz,
      cab,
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

  definirModoLista(modo) {
    const m = modo === 'grade' ? 'grade' : 'lista';
    this.modoLista = m;
    salvarPref(CHAVE_MODO_CONVERSAS, m);
    this.lista.classList.toggle('grade', m === 'grade');
    this.lista.classList.toggle('conv-lista-densa', m === 'lista');
    this.lista.setAttribute('data-modo-conversas', m);
    this.btModoLista.setAttribute('aria-pressed', m === 'lista' ? 'true' : 'false');
    this.btModoGrade.setAttribute('aria-pressed', m === 'grade' ? 'true' : 'false');
  }

  agendar() {
    if (this.ag) return;
    this.ag = setTimeout(() => {
      this.ag = null;
      this.render();
    }, 50);
  }

  definirSubvista(id) {
    const norm = ALIAS_FILTRO[id] || id;
    this.filtro = this.chips.has(norm) ? norm : 'todos';
    estado.subvista.conversas = this.filtro;
    for (const [k, obj] of this.chips) obj.bt.setAttribute('aria-selected', k === this.filtro ? 'true' : 'false');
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
    const opsNo = [
      { valor: '', nome: 'Onde: todas as máquinas' },
      ...[...nos].sort().map((n) => {
        const info = estado.nos.find((x) => x.no === n);
        return { valor: n, nome: rotuloNo(info) ? `${rotuloNo(info)} (${n})` : n };
      }),
    ];
    sincronizarSelect(this.selNo, opsNo, nos.has(noAtual) ? noAtual : '');

    const agentes = new Set([...estado.sessoes.values()].map((s) => s.agente).filter(Boolean));
    const agAtual = this.agente;
    const opsAg = [
      { valor: '', nome: 'Quem: todos' },
      ...[...agentes].sort().map((a) => ({ valor: a, nome: txt(a) })),
    ];
    sincronizarSelect(this.selAgente, opsAg, agentes.has(agAtual) ? agAtual : '');

    const ordenar = typeof this._ordenarSessoes === 'function' ? this._ordenarSessoes : ordenarSessoes;
    const predMapa = this._predicadosConversas || null;
    const todas = ordenar([...estado.sessoes.values()]);
    const mapaPred = (id, fnBase) => (predMapa && (predMapa[id] || predMapa[Object.keys(ALIAS_FILTRO).find((k) => ALIAS_FILTRO[k] === id)])) || fnBase;
    for (const [id, , fnBase] of FILTROS_CONVERSAS) {
      const fn = mapaPred(id, fnBase);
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
    const filtroNorm = ALIAS_FILTRO[this.filtro] || this.filtro;
    const fBase = (FILTROS_CONVERSAS.find((x) => x[0] === filtroNorm) || FILTROS_CONVERSAS[0])[2];
    const f = mapaPred(filtroNorm, fBase);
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
    const animar = st === 'rodando' && this.filtro !== 'concluidos';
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
