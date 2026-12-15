// Consumo nativo N3-B (absorve o app Consumo, D13). Lugar: Configurações › Agentes e consumo
// (/config/agentes, N4 W-69); quem monta é a Config (frente N4-telas) com montarConsumo(raiz, opcoes):
// Limites por conta (janelas 5 h e semanal por grupo, <progress>), tokens em 7/30/90 dias por
// modelo, conta, provedor ou funcionário, conversas que mais gastaram (por pedido) e a aba Time
// (escopo instalação, só admin). Rotas existentes: GET /api/v1/agentes/limites,
// GET /api/v1/config/agentes/consumo e GET /api/orq/gasto. Zero segredos na tela.

import { estado, ouvir, sinalAreaAtual, vistaVisivel, souAdmin } from '../estado.js';
import { textoGastoCurto, tokensCurto, dolar, rotuloAgenteModelo, pctSemana, pctSemanaDe } from '../util.js';
import { comSimbolo } from './simbolos-agentes.js';
import {
  garantirCss, ler, listaDe, num, quando, T, pegar, qs, enc, segmentado, barra, faixaUso,
  avatarDe, linkConversa, blocoErroN3b, carregando, h, botao, limpar, txt,
} from './n3b-base.js';

/** Leo: o modelo curto ("hydrogen", "Opus 5.5") ao lado do símbolo; o id inteiro na dica. */
function rotuloCurto(agente, modelo) {
  const r = rotuloAgenteModelo(agente, modelo);
  return h('span', r.dica ? { title: r.dica, 'aria-label': r.dica } : {}, r.texto);
}

export const ABAS_CONSUMO = [['limites', 'Limites'], ['tokens', 'Tokens'], ['conversas', 'Conversas'], ['time', 'Time']];
export const JANELAS = [['7', '7 dias'], ['30', '30 dias'], ['90', '90 dias']];
export const AGRUPAR = [['modelo', 'Por modelo'], ['conta', 'Por conta'], ['provedor', 'Por origem'], ['funcionario', 'Por funcionário']];

/** Período YYYY-MM-DD (UTC) dos últimos N dias, como a rota pede. */
export function periodo(dias, agora = Date.now()) {
  const d = (ms) => new Date(ms).toISOString().slice(0, 10);
  return { de: d(agora - (Number(dias) - 1) * 86400000), ate: d(agora) };
}

export function custoTotal(custos) {
  const usd = listaDe({ c: custos }, 'c').find((c) => txt(c.moeda).toUpperCase() === 'USD');
  return usd ? num(usd.custo_micros) / 1e6 : null;
}

/** : o `gasto` sem a régua, para o texto curto não repetir o `%` que já tem coluna própria. */
const semRegua = (g) => (g && g.semanal_20x ? { ...g, semanal_20x: null } : g);
/** Bloco "% da semana de uma conta 20x" (equivalente, mesma régua para qualquer conta); some sem base. */
const blocoSemana20x = (p) => (p ? h('div.n3b-num', { 'data-semana-20x': '1' }, h('strong.num', p), h('span.apoio', 'da semana de uma conta 20x (equivalente)')) : null);

const pctGrupo = (g, janela) => num(janela === '5h' ? g.uso_5h_pct : g.uso_semanal_pct);

export class VistaConsumo {
  constructor(raiz, opcoes = {}) {
    this.raiz = raiz;
    this.opcoes = opcoes && typeof opcoes === 'object' ? opcoes : {};
    this.aba = 'limites';
    this.janela = '7';
    this.agrupar = 'modelo';
    this.dados = {};
    this.sit = {};
    garantirCss('consumo');
    const abas = ABAS_CONSUMO.filter(([id]) => id !== 'time' || souAdmin());
    const seg = segmentado('Partes do Consumo', abas, this.aba, (id) => this.definirSubvista(id));
    this.abas = { el: seg, marcar: (id) => { for (const b of seg.children) b.setAttribute('aria-checked', b.getAttribute('data-valor') === id ? 'true' : 'false'); } };
    this.corpo = h('div.n3b-corpo');
    limpar(raiz, h('div.n3b-vista.n3b-consumo',
      h('p.apoio.n3b-intro', 'Quanto cada conta de agente ainda tem nas janelas de 5 h e semanal, e onde os tokens foram gastos.'),
      h('div.n3b-barra', seg, botao('Atualizar consumo', { classe: 'pequeno fantasma', icone: 'recarregar' }, () => this.carregar(true))),
      this.corpo));
    const zerar = () => { this.dados = {}; this.sit = {}; limpar(this.corpo); if (vistaVisivel(this.raiz)) this.render(); };
    ouvir('area-trocada', zerar);
    ouvir('estado-limpo', () => { this.dados = {}; this.sit = {}; limpar(this.corpo); });
  }

  definirSubvista(id) {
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
    const esperas = num(d.esperas_ativas_qtd);
    if (!contas.length) {
      return h('div.n3b-vazio', h('h2', 'Nenhuma conta de agente ligada'), h('p.apoio', 'Ligue uma conta de agente pra ver os limites aqui.'),
        typeof this.opcoes.aoLigarConta === 'function' ? botao('Ligar uma conta', { classe: 'pequeno' }, () => this.opcoes.aoLigarConta()) : null);
    }
    return h('div.n3b-corpo',
      resumo.length ? h('div.n3b-grade.n3b-cons-resumo', resumo.map((g) => h('div.cartao.n3b-cartao', { 'data-grupo': `${txt(g.provedor)}:${txt(g.grupo_cota)}` },
        comSimbolo(txt(g.provedor), h('strong', `${txt(g.provedor)} · ${txt(g.grupo_cota)}`)),
        h('span.apoio', `${num(g.contas_livres)} de ${num(g.contas_total)} contas livres`)))) : null,
      esperas ? h('div.n3b-faixa.vez', `${esperas} pedido${esperas > 1 ? 's' : ''} esperando a cota voltar.`) : null,
      h('div.n3b-lista', contas.map((c) => h('article.cartao.n3b-cartao.n3b-cons-conta', { 'data-conta': txt(c.conta_id) },
        h('div.n3b-cartao-cab',
          h('strong', T(ler(c, 'apelido', 'conta_id'))),
          comSimbolo(txt(c.provedor), h('span.selo', txt(c.provedor))),
          h('span.selo', txt(c.escopo) === 'time' ? 'do time' : 'pessoal'),
          txt(c.estado_conta) && txt(c.estado_conta) !== 'ativa' ? h('span.selo.erro', txt(c.estado_conta).replace(/_/g, ' ')) : null),
        listaDe(c, 'grupos').map((g) => h('div.n3b-cons-grupo', { 'data-grupo': txt(g.grupo_cota) },
          h('div.n3b-meta', h('strong', txt(g.grupo_cota)), g.livre === false ? h('span.selo.erro', 'no limite') : h('span.selo.ok', 'livre'),
            g.volta_efetiva_em ? h('span', `volta ${quando(g.volta_efetiva_em)}`) : null),
          ...[['5h', 'Janela de 5 h', g.volta_5h_em], ['semanal', 'Semana', g.volta_semanal_em]].map(([j, rot, volta]) => {
            const p = pctGrupo(g, j);
            return h('div.n3b-cons-barra',
              h('span.n3b-cons-rot', rot),
              barra(p, 100, `${rot}: ${Math.round(p)}% usado`, faixaUso(p) === 'normal' ? '' : faixaUso(p)),
              h('span.num', `${Math.round(p)}%`),
              volta ? h('span.apoio', `zera ${quando(volta)}`) : null);
          })))))),
      d.atualizado_em ? h('p.apoio', `Medido ${quando(d.atualizado_em)}.`) : null);
  }

  renderTokens(d) {
    const linhas = listaDe(d, 'linhas');
    const t = d.total || {};
    const custo = custoTotal(d.custos);
    const totTok = num(t.tokens_entrada) + num(t.tokens_saida);
    return h('div.n3b-corpo',
      h('div.n3b-barra',
        segmentado('Janela', JANELAS, this.janela, (j) => { this.janela = j; this.render(); }),
        segmentado('Agrupar', AGRUPAR, this.agrupar, (a) => { this.agrupar = a; this.render(); })),
      h('div.n3b-resumo-scripts.n3b-cons-tot',
        h('div.n3b-num', h('strong.num', tokensCurto(totTok)), h('span.apoio', 'tokens')),
        h('div.n3b-num', h('strong.num', tokensCurto(num(t.tokens_cache_lida))), h('span.apoio', 'lidos do cache')),
        h('div.n3b-num', h('strong.num', String(num(t.sessoes))), h('span.apoio', 'conversas')),
        custo != null ? h('div.n3b-num', h('strong.num', dolar(custo) || 'US$ 0,00'), h('span.apoio', 'custo (chave de API)')) : null,
        custo != null && d.semanal_20x && num(d.semanal_20x.usd) > 0 ? blocoSemana20x(pctSemana((custo / num(d.semanal_20x.usd)) * 100)) : null,
        h('p.apoio.n3b-resumo-frase', `${txt(d.de)} a ${txt(d.ate)} (UTC)${this.aba === 'time' ? ' · toda a instalação' : ' · só tuas'}`)),
      linhas.length ? h('div.n3b-tabela-wrap', h('table.n3b-tabela',
        h('thead', h('tr', h('th', (AGRUPAR.find(([id]) => id === this.agrupar) || [, ''])[1].replace('Por ', '')), h('th.num', 'Tokens'), h('th.n3b-col-autor', 'Participação'), h('th.num', 'Conversas'))),
        h('tbody', linhas.map((l) => {
          const tok = num(l.tokens_entrada) + num(l.tokens_saida);
          const ch = txt(l.chave);
          return h('tr', { 'data-chave': ch },
            h('td', this.agrupar === 'funcionario' && ch ? h('span.n3b-chip', avatarDe(ch, 'livre', 'pp'), h('span.mono', `@${ch.replace(/^@/, '')}`)) : this.agrupar === 'provedor' && ch ? comSimbolo(ch, T(ch)) : T(ch, '—')),
            h('td.num', tokensCurto(tok)),
            h('td.n3b-col-autor', barra(num(l.participacao_pct), 100, `${num(l.participacao_pct)}%`)),
            h('td.num', String(num(l.sessoes))));
        })))) : h('div.n3b-vazio', h('h2', 'Sem consumo nesta janela'), h('p.apoio', 'Nenhum turno de agente registrado no período.')));
  }

  renderConversas(d) {
    const pedidos = listaDe(d, 'por_pedido').slice().sort((a, b) => num(b.gasto && b.gasto.tokens_total) - num(a.gasto && a.gasto.tokens_total)).slice(0, 25);
    const modelos = listaDe(d, 'por_modelo');
    const base = d.semanal_20x && num(d.semanal_20x.usd) > 0 ? d.semanal_20x : null;
    const temBase = Boolean(base);
    return h('div.n3b-corpo',
      h('div.n3b-resumo-scripts', h('div.n3b-num', h('strong.num', textoGastoCurto(semRegua(d.total)) || '0 tok'), h('span.apoio', 'nesta área')),
        blocoSemana20x(pctSemanaDe(d.total, d.semanal_20x || (d.total && d.total.semanal_20x)))),
      modelos.length ? h('section.n3b-sec', h('h2', 'Por modelo'), h('ul.orq-mini-lista', modelos.map((m) => h('li', h('span.mono', txt(m.modelo)), h('span', textoGastoCurto(m) || '—'))))) : null,
      h('section.n3b-sec', h('h2', 'Conversas que mais gastaram'),
        pedidos.length ? h('div.n3b-tabela-wrap', h('table.n3b-tabela',
          h('thead', h('tr', h('th', 'Conversa'), h('th.n3b-col-autor', 'Agente'), h('th.num', 'Gasto'),
            temBase ? h('th.num', { title: 'Custo ÷ semana de uma conta Claude Max 20x (equivalente, mesma régua para qualquer conta)' }, 'Semana 20x') : null)),
          h('tbody', pedidos.map((p) => h('tr', { 'data-sessao': txt(p.sessao) },
            h('td', linkConversa(p.sessao, txt(p.titulo, `conversa #${txt(p.sessao)}`))),
            h('td.n3b-col-autor', comSimbolo(txt(p.agente), rotuloCurto(p.agente, p.modelo))),
            h('td.num', textoGastoCurto(semRegua(p.gasto)) || '—'),
            temBase ? h('td.num', { 'data-semana-20x': '1' }, pctSemanaDe(p.gasto, base) || '—') : null))))) : h('p.apoio', 'Nenhuma conversa com gasto registrado nesta área.')));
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
