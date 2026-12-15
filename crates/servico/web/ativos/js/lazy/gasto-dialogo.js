// Diálogos sob demanda (lazy) de detalhamento de gasto em tokens e US$:
// - Contexto e gasto da conversa/pedido (próprio, árvore de subchats, por modelo, tarefas)
// - Gasto detalhado de uma tarefa (resumo, por pedido/sessão, por modelo)
// 100% CSP C-8 / Trusted Types (apenas nós DOM via h() e textContent, sem estilo inline).

import { h } from '../dom.js';
import { abrirDialogo } from '../dialogos.js';
import { emitir } from '../estado.js';
import { revelarEm } from '../revelar.js';
import {
  ROTULO_CLASSE_MODO, txt, milhar, dolar, rotuloOrigemCusto, custoAproximado, textoGastoCurto, modeloCurto, nomeAgente, pctSemana, dolarTurno, pctSemanaDe,
} from '../util.js';

function fmtValorGasto(n, fallback = 'não informado') {
  if (!n) return fallback;
  const orig = txt(n.origem_custo);
  if (orig === 'indisponivel') return 'sem preço cadastrado';
  if (orig === 'vazio' && !(Number(n.custo_micros) > 0)) return fallback;
  const usd = Number.isFinite(Number(n.custo_usd)) ? Number(n.custo_usd) : (Number(n.custo_micros) || 0) / 1e6;
  return dolar(usd, { aproximado: custoAproximado(orig) }) || fallback;
}

/** Linha do `%` da semana 20x: mesma régua do fim de turno, para qualquer conta ou provedor. */
export const ROTULO_SEMANA_20X = 'Da semana de uma conta 20x';
function linhaSemana20x(n, base) {
  const p = n ? pctSemanaDe(n, base) : '';
  return p ? [ROTULO_SEMANA_20X, `${p} (equivalente)`] : null;
}

function linhasNumerosGasto(n, fallbackValor = 'não informado', base = null) {
  const rows = [
    ['Custo', fmtValorGasto(n, fallbackValor)],
    ['Tokens totais', n && Number(n.tokens_total) > 0 ? milhar(Number(n.tokens_total)) : '0'],
  ];
  if (n && (Number(n.tokens_entrada) > 0 || Number(n.tokens_saida) > 0)) {
    rows.push(['Entrada / Saída', `${milhar(Number(n.tokens_entrada) || 0)} / ${milhar(Number(n.tokens_saida) || 0)}`]);
  }
  if (n && (Number(n.tokens_cache_lida) > 0 || Number(n.tokens_cache_gravada) > 0)) {
    rows.push(['Cache lida / gravada', `${milhar(Number(n.tokens_cache_lida) || 0)} / ${milhar(Number(n.tokens_cache_gravada) || 0)}`]);
  }
  if (n && Number(n.turnos) > 0) rows.push(['Turnos', milhar(Number(n.turnos))]);
  const rotOrig = n ? rotuloOrigemCusto(n.origem_custo) : '';
  if (rotOrig) rows.push(['Origem do custo', rotOrig]);
  const sem = linhaSemana20x(n, base);
  if (sem) rows.splice(1, 0, sem);
  return rows;
}

function secaoTabelaModelos(modelos) {
  if (!Array.isArray(modelos) || !modelos.length) return null;
  return h('section.gasto-secao',
    h('h3', 'Por modelo'),
    h('div.gasto-tabela-wrap', h('table.gasto-tabela',
      h('thead', h('tr', h('th', 'Modelo'), h('th.num', 'Turnos'), h('th.num', 'Tokens'), h('th.num', 'Custo'))),
      h('tbody', modelos.map((m) => {
        const orig = txt(m.origem_custo);
        const custoTxt = orig === 'indisponivel'
          ? 'sem preço'
          : dolar(Number(m.custo_usd), { aproximado: custoAproximado(orig) }) || '—';
        return h('tr',
          h('td.mono', txt(m.modelo, '—')),
          h('td.num', milhar(Number(m.turnos) || 0)),
          h('td.num', milhar(Number(m.tokens_total) || 0)),
          h('td.num.mono', custoTxt),
        );
      })),
    )),
  );
}

function secaoListaSessoes(titulo, sessoes, aoAbrir, base = null) {
  if (!Array.isArray(sessoes) || !sessoes.length) return null;
  return h('section.gasto-secao',
    h('h3', titulo),
    h('ul.gasto-lista', sessoes.map((s) => {
      const stit = h('span.gasto-sessao-tit');
      revelarEm(stit, txt(s.titulo) || txt(s.sessao));
      const sub = [s.agente ? nomeAgente(s.agente) : '', modeloCurto(s.agente, s.modelo), txt(s.papel)].filter(Boolean).join(' · ');
      const bt = h('button.gasto-sessao-bt', { type: 'button', 'data-abrir-sessao': txt(s.sessao) },
        h('span.gasto-sessao-id', stit, sub ? h('span.apoio', sub) : null),
        h('span.gasto-chip.mono.num', textoGastoCurto(base && !s.semanal_20x ? { ...s, semanal_20x: base } : s, { mostrarZero: true })),
      );
      bt.addEventListener('click', () => aoAbrir(s.sessao));
      return h('li', bt);
    })),
  );
}

/** Modal "Contexto e gasto" aberto a partir do cabeçalho ou menu da Conversa. */
/** Cache lido / (entrada + cache lido + cache gravado) do turno, em % inteiro; `null` sem cache. */
export function pctCacheTurno(t) {
  if (!t || typeof t !== 'object') return null;
  const cl = Number(t.tokens_cache_lida) || 0;
  if (cl <= 0) return null;
  const base = (Number(t.tokens_entrada) || 0) + cl + (Number(t.tokens_cache_gravada) || 0);
  if (base <= 0) return null;
  const pct = Math.round((cl / base) * 100);
  return pct > 0 ? pct : null;
}

/** Linhas do último turno: o cache % saiu da linha de fim de turno e mora aqui. */
function linhasUltimoTurno(t, base) {
  const linhas = [];
  const cache = pctCacheTurno(t);
  if (cache !== null) linhas.push(['Cache lido', `${cache}%`]);
  const pct = t ? pctSemana(t.pct_semana_20x) : '';
  if (pct) linhas.push(['Da semana de uma conta 20x', pct]);
  if (base && Number(base.usd) > 0) {
    const quando = Number.isFinite(Number(base.calibrado_em)) && base.calibrado_em
      ? new Date(Number(base.calibrado_em) * 1000).toLocaleDateString('pt-BR')
      : '';
    const fonte = base.fonte === 'calibrado'
      ? `calibrada pela conta 20x${quando ? ` em ${quando}` : ''}`
      : 'valor fixo da configuração';
    linhas.push(['Semana 20x equivale a', `${dolarTurno(Number(base.usd))} (${fonte})`]);
  }
  return linhas;
}

export function abrirDialogoGastoSessao({ info = {}, uso = {}, origem = null, turno = null }) {
  const ctx = info.contexto || {};
  const usado = Number.isFinite(uso.contexto_usado) ? uso.contexto_usado : ctx.usado;
  const janela = Number.isFinite(uso.janela) ? uso.janela : ctx.janela;
  const g = info.gasto && typeof info.gasto === 'object' ? info.gasto : null;
  const proprio = g && g.proprio && typeof g.proprio === 'object' ? g.proprio : null;
  const total = g && g.total && typeof g.total === 'object' ? g.total : null;
  const deleg = g && Number(g.delegados_sessoes) > 0 ? Number(g.delegados_sessoes) : 0;
  const fallbackRaw = uso.custo && typeof uso.custo.valor === 'string'
    ? `${uso.custo.valor} ${txt(uso.custo.moeda)}`.trim()
    : 'não informado';

  let dlgRef = null;
  const abrirFilha = (sessaoId) => {
    if (dlgRef) dlgRef.close();
    emitir('abrir-sessao', { sessao: sessaoId, origem });
  };

  const corpo = [];
  if (deleg > 0 && total) {
    corpo.push(h('section.gasto-secao',
      h('h3', `Total do pedido (esta conversa + ${deleg} ${deleg === 1 ? 'subchat' : 'subchats'})`),
      h('dl.no-detalhe', linhasNumerosGasto(total, fallbackRaw, g && g.semanal_20x).map(([k, v]) => h('div', h('dt', k), h('dd.num', v)))),
    ));
  }
  corpo.push(h('section.gasto-secao',
    h('h3', deleg > 0 ? 'Gasto só desta conversa' : 'Gasto acumulado'),
    h('dl.no-detalhe', linhasNumerosGasto(proprio, fallbackRaw, g && g.semanal_20x).map(([k, v]) => h('div', h('dt', k), h('dd.num', v)))),
  ));

  const linhasTurno = linhasUltimoTurno(turno, g && g.semanal_20x);
  if (linhasTurno.length) {
    corpo.push(h('section.gasto-secao',
      h('h3', 'Último turno'),
      h('dl.no-detalhe', linhasTurno.map(([k, v]) => h('div', h('dt', k), h('dd.num', v)))),
    ));
  }

  const secFilhas = secaoListaSessoes('Subchats incluídos', g && g.filhas, abrirFilha, g && g.semanal_20x);
  if (secFilhas) corpo.push(secFilhas);

  const secModelos = secaoTabelaModelos(g && g.por_modelo);
  if (secModelos) corpo.push(secModelos);

  const tarefas = g && Array.isArray(g.tarefas_ids) ? g.tarefas_ids : [];
  if (tarefas.length) {
    corpo.push(h('section.gasto-secao',
      h('h3', 'Tarefas vinculadas'),
      h('div.gasto-chips-linha', tarefas.map((tid) => h('span.selo.mono', txt(tid)))),
    ));
  }

  const linhasSessao = [
    ['Contexto usado', Number.isFinite(usado) ? `${milhar(usado)} tokens` : '—'],
    ['Tamanho da janela', Number.isFinite(janela) ? `${milhar(janela)} tokens` : '—'],
    ['Agente', txt(info.agente, '—')],
    ['Modelo', txt(uso.modelo) || txt(info.modelo, 'padrão do agente')],
    ['Esforço', txt(info.esforco, 'padrão do agente')],
    ['Perfil', typeof info.perfil === 'object' && info.perfil ? txt(info.perfil.nome, '—') : txt(info.perfil, '—')],
    ['Modo', info.modo && typeof info.modo === 'object' ? ROTULO_CLASSE_MODO[info.modo.classe] || txt(info.modo.id) : '—'],
  ];
  corpo.push(h('section.gasto-secao',
    h('h3', 'Contexto e sessão'),
    h('dl.no-detalhe', linhasSessao.map(([k, v]) => h('div', h('dt', k), h('dd', v)))),
  ));

  dlgRef = abrirDialogo({ titulo: 'Contexto e gasto', corpo });
  return dlgRef;
}

/** Modal "Gasto da tarefa" aberto a partir da lista de tarefas em Agenda › Tarefas. */
export function abrirDialogoGastoTarefaModal({ tarefaId, titulo, resumo = {}, porSessao = [], porModelo = [] }) {
  const titEl = h('p.gasto-tarefa-tit');
  revelarEm(titEl, txt(titulo) || txt(tarefaId));

  const linhas = [
    ['Custo total', fmtValorGasto(resumo, 'US$ 0,00')],
    linhaSemana20x(resumo, resumo.semanal_20x),
    ['Tokens totais', milhar(Number(resumo.tokens_total) || 0)],
    ['Entrada / Saída', `${milhar(Number(resumo.tokens_entrada) || 0)} / ${milhar(Number(resumo.tokens_saida) || 0)}`],
    ['Cache lida / gravada', `${milhar(Number(resumo.tokens_cache_lida) || 0)} / ${milhar(Number(resumo.tokens_cache_gravada) || 0)}`],
    ['Turnos', milhar(Number(resumo.turnos) || 0)],
    ['Pedidos / sessões', milhar(Number(resumo.pedidos ?? resumo.sessoes) || 0)],
  ].filter(Boolean);
  const rotOrig = rotuloOrigemCusto(resumo.origem_custo);
  if (rotOrig) linhas.push(['Origem do custo', rotOrig]);

  let dlgRef = null;
  const abrirSess = (sessaoId) => {
    if (dlgRef) dlgRef.close();
    emitir('abrir-sessao', { sessao: sessaoId });
  };

  const corpo = [
    h('div.gasto-tarefa-cab', titEl, h('span.selo.mono', txt(tarefaId))),
    h('section.gasto-secao',
      h('h3', 'Resumo'),
      h('dl.no-detalhe', linhas.map(([k, v]) => h('div', h('dt', k), h('dd.num', v)))),
    ),
  ];

  const secSessoes = secaoListaSessoes('Por pedido / sessão', porSessao, abrirSess, resumo && resumo.semanal_20x);
  if (secSessoes) corpo.push(secSessoes);
  else corpo.push(h('p.apoio', 'Nenhuma sessão vinculada a esta tarefa ainda.'));

  const secModelos = secaoTabelaModelos(porModelo);
  if (secModelos) corpo.push(secModelos);

  dlgRef = abrirDialogo({ titulo: 'Gasto da tarefa', corpo });
  return dlgRef;
}
