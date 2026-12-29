// Alternador Lista | Quadro (5 raias Kanban) | Enviados (cronológico) e ação "Continuar"
// nos cards parados/com erro da Caixa.
// CSP C-8 / Trusted Types: só h(), limpar() e textContent, sem estilo inline nem HTML cru.

import { h, botao, limpar, icone } from '../dom.js';
import { criarAvatar } from '../avatar.js';
import { api, chamar, enc, novaChave, ErroApi, mensagemAmigavel } from '../api.js';
import { avisar } from '../dialogos.js';
import {
  estado, emitir, atualizarSessao, pendentesDaSessao, sessaoParada, podeEscrever, nomeMaquina, horaIso,
} from '../estado.js';
import { textoBusca, normalizarBusca, ordenarSessoes, rotularAgente, rotularEspecialista } from '../vistas.js';
import {
  ROTULO_ESTADO, txt, tempoRelativo, resumoPasta, textoGastoCurto, dicaGasto, FMT_DATA_HORA,
} from '../util.js';

export const MODOS_CAIXA = [
  ['lista', 'Lista'],
  ['quadro', 'Quadro'],
  ['enviados', 'Enviados'],
];

export const RAIAS_QUADRO = [
  ['fila', 'Na fila'],
  ['rodando', 'Rodando'],
  ['porti', 'Por ti'],
  ['parou', 'Parou ou erro'],
  ['concluidos', 'Concluídos'],
];

const ROTULO_ITEM = {
  pendente: 'Na fila',
  roteando: 'Roteando',
  decidido: 'Decidido',
  entregando: 'Entregando',
  entregue: 'Entregue',
  erro: 'Erro',
  cancelado: 'Cancelado',
};

const MOTIVOS_FALHA_FECHADA = new Set(['erro', 'falha', 'cancelada', 'interrompida', 'timeout']);

export function garantirCssCaixaQuadro() {
  if (typeof document === 'undefined' || document.getElementById('css-lazy-caixa-quadro')) return;
  const link = h('link', {
    id: 'css-lazy-caixa-quadro',
    rel: 'stylesheet',
    href: new URL('../../css/lazy/caixa-quadro.css', import.meta.url).href,
  });
  if (document.head) document.head.append(link);
}

/** Sessão em estado parado/erro apta a receber retomada pelo botão "Continuar". */
export function sessaoPodeContinuar(s) {
  if (!s || typeof s !== 'object') return false;
  const st = txt(s.estado).toLowerCase();
  if (['erro', 'parada_no_limite', 'cancelada', 'interrompida'].includes(st)) return true;
  if (s.interrompida === true && st !== 'rodando') return true;
  if (st === 'fechada') {
    if (s.falhou === true || s.com_falha === true) return true;
    if (txt(s.erro || s.motivo_erro || s.motivo_parada).trim()) return true;
    if (MOTIVOS_FALHA_FECHADA.has(txt(s.motivo || s.motivo_fechamento).toLowerCase())) return true;
  }
  return false;
}

/** Classifica uma sessão em uma das 5 raias do Kanban. */
export function classificarRaiaQuadro(s, pendentesCount = 0) {
  if (!s || typeof s !== 'object') return 'fila';
  const st = txt(s.estado).toLowerCase();
  if (st === 'esperando_permissao' || pendentesCount > 0) return 'porti';
  if (sessaoParada(s) || sessaoPodeContinuar(s)) return 'parou';
  if (st === 'rodando') return 'rodando';
  if (st === 'fechada') return 'concluidos';
  return 'fila';
}

function textoBuscaItem(it) {
  return normalizarBusca([
    it.id, it.texto, it.quem, it.funcionario_slug, it.funcionario_nome, it.conversa_titulo,
    it.modelo_tarefa, it.motivo, it.erro, it.estado,
  ].map((x) => txt(x)).join(' '));
}

function timestampMsDe(valor) {
  if (typeof valor === 'number' && Number.isFinite(valor) && valor > 0) {
    return valor < 1e11 ? valor * 1000 : valor;
  }
  if (typeof valor === 'string' && valor.trim()) {
    const ms = Date.parse(valor);
    return Number.isFinite(ms) ? ms : 0;
  }
  return 0;
}

function formatarHorario(ms, iso) {
  if (iso) {
    const rel = tempoRelativo(iso);
    if (rel) return rel;
  }
  if (ms > 0) {
    const rel = tempoRelativo(new Date(ms).toISOString());
    if (rel) return rel;
    try { return FMT_DATA_HORA.format(new Date(ms)); } catch { /* noop */ }
  }
  return '';
}

/** Agrupa sessões (e itens ainda na fila do roteador) nas 5 raias Kanban respeitando filtros de busca e Quem. */
export function agruparQuadro(sessoes, orqEstado = null, {
  quem = '',
  busca = '',
  pendentesFn = (id) => pendentesDaSessao(id).length,
  textoBuscaFn = textoBusca,
} = {}) {
  const mapa = new Map(RAIAS_QUADRO.map(([id]) => [id, []]));
  const listaSessoes = sessoes instanceof Map
    ? [...sessoes.values()]
    : Array.isArray(sessoes) ? sessoes : [];
  const ordenadas = ordenarSessoes(listaSessoes);
  const q = normalizarBusca(busca).trim();
  const qQuem = txt(quem).trim();
  const conversasComSessao = new Set();

  for (const s of ordenadas) {
    if (!s || !s.sessao) continue;
    if (s.conversa_id != null) conversasComSessao.add(String(s.conversa_id));
    if (qQuem && txt(s.agente) !== qQuem && txt(s.funcionario && s.funcionario.slug) !== qQuem.replace(/^@/, '')) continue;
    if (q && !textoBuscaFn(s).includes(q)) continue;
    const raia = classificarRaiaQuadro(s, pendentesFn(s.sessao));
    mapa.get(raia).push({ tipo: 'sessao', sessao: s });
  }

  const itensOrq = orqEstado && Array.isArray(orqEstado.itens) ? orqEstado.itens : [];
  for (const it of itensOrq) {
    if (!it) continue;
    const est = txt(it.estado).toLowerCase();
    if (!['pendente', 'roteando', 'decidido', 'entregando', 'erro'].includes(est)) continue;
    if (it.conversa_id != null && conversasComSessao.has(String(it.conversa_id)) && est !== 'erro') continue;
    if (qQuem) {
      const quemIt = txt(it.funcionario_slug || it.quem).replace(/^@/, '');
      if (quemIt !== qQuem.replace(/^@/, '')) continue;
    }
    if (q && !textoBuscaItem(it).includes(q)) continue;
    const raia = est === 'erro' ? 'parou' : 'fila';
    mapa.get(raia).push({ tipo: 'item', item: it });
  }

  return mapa;
}

/** Constrói lista cronológica unificada de pedidos enviados pela Caixa (`orqEstado.itens` + sessões da Caixa). */
export function montarListaEnviados(orqEstado, sessoes, funcionarios = [], { quem = '', busca = '' } = {}) {
  const listaSessoes = sessoes instanceof Map
    ? [...sessoes.values()]
    : Array.isArray(sessoes) ? sessoes : [];
  const porConversa = new Map();
  const porSessao = new Map();
  for (const s of listaSessoes) {
    if (!s || !s.sessao) continue;
    porSessao.set(s.sessao, s);
    if (s.conversa_id != null) porConversa.set(String(s.conversa_id), s);
  }
  const mapaFunc = new Map();
  for (const f of Array.isArray(funcionarios) ? funcionarios : []) {
    if (!f || !f.slug) continue;
    mapaFunc.set(txt(f.slug).replace(/^@/, '').toLowerCase(), f);
  }

  const entradas = [];
  const sessoesUsadas = new Set();

  const itensOrq = orqEstado && Array.isArray(orqEstado.itens) ? orqEstado.itens : [];
  for (const it of itensOrq) {
    if (!it) continue;
    const est = txt(it.estado, 'pendente').toLowerCase();
    if (est === 'cancelado') continue;
    const sMatch = (it.sessao && porSessao.get(it.sessao))
      || (it.conversa_id != null && porConversa.get(String(it.conversa_id)))
      || null;
    if (sMatch) sessoesUsadas.add(sMatch.sessao);
    const slug = txt(it.funcionario_slug || it.quem).replace(/^@+/, '');
    const func = mapaFunc.get(slug.toLowerCase()) || null;
    const ms = timestampMsDe(it.criado_em || it.entregue_em || it.decidido_em || (sMatch && (sMatch.criada_em || sMatch.ultima_atividade)));
    const iso = horaIso(it.criado_em || it.entregue_em || it.decidido_em) || (sMatch && txt(sMatch.ultima_atividade)) || '';
    entradas.push({
      chave: `item:${it.id}`,
      origem: 'item',
      itemId: it.id,
      estado: est,
      estadoRotulo: ROTULO_ITEM[est] || est,
      texto: txt(it.texto),
      erro: txt(it.erro),
      especialistaNome: txt(it.funcionario_nome || (func && func.nome) || (slug ? `@${slug}` : '')),
      especialistaSlug: slug,
      conversaId: it.conversa_id != null ? it.conversa_id : (sMatch && sMatch.conversa_id) || null,
      conversaTitulo: txt(it.conversa_titulo || (sMatch && sMatch.titulo)),
      sessaoId: (sMatch && sMatch.sessao) || txt(it.sessao) || '',
      agente: txt((sMatch && sMatch.agente) || ''),
      horarioMs: ms,
      horarioTexto: formatarHorario(ms, iso),
      podeRotear: est === 'erro' || est === 'pendente' || (est === 'decidido' && Boolean(txt(it.erro))),
      podeDescartar: est === 'erro' || (est === 'decidido' && Boolean(txt(it.erro))),
    });
  }

  for (const s of listaSessoes) {
    if (!s || !s.sessao || sessoesUsadas.has(s.sessao)) continue;
    if (s.mae_id || s.origem === 'rotina') continue;
    const origemCaixa = s.origem === 'caixa'
      || s.ultima_origem_turno === 'caixa'
      || Boolean(s.origem_entrada)
      || s.orquestrada === true
      || s.item_id != null
      || Boolean(s.funcionario)
      || !s.origem;
    if (!origemCaixa) continue;
    const funcSess = s.funcionario && typeof s.funcionario === 'object' ? s.funcionario : null;
    const slug = txt((funcSess && (funcSess.slug || funcSess.identificador)) || s.funcionario_slug || '').replace(/^@+/, '');
    const est = txt(s.estado, 'livre').toLowerCase();
    const ms = timestampMsDe(s.criada_em || s.ultima_atividade);
    const iso = horaIso(s.criada_em || s.ultima_atividade);
    entradas.push({
      chave: `sessao:${s.sessao}`,
      origem: 'sessao',
      itemId: null,
      estado: est,
      estadoRotulo: ROTULO_ESTADO[est] || txt(s.estado, 'Aberta'),
      texto: txt(s.titulo) || resumoPasta(s.pasta) || txt(s.sessao),
      erro: txt(s.erro),
      especialistaNome: txt((funcSess && funcSess.nome) || (slug ? `@${slug}` : s.agente)),
      especialistaSlug: slug,
      conversaId: s.conversa_id != null ? s.conversa_id : null,
      conversaTitulo: txt(s.titulo) || resumoPasta(s.pasta) || txt(s.sessao),
      sessaoId: txt(s.sessao),
      agente: txt(s.agente),
      horarioMs: ms,
      horarioTexto: formatarHorario(ms, iso),
      podeRotear: false,
      podeDescartar: false,
    });
  }

  const q = normalizarBusca(busca).trim();
  const qQuem = txt(quem).trim().replace(/^@/, '').toLowerCase();

  const filtradas = entradas.filter((e) => {
    if (qQuem) {
      const ag = e.agente.toLowerCase();
      const sl = e.especialistaSlug.toLowerCase();
      if (ag !== qQuem && sl !== qQuem) return false;
    }
    if (q) {
      const tudo = normalizarBusca([e.itemId, e.texto, e.especialistaNome, e.especialistaSlug, e.conversaTitulo, e.estadoRotulo, e.agente, e.erro]
        .join(' '));
      if (!tudo.includes(q)) return false;
    }
    return true;
  });

  filtradas.sort((a, b) => {
    if (b.horarioMs !== a.horarioMs) return b.horarioMs - a.horarioMs;
    return Number(b.itemId || 0) - Number(a.itemId || 0);
  });
  return filtradas;
}

/**
 * Monta alternador Lista | Quadro | Enviados, raias Kanban, visão Enviados e botão "Continuar".
 */
export function ligarCaixaQuadro(v, { aoMudar } = {}) {
  if (!v || !v.raiz) return null;
  if (v.caixaQuadro) return v.caixaQuadro;
  garantirCssCaixaQuadro();

  let modo = 'lista';
  let filtrosAbertos = false;
  const continuando = new Set();
  const sessoesAcoesLista = new WeakMap();

  const barra = v.raiz.querySelector('.caixa-barra');
  const barraAbas = barra && barra.querySelector('.sub-abas');
  const botoesModo = new Map();

  const alternador = h('div.caixa-modos', { role: 'tablist', 'aria-label': 'Modo de visualização da Caixa' },
    MODOS_CAIXA.map(([id, rot]) => {
      const bt = h('button.caixa-modo-bt', {
        type: 'button',
        role: 'tab',
        'aria-selected': id === modo ? 'true' : 'false',
        'data-modo-caixa': id,
      }, rot);
      bt.addEventListener('click', () => definirModo(id));
      botoesModo.set(id, bt);
      return bt;
    }),
  );

  const contFiltros = h('span.caixa-filtros-bt-cont', { hidden: true });
  const btFiltros = h('button.caixa-filtros-bt', {
    type: 'button',
    'data-acao': 'caixa-filtros-toggle',
    'aria-expanded': 'false',
    'aria-label': 'Filtrar e buscar',
  }, icone('lupa'), h('span.caixa-filtros-bt-rot', 'Filtros'), contFiltros);

  function atualizarFiltros() {
    const ativos = (txt(v.quem).trim() ? 1 : 0) + (txt(v.busca).trim() ? 1 : 0);
    if (barra) {
      if (filtrosAbertos) barra.setAttribute('data-filtros-abertos', '1');
      else barra.removeAttribute('data-filtros-abertos');
    }
    btFiltros.setAttribute('aria-expanded', filtrosAbertos ? 'true' : 'false');
    if (ativos > 0) {
      btFiltros.setAttribute('data-tem-filtro', '1');
      btFiltros.setAttribute('aria-label', `Filtrar e buscar (${ativos} ${ativos === 1 ? 'ativo' : 'ativos'})`);
      contFiltros.textContent = String(ativos);
      contFiltros.hidden = false;
    } else {
      btFiltros.removeAttribute('data-tem-filtro');
      btFiltros.setAttribute('aria-label', 'Filtrar e buscar');
      contFiltros.textContent = '';
      contFiltros.hidden = true;
    }
  }

  btFiltros.addEventListener('click', () => {
    filtrosAbertos = !filtrosAbertos;
    atualizarFiltros();
  });
  if (v.campoBusca) {
    v.campoBusca.addEventListener('input', atualizarFiltros);
    v.campoBusca.addEventListener('search', atualizarFiltros);
  }
  if (v.selQuemFiltro) {
    v.selQuemFiltro.addEventListener('change', atualizarFiltros);
  }

  if (barra) {
    if (typeof barra.prepend === 'function') barra.prepend(alternador, btFiltros);
    else if (typeof barra.replaceChildren === 'function') barra.replaceChildren(alternador, btFiltros, ...barra.childNodes);
    else barra.append(alternador, btFiltros);
  }

  function definirRotuloContinuar(bt, emCurso) {
    bt.disabled = emCurso;
    bt.textContent = emCurso ? 'Continuando…' : 'Continuar';
    if (emCurso) bt.setAttribute('aria-busy', 'true');
    else bt.removeAttribute('aria-busy');
  }

  async function continuarSessao(s, bt) {
    const id = txt(s && s.sessao);
    if (!id || !podeEscrever() || continuando.has(id)) return;
    continuando.add(id);
    if (bt) definirRotuloContinuar(bt, true);
    try {
      try {
        await api.soltarFila(id);
      } catch (err) {
        if (err instanceof ErroApi && err.status === 401) return;
        const status = err && err.status;
        if (status !== 404 && status !== 400) throw err;
      }
      await chamar(`/api/v1/sessoes/${enc(id)}/mensagens`, {
        metodo: 'POST',
        corpo: { texto: 'Continue de onde parou.' },
        chave: novaChave(),
      });
      atualizarSessao(id, {
        estado: 'rodando',
        interrompida: false,
        ultima_atividade: new Date().toISOString(),
      });
      avisar('Retomada enviada para a conversa.');
    } catch (err) {
      if (!(err instanceof ErroApi && err.status === 401)) {
        avisar(mensagemAmigavel(err), true);
      }
    } finally {
      continuando.delete(id);
      if (bt && bt.isConnected) definirRotuloContinuar(bt, false);
      render();
    }
  }

  function criarBotaoContinuar(s) {
    const id = txt(s && s.sessao);
    const emCurso = continuando.has(id);
    return botao(emCurso ? 'Continuando…' : 'Continuar', {
      classe: 'primario pequeno',
      disabled: emCurso,
      'data-acao': 'continuar-sessao',
      'data-sessao': id,
      ...(emCurso ? { 'aria-busy': 'true' } : {}),
    }, (e) => {
      e.stopPropagation();
      continuarSessao(s, e.currentTarget);
    });
  }

  function decorarLista() {
    if (!v.lista) return;
    const pode = podeEscrever();
    for (const li of v.lista.querySelectorAll('.pedido-env')) {
      const btCard = li.querySelector('.pedido[data-sessao]');
      const id = btCard && btCard.getAttribute('data-sessao');
      const s = id ? estado.sessoes.get(id) : null;
      const deveMostrar = Boolean(pode && s && sessaoPodeContinuar(s));
      li.classList.toggle('pedido-com-continuar', deveMostrar);
      let slot = sessoesAcoesLista.get(li);
      if (!deveMostrar) {
        if (slot) slot.hidden = true;
        continue;
      }
      if (!slot) {
        slot = h('div.caixa-pedido-acoes');
        sessoesAcoesLista.set(li, slot);
        li.append(slot);
      }
      slot.classList.toggle('vez', Boolean(btCard && btCard.classList.contains('vez')));
      slot.classList.toggle('erro', Boolean(btCard && btCard.classList.contains('erro')));
      slot.classList.toggle('aberta', Boolean(btCard && btCard.classList.contains('aberta')));
      slot.hidden = false;
      limpar(slot, criarBotaoContinuar(s));
    }
  }

  function cartaoQuadroSessao(s) {
    const st = s.estado || 'livre';
    const slug = txt((s.funcionario && s.funcionario.slug) || s.agente) || txt(s.sessao);
    const espEl = h('span.esp-id');
    const esp = rotularEspecialista(espEl, s);
    const agEl = rotularAgente(h('span.agente-nome'), s);
    const gastoTxt = textoGastoCurto(s.gasto);
    const np = pendentesDaSessao(s.sessao).length;
    const tit = txt(s.titulo) || resumoPasta(s.pasta) || s.sessao;
    const abrirBt = h('button.quadro-card-corpo', {
      type: 'button',
      'data-abrir-sessao': s.sessao,
      'aria-label': `${tit}${esp ? ` · ${esp}` : ''} · ${ROTULO_ESTADO[st] || st}`,
    },
      h('div.quadro-card-topo',
        criarAvatar(slug, st, 'p', undefined, { animar: st === 'rodando' }),
        h('div.quadro-card-id',
          esp ? espEl : agEl,
          esp ? agEl : null,
        ),
        np ? h('span.selo.vez', `Por ti (${np})`) : h('span', { classe: `selo${st === 'erro' ? ' erro' : st === 'esperando_permissao' || st === 'parada_no_limite' ? ' vez' : st === 'rodando' ? ' ok' : ''}` }, ROTULO_ESTADO[st] || txt(st)),
      ),
      h('div.quadro-card-tit', tit),
      h('div.quadro-card-meta',
        s.no ? h('span', nomeMaquina(s.no)) : null,
        s.pasta ? h('span.mono', resumoPasta(s.pasta)) : null,
        gastoTxt ? h('span.gasto-chip.mono.num', { title: dicaGasto(s.gasto) }, gastoTxt) : null,
        s.ultima_atividade ? h('span.apoio', tempoRelativo(s.ultima_atividade)) : null,
      ),
    );
    abrirBt.addEventListener('click', () => emitir('abrir-sessao', { sessao: s.sessao, origem: abrirBt }));
    const acoes = podeEscrever() && sessaoPodeContinuar(s)
      ? h('div.quadro-card-acoes', criarBotaoContinuar(s))
      : null;
    return h('article.cartao.quadro-card', {
      'data-sessao': s.sessao,
      'data-estado': st,
    }, abrirBt, acoes);
  }

  function cartaoQuadroItem(it) {
    const est = txt(it.estado, 'pendente');
    const temErro = Boolean(txt(it.erro));
    const emVoo = Boolean(v.caixaOrq && typeof v.caixaOrq.emVooRotear === 'function' && v.caixaOrq.emVooRotear(it.id));
    const descartando = Boolean(v.caixaOrq && typeof v.caixaOrq.emVooDescartar === 'function' && v.caixaOrq.emVooDescartar(it.id));
    const travado = emVoo || descartando;
    const acoes = [];
    if (it.conversa_id) {
      acoes.push(botao('Abrir conversa', { classe: 'fantasma pequeno', 'data-acao': 'abrir-conversa' }, () => emitir('navegar', { vista: 'conversas' })));
    }
    if (podeEscrever() && (est === 'erro' || est === 'pendente' || (est === 'decidido' && temErro)) && v.caixaOrq && typeof v.caixaOrq.rotearDeNovo === 'function') {
      acoes.push(botao(emVoo ? 'Roteando…' : 'Rotear de novo', {
        classe: 'pequeno',
        disabled: travado,
        'data-acao': 'rotear-de-novo',
        'data-item': String(it.id),
      }, () => v.caixaOrq.rotearDeNovo(it.id)));
    }
    return h('article.cartao.quadro-card.quadro-card-item', {
      'data-orq-item': String(it.id),
      'data-estado': est,
    },
      h('div.quadro-card-topo',
        h('span.quadro-card-quem', txt(it.funcionario_nome || it.quem, 'Roteador')),
        h('span', { classe: `selo${est === 'erro' || (est === 'decidido' && temErro) ? ' erro' : ' vez'}` }, ROTULO_ITEM[est] || est),
      ),
      h('div.quadro-card-tit', txt(it.texto).slice(0, 180)),
      it.erro ? h('p.caixa-item-erro', txt(it.erro)) : null,
      acoes.length ? h('div.quadro-card-acoes', acoes) : null,
    );
  }

  function renderQuadro() {
    const orq = v.caixaOrq && v.caixaOrq.orqEstado ? v.caixaOrq.orqEstado() : estado.orqEstado;
    const colunas = agruparQuadro(estado.sessoes, orq, { quem: v.quem, busca: v.busca });
    const quadro = h('div.caixa-quadro', { 'aria-label': 'Quadro Kanban de pedidos' },
      RAIAS_QUADRO.map(([id, rot]) => {
        const cards = colunas.get(id) || [];
        return h('section.quadro-raia', { 'data-raia': id, 'aria-label': rot },
          h('header.quadro-raia-cab',
            h('h3', rot),
            h('span.quadro-cont', String(cards.length)),
          ),
          h('div.quadro-cards', cards.length
            ? cards.map((c) => (c.tipo === 'sessao' ? cartaoQuadroSessao(c.sessao) : cartaoQuadroItem(c.item)))
            : h('p.quadro-vazio', 'Sem pedidos nesta raia.')),
        );
      }),
    );
    limpar(v.corpoLista, quadro);
  }

  function renderEnviados() {
    const orq = v.caixaOrq && v.caixaOrq.orqEstado ? v.caixaOrq.orqEstado() : estado.orqEstado;
    const funcs = v.caixaOrq && typeof v.caixaOrq.funcionarios === 'function' ? v.caixaOrq.funcionarios() : [];
    const entradas = montarListaEnviados(orq, estado.sessoes, funcs, { quem: v.quem, busca: v.busca });
    if (!entradas.length) {
      limpar(v.corpoLista, h('div.vazio',
        h('h2', 'Nenhum pedido enviado'),
        h('p', 'Os pedidos enviados pela Caixa aparecem aqui em ordem cronológica.'),
      ));
      return;
    }
    const lista = h('ul.lista.caixa-enviados-lista', { 'aria-label': 'Pedidos enviados pela Caixa' },
      entradas.map((e) => {
        const seloCls = e.estado === 'erro' ? 'selo erro'
          : (e.estado === 'entregue' || e.estado === 'rodando' || e.estado === 'fechada') ? 'selo ok'
          : 'selo vez';
        const acoes = [];
        if (e.sessaoId || e.conversaId != null) {
          acoes.push(botao('Abrir conversa', {
            classe: 'fantasma pequeno',
            'data-acao': 'abrir-conversa',
          }, (ev) => {
            if (e.sessaoId) emitir('abrir-sessao', { sessao: e.sessaoId, origem: ev.currentTarget });
            else emitir('navegar', { vista: 'conversas' });
          }));
        }
        const emVoo = e.itemId != null && Boolean(v.caixaOrq && typeof v.caixaOrq.emVooRotear === 'function' && v.caixaOrq.emVooRotear(e.itemId));
        const descartando = e.itemId != null && Boolean(v.caixaOrq && typeof v.caixaOrq.emVooDescartar === 'function' && v.caixaOrq.emVooDescartar(e.itemId));
        const travado = emVoo || descartando;
        if (e.itemId != null && podeEscrever() && e.podeRotear && v.caixaOrq && typeof v.caixaOrq.rotearDeNovo === 'function') {
          acoes.push(botao(emVoo ? 'Roteando…' : 'Rotear de novo', {
            classe: 'pequeno',
            disabled: travado,
            'data-acao': 'rotear-de-novo',
            'data-item': String(e.itemId),
          }, () => v.caixaOrq.rotearDeNovo(e.itemId)));
        }
        if (e.itemId != null && podeEscrever() && e.podeDescartar && v.caixaOrq && typeof v.caixaOrq.descartarItem === 'function') {
          acoes.push(botao(descartando ? 'Descartando…' : 'Descartar', {
            classe: 'fantasma pequeno',
            disabled: travado,
            'data-acao': 'descartar-item',
            'data-item': String(e.itemId),
          }, () => v.caixaOrq.descartarItem(e.itemId)));
        }
        return h('li.cartao.caixa-enviado', {
          'data-enviado': e.chave,
          'data-estado': e.estado,
        },
          h('div.caixa-enviado-topo',
            h('span', { classe: seloCls }, e.estadoRotulo),
            e.especialistaNome ? h('span.caixa-enviado-esp', e.especialistaNome) : null,
            e.conversaTitulo ? h('span.apoio.caixa-enviado-conv', e.conversaTitulo) : null,
            e.horarioTexto ? h('time.apoio.caixa-enviado-hora', e.horarioTexto) : null,
          ),
          h('p.caixa-enviado-texto', e.texto.slice(0, 320)),
          e.erro ? h('p.caixa-item-erro', e.erro) : null,
          acoes.length ? h('div.caixa-enviado-acoes', acoes) : null,
        );
      }),
    );
    limpar(v.corpoLista, lista);
  }

  function atualizarAbas() {
    for (const [id, bt] of botoesModo) {
      bt.setAttribute('aria-selected', id === modo ? 'true' : 'false');
    }
    if (barraAbas) barraAbas.hidden = modo !== 'lista';
  }

  function definirModo(novo) {
    if (!MODOS_CAIXA.some(([id]) => id === novo) || modo === novo) return;
    modo = novo;
    atualizarAbas();
    if (typeof aoMudar === 'function') aoMudar(modo);
    if (modo === 'lista') v.renderLista();
    else render();
  }

  function render() {
    atualizarAbas();
    atualizarFiltros();
    if (modo === 'quadro') renderQuadro();
    else if (modo === 'enviados') renderEnviados();
    else decorarLista();
  }

  function zerar() {
    modo = 'lista';
    filtrosAbertos = false;
    continuando.clear();
    atualizarAbas();
    atualizarFiltros();
  }

  v.caixaQuadro = {
    el: alternador,
    btFiltros,
    modo: () => modo,
    definirModo,
    filtrosAbertos: () => filtrosAbertos,
    render,
    decorarLista,
    continuarSessao,
    zerar,
  };
  atualizarAbas();
  atualizarFiltros();
  return v.caixaQuadro;
}
