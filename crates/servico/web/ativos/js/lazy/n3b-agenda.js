// Agenda N3-B (W-48..W-51 + resumo "Precisa de ti" da Central, D13): Lista/Kanban de tarefas,
// filtros com contagem, ações por estado, detalhe e "Nova tarefa"; Agendados com selo "da
// conversa", "Editar a hora" e "Disparos recentes"; Rotinas por horário/evento com frase;
// Scripts com resumo e "Ver o log" (M-73). Chamado pela VistaAgenda (orq-agenda.js), que segue
// dona da carga, dos rascunhos e do formulário de título (primeiro form da tela).
// CSP C-8: só h()/textContent; decisões (aprovar/negar) só para tipo_ator 'pessoa' (S-8/S-24).

import { abrirDialogo, confirmar } from '../dialogos.js';
import { revelarEm } from '../revelar.js';
import { estado, podeEscrever, podeMudarEmpresa } from '../estado.js';
import { ErroApi, mensagemAmigavel } from '../api.js';
import { obterDesafio } from './n4t-desafio.js';
import { carregarCssN4 } from './n4t-comum.js';
import {
  garantirCss, noInicio, antesDe, ler, listaDe, num, paraMs, quando, dataHoraCurta, T, faixaOcultos,
  ehPessoa, pegar, mandar, enc, novaChave, ehFaltando, acaoIdem, segmentado, rotulado, campoTexto, campoArea,
  seletor, menuMais, avatarDe, seloEstado, copiar, linkConversa, irPara, pedidoNaCaixa, blocoErroN3b,
  h, botao, limpar, icone, txt, avisar,
} from './n3b-base.js';
import { botaoPedirIa, pedidoInvestigarM73, pedidoCorrigirErro } from './pedir-ia.js';

// ---------- Estados da fila (StatusTarefa + espera) ----------

export const COLUNAS_KANBAN = [
  ['prontas', 'Prontas'],
  ['andando', 'Andando'],
  ['espera', 'Esperando por ti'],
  ['bloqueadas', 'Bloqueadas'],
  ['concluidas', 'Concluídas'],
];

export const FILTROS_TAREFA = [
  ['espera', 'Por ti'],
  ['prontas', 'Prontas'],
  ['andando', 'Andando'],
  ['bloqueadas', 'Bloqueadas'],
  ['maquina', 'Por máquina restrita'],
  ['todas', 'Todas'],
];

/** Coluna da tarefa: espera manda (Por ti), depois o status do arquivo da fila. */
export function colunaDe(t) {
  const st = txt(ler(t, 'status', 'situacao')).toLowerCase();
  if (st === 'concluidas' || st === 'concluida' || st === 'concluída') return 'concluidas';
  if (t && (t.espera === true || st === 'espera' || st === 'esperando')) return 'espera';
  if (st === 'bloqueadas' || st === 'bloqueada' || (t && t.bloqueio && st !== 'em-andamento')) return 'bloqueadas';
  if (st === 'em-andamento' || st === 'retomar' || st === 'andando') return 'andando';
  return 'prontas';
}

/** Máquina exigida diferente da base (VPS): `onde: pc` ou `maquina`. */
export function maquinaRestrita(t) {
  const m = txt(ler(t, 'maquina', 'onde')).toLowerCase();
  return m && m !== 'vps' ? m : '';
}

export const prioridadeDe = (t) => {
  const p = num(t && t.prioridade, 6);
  return p >= 1 && p <= 6 ? Math.round(p) : 6;
};

export function ordenarPorPrioridade(itens) {
  return [...itens].sort((a, b) => prioridadeDe(a) - prioridadeDe(b)
    || num(paraMs(ler(b, 'atualizada', 'criada'))) - num(paraMs(ler(a, 'atualizada', 'criada'))));
}

/** Busca por título, id, @agente ou #setor + dono. */
export function filtrarTarefas(itens, { busca = '', dono = '' } = {}) {
  const q = txt(busca).trim().toLowerCase();
  return itens.filter((t) => {
    const d = txt(ler(t, 'owner', 'agente', 'responsavel')).replace(/^@/, '').toLowerCase();
    if (dono && d !== dono.toLowerCase()) return false;
    if (!q) return true;
    if (q.startsWith('@')) return d.includes(q.slice(1));
    if (q.startsWith('#')) return txt(ler(t, 'setor', 'escopo')).toLowerCase().includes(q.slice(1));
    return `${txt(ler(t, 'titulo', 'nome'))} ${txt(t.id)}`.toLowerCase().includes(q);
  });
}

export function contarFiltros(itens) {
  const c = { espera: 0, prontas: 0, andando: 0, bloqueadas: 0, maquina: 0, todas: 0 };
  for (const t of itens) {
    const col = colunaDe(t);
    if (col === 'concluidas') continue;
    c.todas += 1;
    if (c[col] != null) c[col] += 1;
    if (maquinaRestrita(t)) c.maquina += 1;
  }
  return c;
}

export function passaFiltro(t, filtro) {
  const col = colunaDe(t);
  if (col === 'concluidas') return false;
  if (!filtro || filtro === 'todas') return true;
  if (filtro === 'maquina') return Boolean(maquinaRestrita(t));
  return col === filtro;
}

// ---------- Rotas ----------
// Existe: POST /api/orq/tarefas/{id}/acao (anotar|desbloquear|fazer),
// POST /api/v1/agenda/tarefas/{id}/acao (concluir|reabrir|aprovar|negar|bloquear|dono|mover),
// PATCH /api/orq/agendados/{id} e POST /api/orq/tarefas/pedidos/{id}/cancelar
// (as mudanças pedidas vêm em `pedidos` de GET /api/orq/tarefas).

const acaoOrq = (id, corpo, chave) => mandar('POST', `/api/orq/tarefas/${enc(id)}/acao`, { ...corpo, area: estado.areaAtiva || undefined }, chave);
const acaoV1 = (id, corpo, chave) => mandar('POST', `/api/v1/agenda/tarefas/${enc(id)}/acao`, { ...corpo, area: estado.areaAtiva || undefined }, chave);

function dono(t) {
  return txt(ler(t, 'owner', 'agente', 'responsavel')).replace(/^@/, '');
}

// ---------- Tarefas: barra, filtros, lista, kanban ----------

// ---------- Paginação das listas da Agenda ----------

export const POR_PAGINA_TAREFAS = 24;
export const POR_PAGINA_CONCLUIDAS = 10;
export const POR_PAGINA_MUDANCAS = 10;
export const POR_PAGINA_KANBAN_COL = 15;
export const POR_PAGINA_AGENDADOS = 24;
export const POR_PAGINA_DISPAROS = 15;
export const POR_PAGINA_C6 = 20;
export const POR_PAGINA_ROTINAS = 20;
export const POR_PAGINA_EXECUCOES = 10;
export const POR_PAGINA_GATILHOS = 20;

/** Estado de UI da Agenda N3-B guardado na própria vista (sobrevive às recargas por evento). */
export function ui(v) {
  if (!v.n3b) {
    v.n3b = {
      modo: 'lista', filtro: 'todas', busca: '', dono: '',
      c6Filtro: 'todos', c6Sel: new Set(), c6Erro: null, c6AprovandoId: null, c6Rodando: new Set(), c6Dlg: null,
      paginas: {}, filtrosPag: {}, abertos: {},
    };
  }
  if (!v.n3b.c6Filtro) v.n3b.c6Filtro = 'todos';
  if (!(v.n3b.c6Sel instanceof Set)) v.n3b.c6Sel = new Set();
  if (v.n3b.c6AprovandoId === undefined) v.n3b.c6AprovandoId = null;
  if (!(v.n3b.c6Rodando instanceof Set)) v.n3b.c6Rodando = new Set();
  if (v.n3b.c6Dlg === undefined) v.n3b.c6Dlg = null;
  if (!v.n3b.paginas || typeof v.n3b.paginas !== 'object') v.n3b.paginas = {};
  if (!v.n3b.filtrosPag || typeof v.n3b.filtrosPag !== 'object') v.n3b.filtrosPag = {};
  if (!v.n3b.abertos || typeof v.n3b.abertos !== 'object') v.n3b.abertos = {};
  return v.n3b;
}

/** Altera a página ativa de uma lista da Agenda e redesenha a vista. */
export function irPaginaAgenda(v, chave, pagina, { compacto = false, aoMudar = null } = {}) {
  const u = ui(v);
  const alvo = Math.max(1, Math.trunc(Number(pagina) || 1));
  if (u.paginas[chave] === alvo) return;
  u.paginas[chave] = alvo;
  if (typeof aoMudar === 'function') aoMudar(alvo);
  v.render();
  if (!compacto && v.corpo && typeof v.corpo.querySelectorAll === 'function') {
    const navs = [...v.corpo.querySelectorAll('nav[data-paginacao]')];
    const nav = navs.find((el) => el.getAttribute('data-paginacao') === chave);
    const ancora = nav && nav.parentNode;
    if (ancora && typeof ancora.getBoundingClientRect === 'function' && typeof ancora.scrollIntoView === 'function') {
      try {
        if (ancora.getBoundingClientRect().top < 0) ancora.scrollIntoView({ block: 'start' });
      } catch { /* ambiente sem layout */ }
    }
  }
}

/** Fatia uma lista da Agenda e devolve a barra de paginação (null quando cabe em 1 página). */
export function paginarLista(v, chave, itens, {
  porPagina = POR_PAGINA_TAREFAS,
  rotulo = 'itens',
  assinatura = undefined,
  compacto = false,
  aoMudar = null,
} = {}) {
  const u = ui(v);
  if (assinatura !== undefined) {
    if (Object.prototype.hasOwnProperty.call(u.filtrosPag, chave) && u.filtrosPag[chave] !== assinatura) {
      u.paginas[chave] = 1;
    }
    u.filtrosPag[chave] = assinatura;
  }
  const lista = Array.isArray(itens) ? itens : [];
  const lim = Math.max(1, Math.trunc(Number(porPagina) || POR_PAGINA_TAREFAS));
  const total = lista.length;
  const totalPaginas = Math.max(1, Math.ceil(total / lim));
  const bruta = Number(u.paginas[chave]);
  const pagina = Math.min(totalPaginas, Math.max(1, Number.isFinite(bruta) ? Math.trunc(bruta) : 1));
  u.paginas[chave] = pagina;
  const ini = (pagina - 1) * lim;
  const fim = Math.min(ini + lim, total);
  const fatia = total > lim ? lista.slice(ini, fim) : lista;
  if (totalPaginas <= 1) return { fatia, barra: null, pagina, totalPaginas, total, ini, fim };

  garantirCss('agenda');
  const ir = (p) => irPaginaAgenda(v, chave, Math.min(totalPaginas, Math.max(1, p)), { compacto, aoMudar });
  const btAnt = botao('Anterior', {
    classe: 'pequeno fantasma',
    'data-acao': 'pag-anterior',
    rotuloAria: `Página anterior de ${rotulo}`,
    disabled: pagina <= 1 ? true : undefined,
  }, () => ir(pagina - 1));
  const btProx = botao('Próxima', {
    classe: 'pequeno fantasma',
    'data-acao': 'pag-proxima',
    rotuloAria: `Próxima página de ${rotulo}`,
    disabled: pagina >= totalPaginas ? true : undefined,
  }, () => ir(pagina + 1));

  if (compacto) {
    const barra = h('nav.n3b-paginacao.n3b-pag-compacta', {
      'aria-label': `Paginação de ${rotulo}`,
      'data-paginacao': chave,
    },
      h('span.apoio.num', `${ini + 1}–${fim} de ${total} · ${pagina}/${totalPaginas}`),
      h('div.acoes', btAnt, btProx),
    );
    return { fatia, barra, pagina, totalPaginas, total, ini, fim };
  }

  const mostrarExt = totalPaginas > 2;
  const btPrim = mostrarExt ? botao('«', {
    classe: 'pequeno fantasma n3b-pag-ext',
    'data-acao': 'pag-primeira',
    rotuloAria: `Primeira página de ${rotulo}`,
    title: 'Primeira página',
    disabled: pagina <= 1 ? true : undefined,
  }, () => ir(1)) : null;
  const btUlt = mostrarExt ? botao('»', {
    classe: 'pequeno fantasma n3b-pag-ext',
    'data-acao': 'pag-ultima',
    rotuloAria: `Última página de ${rotulo}`,
    title: 'Última página',
    disabled: pagina >= totalPaginas ? true : undefined,
  }, () => ir(totalPaginas)) : null;
  const barra = h('nav.n3b-paginacao', {
    'aria-label': `Paginação de ${rotulo}`,
    'data-paginacao': chave,
  },
    h('span.apoio.num', `Mostrando ${ini + 1}–${fim} de ${total} · Página ${pagina} de ${totalPaginas}`),
    h('div.acoes', btPrim, btAnt, btProx, btUlt),
  );
  return { fatia, barra, pagina, totalPaginas, total, ini, fim };
}

/** "Precisa de ti" (resumo da Central): o que espera decisão humana, numa faixa. */
export function precisaDeTi(v, itens) {
  garantirCss('agenda');
  const c = contarFiltros(itens);
  const rot = listaDe(v.dados.rotinas, 'rotinas').filter((r) => txt(ler(r, 'situacao', 'estado')) === 'pendente').length;
  const falhas = listaDe(v.dados.rotinas, 'rotinas').filter((r) => num(r.falhas_seguidas) > 0).length;
  const partes = [];
  if (c.espera) partes.push(`${c.espera} tarefa${c.espera > 1 ? 's' : ''} esperando por ti`);
  if (c.bloqueadas) partes.push(`${c.bloqueadas} bloqueada${c.bloqueadas > 1 ? 's' : ''}`);
  if (rot) partes.push(`${rot} rotina${rot > 1 ? 's' : ''} pra aprovar`);
  if (falhas) partes.push(`${falhas} rotina${falhas > 1 ? 's' : ''} falhando`);
  if (!partes.length) return null;
  return h('section.n3b-faixa.vez.n3b-precisa', { 'aria-label': 'Precisa de ti', 'data-precisa': String(c.espera + c.bloqueadas + rot + falhas) },
    icone('porti'),
    h('div', h('strong', 'Precisa de ti: '), partes.join(' · ')),
    c.espera ? h('div.acoes', botao('Ver as minhas', { classe: 'pequeno' }, () => {
      ui(v).filtro = 'espera';
      ui(v).modo = 'lista';
      v.render();
    })) : null,
  );
}

/** Controles superiores (depois do formulário de título, que segue o primeiro form/input). */
export function barraTarefas(v, itens) {
  const u = ui(v);
  const donos = [...new Set(itens.map(dono).filter(Boolean))].sort();
  const busca = v.campo('tarefa.busca', 'input.campo', { type: 'search', placeholder: 'Buscar por título, id, @agente ou #setor', 'aria-label': 'Buscar tarefas', autocomplete: 'off' });
  if (!busca.value && u.busca) busca.value = u.busca;
  let tmr = null;
  busca.addEventListener('input', () => {
    clearTimeout(tmr);
    tmr = setTimeout(() => { u.busca = busca.value; v.render(); }, 200);
  });
  const selDono = seletor([['', 'Todos os donos'], ...donos.map((d) => [d, `@${d}`])], u.dono, { 'aria-label': 'Dono da tarefa' });
  selDono.addEventListener('change', () => { u.dono = selDono.value; v.render(); });
  const modo = segmentado('Visualização das tarefas', [['lista', 'Lista'], ['kanban', 'Kanban']], u.modo, (m) => { u.modo = m; v.render(); });
  return h('div.n3b-barra.n3b-agenda-barra',
    busca,
    selDono,
    modo,
    podeEscrever() ? botao('Nova tarefa', { classe: 'primario pequeno', icone: 'novo' }, () => abrirNovaTarefa(v)) : null,
  );
}

export function filtrosRapidos(v, itens) {
  const u = ui(v);
  const c = contarFiltros(itens);
  return segmentado('Filtros rápidos', FILTROS_TAREFA.map(([id, rot]) => [id, rot, c[id]]), u.filtro, (f) => { u.filtro = f; v.render(); });
}

/** Cartão N3-B: prioridade, avatar com estado, motivo, máquina, conversa e ações por estado. */
export function enriquecerCartao(v, t, art, compacto = false) {
  const col = colunaDe(t);
  const p = prioridadeDe(t);
  art.classList.add('n3b-tarefa', `prio-${p}`, `col-${col}`);
  art.setAttribute('data-coluna', col);
  art.setAttribute('data-prioridade', String(p));
  const cab = art.querySelector('.orq-card-cab');
  const d = dono(t);
  if (cab) {
    const tit = cab.querySelector('strong');
    if (tit) {
      const b = h('button.n3b-tarefa-tit', { type: 'button', 'data-abrir-tarefa': txt(t.id) }, T(ler(t, 'titulo', 'nome', 'id')));
      b.addEventListener('click', () => abrirDetalheTarefa(v, t));
      tit.replaceWith(b);
    }
    noInicio(cab, h(`span.n3b-prio.p${p}`, { title: `Prioridade ${p}` }, `Prio ${p}`));
    if (d) noInicio(cab, avatarDe(d, col === 'andando' ? 'rodando' : col === 'espera' ? 'esperando_permissao' : 'livre', 'pp'));
  }
  const motivo = col === 'espera' ? txt(ler(t, 'pede', 'nota')) : col === 'bloqueadas' ? txt(t.bloqueio && (t.bloqueio.motivo || t.bloqueio.condicao)) : '';
  const maq = maquinaRestrita(t);
  const extras = h('div.n3b-tarefa-extra',
    compacto ? null : h('span.mono.n3b-id', txt(t.id)),
    motivo ? h(`p.n3b-motivo.${col === 'espera' ? 'vez' : 'erro'}`, T(motivo)) : null,
    !compacto && t.proxima ? h('p.apoio', 'Próximo passo: ', T(t.proxima)) : null,
    maq ? h('span.selo.n3b-maq', { 'data-maquina': maq }, icone('nos'), ` só em ${maq}`) : null,
    linkConversa(ler(t, 'conversa_id', 'sessao_id'), 'ver a conversa'),
  );
  art.append(extras);
  const acoes = acoesTarefa(v, t, col);
  if (acoes) art.append(acoes);
  return art;
}

function acoesTarefa(v, t, col) {
  if (!podeEscrever()) return null;
  const rec = () => v.carregarSubvista('tarefas', true, { silencioso: true });
  const bt = (rot, cls, fn, ok) => {
    const b = botao(rot, { classe: cls });
    b.addEventListener('click', acaoIdem(b, fn, { ok, depois: rec }));
    return b;
  };
  const prim = [];
  if (col === 'prontas') prim.push(bt('Tocar a tarefa', 'primario pequeno', (k) => acaoOrq(t.id, { acao: 'fazer' }, k), 'Pedido mandado pra Caixa.'));
  if (col === 'espera') {
    if (ehPessoa()) {
      prim.push(bt('Aprovar', 'primario pequeno', (k) => acaoV1(t.id, { acao: 'aprovar' }, k), 'Aprovado.'));
      prim.push(bt('Negar', 'perigo pequeno', (k) => acaoV1(t.id, { acao: 'negar' }, k), 'Negado.'));
    }
    const conv = ler(t, 'conversa_id', 'sessao_id');
    if (conv) prim.push(linkConversa(conv, 'Responder na conversa'));
  }
  if (col === 'andando') {
    const conv = ler(t, 'conversa_id', 'sessao_id');
    if (conv) prim.push(linkConversa(conv, 'Acompanhar'));
  }
  if (col === 'bloqueadas') prim.push(bt('Desbloquear', 'pequeno', async (k) => {
    const nota = await pedirTexto('Desbloquear a tarefa', 'O que mudou (vai pra nota da tarefa)?');
    if (nota == null) return false;
    return acaoOrq(t.id, { acao: 'desbloquear', nota }, k);
  }, 'Tarefa desbloqueada.'));
  if (col !== 'concluidas') prim.push(bt('Concluir', 'fantasma pequeno', (k) => acaoV1(t.id, { acao: 'concluir' }, k), 'Tarefa concluída.'));
  else prim.push(bt('Reabrir', 'fantasma pequeno', (k) => acaoV1(t.id, { acao: 'reabrir' }, k), 'Tarefa reaberta.'));

  const v1 = (acao, extra = {}) => async () => {
    try {
      await acaoV1(t.id, { acao, ...extra });
      avisar('Pedido feito.');
      await rec();
    } catch (e) {
      avisar(ehFaltando(e) ? 'Essa ação ainda não está ligada neste servidor.' : (e && e.message) || 'Não deu.', true);
    }
  };
  const menu = menuMais('Mais ações', [
    ['Abrir', () => abrirDetalheTarefa(v, t)],
    col === 'prontas' ? null : ['Tocar', async () => { try { await acaoOrq(t.id, { acao: 'fazer' }); avisar('Pedido mandado pra Caixa.'); await rec(); } catch (e) { avisar(e.message, true); } }],
    ['Mudar o dono', async () => {
      const donosSet = new Set();
      const tarDados = v && v.dados && v.dados.tarefas;
      for (const it of [...listaDe(tarDados, 'tarefas'), ...listaDe(tarDados, 'concluidas')]) {
        const sl = dono(it);
        if (sl) donosSet.add(sl);
      }
      const eqFuncs = (estado.orqEstado && Array.isArray(estado.orqEstado.funcionarios)) ? estado.orqEstado.funcionarios : [];
      for (const f of eqFuncs) {
        const sl = txt(ler(f, 'slug', 'identificador')).replace(/^@/, '');
        if (sl) donosSet.add(sl);
      }
      const atual = dono(t);
      if (atual) donosSet.add(atual);
      const opcoes = [['', 'Sem dono'], ...[...donosSet].sort().map((s) => [s, `@${s}`])];
      const novo = await pedirOpcao('Mudar o dono', 'Funcionário responsável', opcoes, atual);
      if (novo !== null) await v1('dono', { dono: novo.replace(/^@/, '') })();
    }],
    col === 'bloqueadas' ? null : ['Bloquear', async () => {
      const motivo = await pedirTexto('Bloquear a tarefa', 'Motivo do bloqueio');
      if (motivo) await v1('bloquear', { motivo })();
    }],
    ['Mover pra…', async () => {
      const dest = await pedirOpcao('Mover a tarefa', 'Coluna de destino', [
        ['prontas', 'Prontas'],
        ['espera', 'Esperando por ti'],
        ['andando', 'Em andamento'],
        ['bloqueadas', 'Bloqueadas'],
        ['concluidas', 'Concluídas'],
      ], col);
      if (dest) await v1('mover', { para: dest })();
    }],
    ['Copiar id', () => copiar(txt(t.id), 'Id copiado.')],
    t.caminho ? ['Ver arquivo da tarefa', () => irPara('arquivos', txt(t.caminho))] : null,
  ]);
  return h('div.acoes.n3b-tarefa-acoes', ...prim, menu);
}

/** Pede escolha em <select> num diálogo; resolve null se cancelar. */
export function pedirOpcao(titulo, rotulo, opcoes, valor = '') {
  return new Promise((resolver) => {
    let feito = false;
    const sel = seletor(opcoes, valor, { 'aria-label': rotulo });
    const dlg = abrirDialogo({
      titulo,
      rotulo: titulo,
      corpo: [rotulado(rotulo, sel)],
      rodape: [
        botao('Cancelar', { classe: 'fantasma' }, () => dlg.close()),
        botao('Confirmar', { classe: 'primario' }, () => { feito = true; resolver(sel.value); dlg.close(); }),
      ],
      aoFechar: () => { if (!feito) resolver(null); },
    });
    try { sel.focus(); } catch { /* sem foco */ }
  });
}

/** Pede um texto curto num diálogo; resolve null se cancelar. */
export function pedirTexto(titulo, rotulo, valor = '') {
  return new Promise((resolver) => {
    let feito = false;
    const inp = campoTexto({ 'aria-label': rotulo, value: valor, maxlength: '2000' });
    const dlg = abrirDialogo({
      titulo,
      rotulo: titulo,
      corpo: [rotulado(rotulo, inp)],
      rodape: [
        botao('Cancelar', { classe: 'fantasma' }, () => dlg.close()),
        botao('Confirmar', { classe: 'primario' }, () => { feito = true; resolver(inp.value.trim()); dlg.close(); }),
      ],
      aoFechar: () => { if (!feito) resolver(null); },
    });
    inp.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); feito = true; resolver(inp.value.trim()); dlg.close(); }
    });
    try { inp.focus(); } catch { /* sem foco */ }
  });
}

/** Lista N3-B: filtros, mudanças na fila, cartões por prioridade e "Concluídas recentemente". */
export function listaTarefas(v, itens, concluidas) {
  const u = ui(v);
  const filtradas = filtrarTarefas(itens, u);
  const visiveis = ordenarPorPrioridade(filtradas.filter((t) => passaFiltro(t, u.filtro)));
  const concl = filtrarTarefas(concluidas, u);
  const filtrado = u.filtro !== 'todas' || u.busca || u.dono;
  const blocos = [filtrosRapidos(v, filtrarTarefas(itens, u)), blocoMudancas(v)];
  if (visiveis.length) {
    const pag = paginarLista(v, 'tarefas', visiveis, {
      porPagina: POR_PAGINA_TAREFAS,
      rotulo: 'tarefas',
      assinatura: `${u.filtro}\0${u.busca}\0${u.dono}`,
    });
    blocos.push(h('div.lista', pag.fatia.map((t) => enriquecerCartao(v, t, v._cartaoTarefa(t))), pag.barra));
  } else {
    blocos.push(h('div.n3b-vazio', { role: 'status', 'data-estado': filtrado ? 'vazio-filtro' : 'vazio' },
      h('h2', filtrado ? 'Nada com esse filtro' : 'Nenhuma tarefa aberta agora'),
      filtrado ? botao('Limpar filtros', { classe: 'pequeno' }, () => { Object.assign(u, { filtro: 'todas', busca: '', dono: '' }); v.esquecer('tarefa.busca'); v.render(); }) : null));
  }
  if (concl.length) {
    const pagConcl = paginarLista(v, 'tarefas-concluidas', concl, {
      porPagina: POR_PAGINA_CONCLUIDAS,
      rotulo: 'tarefas concluídas',
      assinatura: `${u.busca}\0${u.dono}`,
      aoMudar: () => { u.abertos.concluidas = true; },
    });
    const det = h('details.orq-concluidas', { open: u.abertos.concluidas ? true : undefined },
      h('summary', `Concluídas recentemente (${concl.length})`),
      h('div.lista', pagConcl.fatia.map((t) => enriquecerCartao(v, t, v._cartaoTarefa(t))), pagConcl.barra),
    );
    det.addEventListener('toggle', () => { u.abertos.concluidas = Boolean(det.open); });
    blocos.push(det);
  }
  return h('div.lista', ...blocos);
}

export function kanban(v, itens, concluidas) {
  const u = ui(v);
  const todas = filtrarTarefas([...itens, ...concluidas], u);
  const porCol = new Map(COLUNAS_KANBAN.map(([id]) => [id, []]));
  for (const t of todas) porCol.get(colunaDe(t)).push(t);
  const ass = `${u.busca}\0${u.dono}`;
  return h('div.n3b-kanban', { role: 'list', 'aria-label': 'Quadro de tarefas' },
    COLUNAS_KANBAN.map(([id, rot]) => {
      const lista = ordenarPorPrioridade(porCol.get(id));
      const pag = paginarLista(v, `kanban-${id}`, lista, {
        porPagina: POR_PAGINA_KANBAN_COL,
        rotulo: `coluna ${rot}`,
        assinatura: ass,
        compacto: true,
      });
      return h('section.n3b-kan-col', { role: 'listitem', 'data-coluna': id, 'aria-label': `${rot}: ${lista.length}` },
        h('header.n3b-kan-cab', h('h3', rot), h('span.n3b-seg-n', String(lista.length))),
        lista.length
          ? h('div.n3b-kan-lista', pag.fatia.map((t) => enriquecerCartao(v, t, v._cartaoTarefa(t), true)))
          : h('p.apoio.n3b-kan-vazio', 'Nada aqui.'),
        pag.barra,
      );
    }));
}

// ---------- Mudanças pedidas na fila ----------
// O que a pessoa pediu pela tela (criar, anotar, desbloquear) e o executor ainda não aplicou, ou
// recusou. Vem em `pedidos` do próprio GET /api/orq/tarefas, junto com a lista: não há leitura à
// parte (o #106026 era esta tela pedindo uma rota v1 só da fila, que o servidor nunca teve).

const NOME_MUDANCA = { criar: 'criar', anotar: 'anotar', desbloquear: 'desbloquear', fazer: 'mandar fazer' };

/** Pedidos que ainda pedem atenção: esperando o executor ou recusados por ele. */
export function mudancasNaFila(dadosTarefas) {
  return listaDe(dadosTarefas, 'pedidos').filter((m) => m && (m.estado === 'pendente' || m.estado === 'erro'));
}

/** Bloco "Mudanças pedidas na fila" (null sem nada pendente nem recusado). */
export function blocoMudancas(v) {
  const itens = mudancasNaFila(v.dados.tarefas);
  if (!itens.length) return null;
  const pag = paginarLista(v, 'tarefas-mudancas', itens, {
    porPagina: POR_PAGINA_MUDANCAS,
    rotulo: 'mudanças na fila',
  });
  return h('section.cartao.n3b-cartao.n3b-mudancas', { 'aria-label': 'Mudanças pedidas na fila' },
    h('div.n3b-cartao-cab', h('strong', `Mudanças pedidas na fila (${itens.length})`)),
    h('ul.orq-mini-lista', pag.fatia.map((m) => {
      const falhou = m.estado === 'erro';
      const nome = NOME_MUDANCA[m.acao] || txt(m.acao, 'mudança');
      // O servidor só deixa quem pediu cancelar, e só a que falhou ou a que espera há 10 min.
      const b = podeEscrever() && m.pode_cancelar === true ? botao(falhou ? 'Dispensar' : 'Cancelar', { classe: 'fantasma pequeno' }) : null;
      // Deu certo ou não (o executor pegou antes, outra aba já tirou), a fila é relida: a tela mostra o que ficou.
      if (b) b.addEventListener('click', acaoIdem(b, (k) => mandar('POST', `/api/orq/tarefas/pedidos/${enc(m.id)}/cancelar`, { area: estado.areaAtiva || undefined }, k)
        .finally(() => v.carregarSubvista('tarefas', true, { silencioso: true })), {
        ok: falhou ? 'Mudança dispensada.' : 'Mudança cancelada.',
      }));
      return h('li', { 'data-mudanca-id': txt(m.id), 'data-estado': txt(m.estado) },
        h('span.mono', txt(m.tarefa)),
        seloEstado(falhou ? 'erro' : 'pendente', falhou ? `${nome} falhou` : `${nome}: esperando o executor`),
        falhou ? T(m.erro, 'sem motivo informado') : null,
        m.aviso ? T(m.aviso) : null,
        m.minha === false && m.nome ? h('span.apoio', `pedido por ${txt(m.nome)}`) : null,
        m.criado_em ? h('span.apoio', quando(falhou ? m.fim_em || m.criado_em : m.criado_em)) : null,
        b);
    })),
    pag.barra,
  );
}

// ---------- Diálogos: detalhe e nova tarefa ----------

export function abrirDetalheTarefa(v, t) {
  garantirCss('agenda');
  const col = colunaDe(t);
  const rotCol = (COLUNAS_KANBAN.find(([id]) => id === col) || [, col])[1];
  const d = dono(t);
  const maq = maquinaRestrita(t);
  const linha = (rot, valor) => (valor ? h('div.n3b-def', h('dt', rot), h('dd', valor)) : null);
  const corpo = h('div.n3b-dlg-corpo',
    h('div.n3b-meta', h(`span.n3b-prio.p${prioridadeDe(t)}`, `Prio ${prioridadeDe(t)}`), seloEstado(col, rotCol), maq ? h('span.selo', `só em ${maq}`) : null, h('span.mono', txt(t.id))),
    col === 'espera' ? h('div.n3b-faixa.vez', icone('porti'), h('div', h('strong', 'Espera por ti: '), T(ler(t, 'pede', 'nota'), '—'))) : null,
    col === 'bloqueadas' ? h('div.n3b-faixa.erro', icone('porti'), h('div', h('strong', 'Bloqueada: '), T(t.bloqueio && (t.bloqueio.motivo || t.bloqueio.condicao), '—'))) : null,
    h('dl.n3b-defs',
      linha('Objetivo', T(t.objetivo)),
      linha('Próximo passo', t.proxima ? T(t.proxima) : null),
      linha('Dono', d ? h('span.n3b-chip', avatarDe(d, col === 'andando' ? 'rodando' : 'livre', 'pp'), h('span.mono', `@${d}`)) : h('span.apoio', 'o roteador escolhe')),
      linha('Setor', t.setor ? T(t.setor) : null),
      linha('Projeto', t.projeto ? T(t.projeto) : null),
      linha('Escopo', t.escopo ? T(t.escopo) : null),
      linha('Conversa', linkConversa(ler(t, 'conversa_id', 'sessao_id'))),
      linha('Autorização', t.autorizacao ? T(t.autorizacao) : h('span.apoio', 'sem autorização registrada')),
      linha('Atualizada', ler(t, 'atualizada', 'criada') ? h('span', dataHoraCurta(ler(t, 'atualizada', 'criada'))) : null),
    ),
    Array.isArray(t.historico) && t.historico.length ? h('details.n3b-hist',
      h('summary', `Histórico (${t.historico.length})`),
      h('ul.orq-mini-lista', t.historico.slice(-20).reverse().map((ev) => h('li', h('span.apoio', dataHoraCurta(ler(ev, 'em', 'quando'))), T(ler(ev, 'tipo', 'acao')), ev.nota ? T(ev.nota) : null)))) : null,
  );
  const aviso = faixaOcultos(corpo, 'nesta tarefa');
  if (aviso) noInicio(corpo, aviso);
  const acoes = acoesTarefa(v, t, col);
  const dlg = abrirDialogo({
    titulo: txt(ler(t, 'titulo', 'nome', 'id')),
    rotulo: 'Detalhe da tarefa',
    classe: 'n3b-dlg-tarefa',
    corpo: [corpo],
    rodape: [acoes, botao('Fechar', { classe: 'fantasma' }, () => dlg.close())].filter(Boolean),
  });
  return dlg;
}

export function abrirNovaTarefa(v) {
  garantirCss('agenda');
  const eq = estado.orqEquipe || estado.equipe || {};
  const funcs = listaDe(eq, 'funcionarios');
  const tit = campoTexto({ 'aria-label': 'Título', maxlength: '200', required: 'required' });
  const obj = campoArea({ 'aria-label': 'Objetivo', rows: '3', maxlength: '2000' });
  const resp = seletor([['', 'O roteador escolhe'], ...funcs.map((f) => [txt(f.slug), `@${txt(f.slug)}${f.nome ? ` · ${txt(f.nome)}` : ''}`])], '', { 'aria-label': 'Funcionário responsável' });
  const setor = campoTexto({ 'aria-label': 'Setor', maxlength: '80' });
  const projeto = campoTexto({ 'aria-label': 'Projeto', maxlength: '80' });
  const prox = campoTexto({ 'aria-label': 'Próximo passo', maxlength: '400' });
  const prio = seletor([1, 2, 3, 4, 5, 6].map((n) => [String(n), `Prio ${n}`]), '3', { 'aria-label': 'Prioridade' });
  const escopo = campoArea({ 'aria-label': 'Escopo', rows: '2', maxlength: '2000' });
  const aut = campoTexto({ 'aria-label': 'Autorização', maxlength: '400', placeholder: 'ex.: pode criar ramo; sem deploy' });
  const ident = campoTexto({ 'aria-label': 'Identificador (opcional)', maxlength: '120', placeholder: 'gerado se vazio' });
  const erro = h('p.n3b-form-erro', { role: 'alert' });
  const montar = (fazer) => {
    const titulo = tit.value.trim();
    if (!titulo) { erro.textContent = 'Dê um título à tarefa.'; tit.focus(); return null; }
    const corpo = { titulo, objetivo: obj.value.trim() || titulo, fazer, prioridade: Number(prio.value), area: estado.areaAtiva || undefined };
    if (prox.value.trim()) corpo.proxima = prox.value.trim();
    if (escopo.value.trim()) corpo.escopo = escopo.value.trim();
    if (aut.value.trim()) corpo.autorizacao = aut.value.trim();
    if (ident.value.trim()) corpo.id = ident.value.trim();
    if (resp.value) corpo.agente = resp.value;
    if (setor.value.trim()) corpo.setor = setor.value.trim();
    if (projeto.value.trim()) corpo.projeto = projeto.value.trim();
    return corpo;
  };
  const btCriar = botao('Criar', { classe: 'fantasma' });
  const btFazer = botao('Criar e mandar fazer', { classe: 'primario' });
  const enviar = (fazer, bt) => acaoIdem(bt, async (k) => {
    const corpo = montar(fazer);
    if (!corpo) return false;
    await mandar('POST', '/api/orq/tarefas', corpo, k);
    dlg.close();
    return true;
  }, { ok: fazer ? 'Tarefa criada e mandada pra Caixa.' : 'Tarefa criada em Prontas.', depois: () => v.carregarSubvista('tarefas', true, { silencioso: true }) });
  btCriar.addEventListener('click', enviar(false, btCriar));
  btFazer.addEventListener('click', enviar(true, btFazer));
  const dlg = abrirDialogo({
    titulo: 'Nova tarefa',
    rotulo: 'Nova tarefa',
    classe: 'n3b-dlg-tarefa',
    corpo: [h('div.n3b-dlg-corpo.n3b-form',
      rotulado('Título', tit),
      rotulado('Objetivo', obj, 'Vazio: usa o título.'),
      h('div.n3b-form-2', rotulado('Funcionário', resp), rotulado('Prioridade', prio)),
      h('div.n3b-form-2', rotulado('Setor', setor), rotulado('Projeto', projeto)),
      rotulado('Próximo passo', prox),
      rotulado('Escopo', escopo),
      h('div.n3b-form-2', rotulado('Autorização', aut), rotulado('Identificador', ident)),
      erro)],
    rodape: [botao('Cancelar', { classe: 'fantasma' }, () => dlg.close()), btCriar, btFazer],
  });
  try { tit.focus(); } catch { /* */ }
  return dlg;
}

// ---------- Agendados (W-49) ----------

export function introAgendados() {
  return h('p.apoio.n3b-intro', 'Agendado é um envio único (ou repetido) de um pedido pra uma conversa na hora marcada. Trabalho recorrente com regra própria fica em Rotinas.');
}

export function enriquecerAgendado(v, a, art) {
  garantirCss('agenda');
  const q = paraMs(ler(a, 'quando', 'proxima_em'));
  if (Number.isFinite(q)) {
    const d = new Date(q);
    noInicio(art, h('div.n3b-ag-hora', { 'aria-hidden': 'true' },
      h('span.n3b-ag-dia', d.toLocaleDateString('pt-BR', { day: '2-digit', month: 'short' })),
      h('strong.n3b-ag-h.num', d.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' }))));
    art.classList.add('n3b-agendado');
  }
  const conv = ler(a, 'conversa_id', 'sessao_id', 'destino_conversa_id');
  const meta = art.querySelector('.orq-card-meta');
  if (meta) {
    meta.append(conv ? h('span', 'direto pra ', linkConversa(conv)) : h('span.apoio', 'o roteador escolhe na hora'));
  }
  if (a.de_agente || a.deAgente) {
    const cab = art.querySelector('.orq-card-cab');
    if (cab) cab.append(h('span.selo.vez.n3b-da-conversa', 'da conversa'));
    art.append(h('p.n3b-nota-seg', icone('porti'), ' Lembrete deixado por agente acorda a conversa na hora marcada, mas não autoriza gasto, deploy nem ação externa.'));
  }
  const acoes = art.querySelector('.acoes');
  if (acoes && podeEscrever()) {
    const b = botao('Editar a hora', { classe: 'fantasma pequeno' }, () => editarHora(v, a));
    const cancelar = [...acoes.children].find((x) => /Cancelar/.test(x.textContent || ''));
    if (cancelar) antesDe(acoes, b, cancelar);
    else acoes.append(b);
  }
  return art;
}

function paraCampo(ms) {
  const d = new Date(ms);
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

function fusoLocal() {
  try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'local'; } catch { return 'local'; }
}

function editarHora(v, a) {
  const atual = paraMs(ler(a, 'quando', 'proxima_em'));
  const inp = h('input.campo', { type: 'datetime-local', 'aria-label': 'Nova data e hora', min: paraCampo(Date.now()) });
  if (Number.isFinite(atual)) inp.value = paraCampo(atual);
  const bt = botao('Salvar', { classe: 'primario' });
  bt.addEventListener('click', acaoIdem(bt, async (k) => {
    const ms = paraMs(inp.value);
    if (!Number.isFinite(ms) || ms <= Date.now()) { avisar('Escolha uma data e hora no futuro.', true); return false; }
    await mandar('PATCH', `/api/orq/agendados/${enc(a.id)}`, { quando: ms }, k);
    dlg.close();
    return true;
  }, { ok: 'Hora do agendado mudada.', depois: () => v.carregarSubvista('agendados', true, { silencioso: true }) }));
  const dlg = abrirDialogo({
    titulo: 'Editar a hora',
    rotulo: 'Editar a hora do agendado',
    corpo: [h('div.n3b-dlg-corpo', h('p.apoio', T(ler(a, 'texto', 'titulo'))), rotulado('Quando', inp, `Fuso: ${fusoLocal()}`))],
    rodape: [botao('Cancelar', { classe: 'fantasma' }, () => dlg.close()), bt],
  });
}

/** "Disparos recentes": vem no payload dos agendados (`disparos`) ou da rota v1 (faltando). */
export function disparosRecentes(v) {
  const u = ui(v);
  const lista = listaDe(v.dados.agendados, 'disparos', 'disparos_recentes');
  const rot = { entregue: 'entregue e concluído', rodando: 'entregue, rodando', erro: 'erro', reagendado: 'reagendado por limite' };
  const pag = paginarLista(v, 'agendados-disparos', lista, {
    porPagina: POR_PAGINA_DISPAROS,
    rotulo: 'disparos recentes',
    aoMudar: () => { u.abertos.disparos = true; },
  });
  const det = h('details.n3b-disparos', { open: u.abertos.disparos ? true : undefined },
    h('summary', `Disparos recentes${lista.length ? ` (${lista.length})` : ''}`),
    lista.length
      ? [h('ul.orq-mini-lista', pag.fatia.map((d) => {
        const est = txt(ler(d, 'desfecho', 'estado', 'situacao'));
        return h('li', { 'data-disparo-estado': est },
          seloEstado(est === 'entregue' ? 'ok' : est === 'erro' ? 'erro' : 'rodando', rot[est] || est || '—'),
          h('span.apoio', dataHoraCurta(ler(d, 'em', 'quando', 'disparado_em'))),
          T(ler(d, 'texto', 'pedido')),
          linkConversa(ler(d, 'conversa_id', 'sessao_id')));
      })), pag.barra]
      : h('p.apoio', 'Nenhum disparo registrado nesta janela.'),
  );
  det.addEventListener('toggle', () => { u.abertos.disparos = Boolean(det.open); });
  return det;
}

// ---------- Rotinas (W-50) e Scripts (W-51) ----------

const DIAS = ['domingo', 'segunda', 'terça', 'quarta', 'quinta', 'sexta', 'sábado'];

/** Frase natural do cron de 5 campos (casos comuns; o resto mostra o cron cru). */
export function fraseCron(cron, fuso = 'UTC') {
  const c = txt(cron).trim().split(/\s+/);
  if (c.length !== 5) return '';
  const [mi, ho, dm, me, ds] = c;
  const hh = (x) => String(x).padStart(2, '0');
  if (/^\d+$/.test(mi) && ho === '*' && dm === '*' && me === '*' && ds === '*') return `de hora em hora, aos ${hh(mi)} min (${fuso})`;
  const m = /^\*\/(\d+)$/.exec(mi);
  if (m && ho === '*' && dm === '*' && me === '*' && ds === '*') return `a cada ${m[1]} min`;
  if (/^\d+$/.test(mi) && /^\d+$/.test(ho) && dm === '*' && me === '*') {
    const hora = `às ${hh(ho)}:${hh(mi)} (${fuso})`;
    if (ds === '*') return `todo dia ${hora}`;
    if (ds === '1-5') return `de segunda a sexta ${hora}`;
    const dias = ds.split(',').map((d) => DIAS[Number(d) % 7]).filter(Boolean);
    if (dias.length) return `${dias.join(', ')} ${hora}`;
  }
  return '';
}

const AVISO = { 'quando-precisar': 'avisa quando precisar', sempre: 'avisa sempre', 'so-erro': 'avisa só em erro' };

export function fraseRotina(r) {
  const partes = [];
  const ev = txt(r.gatilho_evento);
  const fc = fraseCron(ler(r, 'cron', 'quando'), txt(r.fuso, 'UTC'));
  if (ev) partes.push(`Quando acontecer ${ev}`);
  else partes.push(fc ? fc.charAt(0).toUpperCase() + fc.slice(1) : `No horário ${txt(ler(r, 'cron', 'quando'), '—')}`);
  const ag = txt(ler(r, 'funcionario_slug', 'agente')).replace(/^@/, '');
  partes.push(ag ? `@${ag} faz` : 'o roteador escolhe quem faz');
  const dest = txt(ler(r, 'destino', 'onde_deixa', 'pasta'));
  if (dest) partes.push(`deixa em ${dest}`);
  const av = AVISO[txt(r.avisar)];
  if (av) partes.push(av);
  return `${partes.join(', ')}.`;
}

export function grupoRotina(r) {
  return txt(r.gatilho_evento) || r.tem_webhook === true || txt(r.tipo) === 'evento' ? 'evento' : 'horario';
}

/** Enfeita o cartão de rotina já montado pela VistaAgenda (frase, aviso S-24, ícone do tipo). */
export function enriquecerRotina(v, r, art, ehScript) {
  garantirCss('agenda');
  const cab = art.querySelector('.orq-card-cab');
  if (cab) noInicio(cab, icone(ehScript ? 'terminal' : grupoRotina(r) === 'evento' ? 'webhook' : 'relogio'));
  const ligada = r.ligada !== false && r.situacao !== 'pausada';
  if (!ligada && cab) cab.append(h('span.selo', 'desligada'));
  const meta = art.querySelector('.orq-card-meta');
  const frase = h('p.n3b-frase', T(fraseRotina(r)));
  if (meta) meta.after(frase); else art.append(frase);
  if (ehScript) {
    const cmd = txt(ler(r, 'comando', 'cmd'));
    if (cmd) frase.after(h('pre.codigo.n3b-pre', { tabindex: '0' }, T(cmd)));
    const cod = r.ultimo_codigo ?? r.codigo;
    if (cod != null) frase.after(h('p.n3b-saida', h(`span.n3b-led.${Number(cod) === 0 ? 'ok' : 'erro'}`), ` saiu com ${txt(cod)}`, r.ultima_em ? ` · ${quando(r.ultima_em)}` : ''));
    const acoes = art.querySelector('.acoes');
    const b = botao('Ver o log', { classe: 'fantasma pequeno' }, () => verLog(v, r));
    if (acoes) noInicio(acoes, b); else art.append(h('div.acoes', b));
  }
  return art;
}

/** Grupos "Por horário" e "Por evento" + trilha de fronteira (S-8/S-24). */
export function agruparRotinas(itens, cartao, v = null) {
  garantirCss('agenda');
  const hor = itens.filter((r) => grupoRotina(r) === 'horario');
  const evt = itens.filter((r) => grupoRotina(r) === 'evento');
  const sec = (id, rot, lista) => {
    if (!lista.length) return null;
    const pag = v
      ? paginarLista(v, `rotinas-${id}`, lista, { porPagina: POR_PAGINA_ROTINAS, rotulo: `rotinas ${rot.toLowerCase()}` })
      : { fatia: lista, barra: null };
    return h('section.n3b-sec', { 'data-grupo-rotina': id },
      h('div.n3b-sec-cab', h('h2', `${rot} (${lista.length})`)),
      h('div.lista', pag.fatia.map(cartao)),
      pag.barra,
    );
  };
  return [
    h('p.n3b-faixa.n3b-fronteira', icone('cadeado'), h('span', 'Rotina roda como serviço (origem "rotina"): não responde permissão nem autoriza gasto, publicação ou ação externa sem uma pessoa.')),
    sec('horario', 'Por horário', hor),
    sec('evento', 'Por evento', evt),
  ];
}

export function resumoScripts(itens) {
  garantirCss('agenda');
  const lig = itens.filter((r) => r.ligada !== false && r.situacao !== 'pausada').length;
  const falhou = itens.filter((r) => num(r.falhas_seguidas) > 0 || (r.ultimo_codigo != null && Number(r.ultimo_codigo) !== 0)).length;
  return h('div.n3b-resumo-scripts', { 'aria-label': 'Resumo dos scripts' },
    h('div.n3b-num', h('strong.num', String(itens.length)), h('span.apoio', 'scripts')),
    h('div.n3b-num', h('strong.num', String(lig)), h('span.apoio', 'ligados')),
    h(`div.n3b-num${falhou ? '.erro' : ''}`, h('strong.num', String(falhou)), h('span.apoio', 'falharam na última')),
    h('p.apoio.n3b-resumo-frase', 'Script roda um comando determinístico, sem agente de IA.'));
}

async function verLog(v, r) {
  const pre = h('pre.n3b-pre.n3b-log', { tabindex: '0', 'aria-label': 'Saída do script' }, 'Carregando…');
  const meta = h('div.n3b-meta');
  const faixa = h('div');
  let texto = '';
  const btCopiar = botao('Copiar log', { classe: 'fantasma' }, () => copiar(texto, 'Log copiado.'));
  const dlg = abrirDialogo({
    titulo: `Log · ${txt(ler(r, 'nome', 'slug', 'id'))}`,
    rotulo: 'Log do script',
    classe: 'n3b-dlg-log',
    corpo: [h('div.n3b-dlg-corpo', faixa, meta, pre)],
    rodape: [btCopiar, botao('Fechar', { classe: 'fantasma' }, () => dlg.close())],
  });
  try {
    const { dados } = await pegar(`/api/orq/rotinas-so/${enc(r.id)}/execucoes?limite=1`);
    const ex = listaDe(dados, 'execucoes')[0];
    if (!ex) { pre.textContent = 'Nenhuma execução registrada ainda.'; return; }
    texto = txt(ler(ex, 'cauda_log', 'log', 'saida', 'resumo'));
    const cod = ex.codigo;
    limpar(meta,
      cod != null ? h('span', h(`span.n3b-led.${Number(cod) === 0 ? 'ok' : 'erro'}`), ` código ${txt(cod)}`) : null,
      Number.isFinite(Number(ex.duracao_ms)) ? h('span', `${(Number(ex.duracao_ms) / 1000).toFixed(1)} s`) : null,
      h('span', dataHoraCurta(ler(ex, 'inicio', 'iniciado_em', 'criado_em'))));
    revelarEm(pre, texto || '(sem saída)');
    const n = pre.querySelectorAll('.u-oculto').length;
    const nomeRot = txt(ler(r, 'nome', 'slug', 'id'));
    if (n) {
      const btIaM73 = botaoPedirIa(
        () => { dlg.close(); return pedidoInvestigarM73({ origem: `no log da rotina ${nomeRot}`, quantidade: n }); },
        { classe: 'pequeno', origem: 'rotina-log-m73', rotuloAria: 'Pedir pra IA investigar caracteres ocultos no log da rotina' },
      );
      limpar(faixa, h('div.n3b-faixa.vez',
        h('span', `${n} caractere(s) invisível(is) revelado(s) no log.`),
        btIaM73 ? h('div.acoes', btIaM73) : null,
      ));
    }
    if (cod != null && Number(cod) !== 0) {
      const btIaErr = botaoPedirIa(
        () => { dlg.close(); return pedidoCorrigirErro({ onde: `rotina ${nomeRot}`, mensagem: `Execução terminou com código ${txt(cod)}.` }); },
        { classe: 'pequeno', origem: 'rotina-erro', rotuloAria: 'Pedir pra IA corrigir falha da rotina' },
      );
      faixa.append(h('div.n3b-faixa.erro',
        h('span', 'Falhou: se a rotina avisa em erro, o aviso foi pra Por ti.'),
        btIaErr ? h('div.acoes', btIaErr) : null,
      ));
    }
  } catch (e) {
    pre.textContent = (e && e.message) || 'Não deu pra ler o log.';
  }
}

// ---------- Núcleo C6: Scripts & Rotinas com aprovação Nível 3, chaves_refs e dono-lote ----------

export const DONOS_MOTOR = ['antigo', 'novo', 'pausado'];

export const DIRECOES_DONO_LOTE = [
  ['antigo', 'novo', 'antigo → novo (ativar no motor novo)'],
  ['novo', 'antigo', 'novo → antigo (voltar ao legado)'],
  ['antigo', 'pausado', 'antigo → pausado'],
  ['novo', 'pausado', 'novo → pausado'],
  ['pausado', 'novo', 'pausado → novo'],
  ['pausado', 'antigo', 'pausado → antigo'],
];

export const FILTROS_C6 = [
  ['todos', 'Todos'],
  ['script', 'Scripts'],
  ['rotina_agente', 'Rotinas'],
  ['pendente_n3', 'Pendentes N3'],
  ['antigo', 'Antigo'],
  ['novo', 'Novo'],
];

const RE_HASH_SHA256 = /^[0-9a-f]{64}$/;
const RE_CHAVE_REF = /^[A-Z0-9_]{1,64}$/;
const ESTADOS_APROVACAO_C6 = new Set(['pendente_n3', 'aprovado', 'revogado']);
const CHAVES_ENV_PROIBIDAS = new Set([
  'LD_PRELOAD', 'LD_LIBRARY_PATH', 'PATH', 'HOME', 'USER', 'LOGNAME', 'IFS',
  'BASH_ENV', 'ENV', 'NODE_OPTIONS', 'PYTHONPATH', 'PYTHONHOME', 'RUSTFLAGS',
  'GCONV_PATH', 'SHELLOPTS', 'PS4', 'PERL5OPT', 'RUBYOPT', 'JAVA_TOOL_OPTIONS',
  'GIT_SSH_COMMAND', 'ORQ_RUNTIME',
]);
const PREFIXOS_ENV_PROIBIDOS = ['LD_', 'DYLD_', 'NUCLEO_'];

/** Nível 3 na Agenda exige administrador pessoa com escrita na área (CM-27 / C3-12.1 / C-F6). */
export function podeNivel3C6() {
  return Boolean(podeMudarEmpresa() && podeEscrever() && ehPessoa());
}

/** Normaliza um registro C6 vindo de GET /api/v1/agenda/scripts ou GET /api/v1/agenda/rotinas. */
export function normalizarItemC6(bruto, tipoPadrao = 'script') {
  const it = bruto && typeof bruto === 'object' ? bruto : {};
  const id = txt(it.id);
  const tipo = it.tipo === 'script' || it.tipo === 'rotina_agente' ? it.tipo : tipoPadrao;
  const donoMotor = DONOS_MOTOR.includes(it.dono_motor) ? it.dono_motor : 'antigo';
  const scBruto = it.script && typeof it.script === 'object' ? it.script : null;
  let script = null;
  if (scBruto) {
    const envRaw = scBruto.env_nao_secreto && typeof scBruto.env_nao_secreto === 'object' && !Array.isArray(scBruto.env_nao_secreto)
      ? scBruto.env_nao_secreto
      : {};
    const envLimpo = {};
    for (const [k, val] of Object.entries(envRaw)) envLimpo[String(k)] = String(val ?? '');
    const codVazia = scBruto.codigo_vazia === null || scBruto.codigo_vazia === undefined
      ? null
      : Number(scBruto.codigo_vazia);
    script = {
      modo_exec: scBruto.modo_exec === 'shell' ? 'shell' : 'argv',
      executavel: txt(scBruto.executavel),
      args: Array.isArray(scBruto.args) ? scBruto.args.map((x) => String(x)) : [],
      comando_shell: txt(scBruto.comando_shell),
      cwd_rel: txt(scBruto.cwd_rel),
      env_nao_secreto: envLimpo,
      chaves_refs: Array.isArray(scBruto.chaves_refs) ? scBruto.chaves_refs.map((x) => String(x)) : [],
      codigo_vazia: Number.isInteger(codVazia) && codVazia >= 1 && codVazia <= 255 ? codVazia : null,
      estado_aprovacao: ESTADOS_APROVACAO_C6.has(txt(scBruto.estado_aprovacao)) ? txt(scBruto.estado_aprovacao) : 'pendente_n3',
      hash_exec_sha256: txt(scBruto.hash_exec_sha256).trim().toLowerCase(),
      aprovado_por: txt(scBruto.aprovado_por),
      aprovado_em: scBruto.aprovado_em ?? null,
      atualizado_em: scBruto.atualizado_em ?? null,
    };
  } else if (it.hash_exec_sha256 || it.estado_aprovacao) {
    script = {
      modo_exec: it.modo_exec === 'shell' ? 'shell' : 'argv',
      executavel: txt(it.executavel),
      args: Array.isArray(it.args) ? it.args.map((x) => String(x)) : [],
      comando_shell: txt(it.comando_shell),
      cwd_rel: txt(it.cwd_rel),
      env_nao_secreto: {},
      chaves_refs: Array.isArray(it.chaves_refs) ? it.chaves_refs.map((x) => String(x)) : [],
      codigo_vazia: null,
      estado_aprovacao: ESTADOS_APROVACAO_C6.has(txt(it.estado_aprovacao)) ? txt(it.estado_aprovacao) : 'pendente_n3',
      hash_exec_sha256: txt(it.hash_exec_sha256).trim().toLowerCase(),
      aprovado_por: txt(it.aprovado_por),
      aprovado_em: it.aprovado_em ?? null,
      atualizado_em: it.atualizado_em ?? null,
    };
  }
  const estadoAprovacao = script ? script.estado_aprovacao : '';
  const hashExec = script ? script.hash_exec_sha256 : '';
  const chavesRefs = script ? script.chaves_refs : [];
  const suspensaBruto = txt(it.suspensa_por).trim().toLowerCase();
  const suspensaPor = suspensaBruto === 'nenhum' ? '' : suspensaBruto;
  return {
    id,
    tipo,
    pessoa: txt(it.pessoa),
    area_id: txt(it.area_id),
    no_id: txt(it.no_id),
    slug: txt(it.slug),
    nome: txt(ler(it, 'nome', 'slug', 'id')),
    descricao: txt(it.descricao),
    dono_motor: donoMotor,
    ligada: it.ligada !== false,
    suspensa_por: suspensaPor,
    cron_expr: txt(ler(it, 'cron_expr', 'cron')),
    fuso: txt(it.fuso, 'UTC'),
    etag: txt(it.etag),
    proxima_em: it.proxima_em ?? null,
    falhas_seguidas: num(it.falhas_seguidas, 0),
    ultima_execucao: it.ultima_execucao || null,
    script,
    estado_aprovacao: estadoAprovacao,
    hash_exec_sha256: hashExec,
    chaves_refs: chavesRefs,
    precisa_aprovacao_n3: Boolean(script && estadoAprovacao !== 'aprovado' && RE_HASH_SHA256.test(hashExec)),
  };
}

/** Junta scripts e rotinas C6 sem duplicar ids; pendentes N3 primeiro, depois scripts, depois id ASCII. */
export function unificarItensC6(dadosScripts, dadosRotinas) {
  const vistos = new Set();
  const out = [];
  const anexar = (lista, tipoPadrao) => {
    for (const raw of lista) {
      const item = normalizarItemC6(raw, tipoPadrao);
      if (!item.id || vistos.has(item.id)) continue;
      vistos.add(item.id);
      out.push(item);
    }
  };
  anexar(listaDe(dadosScripts, 'scripts'), 'script');
  anexar(listaDe(dadosRotinas, 'rotinas'), 'rotina_agente');
  out.sort((a, b) => {
    const pa = a.precisa_aprovacao_n3 ? 0 : 1;
    const pb = b.precisa_aprovacao_n3 ? 0 : 1;
    if (pa !== pb) return pa - pb;
    const ta = a.tipo === 'script' ? 0 : 1;
    const tb = b.tipo === 'script' ? 0 : 1;
    if (ta !== tb) return ta - tb;
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  });
  return out;
}

export function contarFiltrosC6(itens) {
  const c = { todos: itens.length, script: 0, rotina_agente: 0, pendente_n3: 0, antigo: 0, novo: 0 };
  for (const it of itens) {
    if (it.tipo === 'script') c.script += 1;
    if (it.tipo === 'rotina_agente') c.rotina_agente += 1;
    if (it.precisa_aprovacao_n3) c.pendente_n3 += 1;
    if (it.dono_motor === 'antigo') c.antigo += 1;
    if (it.dono_motor === 'novo') c.novo += 1;
  }
  return c;
}

export function passaFiltroC6(it, filtro) {
  if (!filtro || filtro === 'todos') return true;
  if (filtro === 'script' || filtro === 'rotina_agente') return it.tipo === filtro;
  if (filtro === 'pendente_n3') return it.precisa_aprovacao_n3;
  if (filtro === 'antigo' || filtro === 'novo') return it.dono_motor === filtro;
  return true;
}

/** Valida lista de nomes de chaves (`chaves_refs`) conforme `validar_chave_env_nao_secreto` + `ENV_RUNTIME_PROTEGIDAS`. */
export function parsearChavesRefs(texto) {
  const bruto = String(texto || '');
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(bruto)) {
    return { chaves: [], erro: 'A lista contém caracteres de controle inválidos.' };
  }
  const tokens = bruto.split(/[\r\n,;\s]+/).map((s) => s.trim()).filter(Boolean);
  const vistos = new Set();
  const chaves = [];
  for (const tok of tokens) {
    if (!RE_CHAVE_REF.test(tok)) {
      return {
        chaves: [],
        erro: `Nome de chave inválido: "${tok}". Use apenas letras maiúsculas A–Z, números e _ (até 64 caracteres, ex.: GH_TOKEN).`,
      };
    }
    if (CHAVES_ENV_PROIBIDAS.has(tok) || PREFIXOS_ENV_PROIBIDOS.some((p) => tok.startsWith(p))) {
      return {
        chaves: [],
        erro: `Variável protegida "${tok}" não pode ser usada em chaves_refs.`,
      };
    }
    if (!vistos.has(tok)) {
      vistos.add(tok);
      chaves.push(tok);
    }
  }
  if (chaves.length > 64) {
    return { chaves: [], erro: 'No máximo 64 nomes de chaves por script.' };
  }
  return { chaves, erro: null };
}

/** Monta ação, rota, alvo N3 e corpo exatos de `aprovar_script` / `aprovar_rotina` em `c6_agenda.rs`. */
export function montarPayloadAprovarC6(item) {
  if (!item || !item.id) throw new Error('Item da agenda inválido.');
  const ehScript = item.tipo === 'script';
  if (!ehScript && item.tipo !== 'rotina_agente') throw new Error('Tipo de item não suporta aprovação Nível 3.');
  const hash = txt(item.hash_exec_sha256 || (item.script && item.script.hash_exec_sha256)).trim().toLowerCase();
  if (!RE_HASH_SHA256.test(hash)) {
    throw new Error('Hash SHA-256 da especificação ausente ou fora do formato (64 hex).');
  }
  return {
    acao_codigo: ehScript ? 'agenda.script.aprovar' : 'agenda.rotina.aprovar',
    rota: ehScript
      ? `/api/v1/agenda/scripts/${enc(item.id)}/aprovar`
      : `/api/v1/agenda/rotinas/${enc(item.id)}/aprovar`,
    alvo: { item_id: item.id, hash_exec_sha256: hash },
    corpoBase: { hash_exec_sha256: hash },
  };
}

/** Monta ação, rota, alvo N3 e corpo exatos de `editar_script` (`PATCH /api/v1/agenda/scripts/{id}`) em `c6_agenda.rs`. */
export function montarPayloadEditarScriptC6(item, chavesRefs) {
  if (!item || !item.id || item.tipo !== 'script' || !item.script) {
    throw new Error('Edição de chaves_refs só se aplica a scripts C6 com especificação.');
  }
  const etagBase = txt(item.etag);
  if (!etagBase) throw new Error('etag_base ausente: atualize a Agenda antes de editar.');
  const s = item.script;
  const spec = {
    modo_exec: s.modo_exec === 'shell' ? 'shell' : 'argv',
    executavel: txt(s.executavel),
    args: Array.isArray(s.args) ? s.args.map((x) => String(x)) : [],
    comando_shell: txt(s.comando_shell),
    cwd_rel: txt(s.cwd_rel),
    env_nao_secreto: s.env_nao_secreto && typeof s.env_nao_secreto === 'object' && !Array.isArray(s.env_nao_secreto)
      ? Object.fromEntries(Object.entries(s.env_nao_secreto).map(([k, val]) => [String(k), String(val ?? '')]))
      : {},
    chaves_refs: Array.isArray(chavesRefs) ? chavesRefs.map((x) => String(x)) : [],
    codigo_vazia: s.codigo_vazia === null || s.codigo_vazia === undefined ? null : Number(s.codigo_vazia),
  };
  return {
    acao_codigo: 'agenda.script.editar',
    rota: `/api/v1/agenda/scripts/${enc(item.id)}`,
    alvo: {
      item_id: item.id,
      etag_base: etagBase,
      script: spec,
    },
    corpoBase: {
      etag_base: etagBase,
      ...spec,
    },
  };
}

/** Monta ação, rota, alvo N3 e corpo exatos de `dono_lote` (`POST /api/v1/agenda/dono-lote`) em `c6_agenda.rs`. */
export function montarPayloadDonoLoteC6(itemIds, de, para) {
  if (!DONOS_MOTOR.includes(de) || !DONOS_MOTOR.includes(para)) {
    throw new Error('Motor de origem/destino inválido.');
  }
  if (de === para) {
    throw new Error('O motor de origem e o de destino precisam ser diferentes.');
  }
  // Ordem por bytes UTF-8/ASCII, sem repetição — igual a `ids.sort(); ids.dedup()` em c6_agenda.rs.
  const ids = [...new Set((Array.isArray(itemIds) ? itemIds : []).map((x) => txt(x)).filter(Boolean))].sort();
  if (!ids.length || ids.length > 200) {
    throw new Error('Selecione entre 1 e 200 itens para virar o lote.');
  }
  return {
    acao_codigo: 'agenda.dono_lote',
    rota: '/api/v1/agenda/dono-lote',
    alvo: { item_ids: ids, de, para },
    corpoBase: { item_ids: ids, de, para },
  };
}

/** Teto de itens de `POST /api/v1/agenda/aprovar-lote` (`APROVACAO_LOTE_MAX_ITENS` no C6). */
export const APROVAR_LOTE_MAX_ITENS = 100;

/** Item da seleção que entra na aprovação em lote: script ou rotina com gate, hash válido e ainda não aprovado. */
export function aprovavelEmLoteC6(item) {
  return Boolean(item && item.id && (item.tipo === 'script' || item.tipo === 'rotina_agente')
    && item.precisa_aprovacao_n3);
}

/** Monta ação, rota, alvo N3 e corpo exatos de `aprovar_lote` (`POST /api/v1/agenda/aprovar-lote`) em `c6_agenda.rs`. */
export function montarPayloadAprovarLoteC6(itens) {
  const vistos = new Set();
  const lista = [];
  for (const it of Array.isArray(itens) ? itens : []) {
    const id = txt(it && it.id);
    if (!id || vistos.has(id)) continue;
    if (it.tipo !== 'script' && it.tipo !== 'rotina_agente') {
      throw new Error(`Item ${id}: tipo sem aprovação Nível 3.`);
    }
    const hash = txt(it.hash_exec_sha256 || (it.script && it.script.hash_exec_sha256)).trim().toLowerCase();
    if (!RE_HASH_SHA256.test(hash)) {
      throw new Error(`Item ${id}: hash SHA-256 da especificação ausente ou fora do formato (64 hex).`);
    }
    vistos.add(id);
    lista.push({ tipo: it.tipo === 'script' ? 'script' : 'rotina', id, hash_exec_sha256: hash });
  }
  if (!lista.length || lista.length > APROVAR_LOTE_MAX_ITENS) {
    throw new Error(`Selecione entre 1 e ${APROVAR_LOTE_MAX_ITENS} itens pendentes para aprovar.`);
  }
  // Ordem por bytes (ids ASCII), igual a `itens.sort_by(id)` em c6_agenda.rs: é a do resumo canônico.
  lista.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return {
    acao_codigo: 'agenda.aprovar_lote',
    rota: '/api/v1/agenda/aprovar-lote',
    alvo: { itens: lista },
    corpoBase: { itens: lista },
  };
}

/** Mensagem legível para erros 403/409 de Nível 3 e do C6, com sinalizador para orientar Conta → Passkeys. */
export function erroNivel3Agenda(err) {
  if (typeof err === 'string') return { texto: err, irPasskeys: false };
  const cod = txt(err && err.codigo);
  const st = err instanceof ErroApi ? err.status : Number(err && err.status) || 0;
  switch (cod) {
    case 'auth.passkey_ausente':
      return {
        texto: 'Nenhuma Passkey cadastrada nesta conta. Vá em Configurações → Conta → Passkeys para cadastrar uma e tente de novo.',
        irPasskeys: true,
      };
    case 'auth.nivel3_obrigatorio':
      return {
        texto: 'Esta ação exige confirmação Nível 3 com Passkey. Se ainda não cadastrou uma, vá em Configurações → Conta → Passkeys.',
        irPasskeys: true,
      };
    case 'auth.nivel3_requer_administrador':
      return { texto: 'Nível 3 exige conta de administrador ativa com acesso completo.', irPasskeys: false };
    case 'auth.aparelho_requer_admin':
      return { texto: 'Este aparelho não tem escopo admin para confirmar ações de Nível 3.', irPasskeys: false };
    case 'auth.desafio_expirado':
      return { texto: 'A confirmação Passkey venceu ou já foi usada. Tente confirmar de novo.', irPasskeys: false };
    case 'auth.desafio_acao_divergente':
      return { texto: 'O resumo confirmado com a Passkey não corresponde a este pedido. Tente novamente.', irPasskeys: false };
    case 'auth.dominio_desafio_invalido':
      return { texto: 'Tipo de confirmação inválido para esta ação; use o diálogo de Nível 3.', irPasskeys: false };
    case 'script.hash_divergente':
      return { texto: 'O script mudou depois da leitura. Atualize a Agenda, confira o novo hash e aprove novamente.', irPasskeys: false };
    case 'script.lote_invalido':
      return { texto: 'O lote precisa ter de 1 a 100 itens, sem repetir nenhum.', irPasskeys: false };
    case 'script.desafio_n3_ja_utilizado':
      return { texto: 'Esta prova de Nível 3 já foi usada. Confirme de novo com a Passkey.', irPasskeys: false };
    case 'agenda.etag_divergente':
      return { texto: 'O item mudou desde a última leitura. Atualize a Agenda e tente de novo.', irPasskeys: false };
    case 'agenda.item_suspenso':
      return { texto: 'Essa rotina está suspensa por um motivo que religar não resolve. Corrija a causa e tente de novo.', irPasskeys: false };
    case 'agenda.item_suspenso_ou_desligado':
      return { texto: 'Item desligado ou suspenso. Ligue ou resolva a suspensão antes de rodar agora.', irPasskeys: false };
    case 'agenda.dono_motor_nao_novo':
      return { texto: 'Este item ainda está no motor antigo; vire para o motor novo antes de rodar por aqui.', irPasskeys: false };
    case 'agenda.ja_disparado':
      return { texto: 'Este disparo manual já foi registrado.', irPasskeys: false };
    case 'agenda.item_em_execucao':
      return { texto: 'Já existe uma execução em andamento agora. Aguarde terminar e tente de novo.', irPasskeys: false };
    case 'agenda.max_concorrentes_atingido':
      return { texto: 'Limite de execuções simultâneas atingido agora; tente de novo em instantes.', irPasskeys: false };
    case 'agenda.execucao_no_nao_suportada':
      return { texto: 'Item de nó remoto não pode ser executado localmente na VPS.', irPasskeys: false };
    case 'script.sem_aprovacao':
      return { texto: 'Script ou gate sem aprovação Nível 3 válida. Aprove com Passkey antes de rodar.', irPasskeys: false };
    case 'agenda.dono_motor_divergente':
      return { texto: 'Algum item selecionado está em outro motor. Atualize a lista e confira a direção escolhida.', irPasskeys: false };
    case 'virada.script_sem_aprovacao':
      return { texto: 'Há script ou gate pendente de aprovação Nível 3 no lote. Aprove com Passkey antes de virar para o motor novo.', irPasskeys: false };
    case 'agenda.agendador_a6_desligado':
      return { texto: 'O executor A6 do núcleo está desligado neste servidor (agendador_ligado = false); virar para "novo" deixaria o item sem disparo.', irPasskeys: false };
    case 'servidor.nao_ligado': {
      const mot = err && err.detalhes && typeof err.detalhes === 'object' ? txt(err.detalhes.motivo) : '';
      return { texto: mot || 'O executor A6 do núcleo está desligado neste servidor.', irPasskeys: false };
    }
    case 'contrato.conflito_idempotencia':
      return { texto: 'Pedido em conflito com tentativa anterior. Tente novamente.', irPasskeys: false };
    default: {
      const base = err instanceof ErroApi ? mensagemAmigavel(err) : txt(err && err.message, 'Não foi possível concluir a ação.');
      const sufixo = cod && !/^http_/.test(cod) ? ` (${cod})` : '';
      return {
        texto: `${base}${sufixo}`,
        irPasskeys: st === 403 && /passkey/i.test(base),
      };
    }
  }
}

function obterDesafioPara(v) {
  return typeof v.obterDesafioN3 === 'function' ? v.obterDesafioN3 : obterDesafio;
}

function ehAbortOu401(err) {
  return Boolean(err && (err.name === 'AbortError' || (err instanceof ErroApi && err.status === 401)));
}

function marcaValidaDe(v, marca) {
  return Boolean(estado.eu && (!marca || typeof v._marcaValida !== 'function' || v._marcaValida(marca)));
}

/**
 * Se a última leitura indicou 0 Passkeys, revalida GET /api/v1/config/conta/passkeys antes de
 * abrir desafio N3 (evita queimar slot em `auth_desafios` e trava no `/confirmar` sem atalho).
 * Falha transitória ou 404/501 não bloqueia o fluxo normal.
 */
async function garantirPasskeyDisponivel(v, marca) {
  if (!v.dados || v.dados.c6Passkeys !== 0) return true;
  try {
    const { dados } = await pegar('/api/v1/config/conta/passkeys');
    if (!marcaValidaDe(v, marca)) return false;
    if (Array.isArray(dados && dados.passkeys)) {
      v.dados.c6Passkeys = dados.passkeys.length;
      if (dados.passkeys.length === 0) {
        throw new ErroApi(409, { codigo: 'auth.passkey_ausente', mensagem: 'Nenhuma Passkey cadastrada nesta conta.' });
      }
      return true;
    }
  } catch (e) {
    if (e instanceof ErroApi && e.codigo === 'auth.passkey_ausente') throw e;
    if (ehAbortOu401(e)) throw e;
    // Falha transitória/404/501: segue pro fluxo padrão de desafio.
  }
  return true;
}

function pintarErroDialogo(el, info, dlg) {
  el.hidden = false;
  limpar(el,
    h('span', T(info.texto)),
    info.irPasskeys ? h('div.acoes', botao('Ir para Conta → Passkeys', { classe: 'pequeno', 'data-acao': 'ir-passkeys' }, () => {
      if (dlg) dlg.close();
      irPara('config', 'conta');
    })) : null,
  );
}

/** Executa aprovação Nível 3 (Passkey) de um script ou rotina com gate. */
export async function aprovarItemC6(v, item) {
  if (!podeNivel3C6()) return false;
  const u = ui(v);
  if (u.c6AprovandoId) return false;
  const marca = typeof v._marca === 'function' ? v._marca() : null;
  u.c6AprovandoId = item.id;
  u.c6Erro = null;
  v.render();
  carregarCssN4();
  try {
    const okPk = await garantirPasskeyDisponivel(v, marca);
    if (!okPk || !marcaValidaDe(v, marca)) return false;
    const { acao_codigo, rota, alvo, corpoBase } = montarPayloadAprovarC6(item);
    const desafioId = await obterDesafioPara(v)('admin_nivel3', { acao_codigo, alvo });
    if (!desafioId || !marcaValidaDe(v, marca)) return false;
    await mandar('POST', rota, { ...corpoBase, desafio_id: desafioId }, novaChave());
    if (!marcaValidaDe(v, marca)) return false;
    avisar(item.tipo === 'script' ? 'Script aprovado com Passkey.' : 'Rotina aprovada com Passkey.');
    await v.carregarSubvista(v.subvista, true, { silencioso: true });
    return true;
  } catch (err) {
    if (!marcaValidaDe(v, marca) || ehAbortOu401(err)) return false;
    const info = erroNivel3Agenda(err);
    u.c6Erro = info;
    avisar(info.texto, true);
    v.render();
    return false;
  } finally {
    if (u.c6AprovandoId === item.id) u.c6AprovandoId = null;
    if (marcaValidaDe(v, marca)) v.render();
  }
}

/** `POST /api/v1/agenda/{rotinas,scripts}/{id}/pausar|ligar` com o etag do item. */
export async function pausarOuLigarC6(v, item, ligar) {
  const ehScript = item && item.tipo === 'script';
  const seg = ehScript ? 'scripts' : 'rotinas';
  try {
    await mandar('POST', `/api/v1/agenda/${seg}/${enc(item.id)}/${ligar ? 'ligar' : 'pausar'}?etag_base=${enc(item.etag)}`, {}, novaChave());
    avisar(ehScript ? (ligar ? 'Script ligado.' : 'Script pausado.') : (ligar ? 'Rotina ligada.' : 'Rotina pausada.'));
  } catch (err) {
    if (ehAbortOu401(err)) return;
    avisar(erroNivel3Agenda(err).texto, true);
  }
  await v.carregarSubvista(v.subvista, true, { silencioso: true });
}

/** Motivo pelo qual um item C6 não pode ser disparado agora pela tela (vazio = liberado). */
export function motivoIndisponivelRodarC6(it) {
  if (!it || !it.id) return 'Item da agenda inválido.';
  if (it.precisa_aprovacao_n3) return 'Aprove com Passkey antes de rodar.';
  if (it.dono_motor !== 'novo') return 'Disponível apenas no motor novo (vire o item para "novo" antes de rodar por aqui).';
  if (!it.ligada) return 'Item pausado: ligue antes de rodar agora.';
  const susp = txt(it.suspensa_por).trim().toLowerCase();
  if (susp && susp !== 'nenhum' && susp !== 'freio') return `Item suspenso (${susp}): resolva a suspensão antes de rodar agora.`;
  if (it.no_id) return 'Item de nó remoto não executa localmente na VPS.';
  return '';
}

/** `POST /api/v1/agenda/{rotinas,scripts}/{id}/rodar`: disparo manual imediato sob cerca A6 (sem Passkey). */
export async function rodarItemC6(v, item) {
  if (!podeEscrever() || !ehPessoa() || !item || !item.id) return false;
  const ehScript = item.tipo === 'script';
  if (!ehScript && item.tipo !== 'rotina_agente') return false;
  const u = ui(v);
  if (u.c6Rodando.has(item.id)) return false;
  const marca = typeof v._marca === 'function' ? v._marca() : null;
  u.c6Rodando.add(item.id);
  u.c6Erro = null;
  v.render();
  const seg = ehScript ? 'scripts' : 'rotinas';
  try {
    const { dados } = await mandar('POST', `/api/v1/agenda/${seg}/${enc(item.id)}/rodar`, {}, novaChave());
    if (!marcaValidaDe(v, marca)) return false;
    const enfileirado = Boolean(dados && dados.enfileirado);
    avisar(enfileirado
      ? (ehScript ? 'Script já está rodando; disparo enfileirado para rodar em seguida.' : 'Rotina já está rodando; disparo enfileirado para rodar em seguida.')
      : (ehScript ? 'Script disparado agora.' : 'Rotina disparada agora.'));
    await v.carregarSubvista(v.subvista, true, { silencioso: true });
    return true;
  } catch (err) {
    if (!marcaValidaDe(v, marca) || ehAbortOu401(err)) return false;
    const info = erroNivel3Agenda(err);
    u.c6Erro = info;
    avisar(info.texto, true);
    v.render();
    return false;
  } finally {
    u.c6Rodando.delete(item.id);
    if (marcaValidaDe(v, marca)) v.render();
  }
}

/** Abre diálogo para editar `chaves_refs` de um script C6 com confirmação Nível 3 (Passkey). */
export function abrirEditarChavesC6(v, item) {
  if (!podeNivel3C6() || !item || item.tipo !== 'script' || !item.script) return null;
  garantirCss('agenda');
  carregarCssN4();
  const u = ui(v);
  const area = campoArea({
    rows: '4',
    spellcheck: 'false',
    autocapitalize: 'none',
    placeholder: 'GH_TOKEN',
    'aria-label': 'Nomes de chaves (chaves_refs)',
    'data-c6-chaves-input': '1',
  });
  area.value = (item.chaves_refs || []).join('\n');
  const erro = h('div.n3b-faixa.erro', { role: 'alert', hidden: true, 'data-c6-dlg-erro': '1' });
  const btSalvar = botao('Salvar com Passkey', { classe: 'primario', 'data-acao': 'c6-chaves-salvar' });
  let voando = false;
  let dlg;

  btSalvar.addEventListener('click', async () => {
    if (voando) return;
    const marca = typeof v._marca === 'function' ? v._marca() : null;
    const { chaves, erro: errVal } = parsearChavesRefs(area.value);
    if (errVal) {
      pintarErroDialogo(erro, { texto: errVal, irPasskeys: false }, dlg);
      try { area.focus(); } catch { /* */ }
      return;
    }
    erro.hidden = true;
    voando = true;
    btSalvar.disabled = true;
    btSalvar.setAttribute('aria-busy', 'true');
    try {
      const okPk = await garantirPasskeyDisponivel(v, marca);
      if (!okPk || !marcaValidaDe(v, marca) || !dlg.isConnected) return;
      const { acao_codigo, rota, alvo, corpoBase } = montarPayloadEditarScriptC6(item, chaves);
      const desafioId = await obterDesafioPara(v)('admin_nivel3', { acao_codigo, alvo });
      if (!desafioId || !marcaValidaDe(v, marca) || !dlg.isConnected) return;
      await mandar('PATCH', rota, { ...corpoBase, desafio_id: desafioId }, novaChave());
      if (!marcaValidaDe(v, marca)) return;
      u.c6Erro = null;
      if (dlg.isConnected) dlg.close();
      avisar('Chaves atualizadas. O script voltou para pendente_n3 — aprove com Passkey para liberar.');
      await v.carregarSubvista(v.subvista, true, { silencioso: true });
    } catch (err) {
      if (!marcaValidaDe(v, marca) || ehAbortOu401(err) || !dlg.isConnected) return;
      pintarErroDialogo(erro, erroNivel3Agenda(err), dlg);
    } finally {
      voando = false;
      if (dlg && dlg.isConnected) {
        btSalvar.disabled = false;
        btSalvar.removeAttribute('aria-busy');
      }
    }
  });

  const tituloNo = h('span', 'Chaves · ', T(item.nome));
  const corpo = h('div.n3b-dlg-corpo.n3b-form',
    h('div.n3b-meta', h('span.mono', T(item.id)), h('span.selo', 'etag ', T(item.etag.slice(0, 12)))),
    h('p.apoio', 'Informe os nomes das chaves do cofre que este script pode receber como variáveis de ambiente (ex.: GH_TOKEN), um por linha ou separados por vírgula. Só nomes — nunca cole valores secretos.'),
    h('p.n3b-faixa.vez', icone('cadeado'), h('span', 'Salvar grava uma nova proposta (pendente_n3) e zera o selo atual. Depois, aprove o script com Passkey antes de rodar.')),
    rotulado('Chaves do cofre (chaves_refs)', area, 'Deixe vazio para remover todas as chaves vinculadas.'),
    erro,
  );
  const avisoCorpo = faixaOcultos(corpo, 'neste script')
    || (tituloNo.querySelectorAll('.u-oculto').length ? faixaOcultos(tituloNo, 'no nome deste script') : null);
  if (avisoCorpo) noInicio(corpo, avisoCorpo);

  dlg = abrirDialogo({
    titulo: tituloNo,
    rotulo: `Editar chaves de ${item.nome}`,
    classe: 'n3b-dlg-tarefa',
    corpo: [corpo],
    rodape: [botao('Cancelar', { classe: 'fantasma', 'data-acao': 'c6-chaves-cancelar' }, () => dlg.close()), btSalvar],
    aoFechar: () => { if (u.c6Dlg === dlg) u.c6Dlg = null; },
  });
  u.c6Dlg = dlg;
  try { area.focus(); } catch { /* */ }
  return dlg;
}

/** Abre diálogo para aprovar em lote (`POST /api/v1/agenda/aprovar-lote`) com uma Passkey só. */
export function abrirAprovarLoteC6(v, itens) {
  if (!podeNivel3C6()) return null;
  const u = ui(v);
  const marcados = itens.filter((it) => u.c6Sel.has(it.id));
  const selecionados = marcados.filter(aprovavelEmLoteC6)
    .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const deFora = marcados.length - selecionados.length;
  if (!selecionados.length) {
    avisar('Nenhum item selecionado está pendente de aprovação Nível 3.', true);
    return null;
  }
  if (selecionados.length > APROVAR_LOTE_MAX_ITENS) {
    avisar(`Selecione no máximo ${APROVAR_LOTE_MAX_ITENS} itens pendentes por aprovação.`, true);
    return null;
  }
  garantirCss('agenda');
  carregarCssN4();

  const erro = h('div.n3b-faixa.erro', { role: 'alert', hidden: true, 'data-c6-dlg-erro': '1' });
  const btConfirmar = botao(`Aprovar ${selecionados.length} com Passkey`, { classe: 'primario', 'data-acao': 'c6-aprovar-lote-confirmar' });
  let voando = false;
  let dlg;

  btConfirmar.addEventListener('click', async () => {
    if (voando) return;
    const marca = typeof v._marca === 'function' ? v._marca() : null;
    erro.hidden = true;
    voando = true;
    btConfirmar.disabled = true;
    btConfirmar.setAttribute('aria-busy', 'true');
    try {
      const okPk = await garantirPasskeyDisponivel(v, marca);
      if (!okPk || !marcaValidaDe(v, marca) || !dlg.isConnected) return;
      const { acao_codigo, rota, alvo, corpoBase } = montarPayloadAprovarLoteC6(selecionados);
      const desafioId = await obterDesafioPara(v)('admin_nivel3', { acao_codigo, alvo });
      if (!desafioId || !marcaValidaDe(v, marca) || !dlg.isConnected) return;
      const { dados } = await mandar('POST', rota, { ...corpoBase, desafio_id: desafioId }, novaChave());
      if (!marcaValidaDe(v, marca)) return;
      for (const it of alvo.itens) u.c6Sel.delete(it.id);
      u.c6Erro = null;
      if (dlg.isConnected) dlg.close();
      const qtd = dados && dados.aprovados != null ? dados.aprovados : alvo.itens.length;
      avisar(`${qtd} item(ns) aprovado(s) com Passkey.`);
      await v.carregarSubvista(v.subvista, true, { silencioso: true });
    } catch (err) {
      if (!marcaValidaDe(v, marca) || ehAbortOu401(err) || !dlg.isConnected) return;
      const info = erroNivel3Agenda(err);
      const itemErr = err && err.detalhes && typeof err.detalhes === 'object' ? txt(err.detalhes.item_id) : '';
      pintarErroDialogo(erro, itemErr ? { ...info, texto: `${info.texto} Item: ${itemErr}. Nada foi aprovado.` } : info, dlg);
    } finally {
      voando = false;
      if (dlg && dlg.isConnected) {
        btConfirmar.disabled = false;
        btConfirmar.removeAttribute('aria-busy');
      }
    }
  });

  const metadeHash = (hs) => [h('span.mono', T(hs.slice(0, 32))), h('span.mono', T(hs.slice(32)))];
  const corpo = h('div.n3b-dlg-corpo.n3b-form',
    h('p.n3b-faixa.vez', icone('cadeado'), h('span', 'Confira cada item e o hash da especificação. A Passkey assina exatamente esta lista; se qualquer script mudar até lá, nada é aprovado.')),
    deFora > 0 ? h('p.n3b-campo-rot', { 'data-c6-lote-fora': '1' }, `${deFora} item(ns) da seleção já aprovado(s) ou sem gate ficam de fora.`) : null,
    h('div',
      h('p.n3b-campo-rot', `Itens a aprovar (${selecionados.length}):`),
      h('ul.orq-mini-lista', { 'data-c6-aprovar-itens': '1' }, selecionados.map((it) => h('li', { 'data-c6-aprovar-item': it.id },
        h('span.mono', T(it.id)),
        T(it.nome),
        h('span.selo', it.tipo === 'script' ? 'script' : 'rotina'),
        h('span', { 'data-c6-hash': '1', title: it.hash_exec_sha256 }, h('span', 'sha256 '), ...metadeHash(it.hash_exec_sha256)),
      ))),
    ),
    erro,
  );
  const avisoM73 = faixaOcultos(corpo, 'nos itens selecionados');
  if (avisoM73) noInicio(corpo, avisoM73);

  dlg = abrirDialogo({
    titulo: `Aprovar com Passkey (${selecionados.length})`,
    rotulo: 'Aprovar scripts e rotinas selecionados com Passkey',
    classe: 'n3b-dlg-tarefa',
    corpo: [corpo],
    rodape: [botao('Cancelar', { classe: 'fantasma', 'data-acao': 'c6-aprovar-lote-cancelar' }, () => dlg.close()), btConfirmar],
    aoFechar: () => { if (u.c6Dlg === dlg) u.c6Dlg = null; },
  });
  u.c6Dlg = dlg;
  return dlg;
}

/** Abre diálogo para virar `dono_motor` em lote (`POST /api/v1/agenda/dono-lote`) com Passkey. */
export function abrirVirarLoteC6(v, itens) {
  if (!podeNivel3C6()) return null;
  const u = ui(v);
  const selecionados = itens.filter((it) => u.c6Sel.has(it.id))
    .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  if (!selecionados.length) {
    avisar('Selecione pelo menos um item do núcleo antes de virar o lote.', true);
    return null;
  }
  garantirCss('agenda');
  carregarCssN4();

  const todosNovo = selecionados.every((it) => it.dono_motor === 'novo');
  const todosPausado = selecionados.every((it) => it.dono_motor === 'pausado');
  const dirPadrao = todosNovo ? 'novo->antigo' : todosPausado ? 'pausado->novo' : 'antigo->novo';

  const selDir = seletor(
    DIRECOES_DONO_LOTE.map(([de, para, rot]) => [`${de}->${para}`, rot]),
    dirPadrao,
    { 'aria-label': 'Direção da virada de motor', 'data-c6-direcao': '1' },
  );
  const avisoLote = h('div.n3b-lista', { 'data-c6-lote-avisos': '1' });
  const erro = h('div.n3b-faixa.erro', { role: 'alert', hidden: true, 'data-c6-dlg-erro': '1' });
  const btConfirmar = botao('Confirmar virada (Passkey)', { classe: 'primario', 'data-acao': 'c6-dono-lote-confirmar' });
  let voando = false;
  let dlg;

  const atualizarAvisos = () => {
    const [de, para] = selDir.value.split('->');
    const divOrigem = selecionados.filter((it) => it.dono_motor !== de);
    const semAprov = para === 'novo' ? selecionados.filter((it) => it.precisa_aprovacao_n3) : [];
    limpar(avisoLote,
      divOrigem.length ? h('div.n3b-faixa.vez', icone('porti'), h('span', `${divOrigem.length} item(ns) selecionado(s) não está(ão) em "${de}" (`, T(divOrigem.map((x) => x.id).join(', ')), '). O servidor recusa o lote inteiro se algum item estiver em outro motor.')) : null,
      semAprov.length ? h('div.n3b-faixa.vez', icone('cadeado'), h('span', `${semAprov.length} item(ns) ainda precisa(m) de aprovação Nível 3 (`, T(semAprov.map((x) => x.id).join(', ')), ') antes de virar para "novo".')) : null,
    );
  };
  selDir.addEventListener('change', () => {
    erro.hidden = true;
    atualizarAvisos();
  });
  atualizarAvisos();

  btConfirmar.addEventListener('click', async () => {
    if (voando) return;
    const marca = typeof v._marca === 'function' ? v._marca() : null;
    const [de, para] = selDir.value.split('->');
    erro.hidden = true;
    voando = true;
    btConfirmar.disabled = true;
    btConfirmar.setAttribute('aria-busy', 'true');
    try {
      const okPk = await garantirPasskeyDisponivel(v, marca);
      if (!okPk || !marcaValidaDe(v, marca) || !dlg.isConnected) return;
      const { acao_codigo, rota, alvo, corpoBase } = montarPayloadDonoLoteC6(selecionados.map((x) => x.id), de, para);
      const desafioId = await obterDesafioPara(v)('admin_nivel3', { acao_codigo, alvo });
      if (!desafioId || !marcaValidaDe(v, marca) || !dlg.isConnected) return;
      const { dados } = await mandar('POST', rota, { ...corpoBase, desafio_id: desafioId }, novaChave());
      if (!marcaValidaDe(v, marca)) return;
      u.c6Sel.clear();
      u.c6Erro = null;
      if (dlg.isConnected) dlg.close();
      const qtd = dados && dados.trocados != null ? dados.trocados : alvo.item_ids.length;
      avisar(`Lote virado (${qtd} item(ns): ${de} → ${para}).`);
      await v.carregarSubvista(v.subvista, true, { silencioso: true });
    } catch (err) {
      if (!marcaValidaDe(v, marca) || ehAbortOu401(err) || !dlg.isConnected) return;
      pintarErroDialogo(erro, erroNivel3Agenda(err), dlg);
    } finally {
      voando = false;
      if (dlg && dlg.isConnected) {
        btConfirmar.disabled = false;
        btConfirmar.removeAttribute('aria-busy');
      }
    }
  });

  const corpo = h('div.n3b-dlg-corpo.n3b-form',
    rotulado('Direção da virada', selDir, 'A troca é atômica: se qualquer item estiver rodando ou fora do motor de origem, nada muda pela metade.'),
    avisoLote,
    h('div',
      h('p.n3b-campo-rot', `Itens selecionados (${selecionados.length}) — ordem canônica do desafio:`),
      h('ul.orq-mini-lista', { 'data-c6-lote-itens': '1' }, selecionados.map((it) => h('li',
        h('span.mono', T(it.id)),
        T(it.nome),
        h('span.selo', it.tipo),
        h(`span.selo${it.dono_motor === 'novo' ? '.ok' : it.dono_motor === 'antigo' ? '.vez' : ''}`, it.dono_motor),
        it.estado_aprovacao ? h(`span.selo${it.estado_aprovacao === 'aprovado' ? '.ok' : it.estado_aprovacao === 'revogado' ? '.erro' : '.vez'}`, it.estado_aprovacao) : null,
      ))),
    ),
    erro,
  );
  const avisoM73 = faixaOcultos(corpo, 'nos itens selecionados');
  if (avisoM73) noInicio(corpo, avisoM73);

  dlg = abrirDialogo({
    titulo: `Virar dono em lote (${selecionados.length})`,
    rotulo: 'Virar dono de motor em lote',
    classe: 'n3b-dlg-tarefa',
    corpo: [corpo],
    rodape: [botao('Cancelar', { classe: 'fantasma', 'data-acao': 'c6-dono-lote-cancelar' }, () => dlg.close()), btConfirmar],
    aoFechar: () => { if (u.c6Dlg === dlg) u.c6Dlg = null; },
  });
  u.c6Dlg = dlg;
  return dlg;
}

function seloDonoMotor(donoMotor) {
  const cls = donoMotor === 'novo' ? 'ok' : donoMotor === 'antigo' ? 'vez' : '';
  return h(`span.selo${cls ? `.${cls}` : ''}`, { 'data-c6-badge': 'dono' }, donoMotor);
}

function seloAprovacaoC6(it) {
  if (!it.script) return h('span.selo', { 'data-c6-badge': 'aprovacao' }, 'sem gate');
  const est = it.estado_aprovacao || 'pendente_n3';
  const cls = est === 'aprovado' ? 'ok' : est === 'revogado' ? 'erro' : 'vez';
  return h(`span.selo.${cls}`, { 'data-c6-badge': 'aprovacao' }, est);
}

function comandoResumoC6(sc) {
  if (!sc) return '';
  if (sc.modo_exec === 'shell') return sc.comando_shell;
  return [sc.executavel, ...(sc.args || [])].filter(Boolean).join(' ');
}

function atualizarBarraLoteC6(u, itens, barraLote, btLimpar, btAprovLote, btDonoLote) {
  if (!barraLote) return;
  const qtdSel = u.c6Sel.size;
  const qtdAprovSel = itens.filter((it) => u.c6Sel.has(it.id) && aprovavelEmLoteC6(it)).length;
  barraLote.hidden = qtdSel === 0;
  if (btLimpar) btLimpar.hidden = qtdSel === 0;
  if (btAprovLote) {
    btAprovLote.textContent = qtdAprovSel > 0 ? `Aprovar selecionados (Passkey) · ${qtdAprovSel}` : 'Aprovar selecionados (Passkey)';
    btAprovLote.disabled = qtdAprovSel === 0 || qtdAprovSel > APROVAR_LOTE_MAX_ITENS || Boolean(u.c6AprovandoId);
    if (qtdAprovSel > APROVAR_LOTE_MAX_ITENS) btAprovLote.title = `No máximo ${APROVAR_LOTE_MAX_ITENS} por aprovação.`;
    else btAprovLote.removeAttribute('title');
  }
  if (btDonoLote) {
    btDonoLote.textContent = qtdSel > 0 ? `Virar lote (Passkey) · ${qtdSel}` : 'Virar lote (Passkey)';
    btDonoLote.disabled = qtdSel === 0 || Boolean(u.c6AprovandoId);
  }
}

function cartaoItemC6(v, it, podeN3, aoMudarSelecao = null) {
  const u = ui(v);
  const marcado = u.c6Sel.has(it.id);
  const chk = podeN3 ? h('input', {
    type: 'checkbox',
    checked: marcado,
    'data-c6-check': it.id,
    'aria-label': `Selecionar ${it.nome} para virar lote`,
  }) : null;
  if (chk) {
    chk.addEventListener('change', () => {
      if (chk.checked) u.c6Sel.add(it.id);
      else u.c6Sel.delete(it.id);
      if (aoMudarSelecao) aoMudarSelecao();
    });
  }

  const hash = it.hash_exec_sha256;
  const hashCurto = hash ? `${hash.slice(0, 12)}…` : '';
  const fc = it.cron_expr ? fraseCron(it.cron_expr, it.fuso) : '';
  const cmd = comandoResumoC6(it.script);

  const emVoo = Boolean(u.c6AprovandoId);
  const esteEmVoo = u.c6AprovandoId === it.id;
  const rodandoEste = u.c6Rodando.has(it.id);
  const motivoBloqRodar = motivoIndisponivelRodarC6(it);
  const btRodar = podeEscrever() && ehPessoa() && !it.precisa_aprovacao_n3 && (it.tipo === 'rotina_agente' || it.tipo === 'script')
    ? botao(rodandoEste ? 'Disparando…' : 'Rodar agora', {
      classe: 'pequeno',
      disabled: emVoo || rodandoEste || Boolean(motivoBloqRodar),
      'aria-busy': rodandoEste ? 'true' : undefined,
      title: motivoBloqRodar || undefined,
      'data-acao': 'c6-rodar',
      'data-c6-id': it.id,
      rotuloAria: `Rodar ${it.nome} agora`,
    }, () => rodarItemC6(v, it))
    : null;

  const btAprovar = podeN3 && it.precisa_aprovacao_n3
    ? botao('Aprovar (Passkey)', {
      classe: 'primario pequeno',
      disabled: emVoo,
      'aria-busy': esteEmVoo ? 'true' : undefined,
      'data-acao': 'c6-aprovar',
      'data-c6-id': it.id,
      rotuloAria: `Aprovar ${it.nome} com Passkey`,
    }, () => aprovarItemC6(v, it))
    : null;

  const btChaves = podeN3 && it.tipo === 'script' && it.script
    ? botao('Chaves', {
      classe: 'pequeno',
      disabled: emVoo,
      'data-acao': 'c6-chaves',
      'data-c6-id': it.id,
      rotuloAria: `Editar chaves de ${it.nome}`,
    }, () => abrirEditarChavesC6(v, it))
    : null;

  // : pausar e ligar rotina ou script do núcleo (sem Nível 3; scripts exigem administrador; o etag segura a corrida).
  const btPausar = (it.tipo === 'rotina_agente' || (it.tipo === 'script' && podeN3)) && it.etag && podeEscrever()
    ? botao(it.ligada ? 'Pausar' : 'Ligar', {
      classe: 'pequeno',
      disabled: emVoo || rodandoEste,
      'data-acao': it.ligada ? 'c6-pausar' : 'c6-ligar',
      'data-c6-id': it.id,
      rotuloAria: `${it.ligada ? 'Pausar' : 'Ligar'} ${it.nome}`,
    }, () => pausarOuLigarC6(v, it, !it.ligada))
    : null;

  const envPares = it.script && it.script.env_nao_secreto
    ? Object.entries(it.script.env_nao_secreto).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    : [];
  const contextoExec = [
    it.pessoa ? `pessoa: ${it.pessoa}` : '',
    it.area_id ? `área: ${it.area_id}` : '',
    it.no_id ? `nó: ${it.no_id}` : '',
  ].filter(Boolean).join(' · ');

  const detalhes = it.script ? h('details.orq-concluidas', { 'data-c6-detalhe': it.id },
    h('summary', 'Detalhes de execução e hash completo'),
    h('dl.n3b-defs',
      hash ? h('div.n3b-def',
        h('dt', 'hash_exec_sha256'),
        h('dd',
          h('code.mono', { 'data-c6-hash-completo': it.id }, T(hash)),
          ' ',
          botao('Copiar hash', { classe: 'fantasma pequeno', 'data-acao': 'c6-copiar-hash' }, () => copiar(hash, 'Hash SHA-256 copiado.')),
        )) : null,
      h('div.n3b-def', h('dt', 'Modo'), h('dd.mono', it.script.modo_exec)),
      cmd ? h('div.n3b-def', h('dt', 'Comando'), h('dd', h('pre.n3b-pre', { tabindex: '0' }, T(cmd)))) : null,
      it.script.cwd_rel ? h('div.n3b-def', h('dt', 'Diretório'), h('dd.mono', T(it.script.cwd_rel))) : null,
      h('div.n3b-def',
        h('dt', 'env_nao_secreto'),
        h('dd', { 'data-c6-env': it.id }, envPares.length
          ? h('pre.n3b-pre', { tabindex: '0' }, T(envPares.map(([k, val]) => `${k}=${val}`).join('\n')))
          : h('span.apoio', 'nenhuma'))),
      h('div.n3b-def', h('dt', 'chaves_refs'), h('dd.mono', it.chaves_refs.length ? T(it.chaves_refs.join(', ')) : 'nenhuma')),
      it.script.codigo_vazia != null ? h('div.n3b-def', h('dt', 'codigo_vazia'), h('dd.mono', { 'data-c6-codigo-vazia': String(it.script.codigo_vazia) }, String(it.script.codigo_vazia))) : null,
      contextoExec ? h('div.n3b-def', h('dt', 'Contexto'), h('dd.mono', T(contextoExec))) : null,
      it.script.aprovado_por ? h('div.n3b-def', h('dt', 'Aprovado por'), h('dd', T(it.script.aprovado_por), it.script.aprovado_em ? ` · ${dataHoraCurta(it.script.aprovado_em)}` : '')) : null,
    ),
  ) : null;

  const ultExec = it.ultima_execucao && typeof it.ultima_execucao === 'object' ? it.ultima_execucao : null;
  const ultEstado = ultExec ? txt(ultExec.estado) : '';
  const ultQuando = ultExec ? quando(ler(ultExec, 'fim_em', 'inicio_em')) : '';

  const art = h('article.cartao.orq-card', {
    'data-c6-item-id': it.id,
    'data-c6-tipo': it.tipo,
    'data-c6-dono': it.dono_motor,
    'data-c6-aprovacao': it.estado_aprovacao || 'sem_gate',
  },
  h('div.orq-card-cab',
    chk ? h('label.n3b-check', chk, h('strong', T(it.nome))) : h('strong', T(it.nome)),
    h('span.selo', { 'data-c6-badge': 'tipo' }, it.tipo),
    seloDonoMotor(it.dono_motor),
    seloAprovacaoC6(it),
    !it.ligada ? h('span.selo', 'desligada') : null,
  ),
  h('div.orq-card-meta',
    h('span.mono', T(it.id)),
    it.cron_expr ? h('span.mono', { title: fc || it.cron_expr }, T(it.cron_expr)) : null,
    it.fuso ? h('span.apoio', T(it.fuso)) : null,
    ultEstado ? h('span.apoio', { 'data-c6-ultima': ultEstado }, 'última: ', T(ultEstado), ultQuando ? ` · ${ultQuando}` : '') : null,
    it.script ? h('span.mono', { 'data-c6-chaves': it.chaves_refs.join(',') }, it.chaves_refs.length ? ['chaves: ', T(it.chaves_refs.join(', '))] : 'chaves: nenhuma') : null,
    hash ? h('span.mono', { title: hash, 'data-c6-hash': hash }, 'hash: ', T(hashCurto)) : null,
  ),
  detalhes,
  btRodar || btAprovar || btChaves || btPausar ? h('div.acoes', btRodar, btAprovar, btChaves, btPausar) : null,
  );
  const avisoM73 = faixaOcultos(art, 'neste item do núcleo');
  if (avisoM73) noInicio(art, avisoM73);
  return art;
}

/** Subseção unificada C6 ("Scripts & Rotinas do núcleo") com aprovação N3, edição de chaves_refs e dono-lote. */
export function secaoNucleoC6(v, { tipoFiltro = null } = {}) {
  garantirCss('agenda');
  const stS = v.stChave && v.stChave.c6Scripts;
  const stR = v.stChave && v.stChave.c6Rotinas;
  const algumOk = stS === 'ok' || stR === 'ok';
  const algumErro = stS === 'erro' || stR === 'erro';
  if (!algumOk && !algumErro) return null;

  const u = ui(v);
  const recarregar = () => v.carregarSubvista(v.subvista, true);
  if (algumErro && !algumOk && !v.dados.c6Scripts && !v.dados.c6Rotinas) {
    const err = (v.erroChave && (v.erroChave.c6Scripts || v.erroChave.c6Rotinas)) || new Error('Não deu pra ler os itens do núcleo.');
    return h('section.cartao.n3b-cartao', { 'data-secao-c6': '1', 'aria-label': 'Scripts e Rotinas do núcleo' },
      h('div.n3b-sec-cab', h('h2', tipoFiltro === 'script' ? 'Scripts do núcleo' : tipoFiltro === 'rotina_agente' ? 'Rotinas do núcleo' : 'Scripts & Rotinas do núcleo')),
      blocoErroN3b(err, recarregar, 'carregar Scripts e Rotinas do núcleo'),
    );
  }

  const todosItens = unificarItensC6(v.dados.c6Scripts, v.dados.c6Rotinas);
  const itens = tipoFiltro ? todosItens.filter((it) => it.tipo === tipoFiltro) : todosItens;
  // Remove seleções obsoletas de itens que sumiram após recarga.
  const idsVivos = new Set(todosItens.map((x) => x.id));
  for (const id of [...u.c6Sel]) if (!idsVivos.has(id)) u.c6Sel.delete(id);

  const podeN3 = podeNivel3C6();
  const c = contarFiltrosC6(itens);
  const visiveis = itens.filter((it) => passaFiltroC6(it, u.c6Filtro));
  const qtdSel = u.c6Sel.size;
  const qtdAprovSel = itens.filter((it) => u.c6Sel.has(it.id) && aprovavelEmLoteC6(it)).length;

  const avisoParcial = (stS === 'erro' && stR === 'erro')
    ? h('div.n3b-faixa.vez', { role: 'status' }, icone('porti'), h('span', 'Não foi possível atualizar scripts e rotinas do núcleo agora; exibindo a última leitura.'))
    : (stS === 'erro' || stR === 'erro')
      ? h('div.n3b-faixa.vez', { role: 'status' }, icone('porti'), h('span', stS === 'erro'
        ? (stR === 'ok' ? 'Não deu pra carregar os scripts C6 agora; mostrando só as rotinas.' : 'Não deu pra atualizar os scripts C6 agora; exibindo a última leitura.')
        : (stS === 'ok' ? 'Não deu pra carregar as rotinas C6 agora; mostrando só os scripts.' : 'Não deu pra atualizar as rotinas C6 agora; exibindo a última leitura.')))
      : null;

  const avisoSemPasskey = podeN3 && v.dados && v.dados.c6Passkeys === 0
    ? h('div.n3b-faixa.vez', { role: 'status', 'data-c6-sem-passkey': '1' },
      icone('cadeado'),
      h('span', 'Nenhuma Passkey cadastrada nesta conta. Cadastre uma em Configurações → Conta → Passkeys para aprovar itens, editar chaves_refs e virar lotes.'),
      h('div.acoes', botao('Ir para Conta → Passkeys', { classe: 'pequeno', 'data-acao': 'ir-passkeys' }, () => irPara('config', 'conta'))),
    )
    : null;

  const avisoErroAcao = u.c6Erro
    ? h('div.n3b-faixa.erro', { role: 'alert', 'data-c6-erro': '1' },
      icone('porti'),
      h('span', T(u.c6Erro.texto)),
      h('div.acoes',
        u.c6Erro.irPasskeys ? botao('Ir para Conta → Passkeys', { classe: 'pequeno', 'data-acao': 'ir-passkeys' }, () => irPara('config', 'conta')) : null,
        botao('Fechar', { classe: 'fantasma pequeno' }, () => { u.c6Erro = null; v.render(); }),
      ))
    : null;

  const btSelAntigo = podeN3 && itens.length
    ? botao(`Selecionar todos em antigo (${c.antigo})`, {
      classe: 'pequeno',
      disabled: c.antigo === 0,
      'data-acao': 'c6-sel-antigo',
    }, () => {
      u.c6Sel.clear();
      for (const it of itens) if (it.dono_motor === 'antigo') u.c6Sel.add(it.id);
      for (const inp of secEl.querySelectorAll('input[data-c6-check]')) {
        inp.checked = u.c6Sel.has(inp.getAttribute('data-c6-check'));
      }
      atualizarBarraLote();
    })
    : null;
  const btLimpar = podeN3 && itens.length
    ? botao('Limpar seleção', { classe: 'fantasma pequeno', 'data-acao': 'c6-sel-limpar', hidden: qtdSel === 0 }, () => {
      u.c6Sel.clear();
      for (const inp of secEl.querySelectorAll('input[data-c6-check]')) inp.checked = false;
      atualizarBarraLote();
    })
    : null;
  const btAprovLote = podeN3 && itens.length
    ? botao(qtdAprovSel > 0 ? `Aprovar selecionados (Passkey) · ${qtdAprovSel}` : 'Aprovar selecionados (Passkey)', {
      classe: 'pequeno',
      disabled: qtdAprovSel === 0 || qtdAprovSel > APROVAR_LOTE_MAX_ITENS || Boolean(u.c6AprovandoId),
      title: qtdAprovSel > APROVAR_LOTE_MAX_ITENS ? `No máximo ${APROVAR_LOTE_MAX_ITENS} por aprovação.` : undefined,
      'data-acao': 'c6-aprovar-lote',
    }, () => abrirAprovarLoteC6(v, itens))
    : null;
  const btDonoLote = podeN3 && itens.length
    ? botao(qtdSel > 0 ? `Virar lote (Passkey) · ${qtdSel}` : 'Virar lote (Passkey)', {
      classe: 'primario pequeno',
      disabled: qtdSel === 0 || Boolean(u.c6AprovandoId),
      'data-acao': 'c6-dono-lote',
    }, () => abrirVirarLoteC6(v, itens))
    : null;
  const barraLote = podeN3 && itens.length
    ? h('div.acoes.n3b-lote-flutuante', { 'data-c6-barra-lote': '1', role: 'region', 'aria-label': 'Ações em lote', hidden: qtdSel === 0 },
      btLimpar,
      btAprovLote,
      btDonoLote,
    )
    : null;
  const atualizarBarraLote = () => atualizarBarraLoteC6(u, itens, barraLote, btLimpar, btAprovLote, btDonoLote);

  const filtrosOpcoes = tipoFiltro
    ? FILTROS_C6.filter(([id]) => id !== (tipoFiltro === 'script' ? 'rotina_agente' : 'script') && id !== tipoFiltro)
    : FILTROS_C6;
  const filtros = itens.length
    ? segmentado(
      'Filtrar itens do núcleo',
      filtrosOpcoes.map(([id, rot]) => [id, rot, c[id]]),
      u.c6Filtro,
      (f) => { u.c6Filtro = f; v.render(); },
    )
    : null;

  const pagC6 = paginarLista(v, tipoFiltro ? `c6-${tipoFiltro}` : 'c6', visiveis, {
    porPagina: POR_PAGINA_C6,
    rotulo: 'itens do núcleo',
    assinatura: u.c6Filtro,
  });

  const titSec = tipoFiltro === 'script' ? 'Scripts do núcleo' : tipoFiltro === 'rotina_agente' ? 'Rotinas do núcleo' : 'Scripts & Rotinas do núcleo';
  const secEl = h('section.cartao.n3b-cartao', { 'data-secao-c6': '1', 'data-c6-escopo': tipoFiltro || 'todos', 'aria-label': titSec },
    h('div.n3b-sec-cab',
      h('h2', titSec),
      h('span.selo', `${c.todos} ite${c.todos === 1 ? 'm' : 'ns'}`),
      c.pendente_n3 ? h('span.selo.vez', `${c.pendente_n3} pendente${c.pendente_n3 > 1 ? 's' : ''} N3`) : null,
      btSelAntigo,
      podeN3 ? botao('Passkeys', { classe: 'fantasma pequeno', 'data-acao': 'c6-ir-passkeys' }, () => irPara('config', 'conta')) : null,
    ),
    h('p.apoio.n3b-intro', 'Itens do agendador C6. Aprovar scripts/gates, editar chaves_refs e virar o motor em lote exigem confirmação Nível 3 com Passkey.'),
    avisoSemPasskey,
    avisoParcial,
    avisoErroAcao,
    filtros,
    itens.length
      ? (visiveis.length
        ? [h('div.lista', { 'data-c6-lista': '1' }, pagC6.fatia.map((it) => cartaoItemC6(v, it, podeN3, atualizarBarraLote))), pagC6.barra]
        : h('div.n3b-vazio', { role: 'status', 'data-estado': 'vazio-filtro' },
          h('p.apoio', 'Nenhum item do núcleo com esse filtro.'),
          botao('Mostrar todos', { classe: 'pequeno' }, () => { u.c6Filtro = 'todos'; v.render(); })))
      : h('p.apoio', { 'data-c6-vazio': '1' }, tipoFiltro === 'script' ? 'Nenhum script cadastrado no núcleo (C6) ainda.' : tipoFiltro === 'rotina_agente' ? 'Nenhuma rotina cadastrada no núcleo (C6) ainda.' : 'Nenhum script ou rotina cadastrado no núcleo (C6) ainda.'),
    barraLote,
  );
  return secEl;
}

export { confirmar, pedidoNaCaixa };
