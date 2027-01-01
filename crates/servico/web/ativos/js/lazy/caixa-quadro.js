// Alternador Lista | Quadro (5 raias Kanban) | Enviados (cronológico), cards vivos
// no estilo do site (stepper de etapas, subagentes "Abriu N colegas", retorno expansível,
// ações Abrir conversa / Ao lado / Parar pedido / Continuar e rodapé de coordenação).
// CSP C-8 / Trusted Types: só h(), createElementNS, limpar() e textContent, sem estilo inline nem HTML cru.

import { h, botao, limpar, icone } from '../dom.js';
import { criarAvatar, definirEstadoAvatar, reviverAvataresEm, indicadorAtivo } from '../avatar.js';
import {
  normalizarEquipe, temEquipe, assinaturaEquipe, chaveAvatarParticipante, rotuloParticipante,
  criarChipMae, substituirPreservandoFoco, ehFilhaAgrupada, resumoGrupoSessao, filhasDoGrupo,
} from '../multiAgente.js';
import { api, chamar, enc, novaChave, ErroApi, mensagemAmigavel } from '../api.js';
import { avisar } from '../dialogos.js';
import {
  estado, emitir, atualizarSessao, pendentesDaSessao, sessaoParada, podeEscrever, nomeMaquina, horaIso,
} from '../estado.js';
import { textoBusca, normalizarBusca, ordenarSessoes, rotularAgente, rotularEspecialista } from '../vistas.js';
import {
  ROTULO_ESTADO, txt, nomeAgente, modeloCurto, tempoRelativo, resumoPasta, textoGastoCurto, dicaGasto, FMT_DATA_HORA,
} from '../util.js';
import { simboloAgente, garantirCssSimbolos } from './simbolos-agentes.js';
import {
  reconciliarLista, atualizarSlot, capturarDetalhesAbertos, restaurarDetalhesAbertos, esquecerContainer,
} from './dom-patch.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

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

const ESTADO_CANVAS_MULTI = {
  trabalhando: 'rodando',
  esperando: 'esperando_permissao',
  enfileirado: 'esperando_permissao',
  erro: 'erro',
  travada: 'erro',
  concluido: 'livre',
  parou: 'dormindo',
};

function criarSvg(elems, tam = 14) {
  if (typeof document === 'undefined' || typeof document.createElementNS !== 'function') return null;
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('width', String(tam));
  svg.setAttribute('height', String(tam));
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  for (const [tag, attrs] of elems) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
    svg.append(el);
  }
  return svg;
}

const iconeModo = (id) => {
  if (id === 'lista') {
    return criarSvg([
      ['path', { d: 'M8 6h13M8 12h13M8 18h13' }],
      ['path', { d: 'M3 6h.01M3 12h.01M3 18h.01' }],
    ], 13);
  }
  if (id === 'quadro') {
    return criarSvg([
      ['rect', { x: 3, y: 4, width: 5, height: 16, rx: 1 }],
      ['rect', { x: 10, y: 4, width: 5, height: 11, rx: 1 }],
      ['rect', { x: 17, y: 4, width: 4, height: 14, rx: 1 }],
    ], 13);
  }
  return criarSvg([
    ['path', { d: 'M22 2L11 13' }],
    ['path', { d: 'M22 2l-7 20-4-9-9-4 20-7z' }],
  ], 13);
};

const iconeRamo = () => criarSvg([
  ['circle', { cx: 6, cy: 6, r: 3 }],
  ['circle', { cx: 18, cy: 6, r: 3 }],
  ['circle', { cx: 6, cy: 18, r: 3 }],
  ['path', { d: 'M6 9v6M18 9c0 5-3 6-12 6' }],
], 14);

export function garantirCssCaixaQuadro() {
  if (typeof document === 'undefined' || document.getElementById('css-lazy-caixa-quadro')) return;
  const link = h('link', {
    id: 'css-lazy-caixa-quadro',
    rel: 'stylesheet',
    href: new URL('../../css/lazy/caixa-quadro.css', import.meta.url).href,
  });
  if (document.head) document.head.append(link);
}

function filaPendenteDaSessao(s) {
  const f = s && s.fila && typeof s.fila === 'object' ? s.fila : null;
  if (!f) return { qtd: 0, parada: false };
  const qtd = Array.isArray(f.itens) ? f.itens.length : Math.max(0, Number(f.tamanho || 0));
  return { qtd, parada: f.parada === true || f.parada === 1 };
}

/** Sessão em estado parado/erro apta a receber retomada pelo botão "Continuar". */
export function sessaoPodeContinuar(s) {
  if (!s || typeof s !== 'object') return false;
  const st = txt(s.estado).toLowerCase();
  const sit = txt(s.orq && s.orq.situacao).toLowerCase();
  if (['erro', 'parada_no_limite', 'cancelada', 'interrompida'].includes(st)) return true;
  if (s.interrompida === true && st !== 'rodando' && sit !== 'concluida') return true;
  if (st === 'fechada') {
    if (s.falhou === true || s.com_falha === true) return true;
    if (txt(s.erro || s.motivo_erro || s.motivo_parada).trim()) return true;
    if (MOTIVOS_FALHA_FECHADA.has(txt(s.motivo || s.motivo_fechamento).toLowerCase())) return true;
  }
  return false;
}

/** Classifica uma sessão em uma das 5 raias do Kanban. */
export function classificarRaiaQuadro(s, pendentesCount = 0, sessoes = null) {
  if (!s || typeof s !== 'object') return 'fila';
  const st = txt(s.estado).toLowerCase();
  const orq = s.orq && typeof s.orq === 'object' ? s.orq : null;
  const sit = txt(orq && orq.situacao).toLowerCase();
  const espOk = Boolean(orq && orq.esperando_ok === true);
  const eq = normalizarEquipe(s.equipe);
  const fila = filaPendenteDaSessao(s);
  const g = sessoes
    ? resumoGrupoSessao(s, sessoes, (id) => (id === s.sessao ? pendentesCount : pendentesDaSessao(id).length))
    : null;

  if (st === 'esperando_permissao' || pendentesCount > 0 || espOk || (g && g.esperandoPermissao)) return 'porti';
  if (sessaoParada(s) || sessaoPodeContinuar(s)) return 'parou';
  if (st !== 'rodando' && st !== 'fechada' && ['parou', 'parada', 'travada'].includes(sit)) return 'parou';
  if (st !== 'rodando' && st !== 'fechada' && fila.parada && fila.qtd > 0) return 'parou';
  if (st === 'rodando' || eq.resumo.trabalhando > 0 || (g && g.rodando)) return 'rodando';
  if (st === 'fechada' || sit === 'concluida') return 'concluidos';
  if (fila.qtd > 0 || txt(s.motivo_espera).toLowerCase() === 'teto_sessoes') return 'fila';
  if (sit === 'esperando') return 'fila';
  if (st === 'dormindo' || (st === 'livre' && s.ultimo_turno_fim)) return 'concluidos';
  return 'fila';
}

function slugPrincipalDe(s) {
  const fn = s && s.funcionario && typeof s.funcionario === 'object' ? s.funcionario : null;
  const raw = txt((fn && (fn.slug || fn.identificador)) || (s && s.funcionario_slug)).trim().replace(/^@+/, '');
  return raw;
}

function quemPrincipalDe(s) {
  const sl = slugPrincipalDe(s);
  if (sl) return `@${sl}`;
  const ag = txt(s && s.agente).trim();
  return ag ? `@${ag}` : 'Agente';
}

function chaveAvatarSessao(s) {
  return slugPrincipalDe(s) || txt(s && s.agente).trim() || txt(s && s.sessao).trim() || 'agente';
}

/** Rótulo enxuto do modelo/provedor no chip do colega (Claude, Gemini, Codex, DeepSeek…). */
export function rotuloModeloColega(d) {
  if (!d || typeof d !== 'object') return '';
  const ag = txt(d.agente).trim().toLowerCase();
  const mod = txt(d.modelo).trim().toLowerCase();
  if (mod.includes('claude') || mod.includes('opus') || mod.includes('sonnet') || mod.includes('haiku') || mod.includes('fable')) return 'Claude';
  if (mod.includes('gemini') || mod.includes('neon') || mod.includes('helium') || mod.includes('hydrogen') || mod.includes('carbon') || ag === 'antigravity') return 'Gemini';
  if (mod.includes('codex') || mod.includes('gpt') || ag === 'codex') return 'Codex';
  if (mod.includes('deepseek') || ag === 'dsh' || ag === 'deepseek') return 'DeepSeek';
  if (ag === 'opencode') return 'OpenCode';
  return modeloCurto(d.agente, d.modelo) || nomeAgente(d.agente);
}

/** Texto de resumo no cabeçalho de "Abriu N colegas" (ex.: "3 trabalhando · 1 respondeu"). */
export function resumoColegasTexto(r) {
  if (!r || typeof r !== 'object') return '';
  const partes = [];
  if (r.trabalhando > 0) partes.push(`${r.trabalhando} trabalhando`);
  if (r.concluidos > 0) partes.push(`${r.concluidos} ${r.concluidos === 1 ? 'respondeu' : 'responderam'}`);
  if (r.esperando > 0) partes.push(`${r.esperando} esperando`);
  if (r.enfileirados > 0) partes.push(`${r.enfileirados} na fila`);
  if (r.erros > 0) partes.push(`${r.erros} ${r.erros === 1 ? 'erro' : 'erros'}`);
  if (r.travadas > 0) partes.push(`${r.travadas} ${r.travadas === 1 ? 'travada' : 'travadas'}`);
  if (r.parados > 0 && !partes.length) partes.push(`${r.parados} ${r.parados === 1 ? 'parou' : 'pararam'}`);
  return partes.join(' · ');
}

function entregaDaSessao(s, orqEstado) {
  if (!s || !orqEstado || !Array.isArray(orqEstado.entregas)) return null;
  const cid = s.conversa_id != null ? String(s.conversa_id) : '';
  const sid = txt(s.sessao);
  return orqEstado.entregas.find((e) => e && (
    (sid && txt(e.sessao) === sid)
    || (cid && e.conversa_id != null && String(e.conversa_id) === cid)
  )) || null;
}

/** Calcula os 5 passos do stepper de pedido (Caixa -> Roteado -> Execução/Equipe -> Revisão -> Subir). */
export function calcularEtapasPedido(s, equipe, orqEstado = null, pendentesCount = 0) {
  const st = txt(s && s.estado, 'livre').toLowerCase();
  const quem = quemPrincipalDe(s);
  const delegs = (equipe && Array.isArray(equipe.delegados)) ? equipe.delegados : [];
  const totalCol = delegs.length;
  const r = (equipe && equipe.resumo) || { trabalhando: 0, concluidos: 0, esperando: 0, erros: 0, travadas: 0, parados: 0 };
  const revisores = delegs.filter((d) => d.papel === 'revisor' || d.tipo === 'revisao');
  const revAtivo = revisores.some((d) => d.estado === 'trabalhando' || d.estado === 'esperando' || d.estado === 'enfileirado');
  const revOk = revisores.some((d) => d.estado === 'concluido' && d.parecer !== 'bloqueado');
  const entrega = entregaDaSessao(s, orqEstado);
  const entEst = txt(entrega && entrega.estado).toLowerCase();
  const pedeSubir = Boolean((s && s.orq && s.orq.pede_subir) || (entrega && ['pronta', 'aprovada', 'subindo', 'pendente', 'em_revisao'].includes(entEst)));
  const subiuOk = Boolean(entrega && ['no_ar', 'publicada', 'concluida', 'subida'].includes(entEst));
  const problema = st === 'erro' || st === 'parada_no_limite' || Boolean(s && s.interrompida && st !== 'rodando' && st !== 'fechada');

  let rotExec = totalCol > 0
    ? `Em equipe (${totalCol} ${totalCol === 1 ? 'colega' : 'colegas'})`
    : (st === 'rodando' ? 'Executando' : st === 'fechada' ? 'Concluído' : problema ? 'Parou' : 'Em curso');
  let estExec = 'pendente';
  if (problema) {
    estExec = 'erro';
  } else if (st === 'rodando' || r.trabalhando > 0 || pendentesCount > 0 || st === 'esperando_permissao') {
    estExec = 'ativo';
  } else if (subiuOk || pedeSubir || revOk || st === 'fechada' || (totalCol > 0 && r.concluidos === totalCol)) {
    estExec = 'ok';
  } else {
    estExec = 'ok';
    if (totalCol === 0 && st === 'livre') rotExec = 'Pronto';
  }

  let estRev = 'pendente';
  if (subiuOk || pedeSubir || revOk) estRev = 'ok';
  else if (revAtivo) estRev = 'ativo';

  let estSubir = 'pendente';
  if (subiuOk) estSubir = 'ok';
  else if (pedeSubir) estSubir = 'ativo';

  return [
    { id: 'caixa', rotulo: 'Caixa', estado: 'ok' },
    { id: 'roteado', rotulo: `Roteado · ${quem}`, estado: 'ok' },
    { id: 'execucao', rotulo: rotExec, estado: estExec },
    { id: 'revisao', rotulo: 'Revisão', estado: estRev },
    { id: 'subir', rotulo: 'Subir', estado: estSubir },
  ];
}

/** Frase viva do rodapé do card quando o pedido ou subagentes estão ativos. */
export function rodapeVivoTexto(s, equipe) {
  const st = txt(s && s.estado, 'livre').toLowerCase();
  const r = (equipe && equipe.resumo) || { trabalhando: 0, concluidos: 0 };
  const delegs = (equipe && Array.isArray(equipe.delegados)) ? equipe.delegados : [];
  if (st !== 'rodando' && r.trabalhando <= 0) return '';
  const quem = quemPrincipalDe(s);
  if (r.trabalhando > 0) {
    const ultimoResp = delegs.find((d) => d.estado === 'concluido');
    const base = `${quem} coordenando ${r.trabalhando} ${r.trabalhando === 1 ? 'subagente ativo' : 'subagentes ativos'}`;
    return ultimoResp ? `${base} · último retorno de ${rotuloParticipante(ultimoResp)}` : base;
  }
  const detalhe = txt((s && s.orq && s.orq.resumo) || resumoPasta(s && s.pasta));
  return detalhe ? `${quem} trabalhando · ${detalhe}` : `${quem} trabalhando agora…`;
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

  const mapaSessoes = new Map();
  for (const s of ordenadas) if (s && s.sessao) mapaSessoes.set(s.sessao, s);

  for (const s of ordenadas) {
    if (!s || !s.sessao) continue;
    if (s.conversa_id != null) conversasComSessao.add(String(s.conversa_id));
    if (ehFilhaAgrupada(s, mapaSessoes)) continue;
    const filhas = filhasDoGrupo(s, mapaSessoes);
    if (qQuem) {
      const qLimpo = qQuem.replace(/^@/, '');
      const casaAg = (x) => txt(x.agente) === qQuem || txt(x.funcionario && x.funcionario.slug) === qLimpo;
      const eq = normalizarEquipe(s.equipe);
      if (!casaAg(s) && !filhas.some(casaAg) && !eq.delegados.some((d) => txt(d.agente) === qQuem || txt(d.slug) === qLimpo)) continue;
    }
    if (q && !textoBuscaFn(s).includes(q) && !filhas.some((f) => textoBuscaFn(f).includes(q))) continue;
    const raia = classificarRaiaQuadro(s, pendentesFn(s.sessao), mapaSessoes);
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
    if (s.mae_id || s.origem === 'rotina' || ehFilhaAgrupada(s, porSessao)) continue;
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

function criarStepperDom(etapas) {
  const filhos = [];
  for (let i = 0; i < etapas.length; i++) {
    const p = etapas[i];
    if (i > 0) {
      const aceso = p.estado === 'ok' || p.estado === 'ativo' || p.estado === 'erro';
      filhos.push(h(`span.cx-fluxo-fio${aceso ? '.aceso' : ''}`, { 'aria-hidden': 'true' }));
    }
    const cls = p.estado === 'ok' ? '.est-ok' : p.estado === 'ativo' ? '.est-ativo' : p.estado === 'erro' ? '.est-erro' : '';
    const dot = p.estado === 'ativo'
      ? h('span.cx-fluxo-dot', indicadorAtivo('marca'))
      : h('span.cx-fluxo-dot', { 'aria-hidden': 'true' });
    filhos.push(h(`span.cx-fluxo-passo${cls}`, { 'data-etapa': p.id }, dot, h('span', p.rotulo)));
  }
  return h('div.cx-fluxo-stepper', { 'aria-label': 'Etapas do pedido' }, filhos);
}

function rotuloEstadoColega(d) {
  if (d.superada) return { est: 'parou', texto: 'Anterior' };
  if (d.estado === 'trabalhando') return { est: 'trabalhando', texto: 'Trabalhando' };
  if (d.estado === 'concluido') return { est: 'respondeu', texto: d.parecer ? d.parecer : 'Respondeu' };
  if (d.estado === 'esperando') return { est: 'esperando', texto: 'Esperando' };
  if (d.estado === 'enfileirado') return { est: 'enfileirado', texto: 'Na fila' };
  if (d.estado === 'erro') return { est: 'erro', texto: 'Erro' };
  if (d.estado === 'travada') return { est: 'erro', texto: 'Travada' };
  return { est: 'parou', texto: 'Parou' };
}

function criarItemColega(d, animar, aoAbrir) {
  const { est, texto } = rotuloEstadoColega(d);
  const quem = rotuloParticipante(d);
  const mod = rotuloModeloColega(d);
  const assunto = txt(d.assunto || d.plano_titulo || (!d.superada && d.estado !== 'concluido' ? d.agora_faz : ''));
  const avEst = ESTADO_CANVAS_MULTI[d.estado] || 'livre';
  const av = criarAvatar(chaveAvatarParticipante(d), avEst, 'p', undefined, {
    animar: animar && !d.superada && d.estado === 'trabalhando',
    semSelo: true,
  });
  const indEst = est === 'trabalhando'
    ? h('span.cx-gira', { 'aria-hidden': 'true' })
    : h('span.cx-colega-dot', { 'aria-hidden': 'true' });

  if (d.agente) garantirCssSimbolos();
  const simEl = d.agente
    ? h('span.cx-colega-sim', { 'aria-hidden': 'true' }, simboloAgente(d.agente, { tamanho: 16 }))
    : null;
  const assuntoVis = assunto && assunto !== quem ? assunto : '';

  const conteudoLinha = [
    av,
    h('span.cx-colega-info',
      simEl,
      h('span.cx-colega-quem', `${d.nivel >= 2 ? '↳ ' : ''}${quem}`),
      mod ? h('span.cx-colega-mod', mod) : null,
      assuntoVis ? h('span.cx-colega-assunto', assuntoVis) : null,
    ),
    h('span.cx-colega-est', { 'data-est': est }, indEst, texto),
  ];

  const linha = d.sessao
    ? h('button.cx-colega-linha.ma-chip', {
      type: 'button',
      'data-abrir-sessao': d.sessao,
      'data-ma-estado': d.superada ? 'superada' : d.estado,
      'data-ma-papel': d.papel,
      'aria-label': `${quem}, ${texto}${assunto ? `: ${assunto}` : ''}. Abrir conversa`,
    }, conteudoLinha)
    : h('div.cx-colega-linha.ma-chip.ma-chip-fixo', {
      'data-ma-estado': d.superada ? 'superada' : d.estado,
      'data-ma-papel': d.papel,
    }, conteudoLinha);

  if (d.sessao) {
    linha.addEventListener('click', (ev) => {
      ev.stopPropagation();
      aoAbrir(d.sessao, linha);
    });
  }

  const retorno = txt(d.agora_faz).trim();
  const mostrarRetorno = Boolean(retorno && retorno !== assunto && (d.estado === 'concluido' || d.parecer || d.estado === 'erro' || d.estado === 'esperando'));
  const detalhes = mostrarRetorno
    ? h('details.cx-colega-resp', { 'data-colega-resp': txt(d.sessao || d.slug || d.nome || quem) },
      h('summary', `Ver retorno de ${quem}`),
      h('p.cx-colega-resp-txt', retorno),
    )
    : null;

  return h('li.cx-colega-item', linha, detalhes);
}

function criarCardColegas(eq, { expandido, animar, aoAlternarExpandir, aoAbrir }) {
  if (!temEquipe(eq)) return null;
  const raiz = h(`div.ma-pedido-faixa.cx-colegas-card${animar ? '' : '.ma-estatico'}`, {
    'data-ma-faixa': 'pedido',
    role: 'region',
    'aria-label': eq.delegados.length
      ? `Abriu ${eq.delegados.length} ${eq.delegados.length === 1 ? 'colega' : 'colegas'}`
      : 'Equipe do pedido',
  });

  if (eq.mae) {
    raiz.append(h('div.cx-colegas-mae', criarChipMae(eq.mae, { modo: 'curto', aoAbrir })));
  }

  const total = eq.delegados.length;
  if (!total && !eq.superadas.length) return raiz;

  const tituloCab = total > 0
    ? `Abriu ${total} ${total === 1 ? 'colega' : 'colegas'}`
    : `Tentativas anteriores (${eq.superadas.length})`;
  const resumoTxt = resumoColegasTexto(eq.resumo);
  raiz.append(h('div.cx-colegas-cab',
    iconeRamo(),
    h('strong', tituloCab),
    resumoTxt ? h('span.cx-colegas-resumo', resumoTxt) : null,
  ));

  const trabalhando = eq.delegados.filter((d) => d.estado === 'trabalhando');
  const visiveis = expandido ? eq.delegados : trabalhando;
  if (visiveis.length) {
    raiz.append(h('ul.cx-colegas-lista', visiveis.map((d) => criarItemColega(d, animar, aoAbrir))));
  }

  const ocultos = Math.max(0, total - trabalhando.length);
  if (expandido && eq.superadas.length) {
    raiz.append(h('div.ma-superadas.cx-superadas',
      h('div.ma-superadas-tit', 'Tentativas anteriores'),
      h('ul.cx-colegas-lista', eq.superadas.map((d) => criarItemColega(d, false, aoAbrir))),
    ));
  }

  if (!expandido && (ocultos > 0 || eq.superadas.length > 0)) {
    const rot = ocultos > 0 ? `+${ocultos} mais` : `Anteriores (${eq.superadas.length})`;
    raiz.append(h('div.cx-colegas-pe',
      botao(rot, { classe: 'fantasma pequeno', 'data-acao': 'pedido-equipe-mais' }, (e) => {
        e.stopPropagation();
        aoAlternarExpandir(true);
      }),
    ));
  } else if (expandido && (ocultos > 0 || eq.superadas.length > 0)) {
    raiz.append(h('div.cx-colegas-pe',
      botao('Mostrar menos', { classe: 'fantasma pequeno', 'data-acao': 'pedido-equipe-menos' }, (e) => {
        e.stopPropagation();
        aoAlternarExpandir(false);
      }),
    ));
  }

  return raiz;
}

/**
 * Monta alternador Lista | Quadro | Enviados, cards ricos da Lista no estilo do site,
 * raias Kanban, visão Enviados e ações Abrir conversa / Ao lado / Parar pedido / Continuar.
 */
export function ligarCaixaQuadro(v, { aoMudar } = {}) {
  if (!v || !v.raiz) return null;
  if (v.caixaQuadro) return v.caixaQuadro;
  garantirCssCaixaQuadro();

  let modo = 'lista';
  let raiaAtiva = 'rodando';
  let filtrosAbertos = false;
  const continuando = new Set();
  const parando = new Set();
  const cardsDecorados = new WeakMap();
  let quadroCasca = null;
  let enviadosListaEl = null;

  const barra = v.raiz.querySelector('.caixa-barra');
  const barraAbas = barra && barra.querySelector('.sub-abas');
  const botoesModo = new Map();
  let quadroContEl = null;

  const alternador = h('div.caixa-modos', { role: 'tablist', 'aria-label': 'Modo de visualização da Caixa' },
    MODOS_CAIXA.map(([id, rot]) => {
      const cont = id === 'quadro' ? h('span.cx-conta', { 'data-quadro-cont': '1', hidden: true }, '0') : null;
      if (cont) quadroContEl = cont;
      const bt = h('button.caixa-modo-bt', {
        type: 'button',
        role: 'tab',
        'aria-selected': id === modo ? 'true' : 'false',
        'data-modo-caixa': id,
      }, iconeModo(id), h('span', rot), cont);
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

  async function pararSessao(s, bt) {
    const id = txt(s && s.sessao);
    if (!id || !podeEscrever() || parando.has(id)) return;
    parando.add(id);
    if (bt) {
      bt.disabled = true;
      bt.textContent = 'Parando…';
      bt.setAttribute('aria-busy', 'true');
    }
    try {
      await chamar(`/api/v1/sessoes/${enc(id)}/parar`, {
        metodo: 'POST',
        corpo: {},
        chave: novaChave(),
      });
      avisar('Pedido interrompido.');
    } catch (err) {
      if (!(err instanceof ErroApi && err.status === 401)) {
        avisar(mensagemAmigavel(err), true);
      }
    } finally {
      parando.delete(id);
      if (bt && bt.isConnected) {
        bt.disabled = false;
        bt.textContent = 'Parar pedido';
        bt.removeAttribute('aria-busy');
      }
      render();
    }
  }

  function criarBotaoContinuar(s) {
    const id = txt(s && s.sessao);
    const emCurso = continuando.has(id);
    return botao(emCurso ? 'Continuando…' : 'Continuar', {
      classe: 'primario pequeno cx-btn-fino',
      disabled: emCurso,
      'data-acao': 'continuar-sessao',
      'data-sessao': id,
      ...(emCurso ? { 'aria-busy': 'true' } : {}),
    }, (e) => {
      e.stopPropagation();
      continuarSessao(s, e.currentTarget);
    });
  }

  function criarLinhaRota(s, eq, np) {
    const st = txt(s.estado, 'livre').toLowerCase();
    const quem = quemPrincipalDe(s);
    const tit = txt(s.titulo) || resumoPasta(s.pasta) || s.sessao;
    const eloBt = h('button.cx-elo-link', { type: 'button', 'data-abrir-sessao': s.sessao }, tit);
    eloBt.addEventListener('click', (ev) => {
      ev.stopPropagation();
      emitir('abrir-sessao', { sessao: s.sessao, origem: eloBt });
    });

    const etqs = [];
    if (st === 'erro') {
      etqs.push(h('span.cx-etq.erro', 'erro'));
    } else if (st === 'parada_no_limite') {
      etqs.push(h('span.cx-etq.espera', 'limite'));
    } else if (s.interrompida && st !== 'rodando' && st !== 'fechada') {
      etqs.push(h('span.cx-etq.espera', 'interrompida'));
    } else if (st === 'fechada') {
      etqs.push(h('span.cx-etq.ok', 'concluído'));
    } else {
      etqs.push(h('span.cx-etq.ok', 'entregue'));
    }

    if (np > 0 || st === 'esperando_permissao') {
      etqs.push(h('span.cx-etq.espera', np > 0 ? `por ti (${np})` : 'por ti'));
    } else if (eq.resumo.trabalhando > 0) {
      etqs.push(h('span.cx-etq.trabalhando', h('span.cx-gira', { 'aria-hidden': 'true' }), 'em equipe'));
    } else if (st === 'rodando') {
      etqs.push(h('span.cx-etq.trabalhando', h('span.cx-gira', { 'aria-hidden': 'true' }), 'trabalhando'));
    }

    const pastaCurta = resumoPasta(s.pasta);
    if (pastaCurta) etqs.push(h('span.cx-etq.area', pastaCurta));
    const maq = nomeMaquina(s.no);
    if (maq) etqs.push(h('span.cx-etq.area', maq));
    const gastoTxt = textoGastoCurto(s.gasto);
    if (gastoTxt) etqs.push(h('span.cx-etq.area', { title: dicaGasto(s.gasto) }, gastoTxt));

    return h('div.cx-rota',
      h('span.cx-rota-seta', { 'aria-hidden': 'true' }, '→'),
      h('span.cx-who-nome', quem),
      eloBt,
      etqs,
    );
  }

  function decorarCardLista(li, btCard, s, orq) {
    const pode = podeEscrever();
    const st = txt(s.estado, 'livre').toLowerCase();
    const animar = st === 'rodando';
    const eq = normalizarEquipe(s.equipe);
    const np = pendentesDaSessao(s.sessao).length;
    const podeCont = Boolean(pode && sessaoPodeContinuar(s));
    const podeParar = Boolean(pode && st === 'rodando');
    const vez = Boolean(btCard && btCard.classList.contains('vez'));
    const err = Boolean(btCard && btCard.classList.contains('erro'));
    const aberta = Boolean(btCard && btCard.classList.contains('aberta'));

    li.classList.add('cx-site-card');
    li.classList.toggle('pedido-com-continuar', podeCont);
    li.classList.toggle('vez', vez);
    li.classList.toggle('erro', err);
    li.classList.toggle('aberta', aberta);

    let rec = cardsDecorados.get(li);
    const faixaSlot = li.querySelector('.pedido-equipe-slot');
    if (!rec) {
      const avCol = h('div.cx-av-col');
      const stepperSlot = h('div.cx-stepper-slot');
      const rotaSlot = h('div.cx-rota-slot');
      const acoes = h('div.caixa-pedido-acoes.cx-item-acoes');
      const rodape = h('div.cx-ativ-pe', { hidden: true });
      let ancora = btCard;
      while (ancora && ancora.parentNode && ancora.parentNode !== li) {
        ancora = ancora.parentNode;
      }
      if (typeof li.insertBefore === 'function' && ancora && ancora.parentNode === li) {
        li.insertBefore(avCol, ancora);
        if (ancora.nextSibling && ancora.nextSibling.parentNode === li) {
          li.insertBefore(stepperSlot, ancora.nextSibling);
        } else {
          li.append(stepperSlot);
        }
      } else if (typeof li.insertBefore === 'function') {
        li.insertBefore(avCol, li.firstChild || null);
        if (faixaSlot && faixaSlot.parentNode === li) li.insertBefore(stepperSlot, faixaSlot);
        else li.append(stepperSlot);
      } else {
        li.append(avCol, stepperSlot);
      }
      li.append(rotaSlot, acoes, rodape);
      rec = { avCol, avEl: null, avChave: '', stepperSlot, rotaSlot, acoes, rodape, eqAssin: '' };
      cardsDecorados.set(li, rec);
    }

    const chaveAv = chaveAvatarSessao(s);
    if (!rec.avEl || rec.avChave !== chaveAv) {
      rec.avChave = chaveAv;
      rec.avEl = criarAvatar(chaveAv, st, 'm', undefined, { animar });
      limpar(rec.avCol, rec.avEl);
    } else {
      definirEstadoAvatar(rec.avEl, st, { animar });
    }

    const etapas = calcularEtapasPedido(s, eq, orq, np);
    const assinStepper = etapas.map((p) => `${p.id}:${p.estado}:${p.rotulo}`).join('|');
    atualizarSlot(rec.stepperSlot, assinStepper, () => limpar(rec.stepperSlot, criarStepperDom(etapas)));

    if (faixaSlot && temEquipe(eq)) {
      const expandido = Boolean(v.equipesExpandidas && v.equipesExpandidas.has(s.sessao));
      const eqAssin = `${assinaturaEquipe(s.equipe)}|${animar ? 1 : 0}|${expandido ? 1 : 0}`;
      const jaNosso = Boolean(faixaSlot.querySelector('.cx-colegas-card'));
      if (!jaNosso || rec.eqAssin !== eqAssin) {
        rec.eqAssin = eqAssin;
        const abertos = capturarDetalhesAbertos(faixaSlot);
        const cardCol = criarCardColegas(eq, {
          expandido,
          animar,
          aoAlternarExpandir: (novo) => {
            if (v.equipesExpandidas) {
              if (novo) v.equipesExpandidas.add(s.sessao);
              else v.equipesExpandidas.delete(s.sessao);
            }
            decorarCardLista(li, btCard, s, orq);
          },
          aoAbrir: (id, origem) => emitir('abrir-sessao', id === s.sessao ? { sessao: s.sessao, origem } : { sessao: s.sessao, filha: id, origem }),
        });
        substituirPreservandoFoco(faixaSlot, cardCol, btCard);
        restaurarDetalhesAbertos(faixaSlot, abertos);
      } else {
        reviverAvataresEm(faixaSlot);
      }
      faixaSlot.hidden = false;
    } else if (faixaSlot) {
      rec.eqAssin = '';
      faixaSlot.hidden = true;
    }

    const assinRota = `${st}\0${quemPrincipalDe(s)}\0${txt(s.titulo)}\0${resumoPasta(s.pasta)}\0${s.interrompida ? 1 : 0}\0${np}\0${eq.resumo.trabalhando}\0${nomeMaquina(s.no)}\0${textoGastoCurto(s.gasto)}`;
    atualizarSlot(rec.rotaSlot, assinRota, () => limpar(rec.rotaSlot, criarLinhaRota(s, eq, np)));

    rec.acoes.classList.toggle('vez', vez);
    rec.acoes.classList.toggle('erro', err);
    rec.acoes.classList.toggle('aberta', aberta);
    rec.acoes.hidden = false;

    const emParada = parando.has(s.sessao);
    const emCont = continuando.has(s.sessao);
    const assinAcoes = `${s.sessao}|${podeParar ? 1 : 0}|${emParada ? 1 : 0}|${podeCont ? 1 : 0}|${emCont ? 1 : 0}`;
    atualizarSlot(rec.acoes, assinAcoes, () => {
      const bts = [
        botao('Abrir conversa', {
          classe: 'fantasma pequeno cx-btn-fino',
          'data-acao': 'abrir-conversa',
          'data-abrir-sessao': s.sessao,
        }, (ev) => {
          ev.stopPropagation();
          emitir('abrir-sessao', { sessao: s.sessao, origem: ev.currentTarget });
        }),
        botao('Ao lado', {
          classe: 'fantasma pequeno cx-btn-fino',
          'data-acao': 'abrir-ao-lado',
          'data-abrir-sessao': s.sessao,
        }, (ev) => {
          ev.stopPropagation();
          emitir('abrir-sessao', { sessao: s.sessao, origem: ev.currentTarget, emAba: true, dividir: true });
        }),
      ];
      if (podeParar) {
        bts.push(botao(emParada ? 'Parando…' : 'Parar pedido', {
          classe: 'fantasma pequeno cx-btn-fino',
          disabled: emParada,
          'data-acao': 'parar-pedido',
          'data-sessao': s.sessao,
        }, (ev) => {
          ev.stopPropagation();
          pararSessao(s, ev.currentTarget);
        }));
      }
      if (podeCont) {
        bts.push(criarBotaoContinuar(s));
      }
      limpar(rec.acoes, bts);
    });

    const fraseVivo = rodapeVivoTexto(s, eq);
    if (fraseVivo) {
      rec.rodape.hidden = false;
      const quando = tempoRelativo(s.ultima_atividade);
      atualizarSlot(rec.rodape, `${fraseVivo}\0${quando}`, () => limpar(rec.rodape,
        h('span.cx-gira', { 'aria-hidden': 'true' }),
        h('span.cx-ativ-txt', fraseVivo),
        quando ? h('span.cx-ativ-tempo', quando) : null,
      ));
    } else {
      rec.rodape.hidden = true;
      atualizarSlot(rec.rodape, '', () => rec.rodape.replaceChildren());
    }
  }

  function decorarLista() {
    if (!v.lista) return;
    const orq = v.caixaOrq && v.caixaOrq.orqEstado ? v.caixaOrq.orqEstado() : estado.orqEstado;
    for (const li of v.lista.querySelectorAll('.pedido-env')) {
      const btCard = li.querySelector('.pedido[data-sessao]');
      const id = btCard && btCard.getAttribute('data-sessao');
      const s = id ? estado.sessoes.get(id) : null;
      if (!s) continue;
      decorarCardLista(li, btCard, s, orq);
    }
  }

  function criarBarraProgressoFina(etapas) {
    return h('div.quadro-prog', { role: 'img', 'aria-label': `Progresso: ${etapas.filter((e) => e.estado === 'ok').length} de ${etapas.length} passos` },
      etapas.map((p) => h(`span.quadro-prog-seg.est-${p.estado}`, { title: p.rotulo, 'aria-hidden': 'true' })),
    );
  }

  function cartaoQuadroSessao(s) {
    const g = resumoGrupoSessao(s, estado.sessoes, (id) => pendentesDaSessao(id).length);
    const st = g.ativo ? g.estado : (s.estado || 'livre');
    const eq = normalizarEquipe(s.equipe);
    const orq = v.caixaOrq && v.caixaOrq.orqEstado ? v.caixaOrq.orqEstado() : estado.orqEstado;
    const etapas = calcularEtapasPedido(s, eq, orq, g.pendentes);
    const quem = quemPrincipalDe(s);
    const tempo = s.ultima_atividade ? tempoRelativo(s.ultima_atividade) : '';
    const tit = txt(s.titulo) || resumoPasta(s.pasta) || s.sessao;
    const podeCont = podeEscrever() && sessaoPodeContinuar(s);
    const podeParar = podeEscrever() && st === 'rodando';
    const abrirBt = h('button.quadro-card-corpo', {
      type: 'button',
      'data-abrir-sessao': s.sessao,
      'aria-label': `${tit} · ${quem} · ${ROTULO_ESTADO[st] || st}`,
    },
      h('div.quadro-card-tit', tit),
      h('div.quadro-card-meta',
        h('span.quadro-card-quem.mono', quem),
        tempo ? h('time.apoio', tempo) : null,
      ),
      criarBarraProgressoFina(etapas),
    );
    abrirBt.addEventListener('click', () => emitir('abrir-sessao', { sessao: s.sessao, origem: abrirBt }));

    const prim = podeCont
      ? criarBotaoContinuar(s)
      : botao('Abrir', { classe: 'fantasma pequeno cx-btn-fino', 'data-acao': 'abrir-conversa', 'data-abrir-sessao': s.sessao }, (e) => {
        e.stopPropagation();
        emitir('abrir-sessao', { sessao: s.sessao, origem: e.currentTarget });
      });
    const menuMais = h('div.quadro-card-menu', { hidden: true },
      botao('Ao lado', { classe: 'fantasma pequeno', 'data-acao': 'abrir-ao-lado' }, (e) => {
        e.stopPropagation();
        emitir('abrir-sessao', { sessao: s.sessao, origem: e.currentTarget, emAba: true, dividir: true });
      }),
      podeParar ? botao('Parar', { classe: 'fantasma pequeno', 'data-acao': 'parar-pedido' }, (e) => {
        e.stopPropagation();
        pararSessao(s, e.currentTarget);
      }) : null,
    );
    const btMais = botao('⋯', { classe: 'fantasma pequeno icone quadro-card-mais', rotuloAria: 'Mais ações', 'aria-expanded': 'false', 'data-acao': 'quadro-mais' }, (e) => {
      e.stopPropagation();
      const abrir = menuMais.hidden;
      menuMais.hidden = !abrir;
      btMais.setAttribute('aria-expanded', abrir ? 'true' : 'false');
    });
    return h('article.cartao.quadro-card', {
      'data-sessao': s.sessao,
      'data-estado': st,
    }, abrirBt, h('div.quadro-card-acoes', prim, btMais), menuMais);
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

  function atualizarContadorQuadro() {
    if (!quadroContEl) return;
    const orq = v.caixaOrq && v.caixaOrq.orqEstado ? v.caixaOrq.orqEstado() : estado.orqEstado;
    const colunas = agruparQuadro(estado.sessoes, orq, { quem: v.quem, busca: v.busca });
    let total = 0;
    for (const lista of colunas.values()) total += lista.length;
    quadroContEl.textContent = String(total);
    quadroContEl.hidden = total === 0;
  }

  function assinaturaQuadroCard(c) {
    if (c.tipo === 'sessao') {
      const s = c.sessao;
      const g = resumoGrupoSessao(s, estado.sessoes, (id) => pendentesDaSessao(id).length);
      return `s:${s.sessao}|${g.estado}|${s.estado}|${g.pendentes}|${g.totalAgentes}|${txt(s.titulo)}|${txt(s.no)}|${txt(s.pasta)}|${textoGastoCurto(s.gasto)}|${tempoRelativo(s.ultima_atividade)}|${continuando.has(s.sessao) ? 1 : 0}|${sessaoPodeContinuar(s) ? 1 : 0}`;
    }
    const it = c.item;
    const emVoo = Boolean(v.caixaOrq && typeof v.caixaOrq.emVooRotear === 'function' && v.caixaOrq.emVooRotear(it.id));
    const desc = Boolean(v.caixaOrq && typeof v.caixaOrq.emVooDescartar === 'function' && v.caixaOrq.emVooDescartar(it.id));
    return `i:${it.id}|${txt(it.estado)}|${txt(it.texto)}|${txt(it.erro)}|${txt(it.conversa_id)}|${emVoo ? 1 : 0}|${desc ? 1 : 0}`;
  }

  function renderQuadro() {
    const orq = v.caixaOrq && v.caixaOrq.orqEstado ? v.caixaOrq.orqEstado() : estado.orqEstado;
    const colunas = agruparQuadro(estado.sessoes, orq, { quem: v.quem, busca: v.busca });
    if (!quadroCasca) {
      const raias = new Map();
      const abasRaia = new Map();
      const aplicarRaiaAtiva = (nova) => {
        raiaAtiva = nova;
        raiz.setAttribute('data-raia-ativa', nova);
        for (const [rid, { sec }] of raias) {
          if (rid === nova) sec.setAttribute('data-ativa', '1');
          else sec.removeAttribute('data-ativa');
        }
        for (const [rid, { bt }] of abasRaia) {
          bt.setAttribute('aria-selected', rid === nova ? 'true' : 'false');
        }
      };
      const barraRaias = h('div.quadro-raias-abas', { role: 'tablist', 'aria-label': 'Raias do quadro' },
        RAIAS_QUADRO.map(([id, rot]) => {
          const contAba = h('span.sub-cont', '0');
          const bt = h('button.sub-aba', {
            type: 'button',
            role: 'tab',
            'data-raia-aba': id,
            'aria-selected': id === raiaAtiva ? 'true' : 'false',
          }, rot, ' ', contAba);
          bt.addEventListener('click', () => aplicarRaiaAtiva(id));
          abasRaia.set(id, { bt, cont: contAba });
          return bt;
        }),
      );
      const grade = h('div.caixa-quadro', { 'aria-label': 'Quadro Kanban de pedidos' },
        RAIAS_QUADRO.map(([id, rot]) => {
          const cont = h('span.quadro-cont', '0');
          const box = h('div.quadro-cards');
          const sec = h('section.quadro-raia', { 'data-raia': id, 'aria-label': rot },
            h('header.quadro-raia-cab', h('h3', rot), cont),
            box,
          );
          raias.set(id, { sec, cont, box });
          return sec;
        }),
      );
      const raiz = h('div.caixa-quadro-wrap', { 'data-raia-ativa': raiaAtiva }, barraRaias, grade);
      aplicarRaiaAtiva(raiaAtiva);
      quadroCasca = { raiz, grade, raias, abasRaia, aplicarRaiaAtiva };
    }
    if (quadroCasca.raiz.parentNode !== v.corpoLista) limpar(v.corpoLista, quadroCasca.raiz);
    for (const [id] of RAIAS_QUADRO) {
      const { cont, box } = quadroCasca.raias.get(id);
      const abaObj = quadroCasca.abasRaia.get(id);
      const cards = colunas.get(id) || [];
      const nTxt = String(cards.length);
      if (cont.textContent !== nTxt) cont.textContent = nTxt;
      if (abaObj && abaObj.cont.textContent !== nTxt) abaObj.cont.textContent = nTxt;
      if (!cards.length) {
        esquecerContainer(box);
        if (!box.querySelector('.quadro-vazio')) limpar(box, h('p.quadro-vazio', 'Sem pedidos nesta raia.'));
        continue;
      }
      reconciliarLista(
        box,
        cards,
        (c) => (c.tipo === 'sessao' ? `s:${c.sessao.sessao}` : `i:${c.item.id}`),
        (c) => {
          const el = c.tipo === 'sessao' ? cartaoQuadroSessao(c.sessao) : cartaoQuadroItem(c.item);
          el._assinQuadro = assinaturaQuadroCard(c);
          return el;
        },
        (el, c) => {
          const assin = assinaturaQuadroCard(c);
          if (el._assinQuadro === assin) return el;
          const novo = c.tipo === 'sessao' ? cartaoQuadroSessao(c.sessao) : cartaoQuadroItem(c.item);
          novo._assinQuadro = assin;
          if (typeof el.replaceWith === 'function') el.replaceWith(novo);
          return novo;
        },
      );
    }
  }

  function criarItemEnviado(e) {
    const seloCls = e.estado === 'erro' ? 'selo erro'
      : (e.estado === 'entregue' || e.estado === 'rodando' || e.estado === 'fechada') ? 'selo ok'
      : 'selo vez';
    const acoes = [];
    if (e.sessaoId || e.conversaId != null) {
      acoes.push(botao('Abrir conversa', {
        classe: 'fantasma pequeno cx-btn-fino',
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
        classe: 'pequeno cx-btn-fino',
        disabled: travado,
        'data-acao': 'rotear-de-novo',
        'data-item': String(e.itemId),
      }, () => v.caixaOrq.rotearDeNovo(e.itemId)));
    }
    if (e.itemId != null && podeEscrever() && e.podeDescartar && v.caixaOrq && typeof v.caixaOrq.descartarItem === 'function') {
      acoes.push(botao(descartando ? 'Descartando…' : 'Descartar', {
        classe: 'fantasma pequeno cx-btn-fino',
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
  }

  function renderEnviados() {
    const orq = v.caixaOrq && v.caixaOrq.orqEstado ? v.caixaOrq.orqEstado() : estado.orqEstado;
    const funcs = v.caixaOrq && typeof v.caixaOrq.funcionarios === 'function' ? v.caixaOrq.funcionarios() : [];
    const entradas = montarListaEnviados(orq, estado.sessoes, funcs, { quem: v.quem, busca: v.busca })
      .filter((e) => e.itemId == null || !v.caixaOrq || typeof v.caixaOrq.emDesfazer !== 'function' || !v.caixaOrq.emDesfazer(e.itemId));
    if (!entradas.length) {
      if (enviadosListaEl) esquecerContainer(enviadosListaEl);
      limpar(v.corpoLista, h('div.vazio',
        h('h2', 'Nenhum pedido enviado'),
        h('p', 'Os pedidos enviados pela Caixa aparecem aqui em ordem cronológica.'),
      ));
      return;
    }
    if (!enviadosListaEl) {
      enviadosListaEl = h('ul.lista.caixa-enviados-lista', { 'aria-label': 'Pedidos enviados pela Caixa' });
    }
    if (enviadosListaEl.parentNode !== v.corpoLista) limpar(v.corpoLista, enviadosListaEl);
    reconciliarLista(
      enviadosListaEl,
      entradas,
      (e) => e.chave,
      (e) => {
        const el = criarItemEnviado(e);
        el._assinEnv = `${e.estado}|${e.estadoRotulo}|${e.especialistaNome}|${e.conversaTitulo}|${e.horarioTexto}|${e.texto}|${e.erro}|${e.podeRotear}|${e.podeDescartar}`;
        return el;
      },
      (el, e) => {
        const emVoo = e.itemId != null && Boolean(v.caixaOrq && typeof v.caixaOrq.emVooRotear === 'function' && v.caixaOrq.emVooRotear(e.itemId));
        const desc = e.itemId != null && Boolean(v.caixaOrq && typeof v.caixaOrq.emVooDescartar === 'function' && v.caixaOrq.emVooDescartar(e.itemId));
        const assin = `${e.estado}|${e.estadoRotulo}|${e.especialistaNome}|${e.conversaTitulo}|${e.horarioTexto}|${e.texto}|${e.erro}|${e.podeRotear}|${e.podeDescartar}|${emVoo ? 1 : 0}|${desc ? 1 : 0}`;
        if (el._assinEnv === assin) return el;
        const novo = criarItemEnviado(e);
        novo._assinEnv = assin;
        if (typeof el.replaceWith === 'function') el.replaceWith(novo);
        return novo;
      },
    );
  }

  function atualizarAbas() {
    for (const [id, bt] of botoesModo) {
      bt.setAttribute('aria-selected', id === modo ? 'true' : 'false');
    }
    if (barraAbas) barraAbas.hidden = modo !== 'lista';
    atualizarContadorQuadro();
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
    parando.clear();
    if (quadroCasca) {
      for (const { box } of quadroCasca.raias.values()) esquecerContainer(box);
      quadroCasca = null;
    }
    if (enviadosListaEl) {
      esquecerContainer(enviadosListaEl);
      enviadosListaEl = null;
    }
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
    pararSessao,
    zerar,
  };
  atualizarAbas();
  atualizarFiltros();
  return v.caixaQuadro;
}
